//! Workstream C — OpenRaft-Authoritative Host Guard, Fencing, Capacity Holds, Stop Attestations,
//! and Freshness-Gated Framed Host Listener (ZERO `VoterNode` / `CoordinationGroup` / `FencedLease`).
//!
//! Durability & Ownership Contract (all stored in `<data_dir>/state.db` with explicit tables):
//! - `sys_host_fences`: `resource_key -> highest_accepted_fencing_epoch` (strictly monotonic).
//! - `sys_host_holds`: `workload_id -> OpenRaftHostHold` (persisted active capacity holds).
//! - `sys_host_op_dedup`: `op_id -> JSON` (idempotent replay cache for host holds & stop attestations).
//! - `sys_host_ownership`: `"{cell_id}:{replica_id}" -> HostOwnershipRecord` (persisted ONLY after
//!   a concrete backend launch succeeds and post-launch fence verification passes atomically!).

use anyhow::{anyhow, Result};
use nexus_db::auth::{ed25519_sign, ed25519_verify};
use redb::{Database as RedbDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::daemon::HostOwnershipRecord;
use crate::execution::{
    BackendKind, CellExecutionSpec, ExecutionAuthorization, ExecutionInstanceReport,
    ExecutionManager, ExecutionStatus,
};
use crate::mesh::openraft_proto::{
    DispatchIntentState, DurableDispatchIntent, DurableIntentSpec, DurableReservationEntry,
    NexusAppliedState,
};
use crate::mesh::resources::{NodeCapacityCeiling, NodeReservation};
use crate::mesh::transport::{
    read_bounded_frame, write_bounded_frame, CapacityRpc, FreshnessCheckFn, ServerTransportLimits,
    SignedCapacityRequest, SignedWorkloadRequest, WireEnvelope, WireRequest, WireResponse,
    WorkloadRpc, MAX_RPC_FRAME_BYTES, WIRE_PROTOCOL_VERSION,
};
use crate::registry::REGISTRY_BUCKET;
use crate::security::{now_ms, DurableSecurityStore};
use crate::storage::CasStore;

pub const SYS_HOST_FENCES: TableDefinition<&str, u64> = TableDefinition::new("sys_host_fences");
pub const SYS_HOST_HOLDS: TableDefinition<&str, &[u8]> = TableDefinition::new("sys_host_holds");
pub const SYS_HOST_OP_DEDUP: TableDefinition<&str, &[u8]> =
    TableDefinition::new("sys_host_op_dedup");
pub const SYS_HOST_OWNERSHIP: TableDefinition<&str, &[u8]> =
    TableDefinition::new("sys_host_ownership");

/// Initialize all host-guard tables in `<data_dir>/state.db`.
pub fn ensure_host_guard_tables(db: &RedbDatabase) -> Result<()> {
    let wt = db.begin_write()?;
    {
        let _ = wt.open_table(SYS_HOST_FENCES)?;
        let _ = wt.open_table(SYS_HOST_HOLDS)?;
        let _ = wt.open_table(SYS_HOST_OP_DEDUP)?;
        let _ = wt.open_table(SYS_HOST_OWNERSHIP)?;
    }
    wt.commit()?;
    Ok(())
}

/// Distinguishes persistent OpenRaft Cell dispatches (which survive daemon restarts until
/// backend-confirmed termination) from in-process transient compute executions (whose holds
/// belong strictly to one daemon process boot and are safely reclaimed after a hard crash).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HostHoldKind {
    #[default]
    Cell,
    Compute,
}

/// Lifecycle phase of a durable host capacity reservation.
/// - `Pending`: reserved ahead of launch/execution; may expire after `expires_at_ms` if abandoned.
/// - `Bound`: actively running workload; NEVER auto-expired by wall-clock TTL while running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HostHoldState {
    #[default]
    Pending,
    Bound,
}

/// Active host-local capacity reservation bound to a committed OpenRaft dispatch intent or
/// fenced compute execution. Persisted in `sys_host_holds` across host restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenRaftHostHold {
    pub intent_id: String,
    pub workload_id: String,
    pub cell_id: String,
    pub replica_id: String,
    pub resource_key: String,
    pub fencing_epoch: u64,
    pub reservation_key: String,
    pub requested: NodeReservation,
    pub held_at_ms: u64,
    pub launched: bool,
    #[serde(default)]
    pub kind: HostHoldKind,
    #[serde(default)]
    pub state: HostHoldState,
    #[serde(default)]
    pub coordinator_id: String,
    #[serde(default)]
    pub process_boot_id: String,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
}

impl OpenRaftHostHold {
    /// True once the reservation has transitioned to an actively running (`Bound`) workload.
    /// Backwards-compatible with persisted pre-IO-A Cell holds where only `launched: true` was set.
    pub fn is_bound(&self) -> bool {
        self.state == HostHoldState::Bound || self.launched
    }

    /// True ONLY when this hold is still `Pending` (not yet bound/launched) and its reservation
    /// TTL has elapsed. `Bound` running workloads NEVER expire from wall-clock timeout.
    pub fn is_expired_pending(&self, now: u64) -> bool {
        !self.is_bound() && self.expires_at_ms.is_some_and(|exp| now >= exp)
    }
}

/// Default TTL (ms) for an un-bound `Pending` compute reservation before automatic reclamation.
pub const DEFAULT_COMPUTE_PENDING_TTL_MS: u64 = 30_000;

/// Request to durably reserve capacity for a transient compute workload (WASM shard, GPU job,
/// pipeline stage, inference, or plugin invocation) against `OpenRaftHostGuard`.
#[derive(Debug, Clone)]
pub struct ComputeCapacityRequest {
    pub workload_id: String,
    pub resource_key: String,
    pub coordinator_id: String,
    pub fencing_epoch: u64,
    pub op_id: String,
    pub requested: NodeReservation,
    pub pending_ttl_ms: u64,
}

/// Classified host capacity admission error so HTTP/mesh handlers can return exact status codes
/// (`429 Too Many Requests` for capacity saturation -> failover; `409 Conflict` for stale fence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCapacityError {
    CapacityExceeded(String),
    StaleFence(String),
    Conflict(String),
    Internal(String),
}

impl std::fmt::Display for HostCapacityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CapacityExceeded(s)
            | Self::StaleFence(s)
            | Self::Conflict(s)
            | Self::Internal(s) => write!(f, "{}", s),
        }
    }
}

impl std::error::Error for HostCapacityError {}

impl From<anyhow::Error> for HostCapacityError {
    fn from(e: anyhow::Error) -> Self {
        Self::Internal(e.to_string())
    }
}

/// Host-signed proof that a specific workload instance bound to `(workload_id, resource_key,
/// fencing_epoch, lease_id)` has been confirmed stopped by the host's execution backend.
/// Verified by the OpenRaft leader against `SYS_KEY_REGISTRY` before committing `ConfirmRelease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenRaftHostStopAttestation {
    pub group_id: String,
    pub node_id: String,
    pub node_key_id: String,
    pub workload_id: String,
    pub cell_id: String,
    pub replica_id: String,
    pub resource_key: String,
    pub fencing_epoch: u64,
    pub lease_id: String,
    pub stopped_at_ms: u64,
    pub signature_b64: String,
}

impl OpenRaftHostStopAttestation {
    #[allow(clippy::too_many_arguments)]
    pub fn canonical_payload(
        group_id: &str,
        node_id: &str,
        node_key_id: &str,
        workload_id: &str,
        cell_id: &str,
        replica_id: &str,
        resource_key: &str,
        fencing_epoch: u64,
        lease_id: &str,
        stopped_at_ms: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"NEXUS-OPENRAFT-STOP-ATTEST-v1");
        let push_str = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u32).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        push_str(&mut buf, group_id);
        push_str(&mut buf, node_id);
        push_str(&mut buf, node_key_id);
        push_str(&mut buf, workload_id);
        push_str(&mut buf, cell_id);
        push_str(&mut buf, replica_id);
        push_str(&mut buf, resource_key);
        buf.extend_from_slice(&fencing_epoch.to_be_bytes());
        push_str(&mut buf, lease_id);
        buf.extend_from_slice(&stopped_at_ms.to_be_bytes());
        buf
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        group_id: impl Into<String>,
        node_id: impl Into<String>,
        node_key_id: impl Into<String>,
        workload_id: impl Into<String>,
        cell_id: impl Into<String>,
        replica_id: impl Into<String>,
        resource_key: impl Into<String>,
        fencing_epoch: u64,
        lease_id: impl Into<String>,
        stopped_at_ms: u64,
        node_ed25519_sk_b64: &str,
    ) -> Result<Self> {
        let group_id = group_id.into();
        let node_id = node_id.into();
        let node_key_id = node_key_id.into();
        let workload_id = workload_id.into();
        let cell_id = cell_id.into();
        let replica_id = replica_id.into();
        let resource_key = resource_key.into();
        let lease_id = lease_id.into();
        let payload = Self::canonical_payload(
            &group_id,
            &node_id,
            &node_key_id,
            &workload_id,
            &cell_id,
            &replica_id,
            &resource_key,
            fencing_epoch,
            &lease_id,
            stopped_at_ms,
        );
        let signature_b64 = ed25519_sign(node_ed25519_sk_b64, &payload)?;
        Ok(Self {
            group_id,
            node_id,
            node_key_id,
            workload_id,
            cell_id,
            replica_id,
            resource_key,
            fencing_epoch,
            lease_id,
            stopped_at_ms,
            signature_b64,
        })
    }

    pub fn verify(&self, node_ed25519_pk_b64: &str) -> Result<()> {
        let payload = Self::canonical_payload(
            &self.group_id,
            &self.node_id,
            &self.node_key_id,
            &self.workload_id,
            &self.cell_id,
            &self.replica_id,
            &self.resource_key,
            self.fencing_epoch,
            &self.lease_id,
            self.stopped_at_ms,
        );
        if !ed25519_verify(node_ed25519_pk_b64, &payload, &self.signature_b64) {
            anyhow::bail!(
                "Invalid Ed25519 signature on OpenRaftHostStopAttestation from node '{}' (key '{}')",
                self.node_id,
                self.node_key_id
            );
        }
        Ok(())
    }

    pub fn digest(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        format!("blake3:{}", blake3::hash(&bytes).to_hex())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedTerminationOutcome {
    report: ExecutionInstanceReport,
    attestation: OpenRaftHostStopAttestation,
}

/// Build an OpenRaft-derived `ExecutionAuthorization` strictly from the host's own locally applied
/// committed reservation, dispatch intent, and durable spec (NEVER trusting caller-supplied term,
/// log index, or synthetic legacy `QuorumCertificate`).
pub fn build_openraft_execution_auth(
    group_id: &str,
    intent: &DurableDispatchIntent,
    reservation: &DurableReservationEntry,
    spec: &DurableIntentSpec,
) -> Result<ExecutionAuthorization> {
    if reservation.workload_id != intent.workload_id
        || reservation.target_node_id != intent.target_node_id
        || reservation.resource_key != intent.resource_key
        || reservation.fencing_epoch != intent.fencing_epoch
    {
        anyhow::bail!(
            "Committed reservation/intent mismatch for '{}' (res=({}, {}, e{}), intent=({}, {}, e{}))",
            intent.resource_key,
            reservation.workload_id,
            reservation.target_node_id,
            reservation.fencing_epoch,
            intent.workload_id,
            intent.target_node_id,
            intent.fencing_epoch
        );
    }
    if spec.workload_id != intent.workload_id
        || spec.target_node_id != intent.target_node_id
        || spec.resource_key != intent.resource_key
    {
        anyhow::bail!(
            "DurableIntentSpec mismatch for intent '{}' (spec=({}, {}, {}), intent=({}, {}, {}))",
            intent.intent_id,
            spec.workload_id,
            spec.target_node_id,
            spec.resource_key,
            intent.workload_id,
            intent.target_node_id,
            intent.resource_key
        );
    }
    Ok(ExecutionAuthorization::from_committed_reservation(
        group_id,
        &intent.resource_key,
        &intent.workload_id,
        &intent.target_node_id,
        intent.fencing_epoch,
        &reservation.reservation_key,
        reservation.committed_at_index,
        reservation.created_at_ms,
        spec.lease_ttl_ms,
    ))
}

pub fn parse_backend_tag(raw: &str) -> Result<BackendKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "wasm" => Ok(BackendKind::Wasm),
        "container" | "oci" => Ok(BackendKind::Container),
        "vm" | "kvm" | "qemu" => Ok(BackendKind::Vm),
        other => anyhow::bail!(
            "Unsupported backend '{}'; expected 'wasm', 'container', or 'vm'",
            other
        ),
    }
}

/// OpenRaft-authoritative host guard enforcing monotonic fencing epochs, local capacity ceilings,
/// per-resource serialization + atomic post-launch TOCTOU epoch verification, persisted launch
/// ownership, and backend-confirmed stop attestations directly in `state.db`.
pub struct OpenRaftHostGuard {
    pub node_id: String,
    pub boot_id: String,
    db: Arc<RedbDatabase>,
    pub ceiling: NodeCapacityCeiling,
    resource_locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

fn reconcile_holds_in_tx(
    holds_tbl: &mut redb::Table<'_, &str, &[u8]>,
    current_boot_id: Option<&str>,
    now: u64,
) -> Result<usize> {
    let mut to_remove: Vec<String> = Vec::new();
    for item in holds_tbl.iter()? {
        let (k, v) = item?;
        let hold: OpenRaftHostHold = serde_json::from_slice(v.value())?;
        let orphaned_prior_boot_compute = match current_boot_id {
            Some(boot) => {
                hold.kind == HostHoldKind::Compute
                    && !hold.process_boot_id.is_empty()
                    && hold.process_boot_id != boot
            }
            None => false,
        };
        if orphaned_prior_boot_compute || hold.is_expired_pending(now) {
            to_remove.push(k.value().to_string());
        }
    }
    let removed = to_remove.len();
    for k in &to_remove {
        let _ = holds_tbl.remove(k.as_str())?;
    }
    Ok(removed)
}

fn check_capacity_ceiling_in_tx(
    holds_tbl: &redb::Table<'_, &str, &[u8]>,
    ceiling: &NodeCapacityCeiling,
    exclude_workload_id: &str,
    requested: &NodeReservation,
    now: u64,
) -> std::result::Result<(), HostCapacityError> {
    let mut used_cpu = 0u32;
    let mut used_ram = 0u64;
    let mut used_vram = 0u64;
    let mut used_wasm = 0u32;
    let mut used_slots: BTreeMap<BackendKind, u32> = BTreeMap::new();
    let iter = holds_tbl
        .iter()
        .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
    for item in iter {
        let (k, v) = item.map_err(|e| HostCapacityError::Internal(e.to_string()))?;
        if k.value() == exclude_workload_id {
            continue;
        }
        let h: OpenRaftHostHold = serde_json::from_slice(v.value())
            .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
        if h.is_expired_pending(now) {
            continue;
        }
        used_cpu = used_cpu.saturating_add(h.requested.cpu_cores);
        used_ram = used_ram.saturating_add(h.requested.ram_mb);
        used_vram = used_vram.saturating_add(h.requested.gpu_vram_mb);
        used_wasm = used_wasm.saturating_add(h.requested.wasm_slots);
        for (bk, c) in &h.requested.backend_slots {
            *used_slots.entry(*bk).or_insert(0) += *c;
        }
    }
    if used_cpu.saturating_add(requested.cpu_cores) > ceiling.max_cpu_cores {
        return Err(HostCapacityError::CapacityExceeded(format!(
            "Host CPU capacity exceeded: used {} + req {} > max {}",
            used_cpu, requested.cpu_cores, ceiling.max_cpu_cores
        )));
    }
    if used_ram.saturating_add(requested.ram_mb) > ceiling.max_ram_mb {
        return Err(HostCapacityError::CapacityExceeded(format!(
            "Host RAM capacity exceeded: used {}MB + req {}MB > max {}MB",
            used_ram, requested.ram_mb, ceiling.max_ram_mb
        )));
    }
    if requested.gpu_vram_mb > 0
        && used_vram.saturating_add(requested.gpu_vram_mb) > ceiling.max_gpu_vram_mb
    {
        return Err(HostCapacityError::CapacityExceeded(format!(
            "Host GPU VRAM capacity exceeded: used {}MB + req {}MB > max {}MB",
            used_vram, requested.gpu_vram_mb, ceiling.max_gpu_vram_mb
        )));
    }
    if requested.wasm_slots > 0
        && ceiling.max_wasm_slots > 0
        && used_wasm.saturating_add(requested.wasm_slots) > ceiling.max_wasm_slots
    {
        return Err(HostCapacityError::CapacityExceeded(format!(
            "Host Wasm slot capacity exceeded: used {} + req {} > max {}",
            used_wasm, requested.wasm_slots, ceiling.max_wasm_slots
        )));
    }
    for (bk, req_cnt) in &requested.backend_slots {
        let cur = used_slots.get(bk).copied().unwrap_or(0);
        let max_s = ceiling.max_backend_slots.get(bk).copied().unwrap_or(0);
        if cur.saturating_add(*req_cnt) > max_s {
            return Err(HostCapacityError::CapacityExceeded(format!(
                "Host {:?} backend slot capacity exceeded: used {} + req {} > max {}",
                bk, cur, req_cnt, max_s
            )));
        }
    }
    Ok(())
}

impl OpenRaftHostGuard {
    pub fn new(
        node_id: impl Into<String>,
        db: Arc<RedbDatabase>,
        ceiling: NodeCapacityCeiling,
    ) -> Result<Self> {
        ensure_host_guard_tables(&db)?;
        let boot_id = format!("boot-{}", uuid::Uuid::new_v4().simple());
        // Deterministic crash-recovery reconciliation on daemon startup:
        // Reclaim any orphaned prior-boot `Compute` holds (provably dead with the previous OS
        // process) and any expired `Pending` holds, while NEVER reclaiming `Bound` `Cell` holds!
        let wt = db.begin_write()?;
        {
            let mut holds_tbl = wt.open_table(SYS_HOST_HOLDS)?;
            let _ = reconcile_holds_in_tx(&mut holds_tbl, Some(&boot_id), now_ms())?;
        }
        wt.commit()?;
        Ok(Self {
            node_id: node_id.into(),
            boot_id,
            db,
            ceiling,
            resource_locks: std::sync::Mutex::new(HashMap::new()),
        })
    }

    fn resource_lock(&self, resource_key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self
            .resource_locks
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.entry(resource_key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Current sum of all active host-local capacity holds persisted in `sys_host_holds`
    /// (excluding expired un-bound `Pending` holds; NEVER excludes `Bound` running holds).
    pub async fn reserved_capacity_now(&self) -> Result<NodeReservation> {
        let db = self.db.clone();
        let now = now_ms();
        tokio::task::spawn_blocking(move || -> Result<NodeReservation> {
            let rt = db.begin_read()?;
            let tbl = rt.open_table(SYS_HOST_HOLDS)?;
            let mut total = NodeReservation::default();
            for item in tbl.iter()? {
                let (_k, v) = item?;
                let hold: OpenRaftHostHold = serde_json::from_slice(v.value())?;
                if hold.is_expired_pending(now) {
                    continue;
                }
                total.cpu_cores = total.cpu_cores.saturating_add(hold.requested.cpu_cores);
                total.ram_mb = total.ram_mb.saturating_add(hold.requested.ram_mb);
                total.gpu_vram_mb = total.gpu_vram_mb.saturating_add(hold.requested.gpu_vram_mb);
                total.wasm_slots = total.wasm_slots.saturating_add(hold.requested.wasm_slots);
                for (bk, cnt) in &hold.requested.backend_slots {
                    *total.backend_slots.entry(*bk).or_insert(0) += *cnt;
                }
            }
            Ok(total)
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    /// Explicitly purge expired `Pending` holds from `sys_host_holds`.
    /// NEVER removes `Bound` (running) holds.
    pub async fn reconcile_expired_pending(&self) -> Result<usize> {
        let db = self.db.clone();
        let now = now_ms();
        tokio::task::spawn_blocking(move || -> Result<usize> {
            let wt = db.begin_write()?;
            let removed = {
                let mut holds_tbl = wt.open_table(SYS_HOST_HOLDS)?;
                reconcile_holds_in_tx(&mut holds_tbl, None, now)?
            };
            wt.commit()?;
            Ok(removed)
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    /// Phase 1 (Compute): Atomically acquire a durable, fenced `Pending` capacity hold for a
    /// transient compute workload (`WASM shard`, `GPU job`, `pipeline stage`, `inference`, `plugin`)
    /// in the SAME `sys_host_holds` table and against the SAME `NodeCapacityCeiling` as Cells.
    pub async fn reserve_compute_capacity(
        &self,
        req: ComputeCapacityRequest,
    ) -> std::result::Result<OpenRaftHostHold, HostCapacityError> {
        if req.workload_id.trim().is_empty()
            || req.resource_key.trim().is_empty()
            || req.coordinator_id.trim().is_empty()
        {
            return Err(HostCapacityError::Conflict(
                "Compute reservation requires non-empty workload_id, resource_key, and coordinator_id"
                    .into(),
            ));
        }

        let res_lock = self.resource_lock(&req.resource_key);
        let _res_guard = res_lock.lock().await;

        let db = self.db.clone();
        let ceiling = self.ceiling.clone();
        let boot_id = self.boot_id.clone();
        let now = now_ms();
        let ttl = if req.pending_ttl_ms == 0 {
            DEFAULT_COMPUTE_PENDING_TTL_MS
        } else {
            req.pending_ttl_ms
        };
        let new_hold = OpenRaftHostHold {
            intent_id: format!("compute:{}", req.workload_id),
            workload_id: req.workload_id.clone(),
            cell_id: "compute".to_string(),
            replica_id: req.workload_id.clone(),
            resource_key: req.resource_key.clone(),
            fencing_epoch: req.fencing_epoch,
            reservation_key: format!("compute:{}:e{}", req.resource_key, req.fencing_epoch),
            requested: req.requested.clone(),
            held_at_ms: now,
            launched: false,
            kind: HostHoldKind::Compute,
            state: HostHoldState::Pending,
            coordinator_id: req.coordinator_id.clone(),
            process_boot_id: boot_id,
            expires_at_ms: Some(now.saturating_add(ttl)),
        };
        let op_id_owned = req.op_id.clone();

        tokio::task::spawn_blocking(move || -> std::result::Result<OpenRaftHostHold, HostCapacityError> {
            let wt = db
                .begin_write()
                .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
            let result = {
                let mut dedup_tbl = wt
                    .open_table(SYS_HOST_OP_DEDUP)
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                if !op_id_owned.is_empty() {
                    if let Some(prev) = dedup_tbl
                        .get(op_id_owned.as_str())
                        .map_err(|e| HostCapacityError::Internal(e.to_string()))?
                    {
                        let cached: OpenRaftHostHold = serde_json::from_slice(prev.value())
                            .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                        return Ok(cached);
                    }
                }

                let mut fences_tbl = wt
                    .open_table(SYS_HOST_FENCES)
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                let current_fence = fences_tbl
                    .get(new_hold.resource_key.as_str())
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?
                    .map(|g| g.value())
                    .unwrap_or(0);
                if new_hold.fencing_epoch < current_fence {
                    return Err(HostCapacityError::StaleFence(format!(
                        "Stale compute fencing epoch {} rejected for '{}' (host fence={})",
                        new_hold.fencing_epoch, new_hold.resource_key, current_fence
                    )));
                }

                let mut holds_tbl = wt
                    .open_table(SYS_HOST_HOLDS)
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                // Reclaim any expired un-bound `Pending` holds atomically before checking capacity.
                let _ = reconcile_holds_in_tx(&mut holds_tbl, None, now)
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?;

                if let Some(existing_raw) = holds_tbl
                    .get(new_hold.workload_id.as_str())
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?
                {
                    let existing: OpenRaftHostHold = serde_json::from_slice(existing_raw.value())
                        .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                    if existing.fencing_epoch == new_hold.fencing_epoch
                        && existing.coordinator_id == new_hold.coordinator_id
                    {
                        return Ok(existing);
                    }
                    if existing.fencing_epoch > new_hold.fencing_epoch {
                        return Err(HostCapacityError::StaleFence(format!(
                            "Stale compute hold epoch {} for '{}' (active hold epoch={})",
                            new_hold.fencing_epoch, new_hold.workload_id, existing.fencing_epoch
                        )));
                    }
                    return Err(HostCapacityError::Conflict(format!(
                        "Workload '{}' already has an active hold owned by '{}' (epoch={}, state={:?})",
                        new_hold.workload_id, existing.coordinator_id, existing.fencing_epoch, existing.state
                    )));
                }

                check_capacity_ceiling_in_tx(
                    &holds_tbl,
                    &ceiling,
                    &new_hold.workload_id,
                    &new_hold.requested,
                    now,
                )?;

                if new_hold.fencing_epoch > current_fence {
                    fences_tbl
                        .insert(new_hold.resource_key.as_str(), new_hold.fencing_epoch)
                        .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                }
                let bytes = serde_json::to_vec(&new_hold)
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                holds_tbl
                    .insert(new_hold.workload_id.as_str(), bytes.as_slice())
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                if !op_id_owned.is_empty() {
                    dedup_tbl
                        .insert(op_id_owned.as_str(), bytes.as_slice())
                        .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                }
                new_hold
            };
            wt.commit()
                .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
            Ok(result)
        })
        .await
        .map_err(|e| HostCapacityError::Internal(format!("spawn_blocking join error: {}", e)))?
    }

    /// Phase 2 (Compute): Atomically promote an active `Pending` compute hold to `Bound`
    /// (clearing `expires_at_ms` so the actively running workload is NEVER evicted by TTL),
    /// verifying fence monotonicity, owner identity, and non-expiration inside `redb`.
    pub async fn bind_compute_capacity(
        &self,
        workload_id: &str,
        resource_key: &str,
        coordinator_id: &str,
        fencing_epoch: u64,
    ) -> std::result::Result<OpenRaftHostHold, HostCapacityError> {
        let res_lock = self.resource_lock(resource_key);
        let _res_guard = res_lock.lock().await;

        let db = self.db.clone();
        let wl = workload_id.to_string();
        let rk = resource_key.to_string();
        let coord = coordinator_id.to_string();
        let now = now_ms();

        tokio::task::spawn_blocking(move || -> std::result::Result<OpenRaftHostHold, HostCapacityError> {
            let wt = db
                .begin_write()
                .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
            let bound = {
                let fences = wt
                    .open_table(SYS_HOST_FENCES)
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                let current_fence = fences
                    .get(rk.as_str())
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?
                    .map(|g| g.value())
                    .unwrap_or(0);
                if fencing_epoch < current_fence {
                    return Err(HostCapacityError::StaleFence(format!(
                        "Stale compute bind epoch {} for '{}' (host fence={})",
                        fencing_epoch, rk, current_fence
                    )));
                }
                let mut holds = wt
                    .open_table(SYS_HOST_HOLDS)
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                let existing_raw = holds
                    .get(wl.as_str())
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?
                    .ok_or_else(|| {
                        HostCapacityError::Conflict(format!(
                            "Cannot bind '{}': no active Pending capacity hold exists",
                            wl
                        ))
                    })?;
                let mut hold: OpenRaftHostHold = serde_json::from_slice(existing_raw.value())
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                drop(existing_raw);

                if hold.kind != HostHoldKind::Compute {
                    return Err(HostCapacityError::Conflict(format!(
                        "Cannot bind '{}': hold is {:?}, not Compute",
                        wl, hold.kind
                    )));
                }
                if hold.coordinator_id != coord || hold.fencing_epoch != fencing_epoch {
                    return Err(HostCapacityError::StaleFence(format!(
                        "Compute bind owner/epoch mismatch for '{}': expected ({}, e{}), found ({}, e{})",
                        wl, coord, fencing_epoch, hold.coordinator_id, hold.fencing_epoch
                    )));
                }
                if hold.is_expired_pending(now) {
                    let _ = holds.remove(wl.as_str());
                    return Err(HostCapacityError::Conflict(format!(
                        "Pending compute hold '{}' expired before bind",
                        wl
                    )));
                }
                hold.state = HostHoldState::Bound;
                hold.launched = true;
                hold.expires_at_ms = None; // Running Bound workloads never expire from wall-clock TTL!
                let bytes = serde_json::to_vec(&hold)
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                holds
                    .insert(wl.as_str(), bytes.as_slice())
                    .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
                hold
            };
            wt.commit()
                .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
            Ok(bound)
        })
        .await
        .map_err(|e| HostCapacityError::Internal(format!("spawn_blocking join error: {}", e)))?
    }

    /// Deterministically release a `Compute` capacity hold after completion, failure, cancellation,
    /// or eviction. Enforces owner & fencing-epoch checks so a stale coordinator cannot release a
    /// newer coordinator's active hold.
    pub async fn release_compute_capacity(
        &self,
        workload_id: &str,
        coordinator_id: &str,
        fencing_epoch: u64,
    ) -> std::result::Result<bool, HostCapacityError> {
        let db = self.db.clone();
        let wl = workload_id.to_string();
        let coord = coordinator_id.to_string();
        tokio::task::spawn_blocking(move || Self::release_compute_capacity_sync(&db, &wl, &coord, fencing_epoch))
            .await
            .map_err(|e| HostCapacityError::Internal(format!("spawn_blocking join error: {}", e)))?
    }

    fn release_compute_capacity_sync(
        db: &RedbDatabase,
        workload_id: &str,
        coordinator_id: &str,
        fencing_epoch: u64,
    ) -> std::result::Result<bool, HostCapacityError> {
        let wt = db
            .begin_write()
            .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
        let removed = {
            let mut holds = wt
                .open_table(SYS_HOST_HOLDS)
                .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
            let existing_opt = holds
                .get(workload_id)
                .map_err(|e| HostCapacityError::Internal(e.to_string()))?
                .map(|v| serde_json::from_slice::<OpenRaftHostHold>(v.value()))
                .transpose()
                .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
            let Some(existing) = existing_opt else {
                return Ok(false);
            };
            if existing.kind != HostHoldKind::Compute {
                return Err(HostCapacityError::Conflict(format!(
                    "Refusing compute release for non-compute hold '{}' ({:?})",
                    workload_id, existing.kind
                )));
            }
            if existing.fencing_epoch > fencing_epoch {
                return Err(HostCapacityError::StaleFence(format!(
                    "Stale coordinator '{}' (epoch {}) cannot release hold '{}' (epoch {})",
                    coordinator_id, fencing_epoch, workload_id, existing.fencing_epoch
                )));
            }
            if existing.coordinator_id != coordinator_id && existing.fencing_epoch == fencing_epoch {
                return Err(HostCapacityError::StaleFence(format!(
                    "Coordinator '{}' cannot release hold '{}' owned by '{}'",
                    coordinator_id, workload_id, existing.coordinator_id
                )));
            }
            let _ = holds
                .remove(workload_id)
                .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
            true
        };
        wt.commit()
            .map_err(|e| HostCapacityError::Internal(e.to_string()))?;
        Ok(removed)
    }

    /// Acquire or idempotently re-confirm a fenced host-local capacity hold for a committed
    /// OpenRaft `DurableDispatchIntent`.
    pub async fn hold_capacity(
        &self,
        intent_id: &str,
        expected_fencing_epoch: u64,
        applied: &NexusAppliedState,
        op_id: &str,
    ) -> Result<OpenRaftHostHold> {
        let intent = applied
            .dispatch_intents
            .get(intent_id)
            .ok_or_else(|| anyhow!("Committed dispatch intent '{}' not found on host", intent_id))?
            .clone();
        if intent.target_node_id != self.node_id {
            anyhow::bail!(
                "Dispatch intent '{}' targets node '{}', not '{}'",
                intent_id,
                intent.target_node_id,
                self.node_id
            );
        }
        if intent.fencing_epoch != expected_fencing_epoch {
            anyhow::bail!(
                "Dispatch intent '{}' fencing epoch mismatch: expected {}, committed {}",
                intent_id,
                expected_fencing_epoch,
                intent.fencing_epoch
            );
        }
        if intent.state == DispatchIntentState::Released {
            anyhow::bail!("Dispatch intent '{}' is already Released", intent_id);
        }
        let res = applied
            .reservations
            .get(&intent.resource_key)
            .ok_or_else(|| {
                anyhow!(
                    "Committed reservation for '{}' not found on host",
                    intent.resource_key
                )
            })?
            .clone();
        if res.fencing_epoch != expected_fencing_epoch || res.workload_id != intent.workload_id {
            anyhow::bail!(
                "Committed reservation mismatch for '{}': ({}, epoch={})",
                intent.resource_key,
                res.workload_id,
                res.fencing_epoch
            );
        }

        let res_lock = self.resource_lock(&intent.resource_key);
        let _res_guard = res_lock.lock().await;

        let backend = parse_backend_tag(&res.backend_tag)?;
        let mut backend_slots = BTreeMap::new();
        backend_slots.insert(backend, 1);
        let requested = NodeReservation {
            cpu_cores: res.cpu_cores,
            ram_mb: res.ram_mb,
            gpu_vram_mb: res.gpu_vram_mb,
            wasm_slots: if backend == BackendKind::Wasm { 1 } else { 0 },
            backend_slots,
        };

        let db = self.db.clone();
        let ceiling = self.ceiling.clone();
        let op_id_owned = op_id.to_string();
        let new_hold = OpenRaftHostHold {
            intent_id: intent.intent_id.clone(),
            workload_id: intent.workload_id.clone(),
            cell_id: res.cell_id.clone(),
            replica_id: res.replica_id.clone(),
            resource_key: intent.resource_key.clone(),
            fencing_epoch: intent.fencing_epoch,
            reservation_key: res.reservation_key.clone(),
            requested,
            held_at_ms: now_ms(),
            launched: false,
            kind: HostHoldKind::Cell,
            state: HostHoldState::Pending,
            coordinator_id: self.node_id.clone(),
            process_boot_id: String::new(),
            expires_at_ms: None,
        };

        tokio::task::spawn_blocking(move || -> Result<OpenRaftHostHold> {
            let wt = db.begin_write()?;
            let now = now_ms();
            let result = {
                let mut dedup_tbl = wt.open_table(SYS_HOST_OP_DEDUP)?;
                if !op_id_owned.is_empty() {
                    if let Some(prev) = dedup_tbl.get(op_id_owned.as_str())? {
                        let cached: OpenRaftHostHold = serde_json::from_slice(prev.value())?;
                        return Ok(cached);
                    }
                }

                let mut fences_tbl = wt.open_table(SYS_HOST_FENCES)?;
                let current_fence = fences_tbl
                    .get(new_hold.resource_key.as_str())?
                    .map(|g| g.value())
                    .unwrap_or(0);
                if new_hold.fencing_epoch < current_fence {
                    anyhow::bail!(
                        "Stale fencing epoch {} rejected for resource '{}' (host fence={})",
                        new_hold.fencing_epoch,
                        new_hold.resource_key,
                        current_fence
                    );
                }

                let mut holds_tbl = wt.open_table(SYS_HOST_HOLDS)?;
                // Purge expired un-bound Pending holds before checking combined Cell+Compute ceiling.
                let _ = reconcile_holds_in_tx(&mut holds_tbl, None, now)?;
                if let Some(existing_raw) = holds_tbl.get(new_hold.workload_id.as_str())? {
                    let existing: OpenRaftHostHold = serde_json::from_slice(existing_raw.value())?;
                    if existing.fencing_epoch == new_hold.fencing_epoch {
                        return Ok(existing);
                    }
                    if existing.fencing_epoch > new_hold.fencing_epoch {
                        anyhow::bail!(
                            "Stale hold epoch {} for workload '{}' (active hold epoch={})",
                            new_hold.fencing_epoch,
                            new_hold.workload_id,
                            existing.fencing_epoch
                        );
                    }
                }

                // Enforce host capacity ceiling across all active Cell + Compute holds atomically.
                check_capacity_ceiling_in_tx(
                    &holds_tbl,
                    &ceiling,
                    &new_hold.workload_id,
                    &new_hold.requested,
                    now,
                )
                .map_err(|e| anyhow!("{}", e))?;

                // Advance monotonic fence & persist hold atomically!
                if new_hold.fencing_epoch > current_fence {
                    fences_tbl.insert(new_hold.resource_key.as_str(), new_hold.fencing_epoch)?;
                }
                let bytes = serde_json::to_vec(&new_hold)?;
                holds_tbl.insert(new_hold.workload_id.as_str(), bytes.as_slice())?;
                if !op_id_owned.is_empty() {
                    dedup_tbl.insert(op_id_owned.as_str(), bytes.as_slice())?;
                }
                new_hold
            };
            wt.commit()?;
            Ok(result)
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    /// Validate committed `ExecutionAuthorization`, serialize per-resource access, verify fence &
    /// active hold, invoke `ExecutionManager::launch`, and atomically re-verify the monotonic fence
    /// & hold inside the post-launch `redb::WriteTransaction` BEFORE publishing ownership.
    ///
    /// **TOCTOU closure:** If a higher fencing epoch supersedes this launch while the backend is
    /// activating asynchronously, ownership is NEVER published and the just-launched instance is
    /// terminated immediately. If termination fails, an explicit `UNRESOLVED_SAFETY_CONDITION`
    /// error is returned rather than reporting clean reclamation.
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_and_launch(
        &self,
        group_id: &str,
        intent_id: &str,
        expected_fencing_epoch: u64,
        applied: &NexusAppliedState,
        execution: &ExecutionManager,
        cas: &CasStore,
    ) -> Result<(ExecutionInstanceReport, String)> {
        let intent = applied
            .dispatch_intents
            .get(intent_id)
            .ok_or_else(|| anyhow!("Committed dispatch intent '{}' not found on host", intent_id))?
            .clone();
        if intent.target_node_id != self.node_id {
            anyhow::bail!(
                "Launch intent '{}' targets '{}', not '{}'",
                intent_id,
                intent.target_node_id,
                self.node_id
            );
        }
        if intent.fencing_epoch != expected_fencing_epoch {
            anyhow::bail!(
                "Launch intent '{}' epoch mismatch: expected {}, committed {}",
                intent_id,
                expected_fencing_epoch,
                intent.fencing_epoch
            );
        }
        if !matches!(
            intent.state,
            DispatchIntentState::Held | DispatchIntentState::Committed
        ) {
            anyhow::bail!(
                "Launch intent '{}' must be Held or Committed in OpenRaft (currently {:?})",
                intent_id,
                intent.state
            );
        }
        let spec = applied
            .intent_specs
            .get(intent_id)
            .ok_or_else(|| anyhow!("DurableIntentSpec missing for intent '{}'", intent_id))?
            .clone();
        let res = applied
            .reservations
            .get(&intent.resource_key)
            .ok_or_else(|| anyhow!("Committed reservation missing for '{}'", intent.resource_key))?
            .clone();

        // Construct & validate OpenRaft-derived `ExecutionAuthorization` strictly from the host's
        // committed reservation command (never trusting caller-supplied term/index!).
        let auth = build_openraft_execution_auth(group_id, &intent, &res, &spec)?;
        auth.validate_for_host(group_id, &self.node_id, now_ms())?;

        let res_lock = self.resource_lock(&intent.resource_key);
        let _res_guard = res_lock.lock().await;

        // Pre-launch check of fence + active hold in `state.db`!
        let db = self.db.clone();
        let wl_id = intent.workload_id.clone();
        let res_key = intent.resource_key.clone();
        let epoch = intent.fencing_epoch;
        tokio::task::spawn_blocking(move || -> Result<()> {
            let rt = db.begin_read()?;
            let fences = rt.open_table(SYS_HOST_FENCES)?;
            let current_fence = fences
                .get(res_key.as_str())?
                .map(|g| g.value())
                .unwrap_or(0);
            if epoch < current_fence {
                anyhow::bail!(
                    "Stale launch fencing epoch {} rejected for '{}' (host fence={})",
                    epoch,
                    res_key,
                    current_fence
                );
            }
            let holds = rt.open_table(SYS_HOST_HOLDS)?;
            let hold_raw = holds.get(wl_id.as_str())?.ok_or_else(|| {
                anyhow!(
                    "Refusing to launch '{}': no active capacity hold persisted on host",
                    wl_id
                )
            })?;
            let hold: OpenRaftHostHold = serde_json::from_slice(hold_raw.value())?;
            if hold.fencing_epoch != epoch {
                anyhow::bail!(
                    "Host hold epoch mismatch for '{}': hold={}, launch={}",
                    wl_id,
                    hold.fencing_epoch,
                    epoch
                );
            }
            Ok(())
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))??;

        // Fetch verified immutable artifact from local CasStore.
        let artifact_bytes = match cas
            .get_verified_blob(
                crate::artifact::ARTIFACTS_BUCKET,
                crate::artifact::ARTIFACT_BLOBS_PREFIX,
                &spec.artifact_cid,
            )
            .await
        {
            Ok(b) => b,
            Err(_) => {
                cas.get_verified_blob(REGISTRY_BUCKET, "blobs/", &spec.artifact_cid)
                    .await?
            }
        };

        let backend = parse_backend_tag(&spec.backend_tag)?;
        let exec_spec = CellExecutionSpec {
            cell_id: spec.cell_id.clone(),
            replica_id: spec.replica_id.clone(),
            instance_id: format!("inst-{}-{}-e{}", spec.cell_id, spec.replica_id, epoch),
            workload_id: spec.workload_id.clone(),
            backend,
            artifact_cid: spec.artifact_cid.clone(),
            artifact_media_type: if spec.artifact_media_type.is_empty() {
                "application/octet-stream".to_string()
            } else {
                spec.artifact_media_type.clone()
            },
            resource_key: spec.resource_key.clone(),
            cpu_cores: spec.cpu_cores,
            ram_mb: spec.ram_mb,
            gpu_vram_mb: 0,
            entrypoint: spec.entrypoint.clone(),
            args: spec.args.clone(),
            env: spec.env.clone(),
        };

        let checkpoint_cid = applied.intent_checkpoints.get(intent_id).cloned();
        let (report, actual_recovery_mode) = if let Some(ref ckpt_cid) = checkpoint_cid {
            // IO-D2: Fetch & BLAKE3-verify the replicated `NXCKPT01` checkpoint bundle from local
            // CAS, unpack & verify every snapshot file before calling backend `restore_checkpoint`.
            // Fails closed on missing/corrupt bundle or unsupported backend — NEVER fakes restore!
            let bundle_bytes = cas
                .get_verified_blob(
                    crate::daemon::fabric::CHECKPOINT_CAS_BUCKET,
                    "blobs/",
                    ckpt_cid,
                )
                .await
                .map_err(|e| {
                    anyhow!(
                        "Checkpoint restore failed closed: unable to read verified bundle '{}' from CAS: {}",
                        ckpt_cid,
                        e
                    )
                })?;
            let restore_dir = std::env::temp_dir().join(format!(
                "nexus-restore-{}-{}-e{}-{}",
                spec.cell_id,
                spec.replica_id,
                epoch,
                uuid::Uuid::new_v4().simple()
            ));
            let manifest = match crate::execution::unpack_and_verify_checkpoint_bundle(
                &bundle_bytes,
                &restore_dir,
            ) {
                Ok(m) => m,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&restore_dir);
                    anyhow::bail!(
                        "Checkpoint restore failed closed: bundle '{}' integrity error: {}",
                        ckpt_cid,
                        e
                    );
                }
            };
            if manifest.backend != backend
                || manifest.cell_id != spec.cell_id
                || manifest.replica_id != spec.replica_id
            {
                let _ = std::fs::remove_dir_all(&restore_dir);
                anyhow::bail!(
                    "Checkpoint restore failed closed: bundle '{}' targets ({:?}, {}, {}), expected ({:?}, {}, {})",
                    ckpt_cid,
                    manifest.backend,
                    manifest.cell_id,
                    manifest.replica_id,
                    backend,
                    spec.cell_id,
                    spec.replica_id
                );
            }
            let restored = execution
                .restore_checkpoint(&exec_spec, &auth, &artifact_bytes, &manifest, &restore_dir)
                .await;
            let _ = std::fs::remove_dir_all(&restore_dir);
            let rep = restored.map_err(|e| {
                anyhow!(
                    "Checkpoint restore failed closed for bundle '{}': {}",
                    ckpt_cid,
                    e
                )
            })?;
            (
                rep,
                crate::mesh::openraft_proto::RecoveryMode::CheckpointRestored,
            )
        } else {
            let rep = execution.launch(&exec_spec, &auth, &artifact_bytes).await?;
            (
                rep,
                crate::mesh::openraft_proto::RecoveryMode::ColdRedeployedFromArtifact,
            )
        };
        let _ = actual_recovery_mode;

        // Post-launch ATOMIC fence & hold verification + ownership publication!
        // If a higher epoch arrived between pre-check and backend activation, abort WITHOUT
        // publishing ownership and immediately terminate the just-launched instance!
        let db = self.db.clone();
        let ownership = HostOwnershipRecord {
            cell_id: spec.cell_id.clone(),
            replica_id: spec.replica_id.clone(),
            workload_id: spec.workload_id.clone(),
            backend,
            resource_key: spec.resource_key.clone(),
            fencing_epoch: epoch,
            lease_id: auth.authorization_id.clone(),
            artifact_cid: spec.artifact_cid.clone(),
            confirmed_terminated: false,
            stop_attestation_digest: None,
            updated_at_ms: now_ms(),
        };
        let wl_id2 = intent.workload_id.clone();
        let res_key2 = intent.resource_key.clone();
        let commit_res: std::result::Result<(), String> =
            tokio::task::spawn_blocking(move || -> Result<std::result::Result<(), String>> {
                let wt = db.begin_write()?;
                let superseded_reason = {
                    let fences = wt.open_table(SYS_HOST_FENCES)?;
                    let current_fence = fences
                        .get(res_key2.as_str())?
                        .map(|g| g.value())
                        .unwrap_or(0);
                    if current_fence != epoch {
                        Some(format!(
                            "host fence {} superseded launch epoch {}",
                            current_fence, epoch
                        ))
                    } else {
                        let mut holds = wt.open_table(SYS_HOST_HOLDS)?;
                        let existing_hold = holds
                            .get(wl_id2.as_str())?
                            .map(|v| serde_json::from_slice::<OpenRaftHostHold>(v.value()))
                            .transpose()?;
                        match existing_hold {
                            Some(mut h) if h.fencing_epoch == epoch => {
                                h.launched = true;
                                h.state = HostHoldState::Bound;
                                h.expires_at_ms = None;
                                let b = serde_json::to_vec(&h)?;
                                holds.insert(wl_id2.as_str(), b.as_slice())?;
                                let mut own_tbl = wt.open_table(SYS_HOST_OWNERSHIP)?;
                                let ok = format!("{}:{}", ownership.cell_id, ownership.replica_id);
                                let ob = serde_json::to_vec(&ownership)?;
                                own_tbl.insert(ok.as_str(), ob.as_slice())?;
                                None
                            }
                            Some(h) => Some(format!(
                                "host hold epoch {} superseded launch epoch {}",
                                h.fencing_epoch, epoch
                            )),
                            None => Some(format!(
                                "host hold for '{}' removed before launch commit",
                                wl_id2
                            )),
                        }
                    }
                };
                if let Some(reason) = superseded_reason {
                    drop(wt); // Abort transaction — ownership is NOT published!
                    Ok(Err(reason))
                } else {
                    wt.commit()?;
                    Ok(Ok(()))
                }
            })
            .await
            .map_err(|e| anyhow!("spawn_blocking join error: {}", e))??;

        if let Err(superseded_reason) = commit_res {
            let auth_digest = auth.canonical_digest();
            let term_res = match execution.get(backend) {
                Some(b_impl) => match b_impl
                    .terminate(
                        &spec.cell_id,
                        &spec.replica_id,
                        &auth.authorization_id,
                        &auth_digest,
                        epoch,
                    )
                    .await
                {
                    Ok(_) => b_impl.confirm_stopped(
                        &intent.resource_key,
                        &intent.workload_id,
                        &auth.authorization_id,
                        &auth_digest,
                        epoch,
                    ),
                    Err(e) => Err(e),
                },
                None => Err(anyhow!("Backend {:?} missing during superseded cleanup", backend)),
            };
            match term_res {
                Ok(()) => anyhow::bail!(
                    "Superseded during launch ({}); just-launched instance terminated cleanly without publishing ownership",
                    superseded_reason
                ),
                Err(term_err) => anyhow::bail!(
                    "UNRESOLVED_SAFETY_CONDITION: superseded launch ({}) could NOT be confirmed terminated ({}); ownership NOT published and capacity NOT reclaimed",
                    superseded_reason,
                    term_err
                ),
            }
        }

        Ok((report, auth.authorization_id))
    }

    /// Terminate the workload on this host, verify stop with the backend (or for in-process Wasm
    /// absent after restart, strictly verify a matching persisted `HostOwnershipRecord` first!),
    /// sign an `OpenRaftHostStopAttestation`, and ONLY AFTER stop confirmation reclaim the capacity
    /// hold, persist `confirmed_terminated: true`, and cache the attestation for idempotent retries.
    #[allow(clippy::too_many_arguments)]
    pub async fn terminate_and_attest(
        &self,
        execution: &ExecutionManager,
        group_id: &str,
        node_key_id: &str,
        node_sk_b64: &str,
        intent: &DurableDispatchIntent,
        reservation: &DurableReservationEntry,
        spec: &DurableIntentSpec,
    ) -> Result<(ExecutionInstanceReport, OpenRaftHostStopAttestation)> {
        if intent.target_node_id != self.node_id {
            anyhow::bail!(
                "Terminate targets node '{}', not '{}'",
                intent.target_node_id,
                self.node_id
            );
        }
        let backend = parse_backend_tag(&spec.backend_tag)?;
        let auth = build_openraft_execution_auth(group_id, intent, reservation, spec)?;
        let auth_digest = auth.canonical_digest();
        let backend_impl = execution.get(backend).ok_or_else(|| {
            anyhow!(
                "Execution backend {:?} is not mounted on host '{}'",
                backend,
                self.node_id
            )
        })?;

        let res_lock = self.resource_lock(&intent.resource_key);
        let _res_guard = res_lock.lock().await;

        let term_dedup_key = format!("term-attest:{}:e{}", intent.workload_id, intent.fencing_epoch);
        let own_key = format!("{}:{}", spec.cell_id, spec.replica_id);

        // 1. Check durable termination idempotency cache + persisted ownership record in `state.db`.
        let db_read = self.db.clone();
        let dedup_k = term_dedup_key.clone();
        let own_k = own_key.clone();
        let (cached_term, persisted_own): (
            Option<CachedTerminationOutcome>,
            Option<HostOwnershipRecord>,
        ) = tokio::task::spawn_blocking(move || -> Result<_> {
            let rt = db_read.begin_read()?;
            let dedup_tbl = rt.open_table(SYS_HOST_OP_DEDUP)?;
            let cached = dedup_tbl
                .get(dedup_k.as_str())?
                .map(|v| serde_json::from_slice::<CachedTerminationOutcome>(v.value()))
                .transpose()?;
            let own_tbl = rt.open_table(SYS_HOST_OWNERSHIP)?;
            let own = own_tbl
                .get(own_k.as_str())?
                .map(|v| serde_json::from_slice::<HostOwnershipRecord>(v.value()))
                .transpose()?;
            Ok((cached, own))
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))??;

        // Idempotent replay for concurrent/retried termination of the EXACT same epoch!
        if let (Some(cached), Some(own)) = (&cached_term, &persisted_own) {
            if own.confirmed_terminated
                && own.workload_id == intent.workload_id
                && own.resource_key == intent.resource_key
                && own.fencing_epoch == intent.fencing_epoch
                && own.lease_id == auth.authorization_id
                && own.backend == backend
            {
                return Ok((cached.report.clone(), cached.attestation.clone()));
            }
        }

        // 2. Inspect live runtime instance on this host.
        let inspected = backend_impl.inspect(&spec.cell_id, &spec.replica_id).await?;
        let report = if inspected.is_some() {
            let r = backend_impl
                .terminate(
                    &spec.cell_id,
                    &spec.replica_id,
                    &auth.authorization_id,
                    &auth_digest,
                    intent.fencing_epoch,
                )
                .await?;
            backend_impl.confirm_stopped(
                &intent.resource_key,
                &intent.workload_id,
                &auth.authorization_id,
                &auth_digest,
                intent.fencing_epoch,
            )?;
            r
        } else if backend == BackendKind::Wasm {
            // P1 #2: NEVER sign a post-restart Wasm stop attestation merely because inspect() == None!
            // MUST prove via persisted `sys_host_ownership` (written ONLY after a concrete launch
            // succeeded!) that THIS host previously launched this exact workload/cell/replica/
            // resource_key/fencing_epoch/authorization!
            let Some(own) = persisted_own else {
                anyhow::bail!(
                    "Refusing to sign post-restart Wasm stop attestation: no persisted launch ownership record exists for ({}, {}, workload='{}', epoch={})",
                    spec.cell_id,
                    spec.replica_id,
                    intent.workload_id,
                    intent.fencing_epoch
                );
            };
            let ownership_matches = own.workload_id == intent.workload_id
                && own.cell_id == spec.cell_id
                && own.replica_id == spec.replica_id
                && own.resource_key == intent.resource_key
                && own.fencing_epoch == intent.fencing_epoch
                && own.lease_id == auth.authorization_id
                && own.backend == BackendKind::Wasm;
            if !ownership_matches {
                anyhow::bail!(
                    "Refusing to sign post-restart Wasm stop attestation: persisted ownership ({}, {}, wl='{}', res='{}', epoch={}, auth='{}', backend={:?}) does not match termination target ({}, {}, wl='{}', res='{}', epoch={}, auth='{}')",
                    own.cell_id,
                    own.replica_id,
                    own.workload_id,
                    own.resource_key,
                    own.fencing_epoch,
                    own.lease_id,
                    own.backend,
                    spec.cell_id,
                    spec.replica_id,
                    intent.workload_id,
                    intent.resource_key,
                    intent.fencing_epoch,
                    auth.authorization_id
                );
            }
            ExecutionInstanceReport {
                cell_id: spec.cell_id.clone(),
                replica_id: spec.replica_id.clone(),
                instance_id: format!(
                    "inst-{}-{}-e{}",
                    spec.cell_id, spec.replica_id, intent.fencing_epoch
                ),
                workload_id: intent.workload_id.clone(),
                resource_key: intent.resource_key.clone(),
                backend,
                status: ExecutionStatus::Stopped,
                lease_id: auth.authorization_id.clone(),
                lease_digest: auth_digest.clone(),
                fencing_epoch: intent.fencing_epoch,
                started_at_ms: own.updated_at_ms,
                stopped_at_ms: Some(now_ms()),
                exit_code: None,
                memory_used_bytes: 0,
                message: Some(
                    "Verified persisted launch ownership and absence of in-process Wasmtime instance after host restart".into(),
                ),
            }
        } else {
            // For out-of-process backends (Container / VM), ALWAYS require live backend confirmation!
            let r = backend_impl
                .terminate(
                    &spec.cell_id,
                    &spec.replica_id,
                    &auth.authorization_id,
                    &auth_digest,
                    intent.fencing_epoch,
                )
                .await?;
            backend_impl.confirm_stopped(
                &intent.resource_key,
                &intent.workload_id,
                &auth.authorization_id,
                &auth_digest,
                intent.fencing_epoch,
            )?;
            r
        };

        let stopped_at = now_ms();
        let attestation = OpenRaftHostStopAttestation::sign(
            group_id,
            &self.node_id,
            node_key_id,
            &intent.workload_id,
            &spec.cell_id,
            &spec.replica_id,
            &intent.resource_key,
            intent.fencing_epoch,
            &auth.authorization_id,
            stopped_at,
            node_sk_b64,
        )?;
        let stop_digest = attestation.digest();

        // Atomically reclaim local hold, persist confirmed_terminated in `sys_host_ownership`,
        // AND cache the signed stop attestation in `sys_host_op_dedup`!
        let db = self.db.clone();
        let wl_id = intent.workload_id.clone();
        let ownership = HostOwnershipRecord {
            cell_id: spec.cell_id.clone(),
            replica_id: spec.replica_id.clone(),
            workload_id: intent.workload_id.clone(),
            backend,
            resource_key: intent.resource_key.clone(),
            fencing_epoch: intent.fencing_epoch,
            lease_id: auth.authorization_id.clone(),
            artifact_cid: spec.artifact_cid.clone(),
            confirmed_terminated: true,
            stop_attestation_digest: Some(stop_digest),
            updated_at_ms: stopped_at,
        };
        let cached_outcome = CachedTerminationOutcome {
            report: report.clone(),
            attestation: attestation.clone(),
        };
        tokio::task::spawn_blocking(move || -> Result<()> {
            let wt = db.begin_write()?;
            {
                let mut holds = wt.open_table(SYS_HOST_HOLDS)?;
                let _ = holds.remove(wl_id.as_str())?;
                let mut own_tbl = wt.open_table(SYS_HOST_OWNERSHIP)?;
                let ob = serde_json::to_vec(&ownership)?;
                own_tbl.insert(own_key.as_str(), ob.as_slice())?;
                let mut dedup_tbl = wt.open_table(SYS_HOST_OP_DEDUP)?;
                let cb = serde_json::to_vec(&cached_outcome)?;
                dedup_tbl.insert(term_dedup_key.as_str(), cb.as_slice())?;
            }
            wt.commit()?;
            Ok(())
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))??;

        Ok((report, attestation))
    }

    pub async fn read_all_holds(&self) -> Result<Vec<OpenRaftHostHold>> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> Result<Vec<OpenRaftHostHold>> {
            let rt = db.begin_read()?;
            let tbl = rt.open_table(SYS_HOST_HOLDS)?;
            let mut out = Vec::new();
            for item in tbl.iter()? {
                let (_k, v) = item?;
                out.push(serde_json::from_slice(v.value())?);
            }
            Ok(out)
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }
}

/// Durable lease guard for transient compute workloads bound to `OpenRaftHostGuard`.
///
/// Combines THREE layers of release reliability:
/// 1. Explicit `lease.release().await` on normal completion or error.
/// 2. `Drop` fallback (spawns durable `redb` release if the async request future is cancelled).
/// 3. Startup `boot_id` reconciliation inside `OpenRaftHostGuard::new()` for hard OS crashes.
pub struct ComputeCapacityLease {
    guard: Arc<OpenRaftHostGuard>,
    workload_id: String,
    resource_key: String,
    coordinator_id: String,
    fencing_epoch: u64,
    released: AtomicBool,
}

impl ComputeCapacityLease {
    /// Two-phase reserve (`Pending`) without binding yet.
    pub async fn acquire_pending(
        guard: Arc<OpenRaftHostGuard>,
        req: ComputeCapacityRequest,
    ) -> std::result::Result<Self, HostCapacityError> {
        let hold = guard.reserve_compute_capacity(req).await?;
        Ok(Self {
            guard,
            workload_id: hold.workload_id,
            resource_key: hold.resource_key,
            coordinator_id: hold.coordinator_id,
            fencing_epoch: hold.fencing_epoch,
            released: AtomicBool::new(false),
        })
    }

    /// Promote a `Pending` lease to `Bound` once execution begins.
    pub async fn bind(&self) -> std::result::Result<OpenRaftHostHold, HostCapacityError> {
        self.guard
            .bind_compute_capacity(
                &self.workload_id,
                &self.resource_key,
                &self.coordinator_id,
                self.fencing_epoch,
            )
            .await
    }

    /// Convenience helper: atomically reserve `Pending` and immediately promote to `Bound`
    /// right before starting local compute execution.
    pub async fn acquire_and_bind(
        guard: Arc<OpenRaftHostGuard>,
        req: ComputeCapacityRequest,
    ) -> std::result::Result<Self, HostCapacityError> {
        let lease = Self::acquire_pending(guard, req).await?;
        if let Err(e) = lease.bind().await {
            let _ = lease.release().await;
            return Err(e);
        }
        Ok(lease)
    }

    pub fn workload_id(&self) -> &str {
        &self.workload_id
    }

    /// Explicitly and durably release this hold from `sys_host_holds`.
    pub async fn release(self) -> std::result::Result<bool, HostCapacityError> {
        if self.released.swap(true, Ordering::AcqRel) {
            return Ok(false);
        }
        self.guard
            .release_compute_capacity(&self.workload_id, &self.coordinator_id, self.fencing_epoch)
            .await
    }
}

impl Drop for ComputeCapacityLease {
    fn drop(&mut self) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        let guard = self.guard.clone();
        let wl = self.workload_id.clone();
        let coord = self.coordinator_id.clone();
        let epoch = self.fencing_epoch;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = guard.release_compute_capacity(&wl, &coord, epoch).await;
            });
        } else {
            let _ = OpenRaftHostGuard::release_compute_capacity_sync(
                &guard.db, &wl, &coord, epoch,
            );
        }
    }
}

/// Serve bounded framed TCP RPCs on `mesh_addr` with ZERO `VoterNode` dependency!
/// Enforces:
/// 1. Real OpenRaft authorization freshness FIRST (partitioned/stale hosts reject `CapacityRpc`
///    and `WorkloadRpc` fail-closed before reading `SYS_KEY_REGISTRY`!).
/// 2. Committed `SYS_KEY_REGISTRY` Ed25519 signature verification (revoked nodes rejected!).
/// 3. Legacy `VoterNode` consensus/bootstrap/execution RPCs explicitly disabled.
pub async fn serve_framed_openraft_host_listener(
    listener: TcpListener,
    host_guard: Arc<OpenRaftHostGuard>,
    execution: Option<Arc<ExecutionManager>>,
    security: Arc<DurableSecurityStore>,
    freshness: FreshnessCheckFn,
    limits: ServerTransportLimits,
) {
    let conn_sem = Arc::new(Semaphore::new(limits.max_concurrent_connections.max(1)));
    let max_frame_bytes = limits.max_frame_bytes.min(MAX_RPC_FRAME_BYTES);
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            break;
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let hg = host_guard.clone();
        let exec = execution.clone();
        let sec = security.clone();
        let fresh = freshness.clone();
        let read_timeout = limits.read_timeout;
        let write_timeout = limits.write_timeout;
        tokio::spawn(async move {
            let _permit = permit;
            let read_res = tokio::time::timeout(
                read_timeout,
                read_bounded_frame::<_, WireRequest>(&mut stream, max_frame_bytes),
            )
            .await;
            let reply = match read_res {
                Ok(Ok(env)) => {
                    let body = dispatch_openraft_framed_request(
                        &hg,
                        exec.as_deref(),
                        &sec,
                        &fresh,
                        env.body,
                    )
                    .await;
                    WireEnvelope {
                        version: WIRE_PROTOCOL_VERSION,
                        request_id: env.request_id,
                        body,
                    }
                }
                Ok(Err(e)) => WireEnvelope {
                    version: WIRE_PROTOCOL_VERSION,
                    request_id: 0,
                    body: WireResponse::Err {
                        message: e.to_string(),
                    },
                },
                Err(_) => return,
            };
            let _ = tokio::time::timeout(
                write_timeout,
                write_bounded_frame(&mut stream, &reply, max_frame_bytes),
            )
            .await;
        });
    }
}

async fn dispatch_openraft_framed_request(
    host_guard: &OpenRaftHostGuard,
    execution: Option<&ExecutionManager>,
    security: &DurableSecurityStore,
    freshness: &FreshnessCheckFn,
    req: WireRequest,
) -> WireResponse {
    match req {
        WireRequest::Bootstrap(_) | WireRequest::Consensus(_) | WireRequest::Execution(_) => {
            WireResponse::Err {
                message: "Legacy VoterNode consensus RPCs are disabled on OpenRaft-authoritative daemons".into(),
            }
        }
        WireRequest::Capacity(signed_req) => {
            if let Err(reason) = (freshness)().await {
                return WireResponse::Err {
                    message: format!(
                        "Host authorization state stale (partitioned) — rejecting framed CapacityRpc fail-closed: {}",
                        reason
                    ),
                };
            }
            let payload = match SignedCapacityRequest::canonical_payload(
                &signed_req.group_id,
                signed_req.membership_epoch,
                &signed_req.coordinator_node_id,
                &signed_req.operation_id,
                &signed_req.rpc,
            ) {
                Ok(p) => p,
                Err(e) => {
                    return WireResponse::Err {
                        message: e.to_string(),
                    };
                }
            };
            if let Err(err) = security
                .verify_committed_node_rpc_signer(
                    &signed_req.coordinator_node_id,
                    &payload,
                    &signed_req.signature_b64,
                )
                .await
            {
                return WireResponse::Err {
                    message: format!(
                        "Capacity RPC rejected by committed security registry: {}",
                        err
                    ),
                };
            }
            match signed_req.rpc {
                CapacityRpc::ReservedCapacity => match host_guard.reserved_capacity_now().await {
                    Ok(reserved) => WireResponse::CapacityOk { reserved },
                    Err(e) => WireResponse::Err {
                        message: e.to_string(),
                    },
                },
                _ => WireResponse::Err {
                    message: "Legacy VoterNode capacity mutation RPCs are superseded by OpenRaft-authoritative /mesh/v1/workloads/*".into(),
                },
            }
        }
        WireRequest::Workload(signed_req) => {
            if let Err(reason) = (freshness)().await {
                return WireResponse::Err {
                    message: format!(
                        "Host authorization state stale (partitioned) — rejecting framed WorkloadRpc fail-closed: {}",
                        reason
                    ),
                };
            }
            let payload = match SignedWorkloadRequest::canonical_payload(
                &signed_req.group_id,
                signed_req.membership_epoch,
                &signed_req.coordinator_node_id,
                &signed_req.operation_id,
                &signed_req.rpc,
            ) {
                Ok(p) => p,
                Err(e) => {
                    return WireResponse::Err {
                        message: e.to_string(),
                    };
                }
            };
            if let Err(err) = security
                .verify_committed_node_rpc_signer(
                    &signed_req.coordinator_node_id,
                    &payload,
                    &signed_req.signature_b64,
                )
                .await
            {
                return WireResponse::Err {
                    message: format!(
                        "Workload RPC rejected by committed security registry: {}",
                        err
                    ),
                };
            }
            match signed_req.rpc {
                WorkloadRpc::Inspect {
                    backend,
                    cell_id,
                    replica_id,
                } => {
                    let Some(exec_mgr) = execution else {
                        return WireResponse::Err {
                            message: "ExecutionManager is not mounted on this fabric node".into(),
                        };
                    };
                    match exec_mgr.inspect(backend, &cell_id, &replica_id).await {
                        Ok(report) => WireResponse::WorkloadInspectOk { report },
                        Err(e) => WireResponse::Err {
                            message: e.to_string(),
                        },
                    }
                }
                _ => WireResponse::Err {
                    message: "Legacy VoterNode workload mutation RPCs are superseded by OpenRaft-authoritative /mesh/v1/workloads/*".into(),
                },
            }
        }
    }
}
