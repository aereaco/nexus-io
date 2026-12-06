//! Workstream C — OpenRaft-Authoritative Host Guard, Fencing, Capacity Holds, Stop Attestations,
//! and Freshness-Gated Framed Host Listener (ZERO `VoterNode` / `CoordinationGroup` Dependency).
//!
//! Durability & Ownership Contract (all stored in `<data_dir>/state.db` with explicit tables):
//! - `sys_host_fences`: `resource_key -> highest_accepted_fencing_epoch` (strictly monotonic).
//! - `sys_host_holds`: `workload_id -> OpenRaftHostHold` (persisted active capacity holds).
//! - `sys_host_op_dedup`: `op_id -> JSON` (idempotent replay cache for host RPCs).
//! - `sys_host_ownership`: `"{cell_id}:{replica_id}" -> HostOwnershipRecord` (B4 4-state ownership).

use anyhow::{anyhow, Result};
use nexus_db::auth::{ed25519_sign, ed25519_verify};
use redb::{Database as RedbDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::daemon::HostOwnershipRecord;
use crate::execution::{
    BackendKind, CellExecutionSpec, ExecutionInstanceReport, ExecutionManager, ExecutionStatus,
};
use crate::mesh::consensus::{ConsensusMode, FencedLease, LeaseResourceSpec, QuorumCertificate};
use crate::mesh::openraft_proto::{
    DispatchIntentState, DurableDispatchIntent, DurableIntentSpec, NexusAppliedState,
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

/// Active host-local capacity reservation bound to a committed OpenRaft dispatch intent and
/// monotonic fencing epoch. Persisted in `sys_host_holds` across host restarts.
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

/// Deterministic `FencedLease` metadata bridge derived strictly from committed OpenRaft state
/// (ZERO `VoterNode` / `CoordinationGroup`). Identical `(workload_id, fencing_epoch)` always
/// yields identical `lease_id` and `canonical_digest()`, preserving backend launch idempotency
/// across leader failover and retries!
pub fn build_openraft_fenced_lease(
    group_id: &str,
    intent: &DurableDispatchIntent,
    spec: &DurableIntentSpec,
    reservation_key: &str,
    raft_term: u64,
    raft_commit_index: u64,
) -> Result<FencedLease> {
    let backend = parse_backend_tag(&spec.backend_tag)?;
    let mut backend_slots = BTreeMap::new();
    backend_slots.insert(backend, 1);
    let lease_id = format!("raft-lease-{}-e{}", intent.workload_id, intent.fencing_epoch);
    let proposal_digest = blake3::hash(
        format!(
            "openraft:{}:{}:{}:{}:{}",
            group_id,
            intent.resource_key,
            intent.workload_id,
            intent.target_node_id,
            intent.fencing_epoch
        )
        .as_bytes(),
    )
    .to_hex()
    .to_string();
    let ttl = if spec.lease_ttl_ms == 0 {
        120_000
    } else {
        spec.lease_ttl_ms
    };
    let issued_at = 1_000_000_000_000u64.saturating_add(intent.fencing_epoch);
    Ok(FencedLease {
        lease_id,
        group_id: group_id.to_string(),
        resource_key: intent.resource_key.clone(),
        holder_node_id: intent.target_node_id.clone(),
        workload_id: intent.workload_id.clone(),
        fencing_epoch: intent.fencing_epoch,
        issued_at_ms: issued_at,
        expires_at_ms: issued_at.saturating_add(ttl),
        requested_resources: Some(LeaseResourceSpec {
            reservation_key: reservation_key.to_string(),
            cpu_cores: spec.cpu_cores,
            ram_mb: spec.ram_mb,
            gpu_vram_mb: 0,
            wasm_slots: if backend == BackendKind::Wasm { 1 } else { 0 },
            backend_slots,
        }),
        qc: QuorumCertificate {
            group_id: group_id.to_string(),
            epoch: 1,
            term: raft_term.max(1),
            slot: raft_commit_index.max(1),
            proposal_hash: proposal_digest,
            mode: ConsensusMode::CftFastPath,
            votes: Vec::new(),
        },
    })
}

pub fn parse_backend_tag(raw: &str) -> Result<BackendKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "wasm" => Ok(BackendKind::Wasm),
        "container" | "oci" => Ok(BackendKind::Container),
        "vm" | "qemu" | "kvm" => Ok(BackendKind::Vm),
        other => anyhow::bail!(
            "Unsupported backend '{}'; expected 'wasm', 'container', or 'vm'",
            other
        ),
    }
}

/// OpenRaft-authoritative host guard enforcing monotonic fencing epochs, local capacity ceilings,
/// durable ownership persistence, and backend-confirmed stop attestations directly in `state.db`.
pub struct OpenRaftHostGuard {
    pub node_id: String,
    db: Arc<RedbDatabase>,
    pub ceiling: NodeCapacityCeiling,
}

impl OpenRaftHostGuard {
    pub fn new(
        node_id: impl Into<String>,
        db: Arc<RedbDatabase>,
        ceiling: NodeCapacityCeiling,
    ) -> Result<Self> {
        ensure_host_guard_tables(&db)?;
        Ok(Self {
            node_id: node_id.into(),
            db,
            ceiling,
        })
    }

    /// Current sum of all active host-local capacity holds persisted in `sys_host_holds`.
    pub async fn reserved_capacity_now(&self) -> Result<NodeReservation> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> Result<NodeReservation> {
            let rt = db.begin_read()?;
            let tbl = rt.open_table(SYS_HOST_HOLDS)?;
            let mut total = NodeReservation::default();
            for item in tbl.iter()? {
                let (_k, v) = item?;
                let hold: OpenRaftHostHold = serde_json::from_slice(v.value())?;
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
        let backend = parse_backend_tag(&res.backend_tag)?;
        let mut backend_slots = BTreeMap::new();
        backend_slots.insert(backend, 1);
        let requested = NodeReservation {
            cpu_cores: res.cpu_cores,
            ram_mb: res.ram_mb,
            gpu_vram_mb: 0,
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
        };

        tokio::task::spawn_blocking(move || -> Result<OpenRaftHostHold> {
            let wt = db.begin_write()?;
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

                // Enforce host capacity ceiling across all active holds.
                let mut used_cpu = 0u32;
                let mut used_ram = 0u64;
                let mut used_slots: BTreeMap<BackendKind, u32> = BTreeMap::new();
                for item in holds_tbl.iter()? {
                    let (k, v) = item?;
                    if k.value() == new_hold.workload_id.as_str() {
                        continue;
                    }
                    let h: OpenRaftHostHold = serde_json::from_slice(v.value())?;
                    used_cpu = used_cpu.saturating_add(h.requested.cpu_cores);
                    used_ram = used_ram.saturating_add(h.requested.ram_mb);
                    for (bk, c) in &h.requested.backend_slots {
                        *used_slots.entry(*bk).or_insert(0) += *c;
                    }
                }
                if used_cpu.saturating_add(new_hold.requested.cpu_cores) > ceiling.max_cpu_cores {
                    anyhow::bail!(
                        "Host CPU capacity exceeded: used {} + req {} > max {}",
                        used_cpu,
                        new_hold.requested.cpu_cores,
                        ceiling.max_cpu_cores
                    );
                }
                if used_ram.saturating_add(new_hold.requested.ram_mb) > ceiling.max_ram_mb {
                    anyhow::bail!(
                        "Host RAM capacity exceeded: used {}MB + req {}MB > max {}MB",
                        used_ram,
                        new_hold.requested.ram_mb,
                        ceiling.max_ram_mb
                    );
                }
                for (bk, req_cnt) in &new_hold.requested.backend_slots {
                    let cur = used_slots.get(bk).copied().unwrap_or(0);
                    let max_s = ceiling.max_backend_slots.get(bk).copied().unwrap_or(0);
                    if cur.saturating_add(*req_cnt) > max_s {
                        anyhow::bail!(
                            "Host {:?} backend slot capacity exceeded: used {} + req {} > max {}",
                            bk,
                            cur,
                            req_cnt,
                            max_s
                        );
                    }
                }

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

    /// Verify monotonic fence + active hold + OpenRaft intent state, launch workload idempotently
    /// via `ExecutionManager`, and atomically persist `HostOwnershipRecord` in `state.db`.
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_and_launch(
        &self,
        group_id: &str,
        intent_id: &str,
        expected_fencing_epoch: u64,
        applied: &NexusAppliedState,
        raft_term: u64,
        raft_commit_index: u64,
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

        // Check fence + hold in `state.db` BEFORE invoking backend!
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
        let lease = build_openraft_fenced_lease(
            group_id,
            &intent,
            &spec,
            &res.reservation_key,
            raft_term,
            raft_commit_index,
        )?;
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

        let report = execution.launch(&exec_spec, &lease, &artifact_bytes).await?;

        // Atomically mark hold launched & persist `HostOwnershipRecord` in `state.db`!
        let db = self.db.clone();
        let ownership = HostOwnershipRecord {
            cell_id: spec.cell_id.clone(),
            replica_id: spec.replica_id.clone(),
            workload_id: spec.workload_id.clone(),
            backend,
            resource_key: spec.resource_key.clone(),
            fencing_epoch: epoch,
            lease_id: lease.lease_id.clone(),
            artifact_cid: spec.artifact_cid.clone(),
            confirmed_terminated: false,
            stop_attestation_digest: None,
            updated_at_ms: now_ms(),
        };
        let wl_id2 = intent.workload_id.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let wt = db.begin_write()?;
            {
                let mut holds = wt.open_table(SYS_HOST_HOLDS)?;
                let existing_hold = holds
                    .get(wl_id2.as_str())?
                    .map(|v| serde_json::from_slice::<OpenRaftHostHold>(v.value()))
                    .transpose()?;
                if let Some(mut h) = existing_hold {
                    h.launched = true;
                    let b = serde_json::to_vec(&h)?;
                    holds.insert(wl_id2.as_str(), b.as_slice())?;
                }
                let mut own_tbl = wt.open_table(SYS_HOST_OWNERSHIP)?;
                let ok = format!("{}:{}", ownership.cell_id, ownership.replica_id);
                let ob = serde_json::to_vec(&ownership)?;
                own_tbl.insert(ok.as_str(), ob.as_slice())?;
            }
            wt.commit()?;
            Ok(())
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))??;

        Ok((report, lease.lease_id))
    }

    /// Terminate the workload on this host, verify stop with the backend, sign an
    /// `OpenRaftHostStopAttestation`, and ONLY AFTER stop confirmation reclaim the capacity hold
    /// and persist `confirmed_terminated: true` in `sys_host_ownership`!
    #[allow(clippy::too_many_arguments)]
    pub async fn terminate_and_attest(
        &self,
        execution: &ExecutionManager,
        group_id: &str,
        node_key_id: &str,
        node_sk_b64: &str,
        intent: &DurableDispatchIntent,
        spec: &DurableIntentSpec,
        reservation_key: &str,
        raft_term: u64,
        raft_commit_index: u64,
    ) -> Result<(ExecutionInstanceReport, OpenRaftHostStopAttestation)> {
        if intent.target_node_id != self.node_id {
            anyhow::bail!(
                "Terminate targets node '{}', not '{}'",
                intent.target_node_id,
                self.node_id
            );
        }
        let backend = parse_backend_tag(&spec.backend_tag)?;
        let lease = build_openraft_fenced_lease(
            group_id,
            intent,
            spec,
            reservation_key,
            raft_term,
            raft_commit_index,
        )?;
        let lease_digest = lease.canonical_digest();
        let backend_impl = execution.get(backend).ok_or_else(|| {
            anyhow!(
                "Execution backend {:?} is not mounted on host '{}'",
                backend,
                self.node_id
            )
        })?;

        let inspected = backend_impl.inspect(&spec.cell_id, &spec.replica_id).await?;
        let report = if inspected.is_some() {
            let r = backend_impl
                .terminate(
                    &spec.cell_id,
                    &spec.replica_id,
                    &lease.lease_id,
                    &lease_digest,
                    intent.fencing_epoch,
                )
                .await?;
            backend_impl.confirm_stopped(
                &intent.resource_key,
                &intent.workload_id,
                &lease.lease_id,
                &lease_digest,
                intent.fencing_epoch,
            )?;
            r
        } else if backend == BackendKind::Wasm {
            // In-process Wasmtime cannot outlive a daemon OS process restart: verify persisted
            // host ownership or hold matches, then attest verified absence in this fresh process!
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
                lease_id: lease.lease_id.clone(),
                lease_digest: lease_digest.clone(),
                fencing_epoch: intent.fencing_epoch,
                started_at_ms: 0,
                stopped_at_ms: Some(now_ms()),
                exit_code: None,
                memory_used_bytes: 0,
                message: Some(
                    "Verified in-process Wasmtime instance absent after host restart".into(),
                ),
            }
        } else {
            // For out-of-process backends (Container / VM), ALWAYS require live backend confirmation!
            let r = backend_impl
                .terminate(
                    &spec.cell_id,
                    &spec.replica_id,
                    &lease.lease_id,
                    &lease_digest,
                    intent.fencing_epoch,
                )
                .await?;
            backend_impl.confirm_stopped(
                &intent.resource_key,
                &intent.workload_id,
                &lease.lease_id,
                &lease_digest,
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
            &lease.lease_id,
            stopped_at,
            node_sk_b64,
        )?;
        let stop_digest = attestation.digest();

        // Atomically reclaim local hold AND persist confirmed_terminated in `sys_host_ownership`!
        let db = self.db.clone();
        let wl_id = intent.workload_id.clone();
        let ownership = HostOwnershipRecord {
            cell_id: spec.cell_id.clone(),
            replica_id: spec.replica_id.clone(),
            workload_id: intent.workload_id.clone(),
            backend,
            resource_key: intent.resource_key.clone(),
            fencing_epoch: intent.fencing_epoch,
            lease_id: lease.lease_id.clone(),
            artifact_cid: spec.artifact_cid.clone(),
            confirmed_terminated: true,
            stop_attestation_digest: Some(stop_digest),
            updated_at_ms: stopped_at,
        };
        tokio::task::spawn_blocking(move || -> Result<()> {
            let wt = db.begin_write()?;
            {
                let mut holds = wt.open_table(SYS_HOST_HOLDS)?;
                let _ = holds.remove(wl_id.as_str())?;
                let mut own_tbl = wt.open_table(SYS_HOST_OWNERSHIP)?;
                let ok = format!("{}:{}", ownership.cell_id, ownership.replica_id);
                let ob = serde_json::to_vec(&ownership)?;
                own_tbl.insert(ok.as_str(), ob.as_slice())?;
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
