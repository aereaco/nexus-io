//! Nexus Soft-State Resource Fabric (Canonical Signed CRDT Gossip, Atomic Reservations & CAS Locality)
//!
//! Hardening Invariants (P0.1):
//! 1. **Single Canonical Length-Prefixed Signing Format:** Every security- and scheduling-relevant
//!    field (`node_id`, `identity_id`, `org_id`, `group_id`, `region`, `ed25519_pubkey`, `cpu_arch`,
//!    `cpu_cores`, `available_cpu_cores`, `ram_mb`, `available_ram_mb`, `shared_arena_mb`,
//!    `cas_storage_gb`, `verified_local_cas_cids`, `advertised_cas_cids`, all `GpuCapability` fields
//!    including sorted `apis`, `wasm_slots`, `healthy`, `tombstone`, `expires_at_ms`, `lamport_ts`)
//!    is covered by one canonical encoder (`canonical_bytes()`).
//! 2. **Authorized Mesh Membership Binding:** `merge_advertisement` validates `(node_id, identity_id,
//!    org_id, ed25519_pubkey)` against an authoritative `CoordinationGroup` — untrusted nodes cannot
//!    self-assert organization membership.
//! 3. **Deterministic CRDT Convergence:** Equal `lamport_ts` breaks ties deterministically using
//!    `blake3(canonical_bytes)` (commutative, associative, idempotent), with explicit tombstones
//!    and TTL expiration.
//! 4. **Atomic Capacity Reservations & Verified CAS Locality:** `ReservationLedger` accounts for
//!    active CPU/RAM/GPU/Wasm reservations separately from advertisements, and scheduling
//!    distinguishes verified local CAS availability from merely advertised CIDs.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use crate::db::Database;
use crate::mesh::consensus::{
    ClockSkewPolicy, CoordinationGroup, FencedLease, LeaseProposal, SignedVote, VoteRequest,
    VoterNode,
};
use crate::mesh::transport::{ConsensusPeerChannel, MeshConsensusClient};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuCapability {
    pub vendor: String,
    pub model: String,
    pub vram_mb: u64,
    pub free_vram_mb: u64,
    pub apis: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeAdvertisement {
    pub node_id: String,
    pub identity_id: String,
    pub org_id: String,
    pub group_id: String,
    pub region: String,
    pub ed25519_pubkey: String,
    pub cpu_arch: String,
    pub cpu_cores: u32,
    pub available_cpu_cores: u32,
    pub ram_mb: u64,
    pub available_ram_mb: u64,
    pub shared_arena_mb: u64,
    pub cas_storage_gb: u64,
    /// CAS CIDs whose local presence/integrity has been verified on this node.
    #[serde(default)]
    pub verified_local_cas_cids: Vec<String>,
    /// CAS CIDs merely advertised as reachable/cached.
    #[serde(default)]
    pub advertised_cas_cids: Vec<String>,
    pub gpus: Vec<GpuCapability>,
    pub wasm_slots: u32,
    pub healthy: bool,
    #[serde(default)]
    pub tombstone: bool,
    pub expires_at_ms: u64,
    pub lamport_ts: u64,
    pub signature: String,
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

impl NodeAdvertisement {
    /// Single canonical length-prefixed encoding covering ALL security- and scheduling-relevant fields.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"NEXUS-NODE-ADV-v2");
        for s in [
            self.node_id.as_str(),
            self.identity_id.as_str(),
            self.org_id.as_str(),
            self.group_id.as_str(),
            self.region.as_str(),
            self.ed25519_pubkey.as_str(),
            self.cpu_arch.as_str(),
        ] {
            push_len_prefixed(&mut out, s.as_bytes());
        }
        out.extend_from_slice(&self.cpu_cores.to_be_bytes());
        out.extend_from_slice(&self.available_cpu_cores.to_be_bytes());
        out.extend_from_slice(&self.ram_mb.to_be_bytes());
        out.extend_from_slice(&self.available_ram_mb.to_be_bytes());
        out.extend_from_slice(&self.shared_arena_mb.to_be_bytes());
        out.extend_from_slice(&self.cas_storage_gb.to_be_bytes());
        out.extend_from_slice(&self.wasm_slots.to_be_bytes());
        out.push(u8::from(self.healthy));
        out.push(u8::from(self.tombstone));
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        out.extend_from_slice(&self.lamport_ts.to_be_bytes());

        let mut verified_cids = self.verified_local_cas_cids.clone();
        verified_cids.sort();
        out.extend_from_slice(&(verified_cids.len() as u32).to_be_bytes());
        for c in &verified_cids {
            push_len_prefixed(&mut out, c.as_bytes());
        }

        let mut adv_cids = self.advertised_cas_cids.clone();
        adv_cids.sort();
        out.extend_from_slice(&(adv_cids.len() as u32).to_be_bytes());
        for c in &adv_cids {
            push_len_prefixed(&mut out, c.as_bytes());
        }

        out.extend_from_slice(&(self.gpus.len() as u32).to_be_bytes());
        for g in &self.gpus {
            push_len_prefixed(&mut out, g.vendor.as_bytes());
            push_len_prefixed(&mut out, g.model.as_bytes());
            out.extend_from_slice(&g.vram_mb.to_be_bytes());
            out.extend_from_slice(&g.free_vram_mb.to_be_bytes());
            let mut apis = g.apis.clone();
            apis.sort();
            out.extend_from_slice(&(apis.len() as u32).to_be_bytes());
            for api in &apis {
                push_len_prefixed(&mut out, api.as_bytes());
            }
        }
        out
    }

    pub fn canonical_digest(&self) -> [u8; 32] {
        *blake3::hash(&self.canonical_bytes()).as_bytes()
    }

    pub fn sign(&mut self, sk_b64: &str) -> Result<()> {
        let bytes = self.canonical_bytes();
        self.signature = nexus_db::auth::ed25519_sign(sk_b64, &bytes)?;
        Ok(())
    }

    pub fn verify_signature_with_pubkey(&self, authorized_pubkey: &str) -> bool {
        let bytes = self.canonical_bytes();
        nexus_db::auth::ed25519_verify(authorized_pubkey, &bytes, &self.signature)
    }
}

/// Deterministic, membership-authenticated LWW-Element-Set CRDT for mesh resource discovery.
#[derive(Debug, Clone, Default)]
pub struct ResourceMeshCrdt {
    pub nodes: HashMap<String, NodeAdvertisement>,
}

impl ResourceMeshCrdt {
    pub fn new() -> Self {
        Self::default()
    }

    /// Authenticate `adv` against `group` membership (`node_id`, `identity_id`, `org_id`,
    /// `ed25519_pubkey`, `group_id`), reject expired non-tombstone records at ingestion, and merge
    /// deterministically using `(lamport_ts, tombstone, canonical_digest)`.
    pub fn merge_advertisement(
        &mut self,
        adv: NodeAdvertisement,
        group: &CoordinationGroup,
        now_ms: u64,
    ) -> Result<bool> {
        if !adv.tombstone && now_ms >= adv.expires_at_ms {
            anyhow::bail!(
                "Rejected expired NodeAdvertisement from '{}' (expires_at_ms={} <= now={})",
                adv.node_id,
                adv.expires_at_ms,
                now_ms
            );
        }
        if adv.group_id != group.group_id {
            anyhow::bail!(
                "Advertisement group_id '{}' does not match authorized group '{}'",
                adv.group_id,
                group.group_id
            );
        }
        let member = group.members.get(&adv.node_id).ok_or_else(|| {
            anyhow!(
                "Node '{}' is not an authorized member of coordination group '{}'",
                adv.node_id,
                group.group_id
            )
        })?;
        if member.identity_id != adv.identity_id
            || member.org_id != adv.org_id
            || member.ed25519_pubkey != adv.ed25519_pubkey
        {
            anyhow::bail!(
                "Advertisement identity/org/pubkey mismatch for node '{}' against authorized membership",
                adv.node_id
            );
        }
        if !adv.verify_signature_with_pubkey(&member.ed25519_pubkey) {
            anyhow::bail!(
                "Rejected NodeAdvertisement with invalid Ed25519 signature from '{}'",
                adv.node_id
            );
        }

        if let Some(existing) = self.nodes.get(&adv.node_id) {
            let new_key = (adv.lamport_ts, adv.tombstone, adv.canonical_digest());
            let old_key = (existing.lamport_ts, existing.tombstone, existing.canonical_digest());
            if new_key <= old_key {
                return Ok(false);
            }
        }
        self.nodes.insert(adv.node_id.clone(), adv);
        Ok(true)
    }

    /// Gossip anti-entropy merge: commutative, associative, idempotent under equal timestamps!
    pub fn merge_gossip(
        &mut self,
        other: &ResourceMeshCrdt,
        group: &CoordinationGroup,
        now_ms: u64,
    ) -> Result<usize> {
        let mut updated = 0usize;
        for adv in other.nodes.values() {
            if !adv.tombstone && now_ms >= adv.expires_at_ms {
                continue;
            }
            if self.merge_advertisement(adv.clone(), group, now_ms)? {
                updated += 1;
            }
        }
        Ok(updated)
    }

    /// Garbage-collect both expired ordinary advertisements AND tombstones older than `tombstone_retention_ms`.
    /// Active tombstones within `tombstone_retention_ms` are retained to prevent stale resurrection.
    pub fn gc_expired(&mut self, now_ms: u64, tombstone_retention_ms: u64) -> usize {
        let before = self.nodes.len();
        self.nodes.retain(|_, adv| {
            if adv.tombstone {
                now_ms.saturating_sub(adv.expires_at_ms) <= tombstone_retention_ms
            } else {
                now_ms < adv.expires_at_ms
            }
        });
        before.saturating_sub(self.nodes.len())
    }
}

/// Authoritative per-node reservation resource vector.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReservation {
    pub cpu_cores: u32,
    pub ram_mb: u64,
    pub gpu_vram_mb: u64,
    pub wasm_slots: u32,
}

impl NodeReservation {
    pub fn saturating_add(&self, other: &Self) -> Self {
        Self {
            cpu_cores: self.cpu_cores.saturating_add(other.cpu_cores),
            ram_mb: self.ram_mb.saturating_add(other.ram_mb),
            gpu_vram_mb: self.gpu_vram_mb.saturating_add(other.gpu_vram_mb),
            wasm_slots: self.wasm_slots.saturating_add(other.wasm_slots),
        }
    }

    pub fn fits_within(&self, ceiling: &NodeCapacityCeiling) -> bool {
        self.cpu_cores <= ceiling.max_cpu_cores
            && self.ram_mb <= ceiling.max_ram_mb
            && self.gpu_vram_mb <= ceiling.max_gpu_vram_mb
            && self.wasm_slots <= ceiling.max_wasm_slots
    }
}

/// Authoritative conservative physical capacity ceiling configured on a `NodeCapacityAuthority`.
///
/// Distinct from advisory CRDT `NodeAdvertisement` availability: admission enforces the minimum of
/// this authoritative ceiling and the node's observed advertisement so stale advertisements can
/// never over-commit physical capacity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCapacityCeiling {
    pub max_cpu_cores: u32,
    pub max_ram_mb: u64,
    pub max_gpu_vram_mb: u64,
    pub max_wasm_slots: u32,
}

impl NodeCapacityCeiling {
    pub fn conservative_with_advertisement(&self, adv: &NodeAdvertisement) -> Self {
        let adv_gpu = adv.gpus.iter().map(|g| g.free_vram_mb).max().unwrap_or(0);
        Self {
            max_cpu_cores: self.max_cpu_cores.min(adv.available_cpu_cores),
            max_ram_mb: self.max_ram_mb.min(adv.available_ram_mb),
            max_gpu_vram_mb: self.max_gpu_vram_mb.min(adv_gpu),
            max_wasm_slots: self.max_wasm_slots.min(adv.wasm_slots),
        }
    }
}

/// Lifecycle state of a durable node-scoped capacity reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationState {
    /// Short-lived pre-commit capacity hold created BEFORE consensus voting.
    Pending,
    /// Authoritatively bound to a quorum-certified `FencedLease`.
    Bound,
    /// Explicitly released after proven execution stop or pre-commit rejection.
    Released,
    /// Reclaimed after conservative skew+drift expiration deadline.
    Expired,
    /// Superseded by a higher `fencing_epoch` within the SAME `(group_id, resource_key)` authority.
    Superseded,
}

/// Explicit proof required before releasing an active `Bound` reservation prior to conservative expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReleaseProof {
    /// Pre-commit consensus rejection confirmed (only valid for `Pending` holds).
    PreCommitRejected,
    /// A higher `fencing_epoch` for the exact same `(group_id, resource_key)` has been committed.
    FencingSuperseded {
        new_fencing_epoch: u64,
        new_lease_digest: String,
    },
    /// Resource host confirmed execution is stopped/invalidated and cannot consume capacity.
    HostExecutionStopped { verified_at_ms: u64 },
}

/// Durable reservation record persisted in `sys_mesh_reservations` on the node's capacity authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableReservationRecord {
    /// Full 256-bit canonical BLAKE3 key (`NEXUS-RESERVATION-KEY-v1`) of `(group_id, workload_id)`.
    pub reservation_key: String,
    pub group_id: String,
    pub workload_id: String,
    pub node_id: String,
    pub resource_key: String,
    pub requested: NodeReservation,
    pub state: ReservationState,
    pub hold_expires_at_ms: u64,
    pub lease_id: Option<String>,
    pub lease_digest: Option<String>,
    pub fencing_epoch: Option<u64>,
    pub qc_slot: Option<u64>,
    pub lease_issued_at_ms: Option<u64>,
    pub lease_expires_at_ms: Option<u64>,
    pub updated_at_ms: u64,
}

/// Canonical, domain-separated 256-bit reservation key (`NEXUS-RESERVATION-KEY-v1`).
pub fn derive_reservation_key(group_id: &str, workload_id: &str) -> String {
    let mut buf = Vec::with_capacity(64 + group_id.len() + workload_id.len());
    buf.extend_from_slice(b"NEXUS-RESERVATION-KEY-v1");
    push_len_prefixed(&mut buf, group_id.as_bytes());
    push_len_prefixed(&mut buf, workload_id.as_bytes());
    blake3::hash(&buf).to_hex().to_string()
}

/// Canonical, domain-separated 256-bit deterministic lease ID (`NEXUS-LEASE-ID-v1`) binding
/// scheduling identity, reservation key, resource key, target node, fencing epoch, and requested
/// resource allocation (never truncated).
pub fn derive_deterministic_lease_id(
    group_id: &str,
    workload_id: &str,
    reservation_key: &str,
    resource_key: &str,
    node_id: &str,
    fencing_epoch: u64,
    req: &NodeReservation,
) -> String {
    let mut buf = Vec::with_capacity(192);
    buf.extend_from_slice(b"NEXUS-LEASE-ID-v1");
    for s in [group_id, workload_id, reservation_key, resource_key, node_id] {
        push_len_prefixed(&mut buf, s.as_bytes());
    }
    buf.extend_from_slice(&fencing_epoch.to_be_bytes());
    buf.extend_from_slice(&req.cpu_cores.to_be_bytes());
    buf.extend_from_slice(&req.ram_mb.to_be_bytes());
    buf.extend_from_slice(&req.gpu_vram_mb.to_be_bytes());
    buf.extend_from_slice(&req.wasm_slots.to_be_bytes());
    format!("lse_{}", blake3::hash(&buf).to_hex())
}

/// Outcome of authoritative reconciliation between committed consensus leases and durable reservations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationReport {
    pub promoted_pending: usize,
    pub materialized_missing: usize,
    pub expired_pending: usize,
    pub expired_bound: usize,
    pub superseded_bound: usize,
    pub blocked_for_recovery: bool,
    pub block_reason: Option<String>,
}

/// Authoritative node-scoped durable capacity coordinator (`sys_mesh_reservations`).
///
/// Multiple independent coordinators (including across distinct coordination groups targeting the
/// same physical `node_id`) MUST admit, bind, release, and reconcile capacity through this single
/// node-scoped authority so cross-group reservations share one durable accounting view.
///
/// Fail-closed guarantees:
/// - Defaults to `ClockSkewPolicy::Untrusted` (must configure an explicit bounded clock policy).
/// - Production entrypoints use the authority's own wall clock (`CoordinationGroup::now_ms()`),
///   never trusting caller-supplied timestamps.
/// - Incomplete reconciliation or late-commit capacity conflicts set `blocked_for_recovery`,
///   blocking all new admission until explicitly resolved.
#[derive(Clone)]
pub struct NodeCapacityAuthority {
    pub node_id: String,
    db: Arc<Database>,
    ceiling: NodeCapacityCeiling,
    clock_skew_policy: ClockSkewPolicy,
    blocked_for_recovery: Arc<RwLock<Option<String>>>,
}

impl NodeCapacityAuthority {
    /// Fail-closed constructor (`ClockSkewPolicy::Untrusted` by default).
    pub fn new(
        node_id: impl Into<String>,
        db: Arc<Database>,
        ceiling: NodeCapacityCeiling,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            db,
            ceiling,
            clock_skew_policy: ClockSkewPolicy::Untrusted,
            blocked_for_recovery: Arc::new(RwLock::new(None)),
        }
    }

    pub fn with_clock_skew_policy(mut self, policy: ClockSkewPolicy) -> Self {
        self.clock_skew_policy = policy;
        self
    }

    pub fn is_blocked_for_recovery(&self) -> Option<String> {
        self.blocked_for_recovery
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    pub async fn ensure_tables(&self) -> Result<()> {
        let _ = self
            .db
            .client
            .query("DEFINE TABLE IF NOT EXISTS sys_mesh_reservations SCHEMALESS;")
            .await;
        Ok(())
    }

    /// Conservative reclamation deadline (`lease_expires_at_ms + pairwise_skew + full-interval drift`).
    fn conservative_reclaim_at_ms(&self, issued_at_ms: u64, expires_at_ms: u64) -> Result<u64> {
        let ClockSkewPolicy::Bounded {
            max_pairwise_skew_ms,
            max_pairwise_drift_ppm,
        } = self.clock_skew_policy
        else {
            anyhow::bail!(
                "NodeCapacityAuthority '{}' has Untrusted clock policy; failing closed",
                self.node_id
            );
        };
        let validity = expires_at_ms.saturating_sub(issued_at_ms);
        let drift_margin_ms = ((validity as u128)
            .saturating_mul(max_pairwise_drift_ppm as u128)
            .saturating_add(999_999)
            / 1_000_000) as u64;
        Ok(expires_at_ms
            .saturating_add(max_pairwise_skew_ms)
            .saturating_add(drift_margin_ms))
    }

    fn require_trusted_clock(&self) -> Result<()> {
        match self.clock_skew_policy {
            ClockSkewPolicy::Bounded { .. } => Ok(()),
            ClockSkewPolicy::Untrusted => anyhow::bail!(
                "NodeCapacityAuthority '{}' has Untrusted clock policy; configure ClockSkewPolicy::bounded(...) explicitly",
                self.node_id
            ),
        }
    }

    fn require_not_blocked(&self) -> Result<()> {
        if let Some(reason) = self.is_blocked_for_recovery() {
            anyhow::bail!(
                "NodeCapacityAuthority '{}' is blocked for recovery (fail-closed): {}",
                self.node_id,
                reason
            );
        }
        Ok(())
    }

    fn set_blocked(&self, reason: impl Into<String>) {
        if let Ok(mut g) = self.blocked_for_recovery.write() {
            *g = Some(reason.into());
        }
    }

    fn clear_blocked(&self) {
        if let Ok(mut g) = self.blocked_for_recovery.write() {
            *g = None;
        }
    }

    async fn load_all_for_node_locked(&self) -> Result<Vec<DurableReservationRecord>> {
        self.ensure_tables().await?;
        let mut resp = self
            .db
            .client
            .query("SELECT * FROM sys_mesh_reservations WHERE node_id == $nid")
            .bind(("nid", self.node_id.clone()))
            .await?;
        let rows: Vec<serde_json::Value> = resp.take(0).unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for v in rows {
            let rec: DurableReservationRecord = serde_json::from_value(v).map_err(|e| {
                anyhow!(
                    "Corrupt durable reservation record on node '{}': {}",
                    self.node_id,
                    e
                )
            })?;
            out.push(rec);
        }
        Ok(out)
    }

    async fn persist_record_locked(&self, rec: &DurableReservationRecord) -> Result<()> {
        self.ensure_tables().await?;
        let val = serde_json::to_value(rec)?;
        self.db
            .client
            .query("UPSERT type::record('sys_mesh_reservations', $id) CONTENT $r;")
            .bind(("id", rec.reservation_key.clone()))
            .bind(("r", val))
            .await?
            .check()?;
        Ok(())
    }

    fn is_record_active(&self, rec: &DurableReservationRecord, now_ms: u64) -> Result<bool> {
        match rec.state {
            ReservationState::Pending => Ok(now_ms < rec.hold_expires_at_ms),
            ReservationState::Bound => {
                let issued = rec.lease_issued_at_ms.unwrap_or(0);
                let expires = rec.lease_expires_at_ms.unwrap_or(0);
                let reclaim_at = self.conservative_reclaim_at_ms(issued, expires)?;
                Ok(now_ms < reclaim_at)
            }
            ReservationState::Released
            | ReservationState::Expired
            | ReservationState::Superseded => Ok(false),
        }
    }

    /// Production entrypoint: atomically acquire (or idempotently return) a short-lived `Pending`
    /// capacity hold on this node using the authority's own wall clock.
    pub async fn try_hold_capacity_now(
        &self,
        group_id: &str,
        workload_id: &str,
        resource_key: &str,
        adv: &NodeAdvertisement,
        req: NodeReservation,
        hold_ttl_ms: u64,
    ) -> Result<DurableReservationRecord> {
        let now = CoordinationGroup::now_ms();
        self.try_hold_capacity_internal(
            group_id,
            workload_id,
            resource_key,
            adv,
            req,
            now.saturating_add(hold_ttl_ms),
            now,
        )
        .await
    }

    /// Deterministic clock entrypoint strictly for tests.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_hold_capacity_at_for_test(
        &self,
        group_id: &str,
        workload_id: &str,
        resource_key: &str,
        adv: &NodeAdvertisement,
        req: NodeReservation,
        hold_expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<DurableReservationRecord> {
        self.try_hold_capacity_internal(
            group_id,
            workload_id,
            resource_key,
            adv,
            req,
            hold_expires_at_ms,
            now_ms,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_hold_capacity_internal(
        &self,
        group_id: &str,
        workload_id: &str,
        resource_key: &str,
        adv: &NodeAdvertisement,
        req: NodeReservation,
        hold_expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<DurableReservationRecord> {
        self.require_trusted_clock()?;
        self.require_not_blocked()?;
        if adv.node_id != self.node_id {
            anyhow::bail!(
                "Advertisement node_id '{}' does not match NodeCapacityAuthority '{}'",
                adv.node_id,
                self.node_id
            );
        }
        if hold_expires_at_ms <= now_ms {
            anyhow::bail!("Pending reservation hold_expires_at_ms must be in the future");
        }

        let _tx = self.db.lock_tx().await;
        let records = self.load_all_for_node_locked().await?;
        let rkey = derive_reservation_key(group_id, workload_id);

        // 1. Idempotency / mutation check for existing `(group_id, workload_id)`
        if let Some(existing) = records.iter().find(|r| r.reservation_key == rkey) {
            if self.is_record_active(existing, now_ms)? {
                if existing.node_id != self.node_id
                    || existing.resource_key != resource_key
                    || existing.requested != req
                {
                    anyhow::bail!(
                        "Conflicting retry for reservation ({}, {}): cannot mutate node_id/resource_key/requested capacity",
                        group_id,
                        workload_id
                    );
                }
                return Ok(existing.clone());
            }
        }

        // 2. Compute cross-group active capacity AND check exclusive `(group_id, resource_key)` ownership
        let mut used = NodeReservation::default();
        for rec in &records {
            if rec.reservation_key == rkey {
                continue;
            }
            if !self.is_record_active(rec, now_ms)? {
                continue;
            }
            if rec.group_id == group_id && rec.resource_key == resource_key {
                anyhow::bail!(
                    "Resource ({}, '{}') is already exclusively reserved by workload '{}' ({:?})",
                    group_id,
                    resource_key,
                    rec.workload_id,
                    rec.state
                );
            }
            used = used.saturating_add(&rec.requested);
        }

        // 3. Enforce conservative ceiling = min(authority.ceiling, observed_advertisement)
        let effective_ceiling = self.ceiling.conservative_with_advertisement(adv);
        let projected = used.saturating_add(&req);
        if !projected.fits_within(&effective_ceiling) {
            anyhow::bail!(
                "Insufficient durable capacity on node '{}' (projected {:?} exceeds conservative ceiling {:?})",
                self.node_id,
                projected,
                effective_ceiling
            );
        }

        let rec = DurableReservationRecord {
            reservation_key: rkey,
            group_id: group_id.to_string(),
            workload_id: workload_id.to_string(),
            node_id: self.node_id.clone(),
            resource_key: resource_key.to_string(),
            requested: req,
            state: ReservationState::Pending,
            hold_expires_at_ms,
            lease_id: None,
            lease_digest: None,
            fencing_epoch: None,
            qc_slot: None,
            lease_issued_at_ms: None,
            lease_expires_at_ms: None,
            updated_at_ms: now_ms,
        };
        self.persist_record_locked(&rec).await?;
        Ok(rec)
    }

    /// Production entrypoint: promote a `Pending` hold to `Bound` after quorum consensus commit
    /// using the authority's own wall clock.
    ///
    /// If the `Pending` hold already expired (late-committing lease), re-validates capacity and
    /// ownership against the authority's ceiling rather than bypassing admission; if unsafe,
    /// fails closed and marks the authority `blocked_for_recovery`.
    pub async fn bind_committed_lease_now(
        &self,
        group: &CoordinationGroup,
        lease: &FencedLease,
        fallback_req: Option<NodeReservation>,
    ) -> Result<DurableReservationRecord> {
        self.bind_committed_lease_internal(group, lease, fallback_req, CoordinationGroup::now_ms())
            .await
    }

    /// Deterministic clock entrypoint strictly for tests.
    pub async fn bind_committed_lease_at_for_test(
        &self,
        group: &CoordinationGroup,
        lease: &FencedLease,
        fallback_req: Option<NodeReservation>,
        now_ms: u64,
    ) -> Result<DurableReservationRecord> {
        self.bind_committed_lease_internal(group, lease, fallback_req, now_ms)
            .await
    }

    async fn bind_committed_lease_internal(
        &self,
        group: &CoordinationGroup,
        lease: &FencedLease,
        fallback_req: Option<NodeReservation>,
        now_ms: u64,
    ) -> Result<DurableReservationRecord> {
        self.require_trusted_clock()?;
        if lease.holder_node_id != self.node_id {
            anyhow::bail!(
                "Lease holder '{}' does not match NodeCapacityAuthority '{}'",
                lease.holder_node_id,
                self.node_id
            );
        }
        if lease.group_id != group.group_id {
            anyhow::bail!(
                "Lease group_id '{}' does not match CoordinationGroup '{}'",
                lease.group_id,
                group.group_id
            );
        }
        group.verify_qc(&lease.qc)?;
        let digest = lease.canonical_digest();
        if lease.qc.proposal_hash != digest {
            anyhow::bail!("Lease QC proposal_hash does not match canonical lease digest");
        }

        let _tx = self.db.lock_tx().await;
        let records = self.load_all_for_node_locked().await?;
        let rkey = derive_reservation_key(&lease.group_id, &lease.workload_id);
        let existing_opt = records.iter().find(|r| r.reservation_key == rkey).cloned();

        // Exact idempotent retry on already-Bound reservation
        if let Some(ref existing) = existing_opt {
            if existing.state == ReservationState::Bound {
                if existing.lease_digest.as_deref() == Some(digest.as_str())
                    && existing.fencing_epoch == Some(lease.fencing_epoch)
                    && existing.resource_key == lease.resource_key
                {
                    return Ok(existing.clone());
                }
                anyhow::bail!(
                    "Conflicting bind for already-Bound reservation ({}, {}): existing digest {:?} != {}",
                    lease.group_id,
                    lease.workload_id,
                    existing.lease_digest,
                    digest
                );
            }
        }

        // Determine requested capacity and whether an active unexpired Pending hold already covers it
        let (req, had_active_hold) = match existing_opt {
            Some(ref ex) if ex.state == ReservationState::Pending => {
                if ex.resource_key != lease.resource_key {
                    anyhow::bail!(
                        "Lease resource_key '{}' conflicts with Pending hold resource_key '{}'",
                        lease.resource_key,
                        ex.resource_key
                    );
                }
                let still_active = now_ms < ex.hold_expires_at_ms;
                (ex.requested.clone(), still_active)
            }
            _ => {
                let Some(fb) = fallback_req else {
                    self.set_blocked(format!(
                        "Committed lease '{}' (workload='{}') has no Pending hold and no known capacity vector",
                        lease.lease_id, lease.workload_id
                    ));
                    anyhow::bail!(
                        "Cannot bind committed lease '{}' without Pending hold or known capacity; node marked blocked_for_recovery",
                        lease.lease_id
                    );
                };
                (fb, false)
            }
        };

        // Check supersession strictly within the SAME `(group_id, resource_key)` authority
        // (NEVER supersede a lease from another coordination group!), and re-validate capacity
        // whenever the Pending hold had already expired or was missing (Refinement #6).
        let mut to_supersede = Vec::new();
        let mut other_used = NodeReservation::default();
        for rec in &records {
            if rec.reservation_key == rkey {
                continue;
            }
            if !self.is_record_active(rec, now_ms)? {
                continue;
            }
            if rec.group_id == lease.group_id && rec.resource_key == lease.resource_key {
                let prev_ep = rec.fencing_epoch.unwrap_or(0);
                if lease.fencing_epoch > prev_ep {
                    to_supersede.push(rec.clone());
                    continue;
                } else {
                    self.set_blocked(format!(
                        "Late/conflicting lease '{}' (epoch={}) conflicts with active ({}, '{}') epoch={}",
                        lease.lease_id, lease.fencing_epoch, rec.group_id, rec.resource_key, prev_ep
                    ));
                    anyhow::bail!(
                        "Cannot bind lease '{}' (epoch={}): active reservation in same group has epoch={}",
                        lease.lease_id,
                        lease.fencing_epoch,
                        prev_ep
                    );
                }
            }
            other_used = other_used.saturating_add(&rec.requested);
        }

        if !had_active_hold {
            let projected = other_used.saturating_add(&req);
            if !projected.fits_within(&self.ceiling) {
                self.set_blocked(format!(
                    "Late-committed lease '{}' (workload='{}') exceeds node '{}' capacity ceiling {:?} (projected {:?})",
                    lease.lease_id, lease.workload_id, self.node_id, self.ceiling, projected
                ));
                anyhow::bail!(
                    "Late-committed lease '{}' exceeds node '{}' capacity ceiling; node marked blocked_for_recovery",
                    lease.lease_id,
                    self.node_id
                );
            }
        }

        for mut sup in to_supersede {
            sup.state = ReservationState::Superseded;
            sup.updated_at_ms = now_ms;
            self.persist_record_locked(&sup).await?;
        }

        let bound = DurableReservationRecord {
            reservation_key: rkey,
            group_id: lease.group_id.clone(),
            workload_id: lease.workload_id.clone(),
            node_id: self.node_id.clone(),
            resource_key: lease.resource_key.clone(),
            requested: req,
            state: ReservationState::Bound,
            hold_expires_at_ms: lease.expires_at_ms,
            lease_id: Some(lease.lease_id.clone()),
            lease_digest: Some(digest),
            fencing_epoch: Some(lease.fencing_epoch),
            qc_slot: Some(lease.qc.slot),
            lease_issued_at_ms: Some(lease.issued_at_ms),
            lease_expires_at_ms: Some(lease.expires_at_ms),
            updated_at_ms: now_ms,
        };
        self.persist_record_locked(&bound).await?;
        Ok(bound)
    }

    /// Production entrypoint: release a reservation with explicit safety proof.
    ///
    /// - `Pending`: requires `ReleaseProof::PreCommitRejected` (never release on ambiguous timeout).
    /// - `Bound`: requires conservative expiry (`now >= reclaim_at_ms`), `FencingSuperseded` with a
    ///   strictly higher epoch, or `HostExecutionStopped` confirmation. Refuses premature release!
    pub async fn release_reservation_now(
        &self,
        group_id: &str,
        workload_id: &str,
        proof: ReleaseProof,
    ) -> Result<bool> {
        self.release_reservation_internal(group_id, workload_id, proof, CoordinationGroup::now_ms())
            .await
    }

    /// Deterministic clock entrypoint strictly for tests.
    pub async fn release_reservation_at_for_test(
        &self,
        group_id: &str,
        workload_id: &str,
        proof: ReleaseProof,
        now_ms: u64,
    ) -> Result<bool> {
        self.release_reservation_internal(group_id, workload_id, proof, now_ms)
            .await
    }

    async fn release_reservation_internal(
        &self,
        group_id: &str,
        workload_id: &str,
        proof: ReleaseProof,
        now_ms: u64,
    ) -> Result<bool> {
        self.require_trusted_clock()?;
        let _tx = self.db.lock_tx().await;
        let records = self.load_all_for_node_locked().await?;
        let rkey = derive_reservation_key(group_id, workload_id);
        let Some(mut rec) = records.into_iter().find(|r| r.reservation_key == rkey) else {
            return Ok(false);
        };
        match rec.state {
            ReservationState::Released
            | ReservationState::Expired
            | ReservationState::Superseded => return Ok(true),
            ReservationState::Pending => {
                if !matches!(proof, ReleaseProof::PreCommitRejected) {
                    anyhow::bail!(
                        "Pending hold ({}, {}) requires ReleaseProof::PreCommitRejected",
                        group_id,
                        workload_id
                    );
                }
                rec.state = ReservationState::Released;
                rec.updated_at_ms = now_ms;
                self.persist_record_locked(&rec).await?;
                Ok(true)
            }
            ReservationState::Bound => {
                let issued = rec.lease_issued_at_ms.unwrap_or(0);
                let expires = rec.lease_expires_at_ms.unwrap_or(0);
                let reclaim_at = self.conservative_reclaim_at_ms(issued, expires)?;
                let allowed = if now_ms >= reclaim_at {
                    true
                } else {
                    match proof {
                        ReleaseProof::HostExecutionStopped { .. } => true,
                        ReleaseProof::FencingSuperseded {
                            new_fencing_epoch, ..
                        } => new_fencing_epoch > rec.fencing_epoch.unwrap_or(0),
                        ReleaseProof::PreCommitRejected => false,
                    }
                };
                if !allowed {
                    anyhow::bail!(
                        "Refusing premature release of active Bound reservation ({}, {}) before conservative reclaim deadline {} (now={})",
                        group_id,
                        workload_id,
                        reclaim_at,
                        now_ms
                    );
                }
                rec.state = ReservationState::Released;
                rec.updated_at_ms = now_ms;
                self.persist_record_locked(&rec).await?;
                Ok(true)
            }
        }
    }

    /// Authoritative reconciliation between committed consensus leases in `group` and this node's
    /// durable reservations.
    ///
    /// - If `complete_consensus_view == false`, marks the node `blocked_for_recovery` (fail closed!)
    ///   rather than silently permitting new admission on a partial view.
    /// - Committed unexpired leases without a reservation row are immediately materialized as
    ///   capacity-consuming `Bound` reservations (or mark `blocked_for_recovery` if capacity is
    ///   unknown/exceeded).
    /// - Unexpired `Pending` holds are preserved; expired `Pending` holds without a committed lease
    ///   are marked `Expired`; `Bound` reservations past `reclaim_at_ms` are marked `Expired`.
    pub async fn reconcile_with_committed_leases_now(
        &self,
        group: &CoordinationGroup,
        fallback_req: Option<NodeReservation>,
        complete_consensus_view: bool,
    ) -> Result<ReconciliationReport> {
        self.reconcile_with_committed_leases_internal(
            group,
            fallback_req,
            complete_consensus_view,
            CoordinationGroup::now_ms(),
        )
        .await
    }

    /// Deterministic clock entrypoint strictly for tests.
    pub async fn reconcile_with_committed_leases_at_for_test(
        &self,
        group: &CoordinationGroup,
        fallback_req: Option<NodeReservation>,
        complete_consensus_view: bool,
        now_ms: u64,
    ) -> Result<ReconciliationReport> {
        self.reconcile_with_committed_leases_internal(
            group,
            fallback_req,
            complete_consensus_view,
            now_ms,
        )
        .await
    }

    async fn reconcile_with_committed_leases_internal(
        &self,
        group: &CoordinationGroup,
        fallback_req: Option<NodeReservation>,
        complete_consensus_view: bool,
        now_ms: u64,
    ) -> Result<ReconciliationReport> {
        self.require_trusted_clock()?;
        let mut report = ReconciliationReport::default();

        if !complete_consensus_view {
            let reason = format!(
                "Incomplete consensus view during reconciliation for group '{}' on node '{}'",
                group.group_id, self.node_id
            );
            self.set_blocked(reason.clone());
            report.blocked_for_recovery = true;
            report.block_reason = Some(reason);
            return Ok(report);
        }

        let _tx = self.db.lock_tx().await;
        let mut records = self.load_all_for_node_locked().await?;

        // Index committed leases for this node in `group`
        let committed_for_node: Vec<&FencedLease> = group
            .active_leases
            .values()
            .filter(|l| l.holder_node_id == self.node_id && l.group_id == group.group_id)
            .collect();
        let mut committed_keys: HashSet<String> = HashSet::new();

        // 1. Reap expired Pending holds (not backed by a committed lease) and expired Bound reservations
        for l in &committed_for_node {
            committed_keys.insert(derive_reservation_key(&l.group_id, &l.workload_id));
        }

        for rec in &mut records {
            if rec.group_id != group.group_id {
                continue;
            }
            match rec.state {
                ReservationState::Pending => {
                    if now_ms >= rec.hold_expires_at_ms && !committed_keys.contains(&rec.reservation_key) {
                        rec.state = ReservationState::Expired;
                        rec.updated_at_ms = now_ms;
                        self.persist_record_locked(rec).await?;
                        report.expired_pending += 1;
                    }
                }
                ReservationState::Bound => {
                    let issued = rec.lease_issued_at_ms.unwrap_or(0);
                    let expires = rec.lease_expires_at_ms.unwrap_or(0);
                    let reclaim_at = self.conservative_reclaim_at_ms(issued, expires)?;
                    if now_ms >= reclaim_at {
                        rec.state = ReservationState::Expired;
                        rec.updated_at_ms = now_ms;
                        self.persist_record_locked(rec).await?;
                        report.expired_bound += 1;
                    }
                }
                _ => {}
            }
        }

        // 2. Ensure every unexpired committed lease for this node is Bound & capacity-accounted
        for lease in committed_for_node {
            let reclaim_at = self.conservative_reclaim_at_ms(lease.issued_at_ms, lease.expires_at_ms)?;
            if now_ms >= reclaim_at {
                continue;
            }
            if group.verify_qc(&lease.qc).is_err()
                || lease.qc.proposal_hash != lease.canonical_digest()
            {
                let reason = format!(
                    "Invalid QC on committed lease '{}' during reconciliation",
                    lease.lease_id
                );
                self.set_blocked(reason.clone());
                report.blocked_for_recovery = true;
                report.block_reason = Some(reason);
                return Ok(report);
            }

            let rkey = derive_reservation_key(&lease.group_id, &lease.workload_id);
            let digest = lease.canonical_digest();
            let existing_idx = records.iter().position(|r| r.reservation_key == rkey);
            let already_bound = existing_idx
                .map(|i| {
                    records[i].state == ReservationState::Bound
                        && records[i].lease_digest.as_deref() == Some(digest.as_str())
                })
                .unwrap_or(false);
            if already_bound {
                continue;
            }

            let (req, was_pending) = match existing_idx {
                Some(i) if records[i].state == ReservationState::Pending => {
                    (records[i].requested.clone(), true)
                }
                _ => {
                    let Some(ref fb) = fallback_req else {
                        let reason = format!(
                            "Committed lease '{}' (workload='{}') lacks reservation row and fallback capacity vector",
                            lease.lease_id, lease.workload_id
                        );
                        self.set_blocked(reason.clone());
                        report.blocked_for_recovery = true;
                        report.block_reason = Some(reason);
                        return Ok(report);
                    };
                    (fb.clone(), false)
                }
            };

            // Supersede lower-epoch reservations in the SAME `(group_id, resource_key)` only
            let mut other_used = NodeReservation::default();
            for rec in &mut records {
                if rec.reservation_key == rkey {
                    continue;
                }
                if !self.is_record_active(rec, now_ms)? {
                    continue;
                }
                if rec.group_id == lease.group_id && rec.resource_key == lease.resource_key {
                    if lease.fencing_epoch > rec.fencing_epoch.unwrap_or(0) {
                        rec.state = ReservationState::Superseded;
                        rec.updated_at_ms = now_ms;
                        self.persist_record_locked(rec).await?;
                        report.superseded_bound += 1;
                        continue;
                    }
                }
                other_used = other_used.saturating_add(&rec.requested);
            }

            let projected = other_used.saturating_add(&req);
            if !projected.fits_within(&self.ceiling) {
                let reason = format!(
                    "Reconciled committed lease '{}' exceeds node '{}' capacity ceiling {:?} (projected {:?})",
                    lease.lease_id, self.node_id, self.ceiling, projected
                );
                self.set_blocked(reason.clone());
                report.blocked_for_recovery = true;
                report.block_reason = Some(reason);
                return Ok(report);
            }

            let bound = DurableReservationRecord {
                reservation_key: rkey,
                group_id: lease.group_id.clone(),
                workload_id: lease.workload_id.clone(),
                node_id: self.node_id.clone(),
                resource_key: lease.resource_key.clone(),
                requested: req,
                state: ReservationState::Bound,
                hold_expires_at_ms: lease.expires_at_ms,
                lease_id: Some(lease.lease_id.clone()),
                lease_digest: Some(digest),
                fencing_epoch: Some(lease.fencing_epoch),
                qc_slot: Some(lease.qc.slot),
                lease_issued_at_ms: Some(lease.issued_at_ms),
                lease_expires_at_ms: Some(lease.expires_at_ms),
                updated_at_ms: now_ms,
            };
            self.persist_record_locked(&bound).await?;
            if let Some(i) = existing_idx {
                records[i] = bound;
            } else {
                records.push(bound);
            }
            if was_pending {
                report.promoted_pending += 1;
            } else {
                report.materialized_missing += 1;
            }
        }

        // Complete, consistent reconciliation with zero unresolved conflicts -> unblock node!
        self.clear_blocked();
        Ok(report)
    }

    /// Aggregate active (`Pending` unexpired + `Bound` unexpired) reservations across ALL groups
    /// targeting this physical node.
    pub async fn reserved_capacity_now(&self) -> Result<NodeReservation> {
        self.reserved_capacity_at_for_test(CoordinationGroup::now_ms())
            .await
    }

    /// Deterministic clock entrypoint strictly for tests.
    pub async fn reserved_capacity_at_for_test(&self, now_ms: u64) -> Result<NodeReservation> {
        self.require_trusted_clock()?;
        let _tx = self.db.lock_tx().await;
        let records = self.load_all_for_node_locked().await?;
        let mut sum = NodeReservation::default();
        for rec in &records {
            if self.is_record_active(rec, now_ms)? {
                sum = sum.saturating_add(&rec.requested);
            }
        }
        Ok(sum)
    }

    /// Read a specific durable reservation record by `(group_id, workload_id)`.
    pub async fn get_reservation(
        &self,
        group_id: &str,
        workload_id: &str,
    ) -> Result<Option<DurableReservationRecord>> {
        let _tx = self.db.lock_tx().await;
        let records = self.load_all_for_node_locked().await?;
        let rkey = derive_reservation_key(group_id, workload_id);
        Ok(records.into_iter().find(|r| r.reservation_key == rkey))
    }
}

/// Legacy in-memory reservation ledger retained strictly for backwards compatibility with earlier
/// Milestone 1 tests; production multi-coordinator scheduling MUST use `NodeCapacityAuthority`.
#[derive(Debug, Clone, Default)]
pub struct ReservationLedger {
    /// Active reservations keyed by `workload_id` -> `(node_id, NodeReservation)`.
    active: HashMap<String, (String, NodeReservation)>,
}

impl ReservationLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reserved_for_node(&self, node_id: &str) -> NodeReservation {
        let mut sum = NodeReservation::default();
        for (nid, res) in self.active.values() {
            if nid == node_id {
                sum.cpu_cores = sum.cpu_cores.saturating_add(res.cpu_cores);
                sum.ram_mb = sum.ram_mb.saturating_add(res.ram_mb);
                sum.gpu_vram_mb = sum.gpu_vram_mb.saturating_add(res.gpu_vram_mb);
                sum.wasm_slots = sum.wasm_slots.saturating_add(res.wasm_slots);
            }
        }
        sum
    }

    pub fn reserve(
        &mut self,
        workload_id: &str,
        node: &NodeAdvertisement,
        req: NodeReservation,
    ) -> Result<()> {
        let used = self.reserved_for_node(&node.node_id);
        let free_cpu = node.available_cpu_cores.saturating_sub(used.cpu_cores);
        let free_ram = node.available_ram_mb.saturating_sub(used.ram_mb);
        let free_wasm = node.wasm_slots.saturating_sub(used.wasm_slots);
        let max_gpu_free = node
            .gpus
            .iter()
            .map(|g| g.free_vram_mb)
            .max()
            .unwrap_or(0)
            .saturating_sub(used.gpu_vram_mb);

        if req.cpu_cores > free_cpu
            || req.ram_mb > free_ram
            || req.wasm_slots > free_wasm
            || req.gpu_vram_mb > max_gpu_free
        {
            anyhow::bail!(
                "Insufficient unreserved capacity on node '{}' (free cpu={}, ram={}MB, gpu={}MB, wasm={})",
                node.node_id,
                free_cpu,
                free_ram,
                max_gpu_free,
                free_wasm
            );
        }
        self.active
            .insert(workload_id.to_string(), (node.node_id.clone(), req));
        Ok(())
    }

    pub fn release(&mut self, workload_id: &str) {
        self.active.remove(workload_id);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkloadSpec {
    pub workload_id: String,
    pub required_org_id: String,
    pub min_cpu_cores: u32,
    pub min_ram_mb: u64,
    pub min_gpu_vram_mb: u64,
    pub required_gpu_api: Option<String>,
    #[serde(default)]
    pub required_wasm_slots: u32,
    pub preferred_region: Option<String>,
    pub input_cas_cid: Option<String>,
    /// If true, only nodes with `input_cas_cid` in `verified_local_cas_cids` are eligible.
    #[serde(default)]
    pub require_verified_cas_locality: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlacementDecision {
    pub workload_id: String,
    pub selected_node_id: String,
    pub resource_key: String,
    pub verified_cas_local: bool,
    pub lease: FencedLease,
}

/// Select the best healthy, authorized, unexpired node accounting for `ReservationLedger` +
/// verified CAS locality, collect durable votes from `voters`, and commit a quorum-fenced lease.
#[allow(clippy::too_many_arguments)]
pub async fn schedule_and_lease_workload(
    crdt: &ResourceMeshCrdt,
    reservations: &mut ReservationLedger,
    group: &mut CoordinationGroup,
    spec: &WorkloadSpec,
    resource_key: &str,
    ttl_ms: u64,
    now: u64,
    online_voters: &[VoterNode],
) -> Result<PlacementDecision> {
    let mut candidates: Vec<(&NodeAdvertisement, i64, bool)> = crdt
        .nodes
        .values()
        .filter_map(|n| {
            // Must be healthy, non-tombstone, unexpired, and authorized in `group` for `required_org_id`
            if !n.healthy || n.tombstone || now >= n.expires_at_ms || n.org_id != spec.required_org_id {
                return None;
            }
            let member = group.members.get(&n.node_id)?;
            if member.org_id != spec.required_org_id || member.identity_id != n.identity_id {
                return None;
            }

            let used = reservations.reserved_for_node(&n.node_id);
            let free_cpu = n.available_cpu_cores.saturating_sub(used.cpu_cores);
            let free_ram = n.available_ram_mb.saturating_sub(used.ram_mb);
            let free_wasm = n.wasm_slots.saturating_sub(used.wasm_slots);
            if free_cpu < spec.min_cpu_cores
                || free_ram < spec.min_ram_mb
                || free_wasm < spec.required_wasm_slots
            {
                return None;
            }

            if spec.min_gpu_vram_mb > 0 {
                let gpu_ok = n.gpus.iter().any(|g| {
                    g.free_vram_mb.saturating_sub(used.gpu_vram_mb) >= spec.min_gpu_vram_mb
                        && spec
                            .required_gpu_api
                            .as_deref()
                            .map(|api| g.apis.iter().any(|a| a.eq_ignore_ascii_case(api)))
                            .unwrap_or(true)
                });
                if !gpu_ok {
                    return None;
                }
            }

            let verified_local = spec
                .input_cas_cid
                .as_deref()
                .map(|cid| n.verified_local_cas_cids.iter().any(|c| c == cid))
                .unwrap_or(false);
            let advertised_local = spec
                .input_cas_cid
                .as_deref()
                .map(|cid| n.advertised_cas_cids.iter().any(|c| c == cid))
                .unwrap_or(false);
            if spec.require_verified_cas_locality && spec.input_cas_cid.is_some() && !verified_local {
                return None;
            }

            let mut score = (free_cpu as i64) * 10 + (n.shared_arena_mb as i64 / 64);
            if let Some(ref pref) = spec.preferred_region {
                if &n.region == pref {
                    score += 500;
                }
            }
            if verified_local {
                score += 2000; // Strong preference for cryptographically/locally verified CAS data
            } else if advertised_local {
                score += 200;
            }
            if spec.min_gpu_vram_mb > 0 {
                let best_vram = n
                    .gpus
                    .iter()
                    .map(|g| g.free_vram_mb.saturating_sub(used.gpu_vram_mb))
                    .max()
                    .unwrap_or(0) as i64;
                score += best_vram / 128;
            }
            Some((n, score, verified_local))
        })
        .collect();

    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.node_id.cmp(&b.0.node_id)));
    let &(chosen, _, verified_local) = candidates
        .first()
        .ok_or_else(|| anyhow!("No eligible authorized mesh node satisfies workload '{}'", spec.workload_id))?;

    let lease_id = format!("lse_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let expires_at_ms = now.saturating_add(ttl_ms);
    let next_fencing = group.max_fencing_epoch.get(resource_key).copied().unwrap_or(0) + 1;
    let proposal = LeaseProposal {
        group_id: group.group_id.clone(),
        lease_id: lease_id.clone(),
        resource_key: resource_key.to_string(),
        holder_node_id: chosen.node_id.clone(),
        workload_id: spec.workload_id.clone(),
        fencing_epoch: next_fencing,
        issued_at_ms: now,
        expires_at_ms,
    };
    let vote_req = VoteRequest::for_lease(group.membership_epoch, group.next_slot, proposal);

    // Parallel 1-RTT fan-out to all online authorized voters!
    let mut join_set = tokio::task::JoinSet::new();
    for voter in online_voters {
        if group.members.contains_key(&voter.node_id) {
            let v = voter.clone();
            let req = vote_req.clone();
            join_set.spawn(async move { v.cast_vote(&req).await });
        }
    }
    let mut votes: Vec<SignedVote> = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(Ok(v)) = res {
            votes.push(v);
        }
    }

    let lease = group
        .commit_exclusive_lease(
            &lease_id,
            resource_key,
            &chosen.node_id,
            &spec.workload_id,
            now,
            expires_at_ms,
            now,
            votes,
        )
        .await?;

    reservations.reserve(
        &spec.workload_id,
        chosen,
        NodeReservation {
            cpu_cores: spec.min_cpu_cores,
            ram_mb: spec.min_ram_mb,
            gpu_vram_mb: spec.min_gpu_vram_mb,
            wasm_slots: spec.required_wasm_slots,
        },
    )?;

    Ok(PlacementDecision {
        workload_id: spec.workload_id.clone(),
        selected_node_id: chosen.node_id.clone(),
        resource_key: resource_key.to_string(),
        verified_cas_local: verified_local,
        lease,
    })
}

/// Production Milestone 4 two-phase durable scheduling workflow over `MeshConsensusClient`:
///
/// 1. Ranks eligible healthy, authorized, unexpired nodes using `ResourceMeshCrdt` (advisory)
///    intersected with each node's authoritative `NodeCapacityAuthority` (skipping blocked nodes).
/// 2. Atomically acquires a short-lived `Pending` capacity hold on the chosen node's
///    `NodeCapacityAuthority` BEFORE consensus voting (or returns idempotently if already `Bound`).
/// 3. Derives a canonical 256-bit deterministic `lease_id` (`NEXUS-LEASE-ID-v1`) and commits the
///    quorum-fenced lease via `MeshConsensusClient::propose_and_commit_lease_with_quorum()`.
///    - On confirmed `StaleAuthority` rejection (no quorum commit): releases `Pending` hold with
///      `ReleaseProof::PreCommitRejected`.
///    - On ambiguous `QuorumUnavailable` timeout: **retains** `Pending` hold until `hold_ttl_ms`
///      expiry or authoritative reconciliation (never prematurely frees ambiguous capacity!).
/// 4. Atomically promotes the `Pending` hold to `Bound` on the node's `NodeCapacityAuthority`.
#[allow(clippy::too_many_arguments)]
pub async fn schedule_and_lease_workload_via_client<C: ConsensusPeerChannel>(
    crdt: &ResourceMeshCrdt,
    authorities: &HashMap<String, NodeCapacityAuthority>,
    client: &MeshConsensusClient<C>,
    group: &mut CoordinationGroup,
    peers: &[String],
    leader_id: &str,
    spec: &WorkloadSpec,
    resource_key: &str,
    ttl_ms: u64,
    hold_ttl_ms: u64,
) -> Result<PlacementDecision> {
    let now = CoordinationGroup::now_ms();
    let req = NodeReservation {
        cpu_cores: spec.min_cpu_cores,
        ram_mb: spec.min_ram_mb,
        gpu_vram_mb: spec.min_gpu_vram_mb,
        wasm_slots: spec.required_wasm_slots,
    };

    // Fast idempotent retry check: if this `(group_id, workload_id)` is ALREADY Bound on any
    // authority and backed by an active committed lease in `group`, return it without re-voting!
    for (nid, auth) in authorities {
        if let Some(existing) = auth.get_reservation(&group.group_id, &spec.workload_id).await? {
            if existing.state == ReservationState::Bound {
                if existing.resource_key != resource_key || existing.requested != req {
                    anyhow::bail!(
                        "Conflicting retry for already-Bound workload '{}' on node '{}'",
                        spec.workload_id,
                        nid
                    );
                }
                if let Some(active_lease) = group.active_leases.get(resource_key) {
                    if existing.lease_digest.as_deref() == Some(active_lease.canonical_digest().as_str()) {
                        let verified_local = crdt
                            .nodes
                            .get(nid)
                            .and_then(|n| {
                                spec.input_cas_cid
                                    .as_deref()
                                    .map(|cid| n.verified_local_cas_cids.iter().any(|c| c == cid))
                            })
                            .unwrap_or(false);
                        return Ok(PlacementDecision {
                            workload_id: spec.workload_id.clone(),
                            selected_node_id: nid.clone(),
                            resource_key: resource_key.to_string(),
                            verified_cas_local: verified_local,
                            lease: active_lease.clone(),
                        });
                    }
                }
            }
        }
    }

    let mut candidates: Vec<(&NodeAdvertisement, i64, bool)> = Vec::new();
    for n in crdt.nodes.values() {
        if !n.healthy || n.tombstone || now >= n.expires_at_ms || n.org_id != spec.required_org_id {
            continue;
        }
        let Some(member) = group.members.get(&n.node_id) else {
            continue;
        };
        if member.org_id != spec.required_org_id || member.identity_id != n.identity_id {
            continue;
        }
        let Some(auth) = authorities.get(&n.node_id) else {
            continue;
        };
        if auth.is_blocked_for_recovery().is_some() {
            continue;
        }
        let Ok(used) = auth.reserved_capacity_now().await else {
            continue;
        };
        let effective = auth.ceiling.conservative_with_advertisement(n);
        let projected = used.saturating_add(&req);
        if !projected.fits_within(&effective) {
            continue;
        }
        if spec.min_gpu_vram_mb > 0 {
            let gpu_ok = n.gpus.iter().any(|g| {
                g.free_vram_mb.min(effective.max_gpu_vram_mb).saturating_sub(used.gpu_vram_mb)
                    >= spec.min_gpu_vram_mb
                    && spec
                        .required_gpu_api
                        .as_deref()
                        .map(|api| g.apis.iter().any(|a| a.eq_ignore_ascii_case(api)))
                        .unwrap_or(true)
            });
            if !gpu_ok {
                continue;
            }
        }
        let verified_local = spec
            .input_cas_cid
            .as_deref()
            .map(|cid| n.verified_local_cas_cids.iter().any(|c| c == cid))
            .unwrap_or(false);
        let advertised_local = spec
            .input_cas_cid
            .as_deref()
            .map(|cid| n.advertised_cas_cids.iter().any(|c| c == cid))
            .unwrap_or(false);
        if spec.require_verified_cas_locality && spec.input_cas_cid.is_some() && !verified_local {
            continue;
        }

        let free_cpu = effective.max_cpu_cores.saturating_sub(used.cpu_cores);
        let mut score = (free_cpu as i64) * 10 + (n.shared_arena_mb as i64 / 64);
        if let Some(ref pref) = spec.preferred_region {
            if &n.region == pref {
                score += 500;
            }
        }
        if verified_local {
            score += 2000;
        } else if advertised_local {
            score += 200;
        }
        if spec.min_gpu_vram_mb > 0 {
            let free_vram = effective.max_gpu_vram_mb.saturating_sub(used.gpu_vram_mb) as i64;
            score += free_vram / 128;
        }
        candidates.push((n, score, verified_local));
    }

    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.node_id.cmp(&b.0.node_id)));
    let &(chosen, _, verified_local) = candidates
        .first()
        .ok_or_else(|| anyhow!("No eligible authorized mesh node satisfies workload '{}'", spec.workload_id))?;

    let authority = authorities.get(&chosen.node_id).ok_or_else(|| {
        anyhow!("Missing NodeCapacityAuthority for chosen node '{}'", chosen.node_id)
    })?;

    // Phase 1: Acquire durable Pending hold on the node-scoped capacity authority BEFORE voting!
    let hold = authority
        .try_hold_capacity_now(
            &group.group_id,
            &spec.workload_id,
            resource_key,
            chosen,
            req.clone(),
            hold_ttl_ms,
        )
        .await?;

    // Phase 2: Commit quorum-certified FencedLease using canonical 256-bit deterministic lease_id
    let next_fencing = group.max_fencing_epoch.get(resource_key).copied().unwrap_or(0) + 1;
    let lease_id = derive_deterministic_lease_id(
        &group.group_id,
        &spec.workload_id,
        &hold.reservation_key,
        resource_key,
        &chosen.node_id,
        next_fencing,
        &req,
    );
    let expires_at_ms = now.saturating_add(ttl_ms);
    let proposal = LeaseProposal {
        group_id: group.group_id.clone(),
        lease_id,
        resource_key: resource_key.to_string(),
        holder_node_id: chosen.node_id.clone(),
        workload_id: spec.workload_id.clone(),
        fencing_epoch: next_fencing,
        issued_at_ms: now,
        expires_at_ms,
    };

    let lease = match client
        .propose_and_commit_lease_with_quorum(group, peers, leader_id, &proposal, now)
        .await
    {
        Ok(l) => l,
        Err(err) => {
            // Only release Pending hold on confirmed StaleAuthority (no quorum commit); on ambiguous
            // QuorumUnavailable timeout, RETAIN the Pending hold until expiry or reconciliation!
            if matches!(
                err,
                crate::mesh::transport::ConsensusTransportError::StaleAuthority { .. }
            ) {
                let _ = authority
                    .release_reservation_now(
                        &group.group_id,
                        &spec.workload_id,
                        ReleaseProof::PreCommitRejected,
                    )
                    .await;
            }
            return Err(err.into());
        }
    };

    // Phase 3: Promote Pending hold -> Bound on the node-scoped capacity authority!
    authority
        .bind_committed_lease_now(group, &lease, Some(req))
        .await?;

    Ok(PlacementDecision {
        workload_id: spec.workload_id.clone(),
        selected_node_id: chosen.node_id.clone(),
        resource_key: resource_key.to_string(),
        verified_cas_local: verified_local,
        lease,
    })
}
