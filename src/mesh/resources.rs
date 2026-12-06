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
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use crate::db::Database;
use crate::execution::{BackendKind, EnforcementProfile, NodeCapabilities};
use crate::mesh::consensus::{
    verify_term_certificate_and_adoption, ClockSkewPolicy, CoordinationGroup, FencedLease,
    HostExecutionStopAttestation, LeaseProposal, LeaseResourceSpec, LocalFenceInstallReceipt,
    MembershipEpochConfig, SignedVote, TermCertificate, VerifiedGroupRecoverySnapshot, VoteRequest,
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
    /// Versioned, signed node execution capabilities (ADR-001 / ADR-002 / Prototype Step 1).
    /// Pure non-executing fabric nodes advertise empty `execution_backends: []`.
    #[serde(default)]
    pub capabilities: NodeCapabilities,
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
        self.capabilities.canonical_encode(&mut out);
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

/// Authoritative per-node reservation resource vector (backend-neutral across WASM, Containers, VMs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReservation {
    pub cpu_cores: u32,
    pub ram_mb: u64,
    pub gpu_vram_mb: u64,
    pub wasm_slots: u32,
    /// Backend-neutral execution slot reservations (`Wasm`, `Container`, `Vm`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub backend_slots: BTreeMap<BackendKind, u32>,
}

impl NodeReservation {
    pub fn saturating_add(&self, other: &Self) -> Self {
        let mut backend_slots = self.backend_slots.clone();
        for (k, v) in &other.backend_slots {
            let entry = backend_slots.entry(*k).or_insert(0);
            *entry = entry.saturating_add(*v);
        }
        Self {
            cpu_cores: self.cpu_cores.saturating_add(other.cpu_cores),
            ram_mb: self.ram_mb.saturating_add(other.ram_mb),
            gpu_vram_mb: self.gpu_vram_mb.saturating_add(other.gpu_vram_mb),
            wasm_slots: self.wasm_slots.saturating_add(other.wasm_slots),
            backend_slots,
        }
    }

    pub fn fits_within(&self, ceiling: &NodeCapacityCeiling) -> bool {
        if self.cpu_cores > ceiling.max_cpu_cores
            || self.ram_mb > ceiling.max_ram_mb
            || self.gpu_vram_mb > ceiling.max_gpu_vram_mb
            || self.wasm_slots > ceiling.max_wasm_slots
        {
            return false;
        }
        for (kind, needed) in &self.backend_slots {
            if *needed == 0 {
                continue;
            }
            let cap = ceiling.max_backend_slots.get(kind).copied().unwrap_or(0);
            if *needed > cap {
                return false;
            }
        }
        true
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
    /// Backend-neutral execution slot ceilings keyed by `BackendKind` (`Wasm`, `Container`, `Vm`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub max_backend_slots: BTreeMap<BackendKind, u32>,
}

impl NodeCapacityCeiling {
    pub fn conservative_with_advertisement(&self, adv: &NodeAdvertisement) -> Self {
        let adv_gpu = adv.gpus.iter().map(|g| g.free_vram_mb).max().unwrap_or(0);
        let mut max_backend_slots = BTreeMap::new();
        for (kind, cap) in &self.max_backend_slots {
            let adv_cap = adv.capabilities.slot_capacity_for(*kind);
            max_backend_slots.insert(*kind, (*cap).min(adv_cap));
        }
        Self {
            max_cpu_cores: self.max_cpu_cores.min(adv.available_cpu_cores),
            max_ram_mb: self.max_ram_mb.min(adv.available_ram_mb),
            max_gpu_vram_mb: self.max_gpu_vram_mb.min(adv_gpu),
            max_wasm_slots: self.max_wasm_slots.min(adv.wasm_slots),
            max_backend_slots,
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

/// Independently verified release proof required before freeing an active reservation prior to
/// conservative expiry (Milestone 4.1 & 4.1.1 — unverified caller assertions are never accepted).
#[derive(Clone)]
pub enum VerifiedReleaseProof<'a> {
    /// Quorum-backed pre-commit rejection for a `Pending` hold: supplies a verified higher-term
    /// `TermCertificate` (`higher_term_cert.term > rejected_term`, matching the durably bound
    /// `(group_id, pending_epoch, pending_slot)`) proving the quorum moved past `rejected_term`
    /// without adopting/committing the exact `pending_proposal_digest`.
    PreCommitRejected {
        rejected_term: u64,
        slot: u64,
        higher_term_cert: &'a TermCertificate,
        epoch_cfg: &'a MembershipEpochConfig,
    },
    /// Quorum-certified higher `fencing_epoch` lease within the SAME `(group_id, resource_key)`
    /// PLUS a host-signed `LocalFenceInstallReceipt` proving THIS physical host durably installed
    /// `installed_fencing_epoch >= superseding_lease.fencing_epoch` and revoked lower-epoch execution.
    FencingSuperseded {
        group: &'a CoordinationGroup,
        superseding_lease: &'a FencedLease,
        local_fence_receipt: &'a LocalFenceInstallReceipt,
    },
    /// Cryptographically signed host stop attestation verified against the authority's enrolled
    /// `host_ed25519_pubkey` and bound to the exact lease digest, holder, and fencing epoch.
    HostExecutionStopped(&'a HostExecutionStopAttestation),
}

/// Durable operation deduplication record persisted atomically in `sys_mesh_capacity_ops`
/// alongside capacity mutations (Milestone 4.1.1 P1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableCapacityOpRecord {
    pub op_key: String,
    pub node_id: String,
    pub group_id: String,
    pub coordinator_node_id: String,
    pub operation_id: String,
    pub payload_digest: String,
    pub response_json: String,
    pub created_at_ms: u64,
}

/// Caller-bound operation deduplication context for signed `CapacityRpc` calls.
#[derive(Debug, Clone, Copy)]
pub struct CapacityOpContext<'a> {
    pub coordinator_node_id: &'a str,
    pub operation_id: &'a str,
    pub payload_digest: &'a str,
}

/// Canonical, domain-separated 256-bit operation deduplication key (`NEXUS-CAP-OP-KEY-v1`)
/// binding `(node_id, group_id, coordinator_node_id, operation_id)`.
pub fn derive_capacity_op_key(
    node_id: &str,
    group_id: &str,
    coordinator_node_id: &str,
    operation_id: &str,
) -> String {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"NEXUS-CAP-OP-KEY-v1");
    for s in [node_id, group_id, coordinator_node_id, operation_id] {
        push_len_prefixed(&mut buf, s.as_bytes());
    }
    blake3::hash(&buf).to_hex().to_string()
}

/// Durable node-wide authority state persisted in `sys_mesh_node_authority_state` (Milestone 4.1 P0.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableNodeAuthorityState {
    pub node_id: String,
    pub revision: u64,
    pub blocked_reason: Option<String>,
    pub registered_groups: Vec<String>,
    pub updated_at_ms: u64,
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
    /// Pending consensus attempt identity durably bound before voting (Milestone 4.1.1 P1.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_slot: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_proposal_digest: Option<String>,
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

/// Authoritative node-owned durable capacity coordinator (`sys_mesh_node_authority_state` +
/// `sys_mesh_reservations`).
///
/// Architectural guarantees (Milestone 4.1):
/// - **Single-writer node authority:** One durable authority per physical `node_id`; all
///   independent coordinators (across processes and across coordination groups) admit, bind,
///   release, and reconcile capacity through this authority.
/// - **Atomic DB transactions:** Every mutating operation commits its conditional revision check,
///   durable recovery-block state, superseded rows, and new/updated reservation rows inside ONE
///   `BEGIN TRANSACTION; ... COMMIT TRANSACTION;` batch via `query_scoped_multi`.
/// - **Durable node-wide recovery blocking:** `blocked_reason` is persisted in
///   `sys_mesh_node_authority_state` (survives crashes/restarts) and can ONLY be cleared by a
///   complete cross-group reconciliation covering every registered and referenced group.
/// - **Fail-closed reads & defaults:** Defaults to `ClockSkewPolicy::Untrusted`; DB schema and
///   read errors always propagate (never silently treated as empty capacity).
#[derive(Clone)]
pub struct NodeCapacityAuthority {
    pub node_id: String,
    db: Arc<Database>,
    ceiling: NodeCapacityCeiling,
    clock_skew_policy: ClockSkewPolicy,
    /// Pinned Ed25519 public key of this physical resource host used to verify
    /// `HostExecutionStopAttestation` and `LocalFenceInstallReceipt` proofs.
    host_ed25519_pubkey: Option<String>,
    /// Locally enrolled `VoterNode` for this physical host. When present, `bind_committed_lease`
    /// resolves the authoritative active `MembershipEpochConfig` strictly from this voter's
    /// durable state rather than trusting a caller-supplied `CoordinationGroup` (Milestone 4.1.1.1).
    trusted_voter: Option<VoterNode>,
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
            host_ed25519_pubkey: None,
            trusted_voter: None,
        }
    }

    pub fn with_clock_skew_policy(mut self, policy: ClockSkewPolicy) -> Self {
        self.clock_skew_policy = policy;
        self
    }

    /// Pin this physical resource host's trusted Ed25519 public key and local `VoterNode` strictly
    /// from the locally enrolled `VoterNode`'s verified active `MembershipEpochConfig` for
    /// `(group_id, epoch)` (Milestone 4.1.1 P0.2 & 4.1.1.1).
    pub async fn with_trusted_host_from_voter(
        mut self,
        voter: &VoterNode,
        group_id: &str,
        epoch: u64,
    ) -> Result<Self> {
        if voter.node_id != self.node_id {
            anyhow::bail!(
                "Cannot pin host key for NodeCapacityAuthority '{}' from VoterNode '{}'",
                self.node_id,
                voter.node_id
            );
        }
        let cfg = voter.active_epoch_config(group_id, epoch).await?;
        let member = cfg.members.get(&self.node_id).ok_or_else(|| {
            anyhow!(
                "Host '{}' is not an enrolled member of locally trusted ('{}', epoch={})",
                self.node_id,
                group_id,
                epoch
            )
        })?;
        self.host_ed25519_pubkey = Some(member.ed25519_pubkey.clone());
        self.trusted_voter = Some(voter.clone());
        Ok(self)
    }

    /// Read durable node-wide recovery-block status directly from `sys_mesh_node_authority_state`.
    pub async fn durable_blocked_reason(&self) -> Result<Option<String>> {
        let _tx = self.db.lock_tx().await;
        let state = self.load_or_init_authority_state_locked(CoordinationGroup::now_ms()).await?;
        Ok(state.blocked_reason)
    }

    /// Fail-closed schema initialization: propagates any database DDL error.
    pub async fn ensure_tables(&self) -> Result<()> {
        self.db
            .client
            .query(
                "DEFINE TABLE IF NOT EXISTS sys_mesh_node_authority_state SCHEMALESS;\
                 DEFINE TABLE IF NOT EXISTS sys_mesh_reservations SCHEMALESS;\
                 DEFINE TABLE IF NOT EXISTS sys_mesh_capacity_ops SCHEMALESS;",
            )
            .await?
            .check()?;
        Ok(())
    }

    /// Durably register a coordination group authorized to consume capacity on this physical node
    /// so complete cross-group reconciliation discovers it even when zero reservation rows exist.
    pub async fn register_group(&self, group_id: &str) -> Result<()> {
        let now = CoordinationGroup::now_ms();
        let _tx = self.db.lock_tx().await;
        let mut state = self.load_or_init_authority_state_locked(now).await?;
        if state.registered_groups.iter().any(|g| g == group_id) {
            return Ok(());
        }
        let expected_rev = state.revision;
        state.registered_groups.push(group_id.to_string());
        state.registered_groups.sort();
        state.registered_groups.dedup();
        state.revision = expected_rev.saturating_add(1);
        state.updated_at_ms = now;
        self.commit_authority_tx_locked(expected_rev, &state, &[], false, None)
            .await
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

    async fn load_or_init_authority_state_locked(
        &self,
        now_ms: u64,
    ) -> Result<DurableNodeAuthorityState> {
        self.ensure_tables().await?;
        let mut resp = self
            .db
            .client
            .query("SELECT * FROM type::record('sys_mesh_node_authority_state', $id)")
            .bind(("id", self.node_id.clone()))
            .await?
            .check()?;
        let rows: Vec<serde_json::Value> = resp.take(0)?;
        if let Some(raw) = rows.first() {
            let st: DurableNodeAuthorityState = serde_json::from_value(raw.clone()).map_err(|e| {
                anyhow!(
                    "Corrupt durable node authority state for '{}': {}",
                    self.node_id,
                    e
                )
            })?;
            if st.node_id != self.node_id {
                anyhow::bail!(
                    "Misbound durable node authority state: expected '{}', got '{}'",
                    self.node_id,
                    st.node_id
                );
            }
            return Ok(st);
        }
        let init = DurableNodeAuthorityState {
            node_id: self.node_id.clone(),
            revision: 1,
            blocked_reason: None,
            registered_groups: Vec::new(),
            updated_at_ms: now_ms,
        };
        let val = serde_json::to_value(&init)?;
        self.db
            .client
            .query("CREATE type::record('sys_mesh_node_authority_state', $id) CONTENT $s;")
            .bind(("id", self.node_id.clone()))
            .bind(("s", val))
            .await?
            .check()?;
        Ok(init)
    }

    /// Load a durable capacity operation deduplication record by `op_key` (fail-closed on DB/decode errors).
    async fn load_capacity_op_locked(&self, op_key: &str) -> Result<Option<DurableCapacityOpRecord>> {
        self.ensure_tables().await?;
        let mut resp = self
            .db
            .client
            .query("SELECT * FROM type::record('sys_mesh_capacity_ops', $id)")
            .bind(("id", op_key.to_string()))
            .await?
            .check()?;
        let rows: Vec<serde_json::Value> = resp.take(0)?;
        if let Some(raw) = rows.first() {
            let rec: DurableCapacityOpRecord = serde_json::from_value(raw.clone()).map_err(|e| {
                anyhow!(
                    "Corrupt sys_mesh_capacity_ops record '{}' on node '{}': {}",
                    op_key,
                    self.node_id,
                    e
                )
            })?;
            Ok(Some(rec))
        } else {
            Ok(None)
        }
    }

    /// Check durable operation deduplication for `op_ctx` before executing a mutation.
    async fn check_capacity_op_dedup_locked(
        &self,
        group_id: &str,
        op_ctx: CapacityOpContext<'_>,
    ) -> Result<(String, Option<String>)> {
        if op_ctx.operation_id.trim().is_empty() {
            anyhow::bail!("SignedCapacityRequest requires a non-empty operation_id");
        }
        let op_key = derive_capacity_op_key(
            &self.node_id,
            group_id,
            op_ctx.coordinator_node_id,
            op_ctx.operation_id,
        );
        if let Some(existing) = self.load_capacity_op_locked(&op_key).await? {
            if existing.payload_digest != op_ctx.payload_digest
                || existing.group_id != group_id
                || existing.coordinator_node_id != op_ctx.coordinator_node_id
            {
                anyhow::bail!(
                    "Idempotency conflict on node '{}': operation_id '{}' reused with different payload",
                    self.node_id,
                    op_ctx.operation_id
                );
            }
            return Ok((op_key, Some(existing.response_json)));
        }
        Ok((op_key, None))
    }

    /// Atomically commit authority state (with durable conditional `revision == $expected_rev` CAS
    /// check, and optionally `blocked_reason == NONE/NULL` for admission & binding) PLUS all
    /// reservation record mutations PLUS optional durable operation deduplication record inside ONE
    /// `BEGIN TRANSACTION; ... COMMIT TRANSACTION;` batch via `query_scoped_multi`.
    async fn commit_authority_tx_locked(
        &self,
        expected_rev: u64,
        next_state: &DurableNodeAuthorityState,
        upserts: &[DurableReservationRecord],
        require_unblocked: bool,
        op_dedup: Option<&DurableCapacityOpRecord>,
    ) -> Result<()> {
        self.ensure_tables().await?;
        let mut sql = String::from("BEGIN TRANSACTION;\n");
        let mut binds: Vec<(String, nexus_db::Value)> =
            Vec::with_capacity(8 + upserts.len() * 2);

        let where_clause = if require_unblocked {
            "WHERE revision == $expected_rev AND (blocked_reason == NONE OR blocked_reason == NULL)"
        } else {
            "WHERE revision == $expected_rev"
        };
        let select_where = if require_unblocked {
            "WHERE node_id == $nid AND revision == $expected_rev AND (blocked_reason == NONE OR blocked_reason == NULL)"
        } else {
            "WHERE node_id == $nid AND revision == $expected_rev"
        };
        sql.push_str(&format!(
            "LET $cas = (SELECT * FROM sys_mesh_node_authority_state {});\n\
             IF array::len($cas) != 1 {{ THROW 'CAS_CONFLICT'; }};\n",
            select_where
        ));
        if let Some(op) = op_dedup {
            sql.push_str(
                "LET $dup = (SELECT * FROM sys_mesh_capacity_ops WHERE op_key == $op_key);\n\
                 IF array::len($dup) != 0 { THROW 'OP_DUPLICATE'; };\n",
            );
            binds.push(("op_key".into(), nexus_db::Value::String(op.op_key.clone())));
            binds.push(("op_val".into(), nexus_db::Value::from_json(&serde_json::to_value(op)?)));
        }
        sql.push_str(&format!(
            "UPDATE type::record('sys_mesh_node_authority_state', $nid) \
             SET revision = $next_rev, blocked_reason = $blocked, registered_groups = $groups, updated_at_ms = $now {};\n",
            where_clause
        ));
        binds.push(("nid".into(), nexus_db::Value::String(self.node_id.clone())));
        binds.push(("expected_rev".into(), nexus_db::Value::Int(expected_rev as i64)));
        binds.push(("next_rev".into(), nexus_db::Value::Int(next_state.revision as i64)));
        binds.push((
            "blocked".into(),
            match &next_state.blocked_reason {
                Some(r) => nexus_db::Value::String(r.clone()),
                None => nexus_db::Value::None,
            },
        ));
        binds.push((
            "groups".into(),
            nexus_db::Value::from_json(&serde_json::to_value(&next_state.registered_groups)?),
        ));
        binds.push(("now".into(), nexus_db::Value::Int(next_state.updated_at_ms as i64)));

        for (idx, rec) in upserts.iter().enumerate() {
            let rk_bind = format!("rk_{}", idx);
            let rv_bind = format!("rv_{}", idx);
            sql.push_str(&format!(
                "UPSERT type::record('sys_mesh_reservations', ${}) CONTENT ${};\n",
                rk_bind, rv_bind
            ));
            binds.push((rk_bind, nexus_db::Value::String(rec.reservation_key.clone())));
            binds.push((rv_bind, nexus_db::Value::from_json(&serde_json::to_value(rec)?)));
        }
        if op_dedup.is_some() {
            sql.push_str("CREATE type::record('sys_mesh_capacity_ops', $op_key) CONTENT $op_val;\n");
        }
        sql.push_str("COMMIT TRANSACTION;");

        let results = self
            .db
            .inner
            .query_scoped_multi("nexus", "system", &sql, binds)
            .map_err(|e| {
                anyhow!(
                    "Atomic NodeCapacityAuthority transaction failed on '{}' (expected_rev={}, require_unblocked={}): {}",
                    self.node_id,
                    expected_rev,
                    require_unblocked,
                    e
                )
            })?;
        for outcome in &results {
            if outcome.status != "OK" {
                anyhow::bail!(
                    "Atomic NodeCapacityAuthority statement failed on '{}': {:?}",
                    self.node_id,
                    outcome
                );
            }
        }
        Ok(())
    }

    async fn persist_durable_block_locked(&self, reason: String, now_ms: u64) -> Result<()> {
        let mut state = self.load_or_init_authority_state_locked(now_ms).await?;
        let expected_rev = state.revision;
        state.blocked_reason = Some(reason);
        state.revision = expected_rev.saturating_add(1);
        state.updated_at_ms = now_ms;
        self.commit_authority_tx_locked(expected_rev, &state, &[], false, None)
            .await
    }

    /// Fail-closed reservation read: propagates query and decoding errors (never `.unwrap_or_default()`!).
    async fn load_all_for_node_locked(&self) -> Result<Vec<DurableReservationRecord>> {
        self.ensure_tables().await?;
        let mut resp = self
            .db
            .client
            .query("SELECT * FROM sys_mesh_reservations WHERE node_id == $nid")
            .bind(("nid", self.node_id.clone()))
            .await?
            .check()?;
        let rows: Vec<serde_json::Value> = resp.take(0)?;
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

    fn validate_advertisement_for_node(
        &self,
        adv: &NodeAdvertisement,
        group: &CoordinationGroup,
        now_ms: u64,
    ) -> Result<()> {
        if adv.node_id != self.node_id {
            anyhow::bail!(
                "Advertisement node_id '{}' does not match NodeCapacityAuthority '{}'",
                adv.node_id,
                self.node_id
            );
        }
        if adv.group_id != group.group_id {
            anyhow::bail!(
                "Advertisement group_id '{}' does not match group '{}'",
                adv.group_id,
                group.group_id
            );
        }
        if adv.tombstone || !adv.healthy {
            anyhow::bail!(
                "Rejected unhealthy or tombstoned NodeAdvertisement for '{}'",
                self.node_id
            );
        }
        if now_ms >= adv.expires_at_ms {
            anyhow::bail!(
                "Rejected expired NodeAdvertisement for '{}' (expires_at_ms={} <= now={})",
                self.node_id,
                adv.expires_at_ms,
                now_ms
            );
        }
        let member = group.members.get(&self.node_id).ok_or_else(|| {
            anyhow!(
                "Node '{}' is not an authorized member of group '{}'",
                self.node_id,
                group.group_id
            )
        })?;
        if member.identity_id != adv.identity_id
            || member.org_id != adv.org_id
            || member.ed25519_pubkey != adv.ed25519_pubkey
        {
            anyhow::bail!(
                "Advertisement identity/org/pubkey mismatch for node '{}' against authorized membership",
                self.node_id
            );
        }
        if !adv.verify_signature_with_pubkey(&member.ed25519_pubkey) {
            anyhow::bail!(
                "Rejected NodeAdvertisement with invalid Ed25519 signature for '{}'",
                self.node_id
            );
        }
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
    /// capacity hold on this node using the authority's own wall clock, independently validating
    /// `adv` authenticity & freshness against `group`.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_hold_capacity_now(
        &self,
        group: &CoordinationGroup,
        workload_id: &str,
        resource_key: &str,
        adv: &NodeAdvertisement,
        req: NodeReservation,
        hold_ttl_ms: u64,
    ) -> Result<DurableReservationRecord> {
        let now = CoordinationGroup::now_ms();
        self.try_hold_capacity_internal(
            group,
            workload_id,
            resource_key,
            adv,
            req,
            now.saturating_add(hold_ttl_ms),
            now,
            None,
        )
        .await
    }

    /// Signed RPC entrypoint with atomic durable operation deduplication (Milestone 4.1.1 P1.1).
    #[allow(clippy::too_many_arguments)]
    pub async fn try_hold_capacity_with_op_now(
        &self,
        group: &CoordinationGroup,
        workload_id: &str,
        resource_key: &str,
        adv: &NodeAdvertisement,
        req: NodeReservation,
        hold_ttl_ms: u64,
        op_ctx: CapacityOpContext<'_>,
    ) -> Result<DurableReservationRecord> {
        let now = CoordinationGroup::now_ms();
        self.try_hold_capacity_internal(
            group,
            workload_id,
            resource_key,
            adv,
            req,
            now.saturating_add(hold_ttl_ms),
            now,
            Some(op_ctx),
        )
        .await
    }

    /// Deterministic clock entrypoint strictly for tests.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_hold_capacity_at_for_test(
        &self,
        group: &CoordinationGroup,
        workload_id: &str,
        resource_key: &str,
        adv: &NodeAdvertisement,
        req: NodeReservation,
        hold_expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<DurableReservationRecord> {
        self.try_hold_capacity_internal(
            group,
            workload_id,
            resource_key,
            adv,
            req,
            hold_expires_at_ms,
            now_ms,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_hold_capacity_internal(
        &self,
        group: &CoordinationGroup,
        workload_id: &str,
        resource_key: &str,
        adv: &NodeAdvertisement,
        req: NodeReservation,
        hold_expires_at_ms: u64,
        now_ms: u64,
        op_ctx: Option<CapacityOpContext<'_>>,
    ) -> Result<DurableReservationRecord> {
        self.require_trusted_clock()?;
        let group_id = &group.group_id;
        let _tx = self.db.lock_tx().await;

        // 0. Check durable operation deduplication BEFORE re-executing (prevents expired TryHold replay!).
        let op_key_opt = if let Some(ctx) = op_ctx {
            let (op_key, cached) = self.check_capacity_op_dedup_locked(group_id, ctx).await?;
            if let Some(json) = cached {
                let rec: DurableReservationRecord = serde_json::from_str(&json)?;
                return Ok(rec);
            }
            Some((op_key, ctx))
        } else {
            None
        };

        self.validate_advertisement_for_node(adv, group, now_ms)?;
        if hold_expires_at_ms <= now_ms {
            anyhow::bail!("Pending reservation hold_expires_at_ms must be in the future");
        }

        let mut auth_state = self.load_or_init_authority_state_locked(now_ms).await?;
        if let Some(ref reason) = auth_state.blocked_reason {
            anyhow::bail!(
                "NodeCapacityAuthority '{}' is durably blocked for recovery (fail-closed): {}",
                self.node_id,
                reason
            );
        }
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
                if let Some((op_key, ctx)) = op_key_opt {
                    let expected_rev = auth_state.revision;
                    auth_state.revision = expected_rev.saturating_add(1);
                    auth_state.updated_at_ms = now_ms;
                    let op_rec = DurableCapacityOpRecord {
                        op_key,
                        node_id: self.node_id.clone(),
                        group_id: group_id.clone(),
                        coordinator_node_id: ctx.coordinator_node_id.to_string(),
                        operation_id: ctx.operation_id.to_string(),
                        payload_digest: ctx.payload_digest.to_string(),
                        response_json: serde_json::to_string(existing)?,
                        created_at_ms: now_ms,
                    };
                    self.commit_authority_tx_locked(
                        expected_rev,
                        &auth_state,
                        &[],
                        true,
                        Some(&op_rec),
                    )
                    .await?;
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
            if rec.group_id == *group_id && rec.resource_key == resource_key {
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

        let expected_rev = auth_state.revision;
        if !auth_state.registered_groups.iter().any(|g| g == group_id) {
            auth_state.registered_groups.push(group_id.clone());
            auth_state.registered_groups.sort();
            auth_state.registered_groups.dedup();
        }
        auth_state.revision = expected_rev.saturating_add(1);
        auth_state.updated_at_ms = now_ms;

        let rec = DurableReservationRecord {
            reservation_key: rkey,
            group_id: group_id.clone(),
            workload_id: workload_id.to_string(),
            node_id: self.node_id.clone(),
            resource_key: resource_key.to_string(),
            requested: req,
            state: ReservationState::Pending,
            hold_expires_at_ms,
            pending_epoch: None,
            pending_slot: None,
            pending_proposal_digest: None,
            lease_id: None,
            lease_digest: None,
            fencing_epoch: None,
            qc_slot: None,
            lease_issued_at_ms: None,
            lease_expires_at_ms: None,
            updated_at_ms: now_ms,
        };
        let op_rec_opt = if let Some((op_key, ctx)) = op_key_opt {
            Some(DurableCapacityOpRecord {
                op_key,
                node_id: self.node_id.clone(),
                group_id: group_id.clone(),
                coordinator_node_id: ctx.coordinator_node_id.to_string(),
                operation_id: ctx.operation_id.to_string(),
                payload_digest: ctx.payload_digest.to_string(),
                response_json: serde_json::to_string(&rec)?,
                created_at_ms: now_ms,
            })
        } else {
            None
        };
        // Single atomic transaction: conditional revision + unblocked check + op dedup + reservation write!
        if let Err(err) = self
            .commit_authority_tx_locked(
                expected_rev,
                &auth_state,
                &[rec.clone()],
                true,
                op_rec_opt.as_ref(),
            )
            .await
        {
            if let Some(ref op_rec) = op_rec_opt {
                if let Some(existing) = self.load_capacity_op_locked(&op_rec.op_key).await? {
                    if existing.payload_digest == op_rec.payload_digest {
                        let cached: DurableReservationRecord =
                            serde_json::from_str(&existing.response_json)?;
                        return Ok(cached);
                    }
                    anyhow::bail!(
                        "Idempotency conflict on node '{}': operation_id '{}' raced with different payload",
                        self.node_id,
                        op_rec.operation_id
                    );
                }
            }
            return Err(err);
        }
        Ok(rec)
    }

    /// Durably bind the exact consensus proposal identity `(epoch, slot, proposal_digest)` to an
    /// active `Pending` reservation BEFORE consensus voting begins (Milestone 4.1.1 P1.2).
    pub async fn bind_pending_proposal_now(
        &self,
        group_id: &str,
        workload_id: &str,
        epoch: u64,
        slot: u64,
        proposal_digest: &str,
    ) -> Result<DurableReservationRecord> {
        self.bind_pending_proposal_internal(
            group_id,
            workload_id,
            epoch,
            slot,
            proposal_digest,
            CoordinationGroup::now_ms(),
        )
        .await
    }

    /// Deterministic clock entrypoint strictly for tests.
    pub async fn bind_pending_proposal_at_for_test(
        &self,
        group_id: &str,
        workload_id: &str,
        epoch: u64,
        slot: u64,
        proposal_digest: &str,
        now_ms: u64,
    ) -> Result<DurableReservationRecord> {
        self.bind_pending_proposal_internal(
            group_id,
            workload_id,
            epoch,
            slot,
            proposal_digest,
            now_ms,
        )
        .await
    }

    async fn bind_pending_proposal_internal(
        &self,
        group_id: &str,
        workload_id: &str,
        epoch: u64,
        slot: u64,
        proposal_digest: &str,
        now_ms: u64,
    ) -> Result<DurableReservationRecord> {
        self.require_trusted_clock()?;
        if epoch == 0 || slot == 0 || proposal_digest.trim().is_empty() {
            anyhow::bail!("Pending proposal binding requires epoch >= 1, slot >= 1, and non-empty digest");
        }
        let _tx = self.db.lock_tx().await;
        let mut auth_state = self.load_or_init_authority_state_locked(now_ms).await?;
        if let Some(ref reason) = auth_state.blocked_reason {
            anyhow::bail!(
                "NodeCapacityAuthority '{}' is durably blocked for recovery (fail-closed): {}",
                self.node_id,
                reason
            );
        }
        let records = self.load_all_for_node_locked().await?;
        let rkey = derive_reservation_key(group_id, workload_id);
        let mut rec = records
            .into_iter()
            .find(|r| r.reservation_key == rkey)
            .ok_or_else(|| {
                anyhow!(
                    "No Pending reservation ({}, {}) exists to bind proposal",
                    group_id,
                    workload_id
                )
            })?;
        if rec.state != ReservationState::Pending {
            anyhow::bail!(
                "Cannot bind pending proposal to reservation ({}, {}) in state {:?}",
                group_id,
                workload_id,
                rec.state
            );
        }
        if rec.pending_epoch.is_some()
            || rec.pending_slot.is_some()
            || rec.pending_proposal_digest.is_some()
        {
            if rec.pending_epoch == Some(epoch)
                && rec.pending_slot == Some(slot)
                && rec.pending_proposal_digest.as_deref() == Some(proposal_digest)
            {
                return Ok(rec);
            }
            anyhow::bail!(
                "Pending reservation ({}, {}) is already bound to a different consensus attempt (epoch={:?}, slot={:?})",
                group_id,
                workload_id,
                rec.pending_epoch,
                rec.pending_slot
            );
        }
        rec.pending_epoch = Some(epoch);
        rec.pending_slot = Some(slot);
        rec.pending_proposal_digest = Some(proposal_digest.to_string());
        rec.updated_at_ms = now_ms;

        let expected_rev = auth_state.revision;
        auth_state.revision = expected_rev.saturating_add(1);
        auth_state.updated_at_ms = now_ms;
        self.commit_authority_tx_locked(expected_rev, &auth_state, &[rec.clone()], true, None)
            .await?;
        Ok(rec)
    }

    /// Production entrypoint: atomically promote a `Pending` hold to `Bound` (and mark any
    /// superseded same-group reservations `Superseded`) in ONE database transaction.
    ///
    /// Fails closed unless this `NodeCapacityAuthority` is enrolled with a local `VoterNode`
    /// (`with_trusted_host_from_voter`) so production binding NEVER falls back to trusting an
    /// unverified caller-supplied `CoordinationGroup`!
    pub async fn bind_committed_lease_now(
        &self,
        group: &CoordinationGroup,
        lease: &FencedLease,
    ) -> Result<DurableReservationRecord> {
        self.bind_committed_lease_internal(group, lease, CoordinationGroup::now_ms(), None, true)
            .await
    }

    /// Signed RPC entrypoint with atomic durable operation deduplication (Milestone 4.1.1 P1.1).
    /// Fails closed unless this `NodeCapacityAuthority` is enrolled with a local `VoterNode`.
    pub async fn bind_committed_lease_with_op_now(
        &self,
        group: &CoordinationGroup,
        lease: &FencedLease,
        op_ctx: CapacityOpContext<'_>,
    ) -> Result<DurableReservationRecord> {
        self.bind_committed_lease_internal(
            group,
            lease,
            CoordinationGroup::now_ms(),
            Some(op_ctx),
            true,
        )
        .await
    }

    /// Deterministic clock entrypoint strictly for tests.
    pub async fn bind_committed_lease_at_for_test(
        &self,
        group: &CoordinationGroup,
        lease: &FencedLease,
        now_ms: u64,
    ) -> Result<DurableReservationRecord> {
        self.bind_committed_lease_internal(group, lease, now_ms, None, false)
            .await
    }

    async fn bind_committed_lease_internal(
        &self,
        group: &CoordinationGroup,
        lease: &FencedLease,
        now_ms: u64,
        op_ctx: Option<CapacityOpContext<'_>>,
        require_enrolled_voter: bool,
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
        let rkey = derive_reservation_key(&lease.group_id, &lease.workload_id);
        let Some(ref res_spec) = lease.requested_resources else {
            anyhow::bail!(
                "Committed lease '{}' is missing required quorum-certified requested_resources (legacy None bypass rejected)",
                lease.lease_id
            );
        };
        if res_spec.reservation_key != rkey {
            anyhow::bail!(
                "Lease '{}' requested_resources.reservation_key '{}' does not match derived '{}'",
                lease.lease_id,
                res_spec.reservation_key,
                rkey
            );
        }
        let lease_req = NodeReservation {
            cpu_cores: res_spec.cpu_cores,
            ram_mb: res_spec.ram_mb,
            gpu_vram_mb: res_spec.gpu_vram_mb,
            wasm_slots: res_spec.wasm_slots,
            backend_slots: res_spec.backend_slots.clone(),
        };

        // Production trust boundary: derive the authoritative active membership strictly from
        // this host's locally enrolled durable `VoterNode` (no untrusted fallback in production!).
        if let Some(ref voter) = self.trusted_voter {
            let active_cfg = voter
                .active_epoch_config(&lease.group_id, lease.qc.epoch)
                .await?;
            let locally_verified_group = CoordinationGroup::from_verified_epoch_config(
                &lease.group_id,
                lease.qc.epoch,
                active_cfg,
            );
            locally_verified_group.verify_qc(&lease.qc)?;
        } else if require_enrolled_voter {
            anyhow::bail!(
                "NodeCapacityAuthority '{}' is not enrolled with a local trusted VoterNode (call with_trusted_host_from_voter); refusing untrusted production BindLease fallback",
                self.node_id
            );
        } else {
            group.verify_qc(&lease.qc)?;
        }
        let digest = lease.canonical_digest();
        if lease.qc.proposal_hash != digest {
            anyhow::bail!("Lease QC proposal_hash does not match canonical lease digest");
        }

        let _tx = self.db.lock_tx().await;
        let op_key_opt = if let Some(ctx) = op_ctx {
            let (op_key, cached) = self.check_capacity_op_dedup_locked(&lease.group_id, ctx).await?;
            if let Some(json) = cached {
                let rec: DurableReservationRecord = serde_json::from_str(&json)?;
                return Ok(rec);
            }
            Some((op_key, ctx))
        } else {
            None
        };

        let mut auth_state = self.load_or_init_authority_state_locked(now_ms).await?;
        // Milestone 4.1.1 P0.1: Ordinary binding MUST fail closed while the durable authority is
        // blocked for recovery (even when an unexpired Pending hold exists!).
        if let Some(ref reason) = auth_state.blocked_reason {
            anyhow::bail!(
                "NodeCapacityAuthority '{}' is durably blocked for recovery; ordinary BindLease rejected: {}",
                self.node_id,
                reason
            );
        }
        let records = self.load_all_for_node_locked().await?;
        let existing_opt = records.iter().find(|r| r.reservation_key == rkey).cloned();

        // Exact idempotent retry on already-Bound reservation
        if let Some(ref existing) = existing_opt {
            if existing.state == ReservationState::Bound {
                if existing.lease_digest.as_deref() == Some(digest.as_str())
                    && existing.fencing_epoch == Some(lease.fencing_epoch)
                    && existing.resource_key == lease.resource_key
                    && existing.requested == lease_req
                {
                    if let Some((op_key, ctx)) = op_key_opt {
                        let expected_rev = auth_state.revision;
                        auth_state.revision = expected_rev.saturating_add(1);
                        auth_state.updated_at_ms = now_ms;
                        let op_rec = DurableCapacityOpRecord {
                            op_key,
                            node_id: self.node_id.clone(),
                            group_id: lease.group_id.clone(),
                            coordinator_node_id: ctx.coordinator_node_id.to_string(),
                            operation_id: ctx.operation_id.to_string(),
                            payload_digest: ctx.payload_digest.to_string(),
                            response_json: serde_json::to_string(existing)?,
                            created_at_ms: now_ms,
                        };
                        self.commit_authority_tx_locked(
                            expected_rev,
                            &auth_state,
                            &[],
                            true,
                            Some(&op_rec),
                        )
                        .await?;
                    }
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

        let had_active_hold = match existing_opt {
            Some(ref ex) if ex.state == ReservationState::Pending => {
                if ex.resource_key != lease.resource_key || ex.requested != lease_req {
                    anyhow::bail!(
                        "Committed lease '{}' resource_key/capacity conflicts with Pending hold",
                        lease.lease_id
                    );
                }
                now_ms < ex.hold_expires_at_ms
            }
            _ => false,
        };

        // Check supersession strictly within SAME `(group_id, resource_key)`, and re-validate
        // capacity whenever the Pending hold had already expired or was missing.
        let mut upserts: Vec<DurableReservationRecord> = Vec::new();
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
                    let mut sup = rec.clone();
                    sup.state = ReservationState::Superseded;
                    sup.updated_at_ms = now_ms;
                    upserts.push(sup);
                    continue;
                } else {
                    let reason = format!(
                        "Late/conflicting lease '{}' (epoch={}) conflicts with active ({}, '{}') epoch={}",
                        lease.lease_id, lease.fencing_epoch, rec.group_id, rec.resource_key, prev_ep
                    );
                    self.persist_durable_block_locked(reason.clone(), now_ms).await?;
                    anyhow::bail!("{}", reason);
                }
            }
            other_used = other_used.saturating_add(&rec.requested);
        }

        if !had_active_hold {
            let projected = other_used.saturating_add(&lease_req);
            if !projected.fits_within(&self.ceiling) {
                let reason = format!(
                    "Late-committed lease '{}' (workload='{}') exceeds node '{}' capacity ceiling {:?} (projected {:?})",
                    lease.lease_id, lease.workload_id, self.node_id, self.ceiling, projected
                );
                self.persist_durable_block_locked(reason.clone(), now_ms).await?;
                anyhow::bail!("{}", reason);
            }
        }

        let bound = DurableReservationRecord {
            reservation_key: rkey,
            group_id: lease.group_id.clone(),
            workload_id: lease.workload_id.clone(),
            node_id: self.node_id.clone(),
            resource_key: lease.resource_key.clone(),
            requested: lease_req,
            state: ReservationState::Bound,
            hold_expires_at_ms: lease.expires_at_ms,
            pending_epoch: None,
            pending_slot: None,
            pending_proposal_digest: None,
            lease_id: Some(lease.lease_id.clone()),
            lease_digest: Some(digest),
            fencing_epoch: Some(lease.fencing_epoch),
            qc_slot: Some(lease.qc.slot),
            lease_issued_at_ms: Some(lease.issued_at_ms),
            lease_expires_at_ms: Some(lease.expires_at_ms),
            updated_at_ms: now_ms,
        };
        upserts.push(bound.clone());

        let expected_rev = auth_state.revision;
        if !auth_state.registered_groups.iter().any(|g| g == &lease.group_id) {
            auth_state.registered_groups.push(lease.group_id.clone());
            auth_state.registered_groups.sort();
            auth_state.registered_groups.dedup();
        }
        auth_state.revision = expected_rev.saturating_add(1);
        auth_state.updated_at_ms = now_ms;

        let op_rec_opt = if let Some((op_key, ctx)) = op_key_opt {
            Some(DurableCapacityOpRecord {
                op_key,
                node_id: self.node_id.clone(),
                group_id: lease.group_id.clone(),
                coordinator_node_id: ctx.coordinator_node_id.to_string(),
                operation_id: ctx.operation_id.to_string(),
                payload_digest: ctx.payload_digest.to_string(),
                response_json: serde_json::to_string(&bound)?,
                created_at_ms: now_ms,
            })
        } else {
            None
        };

        // Single atomic DB transaction: unblocked + revision CAS + op dedup + supersession + Bound record!
        if let Err(err) = self
            .commit_authority_tx_locked(
                expected_rev,
                &auth_state,
                &upserts,
                true,
                op_rec_opt.as_ref(),
            )
            .await
        {
            if let Some(ref op_rec) = op_rec_opt {
                if let Some(existing) = self.load_capacity_op_locked(&op_rec.op_key).await? {
                    if existing.payload_digest == op_rec.payload_digest {
                        let cached: DurableReservationRecord =
                            serde_json::from_str(&existing.response_json)?;
                        return Ok(cached);
                    }
                    anyhow::bail!(
                        "Idempotency conflict on node '{}': operation_id '{}' raced with different payload",
                        self.node_id,
                        op_rec.operation_id
                    );
                }
            }
            return Err(err);
        }
        Ok(bound)
    }

    /// Production entrypoint: release a reservation strictly upon independently verified evidence.
    pub async fn release_reservation_now(
        &self,
        group_id: &str,
        workload_id: &str,
        proof: VerifiedReleaseProof<'_>,
    ) -> Result<bool> {
        self.release_reservation_internal(
            group_id,
            workload_id,
            proof,
            CoordinationGroup::now_ms(),
            None,
        )
        .await
    }

    /// Signed RPC entrypoint with atomic durable operation deduplication (Milestone 4.1.1 P1.1).
    pub async fn release_reservation_with_op_now(
        &self,
        group_id: &str,
        workload_id: &str,
        proof: VerifiedReleaseProof<'_>,
        op_ctx: CapacityOpContext<'_>,
    ) -> Result<bool> {
        self.release_reservation_internal(
            group_id,
            workload_id,
            proof,
            CoordinationGroup::now_ms(),
            Some(op_ctx),
        )
        .await
    }

    /// Deterministic clock entrypoint strictly for tests.
    pub async fn release_reservation_at_for_test(
        &self,
        group_id: &str,
        workload_id: &str,
        proof: VerifiedReleaseProof<'_>,
        now_ms: u64,
    ) -> Result<bool> {
        self.release_reservation_internal(group_id, workload_id, proof, now_ms, None)
            .await
    }

    async fn release_reservation_internal(
        &self,
        group_id: &str,
        workload_id: &str,
        proof: VerifiedReleaseProof<'_>,
        now_ms: u64,
        op_ctx: Option<CapacityOpContext<'_>>,
    ) -> Result<bool> {
        self.require_trusted_clock()?;
        let _tx = self.db.lock_tx().await;
        let op_key_opt = if let Some(ctx) = op_ctx {
            let (op_key, cached) = self.check_capacity_op_dedup_locked(group_id, ctx).await?;
            if let Some(json) = cached {
                let res: bool = serde_json::from_str(&json)?;
                return Ok(res);
            }
            Some((op_key, ctx))
        } else {
            None
        };

        let mut auth_state = self.load_or_init_authority_state_locked(now_ms).await?;
        let records = self.load_all_for_node_locked().await?;
        let rkey = derive_reservation_key(group_id, workload_id);
        let Some(mut rec) = records.into_iter().find(|r| r.reservation_key == rkey) else {
            return Ok(false);
        };
        match rec.state {
            ReservationState::Released
            | ReservationState::Expired
            | ReservationState::Superseded => {
                if let Some((op_key, ctx)) = op_key_opt {
                    let expected_rev = auth_state.revision;
                    auth_state.revision = expected_rev.saturating_add(1);
                    auth_state.updated_at_ms = now_ms;
                    let op_rec = DurableCapacityOpRecord {
                        op_key,
                        node_id: self.node_id.clone(),
                        group_id: group_id.to_string(),
                        coordinator_node_id: ctx.coordinator_node_id.to_string(),
                        operation_id: ctx.operation_id.to_string(),
                        payload_digest: ctx.payload_digest.to_string(),
                        response_json: serde_json::to_string(&true)?,
                        created_at_ms: now_ms,
                    };
                    self.commit_authority_tx_locked(
                        expected_rev,
                        &auth_state,
                        &[],
                        false,
                        Some(&op_rec),
                    )
                    .await?;
                }
                return Ok(true);
            }
            ReservationState::Pending => match proof {
                VerifiedReleaseProof::PreCommitRejected {
                    rejected_term,
                    slot,
                    higher_term_cert,
                    epoch_cfg,
                } => {
                    // Milestone 4.1.1 P1.2: Require the Pending hold to have its exact consensus
                    // attempt `(pending_epoch, pending_slot, pending_proposal_digest)` durably bound,
                    // and verify the higher-term certificate matches that exact attempt and proves
                    // the quorum did NOT adopt that exact pending proposal!
                    let (Some(pending_epoch), Some(pending_slot), Some(ref pending_digest)) = (
                        rec.pending_epoch,
                        rec.pending_slot,
                        &rec.pending_proposal_digest,
                    ) else {
                        anyhow::bail!(
                            "Cannot release Pending hold ({}, {}) via PreCommitRejected: pending proposal identity was never durably bound before voting",
                            group_id,
                            workload_id
                        );
                    };
                    if higher_term_cert.group_id != group_id
                        || higher_term_cert.epoch != pending_epoch
                        || slot != pending_slot
                        || higher_term_cert.term <= rejected_term
                        || higher_term_cert.from_slot > pending_slot
                    {
                        anyhow::bail!(
                            "PreCommitRejected certificate (group='{}', epoch={}, term={}, from_slot={}) does not match bound Pending attempt (group='{}', epoch={}, slot={}, rejected_term={})",
                            higher_term_cert.group_id,
                            higher_term_cert.epoch,
                            higher_term_cert.term,
                            higher_term_cert.from_slot,
                            group_id,
                            pending_epoch,
                            pending_slot,
                            rejected_term
                        );
                    }
                    let adopted = verify_term_certificate_and_adoption(
                        higher_term_cert,
                        epoch_cfg,
                        pending_slot,
                    )?;
                    if let Some(ref adopted_prop) = adopted {
                        if adopted_prop.canonical_digest()? == *pending_digest {
                            anyhow::bail!(
                                "Cannot release Pending hold ({}, {}): quorum TermCertificate adopted exact pending proposal '{}' at slot {}",
                                group_id,
                                workload_id,
                                pending_digest,
                                pending_slot
                            );
                        }
                    }
                    rec.state = ReservationState::Released;
                    rec.updated_at_ms = now_ms;
                }
                _ => {
                    anyhow::bail!(
                        "Pending hold ({}, {}) requires quorum-backed VerifiedReleaseProof::PreCommitRejected",
                        group_id,
                        workload_id
                    );
                }
            },
            ReservationState::Bound => {
                let issued = rec.lease_issued_at_ms.unwrap_or(0);
                let expires = rec.lease_expires_at_ms.unwrap_or(0);
                let reclaim_at = self.conservative_reclaim_at_ms(issued, expires)?;
                if now_ms < reclaim_at {
                    let Some(ref host_pk) = self.host_ed25519_pubkey else {
                        anyhow::bail!(
                            "NodeCapacityAuthority '{}' has no enrolled trusted host_ed25519_pubkey; early Bound capacity reclamation rejected",
                            self.node_id
                        );
                    };
                    match proof {
                        VerifiedReleaseProof::HostExecutionStopped(att) => {
                            att.verify_with_host_pubkey(host_pk)?;
                            if att.node_id != self.node_id
                                || att.group_id != rec.group_id
                                || att.workload_id != rec.workload_id
                                || att.resource_key != rec.resource_key
                                || Some(att.lease_id.as_str()) != rec.lease_id.as_deref()
                                || Some(att.lease_digest.as_str()) != rec.lease_digest.as_deref()
                                || Some(att.fencing_epoch) != rec.fencing_epoch
                            {
                                anyhow::bail!(
                                    "HostExecutionStopAttestation does not match Bound reservation ({}, {})",
                                    group_id,
                                    workload_id
                                );
                            }
                        }
                        VerifiedReleaseProof::FencingSuperseded {
                            group,
                            superseding_lease,
                            local_fence_receipt,
                        } => {
                            // 1. Verify superseding lease QC & higher fencing epoch in SAME (group_id, resource_key)
                            if group.group_id != rec.group_id
                                || superseding_lease.group_id != rec.group_id
                                || superseding_lease.resource_key != rec.resource_key
                                || superseding_lease.fencing_epoch <= rec.fencing_epoch.unwrap_or(0)
                            {
                                anyhow::bail!(
                                    "FencingSuperseded proof does not supersede ({}, '{}', epoch={:?})",
                                    rec.group_id,
                                    rec.resource_key,
                                    rec.fencing_epoch
                                );
                            }
                            group.verify_qc(&superseding_lease.qc)?;
                            let sup_digest = superseding_lease.canonical_digest();
                            if superseding_lease.qc.proposal_hash != sup_digest {
                                anyhow::bail!(
                                    "FencingSuperseded lease QC proposal_hash mismatch"
                                );
                            }
                            // 2. Milestone 4.1.1 P0.3: Verify THIS host's LocalFenceInstallReceipt
                            //    proving this physical node durably installed the higher fence!
                            local_fence_receipt.verify_with_host_pubkey(host_pk)?;
                            if local_fence_receipt.node_id != self.node_id
                                || local_fence_receipt.group_id != rec.group_id
                                || local_fence_receipt.resource_key != rec.resource_key
                                || local_fence_receipt.superseding_lease_id != superseding_lease.lease_id
                                || local_fence_receipt.superseding_lease_digest != sup_digest
                                || local_fence_receipt.installed_fencing_epoch
                                    < superseding_lease.fencing_epoch
                            {
                                anyhow::bail!(
                                    "LocalFenceInstallReceipt does not prove node '{}' installed superseding fence for ({}, '{}', epoch={})",
                                    self.node_id,
                                    rec.group_id,
                                    rec.resource_key,
                                    superseding_lease.fencing_epoch
                                );
                            }
                        }
                        VerifiedReleaseProof::PreCommitRejected { .. } => {
                            anyhow::bail!(
                                "PreCommitRejected cannot release an active Bound reservation ({}, {}) before conservative reclaim deadline {}",
                                group_id,
                                workload_id,
                                reclaim_at
                            );
                        }
                    }
                }
                rec.state = ReservationState::Released;
                rec.updated_at_ms = now_ms;
            }
        }

        let expected_rev = auth_state.revision;
        auth_state.revision = expected_rev.saturating_add(1);
        auth_state.updated_at_ms = now_ms;
        let op_rec_opt = if let Some((op_key, ctx)) = op_key_opt {
            Some(DurableCapacityOpRecord {
                op_key,
                node_id: self.node_id.clone(),
                group_id: group_id.to_string(),
                coordinator_node_id: ctx.coordinator_node_id.to_string(),
                operation_id: ctx.operation_id.to_string(),
                payload_digest: ctx.payload_digest.to_string(),
                response_json: serde_json::to_string(&true)?,
                created_at_ms: now_ms,
            })
        } else {
            None
        };
        if let Err(err) = self
            .commit_authority_tx_locked(
                expected_rev,
                &auth_state,
                &[rec],
                false,
                op_rec_opt.as_ref(),
            )
            .await
        {
            if let Some(ref op_rec) = op_rec_opt {
                if let Some(existing) = self.load_capacity_op_locked(&op_rec.op_key).await? {
                    if existing.payload_digest == op_rec.payload_digest {
                        let cached: bool = serde_json::from_str(&existing.response_json)?;
                        return Ok(cached);
                    }
                    anyhow::bail!(
                        "Idempotency conflict on node '{}': operation_id '{}' raced with different payload",
                        self.node_id,
                        op_rec.operation_id
                    );
                }
            }
            return Err(err);
        }
        Ok(true)
    }

    /// Authoritative node-wide cross-group reconciliation (Milestone 4.1.1 P0.4).
    ///
    /// Accepts ONLY opaque, non-forgeable `VerifiedGroupRecoverySnapshot`s built from complete,
    /// locally voter-anchored durable decision histories — never arbitrary `CoordinationGroup`
    /// objects or partial in-memory views!
    pub async fn reconcile_all_groups_now(
        &self,
        snapshots: &[VerifiedGroupRecoverySnapshot],
    ) -> Result<ReconciliationReport> {
        self.reconcile_all_groups_internal(snapshots, CoordinationGroup::now_ms())
            .await
    }

    /// Deterministic clock entrypoint strictly for tests.
    pub async fn reconcile_all_groups_at_for_test(
        &self,
        snapshots: &[VerifiedGroupRecoverySnapshot],
        now_ms: u64,
    ) -> Result<ReconciliationReport> {
        self.reconcile_all_groups_internal(snapshots, now_ms).await
    }

    async fn reconcile_all_groups_internal(
        &self,
        snapshots: &[VerifiedGroupRecoverySnapshot],
        now_ms: u64,
    ) -> Result<ReconciliationReport> {
        self.require_trusted_clock()?;
        let mut report = ReconciliationReport::default();

        let _tx = self.db.lock_tx().await;
        let mut auth_state = self.load_or_init_authority_state_locked(now_ms).await?;
        let mut records = self.load_all_for_node_locked().await?;

        // 1. Independently verify cross-group completeness across ALL registered & referenced groups!
        let mut required_groups: HashSet<String> =
            auth_state.registered_groups.iter().cloned().collect();
        for rec in &records {
            required_groups.insert(rec.group_id.clone());
        }
        let mut supplied_by_id: HashMap<&str, &VerifiedGroupRecoverySnapshot> = HashMap::new();
        for snap in snapshots {
            supplied_by_id.insert(snap.group_id(), snap);
        }
        let mut missing_groups: Vec<String> = required_groups
            .iter()
            .filter(|gid| !supplied_by_id.contains_key(gid.as_str()))
            .cloned()
            .collect();
        missing_groups.sort();
        if !missing_groups.is_empty() {
            let reason = format!(
                "Incomplete node-wide reconciliation on '{}': missing required verified snapshot(s) {:?}",
                self.node_id, missing_groups
            );
            self.persist_durable_block_locked(reason.clone(), now_ms).await?;
            report.blocked_for_recovery = true;
            report.block_reason = Some(reason);
            return Ok(report);
        }

        // Collect all committed leases targeting this physical node across ALL verified snapshots
        let mut committed_leases: Vec<(&VerifiedGroupRecoverySnapshot, &FencedLease)> = Vec::new();
        let mut committed_keys: HashSet<String> = HashSet::new();
        for snap in snapshots {
            for lease in snap.committed_leases() {
                if lease.holder_node_id == self.node_id && lease.group_id == snap.group_id() {
                    committed_keys.insert(derive_reservation_key(&lease.group_id, &lease.workload_id));
                    committed_leases.push((snap, lease));
                }
            }
        }

        let mut modified_keys: HashSet<String> = HashSet::new();

        // 2. Reap expired Pending holds (unbacked by committed lease) & expired Bound reservations
        for rec in &mut records {
            match rec.state {
                ReservationState::Pending => {
                    if now_ms >= rec.hold_expires_at_ms
                        && !committed_keys.contains(&rec.reservation_key)
                    {
                        rec.state = ReservationState::Expired;
                        rec.updated_at_ms = now_ms;
                        modified_keys.insert(rec.reservation_key.clone());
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
                        modified_keys.insert(rec.reservation_key.clone());
                        report.expired_bound += 1;
                    }
                }
                _ => {}
            }
        }

        // 3. Reconcile every unexpired committed lease across ALL verified snapshots strictly from
        //    its QC-verified `requested_resources`!
        for (snap, lease) in committed_leases {
            let reclaim_at =
                self.conservative_reclaim_at_ms(lease.issued_at_ms, lease.expires_at_ms)?;
            if now_ms >= reclaim_at {
                continue;
            }
            if snap.verify_lease_qc(lease).is_err() {
                let reason = format!(
                    "Invalid QC on committed lease '{}' during node-wide reconciliation",
                    lease.lease_id
                );
                self.persist_durable_block_locked(reason.clone(), now_ms).await?;
                report.blocked_for_recovery = true;
                report.block_reason = Some(reason);
                return Ok(report);
            }

            let rkey = derive_reservation_key(&lease.group_id, &lease.workload_id);
            let digest = lease.canonical_digest();
            let Some(ref res_spec) = lease.requested_resources else {
                let reason = format!(
                    "Committed lease '{}' (workload='{}') lacks quorum-certified requested_resources; cannot safely reconstruct capacity",
                    lease.lease_id, lease.workload_id
                );
                self.persist_durable_block_locked(reason.clone(), now_ms).await?;
                report.blocked_for_recovery = true;
                report.block_reason = Some(reason);
                return Ok(report);
            };
            if res_spec.reservation_key != rkey {
                let reason = format!(
                    "Committed lease '{}' requested_resources.reservation_key mismatch",
                    lease.lease_id
                );
                self.persist_durable_block_locked(reason.clone(), now_ms).await?;
                report.blocked_for_recovery = true;
                report.block_reason = Some(reason);
                return Ok(report);
            }
            let lease_req = NodeReservation {
                cpu_cores: res_spec.cpu_cores,
                ram_mb: res_spec.ram_mb,
                gpu_vram_mb: res_spec.gpu_vram_mb,
                wasm_slots: res_spec.wasm_slots,
                backend_slots: res_spec.backend_slots.clone(),
            };

            let existing_idx = records.iter().position(|r| r.reservation_key == rkey);
            let already_bound = existing_idx
                .map(|i| {
                    records[i].state == ReservationState::Bound
                        && records[i].lease_digest.as_deref() == Some(digest.as_str())
                        && records[i].requested == lease_req
                })
                .unwrap_or(false);
            if already_bound {
                continue;
            }
            let was_pending = existing_idx
                .map(|i| records[i].state == ReservationState::Pending)
                .unwrap_or(false);

            // Supersede lower-epoch reservations in SAME `(group_id, resource_key)` only
            for rec in &mut records {
                if rec.reservation_key == rkey {
                    continue;
                }
                if !self.is_record_active(rec, now_ms)? {
                    continue;
                }
                if rec.group_id == lease.group_id
                    && rec.resource_key == lease.resource_key
                    && lease.fencing_epoch > rec.fencing_epoch.unwrap_or(0)
                {
                    rec.state = ReservationState::Superseded;
                    rec.updated_at_ms = now_ms;
                    modified_keys.insert(rec.reservation_key.clone());
                    report.superseded_bound += 1;
                }
            }

            let bound = DurableReservationRecord {
                reservation_key: rkey.clone(),
                group_id: lease.group_id.clone(),
                workload_id: lease.workload_id.clone(),
                node_id: self.node_id.clone(),
                resource_key: lease.resource_key.clone(),
                requested: lease_req,
                state: ReservationState::Bound,
                hold_expires_at_ms: lease.expires_at_ms,
                pending_epoch: None,
                pending_slot: None,
                pending_proposal_digest: None,
                lease_id: Some(lease.lease_id.clone()),
                lease_digest: Some(digest),
                fencing_epoch: Some(lease.fencing_epoch),
                qc_slot: Some(lease.qc.slot),
                lease_issued_at_ms: Some(lease.issued_at_ms),
                lease_expires_at_ms: Some(lease.expires_at_ms),
                updated_at_ms: now_ms,
            };
            modified_keys.insert(rkey);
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

        // 4. Verify TOTAL cross-group active capacity across ALL groups fits within authoritative ceiling!
        let mut total_active = NodeReservation::default();
        for rec in &records {
            if self.is_record_active(rec, now_ms)? {
                total_active = total_active.saturating_add(&rec.requested);
            }
        }
        if !total_active.fits_within(&self.ceiling) {
            let reason = format!(
                "Node-wide active capacity {:?} exceeds ceiling {:?} on '{}' after reconciliation",
                total_active, self.ceiling, self.node_id
            );
            self.persist_durable_block_locked(reason.clone(), now_ms).await?;
            report.blocked_for_recovery = true;
            report.block_reason = Some(reason);
            return Ok(report);
        }

        // 5. Atomically persist ALL reconciled reservation records + clear durable block in ONE DB tx!
        let upserts: Vec<DurableReservationRecord> = records
            .into_iter()
            .filter(|r| modified_keys.contains(&r.reservation_key))
            .collect();
        let expected_rev = auth_state.revision;
        for snap in snapshots {
            if !auth_state.registered_groups.iter().any(|x| x == snap.group_id()) {
                auth_state.registered_groups.push(snap.group_id().to_string());
            }
        }
        auth_state.registered_groups.sort();
        auth_state.registered_groups.dedup();
        auth_state.blocked_reason = None;
        auth_state.revision = expected_rev.saturating_add(1);
        auth_state.updated_at_ms = now_ms;
        self.commit_authority_tx_locked(expected_rev, &auth_state, &upserts, false, None)
            .await?;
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
#[deprecated(note = "Coordinator-local legacy ledger; use NodeCapacityAuthority for production scheduling")]
#[derive(Debug, Clone, Default)]
pub struct ReservationLedger {
    /// Active reservations keyed by `workload_id` -> `(node_id, NodeReservation)`.
    active: HashMap<String, (String, NodeReservation)>,
}

#[allow(deprecated)]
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
    /// Optional required execution backend (`Wasm`, `Container`, `Vm`). When `Some(kind)`,
    /// pure non-executing fabric nodes and nodes lacking that backend are never eligible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_backend: Option<BackendKind>,
    /// Optional minimum per-dimension enforcement profile required by this workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_enforcement: Option<EnforcementProfile>,
    /// Execution slots required on `required_backend` (defaults to 1 when `required_backend` is `Some`).
    #[serde(default)]
    pub required_backend_slots: u32,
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
#[allow(clippy::too_many_arguments, deprecated)]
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
        requested_resources: None,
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
            backend_slots: BTreeMap::new(),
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
    let mut backend_slots = BTreeMap::new();
    if let Some(kind) = spec.required_backend {
        let slots = spec.required_backend_slots.max(1);
        backend_slots.insert(kind, slots);
    }
    let req = NodeReservation {
        cpu_cores: spec.min_cpu_cores,
        ram_mb: spec.min_ram_mb,
        gpu_vram_mb: spec.min_gpu_vram_mb,
        wasm_slots: spec.required_wasm_slots,
        backend_slots,
    };

    // Fast idempotent retry check:
    // 1. If `(group_id, workload_id)` is ALREADY `Bound` on any authority and backed by an active
    //    committed lease in `group`, return it without re-voting.
    // 2. Milestone 4.1 P1.1 (Commit-Before-Bind Recovery): if `(group_id, workload_id)` is still
    //    `Pending` on an authority, check whether consensus ALREADY committed a matching
    //    `FencedLease` in `group.active_leases` — if so, finish binding that original committed
    //    lease (preserving its original `fencing_epoch`) instead of starting a new vote/epoch!
    for (nid, auth) in authorities {
        if let Some(existing) = auth.get_reservation(&group.group_id, &spec.workload_id).await? {
            match existing.state {
                ReservationState::Bound => {
                    if existing.resource_key != resource_key || existing.requested != req {
                        anyhow::bail!(
                            "Conflicting retry for already-Bound workload '{}' on node '{}'",
                            spec.workload_id,
                            nid
                        );
                    }
                    if let Some(active_lease) = group.active_leases.get(resource_key) {
                        if existing.lease_digest.as_deref()
                            == Some(active_lease.canonical_digest().as_str())
                        {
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
                ReservationState::Pending => {
                    if existing.resource_key != resource_key || existing.requested != req {
                        anyhow::bail!(
                            "Conflicting retry for Pending workload '{}' on node '{}'",
                            spec.workload_id,
                            nid
                        );
                    }
                    if let Some(active_lease) = group.active_leases.get(resource_key).cloned() {
                        let matches_pending = active_lease.group_id == group.group_id
                            && active_lease.workload_id == spec.workload_id
                            && active_lease.holder_node_id == *nid
                            && active_lease
                                .requested_resources
                                .as_ref()
                                .map(|r| {
                                    r.reservation_key == existing.reservation_key
                                        && r.cpu_cores == req.cpu_cores
                                        && r.ram_mb == req.ram_mb
                                        && r.gpu_vram_mb == req.gpu_vram_mb
                                        && r.wasm_slots == req.wasm_slots
                                })
                                .unwrap_or(false);
                        if matches_pending {
                            auth.bind_committed_lease_now(group, &active_lease).await?;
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
                                lease: active_lease,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut candidates: Vec<(&NodeAdvertisement, i64, bool)> = Vec::new();
    for n in crdt.nodes.values() {
        if !n.healthy || n.tombstone || now >= n.expires_at_ms || n.org_id != spec.required_org_id {
            continue;
        }
        if let Some(req_backend) = spec.required_backend {
            if !n
                .capabilities
                .supports_backend(req_backend, spec.min_enforcement.as_ref())
            {
                continue;
            }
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
        if auth.durable_blocked_reason().await?.is_some() {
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
            group,
            &spec.workload_id,
            resource_key,
            chosen,
            req.clone(),
            hold_ttl_ms,
        )
        .await?;

    // Phase 2: Commit quorum-certified FencedLease using canonical 256-bit deterministic lease_id
    // and quorum-certified `requested_resources` (Milestone 4.1 P0.7).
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
        requested_resources: Some(LeaseResourceSpec {
            reservation_key: hold.reservation_key.clone(),
            cpu_cores: req.cpu_cores,
            ram_mb: req.ram_mb,
            gpu_vram_mb: req.gpu_vram_mb,
            wasm_slots: req.wasm_slots,
            backend_slots: req.backend_slots.clone(),
        }),
    };

    // Durably bind the exact pending proposal `(epoch, slot, digest)` BEFORE consensus voting begins
    // (Milestone 4.1.1 P1.2)!
    authority
        .bind_pending_proposal_now(
            &group.group_id,
            &spec.workload_id,
            group.membership_epoch,
            group.next_slot,
            &proposal.canonical_digest(),
        )
        .await?;

    let lease = match client
        .propose_and_commit_lease_with_quorum(group, peers, leader_id, &proposal, now)
        .await
    {
        Ok(l) => l,
        Err(err) => {
            // Fail-closed: NEVER release a Pending hold based solely on an unverified local error.
            // Retain the Pending hold until either quorum-backed `VerifiedReleaseProof::PreCommitRejected`,
            // hold_ttl_ms expiry, or node-wide cross-group reconciliation!
            return Err(err.into());
        }
    };

    // Phase 3: Promote Pending hold -> Bound on the node-scoped capacity authority!
    authority.bind_committed_lease_now(group, &lease).await?;

    Ok(PlacementDecision {
        workload_id: spec.workload_id.clone(),
        selected_node_id: chosen.node_id.clone(),
        resource_key: resource_key.to_string(),
        verified_cas_local: verified_local,
        lease,
    })
}
