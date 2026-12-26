//! Workstream 0 — OpenRaft Feasibility Prototype (`openraft 0.9.26`, `storage-v2`, `redb`).
//!
//! Architectural boundary (Draft v3 locked):
//! - **OpenRaft owns:** leader election, replicated log, snapshotting & log compaction,
//!   and Raft membership transitions (including non-voting `Learner` vs voting `Voter` separation).
//! - **Nexus owns:** resource reservations, fencing epochs, durable dispatch intents
//!   (`Proposed -> Preparing -> Held -> Committed -> Released`), host-confirmed stop attestation,
//!   and replicated key registry / provenance policy.
//!
//! Durability invariants:
//! - Raft log & vote (`RAFT_META`, `RAFT_LOG`) are durably committed in `redb` before acknowledging IO.
//! - Application state (`SM_STATE`) and `last_applied` / `last_membership` (`SM_META`) are committed
//!   **atomically in one `redb::WriteTransaction`** so crash replay is exact and idempotent.
//! - Snapshot installation verifies BLAKE3 integrity and applies atomically in one `redb` transaction.
//! - Every peer Raft RPC (`Vote`, `AppendEntries`, `InstallSnapshot`) is Ed25519-authenticated against
//!   enrolled peer public keys (unauthenticated/spoofed peers fail closed).

use anyhow::{anyhow, Context, Result};
use nexus_db::auth::{ed25519_sign, ed25519_verify};
use openraft::error::{
    InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError, Unreachable,
};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::{LogFlushed, RaftLogStorage, RaftStateMachine};
use openraft::{
    Entry, EntryPayload, LogId, LogState, OptionalSend, Raft, RaftLogReader, RaftSnapshotBuilder,
    Snapshot, SnapshotMeta, StorageError, StorageIOError, StoredMembership, Vote,
};
use redb::{Database as RedbDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Cursor;
use std::ops::RangeBounds;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::security::{
    now_ms as security_now_ms, sync_crypto_policy_in_txn, sync_replicated_key_registry_in_txn,
    ClusterCryptoPolicy, KeyAuditEvent, KeyLifecycleStatus, KeyRegistryEntry, PrincipalKind,
};

const RAFT_META: TableDefinition<&str, &[u8]> = TableDefinition::new("openraft_meta");
const RAFT_LOG: TableDefinition<u64, &[u8]> = TableDefinition::new("openraft_log");
const SM_META: TableDefinition<&str, &[u8]> = TableDefinition::new("openraft_sm_meta");
const SM_STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("openraft_sm_state");

const MAX_RAFT_FRAME_BYTES: usize = 32 * 1024 * 1024; // 32 MiB (accommodates snapshots)

// =============================================================================
// 1. OpenRaft TypeConfig & Nexus Domain Commands
// =============================================================================

/// Enrolled Raft node metadata carrying its Nexus identity, Ed25519 public key, and optional
/// Iroh/QUIC EndpointId for encrypted production peer transport.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NexusRaftNode {
    pub node_id_str: String,
    pub addr: String,
    pub ed25519_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh_endpoint_id: Option<String>,
}

impl fmt::Display for NexusRaftNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.node_id_str, self.addr)
    }
}

/// Explicit reservation / dispatch-intent lifecycle states (Draft v3 Workstream C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchIntentState {
    Proposed,
    Preparing,
    Held,
    Committed,
    Released,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableReservationEntry {
    pub reservation_key: String,
    pub workload_id: String,
    pub cell_id: String,
    pub replica_id: String,
    pub target_node_id: String,
    pub resource_key: String,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    #[serde(default)]
    pub gpu_vram_mb: u64,
    pub backend_tag: String,
    pub fencing_epoch: u64,
    pub state: DispatchIntentState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_attestation_digest: Option<String>,
    /// Authoritative OpenRaft log index at which this reservation command committed.
    #[serde(default)]
    pub committed_at_index: u64,
    /// Real wall-clock timestamp (ms since Unix epoch) recorded when this reservation committed.
    #[serde(default)]
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableDispatchIntent {
    pub intent_id: String,
    pub workload_id: String,
    pub target_node_id: String,
    pub resource_key: String,
    pub fencing_epoch: u64,
    pub state: DispatchIntentState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_attestation_digest: Option<String>,
}

/// Complete durable execution specification persisted alongside a `DurableDispatchIntent` in
/// OpenRaft so any newly elected leader can resume `Proposed -> Preparing -> Held -> Committed`
/// without relying on the original leader's in-memory state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableIntentSpec {
    pub cell_id: String,
    pub replica_id: String,
    pub workload_id: String,
    pub target_node_id: String,
    pub resource_key: String,
    pub backend_tag: String,
    pub artifact_cid: String,
    #[serde(default)]
    pub artifact_media_type: String,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    #[serde(default)]
    pub gpu_vram_mb: u64,
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub lease_ttl_ms: u64,
    /// Deterministic proposal timestamp (ms since Unix epoch) stamped by the leader before Raft
    /// replication so every state-machine replica applies identical `created_at_ms`!
    #[serde(default)]
    pub created_at_ms: u64,
    /// Optional host TCP port exposed by a container/VM HTTP workload for L7 `/apps/{cell_id}` ingress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_port: Option<u16>,
    /// Optional developer principal ID receiving the 35% RLP revenue share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub developer_id: Option<String>,
    /// Optional 4D scheduling requirements preserved for autonomous healing / live migration.
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affinity_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableDeploymentState {
    pub cell_id: String,
    pub replica_id: String,
    pub workload_id: String,
    pub target_node_id: String,
    pub backend_tag: String,
    pub resource_key: String,
    pub artifact_cid: String,
    pub fencing_epoch: u64,
    pub lease_id: String,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    #[serde(default)]
    pub gpu_vram_mb: u64,
    pub desired_running: bool,
    pub recorded_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub developer_id: Option<String>,
}

/// Lightweight control-plane directory entry for dynamically joined cluster members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicClusterNode {
    pub node_id: String,
    pub identity_id: String,
    pub raft_node_id: u64,
    pub mesh_addr: String,
    pub raft_addr: String,
    pub api_addr: String,
    pub ed25519_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh_endpoint_id: Option<String>,
}

/// Replicated distributed object metadata (`/api/v1/storage/{bucket}/{key}` & `/s3/{bucket}/{key}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedObjectMeta {
    pub bucket: String,
    pub key: String,
    pub cid: String,
    pub size_bytes: u64,
    pub content_type: String,
    pub replica_nodes: Vec<String>,
    pub updated_at_ms: u64,
    pub committed_index: u64,
}

/// Workstream 5: Honest execution recovery classification.
/// Strictly separates **artifact recovery** (cold redeploy from CAS) from real runtime state
/// transfer (`CheckpointRestored` via CRIU/QMP or `LiveMigrated` via KVM/QMP live migration).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryMode {
    /// True hypervisor/runtime live state migration without cold restart.
    LiveMigrated,
    /// Restored from a verified CRIU container checkpoint or QEMU QMP `savevm` snapshot.
    CheckpointRestored,
    /// Replicated signed OCI/VM/WASM artifact from CAS and cold-started a fresh instance.
    #[default]
    ColdRedeployedFromArtifact,
    /// Recovery or required checkpoint restore failed closed (never masked as success).
    RecoveryFailed,
}

/// Replicated audit record for every autonomous healing or migration reschedule event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealingEventRecord {
    pub cell_id: String,
    pub replica_id: String,
    pub workload_id: String,
    pub from_node_id: String,
    pub to_node_id: String,
    pub new_fencing_epoch: u64,
    pub reason: String,
    #[serde(default)]
    pub recovery_mode: RecoveryMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_cid: Option<String>,
    pub timestamp_ms: u64,
    pub committed_index: u64,
}

/// Category of real metered event entering the Economic Kernel (Slice 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EconomicEventKind {
    StorageReplica,
    WorkloadExecution,
    CpuComputeJob,
    GpuComputeJob,
    AiInference,
}

/// Immutable RLP transaction ledger entry committed deterministically inside OpenRaft.
/// All amounts use integer micro-ZA (`1 ZA = 1_000_000 micro-ZA`) so replicas never diverge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EconomicLedgerEntry {
    pub tx_id: String,
    pub job_id: String,
    pub event_kind: EconomicEventKind,
    pub node_id: String,
    pub developer_id: String,
    pub user_id: String,
    pub cpu_cores: u32,
    pub gpu_vram_mb: u64,
    pub gpu_count: u32,
    pub storage_bytes: u64,
    pub duration_ms: u64,
    pub tokens_processed: u64,
    pub uptime_bps: u32,
    pub is_green: bool,
    /// Effective VPR payout multiplier in milli-units (`1000` = `1.000x`).
    pub vpr_rate_milli: u64,
    /// Exact total metered value in micro-ZA (`platform + node + dev == total_micro_za`).
    pub total_micro_za: u64,
    pub platform_micro_za: u64,
    pub node_micro_za: u64,
    pub developer_micro_za: u64,
    pub timestamp_ms: u64,
    pub committed_index: u64,
}

/// Global Cluster Index (GCI) — live aggregate cluster economic & resource throughput metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalClusterIndex {
    pub total_transactions: u64,
    pub total_volume_micro_za: u64,
    pub total_cpu_core_ms: u64,
    pub total_gpu_vram_mb_ms: u64,
    pub total_storage_bytes_replicated: u64,
    pub total_inference_tokens: u64,
    pub total_workloads_metered: u64,
    pub total_healing_events: u64,
}

pub const MICRO_ZA_PER_ZA: u64 = 1_000_000;
pub const PLATFORM_ACCOUNT_ID: &str = "platform:nexus-io";

/// Deterministic integer micro-ZA VPR + RLP calculation (strictly replica-identical across OS/CPUs).
/// Preserves exact RLP ratios: 0.5% platform (50 bps) / 64.5% node provider (6450 bps) / 35.0% developer (3500 bps)
/// with exact sum conservation (`platform + node + dev == total_micro_za`).
#[allow(clippy::too_many_arguments)]
pub fn compute_deterministic_economic_entry(
    tx_id: String,
    job_id: String,
    event_kind: EconomicEventKind,
    node_id: String,
    developer_id: String,
    user_id: String,
    cpu_cores: u32,
    gpu_vram_mb: u64,
    gpu_count: u32,
    storage_bytes: u64,
    duration_ms: u64,
    tokens_processed: u64,
    uptime_bps: u32,
    is_green: bool,
    timestamp_ms: u64,
    committed_index: u64,
) -> EconomicLedgerEntry {
    // 1. VPR rate in integer milli-units (matches `crate::economy::vpr::calculate_payout_rate`):
    //    uptime_target = 9900 bps (99.00%), green_mult = 1150/1000 (1.15x),
    //    hardware_weight_milli = cpu_cores * 250 + gpu_count * 10_000 (minimum 250).
    let clamped_uptime = uptime_bps.clamp(100, 10_000) as u64;
    let uptime_mult_milli: u64 = if clamped_uptime >= 9_900 {
        1_000 + ((clamped_uptime - 9_900) * 2) / 10
    } else {
        // (uptime / 0.99)^2 in milli-units
        let ratio_milli = (clamped_uptime * 1_000) / 9_900;
        (ratio_milli * ratio_milli) / 1_000
    }
    .max(100);
    let green_mult_milli: u64 = if is_green { 1_150 } else { 1_000 };
    let hw_score_milli: u64 = ((cpu_cores.max(1) as u64) * 250)
        .saturating_add((gpu_count as u64) * 10_000)
        .max(250);
    let vpr_rate_milli: u64 = (((uptime_mult_milli * green_mult_milli) / 1_000) * hw_score_milli)
        / 1_000;
    let vpr_rate_milli = vpr_rate_milli.max(100);

    // 2. Base work units (micro-ZA before VPR multiplier), strictly driven by real measured usage:
    let base_micro_za: u64 = match event_kind {
        EconomicEventKind::StorageReplica => {
            // 100 micro-ZA per KB (minimum 1_000 micro-ZA per replicated PUT)
            let kb = (storage_bytes.saturating_add(1023)) / 1024;
            kb.saturating_mul(100).max(1_000)
        }
        EconomicEventKind::WorkloadExecution => {
            // Real elapsed duration * (CPU weight + GPU VRAM weight), floor 2_000 micro-ZA
            let secs = (duration_ms.saturating_add(999)) / 1000;
            let cpu_part = secs.saturating_mul(cpu_cores.max(1) as u64).saturating_mul(1_000);
            let gpu_part = secs.saturating_mul(gpu_vram_mb / 256).saturating_mul(500);
            cpu_part.saturating_add(gpu_part).max(2_000)
        }
        EconomicEventKind::CpuComputeJob => {
            // Real CPU shard duration + core weight, floor 5_000 micro-ZA
            let secs = (duration_ms.saturating_add(999)) / 1000;
            secs.saturating_mul(cpu_cores.max(1) as u64)
                .saturating_mul(2_500)
                .max(5_000)
        }
        EconomicEventKind::GpuComputeJob => {
            // Real GPU compute duration + VRAM/GPU count weight, floor 20_000 micro-ZA
            let secs = (duration_ms.saturating_add(999)) / 1000;
            secs.saturating_mul(gpu_count.max(1) as u64)
                .saturating_mul(15_000)
                .saturating_add(gpu_vram_mb.saturating_mul(2))
                .max(20_000)
        }
        EconomicEventKind::AiInference => {
            // Real tokens processed * hardware tier (GPU gets higher throughput/rate) + duration
            let token_rate = if gpu_count > 0 || gpu_vram_mb > 0 {
                500u64 // 0.0005 ZA per token on GPU
            } else {
                200u64 // 0.0002 ZA per token on CPU
            };
            let token_part = tokens_processed.max(1).saturating_mul(token_rate);
            let dur_part = ((duration_ms.saturating_add(999)) / 1000).saturating_mul(1_000);
            token_part.saturating_add(dur_part).max(5_000)
        }
    };

    let total_micro_za = (base_micro_za.saturating_mul(vpr_rate_milli) / 1_000).max(1_000);

    // 3. Exact RLP split (0.5% = 50/10_000, 64.5% = 6450/10_000, 35.0% = 3500/10_000)
    //    Node provider absorbs any integer rounding dust (<= 1 micro-ZA) so sum is exact!
    let platform_micro_za = (total_micro_za * 50) / 10_000;
    let developer_micro_za = (total_micro_za * 3_500) / 10_000;
    let node_micro_za = total_micro_za
        .saturating_sub(platform_micro_za)
        .saturating_sub(developer_micro_za);

    EconomicLedgerEntry {
        tx_id,
        job_id,
        event_kind,
        node_id,
        developer_id,
        user_id,
        cpu_cores,
        gpu_vram_mb,
        gpu_count,
        storage_bytes,
        duration_ms,
        tokens_processed,
        uptime_bps: clamped_uptime as u32,
        is_green,
        vpr_rate_milli,
        total_micro_za,
        platform_micro_za,
        node_micro_za,
        developer_micro_za,
        timestamp_ms,
        committed_index,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum NexusRaftCommand {
    /// Atomic Nexus scheduling & reservation commitment (creates reservation + fencing epoch +
    /// durable dispatch intent; ZERO external network/runtime side effects during apply!).
    ScheduleAndReserveWorkload {
        request_id: String,
        workload_id: String,
        cell_id: String,
        replica_id: String,
        target_node_id: String,
        resource_key: String,
        cpu_cores: u32,
        ram_mb: u64,
        backend_tag: String,
    },
    /// Atomic Nexus scheduling & reservation commitment WITH full `DurableIntentSpec` so any
    /// newly elected OpenRaft leader can drive `Proposed -> Preparing -> Held -> Committed`
    /// autonomously across crashes and failovers.
    ScheduleAndReserveWorkloadWithSpec {
        request_id: String,
        spec: DurableIntentSpec,
    },
    /// Advance a durable dispatch intent (fenced by `expected_fencing_epoch`).
    TransitionDispatchIntent {
        intent_id: String,
        expected_fencing_epoch: u64,
        new_state: DispatchIntentState,
    },
    /// Release capacity ONLY with a verified `stop_attestation_digest` and matching fencing epoch.
    ConfirmRelease {
        workload_id: String,
        resource_key: String,
        expected_fencing_epoch: u64,
        stop_attestation_digest: String,
    },
    /// Replicated key revocation committed at an authoritative Raft log index.
    RevokeKey {
        key_id: String,
        reason: String,
    },
    /// Replicated principal key enrollment (Node, Operator, or scoped ArtifactSigner).
    EnrollKey {
        entry: KeyRegistryEntry,
    },
    /// Replicated planned key rotation: marks `old_key_id` as `Rotating` (overlap) and enrolls
    /// `new_entry` as `Active` (preserving `raft_node_id` / `iroh_endpoint_id` transport bindings).
    BeginKeyRotation {
        old_key_id: String,
        new_entry: KeyRegistryEntry,
        actor_key_id: String,
    },
    /// Replicated principal key revocation with explicit actor audit trail.
    RevokePrincipalKey {
        key_id: String,
        actor_key_id: String,
        reason: String,
    },
    /// Replicated durable deployment ownership record (Workstream B4).
    UpsertDeployment {
        record: DurableDeploymentState,
    },
    /// Replicated removal of a terminated deployment record (Workstream B4).
    RemoveDeployment {
        cell_id: String,
        replica_id: String,
    },
    /// Control-plane pointer to a CAS-backed signed artifact bundle for autonomous healing.
    RecordArtifactBackup {
        workload_id: String,
        backup_cid: String,
    },
    /// Control-plane registration of a dynamically joined cluster node directory entry.
    RegisterClusterNode {
        node: DynamicClusterNode,
    },
    /// Slice 1: Replicated distributed object storage metadata commit (HRW replica map + BLAKE3 CID)
    /// with optional consensus-atomic S3 CAS preconditions (`if_match` / `if_none_match`).
    RecordObjectMetadata {
        meta: ReplicatedObjectMeta,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        if_match: Option<String>,
        #[serde(default)]
        if_none_match: bool,
    },
    /// Slice 1: Replicated distributed object storage metadata delete.
    DeleteObjectMetadata {
        bucket: String,
        key: String,
    },
    /// Slice 2: Autonomous healing / live migration reschedule — atomically increments monotonic
    /// `fencing_epoch` for `spec.resource_key`, supersedes prior node's reservation/intent,
    /// schedules new `Proposed` intent on `spec.target_node_id`, and records a `HealingEventRecord`.
    RescheduleWorkload {
        request_id: String,
        spec: DurableIntentSpec,
        previous_node_id: String,
        reason: String,
        #[serde(default)]
        recovery_mode: RecoveryMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        checkpoint_cid: Option<String>,
    },
    /// Slice 4: Deterministic Economic Kernel usage metering (`VPR` + `RLP` + `GCI` + micro-ZA ledger).
    RecordEconomicUsage {
        tx_id: String,
        job_id: String,
        event_kind: EconomicEventKind,
        node_id: String,
        developer_id: String,
        user_id: String,
        cpu_cores: u32,
        gpu_vram_mb: u64,
        gpu_count: u32,
        storage_bytes: u64,
        duration_ms: u64,
        tokens_processed: u64,
        uptime_bps: u32,
        is_green: bool,
        timestamp_ms: u64,
    },
    /// Workstream 0: Commit cluster-wide post-quantum security profile & downgrade policy.
    SetClusterCryptoPolicy {
        policy: ClusterCryptoPolicy,
    },
    /// Workstream 4: Replicate a node's WireGuard PQ overlay & STUN/NAT peer endpoint metadata.
    UpdateOverlayPeer {
        peer: OverlayPeerMetadata,
    },
    /// Workstream 7: Record signed node evidence (explicitly classified as signed claim vs PoS proof).
    RecordNodeAttestation {
        evidence: NodeAttestationEvidence,
    },
    /// Workstream 7: Record randomized storage proof-of-possession challenge window outcome.
    RecordStorageChallenge {
        record: StorageChallengeWindowRecord,
    },
    /// Workstream 7: Open a reversible economic dispute holding funds in escrow before any slash.
    OpenEconomicDispute {
        dispute_id: String,
        node_id: String,
        reason: String,
        escrow_micro_za: u64,
        failed_challenge_ids: Vec<String>,
        timestamp_ms: u64,
    },
    /// Workstream 7: Submit appeal counter-evidence for an escrowed dispute.
    SubmitDisputeAppeal {
        dispute_id: String,
        appeal_evidence: String,
        timestamp_ms: u64,
    },
    /// Workstream 7: Resolve an escrowed dispute (`slash=false` refunds escrow; `slash=true` finalizes slash).
    ResolveEconomicDispute {
        dispute_id: String,
        slash: bool,
        resolution_note: String,
        timestamp_ms: u64,
    },
    /// Workstream 7: Commit a signed epoch economic settlement receipt.
    CommitEpochSettlement {
        receipt: EpochSettlementReceipt,
    },
    /// Workstream 7: Mark or unmark a node as draining (excluded from new scheduling).
    SetNodeDraining {
        node_id: String,
        draining: bool,
    },
    /// Distributed Hardware Capability Fabric: Advertise or update a node's physical peripherals.
    PublishNodePeripherals {
        node_id: String,
        peripherals: Vec<crate::hardware::fabric::MeshPeripheralDescriptor>,
    },
    /// Distributed Hardware Capability Fabric: Acquire a fenced peripheral lease (strictly distinct from compute slots).
    AcquirePeripheralLease {
        lease_id: String,
        node_id: String,
        device_id: String,
        lessee_id: String,
        requested_mode: crate::hardware::fabric::PeripheralAccessMode,
        ttl_ms: u64,
        clock_sync_enabled: bool,
        timestamp_ms: u64,
    },
    /// Distributed Hardware Capability Fabric: Release, host-revoke, or mark a peripheral lease disconnected.
    ReleasePeripheralLease {
        lease_id: String,
        reason: String,
        host_revoked: bool,
        disconnected: bool,
        timestamp_ms: u64,
    },
    /// NexusDb Multi-Shard Namespace Sharding: Assign `namespace` to `shard_id` with primary + replicas.
    AssignNamespaceShard {
        shard_id: String,
        namespace: String,
        primary_node_id: String,
        replica_node_ids: Vec<String>,
        timestamp_ms: u64,
    },
    /// NexusDb Multi-Shard Namespace Sharding: Begin live migration (bumps fencing_epoch, freezes old primary).
    BeginShardMigration {
        shard_id: String,
        new_primary_node_id: String,
        new_replica_node_ids: Vec<String>,
        timestamp_ms: u64,
    },
    /// NexusDb Multi-Shard Namespace Sharding: Atomically commit shard cutover to new primary + replicas.
    CommitShardMigration {
        shard_id: String,
        new_primary_node_id: String,
        new_replica_node_ids: Vec<String>,
        timestamp_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NexusRaftResponse {
    Reserved {
        reservation_key: String,
        fencing_epoch: u64,
        intent_id: String,
        deduplicated: bool,
    },
    IntentTransitioned {
        intent_id: String,
        state: DispatchIntentState,
    },
    Released {
        workload_id: String,
        released: bool,
    },
    KeyRevoked {
        key_id: String,
        revoked_at_index: u64,
    },
    KeyEnrolled {
        key_id: String,
        committed_index: u64,
    },
    KeyRotated {
        old_key_id: String,
        new_key_id: String,
        committed_index: u64,
    },
    DeploymentRecorded {
        cell_id: String,
        replica_id: String,
        committed_index: u64,
    },
    DeploymentRemoved {
        cell_id: String,
        replica_id: String,
        removed: bool,
    },
    ArtifactBackupRecorded {
        workload_id: String,
        backup_cid: String,
    },
    ClusterNodeRegistered {
        node_id: String,
        raft_node_id: u64,
    },
    ObjectRecorded {
        bucket: String,
        key: String,
        cid: String,
        committed_index: u64,
    },
    ObjectDeleted {
        bucket: String,
        key: String,
        deleted: bool,
    },
    WorkloadRescheduled {
        reservation_key: String,
        fencing_epoch: u64,
        intent_id: String,
        previous_node_id: String,
        new_node_id: String,
        deduplicated: bool,
    },
    EconomicUsageRecorded {
        tx_id: String,
        total_micro_za: u64,
        platform_micro_za: u64,
        node_micro_za: u64,
        developer_micro_za: u64,
        vpr_rate_milli: u64,
        deduplicated: bool,
    },
    CryptoPolicyUpdated {
        policy: ClusterCryptoPolicy,
        committed_index: u64,
    },
    OverlayPeerUpdated {
        node_id: String,
        committed_index: u64,
    },
    NodeAttestationRecorded {
        attestation_id: String,
        committed_index: u64,
    },
    StorageChallengeRecorded {
        challenge_id: String,
        passed: bool,
        committed_index: u64,
    },
    DisputeOpened {
        dispute_id: String,
        escrow_micro_za: u64,
        committed_index: u64,
    },
    DisputeAppealed {
        dispute_id: String,
        committed_index: u64,
    },
    DisputeResolved {
        dispute_id: String,
        state: DisputeState,
        slash_id: Option<String>,
        committed_index: u64,
    },
    EpochSettlementCommitted {
        epoch_id: String,
        receipt_digest: String,
        committed_index: u64,
    },
    NodeDrainUpdated {
        node_id: String,
        draining: bool,
        committed_index: u64,
    },
    PeripheralsPublished {
        node_id: String,
        count: usize,
        committed_index: u64,
    },
    PeripheralLeaseAcquired {
        lease_id: String,
        node_id: String,
        device_id: String,
        fencing_epoch: u64,
        committed_index: u64,
    },
    PeripheralLeaseReleased {
        lease_id: String,
        state: crate::hardware::fabric::PeripheralLeaseState,
        committed_index: u64,
    },
    ShardAssigned {
        shard_id: String,
        namespace: String,
        fencing_epoch: u64,
        committed_index: u64,
    },
    ShardMigrationUpdated {
        shard_id: String,
        state: DbShardState,
        fencing_epoch: u64,
        committed_index: u64,
    },
    Rejected {
        reason: String,
    },
}

/// Workstream 7: Honest epistemic classification of economic evidence.
/// Strictly separates node-signed claims from independently challenged storage proofs!
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClassification {
    /// Cryptographically signed statement by a node key (proves authorship, NOT physical truth).
    SignedNodeClaim,
    /// Randomized nonce storage proof-of-possession verified against a known CAS CID.
    VerifiedStorageChallengeProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAttestationEvidence {
    pub attestation_id: String,
    pub node_id: String,
    pub classification: EvidenceClassification,
    pub claim_kind: String,
    pub claim_payload_json: String,
    pub sig_alg: crate::security::SignatureAlgorithm,
    pub signature_b64: String,
    pub verified_signature: bool,
    pub epistemology_note: String,
    pub timestamp_ms: u64,
    pub committed_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageChallengeWindowRecord {
    pub challenge_id: String,
    pub node_id: String,
    pub bucket: String,
    pub cid: String,
    pub nonce: String,
    pub passed: bool,
    pub expected_proof_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_proof_hex: Option<String>,
    pub challenge_window_index: u64,
    pub timestamp_ms: u64,
    pub committed_index: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisputeState {
    Escrowed,
    Appealed,
    DismissedRefunded,
    SlashedFinalized,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EconomicDisputeRecord {
    pub dispute_id: String,
    pub node_id: String,
    pub reason: String,
    pub escrow_micro_za: u64,
    pub failed_challenge_ids: Vec<String>,
    pub state: DisputeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appeal_evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_note: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub committed_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EconomicSlashRecord {
    pub slash_id: String,
    pub dispute_id: String,
    pub node_id: String,
    pub slashed_micro_za: u64,
    pub reason: String,
    pub timestamp_ms: u64,
    pub committed_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochSettlementReceipt {
    pub epoch_id: String,
    pub settled_at_ms: u64,
    pub total_settled_micro_za: u64,
    pub account_payouts_micro_za: BTreeMap<String, i64>,
    pub ledger_tx_count: u64,
    pub disputes_open: u64,
    pub slashes_finalized: u64,
    pub receipt_digest: String,
    pub signer_key_id: String,
    pub sig_alg: crate::security::SignatureAlgorithm,
    pub signature_b64: String,
    pub committed_index: u64,
}

/// Workstream 4: Replicated WireGuard PQ overlay & STUN/NAT peer endpoint metadata committed
/// into OpenRaft so every cluster peer can negotiate PQ WireGuard PSKs and resolve mesh DNS!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayPeerMetadata {
    pub node_id: String,
    pub wg_pubkey: String,
    pub mesh_ipv4: String,
    pub mesh_ipv6: String,
    pub pq_kem_alg: crate::security::KemAlgorithm,
    pub pq_kem_pubkey_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_endpoint: Option<String>,
    pub nat_type: String,
    pub pq_posture: crate::storage::wireguard::WireGuardPqPosture,
    pub overlay_enabled: bool,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbShardState {
    Active,
    Migrating,
}

/// Authoritative OpenRaft placement record for a `NexusDb` namespace shard replication group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbShardDescriptor {
    pub shard_id: String,
    pub namespaces: BTreeSet<String>,
    pub primary_node_id: String,
    pub replica_node_ids: Vec<String>,
    pub fencing_epoch: u64,
    pub state: DbShardState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrating_to_primary: Option<String>,
    pub updated_at_ms: u64,
    pub committed_index: u64,
}

/// Complete Nexus application state replicated by OpenRaft and stored atomically with `last_applied`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NexusAppliedState {
    pub fencing_epochs: BTreeMap<String, u64>,
    pub reservations: BTreeMap<String, DurableReservationEntry>,
    pub dispatch_intents: BTreeMap<String, DurableDispatchIntent>,
    pub idempotency_results: BTreeMap<String, NexusRaftResponse>,
    pub revoked_keys: BTreeMap<String, (u64, String)>, // key_id -> (committed_index, reason)
    /// Single authoritative replicated key registry (Nodes, Operators, scoped ArtifactSigners).
    #[serde(default)]
    pub key_registry: BTreeMap<String, KeyRegistryEntry>,
    /// Workstream 0: Authoritative cluster-wide post-quantum cryptographic profile & policy.
    #[serde(default)]
    pub crypto_policy: ClusterCryptoPolicy,
    /// Single authoritative replicated desired deployment map (`"{cell_id}:{replica_id}"`).
    #[serde(default)]
    pub deployments: BTreeMap<String, DurableDeploymentState>,
    /// Full execution specs keyed by `intent_id` for autonomous leader dispatch reconciliation.
    #[serde(default)]
    pub intent_specs: BTreeMap<String, DurableIntentSpec>,
    /// IO-D2: Verified CAS checkpoint bundle CIDs bound to rescheduled intents (`intent_id -> checkpoint_cid`).
    #[serde(default)]
    pub intent_checkpoints: BTreeMap<String, String>,
    /// Immutable committed reservation records keyed by `intent_id` so superseded epochs
    /// (after live migration / healing) still retain exact reservation provenance for clean teardown.
    #[serde(default)]
    pub reservations_by_intent: BTreeMap<String, DurableReservationEntry>,
    /// Control-plane BLAKE3 CID pointers to CAS-replicated artifact backups for autonomous healing.
    #[serde(default)]
    pub artifact_backups: BTreeMap<String, String>,
    /// Control-plane directory of dynamically joined cluster nodes.
    #[serde(default)]
    pub dynamic_cluster_nodes: BTreeMap<String, DynamicClusterNode>,
    /// Slice 1: Replicated distributed object storage metadata (`"{bucket}/{key}"`).
    #[serde(default)]
    pub storage_objects: BTreeMap<String, ReplicatedObjectMeta>,
    /// Replicated durable object deletion tombstones (`"{bucket}/{key}" -> committed_index`).
    #[serde(default)]
    pub storage_tombstones: BTreeMap<String, u64>,
    /// Slice 2: Replicated autonomous healing & live migration history.
    #[serde(default)]
    pub healing_events: Vec<HealingEventRecord>,
    /// Slice 4: Deterministic integer micro-ZA account balances (`1 ZA = 1_000_000 micro-ZA`).
    #[serde(default)]
    pub za_balances_micro: BTreeMap<String, i64>,
    /// Slice 4: Immutable RLP transaction ledger.
    #[serde(default)]
    pub economic_ledger: Vec<EconomicLedgerEntry>,
    /// Slice 4: Idempotency set of already-committed economic transaction IDs.
    #[serde(default)]
    pub recorded_econ_tx_ids: BTreeSet<String>,
    /// Slice 4: Global Cluster Index (GCI).
    #[serde(default)]
    pub gci: GlobalClusterIndex,
    /// Workstream 4: Replicated WireGuard PQ overlay & STUN/NAT peer directory (`node_id -> metadata`).
    #[serde(default)]
    pub overlay_peers: BTreeMap<String, OverlayPeerMetadata>,
    /// Workstream 7: Replicated signed node evidence claims.
    #[serde(default)]
    pub node_attestations: Vec<NodeAttestationEvidence>,
    /// Workstream 7: Replicated randomized storage proof-of-possession challenge outcomes.
    #[serde(default)]
    pub storage_challenges: Vec<StorageChallengeWindowRecord>,
    /// Workstream 7: Reversible escrow disputes (`dispute_id -> record`).
    #[serde(default)]
    pub disputes: BTreeMap<String, EconomicDisputeRecord>,
    /// Workstream 7: Irreversible finalized slashes (only created after dispute resolution).
    #[serde(default)]
    pub slashes: Vec<EconomicSlashRecord>,
    /// Workstream 7: Signed epoch settlement receipts.
    #[serde(default)]
    pub settlements: Vec<EpochSettlementReceipt>,
    /// Workstream 7: Nodes marked draining (excluded from new workload placements).
    #[serde(default)]
    pub drained_nodes: BTreeSet<String>,
    /// Distributed Hardware Capability Fabric: Mesh-advertised physical peripherals (`"{node_id}/{device_id}"`).
    #[serde(default)]
    pub mesh_peripherals: BTreeMap<String, crate::hardware::fabric::MeshPeripheralDescriptor>,
    /// Distributed Hardware Capability Fabric: Fenced peripheral leases (strictly separate from compute slots).
    #[serde(default)]
    pub peripheral_leases: BTreeMap<String, crate::hardware::fabric::PeripheralLeaseRecord>,
    /// Monotonic per-peripheral fencing epochs (`"{node_id}/{device_id}" -> epoch`).
    #[serde(default)]
    pub peripheral_fencing_epochs: BTreeMap<String, u64>,
    /// NexusDb Multi-Shard Namespace Sharding: `shard_id -> DbShardDescriptor`.
    #[serde(default)]
    pub db_shards: BTreeMap<String, DbShardDescriptor>,
    /// NexusDb Multi-Shard Namespace Sharding: `namespace -> shard_id` lookup map.
    #[serde(default)]
    pub namespace_shards: BTreeMap<String, String>,
}

impl NexusAppliedState {
    #[allow(clippy::too_many_arguments)]
    fn apply_schedule_and_reserve(
        &mut self,
        log_index: u64,
        request_id: &str,
        workload_id: &str,
        cell_id: &str,
        replica_id: &str,
        target_node_id: &str,
        resource_key: &str,
        cpu_cores: u32,
        ram_mb: u64,
        backend_tag: &str,
        maybe_spec: Option<&DurableIntentSpec>,
    ) -> NexusRaftResponse {
        if let Some(prev) = self.idempotency_results.get(request_id) {
            if let NexusRaftResponse::Reserved {
                reservation_key,
                fencing_epoch,
                intent_id,
                ..
            } = prev
            {
                return NexusRaftResponse::Reserved {
                    reservation_key: reservation_key.clone(),
                    fencing_epoch: *fencing_epoch,
                    intent_id: intent_id.clone(),
                    deduplicated: true,
                };
            }
            return prev.clone();
        }

        // Prevent double-booking an active resource_key.
        if let Some(existing) = self.reservations.get(resource_key) {
            if existing.state != DispatchIntentState::Released {
                let resp = NexusRaftResponse::Rejected {
                    reason: format!(
                        "Resource '{}' is already owned by '{}' at epoch {}",
                        resource_key, existing.workload_id, existing.fencing_epoch
                    ),
                };
                self.idempotency_results
                    .insert(request_id.to_string(), resp.clone());
                return resp;
            }
        }

        let next_epoch = self
            .fencing_epochs
            .get(resource_key)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.fencing_epochs
            .insert(resource_key.to_string(), next_epoch);

        let reservation_key = blake3::hash(
            format!("{}:{}:{}", resource_key, workload_id, next_epoch).as_bytes(),
        )
        .to_hex()
        .to_string();
        let intent_id = format!("intent-{}-e{}", workload_id, next_epoch);
        // Strictly deterministic across all Raft replicas: never read local wall-clock inside apply!
        let committed_ts = maybe_spec.map(|s| s.created_at_ms).unwrap_or(0);

        let res_entry = DurableReservationEntry {
            reservation_key: reservation_key.clone(),
            workload_id: workload_id.to_string(),
            cell_id: cell_id.to_string(),
            replica_id: replica_id.to_string(),
            target_node_id: target_node_id.to_string(),
            resource_key: resource_key.to_string(),
            cpu_cores,
            ram_mb,
            gpu_vram_mb: maybe_spec.map(|s| s.gpu_vram_mb).unwrap_or(0),
            backend_tag: backend_tag.to_string(),
            fencing_epoch: next_epoch,
            state: DispatchIntentState::Proposed,
            stop_attestation_digest: None,
            committed_at_index: log_index,
            created_at_ms: committed_ts,
        };
        self.reservations
            .insert(resource_key.to_string(), res_entry.clone());
        self.reservations_by_intent
            .insert(intent_id.clone(), res_entry);
        self.dispatch_intents.insert(
            intent_id.clone(),
            DurableDispatchIntent {
                intent_id: intent_id.clone(),
                workload_id: workload_id.to_string(),
                target_node_id: target_node_id.to_string(),
                resource_key: resource_key.to_string(),
                fencing_epoch: next_epoch,
                state: DispatchIntentState::Proposed,
                stop_attestation_digest: None,
            },
        );
        if let Some(spec) = maybe_spec {
            self.intent_specs.insert(intent_id.clone(), spec.clone());
        }

        let resp = NexusRaftResponse::Reserved {
            reservation_key,
            fencing_epoch: next_epoch,
            intent_id,
            deduplicated: false,
        };
        self.idempotency_results
            .insert(request_id.to_string(), resp.clone());
        resp
    }

    pub fn apply_command(&mut self, log_index: u64, cmd: &NexusRaftCommand) -> NexusRaftResponse {
        match cmd {
            NexusRaftCommand::ScheduleAndReserveWorkload {
                request_id,
                workload_id,
                cell_id,
                replica_id,
                target_node_id,
                resource_key,
                cpu_cores,
                ram_mb,
                backend_tag,
            } => self.apply_schedule_and_reserve(
                log_index,
                request_id,
                workload_id,
                cell_id,
                replica_id,
                target_node_id,
                resource_key,
                *cpu_cores,
                *ram_mb,
                backend_tag,
                None,
            ),
            NexusRaftCommand::ScheduleAndReserveWorkloadWithSpec { request_id, spec } => self
                .apply_schedule_and_reserve(
                    log_index,
                    request_id,
                    &spec.workload_id,
                    &spec.cell_id,
                    &spec.replica_id,
                    &spec.target_node_id,
                    &spec.resource_key,
                    spec.cpu_cores,
                    spec.ram_mb,
                    &spec.backend_tag,
                    Some(spec),
                ),
            NexusRaftCommand::TransitionDispatchIntent {
                intent_id,
                expected_fencing_epoch,
                new_state,
            } => {
                let Some(intent) = self.dispatch_intents.get_mut(intent_id) else {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Unknown dispatch intent '{}'", intent_id),
                    };
                };
                if intent.fencing_epoch != *expected_fencing_epoch {
                    return NexusRaftResponse::Rejected {
                        reason: format!(
                            "Stale fencing epoch {} for intent '{}' (current={})",
                            expected_fencing_epoch, intent_id, intent.fencing_epoch
                        ),
                    };
                }
                if intent.state == DispatchIntentState::Released {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Intent '{}' is already Released", intent_id),
                    };
                }
                // Enforce strict legal transition graph: `Released` is EXCLUSIVELY reachable via
                // `ConfirmRelease` with stop-attestation evidence, never via `TransitionDispatchIntent`!
                let legal = matches!(
                    (intent.state, *new_state),
                    (DispatchIntentState::Proposed, DispatchIntentState::Preparing)
                        | (DispatchIntentState::Preparing, DispatchIntentState::Held)
                        | (DispatchIntentState::Held, DispatchIntentState::Committed)
                );
                if !legal {
                    return NexusRaftResponse::Rejected {
                        reason: format!(
                            "Illegal dispatch intent transition {:?} -> {:?} for '{}' (use ConfirmRelease for Released)",
                            intent.state, new_state, intent_id
                        ),
                    };
                }
                intent.state = *new_state;
                if let Some(res) = self.reservations.get_mut(&intent.resource_key) {
                    if res.fencing_epoch == *expected_fencing_epoch {
                        res.state = *new_state;
                    }
                }
                NexusRaftResponse::IntentTransitioned {
                    intent_id: intent_id.clone(),
                    state: *new_state,
                }
            }
            NexusRaftCommand::ConfirmRelease {
                workload_id,
                resource_key,
                expected_fencing_epoch,
                stop_attestation_digest,
            } => {
                if stop_attestation_digest.trim().is_empty() {
                    return NexusRaftResponse::Rejected {
                        reason: "Release requires a non-empty stop_attestation_digest".into(),
                    };
                }
                let Some(res) = self.reservations.get_mut(resource_key) else {
                    return NexusRaftResponse::Released {
                        workload_id: workload_id.clone(),
                        released: false,
                    };
                };
                if res.workload_id != *workload_id || res.fencing_epoch != *expected_fencing_epoch {
                    return NexusRaftResponse::Rejected {
                        reason: format!(
                            "Release mismatch for '{}': expected ({}, epoch={}), got ({}, epoch={})",
                            resource_key,
                            res.workload_id,
                            res.fencing_epoch,
                            workload_id,
                            expected_fencing_epoch
                        ),
                    };
                }
                if res.state == DispatchIntentState::Released {
                    return NexusRaftResponse::Released {
                        workload_id: workload_id.clone(),
                        released: false,
                    };
                }
                res.state = DispatchIntentState::Released;
                res.stop_attestation_digest = Some(stop_attestation_digest.clone());
                let intent_id = format!("intent-{}-e{}", workload_id, expected_fencing_epoch);
                if let Some(intent) = self.dispatch_intents.get_mut(&intent_id) {
                    intent.state = DispatchIntentState::Released;
                    intent.stop_attestation_digest = Some(stop_attestation_digest.clone());
                }
                NexusRaftResponse::Released {
                    workload_id: workload_id.clone(),
                    released: true,
                }
            }
            NexusRaftCommand::RevokeKey { key_id, reason } => {
                self.revoked_keys
                    .entry(key_id.clone())
                    .or_insert_with(|| (log_index, reason.clone()));
                if let Some(entry) = self.key_registry.get_mut(key_id) {
                    entry.status = KeyLifecycleStatus::Revoked;
                    entry.revoked_at_index = Some(log_index);
                    entry.revoked_reason = Some(reason.clone());
                    entry.rotation_audit.push(KeyAuditEvent {
                        timestamp_ms: security_now_ms(),
                        committed_index: log_index,
                        actor_key_id: "raft-admin".to_string(),
                        action: "revoked".to_string(),
                        detail: reason.clone(),
                    });
                }
                NexusRaftResponse::KeyRevoked {
                    key_id: key_id.clone(),
                    revoked_at_index: log_index,
                }
            }
            NexusRaftCommand::EnrollKey { entry } => {
                // Never resurrect a previously revoked key_id!
                if let Some(existing) = self.key_registry.get(&entry.key_id) {
                    if existing.status == KeyLifecycleStatus::Revoked {
                        return NexusRaftResponse::Rejected {
                            reason: format!(
                                "Cannot re-enroll revoked key_id '{}'",
                                entry.key_id
                            ),
                        };
                    }
                    if existing.pubkey_b64 == entry.pubkey_b64
                        && existing.principal_kind == entry.principal_kind
                    {
                        return NexusRaftResponse::KeyEnrolled {
                            key_id: entry.key_id.clone(),
                            committed_index: log_index,
                        };
                    }
                }
                self.key_registry.insert(entry.key_id.clone(), entry.clone());
                NexusRaftResponse::KeyEnrolled {
                    key_id: entry.key_id.clone(),
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::BeginKeyRotation {
                old_key_id,
                new_entry,
                actor_key_id,
            } => {
                let Some(old_existing) = self.key_registry.get(old_key_id).cloned() else {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Cannot rotate unknown key_id '{}'", old_key_id),
                    };
                };
                if old_existing.status == KeyLifecycleStatus::Revoked {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Cannot rotate already-revoked key_id '{}'", old_key_id),
                    };
                }
                if old_existing.principal_kind != new_entry.principal_kind {
                    return NexusRaftResponse::Rejected {
                        reason: format!(
                            "Key rotation principal_kind mismatch: old={:?}, new={:?}",
                            old_existing.principal_kind, new_entry.principal_kind
                        ),
                    };
                }
                if old_existing.org_id != new_entry.org_id {
                    return NexusRaftResponse::Rejected {
                        reason: format!(
                            "Key rotation org_id mismatch: old='{}', new='{}'",
                            old_existing.org_id, new_entry.org_id
                        ),
                    };
                }
                if let Some(conflict) = self.key_registry.get(&new_entry.key_id) {
                    if conflict.pubkey_b64 != new_entry.pubkey_b64 {
                        return NexusRaftResponse::Rejected {
                            reason: format!(
                                "Replacement key_id '{}' already exists in key registry",
                                new_entry.key_id
                            ),
                        };
                    }
                }
                let ts = security_now_ms();
                let mut old_updated = old_existing;
                old_updated.status = KeyLifecycleStatus::Rotating;
                old_updated.rotation_audit.push(KeyAuditEvent {
                    timestamp_ms: ts,
                    committed_index: log_index,
                    actor_key_id: actor_key_id.clone(),
                    action: "begin_rotation".to_string(),
                    detail: format!("Superseded by '{}'", new_entry.key_id),
                });

                let mut new_saved = new_entry.clone();
                if new_saved.principal_kind == PrincipalKind::Node && new_saved.raft_node_id.is_none()
                {
                    new_saved.raft_node_id = old_updated.raft_node_id;
                }
                new_saved.status = KeyLifecycleStatus::Active;
                new_saved.rotation_audit.push(KeyAuditEvent {
                    timestamp_ms: ts,
                    committed_index: log_index,
                    actor_key_id: actor_key_id.clone(),
                    action: "rotated_in".to_string(),
                    detail: format!("Rotates '{}'", old_key_id),
                });

                self.key_registry.insert(old_key_id.clone(), old_updated);
                self.key_registry
                    .insert(new_saved.key_id.clone(), new_saved);
                NexusRaftResponse::KeyRotated {
                    old_key_id: old_key_id.clone(),
                    new_key_id: new_entry.key_id.clone(),
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::RevokePrincipalKey {
                key_id,
                actor_key_id,
                reason,
            } => {
                let Some(entry) = self.key_registry.get_mut(key_id) else {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Cannot revoke unknown key_id '{}'", key_id),
                    };
                };
                entry.status = KeyLifecycleStatus::Revoked;
                entry.revoked_at_index = Some(log_index);
                entry.revoked_reason = Some(reason.clone());
                entry.rotation_audit.push(KeyAuditEvent {
                    timestamp_ms: security_now_ms(),
                    committed_index: log_index,
                    actor_key_id: actor_key_id.clone(),
                    action: "revoked".to_string(),
                    detail: reason.clone(),
                });
                self.revoked_keys
                    .entry(key_id.clone())
                    .or_insert_with(|| (log_index, reason.clone()));
                NexusRaftResponse::KeyRevoked {
                    key_id: key_id.clone(),
                    revoked_at_index: log_index,
                }
            }
            NexusRaftCommand::UpsertDeployment { record } => {
                let k = format!("{}:{}", record.cell_id, record.replica_id);
                self.deployments.insert(k, record.clone());
                NexusRaftResponse::DeploymentRecorded {
                    cell_id: record.cell_id.clone(),
                    replica_id: record.replica_id.clone(),
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::RemoveDeployment {
                cell_id,
                replica_id,
            } => {
                let k = format!("{}:{}", cell_id, replica_id);
                let removed = self.deployments.remove(&k).is_some();
                NexusRaftResponse::DeploymentRemoved {
                    cell_id: cell_id.clone(),
                    replica_id: replica_id.clone(),
                    removed,
                }
            }
            NexusRaftCommand::RecordArtifactBackup {
                workload_id,
                backup_cid,
            } => {
                self.artifact_backups
                    .insert(workload_id.clone(), backup_cid.clone());
                NexusRaftResponse::ArtifactBackupRecorded {
                    workload_id: workload_id.clone(),
                    backup_cid: backup_cid.clone(),
                }
            }
            NexusRaftCommand::RegisterClusterNode { node } => {
                self.dynamic_cluster_nodes
                    .insert(node.node_id.clone(), node.clone());
                NexusRaftResponse::ClusterNodeRegistered {
                    node_id: node.node_id.clone(),
                    raft_node_id: node.raft_node_id,
                }
            }
            NexusRaftCommand::RecordObjectMetadata {
                meta,
                if_match,
                if_none_match,
            } => {
                let full_key = format!("{}/{}", meta.bucket, meta.key);
                if *if_none_match && self.storage_objects.contains_key(&full_key) {
                    return NexusRaftResponse::Rejected {
                        reason: format!(
                            "Precondition failed: object '{}' already exists (If-None-Match: *)",
                            full_key
                        ),
                    };
                }
                if let Some(expected) = if_match.as_deref() {
                    let clean = expected.trim().trim_matches('"');
                    match self.storage_objects.get(&full_key) {
                        None => {
                            return NexusRaftResponse::Rejected {
                                reason: format!(
                                    "Precondition failed: object '{}' missing (expected ETag {})",
                                    full_key, clean
                                ),
                            };
                        }
                        Some(cur) if cur.cid != clean => {
                            return NexusRaftResponse::Rejected {
                                reason: format!(
                                    "Precondition failed: ETag mismatch for '{}' (expected {}, got {})",
                                    full_key, clean, cur.cid
                                ),
                            };
                        }
                        Some(_) => {}
                    }
                }
                let mut saved = meta.clone();
                saved.committed_index = log_index;
                self.storage_tombstones.remove(&full_key);
                self.storage_objects.insert(full_key, saved);
                NexusRaftResponse::ObjectRecorded {
                    bucket: meta.bucket.clone(),
                    key: meta.key.clone(),
                    cid: meta.cid.clone(),
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::DeleteObjectMetadata { bucket, key } => {
                let full_key = format!("{}/{}", bucket, key);
                let deleted = self.storage_objects.remove(&full_key).is_some();
                if deleted {
                    self.storage_tombstones.insert(full_key, log_index);
                }
                NexusRaftResponse::ObjectDeleted {
                    bucket: bucket.clone(),
                    key: key.clone(),
                    deleted,
                }
            }
            NexusRaftCommand::RescheduleWorkload {
                request_id,
                spec,
                previous_node_id,
                reason,
                recovery_mode,
                checkpoint_cid,
            } => {
                if let Some(prev) = self.idempotency_results.get(request_id) {
                    if let NexusRaftResponse::WorkloadRescheduled {
                        reservation_key,
                        fencing_epoch,
                        intent_id,
                        previous_node_id: prev_n,
                        new_node_id,
                        ..
                    } = prev
                    {
                        return NexusRaftResponse::WorkloadRescheduled {
                            reservation_key: reservation_key.clone(),
                            fencing_epoch: *fencing_epoch,
                            intent_id: intent_id.clone(),
                            previous_node_id: prev_n.clone(),
                            new_node_id: new_node_id.clone(),
                            deduplicated: true,
                        };
                    }
                    return prev.clone();
                }

                // Mark any existing active intent for this resource_key as superseded/Released
                if let Some(prev_res) = self.reservations.get(&spec.resource_key).cloned() {
                    let prev_intent_id =
                        format!("intent-{}-e{}", prev_res.workload_id, prev_res.fencing_epoch);
                    if let Some(prev_intent) = self.dispatch_intents.get_mut(&prev_intent_id) {
                        prev_intent.state = DispatchIntentState::Released;
                        prev_intent.stop_attestation_digest = Some(format!(
                            "rescheduled:from={}:to={}:reason={}",
                            previous_node_id, spec.target_node_id, reason
                        ));
                    }
                }

                let next_epoch = self
                    .fencing_epochs
                    .get(&spec.resource_key)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(1);
                self.fencing_epochs
                    .insert(spec.resource_key.clone(), next_epoch);

                let reservation_key = blake3::hash(
                    format!("{}:{}:{}", spec.resource_key, spec.workload_id, next_epoch)
                        .as_bytes(),
                )
                .to_hex()
                .to_string();
                let intent_id = format!("intent-{}-e{}", spec.workload_id, next_epoch);

                let res_entry = DurableReservationEntry {
                    reservation_key: reservation_key.clone(),
                    workload_id: spec.workload_id.clone(),
                    cell_id: spec.cell_id.clone(),
                    replica_id: spec.replica_id.clone(),
                    target_node_id: spec.target_node_id.clone(),
                    resource_key: spec.resource_key.clone(),
                    cpu_cores: spec.cpu_cores,
                    ram_mb: spec.ram_mb,
                    gpu_vram_mb: spec.gpu_vram_mb,
                    backend_tag: spec.backend_tag.clone(),
                    fencing_epoch: next_epoch,
                    state: DispatchIntentState::Proposed,
                    stop_attestation_digest: None,
                    committed_at_index: log_index,
                    created_at_ms: spec.created_at_ms,
                };
                self.reservations
                    .insert(spec.resource_key.clone(), res_entry.clone());
                self.reservations_by_intent
                    .insert(intent_id.clone(), res_entry);
                self.dispatch_intents.insert(
                    intent_id.clone(),
                    DurableDispatchIntent {
                        intent_id: intent_id.clone(),
                        workload_id: spec.workload_id.clone(),
                        target_node_id: spec.target_node_id.clone(),
                        resource_key: spec.resource_key.clone(),
                        fencing_epoch: next_epoch,
                        state: DispatchIntentState::Proposed,
                        stop_attestation_digest: None,
                    },
                );
                self.intent_specs.insert(intent_id.clone(), spec.clone());
                if let Some(ref ckpt) = checkpoint_cid {
                    self.intent_checkpoints
                        .insert(intent_id.clone(), ckpt.clone());
                }
                self.healing_events.push(HealingEventRecord {
                    cell_id: spec.cell_id.clone(),
                    replica_id: spec.replica_id.clone(),
                    workload_id: spec.workload_id.clone(),
                    from_node_id: previous_node_id.clone(),
                    to_node_id: spec.target_node_id.clone(),
                    new_fencing_epoch: next_epoch,
                    reason: reason.clone(),
                    recovery_mode: *recovery_mode,
                    checkpoint_cid: checkpoint_cid.clone(),
                    timestamp_ms: spec.created_at_ms,
                    committed_index: log_index,
                });
                self.gci.total_healing_events = self.gci.total_healing_events.saturating_add(1);

                let resp = NexusRaftResponse::WorkloadRescheduled {
                    reservation_key,
                    fencing_epoch: next_epoch,
                    intent_id,
                    previous_node_id: previous_node_id.clone(),
                    new_node_id: spec.target_node_id.clone(),
                    deduplicated: false,
                };
                self.idempotency_results
                    .insert(request_id.clone(), resp.clone());
                resp
            }
            NexusRaftCommand::RecordEconomicUsage {
                tx_id,
                job_id,
                event_kind,
                node_id,
                developer_id,
                user_id,
                cpu_cores,
                gpu_vram_mb,
                gpu_count,
                storage_bytes,
                duration_ms,
                tokens_processed,
                uptime_bps,
                is_green,
                timestamp_ms,
            } => {
                if self.recorded_econ_tx_ids.contains(tx_id) {
                    if let Some(prev) = self.economic_ledger.iter().find(|e| e.tx_id == *tx_id) {
                        return NexusRaftResponse::EconomicUsageRecorded {
                            tx_id: prev.tx_id.clone(),
                            total_micro_za: prev.total_micro_za,
                            platform_micro_za: prev.platform_micro_za,
                            node_micro_za: prev.node_micro_za,
                            developer_micro_za: prev.developer_micro_za,
                            vpr_rate_milli: prev.vpr_rate_milli,
                            deduplicated: true,
                        };
                    }
                }
                let entry = compute_deterministic_economic_entry(
                    tx_id.clone(),
                    job_id.clone(),
                    *event_kind,
                    node_id.clone(),
                    developer_id.clone(),
                    user_id.clone(),
                    *cpu_cores,
                    *gpu_vram_mb,
                    *gpu_count,
                    *storage_bytes,
                    *duration_ms,
                    *tokens_processed,
                    *uptime_bps,
                    *is_green,
                    *timestamp_ms,
                    log_index,
                );
                // Credit exact RLP splits (platform 0.5%, node 64.5%, developer 35.0%) & debit user
                *self
                    .za_balances_micro
                    .entry(PLATFORM_ACCOUNT_ID.to_string())
                    .or_insert(0) += entry.platform_micro_za as i64;
                *self
                    .za_balances_micro
                    .entry(format!("node:{}", entry.node_id))
                    .or_insert(0) += entry.node_micro_za as i64;
                *self
                    .za_balances_micro
                    .entry(format!("dev:{}", entry.developer_id))
                    .or_insert(0) += entry.developer_micro_za as i64;
                *self
                    .za_balances_micro
                    .entry(format!("user:{}", entry.user_id))
                    .or_insert(0) -= entry.total_micro_za as i64;

                // Update Global Cluster Index (GCI)
                self.gci.total_transactions = self.gci.total_transactions.saturating_add(1);
                self.gci.total_volume_micro_za = self
                    .gci
                    .total_volume_micro_za
                    .saturating_add(entry.total_micro_za);
                self.gci.total_cpu_core_ms = self
                    .gci
                    .total_cpu_core_ms
                    .saturating_add((entry.cpu_cores as u64).saturating_mul(entry.duration_ms));
                self.gci.total_gpu_vram_mb_ms = self
                    .gci
                    .total_gpu_vram_mb_ms
                    .saturating_add(entry.gpu_vram_mb.saturating_mul(entry.duration_ms));
                self.gci.total_storage_bytes_replicated = self
                    .gci
                    .total_storage_bytes_replicated
                    .saturating_add(entry.storage_bytes);
                self.gci.total_inference_tokens = self
                    .gci
                    .total_inference_tokens
                    .saturating_add(entry.tokens_processed);
                if matches!(entry.event_kind, EconomicEventKind::WorkloadExecution) {
                    self.gci.total_workloads_metered =
                        self.gci.total_workloads_metered.saturating_add(1);
                }

                let resp = NexusRaftResponse::EconomicUsageRecorded {
                    tx_id: entry.tx_id.clone(),
                    total_micro_za: entry.total_micro_za,
                    platform_micro_za: entry.platform_micro_za,
                    node_micro_za: entry.node_micro_za,
                    developer_micro_za: entry.developer_micro_za,
                    vpr_rate_milli: entry.vpr_rate_milli,
                    deduplicated: false,
                };
                self.recorded_econ_tx_ids.insert(tx_id.clone());
                self.economic_ledger.push(entry);
                resp
            }
            NexusRaftCommand::SetClusterCryptoPolicy { policy } => {
                self.crypto_policy = policy.clone();
                NexusRaftResponse::CryptoPolicyUpdated {
                    policy: policy.clone(),
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::UpdateOverlayPeer { peer } => {
                self.overlay_peers
                    .insert(peer.node_id.clone(), peer.clone());
                NexusRaftResponse::OverlayPeerUpdated {
                    node_id: peer.node_id.clone(),
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::RecordNodeAttestation { evidence } => {
                let mut ev = evidence.clone();
                ev.committed_index = log_index;
                let id = ev.attestation_id.clone();
                self.node_attestations.push(ev);
                NexusRaftResponse::NodeAttestationRecorded {
                    attestation_id: id,
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::RecordStorageChallenge { record } => {
                let mut rec = record.clone();
                rec.committed_index = log_index;
                let cid = rec.challenge_id.clone();
                let passed = rec.passed;
                self.storage_challenges.push(rec);
                NexusRaftResponse::StorageChallengeRecorded {
                    challenge_id: cid,
                    passed,
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::OpenEconomicDispute {
                dispute_id,
                node_id,
                reason,
                escrow_micro_za,
                failed_challenge_ids,
                timestamp_ms,
            } => {
                if self.disputes.contains_key(dispute_id) {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Dispute '{}' already exists", dispute_id),
                    };
                }
                // Reversibly move `escrow_micro_za` from `node:{node_id}` into `escrow:dispute:{dispute_id}`!
                let node_acct = format!("node:{}", node_id);
                let escrow_acct = format!("escrow:dispute:{}", dispute_id);
                *self.za_balances_micro.entry(node_acct).or_insert(0) -= *escrow_micro_za as i64;
                *self.za_balances_micro.entry(escrow_acct).or_insert(0) += *escrow_micro_za as i64;

                self.disputes.insert(
                    dispute_id.clone(),
                    EconomicDisputeRecord {
                        dispute_id: dispute_id.clone(),
                        node_id: node_id.clone(),
                        reason: reason.clone(),
                        escrow_micro_za: *escrow_micro_za,
                        failed_challenge_ids: failed_challenge_ids.clone(),
                        state: DisputeState::Escrowed,
                        appeal_evidence: None,
                        resolution_note: None,
                        created_at_ms: *timestamp_ms,
                        updated_at_ms: *timestamp_ms,
                        committed_index: log_index,
                    },
                );
                NexusRaftResponse::DisputeOpened {
                    dispute_id: dispute_id.clone(),
                    escrow_micro_za: *escrow_micro_za,
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::SubmitDisputeAppeal {
                dispute_id,
                appeal_evidence,
                timestamp_ms,
            } => {
                let Some(d) = self.disputes.get_mut(dispute_id) else {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Dispute '{}' not found", dispute_id),
                    };
                };
                if !matches!(d.state, DisputeState::Escrowed | DisputeState::Appealed) {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Dispute '{}' is already finalized ({:?})", dispute_id, d.state),
                    };
                }
                d.state = DisputeState::Appealed;
                d.appeal_evidence = Some(appeal_evidence.clone());
                d.updated_at_ms = *timestamp_ms;
                NexusRaftResponse::DisputeAppealed {
                    dispute_id: dispute_id.clone(),
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::ResolveEconomicDispute {
                dispute_id,
                slash,
                resolution_note,
                timestamp_ms,
            } => {
                let Some(d) = self.disputes.get_mut(dispute_id) else {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Dispute '{}' not found", dispute_id),
                    };
                };
                if !matches!(d.state, DisputeState::Escrowed | DisputeState::Appealed) {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Dispute '{}' is already resolved ({:?})", dispute_id, d.state),
                    };
                }
                let escrow_amt = d.escrow_micro_za;
                let target_node = d.node_id.clone();
                let dispute_reason = d.reason.clone();
                let escrow_acct = format!("escrow:dispute:{}", dispute_id);
                let (new_state, slash_id) = if *slash {
                    let sid = format!("slash-{}-idx{}", dispute_id, log_index);
                    d.state = DisputeState::SlashedFinalized;
                    d.resolution_note = Some(resolution_note.clone());
                    d.updated_at_ms = *timestamp_ms;
                    *self.za_balances_micro.entry(escrow_acct).or_insert(0) -= escrow_amt as i64;
                    *self
                        .za_balances_micro
                        .entry(PLATFORM_ACCOUNT_ID.to_string())
                        .or_insert(0) += escrow_amt as i64;
                    self.slashes.push(EconomicSlashRecord {
                        slash_id: sid.clone(),
                        dispute_id: dispute_id.clone(),
                        node_id: target_node,
                        slashed_micro_za: escrow_amt,
                        reason: format!("{}: {}", dispute_reason, resolution_note),
                        timestamp_ms: *timestamp_ms,
                        committed_index: log_index,
                    });
                    (DisputeState::SlashedFinalized, Some(sid))
                } else {
                    d.state = DisputeState::DismissedRefunded;
                    d.resolution_note = Some(resolution_note.clone());
                    d.updated_at_ms = *timestamp_ms;
                    *self.za_balances_micro.entry(escrow_acct).or_insert(0) -= escrow_amt as i64;
                    *self
                        .za_balances_micro
                        .entry(format!("node:{}", target_node))
                        .or_insert(0) += escrow_amt as i64;
                    (DisputeState::DismissedRefunded, None)
                };
                NexusRaftResponse::DisputeResolved {
                    dispute_id: dispute_id.clone(),
                    state: new_state,
                    slash_id,
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::CommitEpochSettlement { receipt } => {
                let mut r = receipt.clone();
                r.committed_index = log_index;
                let eid = r.epoch_id.clone();
                let dig = r.receipt_digest.clone();
                self.settlements.push(r);
                NexusRaftResponse::EpochSettlementCommitted {
                    epoch_id: eid,
                    receipt_digest: dig,
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::SetNodeDraining { node_id, draining } => {
                if *draining {
                    self.drained_nodes.insert(node_id.clone());
                } else {
                    self.drained_nodes.remove(node_id);
                }
                NexusRaftResponse::NodeDrainUpdated {
                    node_id: node_id.clone(),
                    draining: *draining,
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::PublishNodePeripherals {
                node_id,
                peripherals,
            } => {
                // Remove stale peripheral entries for `node_id` that disappeared on hardware unplug
                let mut present_keys = BTreeSet::new();
                for p in peripherals {
                    if p.node_id == *node_id {
                        let key = p.catalog_key();
                        present_keys.insert(key.clone());
                        self.mesh_peripherals.insert(key, p.clone());
                    }
                }
                let prefix = format!("{}/", node_id);
                let stale_keys: Vec<String> = self
                    .mesh_peripherals
                    .keys()
                    .filter(|k| k.starts_with(&prefix) && !present_keys.contains(*k))
                    .cloned()
                    .collect();
                for sk in stale_keys {
                    self.mesh_peripherals.remove(&sk);
                }
                // Automatically transition active leases on disconnected/unavailable peripherals!
                for lease in self.peripheral_leases.values_mut() {
                    if lease.node_id == *node_id
                        && lease.state == crate::hardware::fabric::PeripheralLeaseState::Active
                    {
                        let key = format!("{}/{}", lease.node_id, lease.device_id);
                        let still_avail = self
                            .mesh_peripherals
                            .get(&key)
                            .is_some_and(|p| p.available);
                        if !still_avail {
                            lease.state =
                                crate::hardware::fabric::PeripheralLeaseState::Disconnected;
                            lease.revoke_reason =
                                Some("Host peripheral disappeared or became unavailable".into());
                        }
                    }
                }
                NexusRaftResponse::PeripheralsPublished {
                    node_id: node_id.clone(),
                    count: present_keys.len(),
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::AcquirePeripheralLease {
                lease_id,
                node_id,
                device_id,
                lessee_id,
                requested_mode,
                ttl_ms,
                clock_sync_enabled,
                timestamp_ms,
            } => {
                use crate::hardware::fabric::{
                    PeripheralAccessMode, PeripheralLeaseRecord, PeripheralLeaseState,
                };
                let key = format!("{}/{}", node_id, device_id);
                let Some(periph) = self.mesh_peripherals.get(&key) else {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Peripheral '{}' not found in mesh catalog", key),
                    };
                };
                if !periph.available {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Peripheral '{}' is currently unavailable", key),
                    };
                }
                if self.peripheral_leases.contains_key(lease_id) {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Peripheral lease '{}' already exists", lease_id),
                    };
                }
                // Enforce access mode compatibility (`Exclusive` / `ExclusiveRadio` vs `Shared`)
                if periph.access_mode != PeripheralAccessMode::Shared
                    && *requested_mode == PeripheralAccessMode::Shared
                {
                    return NexusRaftResponse::Rejected {
                        reason: format!(
                            "Peripheral '{}' requires {:?} access (Shared not permitted)",
                            key, periph.access_mode
                        ),
                    };
                }
                // Count active, unexpired leases on this peripheral
                let active_leases: Vec<&PeripheralLeaseRecord> = self
                    .peripheral_leases
                    .values()
                    .filter(|l| {
                        l.node_id == *node_id
                            && l.device_id == *device_id
                            && l.state == PeripheralLeaseState::Active
                            && l.expires_at_ms > *timestamp_ms
                    })
                    .collect();

                if !active_leases.is_empty() {
                    let any_exclusive = active_leases
                        .iter()
                        .any(|l| l.access_mode != PeripheralAccessMode::Shared);
                    if any_exclusive
                        || *requested_mode != PeripheralAccessMode::Shared
                        || periph.access_mode != PeripheralAccessMode::Shared
                    {
                        return NexusRaftResponse::Rejected {
                            reason: format!(
                                "Peripheral '{}' already has an active exclusive/radio lease",
                                key
                            ),
                        };
                    }
                    if active_leases.len() >= periph.max_shared_leases.max(1) as usize {
                        return NexusRaftResponse::Rejected {
                            reason: format!(
                                "Peripheral '{}' reached max shared leases ({})",
                                key, periph.max_shared_leases
                            ),
                        };
                    }
                }

                let next_epoch = self
                    .peripheral_fencing_epochs
                    .get(&key)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(1);
                self.peripheral_fencing_epochs.insert(key, next_epoch);

                let record = PeripheralLeaseRecord {
                    lease_id: lease_id.clone(),
                    node_id: node_id.clone(),
                    device_id: device_id.clone(),
                    lessee_id: lessee_id.clone(),
                    access_mode: *requested_mode,
                    fencing_epoch: next_epoch,
                    expires_at_ms: timestamp_ms.saturating_add((*ttl_ms).clamp(1_000, 3_600_000)),
                    state: PeripheralLeaseState::Active,
                    revoke_reason: None,
                    clock_sync_enabled: *clock_sync_enabled,
                    created_at_ms: *timestamp_ms,
                    updated_at_ms: *timestamp_ms,
                    committed_index: log_index,
                };
                self.peripheral_leases.insert(lease_id.clone(), record);
                NexusRaftResponse::PeripheralLeaseAcquired {
                    lease_id: lease_id.clone(),
                    node_id: node_id.clone(),
                    device_id: device_id.clone(),
                    fencing_epoch: next_epoch,
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::ReleasePeripheralLease {
                lease_id,
                reason,
                host_revoked,
                disconnected,
                timestamp_ms,
            } => {
                use crate::hardware::fabric::PeripheralLeaseState;
                let Some(lease) = self.peripheral_leases.get_mut(lease_id) else {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Peripheral lease '{}' not found", lease_id),
                    };
                };
                let new_state = if *disconnected {
                    PeripheralLeaseState::Disconnected
                } else if *host_revoked {
                    PeripheralLeaseState::RevokedByHost
                } else {
                    PeripheralLeaseState::Released
                };
                lease.state = new_state;
                lease.revoke_reason = Some(reason.clone());
                lease.updated_at_ms = *timestamp_ms;
                NexusRaftResponse::PeripheralLeaseReleased {
                    lease_id: lease_id.clone(),
                    state: new_state,
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::AssignNamespaceShard {
                shard_id,
                namespace,
                primary_node_id,
                replica_node_ids,
                timestamp_ms,
            } => {
                if namespace.eq_ignore_ascii_case("nexus") {
                    return NexusRaftResponse::Rejected {
                        reason: "Reserved system namespace 'nexus' stays on the cluster default replication group".into(),
                    };
                }
                if shard_id.trim().is_empty() || primary_node_id.trim().is_empty() {
                    return NexusRaftResponse::Rejected {
                        reason: "shard_id and primary_node_id are required".into(),
                    };
                }
                // Remove namespace from any previous shard before reassigning
                if let Some(prev_sid) = self.namespace_shards.get(namespace).cloned() {
                    if prev_sid != *shard_id {
                        if let Some(prev) = self.db_shards.get_mut(&prev_sid) {
                            prev.namespaces.remove(namespace);
                        }
                    }
                }
                let mut dedup_replicas = Vec::new();
                for r in replica_node_ids {
                    if r != primary_node_id && !dedup_replicas.contains(r) {
                        dedup_replicas.push(r.clone());
                    }
                }
                let entry = self
                    .db_shards
                    .entry(shard_id.clone())
                    .or_insert_with(|| DbShardDescriptor {
                        shard_id: shard_id.clone(),
                        namespaces: BTreeSet::new(),
                        primary_node_id: primary_node_id.clone(),
                        replica_node_ids: dedup_replicas.clone(),
                        fencing_epoch: 0,
                        state: DbShardState::Active,
                        migrating_to_primary: None,
                        updated_at_ms: *timestamp_ms,
                        committed_index: log_index,
                    });
                entry.namespaces.insert(namespace.clone());
                entry.primary_node_id = primary_node_id.clone();
                entry.replica_node_ids = dedup_replicas;
                entry.fencing_epoch = entry.fencing_epoch.saturating_add(1);
                entry.state = DbShardState::Active;
                entry.migrating_to_primary = None;
                entry.updated_at_ms = *timestamp_ms;
                entry.committed_index = log_index;
                let epoch = entry.fencing_epoch;
                self.namespace_shards
                    .insert(namespace.clone(), shard_id.clone());
                NexusRaftResponse::ShardAssigned {
                    shard_id: shard_id.clone(),
                    namespace: namespace.clone(),
                    fencing_epoch: epoch,
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::BeginShardMigration {
                shard_id,
                new_primary_node_id,
                new_replica_node_ids: _,
                timestamp_ms,
            } => {
                let Some(entry) = self.db_shards.get_mut(shard_id) else {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Shard '{}' not found", shard_id),
                    };
                };
                if entry.state == DbShardState::Migrating {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Shard '{}' is already migrating", shard_id),
                    };
                }
                entry.state = DbShardState::Migrating;
                entry.migrating_to_primary = Some(new_primary_node_id.clone());
                entry.fencing_epoch = entry.fencing_epoch.saturating_add(1);
                entry.updated_at_ms = *timestamp_ms;
                entry.committed_index = log_index;
                NexusRaftResponse::ShardMigrationUpdated {
                    shard_id: shard_id.clone(),
                    state: DbShardState::Migrating,
                    fencing_epoch: entry.fencing_epoch,
                    committed_index: log_index,
                }
            }
            NexusRaftCommand::CommitShardMigration {
                shard_id,
                new_primary_node_id,
                new_replica_node_ids,
                timestamp_ms,
            } => {
                let Some(entry) = self.db_shards.get_mut(shard_id) else {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Shard '{}' not found", shard_id),
                    };
                };
                let mut dedup_replicas = Vec::new();
                for r in new_replica_node_ids {
                    if r != new_primary_node_id && !dedup_replicas.contains(r) {
                        dedup_replicas.push(r.clone());
                    }
                }
                entry.primary_node_id = new_primary_node_id.clone();
                entry.replica_node_ids = dedup_replicas;
                entry.state = DbShardState::Active;
                entry.migrating_to_primary = None;
                entry.fencing_epoch = entry.fencing_epoch.saturating_add(1);
                entry.updated_at_ms = *timestamp_ms;
                entry.committed_index = log_index;
                NexusRaftResponse::ShardMigrationUpdated {
                    shard_id: shard_id.clone(),
                    state: DbShardState::Active,
                    fencing_epoch: entry.fencing_epoch,
                    committed_index: log_index,
                }
            }
        }
    }
}

openraft::declare_raft_types!(
    pub NexusRaftTypeConfig:
        D = NexusRaftCommand,
        R = NexusRaftResponse,
        NodeId = u64,
        Node = NexusRaftNode,
        Entry = Entry<NexusRaftTypeConfig>,
        SnapshotData = Cursor<Vec<u8>>,
);

pub type NexusRaft = Raft<NexusRaftTypeConfig>;

// =============================================================================
// 2. Shared `redb` Database Initializer
// =============================================================================

/// Ensure the 4 OpenRaft tables exist on an already-opened `redb::Database`.
pub fn ensure_raft_tables(db: &RedbDatabase) -> Result<()> {
    let wt = db.begin_write()?;
    {
        let _ = wt.open_table(RAFT_META)?;
        let _ = wt.open_table(RAFT_LOG)?;
        let _ = wt.open_table(SM_META)?;
        let _ = wt.open_table(SM_STATE)?;
    }
    wt.commit()?;
    Ok(())
}

pub fn open_raft_redb(path: &Path) -> Result<Arc<RedbDatabase>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let db = RedbDatabase::create(path)
        .with_context(|| format!("Failed opening redb database at '{}'", path.display()))?;
    ensure_raft_tables(&db)?;
    Ok(Arc::new(db))
}

fn storage_read_err(err: impl fmt::Display) -> StorageError<u64> {
    StorageError::IO {
        source: StorageIOError::read(openraft::AnyError::error(err.to_string())),
    }
}

fn storage_write_err(err: impl fmt::Display) -> StorageError<u64> {
    StorageError::IO {
        source: StorageIOError::write(openraft::AnyError::error(err.to_string())),
    }
}

// =============================================================================
// 3. Durable `redb` Raft Log & Vote Store (`RaftLogStorage`)
// =============================================================================

#[derive(Clone)]
pub struct RedbRaftLogStore {
    db: Arc<RedbDatabase>,
}

impl RedbRaftLogStore {
    pub fn new(db: Arc<RedbDatabase>) -> Self {
        Self { db }
    }

    fn read_meta_json<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> std::result::Result<Option<T>, StorageError<u64>> {
        let rt = self.db.begin_read().map_err(storage_read_err)?;
        let tbl = rt.open_table(RAFT_META).map_err(storage_read_err)?;
        match tbl.get(key).map_err(storage_read_err)? {
            Some(guard) => {
                let val: T = serde_json::from_slice(guard.value()).map_err(storage_read_err)?;
                Ok(Some(val))
            }
            None => Ok(None),
        }
    }
}

impl RaftLogReader<NexusRaftTypeConfig> for RedbRaftLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + fmt::Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> std::result::Result<Vec<Entry<NexusRaftTypeConfig>>, StorageError<u64>> {
        let start = match range.start_bound() {
            std::ops::Bound::Included(&s) => s,
            std::ops::Bound::Excluded(&s) => match s.checked_add(1) {
                Some(v) => v,
                None => return Ok(Vec::new()),
            },
            std::ops::Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            std::ops::Bound::Included(&e) => e,
            std::ops::Bound::Excluded(&e) => match e.checked_sub(1) {
                Some(v) => v,
                None => return Ok(Vec::new()),
            },
            std::ops::Bound::Unbounded => u64::MAX,
        };
        if start > end {
            return Ok(Vec::new());
        }
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let rt = db.begin_read().map_err(storage_read_err)?;
            let tbl = rt.open_table(RAFT_LOG).map_err(storage_read_err)?;
            let mut out = Vec::new();
            for item in tbl.range(start..=end).map_err(storage_read_err)? {
                let (_k, v) = item.map_err(storage_read_err)?;
                let entry: Entry<NexusRaftTypeConfig> =
                    serde_json::from_slice(v.value()).map_err(storage_read_err)?;
                out.push(entry);
            }
            Ok(out)
        })
        .await
        .map_err(storage_read_err)?
    }
}

impl RaftLogStorage<NexusRaftTypeConfig> for RedbRaftLogStore {
    type LogReader = Self;

    async fn get_log_state(
        &mut self,
    ) -> std::result::Result<LogState<NexusRaftTypeConfig>, StorageError<u64>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let last_purged_log_id: Option<LogId<u64>> = this.read_meta_json("last_purged_log_id")?;
            let rt = this.db.begin_read().map_err(storage_read_err)?;
            let tbl = rt.open_table(RAFT_LOG).map_err(storage_read_err)?;
            let last_log_id = match tbl.last().map_err(storage_read_err)? {
                Some((_k, v)) => {
                    let entry: Entry<NexusRaftTypeConfig> =
                        serde_json::from_slice(v.value()).map_err(storage_read_err)?;
                    Some(entry.log_id)
                }
                None => last_purged_log_id,
            };
            Ok(LogState {
                last_purged_log_id,
                last_log_id,
            })
        })
        .await
        .map_err(storage_read_err)?
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(
        &mut self,
        vote: &Vote<u64>,
    ) -> std::result::Result<(), StorageError<u64>> {
        let bytes = serde_json::to_vec(vote).map_err(storage_write_err)?;
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut tbl = wt.open_table(RAFT_META).map_err(storage_write_err)?;
                tbl.insert("vote", bytes.as_slice())
                    .map_err(storage_write_err)?;
            }
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;
        Ok(())
    }

    async fn read_vote(&mut self) -> std::result::Result<Option<Vote<u64>>, StorageError<u64>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.read_meta_json("vote"))
            .await
            .map_err(storage_read_err)?
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<NexusRaftTypeConfig>,
    ) -> std::result::Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<NexusRaftTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut encoded = Vec::new();
        for entry in entries {
            let bytes = serde_json::to_vec(&entry).map_err(storage_write_err)?;
            encoded.push((entry.log_id.index, bytes));
        }
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut tbl = wt.open_table(RAFT_LOG).map_err(storage_write_err)?;
                for (idx, bytes) in &encoded {
                    tbl.insert(*idx, bytes.as_slice())
                        .map_err(storage_write_err)?;
                }
            }
            // Durable fsync commit BEFORE signaling OpenRaft LogFlushed callback!
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> std::result::Result<(), StorageError<u64>> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut tbl = wt.open_table(RAFT_LOG).map_err(storage_write_err)?;
                let keys: Vec<u64> = tbl
                    .range(log_id.index..)
                    .map_err(storage_write_err)?
                    .filter_map(|r| r.ok().map(|(k, _)| k.value()))
                    .collect();
                for k in keys {
                    tbl.remove(k).map_err(storage_write_err)?;
                }
            }
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> std::result::Result<(), StorageError<u64>> {
        let meta_bytes = serde_json::to_vec(&log_id).map_err(storage_write_err)?;
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut meta = wt.open_table(RAFT_META).map_err(storage_write_err)?;
                meta.insert("last_purged_log_id", meta_bytes.as_slice())
                    .map_err(storage_write_err)?;
                let mut log = wt.open_table(RAFT_LOG).map_err(storage_write_err)?;
                let keys: Vec<u64> = log
                    .range(..=log_id.index)
                    .map_err(storage_write_err)?
                    .filter_map(|r| r.ok().map(|(k, _)| k.value()))
                    .collect();
                for k in keys {
                    log.remove(k).map_err(storage_write_err)?;
                }
            }
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;
        Ok(())
    }
}

// =============================================================================
// 4. Atomic `redb` State Machine & Snapshot Store (`RaftStateMachine`)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VerifiedSnapshotBlob {
    last_applied: Option<LogId<u64>>,
    last_membership: StoredMembership<u64, NexusRaftNode>,
    state: NexusAppliedState,
    blake3_hex: String,
}

impl VerifiedSnapshotBlob {
    fn create(
        last_applied: Option<LogId<u64>>,
        last_membership: StoredMembership<u64, NexusRaftNode>,
        state: NexusAppliedState,
    ) -> Result<Vec<u8>> {
        let state_bytes = serde_json::to_vec(&state)?;
        let blake3_hex = blake3::hash(&state_bytes).to_hex().to_string();
        let blob = Self {
            last_applied,
            last_membership,
            state,
            blake3_hex,
        };
        Ok(serde_json::to_vec(&blob)?)
    }

    fn parse_and_verify(bytes: &[u8]) -> Result<Self> {
        let blob: Self = serde_json::from_slice(bytes)?;
        let state_bytes = serde_json::to_vec(&blob.state)?;
        let actual = blake3::hash(&state_bytes).to_hex().to_string();
        if actual != blob.blake3_hex {
            anyhow::bail!(
                "Snapshot BLAKE3 integrity mismatch: expected {}, got {}",
                blob.blake3_hex,
                actual
            );
        }
        Ok(blob)
    }
}

/// Authoritative consensus freshness tracker.
///
/// Tracks **two distinct follower signals** separately (Constraint #2):
/// 1. `last_leader_contact_ms`: updated ONLY when a verified, signed `AppendEntries` from an
///    enrolled peer is accepted by OpenRaft (`raft.append_entries` succeeds without conflict/higher-vote).
/// 2. `last_observed_leader_commit`: highest `leader_commit.index` carried by that verified
///    `AppendEntries`, compared against `metrics.last_applied` before allowing sensitive operations.
///
/// On a multi-voter Leader, freshness uses OpenRaft 0.9.26's native `metrics.millis_since_quorum_ack`.
#[derive(Debug, Default)]
pub struct ConsensusFreshnessTracker {
    last_leader_contact_ms: AtomicU64,
    last_observed_leader_commit: AtomicU64,
}

impl ConsensusFreshnessTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_leader_append(&self, now_ms: u64, leader_commit_index: u64) {
        self.last_leader_contact_ms.store(now_ms, Ordering::Release);
        let mut cur = self.last_observed_leader_commit.load(Ordering::Acquire);
        while leader_commit_index > cur {
            match self.last_observed_leader_commit.compare_exchange_weak(
                cur,
                leader_commit_index,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn last_leader_contact_ms(&self) -> u64 {
        self.last_leader_contact_ms.load(Ordering::Acquire)
    }

    pub fn last_observed_leader_commit(&self) -> u64 {
        self.last_observed_leader_commit.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuorumFreshnessStatus {
    FreshLeader {
        applied_index: u64,
        millis_since_quorum_ack: u64,
    },
    FreshFollower {
        leader_id: u64,
        applied_index: u64,
        contact_age_ms: u64,
    },
}

/// Evaluate real consensus freshness for sensitive/mutating operations:
/// - **Multi-voter Leader:** requires OpenRaft 0.9.26's native `metrics.millis_since_quorum_ack`
///   to be `Some(ms) && ms <= max_stale_ms`.
/// - **Single-voter Leader:** confirms linearizable leadership via `raft.ensure_linearizable()`.
/// - **Follower / Learner:** requires `current_leader.is_some()`, recent verified leader contact
///   (`now_ms - last_leader_contact_ms <= max_stale_ms`), AND `last_applied >= last_observed_leader_commit`.
/// - **Candidate / Shutdown / Uninitialized:** fails closed.
pub async fn check_quorum_freshness(
    raft: &NexusRaft,
    tracker: &ConsensusFreshnessTracker,
    max_stale_ms: u64,
) -> std::result::Result<QuorumFreshnessStatus, String> {
    let m = raft.metrics().borrow().clone();
    let applied_index = m.last_applied.map(|l| l.index).unwrap_or(0);
    let voter_count = m.membership_config.membership().voter_ids().count();

    match m.state {
        openraft::ServerState::Leader => {
            if voter_count <= 1 {
                tokio::time::timeout(Duration::from_secs(2), raft.ensure_linearizable())
                    .await
                    .map_err(|_| "Single-voter linearizable read-index timed out".to_string())?
                    .map_err(|e| format!("Leader linearizable check failed: {}", e))?;
                return Ok(QuorumFreshnessStatus::FreshLeader {
                    applied_index,
                    millis_since_quorum_ack: 0,
                });
            }
            match m.millis_since_quorum_ack {
                Some(ms) if ms <= max_stale_ms => Ok(QuorumFreshnessStatus::FreshLeader {
                    applied_index,
                    millis_since_quorum_ack: ms,
                }),
                Some(ms) => Err(format!(
                    "Leader quorum ACK stale ({}ms > {}ms max) — failing closed",
                    ms, max_stale_ms
                )),
                None => Err(
                    "Leader has not yet received a confirmed quorum AppendEntries ACK — failing closed"
                        .to_string(),
                ),
            }
        }
        openraft::ServerState::Follower | openraft::ServerState::Learner => {
            let Some(leader_id) = m.current_leader else {
                return Err(
                    "Node has no known Raft leader — failing closed for sensitive operation"
                        .to_string(),
                );
            };
            let last_contact = tracker.last_leader_contact_ms();
            if last_contact == 0 {
                return Err(
                    "Follower has not observed a verified leader AppendEntries heartbeat — failing closed"
                        .to_string(),
                );
            }
            let age_ms = security_now_ms().saturating_sub(last_contact);
            if age_ms > max_stale_ms {
                return Err(format!(
                    "Follower leader contact stale ({}ms > {}ms max) — partitioned, failing closed",
                    age_ms, max_stale_ms
                ));
            }
            let obs_commit = tracker.last_observed_leader_commit();
            let mut effective_applied = applied_index;
            if effective_applied < obs_commit {
                // Allow a brief in-flight local `redb` apply to complete before failing closed.
                if let Ok(m_after) = raft
                    .wait(Some(Duration::from_millis(400)))
                    .applied_index_at_least(Some(obs_commit), "follower_freshness_catchup")
                    .await
                {
                    effective_applied = m_after.last_applied.map(|l| l.index).unwrap_or(0);
                }
            }
            if effective_applied < obs_commit {
                return Err(format!(
                    "Follower applied index {} lags observed leader commit {} — failing closed",
                    effective_applied, obs_commit
                ));
            }
            Ok(QuorumFreshnessStatus::FreshFollower {
                leader_id,
                applied_index: effective_applied,
                contact_age_ms: age_ms,
            })
        }
        other => Err(format!(
            "Node in Raft {:?} state without quorum authority — failing closed",
            other
        )),
    }
}

#[derive(Clone)]
pub struct RedbRaftStateMachine {
    db: Arc<RedbDatabase>,
    peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>,
    /// All usable (`Active` + `Rotating`) Ed25519 pubkeys per Raft node (supports zero-downtime key rotation).
    peer_all_pubkeys: Arc<RwLock<BTreeMap<u64, Vec<String>>>>,
    #[cfg(feature = "storage-p2p")]
    peer_iroh_ids: Option<Arc<RwLock<BTreeMap<iroh::EndpointId, u64>>>>,
}

impl RedbRaftStateMachine {
    pub fn new(db: Arc<RedbDatabase>, peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>) -> Self {
        let initial_all: BTreeMap<u64, Vec<String>> = peer_pubkeys
            .read()
            .map(|g| g.iter().map(|(k, v)| (*k, vec![v.clone()])).collect())
            .unwrap_or_default();
        Self {
            db,
            peer_pubkeys,
            peer_all_pubkeys: Arc::new(RwLock::new(initial_all)),
            #[cfg(feature = "storage-p2p")]
            peer_iroh_ids: None,
        }
    }

    pub fn with_peer_all_pubkeys(
        mut self,
        peer_all_pubkeys: Arc<RwLock<BTreeMap<u64, Vec<String>>>>,
    ) -> Self {
        self.peer_all_pubkeys = peer_all_pubkeys;
        self
    }

    #[cfg(feature = "storage-p2p")]
    pub fn with_peer_iroh_ids(
        mut self,
        peer_iroh_ids: Arc<RwLock<BTreeMap<iroh::EndpointId, u64>>>,
    ) -> Self {
        self.peer_iroh_ids = Some(peer_iroh_ids);
        self
    }

    pub fn peer_all_pubkeys(&self) -> Arc<RwLock<BTreeMap<u64, Vec<String>>>> {
        self.peer_all_pubkeys.clone()
    }

    pub fn read_applied_state(&self) -> Result<(Option<LogId<u64>>, NexusAppliedState)> {
        let (last_applied, _, app_state) = self.read_applied_state_with_membership()?;
        Ok((last_applied, app_state))
    }

    /// Read `(last_applied, last_membership, app_state)` atomically in one `redb` read snapshot.
    pub fn read_applied_state_with_membership(
        &self,
    ) -> Result<(
        Option<LogId<u64>>,
        StoredMembership<u64, NexusRaftNode>,
        NexusAppliedState,
    )> {
        let rt = self.db.begin_read()?;
        let meta = rt.open_table(SM_META)?;
        let st = rt.open_table(SM_STATE)?;
        let last_applied = match meta.get("last_applied")? {
            Some(g) => serde_json::from_slice(g.value())?,
            None => None,
        };
        let last_membership = match meta.get("last_membership")? {
            Some(g) => serde_json::from_slice(g.value())?,
            None => StoredMembership::default(),
        };
        let app_state = match st.get("app_state")? {
            Some(g) => serde_json::from_slice(g.value())?,
            None => NexusAppliedState::default(),
        };
        Ok((last_applied, last_membership, app_state))
    }

    /// Rebuild authorized peer pubkeys (AND Iroh EndpointIds when `storage-p2p` is active)
    /// strictly from committed membership + committed `key_registry` MINUS revoked keys.
    /// MUST ONLY be called AFTER durable `redb::WriteTransaction::commit()` succeeds!
    fn rebuild_peer_pubkeys_post_commit(
        &self,
        membership: &StoredMembership<u64, NexusRaftNode>,
        app_state: &NexusAppliedState,
    ) {
        let mut nodes_iter = membership.nodes().peekable();
        if nodes_iter.peek().is_none() {
            if let Ok(mut guard) = self.peer_pubkeys.write() {
                guard.retain(|nid, _| {
                    !app_state.revoked_keys.contains_key(&format!("node-{}", nid))
                });
            }
            return;
        }
        let mut rebuilt_primary: BTreeMap<u64, String> = BTreeMap::new();
        let mut rebuilt_all: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        #[cfg(feature = "storage-p2p")]
        let mut rebuilt_iroh: BTreeMap<iroh::EndpointId, u64> = BTreeMap::new();

        for (nid, node) in nodes_iter {
            let mut usable_pks: Vec<String> = Vec::new();
            let base_revoked = app_state.revoked_keys.contains_key(&node.node_id_str)
                || app_state.revoked_keys.contains_key(&format!("node-{}", nid));

            // 1. Collect all usable (`Active` or `Rotating`) keys bound to this Raft node in `key_registry`.
            let mut registry_has_node_entries = false;
            for entry in app_state.key_registry.values() {
                if entry.principal_kind != PrincipalKind::Node {
                    continue;
                }
                let matches_node =
                    entry.raft_node_id == Some(*nid) || entry.key_id == node.node_id_str;
                if !matches_node {
                    continue;
                }
                registry_has_node_entries = true;
                if entry.is_usable() && !app_state.revoked_keys.contains_key(&entry.key_id) {
                    if !usable_pks.contains(&entry.pubkey_b64) {
                        // Prefer Active over Rotating as first (primary) entry.
                        if entry.status == KeyLifecycleStatus::Active {
                            usable_pks.insert(0, entry.pubkey_b64.clone());
                        } else {
                            usable_pks.push(entry.pubkey_b64.clone());
                        }
                    }
                    #[cfg(feature = "storage-p2p")]
                    if let Some(ref eid_str) = entry.iroh_endpoint_id {
                        if let Ok(eid) = eid_str.parse::<iroh::EndpointId>() {
                            rebuilt_iroh.insert(eid, *nid);
                        }
                    }
                }
            }

            // 2. If `key_registry` has no entries for this node (e.g. minimal Workstream 0 proto tests),
            //    fall back to membership's `NexusRaftNode` pubkey + Iroh EndpointId unless revoked.
            if !registry_has_node_entries && !base_revoked && !node.ed25519_pubkey.is_empty() {
                usable_pks.push(node.ed25519_pubkey.clone());
                #[cfg(feature = "storage-p2p")]
                if let Some(ref eid_str) = node.iroh_endpoint_id {
                    if let Ok(eid) = eid_str.parse::<iroh::EndpointId>() {
                        rebuilt_iroh.insert(eid, *nid);
                    }
                }
            }

            if let Some(primary) = usable_pks.first() {
                rebuilt_primary.insert(*nid, primary.clone());
                rebuilt_all.insert(*nid, usable_pks);
            }
        }

        if let Ok(mut guard) = self.peer_pubkeys.write() {
            *guard = rebuilt_primary;
        }
        if let Ok(mut guard) = self.peer_all_pubkeys.write() {
            *guard = rebuilt_all;
        }
        #[cfg(feature = "storage-p2p")]
        if let Some(ref iroh_map) = self.peer_iroh_ids {
            if let Ok(mut guard) = iroh_map.write() {
                *guard = rebuilt_iroh;
            }
        }
    }

    async fn load_meta_and_state_async(
        &self,
    ) -> std::result::Result<
        (
            Option<LogId<u64>>,
            StoredMembership<u64, NexusRaftNode>,
            NexusAppliedState,
        ),
        StorageError<u64>,
    > {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.load_meta_and_state())
            .await
            .map_err(storage_read_err)?
    }

    fn load_meta_and_state(
        &self,
    ) -> std::result::Result<
        (
            Option<LogId<u64>>,
            StoredMembership<u64, NexusRaftNode>,
            NexusAppliedState,
        ),
        StorageError<u64>,
    > {
        let rt = self.db.begin_read().map_err(storage_read_err)?;
        let meta = rt.open_table(SM_META).map_err(storage_read_err)?;
        let st = rt.open_table(SM_STATE).map_err(storage_read_err)?;
        let last_applied: Option<LogId<u64>> = match meta.get("last_applied").map_err(storage_read_err)? {
            Some(g) => serde_json::from_slice(g.value()).map_err(storage_read_err)?,
            None => None,
        };
        let last_membership: StoredMembership<u64, NexusRaftNode> =
            match meta.get("last_membership").map_err(storage_read_err)? {
                Some(g) => serde_json::from_slice(g.value()).map_err(storage_read_err)?,
                None => StoredMembership::default(),
            };
        let app_state: NexusAppliedState = match st.get("app_state").map_err(storage_read_err)? {
            Some(g) => serde_json::from_slice(g.value()).map_err(storage_read_err)?,
            None => NexusAppliedState::default(),
        };
        Ok((last_applied, last_membership, app_state))
    }
}

impl RaftSnapshotBuilder<NexusRaftTypeConfig> for RedbRaftStateMachine {
    async fn build_snapshot(
        &mut self,
    ) -> std::result::Result<Snapshot<NexusRaftTypeConfig>, StorageError<u64>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let (last_applied, last_membership, app_state) = this.load_meta_and_state()?;
            let snapshot_bytes =
                VerifiedSnapshotBlob::create(last_applied, last_membership.clone(), app_state)
                    .map_err(storage_write_err)?;
            let snap_id = format!(
                "snap-{}-{}",
                last_applied.map(|l| l.index).unwrap_or(0),
                &blake3::hash(&snapshot_bytes).to_hex()[..12]
            );
            let meta = SnapshotMeta {
                last_log_id: last_applied,
                last_membership,
                snapshot_id: snap_id,
            };
            let meta_bytes = serde_json::to_vec(&meta).map_err(storage_write_err)?;

            let wt = this.db.begin_write().map_err(storage_write_err)?;
            {
                let mut tbl = wt.open_table(SM_META).map_err(storage_write_err)?;
                tbl.insert("snapshot_meta", meta_bytes.as_slice())
                    .map_err(storage_write_err)?;
                tbl.insert("snapshot_bytes", snapshot_bytes.as_slice())
                    .map_err(storage_write_err)?;
            }
            wt.commit().map_err(storage_write_err)?;

            Ok(Snapshot {
                meta,
                snapshot: Box::new(Cursor::new(snapshot_bytes)),
            })
        })
        .await
        .map_err(storage_write_err)?
    }
}

impl RaftStateMachine<NexusRaftTypeConfig> for RedbRaftStateMachine {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> std::result::Result<(Option<LogId<u64>>, StoredMembership<u64, NexusRaftNode>), StorageError<u64>>
    {
        let (last_applied, last_membership, app_state) = self.load_meta_and_state_async().await?;
        self.rebuild_peer_pubkeys_post_commit(&last_membership, &app_state);
        Ok((last_applied, last_membership))
    }

    async fn apply<I>(
        &mut self,
        entries: I,
    ) -> std::result::Result<Vec<NexusRaftResponse>, StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<NexusRaftTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let (mut last_applied, mut last_membership, mut app_state) =
            self.load_meta_and_state_async().await?;
        let mut responses = Vec::new();
        let mut auth_state_changed = false;

        for entry in entries {
            last_applied = Some(entry.log_id);
            match entry.payload {
                EntryPayload::Blank => {
                    responses.push(NexusRaftResponse::Released {
                        workload_id: String::new(),
                        released: false,
                    });
                }
                EntryPayload::Normal(cmd) => {
                    if matches!(
                        cmd,
                        NexusRaftCommand::RevokeKey { .. }
                            | NexusRaftCommand::EnrollKey { .. }
                            | NexusRaftCommand::BeginKeyRotation { .. }
                            | NexusRaftCommand::RevokePrincipalKey { .. }
                    ) {
                        auth_state_changed = true;
                    }
                    let resp = app_state.apply_command(entry.log_id.index, &cmd);
                    responses.push(resp);
                }
                EntryPayload::Membership(m) => {
                    last_membership = StoredMembership::new(Some(entry.log_id), m);
                    auth_state_changed = true;
                    responses.push(NexusRaftResponse::Released {
                        workload_id: String::new(),
                        released: false,
                    });
                }
            }
        }

        // ATOMIC commit of application state + last_applied + last_membership + replicated
        // `SYS_KEY_REGISTRY` view in ONE single `redb::WriteTransaction`!
        let la_bytes = serde_json::to_vec(&last_applied).map_err(storage_write_err)?;
        let lm_bytes = serde_json::to_vec(&last_membership).map_err(storage_write_err)?;
        let st_bytes = serde_json::to_vec(&app_state).map_err(storage_write_err)?;
        let applied_idx = last_applied.map(|l| l.index).unwrap_or(0);
        let key_reg_snapshot = if !app_state.key_registry.is_empty() {
            Some(app_state.key_registry.clone())
        } else {
            None
        };
        let crypto_policy_snapshot = app_state.crypto_policy.clone();
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut meta = wt.open_table(SM_META).map_err(storage_write_err)?;
                meta.insert("last_applied", la_bytes.as_slice())
                    .map_err(storage_write_err)?;
                meta.insert("last_membership", lm_bytes.as_slice())
                    .map_err(storage_write_err)?;
                let mut st = wt.open_table(SM_STATE).map_err(storage_write_err)?;
                st.insert("app_state", st_bytes.as_slice())
                    .map_err(storage_write_err)?;
            }
            if let Some(ref reg) = key_reg_snapshot {
                sync_replicated_key_registry_in_txn(&wt, reg, applied_idx)
                    .map_err(storage_write_err)?;
            }
            sync_crypto_policy_in_txn(&wt, &crypto_policy_snapshot)
                .map_err(storage_write_err)?;
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;

        // Update in-memory peer authorization map ONLY AFTER durable redb commit succeeded!
        if auth_state_changed {
            self.rebuild_peer_pubkeys_post_commit(&last_membership, &app_state);
        }

        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> std::result::Result<Box<Cursor<Vec<u8>>>, StorageError<u64>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, NexusRaftNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> std::result::Result<(), StorageError<u64>> {
        let raw = snapshot.into_inner();
        let verified = VerifiedSnapshotBlob::parse_and_verify(&raw).map_err(storage_write_err)?;

        let la_bytes = serde_json::to_vec(&meta.last_log_id).map_err(storage_write_err)?;
        let lm_bytes = serde_json::to_vec(&meta.last_membership).map_err(storage_write_err)?;
        let st_bytes = serde_json::to_vec(&verified.state).map_err(storage_write_err)?;
        let sm_bytes = serde_json::to_vec(meta).map_err(storage_write_err)?;
        let applied_idx = meta.last_log_id.map(|l| l.index).unwrap_or(0);
        let key_reg_snapshot = if !verified.state.key_registry.is_empty() {
            Some(verified.state.key_registry.clone())
        } else {
            None
        };
        let crypto_policy_snapshot = verified.state.crypto_policy.clone();

        // ATOMIC install: crash before commit leaves prior state intact!
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut m = wt.open_table(SM_META).map_err(storage_write_err)?;
                m.insert("last_applied", la_bytes.as_slice())
                    .map_err(storage_write_err)?;
                m.insert("last_membership", lm_bytes.as_slice())
                    .map_err(storage_write_err)?;
                m.insert("snapshot_meta", sm_bytes.as_slice())
                    .map_err(storage_write_err)?;
                m.insert("snapshot_bytes", raw.as_slice())
                    .map_err(storage_write_err)?;
                let mut st = wt.open_table(SM_STATE).map_err(storage_write_err)?;
                st.insert("app_state", st_bytes.as_slice())
                    .map_err(storage_write_err)?;
            }
            if let Some(ref reg) = key_reg_snapshot {
                sync_replicated_key_registry_in_txn(&wt, reg, applied_idx)
                    .map_err(storage_write_err)?;
            }
            sync_crypto_policy_in_txn(&wt, &crypto_policy_snapshot)
                .map_err(storage_write_err)?;
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;

        // Rebuild peer authorization map ONLY AFTER snapshot durably committed!
        self.rebuild_peer_pubkeys_post_commit(&meta.last_membership, &verified.state);
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> std::result::Result<Option<Snapshot<NexusRaftTypeConfig>>, StorageError<u64>> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let rt = db.begin_read().map_err(storage_read_err)?;
            let meta_tbl = rt.open_table(SM_META).map_err(storage_read_err)?;
            let Some(m_guard) = meta_tbl.get("snapshot_meta").map_err(storage_read_err)? else {
                return Ok(None);
            };
            let Some(b_guard) = meta_tbl.get("snapshot_bytes").map_err(storage_read_err)? else {
                return Ok(None);
            };
            let meta: SnapshotMeta<u64, NexusRaftNode> =
                serde_json::from_slice(m_guard.value()).map_err(storage_read_err)?;
            let bytes = b_guard.value().to_vec();
            Ok(Some(Snapshot {
                meta,
                snapshot: Box::new(Cursor::new(bytes)),
            }))
        })
        .await
        .map_err(storage_read_err)?
    }
}

// =============================================================================
// 5. Ed25519-Authenticated Peer Raft Network Transport
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "rpc", content = "payload", rename_all = "snake_case")]
pub enum RaftWireRpc {
    Vote(VoteRequest<u64>),
    AppendEntries(AppendEntriesRequest<NexusRaftTypeConfig>),
    InstallSnapshot(InstallSnapshotRequest<NexusRaftTypeConfig>),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "resp", content = "payload", rename_all = "snake_case")]
pub enum RaftWireResponse {
    Vote(std::result::Result<VoteResponse<u64>, RaftError<u64>>),
    AppendEntries(std::result::Result<AppendEntriesResponse<u64>, RaftError<u64>>),
    InstallSnapshot(
        std::result::Result<InstallSnapshotResponse<u64>, RaftError<u64, InstallSnapshotError>>,
    ),
    AuthRejected { reason: String },
}

/// Binary wire framing magic for `SignedRaftEnvelope` (`NXRE` + v1) and `SignedRaftResponseEnvelope` (`NXRR` + v1).
/// Eliminates `serde_json`'s ~3.8× `[u8]` integer-array expansion over WAN/mobile WireGuard links
/// while remaining 100% backward-compatible with legacy JSON envelopes (`{...}`).
const RAFT_REQ_WIRE_MAGIC: &[u8; 4] = b"NXRE";
const RAFT_RESP_WIRE_MAGIC: &[u8; 4] = b"NXRR";
const RAFT_WIRE_VERSION: u8 = 1;

/// Every OpenRaft wire RPC is signed over its exact raw wire payload bytes (verify-before-parse)
/// by the sender's enrolled Ed25519 node identity key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRaftEnvelope {
    pub sender_node_id: u64,
    pub rpc_bytes: Vec<u8>,
    pub signature_b64: String,
}

impl SignedRaftEnvelope {
    fn canonical_payload(sender_node_id: u64, rpc_bytes: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32 + rpc_bytes.len());
        buf.extend_from_slice(b"NEXUS-OPENRAFT-RPC-v1\n");
        buf.extend_from_slice(&sender_node_id.to_be_bytes());
        buf.extend_from_slice(&(rpc_bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(rpc_bytes);
        buf
    }

    pub fn sign(sender_node_id: u64, rpc: RaftWireRpc, sk_b64: &str) -> Result<Self> {
        let rpc_bytes = serde_json::to_vec(&rpc)?;
        let payload = Self::canonical_payload(sender_node_id, &rpc_bytes);
        let signature_b64 = ed25519_sign(sk_b64, &payload)?;
        Ok(Self {
            sender_node_id,
            rpc_bytes,
            signature_b64,
        })
    }

    /// Encode into compact binary wire format (`NXRE` v1) — zero JSON `[u8]` integer-array bloat.
    pub fn encode_wire(&self) -> Result<Vec<u8>> {
        let sig_bytes = self.signature_b64.as_bytes();
        let sig_len = u16::try_from(sig_bytes.len())
            .map_err(|_| anyhow!("Raft envelope signature exceeds u16::MAX"))?;
        let rpc_len = u32::try_from(self.rpc_bytes.len())
            .map_err(|_| anyhow!("Raft envelope payload exceeds u32::MAX"))?;
        let mut out = Vec::with_capacity(4 + 1 + 8 + 2 + sig_bytes.len() + 4 + self.rpc_bytes.len());
        out.extend_from_slice(RAFT_REQ_WIRE_MAGIC);
        out.push(RAFT_WIRE_VERSION);
        out.extend_from_slice(&self.sender_node_id.to_be_bytes());
        out.extend_from_slice(&sig_len.to_be_bytes());
        out.extend_from_slice(sig_bytes);
        out.extend_from_slice(&rpc_len.to_be_bytes());
        out.extend_from_slice(&self.rpc_bytes);
        Ok(out)
    }

    /// Decode either compact binary `NXRE` v1 or legacy JSON `SignedRaftEnvelope`.
    pub fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.starts_with(RAFT_REQ_WIRE_MAGIC) {
            if bytes.len() < 4 + 1 + 8 + 2 + 4 {
                anyhow::bail!("Truncated NXRE Raft request frame ({} bytes)", bytes.len());
            }
            if bytes[4] != RAFT_WIRE_VERSION {
                anyhow::bail!("Unsupported NXRE Raft request version {}", bytes[4]);
            }
            let sender_node_id = u64::from_be_bytes(bytes[5..13].try_into()?);
            let sig_len = u16::from_be_bytes(bytes[13..15].try_into()?) as usize;
            let sig_end = 15 + sig_len;
            if bytes.len() < sig_end + 4 {
                anyhow::bail!("Truncated NXRE Raft signature field");
            }
            let signature_b64 = std::str::from_utf8(&bytes[15..sig_end])
                .context("Non-UTF8 signature in NXRE frame")?
                .to_string();
            let rpc_len = u32::from_be_bytes(bytes[sig_end..sig_end + 4].try_into()?) as usize;
            let rpc_start = sig_end + 4;
            if rpc_start + rpc_len != bytes.len() {
                anyhow::bail!(
                    "NXRE Raft frame length mismatch: header declares {} payload bytes, got {}",
                    rpc_len,
                    bytes.len().saturating_sub(rpc_start)
                );
            }
            return Ok(Self {
                sender_node_id,
                rpc_bytes: bytes[rpc_start..].to_vec(),
                signature_b64,
            });
        }
        Ok(serde_json::from_slice(bytes)?)
    }

    pub fn verify_and_decode(&self, enrolled_pubkey: &str) -> Result<RaftWireRpc> {
        let payload = Self::canonical_payload(self.sender_node_id, &self.rpc_bytes);
        if !ed25519_verify(enrolled_pubkey, &payload, &self.signature_b64) {
            anyhow::bail!(
                "Invalid Ed25519 signature on Raft RPC from node {}",
                self.sender_node_id
            );
        }
        Ok(serde_json::from_slice(&self.rpc_bytes)?)
    }
}

/// Every OpenRaft wire RPC response is ALSO signed over its exact raw wire bytes by the
/// responding node's Ed25519 key (bidirectional verify-before-parse!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRaftResponseEnvelope {
    pub responder_node_id: u64,
    pub resp_bytes: Vec<u8>,
    pub signature_b64: String,
}

impl SignedRaftResponseEnvelope {
    fn canonical_payload(responder_node_id: u64, resp_bytes: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32 + resp_bytes.len());
        buf.extend_from_slice(b"NEXUS-OPENRAFT-RESP-v1\n");
        buf.extend_from_slice(&responder_node_id.to_be_bytes());
        buf.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(resp_bytes);
        buf
    }

    pub fn sign(responder_node_id: u64, resp: &RaftWireResponse, sk_b64: &str) -> Result<Self> {
        let resp_bytes = serde_json::to_vec(resp)?;
        let payload = Self::canonical_payload(responder_node_id, &resp_bytes);
        let signature_b64 = ed25519_sign(sk_b64, &payload)?;
        Ok(Self {
            responder_node_id,
            resp_bytes,
            signature_b64,
        })
    }

    /// Encode into compact binary wire format (`NXRR` v1) — zero JSON `[u8]` integer-array bloat.
    pub fn encode_wire(&self) -> Result<Vec<u8>> {
        let sig_bytes = self.signature_b64.as_bytes();
        let sig_len = u16::try_from(sig_bytes.len())
            .map_err(|_| anyhow!("Raft response signature exceeds u16::MAX"))?;
        let resp_len = u32::try_from(self.resp_bytes.len())
            .map_err(|_| anyhow!("Raft response payload exceeds u32::MAX"))?;
        let mut out = Vec::with_capacity(4 + 1 + 8 + 2 + sig_bytes.len() + 4 + self.resp_bytes.len());
        out.extend_from_slice(RAFT_RESP_WIRE_MAGIC);
        out.push(RAFT_WIRE_VERSION);
        out.extend_from_slice(&self.responder_node_id.to_be_bytes());
        out.extend_from_slice(&sig_len.to_be_bytes());
        out.extend_from_slice(sig_bytes);
        out.extend_from_slice(&resp_len.to_be_bytes());
        out.extend_from_slice(&self.resp_bytes);
        Ok(out)
    }

    /// Decode either compact binary `NXRR` v1 or legacy JSON `SignedRaftResponseEnvelope`.
    pub fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.starts_with(RAFT_RESP_WIRE_MAGIC) {
            if bytes.len() < 4 + 1 + 8 + 2 + 4 {
                anyhow::bail!("Truncated NXRR Raft response frame ({} bytes)", bytes.len());
            }
            if bytes[4] != RAFT_WIRE_VERSION {
                anyhow::bail!("Unsupported NXRR Raft response version {}", bytes[4]);
            }
            let responder_node_id = u64::from_be_bytes(bytes[5..13].try_into()?);
            let sig_len = u16::from_be_bytes(bytes[13..15].try_into()?) as usize;
            let sig_end = 15 + sig_len;
            if bytes.len() < sig_end + 4 {
                anyhow::bail!("Truncated NXRR Raft response signature field");
            }
            let signature_b64 = std::str::from_utf8(&bytes[15..sig_end])
                .context("Non-UTF8 signature in NXRR frame")?
                .to_string();
            let resp_len = u32::from_be_bytes(bytes[sig_end..sig_end + 4].try_into()?) as usize;
            let resp_start = sig_end + 4;
            if resp_start + resp_len != bytes.len() {
                anyhow::bail!(
                    "NXRR Raft response frame length mismatch: header declares {} payload bytes, got {}",
                    resp_len,
                    bytes.len().saturating_sub(resp_start)
                );
            }
            return Ok(Self {
                responder_node_id,
                resp_bytes: bytes[resp_start..].to_vec(),
                signature_b64,
            });
        }
        Ok(serde_json::from_slice(bytes)?)
    }

    pub fn verify_and_decode(
        &self,
        expected_responder_id: u64,
        expected_pubkey: &str,
    ) -> Result<RaftWireResponse> {
        if self.responder_node_id != expected_responder_id {
            anyhow::bail!(
                "Raft response responder mismatch: expected node {}, got {}",
                expected_responder_id,
                self.responder_node_id
            );
        }
        let payload = Self::canonical_payload(self.responder_node_id, &self.resp_bytes);
        if !ed25519_verify(expected_pubkey, &payload, &self.signature_b64) {
            anyhow::bail!(
                "Invalid Ed25519 signature on Raft response from node {}",
                self.responder_node_id
            );
        }
        Ok(serde_json::from_slice(&self.resp_bytes)?)
    }
    pub fn verify_and_decode_any(
        &self,
        expected_responder_id: u64,
        candidate_pubkeys: &[String],
    ) -> Result<RaftWireResponse> {
        if self.responder_node_id != expected_responder_id {
            anyhow::bail!(
                "Raft response responder mismatch: expected node {}, got {}",
                expected_responder_id,
                self.responder_node_id
            );
        }
        let payload = Self::canonical_payload(self.responder_node_id, &self.resp_bytes);
        if candidate_pubkeys
            .iter()
            .any(|pk| ed25519_verify(pk, &payload, &self.signature_b64))
        {
            return Ok(serde_json::from_slice(&self.resp_bytes)?);
        }
        anyhow::bail!(
            "Invalid Ed25519 signature on Raft response from node {}",
            self.responder_node_id
        )
    }
}

/// Bind the authenticated sender node ID strictly to the candidate/leader identity claimed inside
/// the Raft RPC payload so an enrolled peer can NEVER impersonate another node's candidate/leader!
pub fn verify_rpc_sender_consistency(sender_node_id: u64, rpc: &RaftWireRpc) -> Result<()> {
    let claimed = match rpc {
        RaftWireRpc::Vote(v) => v.vote.leader_id().node_id,
        RaftWireRpc::AppendEntries(ae) => ae.vote.leader_id().node_id,
        RaftWireRpc::InstallSnapshot(is) => is.vote.leader_id().node_id,
    };
    if claimed != sender_node_id {
        anyhow::bail!(
            "Raft RPC identity impersonation rejected: authenticated sender node {} claimed Raft leader/candidate node {}",
            sender_node_id,
            claimed
        );
    }
    Ok(())
}

/// Shared authenticated Raft RPC dispatcher used by BOTH production Iroh/QUIC and test TCP.
pub async fn dispatch_signed_raft_request(
    local_node_id: u64,
    local_sk_b64: &str,
    raft: &NexusRaft,
    peer_pubkeys: &Arc<RwLock<BTreeMap<u64, String>>>,
    raw_request_bytes: &[u8],
    authenticated_transport_node_id: Option<u64>,
) -> Result<Vec<u8>> {
    dispatch_signed_raft_request_full(
        local_node_id,
        local_sk_b64,
        raft,
        peer_pubkeys,
        None,
        None,
        raw_request_bytes,
        authenticated_transport_node_id,
    )
    .await
}

/// Full authenticated Raft RPC dispatcher supporting:
/// - Multi-key peer verification (`peer_all_pubkeys`) for zero-downtime node key rotation
/// - Real follower freshness tracking (`ConsensusFreshnessTracker`) updated ONLY after verified
///   `AppendEntries` is accepted by OpenRaft without conflict or higher-vote rejection!
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_signed_raft_request_full(
    local_node_id: u64,
    local_sk_b64: &str,
    raft: &NexusRaft,
    peer_pubkeys: &Arc<RwLock<BTreeMap<u64, String>>>,
    peer_all_pubkeys: Option<&Arc<RwLock<BTreeMap<u64, Vec<String>>>>>,
    freshness: Option<&Arc<ConsensusFreshnessTracker>>,
    raw_request_bytes: &[u8],
    authenticated_transport_node_id: Option<u64>,
) -> Result<Vec<u8>> {
    let wire_is_binary = raw_request_bytes.starts_with(RAFT_REQ_WIRE_MAGIC);
    let resp = match SignedRaftEnvelope::decode_wire(raw_request_bytes) {
        Err(e) => RaftWireResponse::AuthRejected {
            reason: format!("Malformed SignedRaftEnvelope: {}", e),
        },
        Ok(env) => {
            if let Some(transport_nid) = authenticated_transport_node_id {
                if transport_nid != env.sender_node_id {
                    let r = RaftWireResponse::AuthRejected {
                        reason: format!(
                            "Transport peer identity mismatch: authenticated Iroh peer is node {}, envelope claimed node {}",
                            transport_nid, env.sender_node_id
                        ),
                    };
                    let signed = SignedRaftResponseEnvelope::sign(local_node_id, &r, local_sk_b64)?;
                    return if wire_is_binary {
                        signed.encode_wire()
                    } else {
                        Ok(serde_json::to_vec(&signed)?)
                    };
                }
            }
            let mut candidate_pks: Vec<String> = Vec::new();
            if let Some(all_map) = peer_all_pubkeys {
                if let Ok(g) = all_map.read() {
                    if let Some(list) = g.get(&env.sender_node_id) {
                        candidate_pks.extend(list.iter().cloned());
                    }
                }
            }
            if candidate_pks.is_empty() {
                if let Ok(g) = peer_pubkeys.read() {
                    if let Some(pk) = g.get(&env.sender_node_id) {
                        candidate_pks.push(pk.clone());
                    }
                }
            }
            if candidate_pks.is_empty() {
                RaftWireResponse::AuthRejected {
                    reason: format!(
                        "Sender node {} is not an authorized Raft peer (unenrolled, removed, or revoked)",
                        env.sender_node_id
                    ),
                }
            } else {
                let decoded = candidate_pks
                    .iter()
                    .find_map(|pk| env.verify_and_decode(pk).ok());
                match decoded {
                    None => RaftWireResponse::AuthRejected {
                        reason: format!(
                            "Invalid Ed25519 signature on Raft RPC from node {}",
                            env.sender_node_id
                        ),
                    },
                    Some(rpc) => match verify_rpc_sender_consistency(env.sender_node_id, &rpc) {
                        Err(e) => RaftWireResponse::AuthRejected {
                            reason: e.to_string(),
                        },
                        Ok(()) => match rpc {
                            RaftWireRpc::Vote(v) => RaftWireResponse::Vote(raft.vote(v).await),
                            RaftWireRpc::AppendEntries(ae) => {
                                let observed_commit =
                                    ae.leader_commit.map(|l| l.index).unwrap_or(0);
                                let ae_res = raft.append_entries(ae).await;
                                if let (Some(tracker), Ok(ref ok_resp)) = (freshness, &ae_res) {
                                    // Record leader contact + observed commit index ONLY when
                                    // OpenRaft actually accepted the leader's AppendEntries!
                                    if matches!(
                                        ok_resp,
                                        AppendEntriesResponse::Success
                                            | AppendEntriesResponse::PartialSuccess(_)
                                    ) {
                                        tracker.record_leader_append(
                                            security_now_ms(),
                                            observed_commit,
                                        );
                                    }
                                }
                                RaftWireResponse::AppendEntries(ae_res)
                            }
                            RaftWireRpc::InstallSnapshot(is) => {
                                RaftWireResponse::InstallSnapshot(raft.install_snapshot(is).await)
                            }
                        },
                    },
                }
            }
        }
    };
    let signed_resp = SignedRaftResponseEnvelope::sign(local_node_id, &resp, local_sk_b64)?;
    if wire_is_binary {
        signed_resp.encode_wire()
    } else {
        Ok(serde_json::to_vec(&signed_resp)?)
    }
}

/// Exchange one length-prefixed signed Raft RPC frame on an already-connected `TcpStream`.
async fn exchange_raft_frame_on_stream(
    stream: &mut TcpStream,
    payload: &[u8],
    response_timeout: Duration,
) -> Result<SignedRaftResponseEnvelope> {
    if payload.len() > MAX_RAFT_FRAME_BYTES {
        anyhow::bail!("Outbound Raft frame exceeds {} bytes", MAX_RAFT_FRAME_BYTES);
    }
    let len = (payload.len() as u32).to_be_bytes();
    tokio::time::timeout(response_timeout, async {
        stream.write_all(&len).await?;
        stream.write_all(payload).await?;
        stream.flush().await
    })
    .await
    .context("Raft request write timed out")??;

    let mut rlen = [0u8; 4];
    tokio::time::timeout(response_timeout, stream.read_exact(&mut rlen))
        .await
        .context("Raft response header timed out")??;
    let resp_len = u32::from_be_bytes(rlen) as usize;
    if resp_len == 0 || resp_len > MAX_RAFT_FRAME_BYTES {
        anyhow::bail!("Invalid Raft response frame length {}", resp_len);
    }
    let mut rbuf = vec![0u8; resp_len];
    tokio::time::timeout(response_timeout, stream.read_exact(&mut rbuf))
        .await
        .context("Raft response body timed out")??;
    SignedRaftResponseEnvelope::decode_wire(&rbuf)
}

/// Send a signed Raft request over local test TCP and verify the responder's Ed25519 signature!
/// NOTE: Raw TCP framing is test-only; production peer Raft traffic uses `IrohOpenRaftProtocol`.
pub async fn send_signed_raft_envelope_verified(
    addr: &str,
    env: &SignedRaftEnvelope,
    expected_responder_id: u64,
    expected_responder_pubkey: &str,
) -> Result<RaftWireResponse> {
    let signed_resp = send_signed_raft_envelope_raw(addr, env).await?;
    signed_resp.verify_and_decode(expected_responder_id, expected_responder_pubkey)
}

/// Raw TCP test helper returning the raw `SignedRaftResponseEnvelope` (for adversarial response tests).
pub async fn send_signed_raft_envelope_raw(
    addr: &str,
    env: &SignedRaftEnvelope,
) -> Result<SignedRaftResponseEnvelope> {
    let payload = env.encode_wire()?;
    if payload.len() > MAX_RAFT_FRAME_BYTES {
        anyhow::bail!("Outbound Raft frame exceeds {} bytes", MAX_RAFT_FRAME_BYTES);
    }
    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .context("Raft connect timed out")?
        .with_context(|| format!("Failed connecting to Raft peer '{}'", addr))?;
    let _ = stream.set_nodelay(true);
    exchange_raft_frame_on_stream(&mut stream, &payload, Duration::from_secs(8)).await
}

/// Backwards-compatible test helper (decodes response without requiring caller to supply responder pubkey).
pub async fn send_signed_raft_envelope(
    addr: &str,
    env: &SignedRaftEnvelope,
) -> Result<RaftWireResponse> {
    let signed_resp = send_signed_raft_envelope_raw(addr, env).await?;
    Ok(serde_json::from_slice(&signed_resp.resp_bytes)?)
}

/// Serve Ed25519-authenticated OpenRaft RPCs on test TCP `listener` (bidirectional signing).
/// Test-only: production peer Raft transport MUST use `IrohOpenRaftProtocol` (encrypted QUIC).
pub async fn serve_authenticated_raft_listener(
    listener: TcpListener,
    local_node_id: u64,
    local_sk_b64: String,
    raft: NexusRaft,
    peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>,
) {
    serve_authenticated_raft_listener_full(
        listener,
        local_node_id,
        Arc::new(RwLock::new(local_sk_b64)),
        raft,
        peer_pubkeys,
        None,
        None,
        None,
    )
    .await;
}

/// Full TCP OpenRaft listener supporting dynamic signing-key rotation, multi-key peer verification,
/// follower freshness tracking, and optional network-partition simulation (`partitioned` atomic).
#[allow(clippy::too_many_arguments)]
pub async fn serve_authenticated_raft_listener_full(
    mut listener: TcpListener,
    local_node_id: u64,
    active_sk_b64: Arc<RwLock<String>>,
    raft: NexusRaft,
    peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>,
    peer_all_pubkeys: Option<Arc<RwLock<BTreeMap<u64, Vec<String>>>>>,
    freshness: Option<Arc<ConsensusFreshnessTracker>>,
    partitioned: Option<Arc<std::sync::atomic::AtomicBool>>,
) {
    struct ListenerShutdownGuard {
        notify: Arc<tokio::sync::Notify>,
        stopped: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Drop for ListenerShutdownGuard {
        fn drop(&mut self) {
            self.stopped.store(true, Ordering::Release);
            self.notify.notify_waiters();
        }
    }
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let shutdown_stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _shutdown_guard = ListenerShutdownGuard {
        notify: shutdown_notify.clone(),
        stopped: shutdown_stopped.clone(),
    };
    let bind_addr = listener.local_addr().ok();
    let mut consecutive_accept_errs: u32 = 0;
    loop {
        if raft.metrics().borrow().running_state.is_err() {
            break;
        }
        let (mut stream, _) = match listener.accept().await {
            Ok(pair) => {
                consecutive_accept_errs = 0;
                pair
            }
            Err(_) => {
                consecutive_accept_errs = consecutive_accept_errs.saturating_add(1);
                // If Android netd/VpnService destroyed the listening socket during a dynamic TUN
                // rebuild, transparently rebind `bind_addr` so OpenRaft never stays unreachable.
                if consecutive_accept_errs >= 3 {
                    if let Some(addr) = bind_addr {
                        if let Ok(rebound) = TcpListener::bind(addr).await {
                            listener = rebound;
                            consecutive_accept_errs = 0;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if let Some(ref p) = partitioned {
            if p.load(Ordering::Acquire) {
                drop(stream);
                continue;
            }
        }
        let raft = raft.clone();
        let pubkeys = peer_pubkeys.clone();
        let all_pks = peer_all_pubkeys.clone();
        let fresh = freshness.clone();
        let sk_lock = active_sk_b64.clone();
        let part_flag = partitioned.clone();
        let conn_notify = shutdown_notify.clone();
        let conn_stopped = shutdown_stopped.clone();
        let _ = stream.set_nodelay(true);
        tokio::spawn(async move {
            loop {
                if conn_stopped.load(Ordering::Acquire)
                    || raft.metrics().borrow().running_state.is_err()
                    || part_flag
                        .as_ref()
                        .is_some_and(|p| p.load(Ordering::Acquire))
                {
                    break;
                }
                let mut hlen = [0u8; 4];
                let header_read = tokio::select! {
                    biased;
                    _ = conn_notify.notified() => break,
                    res = tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut hlen)) => res,
                };
                match header_read {
                    Ok(Ok(_)) => {}
                    _ => break,
                }
                if conn_stopped.load(Ordering::Acquire)
                    || raft.metrics().borrow().running_state.is_err()
                    || part_flag
                        .as_ref()
                        .is_some_and(|p| p.load(Ordering::Acquire))
                {
                    break;
                }
                let frame_len = u32::from_be_bytes(hlen) as usize;
                if frame_len == 0 || frame_len > MAX_RAFT_FRAME_BYTES {
                    break;
                }
                let mut buf = vec![0u8; frame_len];
                let body_read = tokio::select! {
                    biased;
                    _ = conn_notify.notified() => break,
                    res = tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buf)) => res,
                };
                match body_read {
                    Ok(Ok(_)) => {}
                    _ => break,
                }
                if conn_stopped.load(Ordering::Acquire)
                    || raft.metrics().borrow().running_state.is_err()
                    || part_flag
                        .as_ref()
                        .is_some_and(|p| p.load(Ordering::Acquire))
                {
                    break;
                }
                let sk = sk_lock.read().map(|g| g.clone()).unwrap_or_default();
                let Ok(rbytes) = dispatch_signed_raft_request_full(
                    local_node_id,
                    &sk,
                    &raft,
                    &pubkeys,
                    all_pks.as_ref(),
                    fresh.as_ref(),
                    &buf,
                    None,
                )
                .await
                else {
                    break;
                };
                if raft.metrics().borrow().running_state.is_err() {
                    break;
                }
                if stream
                    .write_all(&(rbytes.len() as u32).to_be_bytes())
                    .await
                    .is_err()
                    || stream.write_all(&rbytes).await.is_err()
                    || stream.flush().await.is_err()
                {
                    break;
                }
            }
        });
    }
}

/// Dynamic TCP Raft network factory used by `NexusNodeDaemon` in minimal `core` builds
/// (supports live local key rotation, multi-key response verification, and partition injection).
#[derive(Clone)]
pub struct DynamicTcpRaftNetworkFactory {
    pub local_node_id: u64,
    pub active_sk_b64: Arc<RwLock<String>>,
    pub peer_all_pubkeys: Arc<RwLock<BTreeMap<u64, Vec<String>>>>,
    pub partitioned: Arc<std::sync::atomic::AtomicBool>,
}

pub struct DynamicTcpRaftNetworkClient {
    local_node_id: u64,
    active_sk_b64: Arc<RwLock<String>>,
    peer_all_pubkeys: Arc<RwLock<BTreeMap<u64, Vec<String>>>>,
    partitioned: Arc<std::sync::atomic::AtomicBool>,
    target_id: u64,
    target_node: NexusRaftNode,
    /// Persistent keepalive TCP stream reused across RPCs (avoids per-heartbeat SYN storms
    /// and preserves TCP cwnd across WAN/mobile WireGuard links).
    conn: Option<TcpStream>,
}

impl DynamicTcpRaftNetworkClient {
    async fn send_verified(&mut self, rpc: RaftWireRpc) -> Result<RaftWireResponse> {
        if self.partitioned.load(Ordering::Acquire) {
            self.conn = None;
            anyhow::bail!("Node {} Raft transport is partitioned", self.local_node_id);
        }
        let sk = self
            .active_sk_b64
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let env = SignedRaftEnvelope::sign(self.local_node_id, rpc, &sk)?;
        let payload = env.encode_wire()?;
        let rpc_timeout = Duration::from_secs(8);

        let signed_resp = if let Some(ref mut stream) = self.conn {
            match exchange_raft_frame_on_stream(stream, &payload, rpc_timeout).await {
                Ok(resp) => resp,
                Err(_) => {
                    // Persistent socket went stale (peer restart / idle close) — reconnect once.
                    self.conn = None;
                    let mut fresh = tokio::time::timeout(
                        Duration::from_secs(3),
                        TcpStream::connect(&self.target_node.addr),
                    )
                    .await
                    .context("Raft reconnect timed out")?
                    .with_context(|| {
                        format!("Failed reconnecting to Raft peer '{}'", self.target_node.addr)
                    })?;
                    let _ = fresh.set_nodelay(true);
                    let resp = exchange_raft_frame_on_stream(&mut fresh, &payload, rpc_timeout).await?;
                    self.conn = Some(fresh);
                    resp
                }
            }
        } else {
            let mut fresh = tokio::time::timeout(
                Duration::from_secs(3),
                TcpStream::connect(&self.target_node.addr),
            )
            .await
            .context("Raft connect timed out")?
            .with_context(|| format!("Failed connecting to Raft peer '{}'", self.target_node.addr))?;
            let _ = fresh.set_nodelay(true);
            let resp = exchange_raft_frame_on_stream(&mut fresh, &payload, rpc_timeout).await?;
            self.conn = Some(fresh);
            resp
        };

        let mut pks = self
            .peer_all_pubkeys
            .read()
            .ok()
            .and_then(|g| g.get(&self.target_id).cloned())
            .unwrap_or_default();
        if !pks.contains(&self.target_node.ed25519_pubkey) {
            pks.push(self.target_node.ed25519_pubkey.clone());
        }
        let decoded = signed_resp.verify_and_decode_any(self.target_id, &pks)?;
        // Never keep a persistent socket alive after a Fatal peer shutdown or AuthRejected error
        // so the very next RPC reconnects cleanly to a restarted daemon instance on the same port.
        let drop_conn = matches!(
            &decoded,
            RaftWireResponse::AuthRejected { .. }
                | RaftWireResponse::AppendEntries(Err(RaftError::Fatal(_)))
                | RaftWireResponse::InstallSnapshot(Err(RaftError::Fatal(_)))
                | RaftWireResponse::Vote(Err(RaftError::Fatal(_)))
        );
        if drop_conn {
            self.conn = None;
        }
        Ok(decoded)
    }
}

impl RaftNetworkFactory<NexusRaftTypeConfig> for DynamicTcpRaftNetworkFactory {
    type Network = DynamicTcpRaftNetworkClient;

    async fn new_client(&mut self, target: u64, node: &NexusRaftNode) -> Self::Network {
        DynamicTcpRaftNetworkClient {
            local_node_id: self.local_node_id,
            active_sk_b64: self.active_sk_b64.clone(),
            peer_all_pubkeys: self.peer_all_pubkeys.clone(),
            partitioned: self.partitioned.clone(),
            target_id: target,
            target_node: node.clone(),
            conn: None,
        }
    }
}

impl RaftNetwork<NexusRaftTypeConfig> for DynamicTcpRaftNetworkClient {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<NexusRaftTypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        AppendEntriesResponse<u64>,
        RPCError<u64, NexusRaftNode, RaftError<u64>>,
    > {
        match self.send_verified(RaftWireRpc::AppendEntries(rpc)).await {
            Ok(RaftWireResponse::AppendEntries(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<NexusRaftTypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, NexusRaftNode, RaftError<u64, InstallSnapshotError>>,
    > {
        match self.send_verified(RaftWireRpc::InstallSnapshot(rpc)).await {
            Ok(RaftWireResponse::InstallSnapshot(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> std::result::Result<VoteResponse<u64>, RPCError<u64, NexusRaftNode, RaftError<u64>>> {
        match self.send_verified(RaftWireRpc::Vote(rpc)).await {
            Ok(RaftWireResponse::Vote(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }
}

#[derive(Clone)]
pub struct NexusRaftNetworkFactory {
    pub local_node_id: u64,
    pub local_sk_b64: String,
}

pub struct NexusRaftNetworkClient {
    local_node_id: u64,
    local_sk_b64: String,
    target_id: u64,
    target_node: NexusRaftNode,
}

impl RaftNetworkFactory<NexusRaftTypeConfig> for NexusRaftNetworkFactory {
    type Network = NexusRaftNetworkClient;

    async fn new_client(&mut self, target: u64, node: &NexusRaftNode) -> Self::Network {
        NexusRaftNetworkClient {
            local_node_id: self.local_node_id,
            local_sk_b64: self.local_sk_b64.clone(),
            target_id: target,
            target_node: node.clone(),
        }
    }
}

fn unreachable_err(e: impl fmt::Display) -> Unreachable {
    Unreachable::new(&std::io::Error::other(e.to_string()))
}

impl RaftNetwork<NexusRaftTypeConfig> for NexusRaftNetworkClient {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<NexusRaftTypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        AppendEntriesResponse<u64>,
        RPCError<u64, NexusRaftNode, RaftError<u64>>,
    > {
        let env = SignedRaftEnvelope::sign(
            self.local_node_id,
            RaftWireRpc::AppendEntries(rpc),
            &self.local_sk_b64,
        )
        .map_err(|e| RPCError::Unreachable(unreachable_err(e)))?;
        match send_signed_raft_envelope_verified(
            &self.target_node.addr,
            &env,
            self.target_id,
            &self.target_node.ed25519_pubkey,
        )
        .await
        {
            Ok(RaftWireResponse::AppendEntries(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<NexusRaftTypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, NexusRaftNode, RaftError<u64, InstallSnapshotError>>,
    > {
        let env = SignedRaftEnvelope::sign(
            self.local_node_id,
            RaftWireRpc::InstallSnapshot(rpc),
            &self.local_sk_b64,
        )
        .map_err(|e| RPCError::Unreachable(unreachable_err(e)))?;
        match send_signed_raft_envelope_verified(
            &self.target_node.addr,
            &env,
            self.target_id,
            &self.target_node.ed25519_pubkey,
        )
        .await
        {
            Ok(RaftWireResponse::InstallSnapshot(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> std::result::Result<VoteResponse<u64>, RPCError<u64, NexusRaftNode, RaftError<u64>>> {
        let env = SignedRaftEnvelope::sign(
            self.local_node_id,
            RaftWireRpc::Vote(rpc),
            &self.local_sk_b64,
        )
        .map_err(|e| RPCError::Unreachable(unreachable_err(e)))?;
        match send_signed_raft_envelope_verified(
            &self.target_node.addr,
            &env,
            self.target_id,
            &self.target_node.ed25519_pubkey,
        )
        .await
        {
            Ok(RaftWireResponse::Vote(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }
}

// =============================================================================
// 5B. Production Iroh/QUIC Encrypted Mutual-Identity Raft Transport (`storage-p2p`)
// =============================================================================

#[cfg(feature = "storage-p2p")]
pub const OPENRAFT_ALPN: &[u8] = b"nexus/openraft/1";

/// Production encrypted QUIC protocol handler binding the authenticated Iroh `EndpointId`
/// to the enrolled Nexus Raft `node_id` AND verifying bidirectional Ed25519 envelopes!
#[cfg(feature = "storage-p2p")]
#[derive(Clone)]
pub struct IrohOpenRaftProtocol {
    pub local_node_id: u64,
    pub local_sk_b64: String,
    pub raft: NexusRaft,
    pub peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>,
    /// `iroh::EndpointId -> enrolled Raft node_id` (mutual transport identity binding).
    pub peer_iroh_ids: Arc<RwLock<BTreeMap<iroh::EndpointId, u64>>>,
}

#[cfg(feature = "storage-p2p")]
impl std::fmt::Debug for IrohOpenRaftProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohOpenRaftProtocol")
            .field("local_node_id", &self.local_node_id)
            .finish()
    }
}

#[cfg(feature = "storage-p2p")]
impl iroh::protocol::ProtocolHandler for IrohOpenRaftProtocol {
    async fn accept(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        let remote_id = connection.remote_id();
        let auth_nid = self
            .peer_iroh_ids
            .read()
            .ok()
            .and_then(|g| g.get(&remote_id).copied())
            .ok_or_else(|| {
                iroh::protocol::AcceptError::from_err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "Unauthorized Iroh EndpointId '{}' rejected by OpenRaft protocol",
                        remote_id
                    ),
                ))
            })?;

        let (mut send, mut recv) =
            tokio::time::timeout(Duration::from_secs(3), connection.accept_bi())
                .await
                .map_err(|_| {
                    iroh::protocol::AcceptError::from_err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Iroh OpenRaft accept_bi timeout",
                    ))
                })??;

        let mut hlen = [0u8; 4];
        recv.read_exact(&mut hlen).await.map_err(|e| {
            iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            ))
        })?;
        let frame_len = u32::from_be_bytes(hlen) as usize;
        if frame_len == 0 || frame_len > MAX_RAFT_FRAME_BYTES {
            return Err(iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid Iroh OpenRaft frame length",
            )));
        }
        let mut buf = vec![0u8; frame_len];
        recv.read_exact(&mut buf).await.map_err(|e| {
            iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            ))
        })?;

        let reply_bytes = dispatch_signed_raft_request(
            self.local_node_id,
            &self.local_sk_b64,
            &self.raft,
            &self.peer_pubkeys,
            &buf,
            Some(auth_nid),
        )
        .await
        .map_err(|e| {
            iroh::protocol::AcceptError::from_err(std::io::Error::other(e.to_string()))
        })?;

        send.write_all(&(reply_bytes.len() as u32).to_be_bytes())
            .await
            .map_err(|e| {
                iroh::protocol::AcceptError::from_err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    e.to_string(),
                ))
            })?;
        send.write_all(&reply_bytes).await.map_err(|e| {
            iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))
        })?;
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(3), send.stopped()).await;
        Ok(())
    }
}

#[cfg(feature = "storage-p2p")]
#[derive(Clone)]
pub struct IrohRaftNetworkFactory {
    pub local_node_id: u64,
    pub local_sk_b64: String,
    pub endpoint: iroh::Endpoint,
    pub peer_addrs: Arc<RwLock<BTreeMap<u64, iroh::EndpointAddr>>>,
}

#[cfg(feature = "storage-p2p")]
pub struct IrohRaftNetworkClient {
    local_node_id: u64,
    local_sk_b64: String,
    endpoint: iroh::Endpoint,
    peer_addrs: Arc<RwLock<BTreeMap<u64, iroh::EndpointAddr>>>,
    target_id: u64,
    target_node: NexusRaftNode,
}

#[cfg(feature = "storage-p2p")]
impl IrohRaftNetworkClient {
    async fn send_verified(&self, rpc: RaftWireRpc) -> Result<RaftWireResponse> {
        let env = SignedRaftEnvelope::sign(self.local_node_id, rpc, &self.local_sk_b64)?;
        let payload = env.encode_wire()?;
        let target_addr = self
            .peer_addrs
            .read()
            .ok()
            .and_then(|g| g.get(&self.target_id).cloned())
            .ok_or_else(|| anyhow!("No Iroh EndpointAddr registered for Raft node {}", self.target_id))?;

        let conn = tokio::time::timeout(
            Duration::from_secs(3),
            self.endpoint.connect(target_addr, OPENRAFT_ALPN),
        )
        .await
        .context("Iroh OpenRaft connect timeout")??;

        let expected_iroh_id = self
            .target_node
            .iroh_endpoint_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "Refusing Iroh Raft connection to node {}: missing enrolled iroh_endpoint_id (fail-closed)",
                    self.target_id
                )
            })?;
        let actual = conn.remote_id().to_string();
        if actual != expected_iroh_id {
            anyhow::bail!(
                "Iroh peer identity mismatch for Raft node {}: expected EndpointId '{}', got '{}'",
                self.target_id,
                expected_iroh_id,
                actual
            );
        }

        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&(payload.len() as u32).to_be_bytes()).await?;
        send.write_all(&payload).await?;
        let _ = send.finish();

        let mut rlen = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(3), recv.read_exact(&mut rlen))
            .await
            .context("Iroh OpenRaft response header timeout")??;
        let resp_len = u32::from_be_bytes(rlen) as usize;
        if resp_len == 0 || resp_len > MAX_RAFT_FRAME_BYTES {
            anyhow::bail!("Invalid Iroh OpenRaft response frame length {}", resp_len);
        }
        let mut rbuf = vec![0u8; resp_len];
        tokio::time::timeout(Duration::from_secs(3), recv.read_exact(&mut rbuf))
            .await
            .context("Iroh OpenRaft response body timeout")??;

        let signed_resp = SignedRaftResponseEnvelope::decode_wire(&rbuf)?;
        signed_resp.verify_and_decode(self.target_id, &self.target_node.ed25519_pubkey)
    }
}

#[cfg(feature = "storage-p2p")]
impl RaftNetworkFactory<NexusRaftTypeConfig> for IrohRaftNetworkFactory {
    type Network = IrohRaftNetworkClient;

    async fn new_client(&mut self, target: u64, node: &NexusRaftNode) -> Self::Network {
        IrohRaftNetworkClient {
            local_node_id: self.local_node_id,
            local_sk_b64: self.local_sk_b64.clone(),
            endpoint: self.endpoint.clone(),
            peer_addrs: self.peer_addrs.clone(),
            target_id: target,
            target_node: node.clone(),
        }
    }
}

#[cfg(feature = "storage-p2p")]
impl RaftNetwork<NexusRaftTypeConfig> for IrohRaftNetworkClient {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<NexusRaftTypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        AppendEntriesResponse<u64>,
        RPCError<u64, NexusRaftNode, RaftError<u64>>,
    > {
        match self.send_verified(RaftWireRpc::AppendEntries(rpc)).await {
            Ok(RaftWireResponse::AppendEntries(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<NexusRaftTypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, NexusRaftNode, RaftError<u64, InstallSnapshotError>>,
    > {
        match self.send_verified(RaftWireRpc::InstallSnapshot(rpc)).await {
            Ok(RaftWireResponse::InstallSnapshot(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> std::result::Result<VoteResponse<u64>, RPCError<u64, NexusRaftNode, RaftError<u64>>> {
        match self.send_verified(RaftWireRpc::Vote(rpc)).await {
            Ok(RaftWireResponse::Vote(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }
}

/// Production daemon Iroh/QUIC OpenRaft protocol handler with dynamic key rotation,
/// follower freshness tracking, and partition injection support.
#[cfg(feature = "storage-p2p")]
#[derive(Clone)]
pub struct IrohDaemonOpenRaftProtocol {
    pub local_node_id: u64,
    pub active_sk_b64: Arc<RwLock<String>>,
    pub raft: NexusRaft,
    pub peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>,
    pub peer_all_pubkeys: Arc<RwLock<BTreeMap<u64, Vec<String>>>>,
    pub peer_iroh_ids: Arc<RwLock<BTreeMap<iroh::EndpointId, u64>>>,
    pub freshness: Arc<ConsensusFreshnessTracker>,
    pub partitioned: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(feature = "storage-p2p")]
impl std::fmt::Debug for IrohDaemonOpenRaftProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohDaemonOpenRaftProtocol")
            .field("local_node_id", &self.local_node_id)
            .finish()
    }
}

#[cfg(feature = "storage-p2p")]
impl iroh::protocol::ProtocolHandler for IrohDaemonOpenRaftProtocol {
    async fn accept(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        if self.partitioned.load(Ordering::Acquire) {
            return Err(iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "Node Iroh OpenRaft transport partitioned",
            )));
        }
        let remote_id = connection.remote_id();
        let auth_nid = self
            .peer_iroh_ids
            .read()
            .ok()
            .and_then(|g| g.get(&remote_id).copied())
            .ok_or_else(|| {
                iroh::protocol::AcceptError::from_err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "Unauthorized Iroh EndpointId '{}' rejected by OpenRaft protocol",
                        remote_id
                    ),
                ))
            })?;

        let (mut send, mut recv) =
            tokio::time::timeout(Duration::from_secs(3), connection.accept_bi())
                .await
                .map_err(|_| {
                    iroh::protocol::AcceptError::from_err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Iroh OpenRaft accept_bi timeout",
                    ))
                })??;

        let mut hlen = [0u8; 4];
        recv.read_exact(&mut hlen).await.map_err(|e| {
            iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            ))
        })?;
        let frame_len = u32::from_be_bytes(hlen) as usize;
        if frame_len == 0 || frame_len > MAX_RAFT_FRAME_BYTES {
            return Err(iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid Iroh OpenRaft frame length",
            )));
        }
        let mut buf = vec![0u8; frame_len];
        recv.read_exact(&mut buf).await.map_err(|e| {
            iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            ))
        })?;

        let sk = self
            .active_sk_b64
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let reply_bytes = dispatch_signed_raft_request_full(
            self.local_node_id,
            &sk,
            &self.raft,
            &self.peer_pubkeys,
            Some(&self.peer_all_pubkeys),
            Some(&self.freshness),
            &buf,
            Some(auth_nid),
        )
        .await
        .map_err(|e| {
            iroh::protocol::AcceptError::from_err(std::io::Error::other(e.to_string()))
        })?;

        send.write_all(&(reply_bytes.len() as u32).to_be_bytes())
            .await
            .map_err(|e| {
                iroh::protocol::AcceptError::from_err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    e.to_string(),
                ))
            })?;
        send.write_all(&reply_bytes).await.map_err(|e| {
            iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))
        })?;
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(3), send.stopped()).await;
        Ok(())
    }
}

#[cfg(feature = "storage-p2p")]
#[derive(Clone)]
pub struct IrohDaemonRaftNetworkFactory {
    pub local_node_id: u64,
    pub active_sk_b64: Arc<RwLock<String>>,
    pub endpoint: iroh::Endpoint,
    pub peer_addrs: Arc<RwLock<BTreeMap<u64, iroh::EndpointAddr>>>,
    pub peer_all_pubkeys: Arc<RwLock<BTreeMap<u64, Vec<String>>>>,
    pub peer_iroh_ids: Arc<RwLock<BTreeMap<iroh::EndpointId, u64>>>,
    pub partitioned: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(feature = "storage-p2p")]
pub struct IrohDaemonRaftNetworkClient {
    local_node_id: u64,
    active_sk_b64: Arc<RwLock<String>>,
    endpoint: iroh::Endpoint,
    peer_addrs: Arc<RwLock<BTreeMap<u64, iroh::EndpointAddr>>>,
    peer_all_pubkeys: Arc<RwLock<BTreeMap<u64, Vec<String>>>>,
    peer_iroh_ids: Arc<RwLock<BTreeMap<iroh::EndpointId, u64>>>,
    partitioned: Arc<std::sync::atomic::AtomicBool>,
    target_id: u64,
    target_node: NexusRaftNode,
}

#[cfg(feature = "storage-p2p")]
impl IrohDaemonRaftNetworkClient {
    async fn send_verified(&self, rpc: RaftWireRpc) -> Result<RaftWireResponse> {
        if self.partitioned.load(Ordering::Acquire) {
            anyhow::bail!("Node {} Iroh Raft transport partitioned", self.local_node_id);
        }
        let sk = self
            .active_sk_b64
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let env = SignedRaftEnvelope::sign(self.local_node_id, rpc, &sk)?;
        let payload = env.encode_wire()?;

        // Fail closed if peer has no enrolled Iroh EndpointId!
        let enrolled_expected_id = self
            .target_node
            .iroh_endpoint_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "Refusing Iroh Raft RPC to node {}: missing enrolled iroh_endpoint_id (fail-closed)",
                    self.target_id
                )
            })?;

        let target_addr = self
            .peer_addrs
            .read()
            .ok()
            .and_then(|g| g.get(&self.target_id).cloned())
            .ok_or_else(|| {
                anyhow!(
                    "No Iroh EndpointAddr registered for Raft node {}",
                    self.target_id
                )
            })?;

        let conn = tokio::time::timeout(
            Duration::from_secs(3),
            self.endpoint.connect(target_addr, OPENRAFT_ALPN),
        )
        .await
        .context("Iroh OpenRaft connect timeout")??;

        let remote_id = conn.remote_id();
        let authorized_remote = remote_id.to_string() == enrolled_expected_id
            || self
                .peer_iroh_ids
                .read()
                .ok()
                .and_then(|g| g.get(&remote_id).copied())
                == Some(self.target_id);
        if !authorized_remote {
            anyhow::bail!(
                "Iroh peer identity mismatch for Raft node {}: expected '{}', got '{}'",
                self.target_id,
                enrolled_expected_id,
                remote_id
            );
        }

        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&(payload.len() as u32).to_be_bytes())
            .await?;
        send.write_all(&payload).await?;
        let _ = send.finish();

        let mut rlen = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(3), recv.read_exact(&mut rlen))
            .await
            .context("Iroh OpenRaft response header timeout")??;
        let resp_len = u32::from_be_bytes(rlen) as usize;
        if resp_len == 0 || resp_len > MAX_RAFT_FRAME_BYTES {
            anyhow::bail!("Invalid Iroh OpenRaft response frame length {}", resp_len);
        }
        let mut rbuf = vec![0u8; resp_len];
        tokio::time::timeout(Duration::from_secs(3), recv.read_exact(&mut rbuf))
            .await
            .context("Iroh OpenRaft response body timeout")??;

        let signed_resp = SignedRaftResponseEnvelope::decode_wire(&rbuf)?;
        let mut pks = self
            .peer_all_pubkeys
            .read()
            .ok()
            .and_then(|g| g.get(&self.target_id).cloned())
            .unwrap_or_default();
        if !pks.contains(&self.target_node.ed25519_pubkey) {
            pks.push(self.target_node.ed25519_pubkey.clone());
        }
        signed_resp.verify_and_decode_any(self.target_id, &pks)
    }
}

#[cfg(feature = "storage-p2p")]
impl RaftNetworkFactory<NexusRaftTypeConfig> for IrohDaemonRaftNetworkFactory {
    type Network = IrohDaemonRaftNetworkClient;

    async fn new_client(&mut self, target: u64, node: &NexusRaftNode) -> Self::Network {
        IrohDaemonRaftNetworkClient {
            local_node_id: self.local_node_id,
            active_sk_b64: self.active_sk_b64.clone(),
            endpoint: self.endpoint.clone(),
            peer_addrs: self.peer_addrs.clone(),
            peer_all_pubkeys: self.peer_all_pubkeys.clone(),
            peer_iroh_ids: self.peer_iroh_ids.clone(),
            partitioned: self.partitioned.clone(),
            target_id: target,
            target_node: node.clone(),
        }
    }
}

#[cfg(feature = "storage-p2p")]
impl RaftNetwork<NexusRaftTypeConfig> for IrohDaemonRaftNetworkClient {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<NexusRaftTypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        AppendEntriesResponse<u64>,
        RPCError<u64, NexusRaftNode, RaftError<u64>>,
    > {
        match self.send_verified(RaftWireRpc::AppendEntries(rpc)).await {
            Ok(RaftWireResponse::AppendEntries(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<NexusRaftTypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, NexusRaftNode, RaftError<u64, InstallSnapshotError>>,
    > {
        match self.send_verified(RaftWireRpc::InstallSnapshot(rpc)).await {
            Ok(RaftWireResponse::InstallSnapshot(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> std::result::Result<VoteResponse<u64>, RPCError<u64, NexusRaftNode, RaftError<u64>>> {
        match self.send_verified(RaftWireRpc::Vote(rpc)).await {
            Ok(RaftWireResponse::Vote(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }
}

// =============================================================================
// 6. Node Handle Convenience Builder
// =============================================================================

pub struct OpenRaftProtoNode {
    pub node_id: u64,
    pub raft: NexusRaft,
    pub state_machine: RedbRaftStateMachine,
    pub peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>,
    pub listener_addr: String,
    pub server_task: tokio::task::JoinHandle<()>,
}

impl OpenRaftProtoNode {
    pub async fn start(
        node_id: u64,
        listen_addr: &str,
        db_path: &Path,
        local_sk_b64: String,
        initial_peer_pubkeys: BTreeMap<u64, String>,
        snapshot_threshold: u64,
    ) -> Result<Self> {
        let db = open_raft_redb(db_path)?;
        let peer_pubkeys = Arc::new(RwLock::new(initial_peer_pubkeys));
        let log_store = RedbRaftLogStore::new(db.clone());
        let state_machine = RedbRaftStateMachine::new(db, peer_pubkeys.clone());

        let mut cfg = openraft::Config {
            heartbeat_interval: 100,
            election_timeout_min: 250,
            election_timeout_max: 450,
            snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(snapshot_threshold.max(5)),
            max_in_snapshot_log_to_keep: 2,
            ..Default::default()
        };
        cfg = cfg.validate()?;

        let net = NexusRaftNetworkFactory {
            local_node_id: node_id,
            local_sk_b64: local_sk_b64.clone(),
        };
        let raft = NexusRaft::new(node_id, Arc::new(cfg), net, log_store, state_machine.clone())
            .await
            .map_err(|e| anyhow!("Failed creating OpenRaft node {}: {}", node_id, e))?;

        let listener = TcpListener::bind(listen_addr).await?;
        let actual_addr = listener.local_addr()?.to_string();
        let server_task = tokio::spawn(serve_authenticated_raft_listener(
            listener,
            node_id,
            local_sk_b64,
            raft.clone(),
            peer_pubkeys.clone(),
        ));

        Ok(Self {
            node_id,
            raft,
            state_machine,
            peer_pubkeys,
            listener_addr: actual_addr,
            server_task,
        })
    }

    pub async fn shutdown(self) {
        let _ = self.raft.shutdown().await;
        self.server_task.abort();
    }
}

/// Daemon-embedded OpenRaft runtime handle mounted on the node's shared `<data_dir>/state.db`.
/// Uses encrypted mutual-identity Iroh/QUIC when `storage-p2p` + Iroh peers are configured, and
/// authenticated TCP in minimal `core` builds.
pub struct OpenRaftDaemonHandle {
    pub node_id: u64,
    pub raft: NexusRaft,
    pub state_machine: RedbRaftStateMachine,
    pub peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>,
    pub peer_all_pubkeys: Arc<RwLock<BTreeMap<u64, Vec<String>>>>,
    pub active_sk_b64: Arc<RwLock<String>>,
    pub freshness: Arc<ConsensusFreshnessTracker>,
    pub partitioned: Arc<std::sync::atomic::AtomicBool>,
    pub raft_listen_addr: String,
    pub using_iroh_transport: bool,
    #[cfg(feature = "storage-p2p")]
    pub iroh_router: tokio::sync::Mutex<Option<iroh::protocol::Router>>,
    #[cfg(feature = "storage-p2p")]
    pub iroh_endpoint: Option<iroh::Endpoint>,
    server_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl OpenRaftDaemonHandle {
    /// Start an embedded OpenRaft runtime on the daemon's shared `Arc<RedbDatabase>` using
    /// authenticated TCP transport (minimal `core` profile or when Iroh endpoints aren't provisioned).
    pub async fn start_tcp_on_shared_db(
        node_id: u64,
        listen_addr: &str,
        db: Arc<RedbDatabase>,
        local_sk_b64: String,
        initial_peer_pubkeys: BTreeMap<u64, String>,
        snapshot_threshold: u64,
    ) -> Result<Self> {
        ensure_raft_tables(&db)?;
        let peer_pubkeys = Arc::new(RwLock::new(initial_peer_pubkeys.clone()));
        let peer_all_pubkeys = Arc::new(RwLock::new(
            initial_peer_pubkeys
                .into_iter()
                .map(|(k, v)| (k, vec![v]))
                .collect(),
        ));
        let active_sk_b64 = Arc::new(RwLock::new(local_sk_b64));
        let freshness = Arc::new(ConsensusFreshnessTracker::new());
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let log_store = RedbRaftLogStore::new(db.clone());
        let state_machine = RedbRaftStateMachine::new(db, peer_pubkeys.clone())
            .with_peer_all_pubkeys(peer_all_pubkeys.clone());

        let mut cfg = openraft::Config {
            heartbeat_interval: 250,
            election_timeout_min: 900,
            election_timeout_max: 1_800,
            max_payload_entries: 16,
            snapshot_max_chunk_size: 128 * 1024,
            snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(snapshot_threshold.max(10)),
            max_in_snapshot_log_to_keep: 4,
            ..Default::default()
        };
        cfg = cfg.validate()?;

        let net = DynamicTcpRaftNetworkFactory {
            local_node_id: node_id,
            active_sk_b64: active_sk_b64.clone(),
            peer_all_pubkeys: peer_all_pubkeys.clone(),
            partitioned: partitioned.clone(),
        };
        let raft = NexusRaft::new(node_id, Arc::new(cfg), net, log_store, state_machine.clone())
            .await
            .map_err(|e| anyhow!("Failed creating daemon OpenRaft node {}: {}", node_id, e))?;

        let listener = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("Failed binding OpenRaft listener on {}", listen_addr))?;
        let actual_addr = listener.local_addr()?.to_string();
        let server_task = tokio::spawn(serve_authenticated_raft_listener_full(
            listener,
            node_id,
            active_sk_b64.clone(),
            raft.clone(),
            peer_pubkeys.clone(),
            Some(peer_all_pubkeys.clone()),
            Some(freshness.clone()),
            Some(partitioned.clone()),
        ));

        Ok(Self {
            node_id,
            raft,
            state_machine,
            peer_pubkeys,
            peer_all_pubkeys,
            active_sk_b64,
            freshness,
            partitioned,
            raft_listen_addr: actual_addr,
            using_iroh_transport: false,
            #[cfg(feature = "storage-p2p")]
            iroh_router: tokio::sync::Mutex::new(None),
            #[cfg(feature = "storage-p2p")]
            iroh_endpoint: None,
            server_task: std::sync::Mutex::new(Some(server_task)),
        })
    }

    /// Start an embedded OpenRaft runtime on the daemon's shared `Arc<RedbDatabase>` over
    /// **production encrypted mutual-identity Iroh/QUIC** (`IrohOpenRaftProtocol` + `IrohRaftNetworkFactory`).
    #[cfg(feature = "storage-p2p")]
    #[allow(clippy::too_many_arguments)]
    pub async fn start_iroh_on_shared_db(
        node_id: u64,
        db: Arc<RedbDatabase>,
        local_sk_b64: String,
        endpoint: iroh::Endpoint,
        initial_peer_pubkeys: BTreeMap<u64, String>,
        initial_peer_addrs: BTreeMap<u64, iroh::EndpointAddr>,
        initial_peer_iroh_ids: BTreeMap<iroh::EndpointId, u64>,
        snapshot_threshold: u64,
    ) -> Result<Self> {
        ensure_raft_tables(&db)?;
        let peer_pubkeys = Arc::new(RwLock::new(initial_peer_pubkeys.clone()));
        let peer_all_pubkeys = Arc::new(RwLock::new(
            initial_peer_pubkeys
                .into_iter()
                .map(|(k, v)| (k, vec![v]))
                .collect(),
        ));
        let peer_iroh_ids = Arc::new(RwLock::new(initial_peer_iroh_ids));
        let peer_addrs = Arc::new(RwLock::new(initial_peer_addrs));
        let active_sk_b64 = Arc::new(RwLock::new(local_sk_b64.clone()));
        let freshness = Arc::new(ConsensusFreshnessTracker::new());
        let partitioned = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let log_store = RedbRaftLogStore::new(db.clone());
        let state_machine = RedbRaftStateMachine::new(db, peer_pubkeys.clone())
            .with_peer_all_pubkeys(peer_all_pubkeys.clone())
            .with_peer_iroh_ids(peer_iroh_ids.clone());

        let mut cfg = openraft::Config {
            heartbeat_interval: 250,
            election_timeout_min: 900,
            election_timeout_max: 1_800,
            max_payload_entries: 16,
            snapshot_max_chunk_size: 128 * 1024,
            snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(snapshot_threshold.max(10)),
            max_in_snapshot_log_to_keep: 4,
            ..Default::default()
        };
        cfg = cfg.validate()?;

        let net = IrohDaemonRaftNetworkFactory {
            local_node_id: node_id,
            active_sk_b64: active_sk_b64.clone(),
            endpoint: endpoint.clone(),
            peer_addrs,
            peer_all_pubkeys: peer_all_pubkeys.clone(),
            peer_iroh_ids: peer_iroh_ids.clone(),
            partitioned: partitioned.clone(),
        };
        let raft = NexusRaft::new(node_id, Arc::new(cfg), net, log_store, state_machine.clone())
            .await
            .map_err(|e| anyhow!("Failed creating Iroh OpenRaft node {}: {}", node_id, e))?;

        let proto = IrohDaemonOpenRaftProtocol {
            local_node_id: node_id,
            active_sk_b64: active_sk_b64.clone(),
            raft: raft.clone(),
            peer_pubkeys: peer_pubkeys.clone(),
            peer_all_pubkeys: peer_all_pubkeys.clone(),
            peer_iroh_ids,
            freshness: freshness.clone(),
            partitioned: partitioned.clone(),
        };
        let ep_id_str = format!("iroh://{}", endpoint.id());
        let router = iroh::protocol::Router::builder(endpoint.clone())
            .accept(OPENRAFT_ALPN, proto)
            .spawn();

        Ok(Self {
            node_id,
            raft,
            state_machine,
            peer_pubkeys,
            peer_all_pubkeys,
            active_sk_b64,
            freshness,
            partitioned,
            raft_listen_addr: ep_id_str,
            using_iroh_transport: true,
            iroh_router: tokio::sync::Mutex::new(Some(router)),
            iroh_endpoint: Some(endpoint),
            server_task: std::sync::Mutex::new(None),
        })
    }

    pub async fn check_freshness(
        &self,
        max_stale_ms: u64,
    ) -> std::result::Result<QuorumFreshnessStatus, String> {
        check_quorum_freshness(&self.raft, &self.freshness, max_stale_ms).await
    }

    /// Update this node's active outbound/response Ed25519 signing key after a committed key rotation.
    pub fn set_active_signing_key(&self, new_sk_b64: String) {
        if let Ok(mut g) = self.active_sk_b64.write() {
            *g = new_sk_b64;
        }
    }

    /// Dynamically register a newly joined peer's Raft ID and Ed25519 public key so authenticated
    /// OpenRaft RPCs succeed immediately when `add_learner` / `change_membership` runs!
    pub fn register_peer_pubkey(&self, raft_node_id: u64, pubkey_b64: String) {
        if let Ok(mut g) = self.peer_pubkeys.write() {
            g.insert(raft_node_id, pubkey_b64.clone());
        }
        if let Ok(mut g) = self.peer_all_pubkeys.write() {
            let list = g.entry(raft_node_id).or_default();
            if !list.contains(&pubkey_b64) {
                list.push(pubkey_b64);
            }
        }
    }

    /// Shut down Raft AND release the bound TCP listener / Iroh router cleanly (works through `Arc`).
    pub async fn shutdown_in_place(&self) {
        let _ = self.raft.shutdown().await;
        if let Ok(mut guard) = self.server_task.lock() {
            if let Some(t) = guard.take() {
                t.abort();
            }
        }
        #[cfg(feature = "storage-p2p")]
        {
            if let Some(r) = self.iroh_router.lock().await.take() {
                let _ = r.shutdown().await;
            }
            if let Some(ref ep) = self.iroh_endpoint {
                ep.close().await;
            }
        }
    }

    pub async fn shutdown(self) {
        self.shutdown_in_place().await;
    }
}

/// Helper to build a BTreeSet<u64> of voter IDs cleanly.
pub fn voter_set(ids: &[u64]) -> BTreeSet<u64> {
    ids.iter().copied().collect()
}

#[cfg(test)]
mod stage4_raft_wire_tests {
    use super::*;

    #[test]
    fn binary_raft_wire_framing_eliminates_json_byte_array_bloat_and_preserves_legacy_decode() {
        let (sk, pk) = nexus_db::auth::ed25519_generate_keypair();
        // Simulate a realistic 16-entry AppendEntries payload (~16 KiB raw).
        let big_payload = vec![b'A'; 16_384];
        let fake_sig = ed25519_sign(&sk, &SignedRaftEnvelope::canonical_payload(3, &big_payload))
            .expect("sign");
        let env = SignedRaftEnvelope {
            sender_node_id: 3,
            rpc_bytes: big_payload.clone(),
            signature_b64: fake_sig,
        };

        let bin_wire = env.encode_wire().expect("encode NXRE");
        let json_wire = serde_json::to_vec(&env).expect("encode legacy JSON");

        // Binary wire must be nearly 1:1 with raw payload (<1.02x), whereas JSON Vec<u8> is ~3x+.
        assert!(
            bin_wire.len() < big_payload.len() + 256,
            "NXRE binary frame too large: {} vs payload {}",
            bin_wire.len(),
            big_payload.len()
        );
        assert!(
            json_wire.len() > bin_wire.len() * 2,
            "Expected NXRE ({}) to eliminate JSON Vec<u8> bloat ({})",
            bin_wire.len(),
            json_wire.len()
        );

        let decoded_bin = SignedRaftEnvelope::decode_wire(&bin_wire).expect("decode NXRE");
        assert_eq!(decoded_bin.sender_node_id, 3);
        assert_eq!(decoded_bin.rpc_bytes, big_payload);
        assert_eq!(decoded_bin.signature_b64, env.signature_b64);

        let decoded_legacy = SignedRaftEnvelope::decode_wire(&json_wire).expect("decode legacy");
        assert_eq!(decoded_legacy.sender_node_id, 3);
        assert_eq!(decoded_legacy.rpc_bytes, big_payload);

        // Negative bounds check: truncated binary frame must fail cleanly.
        assert!(SignedRaftEnvelope::decode_wire(&bin_wire[..bin_wire.len() - 1]).is_err());

        // Response envelope roundtrip + Ed25519 verification.
        let resp = RaftWireResponse::AppendEntries(Ok(AppendEntriesResponse::Success));
        let signed_resp = SignedRaftResponseEnvelope::sign(4, &resp, &sk).expect("sign resp");
        let resp_bin = signed_resp.encode_wire().expect("encode NXRR");
        let resp_dec = SignedRaftResponseEnvelope::decode_wire(&resp_bin).expect("decode NXRR");
        let verified = resp_dec.verify_and_decode(4, &pk).expect("verify NXRR");
        assert!(matches!(
            verified,
            RaftWireResponse::AppendEntries(Ok(AppendEntriesResponse::Success))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn learner_catches_up_120_entries_over_persistent_binary_tcp() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "nexus-stage4-raft-learner-{}",
            security_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).expect("mkdir");
        // nexus_db::auth::ed25519_generate_keypair returns (secret_seed_b64url, public_key_b64url)
        let keys: Vec<(String, String)> = (0..4)
            .map(|_| nexus_db::auth::ed25519_generate_keypair())
            .collect();
        let mut init_pks = BTreeMap::new();
        for i in 1..=3u64 {
            init_pks.insert(i, keys[(i - 1) as usize].1.clone());
        }

        // Start 3 voters on ephemeral localhost ports.
        let mut handles = Vec::new();
        let mut nodes_map = BTreeMap::new();
        for i in 1..=3u64 {
            let db = open_raft_redb(&tmp_dir.join(format!("n{}.db", i))).expect("db");
            let h = OpenRaftDaemonHandle::start_tcp_on_shared_db(
                i,
                "127.0.0.1:0",
                db,
                keys[(i - 1) as usize].0.clone(),
                init_pks.clone(),
                500,
            )
            .await
            .expect("start voter");
            nodes_map.insert(
                i,
                NexusRaftNode {
                    node_id_str: format!("voter-{}", i),
                    addr: h.raft_listen_addr.clone(),
                    ed25519_pubkey: keys[(i - 1) as usize].1.clone(),
                    iroh_endpoint_id: None,
                },
            );
            handles.push(h);
        }

        handles[0].raft.initialize(nodes_map.clone()).await.expect("init 3-voter");

        // Wait for elected leader.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let leader_idx = loop {
            if let Some(pos) = handles
                .iter()
                .position(|h| h.raft.metrics().borrow().state == openraft::ServerState::Leader)
            {
                break pos;
            }
            assert!(tokio::time::Instant::now() < deadline, "No leader elected");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };

        // Commit 120 realistic overlay peer updates (larger than max_payload_entries=16 so multi-batch catch-up is proven).
        for seq in 0..120u64 {
            let meta = OverlayPeerMetadata {
                node_id: format!("peer-{}", seq % 3),
                wg_pubkey: format!("wg-pk-{}", seq),
                mesh_ipv4: format!("100.64.0.{}", (seq % 200) + 1),
                mesh_ipv6: format!("fdab:1d8c:348b::{}", seq + 1),
                pq_kem_alg: crate::security::KemAlgorithm::XWing768,
                pq_kem_pubkey_b64: "X".repeat(1600),
                public_endpoint: Some(format!("198.51.100.1:{}", 50000 + seq)),
                local_endpoint: None,
                nat_type: "cone".to_string(),
                pq_posture: crate::storage::wireguard::WireGuardPqPosture::ClassicalOnly,
                overlay_enabled: true,
                updated_at_ms: 1_700_000_000_000 + seq,
            };
            handles[leader_idx]
                .raft
                .client_write(NexusRaftCommand::UpdateOverlayPeer { peer: meta })
                .await
                .expect("write entry");
        }
        let target_applied = handles[leader_idx]
            .raft
            .metrics()
            .borrow()
            .last_applied
            .map(|l| l.index)
            .unwrap_or(0);
        assert!(target_applied >= 120, "expected >=120 applied, got {}", target_applied);

        // Now start node 4 (non-voting learner, matching Galaxy A53) and dynamically enroll it.
        let mut learner_pks = init_pks.clone();
        learner_pks.insert(4, keys[3].1.clone());
        let db4 = open_raft_redb(&tmp_dir.join("n4.db")).expect("db4");
        let learner = OpenRaftDaemonHandle::start_tcp_on_shared_db(
            4,
            "127.0.0.1:0",
            db4,
            keys[3].0.clone(),
            learner_pks,
            500,
        )
        .await
        .expect("start learner");

        handles[leader_idx].register_peer_pubkey(4, keys[3].1.clone());
        handles[leader_idx]
            .raft
            .add_learner(
                4,
                NexusRaftNode {
                    node_id_str: "galaxy-a53-sim".to_string(),
                    addr: learner.raft_listen_addr.clone(),
                    ed25519_pubkey: keys[3].1.clone(),
                    iroh_endpoint_id: None,
                },
                false,
            )
            .await
            .expect("add_learner");

        // Learner MUST catch up to >= target_applied cleanly within 10s!
        let sync_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let m = learner.raft.metrics().borrow().clone();
            let la = m.last_applied.map(|l| l.index).unwrap_or(0);
            if la >= target_applied {
                assert_eq!(m.state, openraft::ServerState::Learner);
                let voters: Vec<u64> = m.membership_config.membership().voter_ids().collect();
                assert_eq!(voters, vec![1, 2, 3]);
                break;
            }
            assert!(
                tokio::time::Instant::now() < sync_deadline,
                "Learner failed to catch up: last_applied={}, target={}",
                la,
                target_applied
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        learner.shutdown().await;
        for h in handles {
            h.shutdown().await;
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
