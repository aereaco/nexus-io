//! Nexus-IO Node Daemon & Authenticated Versioned Management API (`/api/v1/...`) — Workstream C.
//!
//! Single Authoritative OpenRaft Architecture (Zero `VoterNode` Operational Authority):
//! - **One Consensus Authority:** Every `NexusNodeDaemon` embeds an OpenRaft 0.9.26 node sharing
//!   `<data_dir>/state.db` (`Arc<redb::Database>`). Under `storage-p2p` + Iroh configuration, peer
//!   consensus runs over encrypted mutual-identity QUIC (`IrohDaemonOpenRaftProtocol` +
//!   `IrohDaemonRaftNetworkFactory`). `VoterNode` and `CoordinationGroup` are completely removed
//!   from `DaemonState` and active decision paths.
//! - **One Replicated Security State:** Key enrollment, rotation, and revocation commit exclusively
//!   through OpenRaft (`EnrollKey`, `BeginKeyRotation`, `RevokePrincipalKey`) and apply atomically
//!   with `last_applied` into `SYS_KEY_REGISTRY` in one `redb::WriteTransaction`.
//! - **Real Consensus-Derived Quorum Freshness (HTTP + Framed TCP):** Leaders verify OpenRaft's
//!   native `metrics.millis_since_quorum_ack` (or `ensure_linearizable` for single-voter clusters);
//!   followers verify BOTH recent verified leader `AppendEntries` contact AND
//!   `last_applied >= last_observed_leader_commit`. Partitioned nodes fail closed on BOTH `/api/v1/*`,
//!   `/mesh/v1/*`, and framed TCP `CapacityRpc`/`WorkloadRpc`!
//! - **Fail-Closed Mandatory TLS 1.3 Default:** `NexusNodeDaemon` refuses startup without TLS 1.3
//!   certificates unless `dev_allow_insecure_http = true` (`--dev-allow-insecure-http`) is set.
//! - **Durable Dispatch-Intent Lifecycle & Leader Reconciler:** Workloads commit durably into
//!   OpenRaft (`Proposed -> Preparing -> Held -> Committed -> Released`) and are driven by a
//!   separate leader-only background reconciliation worker that survives leader failover, enforces
//!   monotonic host fencing epochs + capacity ceilings in `OpenRaftHostGuard` (`state.db`), and
//!   requires verified host-signed `OpenRaftHostStopAttestation` before committing `ConfirmRelease`.

pub mod client;
pub mod compute_econ;
pub mod device_fabric;
pub mod econ_ops;
pub mod fabric;
pub mod host_guard;
pub mod idp_plane;
pub mod mesh_overlay;
pub mod nexus_db_plane;
pub mod nexus_db_shards;
pub mod nexus_db_wire;
pub mod vault_plane;

pub use compute_econ::{ComputeJobRequest, PlacementQuery};
pub use fabric::{ClusterJoinRequest, MigrateCellRequest, PeerHealthState};
pub use host_guard::{
    build_openraft_execution_auth, ensure_host_guard_tables, ComputeCapacityLease,
    ComputeCapacityRequest, HostCapacityError, HostHoldKind, HostHoldState, OpenRaftHostGuard,
    OpenRaftHostHold, OpenRaftHostStopAttestation, DEFAULT_COMPUTE_PENDING_TTL_MS,
    SYS_HOST_OWNERSHIP,
};
pub use nexus_db_plane::DbQueryRequest;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::Bytes;
use redb::{Database as RedbDatabase, ReadableTable};
use salvo::prelude::*;
use salvo::server::ServerHandle;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Notify;

use crate::artifact::{
    ArtifactManager, ArtifactSignatureEnvelope, DualDigest, PublishLayerInput,
    NEXUS_CONTAINER_ARTIFACT_TYPE, NEXUS_VM_DISK_ARTIFACT_TYPE, NEXUS_VM_DISK_QCOW2_MEDIA_TYPE,
    NEXUS_WASM_ARTIFACT_TYPE, OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_IMAGE_CONFIG_MEDIA_TYPE,
    OCI_IMAGE_LAYER_TAR,
};
use crate::compute::telemetry::{GpuInfo, NodeResources};
use crate::daemon::client::DaemonTlsClientConfig;
use crate::daemon::compute_econ::{
    commit_economic_usage_event, select_ranked_nodes_4d, EconomicMeterInput,
};
use crate::daemon::fabric::backup_deploy_artifact_for_healing;
use crate::daemon::host_guard::serve_framed_openraft_host_listener;
use crate::db::Database;
use crate::execution::{
    BackendKind, ExecutionInstanceReport, ExecutionManager, ExecutionStatus, NodeCapabilities,
};
use crate::mesh::consensus::{
    ConsensusMode, GenesisAgreementReceipt, GenesisProvisioningOrder, GroupMember,
};
use crate::mesh::openraft_proto::{
    ensure_raft_tables, DispatchIntentState, DurableDeploymentState, DurableIntentSpec,
    EconomicEventKind, NexusRaftCommand, NexusRaftNode, NexusRaftResponse, OpenRaftDaemonHandle,
    QuorumFreshnessStatus,
};
use crate::mesh::resources::{
    GpuCapability, NodeAdvertisement, NodeCapacityCeiling, NodeReservation,
};
use crate::mesh::transport::{FreshnessCheckFn, ServerTransportLimits};
use crate::registry::REGISTRY_BUCKET;
use crate::security::{
    assert_no_private_key_fields, build_rustls_provider_for_profile, ensure_security_tables,
    now_ms, write_public_json_file, ApiAuthError, ApiSignatureHeaders,
    ArtifactSignerPublicDescriptor, ArtifactSignerScope, ClusterCryptoPolicy, CryptoProfile,
    DurableSecurityStore, KeyLifecycleStatus, KeyRegistryEntry, NodeLocalIdentity,
    NodePublicDescriptor, OperatorLocalIdentity, OperatorPublicDescriptor, OperatorRole,
    PrincipalKind, SignatureAlgorithm, VerifiedOperatorPrincipal,
    DEFAULT_SENSITIVE_OP_MAX_STALE_MS, HEADER_NEXUS_KEY_ID, HEADER_NEXUS_NONCE,
    HEADER_NEXUS_SIGNATURE, HEADER_NEXUS_SIG_ALG, HEADER_NEXUS_TIMESTAMP,
};
use crate::storage::{BlobBridge, CasStore};

pub(crate) const MAX_API_BODY_BYTES: usize = 64 * 1024 * 1024;

// =============================================================================
// 1. Public-Only Cluster Bootstrap Specification (`cluster.json` — ZERO Private Keys)
// =============================================================================

/// Public-only node entry in `cluster.json`. Private keys NEVER appear here — each node
/// loads its own secret key exclusively from `<data_dir>/identity.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapNodeEntry {
    pub node_id: String,
    pub identity_id: String,
    /// Deterministic OpenRaft numeric node ID (1..=N).
    #[serde(default)]
    pub raft_node_id: u64,
    pub mesh_addr: String,
    /// Dedicated OpenRaft TCP bind address (used in minimal `core` profile; production uses Iroh).
    #[serde(default)]
    pub raft_addr: String,
    pub api_addr: String,
    pub ed25519_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh_endpoint_id: Option<String>,
    /// Optional public WireGuard X25519 key (base64) for pre-election bootstrap peer seeding
    /// when `api_addr` / `mesh_addr` / `raft_addr` themselves run inside the `nexus0` overlay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_wg_pubkey: Option<String>,
    /// Optional public WireGuard UDP underlay endpoint (`ip:port`) for Stage 1 static peering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_wg_endpoint: Option<String>,
    /// Optional deterministic overlay IPv6 ULA (`fdXX:...`) for bootstrap route installation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_ipv6: Option<String>,
    /// Optional deterministic overlay IPv4 (`100.64.x.y`) for bootstrap route installation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_ipv4: Option<String>,
}

/// Public-only cluster bootstrap metadata containing enrolled Node, Operator, and ArtifactSigner
/// public keys plus the operator-signed `GenesisProvisioningOrder`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterBootstrapFile {
    pub api_version: String,
    pub group_id: String,
    pub org_id: String,
    pub operator_id: String,
    pub operator_pubkey: String,
    pub genesis_order: GenesisProvisioningOrder,
    pub nodes: BTreeMap<String, BootstrapNodeEntry>,
    #[serde(default)]
    pub operators: BTreeMap<String, OperatorPublicDescriptor>,
    #[serde(default)]
    pub artifact_signers: BTreeMap<String, ArtifactSignerPublicDescriptor>,
    /// RFC 4193 §3.1 organization-level `/48` IPv6 ULA prefix (`fdXX:XXXX:XXXX::/48`) generated
    /// once per org/cluster so node IPv6 overlay addresses are stable and org-isolated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_ula_prefix: Option<String>,
}

fn derive_default_raft_addr(mesh_addr: &str) -> String {
    if let Some((host, port_s)) = mesh_addr.rsplit_once(':') {
        if let Ok(port) = port_s.parse::<u16>() {
            let raft_port = if port <= 55_000 {
                port + 10_000
            } else {
                port.saturating_sub(1_000)
            };
            return format!("{}:{}", host, raft_port);
        }
    }
    "127.0.0.1:0".to_string()
}

/// Generate a public-only signed `ClusterBootstrapFile` strictly from public node, operator,
/// and artifact-signer descriptors, signed by a `ClusterAdmin` operator's local keypair.
pub fn init_cluster_bootstrap_from_public(
    out_path: &Path,
    group_id: &str,
    org_id: &str,
    signing_admin: &OperatorLocalIdentity,
    node_pubs: &[NodePublicDescriptor],
    operator_pubs: &[OperatorPublicDescriptor],
    artifact_signer_pubs: &[ArtifactSignerPublicDescriptor],
) -> Result<ClusterBootstrapFile> {
    if node_pubs.is_empty() {
        anyhow::bail!("At least one node public descriptor is required");
    }
    if signing_admin.principal_kind != PrincipalKind::Operator
        || signing_admin.role != OperatorRole::ClusterAdmin
    {
        anyhow::bail!(
            "Cluster bootstrap must be signed by a ClusterAdmin operator (got {:?}, {:?})",
            signing_admin.principal_kind,
            signing_admin.role
        );
    }

    // Sort node descriptors deterministically by node_id so every participant agrees on `raft_node_id`.
    let mut sorted_pubs = node_pubs.to_vec();
    sorted_pubs.sort_by(|a, b| a.node_id.cmp(&b.node_id));

    let mut nodes = BTreeMap::new();
    let mut members = Vec::with_capacity(sorted_pubs.len());
    for (idx, np) in sorted_pubs.iter().enumerate() {
        let raft_node_id = (idx as u64) + 1;
        let raft_addr = derive_default_raft_addr(&np.mesh_addr);
        members.push(GroupMember {
            node_id: np.node_id.clone(),
            identity_id: np.identity_id.clone(),
            org_id: org_id.to_string(),
            ed25519_pubkey: np.ed25519_pubkey.clone(),
        });
        nodes.insert(
            np.node_id.clone(),
            BootstrapNodeEntry {
                node_id: np.node_id.clone(),
                identity_id: np.identity_id.clone(),
                raft_node_id,
                mesh_addr: np.mesh_addr.clone(),
                raft_addr,
                api_addr: np.api_addr.clone(),
                ed25519_pubkey: np.ed25519_pubkey.clone(),
                iroh_endpoint_id: np.iroh_endpoint_id.clone(),
                overlay_wg_pubkey: None,
                overlay_wg_endpoint: None,
                overlay_ipv6: None,
                overlay_ipv4: None,
            },
        );
    }

    let mut operators = BTreeMap::new();
    operators.insert(
        signing_admin.key_id.clone(),
        OperatorPublicDescriptor {
            key_id: signing_admin.key_id.clone(),
            org_id: signing_admin.org_id.clone(),
            role: signing_admin.role,
            sig_alg: signing_admin.sig_alg,
            ed25519_pubkey: signing_admin.ed25519_pubkey.clone(),
        },
    );
    for op in operator_pubs {
        operators.insert(op.key_id.clone(), op.clone());
    }

    let mut artifact_signers = BTreeMap::new();
    for sp in artifact_signer_pubs {
        artifact_signers.insert(sp.key_id.clone(), sp.clone());
    }

    let genesis_order = GenesisProvisioningOrder::new_signed(
        group_id,
        ConsensusMode::CftFastPath,
        members,
        &signing_admin.key_id,
        now_ms(),
        &signing_admin.ed25519_privkey,
    )?;

    let org_ula = crate::storage::wireguard::generate_rfc4193_org_ula_prefix();
    let cfg = ClusterBootstrapFile {
        api_version: "nexus.io/v1".to_string(),
        group_id: group_id.to_string(),
        org_id: org_id.to_string(),
        operator_id: signing_admin.key_id.clone(),
        operator_pubkey: signing_admin.ed25519_pubkey.clone(),
        genesis_order,
        nodes,
        operators,
        artifact_signers,
        overlay_ula_prefix: Some(crate::storage::wireguard::format_ula_prefix_48(&org_ula)),
    };

    write_public_json_file(out_path, &cfg)?;
    Ok(cfg)
}

// =============================================================================
// 2. Daemon Configuration, Durable Ownership, & 4-State Reconciliation Types
// =============================================================================

#[cfg(feature = "storage-p2p")]
#[derive(Clone)]
pub struct DaemonIrohTransportConfig {
    pub endpoint: iroh::Endpoint,
    pub peer_addrs: BTreeMap<u64, iroh::EndpointAddr>,
    pub peer_iroh_ids: BTreeMap<iroh::EndpointId, u64>,
}

#[cfg(feature = "storage-p2p")]
impl std::fmt::Debug for DaemonIrohTransportConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonIrohTransportConfig")
            .field("endpoint_id", &self.endpoint.id())
            .field("peer_count", &self.peer_addrs.len())
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct NodeDaemonConfig {
    pub node_id: String,
    pub cluster_file: PathBuf,
    pub data_dir: PathBuf,
    pub region: String,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    pub enable_wasm: bool,
    pub wasm_slots: u32,
    pub enable_container: bool,
    pub container_slots: u32,
    pub enable_vm: bool,
    pub vm_slots: u32,
    /// Explicit development opt-in allowing unsigned artifacts and arbitrary registries.
    /// MUST default to `false` (fail closed)!
    pub dev_allow_unsigned_artifacts: bool,
    /// Explicit development opt-in allowing plaintext HTTP on `/api/v1/*` and `/mesh/v1/*`.
    /// MUST default to `false` (fail closed — TLS 1.3 required unless explicitly opted in)!
    pub dev_allow_insecure_http: bool,
    /// Workstream 5: Explicit opt-in allowing honest `Advisory` local bundle/QMP fallback drivers
    /// when `crun`/`runc`/`docker`/`qemu-system-*` are absent on the host (defaults to `false`).
    pub dev_allow_local_exec_fallback: bool,
    pub allowed_registries: Vec<String>,
    /// Maximum staleness allowed for real OpenRaft quorum freshness before failing closed (`503`).
    pub freshness_max_stale_ms: u64,
    /// Optional TLS 1.3 server certificate PEM (enables HTTPS on `/api/v1/*` and `/mesh/v1/*`).
    pub tls_cert_pem: Option<Vec<u8>>,
    /// Optional TLS 1.3 server private key PEM.
    pub tls_key_pem: Option<Vec<u8>>,
    /// Optional trusted CA/pinned certificate PEM for outgoing HTTPS peer/leader-forwarding calls.
    pub tls_ca_pem: Option<Vec<u8>>,
    /// Slice 3: Optional explicit GPU inventory override (when `None`, uses live NVML / `nvidia-smi` scan).
    pub advertised_gpus: Option<Vec<GpuInfo>>,
    /// Slice 3/4: Optional green renewable energy override (when `None`, uses `NEXUS_GREEN=1` env).
    pub is_green: Option<bool>,
    /// Slice 3: Optional operator-supplied node labels (`region=eu`, `tier=gpu`, etc.).
    pub node_labels: BTreeMap<String, String>,
    /// Slice 3: Optional real HTTP AI inference provider URL hosted on/attached to this node
    /// (e.g. `http://127.0.0.1:11434` for Ollama or `http://127.0.0.1:8080/v1` for OpenAI-compatible).
    pub inference_endpoint: Option<String>,
    /// Slice 2: Interval (ms) between peer health/telemetry probes (default `500`).
    pub health_probe_interval_ms: u64,
    /// Slice 2: Duration (ms) a peer must remain unreachable before autonomous healing triggers (default `3000`).
    pub node_dead_timeout_ms: u64,
    /// Slice 1: Default HRW replication factor for distributed object storage PUTs (default `2`).
    pub storage_replication_factor: usize,
    /// Workstream 1: Optional PostgreSQL v3 wire-protocol TCP listen address (e.g. `127.0.0.1:5432`).
    pub pgwire_addr: Option<String>,
    /// Workstream 1: Optional MySQL v10 wire-protocol TCP listen address (e.g. `127.0.0.1:3306`).
    pub mysqlwire_addr: Option<String>,
    /// Workstream 1: Require `nexus-db` user password auth on `pgwire`/`mysqlwire` listeners (default `false` for loopback dev; set `true` in production).
    pub wire_require_auth: bool,
    /// Workstream 4: Enable WireGuard PQ overlay management (`--overlay-wg`).
    pub overlay_wg: bool,
    /// Stage 1: WireGuard UDP listen port (canonical default `51820`).
    pub overlay_wg_port: u16,
    /// Stage 1: WireGuard OS TUN interface name (canonical default `"nexus0"`).
    pub overlay_wg_interface: String,
    /// Stage 1: Explicit known peer UDP endpoints (`node_id -> ip:port`).
    pub overlay_static_peers: BTreeMap<String, String>,
    /// Stage 3: Opt-in hardened opaque encrypted relay (`NXRL` v1) forwarding on this node (`--overlay-relay`).
    pub overlay_relay: bool,
    /// Stage 3: Optional fallback opaque relay anchor `ip:port` (`--overlay-relay-peer`, strictly fallback!).
    pub overlay_relay_peer: Option<String>,
    /// Stage 3: Optional RFC 5389 STUN server `ip:port` probed on the shared WireGuard UDP socket (`--stun-server`).
    pub stun_server: Option<String>,
    /// Workstream 4: Optional external/STUN-discovered `ip:port` endpoint advertised in OpenRaft (`--stun-endpoint`).
    pub stun_endpoint: Option<String>,
    /// Workstream 4: Optional KEM algorithm for WireGuard PQ PSK rotation (defaults to `XWing768`).
    pub overlay_pq_kem: crate::security::KemAlgorithm,
    /// Stage 4: Optional OS-provided external TUN fd + socket-protection hooks (Android `VpnService`).
    #[cfg(feature = "net-vpn")]
    pub external_tun: Option<crate::storage::wg_dataplane::ExternalTunConfig>,
    /// Stage 4: Optional pre-created `HardwareRegistry` (allows embedded mobile host to share
    /// the registered Android JNI `PlatformAdapter` & `ConsentProvider` with `NexusNodeDaemon`).
    pub shared_hardware: Option<Arc<crate::hardware::HardwareRegistry>>,
    /// Production Iroh/QUIC mutual-identity OpenRaft transport config (`storage-p2p`).
    #[cfg(feature = "storage-p2p")]
    pub iroh_transport: Option<DaemonIrohTransportConfig>,
}

impl NodeDaemonConfig {
    pub fn minimal(node_id: impl Into<String>, cluster_file: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            node_id: node_id.into(),
            cluster_file,
            data_dir,
            region: "local".to_string(),
            cpu_cores: 4,
            ram_mb: 4096,
            enable_wasm: false,
            wasm_slots: 0,
            enable_container: false,
            container_slots: 0,
            enable_vm: false,
            vm_slots: 0,
            dev_allow_unsigned_artifacts: false,
            dev_allow_insecure_http: false,
            dev_allow_local_exec_fallback: false,
            allowed_registries: vec!["ghcr.io".to_string()],
            freshness_max_stale_ms: DEFAULT_SENSITIVE_OP_MAX_STALE_MS,
            tls_cert_pem: None,
            tls_key_pem: None,
            tls_ca_pem: None,
            advertised_gpus: None,
            is_green: None,
            node_labels: BTreeMap::new(),
            inference_endpoint: None,
            health_probe_interval_ms: 500,
            node_dead_timeout_ms: 3_000,
            storage_replication_factor: 2,
            pgwire_addr: None,
            mysqlwire_addr: None,
            wire_require_auth: false,
            overlay_wg: false,
            overlay_wg_port: crate::storage::wg_dataplane::WG_DEFAULT_UDP_PORT,
            overlay_wg_interface: "nexus0".to_string(),
            overlay_static_peers: BTreeMap::new(),
            overlay_relay: false,
            overlay_relay_peer: None,
            stun_server: None,
            stun_endpoint: None,
            overlay_pq_kem: crate::security::KemAlgorithm::XWing768,
            #[cfg(feature = "net-vpn")]
            external_tun: None,
            shared_hardware: None,
            #[cfg(feature = "storage-p2p")]
            iroh_transport: None,
        }
    }
}

/// Host-local persisted workload ownership record stored in `sys_host_ownership` (`state.db`),
/// kept explicitly distinct from replicated desired state (Constraint #6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostOwnershipRecord {
    pub cell_id: String,
    pub replica_id: String,
    pub workload_id: String,
    pub backend: BackendKind,
    pub resource_key: String,
    pub fencing_epoch: u64,
    pub lease_id: String,
    pub artifact_cid: String,
    pub confirmed_terminated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_attestation_digest: Option<String>,
    pub updated_at_ms: u64,
}

/// Conservative 4-state reconciliation classification (Desired / Persisted Ownership /
/// Observed Runtime / Confirmed Termination).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationClassification {
    /// Desired by OpenRaft, persisted locally, and empirically observed Running.
    ObservedRunning,
    /// Desired by OpenRaft for this host, not yet locally owned or launched.
    DesiredPendingLaunch,
    /// Persisted local ownership exists, but runtime observation is missing/unconfirmed after restart.
    /// CONSERVATIVE: NEVER inferred as cleanly terminated without explicit host stop confirmation!
    UnconfirmedOwnershipRequiresStopCheck,
    /// Explicit host termination confirmed with a non-empty `stop_attestation_digest`.
    ConfirmedTermination,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciledWorkloadEntry {
    pub cell_id: String,
    pub replica_id: String,
    pub workload_id: String,
    pub desired_present: bool,
    pub persisted_ownership_present: bool,
    pub observed_runtime_status: Option<ExecutionStatus>,
    pub confirmed_termination: bool,
    pub stop_attestation_digest: Option<String>,
    pub classification: ReconciliationClassification,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployedCellRecord {
    pub cell_id: String,
    pub replica_id: String,
    pub workload_id: String,
    pub target_node_id: String,
    pub backend: BackendKind,
    pub resource_key: String,
    pub artifact_cid: String,
    pub fencing_epoch: u64,
    pub lease_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeCapabilitiesResponse {
    pub api_version: String,
    pub node_id: String,
    pub org_id: String,
    pub group_id: String,
    pub mesh_addr: String,
    pub api_addr: String,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    pub reserved: NodeReservation,
    pub capabilities: NodeCapabilities,
    pub signed_advertisement: NodeAdvertisement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_receipt: Option<GenesisAgreementReceipt>,
    /// Live 4D CPU + GPU + RAM + Storage + Green + Labels hardware snapshot (Slice 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<NodeResources>,
    /// Optional real upstream AI inference provider URL exposed by this node (Slice 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishArtifactRequest {
    /// `"wasm"` | `"container"` | `"vm"`
    pub backend: String,
    #[serde(default)]
    pub reference: Option<String>,
    pub data_b64: String,
    #[serde(default)]
    pub provenance: Option<ArtifactSignatureEnvelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployCellRequest {
    pub cell_id: String,
    #[serde(default = "default_replica_id")]
    pub replica_id: String,
    /// `"wasm"` | `"container"` | `"vm"`
    pub backend: String,
    pub artifact_b64: String,
    #[serde(default)]
    pub artifact_reference: Option<String>,
    #[serde(default)]
    pub artifact_provenance: Option<ArtifactSignatureEnvelope>,
    #[serde(default = "default_cpu")]
    pub cpu_cores: u32,
    #[serde(default = "default_ram")]
    pub ram_mb: u64,
    #[serde(default)]
    pub gpu_vram_mb: u64,
    #[serde(default)]
    pub require_hard_isolated: bool,
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_lease_ttl")]
    pub lease_ttl_ms: u64,
    /// Optional caller-supplied idempotency key for duplicate dispatch deduplication.
    #[serde(default)]
    pub request_id: Option<String>,
    /// Optional host TCP port exposed by a container/VM HTTP workload for L7 `/apps/{cell_id}` ingress.
    #[serde(default)]
    pub service_port: Option<u16>,
    /// Optional developer principal ID receiving the 35% RLP share.
    #[serde(default)]
    pub developer_id: Option<String>,
    /// Optional 4D scheduling requirements (`["gpu", "green", "vram:4096"]`).
    #[serde(default)]
    pub requires: Vec<String>,
    /// Optional label selectors (`["tier=gpu", "region=local"]`).
    #[serde(default)]
    pub labels: Vec<String>,
    /// Optional HRW data-locality affinity key.
    #[serde(default)]
    pub affinity_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshWorkloadHoldRequest {
    pub intent_id: String,
    pub expected_fencing_epoch: u64,
    pub op_id: String,
    pub min_raft_index: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshWorkloadLaunchRequest {
    pub intent_id: String,
    pub expected_fencing_epoch: u64,
    pub min_raft_index: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshWorkloadTerminateRequest {
    pub intent_id: String,
    pub expected_fencing_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollKeyRequest {
    pub key_id: String,
    pub principal_kind: PrincipalKind,
    pub org_id: String,
    pub pubkey_b64: String,
    #[serde(default)]
    pub sig_alg: SignatureAlgorithm,
    #[serde(default)]
    pub operator_role: Option<OperatorRole>,
    #[serde(default)]
    pub artifact_scope: Option<ArtifactSignerScope>,
    #[serde(default)]
    pub raft_node_id: Option<u64>,
    #[serde(default)]
    pub iroh_endpoint_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateKeyRequest {
    pub old_key_id: String,
    pub new_key_id: String,
    pub new_pubkey_b64: String,
    #[serde(default)]
    pub new_sig_alg: Option<SignatureAlgorithm>,
    #[serde(default)]
    pub new_operator_role: Option<OperatorRole>,
    #[serde(default)]
    pub new_artifact_scope: Option<ArtifactSignerScope>,
    #[serde(default)]
    pub new_iroh_endpoint_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCryptoPolicyRequest {
    pub profile: CryptoProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeKeyRequest {
    pub key_id: String,
    pub reason: String,
}

fn default_replica_id() -> String {
    "r0".to_string()
}
fn default_cpu() -> u32 {
    1
}
fn default_ram() -> u64 {
    128
}
fn default_lease_ttl() -> u64 {
    120_000
}

pub struct DaemonState {
    pub node_id: String,
    pub raft_node_id: u64,
    pub identity_id: String,
    pub org_id: String,
    pub group_id: String,
    pub region: String,
    pub mesh_addr: String,
    pub api_addr: String,
    pub api_scheme: String,
    pub tls_client: Option<DaemonTlsClientConfig>,
    pub ed25519_pubkey: RwLock<String>,
    pub ed25519_privkey: RwLock<String>,
    pub active_node_key_id: RwLock<String>,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    pub dev_allow_unsigned_artifacts: bool,
    pub allowed_registries: Vec<String>,
    pub freshness_max_stale_ms: u64,
    pub cluster: ClusterBootstrapFile,
    pub raft_members_by_id: BTreeMap<u64, BootstrapNodeEntry>,
    pub state_db: Arc<RedbDatabase>,
    pub openraft: Arc<OpenRaftDaemonHandle>,
    pub security: Arc<DurableSecurityStore>,
    pub host_guard: Arc<OpenRaftHostGuard>,
    pub dispatch_notify: Arc<Notify>,
    pub cas: Arc<CasStore>,
    /// Native persistent multi-model Nexus-DB instance (`<data_dir>/nexus.db`), shared across
    /// SurrealQL, native KV, Graph, FTS, Vector, GraphQL, ISO GQL, `LIVE SELECT`, `DEFINE API`,
    /// `BlobBridge`, and `nexus::system` infrastructure tables!
    pub nexus_db: nexus_db::NexusDb,
    pub artifacts: Arc<ArtifactManager>,
    pub execution: Arc<ExecutionManager>,
    pub capabilities: NodeCapabilities,
    pub peer_ids: Vec<String>,
    /// Slice 2: Dynamically joined nodes registered at runtime (merged with `cluster.nodes`).
    pub dynamic_nodes: Arc<RwLock<BTreeMap<String, BootstrapNodeEntry>>>,
    /// Slice 2/3/4: Live peer liveness, observed `uptime_bps`, and latest 4D `NodeResources`.
    pub peer_health: Arc<RwLock<BTreeMap<String, PeerHealthState>>>,
    /// Slice 3: Baseline local hardware resources (CPU + GPU + RAM + Storage + Green + Labels).
    pub base_local_resources: NodeResources,
    /// Stage 4: Dynamic host/mobile runtime constraint labels (battery, thermal, background
    /// restriction, OS permissions, network transport, model) merged live into `NodeResources.labels`.
    pub dynamic_resource_labels: Arc<RwLock<BTreeMap<String, String>>>,
    /// Slice 3: Optional real HTTP AI inference provider URL hosted on/attached to this node.
    pub inference_endpoint: Option<String>,
    pub health_probe_interval_ms: u64,
    pub node_dead_timeout_ms: u64,
    pub storage_replication_factor: usize,
    /// Node local persistent data directory (`identity.json`, `overlay_identity.json`, `state.db`).
    pub data_dir: PathBuf,
    /// Workstream 4: Node-local WireGuard PQ overlay state (X25519 + X-Wing/ML-KEM PSK rotation).
    pub overlay: Arc<RwLock<mesh_overlay::LocalOverlayState>>,
    /// Observable overlay identity initialization state (`"loaded"` | `"failed_closed:..."`).
    pub overlay_identity_state: Arc<RwLock<String>>,
    /// Observable WireGuard OS interface readiness state (decoupled from consensus readiness!).
    pub overlay_interface_state: Arc<RwLock<crate::storage::wg_dataplane::OverlayInterfaceState>>,
    /// Live `boringtun` + OS TUN dataplane handle when `--overlay-wg` + `net-vpn` is active.
    #[cfg(feature = "net-vpn")]
    pub wg_tunnel: Arc<RwLock<Option<Arc<crate::storage::wg_dataplane::LiveWgTunnel>>>>,
    /// Per-node isolated HardwareRegistry (local physical peripherals + live OS consent provider).
    pub hardware: Arc<crate::hardware::HardwareRegistry>,
    /// Per-node ZCZS `NexusSharedArena`-backed binary device session manager.
    pub device_sessions: Arc<crate::hardware::fabric::LocalDeviceSessionManager>,
    /// Per-node multi-shard `NexusDb` manager (`<data_dir>/shards/<shard_id>/nexus.db`).
    pub shard_dbs: Arc<nexus_db_shards::ShardDbManager>,
    /// Live hot-loadable signed WASM plugin registry (portable third-party extensions).
    #[cfg(feature = "runtime-wasm")]
    pub plugins: Arc<crate::execution::plugins::WasmPluginRegistry>,
}

impl DaemonState {
    pub fn register_dynamic_node(&self, entry: BootstrapNodeEntry) {
        if let Ok(mut g) = self.dynamic_nodes.write() {
            g.insert(entry.node_id.clone(), entry);
        }
    }

    /// Return all known cluster nodes (bootstrap + dynamic + OpenRaft `dynamic_cluster_nodes`).
    pub fn all_known_nodes(&self) -> Vec<BootstrapNodeEntry> {
        let mut map: BTreeMap<String, BootstrapNodeEntry> = self.cluster.nodes.clone();
        if let Ok(dyn_g) = self.dynamic_nodes.read() {
            for (k, v) in dyn_g.iter() {
                map.insert(k.clone(), v.clone());
            }
        }
        if let Ok((_, applied)) = self.openraft.state_machine.read_applied_state() {
            for n in applied.dynamic_cluster_nodes.values() {
                map.insert(
                    n.node_id.clone(),
                    BootstrapNodeEntry {
                        node_id: n.node_id.clone(),
                        identity_id: n.identity_id.clone(),
                        raft_node_id: n.raft_node_id,
                        mesh_addr: n.mesh_addr.clone(),
                        raft_addr: n.raft_addr.clone(),
                        api_addr: n.api_addr.clone(),
                        ed25519_pubkey: n.ed25519_pubkey.clone(),
                        iroh_endpoint_id: n.iroh_endpoint_id.clone(),
                        overlay_wg_pubkey: None,
                        overlay_wg_endpoint: None,
                        overlay_ipv6: None,
                        overlay_ipv4: None,
                    },
                );
            }
        }
        map.into_values().collect()
    }

    pub fn find_node_by_id(&self, node_id: &str) -> Option<BootstrapNodeEntry> {
        self.all_known_nodes()
            .into_iter()
            .find(|n| n.node_id == node_id)
    }

    pub fn find_node_by_raft_id(&self, raft_id: u64) -> Option<BootstrapNodeEntry> {
        self.all_known_nodes()
            .into_iter()
            .find(|n| n.raft_node_id == raft_id)
    }

    /// Return sorted list of healthy node IDs (defaults to all known nodes before first probe fails).
    pub fn healthy_node_ids_sorted(&self) -> Vec<String> {
        let health = self
            .peer_health
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut ids: Vec<String> = self
            .all_known_nodes()
            .into_iter()
            .filter(|n| {
                n.node_id == self.node_id
                    || health.get(&n.node_id).map(|h| h.healthy).unwrap_or(true)
            })
            .map(|n| n.node_id)
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }

    /// Update dynamic host/mobile runtime constraints (battery, thermal state, background
    /// restriction, OS permissions, active network interface) reflected in the resource fabric.
    pub fn update_dynamic_resource_labels(&self, updates: BTreeMap<String, String>) {
        if let Ok(mut guard) = self.dynamic_resource_labels.write() {
            for (k, v) in updates {
                guard.insert(k, v);
            }
        }
    }

    /// Snapshot of this node's live 4D hardware resources adjusted for active host capacity holds
    /// and dynamic mobile/OS runtime constraints (battery, thermal, background restrictions).
    pub async fn current_node_resources(&self) -> NodeResources {
        let mut res = self.base_local_resources.clone();
        res.timestamp = chrono::Utc::now().timestamp();
        if let Ok(dyn_labels) = self.dynamic_resource_labels.read() {
            for (k, v) in dyn_labels.iter() {
                res.labels.insert(k.clone(), v.clone());
            }
        }
        if let Ok(reserved) = self.host_guard.reserved_capacity_now().await {
            let avail_ram = self
                .ram_mb
                .saturating_sub(reserved.ram_mb)
                .saturating_mul(1024 * 1024);
            res.memory_free = avail_ram;
            let mut rem_vram = reserved.gpu_vram_mb.saturating_mul(1024 * 1024);
            for gpu in &mut res.gpus {
                let take = gpu.vram_free.min(rem_vram);
                gpu.vram_free = gpu.vram_free.saturating_sub(take);
                rem_vram = rem_vram.saturating_sub(take);
            }
        }
        res
    }

    pub fn current_privkey(&self) -> String {
        self.ed25519_privkey
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn current_pubkey(&self) -> String {
        self.ed25519_pubkey
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn current_node_key_id(&self) -> String {
        self.active_node_key_id
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.node_id.clone())
    }

    /// Switch this node's active outbound signing key after a committed OpenRaft node-key rotation.
    pub fn activate_rotated_node_key(
        &self,
        new_key_id: String,
        new_pubkey_b64: String,
        new_privkey_b64: String,
    ) {
        if let Ok(mut g) = self.active_node_key_id.write() {
            *g = new_key_id;
        }
        if let Ok(mut g) = self.ed25519_pubkey.write() {
            *g = new_pubkey_b64;
        }
        if let Ok(mut g) = self.ed25519_privkey.write() {
            *g = new_privkey_b64.clone();
        }
        self.openraft.set_active_signing_key(new_privkey_b64);
    }

    pub fn peer_api_url(&self, api_addr: &str) -> String {
        format!("{}://{}", self.api_scheme, api_addr)
    }

    pub async fn signed_advertisement(&self) -> Result<NodeAdvertisement> {
        let now = now_ms();
        let reserved = self.host_guard.reserved_capacity_now().await?;
        let local_res = self.current_node_resources().await;
        // Reflect live mobile/OS constraints (thermal throttling, low battery, background
        // execution restriction) directly in schedulable CPU capacity!
        let thermal_throttled = local_res
            .labels
            .get("thermal_status")
            .is_some_and(|t| matches!(t.as_str(), "severe" | "critical" | "emergency" | "shutdown"));
        let bg_restricted = local_res
            .labels
            .get("background_restricted")
            .is_some_and(|v| v == "true");
        let low_unplugged_battery = local_res
            .labels
            .get("battery_pct")
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|pct| pct < 15)
            && local_res
                .labels
                .get("battery_charging")
                .map(|v| v != "true")
                .unwrap_or(true);
        let raw_avail_cpu = self.cpu_cores.saturating_sub(reserved.cpu_cores);
        let avail_cpu = if thermal_throttled || bg_restricted || low_unplugged_battery {
            0
        } else {
            raw_avail_cpu
        };
        let avail_ram = self.ram_mb.saturating_sub(reserved.ram_mb);
        let gpu_caps: Vec<GpuCapability> = local_res
            .gpus
            .iter()
            .map(|g| GpuCapability {
                vendor: if g.name.to_ascii_lowercase().contains("amd") {
                    "AMD".to_string()
                } else if g.name.to_ascii_lowercase().contains("apple") {
                    "Apple".to_string()
                } else {
                    "NVIDIA".to_string()
                },
                model: g.name.clone(),
                vram_mb: g.vram_total / 1024 / 1024,
                free_vram_mb: g.vram_free / 1024 / 1024,
                apis: vec!["cuda".to_string(), "vulkan".to_string()],
            })
            .collect();
        let mut adv = NodeAdvertisement {
            node_id: self.node_id.clone(),
            identity_id: self.identity_id.clone(),
            org_id: self.org_id.clone(),
            group_id: self.group_id.clone(),
            region: self.region.clone(),
            ed25519_pubkey: self.current_pubkey(),
            cpu_arch: std::env::consts::ARCH.to_string(),
            cpu_cores: self.cpu_cores,
            available_cpu_cores: avail_cpu,
            ram_mb: self.ram_mb,
            available_ram_mb: avail_ram,
            shared_arena_mb: 1024,
            cas_storage_gb: (local_res.storage_free / 1024 / 1024 / 1024).max(1),
            verified_local_cas_cids: vec![],
            advertised_cas_cids: vec![],
            gpus: gpu_caps,
            wasm_slots: self.capabilities.slot_capacity_for(BackendKind::Wasm),
            healthy: true,
            tombstone: false,
            expires_at_ms: now + 120_000,
            lamport_ts: now,
            capabilities: self.capabilities.clone(),
            signature: String::new(),
        };
        adv.sign(&self.current_privkey())?;
        Ok(adv)
    }

    /// Persist a host-local ownership record into `sys_host_ownership` (`state.db`).
    pub async fn record_host_ownership(&self, rec: HostOwnershipRecord) -> Result<()> {
        let db = self.state_db.clone();
        let key = format!("{}:{}", rec.cell_id, rec.replica_id);
        tokio::task::spawn_blocking(move || -> Result<()> {
            let bytes = serde_json::to_vec(&rec)?;
            let wt = db.begin_write()?;
            {
                let mut t = wt.open_table(SYS_HOST_OWNERSHIP)?;
                t.insert(key.as_str(), bytes.as_slice())?;
            }
            wt.commit()?;
            Ok(())
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    /// Read all persisted host-local ownership records from `sys_host_ownership`.
    pub async fn read_host_ownership(&self) -> Result<BTreeMap<String, HostOwnershipRecord>> {
        let db = self.state_db.clone();
        tokio::task::spawn_blocking(move || -> Result<BTreeMap<String, HostOwnershipRecord>> {
            let rt = db.begin_read()?;
            let t = rt.open_table(SYS_HOST_OWNERSHIP)?;
            let mut out = BTreeMap::new();
            for item in t.iter()? {
                let (k, v) = item?;
                out.insert(k.value().to_string(), serde_json::from_slice(v.value())?);
            }
            Ok(out)
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    /// Conservative 4-state runtime reconciliation (Desired / Persisted Ownership /
    /// Observed Runtime / Confirmed Termination).
    /// NEVER infers confirmed termination from a missing runtime process or daemon restart!
    pub async fn reconcile_local_workloads(&self) -> Result<Vec<ReconciledWorkloadEntry>> {
        let (_, applied) = self.openraft.state_machine.read_applied_state()?;
        let persisted = self.read_host_ownership().await?;

        let mut all_keys: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for (k, d) in &applied.deployments {
            if d.target_node_id == self.node_id {
                all_keys.insert(k.clone());
            }
        }
        for k in persisted.keys() {
            all_keys.insert(k.clone());
        }

        let mut report = Vec::new();
        for k in all_keys {
            let desired = applied.deployments.get(&k);
            let owned = persisted.get(&k);
            let (cell_id, replica_id, workload_id, backend_opt) = match (desired, owned) {
                (Some(d), _) => (
                    d.cell_id.clone(),
                    d.replica_id.clone(),
                    d.workload_id.clone(),
                    parse_backend_kind(&d.backend_tag).ok(),
                ),
                (None, Some(o)) => (
                    o.cell_id.clone(),
                    o.replica_id.clone(),
                    o.workload_id.clone(),
                    Some(o.backend),
                ),
                (None, None) => continue,
            };

            let observed_status = if let Some(bk) = backend_opt {
                self.execution
                    .inspect(bk, &cell_id, &replica_id)
                    .await
                    .ok()
                    .flatten()
                    .map(|r| r.status)
            } else {
                None
            };

            let confirmed_termination = owned
                .map(|o| o.confirmed_terminated && o.stop_attestation_digest.is_some())
                .unwrap_or(false);
            let stop_attestation_digest =
                owned.and_then(|o| o.stop_attestation_digest.clone());

            let classification = if confirmed_termination {
                ReconciliationClassification::ConfirmedTermination
            } else if observed_status == Some(ExecutionStatus::Running) {
                ReconciliationClassification::ObservedRunning
            } else if owned.is_some() {
                // Conservative invariant: persisted ownership exists, runtime is missing/unknown ->
                // NEVER treat as terminated until explicit stop attestation is recorded!
                ReconciliationClassification::UnconfirmedOwnershipRequiresStopCheck
            } else {
                ReconciliationClassification::DesiredPendingLaunch
            };

            report.push(ReconciledWorkloadEntry {
                cell_id,
                replica_id,
                workload_id,
                desired_present: desired.is_some(),
                persisted_ownership_present: owned.is_some(),
                observed_runtime_status: observed_status,
                confirmed_termination,
                stop_attestation_digest,
                classification,
            });
        }
        Ok(report)
    }

    /// Verify a peer `NodeAdvertisement` strictly against the committed OpenRaft `SYS_KEY_REGISTRY`
    /// (honoring key rotations and immediately rejecting revoked or expired peer advertisements).
    async fn verify_peer_advertisement(
        &self,
        adv: &NodeAdvertisement,
        expected_raft_node_id: u64,
    ) -> Result<()> {
        let now = now_ms();
        if adv.tombstone || now >= adv.expires_at_ms {
            anyhow::bail!(
                "Rejected expired/tombstone advertisement from '{}'",
                adv.node_id
            );
        }
        if adv.group_id != self.group_id || adv.org_id != self.org_id {
            anyhow::bail!(
                "Advertisement group/org mismatch for '{}': ({}, {})",
                adv.node_id,
                adv.group_id,
                adv.org_id
            );
        }
        let keys = self.security.list_keys().await?;
        let valid = keys.iter().any(|k| {
            k.principal_kind == PrincipalKind::Node
                && k.status != KeyLifecycleStatus::Revoked
                && (k.key_id == adv.node_id || k.raft_node_id == Some(expected_raft_node_id))
                && adv.verify_signature_with_pubkey(&k.pubkey_b64)
        });
        if !valid {
            anyhow::bail!(
                "NodeAdvertisement from '{}' failed committed SYS_KEY_REGISTRY verification",
                adv.node_id
            );
        }
        Ok(())
    }

    /// Poll all peers' node-authenticated `/mesh/v1/capabilities` and verify each signed
    /// advertisement against committed OpenRaft `SYS_KEY_REGISTRY` (ZERO `VoterNode`!).
    pub async fn refresh_mesh_crdt(&self) -> Result<Vec<NodeCapabilitiesResponse>> {
        let mut all_caps = Vec::new();
        let node_kid = self.current_node_key_id();
        let node_sk = self.current_privkey();

        for entry in self.all_known_nodes() {
            if entry.node_id == self.node_id {
                let adv = self.signed_advertisement().await?;
                let reserved = self.host_guard.reserved_capacity_now().await?;
                let resources = self.current_node_resources().await;
                all_caps.push(NodeCapabilitiesResponse {
                    api_version: "nexus.io/v1".into(),
                    node_id: self.node_id.clone(),
                    org_id: self.org_id.clone(),
                    group_id: self.group_id.clone(),
                    mesh_addr: self.mesh_addr.clone(),
                    api_addr: self.api_addr.clone(),
                    cpu_cores: self.cpu_cores,
                    ram_mb: self.ram_mb,
                    reserved,
                    capabilities: self.capabilities.clone(),
                    signed_advertisement: adv,
                    genesis_receipt: None,
                    resources: Some(resources),
                    inference_endpoint: self.inference_endpoint.clone(),
                });
            } else {
                let url = self.peer_api_url(&entry.api_addr);
                if let Ok(Ok((200, val))) = tokio::time::timeout(
                    Duration::from_millis(1500),
                    client::daemon_api_json_signed_tls(
                        "GET",
                        &url,
                        "/mesh/v1/capabilities",
                        None,
                        &node_kid,
                        &node_sk,
                        self.tls_client.as_ref(),
                    ),
                )
                .await
                {
                    if let Ok(cap_resp) = serde_json::from_value::<NodeCapabilitiesResponse>(val) {
                        if self
                            .verify_peer_advertisement(
                                &cap_resp.signed_advertisement,
                                entry.raft_node_id,
                            )
                            .await
                            .is_ok()
                        {
                            all_caps.push(cap_resp);
                        }
                    }
                }
            }
        }
        Ok(all_caps)
    }

    /// Build live fail-closed `ArtifactTrustPolicy` from the committed `SYS_KEY_REGISTRY`.
    pub async fn live_artifact_policy(&self) -> Result<crate::artifact::ArtifactTrustPolicy> {
        self.security
            .build_artifact_trust_policy(
                self.allowed_registries.clone(),
                !self.dev_allow_unsigned_artifacts,
                self.dev_allow_unsigned_artifacts,
            )
            .await
    }

    /// Verify-before-store artifact publication into local `ArtifactManager` / `CasStore`.
    /// ZERO unverified blobs or catalog entries are ever written if provenance fails!
    pub async fn publish_local_artifact(
        &self,
        backend: BackendKind,
        reference: Option<String>,
        raw_bytes: Bytes,
        provenance: Option<ArtifactSignatureEnvelope>,
    ) -> Result<(String, DualDigest, String)> {
        let policy = self.live_artifact_policy().await?;
        let mgr = self.artifacts.with_policy(policy.clone());

        match backend {
            BackendKind::Wasm => {
                let dual = DualDigest::compute_bytes(&raw_bytes);
                // Verify provenance BEFORE putting blob in CAS!
                policy.verify_provenance_scoped(
                    &dual,
                    Some(NEXUS_WASM_ARTIFACT_TYPE),
                    provenance.as_ref(),
                )?;
                let cid = self
                    .cas
                    .put_verified_blob(REGISTRY_BUCKET, "blobs/", raw_bytes)
                    .await?;
                Ok((cid, dual, "application/wasm".to_string()))
            }
            BackendKind::Container => {
                let rec = mgr
                    .publish_artifact_with_envelope(
                        reference,
                        Some(NEXUS_CONTAINER_ARTIFACT_TYPE.into()),
                        OCI_IMAGE_CONFIG_MEDIA_TYPE.into(),
                        Bytes::from_static(br#"{"architecture":"amd64","os":"linux"}"#),
                        vec![PublishLayerInput {
                            media_type: OCI_IMAGE_LAYER_TAR.into(),
                            data: raw_bytes,
                            annotations: BTreeMap::new(),
                        }],
                        BTreeMap::new(),
                        provenance,
                    )
                    .await?;
                Ok((
                    rec.manifest_digest.blake3.clone(),
                    rec.manifest_digest,
                    NEXUS_CONTAINER_ARTIFACT_TYPE.to_string(),
                ))
            }
            BackendKind::Vm => {
                let rec = mgr
                    .publish_artifact_with_envelope(
                        reference,
                        Some(NEXUS_VM_DISK_ARTIFACT_TYPE.into()),
                        OCI_EMPTY_CONFIG_MEDIA_TYPE.into(),
                        Bytes::from_static(b"{}"),
                        vec![PublishLayerInput {
                            media_type: NEXUS_VM_DISK_QCOW2_MEDIA_TYPE.into(),
                            data: raw_bytes,
                            annotations: BTreeMap::new(),
                        }],
                        BTreeMap::new(),
                        provenance,
                    )
                    .await?;
                Ok((
                    rec.manifest_digest.blake3.clone(),
                    rec.manifest_digest,
                    NEXUS_VM_DISK_ARTIFACT_TYPE.to_string(),
                ))
            }
        }
    }

    /// Helper to compute the exact canonical OCI manifest digest for a Container or VM artifact
    /// payload so clients can sign it offline before uploading.
    pub fn canonical_upload_manifest_digest(
        backend: BackendKind,
        raw_bytes: &[u8],
    ) -> Result<DualDigest> {
        match backend {
            BackendKind::Wasm => Ok(DualDigest::compute_bytes(raw_bytes)),
            BackendKind::Container => {
                let (_, _, dual, _, _) = ArtifactManager::build_canonical_manifest_staged(
                    Some(NEXUS_CONTAINER_ARTIFACT_TYPE.into()),
                    OCI_IMAGE_CONFIG_MEDIA_TYPE,
                    br#"{"architecture":"amd64","os":"linux"}"#,
                    &[PublishLayerInput {
                        media_type: OCI_IMAGE_LAYER_TAR.into(),
                        data: Bytes::copy_from_slice(raw_bytes),
                        annotations: BTreeMap::new(),
                    }],
                    &BTreeMap::new(),
                    crate::artifact::DEFAULT_MAX_BLOB_BYTES,
                    crate::artifact::DEFAULT_MAX_MANIFEST_BYTES,
                )?;
                Ok(dual)
            }
            BackendKind::Vm => {
                let (_, _, dual, _, _) = ArtifactManager::build_canonical_manifest_staged(
                    Some(NEXUS_VM_DISK_ARTIFACT_TYPE.into()),
                    OCI_EMPTY_CONFIG_MEDIA_TYPE,
                    b"{}",
                    &[PublishLayerInput {
                        media_type: NEXUS_VM_DISK_QCOW2_MEDIA_TYPE.into(),
                        data: Bytes::copy_from_slice(raw_bytes),
                        annotations: BTreeMap::new(),
                    }],
                    &BTreeMap::new(),
                    crate::artifact::DEFAULT_MAX_BLOB_BYTES,
                    crate::artifact::DEFAULT_MAX_MANIFEST_BYTES,
                )?;
                Ok(dual)
            }
        }
    }
}

pub(crate) fn parse_backend_kind(raw: &str) -> Result<BackendKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "wasm" => Ok(BackendKind::Wasm),
        "container" | "oci" => Ok(BackendKind::Container),
        "vm" | "kvm" | "qemu" => Ok(BackendKind::Vm),
        other => anyhow::bail!(
            "Unsupported backend '{}': expected wasm, container, or vm",
            other
        ),
    }
}

// =============================================================================
// 3. Request Signature Extraction, Real Freshness Gate, & Authentic Forwarding
// =============================================================================

pub(crate) fn extract_sig_headers(req: &Request) -> std::result::Result<ApiSignatureHeaders, ApiAuthError> {
    let hdr = |name: &str| -> std::result::Result<String, ApiAuthError> {
        req.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiAuthError::Unauthorized(format!("Missing required auth header '{}'", name))
            })
    };
    let key_id = hdr(HEADER_NEXUS_KEY_ID)?;
    let ts_raw = hdr(HEADER_NEXUS_TIMESTAMP)?;
    let timestamp_ms = ts_raw.parse::<u64>().map_err(|_| {
        ApiAuthError::Unauthorized(format!("Invalid '{}' header value", HEADER_NEXUS_TIMESTAMP))
    })?;
    let nonce = hdr(HEADER_NEXUS_NONCE)?;
    let signature = hdr(HEADER_NEXUS_SIGNATURE)?;
    let sig_alg = match req
        .headers()
        .get(HEADER_NEXUS_SIG_ALG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => SignatureAlgorithm::parse(raw)
            .map_err(|e| ApiAuthError::Unauthorized(e.to_string()))?,
        None => SignatureAlgorithm::Ed25519,
    };
    Ok(ApiSignatureHeaders {
        key_id,
        timestamp_ms,
        nonce,
        signature,
        sig_alg,
    })
}

pub(crate) fn render_auth_error(res: &mut Response, err: ApiAuthError) {
    let status = StatusCode::from_u16(err.http_status_code()).unwrap_or(StatusCode::UNAUTHORIZED);
    res.status_code(status);
    res.render(Json(serde_json::json!({
        "error": err.message(),
        "status": err.http_status_code()
    })));
}

/// If this node is a healthy Raft follower, forward the EXACT ORIGINAL signed operator request
/// (method, path+query, raw body, and all 4 `X-Nexus-*` headers untouched — Constraint #8)
/// to the current Raft leader so the leader independently authenticates and commits it!
///
/// Returns:
/// - `Ok(Some(()))` if the request was forwarded and response rendered (caller should return!)
/// - `Ok(None)` if this node IS the Raft leader (caller proceeds locally!)
/// - `Err(ApiAuthError)` if this node is stale/partitioned or has no leader (`503`)!
pub(crate) async fn maybe_forward_mutation_to_leader(
    req: &mut Request,
    st: &Arc<DaemonState>,
    res: &mut Response,
) -> std::result::Result<Option<()>, ApiAuthError> {
    let freshness = st
        .openraft
        .check_freshness(st.freshness_max_stale_ms)
        .await
        .map_err(ApiAuthError::StaleAuthorizationState)?;

    match freshness {
        QuorumFreshnessStatus::FreshLeader { .. } => Ok(None),
        QuorumFreshnessStatus::FreshFollower { leader_id, .. } => {
            let leader_entry = st.find_node_by_raft_id(leader_id).ok_or_else(|| {
                ApiAuthError::StaleAuthorizationState(format!(
                    "Current Raft leader {} not found in cluster directory",
                    leader_id
                ))
            })?;
            let headers = extract_sig_headers(req)?;
            let method = req.method().as_str().to_string();
            let path_and_query = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| req.uri().path().to_string());
            let body_bytes = req
                .payload_with_max_size(MAX_API_BODY_BYTES)
                .await
                .map_err(|e| ApiAuthError::Internal(e.to_string()))?
                .to_vec();

            let leader_url = st.peer_api_url(&leader_entry.api_addr);
            let (status_code, json_val) = client::daemon_api_raw_with_headers_tls(
                &method,
                &leader_url,
                &path_and_query,
                &body_bytes,
                Some(&headers),
                st.tls_client.as_ref(),
            )
            .await
            .map_err(|e| {
                ApiAuthError::StaleAuthorizationState(format!(
                    "Failed forwarding request to Raft leader {} ({}): {}",
                    leader_id, leader_url, e
                ))
            })?;

            res.status_code(
                StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY),
            );
            res.render(Json(json_val));
            Ok(Some(()))
        }
    }
}

pub(crate) async fn authenticate_operator(
    req: &mut Request,
    st: &Arc<DaemonState>,
    required_role: OperatorRole,
    require_fresh_quorum: bool,
    res: &mut Response,
) -> Option<(VerifiedOperatorPrincipal, Vec<u8>)> {
    if require_fresh_quorum {
        if let Err(reason) = st
            .openraft
            .check_freshness(st.freshness_max_stale_ms)
            .await
        {
            render_auth_error(res, ApiAuthError::StaleAuthorizationState(reason));
            return None;
        }
    }

    let headers = match extract_sig_headers(req) {
        Ok(h) => h,
        Err(e) => {
            render_auth_error(res, e);
            return None;
        }
    };
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let body_bytes = match req.payload_with_max_size(MAX_API_BODY_BYTES).await {
        Ok(b) => b.to_vec(),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return None;
        }
    };

    // Pass `require_fresh_quorum = false` here because authoritative freshness was ALREADY
    // verified against live OpenRaft consensus metrics & applied commit index above!
    match st
        .security
        .verify_api_request(
            &headers,
            &method,
            &path,
            &query,
            &body_bytes,
            required_role,
            false,
        )
        .await
    {
        Ok(principal) => Some((principal, body_bytes)),
        Err(err) => {
            render_auth_error(res, err);
            None
        }
    }
}

pub(crate) async fn authenticate_node_peer(
    req: &mut Request,
    st: &Arc<DaemonState>,
    require_fresh_quorum: bool,
    res: &mut Response,
) -> Option<(String, Vec<u8>)> {
    if require_fresh_quorum {
        if let Err(reason) = st
            .openraft
            .check_freshness(st.freshness_max_stale_ms)
            .await
        {
            render_auth_error(res, ApiAuthError::StaleAuthorizationState(reason));
            return None;
        }
    }
    let headers = match extract_sig_headers(req) {
        Ok(h) => h,
        Err(e) => {
            render_auth_error(res, e);
            return None;
        }
    };
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let body_bytes = match req.payload_with_max_size(MAX_API_BODY_BYTES).await {
        Ok(b) => b.to_vec(),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return None;
        }
    };
    match st
        .security
        .verify_node_http_request(&headers, &method, &path, &query, &body_bytes)
        .await
    {
        Ok(node_key_id) => Some((node_key_id, body_bytes)),
        Err(err) => {
            render_auth_error(res, err);
            None
        }
    }
}

// =============================================================================
// 4. Versioned HTTP+JSON Management API Handlers (`/api/v1/...` & `/mesh/v1/...`)
// =============================================================================

/// Minimal unauthenticated liveness probe exposing zero cluster/node details.
#[handler]
async fn api_healthz(res: &mut Response) {
    res.render(Json(serde_json::json!({ "ok": true })));
}

#[handler]
async fn api_health(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, _)) =
        authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res).await
    else {
        return;
    };
    let m = st.openraft.raft.metrics().borrow().clone();
    res.render(Json(serde_json::json!({
        "ok": true,
        "api_version": "nexus.io/v1",
        "node_id": st.node_id,
        "raft_node_id": st.raft_node_id,
        "raft_state": format!("{:?}", m.state),
        "raft_leader": m.current_leader,
        "raft_term": m.current_term,
        "last_applied": m.last_applied.map(|l| l.index).unwrap_or(0),
        "millis_since_quorum_ack": m.millis_since_quorum_ack,
        "using_iroh_transport": st.openraft.using_iroh_transport,
        "tls_enabled": st.api_scheme == "https",
        "group_id": st.group_id,
        "mesh_addr": st.mesh_addr,
        "api_addr": st.api_addr,
        "authenticated_as": principal.key_id,
        "role": principal.role,
        "backends": st.capabilities.execution_backends.iter().map(|d| d.backend).collect::<Vec<_>>()
    })));
}

async fn render_node_capabilities(st: &Arc<DaemonState>, res: &mut Response) {
    let resources = st.current_node_resources().await;
    match (
        st.host_guard.reserved_capacity_now().await,
        st.signed_advertisement().await,
    ) {
        (Ok(reserved), Ok(signed_advertisement)) => {
            res.render(Json(NodeCapabilitiesResponse {
                api_version: "nexus.io/v1".into(),
                node_id: st.node_id.clone(),
                org_id: st.org_id.clone(),
                group_id: st.group_id.clone(),
                mesh_addr: st.mesh_addr.clone(),
                api_addr: st.api_addr.clone(),
                cpu_cores: st.cpu_cores,
                ram_mb: st.ram_mb,
                reserved,
                capabilities: st.capabilities.clone(),
                signed_advertisement,
                genesis_receipt: None,
                resources: Some(resources),
                inference_endpoint: st.inference_endpoint.clone(),
            }));
        }
        (Err(e), _) | (_, Err(e)) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_node_capabilities(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    render_node_capabilities(&st, res).await;
}

#[handler]
async fn api_node_reconciliation(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    match st.reconcile_local_workloads().await {
        Ok(entries) => res.render(Json(serde_json::json!({
            "ok": true,
            "node_id": st.node_id,
            "entries": entries
        }))),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn mesh_node_capabilities(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    render_node_capabilities(&st, res).await;
}

#[handler]
async fn api_mesh_status(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    match st.refresh_mesh_crdt().await {
        Ok(nodes) => {
            let m = st.openraft.raft.metrics().borrow().clone();
            let active_cells: Vec<DeployedCellRecord> = st
                .openraft
                .state_machine
                .read_applied_state()
                .map(|(_, applied)| {
                    applied
                        .deployments
                        .values()
                        .filter_map(|d| {
                            Some(DeployedCellRecord {
                                cell_id: d.cell_id.clone(),
                                replica_id: d.replica_id.clone(),
                                workload_id: d.workload_id.clone(),
                                target_node_id: d.target_node_id.clone(),
                                backend: parse_backend_kind(&d.backend_tag).ok()?,
                                resource_key: d.resource_key.clone(),
                                artifact_cid: d.artifact_cid.clone(),
                                fencing_epoch: d.fencing_epoch,
                                lease_id: d.lease_id.clone(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            res.render(Json(serde_json::json!({
                "api_version": "nexus.io/v1",
                "coordinator_node_id": st.node_id,
                "group_id": st.group_id,
                "term": m.current_term,
                "raft_leader": m.current_leader,
                "last_applied": m.last_applied.map(|l| l.index).unwrap_or(0),
                "using_iroh_transport": st.openraft.using_iroh_transport,
                "node_count": nodes.len(),
                "nodes": nodes,
                "active_cells": active_cells
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_dispatch_intents(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    match st.openraft.state_machine.read_applied_state() {
        Ok((last_applied, applied)) => {
            res.render(Json(serde_json::json!({
                "ok": true,
                "last_applied": last_applied.map(|l| l.index).unwrap_or(0),
                "dispatch_intents": applied.dispatch_intents,
                "reservations": applied.reservations,
                "deployments": applied.deployments
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /metrics` — Authenticated (`OperatorRole::ReadOnly`) OpenMetrics 1.0 endpoint on
/// `NexusNodeDaemon`. Reports cumulative counters + this local node's actual OpenRaft, NexusDb WAL,
/// `OpenRaftHostGuard`, cached local CAS storage, peer health, and WireGuard overlay gauges.
#[handler]
async fn api_daemon_metrics(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }

    let m = st.openraft.raft.metrics().borrow().clone();
    let is_leader = m.state == openraft::ServerState::Leader;
    let voters = m.membership_config.membership().voter_ids().count() as u64;
    let total_nodes = m.membership_config.membership().nodes().count() as u64;
    let learners = total_nodes.saturating_sub(voters);
    let commit_index = m.last_log_index.unwrap_or(0);
    let applied_index = m.last_applied.map(|id| id.index).unwrap_or(0);
    let wal_lsn = st.nexus_db.wal_head().map(|(_, lsn)| lsn).unwrap_or(0);
    let active_holds = st
        .host_guard
        .read_all_holds()
        .await
        .map(|h| h.len() as u64)
        .unwrap_or(0);
    let rep_objects = st
        .openraft
        .state_machine
        .read_applied_state()
        .map(|(_, s)| s.storage_objects.len() as u64)
        .unwrap_or(0);
    let local_counts = st.cas.blobs().cached_storage_counts().await;
    let configured_peers = st.all_known_nodes().len() as u64;
    let healthy_peers = st.healthy_node_ids_sorted().len() as u64;
    let overlay_up =
        crate::storage::wireguard::WireGuardInterface::discover_overlay_interface(None).is_some();
    #[cfg(feature = "net-vpn")]
    let active_overlay_peers: u64 = st
        .wg_tunnel
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|t| t.snapshot().peers.len() as u64))
        .unwrap_or(0);
    #[cfg(not(feature = "net-vpn"))]
    let active_overlay_peers: u64 = 0;

    let gauges = crate::observability::RuntimeMetricsGauges {
        local_storage_buckets: Some(local_counts.bucket_count),
        local_storage_objects: Some(local_counts.object_count),
        local_storage_bytes: Some(local_counts.total_bytes),
        local_storage_tombstones: Some(local_counts.tombstone_count),
        overlay_interface_up: Some(overlay_up),
        node_raft_term: Some(m.current_term),
        node_raft_commit_index: Some(commit_index),
        node_raft_applied_index: Some(applied_index),
        node_raft_is_leader: Some(is_leader),
        node_raft_voters: Some(voters),
        node_raft_learners: Some(learners),
        node_db_wal_lsn: Some(wal_lsn),
        node_host_guard_active_holds: Some(active_holds),
        node_replicated_storage_objects: Some(rep_objects),
        node_peers_configured: Some(configured_peers),
        node_peers_healthy: Some(healthy_peers),
        node_overlay_peers_active: Some(active_overlay_peers),
        ..Default::default()
    };

    let body = crate::observability::global_metrics().render_openmetrics(&gauges);
    res.headers_mut().insert(
        salvo::http::header::CONTENT_TYPE,
        salvo::http::header::HeaderValue::from_static(
            crate::observability::OPENMETRICS_CONTENT_TYPE,
        ),
    );
    res.write_body(bytes::Bytes::from(body)).ok();
}

#[handler]
async fn api_get_crypto_policy(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    match st.security.read_crypto_policy().await {
        Ok(policy) => res.render(Json(serde_json::json!({
            "ok": true,
            "policy": policy,
            "supported_profiles": [
                "migration_hybrid",
                "hybrid_pq_standard",
                "pq_only_standard",
                "pq_high_assurance"
            ],
            "supported_sig_algs": [
                "ed25519",
                "composite-mldsa65-ed25519",
                "ml-dsa-65",
                "ml-dsa-87"
            ],
            "supported_kem_algs": [
                "x-wing-768",
                "ml-kem-768",
                "ml-kem-1024"
            ],
            "tls_kx_profile": "X25519MLKEM768 / SECP256R1MLKEM768 (FIPS 203)"
        }))),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_set_crypto_policy(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    match maybe_forward_mutation_to_leader(req, &st, res).await {
        Ok(Some(())) => return,
        Ok(None) => {}
        Err(err) => {
            render_auth_error(res, err);
            return;
        }
    }
    let Some((principal, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::ClusterAdmin, true, res).await
    else {
        return;
    };
    let payload: UpdateCryptoPolicyRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let policy = ClusterCryptoPolicy::for_profile(payload.profile, principal.key_id, now_ms());
    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::SetClusterCryptoPolicy {
            policy: policy.clone(),
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::CryptoPolicyUpdated {
                policy,
                committed_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "policy": policy,
                "committed_index": committed_index
            }))),
            other => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({ "error": format!("{:?}", other) })));
            }
        },
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_list_keys(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    match st.security.list_keys().await {
        Ok(keys) => res.render(Json(serde_json::json!({ "ok": true, "keys": keys }))),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_enroll_key(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    match maybe_forward_mutation_to_leader(req, &st, res).await {
        Ok(Some(())) => return,
        Ok(None) => {}
        Err(err) => {
            render_auth_error(res, err);
            return;
        }
    }
    let Some((_principal, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::ClusterAdmin, true, res).await
    else {
        return;
    };
    let payload: EnrollKeyRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let entry = match payload.principal_kind {
        PrincipalKind::Node => {
            KeyRegistryEntry::new_node(payload.key_id, payload.org_id, payload.pubkey_b64)
                .with_sig_alg(payload.sig_alg)
                .with_node_transport(payload.raft_node_id, payload.iroh_endpoint_id)
        }
        PrincipalKind::Operator => {
            let Some(role) = payload.operator_role else {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({
                    "error": "Operator enrollment requires operator_role"
                })));
                return;
            };
            KeyRegistryEntry::new_operator(payload.key_id, payload.org_id, payload.pubkey_b64, role)
                .with_sig_alg(payload.sig_alg)
        }
        PrincipalKind::ArtifactSigner => {
            let Some(scope) = payload.artifact_scope else {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({
                    "error": "ArtifactSigner enrollment requires explicit artifact_scope"
                })));
                return;
            };
            KeyRegistryEntry::new_artifact_signer(
                payload.key_id,
                payload.org_id,
                payload.pubkey_b64,
                scope,
            )
            .with_sig_alg(payload.sig_alg)
        }
    };

    // Commit strictly through OpenRaft (single authoritative replicated security state!).
    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::EnrollKey {
            entry: entry.clone(),
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::KeyEnrolled {
                key_id,
                committed_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "key_id": key_id,
                "committed_index": committed_index,
                "entry": entry
            }))),
            NexusRaftResponse::Rejected { reason } => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": reason })));
            }
            other => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({ "error": format!("{:?}", other) })));
            }
        },
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_rotate_key(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    match maybe_forward_mutation_to_leader(req, &st, res).await {
        Ok(Some(())) => return,
        Ok(None) => {}
        Err(err) => {
            render_auth_error(res, err);
            return;
        }
    }
    let Some((principal, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::ClusterAdmin, true, res).await
    else {
        return;
    };
    let payload: RotateKeyRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let existing = match st.security.get_key(&payload.old_key_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({
                "error": format!("Unknown key_id '{}'", payload.old_key_id)
            })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let target_alg = payload.new_sig_alg.unwrap_or(existing.sig_alg);
    let new_entry = match existing.principal_kind {
        PrincipalKind::Node => KeyRegistryEntry::new_node(
            payload.new_key_id.clone(),
            existing.org_id.clone(),
            payload.new_pubkey_b64.clone(),
        )
        .with_sig_alg(target_alg)
        .with_node_transport(
            existing.raft_node_id,
            payload
                .new_iroh_endpoint_id
                .clone()
                .or(existing.iroh_endpoint_id.clone()),
        ),
        PrincipalKind::Operator => KeyRegistryEntry::new_operator(
            payload.new_key_id.clone(),
            existing.org_id.clone(),
            payload.new_pubkey_b64.clone(),
            payload
                .new_operator_role
                .or(existing.operator_role)
                .unwrap_or(OperatorRole::ReadOnly),
        )
        .with_sig_alg(target_alg),
        PrincipalKind::ArtifactSigner => KeyRegistryEntry::new_artifact_signer(
            payload.new_key_id.clone(),
            existing.org_id.clone(),
            payload.new_pubkey_b64.clone(),
            payload
                .new_artifact_scope
                .or(existing.artifact_scope)
                .unwrap_or_default(),
        )
        .with_sig_alg(target_alg),
    };

    // Commit strictly through OpenRaft!
    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::BeginKeyRotation {
            old_key_id: payload.old_key_id.clone(),
            new_entry: new_entry.clone(),
            actor_key_id: principal.key_id,
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::KeyRotated {
                old_key_id,
                new_key_id,
                committed_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "old_key_id": old_key_id,
                "new_key_id": new_key_id,
                "committed_index": committed_index
            }))),
            NexusRaftResponse::Rejected { reason } => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": reason })));
            }
            other => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({ "error": format!("{:?}", other) })));
            }
        },
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_revoke_key(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    match maybe_forward_mutation_to_leader(req, &st, res).await {
        Ok(Some(())) => return,
        Ok(None) => {}
        Err(err) => {
            render_auth_error(res, err);
            return;
        }
    }
    let Some((principal, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::ClusterAdmin, true, res).await
    else {
        return;
    };
    let payload: RevokeKeyRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    // Commit strictly through OpenRaft (replicated atomically to every follower!).
    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::RevokePrincipalKey {
            key_id: payload.key_id,
            actor_key_id: principal.key_id,
            reason: payload.reason,
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::KeyRevoked {
                key_id,
                revoked_at_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "key_id": key_id,
                "revoked_at_index": revoked_at_index
            }))),
            NexusRaftResponse::Rejected { reason } => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": reason })));
            }
            other => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({ "error": format!("{:?}", other) })));
            }
        },
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

async fn handle_publish_artifact_body(st: &Arc<DaemonState>, raw_body: &[u8], res: &mut Response) {
    let payload: PublishArtifactRequest = match serde_json::from_slice(raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let backend = match parse_backend_kind(&payload.backend) {
        Ok(b) => b,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let raw = match B64.decode(&payload.data_b64) {
        Ok(b) => Bytes::from(b),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(
                serde_json::json!({ "error": format!("Invalid base64: {}", e) }),
            ));
            return;
        }
    };
    match st
        .publish_local_artifact(backend, payload.reference, raw, payload.provenance)
        .await
    {
        Ok((artifact_cid, dual, media_type)) => {
            res.render(Json(serde_json::json!({
                "ok": true,
                "artifact_cid": artifact_cid,
                "sha256": dual.sha256,
                "blake3": dual.blake3,
                "size": dual.size,
                "media_type": media_type
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::FORBIDDEN);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_publish_artifact(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    handle_publish_artifact_body(&st, &raw_body, res).await;
}

/// Qualification #1: Verify that an authenticated node peer (`caller_key_id`) is the current
/// authoritative OpenRaft leader, bound strictly against BOTH committed OpenRaft membership AND
/// the replicated non-revoked `key_registry` (`SYS_KEY_REGISTRY`). Never trusts `current_leader`
/// metrics alone — rejects missing, stale, non-voter, or inconsistent identity mappings with `403`.
pub(crate) async fn verify_caller_is_current_raft_leader(
    st: &Arc<DaemonState>,
    caller_key_id: &str,
) -> std::result::Result<u64, ApiAuthError> {
    let freshness = st
        .openraft
        .check_freshness(st.freshness_max_stale_ms)
        .await
        .map_err(ApiAuthError::StaleAuthorizationState)?;

    let leader_raft_id = match freshness {
        QuorumFreshnessStatus::FreshLeader { .. } => st.raft_node_id,
        QuorumFreshnessStatus::FreshFollower { leader_id, .. } => leader_id,
    };

    let (_, committed_membership, app_state) = st
        .openraft
        .state_machine
        .read_applied_state_with_membership()
        .map_err(|e| ApiAuthError::Internal(e.to_string()))?;

    // 1. Leader Raft ID MUST be an active voter in committed OpenRaft membership!
    let is_committed_voter = committed_membership
        .voter_ids()
        .any(|id| id == leader_raft_id);
    if !is_committed_voter {
        return Err(ApiAuthError::Forbidden(format!(
            "Observed Raft leader {} is not a committed voter in membership",
            leader_raft_id
        )));
    }
    let Some(leader_raft_node) = committed_membership
        .membership()
        .get_node(&leader_raft_id)
    else {
        return Err(ApiAuthError::Forbidden(format!(
            "Observed Raft leader {} missing node metadata in committed membership",
            leader_raft_id
        )));
    };

    // 2. Verify `caller_key_id` against BOTH replicated OpenRaft `key_registry` and `SYS_KEY_REGISTRY`!
    let replicated_entry = app_state.key_registry.get(caller_key_id).ok_or_else(|| {
        ApiAuthError::Forbidden(format!(
            "Caller '{}' not present in committed OpenRaft key_registry",
            caller_key_id
        ))
    })?;
    let store_entry = st
        .security
        .get_key(caller_key_id)
        .await
        .map_err(|e| ApiAuthError::Internal(e.to_string()))?
        .ok_or_else(|| {
            ApiAuthError::Forbidden(format!(
                "Caller '{}' missing from committed SYS_KEY_REGISTRY",
                caller_key_id
            ))
        })?;
    if replicated_entry.pubkey_b64 != store_entry.pubkey_b64
        || replicated_entry.raft_node_id != store_entry.raft_node_id
        || replicated_entry.status != store_entry.status
    {
        return Err(ApiAuthError::Forbidden(format!(
            "Inconsistent key_registry vs SYS_KEY_REGISTRY mapping for caller '{}'",
            caller_key_id
        )));
    }
    if replicated_entry.principal_kind != PrincipalKind::Node
        || !replicated_entry.is_usable()
        || app_state.revoked_keys.contains_key(caller_key_id)
    {
        return Err(ApiAuthError::Forbidden(format!(
            "Caller '{}' is not an active/usable Node principal",
            caller_key_id
        )));
    }

    // 3. Strictly bind caller's `raft_node_id` to `leader_raft_id` AND verify no cross-node identity clash!
    let Some(caller_raft_id) = replicated_entry.raft_node_id else {
        return Err(ApiAuthError::Forbidden(format!(
            "Node key '{}' lacks committed raft_node_id binding — failing closed",
            caller_key_id
        )));
    };
    if caller_raft_id != leader_raft_id {
        return Err(ApiAuthError::Forbidden(format!(
            "Mutating host RPC requires current OpenRaft leader (raft_id={}, node='{}'); caller '{}' is bound to raft_id={}",
            leader_raft_id, leader_raft_node.node_id_str, caller_key_id, caller_raft_id
        )));
    }
    // Reject inconsistent mappings where `caller_key_id` equals a *different* member's `node_id_str`!
    for (other_rid, other_node) in committed_membership.nodes() {
        if *other_rid != leader_raft_id && other_node.node_id_str == caller_key_id {
            return Err(ApiAuthError::Forbidden(format!(
                "Inconsistent identity mapping: caller '{}' matches non-leader member raft_id={}",
                caller_key_id, other_rid
            )));
        }
    }

    Ok(leader_raft_id)
}

#[handler]
async fn mesh_replicate_artifact(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((caller_key_id, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    if let Err(err) = verify_caller_is_current_raft_leader(&st, &caller_key_id).await {
        render_auth_error(res, err);
        return;
    }
    handle_publish_artifact_body(&st, &raw_body, res).await;
}

/// Wait briefly for this host's local OpenRaft state machine to apply at least `min_index`
/// so follower-host dispatch handlers always see the committed intent before evaluating it.
async fn wait_local_applied_at_least(st: &Arc<DaemonState>, min_index: u64) -> Result<()> {
    if min_index == 0 {
        return Ok(());
    }
    let cur = st
        .openraft
        .raft
        .metrics()
        .borrow()
        .last_applied
        .map(|l| l.index)
        .unwrap_or(0);
    if cur >= min_index {
        return Ok(());
    }
    st.openraft
        .raft
        .wait(Some(Duration::from_millis(1200)))
        .applied_index_at_least(Some(min_index), "wait for committed dispatch intent")
        .await
        .map_err(|e| {
            anyhow!(
                "Host '{}' has not yet applied OpenRaft index {}: {}",
                st.node_id,
                min_index,
                e
            )
        })?;
    Ok(())
}

#[handler]
async fn mesh_workload_hold(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((caller_key_id, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    if let Err(err) = verify_caller_is_current_raft_leader(&st, &caller_key_id).await {
        render_auth_error(res, err);
        return;
    }
    let payload: MeshWorkloadHoldRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    if let Err(e) = wait_local_applied_at_least(&st, payload.min_raft_index).await {
        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        res.render(Json(serde_json::json!({ "error": e.to_string() })));
        return;
    }
    let applied = match st.openraft.state_machine.read_applied_state() {
        Ok((_, a)) => a,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match st
        .host_guard
        .hold_capacity(
            &payload.intent_id,
            payload.expected_fencing_epoch,
            &applied,
            &payload.op_id,
        )
        .await
    {
        Ok(hold) => res.render(Json(serde_json::json!({ "ok": true, "hold": hold }))),
        Err(e) => {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn mesh_workload_launch(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((caller_key_id, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    if let Err(err) = verify_caller_is_current_raft_leader(&st, &caller_key_id).await {
        render_auth_error(res, err);
        return;
    }
    let payload: MeshWorkloadLaunchRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    if let Err(e) = wait_local_applied_at_least(&st, payload.min_raft_index).await {
        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        res.render(Json(serde_json::json!({ "error": e.to_string() })));
        return;
    }
    let applied = match st.openraft.state_machine.read_applied_state() {
        Ok((_, a)) => a,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match st
        .host_guard
        .verify_and_launch(
            &st.group_id,
            &payload.intent_id,
            payload.expected_fencing_epoch,
            &applied,
            &st.execution,
            &st.cas,
        )
        .await
    {
        Ok((report, lease_id)) => res.render(Json(serde_json::json!({
            "ok": true,
            "lease_id": lease_id,
            "report": report
        }))),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn mesh_workload_inspect(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    // Inspect is read-only and intentionally authorized separately for any enrolled non-revoked node.
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let backend_raw = req.param::<String>("backend").unwrap_or_default();
    let cell_id = req.param::<String>("cell_id").unwrap_or_default();
    let replica_id = req
        .param::<String>("replica_id")
        .unwrap_or_else(|| "r0".to_string());
    let backend = match parse_backend_kind(&backend_raw) {
        Ok(b) => b,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match st.execution.inspect(backend, &cell_id, &replica_id).await {
        Ok(report) => res.render(Json(serde_json::json!({ "ok": true, "report": report }))),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn mesh_workload_terminate(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((caller_key_id, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    if let Err(err) = verify_caller_is_current_raft_leader(&st, &caller_key_id).await {
        render_auth_error(res, err);
        return;
    }
    let payload: MeshWorkloadTerminateRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let applied = match st.openraft.state_machine.read_applied_state() {
        Ok((_, a)) => a,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(intent) = applied.dispatch_intents.get(&payload.intent_id) else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Dispatch intent '{}' not found on host", payload.intent_id)
        })));
        return;
    };
    if intent.fencing_epoch != payload.expected_fencing_epoch {
        res.status_code(StatusCode::CONFLICT);
        res.render(Json(serde_json::json!({
            "error": format!(
                "Terminate epoch mismatch for '{}': expected {}, committed {}",
                payload.intent_id, payload.expected_fencing_epoch, intent.fencing_epoch
            )
        })));
        return;
    }
    let Some(spec) = applied.intent_specs.get(&payload.intent_id) else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("DurableIntentSpec '{}' not found on host", payload.intent_id)
        })));
        return;
    };
    let Some(reservation) = applied
        .reservations_by_intent
        .get(&payload.intent_id)
        .or_else(|| applied.reservations.get(&intent.resource_key))
    else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Committed reservation '{}' not found on host", intent.resource_key)
        })));
        return;
    };

    match st
        .host_guard
        .terminate_and_attest(
            &st.execution,
            &st.group_id,
            &st.current_node_key_id(),
            &st.current_privkey(),
            intent,
            reservation,
            spec,
        )
        .await
    {
        Ok((report, stop_attestation)) => res.render(Json(serde_json::json!({
            "ok": true,
            "report": report,
            "stop_attestation": stop_attestation
        }))),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// Separate leader-only dispatch reconciliation step: drives committed non-terminal
/// `DurableDispatchIntent` records through `Proposed -> Preparing -> Held -> Committed`
/// without holding any Raft state-machine lock during network/execution I/O!
pub async fn reconcile_dispatch_intents_once(st: &Arc<DaemonState>) -> Result<usize> {
    let freshness = st
        .openraft
        .check_freshness(st.freshness_max_stale_ms)
        .await;
    if !matches!(freshness, Ok(QuorumFreshnessStatus::FreshLeader { .. })) {
        return Ok(0);
    }

    let (_, applied) = st.openraft.state_machine.read_applied_state()?;
    let pending_ids: Vec<String> = applied
        .dispatch_intents
        .iter()
        .filter(|(id, intent)| {
            matches!(
                intent.state,
                DispatchIntentState::Proposed
                    | DispatchIntentState::Preparing
                    | DispatchIntentState::Held
            ) && applied.intent_specs.contains_key(*id)
        })
        .map(|(id, _)| id.clone())
        .collect();

    if pending_ids.is_empty() {
        return Ok(0);
    }

    let mut progressed = 0usize;
    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();

    for intent_id in pending_ids {
        // Re-read fresh applied state on each step so we never act on stale snapshots.
        let (_, cur_applied) = st.openraft.state_machine.read_applied_state()?;
        let Some(intent) = cur_applied.dispatch_intents.get(&intent_id).cloned() else {
            continue;
        };
        let Some(spec) = cur_applied.intent_specs.get(&intent_id).cloned() else {
            continue;
        };
        let Some(target_entry) = st.find_node_by_id(&intent.target_node_id) else {
            continue;
        };
        let target_url = st.peer_api_url(&target_entry.api_addr);

        // Step A: Proposed -> Preparing
        if intent.state == DispatchIntentState::Proposed {
            if st
                .openraft
                .raft
                .client_write(NexusRaftCommand::TransitionDispatchIntent {
                    intent_id: intent_id.clone(),
                    expected_fencing_epoch: intent.fencing_epoch,
                    new_state: DispatchIntentState::Preparing,
                })
                .await
                .is_ok()
            {
                progressed += 1;
            } else {
                continue;
            }
        }

        // Refresh after potential Proposed -> Preparing commit
        let (last_applied_id, cur_applied) = st.openraft.state_machine.read_applied_state()?;
        let Some(intent) = cur_applied.dispatch_intents.get(&intent_id).cloned() else {
            continue;
        };
        let min_raft_index = last_applied_id.map(|l| l.index).unwrap_or(0);

        // Step B: Preparing -> Hold on target host -> Held
        if intent.state == DispatchIntentState::Preparing {
            let hold_req = MeshWorkloadHoldRequest {
                intent_id: intent_id.clone(),
                expected_fencing_epoch: intent.fencing_epoch,
                op_id: format!("hold-{}-e{}", intent_id, intent.fencing_epoch),
                min_raft_index,
            };
            let hold_res = client::daemon_api_json_signed_tls(
                "POST",
                &target_url,
                "/mesh/v1/workloads/hold",
                Some(&serde_json::to_value(&hold_req)?),
                &node_kid,
                &node_sk,
                st.tls_client.as_ref(),
            )
            .await;
            match hold_res {
                Ok((200, _)) => {
                    if st
                        .openraft
                        .raft
                        .client_write(NexusRaftCommand::TransitionDispatchIntent {
                            intent_id: intent_id.clone(),
                            expected_fencing_epoch: intent.fencing_epoch,
                            new_state: DispatchIntentState::Held,
                        })
                        .await
                        .is_ok()
                    {
                        progressed += 1;
                    } else {
                        continue;
                    }
                }
                _ => continue,
            }
        }

        // Refresh after potential Preparing -> Held commit
        let (last_applied_id, cur_applied) = st.openraft.state_machine.read_applied_state()?;
        let Some(intent) = cur_applied.dispatch_intents.get(&intent_id).cloned() else {
            continue;
        };
        let min_raft_index = last_applied_id.map(|l| l.index).unwrap_or(0);

        // Step C: Held -> Launch on target host -> Committed + UpsertDeployment
        if intent.state == DispatchIntentState::Held {
            let launch_req = MeshWorkloadLaunchRequest {
                intent_id: intent_id.clone(),
                expected_fencing_epoch: intent.fencing_epoch,
                min_raft_index,
            };
            let launch_res = client::daemon_api_json_signed_tls(
                "POST",
                &target_url,
                "/mesh/v1/workloads/launch",
                Some(&serde_json::to_value(&launch_req)?),
                &node_kid,
                &node_sk,
                st.tls_client.as_ref(),
            )
            .await;
            if let Ok((200, val)) = launch_res {
                let lease_id = val["lease_id"]
                    .as_str()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| {
                        format!("raft-auth-{}-e{}", intent.workload_id, intent.fencing_epoch)
                    });
                let committed = st
                    .openraft
                    .raft
                    .client_write(NexusRaftCommand::TransitionDispatchIntent {
                        intent_id: intent_id.clone(),
                        expected_fencing_epoch: intent.fencing_epoch,
                        new_state: DispatchIntentState::Committed,
                    })
                    .await;
                if committed.is_ok() {
                    let durable_dep = DurableDeploymentState {
                        cell_id: spec.cell_id.clone(),
                        replica_id: spec.replica_id.clone(),
                        workload_id: spec.workload_id.clone(),
                        target_node_id: intent.target_node_id.clone(),
                        backend_tag: spec.backend_tag.clone(),
                        resource_key: intent.resource_key.clone(),
                        artifact_cid: spec.artifact_cid.clone(),
                        fencing_epoch: intent.fencing_epoch,
                        lease_id,
                        cpu_cores: spec.cpu_cores,
                        ram_mb: spec.ram_mb,
                        gpu_vram_mb: spec.gpu_vram_mb,
                        desired_running: true,
                        recorded_at_ms: now_ms(),
                        service_port: spec.service_port,
                        developer_id: spec.developer_id.clone(),
                    };
                    let _ = st
                        .openraft
                        .raft
                        .client_write(NexusRaftCommand::UpsertDeployment {
                            record: durable_dep,
                        })
                        .await;
                    progressed += 1;
                }
            }
        }
    }

    Ok(progressed)
}

fn spawn_dispatch_reconciler(state: Arc<DaemonState>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(120));
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = state.dispatch_notify.notified() => {}
            }
            let _ = reconcile_dispatch_intents_once(&state).await;
        }
    })
}

#[handler]
async fn api_deploy_cell(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    match maybe_forward_mutation_to_leader(req, &st, res).await {
        Ok(Some(())) => return,
        Ok(None) => {}
        Err(err) => {
            render_auth_error(res, err);
            return;
        }
    }
    let Some((principal, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let payload: DeployCellRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match deploy_cell_orchestrated(&st, payload, &principal.key_id).await {
        Ok(val) => res.render(Json(val)),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

async fn deploy_cell_orchestrated(
    st: &Arc<DaemonState>,
    req: DeployCellRequest,
    operator_id: &str,
) -> Result<serde_json::Value> {
    let backend = parse_backend_kind(&req.backend)?;
    let workload_id = format!("wl-{}-{}", req.cell_id, req.replica_id);
    let resource_key = format!("cell:{}:{}", req.cell_id, req.replica_id);
    let request_id = req
        .request_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("deploy-{}-{}", workload_id, uuid::Uuid::new_v4().simple()));

    // 0. Check OpenRaft idempotency BEFORE replicating artifacts or selecting a new target!
    let (_, pre_applied) = st.openraft.state_machine.read_applied_state()?;
    if let Some(NexusRaftResponse::Reserved {
        fencing_epoch,
        intent_id,
        ..
    }) = pre_applied.idempotency_results.get(&request_id).cloned()
    {
        st.dispatch_notify.notify_one();
        // Wait for the existing intent to reach Committed (if still reconciling).
        let wait_start = tokio::time::Instant::now();
        while wait_start.elapsed() < Duration::from_secs(12) {
            let (_, cur) = st.openraft.state_machine.read_applied_state()?;
            if let Some(intent) = cur.dispatch_intents.get(&intent_id) {
                if intent.state == DispatchIntentState::Committed {
                    let dep_key = format!("{}:{}", req.cell_id, req.replica_id);
                    let target_node_id = intent.target_node_id.clone();
                    let lease_id = cur
                        .deployments
                        .get(&dep_key)
                        .map(|d| d.lease_id.clone())
                        .unwrap_or_else(|| {
                            format!("raft-auth-{}-e{}", intent.workload_id, fencing_epoch)
                        });
                    let artifact_cid = cur
                        .intent_specs
                        .get(&intent_id)
                        .map(|s| s.artifact_cid.clone())
                        .unwrap_or_default();
                    return Ok(serde_json::json!({
                        "ok": true,
                        "deduplicated": true,
                        "intent_id": intent_id,
                        "cell_id": req.cell_id,
                        "replica_id": req.replica_id,
                        "target_node_id": target_node_id,
                        "backend": backend,
                        "artifact_cid": artifact_cid,
                        "lease_id": lease_id,
                        "fencing_epoch": fencing_epoch
                    }));
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        anyhow::bail!(
            "Deduplicated dispatch intent '{}' did not reach Committed within timeout",
            intent_id
        );
    }

    // 1. Select best eligible target node using 4D CPU + GPU VRAM + RAM + Storage + Labels + HRW locality!
    let query = PlacementQuery {
        backend: Some(backend),
        require_hard_isolated: req.require_hard_isolated,
        min_cpu: req.cpu_cores.max(1),
        min_ram_mb: req.ram_mb,
        min_vram_mb: req.gpu_vram_mb,
        requires: req.requires.clone(),
        labels: req.labels.clone(),
        affinity_key: req.affinity_key.clone(),
        require_inference_endpoint: false,
        exclude_nodes: std::collections::BTreeSet::new(),
    };
    let ranked = select_ranked_nodes_4d(st, &query).await?;
    let (target_entry, target_cap, _routing_score) = ranked.into_iter().next().ok_or_else(|| {
        anyhow!(
            "No eligible node in mesh '{}' supports backend {:?} (hard_isolated={}, cpu>={}, ram>={}MB, vram>={}MB)",
            st.group_id,
            backend,
            req.require_hard_isolated,
            req.cpu_cores,
            req.ram_mb,
            req.gpu_vram_mb
        )
    })?;
    let target_node_id = target_entry.node_id.clone();

    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();

    // 2. Replicate verified artifact to target node's local CAS over node-authenticated `/mesh/v1/artifacts/replicate`!
    let pub_payload = PublishArtifactRequest {
        backend: backend.canonical_tag().to_string(),
        reference: req.artifact_reference.clone(),
        data_b64: req.artifact_b64.clone(),
        provenance: req.artifact_provenance.clone(),
    };
    let target_api_url = st.peer_api_url(&target_entry.api_addr);
    let (pub_status, pub_resp) = client::daemon_api_json_signed_tls(
        "POST",
        &target_api_url,
        "/mesh/v1/artifacts/replicate",
        Some(&serde_json::to_value(&pub_payload)?),
        &node_kid,
        &node_sk,
        st.tls_client.as_ref(),
    )
    .await?;
    if pub_status != 200 {
        anyhow::bail!(
            "Failed replicating artifact to target node '{}': HTTP {} {}",
            target_node_id,
            pub_status,
            pub_resp
        );
    }
    let artifact_cid = pub_resp["artifact_cid"]
        .as_str()
        .ok_or_else(|| anyhow!("Missing artifact_cid from target node publish"))?
        .to_string();
    let artifact_media_type = pub_resp["media_type"]
        .as_str()
        .unwrap_or("application/octet-stream")
        .to_string();

    // 2b. Retain a cluster-replicated backup copy of the verified artifact so autonomous healing &
    //     live migration can recover the workload even if the hosting node is SIGKILLed!
    if let Ok(backup_cid) = backup_deploy_artifact_for_healing(st, &pub_payload).await {
        let _ = st
            .openraft
            .raft
            .client_write(NexusRaftCommand::RecordArtifactBackup {
                workload_id: workload_id.clone(),
                backup_cid,
            })
            .await;
    }

    // 3. Commit authoritative reservation & durable dispatch intent WITH spec in OpenRaft!
    let durable_spec = DurableIntentSpec {
        cell_id: req.cell_id.clone(),
        replica_id: req.replica_id.clone(),
        workload_id: workload_id.clone(),
        target_node_id: target_node_id.clone(),
        resource_key: resource_key.clone(),
        backend_tag: backend.canonical_tag().to_string(),
        artifact_cid: artifact_cid.clone(),
        artifact_media_type,
        cpu_cores: req.cpu_cores,
        ram_mb: req.ram_mb,
        gpu_vram_mb: req.gpu_vram_mb,
        entrypoint: req.entrypoint,
        args: req.args,
        env: req.env,
        lease_ttl_ms: req.lease_ttl_ms,
        created_at_ms: now_ms(),
        service_port: req.service_port,
        developer_id: req.developer_id.clone(),
        requires: req.requires,
        labels: req.labels,
        affinity_key: req.affinity_key,
    };
    let raft_res = st
        .openraft
        .raft
        .client_write(NexusRaftCommand::ScheduleAndReserveWorkloadWithSpec {
            request_id,
            spec: durable_spec,
        })
        .await
        .map_err(|e| anyhow!("OpenRaft ScheduleAndReserveWorkloadWithSpec failed: {}", e))?;

    let (intent_id, fencing_epoch, deduplicated) = match raft_res.data {
        NexusRaftResponse::Reserved {
            fencing_epoch,
            intent_id,
            deduplicated,
            ..
        } => (intent_id, fencing_epoch, deduplicated),
        NexusRaftResponse::Rejected { reason } => {
            anyhow::bail!("OpenRaft rejected reservation: {}", reason)
        }
        other => anyhow::bail!("Unexpected OpenRaft reservation response: {:?}", other),
    };

    // 5. Wake the separate leader dispatch reconciliation worker and await `Committed`!
    st.dispatch_notify.notify_one();
    let wait_start = tokio::time::Instant::now();
    let mut reached_committed = false;
    while wait_start.elapsed() < Duration::from_secs(15) {
        let (_, cur) = st.openraft.state_machine.read_applied_state()?;
        if let Some(intent) = cur.dispatch_intents.get(&intent_id) {
            if intent.state == DispatchIntentState::Committed {
                reached_committed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    if !reached_committed {
        anyhow::bail!(
            "Dispatch intent '{}' (epoch={}) committed in OpenRaft but target host '{}' did not complete launch within timeout",
            intent_id,
            fencing_epoch,
            target_node_id
        );
    }

    // 6. Query target host `/mesh/v1/workloads/inspect/...` for the live ExecutionInstanceReport.
    let inspect_path = format!(
        "/mesh/v1/workloads/inspect/{}/{}/{}",
        backend.canonical_tag(),
        req.cell_id,
        req.replica_id
    );
    let report: Option<ExecutionInstanceReport> = match client::daemon_api_json_signed_tls(
        "GET",
        &target_api_url,
        &inspect_path,
        None,
        &node_kid,
        &node_sk,
        st.tls_client.as_ref(),
    )
    .await
    {
        Ok((200, v)) => serde_json::from_value(v["report"].clone()).ok().flatten(),
        _ => None,
    };

    // Slice 4: Commit real initial workload execution settlement (VPR + RLP + GCI)!
    if !deduplicated {
        let gpu_cnt = if req.gpu_vram_mb > 0 {
            target_cap
                .resources
                .as_ref()
                .map(|r| r.gpus.len().max(1) as u32)
                .unwrap_or(1)
        } else {
            0
        };
        let _ = commit_economic_usage_event(
            st,
            EconomicMeterInput {
                tx_id: format!("econ-deploy-{}-e{}", workload_id, fencing_epoch),
                job_id: workload_id.clone(),
                event_kind: EconomicEventKind::WorkloadExecution,
                node_id: target_node_id.clone(),
                developer_id: req
                    .developer_id
                    .clone()
                    .unwrap_or_else(|| format!("cell:{}", req.cell_id)),
                user_id: operator_id.to_string(),
                cpu_cores: req.cpu_cores.max(1),
                gpu_vram_mb: req.gpu_vram_mb,
                gpu_count: gpu_cnt,
                storage_bytes: 0,
                duration_ms: 1_000,
                tokens_processed: 0,
            },
        )
        .await;
    }

    let lease_id = format!("raft-auth-{}-e{}", workload_id, fencing_epoch);
    Ok(serde_json::json!({
        "ok": true,
        "deduplicated": deduplicated,
        "intent_id": intent_id,
        "cell_id": req.cell_id,
        "replica_id": req.replica_id,
        "target_node_id": target_node_id,
        "backend": backend,
        "artifact_cid": artifact_cid,
        "lease_id": lease_id,
        "fencing_epoch": fencing_epoch,
        "report": report
    }))
}

/// `GET /api/v1/cells` — Authenticated (`ReadOnly`) listing of deployed cells from OpenRaft state.
#[handler]
async fn api_list_cells(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    match st.openraft.state_machine.read_applied_state() {
        Ok((last_applied, applied)) => {
            let cells: Vec<_> = applied.deployments.values().cloned().collect();
            res.render(Json(serde_json::json!({
                "ok": true,
                "node_id": st.node_id,
                "raft_applied_index": last_applied.map(|id| id.index).unwrap_or(0),
                "count": cells.len(),
                "cells": cells
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_inspect_cell(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    let cell_id = req.param::<String>("cell_id").unwrap_or_default();
    let replica_id = req
        .param::<String>("replica_id")
        .unwrap_or_else(|| "r0".to_string());
    let k = format!("{}:{}", cell_id, replica_id);
    let dep = match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => applied.deployments.get(&k).cloned(),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(dep) = dep else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Cell ({}, {}) not found", cell_id, replica_id)
        })));
        return;
    };
    let Some(target_entry) = st.find_node_by_id(&dep.target_node_id) else {
        res.render(Json(serde_json::json!({
            "ok": true,
            "target_node_id": dep.target_node_id,
            "backend": dep.backend_tag,
            "durable_state": dep
        })));
        return;
    };
    let target_url = st.peer_api_url(&target_entry.api_addr);
    let inspect_path = format!(
        "/mesh/v1/workloads/inspect/{}/{}/{}",
        dep.backend_tag, cell_id, replica_id
    );
    match client::daemon_api_json_signed_tls(
        "GET",
        &target_url,
        &inspect_path,
        None,
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await
    {
        Ok((200, val)) => {
            res.render(Json(serde_json::json!({
                "ok": true,
                "target_node_id": dep.target_node_id,
                "backend": dep.backend_tag,
                "durable_state": dep,
                "report": val["report"]
            })));
        }
        Ok((status_code, val)) => {
            res.status_code(StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY));
            res.render(Json(val));
        }
        Err(_) => {
            // Host may be temporarily unreachable; still return authoritative committed OpenRaft state!
            res.render(Json(serde_json::json!({
                "ok": true,
                "target_node_id": dep.target_node_id,
                "backend": dep.backend_tag,
                "durable_state": dep,
                "report": serde_json::Value::Null
            })));
        }
    }
}

#[handler]
async fn api_terminate_cell(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    match maybe_forward_mutation_to_leader(req, &st, res).await {
        Ok(Some(())) => return,
        Ok(None) => {}
        Err(err) => {
            render_auth_error(res, err);
            return;
        }
    }
    let Some((principal, _)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let cell_id = req.param::<String>("cell_id").unwrap_or_default();
    let replica_id = req
        .param::<String>("replica_id")
        .unwrap_or_else(|| "r0".to_string());
    let k = format!("{}:{}", cell_id, replica_id);
    let dep = match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => applied.deployments.get(&k).cloned(),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(dep) = dep else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Cell ({}, {}) not found", cell_id, replica_id)
        })));
        return;
    };
    let Some(target_entry) = st.find_node_by_id(&dep.target_node_id) else {
        res.status_code(StatusCode::BAD_GATEWAY);
        res.render(Json(serde_json::json!({
            "error": format!("Target node '{}' not found in cluster", dep.target_node_id)
        })));
        return;
    };
    let target_url = st.peer_api_url(&target_entry.api_addr);
    let intent_id = format!("intent-{}-e{}", dep.workload_id, dep.fencing_epoch);
    let term_body = serde_json::json!({
        "intent_id": intent_id,
        "expected_fencing_epoch": dep.fencing_epoch
    });
    let (status_code, val) = match client::daemon_api_json_signed_tls(
        "POST",
        &target_url,
        "/mesh/v1/workloads/terminate",
        Some(&term_body),
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    if status_code != 200 {
        res.status_code(StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY));
        res.render(Json(val));
        return;
    }

    let report: ExecutionInstanceReport = match serde_json::from_value(val["report"].clone()) {
        Ok(r) => r,
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({
                "error": format!("Malformed terminate report from '{}': {}", dep.target_node_id, e)
            })));
            return;
        }
    };
    let stop_attestation: OpenRaftHostStopAttestation =
        match serde_json::from_value(val["stop_attestation"].clone()) {
            Ok(a) => a,
            Err(e) => {
                res.status_code(StatusCode::BAD_GATEWAY);
                res.render(Json(serde_json::json!({
                    "error": format!("Missing/malformed stop_attestation from '{}': {}", dep.target_node_id, e)
                })));
                return;
            }
        };

    // Cryptographically verify the host-signed `OpenRaftHostStopAttestation` against
    // the target node's committed non-revoked Node key in `SYS_KEY_REGISTRY` BEFORE releasing!
    if stop_attestation.group_id != st.group_id
        || stop_attestation.node_id != dep.target_node_id
        || stop_attestation.workload_id != dep.workload_id
        || stop_attestation.resource_key != dep.resource_key
        || stop_attestation.fencing_epoch != dep.fencing_epoch
    {
        res.status_code(StatusCode::BAD_GATEWAY);
        res.render(Json(serde_json::json!({
            "error": "Host stop_attestation fields do not match committed deployment"
        })));
        return;
    }
    let signer_key = match st.security.get_key(&stop_attestation.node_key_id).await {
        Ok(Some(k)) => k,
        _ => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({
                "error": format!(
                    "Stop attestation signer key '{}' not found in SYS_KEY_REGISTRY",
                    stop_attestation.node_key_id
                )
            })));
            return;
        }
    };
    let key_belongs_to_target = signer_key.principal_kind == PrincipalKind::Node
        && signer_key.status != KeyLifecycleStatus::Revoked
        && (signer_key.key_id == dep.target_node_id
            || signer_key.raft_node_id == Some(target_entry.raft_node_id));
    if !key_belongs_to_target || stop_attestation.verify(&signer_key.pubkey_b64).is_err() {
        res.status_code(StatusCode::BAD_GATEWAY);
        res.render(Json(serde_json::json!({
            "error": format!(
                "Host stop_attestation signature verification failed for target node '{}' (key '{}')",
                dep.target_node_id, stop_attestation.node_key_id
            )
        })));
        return;
    }

    let stop_digest = stop_attestation.digest();

    // P1 #3: Explicitly verify the state-machine `NexusRaftResponse` from `ConfirmRelease`
    // BEFORE removing the deployment record or reporting `capacity_reclaimed: true`!
    let rel_wr = match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::ConfirmRelease {
            workload_id: dep.workload_id.clone(),
            resource_key: dep.resource_key.clone(),
            expected_fencing_epoch: dep.fencing_epoch,
            stop_attestation_digest: stop_digest.clone(),
        })
        .await
    {
        Ok(wr) => wr,
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({
                "ok": false,
                "capacity_reclaimed": false,
                "error": format!("OpenRaft ConfirmRelease failed: {}", e)
            })));
            return;
        }
    };
    match rel_wr.data {
        NexusRaftResponse::Released { released: true, .. } => {}
        NexusRaftResponse::Released {
            released: false, ..
        } => {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(serde_json::json!({
                "ok": false,
                "capacity_reclaimed": false,
                "error": format!(
                    "OpenRaft ConfirmRelease reported released=false for '{}' (epoch={}); deployment record preserved",
                    dep.workload_id, dep.fencing_epoch
                )
            })));
            return;
        }
        NexusRaftResponse::Rejected { reason } => {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(serde_json::json!({
                "ok": false,
                "capacity_reclaimed": false,
                "error": format!("OpenRaft ConfirmRelease rejected: {}", reason)
            })));
            return;
        }
        other => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({
                "ok": false,
                "capacity_reclaimed": false,
                "error": format!("Unexpected OpenRaft ConfirmRelease response: {:?}", other)
            })));
            return;
        }
    }

    // Explicitly verify `RemoveDeployment` result as well!
    let rm_wr = match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::RemoveDeployment {
            cell_id: cell_id.clone(),
            replica_id: replica_id.clone(),
        })
        .await
    {
        Ok(wr) => wr,
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({
                "ok": false,
                "error": format!("OpenRaft RemoveDeployment failed: {}", e)
            })));
            return;
        }
    };
    match rm_wr.data {
        NexusRaftResponse::DeploymentRemoved { removed: true, .. } => {}
        NexusRaftResponse::DeploymentRemoved { removed: false, .. } => {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(serde_json::json!({
                "ok": false,
                "error": format!(
                    "Deployment ({}, {}) was already removed concurrently",
                    cell_id, replica_id
                )
            })));
            return;
        }
        other => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({
                "ok": false,
                "error": format!("Unexpected OpenRaft RemoveDeployment response: {:?}", other)
            })));
            return;
        }
    }

    // Slice 4: Meter real elapsed workload runtime on clean host-attested termination!
    let elapsed_ms = now_ms().saturating_sub(dep.recorded_at_ms).max(1_000);
    let _ = commit_economic_usage_event(
        &st,
        EconomicMeterInput {
            tx_id: format!("econ-term-{}-e{}", dep.workload_id, dep.fencing_epoch),
            job_id: dep.workload_id.clone(),
            event_kind: EconomicEventKind::WorkloadExecution,
            node_id: dep.target_node_id.clone(),
            developer_id: dep
                .developer_id
                .clone()
                .unwrap_or_else(|| format!("cell:{}", dep.cell_id)),
            user_id: principal.key_id.clone(),
            cpu_cores: dep.cpu_cores.max(1),
            gpu_vram_mb: dep.gpu_vram_mb,
            gpu_count: if dep.gpu_vram_mb > 0 { 1 } else { 0 },
            storage_bytes: 0,
            duration_ms: elapsed_ms,
            tokens_processed: 0,
        },
    )
    .await;

    res.render(Json(serde_json::json!({
        "ok": true,
        "target_node_id": dep.target_node_id,
        "capacity_reclaimed": true,
        "stop_attestation_digest": stop_digest,
        "stop_attestation": stop_attestation,
        "report": report
    })));
}

// =============================================================================
// 5. Daemon Boot, OpenRaft Bootstrap, Router Builder & Graceful Shutdown
// =============================================================================

pub struct SpawnedDaemonHandle {
    pub state: Arc<DaemonState>,
    pub api_url: String,
    server_handle: ServerHandle,
    http_task: tokio::task::JoinHandle<()>,
    mesh_task: tokio::task::JoinHandle<()>,
    bootstrap_task: tokio::task::JoinHandle<()>,
    reconciler_task: tokio::task::JoinHandle<()>,
    health_task: tokio::task::JoinHandle<()>,
    overlay_task: tokio::task::JoinHandle<()>,
    pgwire_task: Option<tokio::task::JoinHandle<()>>,
    mysqlwire_task: Option<tokio::task::JoinHandle<()>>,
}

impl SpawnedDaemonHandle {
    pub async fn shutdown(self) {
        if let Some(t) = self.pgwire_task {
            t.abort();
            let _ = tokio::time::timeout(Duration::from_millis(250), t).await;
        }
        if let Some(t) = self.mysqlwire_task {
            t.abort();
            let _ = tokio::time::timeout(Duration::from_millis(250), t).await;
        }
        self.overlay_task.abort();
        #[cfg(feature = "net-vpn")]
        if let Ok(mut g) = self.state.wg_tunnel.write() {
            if let Some(t) = g.take() {
                t.shutdown();
            }
        }
        self.health_task.abort();
        self.reconciler_task.abort();
        self.bootstrap_task.abort();
        self.server_handle
            .stop_graceful(Some(Duration::from_millis(200)));
        let http_abort = self.http_task.abort_handle();
        if tokio::time::timeout(Duration::from_millis(800), self.http_task)
            .await
            .is_err()
        {
            http_abort.abort();
        }
        self.mesh_task.abort();
        let _ = tokio::time::timeout(Duration::from_millis(500), self.overlay_task).await;
        let _ = tokio::time::timeout(Duration::from_millis(500), self.health_task).await;
        let _ = tokio::time::timeout(Duration::from_millis(500), self.reconciler_task).await;
        let _ = tokio::time::timeout(Duration::from_millis(500), self.bootstrap_task).await;
        let _ = tokio::time::timeout(Duration::from_millis(500), self.mesh_task).await;
        self.state.openraft.shutdown_in_place().await;
        // Wait briefly for any in-flight Salvo request handlers or spawn_blocking closures to drop
        // their `Arc<DaemonState>` clones so `state.db` is unlocked cleanly before immediate restart.
        let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while Arc::strong_count(&self.state) > 1 && tokio::time::Instant::now() < drain_deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        drop(self.state);
    }
}

pub fn build_daemon_router(state: Arc<DaemonState>) -> Router {
    struct StateInjector(Arc<DaemonState>);
    #[salvo::async_trait]
    impl Handler for StateInjector {
        async fn handle(
            &self,
            req: &mut Request,
            depot: &mut Depot,
            res: &mut Response,
            ctrl: &mut FlowCtrl,
        ) {
            depot.insert_typed(self.0.clone());
            ctrl.call_next(req, depot, res).await;
        }
    }

    Router::new()
        .hoop(StateInjector(state))
        .push(Router::with_path("/healthz").get(api_healthz))
        .push(Router::with_path("/.well-known/jwks.json").get(idp_plane::api_well_known_jwks))
        .push(Router::with_path("/api/v1/auth/register").post(idp_plane::api_auth_register))
        .push(Router::with_path("/api/v1/auth/signin").post(idp_plane::api_auth_signin))
        .push(Router::with_path("/api/v1/auth/me").get(idp_plane::api_auth_me))
        .push(Router::with_path("/api/v1/auth/rotate-key").post(idp_plane::api_auth_rotate_key))
        .push(Router::with_path("/api/v1/auth/signout").post(idp_plane::api_auth_signout))
        // Workstream 3: Zero-Knowledge Client-Side E2EE Vault & Encrypted Drive Backend (`/api/v1/vault/*`)
        .push(Router::with_path("/api/v1/vault/keys").put(vault_plane::api_vault_put_keys))
        .push(Router::with_path("/api/v1/vault/keys/{user_id}").get(vault_plane::api_vault_get_keys))
        .push(
            Router::with_path("/api/v1/vault/envelopes").post(vault_plane::api_vault_create_envelope),
        )
        .push(
            Router::with_path("/api/v1/vault/envelopes/{vault_id}")
                .get(vault_plane::api_vault_get_envelope),
        )
        .push(
            Router::with_path("/api/v1/vault/envelopes/{vault_id}/share")
                .post(vault_plane::api_vault_share_envelope),
        )
        .push(
            Router::with_path("/api/v1/vault/envelopes/{vault_id}/rotate")
                .post(vault_plane::api_vault_rotate_envelope),
        )
        .push(
            Router::with_path("/api/v1/vault/envelopes/{vault_id}/objects")
                .get(vault_plane::api_vault_list_objects),
        )
        .push(
            Router::with_path("/api/v1/vault/envelopes/{vault_id}/objects/{object_id}")
                .put(vault_plane::api_vault_put_object)
                .get(vault_plane::api_vault_get_object),
        )
        .push(Router::with_path("/api/v1/health").get(api_health))
        .push(Router::with_path("/api/v1/node/capabilities").get(api_node_capabilities))
        .push(Router::with_path("/api/v1/node/reconciliation").get(api_node_reconciliation))
        .push(Router::with_path("/api/v1/mesh/status").get(api_mesh_status))
        // Workstream 4: Mesh PQ WireGuard Overlay & Internal DNS Service Discovery
        .push(Router::with_path("/api/v1/mesh/overlay").get(mesh_overlay::api_mesh_overlay_status))
        .push(
            Router::with_path("/api/v1/mesh/overlay/endpoint")
                .post(mesh_overlay::api_mesh_overlay_update_endpoint),
        )
        .push(
            Router::with_path("/api/v1/mesh/overlay/rotate-psk")
                .post(mesh_overlay::api_mesh_overlay_rotate_psk),
        )
        .push(
            Router::with_path("/api/v1/mesh/overlay/rotate-identity")
                .post(mesh_overlay::api_mesh_overlay_rotate_identity),
        )
        .push(Router::with_path("/api/v1/mesh/dns").get(mesh_overlay::api_mesh_dns_query))
        .push(
            Router::with_path("/api/v1/mesh/service/{fqdn}")
                .get(mesh_overlay::api_mesh_dns_service_proxy)
                .post(mesh_overlay::api_mesh_dns_service_proxy)
                .put(mesh_overlay::api_mesh_dns_service_proxy)
                .delete(mesh_overlay::api_mesh_dns_service_proxy),
        )
        .push(
            Router::with_path("/api/v1/mesh/service/{fqdn}/{**rest}")
                .get(mesh_overlay::api_mesh_dns_service_proxy)
                .post(mesh_overlay::api_mesh_dns_service_proxy)
                .put(mesh_overlay::api_mesh_dns_service_proxy)
                .delete(mesh_overlay::api_mesh_dns_service_proxy),
        )
        .push(Router::with_path("/api/v1/dispatch/intents").get(api_dispatch_intents))
        .push(Router::with_path("/api/v1/keys").get(api_list_keys))
        .push(Router::with_path("/api/v1/keys/enroll").post(api_enroll_key))
        .push(Router::with_path("/api/v1/keys/rotate").post(api_rotate_key))
        .push(Router::with_path("/api/v1/keys/revoke").post(api_revoke_key))
        .push(
            Router::with_path("/api/v1/cluster/crypto")
                .get(api_get_crypto_policy)
                .post(api_set_crypto_policy),
        )
        .push(Router::with_path("/api/v1/artifacts/publish").post(api_publish_artifact))
        .push(Router::with_path("/api/v1/cells").get(api_list_cells))
        .push(Router::with_path("/api/v1/cells/deploy").post(api_deploy_cell))
        .push(
            Router::with_path("/api/v1/cells/{cell_id}/{replica_id}")
                .get(api_inspect_cell)
                .delete(api_terminate_cell),
        )
        // Slice 2 & Workstream 5: Checkpoint, honest migration, healing audit, dynamic cluster membership
        .push(
            Router::with_path("/api/v1/cells/{cell_id}/{replica_id}/migrate")
                .post(fabric::api_migrate_cell),
        )
        .push(
            Router::with_path("/api/v1/cells/{cell_id}/{replica_id}/checkpoint")
                .post(fabric::api_checkpoint_cell),
        )
        .push(
            Router::with_path("/api/v1/deployments/{cell_id}/{replica_id}/migrate")
                .post(fabric::api_migrate_cell),
        )
        .push(
            Router::with_path("/api/v1/deployments/{cell_id}/{replica_id}/checkpoint")
                .post(fabric::api_checkpoint_cell),
        )
        .push(Router::with_path("/api/v1/healing/events").get(fabric::api_healing_events))
        .push(Router::with_path("/api/v1/cluster/join").post(fabric::api_cluster_join))
        .push(Router::with_path("/api/v1/cluster/members").get(fabric::api_cluster_members))
        .push(Router::with_path("/api/v1/cluster/drain").post(econ_ops::api_cluster_drain))
        .push(Router::with_path("/metrics").get(api_daemon_metrics))
        // Slice 1: Distributed Object Storage Mesh (`/api/v1/storage/...` + S3 `/s3/...`)
        // Static `/api/v1/storage/status` MUST precede `/api/v1/storage/{bucket}`!
        .push(Router::with_path("/api/v1/storage/status").get(fabric::api_storage_status))
        .push(Router::with_path("/api/v1/storage/{bucket}").get(fabric::api_storage_list))
        .push(
            Router::with_path("/api/v1/storage/{bucket}/{**key}")
                .put(fabric::api_storage_put)
                .get(fabric::api_storage_get)
                .head(fabric::api_storage_head)
                .delete(fabric::api_storage_delete),
        )
        .push(Router::with_path("/s3/{bucket}").get(fabric::api_storage_list))
        .push(
            Router::with_path("/s3/{bucket}/{**key}")
                .put(fabric::api_storage_put)
                .get(fabric::api_storage_get)
                .head(fabric::api_storage_head)
                .delete(fabric::api_storage_delete),
        )
        // Native Unified Multi-Model Nexus-DB (`/api/v1/db/...` & `/sql` — ZERO separate KV store!)
        .push(Router::with_path("/api/v1/db/query").post(nexus_db_plane::api_db_query))
        .push(Router::with_path("/sql").post(nexus_db_plane::api_db_query))
        .push(Router::with_path("/api/v1/db/rpc").get(nexus_db_wire::api_db_rpc_ws))
        .push(Router::with_path("/rpc").get(nexus_db_wire::api_db_rpc_ws))
        .push(Router::with_path("/api/v1/db/live").get(nexus_db_wire::api_db_live_sse))
        .push(Router::with_path("/api/v1/db/status").get(nexus_db_plane::api_db_status))
        .push(Router::with_path("/api/v1/db/graphql").post(nexus_db_plane::api_db_graphql))
        .push(Router::with_path("/api/v1/db/gql").post(nexus_db_plane::api_db_gql))
        .push(Router::with_path("/api/v1/db/kv/{ns}/{db}").get(nexus_db_plane::api_db_kv_list))
        .push(
            Router::with_path("/api/v1/db/kv/{ns}/{db}/{**key}")
                .put(nexus_db_plane::api_db_kv_put)
                .get(nexus_db_plane::api_db_kv_get)
                .delete(nexus_db_plane::api_db_kv_delete),
        )
        .push(
            Router::with_path("/api/v1/db/api/{ns}/{db}/{**path}")
                .get(nexus_db_plane::api_db_invoke_api)
                .post(nexus_db_plane::api_db_invoke_api)
                .put(nexus_db_plane::api_db_invoke_api)
                .delete(nexus_db_plane::api_db_invoke_api),
        )
        // Slice 1: Cross-Node L7 Workload Ingress (`/apps/{cell_id}[/{**rest}]`)
        .push(
            Router::with_path("/apps/{cell_id}")
                .get(fabric::api_apps_ingress)
                .post(fabric::api_apps_ingress)
                .put(fabric::api_apps_ingress)
                .delete(fabric::api_apps_ingress)
                .patch(fabric::api_apps_ingress),
        )
        .push(
            Router::with_path("/apps/{cell_id}/{**rest}")
                .get(fabric::api_apps_ingress)
                .post(fabric::api_apps_ingress)
                .put(fabric::api_apps_ingress)
                .delete(fabric::api_apps_ingress)
                .patch(fabric::api_apps_ingress),
        )
        // Slice 3 & Workstream 6: First-Class CPU + GPU Compute Pool, Pipelines, Parallel Fan-Out & Enforcement
        .push(Router::with_path("/api/v1/compute/pool").get(compute_econ::api_compute_pool))
        .push(Router::with_path("/api/v1/compute/jobs").post(compute_econ::api_compute_jobs))
        .push(
            Router::with_path("/api/v1/compute/gpu/adapters")
                .get(compute_econ::api_compute_gpu_adapters),
        )
        .push(
            Router::with_path("/api/v1/compute/gpu/run")
                .post(compute_econ::api_compute_gpu_run),
        )
        .push(
            Router::with_path("/api/v1/compute/gpu/map")
                .post(compute_econ::api_compute_gpu_map),
        )
        .push(
            Router::with_path("/api/v1/compute/wasm/shm-run")
                .post(compute_econ::api_compute_wasm_shm_run),
        )
        .push(
            Router::with_path("/api/v1/compute/wasm/shm-run/raw")
                .post(compute_econ::api_compute_wasm_shm_run_raw),
        )
        .push(
            Router::with_path("/api/v1/plugins")
                .get(compute_econ::api_plugins_list)
                .post(compute_econ::api_plugins_install),
        )
        .push(
            Router::with_path("/api/v1/plugins/{plugin_id}")
                .delete(compute_econ::api_plugins_uninstall),
        )
        .push(
            Router::with_path("/api/v1/plugins/{plugin_id}/invoke")
                .post(compute_econ::api_plugins_invoke),
        )
        .push(
            Router::with_path("/api/v1/compute/enforcement")
                .get(compute_econ::api_compute_enforcement),
        )
        // Slice 4 & Workstream 7: Live Economic Kernel, Evidence, Disputes, Slashes & Signed Settlements
        .push(Router::with_path("/api/v1/economy/summary").get(compute_econ::api_economy_summary))
        .push(Router::with_path("/api/v1/economy/balances").get(compute_econ::api_economy_balances))
        .push(Router::with_path("/api/v1/economy/ledger").get(compute_econ::api_economy_ledger))
        .push(
            Router::with_path("/api/v1/economy/challenges/run")
                .post(econ_ops::api_economy_run_challenge),
        )
        .push(
            Router::with_path("/api/v1/economy/attestations")
                .get(econ_ops::api_economy_list_attestations)
                .post(econ_ops::api_economy_submit_attestation),
        )
        .push(
            Router::with_path("/api/v1/economy/disputes")
                .get(econ_ops::api_economy_list_disputes)
                .post(econ_ops::api_economy_open_dispute),
        )
        .push(
            Router::with_path("/api/v1/economy/disputes/{dispute_id}/appeal")
                .post(econ_ops::api_economy_appeal_dispute),
        )
        .push(
            Router::with_path("/api/v1/economy/disputes/{dispute_id}/resolve")
                .post(econ_ops::api_economy_resolve_dispute),
        )
        .push(Router::with_path("/api/v1/economy/settle").post(econ_ops::api_economy_settle))
        // Internal node-authenticated `/mesh/v1/...` fabric endpoints
        .push(Router::with_path("/mesh/v1/capabilities").get(mesh_node_capabilities))
        .push(
            Router::with_path("/mesh/v1/overlay/metadata").get(mesh_overlay::mesh_overlay_metadata),
        )
        .push(
            Router::with_path("/mesh/v1/overlay/register")
                .post(mesh_overlay::mesh_overlay_register),
        )
        .push(
            Router::with_path("/mesh/v1/overlay/psk-offer")
                .post(mesh_overlay::mesh_overlay_psk_offer),
        )
        .push(Router::with_path("/mesh/v1/artifacts/replicate").post(mesh_replicate_artifact))
        .push(
            Router::with_path("/mesh/v1/blobs/{bucket}/{cid}")
                .put(fabric::mesh_blob_put)
                .get(fabric::mesh_blob_get),
        )
        .push(
            Router::with_path("/mesh/v1/blobs/{bucket}/{cid}/prove")
                .get(econ_ops::mesh_blob_prove),
        )
        .push(
            Router::with_path("/mesh/v1/apps/{cell_id}")
                .get(fabric::mesh_apps_forward)
                .post(fabric::mesh_apps_forward)
                .put(fabric::mesh_apps_forward)
                .delete(fabric::mesh_apps_forward)
                .patch(fabric::mesh_apps_forward),
        )
        .push(
            Router::with_path("/mesh/v1/apps/{cell_id}/{**rest}")
                .get(fabric::mesh_apps_forward)
                .post(fabric::mesh_apps_forward)
                .put(fabric::mesh_apps_forward)
                .delete(fabric::mesh_apps_forward)
                .patch(fabric::mesh_apps_forward),
        )
        .push(
            Router::with_path("/mesh/v1/db/wal")
                .post(nexus_db_plane::mesh_db_wal_apply)
                .get(nexus_db_plane::mesh_db_wal_pull),
        )
        .push(Router::with_path("/mesh/v1/db/snapshot").get(nexus_db_plane::mesh_db_snapshot))
        .push(Router::with_path("/mesh/v1/db/exec").post(nexus_db_plane::mesh_db_exec))
        .push(
            Router::with_path("/mesh/v1/compute/run-shard")
                .post(compute_econ::mesh_compute_run_shard),
        )
        .push(
            Router::with_path("/mesh/v1/compute/run-stage")
                .post(compute_econ::mesh_compute_run_stage),
        )
        .push(Router::with_path("/mesh/v1/compute/infer").post(compute_econ::mesh_compute_infer))
        .push(
            Router::with_path("/mesh/v1/compute/gpu/run")
                .post(compute_econ::mesh_compute_gpu_run),
        )
        .push(Router::with_path("/mesh/v1/workloads/hold").post(mesh_workload_hold))
        .push(Router::with_path("/mesh/v1/workloads/launch").post(mesh_workload_launch))
        .push(
            Router::with_path("/mesh/v1/workloads/inspect/{backend}/{cell_id}/{replica_id}")
                .get(mesh_workload_inspect),
        )
        .push(Router::with_path("/mesh/v1/workloads/terminate").post(mesh_workload_terminate))
        .push(
            Router::with_path("/mesh/v1/workloads/checkpoint")
                .post(fabric::mesh_workload_checkpoint),
        )
        .push(
            Router::with_path("/mesh/v1/checkpoints/replicate")
                .post(fabric::mesh_checkpoint_replicate),
        )
        .push(
            Router::with_path("/mesh/v1/checkpoints/{cid}")
                .get(fabric::mesh_checkpoint_get),
        )
        // Universal Distributed Hardware Capability Fabric (API + internal ZCZS binary mesh plane)
        .push(
            Router::with_path("/api/v1/devices/advertise")
                .post(device_fabric::api_devices_advertise),
        )
        .push(Router::with_path("/api/v1/devices").get(device_fabric::api_devices_list))
        .push(
            Router::with_path("/api/v1/devices/leases")
                .post(device_fabric::api_devices_acquire_lease)
                .get(device_fabric::api_devices_list_leases),
        )
        .push(
            Router::with_path("/api/v1/devices/leases/{lease_id}")
                .delete(device_fabric::api_devices_release_lease),
        )
        .push(
            Router::with_path("/api/v1/devices/sessions/{lease_id}/frames")
                .post(device_fabric::api_device_session_push_frame)
                .get(device_fabric::api_device_session_pop_frame),
        )
        .push(
            Router::with_path("/api/v1/devices/sessions/{lease_id}/discard-tx-fault")
                .post(device_fabric::api_device_session_discard_tx_fault),
        )
        .push(
            Router::with_path("/api/v1/devices/clock-sync")
                .get(device_fabric::api_devices_clock_sync),
        )
        .push(
            Router::with_path("/mesh/v1/devices/publish")
                .post(device_fabric::mesh_devices_publish),
        )
        .push(
            Router::with_path("/mesh/v1/devices/{device_id}/preflight")
                .get(device_fabric::mesh_device_preflight),
        )
        .push(
            Router::with_path("/mesh/v1/devices/sessions/{lease_id}/open")
                .post(device_fabric::mesh_device_session_open),
        )
        .push(
            Router::with_path("/mesh/v1/devices/sessions/{lease_id}/frames")
                .post(device_fabric::mesh_device_session_push_frame)
                .get(device_fabric::mesh_device_session_pop_frame),
        )
        .push(
            Router::with_path("/mesh/v1/devices/sessions/{lease_id}/discard-tx-fault")
                .post(device_fabric::mesh_device_session_discard_tx_fault),
        )
        .push(
            Router::with_path("/mesh/v1/devices/sessions/{lease_id}/close")
                .post(device_fabric::mesh_device_session_close),
        )
        // NexusDb Multi-Shard Namespace Sharding (Operator API + ZCZS Peer Plane)
        .push(
            Router::with_path("/api/v1/db/shards")
                .post(nexus_db_shards::api_db_shards_assign)
                .get(nexus_db_shards::api_db_shards_list),
        )
        .push(
            Router::with_path("/api/v1/db/shards/{shard_id}/migrate")
                .post(nexus_db_shards::api_db_shards_migrate),
        )
        .push(
            Router::with_path("/mesh/v1/db/shards/{shard_id}/exec")
                .post(nexus_db_shards::mesh_shard_exec),
        )
        .push(
            Router::with_path("/mesh/v1/db/shards/{shard_id}/wal")
                .post(nexus_db_shards::mesh_shard_wal_apply)
                .get(nexus_db_shards::mesh_shard_wal_pull),
        )
        .push(
            Router::with_path("/mesh/v1/db/shards/{shard_id}/snapshot")
                .get(nexus_db_shards::mesh_shard_snapshot_export)
                .post(nexus_db_shards::mesh_shard_snapshot_install),
        )
        .push(
            Router::with_path("/mesh/v1/db/shards/{shard_id}/kv/{ns}/{db}/{**key}")
                .put(nexus_db_shards::mesh_shard_kv_put)
                .get(nexus_db_shards::mesh_shard_kv_get),
        )
}

/// Build the initial list of `KeyRegistryEntry` records from `cluster.json` for OpenRaft bootstrap.
fn build_bootstrap_key_entries(cluster: &ClusterBootstrapFile) -> Vec<KeyRegistryEntry> {
    let mut entries = Vec::new();
    for (idx, n) in cluster.nodes.values().enumerate() {
        let rnid = if n.raft_node_id > 0 {
            n.raft_node_id
        } else {
            (idx as u64) + 1
        };
        entries.push(
            KeyRegistryEntry::new_node(
                n.node_id.clone(),
                cluster.org_id.clone(),
                n.ed25519_pubkey.clone(),
            )
            .with_node_transport(Some(rnid), n.iroh_endpoint_id.clone()),
        );
    }
    for op in cluster.operators.values() {
        entries.push(
            KeyRegistryEntry::new_operator(
                op.key_id.clone(),
                op.org_id.clone(),
                op.ed25519_pubkey.clone(),
                op.role,
            )
            .with_sig_alg(op.sig_alg),
        );
    }
    if !cluster.operators.contains_key(&cluster.operator_id) {
        entries.push(KeyRegistryEntry::new_operator(
            cluster.operator_id.clone(),
            cluster.org_id.clone(),
            cluster.operator_pubkey.clone(),
            OperatorRole::ClusterAdmin,
        ));
    }
    for sp in cluster.artifact_signers.values() {
        entries.push(
            KeyRegistryEntry::new_artifact_signer(
                sp.key_id.clone(),
                sp.org_id.clone(),
                sp.ed25519_pubkey.clone(),
                sp.scope.clone(),
            )
            .with_sig_alg(sp.sig_alg),
        );
    }
    entries
}

/// Boot and spawn a live `NexusNodeDaemon` with OpenRaft as the SOLE consensus & dispatch authority.
pub async fn spawn_node_daemon(cfg: NodeDaemonConfig) -> Result<SpawnedDaemonHandle> {
    // Fail-closed mandatory TLS 1.3 default (Gap B): refuse plaintext HTTP unless explicitly opted in!
    if cfg.tls_cert_pem.is_some() != cfg.tls_key_pem.is_some() {
        anyhow::bail!(
            "Misconfigured TLS: both --tls-cert and --tls-key must be provided together"
        );
    }
    let use_tls = cfg.tls_cert_pem.is_some() && cfg.tls_key_pem.is_some();
    if !use_tls && !cfg.dev_allow_insecure_http {
        anyhow::bail!(
            "Refusing to start NexusNodeDaemon without TLS 1.3 (--tls-cert and --tls-key). Pass --dev-allow-insecure-http explicitly only for isolated local development."
        );
    }

    let cluster_raw = std::fs::read(&cfg.cluster_file).with_context(|| {
        format!(
            "Failed reading cluster bootstrap file '{}'",
            cfg.cluster_file.display()
        )
    })?;
    // Fail closed if any private key material appears in cluster.json!
    assert_no_private_key_fields(&cluster_raw)?;

    let mut cluster: ClusterBootstrapFile = serde_json::from_slice(&cluster_raw)
        .context("Failed parsing cluster bootstrap JSON")?;

    // Ensure every node entry has deterministic `raft_node_id` & `raft_addr` (backwards-compat).
    let sorted_ids: Vec<String> = cluster.nodes.keys().cloned().collect();
    for (idx, nid) in sorted_ids.iter().enumerate() {
        if let Some(entry) = cluster.nodes.get_mut(nid) {
            if entry.raft_node_id == 0 {
                entry.raft_node_id = (idx as u64) + 1;
            }
            if entry.raft_addr.is_empty() {
                entry.raft_addr = derive_default_raft_addr(&entry.mesh_addr);
            }
        }
    }

    let node_entry = cluster
        .nodes
        .get(&cfg.node_id)
        .ok_or_else(|| {
            anyhow!(
                "Node '{}' not found in cluster bootstrap '{}'",
                cfg.node_id,
                cfg.cluster_file.display()
            )
        })?
        .clone();

    std::fs::create_dir_all(&cfg.data_dir)?;

    // Load THIS node's private key exclusively from `<data_dir>/identity.json`!
    let local_id_path = cfg.data_dir.join("identity.json");
    let local_id_raw = std::fs::read(&local_id_path).with_context(|| {
        format!(
            "Missing per-node secret identity '{}'. Run `nexus node init --id {} --data-dir {} ...` first",
            local_id_path.display(),
            cfg.node_id,
            cfg.data_dir.display()
        )
    })?;
    let local_id: NodeLocalIdentity = serde_json::from_slice(&local_id_raw)
        .context("Failed parsing local node identity.json")?;
    if local_id.principal_kind != PrincipalKind::Node {
        anyhow::bail!(
            "Local identity '{}' has wrong principal_kind {:?}; expected Node",
            local_id_path.display(),
            local_id.principal_kind
        );
    }
    if local_id.node_id != cfg.node_id {
        anyhow::bail!(
            "Local identity node_id '{}' does not match --id '{}'",
            local_id.node_id,
            cfg.node_id
        );
    }
    if local_id.ed25519_pubkey != node_entry.ed25519_pubkey {
        anyhow::bail!(
            "Local identity pubkey for '{}' does not match cluster.json public descriptor",
            cfg.node_id
        );
    }

    // Open `<data_dir>/state.db` ONCE and initialize all table groups with explicit ownership:
    // - OpenRaft log & state machine (`openraft_meta`, `openraft_log`, `openraft_sm_meta`, `openraft_sm_state`)
    // - Security (`sys_key_registry` written by Raft SM, `sys_api_replay_nonces` owned by local node)
    // - Host ownership (`sys_host_ownership` owned by local host reconciler)
    let state_db_path = cfg.data_dir.join("state.db");
    let state_db = Arc::new(
        RedbDatabase::create(&state_db_path)
            .with_context(|| format!("Failed opening state.db at '{}'", state_db_path.display()))?,
    );
    ensure_raft_tables(&state_db)?;
    ensure_security_tables(&state_db)?;
    ensure_host_guard_tables(&state_db)?;

    let security = Arc::new(DurableSecurityStore::new(state_db.clone())?);

    // Stage 1: Load or initialize persistent `<data_dir>/overlay_identity.json` BEFORE binding
    // OpenRaft / Mesh / API sockets so `nexus0` can bring up its local IPv6 /128 + IPv4 /32
    // addresses and seed bootstrap static peers when cluster traffic runs inside the overlay!
    // Fail-closed if already enrolled in cluster state and missing/corrupted — never silently regenerate!
    let prior_applied_for_overlay = crate::mesh::openraft_proto::RedbRaftStateMachine::new(
        state_db.clone(),
        Arc::new(RwLock::new(BTreeMap::new())),
    )
    .read_applied_state()
    .ok()
    .map(|(_, s)| s);
    let expected_enrolled_wg = prior_applied_for_overlay
        .as_ref()
        .and_then(|s| s.overlay_peers.get(&node_entry.node_id))
        .map(|m| m.wg_pubkey.as_str())
        .or(node_entry.overlay_wg_pubkey.as_deref());
    let occupied_v4: std::collections::BTreeSet<std::net::Ipv4Addr> = prior_applied_for_overlay
        .as_ref()
        .map(|s| {
            s.overlay_peers
                .values()
                .filter(|p| p.node_id != node_entry.node_id)
                .filter_map(|p| p.mesh_ipv4.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    let org_ula_prefix = cluster
        .overlay_ula_prefix
        .as_deref()
        .and_then(|s| crate::storage::wireguard::parse_ula_prefix_48(s).ok())
        .unwrap_or_else(|| {
            crate::storage::wireguard::fallback_org_ula_prefix(&cluster.org_id, &cluster.group_id)
        });

    let persisted_overlay_id = crate::storage::wireguard::load_or_init_overlay_identity(
        &cfg.data_dir,
        &node_entry.node_id,
        &cluster.org_id,
        &node_entry.ed25519_pubkey,
        expected_enrolled_wg,
        cfg.overlay_pq_kem,
    )?;
    let local_wg_endpoint = node_entry.overlay_wg_endpoint.clone().or_else(|| {
        let host_raw = node_entry
            .mesh_addr
            .rsplit_once(':')
            .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']'))
            .unwrap_or("127.0.0.1");
        // Never advertise an overlay IP (`100.64.0.0/10` or org ULA) as the UDP underlay endpoint!
        if let Ok(ip) = host_raw.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64 => {
                    return None;
                }
                std::net::IpAddr::V6(v6) if v6.octets()[0..6] == org_ula_prefix => {
                    return None;
                }
                std::net::IpAddr::V6(v6) => return Some(format!("[{}]:{}", v6, cfg.overlay_wg_port)),
                std::net::IpAddr::V4(v4) => return Some(format!("{}:{}", v4, cfg.overlay_wg_port)),
            }
        }
        Some(format!("{}:{}", host_raw, cfg.overlay_wg_port))
    });
    let wg_priv_bytes = persisted_overlay_id.wg_privkey_bytes()?;
    let mut local_overlay = mesh_overlay::LocalOverlayState::from_persisted(
        persisted_overlay_id,
        cluster.group_id.clone(),
        org_ula_prefix,
        &occupied_v4,
        cfg.overlay_wg,
        local_wg_endpoint,
        cfg.stun_endpoint.clone(),
        cfg.overlay_static_peers.clone(),
    )?;
    // Fail-closed restoration of `<data_dir>/overlay_psks.json`:
    // If cluster state already enrolled this node in HybridPqPsk, a missing PSK store fails closed;
    // any corrupt JSON, version/identity mismatch, or invalid peer record ALWAYS fails closed!
    let expect_enrolled_pq_psks = prior_applied_for_overlay
        .as_ref()
        .and_then(|s| s.overlay_peers.get(&node_entry.node_id))
        .is_some_and(|m| {
            matches!(
                m.pq_posture,
                crate::storage::wireguard::WireGuardPqPosture::HybridPqPsk { .. }
                    | crate::storage::wireguard::WireGuardPqPosture::HybridPqPskPending { .. }
            )
        });
    let persisted_psks = crate::storage::wireguard::load_overlay_psks_validated(
        &cfg.data_dir,
        &node_entry.node_id,
        &cluster.org_id,
        expect_enrolled_pq_psks,
    )?;
    local_overlay.restore_persisted_psks(&persisted_psks, cfg.overlay_wg)?;
    let overlay_v6: std::net::Ipv6Addr = local_overlay.mesh_ipv6.parse()?;
    let overlay_v4: std::net::Ipv4Addr = local_overlay.mesh_ipv4.parse()?;

    // Decoupled interface readiness: start live `boringtun` + OS TUN if `--overlay-wg` is enabled;
    // any OS TUN / privilege error transitions ONLY `overlay_interface_state` to `Degraded`
    // without regenerating identity, breaking diagnostics, or destabilizing OpenRaft!
    #[cfg(feature = "net-vpn")]
    let (wg_tunnel_opt, init_if_state) = if cfg.overlay_wg {
        let start_res = if let Some(ext_tun) = cfg.external_tun.clone() {
            #[cfg(unix)]
            {
                // Stage 4: External Android VpnService TUN MUST fail closed if protect() or fd fails!
                match crate::storage::wg_dataplane::LiveWgTunnel::start_with_external_tun(
                    &cfg.overlay_wg_interface,
                    wg_priv_bytes,
                    overlay_v6,
                    overlay_v4,
                    cfg.overlay_wg_port,
                    ext_tun,
                ) {
                    Ok(t) => Ok(t),
                    Err(e) => return Err(e),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = ext_tun;
                Err(anyhow!("External TUN fd is only supported on Unix/Android targets"))
            }
        } else {
            crate::storage::wg_dataplane::LiveWgTunnel::start(
                &cfg.overlay_wg_interface,
                wg_priv_bytes,
                overlay_v6,
                overlay_v4,
                cfg.overlay_wg_port,
            )
        };
        match start_res {
            Ok(t) => {
                // Stage 3: Configure opt-in opaque relay, fallback relay peer, and shared-socket STUN!
                t.set_relay_enabled(cfg.overlay_relay);
                if let Some(ref rp) = cfg.overlay_relay_peer {
                    if let Ok(addr) = rp.parse::<std::net::SocketAddr>() {
                        t.set_default_relay_endpoint(Some(addr));
                    }
                }
                if let Some(ref ss) = cfg.stun_server {
                    if let Ok(addr) = ss.parse::<std::net::SocketAddr>() {
                        t.set_stun_server(Some(addr));
                    }
                }
                // Seed public bootstrap peers immediately so OpenRaft / Mesh / API traffic can
                // run directly over the encrypted WireGuard overlay from packet #1!
                use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
                let prior_revoked = prior_applied_for_overlay
                    .as_ref()
                    .map(|s| &s.revoked_keys);
                let mut initial_specs = Vec::new();
                for (nid, bnode) in &cluster.nodes {
                    if nid == &node_entry.node_id {
                        continue;
                    }
                    if prior_revoked.is_some_and(|r| r.contains_key(nid)) {
                        continue;
                    }
                    let wg_pk_opt = prior_applied_for_overlay
                        .as_ref()
                        .and_then(|s| s.overlay_peers.get(nid))
                        .map(|m| m.wg_pubkey.as_str())
                        .or(bnode.overlay_wg_pubkey.as_deref());
                    let Some(wg_pk_b64) = wg_pk_opt else {
                        continue;
                    };
                    let Ok(pk_vec) = B64_STD.decode(wg_pk_b64) else {
                        continue;
                    };
                    let Ok(pubkey): Result<[u8; 32], _> = pk_vec.try_into() else {
                        continue;
                    };
                    let mut allowed_ips = Vec::new();
                    let v6_str = prior_applied_for_overlay
                        .as_ref()
                        .and_then(|s| s.overlay_peers.get(nid))
                        .map(|m| m.mesh_ipv6.clone())
                        .or_else(|| bnode.overlay_ipv6.clone())
                        .unwrap_or_else(|| {
                            crate::storage::wireguard::derive_org_mesh_ipv6(
                                &org_ula_prefix,
                                &cluster.group_id,
                                wg_pk_b64,
                            )
                            .to_string()
                        });
                    if let Ok(v6) = v6_str.parse::<std::net::Ipv6Addr>() {
                        allowed_ips.push(std::net::IpAddr::V6(v6));
                    }
                    let v4_str = prior_applied_for_overlay
                        .as_ref()
                        .and_then(|s| s.overlay_peers.get(nid))
                        .map(|m| m.mesh_ipv4.clone())
                        .or_else(|| bnode.overlay_ipv4.clone())
                        .unwrap_or_else(|| {
                            crate::storage::wireguard::derive_mesh_ipv4_with_nonce(wg_pk_b64, 0)
                                .to_string()
                        });
                    if let Ok(v4) = v4_str.parse::<std::net::Ipv4Addr>() {
                        allowed_ips.push(std::net::IpAddr::V4(v4));
                    }
                    let ep = cfg
                        .overlay_static_peers
                        .get(nid)
                        .cloned()
                        .or_else(|| bnode.overlay_wg_endpoint.clone())
                        .and_then(|s| s.parse::<std::net::SocketAddr>().ok());
                    initial_specs.push(crate::storage::wg_dataplane::engine::WgPeerSpec {
                        node_id: nid.clone(),
                        pubkey,
                        allowed_ips,
                        endpoint: ep,
                        preshared_key: local_overlay.psk_raw.get(nid).copied(),
                        psk_epoch: local_overlay.psk_epochs.get(nid).copied().unwrap_or(0),
                        kem_alg: local_overlay.psk_kem_algs.get(nid).copied(),
                        rotated_at_ms: local_overlay.psk_rotated_at_ms.get(nid).copied().unwrap_or(0),
                    });
                }
                let _ = t.sync_peers_batch(initial_specs);
                let st_snap = t.snapshot().interface_state;
                (Some(t), st_snap)
            }
            Err(e) => {
                eprintln!(
                    "[nexus-daemon:{}] WireGuard overlay interface '{}' degraded (cluster diagnostics remain available): {}",
                    node_entry.node_id, cfg.overlay_wg_interface, e
                );
                (
                    None,
                    crate::storage::wg_dataplane::OverlayInterfaceState::Degraded {
                        reason: e.to_string(),
                    },
                )
            }
        }
    } else {
        (
            None,
            crate::storage::wg_dataplane::OverlayInterfaceState::Disabled,
        )
    };
    #[cfg(not(feature = "net-vpn"))]
    let init_if_state = {
        let _ = (wg_priv_bytes, overlay_v6, overlay_v4);
        if cfg.overlay_wg {
            crate::storage::wg_dataplane::OverlayInterfaceState::Degraded {
                reason: "Binary compiled without `--features net-vpn` (boringtun/wintun)".to_string(),
            }
        } else {
            crate::storage::wg_dataplane::OverlayInterfaceState::Disabled
        }
    };

    // Build peer lookup tables for OpenRaft.
    let mut raft_members_by_id: BTreeMap<u64, BootstrapNodeEntry> = BTreeMap::new();
    let mut initial_peer_pubkeys: BTreeMap<u64, String> = BTreeMap::new();
    let mut initial_raft_nodes: BTreeMap<u64, NexusRaftNode> = BTreeMap::new();
    for entry in cluster.nodes.values() {
        raft_members_by_id.insert(entry.raft_node_id, entry.clone());
        initial_peer_pubkeys.insert(entry.raft_node_id, entry.ed25519_pubkey.clone());
        initial_raft_nodes.insert(
            entry.raft_node_id,
            NexusRaftNode {
                node_id_str: entry.node_id.clone(),
                addr: entry.raft_addr.clone(),
                ed25519_pubkey: entry.ed25519_pubkey.clone(),
                iroh_endpoint_id: entry.iroh_endpoint_id.clone(),
            },
        );
    }

    // Start the embedded OpenRaft node (Iroh/QUIC production transport when configured, else TCP).
    #[cfg(feature = "storage-p2p")]
    let openraft = if let Some(iroh_cfg) = cfg.iroh_transport.clone() {
        Arc::new(
            OpenRaftDaemonHandle::start_iroh_on_shared_db(
                node_entry.raft_node_id,
                state_db.clone(),
                local_id.ed25519_privkey.clone(),
                iroh_cfg.endpoint,
                initial_peer_pubkeys,
                iroh_cfg.peer_addrs,
                iroh_cfg.peer_iroh_ids,
                200,
            )
            .await?,
        )
    } else {
        Arc::new(
            OpenRaftDaemonHandle::start_tcp_on_shared_db(
                node_entry.raft_node_id,
                &node_entry.raft_addr,
                state_db.clone(),
                local_id.ed25519_privkey.clone(),
                initial_peer_pubkeys,
                200,
            )
            .await?,
        )
    };
    #[cfg(not(feature = "storage-p2p"))]
    let openraft = Arc::new(
        OpenRaftDaemonHandle::start_tcp_on_shared_db(
            node_entry.raft_node_id,
            &node_entry.raft_addr,
            state_db.clone(),
            local_id.ed25519_privkey.clone(),
            initial_peer_pubkeys,
            200,
        )
        .await?,
    );

    // Check if OpenRaft already has committed state (restart recovery!).
    // Only seed local `SYS_KEY_REGISTRY` on virgin first boot BEFORE OpenRaft commits bootstrap keys!
    let (prior_last_applied, _) = openraft.state_machine.read_applied_state()?;
    let bootstrap_keys = build_bootstrap_key_entries(&cluster);
    if prior_last_applied.is_none() {
        for k in &bootstrap_keys {
            if security.get_key(&k.key_id).await?.is_none() {
                security.upsert_key(k.clone()).await?;
            }
        }
    }

    // Background OpenRaft cluster bootstrap:
    // - Only `min_raft_id` calls `initialize(boot_nodes)` on virgin cluster boot so peers don't race.
    // - Whichever node wins initial leadership commits any missing bootstrap keys via idempotent
    //   `NexusRaftCommand::EnrollKey`, preventing empty `key_registry` when a non-min node wins election!
    let min_raft_id = raft_members_by_id.keys().copied().min().unwrap_or(1);
    let boot_raft = openraft.raft.clone();
    let boot_sm = openraft.state_machine.clone();
    let boot_node_id = node_entry.raft_node_id;
    let boot_nodes = initial_raft_nodes.clone();
    let boot_keys = bootstrap_keys.clone();
    let bootstrap_task = tokio::spawn(async move {
        if boot_node_id == min_raft_id {
            // Wait until initialized (aborted cleanly on daemon shutdown) so staggered physical
            // multi-machine deployments never give up before human operators start peer hosts.
            loop {
                if boot_raft.is_initialized().await.unwrap_or(false) {
                    break;
                }
                match boot_raft.initialize(boot_nodes.clone()).await {
                    Ok(()) => break,
                    Err(_) => tokio::time::sleep(Duration::from_millis(150)).await,
                }
            }
        }
        // Whichever node becomes leader commits any missing bootstrap keys into OpenRaft!
        // Never time out after 15s: in real multi-machine deployments peers may come online minutes apart.
        loop {
            let existing = boot_sm
                .read_applied_state()
                .map(|(_, s)| s.key_registry.len())
                .unwrap_or(0);
            if existing >= boot_keys.len() {
                break;
            }
            let m = boot_raft.metrics().borrow().clone();
            if m.state == openraft::ServerState::Leader {
                let mut all_ok = true;
                for entry in &boot_keys {
                    let already_present = boot_sm
                        .read_applied_state()
                        .is_ok_and(|(_, s)| s.key_registry.contains_key(&entry.key_id));
                    if !already_present {
                        if boot_raft
                            .client_write(NexusRaftCommand::EnrollKey {
                                entry: entry.clone(),
                            })
                            .await
                            .is_err()
                        {
                            all_ok = false;
                        }
                    }
                }
                if all_ok {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    });

    let allowed_registries = if cfg.allowed_registries.is_empty() {
        vec!["ghcr.io".to_string()]
    } else {
        cfg.allowed_registries.clone()
    };
    let initial_artifact_policy = security
        .build_artifact_trust_policy(
            allowed_registries.clone(),
            !cfg.dev_allow_unsigned_artifacts,
            cfg.dev_allow_unsigned_artifacts,
        )
        .await?;

    // Open the single persistent multi-model Nexus-DB store (`<data_dir>/nexus.db`), shared
    // natively across SurrealQL, KV, Graph, FTS, Vector, GraphQL, ISO GQL, `LIVE SELECT`,
    // `DEFINE API`, `BlobBridge`, and `nexus::system` infrastructure tables!
    let nexus_db_path = cfg.data_dir.join("nexus.db");
    let nexus_db = nexus_db::NexusDb::open_disk(&nexus_db_path).with_context(|| {
        format!(
            "Failed opening persistent Nexus-DB at '{}'",
            nexus_db_path.display()
        )
    })?;
    let cas_dir = cfg.data_dir.join("cas");
    let db = Arc::new(Database::from_nexus_db(nexus_db.clone()));
    let blob_bridge = Arc::new(BlobBridge::new_in(db.clone(), &cas_dir).await?);
    let cas = Arc::new(CasStore::new(blob_bridge));
    let artifacts = Arc::new(ArtifactManager::new((*cas).clone(), initial_artifact_policy));

    #[allow(unused_mut)]
    let mut exec_mgr = ExecutionManager::new();
    #[allow(unused_mut)]
    let mut slot_caps = BTreeMap::new();

    if cfg.enable_wasm {
        #[cfg(feature = "exec-wasm")]
        {
            let wasm = crate::execution::wasm::WasmtimeExecutionBackend::new()?;
            exec_mgr.register_backend(Arc::new(wasm));
            slot_caps.insert(BackendKind::Wasm, cfg.wasm_slots.max(1));
        }
        #[cfg(not(feature = "exec-wasm"))]
        anyhow::bail!("--wasm requested, but this nexus binary was compiled without `exec-wasm`");
    }

    if cfg.enable_container {
        #[cfg(feature = "exec-container")]
        {
            let ctr = match crate::execution::container::ContainerExecutionBackend::probe_host(
                cfg.data_dir.join("containers"),
                Some(artifacts.clone()),
            ) {
                Ok(b) => b,
                Err(_) if cfg.dev_allow_local_exec_fallback => {
                    crate::execution::container::ContainerExecutionBackend::with_capabilities(
                        crate::execution::container::ContainerHostCapabilities::local_bundle_process(),
                        cfg.data_dir.join("containers"),
                        Some(artifacts.clone()),
                    )?
                }
                Err(e) => return Err(e),
            };
            exec_mgr.register_backend(Arc::new(ctr));
            slot_caps.insert(BackendKind::Container, cfg.container_slots.max(1));
        }
        #[cfg(not(feature = "exec-container"))]
        anyhow::bail!(
            "--container requested, but this nexus binary was compiled without `exec-container`"
        );
    }

    if cfg.enable_vm {
        #[cfg(feature = "exec-vm")]
        {
            let vm = match crate::execution::vm::QemuVmExecutionBackend::probe_host(
                cfg.data_dir.join("vms"),
                Some(artifacts.clone()),
            ) {
                Ok(b) => b,
                Err(_) if cfg.dev_allow_local_exec_fallback => {
                    crate::execution::vm::QemuVmExecutionBackend::with_capabilities(
                        crate::execution::vm::VmHostCapabilities::local_qmp_supervised(),
                        cfg.data_dir.join("vms"),
                        Some(artifacts.clone()),
                    )?
                }
                Err(e) => return Err(e),
            };
            exec_mgr.register_backend(Arc::new(vm));
            slot_caps.insert(BackendKind::Vm, cfg.vm_slots.max(1));
        }
        #[cfg(not(feature = "exec-vm"))]
        anyhow::bail!("--vm requested, but this nexus binary was compiled without `exec-vm`");
    }

    let capabilities = exec_mgr.node_capabilities(slot_caps.clone());
    let has_any_backend = !capabilities.execution_backends.is_empty();
    let execution = Arc::new(exec_mgr);

    let freshness_max_stale_ms = if cfg.freshness_max_stale_ms == 0 {
        DEFAULT_SENSITIVE_OP_MAX_STALE_MS
    } else {
        cfg.freshness_max_stale_ms
    };

    // Slice 3: Scan live local CPU + GPU + RAM + Storage + Green hardware telemetry!
    let mut node_labels = cfg.node_labels.clone();
    node_labels
        .entry("region".to_string())
        .or_insert_with(|| cfg.region.clone());
    let base_local_resources = NodeResources::scan().with_daemon_overrides(
        cfg.cpu_cores,
        cfg.ram_mb,
        cfg.advertised_gpus.as_deref(),
        cfg.is_green,
        &node_labels,
    );
    let max_gpu_vram_mb = base_local_resources.total_vram_total_mb();

    // OpenRaft-authoritative host guard backed directly by `<data_dir>/state.db` (ZERO VoterNode!).
    let host_guard = Arc::new(OpenRaftHostGuard::new(
        node_entry.node_id.clone(),
        state_db.clone(),
        NodeCapacityCeiling {
            max_cpu_cores: cfg.cpu_cores,
            max_ram_mb: cfg.ram_mb,
            max_gpu_vram_mb,
            max_wasm_slots: slot_caps.get(&BackendKind::Wasm).copied().unwrap_or(0),
            max_backend_slots: slot_caps,
        },
    )?);

    let peer_ids: Vec<String> = cluster.nodes.keys().cloned().collect();

    // Mount freshness-gated, OpenRaft-authoritative framed TCP host listener on `mesh_addr`
    // (enforces BOTH real OpenRaft freshness fail-closed AND committed `SYS_KEY_REGISTRY`!).
    let mesh_listener = TcpListener::bind(&node_entry.mesh_addr)
        .await
        .with_context(|| format!("Failed binding mesh listener on {}", node_entry.mesh_addr))?;
    let hg_clone = host_guard.clone();
    let e_clone = if has_any_backend {
        Some(execution.clone())
    } else {
        None
    };
    let sec_clone = security.clone();
    let raft_for_freshness = openraft.clone();
    let freshness_fn: FreshnessCheckFn = Arc::new(move || {
        let raft_h = raft_for_freshness.clone();
        Box::pin(async move {
            raft_h
                .check_freshness(freshness_max_stale_ms)
                .await
                .map(|_| ())
        })
    });
    let mesh_task = tokio::spawn(async move {
        serve_framed_openraft_host_listener(
            mesh_listener,
            hg_clone,
            e_clone,
            sec_clone,
            freshness_fn,
            ServerTransportLimits::default(),
        )
        .await;
    });

    let api_scheme = if use_tls { "https" } else { "http" }.to_string();
    let tls_client = if use_tls {
        let ca_pem = cfg
            .tls_ca_pem
            .clone()
            .or_else(|| cfg.tls_cert_pem.clone())
            .unwrap_or_default();
        Some(DaemonTlsClientConfig {
            ca_cert_pem: ca_pem,
            server_name: None,
        })
    } else {
        None
    };

    let state = Arc::new(DaemonState {
        node_id: node_entry.node_id.clone(),
        raft_node_id: node_entry.raft_node_id,
        identity_id: node_entry.identity_id.clone(),
        org_id: cluster.org_id.clone(),
        group_id: cluster.group_id.clone(),
        region: cfg.region,
        mesh_addr: node_entry.mesh_addr.clone(),
        api_addr: node_entry.api_addr.clone(),
        api_scheme: api_scheme.clone(),
        tls_client,
        ed25519_pubkey: RwLock::new(local_id.ed25519_pubkey.clone()),
        ed25519_privkey: RwLock::new(local_id.ed25519_privkey.clone()),
        active_node_key_id: RwLock::new(node_entry.node_id.clone()),
        cpu_cores: cfg.cpu_cores,
        ram_mb: cfg.ram_mb,
        dev_allow_unsigned_artifacts: cfg.dev_allow_unsigned_artifacts,
        allowed_registries,
        freshness_max_stale_ms,
        cluster,
        raft_members_by_id,
        state_db,
        openraft,
        security,
        host_guard,
        dispatch_notify: Arc::new(Notify::new()),
        cas,
        nexus_db,
        artifacts,
        execution,
        capabilities: capabilities.clone(),
        peer_ids,
        dynamic_nodes: Arc::new(RwLock::new(BTreeMap::new())),
        peer_health: Arc::new(RwLock::new(BTreeMap::new())),
        base_local_resources,
        dynamic_resource_labels: Arc::new(RwLock::new(BTreeMap::new())),
        inference_endpoint: cfg.inference_endpoint,
        health_probe_interval_ms: cfg.health_probe_interval_ms.max(200),
        node_dead_timeout_ms: cfg.node_dead_timeout_ms.max(800),
        storage_replication_factor: cfg.storage_replication_factor.max(1),
        data_dir: cfg.data_dir.clone(),
        overlay: Arc::new(RwLock::new(local_overlay)),
        overlay_identity_state: Arc::new(RwLock::new("loaded".to_string())),
        overlay_interface_state: Arc::new(RwLock::new(init_if_state)),
        #[cfg(feature = "net-vpn")]
        wg_tunnel: Arc::new(RwLock::new(wg_tunnel_opt)),
        hardware: cfg
            .shared_hardware
            .unwrap_or_else(|| Arc::new(crate::hardware::HardwareRegistry::new())),
        device_sessions: Arc::new(crate::hardware::fabric::LocalDeviceSessionManager::new()),
        shard_dbs: Arc::new(nexus_db_shards::ShardDbManager::new(
            cfg.data_dir.join("shards"),
        )),
        #[cfg(feature = "runtime-wasm")]
        plugins: Arc::new(crate::execution::plugins::WasmPluginRegistry::with_persistence(
            cfg.data_dir.join("plugins_manifest.json"),
        )),
    });

    // Durably restore previously installed signed WASM plugins from `plugins_manifest.json` + CAS,
    // re-verifying EVERY persisted signature against the live OpenRaft `ArtifactTrustPolicy` (fail-closed!).
    #[cfg(feature = "runtime-wasm")]
    match state.live_artifact_policy().await {
        Ok(policy) => match state
            .plugins
            .restore_from_cas(&state.cas, &policy, state.dev_allow_unsigned_artifacts)
            .await
        {
            Ok((_restored, rejected)) if !rejected.is_empty() => {
                eprintln!(
                    "[nexus-daemon:{}] Rejected {} persisted WASM plugin(s) during startup signature re-verification: {:?}",
                    state.node_id,
                    rejected.len(),
                    rejected
                );
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!(
                    "[nexus-daemon:{}] Warning: failed restoring persisted WASM plugins on startup: {}",
                    state.node_id, e
                );
            }
        },
        Err(e) => {
            eprintln!(
                "[nexus-daemon:{}] Fail-closed: unable to load authoritative ArtifactTrustPolicy on startup; 0 plugins restored ({})",
                state.node_id, e
            );
        }
    }

    // Continuous WireGuard overlay publication & peer reconciliation loop (holds a Weak ref and
    // is aborted cleanly on shutdown; never cuts off after 10s so staggered multi-machine startup
    // and dynamic peer joins/revocations always reconcile!).
    let overlay_task = {
        let st_ov_weak = Arc::downgrade(&state);
        tokio::spawn(async move {
            let mut published_wg_pub: Option<String> = None;
            let mut published_reflexive_ep: Option<String> = None;
            let mut tick_count: u64 = 0;
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                tick_count = tick_count.wrapping_add(1);
                let Some(st_ov) = st_ov_weak.upgrade() else {
                    break;
                };
                // Periodic NexusDb WAL / snapshot catch-up for followers and joining learners
                // (ensures new or reconnecting mobile learners always sync actual app data!)
                if tick_count % 4 == 0 {
                    let _ = nexus_db_plane::sync_follower_nexus_db_once(&st_ov).await;
                }
                // Stage 3: Propagate live shared-socket RFC 5389 STUN reflexive endpoint into
                // LocalOverlayState so OpenRaft `overlay_peers` stays current across NAT changes!
                #[cfg(feature = "net-vpn")]
                if let Some(stun_ep) = st_ov
                    .wg_tunnel
                    .read()
                    .ok()
                    .and_then(|g| g.as_ref().and_then(|t| t.stun_reflexive_endpoint()))
                {
                    let ep_str = stun_ep.to_string();
                    if published_reflexive_ep.as_deref() != Some(ep_str.as_str()) {
                        if let Ok(mut ov) = st_ov.overlay.write() {
                            ov.public_endpoint = Some(ep_str.clone());
                            ov.nat_type = "stun_reflexive".to_string();
                        }
                        if st_ov
                            .openraft
                            .raft
                            .metrics()
                            .borrow()
                            .current_leader
                            .is_some()
                        {
                            if mesh_overlay::publish_local_overlay_metadata(&st_ov)
                                .await
                                .is_ok()
                            {
                                published_reflexive_ep = Some(ep_str);
                            }
                        }
                    }
                }
                if st_ov
                    .openraft
                    .raft
                    .metrics()
                    .borrow()
                    .current_leader
                    .is_some()
                {
                    let cur_pub = st_ov.overlay.read().ok().map(|o| o.wg_pubkey.clone());
                    if cur_pub.is_some() && cur_pub != published_wg_pub {
                        if mesh_overlay::publish_local_overlay_metadata(&st_ov)
                            .await
                            .is_ok()
                        {
                            published_wg_pub = cur_pub;
                        }
                    }
                }
                #[cfg(feature = "net-vpn")]
                mesh_overlay::reconcile_live_wg_peers(&st_ov);
            }
        })
    };

    let reconciler_task = spawn_dispatch_reconciler(state.clone());
    let health_task = fabric::spawn_health_and_healing_worker(state.clone());

    #[cfg(feature = "db-pgwire")]
    let pgwire_task = if let Some(ref addr) = cfg.pgwire_addr {
        Some(
            nexus_db_wire::spawn_pgwire_listener(
                addr,
                state.clone(),
                cfg.wire_require_auth,
                cfg.dev_allow_insecure_http,
            )
            .await
            .with_context(|| format!("Failed binding pgwire listener on '{}'", addr))?,
        )
    } else {
        None
    };
    #[cfg(not(feature = "db-pgwire"))]
    let pgwire_task: Option<tokio::task::JoinHandle<()>> = None;

    #[cfg(feature = "db-mysqlwire")]
    let mysqlwire_task = if let Some(ref addr) = cfg.mysqlwire_addr {
        Some(
            nexus_db_wire::spawn_mysqlwire_listener(
                addr,
                state.clone(),
                cfg.wire_require_auth,
                cfg.dev_allow_insecure_http,
            )
            .await
            .with_context(|| format!("Failed binding mysqlwire listener on '{}'", addr))?,
        )
    } else {
        None
    };
    #[cfg(not(feature = "db-mysqlwire"))]
    let mysqlwire_task: Option<tokio::task::JoinHandle<()>> = None;

    let router = build_daemon_router(state.clone());

    let (server_handle, http_task) = if let (Some(cert_pem), Some(key_pem)) =
        (cfg.tls_cert_pem, cfg.tls_key_pem)
    {
        // Enforce PQ hybrid TLS 1.3 KX (`X25519MLKEM768` / `SECP256R1MLKEM768`) on daemon HTTPS server!
        let _ = build_rustls_provider_for_profile(CryptoProfile::HybridPqStandard).install_default();
        use salvo::conn::rustls::{Keycert, RustlsConfig};
        let tls_cfg = RustlsConfig::new(Keycert::new().cert(cert_pem).key(key_pem));
        let acceptor = salvo::conn::TcpListener::new(state.api_addr.clone())
            .rustls(tls_cfg)
            .bind()
            .await;
        let server = Server::new(acceptor);
        let handle = server.handle();
        let task = tokio::spawn(async move {
            server.serve(router).await;
        });
        (handle, task)
    } else {
        let acceptor = salvo::conn::TcpListener::new(state.api_addr.clone())
            .bind()
            .await;
        let server = Server::new(acceptor);
        let handle = server.handle();
        let task = tokio::spawn(async move {
            server.serve(router).await;
        });
        (handle, task)
    };

    let api_url = format!("{}://{}", api_scheme, state.api_addr);
    Ok(SpawnedDaemonHandle {
        state,
        api_url,
        server_handle,
        http_task,
        mesh_task,
        bootstrap_task,
        reconciler_task,
        health_task,
        overlay_task,
        pgwire_task,
        mysqlwire_task,
    })
}

/// Ensure all genesis bootstrap keys (nodes + operators + signers) from `cluster.json` are
/// committed into OpenRaft's authoritative `key_registry` BEFORE the leader fans out
/// node-authenticated `/mesh/v1/db/wal` RPCs to followers. Never weakens follower key_registry
/// verification — eliminates the virgin-cluster startup window where a client writes milliseconds
/// after initial leader election before `bootstrap_task` finishes its first loop!
pub async fn ensure_leader_bootstrap_keys_committed(st: &Arc<DaemonState>) -> Result<()> {
    let m = st.openraft.raft.metrics().borrow().clone();
    if m.state != openraft::ServerState::Leader {
        return Ok(());
    }
    let boot_keys = build_bootstrap_key_entries(&st.cluster);
    let mut enrolled_any = false;
    let mut max_committed_idx: Option<u64> = None;
    for entry in boot_keys {
        let already = st
            .openraft
            .state_machine
            .read_applied_state()
            .is_ok_and(|(_, s)| s.key_registry.contains_key(&entry.key_id));
        if !already {
            let wr = st
                .openraft
                .raft
                .client_write(NexusRaftCommand::EnrollKey { entry })
                .await
                .map_err(|e| anyhow!("Failed committing genesis bootstrap key in OpenRaft: {}", e))?;
            enrolled_any = true;
            max_committed_idx = Some(
                max_committed_idx
                    .map(|prev| prev.max(wr.log_id.index))
                    .unwrap_or(wr.log_id.index),
            );
        }
    }
    // Wait briefly so followers finish applying the newly committed `EnrollKey` entries into their
    // local `RedbRaftStateMachine` before the leader sends the first `/mesh/v1/db/wal` RPC.
    if enrolled_any {
        if let Some(target_idx) = max_committed_idx {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let metrics = st.openraft.raft.metrics().borrow().clone();
                let applied_ok = metrics
                    .last_applied
                    .map(|id| id.index >= target_idx)
                    .unwrap_or(false);
                if applied_ok {
                    // Brief grace window for follower state-machine apply after commit ack
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        }
    }
    Ok(())
}

/// Start a full `NexusNodeDaemon` process and run until terminated.
pub async fn run_node_daemon(cfg: NodeDaemonConfig) -> Result<()> {
    let handle = spawn_node_daemon(cfg).await?;
    println!(
        "Nexus-IO Daemon '{}' READY | raft_id={} | group={} | mesh={} | raft={} (iroh={}) | api={} | tls={} | require_signed_artifacts={} | backends={:?}",
        handle.state.node_id,
        handle.state.raft_node_id,
        handle.state.group_id,
        handle.state.mesh_addr,
        handle.state.openraft.raft_listen_addr,
        handle.state.openraft.using_iroh_transport,
        handle.api_url,
        handle.state.api_scheme == "https",
        !handle.state.dev_allow_unsigned_artifacts,
        handle
            .state
            .capabilities
            .execution_backends
            .iter()
            .map(|b| format!("{:?}({})", b.backend, b.runtime_name))
            .collect::<Vec<_>>()
    );
    let _ = handle.http_task.await;
    handle.overlay_task.abort();
    handle.health_task.abort();
    handle.reconciler_task.abort();
    handle.bootstrap_task.abort();
    handle.mesh_task.abort();
    #[cfg(feature = "net-vpn")]
    if let Ok(mut g) = handle.state.wg_tunnel.write() {
        if let Some(t) = g.take() {
            t.shutdown();
        }
    }
    let _ = handle.state.openraft.raft.shutdown().await;
    Ok(())
}
