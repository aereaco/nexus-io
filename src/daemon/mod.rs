//! Nexus-IO Node Daemon & Authenticated Versioned Management API (`/api/v1/...`) — Workstream B.
//!
//! Single Authoritative Architecture (B1–B5):
//! - **One Consensus Authority:** Every `NexusNodeDaemon` embeds an OpenRaft 0.9.26 node sharing
//!   `<data_dir>/state.db` (`Arc<redb::Database>`). Under `storage-p2p` + Iroh configuration, peer
//!   consensus runs over encrypted mutual-identity QUIC (`IrohDaemonOpenRaftProtocol` +
//!   `IrohDaemonRaftNetworkFactory`). Legacy `VoterNode` no longer holds independent consensus authority.
//! - **One Replicated Security State:** Key enrollment, rotation, and revocation commit exclusively
//!   through OpenRaft (`EnrollKey`, `BeginKeyRotation`, `RevokePrincipalKey`) and apply atomically
//!   with `last_applied` into `SYS_KEY_REGISTRY` in one `redb::WriteTransaction`.
//! - **Real Consensus-Derived Quorum Freshness:** Leaders verify OpenRaft's native
//!   `metrics.millis_since_quorum_ack` (or `ensure_linearizable` for single-voter clusters);
//!   followers verify BOTH recent verified leader `AppendEntries` contact AND
//!   `last_applied >= last_observed_leader_commit`. Partitioned nodes fail closed (`503`).
//! - **Authentic Follower Forwarding:** Healthy followers forward mutating `/api/v1/*` requests to
//!   the current Raft leader preserving the exact original operator signature, headers, and raw body
//!   (never re-signing as the follower and never consuming the replay nonce on the follower).
//! - **Verify-Before-Store Artifacts & Revoked-Node Framed TCP Blocking:** Artifacts are staged and
//!   verified before touching `CasStore` or `ArtifactCatalog`; framed TCP `CapacityRpc`/`WorkloadRpc`
//!   handlers verify callers strictly against the committed `SYS_KEY_REGISTRY`.
//! - **B4 Conservative 4-State Reconciliation & B5 TLS 1.3:** Persists deployments and host
//!   ownership in `state.db`, never inferring termination from missing processes on restart; supports
//!   encrypted HTTPS/TLS 1.3 (`salvo/rustls`) for `/api/v1/*` and `/mesh/v1/*`.

pub mod client;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::Bytes;
use redb::{Database as RedbDatabase, ReadableTable, TableDefinition};
use salvo::prelude::*;
use salvo::server::ServerHandle;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::artifact::{
    ArtifactManager, ArtifactSignatureEnvelope, DualDigest, PublishLayerInput,
    NEXUS_CONTAINER_ARTIFACT_TYPE, NEXUS_VM_DISK_ARTIFACT_TYPE, NEXUS_VM_DISK_QCOW2_MEDIA_TYPE,
    NEXUS_WASM_ARTIFACT_TYPE, OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_IMAGE_CONFIG_MEDIA_TYPE,
    OCI_IMAGE_LAYER_TAR,
};
use crate::daemon::client::DaemonTlsClientConfig;
use crate::db::Database;
use crate::execution::{
    BackendKind, CellExecutionSpec, EnforcementLevel, EnforcementProfile, ExecutionInstanceReport,
    ExecutionManager, ExecutionStatus, NodeCapabilities,
};
use crate::mesh::consensus::{
    ClockSkewPolicy, ConsensusMode, CoordinationGroup, FencedLease, FencedResourceGuard,
    GenesisAgreementReceipt, GenesisProvisioningOrder, GroupMember, LeaseProposal,
    LeaseResourceSpec, VoterNode,
};
use crate::mesh::openraft_proto::{
    ensure_raft_tables, DurableDeploymentState, NexusRaftCommand, NexusRaftNode, NexusRaftResponse,
    OpenRaftDaemonHandle, QuorumFreshnessStatus,
};
use crate::mesh::resources::{
    NodeAdvertisement, NodeCapacityAuthority, NodeCapacityCeiling, NodeReservation,
    ResourceMeshCrdt,
};
use crate::mesh::transport::{
    serve_framed_fabric_node_listener_with_security, CapacityRpc, ConsensusTransportConfig,
    FramedPeerTransport, MeshConsensusClient, ServerTransportLimits, SignedCapacityRequest,
    SignedWorkloadRequest, WireReleaseProof, WireResponse, WorkloadRpc, MAX_RPC_FRAME_BYTES,
};
use crate::registry::REGISTRY_BUCKET;
use crate::security::{
    assert_no_private_key_fields, ensure_security_tables, now_ms, write_public_json_file,
    ApiAuthError, ApiSignatureHeaders, ArtifactSignerPublicDescriptor, ArtifactSignerScope,
    DurableSecurityStore, KeyRegistryEntry, NodeLocalIdentity, NodePublicDescriptor,
    OperatorLocalIdentity, OperatorPublicDescriptor, OperatorRole, PrincipalKind,
    VerifiedOperatorPrincipal, DEFAULT_SENSITIVE_OP_MAX_STALE_MS, HEADER_NEXUS_KEY_ID,
    HEADER_NEXUS_NONCE, HEADER_NEXUS_SIGNATURE, HEADER_NEXUS_TIMESTAMP,
};
use crate::storage::{BlobBridge, CasStore};

const MAX_API_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Host-local persisted workload ownership table in `<data_dir>/state.db` (distinct from
/// replicated desired state so a restarting host never confuses desired vs. locally owned state).
const SYS_HOST_OWNERSHIP: TableDefinition<&str, &[u8]> =
    TableDefinition::new("sys_host_ownership");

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
        CoordinationGroup::now_ms(),
        &signing_admin.ed25519_privkey,
    )?;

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
    pub allowed_registries: Vec<String>,
    /// Maximum staleness allowed for real OpenRaft quorum freshness before failing closed (`503`).
    pub freshness_max_stale_ms: u64,
    /// Optional TLS 1.3 server certificate PEM (enables HTTPS on `/api/v1/*` and `/mesh/v1/*`).
    pub tls_cert_pem: Option<Vec<u8>>,
    /// Optional TLS 1.3 server private key PEM.
    pub tls_key_pem: Option<Vec<u8>>,
    /// Optional trusted CA/pinned certificate PEM for outgoing HTTPS peer/leader-forwarding calls.
    pub tls_ca_pem: Option<Vec<u8>>,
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
            allowed_registries: vec!["ghcr.io".to_string()],
            freshness_max_stale_ms: DEFAULT_SENSITIVE_OP_MAX_STALE_MS,
            tls_cert_pem: None,
            tls_key_pem: None,
            tls_ca_pem: None,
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
    pub lease: FencedLease,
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
    pub genesis_receipt: GenesisAgreementReceipt,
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
    pub require_hard_isolated: bool,
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_lease_ttl")]
    pub lease_ttl_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollKeyRequest {
    pub key_id: String,
    pub principal_kind: PrincipalKind,
    pub org_id: String,
    pub pubkey_b64: String,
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
    pub new_operator_role: Option<OperatorRole>,
    #[serde(default)]
    pub new_artifact_scope: Option<ArtifactSignerScope>,
    #[serde(default)]
    pub new_iroh_endpoint_id: Option<String>,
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
    pub voter: Arc<VoterNode>,
    pub guard: Arc<FencedResourceGuard>,
    pub authority: Arc<NodeCapacityAuthority>,
    pub cas: Arc<CasStore>,
    pub artifacts: Arc<ArtifactManager>,
    pub execution: Arc<ExecutionManager>,
    pub capabilities: NodeCapabilities,
    pub mesh_client: Arc<MeshConsensusClient<FramedPeerTransport>>,
    pub peer_ids: Vec<String>,
    pub coord: Mutex<Option<CoordinationGroup>>,
    pub crdt: Mutex<ResourceMeshCrdt>,
    pub deployments: Mutex<HashMap<(String, String), DeployedCellRecord>>,
}

impl DaemonState {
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
        let now = CoordinationGroup::now_ms();
        let reserved = self.authority.reserved_capacity_now().await?;
        let avail_cpu = self.cpu_cores.saturating_sub(reserved.cpu_cores);
        let avail_ram = self.ram_mb.saturating_sub(reserved.ram_mb);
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
            cas_storage_gb: 100,
            verified_local_cas_cids: vec![],
            advertised_cas_cids: vec![],
            gpus: vec![],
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

    /// Lazily bootstrap a verified `CoordinationGroup` for capacity/workload lease proofs.
    pub async fn ensure_coordinator_ready(&self) -> Result<()> {
        let mut guard = self.coord.lock().await;
        if guard.is_some() {
            return Ok(());
        }
        let mut receipts = Vec::new();
        let node_kid = self.current_node_key_id();
        let node_sk = self.current_privkey();
        for entry in self.cluster.nodes.values() {
            if entry.node_id == self.node_id {
                receipts.push(self.voter.genesis_agreement_receipt(&self.group_id).await?);
            } else {
                let url = self.peer_api_url(&entry.api_addr);
                let (st_code, val) = client::daemon_api_json_signed_tls(
                    "GET",
                    &url,
                    "/mesh/v1/capabilities",
                    None,
                    &node_kid,
                    &node_sk,
                    self.tls_client.as_ref(),
                )
                .await
                .with_context(|| {
                    format!("Failed querying peer '{}' capabilities", entry.node_id)
                })?;
                if st_code != 200 {
                    anyhow::bail!(
                        "Peer '{}' capabilities returned HTTP {}: {}",
                        entry.node_id,
                        st_code,
                        val
                    );
                }
                let cap: NodeCapabilitiesResponse = serde_json::from_value(val)?;
                receipts.push(cap.genesis_receipt);
            }
        }
        let (mut coord, _) = CoordinationGroup::open_durable_with_verified_genesis(
            Arc::new(Database::open_mem()),
            &self.cluster.genesis_order,
            &receipts,
        )
        .await?;
        self.mesh_client
            .prepare_term_for_coordinator(&mut coord, &self.peer_ids, &self.node_id)
            .await?;
        *guard = Some(coord);
        Ok(())
    }

    /// Poll all peers' node-authenticated `/mesh/v1/capabilities` and merge verified signed
    /// advertisements into our local `ResourceMeshCrdt`.
    pub async fn refresh_mesh_crdt(&self) -> Result<Vec<NodeCapabilitiesResponse>> {
        self.ensure_coordinator_ready().await?;
        let mut all_caps = Vec::new();
        let now = CoordinationGroup::now_ms();
        let coord_guard = self.coord.lock().await;
        let coord = coord_guard
            .as_ref()
            .ok_or_else(|| anyhow!("Coordinator not initialized"))?;
        let mut crdt = self.crdt.lock().await;
        let node_kid = self.current_node_key_id();
        let node_sk = self.current_privkey();

        for entry in self.cluster.nodes.values() {
            if entry.node_id == self.node_id {
                let adv = self.signed_advertisement().await?;
                let reserved = self.authority.reserved_capacity_now().await?;
                let genesis_receipt = self.voter.genesis_agreement_receipt(&self.group_id).await?;
                crdt.merge_advertisement(adv.clone(), coord, now)?;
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
                    genesis_receipt,
                });
            } else {
                let url = self.peer_api_url(&entry.api_addr);
                if let Ok((200, val)) = client::daemon_api_json_signed_tls(
                    "GET",
                    &url,
                    "/mesh/v1/capabilities",
                    None,
                    &node_kid,
                    &node_sk,
                    self.tls_client.as_ref(),
                )
                .await
                {
                    if let Ok(cap_resp) = serde_json::from_value::<NodeCapabilitiesResponse>(val) {
                        let _ = crdt.merge_advertisement(
                            cap_resp.signed_advertisement.clone(),
                            coord,
                            now,
                        );
                        all_caps.push(cap_resp);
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

fn parse_backend_kind(raw: &str) -> Result<BackendKind> {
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

fn extract_sig_headers(req: &Request) -> std::result::Result<ApiSignatureHeaders, ApiAuthError> {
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
    Ok(ApiSignatureHeaders {
        key_id,
        timestamp_ms,
        nonce,
        signature,
    })
}

fn render_auth_error(res: &mut Response, err: ApiAuthError) {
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
async fn maybe_forward_mutation_to_leader(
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
            let leader_entry = st.raft_members_by_id.get(&leader_id).ok_or_else(|| {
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

async fn authenticate_operator(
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

async fn authenticate_node_peer(
    req: &mut Request,
    st: &Arc<DaemonState>,
    res: &mut Response,
) -> Option<(String, Vec<u8>)> {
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
    match (
        st.authority.reserved_capacity_now().await,
        st.signed_advertisement().await,
        st.voter.genesis_agreement_receipt(&st.group_id).await,
    ) {
        (Ok(reserved), Ok(signed_advertisement), Ok(genesis_receipt)) => {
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
                genesis_receipt,
            }));
        }
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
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
    if authenticate_node_peer(req, &st, res).await.is_none() {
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
            let active_cells: Vec<DeployedCellRecord> =
                st.deployments.lock().await.values().cloned().collect();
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
    let new_entry = match existing.principal_kind {
        PrincipalKind::Node => KeyRegistryEntry::new_node(
            payload.new_key_id.clone(),
            existing.org_id.clone(),
            payload.new_pubkey_b64.clone(),
        )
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
        ),
        PrincipalKind::ArtifactSigner => KeyRegistryEntry::new_artifact_signer(
            payload.new_key_id.clone(),
            existing.org_id.clone(),
            payload.new_pubkey_b64.clone(),
            payload
                .new_artifact_scope
                .or(existing.artifact_scope)
                .unwrap_or_default(),
        ),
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

#[handler]
async fn mesh_replicate_artifact(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_, raw_body)) = authenticate_node_peer(req, &st, res).await else {
        return;
    };
    handle_publish_artifact_body(&st, &raw_body, res).await;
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
    let Some((_, raw_body)) =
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
    match deploy_cell_orchestrated(&st, payload).await {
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
) -> Result<serde_json::Value> {
    let backend = parse_backend_kind(&req.backend)?;
    let min_enforcement = if req.require_hard_isolated {
        Some(EnforcementProfile {
            isolation: EnforcementLevel::HardIsolated,
            ..Default::default()
        })
    } else {
        None
    };

    // 1. Refresh live CRDT capabilities across all nodes in the mesh.
    let live_nodes = st.refresh_mesh_crdt().await?;

    // 2. Select best eligible target node.
    let mut candidates: Vec<&NodeCapabilitiesResponse> = live_nodes
        .iter()
        .filter(|n| {
            n.capabilities
                .supports_backend(backend, min_enforcement.as_ref())
                && n.capabilities.slot_capacity_for(backend) >= 1
                && n.signed_advertisement.available_cpu_cores >= req.cpu_cores
                && n.signed_advertisement.available_ram_mb >= req.ram_mb
        })
        .collect();
    candidates.sort_by(|a, b| {
        b.signed_advertisement
            .available_cpu_cores
            .cmp(&a.signed_advertisement.available_cpu_cores)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    let target = candidates.first().ok_or_else(|| {
        anyhow!(
            "No eligible node in mesh '{}' supports backend {:?} (hard_isolated={}, cpu>={}, ram>={}MB)",
            st.group_id,
            backend,
            req.require_hard_isolated,
            req.cpu_cores,
            req.ram_mb
        )
    })?;
    let target_node_id = target.node_id.clone();
    let target_adv = target.signed_advertisement.clone();

    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();

    // 3. Replicate verified artifact to target node's local CAS over node-authenticated `/mesh/v1/artifacts/replicate`!
    let target_api_url = st.peer_api_url(&target.api_addr);
    let (pub_status, pub_resp) = client::daemon_api_json_signed_tls(
        "POST",
        &target_api_url,
        "/mesh/v1/artifacts/replicate",
        Some(&serde_json::json!({
            "backend": backend.canonical_tag(),
            "reference": req.artifact_reference,
            "data_b64": req.artifact_b64,
            "provenance": req.artifact_provenance
        })),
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

    // 4. Commit authoritative reservation & durable dispatch intent in OpenRaft FIRST!
    let workload_id = format!("wl-{}-{}", req.cell_id, req.replica_id);
    let resource_key = format!("cell:{}:{}", req.cell_id, req.replica_id);
    let raft_res = st
        .openraft
        .raft
        .client_write(NexusRaftCommand::ScheduleAndReserveWorkload {
            request_id: format!("deploy-{}-{}", workload_id, uuid::Uuid::new_v4().simple()),
            workload_id: workload_id.clone(),
            cell_id: req.cell_id.clone(),
            replica_id: req.replica_id.clone(),
            target_node_id: target_node_id.clone(),
            resource_key: resource_key.clone(),
            cpu_cores: req.cpu_cores,
            ram_mb: req.ram_mb,
            backend_tag: backend.canonical_tag().to_string(),
        })
        .await
        .map_err(|e| anyhow!("OpenRaft ScheduleAndReserveWorkload failed: {}", e))?;
    let fencing_epoch_from_raft = match raft_res.data {
        NexusRaftResponse::Reserved { fencing_epoch, .. } => fencing_epoch,
        NexusRaftResponse::Rejected { reason } => {
            anyhow::bail!("OpenRaft rejected reservation: {}", reason)
        }
        other => anyhow::bail!("Unexpected OpenRaft reservation response: {:?}", other),
    };

    // 5. Remote CapacityRpc::TryHold on target node over framed TCP!
    let mut backend_slots = BTreeMap::new();
    backend_slots.insert(backend, 1);
    let reservation = NodeReservation {
        cpu_cores: req.cpu_cores,
        ram_mb: req.ram_mb,
        gpu_vram_mb: 0,
        wasm_slots: if backend == BackendKind::Wasm { 1 } else { 0 },
        backend_slots: backend_slots.clone(),
    };

    let epoch = {
        let c = st.coord.lock().await;
        c.as_ref().map(|g| g.membership_epoch).unwrap_or(1)
    };
    let hold_req = SignedCapacityRequest::sign(
        &st.group_id,
        epoch,
        &st.node_id,
        format!("op-hold-{}-{}", workload_id, uuid::Uuid::new_v4().simple()),
        CapacityRpc::TryHold {
            workload_id: workload_id.clone(),
            resource_key: resource_key.clone(),
            advertisement: target_adv,
            requested: reservation,
            hold_ttl_ms: 15_000,
        },
        &node_sk,
    )?;
    let hold_record = match st
        .mesh_client
        .send_capacity_rpc(&target_node_id, hold_req)
        .await?
    {
        WireResponse::ReservationOk { record } => record,
        other => anyhow::bail!("Remote TryHold on '{}' failed: {:?}", target_node_id, other),
    };

    // 6. Issue host-fenced lease bound to the OpenRaft fencing epoch.
    let now = CoordinationGroup::now_ms();
    let lease = {
        let mut c = st.coord.lock().await;
        let coord = c
            .as_mut()
            .ok_or_else(|| anyhow!("Coordinator not initialized"))?;
        let next_epoch = coord
            .active_leases
            .get(&resource_key)
            .map(|l| l.fencing_epoch)
            .unwrap_or(0)
            .saturating_add(1)
            .max(fencing_epoch_from_raft);
        let proposal = LeaseProposal {
            lease_id: format!("lease-{}", uuid::Uuid::new_v4().simple()),
            group_id: st.group_id.clone(),
            resource_key: resource_key.clone(),
            holder_node_id: target_node_id.clone(),
            workload_id: workload_id.clone(),
            fencing_epoch: next_epoch,
            issued_at_ms: now,
            expires_at_ms: now.saturating_add(req.lease_ttl_ms),
            requested_resources: Some(LeaseResourceSpec {
                reservation_key: hold_record.reservation_key,
                cpu_cores: req.cpu_cores,
                ram_mb: req.ram_mb,
                gpu_vram_mb: 0,
                wasm_slots: if backend == BackendKind::Wasm { 1 } else { 0 },
                backend_slots,
            }),
        };
        st.mesh_client
            .propose_and_commit_lease_with_quorum(coord, &st.peer_ids, &st.node_id, &proposal, now)
            .await?
    };

    // 7. Remote CapacityRpc::BindLease on target node!
    let bind_req = SignedCapacityRequest::sign(
        &st.group_id,
        epoch,
        &st.node_id,
        format!("op-bind-{}-{}", workload_id, uuid::Uuid::new_v4().simple()),
        CapacityRpc::BindLease {
            lease: lease.clone(),
        },
        &node_sk,
    )?;
    match st
        .mesh_client
        .send_capacity_rpc(&target_node_id, bind_req)
        .await?
    {
        WireResponse::ReservationOk { .. } => {}
        other => anyhow::bail!(
            "Remote BindLease on '{}' failed: {:?}",
            target_node_id,
            other
        ),
    }

    // 8. Remote WorkloadRpc::Launch on target node!
    let exec_spec = CellExecutionSpec {
        cell_id: req.cell_id.clone(),
        replica_id: req.replica_id.clone(),
        instance_id: format!("inst-{}-{}", req.cell_id, uuid::Uuid::new_v4().simple()),
        workload_id: workload_id.clone(),
        backend,
        artifact_cid: artifact_cid.clone(),
        artifact_media_type,
        resource_key: resource_key.clone(),
        cpu_cores: req.cpu_cores,
        ram_mb: req.ram_mb,
        gpu_vram_mb: 0,
        entrypoint: req.entrypoint,
        args: req.args,
        env: req.env,
    };
    let launch_req = SignedWorkloadRequest::sign(
        &st.group_id,
        epoch,
        &st.node_id,
        format!(
            "op-launch-{}-{}",
            workload_id,
            uuid::Uuid::new_v4().simple()
        ),
        WorkloadRpc::Launch {
            spec: exec_spec,
            lease: lease.clone(),
        },
        &node_sk,
    )?;
    let report: ExecutionInstanceReport = match st
        .mesh_client
        .send_workload_rpc(&target_node_id, launch_req)
        .await?
    {
        WireResponse::WorkloadOk { report } => report,
        other => anyhow::bail!(
            "Remote WorkloadRpc::Launch on '{}' failed: {:?}",
            target_node_id,
            other
        ),
    };

    // 9. Commit durable deployment record into OpenRaft (`state.db`) + local cache!
    let durable_dep = DurableDeploymentState {
        cell_id: req.cell_id.clone(),
        replica_id: req.replica_id.clone(),
        workload_id: workload_id.clone(),
        target_node_id: target_node_id.clone(),
        backend_tag: backend.canonical_tag().to_string(),
        resource_key: resource_key.clone(),
        artifact_cid: artifact_cid.clone(),
        fencing_epoch: fencing_epoch_from_raft,
        lease_id: lease.lease_id.clone(),
        cpu_cores: req.cpu_cores,
        ram_mb: req.ram_mb,
        desired_running: true,
        recorded_at_ms: now_ms(),
    };
    let _ = st
        .openraft
        .raft
        .client_write(NexusRaftCommand::UpsertDeployment {
            record: durable_dep,
        })
        .await;

    if target_node_id == st.node_id {
        let _ = st
            .record_host_ownership(HostOwnershipRecord {
                cell_id: req.cell_id.clone(),
                replica_id: req.replica_id.clone(),
                workload_id: workload_id.clone(),
                backend,
                resource_key: resource_key.clone(),
                fencing_epoch: fencing_epoch_from_raft,
                lease_id: lease.lease_id.clone(),
                artifact_cid: artifact_cid.clone(),
                confirmed_terminated: false,
                stop_attestation_digest: None,
                updated_at_ms: now_ms(),
            })
            .await;
    }

    st.deployments.lock().await.insert(
        (req.cell_id.clone(), req.replica_id.clone()),
        DeployedCellRecord {
            cell_id: req.cell_id.clone(),
            replica_id: req.replica_id.clone(),
            workload_id,
            target_node_id: target_node_id.clone(),
            backend,
            resource_key,
            artifact_cid: artifact_cid.clone(),
            lease: lease.clone(),
        },
    );

    Ok(serde_json::json!({
        "ok": true,
        "cell_id": req.cell_id,
        "replica_id": req.replica_id,
        "target_node_id": target_node_id,
        "backend": backend,
        "artifact_cid": artifact_cid,
        "lease_id": lease.lease_id,
        "fencing_epoch": lease.fencing_epoch,
        "report": report
    }))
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
    let record = st
        .deployments
        .lock()
        .await
        .get(&(cell_id.clone(), replica_id.clone()))
        .cloned();
    let Some(rec) = record else {
        // Fallback to durable OpenRaft committed state so inspect works even after restart!
        let k = format!("{}:{}", cell_id, replica_id);
        if let Ok((_, applied)) = st.openraft.state_machine.read_applied_state() {
            if let Some(d) = applied.deployments.get(&k) {
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "target_node_id": d.target_node_id,
                    "backend": d.backend_tag,
                    "durable_state": d
                })));
                return;
            }
        }
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Cell ({}, {}) not found", cell_id, replica_id)
        })));
        return;
    };
    let epoch = st
        .coord
        .lock()
        .await
        .as_ref()
        .map(|g| g.membership_epoch)
        .unwrap_or(1);
    let inspect_req = match SignedWorkloadRequest::sign(
        &st.group_id,
        epoch,
        &st.node_id,
        format!("op-inspect-{}", uuid::Uuid::new_v4().simple()),
        WorkloadRpc::Inspect {
            backend: rec.backend,
            cell_id,
            replica_id,
        },
        &st.current_privkey(),
    ) {
        Ok(r) => r,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match st
        .mesh_client
        .send_workload_rpc(&rec.target_node_id, inspect_req)
        .await
    {
        Ok(WireResponse::WorkloadInspectOk { report }) => {
            res.render(Json(serde_json::json!({
                "ok": true,
                "target_node_id": rec.target_node_id,
                "backend": rec.backend,
                "report": report
            })));
        }
        Ok(other) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": format!("{:?}", other) })));
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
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
    if authenticate_operator(req, &st, OperatorRole::Deployer, true, res)
        .await
        .is_none()
    {
        return;
    }
    let cell_id = req.param::<String>("cell_id").unwrap_or_default();
    let replica_id = req
        .param::<String>("replica_id")
        .unwrap_or_else(|| "r0".to_string());
    let record = st
        .deployments
        .lock()
        .await
        .get(&(cell_id.clone(), replica_id.clone()))
        .cloned();
    let Some(rec) = record else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Cell ({}, {}) not found", cell_id, replica_id)
        })));
        return;
    };
    let epoch = st
        .coord
        .lock()
        .await
        .as_ref()
        .map(|g| g.membership_epoch)
        .unwrap_or(1);
    let node_sk = st.current_privkey();

    let term_req = match SignedWorkloadRequest::sign(
        &st.group_id,
        epoch,
        &st.node_id,
        format!("op-term-{}", uuid::Uuid::new_v4().simple()),
        WorkloadRpc::Terminate {
            backend: rec.backend,
            cell_id: cell_id.clone(),
            replica_id: replica_id.clone(),
            lease: rec.lease.clone(),
        },
        &node_sk,
    ) {
        Ok(r) => r,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let (report, stop_attestation) = match st
        .mesh_client
        .send_workload_rpc(&rec.target_node_id, term_req)
        .await
    {
        Ok(WireResponse::WorkloadTerminatedOk {
            report,
            stop_attestation,
        }) => (report, stop_attestation),
        Ok(other) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": format!("{:?}", other) })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let stop_digest = format!(
        "blake3:{}",
        blake3::hash(
            serde_json::to_vec(&stop_attestation)
                .unwrap_or_default()
                .as_slice()
        )
        .to_hex()
    );

    let rel_req = match SignedCapacityRequest::sign(
        &st.group_id,
        epoch,
        &st.node_id,
        format!("op-rel-{}", uuid::Uuid::new_v4().simple()),
        CapacityRpc::Release {
            workload_id: rec.workload_id.clone(),
            proof: WireReleaseProof::HostExecutionStopped {
                attestation: stop_attestation,
            },
        },
        &node_sk,
    ) {
        Ok(r) => r,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let capacity_reclaimed = match st
        .mesh_client
        .send_capacity_rpc(&rec.target_node_id, rel_req)
        .await
    {
        Ok(WireResponse::ReleasedOk { released }) => released,
        Ok(other) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({
                "error": format!("Capacity release failed: {:?}", other)
            })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    // Commit ConfirmRelease + RemoveDeployment in OpenRaft!
    let _ = st
        .openraft
        .raft
        .client_write(NexusRaftCommand::ConfirmRelease {
            workload_id: rec.workload_id.clone(),
            resource_key: rec.resource_key.clone(),
            expected_fencing_epoch: rec.lease.fencing_epoch,
            stop_attestation_digest: stop_digest.clone(),
        })
        .await;
    let _ = st
        .openraft
        .raft
        .client_write(NexusRaftCommand::RemoveDeployment {
            cell_id: cell_id.clone(),
            replica_id: replica_id.clone(),
        })
        .await;

    if rec.target_node_id == st.node_id {
        let _ = st
            .record_host_ownership(HostOwnershipRecord {
                cell_id: cell_id.clone(),
                replica_id: replica_id.clone(),
                workload_id: rec.workload_id.clone(),
                backend: rec.backend,
                resource_key: rec.resource_key.clone(),
                fencing_epoch: rec.lease.fencing_epoch,
                lease_id: rec.lease.lease_id.clone(),
                artifact_cid: rec.artifact_cid.clone(),
                confirmed_terminated: true,
                stop_attestation_digest: Some(stop_digest),
                updated_at_ms: now_ms(),
            })
            .await;
    }

    st.deployments
        .lock()
        .await
        .remove(&(cell_id, replica_id));

    res.render(Json(serde_json::json!({
        "ok": true,
        "target_node_id": rec.target_node_id,
        "capacity_reclaimed": capacity_reclaimed,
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
}

impl SpawnedDaemonHandle {
    pub async fn shutdown(self) {
        self.bootstrap_task.abort();
        self.server_handle
            .stop_graceful(Some(Duration::from_millis(200)));
        let _ = tokio::time::timeout(Duration::from_secs(2), self.http_task).await;
        self.mesh_task.abort();
        self.state.openraft.shutdown_in_place().await;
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
        .push(Router::with_path("/api/v1/health").get(api_health))
        .push(Router::with_path("/api/v1/node/capabilities").get(api_node_capabilities))
        .push(Router::with_path("/api/v1/node/reconciliation").get(api_node_reconciliation))
        .push(Router::with_path("/api/v1/mesh/status").get(api_mesh_status))
        .push(Router::with_path("/api/v1/keys").get(api_list_keys))
        .push(Router::with_path("/api/v1/keys/enroll").post(api_enroll_key))
        .push(Router::with_path("/api/v1/keys/rotate").post(api_rotate_key))
        .push(Router::with_path("/api/v1/keys/revoke").post(api_revoke_key))
        .push(Router::with_path("/api/v1/artifacts/publish").post(api_publish_artifact))
        .push(Router::with_path("/api/v1/cells/deploy").post(api_deploy_cell))
        .push(
            Router::with_path("/api/v1/cells/{cell_id}/{replica_id}")
                .get(api_inspect_cell)
                .delete(api_terminate_cell),
        )
        .push(Router::with_path("/mesh/v1/capabilities").get(mesh_node_capabilities))
        .push(Router::with_path("/mesh/v1/artifacts/replicate").post(mesh_replicate_artifact))
}

fn ensure_host_ownership_table(db: &RedbDatabase) -> Result<()> {
    let wt = db.begin_write()?;
    {
        let _ = wt.open_table(SYS_HOST_OWNERSHIP)?;
    }
    wt.commit()?;
    Ok(())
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
        entries.push(KeyRegistryEntry::new_operator(
            op.key_id.clone(),
            op.org_id.clone(),
            op.ed25519_pubkey.clone(),
            op.role,
        ));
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
        entries.push(KeyRegistryEntry::new_artifact_signer(
            sp.key_id.clone(),
            sp.org_id.clone(),
            sp.ed25519_pubkey.clone(),
            sp.scope.clone(),
        ));
    }
    entries
}

/// Boot and spawn a live `NexusNodeDaemon` with OpenRaft as the single consensus authority.
pub async fn spawn_node_daemon(cfg: NodeDaemonConfig) -> Result<SpawnedDaemonHandle> {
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
    ensure_host_ownership_table(&state_db)?;

    let security = Arc::new(DurableSecurityStore::new(state_db.clone())?);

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

    // Background OpenRaft cluster bootstrap (on node with lowest raft_node_id only):
    // - On virgin cluster boot, initializes OpenRaft membership & commits all initial keys via
    //   `NexusRaftCommand::EnrollKey` so every node shares ONE committed replicated key registry.
    // - On restart, `is_initialized()` is already true and this task exits immediately!
    let min_raft_id = raft_members_by_id.keys().copied().min().unwrap_or(1);
    let boot_raft = openraft.raft.clone();
    let boot_node_id = node_entry.raft_node_id;
    let boot_nodes = initial_raft_nodes.clone();
    let boot_keys = bootstrap_keys.clone();
    let bootstrap_task = tokio::spawn(async move {
        if boot_node_id != min_raft_id {
            return;
        }
        // Wait briefly for peer nodes to bind their Raft listeners on multi-node startup.
        for _ in 0..60 {
            if boot_raft.is_initialized().await.unwrap_or(false) {
                break;
            }
            match boot_raft.initialize(boot_nodes.clone()).await {
                Ok(()) => break,
                Err(_) => tokio::time::sleep(Duration::from_millis(150)).await,
            }
        }
        // Wait until a leader is elected, then if we are the leader and haven't committed keys yet,
        // commit every bootstrap key through OpenRaft!
        for _ in 0..100 {
            let m = boot_raft.metrics().borrow().clone();
            if m.state == openraft::ServerState::Leader {
                for entry in &boot_keys {
                    let _ = boot_raft
                        .client_write(NexusRaftCommand::EnrollKey {
                            entry: entry.clone(),
                        })
                        .await;
                }
                break;
            }
            if m.current_leader.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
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

    let cas_dir = cfg.data_dir.join("cas");
    let db = Arc::new(Database::open_mem());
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
            let ctr = crate::execution::container::ContainerExecutionBackend::probe_host(
                cfg.data_dir.join("containers"),
                Some(artifacts.clone()),
            )?;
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
            let vm = crate::execution::vm::QemuVmExecutionBackend::probe_host(
                cfg.data_dir.join("vms"),
                Some(artifacts.clone()),
            )?;
            exec_mgr.register_backend(Arc::new(vm));
            slot_caps.insert(BackendKind::Vm, cfg.vm_slots.max(1));
        }
        #[cfg(not(feature = "exec-vm"))]
        anyhow::bail!("--vm requested, but this nexus binary was compiled without `exec-vm`");
    }

    let capabilities = exec_mgr.node_capabilities(slot_caps.clone());
    let has_any_backend = !capabilities.execution_backends.is_empty();
    let execution = Arc::new(exec_mgr);

    let mut ops = HashMap::new();
    ops.insert(cluster.operator_id.clone(), cluster.operator_pubkey.clone());
    let voter = Arc::new(
        VoterNode::new(
            node_entry.node_id.clone(),
            local_id.ed25519_privkey.clone(),
            db.clone(),
        )
        .with_authorized_operators(ops),
    );
    let guard = Arc::new(
        FencedResourceGuard::new(db.clone())
            .with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0)),
    );
    voter.provision_genesis_signed(&cluster.genesis_order).await?;

    let authority = Arc::new(
        NodeCapacityAuthority::new(
            node_entry.node_id.clone(),
            db,
            NodeCapacityCeiling {
                max_cpu_cores: cfg.cpu_cores,
                max_ram_mb: cfg.ram_mb,
                max_gpu_vram_mb: 0,
                max_wasm_slots: slot_caps.get(&BackendKind::Wasm).copied().unwrap_or(0),
                max_backend_slots: slot_caps,
            },
        )
        .with_trusted_host_from_voter(&voter, &cluster.group_id, 1)
        .await?
        .with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0)),
    );

    let mut peer_addrs = HashMap::new();
    let mut peer_ids = Vec::new();
    for (nid, entry) in &cluster.nodes {
        peer_ids.push(nid.clone());
        peer_addrs.insert(nid.clone(), entry.mesh_addr.clone());
    }
    let mesh_client = Arc::new(MeshConsensusClient::new(
        Arc::new(FramedPeerTransport::new(
            peer_addrs,
            Duration::from_secs(10),
            MAX_RPC_FRAME_BYTES,
            16,
        )),
        ConsensusTransportConfig::default(),
    ));

    // Mount framed fabric listener WITH committed `DurableSecurityStore` enforcement (B3)!
    let mesh_listener = TcpListener::bind(&node_entry.mesh_addr)
        .await
        .with_context(|| format!("Failed binding mesh listener on {}", node_entry.mesh_addr))?;
    let v_clone = voter.clone();
    let g_clone = guard.clone();
    let a_clone = authority.clone();
    let e_clone = if has_any_backend {
        Some(execution.clone())
    } else {
        None
    };
    let c_clone = Some(cas.clone());
    let sec_clone = Some(security.clone());
    let mesh_task = tokio::spawn(async move {
        serve_framed_fabric_node_listener_with_security(
            mesh_listener,
            v_clone,
            g_clone,
            Some(a_clone),
            e_clone,
            c_clone,
            sec_clone,
            ServerTransportLimits::default(),
        )
        .await;
    });

    let use_tls = cfg.tls_cert_pem.is_some() && cfg.tls_key_pem.is_some();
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

    let freshness_max_stale_ms = if cfg.freshness_max_stale_ms == 0 {
        DEFAULT_SENSITIVE_OP_MAX_STALE_MS
    } else {
        cfg.freshness_max_stale_ms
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
        voter,
        guard,
        authority,
        cas,
        artifacts,
        execution,
        capabilities: capabilities.clone(),
        mesh_client,
        peer_ids,
        coord: Mutex::new(None),
        crdt: Mutex::new(ResourceMeshCrdt::new()),
        deployments: Mutex::new(HashMap::new()),
    });

    let router = build_daemon_router(state.clone());

    let (server_handle, http_task) = if let (Some(cert_pem), Some(key_pem)) =
        (cfg.tls_cert_pem, cfg.tls_key_pem)
    {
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
    })
}

/// Start a full `NexusNodeDaemon` process and run until terminated.
pub async fn run_node_daemon(cfg: NodeDaemonConfig) -> Result<()> {
    let handle = spawn_node_daemon(cfg).await?;
    println!(
        "Nexus-IO Daemon '{}' READY | raft_id={} | group={} | mesh={} | raft={} (iroh={}) | api={} | require_signed_artifacts={} | backends={:?}",
        handle.state.node_id,
        handle.state.raft_node_id,
        handle.state.group_id,
        handle.state.mesh_addr,
        handle.state.openraft.raft_listen_addr,
        handle.state.openraft.using_iroh_transport,
        handle.api_url,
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
    handle.bootstrap_task.abort();
    handle.mesh_task.abort();
    let _ = handle.state.openraft.raft.shutdown().await;
    Ok(())
}
