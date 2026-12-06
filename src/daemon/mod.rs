//! Nexus-IO Node Daemon & Authenticated Versioned Management API (`/api/v1/...`) — Step 3B + Workstream A.
//!
//! Architectural separation:
//! - `NexusNodeDaemon` owns per-node private identity (`<data_dir>/identity.json`, never in `cluster.json`),
//!   durable `redb` security store (`<data_dir>/state.db` for key registry, rotation/revocation, durable
//!   replay protection, and quorum freshness), `VoterNode`, `FencedResourceGuard`, `NodeCapacityAuthority`,
//!   `CasStore`, `ArtifactManager` (fail-closed scoped provenance trust by default), `ExecutionManager`,
//!   live mesh coordination, and framed fabric RPC listener.
//! - Every `/api/v1/*` management endpoint requires an Ed25519-signed `PrincipalKind::Operator` request
//!   bound to `(method, path, query, sha256(body), key_id, timestamp, nonce)` with RBAC role enforcement
//!   (`ReadOnly`, `Deployer`, `ClusterAdmin`) and durable `redb` replay protection.
//! - Internal node-to-node HTTP endpoints (`/mesh/v1/*`) strictly require `PrincipalKind::Node` signatures
//!   and reject operator/artifact-signer keys.

pub mod client;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::Bytes;
use salvo::prelude::*;
use salvo::server::ServerHandle;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::artifact::{
    ArtifactManager, ArtifactSignatureEnvelope, DualDigest, PublishLayerInput,
    NEXUS_CONTAINER_ARTIFACT_TYPE, NEXUS_VM_DISK_ARTIFACT_TYPE, NEXUS_VM_DISK_QCOW2_MEDIA_TYPE,
    NEXUS_WASM_ARTIFACT_TYPE, OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_IMAGE_CONFIG_MEDIA_TYPE,
    OCI_IMAGE_LAYER_TAR,
};
use crate::db::Database;
use crate::execution::{
    BackendKind, CellExecutionSpec, EnforcementLevel, EnforcementProfile, ExecutionInstanceReport,
    ExecutionManager, NodeCapabilities,
};
use crate::mesh::consensus::{
    ClockSkewPolicy, ConsensusMode, CoordinationGroup, FencedLease, FencedResourceGuard,
    GenesisAgreementReceipt, GenesisProvisioningOrder, GroupMember, LeaseProposal,
    LeaseResourceSpec, VoterNode,
};
use crate::mesh::resources::{
    NodeAdvertisement, NodeCapacityAuthority, NodeCapacityCeiling, NodeReservation,
    ResourceMeshCrdt,
};
use crate::mesh::transport::{
    serve_framed_fabric_node_listener, CapacityRpc, ConsensusTransportConfig, FramedPeerTransport,
    MeshConsensusClient, ServerTransportLimits, SignedCapacityRequest, SignedWorkloadRequest,
    WireReleaseProof, WireResponse, WorkloadRpc, MAX_RPC_FRAME_BYTES,
};
use crate::registry::REGISTRY_BUCKET;
use crate::security::{
    assert_no_private_key_fields, open_security_redb, write_public_json_file, ApiAuthError,
    ApiSignatureHeaders, ArtifactSignerPublicDescriptor, ArtifactSignerScope, DurableSecurityStore,
    KeyRegistryEntry, NodeLocalIdentity, NodePublicDescriptor, OperatorLocalIdentity,
    OperatorPublicDescriptor, OperatorRole, PrincipalKind, VerifiedOperatorPrincipal,
    HEADER_NEXUS_KEY_ID, HEADER_NEXUS_NONCE, HEADER_NEXUS_SIGNATURE, HEADER_NEXUS_TIMESTAMP,
};
use crate::storage::{BlobBridge, CasStore};

const MAX_API_BODY_BYTES: usize = 64 * 1024 * 1024;

// =============================================================================
// 1. Public-Only Cluster Bootstrap Specification (`cluster.json` — ZERO Private Keys)
// =============================================================================

/// Public-only node entry in `cluster.json`. Private keys NEVER appear here — each node
/// loads its own secret key exclusively from `<data_dir>/identity.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapNodeEntry {
    pub node_id: String,
    pub identity_id: String,
    pub mesh_addr: String,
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

    let mut nodes = BTreeMap::new();
    let mut members = Vec::with_capacity(node_pubs.len());
    for np in node_pubs {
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
                mesh_addr: np.mesh_addr.clone(),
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
// 2. Daemon Configuration & Runtime State
// =============================================================================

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
    pub identity_id: String,
    pub org_id: String,
    pub group_id: String,
    pub region: String,
    pub mesh_addr: String,
    pub api_addr: String,
    pub ed25519_pubkey: String,
    pub ed25519_privkey: String,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    pub dev_allow_unsigned_artifacts: bool,
    pub allowed_registries: Vec<String>,
    pub cluster: ClusterBootstrapFile,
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
            ed25519_pubkey: self.ed25519_pubkey.clone(),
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
        adv.sign(&self.ed25519_privkey)?;
        Ok(adv)
    }

    /// Lazily bootstrap a verified `CoordinationGroup` and acquire a leader term across live peers.
    pub async fn ensure_coordinator_ready(&self) -> Result<()> {
        let mut guard = self.coord.lock().await;
        if guard.is_some() {
            return Ok(());
        }
        // Collect signed GenesisAgreementReceipts from all peers over node-authenticated `/mesh/v1/capabilities`!
        let mut receipts = Vec::new();
        for entry in self.cluster.nodes.values() {
            if entry.node_id == self.node_id {
                receipts.push(self.voter.genesis_agreement_receipt(&self.group_id).await?);
            } else {
                let url = format!("http://{}", entry.api_addr);
                let (st_code, val) = client::daemon_api_json_signed(
                    "GET",
                    &url,
                    "/mesh/v1/capabilities",
                    None,
                    &self.node_id,
                    &self.ed25519_privkey,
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
                let url = format!("http://{}", entry.api_addr);
                if let Ok((200, val)) = client::daemon_api_json_signed(
                    "GET",
                    &url,
                    "/mesh/v1/capabilities",
                    None,
                    &self.node_id,
                    &self.ed25519_privkey,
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

    /// Build live fail-closed `ArtifactTrustPolicy` from the durable key registry.
    pub async fn live_artifact_policy(&self) -> Result<crate::artifact::ArtifactTrustPolicy> {
        self.security
            .build_artifact_trust_policy(
                self.allowed_registries.clone(),
                !self.dev_allow_unsigned_artifacts,
                self.dev_allow_unsigned_artifacts,
            )
            .await
    }

    /// Publish raw artifact bytes into this node's local `ArtifactManager` / `CasStore`,
    /// enforcing live scoped provenance trust (fail closed unless `--dev-allow-unsigned-artifacts`).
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
                // Verify provenance envelope against the manifest digest after assembly via
                // explicit provenance check if supplied, OR let `publish_artifact` check policy.
                let rec = if let Some(prov) = provenance {
                    // Publish into a temporary manager that checks the supplied envelope explicitly:
                    let rec = mgr
                        .with_policy(crate::artifact::ArtifactTrustPolicy {
                            require_signature: false,
                            ..policy.clone()
                        })
                        .publish_artifact(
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
                            None,
                        )
                        .await?;
                    policy.verify_provenance_scoped(
                        &rec.manifest_digest,
                        Some(NEXUS_CONTAINER_ARTIFACT_TYPE),
                        Some(&prov),
                    )?;
                    rec
                } else {
                    mgr.publish_artifact(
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
                        None,
                    )
                    .await?
                };
                Ok((
                    rec.manifest_digest.blake3.clone(),
                    rec.manifest_digest,
                    NEXUS_CONTAINER_ARTIFACT_TYPE.to_string(),
                ))
            }
            BackendKind::Vm => {
                let rec = if let Some(prov) = provenance {
                    let rec = mgr
                        .with_policy(crate::artifact::ArtifactTrustPolicy {
                            require_signature: false,
                            ..policy.clone()
                        })
                        .publish_artifact(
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
                            None,
                        )
                        .await?;
                    policy.verify_provenance_scoped(
                        &rec.manifest_digest,
                        Some(NEXUS_VM_DISK_ARTIFACT_TYPE),
                        Some(&prov),
                    )?;
                    rec
                } else {
                    mgr.publish_artifact(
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
                        None,
                    )
                    .await?
                };
                Ok((
                    rec.manifest_digest.blake3.clone(),
                    rec.manifest_digest,
                    NEXUS_VM_DISK_ARTIFACT_TYPE.to_string(),
                ))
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
// 3. Request Signature Extraction & Authentication Helpers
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

async fn authenticate_operator(
    req: &mut Request,
    st: &Arc<DaemonState>,
    required_role: OperatorRole,
    require_fresh_quorum: bool,
    res: &mut Response,
) -> Option<(VerifiedOperatorPrincipal, Vec<u8>)> {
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
        .verify_api_request(
            &headers,
            &method,
            &path,
            &query,
            &body_bytes,
            required_role,
            require_fresh_quorum,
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
    res.render(Json(serde_json::json!({
        "ok": true,
        "api_version": "nexus.io/v1",
        "node_id": st.node_id,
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
            let (term, epoch) = {
                let c = st.coord.lock().await;
                c.as_ref()
                    .map(|g| (g.current_term, g.membership_epoch))
                    .unwrap_or((0, 0))
            };
            let active_cells: Vec<DeployedCellRecord> =
                st.deployments.lock().await.values().cloned().collect();
            res.render(Json(serde_json::json!({
                "api_version": "nexus.io/v1",
                "coordinator_node_id": st.node_id,
                "group_id": st.group_id,
                "term": term,
                "membership_epoch": epoch,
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
    match st.security.upsert_key(entry.clone()).await {
        Ok(()) => res.render(Json(serde_json::json!({ "ok": true, "entry": entry }))),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_rotate_key(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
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
            payload.new_key_id,
            existing.org_id,
            payload.new_pubkey_b64,
        ),
        PrincipalKind::Operator => KeyRegistryEntry::new_operator(
            payload.new_key_id,
            existing.org_id,
            payload.new_pubkey_b64,
            payload
                .new_operator_role
                .or(existing.operator_role)
                .unwrap_or(OperatorRole::ReadOnly),
        ),
        PrincipalKind::ArtifactSigner => KeyRegistryEntry::new_artifact_signer(
            payload.new_key_id,
            existing.org_id,
            payload.new_pubkey_b64,
            payload
                .new_artifact_scope
                .or(existing.artifact_scope)
                .unwrap_or_default(),
        ),
    };
    let committed_idx = st
        .security
        .read_freshness()
        .await
        .map(|f| f.last_committed_index.saturating_add(1))
        .unwrap_or(1);
    match st
        .security
        .begin_key_rotation(
            &payload.old_key_id,
            new_entry,
            &principal.key_id,
            committed_idx,
        )
        .await
    {
        Ok((old_entry, new_entry)) => res.render(Json(serde_json::json!({
            "ok": true,
            "old_entry": old_entry,
            "new_entry": new_entry
        }))),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_revoke_key(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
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
    let committed_idx = st
        .security
        .read_freshness()
        .await
        .map(|f| f.last_committed_index.saturating_add(1))
        .unwrap_or(1);
    match st
        .security
        .revoke_key(
            &payload.key_id,
            &principal.key_id,
            committed_idx,
            &payload.reason,
        )
        .await
    {
        Ok(entry) => res.render(Json(serde_json::json!({
            "ok": true,
            "entry": entry
        }))),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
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

    // 2. Select best eligible target node (respecting signed capabilities, enforcement, CPU/RAM, slots).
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

    // 3. Replicate verified artifact to target node's local CAS over node-authenticated `/mesh/v1/artifacts/replicate`!
    let target_api_url = format!("http://{}", target.api_addr);
    let (pub_status, pub_resp) = client::daemon_api_json_signed(
        "POST",
        &target_api_url,
        "/mesh/v1/artifacts/replicate",
        Some(&serde_json::json!({
            "backend": backend.canonical_tag(),
            "reference": req.artifact_reference,
            "data_b64": req.artifact_b64,
            "provenance": req.artifact_provenance
        })),
        &st.node_id,
        &st.ed25519_privkey,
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

    // 4. Remote CapacityRpc::TryHold on target node over framed TCP!
    let workload_id = format!("wl-{}-{}", req.cell_id, req.replica_id);
    let resource_key = format!("cell:{}:{}", req.cell_id, req.replica_id);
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
        &st.ed25519_privkey,
    )?;
    let hold_record = match st
        .mesh_client
        .send_capacity_rpc(&target_node_id, hold_req)
        .await?
    {
        WireResponse::ReservationOk { record } => record,
        other => anyhow::bail!("Remote TryHold on '{}' failed: {:?}", target_node_id, other),
    };

    // 5. Commit quorum FencedLease across ALL live nodes in the cluster!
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
            .saturating_add(1);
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

    // 6. Remote CapacityRpc::BindLease on target node!
    let bind_req = SignedCapacityRequest::sign(
        &st.group_id,
        epoch,
        &st.node_id,
        format!("op-bind-{}-{}", workload_id, uuid::Uuid::new_v4().simple()),
        CapacityRpc::BindLease {
            lease: lease.clone(),
        },
        &st.ed25519_privkey,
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

    // 7. Remote WorkloadRpc::Launch on target node over framed TCP!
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
        &st.ed25519_privkey,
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

    // 8. Record active deployment in coordinator state.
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
        &st.ed25519_privkey,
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
        &st.ed25519_privkey,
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
        &st.ed25519_privkey,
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
// 5. Daemon Boot, Router Builder & Graceful Shutdown Handle (`nexus node start`)
// =============================================================================

pub struct SpawnedDaemonHandle {
    pub state: Arc<DaemonState>,
    pub api_url: String,
    server_handle: ServerHandle,
    http_task: tokio::task::JoinHandle<()>,
    mesh_task: tokio::task::JoinHandle<()>,
}

impl SpawnedDaemonHandle {
    pub async fn shutdown(self) {
        self.server_handle.stop_graceful(Some(Duration::from_millis(200)));
        let _ = tokio::time::timeout(Duration::from_secs(2), self.http_task).await;
        self.mesh_task.abort();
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

/// Boot and spawn a live `NexusNodeDaemon` (reused by both `run_node_daemon` CLI and integration tests).
pub async fn spawn_node_daemon(cfg: NodeDaemonConfig) -> Result<SpawnedDaemonHandle> {
    let cluster_raw = std::fs::read(&cfg.cluster_file).with_context(|| {
        format!(
            "Failed reading cluster bootstrap file '{}'",
            cfg.cluster_file.display()
        )
    })?;
    // Fail closed if any private key material appears in cluster.json!
    assert_no_private_key_fields(&cluster_raw)?;

    let cluster: ClusterBootstrapFile = serde_json::from_slice(&cluster_raw)
        .context("Failed parsing cluster bootstrap JSON")?;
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

    // Open persistent on-disk `redb` (`<data_dir>/state.db`) for durable key registry & replay nonces!
    let redb = open_security_redb(&cfg.data_dir.join("state.db"))?;
    let security = Arc::new(DurableSecurityStore::new(redb)?);

    // Seed initial public keys from cluster.json ONLY if absent (never overwrite committed rotations/revocations!).
    for n in cluster.nodes.values() {
        if security.get_key(&n.node_id).await?.is_none() {
            security
                .upsert_key(KeyRegistryEntry::new_node(
                    n.node_id.clone(),
                    cluster.org_id.clone(),
                    n.ed25519_pubkey.clone(),
                ))
                .await?;
        }
    }
    for op in cluster.operators.values() {
        if security.get_key(&op.key_id).await?.is_none() {
            security
                .upsert_key(KeyRegistryEntry::new_operator(
                    op.key_id.clone(),
                    op.org_id.clone(),
                    op.ed25519_pubkey.clone(),
                    op.role,
                ))
                .await?;
        }
    }
    // Ensure bootstrap signing operator is always enrolled if missing from `operators` map.
    if security.get_key(&cluster.operator_id).await?.is_none() {
        security
            .upsert_key(KeyRegistryEntry::new_operator(
                cluster.operator_id.clone(),
                cluster.org_id.clone(),
                cluster.operator_pubkey.clone(),
                OperatorRole::ClusterAdmin,
            ))
            .await?;
    }
    for sp in cluster.artifact_signers.values() {
        if security.get_key(&sp.key_id).await?.is_none() {
            security
                .upsert_key(KeyRegistryEntry::new_artifact_signer(
                    sp.key_id.clone(),
                    sp.org_id.clone(),
                    sp.ed25519_pubkey.clone(),
                    sp.scope.clone(),
                ))
                .await?;
        }
    }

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
    let mesh_task = tokio::spawn(async move {
        serve_framed_fabric_node_listener(
            mesh_listener,
            v_clone,
            g_clone,
            Some(a_clone),
            e_clone,
            c_clone,
            ServerTransportLimits::default(),
        )
        .await;
    });

    let state = Arc::new(DaemonState {
        node_id: node_entry.node_id.clone(),
        identity_id: node_entry.identity_id.clone(),
        org_id: cluster.org_id.clone(),
        group_id: cluster.group_id.clone(),
        region: cfg.region,
        mesh_addr: node_entry.mesh_addr.clone(),
        api_addr: node_entry.api_addr.clone(),
        ed25519_pubkey: local_id.ed25519_pubkey.clone(),
        ed25519_privkey: local_id.ed25519_privkey.clone(),
        cpu_cores: cfg.cpu_cores,
        ram_mb: cfg.ram_mb,
        dev_allow_unsigned_artifacts: cfg.dev_allow_unsigned_artifacts,
        allowed_registries,
        cluster,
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
    let acceptor = salvo::conn::TcpListener::new(state.api_addr.clone())
        .bind()
        .await;
    let server = Server::new(acceptor);
    let server_handle = server.handle();
    let http_task = tokio::spawn(async move {
        server.serve(router).await;
    });

    let api_url = format!("http://{}", state.api_addr);
    Ok(SpawnedDaemonHandle {
        state,
        api_url,
        server_handle,
        http_task,
        mesh_task,
    })
}

/// Start a full `NexusNodeDaemon` process and run until terminated.
pub async fn run_node_daemon(cfg: NodeDaemonConfig) -> Result<()> {
    let handle = spawn_node_daemon(cfg).await?;
    println!(
        "Nexus-IO Daemon '{}' READY | group={} | mesh={} | api={} | require_signed_artifacts={} | backends={:?}",
        handle.state.node_id,
        handle.state.group_id,
        handle.state.mesh_addr,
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
    handle.mesh_task.abort();
    Ok(())
}
