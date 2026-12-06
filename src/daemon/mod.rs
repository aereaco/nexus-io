//! Nexus-IO Node Daemon & Versioned Management API (`/api/v1/...`) — Step 3B.
//!
//! Architectural separation:
//! - `NexusNodeDaemon` owns node identity, durable `VoterNode`, `FencedResourceGuard`,
//!   `NodeCapacityAuthority`, `CasStore`, `ArtifactManager`, `ExecutionManager`, live mesh
//!   coordination (`CoordinationGroup`, `ResourceMeshCrdt`, `MeshConsensusClient`), and the
//!   framed fabric RPC listener (`serve_framed_fabric_node_listener`).
//! - The CLI (`nexus node capabilities`, `nexus mesh status`, `nexus deploy`, `nexus cell inspect`,
//!   `nexus cell terminate`) is a pure thin HTTP+JSON client of `/api/v1/...` — zero orchestration
//!   logic is duplicated in the CLI.

pub mod client;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::Bytes;
use nexus_db::auth::ed25519_generate_keypair;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::artifact::{
    ArtifactManager, ArtifactTrustPolicy, DualDigest, PublishLayerInput,
    NEXUS_CONTAINER_ARTIFACT_TYPE, NEXUS_VM_DISK_ARTIFACT_TYPE, NEXUS_VM_DISK_QCOW2_MEDIA_TYPE,
    OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_IMAGE_CONFIG_MEDIA_TYPE, OCI_IMAGE_LAYER_TAR,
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
use crate::storage::{BlobBridge, CasStore};

// =============================================================================
// 1. Cluster Bootstrap Specification (`nexus cluster init`)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapNodeEntry {
    pub node_id: String,
    pub identity_id: String,
    pub mesh_addr: String,
    pub api_addr: String,
    pub ed25519_pubkey: String,
    pub ed25519_privkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterBootstrapFile {
    pub api_version: String,
    pub group_id: String,
    pub org_id: String,
    pub operator_id: String,
    pub operator_pubkey: String,
    pub genesis_order: GenesisProvisioningOrder,
    pub nodes: BTreeMap<String, BootstrapNodeEntry>,
}

/// Generate a signed multi-node `ClusterBootstrapFile` with fresh Ed25519 identities for
/// every node and an operator-signed `GenesisProvisioningOrder`.
pub fn init_cluster_bootstrap(
    out_path: &Path,
    group_id: &str,
    org_id: &str,
    node_specs: &[(String, String, String)], // (node_id, mesh_addr, api_addr)
) -> Result<ClusterBootstrapFile> {
    if node_specs.is_empty() {
        anyhow::bail!("At least one node specification is required");
    }
    let (op_sk, op_pk) = ed25519_generate_keypair();
    let mut nodes = BTreeMap::new();
    let mut members = Vec::with_capacity(node_specs.len());

    for (nid, mesh_addr, api_addr) in node_specs {
        let (sk, pk) = ed25519_generate_keypair();
        let identity_id = format!("id-{}", nid);
        members.push(GroupMember {
            node_id: nid.clone(),
            identity_id: identity_id.clone(),
            org_id: org_id.to_string(),
            ed25519_pubkey: pk.clone(),
        });
        nodes.insert(
            nid.clone(),
            BootstrapNodeEntry {
                node_id: nid.clone(),
                identity_id,
                mesh_addr: mesh_addr.clone(),
                api_addr: api_addr.clone(),
                ed25519_pubkey: pk,
                ed25519_privkey: sk,
            },
        );
    }

    let genesis_order = GenesisProvisioningOrder::new_signed(
        group_id,
        ConsensusMode::CftFastPath,
        members,
        "op-bootstrap",
        CoordinationGroup::now_ms(),
        &op_sk,
    )?;

    let cfg = ClusterBootstrapFile {
        api_version: "nexus.io/v1".to_string(),
        group_id: group_id.to_string(),
        org_id: org_id.to_string(),
        operator_id: "op-bootstrap".to_string(),
        operator_pubkey: op_pk,
        genesis_order,
        nodes,
    };

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(out_path, serde_json::to_vec_pretty(&cfg)?)?;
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
    pub cluster: ClusterBootstrapFile,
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
        // Collect signed GenesisAgreementReceipts from all peers over live HTTP API!
        let mut receipts = Vec::new();
        for entry in self.cluster.nodes.values() {
            if entry.node_id == self.node_id {
                receipts.push(self.voter.genesis_agreement_receipt(&self.group_id).await?);
            } else {
                let url = format!("http://{}", entry.api_addr);
                let (st_code, val) =
                    client::daemon_api_json("GET", &url, "/api/v1/node/capabilities", None)
                        .await
                        .with_context(|| {
                            format!("Failed querying peer '{}' capabilities", entry.node_id)
                        })?;
                if st_code != 200 {
                    anyhow::bail!(
                        "Peer '{}' capabilities returned HTTP {}",
                        entry.node_id,
                        st_code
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

    /// Poll all peers' `/api/v1/node/capabilities` over HTTP and merge verified signed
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
                if let Ok((200, val)) =
                    client::daemon_api_json("GET", &url, "/api/v1/node/capabilities", None).await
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

    /// Publish raw artifact bytes into this node's local `ArtifactManager` / `CasStore`.
    pub async fn publish_local_artifact(
        &self,
        backend: BackendKind,
        reference: Option<String>,
        raw_bytes: Bytes,
    ) -> Result<(String, DualDigest, String)> {
        match backend {
            BackendKind::Wasm => {
                let dual = DualDigest::compute_bytes(&raw_bytes);
                let cid = self
                    .cas
                    .put_verified_blob(REGISTRY_BUCKET, "blobs/", raw_bytes)
                    .await?;
                Ok((cid, dual, "application/wasm".to_string()))
            }
            BackendKind::Container => {
                let rec = self
                    .artifacts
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
                Ok((
                    rec.manifest_digest.blake3.clone(),
                    rec.manifest_digest,
                    NEXUS_CONTAINER_ARTIFACT_TYPE.to_string(),
                ))
            }
            BackendKind::Vm => {
                let rec = self
                    .artifacts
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
        other => anyhow::bail!("Unsupported backend '{}': expected wasm, container, or vm", other),
    }
}

// =============================================================================
// 3. Versioned HTTP+JSON Management API Handlers (`/api/v1/...`)
// =============================================================================

#[handler]
async fn api_health(depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap();
    res.render(Json(serde_json::json!({
        "ok": true,
        "api_version": "nexus.io/v1",
        "node_id": st.node_id,
        "group_id": st.group_id,
        "mesh_addr": st.mesh_addr,
        "api_addr": st.api_addr,
        "backends": st.capabilities.execution_backends.iter().map(|d| d.backend).collect::<Vec<_>>()
    })));
}

#[handler]
async fn api_node_capabilities(depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap();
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
async fn api_mesh_status(depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap();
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
async fn api_publish_artifact(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap();
    let payload: PublishArtifactRequest = match req.parse_json_with_max_size(64 * 1024 * 1024).await {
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
            res.render(Json(serde_json::json!({ "error": format!("Invalid base64: {}", e) })));
            return;
        }
    };
    match st
        .publish_local_artifact(backend, payload.reference, raw)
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
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
async fn api_deploy_cell(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap();
    let payload: DeployCellRequest = match req.parse_json_with_max_size(64 * 1024 * 1024).await {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match deploy_cell_orchestrated(st, payload).await {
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
            n.capabilities.supports_backend(backend, min_enforcement.as_ref())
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

    // 3. Replicate verified artifact to target node's local CAS over HTTP!
    let target_api_url = format!("http://{}", target.api_addr);
    let (pub_status, pub_resp) = client::daemon_api_json(
        "POST",
        &target_api_url,
        "/api/v1/artifacts/publish",
        Some(&serde_json::json!({
            "backend": backend.canonical_tag(),
            "reference": req.artifact_reference,
            "data_b64": req.artifact_b64
        })),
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
        format!("op-launch-{}-{}", workload_id, uuid::Uuid::new_v4().simple()),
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
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap();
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
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap();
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

    // 1. Remote WorkloadRpc::Terminate -> receives supervisor-confirmed HostExecutionStopAttestation!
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

    // 2. Remote CapacityRpc::Release with verified HostExecutionStopAttestation!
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
// 4. Daemon Boot & Execution Loop (`nexus node start`)
// =============================================================================

/// Start a full `NexusNodeDaemon` process:
/// - Loads signed cluster bootstrap + node Ed25519 identity
/// - Initializes durable `Database`, `CasStore`, `ArtifactManager`
/// - Probes and registers ONLY requested + host-operational real execution backends
/// - Enrolls `VoterNode`, `FencedResourceGuard`, and `NodeCapacityAuthority`
/// - Serves framed fabric RPCs (`mesh_addr`) AND versioned management HTTP+JSON API (`api_addr`)
pub async fn run_node_daemon(cfg: NodeDaemonConfig) -> Result<()> {
    let cluster_raw = std::fs::read(&cfg.cluster_file).with_context(|| {
        format!(
            "Failed reading cluster bootstrap file '{}'",
            cfg.cluster_file.display()
        )
    })?;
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
    let cas_dir = cfg.data_dir.join("cas");
    let db = Arc::new(Database::open_mem());
    let blob_bridge = Arc::new(BlobBridge::new_in(db.clone(), &cas_dir).await?);
    let cas = Arc::new(CasStore::new(blob_bridge));
    let artifacts = Arc::new(ArtifactManager::new(
        (*cas).clone(),
        ArtifactTrustPolicy {
            allow_any_registry_dev: true,
            require_signature: false,
            ..Default::default()
        },
    ));

    // Register ONLY explicitly enabled + compiled + real host-probed execution backends!
    let mut exec_mgr = ExecutionManager::new();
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

    // Enroll VoterNode + FencedResourceGuard + NodeCapacityAuthority with signed genesis!
    let mut ops = HashMap::new();
    ops.insert(cluster.operator_id.clone(), cluster.operator_pubkey.clone());
    let voter = Arc::new(
        VoterNode::new(
            node_entry.node_id.clone(),
            node_entry.ed25519_privkey.clone(),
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

    // Start framed fabric listener on `mesh_addr`!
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
    tokio::spawn(async move {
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
        ed25519_pubkey: node_entry.ed25519_pubkey.clone(),
        ed25519_privkey: node_entry.ed25519_privkey.clone(),
        cpu_cores: cfg.cpu_cores,
        ram_mb: cfg.ram_mb,
        cluster,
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

    let state_clone = state.clone();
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

    let router = Router::new()
        .hoop(StateInjector(state_clone))
        .push(Router::with_path("/api/v1/health").get(api_health))
        .push(Router::with_path("/api/v1/node/capabilities").get(api_node_capabilities))
        .push(Router::with_path("/api/v1/mesh/status").get(api_mesh_status))
        .push(Router::with_path("/api/v1/artifacts/publish").post(api_publish_artifact))
        .push(Router::with_path("/api/v1/cells/deploy").post(api_deploy_cell))
        .push(
            Router::with_path("/api/v1/cells/{cell_id}/{replica_id}")
                .get(api_inspect_cell)
                .delete(api_terminate_cell),
        );

    println!(
        "Nexus-IO Daemon '{}' READY | group={} | mesh={} | api=http://{} | backends={:?}",
        state.node_id,
        state.group_id,
        state.mesh_addr,
        state.api_addr,
        capabilities
            .execution_backends
            .iter()
            .map(|b| format!("{:?}({})", b.backend, b.runtime_name))
            .collect::<Vec<_>>()
    );

    let acceptor = salvo::conn::TcpListener::new(state.api_addr.clone()).bind().await;
    Server::new(acceptor).serve(router).await;
    Ok(())
}
