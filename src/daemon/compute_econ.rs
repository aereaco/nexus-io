//! Nexus-IO Distributed Compute Mesh & Live Economic Kernel (Slices 3 & 4):
//! - **Slice 3 — First-Class Distributed CPU + GPU Compute Mesh:**
//!   - Unified 4D placement scheduler (`select_best_node_4d`, `select_ranked_nodes_4d`) wiring
//!     `crate::compute::router::InferenceRouter` (CPU + GPU VRAM + RAM + Storage + Labels +
//!     BLAKE3 HRW data locality + Green energy bonus) directly into `NexusNodeDaemon`.
//!   - Live aggregated cluster compute pool (`GET /api/v1/compute/pool`) reporting real CPU cores,
//!     RAM, Disk, GPUs/VRAM, green nodes, and live inference providers.
//!   - Real distributed parallel CPU compute (`POST /api/v1/compute/jobs` -> `ParallelWasmMap`):
//!     fans out N verified Wasm shards concurrently across multiple cluster nodes via
//!     `/mesh/v1/compute/run-shard`, automatically fails over failed shards to surviving nodes,
//!     and aggregates real Wasmtime execution outputs.
//!   - Real CPU + GPU AI inference routing (`POST /api/v1/compute/jobs` -> `Inference`):
//!     routes real inference requests via 4D scoring to the optimal CPU or GPU node exposing a
//!     live `--inference-endpoint` (OpenAI-compatible or Ollama HTTP server) via
//!     `/mesh/v1/compute/infer`, capturing real outputs, token counts, latency, and hardware class.
//! - **Slice 4 — Live Economic Kernel (`VPR` + `RLP` + `CV` + `GCI` + Micro-ZA Ledger):**
//!   - Automatically meters REAL cluster events (storage replication, workload execution duration,
//!     parallel CPU shards, CPU/GPU AI inference) into OpenRaft's deterministic micro-ZA ledger.
//!   - Exposes `GET /api/v1/economy/balances` (balances + live VPR rates + GCI) and
//!     `GET /api/v1/economy/ledger` (immutable RLP 0.5% / 64.5% / 35.0% audit trail + GCI).

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::Bytes;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

use crate::compute::router::{ComputeRequirements, InferenceRouter};
use crate::compute::telemetry::{GpuInfo, NodeResources};
use crate::daemon::{
    authenticate_node_peer, authenticate_operator, client, maybe_forward_mutation_to_leader,
    render_auth_error, BootstrapNodeEntry, ComputeCapacityLease, ComputeCapacityRequest,
    DaemonState, HostCapacityError, NodeCapabilitiesResponse, DEFAULT_COMPUTE_PENDING_TTL_MS,
};
use crate::economy::vpr::{calculate_payout_rate, VprConfig};
use crate::execution::{BackendKind, EnforcementLevel, EnforcementProfile};
use crate::mesh::openraft_proto::{
    EconomicEventKind, NexusRaftCommand, NexusRaftResponse, MICRO_ZA_PER_ZA,
};
use crate::mesh::resources::NodeReservation;
use crate::security::{now_ms, OperatorRole};
use crate::storage::blob_bridge::select_hrw_replicas;

fn parse_header_u64(req: &Request, name: &str) -> Option<u64> {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn render_host_capacity_error(res: &mut Response, err: HostCapacityError) {
    let status = match &err {
        HostCapacityError::CapacityExceeded(_) => StatusCode::TOO_MANY_REQUESTS,
        HostCapacityError::StaleFence(_) | HostCapacityError::Conflict(_) => StatusCode::CONFLICT,
        HostCapacityError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    res.status_code(status);
    res.render(Json(serde_json::json!({
        "ok": false,
        "error": err.to_string(),
    })));
}

#[allow(clippy::too_many_arguments)]
async fn acquire_bound_compute_lease(
    st: &DaemonState,
    workload_id: String,
    resource_key: String,
    coordinator_id: String,
    header_epoch: Option<u64>,
    cpu_cores: u32,
    ram_mb: u64,
    gpu_vram_mb: u64,
    wasm_slots: u32,
) -> std::result::Result<ComputeCapacityLease, HostCapacityError> {
    let local_term = st.openraft.raft.metrics().borrow().current_term.max(1);
    if let Some(ep) = header_epoch {
        if ep < local_term {
            return Err(HostCapacityError::StaleFence(format!(
                "Stale coordinator fencing epoch {} rejected on node '{}' (current OpenRaft term={})",
                ep, st.node_id, local_term
            )));
        }
    }
    let fencing_epoch = header_epoch.unwrap_or(local_term);
    let op_id = format!("compute-hold:{}:e{}", workload_id, fencing_epoch);
    ComputeCapacityLease::acquire_and_bind(
        st.host_guard.clone(),
        ComputeCapacityRequest {
            workload_id,
            resource_key,
            coordinator_id,
            fencing_epoch,
            op_id,
            requested: NodeReservation {
                cpu_cores,
                ram_mb,
                gpu_vram_mb,
                wasm_slots,
                backend_slots: BTreeMap::new(),
            },
            pending_ttl_ms: DEFAULT_COMPUTE_PENDING_TTL_MS,
        },
    )
    .await
}

// =============================================================================
// 1. Unified 4D CPU + GPU + RAM + Storage + HRW Data-Locality Scheduler
// =============================================================================

#[derive(Debug, Clone, Default)]
pub struct PlacementQuery {
    pub backend: Option<BackendKind>,
    pub require_hard_isolated: bool,
    pub min_cpu: u32,
    pub min_ram_mb: u64,
    pub min_vram_mb: u64,
    pub requires: Vec<String>,
    pub labels: Vec<String>,
    pub affinity_key: Option<String>,
    pub require_inference_endpoint: bool,
    pub exclude_nodes: BTreeSet<String>,
}

/// Build an effective `NodeResources` snapshot reflecting live reserved capacity subtraction
/// so 4D scoring always respects active CPU, RAM, and GPU VRAM holds!
fn effective_resources_for_cap(cap: &NodeCapabilitiesResponse) -> NodeResources {
    let mut res = cap.resources.clone().unwrap_or_else(|| NodeResources {
        cpu_cores: cap.cpu_cores,
        cpu_load_pct: 10,
        memory_total: cap.ram_mb.saturating_mul(1024 * 1024),
        memory_free: cap
            .ram_mb
            .saturating_sub(cap.reserved.ram_mb)
            .saturating_mul(1024 * 1024),
        storage_total: 100 * 1024 * 1024 * 1024,
        storage_free: 80 * 1024 * 1024 * 1024,
        gpus: vec![],
        is_green: false,
        labels: BTreeMap::new(),
        timestamp: 0,
    });
    // Adjust available CPU, RAM, and GPU VRAM by live host-guard reservations
    let avail_cpu = cap.cpu_cores.saturating_sub(cap.reserved.cpu_cores);
    res.cpu_cores = avail_cpu;
    let avail_ram_bytes = cap
        .ram_mb
        .saturating_sub(cap.reserved.ram_mb)
        .saturating_mul(1024 * 1024);
    res.memory_free = avail_ram_bytes;

    let mut remaining_vram_reserve_bytes = cap.reserved.gpu_vram_mb.saturating_mul(1024 * 1024);
    for gpu in &mut res.gpus {
        let take = gpu.vram_free.min(remaining_vram_reserve_bytes);
        gpu.vram_free = gpu.vram_free.saturating_sub(take);
        remaining_vram_reserve_bytes = remaining_vram_reserve_bytes.saturating_sub(take);
    }
    res
}

/// Rank all live healthy cluster nodes satisfying `PlacementQuery` in descending 4D score order.
pub async fn select_ranked_nodes_4d(
    st: &Arc<DaemonState>,
    query: &PlacementQuery,
) -> Result<Vec<(BootstrapNodeEntry, NodeCapabilitiesResponse, u64)>> {
    let live_caps = st.refresh_mesh_crdt().await?;
    let min_enforcement = if query.require_hard_isolated {
        Some(EnforcementProfile {
            isolation: EnforcementLevel::HardIsolated,
            ..Default::default()
        })
    } else {
        None
    };

    let mut compute_req = ComputeRequirements::from_placement(
        &query.requires,
        &query.labels,
        query.min_ram_mb,
        query.affinity_key.clone(),
    );
    compute_req.min_cpu = compute_req.min_cpu.max(query.min_cpu);
    compute_req.min_vram_mb = compute_req.min_vram_mb.max(query.min_vram_mb);

    let drained_nodes = st
        .openraft
        .state_machine
        .read_applied_state()
        .map(|(_, s)| s.drained_nodes)
        .unwrap_or_default();

    let mut grid: HashMap<String, NodeResources> = HashMap::new();
    let mut eligible_caps: Vec<NodeCapabilitiesResponse> = Vec::new();
    for cap in live_caps {
        if query.exclude_nodes.contains(&cap.node_id) || drained_nodes.contains(&cap.node_id) {
            continue;
        }
        if let Some(bk) = query.backend {
            if !cap.capabilities.supports_backend(bk, min_enforcement.as_ref())
                || cap.capabilities.slot_capacity_for(bk) < 1
            {
                continue;
            }
        }
        if query.require_inference_endpoint && cap.inference_endpoint.is_none() {
            continue;
        }
        let eff = effective_resources_for_cap(&cap);
        grid.insert(cap.node_id.clone(), eff);
        eligible_caps.push(cap);
    }

    let router = InferenceRouter::from_snapshot(grid.clone());
    let eligible_ids: Vec<String> = eligible_caps.iter().map(|c| c.node_id.clone()).collect();
    let hrw_primary = compute_req
        .affinity_key
        .as_ref()
        .and_then(|k| select_hrw_replicas(k, &eligible_ids, 1).into_iter().next());

    let mut scored: Vec<(BootstrapNodeEntry, NodeCapabilitiesResponse, u64)> = Vec::new();
    for cap in eligible_caps {
        let Some(stats) = grid.get(&cap.node_id) else {
            continue;
        };
        let Some(score) =
            router.score_node(&cap.node_id, stats, &compute_req, hrw_primary.as_deref())
        else {
            continue;
        };
        if let Some(entry) = st.find_node_by_id(&cap.node_id) {
            scored.push((entry, cap, score));
        }
    }

    scored.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.node_id.cmp(&b.0.node_id)));
    Ok(scored)
}

pub async fn select_best_node_4d(
    st: &Arc<DaemonState>,
    query: &PlacementQuery,
) -> Result<Option<(BootstrapNodeEntry, u64)>> {
    let ranked = select_ranked_nodes_4d(st, query).await?;
    Ok(ranked.into_iter().next().map(|(e, _, s)| (e, s)))
}

// =============================================================================
// 2. Slice 3A — Aggregated Cluster Compute Pool (`GET /api/v1/compute/pool`)
// =============================================================================

#[handler]
pub async fn api_compute_pool(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }

    let live_caps = match st.refresh_mesh_crdt().await {
        Ok(c) => c,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    let health_map = st
        .peer_health
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let vpr_cfg = VprConfig::default();

    let mut total_cpu_cores = 0u64;
    let mut available_cpu_cores = 0u64;
    let mut total_ram_mb = 0u64;
    let mut available_ram_mb = 0u64;
    let mut total_storage_mb = 0u64;
    let mut available_storage_mb = 0u64;
    let mut total_gpus = 0u64;
    let mut total_vram_mb = 0u64;
    let mut available_vram_mb = 0u64;
    let mut green_nodes = 0u64;
    let mut inference_nodes = 0u64;
    let mut node_summaries = Vec::new();

    for cap in &live_caps {
        let eff = effective_resources_for_cap(cap);
        let raw_res = cap.resources.clone().unwrap_or_else(|| eff.clone());
        let node_total_vram_mb = raw_res.total_vram_total_mb();
        let node_free_vram_mb = eff.total_vram_free_mb();
        let node_gpu_count = raw_res.gpus.len() as u32;
        let avail_cpu = cap.cpu_cores.saturating_sub(cap.reserved.cpu_cores);
        let avail_ram = cap.ram_mb.saturating_sub(cap.reserved.ram_mb);

        total_cpu_cores = total_cpu_cores.saturating_add(cap.cpu_cores as u64);
        available_cpu_cores = available_cpu_cores.saturating_add(avail_cpu as u64);
        total_ram_mb = total_ram_mb.saturating_add(cap.ram_mb);
        available_ram_mb = available_ram_mb.saturating_add(avail_ram);
        total_storage_mb = total_storage_mb.saturating_add(raw_res.storage_total / 1024 / 1024);
        available_storage_mb = available_storage_mb.saturating_add(raw_res.storage_free_mb());
        total_gpus = total_gpus.saturating_add(node_gpu_count as u64);
        total_vram_mb = total_vram_mb.saturating_add(node_total_vram_mb);
        available_vram_mb = available_vram_mb.saturating_add(node_free_vram_mb);
        if raw_res.is_green {
            green_nodes += 1;
        }
        if cap.inference_endpoint.is_some() {
            inference_nodes += 1;
        }

        let uptime_bps = health_map
            .get(&cap.node_id)
            .map(|h| h.uptime_bps)
            .unwrap_or(10_000);
        let live_vpr = calculate_payout_rate(
            &vpr_cfg,
            (uptime_bps as f64) / 10_000.0,
            raw_res.is_green,
            cap.cpu_cores,
            node_gpu_count,
        );

        node_summaries.push(serde_json::json!({
            "node_id": cap.node_id,
            "api_addr": cap.api_addr,
            "cpu_cores": cap.cpu_cores,
            "available_cpu_cores": avail_cpu,
            "ram_mb": cap.ram_mb,
            "available_ram_mb": avail_ram,
            "storage_free_mb": raw_res.storage_free_mb(),
            "gpus": raw_res.gpus,
            "gpu_count": node_gpu_count,
            "vram_total_mb": node_total_vram_mb,
            "vram_free_mb": node_free_vram_mb,
            "is_green": raw_res.is_green,
            "labels": raw_res.labels,
            "inference_endpoint": cap.inference_endpoint,
            "backends": cap.capabilities.execution_backends.iter().map(|b| b.backend).collect::<Vec<_>>(),
            "uptime_bps": uptime_bps,
            "live_vpr_rate": live_vpr
        }));
    }

    res.render(Json(serde_json::json!({
        "ok": true,
        "group_id": st.group_id,
        "node_count": live_caps.len(),
        "pool": {
            "total_cpu_cores": total_cpu_cores,
            "available_cpu_cores": available_cpu_cores,
            "total_ram_mb": total_ram_mb,
            "available_ram_mb": available_ram_mb,
            "total_storage_mb": total_storage_mb,
            "available_storage_mb": available_storage_mb,
            "total_gpus": total_gpus,
            "total_vram_mb": total_vram_mb,
            "available_vram_mb": available_vram_mb,
            "green_nodes": green_nodes,
            "inference_nodes": inference_nodes
        },
        "nodes": node_summaries
    })));
}

// =============================================================================
// 3. Slice 3B — Distributed Parallel CPU Wasm Fan-Out & Real AI Inference Jobs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ComputeJobRequest {
    /// Fan out N verified Wasm compute shards concurrently across multiple cluster CPU nodes!
    ParallelWasmMap {
        #[serde(default)]
        job_id: Option<String>,
        wasm_b64: String,
        #[serde(default = "default_wasm_shard_entry")]
        entrypoint: String,
        shards: Vec<i32>,
        #[serde(default)]
        developer_id: Option<String>,
    },
    /// Route a real AI inference prompt to the best eligible CPU or GPU inference node via 4D scoring!
    Inference {
        #[serde(default)]
        job_id: Option<String>,
        model: String,
        prompt: String,
        /// `"gpu"` | `"cpu"` | `"any"` (default `"any"`)
        #[serde(default)]
        hardware_preference: Option<String>,
        #[serde(default)]
        min_vram_mb: u64,
        #[serde(default)]
        min_cpu: u32,
        #[serde(default)]
        requires: Vec<String>,
        #[serde(default)]
        labels: Vec<String>,
        #[serde(default)]
        affinity_key: Option<String>,
        #[serde(default)]
        developer_id: Option<String>,
        /// `"openai"` | `"ollama"` | `"auto"` (default `"auto"`)
        #[serde(default)]
        api_format: Option<String>,
    },
    /// Workstream 6: Multi-stage distributed CPU + GPU pipeline with raw binary stage streaming
    /// (`/mesh/v1/compute/run-stage`), 4D placement, retries, mid-stage failover, and host enforcement!
    DistributedPipeline {
        #[serde(default)]
        job_id: Option<String>,
        input_b64: String,
        stages: Vec<PipelineStageSpec>,
        #[serde(default)]
        developer_id: Option<String>,
    },
    /// Workstream 6: Concurrent multi-prompt AI inference fan-out across eligible CPU & GPU nodes!
    ParallelInferBatch {
        #[serde(default)]
        job_id: Option<String>,
        model: String,
        prompts: Vec<String>,
        #[serde(default)]
        hardware_preference: Option<String>,
        #[serde(default)]
        min_vram_mb: u64,
        #[serde(default)]
        min_cpu: u32,
        #[serde(default)]
        developer_id: Option<String>,
        #[serde(default)]
        api_format: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineStageSpec {
    pub stage_id: String,
    /// `"cpu"` | `"gpu"` | `"any"`
    #[serde(default = "default_stage_hw")]
    pub hardware: String,
    #[serde(default = "default_stage_cpu")]
    pub min_cpu: u32,
    #[serde(default = "default_stage_ram")]
    pub min_ram_mb: u64,
    #[serde(default)]
    pub min_vram_mb: u64,
    /// `"xor_mask"` | `"scale_f32"` | `"blake3_digest"` | `"reverse_bytes"`
    pub operation: String,
    #[serde(default)]
    pub param: Option<String>,
    #[serde(default)]
    pub exclude_nodes: Vec<String>,
}

fn default_stage_hw() -> String {
    "any".to_string()
}
fn default_stage_cpu() -> u32 {
    1
}
fn default_stage_ram() -> u64 {
    64
}

fn default_wasm_shard_entry() -> String {
    "compute".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshRunWasmShardRequest {
    pub job_id: String,
    pub shard_index: usize,
    pub input: i32,
    pub wasm_b64: String,
    pub entrypoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshRunWasmShardResponse {
    pub ok: bool,
    pub job_id: String,
    pub shard_index: usize,
    pub input: i32,
    pub output: i32,
    pub executed_on: String,
    pub duration_ms: u64,
    pub fuel_consumed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshInferRequest {
    pub job_id: String,
    pub model: String,
    pub prompt: String,
    #[serde(default)]
    pub api_format: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshInferResponse {
    pub ok: bool,
    pub job_id: String,
    pub model: String,
    pub executed_on: String,
    pub hardware_class: String,
    pub gpu_models: Vec<String>,
    pub output: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub duration_ms: u64,
}

#[handler]
pub async fn api_compute_jobs(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
    let payload: ComputeJobRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    match payload {
        ComputeJobRequest::ParallelWasmMap {
            job_id,
            wasm_b64,
            entrypoint,
            shards,
            developer_id,
        } => {
            handle_parallel_wasm_map(
                &st,
                &principal.key_id,
                job_id,
                wasm_b64,
                entrypoint,
                shards,
                developer_id,
                res,
            )
            .await;
        }
        ComputeJobRequest::Inference {
            job_id,
            model,
            prompt,
            hardware_preference,
            min_vram_mb,
            min_cpu,
            requires,
            labels,
            affinity_key,
            developer_id,
            api_format,
        } => {
            handle_inference_job(
                &st,
                &principal.key_id,
                job_id,
                model,
                prompt,
                hardware_preference,
                min_vram_mb,
                min_cpu,
                requires,
                labels,
                affinity_key,
                developer_id,
                api_format,
                res,
            )
            .await;
        }
        ComputeJobRequest::DistributedPipeline {
            job_id,
            input_b64,
            stages,
            developer_id,
        } => {
            handle_distributed_pipeline(&st, &principal.key_id, job_id, input_b64, stages, developer_id, res)
                .await;
        }
        ComputeJobRequest::ParallelInferBatch {
            job_id,
            model,
            prompts,
            hardware_preference,
            min_vram_mb,
            min_cpu,
            developer_id,
            api_format,
        } => {
            handle_parallel_infer_batch(
                &st,
                &principal.key_id,
                job_id,
                model,
                prompts,
                hardware_preference,
                min_vram_mb,
                min_cpu,
                developer_id,
                api_format,
                res,
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_parallel_wasm_map(
    st: &Arc<DaemonState>,
    user_id: &str,
    job_id: Option<String>,
    wasm_b64: String,
    entrypoint: String,
    shards: Vec<i32>,
    developer_id: Option<String>,
    res: &mut Response,
) {
    if shards.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(
            serde_json::json!({ "error": "ParallelWasmMap requires at least 1 shard" }),
        ));
        return;
    }
    let job_id = job_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("wasm-map-{}", uuid::Uuid::new_v4().simple()));
    let dev_id = developer_id.unwrap_or_else(|| "nexus-compute".to_string());

    let query = PlacementQuery {
        backend: Some(BackendKind::Wasm),
        require_hard_isolated: false,
        min_cpu: 1,
        min_ram_mb: 16,
        min_vram_mb: 0,
        requires: vec![],
        labels: vec![],
        affinity_key: None,
        require_inference_endpoint: false,
        exclude_nodes: BTreeSet::new(),
    };
    let workers = match select_ranked_nodes_4d(st, &query).await {
        Ok(w) if !w.is_empty() => w,
        Ok(_) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({
                "error": "No eligible Wasm compute worker nodes available in cluster"
            })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    // ZCZS boundary: decode base64 ONCE at the ingress JSON API boundary into a single shared `Bytes`
    // buffer; every internal mesh shard dispatch shares via O(1) refcount and sends raw binary
    // `application/octet-stream` directly to worker nodes (ZERO base64/JSON wrapping on the mesh!).
    let wasm_bytes = match B64.decode(&wasm_b64) {
        Ok(b) => Bytes::from(b),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": format!("Invalid wasm_b64: {}", e) })));
            return;
        }
    };

    let worker_entries: Vec<BootstrapNodeEntry> = workers.iter().map(|(e, _, _)| e.clone()).collect();
    let started = Instant::now();
    let mut join_set = tokio::task::JoinSet::new();

    for (idx, input_val) in shards.iter().copied().enumerate() {
        let st_c = st.clone();
        let workers_c = worker_entries.clone();
        let jid_c = job_id.clone();
        let wasm_share = wasm_bytes.clone(); // O(1) atomic refcount share — zero byte copy!
        let entry_c = entrypoint.clone();
        join_set.spawn(async move {
            let node_kid = st_c.current_node_key_id();
            let node_sk = st_c.current_privkey();
            let raft_term = st_c.openraft.raft.metrics().borrow().current_term.max(1);
            let extra_hdrs = vec![
                ("X-Nexus-Job-Id".to_string(), jid_c),
                ("X-Nexus-Shard-Index".to_string(), idx.to_string()),
                ("X-Nexus-Shard-Input".to_string(), input_val.to_string()),
                ("X-Nexus-Entrypoint".to_string(), entry_c),
                ("X-Nexus-Fencing-Epoch".to_string(), raft_term.to_string()),
            ];

            // Round-robin primary assignment with automatic failover across remaining healthy workers!
            let total_w = workers_c.len();
            let mut last_err = anyhow!("No worker succeeded");
            for attempt in 0..total_w {
                let target = &workers_c[(idx + attempt) % total_w];
                let url = st_c.peer_api_url(&target.api_addr);
                match client::daemon_api_bytes_signed_tls(
                    "POST",
                    &url,
                    "/mesh/v1/compute/run-shard",
                    Some("application/octet-stream"),
                    &wasm_share,
                    &extra_hdrs,
                    &node_kid,
                    &node_sk,
                    st_c.tls_client.as_ref(),
                )
                .await
                {
                    Ok((200, _, resp_bytes)) => {
                        let parsed: MeshRunWasmShardResponse = serde_json::from_slice(&resp_bytes)?;
                        return Ok(parsed);
                    }
                    Ok((status, _, resp_bytes)) => {
                        last_err = anyhow!(
                            "Worker '{}' returned HTTP {}: {}",
                            target.node_id,
                            status,
                            String::from_utf8_lossy(&resp_bytes)
                        );
                    }
                    Err(e) => {
                        last_err = anyhow!("Worker '{}' unreachable: {}", target.node_id, e);
                    }
                }
            }
            Err(last_err)
        });
    }

    let mut results: Vec<MeshRunWasmShardResponse> = Vec::with_capacity(shards.len());
    while let Some(res_item) = join_set.join_next().await {
        match res_item {
            Ok(Ok(shard_resp)) => results.push(shard_resp),
            Ok(Err(e)) => {
                res.status_code(StatusCode::BAD_GATEWAY);
                res.render(Json(serde_json::json!({
                    "error": format!("Distributed Wasm shard execution failed: {}", e)
                })));
                return;
            }
            Err(e) => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        }
    }
    results.sort_by_key(|r| r.shard_index);

    // Slice 4: Commit real CPU compute metering per participating worker node!
    let mut node_durations: BTreeMap<String, (u64, u32)> = BTreeMap::new();
    for r in &results {
        let entry = node_durations.entry(r.executed_on.clone()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(r.duration_ms.max(1));
        entry.1 = entry.1.saturating_add(1);
    }
    let mut metered_txs = Vec::new();
    for (nid, (dur_ms, shard_cnt)) in &node_durations {
        let tx_id = format!("econ-cpu-{}-{}", job_id, nid);
        if let Ok(resp) = commit_economic_usage_event(
            st,
            EconomicMeterInput {
                tx_id: tx_id.clone(),
                job_id: job_id.clone(),
                event_kind: EconomicEventKind::CpuComputeJob,
                node_id: nid.clone(),
                developer_id: dev_id.clone(),
                user_id: user_id.to_string(),
                cpu_cores: (*shard_cnt).max(1),
                gpu_vram_mb: 0,
                gpu_count: 0,
                storage_bytes: 0,
                duration_ms: *dur_ms,
                tokens_processed: 0,
            },
        )
        .await
        {
            metered_txs.push(resp);
        }
    }

    let nodes_used: Vec<String> = node_durations.keys().cloned().collect();
    res.render(Json(serde_json::json!({
        "ok": true,
        "kind": "parallel_wasm_map",
        "job_id": job_id,
        "shard_count": results.len(),
        "nodes_used": nodes_used,
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "results": results,
        "economic_settlements": metered_txs
    })));
}

#[allow(clippy::too_many_arguments)]
async fn handle_inference_job(
    st: &Arc<DaemonState>,
    user_id: &str,
    job_id: Option<String>,
    model: String,
    prompt: String,
    hardware_preference: Option<String>,
    min_vram_mb: u64,
    min_cpu: u32,
    mut requires: Vec<String>,
    labels: Vec<String>,
    affinity_key: Option<String>,
    developer_id: Option<String>,
    api_format: Option<String>,
    res: &mut Response,
) {
    let job_id = job_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("infer-{}", uuid::Uuid::new_v4().simple()));
    let dev_id = developer_id.unwrap_or_else(|| format!("model:{}", model));
    let hw_pref = hardware_preference
        .as_deref()
        .unwrap_or("any")
        .trim()
        .to_ascii_lowercase();

    if hw_pref == "gpu" && !requires.iter().any(|r| r.eq_ignore_ascii_case("gpu")) {
        requires.push("gpu".to_string());
    }

    let query = PlacementQuery {
        backend: None,
        require_hard_isolated: false,
        min_cpu: min_cpu.max(1),
        min_ram_mb: 64,
        min_vram_mb,
        requires,
        labels,
        affinity_key,
        require_inference_endpoint: true,
        exclude_nodes: BTreeSet::new(),
    };

    let ranked = match select_ranked_nodes_4d(st, &query).await {
        Ok(r) if !r.is_empty() => r,
        Ok(_) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({
                "error": format!(
                    "No eligible inference provider node found (hardware_preference='{}', min_vram_mb={}, min_cpu={})",
                    hw_pref, min_vram_mb, min_cpu
                )
            })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    // If operator explicitly requested `"cpu"` preference, prefer a CPU-only inference node when one
    // is available (saving GPU capacity for GPU inference jobs!), falling back to best ranked node.
    let (target_entry, target_cap, score) = if hw_pref == "cpu" {
        ranked
            .iter()
            .find(|(_, cap, _)| {
                cap.resources
                    .as_ref()
                    .map(|r| r.gpus.is_empty())
                    .unwrap_or(true)
            })
            .cloned()
            .unwrap_or_else(|| ranked[0].clone())
    } else {
        ranked[0].clone()
    };

    let target_url = st.peer_api_url(&target_entry.api_addr);
    let infer_req = MeshInferRequest {
        job_id: job_id.clone(),
        model: model.clone(),
        prompt,
        api_format,
    };

    let (status_code, val) = match client::daemon_api_json_signed_tls(
        "POST",
        &target_url,
        "/mesh/v1/compute/infer",
        Some(&serde_json::to_value(&infer_req).unwrap_or_default()),
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({
                "error": format!("Inference dispatch to '{}' failed: {}", target_entry.node_id, e)
            })));
            return;
        }
    };

    if status_code != 200 {
        res.status_code(StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY));
        res.render(Json(val));
        return;
    }

    let parsed: MeshInferResponse = match serde_json::from_value(val) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({
                "error": format!("Malformed inference response from '{}': {}", target_entry.node_id, e)
            })));
            return;
        }
    };

    // Slice 4: Commit real AI inference economic settlement (VPR + RLP + GCI)!
    let target_res = target_cap.resources.clone();
    let gpu_count = target_res
        .as_ref()
        .map(|r| r.gpus.len() as u32)
        .unwrap_or(0);
    let gpu_vram_mb = target_res
        .as_ref()
        .map(|r| r.total_vram_total_mb())
        .unwrap_or(0);
    let econ = commit_economic_usage_event(
        st,
        EconomicMeterInput {
            tx_id: format!("econ-infer-{}", job_id),
            job_id: job_id.clone(),
            event_kind: EconomicEventKind::AiInference,
            node_id: target_entry.node_id.clone(),
            developer_id: dev_id,
            user_id: user_id.to_string(),
            cpu_cores: target_cap.cpu_cores.max(1),
            gpu_vram_mb,
            gpu_count,
            storage_bytes: 0,
            duration_ms: parsed.duration_ms.max(1),
            tokens_processed: parsed.total_tokens.max(1),
        },
    )
    .await
    .ok();

    res.render(Json(serde_json::json!({
        "ok": true,
        "kind": "inference",
        "job_id": job_id,
        "model": parsed.model,
        "routed_node_id": target_entry.node_id,
        "routing_score": score,
        "hardware_class": parsed.hardware_class,
        "gpu_models": parsed.gpu_models,
        "output": parsed.output,
        "prompt_tokens": parsed.prompt_tokens,
        "completion_tokens": parsed.completion_tokens,
        "total_tokens": parsed.total_tokens,
        "duration_ms": parsed.duration_ms,
        "economic_settlement": econ
    })));
}

#[handler]
pub async fn mesh_compute_run_shard(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_ascii_lowercase();
    let hdr_job_id = req
        .headers()
        .get("x-nexus-job-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let hdr_shard_idx = req
        .headers()
        .get("x-nexus-shard-index")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok());
    let hdr_input = req
        .headers()
        .get("x-nexus-shard-input")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i32>().ok());
    let hdr_entry = req
        .headers()
        .get("x-nexus-entrypoint")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let hdr_epoch = parse_header_u64(req, "x-nexus-fencing-epoch");

    let Some((caller_kid, raw_body)) = authenticate_node_peer(req, &st, false, res).await else {
        return;
    };

    // Prefer native ZCZS raw binary `application/octet-stream` (zero JSON/base64!); retain JSON
    // decoding only if an external JSON caller posts `application/json`.
    let (job_id, shard_index, input, entrypoint, wasm_bytes) =
        if content_type.contains("application/json") {
            let payload: MeshRunWasmShardRequest = match serde_json::from_slice(&raw_body) {
                Ok(p) => p,
                Err(e) => {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(serde_json::json!({ "error": e.to_string() })));
                    return;
                }
            };
            let decoded = match B64.decode(&payload.wasm_b64) {
                Ok(b) => b,
                Err(e) => {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(
                        serde_json::json!({ "error": format!("Invalid wasm_b64: {}", e) }),
                    ));
                    return;
                }
            };
            (
                payload.job_id,
                payload.shard_index,
                payload.input,
                payload.entrypoint,
                decoded,
            )
        } else {
            (
                hdr_job_id.unwrap_or_else(|| "shard-job".to_string()),
                hdr_shard_idx.unwrap_or(0),
                hdr_input.unwrap_or(0),
                hdr_entry.unwrap_or_else(default_wasm_shard_entry),
                raw_body,
            )
        };

    let started = Instant::now();
    #[cfg(feature = "exec-wasm")]
    {
        let lease_wl_id = format!(
            "wasm-shard:{}:{}:{}",
            job_id,
            shard_index,
            uuid::Uuid::new_v4().simple()
        );
        let lease = match acquire_bound_compute_lease(
            &st,
            lease_wl_id,
            format!("compute:wasm-shard:{}:{}", job_id, shard_index),
            caller_kid,
            hdr_epoch,
            1,
            32,
            0,
            1,
        )
        .await
        {
            Ok(l) => l,
            Err(e) => {
                render_host_capacity_error(res, e);
                return;
            }
        };
        let entrypoint_c = entrypoint.clone();
        let exec_res = tokio::task::spawn_blocking(move || -> Result<(i32, u64)> {
            let mut cfg = wasmtime::Config::new();
            cfg.consume_fuel(true);
            let engine = wasmtime::Engine::new(&cfg)
                .map_err(|e| anyhow!("Wasmtime engine error: {}", e))?;
            let module = wasmtime::Module::new(&engine, &wasm_bytes)
                .map_err(|e| anyhow!("Wasmtime compile error: {}", e))?;
            let initial_fuel = 10_000_000u64;
            let mut store = wasmtime::Store::new(&engine, ());
            store
                .set_fuel(initial_fuel)
                .map_err(|e| anyhow!("set_fuel error: {}", e))?;
            let linker = wasmtime::Linker::new(&engine);
            let instance = linker
                .instantiate(&mut store, &module)
                .map_err(|e| anyhow!("Wasmtime instantiate error: {}", e))?;

            let output =
                if let Ok(f) = instance.get_typed_func::<i32, i32>(&mut store, &entrypoint_c) {
                    f.call(&mut store, input)
                        .map_err(|e| anyhow!("Wasmtime '{}' trapped: {}", entrypoint_c, e))?
                } else if let Ok(f) = instance.get_typed_func::<(), i32>(&mut store, &entrypoint_c)
                {
                    f.call(&mut store, ())
                        .map_err(|e| anyhow!("Wasmtime '{}' trapped: {}", entrypoint_c, e))?
                } else if let Ok(f) = instance.get_typed_func::<(), ()>(&mut store, &entrypoint_c)
                {
                    f.call(&mut store, ())
                        .map_err(|e| anyhow!("Wasmtime '{}' trapped: {}", entrypoint_c, e))?;
                    0
                } else {
                    anyhow::bail!(
                        "Wasm module does not export compatible shard function '{}'",
                        entrypoint_c
                    );
                };
            let remaining = store.get_fuel().unwrap_or(0);
            let consumed = initial_fuel.saturating_sub(remaining);
            Ok((output, consumed))
        })
        .await;
        let _ = lease.release().await;

        match exec_res {
            Ok(Ok((output, fuel_consumed))) => {
                res.render(Json(MeshRunWasmShardResponse {
                    ok: true,
                    job_id,
                    shard_index,
                    input,
                    output,
                    executed_on: st.node_id.clone(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    fuel_consumed,
                }));
            }
            Ok(Err(e)) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
            }
            Err(e) => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
            }
        }
    }
    #[cfg(not(feature = "exec-wasm"))]
    {
        let _ = (
            caller_kid,
            hdr_epoch,
            job_id,
            shard_index,
            input,
            entrypoint,
            wasm_bytes,
            started,
        );
        res.status_code(StatusCode::NOT_IMPLEMENTED);
        res.render(Json(serde_json::json!({
            "error": format!("Node '{}' was compiled without `exec-wasm`", st.node_id)
        })));
    }
}

#[handler]
pub async fn mesh_compute_infer(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let hdr_epoch = parse_header_u64(req, "x-nexus-fencing-epoch");
    let Some((caller_kid, raw_body)) = authenticate_node_peer(req, &st, false, res).await else {
        return;
    };
    let payload: MeshInferRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(ref endpoint) = st.inference_endpoint else {
        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        res.render(Json(serde_json::json!({
            "error": format!("Node '{}' has no --inference-endpoint configured", st.node_id)
        })));
        return;
    };
    let infer_lease = match acquire_bound_compute_lease(
        &st,
        format!("infer:{}:{}", payload.job_id, uuid::Uuid::new_v4().simple()),
        format!("compute:infer:{}", payload.job_id),
        caller_kid,
        hdr_epoch,
        1,
        64,
        0,
        0,
    )
    .await
    {
        Ok(l) => l,
        Err(e) => {
            render_host_capacity_error(res, e);
            return;
        }
    };

    let fmt = payload
        .api_format
        .as_deref()
        .unwrap_or("auto")
        .to_ascii_lowercase();
    let use_ollama = fmt == "ollama"
        || (fmt == "auto" && (endpoint.contains(":11434") || endpoint.ends_with("/api/generate")));

    let (req_path, req_json) = if use_ollama {
        let path = if endpoint.ends_with("/api/generate") {
            ""
        } else {
            "/api/generate"
        };
        (
            path,
            serde_json::json!({
                "model": payload.model,
                "prompt": payload.prompt,
                "stream": false
            }),
        )
    } else {
        let path = if endpoint.ends_with("/chat/completions") {
            ""
        } else if endpoint.ends_with("/v1") {
            "/chat/completions"
        } else {
            "/v1/chat/completions"
        };
        (
            path,
            serde_json::json!({
                "model": payload.model,
                "messages": [{ "role": "user", "content": payload.prompt }],
                "stream": false
            }),
        )
    };

    let started = Instant::now();
    let body_bytes = serde_json::to_vec(&req_json).unwrap_or_default();
    let (status_code, _hdrs, resp_bytes) = match client::daemon_api_raw_bytes_tls(
        "POST",
        endpoint,
        req_path,
        Some("application/json"),
        &body_bytes,
        None,
        &[("Accept".to_string(), "application/json".to_string())],
        None,
    )
    .await
    {
        Ok(r) => {
            let _ = infer_lease.release().await;
            r
        }
        Err(e) => {
            let _ = infer_lease.release().await;
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({
                "error": format!("Upstream inference provider '{}' failed: {}", endpoint, e)
            })));
            return;
        }
    };
    let duration_ms = started.elapsed().as_millis() as u64;

    if status_code < 200 || status_code >= 300 {
        res.status_code(StatusCode::BAD_GATEWAY);
        res.render(Json(serde_json::json!({
            "error": format!(
                "Upstream inference provider '{}' returned HTTP {}: {}",
                endpoint,
                status_code,
                String::from_utf8_lossy(&resp_bytes)
            )
        })));
        return;
    }

    let val: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap_or_else(|_| {
        serde_json::json!({ "response": String::from_utf8_lossy(&resp_bytes).to_string() })
    });

    // Extract standard OpenAI OR Ollama response fields cleanly
    let output = val["choices"][0]["message"]["content"]
        .as_str()
        .or_else(|| val["response"].as_str())
        .or_else(|| val["output"].as_str())
        .unwrap_or("")
        .to_string();

    let prompt_tokens = val["usage"]["prompt_tokens"]
        .as_u64()
        .or_else(|| val["prompt_eval_count"].as_u64())
        .unwrap_or_else(|| (payload.prompt.split_whitespace().count() as u64).max(1));
    let completion_tokens = val["usage"]["completion_tokens"]
        .as_u64()
        .or_else(|| val["eval_count"].as_u64())
        .unwrap_or_else(|| (output.split_whitespace().count() as u64).max(1));
    let total_tokens = val["usage"]["total_tokens"]
        .as_u64()
        .unwrap_or_else(|| prompt_tokens.saturating_add(completion_tokens));

    let local_res = st.current_node_resources().await;
    let hardware_class = if !local_res.gpus.is_empty() {
        "gpu".to_string()
    } else {
        "cpu".to_string()
    };
    let gpu_models: Vec<String> = local_res.gpus.iter().map(|g| g.name.clone()).collect();

    res.render(Json(MeshInferResponse {
        ok: true,
        job_id: payload.job_id,
        model: payload.model,
        executed_on: st.node_id.clone(),
        hardware_class,
        gpu_models,
        output,
        prompt_tokens,
        completion_tokens,
        total_tokens,
        duration_ms,
    }));
}

// =============================================================================
// 4. Slice 4 — Live Economic Kernel Metering, Balances, & Audit Ledger API
// =============================================================================

#[derive(Debug, Clone)]
pub struct EconomicMeterInput {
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
}

/// Commit a real metered resource/compute/storage event into OpenRaft's deterministic Economic Kernel.
pub async fn commit_economic_usage_event(
    st: &Arc<DaemonState>,
    input: EconomicMeterInput,
) -> Result<serde_json::Value> {
    // Pull real observed uptime_bps and green sustainability flag for `input.node_id`
    let (uptime_bps, is_green, hw_gpus) = {
        let map = st.peer_health.read().unwrap_or_else(|p| p.into_inner());
        if let Some(h) = map.get(&input.node_id) {
            (
                h.uptime_bps,
                h.resources.is_green,
                h.resources.gpus.clone(),
            )
        } else if input.node_id == st.node_id {
            let local_res = st.base_local_resources.clone();
            (10_000, local_res.is_green, local_res.gpus)
        } else {
            (10_000, false, Vec::<GpuInfo>::new())
        }
    };

    let gpu_count = if input.gpu_count > 0 {
        input.gpu_count
    } else if input.gpu_vram_mb > 0 {
        hw_gpus.len().max(1) as u32
    } else {
        0
    };

    let wr = st
        .openraft
        .raft
        .client_write(NexusRaftCommand::RecordEconomicUsage {
            tx_id: input.tx_id,
            job_id: input.job_id,
            event_kind: input.event_kind,
            node_id: input.node_id,
            developer_id: input.developer_id,
            user_id: input.user_id,
            cpu_cores: input.cpu_cores,
            gpu_vram_mb: input.gpu_vram_mb,
            gpu_count,
            storage_bytes: input.storage_bytes,
            duration_ms: input.duration_ms,
            tokens_processed: input.tokens_processed,
            uptime_bps,
            is_green,
            timestamp_ms: now_ms(),
        })
        .await
        .map_err(|e| anyhow!("OpenRaft RecordEconomicUsage failed: {}", e))?;

    match wr.data {
        NexusRaftResponse::EconomicUsageRecorded {
            tx_id,
            total_micro_za,
            platform_micro_za,
            node_micro_za,
            developer_micro_za,
            vpr_rate_milli,
            deduplicated,
        } => Ok(serde_json::json!({
            "tx_id": tx_id,
            "total_micro_za": total_micro_za,
            "platform_micro_za": platform_micro_za,
            "node_micro_za": node_micro_za,
            "developer_micro_za": developer_micro_za,
            "vpr_rate_milli": vpr_rate_milli,
            "deduplicated": deduplicated
        })),
        other => anyhow::bail!("Unexpected RecordEconomicUsage response: {:?}", other),
    }
}

fn format_micro_za(micro: i64) -> String {
    let sign = if micro < 0 { "-" } else { "" };
    let abs = micro.unsigned_abs();
    format!("{}{}.{:06}", sign, abs / MICRO_ZA_PER_ZA, abs % MICRO_ZA_PER_ZA)
}

/// `GET /api/v1/economy/summary` — Authenticated (`ReadOnly`) summary of VPR/RLP/GCI state.
#[handler]
pub async fn api_economy_summary(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    match st.openraft.state_machine.read_applied_state() {
        Ok((last_applied, applied)) => {
            let disputes_open = applied
                .disputes
                .values()
                .filter(|d| {
                    matches!(
                        d.state,
                        crate::mesh::openraft_proto::DisputeState::Escrowed
                            | crate::mesh::openraft_proto::DisputeState::Appealed
                    )
                })
                .count();
            let mut formatted_balances: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (acct, micro) in &applied.za_balances_micro {
                formatted_balances.insert(
                    acct.clone(),
                    serde_json::json!({
                        "micro_za": micro,
                        "za": format_micro_za(*micro),
                    }),
                );
            }
            res.render(Json(serde_json::json!({
                "ok": true,
                "node_id": st.node_id,
                "raft_applied_index": last_applied.map(|id| id.index).unwrap_or(0),
                "accounts": applied.za_balances_micro.len(),
                "balances": formatted_balances,
                "za_balances_micro": applied.za_balances_micro,
                "ledger_entries": applied.economic_ledger.len(),
                "disputes_total": applied.disputes.len(),
                "disputes_open": disputes_open,
                "slashes_finalized": applied.slashes.len(),
                "settlement_epochs": applied.settlements.len(),
                "gci": applied.gci
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
pub async fn api_economy_balances(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    let (_, applied) = match st.openraft.state_machine.read_applied_state() {
        Ok(v) => v,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    let mut formatted_balances: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (acct, micro) in &applied.za_balances_micro {
        formatted_balances.insert(
            acct.clone(),
            serde_json::json!({
                "micro_za": micro,
                "za": format_micro_za(*micro)
            }),
        );
    }

    let vpr_cfg = VprConfig::default();
    let node_vpr: Vec<serde_json::Value> = st
        .peer_health
        .read()
        .map(|map| {
            map.values()
                .map(|h| {
                    let gpu_count = h.resources.gpus.len() as u32;
                    let rate = calculate_payout_rate(
                        &vpr_cfg,
                        (h.uptime_bps as f64) / 10_000.0,
                        h.resources.is_green,
                        h.resources.cpu_cores,
                        gpu_count,
                    );
                    serde_json::json!({
                        "node_id": h.node_id,
                        "healthy": h.healthy,
                        "uptime_bps": h.uptime_bps,
                        "is_green": h.resources.is_green,
                        "cpu_cores": h.resources.cpu_cores,
                        "gpu_count": gpu_count,
                        "vpr_rate": rate
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    res.render(Json(serde_json::json!({
        "ok": true,
        "micro_za_per_za": MICRO_ZA_PER_ZA,
        "rlp_split_bps": {
            "platform": 50,
            "node_provider": 6450,
            "developer": 3500
        },
        "balances_micro_za": applied.za_balances_micro,
        "balances": formatted_balances,
        "node_vpr": node_vpr,
        "gci": applied.gci
    })));
}

#[handler]
pub async fn api_economy_ledger(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => res.render(Json(serde_json::json!({
            "ok": true,
            "count": applied.economic_ledger.len(),
            "gci": applied.gci,
            "ledger": applied.economic_ledger
        }))),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

// =============================================================================
// 6. Workstream 6 — Distributed CPU/GPU Pipelines, Parallel Infer Batch & OS Enforcement
// =============================================================================

/// `GET /api/v1/compute/enforcement` — Empirically probed local OS resource enforcement report
/// (real Linux cgroup v2 writability + GPU `CUDA_VISIBLE_DEVICES`/`ROCR_VISIBLE_DEVICES` posture).
#[handler]
pub async fn api_compute_enforcement(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    let gpu_count = st.base_local_resources.gpus.len();
    let report = crate::compute::enforcement::probe_host_resource_enforcement(gpu_count);
    res.render(Json(serde_json::json!({
        "ok": true,
        "node_id": st.node_id,
        "gpu_count": gpu_count,
        "enforcement": report
    })));
}

/// Pure binary stage kernel executed with ZCZS raw byte ownership (`Vec<u8>` -> `Bytes`, zero JSON/base64).
fn execute_binary_stage_op(op: &str, param: Option<&str>, input: &[u8]) -> Result<Vec<u8>> {
    match op.trim().to_ascii_lowercase().as_str() {
        "xor_mask" => {
            let mask = param
                .and_then(|p| p.parse::<u8>().ok())
                .unwrap_or(0x5A);
            Ok(input.iter().map(|b| b ^ mask).collect())
        }
        "reverse_bytes" => {
            let mut out = input.to_vec();
            out.reverse();
            Ok(out)
        }
        "scale_f32" => {
            if input.len() % 4 != 0 {
                anyhow::bail!(
                    "scale_f32 stage requires input length divisible by 4 (got {})",
                    input.len()
                );
            }
            let factor: f32 = param.and_then(|p| p.parse().ok()).unwrap_or(2.0);
            let mut out = Vec::with_capacity(input.len());
            for chunk in input.chunks_exact(4) {
                let v = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                out.extend_from_slice(&(v * factor).to_le_bytes());
            }
            Ok(out)
        }
        "blake3_digest" => Ok(blake3::hash(input).as_bytes().to_vec()),
        other => anyhow::bail!("Unsupported binary compute stage op '{}'", other),
    }
}

/// `POST /mesh/v1/compute/run-stage` — ZCZS raw binary (`application/octet-stream`) pipeline stage
/// executor! Receives raw stage bytes, applies real OS resource enforcement (`apply_process_resource_limits`),
/// executes the kernel, and streams raw binary output bytes back with metadata in compact HTTP headers!
#[handler]
pub async fn mesh_compute_run_stage(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let op = req
        .headers()
        .get("x-nexus-stage-op")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let param = req
        .headers()
        .get("x-nexus-stage-param")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let job_id = req
        .headers()
        .get("x-nexus-job-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("pipeline")
        .to_string();
    let stage_id = req
        .headers()
        .get("x-nexus-stage-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("s0")
        .to_string();
    let req_cpu: u32 = req
        .headers()
        .get("x-nexus-stage-cpu")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let req_ram: u64 = req
        .headers()
        .get("x-nexus-stage-ram")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let wants_gpu = req
        .headers()
        .get("x-nexus-stage-hw")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| h.eq_ignore_ascii_case("gpu"));
    let hdr_epoch = parse_header_u64(req, "x-nexus-fencing-epoch");
    let hdr_vram_mb = parse_header_u64(req, "x-nexus-min-vram-mb").unwrap_or(0);

    let Some((caller, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };

    let stage_lease = match acquire_bound_compute_lease(
        &st,
        format!(
            "stage:{}:{}:{}",
            job_id,
            stage_id,
            uuid::Uuid::new_v4().simple()
        ),
        format!("compute:stage:{}:{}", job_id, stage_id),
        caller,
        hdr_epoch,
        req_cpu.max(1),
        req_ram.max(1),
        if wants_gpu { hdr_vram_mb } else { 0 },
        0,
    )
    .await
    {
        Ok(l) => l,
        Err(e) => {
            render_host_capacity_error(res, e);
            return;
        }
    };

    let started = Instant::now();
    let gpu_indices: Vec<usize> = if wants_gpu && !st.base_local_resources.gpus.is_empty() {
        vec![0]
    } else {
        vec![]
    };
    let enforcement_handle = crate::compute::enforcement::apply_process_resource_limits(
        &format!("{}-{}", job_id, stage_id),
        req_cpu,
        req_ram,
        &gpu_indices,
    );

    let output = match execute_binary_stage_op(&op, param.as_deref(), &raw_body) {
        Ok(o) => {
            let _ = stage_lease.release().await;
            o
        }
        Err(e) => {
            let _ = stage_lease.release().await;
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let duration_ms = started.elapsed().as_millis().max(1) as u64;
    let hw_class = if !st.base_local_resources.gpus.is_empty() && wants_gpu {
        "gpu"
    } else {
        "cpu"
    };

    use salvo::http::header::{HeaderName, HeaderValue};
    res.headers_mut().insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(hv) = HeaderValue::from_str(&st.node_id) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-nexus-executed-on"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(hw_class) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-nexus-hardware-class"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&duration_ms.to_string()) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-nexus-duration-ms"), hv);
    }
    if let Ok(enf_json) = serde_json::to_string(&enforcement_handle.report) {
        if let Ok(hv) = HeaderValue::from_str(&enf_json) {
            res.headers_mut()
                .insert(HeaderName::from_static("x-nexus-enforcement"), hv);
        }
    }
    res.write_body(Bytes::from(output)).ok();
}

async fn handle_distributed_pipeline(
    st: &Arc<DaemonState>,
    user_id: &str,
    job_id: Option<String>,
    input_b64: String,
    stages: Vec<PipelineStageSpec>,
    developer_id: Option<String>,
    res: &mut Response,
) {
    if stages.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": "DistributedPipeline requires at least 1 stage"
        })));
        return;
    }
    let mut current_bytes = match B64.decode(&input_b64) {
        Ok(b) => Bytes::from(b),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({
                "error": format!("Invalid input_b64: {}", e)
            })));
            return;
        }
    };

    let job_id = job_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("pipe-{}", uuid::Uuid::new_v4().simple()));
    let dev_id = developer_id.unwrap_or_else(|| "nexus-pipeline".to_string());
    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();

    let mut stage_traces = Vec::with_capacity(stages.len());

    for (idx, stage) in stages.iter().enumerate() {
        let hw = stage.hardware.trim().to_ascii_lowercase();
        let mut requires = Vec::new();
        if hw == "gpu" {
            requires.push("gpu".to_string());
        }
        let exclude: BTreeSet<String> = stage.exclude_nodes.iter().cloned().collect();
        let query = PlacementQuery {
            backend: None,
            require_hard_isolated: false,
            min_cpu: stage.min_cpu.max(1),
            min_ram_mb: stage.min_ram_mb,
            min_vram_mb: stage.min_vram_mb,
            requires,
            labels: vec![],
            affinity_key: Some(format!("{}:{}", job_id, stage.stage_id)),
            require_inference_endpoint: false,
            exclude_nodes: exclude,
        };
        let candidates = match select_ranked_nodes_4d(st, &query).await {
            Ok(c) if !c.is_empty() => c,
            Ok(_) => {
                res.status_code(StatusCode::SERVICE_UNAVAILABLE);
                res.render(Json(serde_json::json!({
                    "error": format!("No eligible {} worker nodes found for stage '{}'", hw, stage.stage_id)
                })));
                return;
            }
            Err(e) => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        };

        let input_len = current_bytes.len();
        let mut attempts = 0usize;
        let mut stage_done = None;
        let mut last_err = String::new();

        for (entry, cap, _score) in candidates {
            attempts += 1;
            let url = st.peer_api_url(&entry.api_addr);
            let raft_term = st.openraft.raft.metrics().borrow().current_term.max(1);
            let mut hdrs = vec![
                ("X-Nexus-Stage-Op".to_string(), stage.operation.clone()),
                ("X-Nexus-Job-Id".to_string(), job_id.clone()),
                ("X-Nexus-Stage-Id".to_string(), stage.stage_id.clone()),
                ("X-Nexus-Stage-Cpu".to_string(), stage.min_cpu.max(1).to_string()),
                ("X-Nexus-Stage-Ram".to_string(), stage.min_ram_mb.to_string()),
                ("X-Nexus-Stage-Hw".to_string(), hw.clone()),
                ("X-Nexus-Fencing-Epoch".to_string(), raft_term.to_string()),
                ("X-Nexus-Min-Vram-Mb".to_string(), stage.min_vram_mb.to_string()),
            ];
            if let Some(ref p) = stage.param {
                hdrs.push(("X-Nexus-Stage-Param".to_string(), p.clone()));
            }
            match client::daemon_api_bytes_signed_tls(
                "POST",
                &url,
                "/mesh/v1/compute/run-stage",
                Some("application/octet-stream"),
                &current_bytes,
                &hdrs,
                &node_kid,
                &node_sk,
                st.tls_client.as_ref(),
            )
            .await
            {
                Ok((200, resp_hdrs, out_bytes)) => {
                    let duration_ms: u64 = resp_hdrs
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("x-nexus-duration-ms"))
                        .and_then(|(_, v)| v.parse().ok())
                        .unwrap_or(1);
                    let hw_class = resp_hdrs
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("x-nexus-hardware-class"))
                        .map(|(_, v)| v.clone())
                        .unwrap_or_else(|| hw.clone());
                    let enforcement: serde_json::Value = resp_hdrs
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("x-nexus-enforcement"))
                        .and_then(|(_, v)| serde_json::from_str(v).ok())
                        .unwrap_or(serde_json::Value::Null);
                    stage_done = Some((entry, cap, out_bytes, duration_ms, hw_class, enforcement));
                    break;
                }
                Ok((code, _, body)) => {
                    last_err = format!(
                        "node '{}' HTTP {}: {}",
                        entry.node_id,
                        code,
                        String::from_utf8_lossy(&body)
                    );
                }
                Err(e) => {
                    last_err = format!("node '{}' transport error: {}", entry.node_id, e);
                }
            }
        }

        let Some((entry, cap, out_bytes, duration_ms, hw_class, enforcement)) = stage_done else {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({
                "error": format!("Stage '{}' failed across all candidates: {}", stage.stage_id, last_err)
            })));
            return;
        };

        let gpu_count = cap
            .resources
            .as_ref()
            .map(|r| r.gpus.len() as u32)
            .unwrap_or(0);
        let gpu_vram = cap
            .resources
            .as_ref()
            .map(|r| r.total_vram_total_mb())
            .unwrap_or(0);
        let event_kind = if hw_class == "gpu" {
            EconomicEventKind::GpuComputeJob
        } else {
            EconomicEventKind::CpuComputeJob
        };

        let _ = commit_economic_usage_event(
            st,
            EconomicMeterInput {
                tx_id: format!("econ-pipe-{}-s{}", job_id, idx),
                job_id: job_id.clone(),
                event_kind,
                node_id: entry.node_id.clone(),
                developer_id: dev_id.clone(),
                user_id: user_id.to_string(),
                cpu_cores: stage.min_cpu.max(1),
                gpu_vram_mb: if hw_class == "gpu" { gpu_vram } else { 0 },
                gpu_count: if hw_class == "gpu" { gpu_count } else { 0 },
                storage_bytes: out_bytes.len() as u64,
                duration_ms,
                tokens_processed: 0,
            },
        )
        .await;

        let output_len = out_bytes.len();
        current_bytes = out_bytes;
        stage_traces.push(serde_json::json!({
            "stage_id": stage.stage_id,
            "operation": stage.operation,
            "executed_on": entry.node_id,
            "hardware_class": hw_class,
            "attempts": attempts,
            "input_bytes": input_len,
            "output_bytes": output_len,
            "duration_ms": duration_ms,
            "enforcement": enforcement,
        }));
    }

    res.render(Json(serde_json::json!({
        "ok": true,
        "job_kind": "distributed_pipeline",
        "job_id": job_id,
        "stage_count": stage_traces.len(),
        "stages": stage_traces,
        "output_b64": B64.encode(&current_bytes),
        "output_bytes": current_bytes.len(),
    })));
}

#[allow(clippy::too_many_arguments)]
async fn handle_parallel_infer_batch(
    st: &Arc<DaemonState>,
    user_id: &str,
    job_id: Option<String>,
    model: String,
    prompts: Vec<String>,
    hardware_preference: Option<String>,
    min_vram_mb: u64,
    min_cpu: u32,
    developer_id: Option<String>,
    api_format: Option<String>,
    res: &mut Response,
) {
    if prompts.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": "ParallelInferBatch requires at least 1 prompt"
        })));
        return;
    }
    let job_id = job_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("infer-batch-{}", uuid::Uuid::new_v4().simple()));
    let dev_id = developer_id.unwrap_or_else(|| "nexus-ai".to_string());
    let hw_pref = hardware_preference
        .unwrap_or_else(|| "any".to_string())
        .to_ascii_lowercase();
    let mut requires = Vec::new();
    if hw_pref == "gpu" {
        requires.push("gpu".to_string());
    }
    let query = PlacementQuery {
        backend: None,
        require_hard_isolated: false,
        min_cpu: min_cpu.max(1),
        min_ram_mb: 128,
        min_vram_mb,
        requires,
        labels: vec![],
        affinity_key: None,
        require_inference_endpoint: true,
        exclude_nodes: BTreeSet::new(),
    };
    let workers = match select_ranked_nodes_4d(st, &query).await {
        Ok(w) if !w.is_empty() => w,
        Ok(_) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({
                "error": "No eligible inference worker nodes available"
            })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let mut futs = Vec::with_capacity(prompts.len());
    for (idx, prompt) in prompts.into_iter().enumerate() {
        let st_c = st.clone();
        let workers_c = workers.clone();
        let job_c = job_id.clone();
        let model_c = model.clone();
        let fmt_c = api_format.clone();
        let kid_c = node_kid.clone();
        let sk_c = node_sk.clone();
        futs.push(async move {
            let mut last_err = String::new();
            for offset in 0..workers_c.len() {
                let (ref entry, ref cap, _) = workers_c[(idx + offset) % workers_c.len()];
                let url = st_c.peer_api_url(&entry.api_addr);
                let req_body = serde_json::to_value(MeshInferRequest {
                    job_id: format!("{}-{}", job_c, idx),
                    model: model_c.clone(),
                    prompt: prompt.clone(),
                    api_format: fmt_c.clone(),
                })
                .unwrap();
                match client::daemon_api_json_signed_tls(
                    "POST",
                    &url,
                    "/mesh/v1/compute/infer",
                    Some(&req_body),
                    &kid_c,
                    &sk_c,
                    st_c.tls_client.as_ref(),
                )
                .await
                {
                    Ok((200, json)) => {
                        if let Ok(resp) = serde_json::from_value::<MeshInferResponse>(json) {
                            return Ok((idx, resp, cap.clone()));
                        }
                    }
                    Ok((code, json)) => {
                        last_err = format!("{} HTTP {}: {}", entry.node_id, code, json);
                    }
                    Err(e) => {
                        last_err = format!("{} error: {}", entry.node_id, e);
                    }
                }
            }
            Err(anyhow!("Prompt {} failed on all inference nodes: {}", idx, last_err))
        });
    }

    let results = futures::future::join_all(futs).await;
    let mut items = Vec::with_capacity(results.len());
    let mut total_tokens = 0u64;
    let mut nodes_used: BTreeSet<String> = BTreeSet::new();

    for r in results {
        match r {
            Ok((idx, resp, cap)) => {
                total_tokens = total_tokens.saturating_add(resp.total_tokens);
                nodes_used.insert(resp.executed_on.clone());
                let gpu_count = cap.resources.as_ref().map(|x| x.gpus.len() as u32).unwrap_or(0);
                let gpu_vram = cap.resources.as_ref().map(|x| x.total_vram_total_mb()).unwrap_or(0);
                let _ = commit_economic_usage_event(
                    st,
                    EconomicMeterInput {
                        tx_id: format!("econ-infer-batch-{}-{}", job_id, idx),
                        job_id: job_id.clone(),
                        event_kind: EconomicEventKind::AiInference,
                        node_id: resp.executed_on.clone(),
                        developer_id: dev_id.clone(),
                        user_id: user_id.to_string(),
                        cpu_cores: cap.cpu_cores.max(1),
                        gpu_vram_mb: gpu_vram,
                        gpu_count,
                        storage_bytes: 0,
                        duration_ms: resp.duration_ms.max(1),
                        tokens_processed: resp.total_tokens.max(1),
                    },
                )
                .await;
                items.push(serde_json::json!({
                    "index": idx,
                    "executed_on": resp.executed_on,
                    "hardware_class": resp.hardware_class,
                    "output": resp.output,
                    "total_tokens": resp.total_tokens,
                    "duration_ms": resp.duration_ms,
                }));
            }
            Err(e) => {
                res.status_code(StatusCode::BAD_GATEWAY);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        }
    }

    res.render(Json(serde_json::json!({
        "ok": true,
        "job_kind": "parallel_infer_batch",
        "job_id": job_id,
        "model": model,
        "batch_size": items.len(),
        "total_tokens": total_tokens,
        "nodes_used": nodes_used.into_iter().collect::<Vec<_>>(),
        "results": items,
    })));
}

// =============================================================================
// 6. Real Vendor-Neutral Distributed GPU Compute (WGSL via `wgpu` + ZCZS `NXGP` v1)
// =============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct ApiGpuComputeRunRequest {
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default = "default_gpu_entry")]
    pub entry_point: String,
    pub wgsl: String,
    /// Hex-encoded or base64-encoded binary input buffer (`input_hex` takes precedence).
    #[serde(default)]
    pub input_hex: Option<String>,
    #[serde(default)]
    pub input_b64: Option<String>,
    pub output_len: usize,
    #[serde(default = "default_gpu_workgroups")]
    pub workgroups: [u32; 3],
    #[serde(default)]
    pub min_vram_mb: u64,
    #[serde(default)]
    pub exclude_nodes: Vec<String>,
    #[serde(default)]
    pub target_node_id: Option<String>,
    #[serde(default = "default_allow_fallback_gpu")]
    pub allow_fallback_adapter: bool,
    #[serde(default)]
    pub developer_id: Option<String>,
}

fn default_gpu_entry() -> String {
    "main".to_string()
}

fn default_gpu_workgroups() -> [u32; 3] {
    [1, 1, 1]
}

fn default_allow_fallback_gpu() -> bool {
    true
}

/// `GET /api/v1/compute/gpu/adapters` — Inspect real vendor-neutral GPU compute adapters on this node
/// plus aggregated cluster GPU telemetry.
#[handler]
pub async fn api_compute_gpu_adapters(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    let local_adapters = crate::compute::gpu_compute::enumerate_gpu_adapters();
    res.render(Json(serde_json::json!({
        "ok": true,
        "node_id": st.node_id,
        "exec_gpu_compiled": cfg!(feature = "exec-gpu"),
        "local_adapters": local_adapters,
    })));
}

/// `POST /mesh/v1/compute/gpu/run` — Node-authenticated ZCZS raw binary `NXGP` v1 GPU compute
/// execution endpoint (ZERO Base64/JSON on the mesh data plane!).
#[handler]
pub async fn mesh_compute_gpu_run(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let hdr_epoch = parse_header_u64(req, "x-nexus-fencing-epoch");
    let hdr_vram_mb = parse_header_u64(req, "x-nexus-min-vram-mb").unwrap_or(0);
    let hdr_job_id = req
        .headers()
        .get("x-nexus-job-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("gpu-run")
        .to_string();
    let Some((caller_kid, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    let dispatch = match crate::compute::gpu_compute::decode_nxgp_request(Bytes::from(raw_body)) {
        Ok(d) => d,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let gpu_lease = match acquire_bound_compute_lease(
        &st,
        format!("gpu:{}:{}", hdr_job_id, uuid::Uuid::new_v4().simple()),
        format!("compute:gpu:{}", hdr_job_id),
        caller_kid,
        hdr_epoch,
        1,
        64,
        hdr_vram_mb,
        0,
    )
    .await
    {
        Ok(l) => l,
        Err(e) => {
            render_host_capacity_error(res, e);
            return;
        }
    };
    let exec_res = crate::compute::gpu_compute::execute_wgsl_compute(dispatch).await;
    let _ = gpu_lease.release().await;
    match exec_res {
        Ok(result) => {
            let encoded = crate::compute::gpu_compute::encode_nxgp_response(&result);
            res.headers_mut().insert(
                salvo::http::header::CONTENT_TYPE,
                salvo::http::header::HeaderValue::from_static("application/octet-stream"),
            );
            res.status_code(StatusCode::OK);
            let _ = res.write_body(encoded);
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `POST /api/v1/compute/gpu/run` — Operator-authenticated distributed GPU compute execution:
/// ranks cluster nodes via 4D GPU placement, forwards raw binary `NXGP` v1 frames over
/// `/mesh/v1/compute/gpu/run` with automatic failover across GPU nodes, and meters the completed
/// execution into the OpenRaft micro-ZA economic ledger!
#[handler]
pub async fn api_compute_gpu_run(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    match maybe_forward_mutation_to_leader(req, &st, res).await {
        Ok(Some(())) => return,
        Ok(None) => {}
        Err(err) => {
            render_auth_error(res, err);
            return;
        }
    }
    let Some((auth, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };

    let payload: ApiGpuComputeRunRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let input_bytes = if let Some(ref hx) = payload.input_hex {
        match hex::decode(hx.trim()) {
            Ok(b) => Bytes::from(b),
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": format!("Invalid input_hex: {}", e) })));
                return;
            }
        }
    } else if let Some(ref b64) = payload.input_b64 {
        match B64.decode(b64.trim()) {
            Ok(b) => Bytes::from(b),
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": format!("Invalid input_b64: {}", e) })));
                return;
            }
        }
    } else {
        Bytes::new()
    };

    let job_id = payload
        .job_id
        .unwrap_or_else(|| format!("gpu-job-{}", now_ms()));
    let dev_id = payload
        .developer_id
        .unwrap_or_else(|| auth.key_id.clone());

    let dispatch = crate::compute::gpu_compute::GpuComputeDispatch {
        entry_point: payload.entry_point.clone(),
        wgsl_source: payload.wgsl.clone(),
        input_bytes,
        output_len: payload.output_len,
        workgroups: payload.workgroups,
        allow_fallback_adapter: payload.allow_fallback_adapter,
    };
    let nxgp_req_bytes = match crate::compute::gpu_compute::encode_nxgp_request(&dispatch) {
        Ok(b) => b,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    // 1. 4D GPU-aware node ranking across the live cluster (honoring explicit `exclude_nodes` / `target_node_id`)!
    let exclude_set: BTreeSet<String> = payload.exclude_nodes.iter().cloned().collect();
    let mut ranked = select_ranked_nodes_4d(
        &st,
        &PlacementQuery {
            min_vram_mb: payload.min_vram_mb,
            exclude_nodes: exclude_set,
            ..Default::default()
        },
    )
    .await
    .unwrap_or_default();

    if let Some(ref target) = payload.target_node_id {
        ranked.retain(|(e, _, _)| e.node_id == *target);
    }

    // Sort GPU-advertising nodes ahead of non-GPU nodes while preserving 4D score order.
    ranked.sort_by(|a, b| {
        let a_gpu = a.1.resources.as_ref().map(|r| !r.gpus.is_empty()).unwrap_or(false);
        let b_gpu = b.1.resources.as_ref().map(|r| !r.gpus.is_empty()).unwrap_or(false);
        b_gpu
            .cmp(&a_gpu)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.node_id.cmp(&b.0.node_id))
    });

    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let raft_term = st.openraft.raft.metrics().borrow().current_term.max(1);
    let gpu_fwd_hdrs = vec![
        ("X-Nexus-Job-Id".to_string(), job_id.clone()),
        ("X-Nexus-Fencing-Epoch".to_string(), raft_term.to_string()),
        ("X-Nexus-Min-Vram-Mb".to_string(), payload.min_vram_mb.to_string()),
    ];
    let mut last_err = String::from("No eligible GPU compute node available");
    let mut executed_outcome: Option<(
        String,
        Option<NodeCapabilitiesResponse>,
        crate::compute::gpu_compute::GpuComputeResult,
    )> = None;

    for (entry, cap, _) in &ranked {
        if entry.node_id == st.node_id {
            match acquire_bound_compute_lease(
                &st,
                format!("gpu-local:{}:{}", job_id, uuid::Uuid::new_v4().simple()),
                format!("compute:gpu:{}", job_id),
                auth.key_id.clone(),
                Some(raft_term),
                1,
                64,
                payload.min_vram_mb,
                0,
            )
            .await
            {
                Ok(lease) => {
                    let exec_res =
                        crate::compute::gpu_compute::execute_wgsl_compute(dispatch.clone()).await;
                    let _ = lease.release().await;
                    match exec_res {
                        Ok(r) => {
                            executed_outcome = Some((st.node_id.clone(), Some(cap.clone()), r));
                            break;
                        }
                        Err(e) => {
                            last_err = format!("local {} error: {}", st.node_id, e);
                        }
                    }
                }
                Err(e) => {
                    last_err = format!("local {} capacity denied: {}", st.node_id, e);
                }
            }
        } else {
            let url = st.peer_api_url(&entry.api_addr);
            match client::daemon_api_bytes_signed_tls(
                "POST",
                &url,
                "/mesh/v1/compute/gpu/run",
                Some("application/octet-stream"),
                &nxgp_req_bytes,
                &gpu_fwd_hdrs,
                &node_kid,
                &node_sk,
                st.tls_client.as_ref(),
            )
            .await
            {
                Ok((200, _, raw_resp)) => {
                    match crate::compute::gpu_compute::decode_nxgp_response(raw_resp) {
                        Ok(r) => {
                            executed_outcome = Some((entry.node_id.clone(), Some(cap.clone()), r));
                            break;
                        }
                        Err(e) => {
                            last_err = format!("{} decode error: {}", entry.node_id, e);
                        }
                    }
                }
                Ok((code, _, body)) => {
                    last_err = format!(
                        "{} HTTP {}: {}",
                        entry.node_id,
                        code,
                        String::from_utf8_lossy(&body)
                    );
                }
                Err(e) => {
                    last_err = format!("{} transport error: {}", entry.node_id, e);
                }
            }
        }
    }

    // Fallback to local execution ONLY when neither `target_node_id` nor `exclude_nodes` excludes self
    if executed_outcome.is_none()
        && ranked.is_empty()
        && payload.target_node_id.is_none()
        && !payload.exclude_nodes.iter().any(|n| n == &st.node_id)
    {
        match acquire_bound_compute_lease(
            &st,
            format!("gpu-fallback:{}:{}", job_id, uuid::Uuid::new_v4().simple()),
            format!("compute:gpu:{}", job_id),
            auth.key_id.clone(),
            Some(raft_term),
            1,
            64,
            payload.min_vram_mb,
            0,
        )
        .await
        {
            Ok(lease) => {
                let exec_res = crate::compute::gpu_compute::execute_wgsl_compute(dispatch).await;
                let _ = lease.release().await;
                match exec_res {
                    Ok(r) => {
                        executed_outcome = Some((st.node_id.clone(), None, r));
                    }
                    Err(e) => {
                        last_err = format!("local {} error: {}", st.node_id, e);
                    }
                }
            }
            Err(e) => {
                last_err = format!("local {} capacity denied: {}", st.node_id, e);
            }
        }
    }

    let Some((executed_on, cap_opt, result)) = executed_outcome else {
        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        res.render(Json(serde_json::json!({
            "ok": false,
            "error": last_err,
        })));
        return;
    };

    // 2. Automatically meter real GPU execution into OpenRaft's micro-ZA economic ledger!
    // Honest VRAM accounting: never fabricate fallback VRAM defaults (0 + vram_measured=false when unknown).
    let (gpu_vram_mb, gpu_vram_measured, gpu_count) = cap_opt
        .as_ref()
        .and_then(|c| c.resources.as_ref())
        .map(|r| {
            let measured = !r.gpus.is_empty() && r.gpus.iter().all(|g| g.vram_measured);
            (r.total_vram_total_mb(), measured, r.gpus.len() as u32)
        })
        .unwrap_or((0, false, 0));
    let duration_ms = (result.elapsed_us / 1000).max(1);
    let econ_tx_id = format!("econ-gpu-{}", job_id);
    let ledger_recorded = commit_economic_usage_event(
        &st,
        EconomicMeterInput {
            tx_id: econ_tx_id.clone(),
            job_id: job_id.clone(),
            event_kind: EconomicEventKind::GpuComputeJob,
            node_id: executed_on.clone(),
            developer_id: dev_id,
            user_id: auth.key_id.clone(),
            cpu_cores: cap_opt.as_ref().map(|c| c.cpu_cores).unwrap_or(1).max(1),
            gpu_vram_mb,
            gpu_count,
            storage_bytes: 0,
            duration_ms,
            tokens_processed: ((payload.workgroups[0] as u64)
                .saturating_mul(payload.workgroups[1] as u64)
                .saturating_mul(payload.workgroups[2] as u64))
            .max(1),
        },
    )
    .await
    .is_ok();

    res.render(Json(serde_json::json!({
        "ok": true,
        "job_id": job_id,
        "executed_on": executed_on,
        "adapter_name": result.adapter_name,
        "backend": result.backend,
        "vram_total_mb": gpu_vram_mb,
        "vram_measured": gpu_vram_measured,
        "elapsed_us": result.elapsed_us,
        "output_len": result.output_bytes.len(),
        "output_hex": hex::encode(&result.output_bytes),
        "output_b64": B64.encode(&result.output_bytes),
        "ledger_tx_id": econ_tx_id,
        "ledger_recorded": ledger_recorded,
    })));
}

pub const MAX_GPU_MAP_SHARDS: usize = 64;
pub const MAX_GPU_MAP_TOTAL_BYTES: usize = 32 * 1024 * 1024;
pub const GPU_MAP_SHARD_TIMEOUT_SECS: u64 = 30;

fn default_retry_safe() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApiGpuMapRequest {
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default = "default_gpu_entry")]
    pub entry_point: String,
    pub wgsl: String,
    /// Array of hex-encoded binary input shards; each shard runs concurrently on a distinct
    /// cluster GPU node via raw binary TLS 1.3 `NXGP` v1 and is reassembled in exact order!
    pub shards_hex: Vec<String>,
    pub shard_output_lens: Vec<usize>,
    #[serde(default = "default_gpu_workgroups")]
    pub workgroups_per_shard: [u32; 3],
    #[serde(default)]
    pub min_vram_mb: u64,
    #[serde(default = "default_allow_fallback_gpu")]
    pub allow_fallback_adapter: bool,
    /// Whether failed shards may be automatically retried on surviving cluster nodes.
    /// Defaults to `true` for pure WGSL compute kernels; set `false` for workloads with
    /// external side effects so ambiguous failures are never replayed.
    #[serde(default = "default_retry_safe")]
    pub retry_safe: bool,
    #[serde(default)]
    pub developer_id: Option<String>,
}

/// `POST /api/v1/compute/gpu/map` — True multi-node distributed sharded GPU execution:
/// fans out N independent GPU shards concurrently across distinct cluster nodes via raw binary
/// `NXGP` v1 (`/mesh/v1/compute/gpu/run`, with strict limits, per-shard timeout, output validation,
/// retry-safe failover, all-or-nothing aggregation, and idempotent per-shard ledger settlement).
#[handler]
pub async fn api_compute_gpu_map(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    match maybe_forward_mutation_to_leader(req, &st, res).await {
        Ok(Some(())) => return,
        Ok(None) => {}
        Err(err) => {
            render_auth_error(res, err);
            return;
        }
    }
    let Some((auth, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let payload: ApiGpuMapRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    if payload.shards_hex.is_empty() || payload.shards_hex.len() != payload.shard_output_lens.len() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": "shards_hex must be non-empty and match shard_output_lens length"
        })));
        return;
    }
    if payload.shards_hex.len() > MAX_GPU_MAP_SHARDS {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": format!(
                "shards_hex count ({}) exceeds maximum allowed ({})",
                payload.shards_hex.len(),
                MAX_GPU_MAP_SHARDS
            )
        })));
        return;
    }

    let mut decoded_shards = Vec::with_capacity(payload.shards_hex.len());
    let mut total_input_bytes: usize = 0;
    let mut total_output_bytes: usize = 0;
    for (idx, hx) in payload.shards_hex.iter().enumerate() {
        let out_len = payload.shard_output_lens[idx];
        total_output_bytes = total_output_bytes.saturating_add(out_len);
        match hex::decode(hx.trim()) {
            Ok(b) => {
                total_input_bytes = total_input_bytes.saturating_add(b.len());
                if total_input_bytes > MAX_GPU_MAP_TOTAL_BYTES
                    || total_output_bytes > MAX_GPU_MAP_TOTAL_BYTES
                {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(serde_json::json!({
                        "error": format!(
                            "Aggregate GPU map payload exceeds maximum {} bytes (input={}, output={})",
                            MAX_GPU_MAP_TOTAL_BYTES, total_input_bytes, total_output_bytes
                        )
                    })));
                    return;
                }
                decoded_shards.push((idx, Bytes::from(b), out_len));
            }
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({
                    "error": format!("Invalid hex in shard {}: {}", idx, e)
                })));
                return;
            }
        }
    }

    let mut ranked = select_ranked_nodes_4d(
        &st,
        &PlacementQuery {
            min_vram_mb: payload.min_vram_mb,
            ..Default::default()
        },
    )
    .await
    .unwrap_or_default();
    ranked.sort_by(|a, b| {
        let a_gpu = a.1.resources.as_ref().map(|r| !r.gpus.is_empty()).unwrap_or(false);
        let b_gpu = b.1.resources.as_ref().map(|r| !r.gpus.is_empty()).unwrap_or(false);
        b_gpu
            .cmp(&a_gpu)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.node_id.cmp(&b.0.node_id))
    });
    if ranked.is_empty() {
        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        res.render(Json(serde_json::json!({ "error": "No eligible GPU worker nodes available" })));
        return;
    }

    let job_id = payload
        .job_id
        .unwrap_or_else(|| format!("gpu-map-{}", now_ms()));
    let dev_id = payload
        .developer_id
        .unwrap_or_else(|| auth.key_id.clone());
    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let expected_shards = decoded_shards.len();

    let mut futs = Vec::with_capacity(expected_shards);
    for (idx, shard_in, out_len) in decoded_shards {
        let st_c = st.clone();
        let workers = ranked.clone();
        let entry_c = payload.entry_point.clone();
        let wgsl_c = payload.wgsl.clone();
        let wg = payload.workgroups_per_shard;
        let allow_fb = payload.allow_fallback_adapter;
        let retry_safe = payload.retry_safe;
        let min_vram_c = payload.min_vram_mb;
        let jid_c = job_id.clone();
        let auth_kid_c = auth.key_id.clone();
        let kid_c = node_kid.clone();
        let sk_c = node_sk.clone();
        futs.push(async move {
            let dispatch = crate::compute::gpu_compute::GpuComputeDispatch {
                entry_point: entry_c,
                wgsl_source: wgsl_c,
                input_bytes: shard_in,
                output_len: out_len,
                workgroups: wg,
                allow_fallback_adapter: allow_fb,
            };
            let nxgp_req = crate::compute::gpu_compute::encode_nxgp_request(&dispatch)
                .map_err(|e| (idx, format!("NXGP encode error: {}", e), Vec::new()))?;
            let max_attempts = if retry_safe { workers.len() } else { 1 };
            let raft_term = st_c.openraft.raft.metrics().borrow().current_term.max(1);
            let fwd_hdrs = vec![
                ("X-Nexus-Job-Id".to_string(), format!("{}-s{}", jid_c, idx)),
                ("X-Nexus-Fencing-Epoch".to_string(), raft_term.to_string()),
                ("X-Nexus-Min-Vram-Mb".to_string(), min_vram_c.to_string()),
            ];
            let mut failed_nodes = Vec::new();
            let mut last_err = String::new();
            for offset in 0..max_attempts {
                let (ref entry, ref cap, _) = workers[(idx + offset) % workers.len()];
                let attempt_res = tokio::time::timeout(
                    std::time::Duration::from_secs(GPU_MAP_SHARD_TIMEOUT_SECS),
                    async {
                        if entry.node_id == st_c.node_id {
                            let lease = acquire_bound_compute_lease(
                                &st_c,
                                format!(
                                    "gpu-map:{}:{}:{}",
                                    jid_c,
                                    idx,
                                    uuid::Uuid::new_v4().simple()
                                ),
                                format!("compute:gpu-map:{}:{}", jid_c, idx),
                                auth_kid_c.clone(),
                                Some(raft_term),
                                1,
                                64,
                                min_vram_c,
                                0,
                            )
                            .await
                            .map_err(|e| format!("local {} capacity denied: {}", entry.node_id, e))?;
                            let exec_res =
                                crate::compute::gpu_compute::execute_wgsl_compute(dispatch.clone())
                                    .await;
                            let _ = lease.release().await;
                            exec_res.map_err(|e| format!("local {} error: {}", entry.node_id, e))
                        } else {
                            let url = st_c.peer_api_url(&entry.api_addr);
                            match client::daemon_api_bytes_signed_tls(
                                "POST",
                                &url,
                                "/mesh/v1/compute/gpu/run",
                                Some("application/octet-stream"),
                                &nxgp_req,
                                &fwd_hdrs,
                                &kid_c,
                                &sk_c,
                                st_c.tls_client.as_ref(),
                            )
                            .await
                            {
                                Ok((200, _, raw_resp)) => {
                                    crate::compute::gpu_compute::decode_nxgp_response(raw_resp)
                                        .map_err(|e| format!("{} invalid NXGP response: {}", entry.node_id, e))
                                }
                                Ok((code, _, body)) => Err(format!(
                                    "{} HTTP {}: {}",
                                    entry.node_id,
                                    code,
                                    String::from_utf8_lossy(&body)
                                )),
                                Err(e) => Err(format!("{} error: {}", entry.node_id, e)),
                            }
                        }
                    },
                )
                .await;

                match attempt_res {
                    Ok(Ok(r)) => {
                        if r.output_bytes.len() != out_len {
                            last_err = format!(
                                "{} returned shard {} output length {} (expected {})",
                                entry.node_id,
                                idx,
                                r.output_bytes.len(),
                                out_len
                            );
                            failed_nodes.push(entry.node_id.clone());
                        } else {
                            return Ok((idx, entry.node_id.clone(), cap.clone(), r, offset + 1, failed_nodes));
                        }
                    }
                    Ok(Err(e)) => {
                        last_err = e;
                        failed_nodes.push(entry.node_id.clone());
                    }
                    Err(_) => {
                        last_err = format!(
                            "{} timed out after {}s on shard {}",
                            entry.node_id, GPU_MAP_SHARD_TIMEOUT_SECS, idx
                        );
                        failed_nodes.push(entry.node_id.clone());
                    }
                }
            }
            Err((idx, format!("GPU shard {} failed ({} attempt(s), retry_safe={}): {}", idx, max_attempts, retry_safe, last_err), failed_nodes))
        });
    }

    let results = futures::future::join_all(futs).await;
    let mut completed = Vec::with_capacity(expected_shards);
    let mut shard_errors = Vec::new();
    for r in results {
        match r {
            Ok(item) => completed.push(item),
            Err((idx, err, failed_nodes)) => shard_errors.push(serde_json::json!({
                "shard_index": idx,
                "error": err,
                "failed_nodes": failed_nodes,
            })),
        }
    }

    // Strict all-or-nothing aggregation: never return partial results or settle incomplete jobs!
    if !shard_errors.is_empty() || completed.len() != expected_shards {
        drop(completed);
        res.status_code(StatusCode::BAD_GATEWAY);
        res.render(Json(serde_json::json!({
            "ok": false,
            "job_id": job_id,
            "completed_shards": expected_shards.saturating_sub(shard_errors.len()),
            "expected_shards": expected_shards,
            "error": format!("Distributed GPU map failed ({} of {} shards failed); partial output discarded", shard_errors.len(), expected_shards),
            "shard_errors": shard_errors,
        })));
        return;
    }

    completed.sort_by_key(|(idx, ..)| *idx);
    let mut combined = Vec::new();
    let mut shard_reports = Vec::with_capacity(completed.len());
    let mut nodes_used: BTreeSet<String> = BTreeSet::new();

    for (idx, executed_on, cap, out, attempts, failed_nodes) in completed {
        nodes_used.insert(executed_on.clone());
        combined.extend_from_slice(&out.output_bytes);
        let (gpu_vram, gpu_vram_measured, gpu_cnt) = cap
            .resources
            .as_ref()
            .map(|x| {
                let measured = !x.gpus.is_empty() && x.gpus.iter().all(|g| g.vram_measured);
                (x.total_vram_total_mb(), measured, x.gpus.len() as u32)
            })
            .unwrap_or((0, false, 0));
        // Idempotent per-shard settlement ID guarantees zero duplicate billing across failover retries!
        let tx_id = format!("econ-gpu-map-{}-{}", job_id, idx);
        let _ = commit_economic_usage_event(
            &st,
            EconomicMeterInput {
                tx_id: tx_id.clone(),
                job_id: job_id.clone(),
                event_kind: EconomicEventKind::GpuComputeJob,
                node_id: executed_on.clone(),
                developer_id: dev_id.clone(),
                user_id: auth.key_id.clone(),
                cpu_cores: cap.cpu_cores.max(1),
                gpu_vram_mb: gpu_vram,
                gpu_count: gpu_cnt,
                storage_bytes: 0,
                duration_ms: (out.elapsed_us / 1000).max(1),
                tokens_processed: ((payload.workgroups_per_shard[0] as u64)
                    * (payload.workgroups_per_shard[1] as u64)
                    * (payload.workgroups_per_shard[2] as u64))
                .max(1),
            },
        )
        .await;
        shard_reports.push(serde_json::json!({
            "shard_index": idx,
            "executed_on": executed_on,
            "attempts": attempts,
            "failed_nodes": failed_nodes,
            "adapter_name": out.adapter_name,
            "backend": out.backend,
            "vram_total_mb": gpu_vram,
            "vram_measured": gpu_vram_measured,
            "elapsed_us": out.elapsed_us,
            "output_len": out.output_bytes.len(),
            "ledger_tx_id": tx_id,
        }));
    }

    res.render(Json(serde_json::json!({
        "ok": true,
        "job_kind": "distributed_gpu_map",
        "job_id": job_id,
        "shard_count": shard_reports.len(),
        "nodes_used": nodes_used.into_iter().collect::<Vec<_>>(),
        "combined_output_len": combined.len(),
        "combined_output_hex": hex::encode(&combined),
        "shards": shard_reports,
    })));
}

// =============================================================================
// 7. Wasmtime Shared-Memory ZCZS Execution & Signed Hot-Loadable WASM Plugins
// =============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct ApiWasmShmRunRequest {
    #[serde(default = "default_shm_entrypoint")]
    pub entrypoint: String,
    pub wasm_b64: String,
    #[serde(default)]
    pub input_hex: Option<String>,
    #[serde(default)]
    pub input_b64: Option<String>,
    #[serde(default = "default_shm_max_mem_mb")]
    pub max_memory_mb: u32,
    #[serde(default = "default_shm_max_fuel")]
    pub max_fuel: u64,
}

fn default_shm_entrypoint() -> String {
    "handle".to_string()
}

fn default_shm_max_mem_mb() -> u32 {
    16
}

fn default_shm_max_fuel() -> u64 {
    5_000_000
}

/// `POST /api/v1/compute/wasm/shm-run` — Execute a Wasm module directly over genuine
/// `wasmtime::SharedMemory` zero-copy transport (`shared_memory_zero_copy`).
#[handler]
pub async fn api_compute_wasm_shm_run(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((auth, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    #[cfg(not(feature = "runtime-wasm"))]
    {
        let _ = (auth, raw_body);
        res.status_code(StatusCode::NOT_IMPLEMENTED);
        res.render(Json(serde_json::json!({
            "error": "Wasm shared-memory execution requires `--features exec-wasm`"
        })));
        return;
    }
    #[cfg(feature = "runtime-wasm")]
    {
        let payload: ApiWasmShmRunRequest = match serde_json::from_slice(&raw_body) {
            Ok(p) => p,
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        };
        let wasm_bytes = match B64.decode(payload.wasm_b64.trim()) {
            Ok(b) => b,
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": format!("Invalid wasm_b64: {}", e) })));
                return;
            }
        };
        let input_bytes = if let Some(ref hx) = payload.input_hex {
            match hex::decode(hx.trim()) {
                Ok(b) => b,
                Err(e) => {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(serde_json::json!({ "error": format!("Invalid input_hex: {}", e) })));
                    return;
                }
            }
        } else if let Some(ref b64) = payload.input_b64 {
            match B64.decode(b64.trim()) {
                Ok(b) => b,
                Err(e) => {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(serde_json::json!({ "error": format!("Invalid input_b64: {}", e) })));
                    return;
                }
            }
        } else {
            Vec::new()
        };

        let shm_lease = match acquire_bound_compute_lease(
            &st,
            format!("wasm-shm:{}", uuid::Uuid::new_v4().simple()),
            format!("compute:wasm-shm:{}", payload.entrypoint),
            auth.key_id,
            None,
            1,
            u64::from(payload.max_memory_mb).max(1),
            0,
            1,
        )
        .await
        {
            Ok(l) => l,
            Err(e) => {
                render_host_capacity_error(res, e);
                return;
            }
        };

        let run_res = crate::execution::wasm::execute_wasm_shared_memory_zero_copy(
            &wasm_bytes,
            &payload.entrypoint,
            &input_bytes,
            payload.max_memory_mb,
            payload.max_fuel,
        );
        let _ = shm_lease.release().await;
        match run_res {
            Ok(r) => res.render(Json(serde_json::json!({
                "ok": true,
                "node_id": st.node_id,
                "transport_mode": r.transport_mode,
                "fuel_consumed": r.fuel_consumed,
                "shared_memory_bytes": r.shared_memory_bytes,
                "elapsed_us": r.elapsed_us,
                "output_len": r.output_bytes.len(),
                "output_hex": hex::encode(&r.output_bytes),
                "output_b64": B64.encode(&r.output_bytes),
            }))),
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
            }
        }
    }
}

/// `POST /api/v1/compute/wasm/shm-run/raw` — Zero-JSON/Zero-Base64 raw binary Wasmtime
/// `SharedMemory` execution endpoint. Request body: `[u32_le wasm_len][wasm_bytes][input_bytes]`.
/// Response body: raw `application/octet-stream` guest output bytes!
#[handler]
pub async fn api_compute_wasm_shm_run_raw(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((auth, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    #[cfg(not(feature = "runtime-wasm"))]
    {
        let _ = (auth, raw_body);
        res.status_code(StatusCode::NOT_IMPLEMENTED);
        res.render(Json(serde_json::json!({
            "error": "Wasm shared-memory execution requires `--features exec-wasm`"
        })));
        return;
    }
    #[cfg(feature = "runtime-wasm")]
    {
        if raw_body.len() < 4 {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": "Raw SHM frame too short (< 4 bytes)" })));
            return;
        }
        let wasm_len = u32::from_le_bytes(raw_body[0..4].try_into().unwrap()) as usize;
        if 4 + wasm_len > raw_body.len() {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": "Raw SHM wasm_len exceeds body length" })));
            return;
        }
        let entrypoint = req
            .headers()
            .get("x-nexus-entrypoint")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("handle");
        let max_mem_mb: u32 = req
            .headers()
            .get("x-nexus-max-mem-mb")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(16);
        let max_fuel: u64 = req
            .headers()
            .get("x-nexus-max-fuel")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(5_000_000);

        let shm_lease = match acquire_bound_compute_lease(
            &st,
            format!("wasm-shm-raw:{}", uuid::Uuid::new_v4().simple()),
            format!("compute:wasm-shm-raw:{}", entrypoint),
            auth.key_id,
            None,
            1,
            u64::from(max_mem_mb).max(1),
            0,
            1,
        )
        .await
        {
            Ok(l) => l,
            Err(e) => {
                render_host_capacity_error(res, e);
                return;
            }
        };

        let run_res = crate::execution::wasm::execute_wasm_shared_memory_zero_copy(
            &raw_body[4..4 + wasm_len],
            entrypoint,
            &raw_body[4 + wasm_len..],
            max_mem_mb,
            max_fuel,
        );
        let _ = shm_lease.release().await;
        match run_res {
            Ok(r) => {
                res.headers_mut().insert(
                    salvo::http::header::CONTENT_TYPE,
                    salvo::http::header::HeaderValue::from_static("application/octet-stream"),
                );
                res.headers_mut().insert(
                    salvo::http::header::HeaderName::from_static("x-nexus-transport-mode"),
                    salvo::http::header::HeaderValue::from_static("shared_memory_zero_copy"),
                );
                res.status_code(StatusCode::OK);
                let _ = res.write_body(Bytes::from(r.output_bytes));
            }
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
            }
        }
    }
}

#[cfg(feature = "runtime-wasm")]
#[derive(Debug, Clone, Deserialize)]
pub struct ApiPluginInstallRequest {
    pub manifest: crate::execution::plugins::WasmPluginManifest,
    pub wasm_b64: String,
    #[serde(default)]
    pub signature: Option<crate::artifact::ArtifactSignatureEnvelope>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApiPluginInvokeRequest {
    #[serde(default)]
    pub input_hex: Option<String>,
    #[serde(default)]
    pub input_b64: Option<String>,
    #[serde(default)]
    pub input_utf8: Option<String>,
    #[serde(default)]
    pub required_capability: Option<String>,
}

/// `GET /api/v1/plugins` — List all live installed signed WASM plugins on this node.
#[handler]
pub async fn api_plugins_list(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    #[cfg(feature = "runtime-wasm")]
    {
        let list = st.plugins.list();
        res.render(Json(serde_json::json!({
            "ok": true,
            "node_id": st.node_id,
            "count": list.len(),
            "plugins": list,
        })));
    }
    #[cfg(not(feature = "runtime-wasm"))]
    {
        res.render(Json(serde_json::json!({
            "ok": true,
            "node_id": st.node_id,
            "count": 0,
            "plugins": [],
            "runtime_wasm_enabled": false,
        })));
    }
}

/// `POST /api/v1/plugins` — Cryptographically verify against OpenRaft `SYS_KEY_REGISTRY` and
/// hot-install (or upgrade) a portable WASM plugin without restarting the daemon.
#[handler]
pub async fn api_plugins_install(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_auth, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    #[cfg(not(feature = "runtime-wasm"))]
    {
        let _ = raw_body;
        res.status_code(StatusCode::NOT_IMPLEMENTED);
        res.render(Json(serde_json::json!({
            "error": "Signed WASM plugins require `--features exec-wasm`"
        })));
        return;
    }
    #[cfg(feature = "runtime-wasm")]
    {
        let payload: ApiPluginInstallRequest = match serde_json::from_slice(&raw_body) {
            Ok(p) => p,
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        };
        let wasm_bytes = match B64.decode(payload.wasm_b64.trim()) {
            Ok(b) => b,
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": format!("Invalid wasm_b64: {}", e) })));
                return;
            }
        };
        let policy = match st.live_artifact_policy().await {
            Ok(p) => p,
            Err(e) => {
                res.status_code(StatusCode::SERVICE_UNAVAILABLE);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        };
        // Strict Verify-Before-Store + Crash-Consistent Ordering:
        // 1. Cryptographically verify manifest+binary+signature BEFORE touching CAS, disk, or memory.
        if let Err(e) = crate::execution::plugins::WasmPluginRegistry::verify_signed_bundle(
            &payload.manifest,
            &wasm_bytes,
            payload.signature.as_ref(),
            &policy,
            st.dev_allow_unsigned_artifacts,
        ) {
            res.status_code(StatusCode::FORBIDDEN);
            res.render(Json(serde_json::json!({ "ok": false, "error": e.to_string() })));
            return;
        }
        // 2. Persist verified binary blob into CAS BEFORE publishing catalog/live registry.
        let cas_bytes = Bytes::from(wasm_bytes.clone());
        if let Err(e) = st.cas.put_verified_blob("plugins", "blobs/", cas_bytes).await {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({
                "ok": false,
                "error": format!("Failed persisting verified plugin binary to CAS: {}", e)
            })));
            return;
        }
        // 3. Transactionally compile-validate, fsync+rename catalog, and publish into live memory!
        match st.plugins.install_signed(
            payload.manifest,
            wasm_bytes,
            payload.signature.as_ref(),
            &policy,
            st.dev_allow_unsigned_artifacts,
        ) {
            Ok(info) => {
                res.status_code(StatusCode::CREATED);
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "node_id": st.node_id,
                    "plugin": info,
                })));
            }
            Err(e) => {
                res.status_code(StatusCode::FORBIDDEN);
                res.render(Json(serde_json::json!({ "ok": false, "error": e.to_string() })));
            }
        }
    }
}

/// `POST /api/v1/plugins/{plugin_id}/invoke` — Invoke an installed signed WASM plugin with
/// capability fencing, fuel/memory enforcement, and automatic OpenRaft micro-ZA metering!
#[handler]
pub async fn api_plugins_invoke(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((auth, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let plugin_id = req.param::<String>("plugin_id").unwrap_or_default();
    #[cfg(not(feature = "runtime-wasm"))]
    {
        let _ = (auth, raw_body, plugin_id);
        res.status_code(StatusCode::NOT_IMPLEMENTED);
        res.render(Json(serde_json::json!({
            "error": "Signed WASM plugins require `--features exec-wasm`"
        })));
        return;
    }
    #[cfg(feature = "runtime-wasm")]
    {
        let payload: ApiPluginInvokeRequest = if raw_body.is_empty() {
            ApiPluginInvokeRequest {
                input_hex: None,
                input_b64: None,
                input_utf8: None,
                required_capability: None,
            }
        } else {
            match serde_json::from_slice(&raw_body) {
                Ok(p) => p,
                Err(e) => {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(serde_json::json!({ "error": e.to_string() })));
                    return;
                }
            }
        };
        let input_bytes = if let Some(ref hx) = payload.input_hex {
            match hex::decode(hx.trim()) {
                Ok(b) => b,
                Err(e) => {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(serde_json::json!({ "error": format!("Invalid input_hex: {}", e) })));
                    return;
                }
            }
        } else if let Some(ref b64) = payload.input_b64 {
            match B64.decode(b64.trim()) {
                Ok(b) => b,
                Err(e) => {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(serde_json::json!({ "error": format!("Invalid input_b64: {}", e) })));
                    return;
                }
            }
        } else if let Some(ref s) = payload.input_utf8 {
            s.as_bytes().to_vec()
        } else {
            Vec::new()
        };

        // Live trust-policy enforcement on every invocation: after fresh OpenRaft quorum check,
        // re-verify the installed plugin's original signature against the current live key registry
        // so signers revoked while a node was offline or running are immediately blocked fail-closed!
        let policy = match st.live_artifact_policy().await {
            Ok(p) => p,
            Err(e) => {
                res.status_code(StatusCode::SERVICE_UNAVAILABLE);
                res.render(Json(serde_json::json!({
                    "ok": false,
                    "error": format!("Refusing plugin invocation without fresh trust policy: {}", e)
                })));
                return;
            }
        };
        if let Err(e) = st.plugins.verify_installed_against_policy(
            &plugin_id,
            &policy,
            st.dev_allow_unsigned_artifacts,
        ) {
            let code = if e.to_string().contains("not installed") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::FORBIDDEN
            };
            res.status_code(code);
            res.render(Json(serde_json::json!({ "ok": false, "error": e.to_string() })));
            return;
        }

        let plugin_lease = match acquire_bound_compute_lease(
            &st,
            format!("plugin:{}:{}", plugin_id, uuid::Uuid::new_v4().simple()),
            format!("compute:plugin:{}", plugin_id),
            auth.key_id.clone(),
            None,
            1,
            16,
            0,
            1,
        )
        .await
        {
            Ok(l) => l,
            Err(e) => {
                render_host_capacity_error(res, e);
                return;
            }
        };

        let invoke_res = st.plugins.invoke_with_host(
            &plugin_id,
            &input_bytes,
            payload.required_capability.as_deref(),
            crate::execution::plugins::PluginHostContext {
                nexus_db: Some(st.nexus_db.clone()),
            },
        );
        let _ = plugin_lease.release().await;
        match invoke_res {
            Ok(out) => {
                // Best-effort economic metering into OpenRaft micro-ZA ledger when running as leader
                let econ_tx_id = format!("econ-plugin-{}-{}", plugin_id, now_ms());
                let ledger_recorded = commit_economic_usage_event(
                    &st,
                    EconomicMeterInput {
                        tx_id: econ_tx_id.clone(),
                        job_id: format!("plugin:{}", plugin_id),
                        event_kind: EconomicEventKind::CpuComputeJob,
                        node_id: st.node_id.clone(),
                        developer_id: auth.key_id.clone(),
                        user_id: auth.key_id.clone(),
                        cpu_cores: 1,
                        gpu_vram_mb: 0,
                        gpu_count: 0,
                        storage_bytes: 0,
                        duration_ms: (out.elapsed_us / 1000).max(1),
                        tokens_processed: out.fuel_consumed.max(1),
                    },
                )
                .await
                .is_ok();
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "node_id": st.node_id,
                    "plugin_id": out.plugin_id,
                    "version": out.version,
                    "cid_blake3": out.cid_blake3,
                    "transport_mode": out.transport_mode,
                    "fuel_consumed": out.fuel_consumed,
                    "elapsed_us": out.elapsed_us,
                    "output_len": out.output_bytes.len(),
                    "output_hex": hex::encode(&out.output_bytes),
                    "output_b64": B64.encode(&out.output_bytes),
                    "output_utf8": String::from_utf8(out.output_bytes).ok(),
                    "ledger_tx_id": econ_tx_id,
                    "ledger_recorded": ledger_recorded,
                })));
            }
            Err(e) => {
                let code = if e.to_string().contains("not authorized for capability") {
                    StatusCode::FORBIDDEN
                } else if e.to_string().contains("not installed") {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::BAD_REQUEST
                };
                res.status_code(code);
                res.render(Json(serde_json::json!({ "ok": false, "error": e.to_string() })));
            }
        }
    }
}

/// `DELETE /api/v1/plugins/{plugin_id}` — Hot-unload a signed WASM plugin without restarting daemon.
#[handler]
pub async fn api_plugins_uninstall(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::Deployer, true, res)
        .await
        .is_none()
    {
        return;
    }
    let plugin_id = req.param::<String>("plugin_id").unwrap_or_default();
    #[cfg(feature = "runtime-wasm")]
    {
        match st.plugins.uninstall(&plugin_id) {
            Ok(removed) => res.render(Json(serde_json::json!({
                "ok": true,
                "node_id": st.node_id,
                "uninstalled": removed,
            }))),
            Err(e) => {
                res.status_code(StatusCode::NOT_FOUND);
                res.render(Json(serde_json::json!({ "ok": false, "error": e.to_string() })));
            }
        }
    }
    #[cfg(not(feature = "runtime-wasm"))]
    {
        let _ = plugin_id;
        res.status_code(StatusCode::NOT_IMPLEMENTED);
        res.render(Json(serde_json::json!({
            "error": "Signed WASM plugins require `--features exec-wasm`"
        })));
    }
}
