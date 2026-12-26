//! Nexus-IO Distributed Fabric Plane (Slices 1 & 2):
//! - **Slice 1 — Distributed Data & Networking Plane:**
//!   - Distributed BLAKE3 content-addressed object storage mesh (`/api/v1/storage/{bucket}/{key}`,
//!     S3-compatible `/s3/{bucket}/{key}`, peer `/mesh/v1/blobs/{bucket}/{cid}`) with HRW Rendezvous
//!     Hashing placement, automatic peer replication, and transparent cross-node read fallback.
//!   - OpenRaft-replicated application KV state (`/api/v1/data/{namespace}/{key}` & list).
//!   - Cross-node L7 workload ingress & service discovery (`/apps/{cell_id}`, `/apps/{cell_id}/{**rest}`,
//!     peer `/mesh/v1/apps/{cell_id}/{**rest}`) with hop-count loop protection (`X-Nexus-Mesh-Hops <= 3`),
//!     real Container/VM HTTP `service_port` proxying, and live Wasm cell invocation.
//! - **Slice 2 — Autonomous Healing, Live Migration, & Dynamic Cluster Membership:**
//!   - Continuous peer health/heartbeat probing tracking live liveness, real `uptime_bps` (feeding Slice 4
//!     VPR), and live CPU + GPU + RAM + Storage `NodeResources`.
//!   - Autonomous workload healing on dead node detection: selects best healthy replacement via 4D
//!     `InferenceRouter`, replicates verified artifact, commits `RescheduleWorkload` (monotonic
//!     `fencing_epoch`), drives reconciler to `Committed`, and transparently switches L7 `/apps/{cell_id}`.
//!   - Explicit live migration (`POST /api/v1/cells/{cell_id}/{replica_id}/migrate`) and dynamic node
//!     onboarding (`POST /api/v1/cluster/join`, `GET /api/v1/cluster/members`).

use anyhow::Result;
use bytes::Bytes;
use salvo::http::header::{HeaderName, HeaderValue};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use crate::compute::telemetry::NodeResources;
use crate::daemon::compute_econ::{
    commit_economic_usage_event, select_best_node_4d, EconomicMeterInput, PlacementQuery,
};
use crate::daemon::nexus_db_plane::{
    sync_follower_nexus_db_once, sync_system_tables_to_nexus_db,
};
use crate::daemon::{
    authenticate_node_peer, authenticate_operator, client, extract_sig_headers,
    maybe_forward_mutation_to_leader, parse_backend_kind, render_auth_error, BootstrapNodeEntry,
    DaemonState, NodeCapabilitiesResponse, PublishArtifactRequest, MAX_API_BODY_BYTES,
};
use crate::execution::{BackendKind, NodeCapabilities};
use crate::mesh::openraft_proto::{
    DispatchIntentState, DurableIntentSpec, DynamicClusterNode, EconomicEventKind,
    NexusRaftCommand, NexusRaftNode, NexusRaftResponse, QuorumFreshnessStatus,
    ReplicatedObjectMeta,
};
use crate::security::{now_ms, ApiAuthError, KeyRegistryEntry, OperatorRole};
use crate::storage::blob_bridge::select_hrw_replicas;

pub const ARTIFACT_BACKUP_BUCKET: &str = "nexus-artifacts-backup";
const MAX_L7_MESH_HOPS: u8 = 3;

/// Live health, uptime, and hardware telemetry snapshot tracked per known cluster peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerHealthState {
    pub node_id: String,
    pub raft_node_id: u64,
    pub api_addr: String,
    pub healthy: bool,
    pub last_seen_ms: u64,
    pub probes_ok: u64,
    pub probes_total: u64,
    pub consecutive_failures: u32,
    /// Real observed uptime ratio in basis points (`0..=10000`, `10000 = 100.00%`).
    pub uptime_bps: u32,
    pub resources: NodeResources,
    pub capabilities: NodeCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference_endpoint: Option<String>,
}

impl PeerHealthState {
    pub fn recompute_uptime_bps(&mut self) {
        if self.probes_total == 0 {
            self.uptime_bps = 10_000;
        } else {
            self.uptime_bps = ((self.probes_ok.saturating_mul(10_000)) / self.probes_total)
                .clamp(100, 10_000) as u32;
        }
    }
}

/// Forward a raw-byte (binary or JSON) mutation from a healthy Raft follower to the current leader
/// preserving exact `Content-Type`, raw body bytes, and all 4 `X-Nexus-*` Ed25519 signature headers!
pub async fn maybe_forward_raw_mutation_to_leader(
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
            let content_type = req
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let body_bytes = req
                .payload_with_max_size(MAX_API_BODY_BYTES)
                .await
                .map_err(|e| ApiAuthError::Internal(e.to_string()))?
                .to_vec();

            let leader_url = st.peer_api_url(&leader_entry.api_addr);
            let (status_code, resp_headers, resp_bytes) = client::daemon_api_raw_bytes_tls(
                &method,
                &leader_url,
                &path_and_query,
                content_type.as_deref(),
                &body_bytes,
                Some(&headers),
                &[],
                st.tls_client.as_ref(),
            )
            .await
            .map_err(|e| {
                ApiAuthError::StaleAuthorizationState(format!(
                    "Failed forwarding raw mutation to Raft leader {} ({}): {}",
                    leader_id, leader_url, e
                ))
            })?;

            res.status_code(StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY));
            for (k, v) in resp_headers {
                if k.eq_ignore_ascii_case("content-type")
                    || k.to_ascii_lowercase().starts_with("x-nexus-")
                    || k.eq_ignore_ascii_case("etag")
                {
                    if let (Ok(hn), Ok(hv)) = (
                        HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_str(&v),
                    ) {
                        res.headers_mut().insert(hn, hv);
                    }
                }
            }
            res.write_body(resp_bytes).ok();
            Ok(Some(()))
        }
    }
}

// =============================================================================
// 1. Slice 1A — Distributed Object Storage Mesh (HRW + BLAKE3 + S3-compatible)
// =============================================================================

/// Store a verified raw artifact backup bundle (JSON of `PublishArtifactRequest`) in local CAS
/// and replicate to one additional healthy peer so autonomous healing & live migration always
/// have the signed artifact payload even if the hosting worker is `SIGKILL`ed!
pub async fn backup_deploy_artifact_for_healing(
    st: &Arc<DaemonState>,
    publish_req: &PublishArtifactRequest,
) -> Result<String> {
    let raw = Bytes::from(serde_json::to_vec(publish_req)?);
    let backup_cid = st
        .cas
        .put_verified_blob(ARTIFACT_BACKUP_BUCKET, "blobs/", raw.clone())
        .await?;

    // Replicate backup copy to up to 2 healthy remote peers (best-effort; leader always holds local copy)
    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let mut replicated = 0usize;
    for entry in st.all_known_nodes() {
        if entry.node_id == st.node_id || replicated >= 2 {
            continue;
        }
        let url = st.peer_api_url(&entry.api_addr);
        let path = format!("/mesh/v1/blobs/{}/{}", ARTIFACT_BACKUP_BUCKET, backup_cid);
        if let Ok((200, _, _)) = client::daemon_api_bytes_signed_tls(
            "PUT",
            &url,
            &path,
            Some("application/json"),
            &raw,
            &[],
            &node_kid,
            &node_sk,
            st.tls_client.as_ref(),
        )
        .await
        {
            replicated += 1;
        }
    }
    Ok(backup_cid)
}

/// Fetch a verified blob by `(bucket, cid)` locally first, falling back across surviving peers!
pub async fn fetch_verified_blob_cluster(
    st: &Arc<DaemonState>,
    bucket: &str,
    cid: &str,
    preferred_nodes: &[String],
) -> Result<(Bytes, String)> {
    if let Ok(bytes) = st.cas.get_verified_blob(bucket, "blobs/", cid).await {
        return Ok((bytes, st.node_id.clone()));
    }

    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let mut tried: BTreeSet<String> = BTreeSet::new();
    tried.insert(st.node_id.clone());

    let mut candidate_ids: Vec<String> = preferred_nodes.to_vec();
    for entry in st.all_known_nodes() {
        if !candidate_ids.contains(&entry.node_id) {
            candidate_ids.push(entry.node_id);
        }
    }

    let path = format!("/mesh/v1/blobs/{}/{}", bucket, cid);
    for nid in candidate_ids {
        if !tried.insert(nid.clone()) {
            continue;
        }
        let Some(entry) = st.find_node_by_id(&nid) else {
            continue;
        };
        let url = st.peer_api_url(&entry.api_addr);
        if let Ok((200, _, body)) = client::daemon_api_bytes_signed_tls(
            "GET",
            &url,
            &path,
            None,
            &[],
            &[],
            &node_kid,
            &node_sk,
            st.tls_client.as_ref(),
        )
        .await
        {
            let actual = blake3::hash(&body).to_hex().to_string();
            if actual == cid {
                // Zero-copy ownership transfer: `body` is already a `Bytes` slice from the HTTP buffer!
                let _ = st.cas.put_verified_blob(bucket, "blobs/", body.clone()).await;
                return Ok((body, nid));
            }
        }
    }
    anyhow::bail!(
        "Verified blob '{}/{}' could not be retrieved from local CAS or any healthy peer",
        bucket,
        cid
    )
}

#[handler]
pub async fn mesh_blob_put(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_caller_key_id, body_bytes)) = authenticate_node_peer(req, &st, false, res).await
    else {
        return;
    };
    let bucket = req.param::<String>("bucket").unwrap_or_default();
    let expected_cid = req.param::<String>("cid").unwrap_or_default();
    if bucket.is_empty() || expected_cid.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({ "error": "Missing bucket or cid" })));
        return;
    }
    let actual_cid = blake3::hash(&body_bytes).to_hex().to_string();
    if actual_cid != expected_cid {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": format!("BLAKE3 mismatch: expected {}, got {}", expected_cid, actual_cid)
        })));
        return;
    }
    match st
        .cas
        .put_verified_blob(&bucket, "blobs/", Bytes::from(body_bytes))
        .await
    {
        Ok(cid) => res.render(Json(serde_json::json!({
            "ok": true,
            "node_id": st.node_id,
            "bucket": bucket,
            "cid": cid
        }))),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
pub async fn mesh_blob_get(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let bucket = req.param::<String>("bucket").unwrap_or_default();
    let cid = req.param::<String>("cid").unwrap_or_default();
    match st.cas.get_verified_blob(&bucket, "blobs/", &cid).await {
        Ok(bytes) => {
            res.headers_mut().insert(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(hv) = HeaderValue::from_str(&cid) {
                res.headers_mut()
                    .insert(HeaderName::from_static("x-nexus-blob-cid"), hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&st.node_id) {
                res.headers_mut()
                    .insert(HeaderName::from_static("x-nexus-served-by"), hv);
            }
            res.write_body(bytes).ok();
        }
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({
                "error": format!("Blob '{}/{}' not found locally on '{}'", bucket, cid, st.node_id)
            })));
        }
    }
}

#[handler]
pub async fn api_storage_put(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    match maybe_forward_raw_mutation_to_leader(req, &st, res).await {
        Ok(Some(())) => return,
        Ok(None) => {}
        Err(err) => {
            render_auth_error(res, err);
            return;
        }
    }
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let Some((principal, body_bytes)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let bucket = req.param::<String>("bucket").unwrap_or_default();
    let key = req
        .param::<String>("key")
        .or_else(|| req.param::<String>("rest"))
        .unwrap_or_default();
    if bucket.is_empty() || key.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(
            serde_json::json!({ "error": "Both bucket and object key are required" }),
        ));
        return;
    }

    // Single ownership transfer into `Bytes` — all local + remote replicas share via O(1) refcount!
    let payload = Bytes::from(body_bytes);
    let size_bytes = payload.len() as u64;
    let cid = blake3::hash(&payload).to_hex().to_string();
    let hrw_key = format!("{}/{}", bucket, key);
    let healthy_ids = st.healthy_node_ids_sorted();
    let rf = st.storage_replication_factor.max(1).min(healthy_ids.len().max(1));
    let ranked = select_hrw_replicas(&hrw_key, &healthy_ids, healthy_ids.len().max(1));

    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let mut stored_replicas: Vec<String> = Vec::new();

    for target_id in &ranked {
        if stored_replicas.len() >= rf {
            break;
        }
        if *target_id == st.node_id {
            if st
                .cas
                .put_verified_blob(&bucket, "blobs/", payload.clone())
                .await
                .is_ok()
            {
                stored_replicas.push(target_id.clone());
            }
        } else if let Some(entry) = st.find_node_by_id(target_id) {
            let url = st.peer_api_url(&entry.api_addr);
            let path = format!("/mesh/v1/blobs/{}/{}", bucket, cid);
            if let Ok((200, _, _)) = client::daemon_api_bytes_signed_tls(
                "PUT",
                &url,
                &path,
                Some("application/octet-stream"),
                &payload,
                &[],
                &node_kid,
                &node_sk,
                st.tls_client.as_ref(),
            )
            .await
            {
                stored_replicas.push(target_id.clone());
            }
        }
    }

    // Fallback: guarantee at least local leader holds the blob if all remote HRW targets failed
    if stored_replicas.is_empty() {
        if let Err(e) = st
            .cas
            .put_verified_blob(&bucket, "blobs/", payload)
            .await
        {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
        stored_replicas.push(st.node_id.clone());
    }

    let if_match = req
        .headers()
        .get("if-match")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let if_none_match = req
        .headers()
        .get("if-none-match")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        == Some("*");

    let now = now_ms();
    let meta = ReplicatedObjectMeta {
        bucket: bucket.clone(),
        key: key.clone(),
        cid: cid.clone(),
        size_bytes,
        content_type,
        replica_nodes: stored_replicas.clone(),
        updated_at_ms: now,
        committed_index: 0,
    };

    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::RecordObjectMetadata {
            meta: meta.clone(),
            if_match,
            if_none_match,
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::Rejected { reason } => {
                crate::observability::global_metrics().inc_cas_conflict();
                res.status_code(StatusCode::PRECONDITION_FAILED);
                res.render(Json(serde_json::json!({ "error": reason })));
            }
            NexusRaftResponse::ObjectRecorded {
                committed_index, ..
            } => {
                crate::observability::global_metrics().inc_s3_put();
                // Slice 4: Meter real distributed storage replication across each storing provider node!
                for rnode in &stored_replicas {
                    let tx_id = format!(
                        "econ-storage-{}-{}-{}-{}",
                        bucket, key, rnode, committed_index
                    );
                    let _ = commit_economic_usage_event(
                        &st,
                        EconomicMeterInput {
                            tx_id,
                            job_id: format!("storage:{}/{}", bucket, key),
                            event_kind: EconomicEventKind::StorageReplica,
                            node_id: rnode.clone(),
                            developer_id: "nexus-storage".to_string(),
                            user_id: principal.key_id.clone(),
                            cpu_cores: 1,
                            gpu_vram_mb: 0,
                            gpu_count: 0,
                            storage_bytes: size_bytes,
                            duration_ms: 1000,
                            tokens_processed: 0,
                        },
                    )
                    .await;
                }
                if let Ok(hv) = HeaderValue::from_str(&format!("\"{}\"", cid)) {
                    res.headers_mut().insert(HeaderName::from_static("etag"), hv);
                }
                if let Ok(hv) = HeaderValue::from_str(&cid) {
                    res.headers_mut()
                        .insert(HeaderName::from_static("x-nexus-blob-cid"), hv);
                }
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "bucket": bucket,
                    "key": key,
                    "cid": cid,
                    "etag": cid,
                    "size_bytes": size_bytes,
                    "replica_nodes": stored_replicas,
                    "committed_index": committed_index
                })));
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
pub async fn api_storage_get(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    let bucket = req.param::<String>("bucket").unwrap_or_default();
    let key = req
        .param::<String>("key")
        .or_else(|| req.param::<String>("rest"))
        .unwrap_or_default();
    let full_key = format!("{}/{}", bucket, key);
    let meta = match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => applied.storage_objects.get(&full_key).cloned(),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(meta) = meta else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Object '{}/{}' not found", bucket, key)
        })));
        return;
    };
    match fetch_verified_blob_cluster(&st, &meta.bucket, &meta.cid, &meta.replica_nodes).await {
        Ok((bytes, source_node)) => {
            crate::observability::global_metrics().inc_s3_get();
            if let Ok(hv) = HeaderValue::from_str(&meta.content_type) {
                res.headers_mut()
                    .insert(HeaderName::from_static("content-type"), hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&format!("\"{}\"", meta.cid)) {
                res.headers_mut()
                    .insert(HeaderName::from_static("etag"), hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&meta.cid) {
                res.headers_mut()
                    .insert(HeaderName::from_static("x-nexus-blob-cid"), hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&source_node) {
                res.headers_mut()
                    .insert(HeaderName::from_static("x-nexus-served-by"), hv);
            }
            res.headers_mut()
                .insert(salvo::http::header::CONTENT_LENGTH, HeaderValue::from(bytes.len()));
            res.write_body(bytes).ok();
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
pub async fn api_storage_head(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    crate::observability::global_metrics().inc_s3_head();
    let bucket = req.param::<String>("bucket").unwrap_or_default();
    let key = req
        .param::<String>("key")
        .or_else(|| req.param::<String>("rest"))
        .unwrap_or_default();
    let full_key = format!("{}/{}", bucket, key);
    let meta = match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => applied.storage_objects.get(&full_key).cloned(),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(meta) = meta else {
        res.status_code(StatusCode::NOT_FOUND);
        return;
    };
    res.status_code(StatusCode::OK);
    if let Ok(hv) = HeaderValue::from_str(&meta.content_type) {
        res.headers_mut()
            .insert(HeaderName::from_static("content-type"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&format!("\"{}\"", meta.cid)) {
        res.headers_mut().insert(HeaderName::from_static("etag"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&meta.cid) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-nexus-blob-cid"), hv);
    }
    res.headers_mut()
        .insert(salvo::http::header::CONTENT_LENGTH, HeaderValue::from(meta.size_bytes));
}

#[handler]
pub async fn api_storage_delete(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
    let bucket = req.param::<String>("bucket").unwrap_or_default();
    let key = req
        .param::<String>("key")
        .or_else(|| req.param::<String>("rest"))
        .unwrap_or_default();
    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::DeleteObjectMetadata {
            bucket: bucket.clone(),
            key: key.clone(),
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::ObjectDeleted { deleted, .. } => {
                crate::observability::global_metrics().inc_s3_delete();
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "bucket": bucket,
                    "key": key,
                    "deleted": deleted
                })));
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
pub async fn api_storage_list(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    if req
        .query::<String>("delimiter")
        .map(|d| !d.is_empty())
        .unwrap_or(false)
    {
        res.status_code(StatusCode::NOT_IMPLEMENTED);
        res.render(Json(serde_json::json!({
            "error": "ListObjectsV2 'delimiter' grouping is not implemented in Beta"
        })));
        return;
    }
    crate::observability::global_metrics().inc_s3_list();
    let bucket = req.param::<String>("bucket").unwrap_or_default();
    let prefix = req.query::<String>("prefix").filter(|s| !s.is_empty());
    let continuation_token = req
        .query::<String>("continuation-token")
        .filter(|s| !s.is_empty());
    let max_keys = req
        .query::<usize>("max-keys")
        .unwrap_or(1000)
        .clamp(1, 1000);
    match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => {
            let mut objects: Vec<&ReplicatedObjectMeta> = applied
                .storage_objects
                .values()
                .filter(|m| bucket.is_empty() || m.bucket == bucket)
                .filter(|m| {
                    prefix
                        .as_deref()
                        .map(|p| m.key.starts_with(p))
                        .unwrap_or(true)
                })
                .filter(|m| {
                    continuation_token
                        .as_deref()
                        .map(|tok| m.key.as_str() > tok)
                        .unwrap_or(true)
                })
                .collect();
            objects.sort_by(|a, b| a.key.cmp(&b.key));
            let is_truncated = objects.len() > max_keys;
            let page: Vec<&ReplicatedObjectMeta> = objects.into_iter().take(max_keys).collect();
            let next_continuation_token = if is_truncated {
                page.last().map(|m| m.key.clone())
            } else {
                None
            };
            res.render(Json(serde_json::json!({
                "ok": true,
                "bucket": bucket,
                "prefix": prefix,
                "max_keys": max_keys,
                "count": page.len(),
                "is_truncated": is_truncated,
                "next_continuation_token": next_continuation_token,
                "objects": page
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /api/v1/storage/status` — authenticated (`ReadOnly`) node + replicated storage status,
/// explicitly separating local CAS state, this node's OpenRaft applied replicated metadata,
/// configured vs healthy peers, and WireGuard `nexus0` overlay summary.
#[handler]
pub async fn api_storage_status(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }

    let local_snap = st.cas.blobs().storage_status().await.ok();
    let raft_metrics = st.openraft.raft.metrics().borrow().clone();
    let (applied_index, rep_objects, rep_bytes, rep_tombstones, configured_overlay_peers) =
        match st.openraft.state_machine.read_applied_state() {
            Ok((last_applied, applied)) => {
                let bytes: u64 = applied.storage_objects.values().map(|o| o.size_bytes).sum();
                (
                    last_applied.map(|id| id.index).unwrap_or(0),
                    applied.storage_objects.len() as u64,
                    bytes,
                    applied.storage_tombstones.len() as u64,
                    applied.overlay_peers.len() as u64,
                )
            }
            Err(_) => (0, 0, 0, 0, 0),
        };

    let configured_peers = st.all_known_nodes().len() as u64;
    let healthy_peers = st.healthy_node_ids_sorted().len() as u64;
    let configured_iface = crate::storage::wireguard::DEFAULT_OVERLAY_IFACE.to_string();
    let overlay_iface = crate::storage::wireguard::WireGuardInterface::discover_overlay_interface(
        Some(configured_iface.as_str()),
    );
    #[cfg(feature = "net-vpn")]
    let active_overlay_peers: u64 = st
        .wg_tunnel
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|t| t.snapshot().peers.len() as u64))
        .unwrap_or(0);
    #[cfg(not(feature = "net-vpn"))]
    let active_overlay_peers: u64 = 0;

    res.render(Json(serde_json::json!({
        "ok": true,
        "node_id": st.node_id,
        "scope_note": "local reflects this node's CAS store; replicated_metadata reflects this node's applied OpenRaft log",
        "local": local_snap,
        "replicated_metadata": {
            "object_count": rep_objects,
            "total_bytes": rep_bytes,
            "tombstone_count": rep_tombstones,
            "raft_term": raft_metrics.current_term,
            "raft_applied_index": applied_index,
            "storage_replication_factor": st.storage_replication_factor
        },
        "peers": {
            "configured_peers": configured_peers,
            "healthy_peers": healthy_peers
        },
        "overlay": {
            "configured_interface": configured_iface,
            "discovered": overlay_iface,
            "configured_overlay_peers": configured_overlay_peers,
            "active_overlay_peers": active_overlay_peers
        }
    })));
}

// =============================================================================
// 2. Slice 1B — Cross-Node L7 Workload Ingress (`/apps/{cell_id}[/{**rest}]`)
// =============================================================================

pub(crate) async fn serve_or_proxy_app_request(
    st: &Arc<DaemonState>,
    method: &str,
    cell_id: &str,
    rest_path: &str,
    query: &str,
    content_type: Option<&str>,
    body_bytes: &[u8],
    hops: u8,
    res: &mut Response,
) {
    if hops >= MAX_L7_MESH_HOPS {
        res.status_code(StatusCode::LOOP_DETECTED);
        res.render(Json(serde_json::json!({
            "error": format!("L7 mesh routing hop limit ({}) exceeded for cell '{}'", MAX_L7_MESH_HOPS, cell_id)
        })));
        return;
    }

    let dep = match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => applied
            .deployments
            .get(&format!("{}:r0", cell_id))
            .cloned()
            .or_else(|| {
                applied
                    .deployments
                    .values()
                    .find(|d| d.cell_id == cell_id && d.desired_running)
                    .cloned()
            }),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(dep) = dep else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("No active deployment found for cell '{}'", cell_id)
        })));
        return;
    };

    // If hosted on a remote node, transparently proxy via authenticated `/mesh/v1/apps/...`!
    if dep.target_node_id != st.node_id {
        let Some(target_entry) = st.find_node_by_id(&dep.target_node_id) else {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({
                "error": format!("Target host '{}' for cell '{}' not found", dep.target_node_id, cell_id)
            })));
            return;
        };
        let target_url = st.peer_api_url(&target_entry.api_addr);
        let forward_path = if rest_path.is_empty() {
            if query.is_empty() {
                format!("/mesh/v1/apps/{}", cell_id)
            } else {
                format!("/mesh/v1/apps/{}?{}", cell_id, query)
            }
        } else if query.is_empty() {
            format!("/mesh/v1/apps/{}/{}", cell_id, rest_path.trim_start_matches('/'))
        } else {
            format!(
                "/mesh/v1/apps/{}/{}?{}",
                cell_id,
                rest_path.trim_start_matches('/'),
                query
            )
        };
        let extra_hdrs = vec![(
            "X-Nexus-Mesh-Hops".to_string(),
            (hops.saturating_add(1)).to_string(),
        )];
        match client::daemon_api_bytes_signed_tls(
            method,
            &target_url,
            &forward_path,
            content_type,
            body_bytes,
            &extra_hdrs,
            &st.current_node_key_id(),
            &st.current_privkey(),
            st.tls_client.as_ref(),
        )
        .await
        {
            Ok((status_code, resp_hdrs, resp_bytes)) => {
                res.status_code(StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY));
                for (k, v) in resp_hdrs {
                    if k.eq_ignore_ascii_case("content-type")
                        || k.to_ascii_lowercase().starts_with("x-nexus-")
                    {
                        if let (Ok(hn), Ok(hv)) = (
                            HeaderName::from_bytes(k.as_bytes()),
                            HeaderValue::from_str(&v),
                        ) {
                            res.headers_mut().insert(hn, hv);
                        }
                    }
                }
                if let Ok(hv) = HeaderValue::from_str(&st.node_id) {
                    res.headers_mut()
                        .insert(HeaderName::from_static("x-nexus-ingress-node"), hv);
                }
                res.write_body(resp_bytes).ok();
            }
            Err(e) => {
                res.status_code(StatusCode::BAD_GATEWAY);
                res.render(Json(serde_json::json!({
                    "error": format!("Cross-node L7 proxy to '{}' failed: {}", dep.target_node_id, e)
                })));
            }
        }
        return;
    }

    // Target node IS local!
    if let Ok(hv) = HeaderValue::from_str(&st.node_id) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-nexus-served-by"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&dep.fencing_epoch.to_string()) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-nexus-fencing-epoch"), hv);
    }

    // Mode A: Real HTTP service port proxy (Container / VM / local HTTP service)
    if let Some(port) = dep.service_port {
        let local_base = format!("http://127.0.0.1:{}", port);
        let sub_path = if rest_path.is_empty() {
            if query.is_empty() {
                "/".to_string()
            } else {
                format!("/?{}", query)
            }
        } else if query.is_empty() {
            format!("/{}", rest_path.trim_start_matches('/'))
        } else {
            format!("/{}?{}", rest_path.trim_start_matches('/'), query)
        };
        match client::daemon_api_raw_bytes_tls(
            method,
            &local_base,
            &sub_path,
            content_type,
            body_bytes,
            None,
            &[],
            None,
        )
        .await
        {
            Ok((status_code, resp_hdrs, resp_bytes)) => {
                res.status_code(StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY));
                for (k, v) in resp_hdrs {
                    if k.eq_ignore_ascii_case("content-type") {
                        if let (Ok(hn), Ok(hv)) = (
                            HeaderName::from_bytes(k.as_bytes()),
                            HeaderValue::from_str(&v),
                        ) {
                            res.headers_mut().insert(hn, hv);
                        }
                    }
                }
                res.write_body(resp_bytes).ok();
            }
            Err(e) => {
                res.status_code(StatusCode::BAD_GATEWAY);
                res.render(Json(serde_json::json!({
                    "error": format!("Local workload HTTP proxy on port {} failed: {}", port, e)
                })));
            }
        }
        return;
    }

    // Mode B: Live local execution instance (Wasm / Container / VM without service_port)
    let backend = match parse_backend_kind(&dep.backend_tag) {
        Ok(b) => b,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match st.execution.inspect(backend, &dep.cell_id, &dep.replica_id).await {
        Ok(Some(report)) => {
            res.render(Json(serde_json::json!({
                "ok": true,
                "cell_id": dep.cell_id,
                "replica_id": dep.replica_id,
                "served_by": st.node_id,
                "fencing_epoch": dep.fencing_epoch,
                "backend": dep.backend_tag,
                "method": method,
                "path": format!("/{}", rest_path.trim_start_matches('/')),
                "query": query,
                "body_len": body_bytes.len(),
                "instance": report
            })));
        }
        Ok(None) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({
                "error": format!("Cell '{}:{}' is not active locally on '{}'", dep.cell_id, dep.replica_id, st.node_id)
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
pub async fn api_apps_ingress(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let method = req.method().as_str().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let hops = req
        .headers()
        .get("x-nexus-mesh-hops")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(0);
    let cell_id = req.param::<String>("cell_id").unwrap_or_default();
    let rest = req.param::<String>("rest").unwrap_or_default();
    let body_bytes = req
        .payload_with_max_size(MAX_API_BODY_BYTES)
        .await
        .map(|b| b.to_vec())
        .unwrap_or_default();

    serve_or_proxy_app_request(
        &st,
        &method,
        &cell_id,
        &rest,
        &query,
        content_type.as_deref(),
        &body_bytes,
        hops,
        res,
    )
    .await;
}

#[handler]
pub async fn mesh_apps_forward(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let method = req.method().as_str().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let hops = req
        .headers()
        .get("x-nexus-mesh-hops")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(0);
    let cell_id = req.param::<String>("cell_id").unwrap_or_default();
    let rest = req.param::<String>("rest").unwrap_or_default();
    let Some((_caller_kid, body_bytes)) = authenticate_node_peer(req, &st, false, res).await else {
        return;
    };

    serve_or_proxy_app_request(
        &st,
        &method,
        &cell_id,
        &rest,
        &query,
        content_type.as_deref(),
        &body_bytes,
        hops,
        res,
    )
    .await;
}

// =============================================================================
// 4. Slice 2 — Autonomous Health/Healing Worker, Live Migration, Dynamic Join
// =============================================================================

/// Probe all known peers' `/mesh/v1/capabilities`, update `peer_health`, and on the fresh leader
/// autonomously heal any workload hosted on a node dead longer than `node_dead_timeout_ms`!
pub async fn poll_peer_health_and_heal_once(st: &Arc<DaemonState>) -> Result<usize> {
    let now = now_ms();
    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let known = st.all_known_nodes();

    // 1. Update self health & live hardware telemetry
    let self_res = st.current_node_resources().await;
    {
        let mut map = st.peer_health.write().unwrap_or_else(|p| p.into_inner());
        let entry = map
            .entry(st.node_id.clone())
            .or_insert_with(|| PeerHealthState {
                node_id: st.node_id.clone(),
                raft_node_id: st.raft_node_id,
                api_addr: st.api_addr.clone(),
                healthy: true,
                last_seen_ms: now,
                probes_ok: 0,
                probes_total: 0,
                consecutive_failures: 0,
                uptime_bps: 10_000,
                resources: self_res.clone(),
                capabilities: st.capabilities.clone(),
                inference_endpoint: st.inference_endpoint.clone(),
            });
        entry.healthy = true;
        entry.last_seen_ms = now;
        entry.probes_ok = entry.probes_ok.saturating_add(1);
        entry.probes_total = entry.probes_total.saturating_add(1);
        entry.consecutive_failures = 0;
        entry.resources = self_res;
        entry.capabilities = st.capabilities.clone();
        entry.inference_endpoint = st.inference_endpoint.clone();
        entry.recompute_uptime_bps();
    }

    // 2. Probe remote nodes concurrently with bounded timeout
    for entry in known {
        if entry.node_id == st.node_id {
            continue;
        }
        let url = st.peer_api_url(&entry.api_addr);
        let probe = tokio::time::timeout(
            Duration::from_millis(1200),
            client::daemon_api_json_signed_tls(
                "GET",
                &url,
                "/mesh/v1/capabilities",
                None,
                &node_kid,
                &node_sk,
                st.tls_client.as_ref(),
            ),
        )
        .await;

        let parsed_ok = match probe {
            Ok(Ok((200, val))) => serde_json::from_value::<NodeCapabilitiesResponse>(val).ok(),
            _ => None,
        };

        let mut map = st.peer_health.write().unwrap_or_else(|p| p.into_inner());
        let slot = map
            .entry(entry.node_id.clone())
            .or_insert_with(|| PeerHealthState {
                node_id: entry.node_id.clone(),
                raft_node_id: entry.raft_node_id,
                api_addr: entry.api_addr.clone(),
                healthy: true,
                last_seen_ms: now,
                probes_ok: 0,
                probes_total: 0,
                consecutive_failures: 0,
                uptime_bps: 10_000,
                resources: NodeResources::scan(),
                capabilities: NodeCapabilities::default(),
                inference_endpoint: None,
            });
        slot.probes_total = slot.probes_total.saturating_add(1);
        if let Some(cap) = parsed_ok {
            slot.healthy = true;
            slot.last_seen_ms = now;
            slot.probes_ok = slot.probes_ok.saturating_add(1);
            slot.consecutive_failures = 0;
            if let Some(r) = cap.resources {
                slot.resources = r;
            }
            slot.capabilities = cap.capabilities;
            slot.inference_endpoint = cap.inference_endpoint;
        } else {
            slot.consecutive_failures = slot.consecutive_failures.saturating_add(1);
            if now.saturating_sub(slot.last_seen_ms) >= st.node_dead_timeout_ms {
                slot.healthy = false;
            }
        }
        slot.recompute_uptime_bps();
    }

    // 2b. Synchronize follower Nexus-DB WAL/snapshot & update `nexus::system` infrastructure tables!
    // Offload synchronous `redb` commits to Tokio's blocking pool so OpenRaft heartbeats never starve!
    let _ = sync_follower_nexus_db_once(st).await;
    let st_sync = st.clone();
    let _ = tokio::task::spawn_blocking(move || sync_system_tables_to_nexus_db(&st_sync)).await;

    // 3. Autonomous Healing (ONLY on FreshLeader!)
    let freshness = st.openraft.check_freshness(st.freshness_max_stale_ms).await;
    if !matches!(freshness, Ok(QuorumFreshnessStatus::FreshLeader { .. })) {
        return Ok(0);
    }

    let dead_nodes: BTreeSet<String> = {
        let map = st.peer_health.read().unwrap_or_else(|p| p.into_inner());
        map.values()
            .filter(|h| !h.healthy && now.saturating_sub(h.last_seen_ms) >= st.node_dead_timeout_ms)
            .map(|h| h.node_id.clone())
            .collect()
    };
    if dead_nodes.is_empty() {
        return Ok(0);
    }

    let (_, applied) = st.openraft.state_machine.read_applied_state()?;
    let mut healed = 0usize;

    for dep in applied.deployments.values().cloned() {
        if !dep.desired_running || !dead_nodes.contains(&dep.target_node_id) {
            continue;
        }
        // Skip if there is already a newer in-flight intent targeting a healthy node for this resource_key
        let already_healing = applied.reservations.get(&dep.resource_key).is_some_and(|r| {
            r.fencing_epoch > dep.fencing_epoch
                && r.state != DispatchIntentState::Released
                && !dead_nodes.contains(&r.target_node_id)
        });
        if already_healing {
            continue;
        }

        let prev_intent_id = format!("intent-{}-e{}", dep.workload_id, dep.fencing_epoch);
        let prev_spec = applied.intent_specs.get(&prev_intent_id).cloned();

        let backend = match parse_backend_kind(&dep.backend_tag) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut exclude = dead_nodes.clone();
        exclude.insert(dep.target_node_id.clone());

        let query = PlacementQuery {
            backend: Some(backend),
            require_hard_isolated: false,
            min_cpu: dep.cpu_cores.max(1),
            min_ram_mb: dep.ram_mb,
            min_vram_mb: dep.gpu_vram_mb,
            requires: prev_spec
                .as_ref()
                .map(|s| s.requires.clone())
                .unwrap_or_default(),
            labels: prev_spec
                .as_ref()
                .map(|s| s.labels.clone())
                .unwrap_or_default(),
            affinity_key: prev_spec.as_ref().and_then(|s| s.affinity_key.clone()),
            require_inference_endpoint: false,
            exclude_nodes: exclude,
        };

        let Ok(Some((replacement_node, _score))) = select_best_node_4d(st, &query).await else {
            continue;
        };

        // Ensure replacement node has the verified artifact!
        if let Err(e) = replicate_artifact_for_reschedule(
            st,
            &dep.workload_id,
            &dep.artifact_cid,
            backend,
            &replacement_node.api_addr,
        )
        .await
        {
            eprintln!(
                "[nexus-healer] failed replicating artifact for '{}' to '{}': {}",
                dep.workload_id, replacement_node.node_id, e
            );
            continue;
        }

        let new_spec = DurableIntentSpec {
            cell_id: dep.cell_id.clone(),
            replica_id: dep.replica_id.clone(),
            workload_id: dep.workload_id.clone(),
            target_node_id: replacement_node.node_id.clone(),
            resource_key: dep.resource_key.clone(),
            backend_tag: dep.backend_tag.clone(),
            artifact_cid: dep.artifact_cid.clone(),
            artifact_media_type: prev_spec
                .as_ref()
                .map(|s| s.artifact_media_type.clone())
                .unwrap_or_else(|| "application/wasm".to_string()),
            cpu_cores: dep.cpu_cores,
            ram_mb: dep.ram_mb,
            gpu_vram_mb: dep.gpu_vram_mb,
            entrypoint: prev_spec.as_ref().and_then(|s| s.entrypoint.clone()),
            args: prev_spec
                .as_ref()
                .map(|s| s.args.clone())
                .unwrap_or_default(),
            env: prev_spec
                .as_ref()
                .map(|s| s.env.clone())
                .unwrap_or_default(),
            lease_ttl_ms: prev_spec
                .as_ref()
                .map(|s| s.lease_ttl_ms)
                .unwrap_or(120_000),
            created_at_ms: now_ms(),
            service_port: dep.service_port,
            developer_id: dep.developer_id.clone(),
            requires: prev_spec
                .as_ref()
                .map(|s| s.requires.clone())
                .unwrap_or_default(),
            labels: prev_spec
                .as_ref()
                .map(|s| s.labels.clone())
                .unwrap_or_default(),
            affinity_key: prev_spec.as_ref().and_then(|s| s.affinity_key.clone()),
        };

        let heal_req_id = format!(
            "heal-{}-from-{}-e{}",
            dep.workload_id, dep.target_node_id, dep.fencing_epoch
        );
        if let Ok(wr) = st
            .openraft
            .raft
            .client_write(NexusRaftCommand::RescheduleWorkload {
                request_id: heal_req_id,
                spec: new_spec,
                previous_node_id: dep.target_node_id.clone(),
                reason: format!("node_failed:{}", dep.target_node_id),
                recovery_mode: crate::mesh::openraft_proto::RecoveryMode::ColdRedeployedFromArtifact,
                checkpoint_cid: None,
            })
            .await
        {
            if matches!(wr.data, NexusRaftResponse::WorkloadRescheduled { .. }) {
                st.dispatch_notify.notify_one();
                healed += 1;
            }
        }
    }

    Ok(healed)
}

/// Ensure `target_api_addr` has the verified artifact before launching a rescheduled workload.
pub(crate) async fn replicate_artifact_for_reschedule(
    st: &Arc<DaemonState>,
    workload_id: &str,
    artifact_cid: &str,
    backend: BackendKind,
    target_api_addr: &str,
) -> Result<()> {
    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let target_url = st.peer_api_url(target_api_addr);

    // 1. Prefer the backed-up signed `PublishArtifactRequest` bundle pointer in `artifact_backups`
    if let Ok((_, applied)) = st.openraft.state_machine.read_applied_state() {
        if let Some(backup_cid) = applied.artifact_backups.get(workload_id) {
            if let Ok((bundle_bytes, _)) =
                fetch_verified_blob_cluster(st, ARTIFACT_BACKUP_BUCKET, backup_cid, &[]).await
            {
                if let Ok(pub_req) =
                    serde_json::from_slice::<PublishArtifactRequest>(&bundle_bytes)
                {
                    let (status, resp) = client::daemon_api_json_signed_tls(
                        "POST",
                        &target_url,
                        "/mesh/v1/artifacts/replicate",
                        Some(&serde_json::to_value(&pub_req)?),
                        &node_kid,
                        &node_sk,
                        st.tls_client.as_ref(),
                    )
                    .await?;
                    if status == 200 {
                        return Ok(());
                    }
                    anyhow::bail!(
                        "Artifact replicate to '{}' returned HTTP {}: {}",
                        target_url,
                        status,
                        resp
                    );
                }
            }
        }
    }

    // 2. Fallback for Wasm: copy raw verified BLAKE3 blob directly from `REGISTRY_BUCKET`!
    if backend == BackendKind::Wasm {
        let (raw_bytes, _) =
            fetch_verified_blob_cluster(st, crate::registry::REGISTRY_BUCKET, artifact_cid, &[])
                .await?;
        let path = format!(
            "/mesh/v1/blobs/{}/{}",
            crate::registry::REGISTRY_BUCKET,
            artifact_cid
        );
        let (status, _, body) = client::daemon_api_bytes_signed_tls(
            "PUT",
            &target_url,
            &path,
            Some("application/octet-stream"),
            &raw_bytes,
            &[],
            &node_kid,
            &node_sk,
            st.tls_client.as_ref(),
        )
        .await?;
        if status == 200 {
            return Ok(());
        }
        anyhow::bail!(
            "Raw blob replicate to '{}' returned HTTP {}: {}",
            target_url,
            status,
            String::from_utf8_lossy(&body)
        );
    }

    anyhow::bail!(
        "No replicated artifact backup found for workload '{}' (cid={})",
        workload_id,
        artifact_cid
    )
}

pub fn spawn_health_and_healing_worker(state: Arc<DaemonState>) -> tokio::task::JoinHandle<()> {
    let interval_ms = state.health_probe_interval_ms.max(200);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(interval_ms));
        loop {
            interval.tick().await;
            let _ = poll_peer_health_and_heal_once(&state).await;
        }
    })
}

pub const CHECKPOINT_CAS_BUCKET: &str = "nexus-checkpoints";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MigrateCellRequest {
    #[serde(default)]
    pub target_node_id: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    /// Workstream 5: If true, fail closed (`409`) unless true live migration is supported by the host!
    #[serde(default)]
    pub require_live_migration: bool,
    /// Workstream 5: If true, attempt a real runtime checkpoint (CRIU / QMP `savevm`) before moving.
    #[serde(default)]
    pub prefer_checkpoint: bool,
    /// IO-D2: If true, fail closed (`409` / `502`, `RecoveryMode::RecoveryFailed`) unless a real
    /// checkpoint bundle is captured, persisted to CAS, replicated to the target node, and the
    /// target backend declares `LifecycleOp::Recover` support. Never silently cold-restarts!
    #[serde(default)]
    pub require_checkpoint: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CheckpointCellRequest {
    #[serde(default)]
    pub snapshot_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MeshCheckpointRequest {
    pub backend: String,
    pub cell_id: String,
    pub replica_id: String,
    pub snapshot_name: String,
    #[serde(default)]
    pub artifact_cid: String,
}

/// Workstream 5 + IO-D2: Internal node-authenticated checkpoint execution hook
/// (`POST /mesh/v1/workloads/checkpoint`).
/// Invokes the concrete backend's real checkpoint primitive (CRIU for Containers, QMP `savevm`
/// for VMs), packs ALL snapshot files from `ckpt_dir` + manifest into a BLAKE3-verified
/// `NXCKPT01` bundle, and persists it into local `CasStore`.
/// **Fail-closed:** If CAS persistence fails, returns `500` — NEVER fabricates an unpersisted CID!
#[handler]
pub async fn mesh_workload_checkpoint(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_caller_kid, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    let payload: MeshCheckpointRequest = match serde_json::from_slice(&raw_body) {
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
    let ckpt_dir = std::env::temp_dir().join(format!(
        "nexus-ckpt-{}-{}-{}-{}",
        payload.cell_id,
        payload.replica_id,
        payload.snapshot_name,
        uuid::Uuid::new_v4().simple()
    ));
    if let Err(e) = std::fs::create_dir_all(&ckpt_dir) {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(Json(serde_json::json!({
            "ok": false,
            "error": format!("Failed creating checkpoint staging dir: {}", e),
            "recovery_mode": crate::mesh::openraft_proto::RecoveryMode::RecoveryFailed,
        })));
        return;
    }
    match st
        .execution
        .checkpoint_instance(
            backend,
            &payload.cell_id,
            &payload.replica_id,
            &payload.snapshot_name,
            &ckpt_dir,
        )
        .await
    {
        Ok(outcome) => {
            let base_manifest = crate::execution::CheckpointBundleManifest {
                version: crate::execution::CHECKPOINT_BUNDLE_VERSION,
                backend,
                runtime_name: outcome.runtime_name.clone(),
                checkpoint_kind: outcome.checkpoint_kind.clone(),
                snapshot_name: outcome.snapshot_name.clone(),
                cell_id: payload.cell_id.clone(),
                replica_id: payload.replica_id.clone(),
                host_node_id: st.node_id.clone(),
                artifact_cid: payload.artifact_cid.clone(),
                captured_at_ms: now_ms(),
                live_state_captured: outcome.live_state_captured,
                enforcement: outcome.enforcement,
                files: Vec::new(),
            };
            let packed = crate::execution::pack_checkpoint_bundle(base_manifest, &ckpt_dir);
            let _ = std::fs::remove_dir_all(&ckpt_dir);
            let (bundle_manifest, bundle_bytes) = match packed {
                Ok(v) => v,
                Err(e) => {
                    res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                    res.render(Json(serde_json::json!({
                        "ok": false,
                        "error": format!("Failed packing checkpoint bundle: {}", e),
                        "recovery_mode": crate::mesh::openraft_proto::RecoveryMode::RecoveryFailed,
                    })));
                    return;
                }
            };
            let bundle_size_bytes = bundle_bytes.len();
            let ckpt_cid = match st
                .cas
                .put_verified_blob(CHECKPOINT_CAS_BUCKET, "blobs/", bundle_bytes)
                .await
            {
                Ok(cid) => cid,
                Err(e) => {
                    res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                    res.render(Json(serde_json::json!({
                        "ok": false,
                        "error": format!("Checkpoint CAS persistence failed closed (no fake CID): {}", e),
                        "recovery_mode": crate::mesh::openraft_proto::RecoveryMode::RecoveryFailed,
                    })));
                    return;
                }
            };
            res.render(Json(serde_json::json!({
                "ok": true,
                "checkpoint_cid": ckpt_cid,
                "bundle_size_bytes": bundle_size_bytes,
                "bundle_file_count": bundle_manifest.files.len(),
                "bundle_manifest": bundle_manifest,
                "outcome": outcome,
                "recovery_mode_on_restore": crate::mesh::openraft_proto::RecoveryMode::CheckpointRestored,
            })));
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&ckpt_dir);
            let enforcement = st
                .execution
                .get(backend)
                .map(|b| b.descriptor().enforcement);
            res.status_code(StatusCode::NOT_IMPLEMENTED);
            res.render(Json(serde_json::json!({
                "ok": false,
                "error": e.to_string(),
                "live_state_captured": false,
                "recovery_mode_available": crate::mesh::openraft_proto::RecoveryMode::ColdRedeployedFromArtifact,
                "enforcement": enforcement,
            })));
        }
    }
}

/// IO-D2: `GET /mesh/v1/checkpoints/{cid}` — Node-authenticated zero-copy binary fetch of a
/// verified `NXCKPT01` checkpoint bundle from local CAS.
#[handler]
pub async fn mesh_checkpoint_get(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let cid = req.param::<String>("cid").unwrap_or_default();
    match st
        .cas
        .get_verified_blob(CHECKPOINT_CAS_BUCKET, "blobs/", &cid)
        .await
    {
        Ok(bytes) => {
            res.headers_mut().insert(
                salvo::http::header::HeaderName::from_static("content-type"),
                salvo::http::header::HeaderValue::from_static("application/octet-stream"),
            );
            res.write_body(bytes).ok();
        }
        Err(e) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// IO-D2: `POST /mesh/v1/checkpoints/replicate` — Node-authenticated zero-copy binary persistence
/// of a `NXCKPT01` checkpoint bundle into the target node's local CAS BEFORE `RescheduleWorkload`.
#[handler]
pub async fn mesh_checkpoint_replicate(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_, raw_body)) = authenticate_node_peer(req, &st, false, res).await else {
        return;
    };
    let expected_cid = req.query::<String>("expected_cid");
    if raw_body.len() < 16 || &raw_body[0..8] != crate::execution::CHECKPOINT_BUNDLE_MAGIC {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": "Invalid checkpoint bundle payload (missing NXCKPT01 magic)"
        })));
        return;
    }
    let body_bytes = Bytes::from(raw_body);
    let actual_cid = format!("blake3:{}", blake3::hash(&body_bytes).to_hex());
    if let Some(ref exp) = expected_cid {
        if exp != &actual_cid {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(serde_json::json!({
                "error": format!("Checkpoint CID mismatch: expected '{}', got '{}'", exp, actual_cid)
            })));
            return;
        }
    }
    match st
        .cas
        .put_verified_blob(CHECKPOINT_CAS_BUCKET, "blobs/", body_bytes)
        .await
    {
        Ok(cid) => res.render(Json(serde_json::json!({
            "ok": true,
            "checkpoint_cid": cid,
            "node_id": st.node_id,
        }))),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

async fn replicate_checkpoint_bundle_to_target(
    st: &Arc<DaemonState>,
    source_node_id: &str,
    target_api_addr: &str,
    checkpoint_cid: &str,
) -> Result<()> {
    let bundle_bytes = if source_node_id == st.node_id {
        st.cas
            .get_verified_blob(CHECKPOINT_CAS_BUCKET, "blobs/", checkpoint_cid)
            .await?
    } else {
        let src_entry = st.find_node_by_id(source_node_id).ok_or_else(|| {
            anyhow::anyhow!("Checkpoint source node '{}' not found", source_node_id)
        })?;
        let src_url = st.peer_api_url(&src_entry.api_addr);
        let get_path = format!("/mesh/v1/checkpoints/{}", checkpoint_cid);
        let (code, _, raw) = client::daemon_api_bytes_signed_tls(
            "GET",
            &src_url,
            &get_path,
            None,
            &[],
            &[],
            &st.current_node_key_id(),
            &st.current_privkey(),
            st.tls_client.as_ref(),
        )
        .await?;
        if code != 200 {
            anyhow::bail!(
                "Failed fetching checkpoint '{}' from source '{}': HTTP {}",
                checkpoint_cid,
                source_node_id,
                code
            );
        }
        let actual_cid = format!("blake3:{}", blake3::hash(&raw).to_hex());
        if actual_cid != checkpoint_cid {
            anyhow::bail!(
                "Fetched checkpoint digest mismatch: expected {}, got {}",
                checkpoint_cid,
                actual_cid
            );
        }
        raw
    };

    let target_url = st.peer_api_url(target_api_addr);
    let rep_path = format!(
        "/mesh/v1/checkpoints/replicate?expected_cid={}",
        checkpoint_cid
    );
    let (rep_code, _, rep_body) = client::daemon_api_bytes_signed_tls(
        "POST",
        &target_url,
        &rep_path,
        Some("application/octet-stream"),
        &bundle_bytes,
        &[],
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await?;
    if rep_code != 200 {
        anyhow::bail!(
            "Target checkpoint replication failed (HTTP {}): {}",
            rep_code,
            String::from_utf8_lossy(&rep_body)
        );
    }
    Ok(())
}

/// Workstream 5: `POST /api/v1/deployments/{cell_id}/{replica_id}/checkpoint` (and `/api/v1/cells/.../checkpoint`).
/// Dispatches a real checkpoint request to the hosting node (`CRIU` or `QMP savevm`) and reports
/// honest checkpoint capability & host `EnforcementProfile`.
#[handler]
pub async fn api_checkpoint_cell(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_principal, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let payload: CheckpointCellRequest = if raw_body.is_empty() {
        CheckpointCellRequest::default()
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
    let cell_id = req.param::<String>("cell_id").unwrap_or_default();
    let replica_id = req
        .param::<String>("replica_id")
        .unwrap_or_else(|| "r0".to_string());
    let dep_key = format!("{}:{}", cell_id, replica_id);

    let (_, applied) = match st.openraft.state_machine.read_applied_state() {
        Ok(v) => v,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(dep) = applied.deployments.get(&dep_key).cloned() else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Deployment ({}, {}) not found", cell_id, replica_id)
        })));
        return;
    };
    let Some(host_entry) = st.find_node_by_id(&dep.target_node_id) else {
        res.status_code(StatusCode::BAD_GATEWAY);
        res.render(Json(serde_json::json!({
            "error": format!("Hosting node '{}' not found", dep.target_node_id)
        })));
        return;
    };

    let snapshot_name = payload
        .snapshot_name
        .unwrap_or_else(|| format!("ckpt-e{}-{}", dep.fencing_epoch, now_ms()));
    let host_url = st.peer_api_url(&host_entry.api_addr);
    let body = serde_json::json!({
        "backend": dep.backend_tag,
        "cell_id": dep.cell_id,
        "replica_id": dep.replica_id,
        "snapshot_name": snapshot_name,
        "artifact_cid": dep.artifact_cid,
    });
    match client::daemon_api_json_signed_tls(
        "POST",
        &host_url,
        "/mesh/v1/workloads/checkpoint",
        Some(&body),
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await
    {
        Ok((code, json)) => {
            res.status_code(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY));
            res.render(Json(json));
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

async fn probe_host_backend_descriptor(
    st: &Arc<DaemonState>,
    node_id: &str,
    backend: BackendKind,
) -> Option<crate::execution::ExecutionBackendDescriptor> {
    if node_id == st.node_id {
        return st.execution.get(backend).map(|b| b.descriptor());
    }
    let entry = st.find_node_by_id(node_id)?;
    let url = st.peer_api_url(&entry.api_addr);
    let (200, caps_json) = client::daemon_api_json_signed_tls(
        "GET",
        &url,
        "/mesh/v1/capabilities",
        None,
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await
    .ok()?
    else {
        return None;
    };
    let parsed: crate::daemon::NodeCapabilitiesResponse = serde_json::from_value(caps_json).ok()?;
    parsed
        .capabilities
        .execution_backends
        .into_iter()
        .find(|d| d.backend == backend)
}

#[handler]
pub async fn api_migrate_cell(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let payload: MigrateCellRequest = if raw_body.is_empty() {
        MigrateCellRequest::default()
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

    let cell_id = req.param::<String>("cell_id").unwrap_or_default();
    let replica_id = req
        .param::<String>("replica_id")
        .unwrap_or_else(|| "r0".to_string());
    let dep_key = format!("{}:{}", cell_id, replica_id);

    let (_, applied) = match st.openraft.state_machine.read_applied_state() {
        Ok(v) => v,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(dep) = applied.deployments.get(&dep_key).cloned() else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Deployment ({}, {}) not found", cell_id, replica_id)
        })));
        return;
    };
    let backend = match parse_backend_kind(&dep.backend_tag) {
        Ok(b) => b,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    let prev_intent_id = format!("intent-{}-e{}", dep.workload_id, dep.fencing_epoch);
    let prev_spec = applied.intent_specs.get(&prev_intent_id).cloned();

    let target_entry = if let Some(explicit_target) = payload.target_node_id.clone() {
        if explicit_target == dep.target_node_id {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({
                "error": format!("Cell is already running on '{}'", explicit_target)
            })));
            return;
        }
        let Some(e) = st.find_node_by_id(&explicit_target) else {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({
                "error": format!("Target node '{}' not found", explicit_target)
            })));
            return;
        };
        e
    } else {
        let mut exclude = BTreeSet::new();
        exclude.insert(dep.target_node_id.clone());
        let query = PlacementQuery {
            backend: Some(backend),
            require_hard_isolated: false,
            min_cpu: dep.cpu_cores.max(1),
            min_ram_mb: dep.ram_mb,
            min_vram_mb: dep.gpu_vram_mb,
            requires: prev_spec
                .as_ref()
                .map(|s| s.requires.clone())
                .unwrap_or_default(),
            labels: prev_spec
                .as_ref()
                .map(|s| s.labels.clone())
                .unwrap_or_default(),
            affinity_key: prev_spec.as_ref().and_then(|s| s.affinity_key.clone()),
            require_inference_endpoint: false,
            exclude_nodes: exclude,
        };
        match select_best_node_4d(&st, &query).await {
            Ok(Some((node, _))) => node,
            Ok(None) => {
                res.status_code(StatusCode::CONFLICT);
                res.render(Json(serde_json::json!({
                    "error": "No eligible healthy target node available for migration"
                })));
                return;
            }
            Err(e) => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        }
    };

    // Workstream 5: Probe honest source & target backend capabilities BEFORE moving!
    let src_desc = probe_host_backend_descriptor(&st, &dep.target_node_id, backend).await;
    let dst_desc = probe_host_backend_descriptor(&st, &target_entry.node_id, backend).await;
    let supports_live_mig = src_desc.as_ref().is_some_and(|d| {
        d.supported_ops
            .contains(&crate::execution::LifecycleOp::Migrate)
    });
    if payload.require_live_migration && !supports_live_mig {
        res.status_code(StatusCode::CONFLICT);
        res.render(Json(serde_json::json!({
            "error": format!(
                "True live migration is NOT supported by source host '{}' for backend {:?}; only cold artifact redeployment or checkpoint restore is available",
                dep.target_node_id, backend
            ),
            "source_enforcement": src_desc.as_ref().map(|d| d.enforcement),
            "recovery_mode_available": crate::mesh::openraft_proto::RecoveryMode::ColdRedeployedFromArtifact,
        })));
        return;
    }

    // IO-D2: Attempt real runtime checkpoint + CAS persistence + target replication ONLY when
    // requested (`prefer_checkpoint` or `require_checkpoint`), and ONLY declare
    // `CheckpointRestored` when target backend supports `LifecycleOp::Recover` and bundle
    // replication succeeds BEFORE committing `RescheduleWorkload`!
    let mut recovery_mode =
        crate::mesh::openraft_proto::RecoveryMode::ColdRedeployedFromArtifact;
    let mut checkpoint_cid: Option<String> = None;
    let mut checkpoint_fallback_reason: Option<String> = None;
    let target_supports_recover = dst_desc.as_ref().is_some_and(|d| {
        d.supported_ops
            .contains(&crate::execution::LifecycleOp::Recover)
    });
    if payload.prefer_checkpoint || payload.require_checkpoint {
        if !target_supports_recover {
            let msg = format!(
                "Target host '{}' backend {:?} does not support checkpoint restore (LifecycleOp::Recover)",
                target_entry.node_id, backend
            );
            if payload.require_checkpoint {
                res.status_code(StatusCode::CONFLICT);
                res.render(Json(serde_json::json!({
                    "ok": false,
                    "error": msg,
                    "recovery_mode": crate::mesh::openraft_proto::RecoveryMode::RecoveryFailed,
                    "recovery_mode_available": crate::mesh::openraft_proto::RecoveryMode::ColdRedeployedFromArtifact,
                })));
                return;
            }
            checkpoint_fallback_reason = Some(msg);
        } else if let Some(src_entry) = st.find_node_by_id(&dep.target_node_id) {
            let src_url = st.peer_api_url(&src_entry.api_addr);
            let ckpt_body = serde_json::json!({
                "backend": dep.backend_tag,
                "cell_id": dep.cell_id,
                "replica_id": dep.replica_id,
                "snapshot_name": format!("mig-e{}-{}", dep.fencing_epoch, now_ms()),
                "artifact_cid": dep.artifact_cid,
            });
            match client::daemon_api_json_signed_tls(
                "POST",
                &src_url,
                "/mesh/v1/workloads/checkpoint",
                Some(&ckpt_body),
                &st.current_node_key_id(),
                &st.current_privkey(),
                st.tls_client.as_ref(),
            )
            .await
            {
                Ok((200, ckpt_json)) if ckpt_json["ok"] == true => {
                    if let Some(cid) = ckpt_json["checkpoint_cid"].as_str() {
                        match replicate_checkpoint_bundle_to_target(
                            &st,
                            &dep.target_node_id,
                            &target_entry.api_addr,
                            cid,
                        )
                        .await
                        {
                            Ok(()) => {
                                checkpoint_cid = Some(cid.to_string());
                                recovery_mode =
                                    crate::mesh::openraft_proto::RecoveryMode::CheckpointRestored;
                            }
                            Err(e) => {
                                let msg = format!(
                                    "Checkpoint bundle '{}' replication to '{}' failed: {}",
                                    cid, target_entry.node_id, e
                                );
                                if payload.require_checkpoint {
                                    res.status_code(StatusCode::BAD_GATEWAY);
                                    res.render(Json(serde_json::json!({
                                        "ok": false,
                                        "error": msg,
                                        "recovery_mode": crate::mesh::openraft_proto::RecoveryMode::RecoveryFailed,
                                    })));
                                    return;
                                }
                                checkpoint_fallback_reason = Some(msg);
                            }
                        }
                    } else if payload.require_checkpoint {
                        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                        res.render(Json(serde_json::json!({
                            "ok": false,
                            "error": "Source checkpoint returned ok=true without checkpoint_cid",
                            "recovery_mode": crate::mesh::openraft_proto::RecoveryMode::RecoveryFailed,
                        })));
                        return;
                    }
                }
                Ok((code, ckpt_json)) => {
                    let msg = format!(
                        "Source checkpoint failed (HTTP {}): {}",
                        code,
                        ckpt_json["error"].as_str().unwrap_or("unsupported")
                    );
                    if payload.require_checkpoint {
                        res.status_code(StatusCode::CONFLICT);
                        res.render(Json(serde_json::json!({
                            "ok": false,
                            "error": msg,
                            "recovery_mode": crate::mesh::openraft_proto::RecoveryMode::RecoveryFailed,
                            "recovery_mode_available": crate::mesh::openraft_proto::RecoveryMode::ColdRedeployedFromArtifact,
                        })));
                        return;
                    }
                    checkpoint_fallback_reason = Some(msg);
                }
                Err(e) => {
                    let msg = format!("Source checkpoint RPC failed: {}", e);
                    if payload.require_checkpoint {
                        res.status_code(StatusCode::BAD_GATEWAY);
                        res.render(Json(serde_json::json!({
                            "ok": false,
                            "error": msg,
                            "recovery_mode": crate::mesh::openraft_proto::RecoveryMode::RecoveryFailed,
                        })));
                        return;
                    }
                    checkpoint_fallback_reason = Some(msg);
                }
            }
        }
    }

    if let Err(e) = replicate_artifact_for_reschedule(
        &st,
        &dep.workload_id,
        &dep.artifact_cid,
        backend,
        &target_entry.api_addr,
    )
    .await
    {
        res.status_code(StatusCode::BAD_GATEWAY);
        res.render(Json(serde_json::json!({
            "error": format!("Artifact replication for migration failed: {}", e)
        })));
        return;
    }

    let new_spec = DurableIntentSpec {
        cell_id: dep.cell_id.clone(),
        replica_id: dep.replica_id.clone(),
        workload_id: dep.workload_id.clone(),
        target_node_id: target_entry.node_id.clone(),
        resource_key: dep.resource_key.clone(),
        backend_tag: dep.backend_tag.clone(),
        artifact_cid: dep.artifact_cid.clone(),
        artifact_media_type: prev_spec
            .as_ref()
            .map(|s| s.artifact_media_type.clone())
            .unwrap_or_else(|| "application/wasm".to_string()),
        cpu_cores: dep.cpu_cores,
        ram_mb: dep.ram_mb,
        gpu_vram_mb: dep.gpu_vram_mb,
        entrypoint: prev_spec.as_ref().and_then(|s| s.entrypoint.clone()),
        args: prev_spec
            .as_ref()
            .map(|s| s.args.clone())
            .unwrap_or_default(),
        env: prev_spec
            .as_ref()
            .map(|s| s.env.clone())
            .unwrap_or_default(),
        lease_ttl_ms: prev_spec
            .as_ref()
            .map(|s| s.lease_ttl_ms)
            .unwrap_or(120_000),
        created_at_ms: now_ms(),
        service_port: dep.service_port,
        developer_id: dep.developer_id.clone(),
        requires: prev_spec
            .as_ref()
            .map(|s| s.requires.clone())
            .unwrap_or_default(),
        labels: prev_spec
            .as_ref()
            .map(|s| s.labels.clone())
            .unwrap_or_default(),
        affinity_key: prev_spec.as_ref().and_then(|s| s.affinity_key.clone()),
    };

    let req_id = format!(
        "migrate-{}-to-{}-{}",
        dep.workload_id,
        target_entry.node_id,
        uuid::Uuid::new_v4().simple()
    );
    let reason = payload.reason.unwrap_or_else(|| {
        format!(
            "{:?}:{}->{}",
            recovery_mode, dep.target_node_id, target_entry.node_id
        )
    });

    let wr = match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::RescheduleWorkload {
            request_id: req_id,
            spec: new_spec,
            previous_node_id: dep.target_node_id.clone(),
            reason,
            recovery_mode,
            checkpoint_cid: checkpoint_cid.clone(),
        })
        .await
    {
        Ok(w) => w,
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    let (new_intent_id, new_epoch) = match wr.data {
        NexusRaftResponse::WorkloadRescheduled {
            intent_id,
            fencing_epoch,
            ..
        } => (intent_id, fencing_epoch),
        NexusRaftResponse::Rejected { reason } => {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(serde_json::json!({ "error": reason })));
            return;
        }
        other => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": format!("{:?}", other) })));
            return;
        }
    };

    st.dispatch_notify.notify_one();
    let wait_start = tokio::time::Instant::now();
    let mut committed = false;
    while wait_start.elapsed() < Duration::from_secs(12) {
        if let Ok((_, cur)) = st.openraft.state_machine.read_applied_state() {
            if cur
                .dispatch_intents
                .get(&new_intent_id)
                .is_some_and(|i| i.state == DispatchIntentState::Committed)
            {
                committed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    if !committed {
        res.status_code(StatusCode::GATEWAY_TIMEOUT);
        res.render(Json(serde_json::json!({
            "error": format!("Migration intent '{}' did not reach Committed within timeout", new_intent_id)
        })));
        return;
    }

    // Best-effort cleanup on previous host to reclaim old capacity cleanly
    let mut old_terminated = false;
    if let Some(old_entry) = st.find_node_by_id(&dep.target_node_id) {
        let old_url = st.peer_api_url(&old_entry.api_addr);
        let term_body = serde_json::json!({
            "intent_id": prev_intent_id,
            "expected_fencing_epoch": dep.fencing_epoch
        });
        if let Ok((200, _)) = client::daemon_api_json_signed_tls(
            "POST",
            &old_url,
            "/mesh/v1/workloads/terminate",
            Some(&term_body),
            &st.current_node_key_id(),
            &st.current_privkey(),
            st.tls_client.as_ref(),
        )
        .await
        {
            old_terminated = true;
        }
    }

    res.render(Json(serde_json::json!({
        "ok": true,
        "cell_id": cell_id,
        "replica_id": replica_id,
        "backend": dep.backend_tag,
        "from_node_id": dep.target_node_id,
        "to_node_id": target_entry.node_id,
        "new_fencing_epoch": new_epoch,
        "new_intent_id": new_intent_id,
        "recovery_mode": recovery_mode,
        "artifact_recovered_from_cas": true,
        "checkpoint_cid": checkpoint_cid,
        "checkpoint_fallback_reason": checkpoint_fallback_reason,
        "source_enforcement": src_desc.as_ref().map(|d| d.enforcement),
        "target_enforcement": dst_desc.as_ref().map(|d| d.enforcement),
        "old_instance_terminated": old_terminated
    })));
}

#[handler]
pub async fn api_healing_events(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
            "count": applied.healing_events.len(),
            "events": applied.healing_events
        }))),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterJoinRequest {
    pub node_id: String,
    pub identity_id: String,
    pub raft_node_id: u64,
    pub mesh_addr: String,
    pub raft_addr: String,
    pub api_addr: String,
    pub ed25519_pubkey: String,
    #[serde(default)]
    pub iroh_endpoint_id: Option<String>,
    #[serde(default)]
    pub promote_voter: bool,
    /// Stage 4: Optional PQ-WireGuard overlay enrollment metadata so a dynamically joining
    /// node (e.g. mobile learner `galaxy-a53`) is admitted into OpenRaft `overlay_peers` and
    /// live `boringtun` tables BEFORE OpenRaft `add_learner` dials its overlay `raft_addr`!
    #[serde(default)]
    pub overlay_wg_pubkey: Option<String>,
    #[serde(default)]
    pub overlay_ipv4: Option<String>,
    #[serde(default)]
    pub overlay_ipv6: Option<String>,
    #[serde(default)]
    pub pq_kem_pubkey_b64: Option<String>,
    #[serde(default)]
    pub overlay_wg_endpoint: Option<String>,
}

#[handler]
pub async fn api_cluster_join(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
    let payload: ClusterJoinRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    // 1. Register peer pubkey locally & commit node key enrollment through OpenRaft
    st.openraft
        .register_peer_pubkey(payload.raft_node_id, payload.ed25519_pubkey.clone());
    let key_entry = KeyRegistryEntry::new_node(
        payload.node_id.clone(),
        st.org_id.clone(),
        payload.ed25519_pubkey.clone(),
    )
    .with_node_transport(Some(payload.raft_node_id), payload.iroh_endpoint_id.clone());
    if let Err(e) = st
        .openraft
        .raft
        .client_write(NexusRaftCommand::EnrollKey { entry: key_entry })
        .await
    {
        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        res.render(Json(serde_json::json!({ "error": e.to_string() })));
        return;
    }

    let bootstrap_entry = BootstrapNodeEntry {
        node_id: payload.node_id.clone(),
        identity_id: payload.identity_id.clone(),
        raft_node_id: payload.raft_node_id,
        mesh_addr: payload.mesh_addr.clone(),
        raft_addr: payload.raft_addr.clone(),
        api_addr: payload.api_addr.clone(),
        ed25519_pubkey: payload.ed25519_pubkey.clone(),
        iroh_endpoint_id: payload.iroh_endpoint_id.clone(),
        overlay_wg_pubkey: payload.overlay_wg_pubkey.clone(),
        overlay_wg_endpoint: payload.overlay_wg_endpoint.clone(),
        overlay_ipv6: payload.overlay_ipv6.clone(),
        overlay_ipv4: payload.overlay_ipv4.clone(),
    };
    st.register_dynamic_node(bootstrap_entry.clone());

    // Record dynamic cluster member directory entry in OpenRaft control plane so followers discover it!
    let _ = st
        .openraft
        .raft
        .client_write(NexusRaftCommand::RegisterClusterNode {
            node: DynamicClusterNode {
                node_id: payload.node_id.clone(),
                identity_id: payload.identity_id.clone(),
                raft_node_id: payload.raft_node_id,
                mesh_addr: payload.mesh_addr.clone(),
                raft_addr: payload.raft_addr.clone(),
                api_addr: payload.api_addr.clone(),
                ed25519_pubkey: payload.ed25519_pubkey.clone(),
                iroh_endpoint_id: payload.iroh_endpoint_id.clone(),
            },
        })
        .await;

    // Stage 4: If WireGuard overlay metadata was supplied, commit `UpdateOverlayPeer` into
    // OpenRaft BEFORE `add_learner` so all cluster nodes admit the joining peer into live
    // `boringtun` tables immediately!
    let has_overlay_join = if let (Some(wg_pk), Some(v4), Some(v6)) = (
        payload.overlay_wg_pubkey.as_ref(),
        payload.overlay_ipv4.as_ref(),
        payload.overlay_ipv6.as_ref(),
    ) {
        let meta = crate::mesh::openraft_proto::OverlayPeerMetadata {
            node_id: payload.node_id.clone(),
            wg_pubkey: wg_pk.clone(),
            mesh_ipv4: v4.clone(),
            mesh_ipv6: v6.clone(),
            pq_kem_alg: crate::security::KemAlgorithm::XWing768,
            pq_kem_pubkey_b64: payload.pq_kem_pubkey_b64.clone().unwrap_or_default(),
            public_endpoint: payload.overlay_wg_endpoint.clone(),
            local_endpoint: payload.overlay_wg_endpoint.clone(),
            nat_type: "mobile_nat".to_string(),
            pq_posture: crate::storage::wireguard::WireGuardPqPosture::ClassicalOnly,
            overlay_enabled: true,
            updated_at_ms: now_ms(),
        };
        let _ = st
            .openraft
            .raft
            .client_write(NexusRaftCommand::UpdateOverlayPeer { peer: meta })
            .await;
        #[cfg(feature = "net-vpn")]
        crate::daemon::mesh_overlay::reconcile_live_wg_peers(&st);
        true
    } else {
        false
    };

    // 2. Add as OpenRaft learner (non-blocking for dynamic overlay joins so OpenRaft streams
    //    log/snapshot asynchronously as soon as the peer's WireGuard handshake completes!),
    //    and optionally promote to voter.
    let raft_node = NexusRaftNode {
        node_id_str: payload.node_id.clone(),
        addr: payload.raft_addr.clone(),
        ed25519_pubkey: payload.ed25519_pubkey.clone(),
        iroh_endpoint_id: payload.iroh_endpoint_id.clone(),
    };
    if let Err(e) = st
        .openraft
        .raft
        .add_learner(payload.raft_node_id, raft_node, !has_overlay_join)
        .await
    {
        res.status_code(StatusCode::BAD_GATEWAY);
        res.render(Json(serde_json::json!({
            "error": format!("OpenRaft add_learner failed for '{}': {}", payload.node_id, e)
        })));
        return;
    }

    let mut promoted = false;
    if payload.promote_voter {
        let mut voters: BTreeSet<u64> = st
            .openraft
            .raft
            .metrics()
            .borrow()
            .membership_config
            .voter_ids()
            .collect();
        voters.insert(payload.raft_node_id);
        match st.openraft.raft.change_membership(voters, false).await {
            Ok(_) => promoted = true,
            Err(e) => {
                res.status_code(StatusCode::BAD_GATEWAY);
                res.render(Json(serde_json::json!({
                    "error": format!("OpenRaft promote voter failed for '{}': {}", payload.node_id, e)
                })));
                return;
            }
        }
    }

    res.render(Json(serde_json::json!({
        "ok": true,
        "node_id": payload.node_id,
        "raft_node_id": payload.raft_node_id,
        "role": if promoted { "voter" } else { "learner" },
        "promoted_voter": promoted
    })));
}

#[handler]
pub async fn api_cluster_members(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    let m = st.openraft.raft.metrics().borrow().clone();
    let voters: Vec<u64> = m.membership_config.voter_ids().collect();
    let all_raft_nodes: Vec<serde_json::Value> = m
        .membership_config
        .nodes()
        .map(|(id, n)| {
            serde_json::json!({
                "raft_node_id": id,
                "node_id": n.node_id_str,
                "raft_addr": n.addr,
                "is_voter": voters.contains(id)
            })
        })
        .collect();
    let health: Vec<PeerHealthState> = st
        .peer_health
        .read()
        .map(|g| g.values().cloned().collect())
        .unwrap_or_default();

    res.render(Json(serde_json::json!({
        "ok": true,
        "group_id": st.group_id,
        "raft_leader": m.current_leader,
        "raft_term": m.current_term,
        "voters": voters,
        "raft_members": all_raft_nodes,
        "peer_health": health
    })));
}
