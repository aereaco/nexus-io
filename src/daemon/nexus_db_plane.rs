//! Native Multi-Model `NexusDb` Plane for `NexusNodeDaemon` (Unified DB + ZCZS Binary WAL Replication).
//!
//! Architectural boundaries (strictly enforced):
//! - **One unified multi-model database (`NexusDb`)**: Native KV (`PREFIX_CELL_KV`), documents,
//!   relational tables/indexes, native graph edges (`RELATE` / `->edge->`), full-text search,
//!   HNSW vector search, `DEFINE API`, GraphQL, ISO GQL, `SHOW CHANGES`, `LIVE SELECT`, and
//!   `nexus::system` infrastructure tables ALL live inside one persistent `NexusDb` (`nexus.db`).
//! - **OpenRaft** supplies authoritative leadership, monotonic `term`, cluster membership, and
//!   fencing — ZERO OpenRaft log round trips per database write!
//! - **`NexusDb` owns its own native durable WAL (`nexus_wal`)** committed atomically with `nexus_kv`
//!   in ONE `redb` transaction, replicated across nodes using raw binary `Bytes` frames (`NXDBWAL1`
//!   / `NXDBWLB1` / `NXDBSNAP`) with zero JSON/base64 payload wrapping!

use anyhow::{anyhow, Result};
use bytes::Bytes;
use nexus_db::replication::{decode_wal_batch_borrowed, encode_wal_batch, WalApplyStatus};
use nexus_db::{NexusDb, Value as DbValue};
use salvo::http::header::{HeaderName, HeaderValue};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

use crate::daemon::fabric::maybe_forward_raw_mutation_to_leader;
use crate::daemon::{
    authenticate_node_peer, authenticate_operator, client, maybe_forward_mutation_to_leader,
    render_auth_error, verify_caller_is_current_raft_leader, BootstrapNodeEntry, DaemonState,
};
use crate::mesh::openraft_proto::QuorumFreshnessStatus;
use crate::security::OperatorRole;

// =============================================================================
// 0. Per-Replication-Group Commit Position & Read-Your-Writes (RYW) Barrier
// =============================================================================

pub const HEADER_NEXUS_COMMIT_POS: &str = "x-nexus-commit-pos";
pub const HEADER_NEXUS_MIN_COMMIT_POS: &str = "x-nexus-min-commit-pos";

/// Per-replication-group commit position (`"{group_id}:{term}:{lsn}"`).
/// Explicitly scoped to `group_id` rather than assuming a globally meaningful cluster-wide LSN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitPosition {
    pub group_id: String,
    pub term: u64,
    pub lsn: u64,
}

impl CommitPosition {
    pub fn current(st: &DaemonState) -> Self {
        let (term, lsn) = st.nexus_db.wal_head().unwrap_or((0, 0));
        Self {
            group_id: st.group_id.clone(),
            term,
            lsn,
        }
    }

    pub fn new(group_id: impl Into<String>, term: u64, lsn: u64) -> Self {
        Self {
            group_id: group_id.into(),
            term,
            lsn,
        }
    }

    pub fn format_token(&self) -> String {
        format!("{}:{}:{}", self.group_id, self.term, self.lsn)
    }

    pub fn parse_token(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let mut parts = trimmed.rsplitn(3, ':');
        let lsn_s = parts
            .next()
            .ok_or_else(|| anyhow!("Invalid commit position '{}': missing lsn", raw))?;
        let term_s = parts
            .next()
            .ok_or_else(|| anyhow!("Invalid commit position '{}': missing term", raw))?;
        let group_id = parts
            .next()
            .ok_or_else(|| anyhow!("Invalid commit position '{}': missing group_id", raw))?;
        if group_id.is_empty() {
            anyhow::bail!("Invalid commit position '{}': empty group_id", raw);
        }
        let term: u64 = term_s
            .parse()
            .map_err(|_| anyhow!("Invalid term in commit position '{}'", raw))?;
        let lsn: u64 = lsn_s
            .parse()
            .map_err(|_| anyhow!("Invalid lsn in commit position '{}'", raw))?;
        Ok(Self {
            group_id: group_id.to_string(),
            term,
            lsn,
        })
    }

    /// Returns true if `self` has applied at least `required` within the same replication group.
    pub fn satisfies(&self, required: &Self) -> bool {
        self.group_id == required.group_id
            && (self.term > required.term
                || (self.term == required.term && self.lsn >= required.lsn)
                || self.lsn >= required.lsn)
    }
}

pub(crate) fn set_commit_pos_header(res: &mut Response, pos: &CommitPosition) {
    if let Ok(hv) = HeaderValue::from_str(&pos.format_token()) {
        res.headers_mut()
            .insert(HeaderName::from_static(HEADER_NEXUS_COMMIT_POS), hv);
    }
}

pub(crate) fn parse_requested_min_commit_pos(
    req: &Request,
    expected_group_id: &str,
) -> std::result::Result<Option<CommitPosition>, String> {
    let raw = req
        .headers()
        .get(HEADER_NEXUS_MIN_COMMIT_POS)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            req.query::<String>("min_commit_pos")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let Some(token) = raw else {
        return Ok(None);
    };
    let pos = CommitPosition::parse_token(&token).map_err(|e| e.to_string())?;
    if pos.group_id != expected_group_id {
        return Err(format!(
            "Commit position group mismatch: requested '{}', node serves '{}'",
            pos.group_id, expected_group_id
        ));
    }
    Ok(Some(pos))
}

pub(crate) enum ReadBarrierOutcome {
    ServeLocal,
    ForwardToLeader(BootstrapNodeEntry),
}

/// Enforce a client's requested read-your-writes barrier (`X-Nexus-Min-Commit-Pos` or `?min_commit_pos=`).
/// If local WAL is behind the requested commit position, triggers follower WAL catch-up first;
/// if still behind after bounded catch-up, directs the caller to forward to the authoritative leader.
pub(crate) async fn enforce_read_commit_barrier(
    st: &Arc<DaemonState>,
    req: &Request,
) -> std::result::Result<ReadBarrierOutcome, (StatusCode, String)> {
    let min_pos = match parse_requested_min_commit_pos(req, &st.group_id) {
        Ok(Some(p)) => p,
        Ok(None) => return Ok(ReadBarrierOutcome::ServeLocal),
        Err(msg) => return Err((StatusCode::BAD_REQUEST, msg)),
    };

    if CommitPosition::current(st).satisfies(&min_pos) {
        return Ok(ReadBarrierOutcome::ServeLocal);
    }

    // Attempt rapid follower WAL catch-up up to 1.5s before falling back to leader forwarding.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    while tokio::time::Instant::now() < deadline {
        let _ = sync_follower_nexus_db_once(st).await;
        if CommitPosition::current(st).satisfies(&min_pos) {
            return Ok(ReadBarrierOutcome::ServeLocal);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    match st.openraft.check_freshness(st.freshness_max_stale_ms).await {
        Ok(QuorumFreshnessStatus::FreshLeader { .. }) => {
            // Leader itself has not yet reached `min_pos` (e.g., future/invalid LSN).
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "Authoritative leader '{}' at commit position '{}' has not reached required '{}'",
                    st.node_id,
                    CommitPosition::current(st).format_token(),
                    min_pos.format_token()
                ),
            ))
        }
        Ok(QuorumFreshnessStatus::FreshFollower { leader_id, .. }) => {
            if let Some(leader_entry) = st.find_node_by_raft_id(leader_id) {
                Ok(ReadBarrierOutcome::ForwardToLeader(leader_entry))
            } else {
                Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("Raft leader {} missing from cluster directory", leader_id),
                ))
            }
        }
        Err(reason) => Err((StatusCode::SERVICE_UNAVAILABLE, reason)),
    }
}

/// Shared cluster-replicated SurrealQL execution helper used by WebSocket `/api/v1/db/rpc`,
/// PostgreSQL v3 (`pgwire`), MySQL v10 (`mysqlwire`), and `idp_plane` on ANY cluster node!
pub async fn execute_cluster_surql(
    st: &Arc<DaemonState>,
    ns: &str,
    db: &str,
    surql: &str,
    bindings: Vec<(String, DbValue)>,
) -> Result<(Vec<nexus_db::StatementOutcome>, CommitPosition)> {
    execute_cluster_surql_with_auth(st, ns, db, surql, bindings, None).await
}

/// Execution-layer authorized cluster SurrealQL runner enforcing `AuthContext` inside `NexusDb`
/// on BOTH local reads and leader-forwarded atomic WAL mutations!
pub async fn execute_cluster_surql_with_auth(
    st: &Arc<DaemonState>,
    ns: &str,
    db: &str,
    surql: &str,
    bindings: Vec<(String, DbValue)>,
    auth: Option<nexus_db::auth::AuthContext>,
) -> Result<(Vec<nexus_db::StatementOutcome>, CommitPosition)> {
    // Route directly to assigned namespace shard when present in OpenRaft `ShardPlacementMap`!
    if let Some(shard) = crate::daemon::nexus_db_shards::resolve_shard_for_namespace(st, ns) {
        return crate::daemon::nexus_db_shards::execute_sharded_surql_with_auth(
            st, &shard, ns, db, surql, bindings, auth, None,
        )
        .await;
    }
    let is_mutating = NexusDb::is_mutating_surql(surql)?;
    if !is_mutating {
        if ns == "nexus" && db == "system" {
            if let Some(ref a) = auth {
                if !a.can_read(ns, db) {
                    anyhow::bail!("IAM Violation: insufficient permissions to read in nexus/system");
                }
            }
            sync_system_tables_to_nexus_db(st);
        }
        let outcomes = if let Some(a) = auth {
            st.nexus_db
                .query_scoped_multi_with_auth(ns, db, surql, bindings, a)?
        } else {
            st.nexus_db.query_scoped_multi(ns, db, surql, bindings)?
        };
        return Ok((outcomes, CommitPosition::current(st)));
    }

    let freshness = st
        .openraft
        .check_freshness(st.freshness_max_stale_ms)
        .await
        .map_err(|e| anyhow!(e))?;

    match freshness {
        QuorumFreshnessStatus::FreshLeader { .. } => {
            let term = st.openraft.raft.metrics().borrow().current_term.max(1);
            let (outcomes, maybe_frame) = if let Some(a) = auth {
                st.nexus_db
                    .execute_wal_scoped_multi_with_auth(term, ns, db, surql, bindings, a)?
            } else {
                st.nexus_db
                    .execute_wal_scoped_multi(term, ns, db, surql, bindings)?
            };
            if let Some(frame_vec) = maybe_frame {
                replicate_wal_frame_to_quorum(st, Bytes::from(frame_vec)).await?;
            }
            Ok((outcomes, CommitPosition::current(st)))
        }
        QuorumFreshnessStatus::FreshFollower { leader_id, .. } => {
            let leader_entry = st
                .find_node_by_raft_id(leader_id)
                .ok_or_else(|| anyhow!("Raft leader {} missing from directory", leader_id))?;
            let leader_url = st.peer_api_url(&leader_entry.api_addr);
            let node_kid = st.current_node_key_id();
            let node_sk = st.current_privkey();
            let mut params_map = serde_json::Map::new();
            for (k, v) in bindings {
                params_map.insert(k, v.to_json());
            }
            let payload = serde_json::json!({
                "ns": ns,
                "db": db,
                "surql": surql,
                "params": params_map,
                "auth": auth
            });
            let (status, body) = client::daemon_api_json_signed_tls(
                "POST",
                &leader_url,
                "/mesh/v1/db/exec",
                Some(&payload),
                &node_kid,
                &node_sk,
                st.tls_client.as_ref(),
            )
            .await?;
            if status != 200 {
                let err_msg = body["error"]
                    .as_str()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| body.to_string());
                anyhow::bail!("{}", err_msg);
            }
            // Pull WAL immediately so subsequent reads on this follower see its own write!
            let _ = sync_follower_nexus_db_once(st).await;
            let pos = CommitPosition {
                group_id: body["commit_pos"]["group_id"]
                    .as_str()
                    .unwrap_or(&st.group_id)
                    .to_string(),
                term: body["commit_pos"]["term"].as_u64().unwrap_or(0),
                lsn: body["commit_pos"]["lsn"].as_u64().unwrap_or(0),
            };
            let mut outcomes = Vec::new();
            if let Some(arr) = body["outcomes"].as_array() {
                for item in arr {
                    let result_rows: Vec<DbValue> = item["result"]
                        .as_array()
                        .map(|a| a.iter().map(DbValue::from_json).collect())
                        .unwrap_or_default();
                    outcomes.push(nexus_db::StatementOutcome {
                        status: item["status"].as_str().unwrap_or("OK").to_string(),
                        time_us: item["time_us"].as_u64().unwrap_or(0),
                        result: result_rows,
                    });
                }
            }
            Ok((outcomes, pos))
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct MeshDbExecRequest {
    #[serde(default = "default_ns")]
    ns: String,
    #[serde(default = "default_db")]
    db: String,
    surql: String,
    #[serde(default)]
    params: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    auth: Option<nexus_db::auth::AuthContext>,
}

/// Internal node-authenticated leader execution endpoint (`POST /mesh/v1/db/exec`) invoked by
/// followers servicing WebSocket `/api/v1/db/rpc`, `pgwire`, `mysqlwire`, or tenant mutations.
#[handler]
pub async fn mesh_db_exec(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_caller_kid, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    let parsed: MeshDbExecRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let term = match st.openraft.check_freshness(st.freshness_max_stale_ms).await {
        Ok(QuorumFreshnessStatus::FreshLeader { .. }) => {
            st.openraft.raft.metrics().borrow().current_term.max(1)
        }
        Ok(_) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": "Node is not fresh Raft leader" })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e })));
            return;
        }
    };
    let bindings: Vec<(String, DbValue)> = parsed
        .params
        .into_iter()
        .map(|(k, v)| (k, DbValue::from_json(&v)))
        .collect();
    let exec_res = if let Some(auth) = parsed.auth {
        st.nexus_db.execute_wal_scoped_multi_with_auth(
            term,
            &parsed.ns,
            &parsed.db,
            &parsed.surql,
            bindings,
            auth,
        )
    } else {
        st.nexus_db
            .execute_wal_scoped_multi(term, &parsed.ns, &parsed.db, &parsed.surql, bindings)
    };
    let (outcomes, maybe_frame) = match exec_res {
        Ok(v) => v,
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.contains("IAM Violation") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            res.status_code(code);
            res.render(Json(serde_json::json!({ "error": msg })));
            return;
        }
    };
    if let Some(frame_vec) = maybe_frame {
        if let Err(e) = replicate_wal_frame_to_quorum(&st, Bytes::from(frame_vec)).await {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    }
    let pos = CommitPosition::current(&st);
    set_commit_pos_header(res, &pos);
    let json_outcomes: Vec<serde_json::Value> = outcomes
        .into_iter()
        .map(|o| {
            serde_json::json!({
                "status": o.status,
                "time_us": o.time_us,
                "result": o.result.into_iter().map(|v| v.to_json()).collect::<Vec<_>>()
            })
        })
        .collect();
    res.render(Json(serde_json::json!({
        "ok": true,
        "commit_pos": pos,
        "outcomes": json_outcomes
    })));
}

// =============================================================================
// 1. Term-Fenced Binary WAL Replication & Catch-Up Sync (ZCZS Raw Bytes)
// =============================================================================

/// Pure, deterministic quorum calculation for Nexus-DB WAL replication.
///
/// Fails closed if OpenRaft has no committed voter set or if the local node is not a
/// committed voter — non-voting learners can NEVER satisfy or inflate write quorum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalQuorumPlan {
    pub voter_count: usize,
    pub required_voter_acks: usize,
}

pub fn compute_wal_quorum_plan(
    local_raft_id: u64,
    voter_ids: &std::collections::BTreeSet<u64>,
) -> Result<WalQuorumPlan> {
    if voter_ids.is_empty() {
        anyhow::bail!(
            "Nexus-DB replication refused (fail-closed): OpenRaft committed voter set is empty"
        );
    }
    if !voter_ids.contains(&local_raft_id) {
        anyhow::bail!(
            "Nexus-DB replication refused (fail-closed): local node {} is not a committed OpenRaft voter (voters={:?})",
            local_raft_id,
            voter_ids
        );
    }
    let voter_count = voter_ids.len();
    let required_voter_acks = (voter_count / 2) + 1;
    Ok(WalQuorumPlan {
        voter_count,
        required_voter_acks,
    })
}

/// Returns `true` iff `peer_raft_id` is explicitly present in the committed OpenRaft voter set.
/// Non-voting learners ALWAYS return `false`.
pub fn is_committed_wal_voter(
    peer_raft_id: u64,
    voter_ids: &std::collections::BTreeSet<u64>,
) -> bool {
    voter_ids.contains(&peer_raft_id)
}

/// Replicate a single raw binary `WalFrame` (`Bytes` — O(1) refcount share across peer tasks,
/// ZERO per-peer payload copy, ZERO JSON/base64!) from the OpenRaft leader to all healthy peers.
///
/// Quorum safety invariant (Stage 4):
/// - Majority quorum (`required_voter_acks`) is strictly computed over committed OpenRaft **voters**
///   only (`voter_ids`), NEVER non-voting learners (such as mobile nodes like `galaxy-a53`).
/// - Fails closed if the committed voter set is empty or does not contain the local node.
/// - Non-voting learners still receive the zero-copy WAL frame in real time best-effort without
///   ever blocking or jeopardizing voter consensus quorum when disconnected/sleeping.
pub async fn replicate_wal_frame_to_quorum(st: &Arc<DaemonState>, frame: Bytes) -> Result<usize> {
    let all_nodes = st.all_known_nodes();
    let voter_ids: std::collections::BTreeSet<u64> = st
        .openraft
        .raft
        .metrics()
        .borrow()
        .membership_config
        .voter_ids()
        .collect();
    let quorum = compute_wal_quorum_plan(st.raft_node_id, &voter_ids)?;
    let voter_count = quorum.voter_count;
    let required_voter_acks = quorum.required_voter_acks;

    let mut voter_acks = 1usize; // Includes self (1 local durable commit)
    let mut total_acks = 1usize;
    if all_nodes.len() <= 1 {
        if voter_acks < required_voter_acks {
            anyhow::bail!(
                "Nexus-DB replication quorum not reached: voter_acks={} < required={} (voters={}; no remote peers discovered)",
                voter_acks,
                required_voter_acks,
                voter_count
            );
        }
        return Ok(total_acks);
    }

    // Ensure genesis bootstrap keys are durably committed in OpenRaft `key_registry` before
    // sending signed `/mesh/v1/db/wal` RPCs to followers (fixes virgin-cluster startup race
    // without weakening follower committed-key_registry enforcement!).
    crate::daemon::ensure_leader_bootstrap_keys_committed(st).await?;

    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let mut voter_set = tokio::task::JoinSet::new();
    let mut learner_set = tokio::task::JoinSet::new();

    for entry in all_nodes {
        if entry.node_id == st.node_id {
            continue;
        }
        let is_voter = is_committed_wal_voter(entry.raft_node_id, &voter_ids);
        let frame_share = frame.clone(); // O(1) atomic refcount bump — zero byte copy!
        let url = st.peer_api_url(&entry.api_addr);
        let kid = node_kid.clone();
        let sk = node_sk.clone();
        let tls = st.tls_client.clone();
        let nid = entry.node_id.clone();
        let timeout_ms = if is_voter { 2500 } else { 800 };
        let fut = async move {
            let res = tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                client::daemon_api_bytes_signed_tls(
                    "POST",
                    &url,
                    "/mesh/v1/db/wal",
                    Some("application/octet-stream"),
                    &frame_share,
                    &[],
                    &kid,
                    &sk,
                    tls.as_ref(),
                ),
            )
            .await;
            match res {
                Ok(Ok((200, _, _))) => Ok(nid),
                Ok(Ok((409, _, _))) => Err(anyhow!("WAL gap on peer '{}' (will catch up)", nid)),
                Ok(Ok((code, _, body))) => Err(anyhow!(
                    "Peer '{}' WAL apply HTTP {}: {}",
                    nid,
                    code,
                    String::from_utf8_lossy(&body)
                )),
                Ok(Err(e)) => Err(anyhow!("Peer '{}' unreachable: {}", nid, e)),
                Err(_) => Err(anyhow!("Peer '{}' WAL apply timeout", nid)),
            }
        };
        if is_voter {
            voter_set.spawn(fut);
        } else {
            learner_set.spawn(fut);
        }
    }

    let mut peer_errors = Vec::new();
    while let Some(joined) = voter_set.join_next().await {
        match joined {
            Ok(Ok(_)) => {
                voter_acks += 1;
                total_acks += 1;
            }
            Ok(Err(e)) => peer_errors.push(e.to_string()),
            Err(e) => peer_errors.push(format!("join error: {}", e)),
        }
    }

    if voter_acks < required_voter_acks {
        anyhow::bail!(
            "Nexus-DB replication quorum not reached: voter_acks={} < required={} (voters={}); peer_errors=[{}]",
            voter_acks,
            required_voter_acks,
            voter_count,
            peer_errors.join("; ")
        );
    }

    // Best-effort bounded wait for online non-voting learners (e.g. mobile Galaxy A53) so live
    // learners apply synchronously when reachable while disconnected learners never stall voters!
    if !learner_set.is_empty() {
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            while let Some(joined) = learner_set.join_next().await {
                if let Ok(Ok(_)) = joined {
                    total_acks += 1;
                }
            }
        })
        .await;
    }

    Ok(total_acks)
}

/// Catch up a follower's local `NexusDb` from the current OpenRaft leader via raw binary WAL batch
/// (`GET /mesh/v1/db/wal?since={lsn}`), falling back automatically to raw binary snapshot stream
/// (`GET /mesh/v1/db/snapshot`) if there is a WAL gap or brand-new joining node!
pub async fn sync_follower_nexus_db_once(st: &Arc<DaemonState>) -> Result<u64> {
    let freshness = st.openraft.check_freshness(st.freshness_max_stale_ms).await;
    let leader_id = match freshness {
        Ok(QuorumFreshnessStatus::FreshFollower { leader_id, .. }) => leader_id,
        _ => return Ok(0),
    };
    let Some(leader_entry) = st.find_node_by_raft_id(leader_id) else {
        return Ok(0);
    };
    if leader_entry.node_id == st.node_id {
        return Ok(0);
    }

    let (_, local_lsn) = st.nexus_db.wal_head()?;
    let leader_url = st.peer_api_url(&leader_entry.api_addr);
    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let path = format!("/mesh/v1/db/wal?since={}", local_lsn);

    let (status, hdrs, batch_bytes) = client::daemon_api_bytes_signed_tls(
        "GET",
        &leader_url,
        &path,
        None,
        &[],
        &[],
        &node_kid,
        &node_sk,
        st.tls_client.as_ref(),
    )
    .await?;

    let leader_lsn: u64 = hdrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-nexus-db-lsn"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);

    if status == 200 && !batch_bytes.is_empty() {
        let frames = decode_wal_batch_borrowed(&batch_bytes)?;
        let mut applied_count = 0u64;
        let mut need_snapshot = false;
        for frame_slice in frames {
            match st.nexus_db.apply_wal_frame_bytes(frame_slice) {
                Ok(WalApplyStatus::Applied { .. }) => applied_count += 1,
                Ok(WalApplyStatus::AlreadyApplied { .. }) => {}
                Ok(WalApplyStatus::Gap { .. }) => {
                    need_snapshot = true;
                    break;
                }
                Err(_) => {
                    need_snapshot = true;
                    break;
                }
            }
        }
        let (_, current_lsn) = st.nexus_db.wal_head()?;
        if !need_snapshot && (applied_count > 0 || current_lsn >= leader_lsn) {
            return Ok(applied_count);
        }
        if need_snapshot || (leader_lsn > current_lsn && applied_count == 0) {
            return install_leader_snapshot(st, &leader_url, &node_kid, &node_sk).await;
        }
    } else if status == 410 || (leader_lsn > local_lsn) {
        let (_, current_lsn) = st.nexus_db.wal_head()?;
        if status == 410 || leader_lsn > current_lsn {
            return install_leader_snapshot(st, &leader_url, &node_kid, &node_sk).await;
        }
    }

    Ok(0)
}

async fn install_leader_snapshot(
    st: &Arc<DaemonState>,
    leader_url: &str,
    node_kid: &str,
    node_sk: &str,
) -> Result<u64> {
    let (snap_status, _, snap_bytes) = client::daemon_api_bytes_signed_tls(
        "GET",
        leader_url,
        "/mesh/v1/db/snapshot",
        None,
        &[],
        &[],
        node_kid,
        node_sk,
        st.tls_client.as_ref(),
    )
    .await?;
    if snap_status != 200 {
        anyhow::bail!(
            "Failed streaming Nexus-DB binary snapshot from '{}': HTTP {}",
            leader_url,
            snap_status
        );
    }
    let (_, new_lsn) = st.nexus_db.install_binary_snapshot(&snap_bytes)?;
    Ok(new_lsn)
}

// =============================================================================
// 2. Live Infrastructure System Tables Projected Into `nexus::system`
// =============================================================================

/// Project live cluster state (OpenRaft deployments, storage objects, healing events,
/// economic balances/ledger, and peer health/compute nodes) into `nexus::system` tables
/// inside this node's local `NexusDb` so operators and apps query infrastructure + app data
/// through the exact same SurrealQL / GraphQL / GQL engine!
pub fn sync_system_tables_to_nexus_db(st: &Arc<DaemonState>) {
    let Ok((_, applied)) = st.openraft.state_machine.read_applied_state() else {
        return;
    };
    let db: &NexusDb = &st.nexus_db;

    // 1. `sys::nodes` (live CPU + GPU + RAM + green + uptime + health)
    if let Ok(health_map) = st.peer_health.read() {
        for h in health_map.values() {
            let gpu_models: Vec<String> = h.resources.gpus.iter().map(|g| g.name.clone()).collect();
            let vram_mb = h.resources.total_vram_total_mb();
            let _ = db.query_scoped(
                "nexus",
                "system",
                "UPSERT type::record('sys_nodes', $id) SET
                    node_id = $id,
                    raft_node_id = $rid,
                    api_addr = $api,
                    healthy = $healthy,
                    uptime_bps = $uptime,
                    cpu_cores = $cpu,
                    ram_mb = $ram,
                    gpu_count = $gpus,
                    vram_total_mb = $vram,
                    gpu_models = $gpu_models,
                    is_green = $green,
                    inference_endpoint = $infer;",
                vec![
                    ("id".into(), DbValue::String(h.node_id.clone())),
                    ("rid".into(), DbValue::Int(h.raft_node_id as i64)),
                    ("api".into(), DbValue::String(h.api_addr.clone())),
                    ("healthy".into(), DbValue::Bool(h.healthy)),
                    ("uptime".into(), DbValue::Int(h.uptime_bps as i64)),
                    ("cpu".into(), DbValue::Int(h.resources.cpu_cores as i64)),
                    (
                        "ram".into(),
                        DbValue::Int((h.resources.memory_total / 1024 / 1024) as i64),
                    ),
                    ("gpus".into(), DbValue::Int(h.resources.gpus.len() as i64)),
                    ("vram".into(), DbValue::Int(vram_mb as i64)),
                    (
                        "gpu_models".into(),
                        DbValue::Array(gpu_models.into_iter().map(DbValue::String).collect()),
                    ),
                    ("green".into(), DbValue::Bool(h.resources.is_green)),
                    (
                        "infer".into(),
                        h.inference_endpoint
                            .clone()
                            .map(DbValue::String)
                            .unwrap_or(DbValue::Null),
                    ),
                ],
            );
        }
    }

    // 2. `sys_deployments`
    for (k, d) in &applied.deployments {
        let _ = db.query_scoped(
            "nexus",
            "system",
            "UPSERT type::record('sys_deployments', $id) SET
                cell_id = $cell,
                replica_id = $rep,
                target_node_id = $node,
                backend = $backend,
                fencing_epoch = $epoch,
                cpu_cores = $cpu,
                ram_mb = $ram,
                gpu_vram_mb = $vram,
                desired_running = $running;",
            vec![
                ("id".into(), DbValue::String(k.clone())),
                ("cell".into(), DbValue::String(d.cell_id.clone())),
                ("rep".into(), DbValue::String(d.replica_id.clone())),
                ("node".into(), DbValue::String(d.target_node_id.clone())),
                ("backend".into(), DbValue::String(d.backend_tag.clone())),
                ("epoch".into(), DbValue::Int(d.fencing_epoch as i64)),
                ("cpu".into(), DbValue::Int(d.cpu_cores as i64)),
                ("ram".into(), DbValue::Int(d.ram_mb as i64)),
                ("vram".into(), DbValue::Int(d.gpu_vram_mb as i64)),
                ("running".into(), DbValue::Bool(d.desired_running)),
            ],
        );
    }

    // 3. `sys_objects`
    for (k, o) in &applied.storage_objects {
        let _ = db.query_scoped(
            "nexus",
            "system",
            "UPSERT type::record('sys_objects', $id) SET
                bucket = $bucket,
                key = $key,
                cid = $cid,
                size_bytes = $size,
                replica_nodes = $replicas;",
            vec![
                ("id".into(), DbValue::String(k.clone())),
                ("bucket".into(), DbValue::String(o.bucket.clone())),
                ("key".into(), DbValue::String(o.key.clone())),
                ("cid".into(), DbValue::String(o.cid.clone())),
                ("size".into(), DbValue::Int(o.size_bytes as i64)),
                (
                    "replicas".into(),
                    DbValue::Array(
                        o.replica_nodes
                            .iter()
                            .cloned()
                            .map(DbValue::String)
                            .collect(),
                    ),
                ),
            ],
        );
    }

    // 4. `sys_balances`
    for (acct, micro) in &applied.za_balances_micro {
        let _ = db.query_scoped(
            "nexus",
            "system",
            "UPSERT type::record('sys_balances', $id) SET
                account = $id,
                micro_za = $micro;",
            vec![
                ("id".into(), DbValue::String(acct.clone())),
                ("micro".into(), DbValue::Int(*micro)),
            ],
        );
    }

    // 5. `sys_ledger`
    for entry in &applied.economic_ledger {
        let _ = db.query_scoped(
            "nexus",
            "system",
            "UPSERT type::record('sys_ledger', $id) SET
                tx_id = $id,
                job_id = $job,
                node_id = $node,
                developer_id = $dev,
                total_micro_za = $total,
                platform_micro_za = $plat,
                node_micro_za = $nshare,
                developer_micro_za = $dshare,
                vpr_rate_milli = $vpr;",
            vec![
                ("id".into(), DbValue::String(entry.tx_id.clone())),
                ("job".into(), DbValue::String(entry.job_id.clone())),
                ("node".into(), DbValue::String(entry.node_id.clone())),
                ("dev".into(), DbValue::String(entry.developer_id.clone())),
                ("total".into(), DbValue::Int(entry.total_micro_za as i64)),
                ("plat".into(), DbValue::Int(entry.platform_micro_za as i64)),
                ("nshare".into(), DbValue::Int(entry.node_micro_za as i64)),
                ("dshare".into(), DbValue::Int(entry.developer_micro_za as i64)),
                ("vpr".into(), DbValue::Int(entry.vpr_rate_milli as i64)),
            ],
        );
    }

    // 6. `sys_disputes`, `sys_slashes`, `sys_settlements` (Workstream 7)
    for d in applied.disputes.values() {
        let _ = db.query_scoped(
            "nexus",
            "system",
            "UPSERT type::record('sys_disputes', $id) SET
                dispute_id = $id,
                node_id = $node,
                escrow_micro_za = $escrow,
                state = $state,
                reason = $reason;",
            vec![
                ("id".into(), DbValue::String(d.dispute_id.clone())),
                ("node".into(), DbValue::String(d.node_id.clone())),
                ("escrow".into(), DbValue::Int(d.escrow_micro_za as i64)),
                ("state".into(), DbValue::String(format!("{:?}", d.state))),
                ("reason".into(), DbValue::String(d.reason.clone())),
            ],
        );
    }
    for s in &applied.slashes {
        let _ = db.query_scoped(
            "nexus",
            "system",
            "UPSERT type::record('sys_slashes', $id) SET
                slash_id = $id,
                dispute_id = $disp,
                node_id = $node,
                slashed_micro_za = $amt,
                reason = $reason;",
            vec![
                ("id".into(), DbValue::String(s.slash_id.clone())),
                ("disp".into(), DbValue::String(s.dispute_id.clone())),
                ("node".into(), DbValue::String(s.node_id.clone())),
                ("amt".into(), DbValue::Int(s.slashed_micro_za as i64)),
                ("reason".into(), DbValue::String(s.reason.clone())),
            ],
        );
    }
    for r in &applied.settlements {
        let _ = db.query_scoped(
            "nexus",
            "system",
            "UPSERT type::record('sys_settlements', $id) SET
                epoch_id = $id,
                total_settled_micro_za = $tot,
                receipt_digest = $dig,
                signer_key_id = $signer;",
            vec![
                ("id".into(), DbValue::String(r.epoch_id.clone())),
                ("tot".into(), DbValue::Int(r.total_settled_micro_za as i64)),
                ("dig".into(), DbValue::String(r.receipt_digest.clone())),
                ("signer".into(), DbValue::String(r.signer_key_id.clone())),
            ],
        );
    }
    for (k, p) in &applied.mesh_peripherals {
        let _ = db.query_scoped(
            "nexus",
            "system",
            "UPSERT type::record('sys_peripherals', $id) SET
                node_id = $node,
                device_id = $dev,
                class = $class,
                name = $name,
                access_mode = $mode,
                available = $avail;",
            vec![
                ("id".into(), DbValue::String(k.clone())),
                ("node".into(), DbValue::String(p.node_id.clone())),
                ("dev".into(), DbValue::String(p.device_id.clone())),
                ("class".into(), DbValue::String(format!("{:?}", p.class))),
                ("name".into(), DbValue::String(p.name.clone())),
                ("mode".into(), DbValue::String(format!("{:?}", p.access_mode))),
                ("avail".into(), DbValue::Bool(p.available)),
            ],
        );
    }
    for l in applied.peripheral_leases.values() {
        let _ = db.query_scoped(
            "nexus",
            "system",
            "UPSERT type::record('sys_peripheral_leases', $id) SET
                lease_id = $id,
                node_id = $node,
                device_id = $dev,
                lessee_id = $lessee,
                access_mode = $mode,
                fencing_epoch = $epoch,
                state = $state,
                clock_sync_enabled = $csync;",
            vec![
                ("id".into(), DbValue::String(l.lease_id.clone())),
                ("node".into(), DbValue::String(l.node_id.clone())),
                ("dev".into(), DbValue::String(l.device_id.clone())),
                ("lessee".into(), DbValue::String(l.lessee_id.clone())),
                ("mode".into(), DbValue::String(format!("{:?}", l.access_mode))),
                ("epoch".into(), DbValue::Int(l.fencing_epoch as i64)),
                ("state".into(), DbValue::String(format!("{:?}", l.state))),
                ("csync".into(), DbValue::Bool(l.clock_sync_enabled)),
            ],
        );
    }
    for s in applied.db_shards.values() {
        let _ = db.query_scoped(
            "nexus",
            "system",
            "UPSERT type::record('sys_db_shards', $id) SET
                shard_id = $id,
                primary_node_id = $primary,
                replica_node_ids = $replicas,
                namespaces = $namespaces,
                fencing_epoch = $epoch,
                state = $state;",
            vec![
                ("id".into(), DbValue::String(s.shard_id.clone())),
                ("primary".into(), DbValue::String(s.primary_node_id.clone())),
                (
                    "replicas".into(),
                    DbValue::Array(
                        s.replica_node_ids
                            .iter()
                            .cloned()
                            .map(DbValue::String)
                            .collect(),
                    ),
                ),
                (
                    "namespaces".into(),
                    DbValue::Array(s.namespaces.iter().cloned().map(DbValue::String).collect()),
                ),
                ("epoch".into(), DbValue::Int(s.fencing_epoch as i64)),
                ("state".into(), DbValue::String(format!("{:?}", s.state))),
            ],
        );
    }
}

// =============================================================================
// 3. Native Multi-Model HTTP Handlers (`/api/v1/db/...` & `/sql`)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbQueryRequest {
    #[serde(default = "default_ns")]
    pub ns: String,
    #[serde(default = "default_db")]
    pub db: String,
    pub surql: String,
    #[serde(default)]
    pub params: serde_json::Map<String, serde_json::Value>,
}

fn default_ns() -> String {
    "nexus".to_string()
}
fn default_db() -> String {
    "main".to_string()
}

/// Unified multi-model SurrealQL endpoint (`POST /api/v1/db/query` & `POST /sql`):
/// Supports relational tables, schema/constraints/indexes, documents, native graph `RELATE` &
/// traversals (`->edge->`), FTS, HNSW vector search, `DEFINE API`, `BEGIN..COMMIT` transactions,
/// `SHOW CHANGES`, and `nexus::system` infrastructure queries!
/// - Read-only queries run locally on ANY node (zero forwarding overhead).
/// - Mutating queries forward to the OpenRaft leader, commit atomically to `NexusDb`'s durable
///   WAL, and replicate raw binary `WalFrame`s to quorum followers (zero OpenRaft log bloat!).
#[handler]
pub async fn api_db_query(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();

    // Peek content-type to support both JSON `{ns, db, surql, params}` and raw `text/plain` `/sql`
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_ascii_lowercase();
    let header_ns = req
        .headers()
        .get("surreal-ns")
        .or_else(|| req.headers().get("x-nexus-ns"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let header_db = req
        .headers()
        .get("surreal-db")
        .or_else(|| req.headers().get("x-nexus-db"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // Authenticate either via `Nexus-IDP` `Bearer nxss_*` tenant session OR signed Operator headers!
    let Some((principal, raw_body)) = crate::daemon::idp_plane::resolve_daemon_db_principal(
        req,
        &st,
        OperatorRole::ReadOnly,
        false,
        res,
    )
    .await
    else {
        return;
    };

    let parsed: DbQueryRequest = if content_type.starts_with("text/") || content_type.contains("surql") {
        DbQueryRequest {
            ns: header_ns.unwrap_or_else(default_ns),
            db: header_db.unwrap_or_else(default_db),
            surql: String::from_utf8_lossy(&raw_body).to_string(),
            params: serde_json::Map::new(),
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

    crate::observability::global_metrics().inc_db_query();
    let is_mutating = match NexusDb::is_mutating_surql(&parsed.surql) {
        Ok(m) => m,
        Err(e) => {
            crate::observability::global_metrics().inc_db_error();
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    // Multi-Shard Namespace Routing: if `parsed.ns` is assigned to a custom shard in OpenRaft,
    // route directly to that shard's primary/replicas with per-shard RYW barriers!
    if let Some(shard) = crate::daemon::nexus_db_shards::resolve_shard_for_namespace(&st, &parsed.ns) {
        let min_pos = match parse_requested_min_commit_pos(req, &shard.shard_id) {
            Ok(p) => p,
            Err(msg) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": msg })));
                return;
            }
        };
        let bindings: Vec<(String, DbValue)> = parsed
            .params
            .into_iter()
            .map(|(k, v)| (k, DbValue::from_json(&v)))
            .collect();
        match crate::daemon::nexus_db_shards::execute_sharded_surql_with_auth(
            &st,
            &shard,
            &parsed.ns,
            &parsed.db,
            &parsed.surql,
            bindings,
            Some(principal.auth_ctx.clone()),
            min_pos,
        )
        .await
        {
            Ok((outcomes, pos)) => {
                set_commit_pos_header(res, &pos);
                let json_outcomes: Vec<serde_json::Value> = outcomes
                    .into_iter()
                    .map(|o| {
                        serde_json::json!({
                            "status": o.status,
                            "time_us": o.time_us,
                            "result": o.result.into_iter().map(|v| v.to_json()).collect::<Vec<_>>()
                        })
                    })
                    .collect();
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "node_id": st.node_id,
                    "shard_id": shard.shard_id,
                    "ns": parsed.ns,
                    "db": parsed.db,
                    "mutated": is_mutating,
                    "wal_term": pos.term,
                    "wal_lsn": pos.lsn,
                    "commit_pos": pos,
                    "outcomes": json_outcomes
                })));
            }
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("IAM Violation") {
                    StatusCode::FORBIDDEN
                } else if msg.contains("migrating") {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::BAD_REQUEST
                };
                res.status_code(code);
                res.render(Json(serde_json::json!({ "error": msg })));
            }
        }
        return;
    }

    // Pure READ path: enforce optional per-group RYW commit barrier before reading locally!
    if !is_mutating {
        match enforce_read_commit_barrier(&st, req).await {
            Ok(ReadBarrierOutcome::ServeLocal) => {}
            Ok(ReadBarrierOutcome::ForwardToLeader(leader_entry)) => {
                let sig_hdrs = crate::daemon::extract_sig_headers(req).ok();
                let auth_hdr = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                if sig_hdrs.is_none() && auth_hdr.is_none() {
                    res.status_code(StatusCode::UNAUTHORIZED);
                    res.render(Json(serde_json::json!({ "error": "Missing credentials for leader read forwarding" })));
                    return;
                }
                let path_and_query = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| req.uri().path().to_string());
                let mut extra_hdrs = Vec::new();
                if let Some(a) = auth_hdr {
                    extra_hdrs.push(("Authorization".to_string(), a));
                }
                if let Some(min_hdr) = req
                    .headers()
                    .get(HEADER_NEXUS_MIN_COMMIT_POS)
                    .and_then(|v| v.to_str().ok())
                {
                    extra_hdrs.push((
                        HEADER_NEXUS_MIN_COMMIT_POS.to_string(),
                        min_hdr.to_string(),
                    ));
                }
                let leader_url = st.peer_api_url(&leader_entry.api_addr);
                match client::daemon_api_raw_bytes_tls(
                    "POST",
                    &leader_url,
                    &path_and_query,
                    Some(&content_type),
                    &raw_body,
                    sig_hdrs.as_ref(),
                    &extra_hdrs,
                    st.tls_client.as_ref(),
                )
                .await
                {
                    Ok((code, resp_hdrs, resp_bytes)) => {
                        res.status_code(
                            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY),
                        );
                        res.headers_mut().insert(
                            HeaderName::from_static("content-type"),
                            HeaderValue::from_static("application/json"),
                        );
                        for (k, v) in resp_hdrs {
                            if k.eq_ignore_ascii_case(HEADER_NEXUS_COMMIT_POS) {
                                if let Ok(hv) = HeaderValue::from_str(&v) {
                                    res.headers_mut().insert(
                                        HeaderName::from_static(HEADER_NEXUS_COMMIT_POS),
                                        hv,
                                    );
                                }
                            }
                        }
                        res.write_body(resp_bytes).ok();
                    }
                    Err(e) => {
                        res.status_code(StatusCode::BAD_GATEWAY);
                        res.render(Json(serde_json::json!({ "error": e.to_string() })));
                    }
                }
                return;
            }
            Err((code, msg)) => {
                res.status_code(code);
                res.render(Json(serde_json::json!({ "error": msg })));
                return;
            }
        }

        if parsed.ns == "nexus" && parsed.db == "system" {
            if !principal.auth_ctx.can_read(&parsed.ns, &parsed.db) {
                res.status_code(StatusCode::FORBIDDEN);
                res.render(Json(serde_json::json!({
                    "error": "IAM Violation: tenant is not authorized to read nexus/system"
                })));
                return;
            }
            sync_system_tables_to_nexus_db(&st);
        }
        let bindings: Vec<(String, DbValue)> = parsed
            .params
            .into_iter()
            .map(|(k, v)| (k, DbValue::from_json(&v)))
            .collect();
        match st.nexus_db.query_scoped_multi_with_auth(
            &parsed.ns,
            &parsed.db,
            &parsed.surql,
            bindings,
            principal.auth_ctx.clone(),
        ) {
            Ok(outcomes) => {
                let pos = CommitPosition::current(&st);
                set_commit_pos_header(res, &pos);
                let json_outcomes: Vec<serde_json::Value> = outcomes
                    .into_iter()
                    .map(|o| {
                        serde_json::json!({
                            "status": o.status,
                            "time_us": o.time_us,
                            "result": o.result.into_iter().map(|v| v.to_json()).collect::<Vec<_>>()
                        })
                    })
                    .collect();
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "node_id": st.node_id,
                    "ns": parsed.ns,
                    "db": parsed.db,
                    "mutated": false,
                    "wal_term": pos.term,
                    "wal_lsn": pos.lsn,
                    "commit_pos": pos,
                    "outcomes": json_outcomes
                })));
            }
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("IAM Violation") {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_REQUEST
                };
                res.status_code(code);
                res.render(Json(serde_json::json!({ "error": msg })));
            }
        }
        return;
    }

    // MUTATION path: requires write permission & OpenRaft leader authority!
    if !principal.can_write {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": format!(
                "Database mutation denied for principal '{}'",
                principal.actor_id
            )
        })));
        return;
    }

    // Tenant sessions execute through `execute_cluster_surql_with_auth` so BOTH leader and follower
    // enforce execution-layer `AuthContext` inside `NexusDb`!
    if !principal.is_operator {
        let bindings: Vec<(String, DbValue)> = parsed
            .params
            .into_iter()
            .map(|(k, v)| (k, DbValue::from_json(&v)))
            .collect();
        match execute_cluster_surql_with_auth(
            &st,
            &parsed.ns,
            &parsed.db,
            &parsed.surql,
            bindings,
            Some(principal.auth_ctx.clone()),
        )
        .await
        {
            Ok((outcomes, pos)) => {
                set_commit_pos_header(res, &pos);
                let json_outcomes: Vec<serde_json::Value> = outcomes
                    .into_iter()
                    .map(|o| {
                        serde_json::json!({
                            "status": o.status,
                            "time_us": o.time_us,
                            "result": o.result.into_iter().map(|v| v.to_json()).collect::<Vec<_>>()
                        })
                    })
                    .collect();
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "node_id": st.node_id,
                    "ns": parsed.ns,
                    "db": parsed.db,
                    "mutated": true,
                    "wal_term": pos.term,
                    "wal_lsn": pos.lsn,
                    "commit_pos": pos,
                    "outcomes": json_outcomes
                })));
            }
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("IAM Violation") {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_REQUEST
                };
                res.status_code(code);
                res.render(Json(serde_json::json!({ "error": msg })));
            }
        }
        return;
    }

    let freshness = match st.openraft.check_freshness(st.freshness_max_stale_ms).await {
        Ok(f) => f,
        Err(reason) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": reason })));
            return;
        }
    };

    match freshness {
        QuorumFreshnessStatus::FreshFollower { leader_id, .. } => {
            // Forward the EXACT original signed request bytes & Ed25519 headers to leader!
            let Some(leader_entry) = st.find_node_by_raft_id(leader_id) else {
                res.status_code(StatusCode::SERVICE_UNAVAILABLE);
                res.render(Json(serde_json::json!({
                    "error": format!("Raft leader {} missing from directory", leader_id)
                })));
                return;
            };
            let Ok(sig_hdrs) = crate::daemon::extract_sig_headers(req) else {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(serde_json::json!({ "error": "Missing signature headers" })));
                return;
            };
            let path_and_query = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| req.uri().path().to_string());
            let leader_url = st.peer_api_url(&leader_entry.api_addr);
            match client::daemon_api_raw_bytes_tls(
                "POST",
                &leader_url,
                &path_and_query,
                Some(&content_type),
                &raw_body,
                Some(&sig_hdrs),
                &[],
                st.tls_client.as_ref(),
            )
            .await
            {
                Ok((code, resp_hdrs, resp_bytes)) => {
                    res.status_code(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY));
                    res.headers_mut().insert(
                        HeaderName::from_static("content-type"),
                        HeaderValue::from_static("application/json"),
                    );
                    for (k, v) in resp_hdrs {
                        if k.eq_ignore_ascii_case(HEADER_NEXUS_COMMIT_POS) {
                            if let Ok(hv) = HeaderValue::from_str(&v) {
                                res.headers_mut().insert(
                                    HeaderName::from_static(HEADER_NEXUS_COMMIT_POS),
                                    hv,
                                );
                            }
                        }
                    }
                    res.write_body(resp_bytes).ok();
                }
                Err(e) => {
                    res.status_code(StatusCode::BAD_GATEWAY);
                    res.render(Json(serde_json::json!({ "error": e.to_string() })));
                }
            }
        }
        QuorumFreshnessStatus::FreshLeader { .. } => {
            let term = st.openraft.raft.metrics().borrow().current_term.max(1);
            let bindings: Vec<(String, DbValue)> = parsed
                .params
                .into_iter()
                .map(|(k, v)| (k, DbValue::from_json(&v)))
                .collect();
            let (outcomes, maybe_frame) = match st.nexus_db.execute_wal_scoped_multi(
                term,
                &parsed.ns,
                &parsed.db,
                &parsed.surql,
                bindings,
            ) {
                Ok(v) => v,
                Err(e) => {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(serde_json::json!({ "error": e.to_string() })));
                    return;
                }
            };

            let mut replicated_acks = 1usize;
            if let Some(frame_vec) = maybe_frame {
                let frame_bytes = Bytes::from(frame_vec); // Move ownership — zero copy!
                match replicate_wal_frame_to_quorum(&st, frame_bytes).await {
                    Ok(acks) => replicated_acks = acks,
                    Err(e) => {
                        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
                        res.render(Json(serde_json::json!({ "error": e.to_string() })));
                        return;
                    }
                }
            }

            let pos = CommitPosition::current(&st);
            set_commit_pos_header(res, &pos);
            let json_outcomes: Vec<serde_json::Value> = outcomes
                .into_iter()
                .map(|o| {
                    serde_json::json!({
                        "status": o.status,
                        "time_us": o.time_us,
                        "result": o.result.into_iter().map(|v| v.to_json()).collect::<Vec<_>>()
                    })
                })
                .collect();
            res.render(Json(serde_json::json!({
                "ok": true,
                "node_id": st.node_id,
                "ns": parsed.ns,
                "db": parsed.db,
                "mutated": true,
                "wal_term": pos.term,
                "wal_lsn": pos.lsn,
                "commit_pos": pos,
                "replicated_acks": replicated_acks,
                "outcomes": json_outcomes
            })));
        }
    }
}

/// Native raw-byte KV PUT directly into `NexusDb`'s `PREFIX_CELL_KV` (`PUT /api/v1/db/kv/{ns}/{db}/{**key}`).
/// ZERO JSON wrapping, ZERO base64 encoding — raw payload bytes move straight into `nexus_kv` + `nexus_wal`!
#[handler]
pub async fn api_db_kv_put(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let ns_peek = req.param::<String>("ns").unwrap_or_else(default_ns);
    let custom_shard = crate::daemon::nexus_db_shards::resolve_shard_for_namespace(&st, &ns_peek);
    let has_bearer = req.headers().get("authorization").is_some();
    if !has_bearer && custom_shard.is_none() {
        match maybe_forward_raw_mutation_to_leader(req, &st, res).await {
            Ok(Some(())) => return,
            Ok(None) => {}
            Err(err) => {
                render_auth_error(res, err);
                return;
            }
        }
    }
    let Some((principal, raw_body)) = crate::daemon::idp_plane::resolve_daemon_db_principal(
        req,
        &st,
        OperatorRole::Deployer,
        true,
        res,
    )
    .await
    else {
        return;
    };
    let ns = req.param::<String>("ns").unwrap_or_else(default_ns);
    let db = req.param::<String>("db").unwrap_or_else(default_db);
    let key = req.param::<String>("key").unwrap_or_default();
    if key.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({ "error": "KV key is required" })));
        return;
    }
    // Fail-closed execution-layer tenant check before leader/shard forwarding as well as on primary!
    if !principal.auth_ctx.can_write_data(&ns, &db) {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": format!("IAM Violation: insufficient permissions to write KV in {}/{}", ns, db)
        })));
        return;
    }

    if let Some(shard) = custom_shard {
        let size_bytes = raw_body.len();
        match crate::daemon::nexus_db_shards::sharded_kv_put(
            &st,
            &shard,
            &ns,
            &db,
            &key,
            raw_body,
            &principal.auth_ctx,
        )
        .await
        {
            Ok((lsn, acks, pos)) => {
                set_commit_pos_header(res, &pos);
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "shard_id": shard.shard_id,
                    "ns": ns,
                    "db": db,
                    "key": key,
                    "size_bytes": size_bytes,
                    "wal_term": pos.term,
                    "wal_lsn": lsn,
                    "commit_pos": pos,
                    "replicated_acks": acks
                })));
            }
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("IAM Violation") {
                    StatusCode::FORBIDDEN
                } else if msg.contains("migrating") {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::BAD_REQUEST
                };
                res.status_code(code);
                res.render(Json(serde_json::json!({ "error": msg })));
            }
        }
        return;
    }

    let term = match st.openraft.check_freshness(st.freshness_max_stale_ms).await {
        Ok(QuorumFreshnessStatus::FreshLeader { .. }) => {
            st.openraft.raft.metrics().borrow().current_term.max(1)
        }
        Ok(QuorumFreshnessStatus::FreshFollower { leader_id, .. }) if has_bearer => {
            let Some(leader_entry) = st.find_node_by_raft_id(leader_id) else {
                res.status_code(StatusCode::SERVICE_UNAVAILABLE);
                res.render(Json(serde_json::json!({ "error": "Raft leader unavailable" })));
                return;
            };
            let auth_hdr = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let leader_url = st.peer_api_url(&leader_entry.api_addr);
            let path = req.uri().path().to_string();
            match client::daemon_api_raw_bytes_tls(
                "PUT",
                &leader_url,
                &path,
                Some("application/octet-stream"),
                &raw_body,
                None,
                &[("Authorization".to_string(), auth_hdr)],
                st.tls_client.as_ref(),
            )
            .await
            {
                Ok((code, _, resp_bytes)) => {
                    res.status_code(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY));
                    res.headers_mut().insert(
                        HeaderName::from_static("content-type"),
                        HeaderValue::from_static("application/json"),
                    );
                    res.write_body(resp_bytes).ok();
                }
                Err(e) => {
                    res.status_code(StatusCode::BAD_GATEWAY);
                    res.render(Json(serde_json::json!({ "error": e.to_string() })));
                }
            }
            return;
        }
        Ok(_) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": "Node is not Raft leader" })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e })));
            return;
        }
    };

    let size_bytes = raw_body.len();
    let (lsn, frame_vec) = match st.nexus_db.kv_put_raw_wal_with_auth(
        term,
        &ns,
        &db,
        &key,
        raw_body,
        &principal.auth_ctx,
    ) {
        Ok(v) => v,
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.contains("IAM Violation") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            res.status_code(code);
            res.render(Json(serde_json::json!({ "error": msg })));
            return;
        }
    };
    let acks = match replicate_wal_frame_to_quorum(&st, Bytes::from(frame_vec)).await {
        Ok(a) => a,
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    let pos = CommitPosition::new(&st.group_id, term, lsn);
    set_commit_pos_header(res, &pos);
    res.render(Json(serde_json::json!({
        "ok": true,
        "ns": ns,
        "db": db,
        "key": key,
        "size_bytes": size_bytes,
        "wal_term": term,
        "wal_lsn": lsn,
        "commit_pos": pos,
        "replicated_acks": acks
    })));
}

/// Native raw-byte KV GET directly from `NexusDb`'s `PREFIX_CELL_KV` (`GET /api/v1/db/kv/{ns}/{db}/{**key}`).
#[handler]
pub async fn api_db_kv_get(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, _)) = crate::daemon::idp_plane::resolve_daemon_db_principal(
        req,
        &st,
        OperatorRole::ReadOnly,
        false,
        res,
    )
    .await
    else {
        return;
    };
    let ns_peek = req.param::<String>("ns").unwrap_or_else(default_ns);
    if let Some(shard) = crate::daemon::nexus_db_shards::resolve_shard_for_namespace(&st, &ns_peek) {
        let db = req.param::<String>("db").unwrap_or_else(default_db);
        let key = req.param::<String>("key").unwrap_or_default();
        let min_pos = match parse_requested_min_commit_pos(req, &shard.shard_id) {
            Ok(p) => p,
            Err(msg) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": msg })));
                return;
            }
        };
        match crate::daemon::nexus_db_shards::sharded_kv_get(
            &st,
            &shard,
            &ns_peek,
            &db,
            &key,
            &principal.auth_ctx,
            min_pos,
        )
        .await
        {
            Ok((Some(bytes), pos)) => {
                set_commit_pos_header(res, &pos);
                res.headers_mut().insert(
                    HeaderName::from_static("content-type"),
                    HeaderValue::from_static("application/octet-stream"),
                );
                res.write_body(bytes).ok();
            }
            Ok((None, pos)) => {
                set_commit_pos_header(res, &pos);
                res.status_code(StatusCode::NOT_FOUND);
            }
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("IAM Violation") {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_REQUEST
                };
                res.status_code(code);
                res.render(Json(serde_json::json!({ "error": msg })));
            }
        }
        return;
    }
    match enforce_read_commit_barrier(&st, req).await {
        Ok(ReadBarrierOutcome::ServeLocal) => {}
        Ok(ReadBarrierOutcome::ForwardToLeader(leader_entry)) => {
            let sig_hdrs = crate::daemon::extract_sig_headers(req).ok();
            let auth_hdr = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            if sig_hdrs.is_none() && auth_hdr.is_none() {
                res.status_code(StatusCode::UNAUTHORIZED);
                return;
            }
            let path_and_query = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| req.uri().path().to_string());
            let mut extra_hdrs = Vec::new();
            if let Some(a) = auth_hdr {
                extra_hdrs.push(("Authorization".to_string(), a));
            }
            if let Some(min_hdr) = req
                .headers()
                .get(HEADER_NEXUS_MIN_COMMIT_POS)
                .and_then(|v| v.to_str().ok())
            {
                extra_hdrs.push((
                    HEADER_NEXUS_MIN_COMMIT_POS.to_string(),
                    min_hdr.to_string(),
                ));
            }
            let leader_url = st.peer_api_url(&leader_entry.api_addr);
            match client::daemon_api_raw_bytes_tls(
                "GET",
                &leader_url,
                &path_and_query,
                None,
                &[],
                sig_hdrs.as_ref(),
                &extra_hdrs,
                st.tls_client.as_ref(),
            )
            .await
            {
                Ok((code, resp_hdrs, resp_bytes)) => {
                    res.status_code(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY));
                    for (k, v) in resp_hdrs {
                        if k.eq_ignore_ascii_case("content-type")
                            || k.eq_ignore_ascii_case(HEADER_NEXUS_COMMIT_POS)
                            || k.eq_ignore_ascii_case("x-nexus-db-lsn")
                            || k.eq_ignore_ascii_case("x-nexus-db-term")
                        {
                            if let (Ok(hn), Ok(hv)) =
                                (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v))
                            {
                                res.headers_mut().insert(hn, hv);
                            }
                        }
                    }
                    res.write_body(resp_bytes).ok();
                }
                Err(e) => {
                    res.status_code(StatusCode::BAD_GATEWAY);
                    res.render(Json(serde_json::json!({ "error": e.to_string() })));
                }
            }
            return;
        }
        Err((code, msg)) => {
            res.status_code(code);
            res.render(Json(serde_json::json!({ "error": msg })));
            return;
        }
    }
    let ns = req.param::<String>("ns").unwrap_or_else(default_ns);
    let db = req.param::<String>("db").unwrap_or_else(default_db);
    let key = req.param::<String>("key").unwrap_or_default();
    match st
        .nexus_db
        .kv_get_raw_with_auth(&ns, &db, &key, &principal.auth_ctx)
    {
        Ok(Some(bytes)) => {
            let pos = CommitPosition::current(&st);
            set_commit_pos_header(res, &pos);
            res.headers_mut().insert(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(hv) = HeaderValue::from_str(&pos.lsn.to_string()) {
                res.headers_mut()
                    .insert(HeaderName::from_static("x-nexus-db-lsn"), hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&pos.term.to_string()) {
                res.headers_mut()
                    .insert(HeaderName::from_static("x-nexus-db-term"), hv);
            }
            res.write_body(bytes).ok();
        }
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({
                "error": format!("Nexus-DB KV key '{}/{}/{}' not found", ns, db, key)
            })));
        }
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.contains("IAM Violation") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            res.status_code(code);
            res.render(Json(serde_json::json!({ "error": msg })));
        }
    }
}

/// Native KV DELETE (`DELETE /api/v1/db/kv/{ns}/{db}/{**key}`).
#[handler]
pub async fn api_db_kv_delete(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let has_bearer = req.headers().get("authorization").is_some();
    if !has_bearer {
        match maybe_forward_mutation_to_leader(req, &st, res).await {
            Ok(Some(())) => return,
            Ok(None) => {}
            Err(err) => {
                render_auth_error(res, err);
                return;
            }
        }
    }
    let Some((principal, _)) = crate::daemon::idp_plane::resolve_daemon_db_principal(
        req,
        &st,
        OperatorRole::Deployer,
        true,
        res,
    )
    .await
    else {
        return;
    };
    let ns = req.param::<String>("ns").unwrap_or_else(default_ns);
    let db = req.param::<String>("db").unwrap_or_else(default_db);
    let key = req.param::<String>("key").unwrap_or_default();
    if !principal.auth_ctx.can_write_data(&ns, &db) {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": format!("IAM Violation: insufficient permissions to delete KV in {}/{}", ns, db)
        })));
        return;
    }
    let term = match st.openraft.check_freshness(st.freshness_max_stale_ms).await {
        Ok(QuorumFreshnessStatus::FreshLeader { .. }) => {
            st.openraft.raft.metrics().borrow().current_term.max(1)
        }
        Ok(QuorumFreshnessStatus::FreshFollower { leader_id, .. }) if has_bearer => {
            let Some(leader_entry) = st.find_node_by_raft_id(leader_id) else {
                res.status_code(StatusCode::SERVICE_UNAVAILABLE);
                res.render(Json(serde_json::json!({ "error": "Raft leader unavailable" })));
                return;
            };
            let auth_hdr = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let leader_url = st.peer_api_url(&leader_entry.api_addr);
            let path = req.uri().path().to_string();
            match client::daemon_api_raw_bytes_tls(
                "DELETE",
                &leader_url,
                &path,
                None,
                &[],
                None,
                &[("Authorization".to_string(), auth_hdr)],
                st.tls_client.as_ref(),
            )
            .await
            {
                Ok((code, _, resp_bytes)) => {
                    res.status_code(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY));
                    res.headers_mut().insert(
                        HeaderName::from_static("content-type"),
                        HeaderValue::from_static("application/json"),
                    );
                    res.write_body(resp_bytes).ok();
                }
                Err(e) => {
                    res.status_code(StatusCode::BAD_GATEWAY);
                    res.render(Json(serde_json::json!({ "error": e.to_string() })));
                }
            }
            return;
        }
        _ => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": "Node is not fresh leader" })));
            return;
        }
    };
    let (deleted, lsn, frame_vec) = match st.nexus_db.kv_delete_raw_wal_with_auth(
        term,
        &ns,
        &db,
        &key,
        &principal.auth_ctx,
    ) {
        Ok(v) => v,
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.contains("IAM Violation") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            res.status_code(code);
            res.render(Json(serde_json::json!({ "error": msg })));
            return;
        }
    };
    let acks = match replicate_wal_frame_to_quorum(&st, Bytes::from(frame_vec)).await {
        Ok(a) => a,
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let pos = CommitPosition::new(&st.group_id, term, lsn);
    set_commit_pos_header(res, &pos);
    res.render(Json(serde_json::json!({
        "ok": true,
        "ns": ns,
        "db": db,
        "key": key,
        "deleted": deleted,
        "wal_term": term,
        "wal_lsn": lsn,
        "commit_pos": pos,
        "replicated_acks": acks
    })));
}

/// Native KV prefix list (`GET /api/v1/db/kv/{ns}/{db}`).
#[handler]
pub async fn api_db_kv_list(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, _)) = crate::daemon::idp_plane::resolve_daemon_db_principal(
        req,
        &st,
        OperatorRole::ReadOnly,
        false,
        res,
    )
    .await
    else {
        return;
    };
    let ns = req.param::<String>("ns").unwrap_or_else(default_ns);
    let db = req.param::<String>("db").unwrap_or_else(default_db);
    let prefix = req.query::<String>("prefix");
    match st
        .nexus_db
        .kv_list_raw_with_auth(&ns, &db, prefix.as_deref(), &principal.auth_ctx)
    {
        Ok(entries) => {
            let items: Vec<serde_json::Value> = entries
                .into_iter()
                .map(|(k, v)| {
                    serde_json::json!({
                        "key": k,
                        "size_bytes": v.len()
                    })
                })
                .collect();
            res.render(Json(serde_json::json!({
                "ok": true,
                "ns": ns,
                "db": db,
                "count": items.len(),
                "keys": items
            })));
        }
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.contains("IAM Violation") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            res.status_code(code);
            res.render(Json(serde_json::json!({ "error": msg })));
        }
    }
}

/// Native GraphQL query (`POST /api/v1/db/graphql`).
#[handler]
pub async fn api_db_graphql(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, raw_body)) = crate::daemon::idp_plane::resolve_daemon_db_principal(
        req,
        &st,
        OperatorRole::ReadOnly,
        false,
        res,
    )
    .await
    else {
        return;
    };
    #[cfg(feature = "db-graphql")]
    {
        let body: serde_json::Value = match serde_json::from_slice(&raw_body) {
            Ok(v) => v,
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        };
        let ns = body["ns"].as_str().unwrap_or("nexus");
        let db = body["db"].as_str().unwrap_or("main");
        let query = body["query"].as_str().unwrap_or("");
        match st
            .nexus_db
            .graphql_with_auth(ns, db, query, principal.auth_ctx)
        {
            Ok(val) => res.render(Json(val)),
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("IAM Violation") {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_REQUEST
                };
                res.status_code(code);
                res.render(Json(serde_json::json!({ "error": msg })));
            }
        }
    }
    #[cfg(not(feature = "db-graphql"))]
    {
        let _ = (principal, raw_body);
        res.status_code(StatusCode::NOT_IMPLEMENTED);
        res.render(Json(serde_json::json!({ "error": "db-graphql feature disabled" })));
    }
}

/// Native ISO GQL graph query (`POST /api/v1/db/gql`).
#[handler]
pub async fn api_db_gql(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, raw_body)) = crate::daemon::idp_plane::resolve_daemon_db_principal(
        req,
        &st,
        OperatorRole::ReadOnly,
        false,
        res,
    )
    .await
    else {
        return;
    };
    #[cfg(feature = "db-gql")]
    {
        let body: serde_json::Value = match serde_json::from_slice(&raw_body) {
            Ok(v) => v,
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        };
        let ns = body["ns"].as_str().unwrap_or("nexus");
        let db = body["db"].as_str().unwrap_or("main");
        let query = body["query"].as_str().unwrap_or("");
        match st.nexus_db.gql_with_auth(ns, db, query, principal.auth_ctx) {
            Ok(rows) => res.render(Json(serde_json::json!({
                "ok": true,
                "rows": rows.into_iter().map(|v| v.to_json()).collect::<Vec<_>>()
            }))),
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("IAM Violation") {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_REQUEST
                };
                res.status_code(code);
                res.render(Json(serde_json::json!({ "error": msg })));
            }
        }
    }
    #[cfg(not(feature = "db-gql"))]
    {
        let _ = (principal, raw_body);
        res.status_code(StatusCode::NOT_IMPLEMENTED);
        res.render(Json(serde_json::json!({ "error": "db-gql feature disabled" })));
    }
}

/// Native programmable `DEFINE API` endpoint invocation (`ALL /api/v1/db/api/{ns}/{db}/{**path}`).
#[handler]
pub async fn api_db_invoke_api(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let method = req.method().as_str().to_string();
    let Some((principal, raw_body)) = crate::daemon::idp_plane::resolve_daemon_db_principal(
        req,
        &st,
        OperatorRole::ReadOnly,
        false,
        res,
    )
    .await
    else {
        return;
    };
    let ns = req.param::<String>("ns").unwrap_or_else(default_ns);
    let db = req.param::<String>("db").unwrap_or_else(default_db);
    if !principal.auth_ctx.can_read(&ns, &db) {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": format!("IAM Violation: insufficient permissions to invoke DEFINE API in {}/{}", ns, db)
        })));
        return;
    }
    let raw_path = req.param::<String>("path").unwrap_or_default();
    let api_path = if raw_path.starts_with('/') {
        raw_path
    } else {
        format!("/{}", raw_path)
    };
    let req_val = if raw_body.is_empty() {
        DbValue::Null
    } else {
        serde_json::from_slice::<serde_json::Value>(&raw_body)
            .map(|j| DbValue::from_json(&j))
            .unwrap_or_else(|_| DbValue::String(String::from_utf8_lossy(&raw_body).to_string()))
    };
    match st.nexus_db.invoke_api(&ns, &db, &method, &api_path, req_val) {
        Ok(val) => res.render(Json(serde_json::json!({
            "ok": true,
            "path": api_path,
            "result": val.to_json()
        }))),
        Err(e) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /api/v1/db/status`: durable WAL `(term, lsn)` head on this node.
#[handler]
pub async fn api_db_status(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    match st.nexus_db.wal_head() {
        Ok((term, lsn)) => {
            let pos = CommitPosition::new(&st.group_id, term, lsn);
            set_commit_pos_header(res, &pos);
            res.render(Json(serde_json::json!({
                "ok": true,
                "node_id": st.node_id,
                "group_id": st.group_id,
                "wal_term": term,
                "wal_lsn": lsn,
                "commit_pos": pos
            })))
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

// =============================================================================
// 4. Internal Peer Binary WAL & Snapshot Replication Endpoints (`/mesh/v1/db/...`)
// =============================================================================

/// Receive and atomically apply a raw binary `WalFrame` from the verified OpenRaft leader!
#[handler]
pub async fn mesh_db_wal_apply(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((caller_kid, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    if let Err(err) = verify_caller_is_current_raft_leader(&st, &caller_kid).await {
        render_auth_error(res, err);
        return;
    }
    match st.nexus_db.apply_wal_frame_bytes(&raw_body) {
        Ok(WalApplyStatus::Applied { term, lsn }) => {
            res.render(Json(serde_json::json!({
                "ok": true,
                "status": "applied",
                "term": term,
                "lsn": lsn
            })));
        }
        Ok(WalApplyStatus::AlreadyApplied { local_lsn }) => {
            res.render(Json(serde_json::json!({
                "ok": true,
                "status": "already_applied",
                "lsn": local_lsn
            })));
        }
        Ok(WalApplyStatus::Gap {
            expected_lsn,
            received_lsn,
        }) => {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(serde_json::json!({
                "ok": false,
                "status": "gap",
                "expected_lsn": expected_lsn,
                "received_lsn": received_lsn
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// Serve raw binary batched WAL frames (`NXDBWLB1`) strictly after `?since={lsn}` for peer catch-up!
#[handler]
pub async fn mesh_db_wal_pull(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let since: u64 = req.query::<u64>("since").unwrap_or(0);
    let (term, head_lsn) = st.nexus_db.wal_head().unwrap_or((0, 0));
    if let Ok(hv) = HeaderValue::from_str(&term.to_string()) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-nexus-db-term"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&head_lsn.to_string()) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-nexus-db-lsn"), hv);
    }
    match st.nexus_db.read_wal_since(since, 512) {
        Ok(frames) => {
            // If leader has advanced past `since` and our first available frame has a gap (e.g. post-snapshot),
            // tell the follower `410 Gone` so it streams a fresh binary snapshot!
            if let Some((first_lsn, _)) = frames.first() {
                if *first_lsn > since.saturating_add(1) {
                    res.status_code(StatusCode::GONE);
                    res.render(Json(serde_json::json!({
                        "error": "WAL compacted; request /mesh/v1/db/snapshot"
                    })));
                    return;
                }
            } else if head_lsn > since {
                res.status_code(StatusCode::GONE);
                res.render(Json(serde_json::json!({
                    "error": "WAL compacted; request /mesh/v1/db/snapshot"
                })));
                return;
            }
            let batch = encode_wal_batch(&frames);
            res.headers_mut().insert(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/octet-stream"),
            );
            res.write_body(batch).ok();
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// Serve a compact raw binary `NexusDb` snapshot (`NXDBSNAP`) for joining or lagging peers!
#[handler]
pub async fn mesh_db_snapshot(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    match st.nexus_db.export_binary_snapshot() {
        Ok(snap) => {
            res.headers_mut().insert(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/octet-stream"),
            );
            res.write_body(snap).ok();
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[cfg(test)]
mod wal_quorum_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn empty_voter_set_fails_closed() {
        let voters = BTreeSet::new();
        let err = compute_wal_quorum_plan(1, &voters).unwrap_err();
        assert!(
            err.to_string().contains("empty"),
            "expected empty voter set error, got: {}",
            err
        );
        assert!(!is_committed_wal_voter(1, &voters));
        assert!(!is_committed_wal_voter(2, &voters));
    }

    #[test]
    fn non_voter_local_node_fails_closed() {
        let voters: BTreeSet<u64> = [1, 2, 3].into_iter().collect();
        // Learner (raft_node_id = 4) cannot compute or lead a WAL write quorum
        let err = compute_wal_quorum_plan(4, &voters).unwrap_err();
        assert!(err.to_string().contains("not a committed OpenRaft voter"));
    }

    #[test]
    fn single_node_committed_bootstrap_requires_one_ack() {
        let voters: BTreeSet<u64> = [1].into_iter().collect();
        let plan = compute_wal_quorum_plan(1, &voters).unwrap();
        assert_eq!(plan.voter_count, 1);
        assert_eq!(plan.required_voter_acks, 1);
        assert!(is_committed_wal_voter(1, &voters));
        assert!(!is_committed_wal_voter(2, &voters));
    }

    #[test]
    fn three_voters_plus_learners_never_count_learners_toward_quorum() {
        let voters: BTreeSet<u64> = [1, 2, 3].into_iter().collect();
        let plan = compute_wal_quorum_plan(1, &voters).unwrap();
        assert_eq!(plan.voter_count, 3);
        assert_eq!(plan.required_voter_acks, 2);
        // Voters classified strictly as voters; learners (4, 5) strictly excluded
        assert!(is_committed_wal_voter(2, &voters));
        assert!(is_committed_wal_voter(3, &voters));
        assert!(!is_committed_wal_voter(4, &voters));
        assert!(!is_committed_wal_voter(5, &voters));
    }
}
