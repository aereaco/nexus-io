//! NexusDb Multi-Shard Namespace Sharding, Per-Shard WAL Replication & Live Migration
//!
//! Architecture:
//! - **OpenRaft (`ShardPlacementMap`)** owns compact control-plane placement metadata
//!   (`namespace -> shard_id -> (primary_node_id, replica_node_ids, fencing_epoch, state)`).
//! - **Per-Shard `NexusDb` Storage (`<data_dir>/shards/<shard_id>/nexus.db`)**: Each shard
//!   owns its own persistent ACID `redb` database + atomic binary WAL (`nexus_wal`) and independent
//!   per-shard commit position (`"{shard_id}:{epoch}:{lsn}"`).
//! - **Horizontal Scaling:** Writes and WAL replication for Shard A go ONLY to Shard A's
//!   primary + replica set—never funneling through the OpenRaft leader or replicating every
//!   tenant's data to every cluster node!
//! - **Live Migration:** `POST /api/v1/db/shards/{shard_id}/migrate` fences the old primary via
//!   OpenRaft `BeginShardMigration`, streams a raw binary `NXDBSNAP` snapshot to the new primary
//!   and replicas (zero JSON/base64), and atomically cuts over via `CommitShardMigration`.

use anyhow::{anyhow, Result};
use bytes::Bytes;
use nexus_db::replication::{decode_wal_batch_borrowed, encode_wal_batch, WalApplyStatus};
use nexus_db::{NexusDb, StatementOutcome, Value as DbValue};
use salvo::http::header::{HeaderName, HeaderValue};
use salvo::prelude::*;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::daemon::nexus_db_plane::{set_commit_pos_header, CommitPosition};
use crate::daemon::{
    authenticate_node_peer, authenticate_operator, client, maybe_forward_mutation_to_leader,
    render_auth_error, DaemonState,
};
use crate::mesh::openraft_proto::{
    DbShardDescriptor, DbShardState, NexusRaftCommand, NexusRaftResponse,
};
use crate::security::{now_ms, OperatorRole};

// =============================================================================
// 1. Per-Shard Persistent `NexusDb` Manager
// =============================================================================

pub struct ShardDbManager {
    shards_root: PathBuf,
    dbs: RwLock<BTreeMap<String, NexusDb>>,
}

impl ShardDbManager {
    pub fn new(shards_root: PathBuf) -> Self {
        Self {
            shards_root,
            dbs: RwLock::new(BTreeMap::new()),
        }
    }

    /// Open (or return cached) persistent `NexusDb` for `shard_id` at `<data_dir>/shards/<shard_id>/nexus.db`.
    pub fn get_or_open(&self, shard_id: &str) -> Result<NexusDb> {
        let clean = shard_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect::<String>();
        if clean.is_empty() {
            anyhow::bail!("Invalid empty shard_id '{}'", shard_id);
        }
        if let Ok(guard) = self.dbs.read() {
            if let Some(db) = guard.get(&clean) {
                return Ok(db.clone());
            }
        }
        let mut guard = self
            .dbs
            .write()
            .map_err(|_| anyhow!("ShardDbManager lock poisoned"))?;
        if let Some(db) = guard.get(&clean) {
            return Ok(db.clone());
        }
        let dir = self.shards_root.join(&clean);
        std::fs::create_dir_all(&dir)?;
        let db = NexusDb::open_disk(dir.join("nexus.db"))?;
        guard.insert(clean, db.clone());
        Ok(db)
    }

    pub fn local_wal_heads(&self) -> BTreeMap<String, (u64, u64)> {
        let mut out = BTreeMap::new();
        if let Ok(guard) = self.dbs.read() {
            for (sid, db) in guard.iter() {
                if let Ok(head) = db.wal_head() {
                    out.insert(sid.clone(), head);
                }
            }
        }
        out
    }
}

/// Resolve the authoritative `DbShardDescriptor` owning `namespace` (or `None` if unassigned -> default group).
pub fn resolve_shard_for_namespace(st: &DaemonState, namespace: &str) -> Option<DbShardDescriptor> {
    let (_, applied) = st.openraft.state_machine.read_applied_state().ok()?;
    let shard_id = applied.namespace_shards.get(namespace)?;
    applied.db_shards.get(shard_id).cloned()
}

pub fn lookup_shard(st: &DaemonState, shard_id: &str) -> Option<DbShardDescriptor> {
    let (_, applied) = st.openraft.state_machine.read_applied_state().ok()?;
    applied.db_shards.get(shard_id).cloned()
}

pub fn shard_commit_position(shard_id: &str, db: &NexusDb) -> CommitPosition {
    let (term, lsn) = db.wal_head().unwrap_or((0, 0));
    CommitPosition::new(shard_id, term, lsn)
}

/// Replicate a raw binary `WalFrame` from a shard's primary ONLY to that shard's replica set!
pub async fn replicate_shard_wal_to_replicas(
    st: &Arc<DaemonState>,
    shard: &DbShardDescriptor,
    frame_bytes: Bytes,
) -> Result<usize> {
    let total = 1 + shard.replica_node_ids.len();
    let required = (total / 2) + 1;
    let mut acks = 1usize; // primary already durably committed
    if shard.replica_node_ids.is_empty() {
        return Ok(acks);
    }

    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let path = format!("/mesh/v1/db/shards/{}/wal", shard.shard_id);
    let mut join_set = tokio::task::JoinSet::new();

    for rep_id in &shard.replica_node_ids {
        let Some(entry) = st.find_node_by_id(rep_id) else {
            continue;
        };
        let url = st.peer_api_url(&entry.api_addr);
        let p = path.clone();
        let kid = node_kid.clone();
        let sk = node_sk.clone();
        let tls = st.tls_client.clone();
        let body = frame_bytes.clone();
        let epoch_hdr = shard.fencing_epoch.to_string();
        join_set.spawn(async move {
            let (status, _, _) = client::daemon_api_bytes_signed_tls(
                "POST",
                &url,
                &p,
                Some("application/octet-stream"),
                &body,
                &[("X-Nexus-Shard-Epoch".to_string(), epoch_hdr)],
                &kid,
                &sk,
                tls.as_ref(),
            )
            .await?;
            if status == 200 {
                Ok(())
            } else {
                anyhow::bail!("Shard replica WAL apply returned HTTP {}", status)
            }
        });
    }

    while let Some(joined) = join_set.join_next().await {
        if matches!(joined, Ok(Ok(()))) {
            acks += 1;
        }
    }
    if acks < required {
        anyhow::bail!(
            "Shard '{}' replication quorum not met: acks={} < required={} (total={})",
            shard.shard_id,
            acks,
            required,
            total
        );
    }
    Ok(acks)
}

/// Pull missing binary WAL frames (or binary snapshot) for `shard` from `shard.primary_node_id`.
pub async fn sync_shard_replica_once(
    st: &Arc<DaemonState>,
    shard: &DbShardDescriptor,
) -> Result<u64> {
    if shard.primary_node_id == st.node_id {
        return Ok(0);
    }
    let Some(primary_entry) = st.find_node_by_id(&shard.primary_node_id) else {
        anyhow::bail!("Shard primary '{}' not found", shard.primary_node_id);
    };
    let db = st.shard_dbs.get_or_open(&shard.shard_id)?;
    let (_, local_lsn) = db.wal_head()?;
    let primary_url = st.peer_api_url(&primary_entry.api_addr);
    let path = format!("/mesh/v1/db/shards/{}/wal?since={}", shard.shard_id, local_lsn);
    let (status, hdrs, batch_bytes) = client::daemon_api_bytes_signed_tls(
        "GET",
        &primary_url,
        &path,
        None,
        &[],
        &[],
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await?;

    let primary_lsn: u64 = hdrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-nexus-db-lsn"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);

    if status == 200 && !batch_bytes.is_empty() {
        let frames = decode_wal_batch_borrowed(&batch_bytes)?;
        let mut applied = 0u64;
        let mut need_snap = false;
        for f in frames {
            match db.apply_wal_frame_bytes(f) {
                Ok(WalApplyStatus::Applied { .. }) => applied += 1,
                Ok(WalApplyStatus::AlreadyApplied { .. }) => {}
                Ok(WalApplyStatus::Gap { .. }) | Err(_) => {
                    need_snap = true;
                    break;
                }
            }
        }
        if !need_snap && (applied > 0 || local_lsn >= primary_lsn) {
            return Ok(applied);
        }
    }

    if status == 410 || primary_lsn > local_lsn {
        let snap_path = format!("/mesh/v1/db/shards/{}/snapshot", shard.shard_id);
        let (st_code, _, snap_bytes) = client::daemon_api_bytes_signed_tls(
            "GET",
            &primary_url,
            &snap_path,
            None,
            &[],
            &[],
            &st.current_node_key_id(),
            &st.current_privkey(),
            st.tls_client.as_ref(),
        )
        .await?;
        if st_code == 200 && !snap_bytes.is_empty() {
            db.install_binary_snapshot(&snap_bytes)?;
            return Ok(1);
        }
    }
    Ok(0)
}

// =============================================================================
// 2. Shard-Aware SurrealQL & Native Raw-Byte KV Execution Helpers
// =============================================================================

/// Execute a SurrealQL query on the authoritative shard owning `ns`:
/// - Writes route directly to `shard.primary_node_id`, fenced by `shard.fencing_epoch`, replicating
///   ONLY to `shard.replica_node_ids`.
/// - Reads run locally on `primary` or any `replica` (honoring optional per-shard `min_pos` RYW
///   barrier), OR transparently proxy from non-replica nodes to `shard.primary_node_id`!
pub async fn execute_sharded_surql_with_auth(
    st: &Arc<DaemonState>,
    shard: &DbShardDescriptor,
    ns: &str,
    db_name: &str,
    surql: &str,
    bindings: Vec<(String, DbValue)>,
    auth: Option<nexus_db::auth::AuthContext>,
    min_pos: Option<CommitPosition>,
) -> Result<(Vec<StatementOutcome>, CommitPosition)> {
    let is_mutating = NexusDb::is_mutating_surql(surql)?;

    if !is_mutating {
        let is_holder = shard.primary_node_id == st.node_id
            || shard.replica_node_ids.iter().any(|r| r == &st.node_id);
        if is_holder {
            let db = st.shard_dbs.get_or_open(&shard.shard_id)?;
            let mut cur = shard_commit_position(&shard.shard_id, &db);
            let mut satisfied = min_pos.as_ref().map_or(true, |req| cur.satisfies(req));
            if !satisfied && shard.primary_node_id != st.node_id {
                let dl = tokio::time::Instant::now() + Duration::from_millis(1200);
                while tokio::time::Instant::now() < dl {
                    let _ = sync_shard_replica_once(st, shard).await;
                    cur = shard_commit_position(&shard.shard_id, &db);
                    if min_pos.as_ref().map_or(true, |req| cur.satisfies(req)) {
                        satisfied = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
            }
            if satisfied {
                let outcomes = if let Some(a) = auth {
                    db.query_scoped_multi_with_auth(ns, db_name, surql, bindings, a)?
                } else {
                    db.query_scoped_multi(ns, db_name, surql, bindings)?
                };
                return Ok((outcomes, cur));
            }
            if shard.primary_node_id == st.node_id {
                anyhow::bail!(
                    "Shard '{}' primary at '{}' has not reached required commit position",
                    shard.shard_id,
                    cur.format_token()
                );
            }
        }
        // Non-replica node OR lagging replica -> forward read directly to shard primary!
        return forward_sharded_surql_to_primary(st, shard, ns, db_name, surql, bindings, auth)
            .await;
    }

    // Mutating path: reject writes while shard is actively migrating (fenced cutover!)
    if shard.state == DbShardState::Migrating {
        anyhow::bail!(
            "Shard '{}' is currently migrating (epoch={}); retry after cutover",
            shard.shard_id,
            shard.fencing_epoch
        );
    }

    if shard.primary_node_id == st.node_id {
        let db = st.shard_dbs.get_or_open(&shard.shard_id)?;
        let term = shard.fencing_epoch.max(1);
        let (outcomes, maybe_frame) = if let Some(a) = auth {
            db.execute_wal_scoped_multi_with_auth(term, ns, db_name, surql, bindings, a)?
        } else {
            db.execute_wal_scoped_multi(term, ns, db_name, surql, bindings)?
        };
        if let Some(frame_vec) = maybe_frame {
            replicate_shard_wal_to_replicas(st, shard, Bytes::from(frame_vec)).await?;
        }
        return Ok((outcomes, shard_commit_position(&shard.shard_id, &db)));
    }

    forward_sharded_surql_to_primary(st, shard, ns, db_name, surql, bindings, auth).await
}

async fn forward_sharded_surql_to_primary(
    st: &Arc<DaemonState>,
    shard: &DbShardDescriptor,
    ns: &str,
    db_name: &str,
    surql: &str,
    bindings: Vec<(String, DbValue)>,
    auth: Option<nexus_db::auth::AuthContext>,
) -> Result<(Vec<StatementOutcome>, CommitPosition)> {
    let primary_entry = st
        .find_node_by_id(&shard.primary_node_id)
        .ok_or_else(|| anyhow!("Shard primary '{}' not found", shard.primary_node_id))?;
    let url = st.peer_api_url(&primary_entry.api_addr);
    let path = format!("/mesh/v1/db/shards/{}/exec", shard.shard_id);
    let mut params_map = serde_json::Map::new();
    for (k, v) in bindings {
        params_map.insert(k, v.to_json());
    }
    let payload = serde_json::json!({
        "ns": ns,
        "db": db_name,
        "surql": surql,
        "params": params_map,
        "auth": auth,
        "expected_epoch": shard.fencing_epoch,
    });
    let (status, body) = client::daemon_api_json_signed_tls(
        "POST",
        &url,
        &path,
        Some(&payload),
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await?;
    if status != 200 {
        anyhow::bail!(
            "{}",
            body["error"]
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| body.to_string())
        );
    }
    let pos = CommitPosition {
        group_id: body["commit_pos"]["group_id"]
            .as_str()
            .unwrap_or(&shard.shard_id)
            .to_string(),
        term: body["commit_pos"]["term"].as_u64().unwrap_or(0),
        lsn: body["commit_pos"]["lsn"].as_u64().unwrap_or(0),
    };
    let mut outcomes = Vec::new();
    if let Some(arr) = body["outcomes"].as_array() {
        for item in arr {
            let status_s = item["status"].as_str().unwrap_or("OK").to_string();
            let result_vals: Vec<DbValue> = item["result"]
                .as_array()
                .map(|vals| vals.iter().map(DbValue::from_json).collect())
                .unwrap_or_default();
            outcomes.push(StatementOutcome {
                status: status_s,
                time_us: item["time_us"].as_u64().unwrap_or(0),
                result: result_vals,
            });
        }
    }
    Ok((outcomes, pos))
}

/// Native zero-copy raw-byte KV PUT routed to the shard primary & replicated to shard replicas.
pub async fn sharded_kv_put(
    st: &Arc<DaemonState>,
    shard: &DbShardDescriptor,
    ns: &str,
    db_name: &str,
    key: &str,
    raw_value: Vec<u8>,
    auth: &nexus_db::auth::AuthContext,
) -> Result<(u64, usize, CommitPosition)> {
    if shard.state == DbShardState::Migrating {
        anyhow::bail!("Shard '{}' is migrating; retry after cutover", shard.shard_id);
    }
    if shard.primary_node_id == st.node_id {
        let db = st.shard_dbs.get_or_open(&shard.shard_id)?;
        let term = shard.fencing_epoch.max(1);
        let (lsn, frame_vec) =
            db.kv_put_raw_wal_with_auth(term, ns, db_name, key, raw_value, auth)?;
        let acks = replicate_shard_wal_to_replicas(st, shard, Bytes::from(frame_vec)).await?;
        let pos = shard_commit_position(&shard.shard_id, &db);
        return Ok((lsn, acks, pos));
    }
    let primary_entry = st
        .find_node_by_id(&shard.primary_node_id)
        .ok_or_else(|| anyhow!("Shard primary '{}' not found", shard.primary_node_id))?;
    let url = st.peer_api_url(&primary_entry.api_addr);
    let path = format!("/mesh/v1/db/shards/{}/kv/{}/{}/{}", shard.shard_id, ns, db_name, key);
    let auth_hdr = serde_json::to_string(auth)?;
    let (status, _, body) = client::daemon_api_bytes_signed_tls(
        "PUT",
        &url,
        &path,
        Some("application/octet-stream"),
        &raw_value,
        &[
            ("X-Nexus-Shard-Epoch".to_string(), shard.fencing_epoch.to_string()),
            ("X-Nexus-Auth-Context".to_string(), auth_hdr),
        ],
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await?;
    if status != 200 {
        anyhow::bail!(
            "Shard KV PUT failed (HTTP {}): {}",
            status,
            String::from_utf8_lossy(&body)
        );
    }
    let js: serde_json::Value = serde_json::from_slice(&body)?;
    let lsn = js["wal_lsn"].as_u64().unwrap_or(0);
    let acks = js["replicated_acks"].as_u64().unwrap_or(1) as usize;
    let pos = CommitPosition {
        group_id: js["commit_pos"]["group_id"]
            .as_str()
            .unwrap_or(&shard.shard_id)
            .to_string(),
        term: js["commit_pos"]["term"].as_u64().unwrap_or(0),
        lsn: js["commit_pos"]["lsn"].as_u64().unwrap_or(lsn),
    };
    Ok((lsn, acks, pos))
}

/// Native raw-byte KV GET routed to local shard replica (with optional RYW barrier) or shard primary.
pub async fn sharded_kv_get(
    st: &Arc<DaemonState>,
    shard: &DbShardDescriptor,
    ns: &str,
    db_name: &str,
    key: &str,
    auth: &nexus_db::auth::AuthContext,
    min_pos: Option<CommitPosition>,
) -> Result<(Option<Vec<u8>>, CommitPosition)> {
    let is_holder = shard.primary_node_id == st.node_id
        || shard.replica_node_ids.iter().any(|r| r == &st.node_id);
    if is_holder {
        let db = st.shard_dbs.get_or_open(&shard.shard_id)?;
        let mut cur = shard_commit_position(&shard.shard_id, &db);
        let mut satisfied = min_pos.as_ref().map_or(true, |req| cur.satisfies(req));
        if !satisfied && shard.primary_node_id != st.node_id {
            let _ = sync_shard_replica_once(st, shard).await;
            cur = shard_commit_position(&shard.shard_id, &db);
            satisfied = min_pos.as_ref().map_or(true, |req| cur.satisfies(req));
        }
        if satisfied {
            let val = db.kv_get_raw_with_auth(ns, db_name, key, auth)?;
            return Ok((val, cur));
        }
    }
    let primary_entry = st
        .find_node_by_id(&shard.primary_node_id)
        .ok_or_else(|| anyhow!("Shard primary '{}' not found", shard.primary_node_id))?;
    let url = st.peer_api_url(&primary_entry.api_addr);
    let path = format!("/mesh/v1/db/shards/{}/kv/{}/{}/{}", shard.shard_id, ns, db_name, key);
    let auth_hdr = serde_json::to_string(auth)?;
    let (status, hdrs, body) = client::daemon_api_bytes_signed_tls(
        "GET",
        &url,
        &path,
        None,
        &[],
        &[("X-Nexus-Auth-Context".to_string(), auth_hdr)],
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await?;
    let pos = hdrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-nexus-commit-pos"))
        .and_then(|(_, v)| CommitPosition::parse_token(v).ok())
        .unwrap_or_else(|| CommitPosition::new(&shard.shard_id, shard.fencing_epoch, 0));
    match status {
        200 => Ok((Some(body.to_vec()), pos)),
        404 => Ok((None, pos)),
        other => anyhow::bail!(
            "Shard KV GET failed (HTTP {}): {}",
            other,
            String::from_utf8_lossy(&body)
        ),
    }
}

// =============================================================================
// 3. Operator Shard Management & Live Migration Endpoints (`/api/v1/db/shards`)
// =============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct AssignShardRequest {
    pub shard_id: String,
    pub namespace: String,
    pub primary_node_id: String,
    #[serde(default)]
    pub replica_node_ids: Vec<String>,
}

#[handler]
pub async fn api_db_shards_assign(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
        authenticate_operator(req, &st, OperatorRole::ClusterAdmin, true, res).await
    else {
        return;
    };
    let payload: AssignShardRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    if st.find_node_by_id(&payload.primary_node_id).is_none() {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Primary node '{}' not found in cluster", payload.primary_node_id)
        })));
        return;
    }

    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::AssignNamespaceShard {
            shard_id: payload.shard_id,
            namespace: payload.namespace,
            primary_node_id: payload.primary_node_id,
            replica_node_ids: payload.replica_node_ids,
            timestamp_ms: now_ms(),
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::ShardAssigned {
                shard_id,
                namespace,
                fencing_epoch,
                committed_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "shard_id": shard_id,
                "namespace": namespace,
                "fencing_epoch": fencing_epoch,
                "committed_index": committed_index,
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
pub async fn api_db_shards_list(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
            "default_group": st.group_id,
            "shards": applied.db_shards.values().collect::<Vec<_>>(),
            "namespace_shards": applied.namespace_shards,
            "local_shard_wal_heads": st.shard_dbs.local_wal_heads(),
        }))),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct MigrateShardRequest {
    pub new_primary_node_id: String,
    #[serde(default)]
    pub new_replica_node_ids: Vec<String>,
}

/// `POST /api/v1/db/shards/{shard_id}/migrate` — Live shard rebalancing / primary cutover:
/// 1. OpenRaft `BeginShardMigration` fences old primary with bumped `fencing_epoch`.
/// 2. Streams raw binary `NXDBSNAP` from old primary -> new primary + new replicas.
/// 3. OpenRaft `CommitShardMigration` atomically cuts over placement cluster-wide!
#[handler]
pub async fn api_db_shards_migrate(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
        authenticate_operator(req, &st, OperatorRole::ClusterAdmin, true, res).await
    else {
        return;
    };
    let shard_id = req.param::<String>("shard_id").unwrap_or_default();
    let payload: MigrateShardRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(old_shard) = lookup_shard(&st, &shard_id) else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Shard '{}' not found", shard_id)
        })));
        return;
    };
    if st.find_node_by_id(&payload.new_primary_node_id).is_none() {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("New primary '{}' not found", payload.new_primary_node_id)
        })));
        return;
    }

    // Step 1: Fence old primary via OpenRaft BeginShardMigration!
    if let Err(e) = st
        .openraft
        .raft
        .client_write(NexusRaftCommand::BeginShardMigration {
            shard_id: shard_id.clone(),
            new_primary_node_id: payload.new_primary_node_id.clone(),
            new_replica_node_ids: payload.new_replica_node_ids.clone(),
            timestamp_ms: now_ms(),
        })
        .await
    {
        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        res.render(Json(serde_json::json!({ "error": e.to_string() })));
        return;
    }

    // Step 2: Export raw binary `NXDBSNAP` from old primary!
    let snap_bytes: Bytes = if old_shard.primary_node_id == st.node_id {
        match st
            .shard_dbs
            .get_or_open(&shard_id)
            .and_then(|db| db.export_binary_snapshot())
        {
            Ok(v) => Bytes::from(v),
            Err(e) => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        }
    } else {
        let Some(old_entry) = st.find_node_by_id(&old_shard.primary_node_id) else {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": "Old shard primary missing" })));
            return;
        };
        let url = st.peer_api_url(&old_entry.api_addr);
        let path = format!("/mesh/v1/db/shards/{}/snapshot", shard_id);
        match client::daemon_api_bytes_signed_tls(
            "GET",
            &url,
            &path,
            None,
            &[],
            &[],
            &st.current_node_key_id(),
            &st.current_privkey(),
            st.tls_client.as_ref(),
        )
        .await
        {
            Ok((200, _, bytes)) => bytes,
            Ok((code, _, _)) => {
                res.status_code(StatusCode::BAD_GATEWAY);
                res.render(Json(serde_json::json!({
                    "error": format!("Old primary snapshot export returned HTTP {}", code)
                })));
                return;
            }
            Err(e) => {
                res.status_code(StatusCode::BAD_GATEWAY);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        }
    };

    // Step 3: Stream raw binary `NXDBSNAP` to new primary + all new replicas!
    let mut targets = vec![payload.new_primary_node_id.clone()];
    for r in &payload.new_replica_node_ids {
        if !targets.contains(r) {
            targets.push(r.clone());
        }
    }
    for tid in &targets {
        if *tid == st.node_id {
            if let Err(e) = st
                .shard_dbs
                .get_or_open(&shard_id)
                .and_then(|db| db.install_binary_snapshot(&snap_bytes))
            {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        } else if let Some(entry) = st.find_node_by_id(tid) {
            let url = st.peer_api_url(&entry.api_addr);
            let path = format!("/mesh/v1/db/shards/{}/snapshot", shard_id);
            match client::daemon_api_bytes_signed_tls(
                "POST",
                &url,
                &path,
                Some("application/octet-stream"),
                &snap_bytes,
                &[],
                &st.current_node_key_id(),
                &st.current_privkey(),
                st.tls_client.as_ref(),
            )
            .await
            {
                Ok((200, _, _)) => {}
                Ok((code, _, b)) => {
                    res.status_code(StatusCode::BAD_GATEWAY);
                    res.render(Json(serde_json::json!({
                        "error": format!(
                            "Snapshot install on '{}' failed (HTTP {}): {}",
                            tid,
                            code,
                            String::from_utf8_lossy(&b)
                        )
                    })));
                    return;
                }
                Err(e) => {
                    res.status_code(StatusCode::BAD_GATEWAY);
                    res.render(Json(serde_json::json!({ "error": e.to_string() })));
                    return;
                }
            }
        }
    }

    // Step 4: Atomically commit shard cutover in OpenRaft!
    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::CommitShardMigration {
            shard_id: shard_id.clone(),
            new_primary_node_id: payload.new_primary_node_id.clone(),
            new_replica_node_ids: payload.new_replica_node_ids.clone(),
            timestamp_ms: now_ms(),
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::ShardMigrationUpdated {
                shard_id,
                state,
                fencing_epoch,
                committed_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "shard_id": shard_id,
                "previous_primary": old_shard.primary_node_id,
                "new_primary": payload.new_primary_node_id,
                "new_replicas": payload.new_replica_node_ids,
                "snapshot_bytes": snap_bytes.len(),
                "state": state,
                "fencing_epoch": fencing_epoch,
                "committed_index": committed_index,
            }))),
            NexusRaftResponse::Rejected { reason } => {
                res.status_code(StatusCode::CONFLICT);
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

// =============================================================================
// 4. Internal Peer Shard Execution, ZCZS WAL & Snapshot Endpoints (`/mesh/v1/db/shards/...`)
// =============================================================================

#[derive(Debug, Clone, Deserialize)]
struct MeshShardExecReq {
    ns: String,
    db: String,
    surql: String,
    #[serde(default)]
    params: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    auth: Option<nexus_db::auth::AuthContext>,
    #[serde(default)]
    expected_epoch: Option<u64>,
}

#[handler]
pub async fn mesh_shard_exec(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    let shard_id = req.param::<String>("shard_id").unwrap_or_default();
    let payload: MeshShardExecReq = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(shard) = lookup_shard(&st, &shard_id) else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({ "error": "Shard not found" })));
        return;
    };
    if shard.primary_node_id != st.node_id {
        res.status_code(StatusCode::CONFLICT);
        res.render(Json(serde_json::json!({
            "error": format!(
                "Node '{}' is NOT primary for shard '{}' (primary is '{}')",
                st.node_id, shard_id, shard.primary_node_id
            )
        })));
        return;
    }
    if let Some(exp) = payload.expected_epoch {
        if exp < shard.fencing_epoch {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(serde_json::json!({
                "error": format!("Stale shard epoch {} < {}", exp, shard.fencing_epoch)
            })));
            return;
        }
    }
    let bindings: Vec<(String, DbValue)> = payload
        .params
        .into_iter()
        .map(|(k, v)| (k, DbValue::from_json(&v)))
        .collect();
    match execute_sharded_surql_with_auth(
        &st,
        &shard,
        &payload.ns,
        &payload.db,
        &payload.surql,
        bindings,
        payload.auth,
        None,
    )
    .await
    {
        Ok((outcomes, pos)) => {
            set_commit_pos_header(res, &pos);
            let serialized: Vec<serde_json::Value> = outcomes
                .into_iter()
                .map(|o| {
                    serde_json::json!({
                        "status": o.status,
                        "time_us": o.time_us,
                        "result": o.result.into_iter().map(|v| v.to_json()).collect::<Vec<_>>(),
                    })
                })
                .collect();
            res.render(Json(serde_json::json!({
                "ok": true,
                "shard_id": shard_id,
                "commit_pos": pos,
                "outcomes": serialized,
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
pub async fn mesh_shard_kv_put(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let auth_hdr = req
        .headers()
        .get("x-nexus-auth-context")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let Some((_, body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    let shard_id = req.param::<String>("shard_id").unwrap_or_default();
    let ns = req.param::<String>("ns").unwrap_or_default();
    let db_name = req.param::<String>("db").unwrap_or_default();
    let key = req.param::<String>("key").unwrap_or_default();
    let Some(shard) = lookup_shard(&st, &shard_id) else {
        res.status_code(StatusCode::NOT_FOUND);
        return;
    };
    if shard.primary_node_id != st.node_id {
        res.status_code(StatusCode::CONFLICT);
        res.render(Json(serde_json::json!({ "error": "Not shard primary" })));
        return;
    }
    let auth: nexus_db::auth::AuthContext = auth_hdr
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(nexus_db::auth::AuthContext::system);
    match sharded_kv_put(&st, &shard, &ns, &db_name, &key, body, &auth).await {
        Ok((lsn, acks, pos)) => {
            set_commit_pos_header(res, &pos);
            res.render(Json(serde_json::json!({
                "ok": true,
                "shard_id": shard_id,
                "wal_lsn": lsn,
                "replicated_acks": acks,
                "commit_pos": pos,
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
pub async fn mesh_shard_kv_get(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let auth_hdr = req
        .headers()
        .get("x-nexus-auth-context")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let shard_id = req.param::<String>("shard_id").unwrap_or_default();
    let ns = req.param::<String>("ns").unwrap_or_default();
    let db_name = req.param::<String>("db").unwrap_or_default();
    let key = req.param::<String>("key").unwrap_or_default();
    let Some(shard) = lookup_shard(&st, &shard_id) else {
        res.status_code(StatusCode::NOT_FOUND);
        return;
    };
    let auth: nexus_db::auth::AuthContext = auth_hdr
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(nexus_db::auth::AuthContext::system);
    match sharded_kv_get(&st, &shard, &ns, &db_name, &key, &auth, None).await {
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
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[handler]
pub async fn mesh_shard_wal_apply(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((caller_kid, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    let shard_id = req.param::<String>("shard_id").unwrap_or_default();
    let Some(shard) = lookup_shard(&st, &shard_id) else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({ "error": "Shard not found" })));
        return;
    };
    // Verify caller IS the authoritative primary for this shard!
    if caller_kid != shard.primary_node_id {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": format!(
                "Caller '{}' is not authoritative primary '{}' for shard '{}'",
                caller_kid, shard.primary_node_id, shard_id
            )
        })));
        return;
    }
    let db = match st.shard_dbs.get_or_open(&shard_id) {
        Ok(d) => d,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match db.apply_wal_frame_bytes(&raw_body) {
        Ok(WalApplyStatus::Applied { term, lsn }) => res.render(Json(serde_json::json!({
            "ok": true,
            "status": "applied",
            "term": term,
            "lsn": lsn
        }))),
        Ok(WalApplyStatus::AlreadyApplied { local_lsn }) => res.render(Json(serde_json::json!({
            "ok": true,
            "status": "already_applied",
            "lsn": local_lsn
        }))),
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

#[handler]
pub async fn mesh_shard_wal_pull(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let shard_id = req.param::<String>("shard_id").unwrap_or_default();
    let since: u64 = req.query::<u64>("since").unwrap_or(0);
    let db = match st.shard_dbs.get_or_open(&shard_id) {
        Ok(d) => d,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let (term, head_lsn) = db.wal_head().unwrap_or((0, 0));
    if let Ok(hv) = HeaderValue::from_str(&term.to_string()) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-nexus-db-term"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&head_lsn.to_string()) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-nexus-db-lsn"), hv);
    }
    match db.read_wal_since(since, 512) {
        Ok(frames) => {
            if let Some((first_lsn, _)) = frames.first() {
                if *first_lsn > since.saturating_add(1) {
                    res.status_code(StatusCode::GONE);
                    return;
                }
            } else if head_lsn > since {
                res.status_code(StatusCode::GONE);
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

#[handler]
pub async fn mesh_shard_snapshot_export(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let shard_id = req.param::<String>("shard_id").unwrap_or_default();
    let db = match st.shard_dbs.get_or_open(&shard_id) {
        Ok(d) => d,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match db.export_binary_snapshot() {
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

#[handler]
pub async fn mesh_shard_snapshot_install(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_, snap_bytes)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    let shard_id = req.param::<String>("shard_id").unwrap_or_default();
    let db = match st.shard_dbs.get_or_open(&shard_id) {
        Ok(d) => d,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match db.install_binary_snapshot(&snap_bytes) {
        Ok((term, lsn)) => res.render(Json(serde_json::json!({
            "ok": true,
            "shard_id": shard_id,
            "wal_term": term,
            "wal_lsn": lsn,
        }))),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}
