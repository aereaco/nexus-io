//! Workstream 1 & IO-B — Transport-Independent `OrderedLiveStream`, Primary Real-Time
//! WebSocket JSON-RPC 2.0 / CBOR (`/api/v1/db/rpc`, `/rpc`), Optional Thin SSE Adapter
//! (`/api/v1/db/live`), and Networked PostgreSQL v3 (`pgwire`) & MySQL v10 (`mysqlwire`)
//! Wire Protocol Listeners.
//!
//! Architectural guarantees (IO-B):
//! - **Primary real-time transport:** WebSocket (`/api/v1/db/rpc` & `/rpc`).
//! - **Single transport-independent event-delivery core:** `OrderedLiveStream` owns shard
//!   resolution, cursor validation (`group_id/shard_id:term:lsn`), atomic subscribe-before-watermark
//!   handoff, bounded WAL replay `(since_lsn, high_watermark]`, and strict `(wal_lsn, wal_seq)`
//!   duplicate suppression. Both WebSocket and the optional SSE adapter subscribe to this exact
//!   same core — zero duplicated replay logic.
//! - **Zero serialization/transport security bypasses:** Both JSON-RPC text frames and binary CBOR
//!   frames decode into `RpcRequest` and pass through the exact same `can_mutate` RBAC, shard
//!   routing, and OpenRaft leader WAL replication path across ALL mutating RPC methods (`query`,
//!   `create`, `insert`, `insert_relation`, `relate`, `update`, `upsert`, `merge`, `patch`,
//!   `delete`, `import`).

use anyhow::{anyhow, Result};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use nexus_db::codec::decode_value;
use nexus_db::replication::WalFrame;
use nexus_db::rpc::{RpcError, RpcRequest, RpcResponse};
use nexus_db::{NexusDb, Value as DbValue};
use salvo::http::header::{HeaderName, HeaderValue};
use salvo::prelude::*;
use salvo::websocket::{Message, WebSocket, WebSocketUpgrade};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::daemon::idp_plane::{resolve_daemon_db_principal, resolve_tenant_session};
use crate::daemon::nexus_db_plane::{
    execute_cluster_surql_with_auth, sync_follower_nexus_db_once,
};
use crate::daemon::nexus_db_shards::{resolve_shard_for_namespace, sync_shard_replica_once};
use crate::daemon::DaemonState;
use crate::security::OperatorRole;

fn default_ns() -> String {
    "nexus".to_string()
}

fn default_db() -> String {
    "main".to_string()
}

pub const DEFAULT_SHARD_ID: &str = "default";

// =============================================================================
// 0. Transport-Independent StreamCursor & OrderedLiveStream Core
// =============================================================================

/// Unambiguous per-group, per-shard committed stream cursor: `"{group_id}/{shard_id}:{term}:{lsn}"`.
/// Validates strictly against the target stream's `(group_id, shard_id)` so a client can NEVER
/// silently resume from an unrelated group, unrelated shard, or malformed token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamCursor {
    pub group_id: String,
    pub shard_id: String,
    pub term: u64,
    pub lsn: u64,
}

impl StreamCursor {
    pub fn new(
        group_id: impl Into<String>,
        shard_id: impl Into<String>,
        term: u64,
        lsn: u64,
    ) -> Self {
        Self {
            group_id: group_id.into(),
            shard_id: shard_id.into(),
            term,
            lsn,
        }
    }

    pub fn format_token(&self) -> String {
        format!("{}/{}:{}:{}", self.group_id, self.shard_id, self.term, self.lsn)
    }

    /// Parse and strictly validate a cursor token for `(expected_group_id, expected_shard_id)`.
    ///
    /// Authoritative cursor contract:
    /// - `lsn` is the strictly monotonic per-shard commit sequence across leader term changes.
    /// - `term` records the OpenRaft term at which `lsn` was committed and is validated against
    ///   retained WAL history during `OrderedLiveStream::open()`.
    /// - Canonical format `"{group_id}/{shard_id}:{term}:{lsn}"` is REQUIRED for all named shards
    ///   and emitted for all streams.
    /// - Legacy `CommitPosition` `"{group_id}:{term}:{lsn}"` is accepted ONLY for `default` shard
    ///   where `group_id` is explicitly present in the token. Bare `"{shard_id}:{term}:{lsn}"`
    ///   tokens without `group_id` are rejected fail-closed because they cannot prove their group.
    pub fn parse_for_stream(
        raw: &str,
        expected_group_id: &str,
        expected_shard_id: &str,
    ) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            anyhow::bail!("Invalid stream cursor: empty token");
        }
        let mut parts = trimmed.rsplitn(3, ':');
        let lsn_s = parts
            .next()
            .ok_or_else(|| anyhow!("Invalid stream cursor '{}': missing lsn", raw))?;
        let term_s = parts
            .next()
            .ok_or_else(|| anyhow!("Invalid stream cursor '{}': missing term", raw))?;
        let scope_part = parts
            .next()
            .ok_or_else(|| anyhow!("Invalid stream cursor '{}': missing group/shard scope", raw))?;
        if scope_part.is_empty() {
            anyhow::bail!("Invalid stream cursor '{}': empty scope", raw);
        }
        let term: u64 = term_s
            .parse()
            .map_err(|_| anyhow!("Invalid term in stream cursor '{}'", raw))?;
        let lsn: u64 = lsn_s
            .parse()
            .map_err(|_| anyhow!("Invalid lsn in stream cursor '{}'", raw))?;

        if let Some((grp, sh)) = scope_part.rsplit_once('/') {
            if grp.is_empty() || sh.is_empty() {
                anyhow::bail!("Invalid stream cursor '{}': empty group or shard", raw);
            }
            if grp != expected_group_id {
                anyhow::bail!(
                    "Stream cursor group mismatch: got '{}', expected '{}'",
                    grp,
                    expected_group_id
                );
            }
            if sh != expected_shard_id {
                anyhow::bail!(
                    "Stream cursor shard mismatch: got '{}', expected '{}'",
                    sh,
                    expected_shard_id
                );
            }
            return Ok(Self {
                group_id: grp.to_string(),
                shard_id: sh.to_string(),
                term,
                lsn,
            });
        }

        // Legacy `CommitPosition` tokens (no `/shard` delimiter) are ONLY accepted on the default
        // shard when the token explicitly carries `expected_group_id`. Named shards MUST carry
        // canonical `{group_id}/{shard_id}:{term}:{lsn}` so group provenance is always proven!
        if expected_shard_id == DEFAULT_SHARD_ID {
            if scope_part != expected_group_id {
                anyhow::bail!(
                    "Stream cursor group/shard mismatch: got '{}', expected '{}/{}'",
                    scope_part,
                    expected_group_id,
                    expected_shard_id
                );
            }
            return Ok(Self {
                group_id: expected_group_id.to_string(),
                shard_id: DEFAULT_SHARD_ID.to_string(),
                term,
                lsn,
            });
        }

        anyhow::bail!(
            "Named shard '{}' requires canonical cursor '{}/{}:<term>:<lsn>' (got '{}')",
            expected_shard_id,
            expected_group_id,
            expected_shard_id,
            raw
        )
    }
}

/// Transport-independent committed change event yielded by `OrderedLiveStream`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrderedLiveEvent {
    pub live_id: String,
    pub commit_pos: String,
    pub wal_term: u64,
    pub wal_lsn: u64,
    pub wal_seq: u32,
    pub action: String,
    pub result: serde_json::Value,
    pub replay: bool,
}

/// Transport-independent, shard-aware ordered event stream over `NexusDb`'s committed WAL and
/// `LiveBroker`.
///
/// Guarantees ordered, gap-free, resumable delivery of committed events with deterministic
/// `(wal_lsn, wal_seq)` duplicate suppression across the historical replay → live handoff:
/// 1. Resolve target shard & trigger initial follower/replica WAL sync.
/// 2. Subscribe to `target_db.subscribe_live(...)` BEFORE capturing the committed high-watermark.
/// 3. Capture `high_watermark` (catching up lagging followers if `since_lsn > high_watermark`, or
///    failing closed if the cursor remains unreachable).
/// 4. Replay committed WAL frames strictly in `(since_lsn, high_watermark]` in exact `(lsn, seq)` order.
/// 5. Drain buffered + live notifications from `rx`, suppressing any `(wal_lsn, wal_seq)` already
///    covered by `<= high_watermark` or `<= (last_emitted_lsn, last_emitted_seq)`.
pub struct OrderedLiveStream {
    pub live_id: String,
    pub group_id: String,
    pub shard_id: String,
    pub open_cursor: StreamCursor,
    target_db: NexusDb,
    rx: std::sync::mpsc::Receiver<nexus_db::live::LiveNotification>,
    replay: VecDeque<OrderedLiveEvent>,
    replay_watermark_lsn: u64,
    last_emitted_lsn: u64,
    last_emitted_seq: u32,
    disconnected: bool,
}

impl OrderedLiveStream {
    /// Open an `OrderedLiveStream` for `(ns, db, table)` with an optional validated resume cursor.
    pub async fn open(
        st: &Arc<DaemonState>,
        ns: &str,
        db: &str,
        table: &str,
        since_cursor_raw: Option<&str>,
    ) -> std::result::Result<Self, (StatusCode, String)> {
        // 1. Resolve target shard (`default` or named shard descriptor) and target `NexusDb`.
        let shard_desc = resolve_shard_for_namespace(st, ns);
        let (shard_id, target_db) = match &shard_desc {
            Some(desc) => {
                let sdb = st
                    .shard_dbs
                    .get_or_open(&desc.shard_id)
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                (desc.shard_id.clone(), sdb)
            }
            None => (DEFAULT_SHARD_ID.to_string(), st.nexus_db.clone()),
        };

        // 2. Strictly validate resume cursor against `(st.group_id, shard_id)`.
        let since_cursor = if let Some(raw) = since_cursor_raw.map(str::trim).filter(|s| !s.is_empty()) {
            let parsed = StreamCursor::parse_for_stream(raw, &st.group_id, &shard_id)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            Some(parsed)
        } else {
            None
        };

        // 3. Initial follower/replica WAL catch-up before subscribing (preserve sync errors for diagnostics).
        let mut last_sync_err: Option<String> = if let Some(ref desc) = shard_desc {
            sync_shard_replica_once(st, desc).await.err().map(|e| e.to_string())
        } else {
            sync_follower_nexus_db_once(st).await.err().map(|e| e.to_string())
        };

        // 4. ATOMIC HANDOFF: Subscribe FIRST so zero concurrent commits fall between replay & live!
        let table_clean = if table.trim().is_empty() {
            "*"
        } else {
            table.trim()
        };
        let (live_id, rx) = target_db.subscribe_live(ns, db, table_clean);

        // Helper closure-style cleanup: always kill subscription on any fail-closed error!
        let fail = |status: StatusCode, msg: String| -> std::result::Result<Self, (StatusCode, String)> {
            target_db.kill_live(&live_id);
            Err((status, msg))
        };

        // 5. Capture high-watermark AFTER subscribing; if follower lags behind `since.lsn`,
        //    run bounded catch-up so we never silently lose events or accept forged future cursors.
        let (mut head_term, mut high_watermark) = match target_db.wal_head() {
            Ok(h) => h,
            Err(e) => {
                return fail(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed reading WAL head for '{}': {}", shard_id, e),
                );
            }
        };
        if let Some(ref since) = since_cursor {
            if since.lsn > high_watermark {
                let catchup_deadline = tokio::time::Instant::now() + Duration::from_millis(2_000);
                while since.lsn > high_watermark && tokio::time::Instant::now() < catchup_deadline {
                    last_sync_err = if let Some(ref desc) = shard_desc {
                        sync_shard_replica_once(st, desc).await.err().map(|e| e.to_string())
                    } else {
                        sync_follower_nexus_db_once(st).await.err().map(|e| e.to_string())
                    };
                    let (t, l) = match target_db.wal_head() {
                        Ok(h) => h,
                        Err(e) => {
                            return fail(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!("Failed reading WAL head during catch-up: {}", e),
                            );
                        }
                    };
                    head_term = t;
                    high_watermark = l;
                    if high_watermark >= since.lsn {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(35)).await;
                }
                if since.lsn > high_watermark {
                    let sync_detail = last_sync_err
                        .map(|e| format!(" (last sync error: {})", e))
                        .unwrap_or_default();
                    return fail(
                        StatusCode::SERVICE_UNAVAILABLE,
                        format!(
                            "Node WAL (lsn={}) is behind requested cursor '{}' (lsn={}); cannot resume without gap{}",
                            high_watermark,
                            since.format_token(),
                            since.lsn,
                            sync_detail
                        ),
                    );
                }
            }

            // 5b. Validate cursor `term` against WAL history:
            //     - Reject impossible future terms (`since.term > head_term` when `head_term > 0`).
            //     - If the frame at `since.lsn` is still retained in WAL, verify exact term equality
            //       (prevents resuming against divergent/forged term history!).
            if head_term > 0 && since.term > head_term {
                return fail(
                    StatusCode::CONFLICT,
                    format!(
                        "Stream cursor term {} exceeds committed WAL term {} on shard '{}'",
                        since.term, head_term, shard_id
                    ),
                );
            }
            if since.lsn > 0 {
                let check_frames = match target_db.read_wal_since(since.lsn - 1, 1) {
                    Ok(f) => f,
                    Err(e) => {
                        return fail(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Failed reading WAL anchor at lsn {}: {}", since.lsn, e),
                        );
                    }
                };
                if let Some((anchor_lsn, anchor_raw)) = check_frames.first() {
                    if *anchor_lsn == since.lsn {
                        let anchor_frame = match WalFrame::decode_binary(anchor_raw) {
                            Ok(f) => f,
                            Err(e) => {
                                return fail(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    format!(
                                        "Corrupt WAL frame at cursor lsn {}: {}",
                                        since.lsn, e
                                    ),
                                );
                            }
                        };
                        if anchor_frame.term != since.term {
                            return fail(
                                StatusCode::CONFLICT,
                                format!(
                                    "Stream cursor term mismatch at lsn {}: cursor term={} != committed WAL term={}",
                                    since.lsn, since.term, anchor_frame.term
                                ),
                            );
                        }
                    }
                }
            }
        }

        // 6. FAIL-CLOSED WAL REPLAY strictly covering `(since.lsn, high_watermark]` with exact
        //    contiguity, decode integrity, and high-watermark completion verification!
        let mut replay = VecDeque::new();
        if let Some(ref since) = since_cursor {
            if since.lsn < high_watermark {
                let oldest_retained = match target_db.wal_oldest_lsn() {
                    Ok(o) => o,
                    Err(e) => {
                        return fail(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Failed reading WAL retention boundary: {}", e),
                        );
                    }
                };
                let first_needed = since.lsn.saturating_add(1);
                match oldest_retained {
                    None => {
                        return fail(
                            StatusCode::GONE,
                            format!(
                                "Cursor '{}' (lsn={}) predates retained WAL history (WAL compacted at high_watermark={}); full re-seed required",
                                since.format_token(),
                                since.lsn,
                                high_watermark
                            ),
                        );
                    }
                    Some(oldest) if oldest > first_needed => {
                        return fail(
                            StatusCode::GONE,
                            format!(
                                "Cursor '{}' (lsn={}) predates oldest retained WAL lsn {}; full re-seed required",
                                since.format_token(),
                                since.lsn,
                                oldest
                            ),
                        );
                    }
                    Some(_) => {}
                }

                let mut cursor_lsn = since.lsn;
                let table_norm = table_clean.to_ascii_lowercase();
                while cursor_lsn < high_watermark {
                    let frames = match target_db.read_wal_since(cursor_lsn, 512) {
                        Ok(f) => f,
                        Err(e) => {
                            return fail(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!("WAL replay read failed after lsn {}: {}", cursor_lsn, e),
                            );
                        }
                    };
                    if frames.is_empty() {
                        return fail(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!(
                                "Incomplete WAL replay: stopped at lsn {} before high_watermark {}",
                                cursor_lsn, high_watermark
                            ),
                        );
                    }
                    for (wal_lsn, raw_frame) in frames {
                        if wal_lsn > high_watermark {
                            break;
                        }
                        let expected_lsn = cursor_lsn.saturating_add(1);
                        if wal_lsn != expected_lsn {
                            return fail(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!(
                                    "WAL replay gap detected: expected lsn {}, found lsn {}",
                                    expected_lsn, wal_lsn
                                ),
                            );
                        }
                        let frame = match WalFrame::decode_binary(&raw_frame) {
                            Ok(f) => f,
                            Err(e) => {
                                return fail(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    format!("Corrupt WAL frame at lsn {}: {}", wal_lsn, e),
                                );
                            }
                        };
                        if frame.lsn != wal_lsn {
                            return fail(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!(
                                    "WAL frame LSN mismatch: key lsn={} != payload lsn={}",
                                    wal_lsn, frame.lsn
                                ),
                            );
                        }
                        cursor_lsn = wal_lsn;
                        let pos_token =
                            StreamCursor::new(&st.group_id, &shard_id, frame.term, frame.lsn)
                                .format_token();
                        for (seq, ev) in frame.live_events.into_iter().enumerate() {
                            if ev.ns == ns
                                && ev.db == db
                                && (table_norm == "*" || ev.table.eq_ignore_ascii_case(&table_norm))
                            {
                                let val_json = match decode_value(&ev.result_bytes) {
                                    Ok(v) => v.to_json(),
                                    Err(e) => {
                                        return fail(
                                            StatusCode::INTERNAL_SERVER_ERROR,
                                            format!(
                                                "Corrupt WAL live event payload at lsn {} seq {}: {}",
                                                frame.lsn, seq, e
                                            ),
                                        );
                                    }
                                };
                                let action = format!("{:?}", ev.action).to_ascii_uppercase();
                                replay.push_back(OrderedLiveEvent {
                                    live_id: live_id.clone(),
                                    commit_pos: pos_token.clone(),
                                    wal_term: frame.term,
                                    wal_lsn: frame.lsn,
                                    wal_seq: seq as u32,
                                    action,
                                    result: val_json,
                                    replay: true,
                                });
                            }
                        }
                    }
                }

                if cursor_lsn != high_watermark {
                    return fail(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!(
                            "WAL replay did not reach captured high_watermark {} (stopped at {})",
                            high_watermark, cursor_lsn
                        ),
                    );
                }
            }
        }

        let open_cursor = StreamCursor::new(&st.group_id, &shard_id, head_term, high_watermark);
        // CRITICAL: Only suppress `rx` events `<= high_watermark` when WAL replay actually ran!
        // For fresh subscriptions (`since_cursor == None`), a concurrent write between
        // `subscribe_live` and `wal_head()` MUST still be delivered from `rx` with zero loss.
        let (replay_watermark_lsn, init_last_lsn) = match &since_cursor {
            Some(since) => (high_watermark, since.lsn),
            None => (0, 0),
        };

        Ok(Self {
            live_id,
            group_id: st.group_id.clone(),
            shard_id,
            open_cursor,
            target_db,
            rx,
            replay,
            replay_watermark_lsn,
            last_emitted_lsn: init_last_lsn,
            last_emitted_seq: u32::MAX,
            disconnected: false,
        })
    }

    pub fn is_disconnected(&self) -> bool {
        self.disconnected
    }

    /// Non-blocking poll for the next ordered, deduplicated event (replayed backlog first, then
    /// buffered/live notifications strictly newer than the replay watermark and last emitted event).
    pub fn try_next(&mut self) -> Option<OrderedLiveEvent> {
        if let Some(ev) = self.replay.pop_front() {
            if ev.wal_lsn > self.last_emitted_lsn
                || (ev.wal_lsn == self.last_emitted_lsn && ev.wal_seq > self.last_emitted_seq)
            {
                self.last_emitted_lsn = ev.wal_lsn;
                self.last_emitted_seq = ev.wal_seq;
            }
            return Some(ev);
        }

        loop {
            match self.rx.try_recv() {
                Ok(notif) => {
                    // STRICT COMMITTED-STREAM ISOLATION: Never disguise uncommitted / local
                    // non-WAL notifications (`wal_lsn == 0`) as resumable committed events!
                    if notif.wal_lsn == 0 {
                        continue;
                    }
                    // Suppress any committed event already covered by WAL replay or already emitted!
                    if notif.wal_lsn <= self.replay_watermark_lsn {
                        continue;
                    }
                    if notif.wal_lsn < self.last_emitted_lsn
                        || (notif.wal_lsn == self.last_emitted_lsn
                            && notif.wal_seq <= self.last_emitted_seq)
                    {
                        continue;
                    }
                    self.last_emitted_lsn = notif.wal_lsn;
                    self.last_emitted_seq = notif.wal_seq;
                    let pos_tok = StreamCursor::new(
                        &self.group_id,
                        &self.shard_id,
                        notif.wal_term,
                        notif.wal_lsn,
                    )
                    .format_token();
                    let action = format!("{:?}", notif.action).to_ascii_uppercase();
                    return Some(OrderedLiveEvent {
                        live_id: self.live_id.clone(),
                        commit_pos: pos_tok,
                        wal_term: notif.wal_term,
                        wal_lsn: notif.wal_lsn,
                        wal_seq: notif.wal_seq,
                        action,
                        result: notif.result.to_json(),
                        replay: false,
                    });
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => return None,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.disconnected = true;
                    return None;
                }
            }
        }
    }

    /// Async poll until next ordered event arrives, stream disconnects, or `deadline` elapses.
    pub async fn next_until(&mut self, deadline: tokio::time::Instant) -> Option<OrderedLiveEvent> {
        loop {
            if let Some(ev) = self.try_next() {
                return Some(ev);
            }
            if self.disconnected || tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }
}

impl Drop for OrderedLiveStream {
    fn drop(&mut self) {
        self.target_db.kill_live(&self.live_id);
    }
}

// =============================================================================
// 1. Primary Real-Time Transport: Authenticated WebSocket JSON-RPC 2.0 & CBOR
//    (`/api/v1/db/rpc` & `/rpc`)
// =============================================================================

/// Authenticated WebSocket handler exposing SurrealDB JSON-RPC 2.0 + CBOR + resumable
/// `OrderedLiveStream` `LIVE SELECT` push frames directly on `NexusNodeDaemon`.
///
/// Every mutating RPC call — across BOTH JSON-RPC text frames AND binary CBOR frames — enforces
/// `OperatorRole::Deployer` (`can_mutate`), shard resolution, and OpenRaft leader WAL replication.
#[handler]
pub async fn api_db_rpc_ws(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, _)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::ReadOnly, false, res).await
    else {
        return;
    };

    let default_ns_for_caller = principal.tenant_ns.clone().unwrap_or_else(default_ns);
    let ns = req
        .query::<String>("ns")
        .or_else(|| {
            req.headers()
                .get("surreal-ns")
                .or_else(|| req.headers().get("x-nexus-ns"))
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or(default_ns_for_caller);
    let db = req
        .query::<String>("db")
        .or_else(|| {
            req.headers()
                .get("surreal-db")
                .or_else(|| req.headers().get("x-nexus-db"))
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(default_db);

    if !principal.auth_ctx.can_read(&ns, &db) {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": format!("IAM Violation: WebSocket session not authorized for {}/{}", ns, db)
        })));
        return;
    }

    let bearer_token = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let ws_principal = WsPrincipal {
        is_operator: principal.is_operator,
        actor_id: principal.actor_id,
        can_write: principal.can_write,
        bearer_token,
    };
    let auth_ctx = principal.auth_ctx;

    let _ = WebSocketUpgrade::new()
        .upgrade(req, res, move |ws| {
            handle_cluster_ws_session(ws, st, ns, db, ws_principal, auth_ctx)
        })
        .await;
}

#[derive(Debug, Clone)]
struct WsPrincipal {
    is_operator: bool,
    actor_id: String,
    can_write: bool,
    bearer_token: Option<String>,
}

/// Live per-frame session validity check for read/live/use operations on long-lived WebSockets.
async fn verify_ws_session_still_valid(
    st: &Arc<DaemonState>,
    principal: &WsPrincipal,
) -> std::result::Result<(), String> {
    if principal.is_operator {
        let (_, applied) = st
            .openraft
            .state_machine
            .read_applied_state()
            .map_err(|e| format!("Failed reading committed key registry: {}", e))?;
        if let Some((_, reason)) = applied.revoked_keys.get(&principal.actor_id) {
            return Err(format!(
                "Operator key '{}' has been revoked ({}); WebSocket operation denied",
                principal.actor_id, reason
            ));
        }
        let Some(entry) = applied.key_registry.get(&principal.actor_id) else {
            return Err(format!(
                "Operator key '{}' is no longer present in committed key registry",
                principal.actor_id
            ));
        };
        if entry.revoked_at_index.is_some() {
            return Err(format!(
                "Operator key '{}' has been revoked; WebSocket operation denied",
                principal.actor_id
            ));
        }
        Ok(())
    } else if let Some(ref token) = principal.bearer_token {
        if resolve_tenant_session(st, token).await.is_none() {
            return Err("Tenant session expired or revoked; WebSocket operation denied".to_string());
        }
        Ok(())
    } else {
        Err("Missing live credential for WebSocket session".to_string())
    }
}

/// Live per-frame authorization & revocation re-check so a long-lived WebSocket connection NEVER
/// retains mutation privileges after its operator key is revoked/demoted or its tenant session
/// is revoked/expired!
async fn verify_ws_mutation_still_authorized(
    st: &Arc<DaemonState>,
    principal: &WsPrincipal,
) -> std::result::Result<(), String> {
    if !principal.can_write {
        return Err("Database mutation over WebSocket requires Deployer role".to_string());
    }
    verify_ws_session_still_valid(st, principal).await?;
    if principal.is_operator {
        let (_, applied) = st
            .openraft
            .state_machine
            .read_applied_state()
            .map_err(|e| format!("Failed reading committed key registry: {}", e))?;
        let Some(entry) = applied.key_registry.get(&principal.actor_id) else {
            return Err(format!(
                "Operator key '{}' is no longer present in committed key registry",
                principal.actor_id
            ));
        };
        if !matches!(
            entry.operator_role,
            Some(OperatorRole::Deployer | OperatorRole::ClusterAdmin)
        ) {
            return Err(format!(
                "Operator key '{}' no longer holds Deployer/ClusterAdmin role",
                principal.actor_id
            ));
        }
    }
    Ok(())
}

struct WsLiveEntry {
    stream: OrderedLiveStream,
    use_cbor: bool,
}

fn format_ws_live_push(ev: &OrderedLiveEvent, use_cbor: bool) -> Message {
    let frame = serde_json::json!({
        "result": {
            "id": ev.live_id,
            "action": ev.action,
            "result": ev.result,
            "commit_pos": ev.commit_pos,
            "replay": ev.replay,
        }
    });
    #[cfg(feature = "db-cbor")]
    if use_cbor {
        return Message::binary(nexus_db::rpc::encode_cbor_value(&frame));
    }
    #[cfg(not(feature = "db-cbor"))]
    let _ = use_cbor;
    Message::text(serde_json::to_string(&frame).unwrap_or_default())
}

async fn drain_ws_live_streams(
    ws_tx: &mut futures::stream::SplitSink<WebSocket, Message>,
    live_streams: &mut HashMap<String, WsLiveEntry>,
) -> bool {
    let mut dead = Vec::new();
    for (id, entry) in live_streams.iter_mut() {
        while let Some(ev) = entry.stream.try_next() {
            let msg = format_ws_live_push(&ev, entry.use_cbor);
            if ws_tx.send(msg).await.is_err() {
                return false;
            }
        }
        if entry.stream.is_disconnected() {
            dead.push(id.clone());
        }
    }
    for id in dead {
        live_streams.remove(&id);
    }
    true
}

async fn sync_session_shard_db(st: &Arc<DaemonState>, session: &mut nexus_db::rpc::RpcSession) {
    if let Some(desc) = resolve_shard_for_namespace(st, &session.ns) {
        let _ = sync_shard_replica_once(st, &desc).await;
        if let Ok(sdb) = st.shard_dbs.get_or_open(&desc.shard_id) {
            session.set_db(sdb);
            return;
        }
    }
    session.set_db(st.nexus_db.clone());
}

async fn handle_cluster_ws_session(
    ws: WebSocket,
    st: Arc<DaemonState>,
    ns: String,
    db: String,
    ws_principal: WsPrincipal,
    auth_ctx: nexus_db::auth::AuthContext,
) {
    let (mut ws_tx, mut ws_rx) = ws.split();
    let mut session = st.nexus_db.rpc_session(&ns, &db);
    session.auth = Some(auth_ctx);
    sync_session_shard_db(&st, &mut session).await;

    let mut live_streams: HashMap<String, WsLiveEntry> = HashMap::new();
    let mut live_tick = tokio::time::interval(Duration::from_millis(20));

    loop {
        tokio::select! {
            maybe_msg = ws_rx.next() => {
                let Some(Ok(msg)) = maybe_msg else {
                    break;
                };
                if msg.is_text() {
                    let text = String::from_utf8_lossy(msg.as_bytes()).to_string();
                    let resp = match serde_json::from_str::<RpcRequest>(&text) {
                        Ok(req) => {
                            dispatch_cluster_ws_request(
                                &st,
                                &mut session,
                                &mut live_streams,
                                req,
                                &ws_principal,
                                false,
                            )
                            .await
                        }
                        Err(e) => RpcResponse {
                            id: None,
                            result: None,
                            error: Some(RpcError {
                                code: -32700,
                                message: format!("Invalid JSON-RPC payload: {}", e),
                            }),
                        },
                    };
                    let reply = serde_json::to_string(&resp).unwrap_or_default();
                    if ws_tx.send(Message::text(reply)).await.is_err() {
                        break;
                    }
                    if !drain_ws_live_streams(&mut ws_tx, &mut live_streams).await {
                        break;
                    }
                } else if msg.is_binary() {
                    #[cfg(feature = "db-cbor")]
                    {
                        let resp = match nexus_db::rpc::decode_cbor_request(msg.as_bytes()) {
                            Ok(req) => {
                                dispatch_cluster_ws_request(
                                    &st,
                                    &mut session,
                                    &mut live_streams,
                                    req,
                                    &ws_principal,
                                    true,
                                )
                                .await
                            }
                            Err(err_resp) => err_resp,
                        };
                        let reply_bytes = nexus_db::rpc::encode_cbor_response(&resp);
                        if ws_tx.send(Message::binary(reply_bytes)).await.is_err() {
                            break;
                        }
                        if !drain_ws_live_streams(&mut ws_tx, &mut live_streams).await {
                            break;
                        }
                    }
                    #[cfg(not(feature = "db-cbor"))]
                    {
                        let err = rpc_err(
                            None,
                            -32600,
                            "Binary CBOR WebSocket framing requires `--features db-cbor`",
                        );
                        let reply = serde_json::to_string(&err).unwrap_or_default();
                        if ws_tx.send(Message::text(reply)).await.is_err() {
                            break;
                        }
                    }
                } else if msg.is_close() {
                    break;
                }
            }
            _ = live_tick.tick() => {
                if !drain_ws_live_streams(&mut ws_tx, &mut live_streams).await {
                    break;
                }
            }
        }
    }
    // `live_streams` drops here, deterministically calling `kill_live` on every active subscription!
}

fn rpc_err(id: Option<serde_json::Value>, code: i32, msg: impl Into<String>) -> RpcResponse {
    RpcResponse {
        id,
        result: None,
        error: Some(RpcError {
            code,
            message: msg.into(),
        }),
    }
}

/// Shared, serialization-agnostic RPC dispatcher for BOTH JSON-RPC text and binary CBOR frames.
/// Guarantees identical RBAC (`can_mutate`), shard routing, OpenRaft leader WAL replication,
/// and `OrderedLiveStream` semantics regardless of wire encoding.
async fn dispatch_cluster_ws_request(
    st: &Arc<DaemonState>,
    session: &mut nexus_db::rpc::RpcSession,
    live_streams: &mut HashMap<String, WsLiveEntry>,
    req: RpcRequest,
    ws_principal: &WsPrincipal,
    use_cbor: bool,
) -> RpcResponse {
    let method_lower = req.method.trim().to_ascii_lowercase();

    // 1. Live subscription management via transport-independent `OrderedLiveStream`!
    if method_lower == "live" {
        if let Err(reason) = verify_ws_session_still_valid(st, ws_principal).await {
            return rpc_err(req.id, -32003, reason);
        }
        let Some(table) = req.params.first().and_then(|v| v.as_str()) else {
            return rpc_err(req.id, -32602, "live requires table name");
        };
        let since_cursor = req.params.get(1).and_then(|opt| {
            opt.as_str().or_else(|| {
                opt.get("since_commit_pos")
                    .or_else(|| opt.get("last_event_id"))
                    .or_else(|| opt.get("cursor"))
                    .and_then(|v| v.as_str())
            })
        });
        if let Some(ref auth) = session.auth {
            if !auth.can_read(&session.ns, &session.database) {
                return rpc_err(
                    req.id,
                    -32003,
                    format!(
                        "IAM Violation: live subscription denied for {}/{}",
                        session.ns, session.database
                    ),
                );
            }
        }
        return match OrderedLiveStream::open(st, &session.ns, &session.database, table, since_cursor)
            .await
        {
            Ok(stream) => {
                let live_id = stream.live_id.clone();
                live_streams.insert(live_id.clone(), WsLiveEntry { stream, use_cbor });
                RpcResponse {
                    id: req.id,
                    result: Some(serde_json::Value::String(live_id)),
                    error: None,
                }
            }
            Err((status, msg)) => {
                let code = match status {
                    StatusCode::BAD_REQUEST => -32602,
                    StatusCode::GONE => -32010,
                    StatusCode::CONFLICT => -32009,
                    _ => -32000,
                };
                rpc_err(req.id, code, msg)
            }
        };
    }

    if method_lower == "kill" {
        let Some(live_id) = req.params.first().and_then(|v| v.as_str()) else {
            return rpc_err(req.id, -32602, "kill requires live query uuid");
        };
        live_streams.remove(live_id);
        return RpcResponse {
            id: req.id,
            result: Some(serde_json::Value::Null),
            error: None,
        };
    }

    // 2. Intercept ALL mutating SurrealDB RPC methods so neither JSON-RPC nor CBOR can EVER
    //    bypass live RBAC/revocation, shard routing, or OpenRaft leader WAL replication!
    match method_lower.as_str() {
        "query" => {
            let Some(sql) = req.params.first().and_then(|v| v.as_str()) else {
                return rpc_err(req.id, -32602, "query requires SurrealQL string");
            };
            // Fail closed on SurrealQL parse errors rather than falling through to local execution!
            let is_mutating = match NexusDb::is_mutating_surql(sql) {
                Ok(m) => m,
                Err(e) => return rpc_err(req.id, -32000, format!("SurrealQL parse error: {}", e)),
            };
            if is_mutating {
                if let Err(reason) = verify_ws_mutation_still_authorized(st, ws_principal).await {
                    return rpc_err(req.id, -32003, reason);
                }
                let mut bindings: Vec<(String, DbValue)> = session
                    .vars
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                if let Some(obj) = req.params.get(1).and_then(|v| v.as_object()) {
                    for (k, v) in obj {
                        bindings.push((k.clone(), DbValue::from_json(v)));
                    }
                }
                return match execute_cluster_surql_with_auth(
                    st,
                    &session.ns,
                    &session.database,
                    sql,
                    bindings,
                    session.auth.clone(),
                )
                .await
                {
                    Ok((outcomes, pos)) => {
                        let arr: Vec<serde_json::Value> = outcomes
                            .into_iter()
                            .map(|o| {
                                serde_json::json!({
                                    "status": o.status,
                                    "time": format!("{}us", o.time_us),
                                    "commit_pos": pos.format_token(),
                                    "result": o.result.into_iter().map(|v| v.to_json()).collect::<Vec<_>>()
                                })
                            })
                            .collect();
                        RpcResponse {
                            id: req.id,
                            result: Some(serde_json::Value::Array(arr)),
                            error: None,
                        }
                    }
                    Err(e) => rpc_err(req.id, -32000, e.to_string()),
                };
            }
            // Read-only query: verify live session validity and shard DB!
            if let Err(reason) = verify_ws_session_still_valid(st, ws_principal).await {
                return rpc_err(req.id, -32003, reason);
            }
            sync_session_shard_db(st, session).await;
            return session.handle(req);
        }

        "create" | "insert" | "insert_relation" | "relate" | "update" | "upsert" | "merge"
        | "patch" | "delete" | "import" | "run" => {
            if let Err(reason) = verify_ws_mutation_still_authorized(st, ws_principal).await {
                return rpc_err(req.id, -32003, reason);
            }
            return execute_cluster_ws_mutation_method(st, session, &method_lower, req).await;
        }

        "signup" => {
            // `signup` executes record-creating `signup_sql`; never allow un-replicated local
            // writes through daemon WebSocket — use `/api/v1/auth/register` instead!
            return rpc_err(
                req.id,
                -32003,
                "Account signup over daemon WebSocket is disabled; use POST /api/v1/auth/register",
            );
        }

        "use" => {
            if let Err(reason) = verify_ws_session_still_valid(st, ws_principal).await {
                return rpc_err(req.id, -32003, reason);
            }
            let resp = session.handle(req);
            if resp.error.is_none() {
                sync_session_shard_db(st, session).await;
            }
            return resp;
        }

        "select" | "export" | "graphql" => {
            if let Err(reason) = verify_ws_session_still_valid(st, ws_principal).await {
                return rpc_err(req.id, -32003, reason);
            }
            sync_session_shard_db(st, session).await;
            return session.handle(req);
        }

        // Purely read-only / session-state RPC methods (explicit allowlist: zero mutating fallthrough!)
        "ping" | "health" | "version" | "signin" | "authenticate" | "invalidate" | "info"
        | "let" | "unset" => return session.handle(req),

        other => rpc_err(
            req.id,
            -32601,
            format!("Unsupported WebSocket RPC method '{}'", other),
        ),
    }
}

/// Translates SurrealDB shorthand mutating RPC methods (`create`, `insert`, `insert_relation`,
/// `relate`, `update`, `upsert`, `merge`, `patch`, `delete`, `import`) into authoritative
/// cluster-replicated `execute_cluster_surql_with_auth` calls (shared by JSON-RPC & CBOR).
async fn execute_cluster_ws_mutation_method(
    st: &Arc<DaemonState>,
    session: &mut nexus_db::rpc::RpcSession,
    method: &str,
    req: RpcRequest,
) -> RpcResponse {
    let params = &req.params;
    let id = req.id;

    match method {
        "create" => {
            let Some(thing) = params.first().and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "create requires table or record id");
            };
            let data = params
                .get(1)
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            match execute_cluster_surql_with_auth(
                st,
                &session.ns,
                &session.database,
                &format!("CREATE {} CONTENT $data;", thing),
                vec![("data".into(), DbValue::from_json(&data))],
                session.auth.clone(),
            )
            .await
            {
                Ok((outcomes, _)) => {
                    let first = outcomes
                        .into_iter()
                        .next()
                        .and_then(|o| o.result.into_iter().next())
                        .map(|v| v.to_json())
                        .unwrap_or(serde_json::Value::Null);
                    RpcResponse {
                        id,
                        result: Some(first),
                        error: None,
                    }
                }
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "insert" => {
            let Some(thing) = params.first().and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "insert requires table name");
            };
            let data = params
                .get(1)
                .cloned()
                .unwrap_or_else(|| serde_json::json!([]));
            let items = match data {
                serde_json::Value::Array(arr) => arr,
                other => vec![other],
            };
            let mut inserted = Vec::new();
            for item in items {
                match execute_cluster_surql_with_auth(
                    st,
                    &session.ns,
                    &session.database,
                    &format!("CREATE {} CONTENT $data;", thing),
                    vec![("data".into(), DbValue::from_json(&item))],
                    session.auth.clone(),
                )
                .await
                {
                    Ok((outcomes, _)) => {
                        for o in outcomes {
                            inserted.extend(o.result.into_iter().map(|v| v.to_json()));
                        }
                    }
                    Err(e) => return rpc_err(id, -32000, e.to_string()),
                }
            }
            RpcResponse {
                id,
                result: Some(serde_json::Value::Array(inserted)),
                error: None,
            }
        }
        "insert_relation" => {
            let Some(table) = params.first().and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "insert_relation requires edge table");
            };
            let data = params
                .get(1)
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let Some(from) = data.get("in").and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "insert_relation requires 'in' record id");
            };
            let Some(to) = data.get("out").and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "insert_relation requires 'out' record id");
            };
            match execute_cluster_surql_with_auth(
                st,
                &session.ns,
                &session.database,
                &format!("RELATE {}->{}->{} CONTENT $data;", from, table, to),
                vec![("data".into(), DbValue::from_json(&data))],
                session.auth.clone(),
            )
            .await
            {
                Ok((outcomes, _)) => {
                    let rows: Vec<serde_json::Value> = outcomes
                        .into_iter()
                        .flat_map(|o| o.result.into_iter().map(|v| v.to_json()))
                        .collect();
                    RpcResponse {
                        id,
                        result: Some(serde_json::Value::Array(rows)),
                        error: None,
                    }
                }
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "relate" => {
            let Some(from) = params.first().and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "relate requires 'in' record id");
            };
            let Some(edge) = params.get(1).and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "relate requires edge table");
            };
            let Some(to) = params.get(2).and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "relate requires 'out' record id");
            };
            let (sql, bindings) = if let Some(data) = params.get(3) {
                (
                    format!("RELATE {}->{}->{} CONTENT $data;", from, edge, to),
                    vec![("data".into(), DbValue::from_json(data))],
                )
            } else {
                (format!("RELATE {}->{}->{};", from, edge, to), vec![])
            };
            match execute_cluster_surql_with_auth(
                st,
                &session.ns,
                &session.database,
                &sql,
                bindings,
                session.auth.clone(),
            )
            .await
            {
                Ok((outcomes, _)) => {
                    let first = outcomes
                        .into_iter()
                        .next()
                        .and_then(|o| o.result.into_iter().next())
                        .map(|v| v.to_json())
                        .unwrap_or(serde_json::Value::Null);
                    RpcResponse {
                        id,
                        result: Some(first),
                        error: None,
                    }
                }
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "update" | "upsert" => {
            let Some(thing) = params.first().and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, format!("{} requires table or record id", method));
            };
            let data = params
                .get(1)
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let kw = method.to_ascii_uppercase();
            match execute_cluster_surql_with_auth(
                st,
                &session.ns,
                &session.database,
                &format!("{} {} CONTENT $data;", kw, thing),
                vec![("data".into(), DbValue::from_json(&data))],
                session.auth.clone(),
            )
            .await
            {
                Ok((outcomes, _)) => {
                    let rows: Vec<serde_json::Value> = outcomes
                        .into_iter()
                        .flat_map(|o| o.result.into_iter().map(|v| v.to_json()))
                        .collect();
                    RpcResponse {
                        id,
                        result: Some(serde_json::Value::Array(rows)),
                        error: None,
                    }
                }
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "merge" => {
            let Some(thing) = params.first().and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "merge requires table or record id");
            };
            let data = params
                .get(1)
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            match execute_cluster_surql_with_auth(
                st,
                &session.ns,
                &session.database,
                &format!("UPDATE {} MERGE $data;", thing),
                vec![("data".into(), DbValue::from_json(&data))],
                session.auth.clone(),
            )
            .await
            {
                Ok((outcomes, _)) => {
                    let rows: Vec<serde_json::Value> = outcomes
                        .into_iter()
                        .flat_map(|o| o.result.into_iter().map(|v| v.to_json()))
                        .collect();
                    RpcResponse {
                        id,
                        result: Some(serde_json::Value::Array(rows)),
                        error: None,
                    }
                }
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "patch" => {
            let Some(thing) = params.first().and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "patch requires table or record id");
            };
            let Some(ops) = params.get(1).and_then(|v| v.as_array()) else {
                return rpc_err(id, -32602, "patch requires JSON Patch array");
            };
            let mut set_clauses = Vec::new();
            let mut unset_fields = Vec::new();
            let mut bindings = Vec::new();
            for (i, op) in ops.iter().enumerate() {
                let kind = op.get("op").and_then(|v| v.as_str()).unwrap_or("");
                let path = op
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim_start_matches('/')
                    .replace('/', ".");
                if path.is_empty() {
                    continue;
                }
                match kind {
                    "add" | "replace" => {
                        let val = op
                            .get("value")
                            .cloned()
                            .unwrap_or(serde_json::Value::Null);
                        let pname = format!("p{}", i);
                        set_clauses.push(format!("{} = ${}", path, pname));
                        bindings.push((pname, DbValue::from_json(&val)));
                    }
                    "remove" => unset_fields.push(path),
                    _ => {}
                }
            }
            let mut last = Vec::new();
            if !set_clauses.is_empty() {
                match execute_cluster_surql_with_auth(
                    st,
                    &session.ns,
                    &session.database,
                    &format!("UPDATE {} SET {};", thing, set_clauses.join(", ")),
                    bindings,
                    session.auth.clone(),
                )
                .await
                {
                    Ok((outcomes, _)) => {
                        last = outcomes
                            .into_iter()
                            .flat_map(|o| o.result.into_iter().map(|v| v.to_json()))
                            .collect();
                    }
                    Err(e) => return rpc_err(id, -32000, e.to_string()),
                }
            }
            if !unset_fields.is_empty() {
                match execute_cluster_surql_with_auth(
                    st,
                    &session.ns,
                    &session.database,
                    &format!("UPDATE {} UNSET {};", thing, unset_fields.join(", ")),
                    vec![],
                    session.auth.clone(),
                )
                .await
                {
                    Ok((outcomes, _)) => {
                        last = outcomes
                            .into_iter()
                            .flat_map(|o| o.result.into_iter().map(|v| v.to_json()))
                            .collect();
                    }
                    Err(e) => return rpc_err(id, -32000, e.to_string()),
                }
            }
            RpcResponse {
                id,
                result: Some(serde_json::Value::Array(last)),
                error: None,
            }
        }
        "delete" => {
            let Some(thing) = params.first().and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "delete requires table or record id");
            };
            match execute_cluster_surql_with_auth(
                st,
                &session.ns,
                &session.database,
                &format!("DELETE {};", thing),
                vec![],
                session.auth.clone(),
            )
            .await
            {
                Ok(_) => RpcResponse {
                    id,
                    result: Some(serde_json::Value::Null),
                    error: None,
                },
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "import" => {
            let Some(dump) = params.first().and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "import requires SurrealQL string");
            };
            match execute_cluster_surql_with_auth(
                st,
                &session.ns,
                &session.database,
                dump,
                vec![],
                session.auth.clone(),
            )
            .await
            {
                Ok((outcomes, _)) => RpcResponse {
                    id,
                    result: Some(serde_json::json!({ "imported_statements": outcomes.len() })),
                    error: None,
                },
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "run" => {
            let Some(fn_name) = params.first().and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "run requires function name (e.g. fn::foo)");
            };
            let args = params
                .get(2)
                .or_else(|| params.get(1))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mut arg_names = Vec::new();
            let mut bindings = Vec::new();
            for (i, a) in args.iter().enumerate() {
                let pname = format!("a{}", i);
                arg_names.push(format!("${}", pname));
                bindings.push((pname, DbValue::from_json(&a)));
            }
            match execute_cluster_surql_with_auth(
                st,
                &session.ns,
                &session.database,
                &format!("RETURN {}({});", fn_name, arg_names.join(", ")),
                bindings,
                session.auth.clone(),
            )
            .await
            {
                Ok((outcomes, _)) => {
                    let first = outcomes
                        .into_iter()
                        .next()
                        .and_then(|o| o.result.into_iter().next())
                        .map(|v| v.to_json())
                        .unwrap_or(serde_json::Value::Null);
                    RpcResponse {
                        id,
                        result: Some(first),
                        error: None,
                    }
                }
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        other => rpc_err(
            id,
            -32601,
            format!("Unsupported cluster mutation method '{}'", other),
        ),
    }
}

// =============================================================================
// 2. Secondary Thin SSE Adapter over `OrderedLiveStream` (`/api/v1/db/live`)
// =============================================================================

/// `GET /api/v1/db/live?ns=...&db=...&table=...&since_commit_pos=...&max_events=...&timeout_ms=...`
///
/// Optional HTTP SSE compatibility adapter subscribing directly to the shared transport-independent
/// `OrderedLiveStream` core (zero duplicated WAL replay or deduplication logic).
#[handler]
pub async fn api_db_live_sse(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, _)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::ReadOnly, false, res).await
    else {
        return;
    };

    let ns = req
        .query::<String>("ns")
        .unwrap_or_else(|| principal.tenant_ns.clone().unwrap_or_else(default_ns));
    let db = req.query::<String>("db").unwrap_or_else(default_db);
    if !principal.auth_ctx.can_read(&ns, &db) {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": format!("IAM Violation: SSE live subscription denied for {}/{}", ns, db)
        })));
        return;
    }
    let table = req.query::<String>("table").unwrap_or_else(|| "*".to_string());
    let max_events = req.query::<usize>("max_events");
    let timeout_ms = req.query::<u64>("timeout_ms").unwrap_or(15_000).min(300_000);

    let since_token = req
        .headers()
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            req.query::<String>("since_commit_pos")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    let ordered = match OrderedLiveStream::open(&st, &ns, &db, &table, since_token.as_deref()).await
    {
        Ok(s) => s,
        Err((status, msg)) => {
            res.status_code(status);
            res.render(Json(serde_json::json!({ "error": msg })));
            return;
        }
    };

    res.headers_mut().insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    res.headers_mut().insert(
        HeaderName::from_static("cache-control"),
        HeaderValue::from_static("no-cache"),
    );
    res.headers_mut().insert(
        HeaderName::from_static("x-nexus-live-id"),
        HeaderValue::from_str(&ordered.live_id).unwrap_or_else(|_| HeaderValue::from_static("live")),
    );

    struct SseAdapterState {
        ordered: OrderedLiveStream,
        sent_count: usize,
        max_events: Option<usize>,
        deadline: tokio::time::Instant,
        sent_open: bool,
    }

    let init = SseAdapterState {
        ordered,
        sent_count: 0,
        max_events,
        deadline: tokio::time::Instant::now() + Duration::from_millis(timeout_ms),
        sent_open: false,
    };

    let stream = futures::stream::unfold(init, |mut s| async move {
        if !s.sent_open {
            s.sent_open = true;
            let chunk = format!(
                ": nexus-live-open live_id={} commit_pos={}\n\n",
                s.ordered.live_id,
                s.ordered.open_cursor.format_token()
            );
            return Some((Ok::<Bytes, std::io::Error>(Bytes::from(chunk)), s));
        }

        if let Some(limit) = s.max_events {
            if s.sent_count >= limit {
                return None;
            }
        }

        let ev = s.ordered.next_until(s.deadline).await?;
        s.sent_count += 1;
        let payload = serde_json::json!({
            "live_id": ev.live_id,
            "replay": ev.replay,
            "commit_pos": ev.commit_pos,
            "action": ev.action,
            "result": ev.result,
        });
        let frame = format!("id: {}\nevent: live\ndata: {}\n\n", ev.commit_pos, payload);
        Some((Ok(Bytes::from(frame)), s))
    });

    res.stream(stream);
}

// =============================================================================
// 3. Networked PostgreSQL v3 Wire Protocol Listener (`--pgwire-addr`)
// =============================================================================

/// Validate PG/MySQL plaintext wire listener bind policy (consistent with `UxGateway` / IO-C):
/// - Loopback binds (`127.0.0.1`, `::1`, `localhost`) are permitted by default.
/// - Non-loopback plaintext binds FAIL CLOSED unless BOTH `require_auth` (`--wire-require-auth`)
///   AND explicit plaintext opt-in (`allow_insecure_non_loopback`, i.e. `--dev-allow-insecure-http`)
///   are set.
#[cfg(any(feature = "db-pgwire", feature = "db-mysqlwire"))]
pub fn validate_wire_listener_bind(
    protocol: &str,
    addr: &str,
    require_auth: bool,
    allow_insecure_non_loopback: bool,
) -> anyhow::Result<()> {
    crate::ux::gateway::validate_bind_addr(addr, protocol).map_err(|e| anyhow::anyhow!(e))?;
    if !crate::ux::gateway::is_loopback_bind_addr(addr) {
        if !require_auth {
            anyhow::bail!(
                "Refusing to bind {} wire listener on non-loopback address '{}' without --wire-require-auth",
                protocol,
                addr
            );
        }
        if !allow_insecure_non_loopback {
            anyhow::bail!(
                "Refusing to bind plaintext {} wire listener on non-loopback address '{}' without explicit opt-in (--dev-allow-insecure-http); bind to loopback or tunnel over WireGuard",
                protocol,
                addr
            );
        }
    }
    Ok(())
}

#[cfg(feature = "db-pgwire")]
pub async fn spawn_pgwire_listener(
    addr: &str,
    st: Arc<DaemonState>,
    require_auth: bool,
    allow_insecure_non_loopback: bool,
) -> anyhow::Result<JoinHandle<()>> {
    validate_wire_listener_bind("pgwire", addr, require_auth, allow_insecure_non_loopback)?;
    let listener = TcpListener::bind(addr).await?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let st_conn = st.clone();
            tokio::spawn(async move {
                let _ = handle_pgwire_connection(stream, st_conn, require_auth).await;
            });
        }
    });
    Ok(handle)
}

#[cfg(feature = "db-pgwire")]
async fn handle_pgwire_connection(
    mut stream: TcpStream,
    st: Arc<DaemonState>,
    require_auth: bool,
) -> anyhow::Result<()> {
    use nexus_db::pgwire::{PgWireSession, StartupPacket};

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    // 1. Negotiate Startup (handling optional SSLRequest -> 'N').
    let mut session = loop {
        while let Some((consumed, pkt)) = PgWireSession::parse_startup_packet(&buf)? {
            buf.drain(..consumed);
            match pkt {
                StartupPacket::SslRequest => {
                    stream.write_all(b"N").await?;
                    stream.flush().await?;
                }
                StartupPacket::Startup {
                    user,
                    database,
                    ns,
                    ..
                } => {
                    let s = if require_auth {
                        PgWireSession::new_authenticated(st.nexus_db.clone(), ns, database, user)
                    } else {
                        PgWireSession::new(st.nexus_db.clone(), ns, database)
                    };
                    let resp = s.startup_response();
                    stream.write_all(&resp).await?;
                    stream.flush().await?;
                    return run_pgwire_message_loop(stream, st, s, buf).await;
                }
            }
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    #[allow(unreachable_code)]
    let _ = &mut session;
    Ok(())
}

#[cfg(feature = "db-pgwire")]
async fn run_pgwire_message_loop(
    mut stream: TcpStream,
    st: Arc<DaemonState>,
    mut session: nexus_db::pgwire::PgWireSession,
    mut buf: Vec<u8>,
) -> anyhow::Result<()> {
    use nexus_db::pgwire::{PgExecuteResolve, PgWireSession};

    let mut tmp = [0u8; 4096];
    loop {
        while let Some(frame) = PgWireSession::extract_next_frame(&mut buf)? {
            if frame.first().copied() == Some(b'X') {
                return Ok(());
            }
            // Intercept BOTH Simple Query ('Q') AND Extended Query Execute ('E') so ALL
            // statements (including prepared/parameterized mutations) route through shard-aware
            // cluster execution (`resolve_shard_for_namespace` + OpenRaft leader WAL replication)!
            if let Some(sql) = PgWireSession::extract_simple_query_sql(&frame) {
                if session.require_auth && !session.authenticated {
                    let resp = PgWireSession::encode_query_error_response(
                        "authentication required before executing queries",
                    );
                    stream.write_all(&resp).await?;
                    stream.flush().await?;
                    continue;
                }
                let resp = match execute_cluster_surql_with_auth(
                    &st,
                    &session.ns,
                    &session.database,
                    &sql,
                    vec![],
                    session.auth.clone(),
                )
                .await
                {
                    Ok((outcomes, _pos)) => {
                        let rows: Vec<DbValue> = outcomes
                            .into_iter()
                            .last()
                            .map(|o| o.result)
                            .unwrap_or_default();
                        PgWireSession::encode_query_result_response(&rows)
                    }
                    Err(e) => PgWireSession::encode_query_error_response(&e.to_string()),
                };
                stream.write_all(&resp).await?;
                stream.flush().await?;
            } else if let Some(exec_res) = session.resolve_execute_frame(&frame) {
                let resp = match exec_res {
                    PgExecuteResolve::Ready { sql, bindings } => {
                        match execute_cluster_surql_with_auth(
                            &st,
                            &session.ns,
                            &session.database,
                            &sql,
                            bindings,
                            session.auth.clone(),
                        )
                        .await
                        {
                            Ok((outcomes, _pos)) => {
                                let rows: Vec<DbValue> = outcomes
                                    .into_iter()
                                    .last()
                                    .map(|o| o.result)
                                    .unwrap_or_default();
                                PgWireSession::encode_extended_execute_result(&rows)
                            }
                            Err(e) => PgWireSession::encode_extended_error_response(&e.to_string()),
                        }
                    }
                    PgExecuteResolve::Error(msg) => {
                        PgWireSession::encode_extended_error_response(&msg)
                    }
                };
                stream.write_all(&resp).await?;
                stream.flush().await?;
            } else {
                if frame.first().copied() == Some(b'p') {
                    let _ = sync_follower_nexus_db_once(&st).await;
                }
                let resp = session.handle_frame(&frame)?;
                if !resp.is_empty() {
                    stream.write_all(&resp).await?;
                    stream.flush().await?;
                }
            }
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

// =============================================================================
// 4. Networked MySQL v10 Wire Protocol Listener (`--mysqlwire-addr`)
// =============================================================================

#[cfg(feature = "db-mysqlwire")]
pub async fn spawn_mysqlwire_listener(
    addr: &str,
    st: Arc<DaemonState>,
    require_auth: bool,
    allow_insecure_non_loopback: bool,
) -> anyhow::Result<JoinHandle<()>> {
    validate_wire_listener_bind("mysqlwire", addr, require_auth, allow_insecure_non_loopback)?;
    let listener = TcpListener::bind(addr).await?;
    let next_conn_id = Arc::new(std::sync::atomic::AtomicU32::new(1));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let st_conn = st.clone();
            let cid = next_conn_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::spawn(async move {
                let _ = handle_mysqlwire_connection(stream, st_conn, cid, require_auth).await;
            });
        }
    });
    Ok(handle)
}

#[cfg(feature = "db-mysqlwire")]
async fn handle_mysqlwire_connection(
    mut stream: TcpStream,
    st: Arc<DaemonState>,
    conn_id: u32,
    require_auth: bool,
) -> anyhow::Result<()> {
    use nexus_db::mysqlwire::{MySqlStmtExecuteResolve, MySqlWireSession};

    let mut session = if require_auth {
        MySqlWireSession::new_authenticated(st.nexus_db.clone(), "nexus", "main", conn_id)
    } else {
        let mut s = MySqlWireSession::new(st.nexus_db.clone(), "nexus", "main");
        s.connection_id = conn_id;
        s
    };

    // 1. Send initial MySQL HandshakeV10 server greeting.
    let greeting = session.handshake_greeting();
    stream.write_all(&greeting).await?;
    stream.flush().await?;

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut handshake_done = false;

    loop {
        while let Some((seq, payload)) = MySqlWireSession::extract_next_packet(&mut buf)? {
            if !handshake_done {
                let _ = sync_follower_nexus_db_once(&st).await;
                let reply = session.handle_handshake_response(seq, &payload)?;
                stream.write_all(&reply).await?;
                stream.flush().await?;
                handshake_done = true;
                if session.require_auth && !session.authenticated {
                    return Ok(());
                }
                continue;
            }

            if let Some(sql) = MySqlWireSession::extract_com_query_sql(&payload) {
                if session.require_auth && !session.authenticated {
                    let err_pkt = MySqlWireSession::encode_query_error_packet(
                        seq,
                        1045,
                        "28000",
                        "Authentication required",
                    );
                    stream.write_all(&err_pkt).await?;
                    stream.flush().await?;
                    continue;
                }
                if let Some(bootstrap_reply) = session.try_handle_driver_bootstrap_query(seq, &sql)
                {
                    stream.write_all(&bootstrap_reply).await?;
                    stream.flush().await?;
                    continue;
                }
                let reply = match execute_cluster_surql_with_auth(
                    &st,
                    &session.ns,
                    &session.database,
                    &sql,
                    vec![],
                    session.auth.clone(),
                )
                .await
                {
                    Ok((outcomes, _pos)) => {
                        let rows: Vec<DbValue> = outcomes
                            .into_iter()
                            .last()
                            .map(|o| o.result)
                            .unwrap_or_default();
                        MySqlWireSession::encode_query_result_packets(seq, &rows)
                    }
                    Err(e) => MySqlWireSession::encode_query_error_packet(
                        seq,
                        1064,
                        "42000",
                        &e.to_string(),
                    ),
                };
                stream.write_all(&reply).await?;
                stream.flush().await?;
            } else if let Some(stmt_res) = session.resolve_stmt_execute(&payload) {
                let reply = match stmt_res {
                    MySqlStmtExecuteResolve::Ready { sql, bindings } => {
                        match execute_cluster_surql_with_auth(
                            &st,
                            &session.ns,
                            &session.database,
                            &sql,
                            bindings,
                            session.auth.clone(),
                        )
                        .await
                        {
                            Ok((outcomes, _pos)) => {
                                let rows: Vec<DbValue> = outcomes
                                    .into_iter()
                                    .last()
                                    .map(|o| o.result)
                                    .unwrap_or_default();
                                MySqlWireSession::encode_query_result_packets(seq, &rows)
                            }
                            Err(e) => MySqlWireSession::encode_query_error_packet(
                                seq,
                                1064,
                                "42000",
                                &e.to_string(),
                            ),
                        }
                    }
                    MySqlStmtExecuteResolve::Error {
                        code,
                        sql_state,
                        msg,
                    } => MySqlWireSession::encode_query_error_packet(seq, code, sql_state, &msg),
                };
                stream.write_all(&reply).await?;
                stream.flush().await?;
            } else {
                let (should_close, reply) = session.handle_command(seq, &payload)?;
                if !reply.is_empty() {
                    stream.write_all(&reply).await?;
                    stream.flush().await?;
                }
                if should_close {
                    return Ok(());
                }
            }
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}
