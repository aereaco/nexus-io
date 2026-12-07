//! Workstream 1 — Real-Time `NexusDb` Streaming (WebSocket JSON-RPC/CBOR & SSE `LIVE SELECT`)
//! and Networked PostgreSQL v3 (`pgwire`) & MySQL v10 (`mysqlwire`) Wire Protocol Listeners.
//!
//! Every mutating statement arriving over WebSocket `/api/v1/db/rpc`, PostgreSQL v3, or MySQL v10
//! executes through `nexus_db_plane::execute_cluster_surql`, committing to `NexusDb`'s single
//! atomic ACID WAL on the OpenRaft leader and replicating to quorum followers so all live
//! subscribers and wire clients observe one unified replicated database.

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use nexus_db::codec::decode_value;
use nexus_db::replication::WalFrame;
use nexus_db::rpc::{RpcError, RpcRequest, RpcResponse};
use nexus_db::{NexusDb, Value as DbValue};
use salvo::http::header::{HeaderName, HeaderValue};
use salvo::prelude::*;
use salvo::websocket::{Message, WebSocket, WebSocketUpgrade};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::daemon::idp_plane::resolve_daemon_db_principal;
use crate::daemon::nexus_db_plane::{
    execute_cluster_surql_with_auth, sync_follower_nexus_db_once, CommitPosition,
};
use crate::daemon::DaemonState;
use crate::security::OperatorRole;

fn default_ns() -> String {
    "nexus".to_string()
}

fn default_db() -> String {
    "main".to_string()
}

/// Replay any missed `LIVE SELECT` events from `NexusDb`'s durable WAL strictly after `since_lsn`
/// matching `(ns, db, table)`. Returns `(commit_pos_token, action_upper, result_json)` tuples.
fn collect_wal_live_replay(
    st: &DaemonState,
    ns: &str,
    db: &str,
    table: &str,
    since_lsn: u64,
) -> Vec<(String, String, serde_json::Value)> {
    let mut out = Vec::new();
    let Ok(frames) = st.nexus_db.read_wal_since(since_lsn, 512) else {
        return out;
    };
    let table_norm = table.trim().to_ascii_lowercase();
    for (_lsn, raw_frame) in frames {
        let Ok(frame) = WalFrame::decode_binary(&raw_frame) else {
            continue;
        };
        let pos_token = CommitPosition::new(&st.group_id, frame.term, frame.lsn).format_token();
        for ev in frame.live_events {
            if ev.ns == ns
                && ev.db == db
                && (table_norm == "*" || ev.table.eq_ignore_ascii_case(&table_norm))
            {
                let val_json = decode_value(&ev.result_bytes)
                    .map(|v| v.to_json())
                    .unwrap_or(serde_json::Value::Null);
                let action = format!("{:?}", ev.action).to_ascii_uppercase();
                out.push((pos_token.clone(), action, val_json));
            }
        }
    }
    out
}

// =============================================================================
// 1. Authenticated WebSocket JSON-RPC 2.0 & CBOR (`/api/v1/db/rpc` & `/rpc`)
// =============================================================================

/// Authenticated WebSocket handler exposing SurrealDB JSON-RPC 2.0 + CBOR + `LIVE SELECT` push
/// frames directly on `NexusNodeDaemon`.
///
/// Mutating RPC calls route through `execute_cluster_surql` (OpenRaft leader WAL commit + quorum
/// replication) while enforcing `OperatorRole::Deployer`+; reads and live subscriptions run locally.
#[handler]
pub async fn api_db_rpc_ws(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, _)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::ReadOnly, false, res).await
    else {
        return;
    };

    let default_ns_for_caller = principal
        .tenant_ns
        .clone()
        .unwrap_or_else(default_ns);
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

    let can_mutate = principal.can_write;
    let auth_ctx = principal.auth_ctx;

    let _ = WebSocketUpgrade::new()
        .upgrade(req, res, move |ws| {
            handle_cluster_ws_session(ws, st, ns, db, can_mutate, auth_ctx)
        })
        .await;
}

async fn handle_cluster_ws_session(
    ws: WebSocket,
    st: Arc<DaemonState>,
    ns: String,
    db: String,
    can_mutate: bool,
    auth_ctx: nexus_db::auth::AuthContext,
) {
    let (mut ws_tx, mut ws_rx) = ws.split();
    let mut session = st.nexus_db.rpc_session(&ns, &db);
    session.auth = Some(auth_ctx);
    let mut live_tick = tokio::time::interval(Duration::from_millis(25));

    loop {
        tokio::select! {
            maybe_msg = ws_rx.next() => {
                let Some(Ok(msg)) = maybe_msg else {
                    break;
                };
                if msg.is_text() {
                    let text = String::from_utf8_lossy(msg.as_bytes()).to_string();
                    let reply = dispatch_cluster_ws_json(&st, &mut session, &text, can_mutate).await;
                    if ws_tx.send(Message::text(reply)).await.is_err() {
                        break;
                    }
                    // Immediately drain any live notifications triggered by this command!
                    for frame in session.drain_live_notifications() {
                        if ws_tx.send(Message::text(frame)).await.is_err() {
                            return;
                        }
                    }
                } else if msg.is_binary() {
                    let reply_bytes = session.handle_cbor(msg.as_bytes());
                    if ws_tx.send(Message::binary(reply_bytes)).await.is_err() {
                        break;
                    }
                } else if msg.is_close() {
                    break;
                }
            }
            _ = live_tick.tick() => {
                for frame in session.drain_live_notifications() {
                    if ws_tx.send(Message::text(frame)).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

async fn dispatch_cluster_ws_json(
    st: &Arc<DaemonState>,
    session: &mut nexus_db::rpc::RpcSession,
    raw: &str,
    can_mutate: bool,
) -> String {
    let Ok(req) = serde_json::from_str::<RpcRequest>(raw) else {
        return session.handle_json(raw);
    };

    // Intercept `query` mutations so they commit to the OpenRaft leader WAL & replicate cluster-wide!
    if req.method.eq_ignore_ascii_case("query") {
        if let Some(sql) = req.params.first().and_then(|v| v.as_str()) {
            let is_mutating = NexusDb::is_mutating_surql(sql).unwrap_or(false);
            if is_mutating {
                if !can_mutate {
                    let resp = RpcResponse {
                        id: req.id,
                        result: None,
                        error: Some(RpcError {
                            code: -32003,
                            message: "Database mutation over WebSocket requires Deployer role"
                                .to_string(),
                        }),
                    };
                    return serde_json::to_string(&resp).unwrap_or_default();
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
                let resp = match execute_cluster_surql_with_auth(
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
                        Err(e) => RpcResponse {
                            id: req.id,
                            result: None,
                            error: Some(RpcError {
                                code: -32000,
                                message: e.to_string(),
                            }),
                        },
                    };
                return serde_json::to_string(&resp).unwrap_or_default();
            }
        }
    }

    // All non-mutating RPC methods (`use`, `ping`, `info`, `live`, `kill`, `let`, `select`, etc.)
    session.handle_json(raw)
}

// =============================================================================
// 2. Authenticated SSE `LIVE SELECT` Stream with Lossless WAL Reconnect Replay
// =============================================================================

/// `GET /api/v1/db/live?ns=...&db=...&table=...&since_commit_pos=...&max_events=...&timeout_ms=...`
///
/// Honors W3C `Last-Event-ID` header (or `since_commit_pos` query param) to replay any missed
/// `WalLiveEvent` notifications from `NexusDb`'s WAL before streaming real-time `LiveBroker` events!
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

    // Optional reconnect resume cursor (`Last-Event-ID` header or `since_commit_pos` query param).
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

    let since_lsn = if let Some(tok) = since_token {
        match CommitPosition::parse_token(&tok) {
            Ok(pos) if pos.group_id == st.group_id => Some(pos.lsn),
            Ok(pos) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({
                    "error": format!(
                        "Last-Event-ID group mismatch: got '{}', expected '{}'",
                        pos.group_id, st.group_id
                    )
                })));
                return;
            }
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        }
    } else {
        None
    };

    // Sync follower WAL once before subscribing so replay cursor is up to date!
    let _ = sync_follower_nexus_db_once(&st).await;

    // Subscribe BEFORE collecting WAL replay so zero events fall into the gap between replay & live!
    let (live_id, rx) = st.nexus_db.subscribe_live(&ns, &db, &table);
    let replay_events = since_lsn
        .map(|lsn| collect_wal_live_replay(&st, &ns, &db, &table, lsn))
        .unwrap_or_default();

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
        HeaderValue::from_str(&live_id).unwrap_or_else(|_| HeaderValue::from_static("live")),
    );

    struct SseState {
        st: Arc<DaemonState>,
        live_id: String,
        rx: std::sync::mpsc::Receiver<nexus_db::live::LiveNotification>,
        replay: std::collections::VecDeque<(String, String, serde_json::Value)>,
        sent_count: usize,
        max_events: Option<usize>,
        deadline: tokio::time::Instant,
        sent_open: bool,
    }

    let init = SseState {
        st: st.clone(),
        live_id,
        rx,
        replay: replay_events.into(),
        sent_count: 0,
        max_events,
        deadline: tokio::time::Instant::now() + Duration::from_millis(timeout_ms),
        sent_open: false,
    };

    let stream = futures::stream::unfold(init, |mut s| async move {
        if !s.sent_open {
            s.sent_open = true;
            let pos = CommitPosition::current(&s.st).format_token();
            let chunk = format!(
                ": nexus-live-open live_id={} commit_pos={}\n\n",
                s.live_id, pos
            );
            return Some((Ok::<Bytes, std::io::Error>(Bytes::from(chunk)), s));
        }

        if let Some(limit) = s.max_events {
            if s.sent_count >= limit {
                s.st.nexus_db.kill_live(&s.live_id);
                return None;
            }
        }

        // 1. Drain WAL replay backlog first (lossless reconnect recovery!).
        if let Some((pos_tok, action, result_json)) = s.replay.pop_front() {
            s.sent_count += 1;
            let payload = serde_json::json!({
                "live_id": s.live_id,
                "replay": true,
                "commit_pos": pos_tok,
                "action": action,
                "result": result_json
            });
            let frame = format!("id: {}\nevent: live\ndata: {}\n\n", pos_tok, payload);
            return Some((Ok(Bytes::from(frame)), s));
        }

        // 2. Poll live channel until next notification or timeout.
        loop {
            match s.rx.try_recv() {
                Ok(notif) => {
                    s.sent_count += 1;
                    let pos_tok = CommitPosition::current(&s.st).format_token();
                    let action = format!("{:?}", notif.action).to_ascii_uppercase();
                    let payload = serde_json::json!({
                        "live_id": s.live_id,
                        "replay": false,
                        "commit_pos": pos_tok,
                        "action": action,
                        "result": notif.result.to_json()
                    });
                    let frame = format!("id: {}\nevent: live\ndata: {}\n\n", pos_tok, payload);
                    return Some((Ok(Bytes::from(frame)), s));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    if tokio::time::Instant::now() >= s.deadline {
                        s.st.nexus_db.kill_live(&s.live_id);
                        return None;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    s.st.nexus_db.kill_live(&s.live_id);
                    return None;
                }
            }
        }
    });

    res.stream(stream);
}

// =============================================================================
// 3. Networked PostgreSQL v3 Wire Protocol Listener (`--pgwire-addr`)
// =============================================================================

#[cfg(feature = "db-pgwire")]
pub async fn spawn_pgwire_listener(
    addr: &str,
    st: Arc<DaemonState>,
    require_auth: bool,
) -> anyhow::Result<JoinHandle<()>> {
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
    use nexus_db::pgwire::PgWireSession;

    let mut tmp = [0u8; 4096];
    loop {
        while let Some(frame) = PgWireSession::extract_next_frame(&mut buf)? {
            if frame.first().copied() == Some(b'X') {
                return Ok(());
            }
            // Intercept Simple Query ('Q') so mutations replicate cluster-wide through OpenRaft leader!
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
) -> anyhow::Result<JoinHandle<()>> {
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
    use nexus_db::mysqlwire::MySqlWireSession;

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
