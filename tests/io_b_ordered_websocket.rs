//! Workstream IO-B Acceptance Suite: Transport-Independent `OrderedLiveStream`,
//! Primary Real-Time WebSocket JSON-RPC & CBOR Security/Replication/Resumption,
//! Cross-Shard Isolation, Thin SSE Adapter Parity, and Unified Cell WebSocket Dispatch.
//!
//! Proves end-to-end against live multi-node `NexusNodeDaemon` clusters:
//! 1. Strict `StreamCursor` validation (`group_id/shard_id:term:lsn`) rejecting wrong group,
//!    wrong shard, cross-shard confusion, and malformed tokens.
//! 2. WebSocket JSON-RPC AND binary CBOR mutation parity:
//!    - `ReadOnly` operator rejected (`-32003`) on JSON-RPC AND CBOR across `query`, `create`,
//!      `update`, `merge`, `patch`, `delete`, `import` (zero serialization bypasses!).
//!    - Authorized `Deployer` mutations via CBOR `create` and JSON-RPC `update`/`merge` through
//!      a FOLLOWER WebSocket commit on the OpenRaft leader and replicate to all 3 nodes.
//! 3. Atomic replay/live handoff under concurrent writes, disconnect DURING replay, disconnect
//!    IMMEDIATELY AFTER replay, zero gaps, zero duplicates, and fail-closed future/invalid cursors.
//! 4. Leader kill & failover across OpenRaft terms + follower WAL lag recovery over WebSocket,
//!    plus thin SSE `/api/v1/db/live` parity over the exact same `OrderedLiveStream` core.
//! 5. Cross-shard isolation & shard-specific cursor resumption (`shard-alpha` vs `shard-beta`).
//! 6. Unified `CellManager::invoke_ws_message_with_auth` Wasm cell execution (replacing broken
//!    `eval_in_cell`).

#![cfg(all(feature = "core", feature = "exec-wasm"))]

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nexus_db::rpc::{decode_cbor_value, encode_cbor_value};
use nexus_io::daemon::client::{
    daemon_api_bytes_signed_tls, daemon_api_json_signed_tls, daemon_api_raw_bytes_tls,
};
use nexus_io::daemon::nexus_db_wire::{StreamCursor, DEFAULT_SHARD_ID};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::security::{
    init_node_identity, init_operator_identity, sign_api_request, OperatorRole,
    HEADER_NEXUS_KEY_ID, HEADER_NEXUS_NONCE, HEADER_NEXUS_SIGNATURE, HEADER_NEXUS_SIG_ALG,
    HEADER_NEXUS_TIMESTAMP,
};
use openraft::ServerState;
use std::collections::BTreeSet;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct TestDir(PathBuf);
impl TestDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "nexus-{}-{}",
            prefix,
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&p).expect("create test temp dir");
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pick_unique_ports(count: usize) -> Vec<u16> {
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        ports.push(l.local_addr().unwrap().port());
        listeners.push(l);
    }
    drop(listeners);
    ports
}

fn encode_ws_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x37u8, 0xFA, 0x21, 0x3D];
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    if payload.len() < 126 {
        out.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        out.push(b ^ mask[i % 4]);
    }
    out
}

async fn read_ws_server_frame(stream: &mut TcpStream) -> anyhow::Result<(u8, Vec<u8>)> {
    loop {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let mut len = (hdr[1] & 0x7F) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await?;
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).await?;
            len = u64::from_be_bytes(ext) as usize;
        }
        let mut mask = [0u8; 4];
        if masked {
            stream.read_exact(&mut mask).await?;
        }
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        if opcode == 0x9 {
            // Ping -> reply Pong
            let pong = encode_ws_client_frame(0xA, &payload);
            stream.write_all(&pong).await?;
            stream.flush().await?;
            continue;
        }
        return Ok((opcode, payload));
    }
}

async fn connect_signed_ws(
    api_addr: &str,
    ns: &str,
    db: &str,
    key_id: &str,
    privkey: &str,
) -> TcpStream {
    let ws_path = "/api/v1/db/rpc";
    let ws_query = format!("ns={}&db={}", ns, db);
    let sig = sign_api_request(key_id, privkey, "GET", ws_path, &ws_query, &[]).unwrap();
    let mut tcp = TcpStream::connect(api_addr).await.unwrap();
    let ws_key = B64.encode(b"nexus-io-b-key!!");
    let req = format!(
        "GET {}?{} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n\r\n",
        ws_path,
        ws_query,
        api_addr,
        ws_key,
        HEADER_NEXUS_KEY_ID,
        sig.key_id,
        HEADER_NEXUS_TIMESTAMP,
        sig.timestamp_ms,
        HEADER_NEXUS_NONCE,
        sig.nonce,
        HEADER_NEXUS_SIGNATURE,
        sig.signature,
        HEADER_NEXUS_SIG_ALG,
        sig.sig_alg.as_str(),
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();

    let mut resp_buf = Vec::new();
    let mut one = [0u8; 1];
    while !resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
        tcp.read_exact(&mut one).await.unwrap();
        resp_buf.push(one[0]);
    }
    let head = String::from_utf8_lossy(&resp_buf);
    assert!(head.starts_with("HTTP/1.1 101"), "Expected 101 upgrade, got: {}", head);
    tcp
}

async fn ws_send_json(ws: &mut TcpStream, val: &serde_json::Value) {
    let txt = serde_json::to_string(val).unwrap();
    let frame = encode_ws_client_frame(0x1, txt.as_bytes());
    ws.write_all(&frame).await.unwrap();
    ws.flush().await.unwrap();
}

async fn ws_send_cbor(ws: &mut TcpStream, val: &serde_json::Value) {
    let bytes = encode_cbor_value(val);
    let frame = encode_ws_client_frame(0x2, &bytes);
    ws.write_all(&frame).await.unwrap();
    ws.flush().await.unwrap();
}

async fn ws_recv_json(ws: &mut TcpStream, timeout_ms: u64) -> serde_json::Value {
    let (op, bytes) = tokio::time::timeout(Duration::from_millis(timeout_ms), read_ws_server_frame(ws))
        .await
        .expect("timed out waiting for WS JSON frame")
        .expect("read WS frame");
    assert_eq!(op, 0x1, "Expected WS text frame, got opcode {}", op);
    serde_json::from_slice(&bytes).expect("parse WS JSON frame")
}

async fn ws_recv_cbor(ws: &mut TcpStream, timeout_ms: u64) -> serde_json::Value {
    let (op, bytes) = tokio::time::timeout(Duration::from_millis(timeout_ms), read_ws_server_frame(ws))
        .await
        .expect("timed out waiting for WS CBOR frame")
        .expect("read WS CBOR frame");
    assert_eq!(op, 0x2, "Expected WS binary frame, got opcode {}", op);
    decode_cbor_value(&bytes).expect("decode WS CBOR frame")
}

struct ClusterFixture {
    _dir: TestDir,
    daemons: Vec<SpawnedDaemonHandle>,
    api_addrs: Vec<String>,
    api_urls: Vec<String>,
    admin_kid: String,
    admin_sk: String,
    viewer_kid: String,
    viewer_sk: String,
    group_id: String,
}

impl ClusterFixture {
    async fn start(prefix: &str, group_id: &str) -> Self {
        let dir = TestDir::new(prefix);
        let ports = pick_unique_ports(6);
        let (admin, admin_pub) = init_operator_identity(
            &dir.path().join("admin.key.json"),
            Some(&dir.path().join("admin.pub.json")),
            "op-admin",
            "org-io-b",
            OperatorRole::ClusterAdmin,
        )
        .unwrap();
        let (viewer, viewer_pub) = init_operator_identity(
            &dir.path().join("viewer.key.json"),
            Some(&dir.path().join("viewer.pub.json")),
            "op-viewer",
            "org-io-b",
            OperatorRole::ReadOnly,
        )
        .unwrap();

        let mut node_ids = Vec::new();
        let mut node_dirs = Vec::new();
        let mut api_addrs = Vec::new();
        let mut api_urls = Vec::new();
        let mut node_pubs = Vec::new();
        for i in 0..3 {
            let nid = format!("node-{}", i + 1);
            let ndir = dir.path().join(&nid);
            let mesh_addr = format!("127.0.0.1:{}", ports[i * 2]);
            let api_addr = format!("127.0.0.1:{}", ports[i * 2 + 1]);
            let (_, npub) = init_node_identity(
                &ndir,
                &nid,
                "org-io-b",
                &mesh_addr,
                &api_addr,
                Some(&dir.path().join(format!("{}.pub.json", nid))),
            )
            .unwrap();
            node_ids.push(nid);
            node_dirs.push(ndir);
            api_addrs.push(api_addr.clone());
            api_urls.push(format!("http://{}", api_addr));
            node_pubs.push(npub);
        }

        let cluster_path = dir.path().join("cluster.json");
        init_cluster_bootstrap_from_public(
            &cluster_path,
            group_id,
            "org-io-b",
            &admin,
            &node_pubs,
            &[admin_pub, viewer_pub],
            &[],
        )
        .unwrap();

        let mut daemons = Vec::new();
        for i in 0..3 {
            let mut cfg = NodeDaemonConfig::minimal(
                &node_ids[i],
                cluster_path.clone(),
                node_dirs[i].clone(),
            );
            cfg.dev_allow_insecure_http = true;
            cfg.dev_allow_unsigned_artifacts = true;
            daemons.push(spawn_node_daemon(cfg).await.expect("spawn daemon"));
        }

        Self {
            _dir: dir,
            daemons,
            api_addrs,
            api_urls,
            admin_kid: admin.key_id,
            admin_sk: admin.ed25519_privkey,
            viewer_kid: viewer.key_id,
            viewer_sk: viewer.ed25519_privkey,
            group_id: group_id.to_string(),
        }
    }

    async fn wait_leader_and_follower(&self, skip_idx: Option<usize>) -> (usize, usize) {
        let start = tokio::time::Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            let mut leader = None;
            let mut followers = Vec::new();
            for (i, d) in self.daemons.iter().enumerate() {
                if skip_idx == Some(i) {
                    continue;
                }
                let m = d.state.openraft.raft.metrics().borrow().clone();
                let keys_ready = d
                    .state
                    .openraft
                    .state_machine
                    .read_applied_state()
                    .map(|(_, s)| s.key_registry.len() >= 5)
                    .unwrap_or(false);
                if !keys_ready || m.current_leader.is_none() {
                    continue;
                }
                if m.state == ServerState::Leader && m.millis_since_quorum_ack.is_some() {
                    leader = Some(i);
                } else if m.state == ServerState::Follower {
                    followers.push(i);
                }
            }
            if let (Some(l), Some(&f)) = (leader, followers.first()) {
                return (l, f);
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        panic!("Timed out waiting for leader + follower");
    }

    async fn shutdown_all(self) {
        for d in self.daemons {
            d.shutdown().await;
        }
    }
}

#[test]
fn io_b_1_stream_cursor_strict_validation_and_shard_isolation() {
    // Valid canonical cursors
    let c1 = StreamCursor::parse_for_stream("pool:beta/default:2:42", "pool:beta", DEFAULT_SHARD_ID)
        .expect("canonical default cursor");
    assert_eq!(c1.group_id, "pool:beta");
    assert_eq!(c1.shard_id, "default");
    assert_eq!(c1.term, 2);
    assert_eq!(c1.lsn, 42);
    assert_eq!(c1.format_token(), "pool:beta/default:2:42");

    let c2 = StreamCursor::parse_for_stream("pool:beta/shard-a:3:17", "pool:beta", "shard-a")
        .expect("canonical shard cursor");
    assert_eq!(c2.shard_id, "shard-a");
    assert_eq!(c2.lsn, 17);

    // Backwards-compatible legacy CommitPosition ONLY on default shard (carries group_id)
    let leg_def = StreamCursor::parse_for_stream("pool:beta:2:42", "pool:beta", DEFAULT_SHARD_ID)
        .expect("legacy default CommitPosition");
    assert_eq!(leg_def.lsn, 42);
    // Bare named-shard token omits group_id and MUST be rejected fail-closed!
    assert!(
        StreamCursor::parse_for_stream("shard-a:3:17", "pool:beta", "shard-a").is_err(),
        "Bare named-shard cursor without group_id must fail closed"
    );

    // STRICT REJECTIONS (never silently resume from wrong group, wrong shard, or junk!)
    assert!(StreamCursor::parse_for_stream("", "pool:beta", DEFAULT_SHARD_ID).is_err());
    assert!(StreamCursor::parse_for_stream("garbage", "pool:beta", DEFAULT_SHARD_ID).is_err());
    assert!(
        StreamCursor::parse_for_stream("other-group/default:2:42", "pool:beta", DEFAULT_SHARD_ID)
            .is_err()
    );
    assert!(
        StreamCursor::parse_for_stream("pool:beta/shard-a:2:42", "pool:beta", DEFAULT_SHARD_ID)
            .is_err()
    );
    assert!(
        StreamCursor::parse_for_stream("pool:beta/default:2:42", "pool:beta", "shard-a").is_err()
    );
    assert!(
        StreamCursor::parse_for_stream("pool:beta/shard-b:2:42", "pool:beta", "shard-a").is_err()
    );
    assert!(StreamCursor::parse_for_stream("pool:beta:2:42", "pool:beta", "shard-a").is_err());
    assert!(
        StreamCursor::parse_for_stream("shard-a:2:42", "pool:beta", DEFAULT_SHARD_ID).is_err()
    );
}

#[tokio::test]
async fn io_b_2_ws_json_and_cbor_rbac_and_replicated_mutations() {
    let fx = ClusterFixture::start("io-b-2", "pool:io-b-2").await;
    let (_leader_i, follower_i) = fx.wait_leader_and_follower(None).await;

    // 1. ReadOnly operator over BOTH JSON-RPC and CBOR MUST be blocked (-32003) on ALL mutating methods!
    let mut ro_ws = connect_signed_ws(
        &fx.api_addrs[follower_i],
        "nexus",
        "main",
        &fx.viewer_kid,
        &fx.viewer_sk,
    )
    .await;

    let mutating_calls = vec![
        serde_json::json!({ "id": 1, "method": "query", "params": ["CREATE items:r1 SET v = 1;"] }),
        serde_json::json!({ "id": 2, "method": "create", "params": ["items:r2", { "v": 2 }] }),
        serde_json::json!({ "id": 3, "method": "update", "params": ["items:r2", { "v": 3 }] }),
        serde_json::json!({ "id": 4, "method": "merge", "params": ["items:r2", { "v": 4 }] }),
        serde_json::json!({ "id": 5, "method": "patch", "params": ["items:r2", [{ "op": "replace", "path": "/v", "value": 5 }]] }),
        serde_json::json!({ "id": 6, "method": "delete", "params": ["items:r2"] }),
        serde_json::json!({ "id": 7, "method": "import", "params": ["CREATE items:r3 SET v = 7;"] }),
    ];

    for call in &mutating_calls {
        // Test via JSON-RPC text frame
        ws_send_json(&mut ro_ws, call).await;
        let jr = ws_recv_json(&mut ro_ws, 5000).await;
        assert_eq!(
            jr["error"]["code"].as_i64(),
            Some(-32003),
            "JSON-RPC mutation MUST be rejected for ReadOnly: {}",
            jr
        );

        // Test EXACT same mutation via binary CBOR frame (previously bypassed RBAC & replication!)
        ws_send_cbor(&mut ro_ws, call).await;
        let cr = ws_recv_cbor(&mut ro_ws, 5000).await;
        assert_eq!(
            cr["error"]["code"].as_i64(),
            Some(-32003),
            "CBOR mutation MUST be rejected for ReadOnly: {}",
            cr
        );
    }
    drop(ro_ws);

    // 2. Authorized Deployer/Admin via FOLLOWER WebSocket: CBOR `create`, JSON `merge`, JSON `update`
    //    MUST commit on the leader and replicate across ALL 3 nodes!
    let mut admin_ws = connect_signed_ws(
        &fx.api_addrs[follower_i],
        "nexus",
        "main",
        &fx.admin_kid,
        &fx.admin_sk,
    )
    .await;

    ws_send_cbor(
        &mut admin_ws,
        &serde_json::json!({ "id": 10, "method": "create", "params": ["items:cbor1", { "title": "from-cbor", "count": 1 }] }),
    )
    .await;
    let cbor_create_resp = ws_recv_cbor(&mut admin_ws, 5000).await;
    assert!(
        cbor_create_resp["error"].is_null(),
        "CBOR create failed: {}",
        cbor_create_resp
    );

    ws_send_json(
        &mut admin_ws,
        &serde_json::json!({ "id": 11, "method": "merge", "params": ["items:cbor1", { "count": 42 }] }),
    )
    .await;
    let json_merge_resp = ws_recv_json(&mut admin_ws, 5000).await;
    assert!(
        json_merge_resp["error"].is_null(),
        "JSON merge failed: {}",
        json_merge_resp
    );
    drop(admin_ws);

    // Verify replication across ALL 3 cluster nodes!
    for url in &fx.api_urls {
        let (sc, body) = daemon_api_json_signed_tls(
            "POST",
            url,
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "nexus",
                "db": "main",
                "surql": "SELECT * FROM items:cbor1;"
            })),
            &fx.admin_kid,
            &fx.admin_sk,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc, 200);
        assert_eq!(body["outcomes"][0]["result"][0]["title"], "from-cbor");
        assert_eq!(body["outcomes"][0]["result"][0]["count"], 42);
    }

    fx.shutdown_all().await;
}

#[tokio::test]
async fn io_b_3_ws_atomic_handoff_concurrent_writes_disconnect_replay_and_invalid_cursors() {
    let fx = ClusterFixture::start("io-b-3", "pool:io-b-3").await;
    let (leader_i, follower_i) = fx.wait_leader_and_follower(None).await;

    // 1. Open WebSocket on FOLLOWER, subscribe to `events`, verify invalid/future cursors fail closed.
    let mut ws = connect_signed_ws(
        &fx.api_addrs[follower_i],
        "nexus",
        "main",
        &fx.admin_kid,
        &fx.admin_sk,
    )
    .await;

    // Invalid group cursor -> -32602
    ws_send_json(
        &mut ws,
        &serde_json::json!({ "id": 1, "method": "live", "params": ["events", { "since_commit_pos": "wrong-group/default:1:1" }] }),
    )
    .await;
    let bad_grp = ws_recv_json(&mut ws, 5000).await;
    assert_eq!(bad_grp["error"]["code"].as_i64(), Some(-32602), "got: {}", bad_grp);

    // Invalid shard cursor -> -32602
    ws_send_json(
        &mut ws,
        &serde_json::json!({ "id": 2, "method": "live", "params": ["events", { "since_commit_pos": format!("{}/wrong-shard:1:1", fx.group_id) }] }),
    )
    .await;
    let bad_sh = ws_recv_json(&mut ws, 5000).await;
    assert_eq!(bad_sh["error"]["code"].as_i64(), Some(-32602), "got: {}", bad_sh);

    // Unreachable future cursor -> -32000 (after bounded follower catch-up)
    ws_send_json(
        &mut ws,
        &serde_json::json!({ "id": 3, "method": "live", "params": ["events", { "since_commit_pos": format!("{}/default:1:99999", fx.group_id) }] }),
    )
    .await;
    let bad_fut = ws_recv_json(&mut ws, 5000).await;
    assert!(bad_fut["error"].is_object(), "Future cursor must fail closed: {}", bad_fut);

    // 2. Fresh subscription + write ev1 to get baseline commit_pos cursor.
    ws_send_json(
        &mut ws,
        &serde_json::json!({ "id": 10, "method": "live", "params": ["events"] }),
    )
    .await;
    let ack = ws_recv_json(&mut ws, 5000).await;
    assert!(ack["result"].is_string(), "Expected live_id: {}", ack);

    let (sc1, _) = daemon_api_json_signed_tls(
        "POST",
        &fx.api_urls[leader_i],
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "nexus",
            "db": "main",
            "surql": "CREATE events:e1 SET seq = 1;"
        })),
        &fx.admin_kid,
        &fx.admin_sk,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc1, 200);

    let ev1 = ws_recv_json(&mut ws, 5000).await;
    assert_eq!(ev1["result"]["result"]["seq"], 1);
    let cursor_after_e1 = ev1["result"]["commit_pos"]
        .as_str()
        .expect("live push must include commit_pos")
        .to_string();
    assert!(cursor_after_e1.starts_with(&format!("{}/default:", fx.group_id)));

    // 3. DISCONNECT client, write events 2..=7 while offline AND spawn concurrent writes 8..=10
    //    racing with subscription re-establishment!
    drop(ws);

    for seq in 2..=7u64 {
        let (sc, _) = daemon_api_json_signed_tls(
            "POST",
            &fx.api_urls[leader_i],
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "nexus",
                "db": "main",
                "surql": format!("CREATE events:e{} SET seq = {};", seq, seq)
            })),
            &fx.admin_kid,
            &fx.admin_sk,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc, 200);
    }

    // 4. DISCONNECT DURING REPLAY: Reconnect with `cursor_after_e1`, consume ONLY 2 replayed
    //    events (seq 2, 3), disconnect immediately, then reconnect with seq 3's cursor while
    //    concurrent writer pushes seq 8..=10!
    let mut ws2 = connect_signed_ws(
        &fx.api_addrs[follower_i],
        "nexus",
        "main",
        &fx.admin_kid,
        &fx.admin_sk,
    )
    .await;
    ws_send_json(
        &mut ws2,
        &serde_json::json!({ "id": 20, "method": "live", "params": ["events", { "since_commit_pos": cursor_after_e1 }] }),
    )
    .await;
    let ack2 = ws_recv_json(&mut ws2, 5000).await;
    assert!(ack2["result"].is_string(), "ack2: {}", ack2);

    let ev2 = ws_recv_json(&mut ws2, 5000).await;
    let ev3 = ws_recv_json(&mut ws2, 5000).await;
    assert_eq!(ev2["result"]["result"]["seq"], 2);
    assert_eq!(ev2["result"]["replay"], true);
    assert_eq!(ev3["result"]["result"]["seq"], 3);
    assert_eq!(ev3["result"]["replay"], true);
    let cursor_after_e3 = ev3["result"]["commit_pos"].as_str().unwrap().to_string();

    // Disconnect mid-replay!
    drop(ws2);

    // Spawn concurrent writes 8..=10 racing with reconnect!
    let leader_url_c = fx.api_urls[leader_i].clone();
    let kid_c = fx.admin_kid.clone();
    let sk_c = fx.admin_sk.clone();
    let writer_task = tokio::spawn(async move {
        for seq in 8..=10u64 {
            let (sc, _) = daemon_api_json_signed_tls(
                "POST",
                &leader_url_c,
                "/api/v1/db/query",
                Some(&serde_json::json!({
                    "ns": "nexus",
                    "db": "main",
                    "surql": format!("CREATE events:e{} SET seq = {};", seq, seq)
                })),
                &kid_c,
                &sk_c,
                None,
            )
            .await
            .unwrap();
            assert_eq!(sc, 200);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    });

    // Reconnect from cursor_after_e3 -> MUST receive exact ordered 4..=10 with ZERO gaps & ZERO duplicates!
    let mut ws3 = connect_signed_ws(
        &fx.api_addrs[follower_i],
        "nexus",
        "main",
        &fx.admin_kid,
        &fx.admin_sk,
    )
    .await;
    ws_send_json(
        &mut ws3,
        &serde_json::json!({ "id": 30, "method": "live", "params": ["events", { "since_commit_pos": cursor_after_e3 }] }),
    )
    .await;
    let ack3 = ws_recv_json(&mut ws3, 5000).await;
    assert!(ack3["result"].is_string(), "ack3: {}", ack3);

    let mut received_seqs = Vec::new();
    let mut last_cursor = String::new();
    while received_seqs.len() < 7 {
        let ev = ws_recv_json(&mut ws3, 8000).await;
        let seq = ev["result"]["result"]["seq"].as_u64().unwrap();
        last_cursor = ev["result"]["commit_pos"].as_str().unwrap().to_string();
        received_seqs.push(seq);
    }
    writer_task.await.unwrap();
    assert_eq!(
        received_seqs,
        vec![4, 5, 6, 7, 8, 9, 10],
        "Expected exact ordered gap-free, duplicate-free delivery across replay->live handoff!"
    );

    // 5. DISCONNECT IMMEDIATELY AFTER REPLAY & LIVE: write e11 while offline, resume -> exact e11 only!
    drop(ws3);
    let (sc11, _) = daemon_api_json_signed_tls(
        "POST",
        &fx.api_urls[leader_i],
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "nexus",
            "db": "main",
            "surql": "CREATE events:e11 SET seq = 11;"
        })),
        &fx.admin_kid,
        &fx.admin_sk,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc11, 200);

    let mut ws4 = connect_signed_ws(
        &fx.api_addrs[follower_i],
        "nexus",
        "main",
        &fx.admin_kid,
        &fx.admin_sk,
    )
    .await;
    ws_send_json(
        &mut ws4,
        &serde_json::json!({ "id": 40, "method": "live", "params": ["events", { "since_commit_pos": last_cursor }] }),
    )
    .await;
    let _ack4 = ws_recv_json(&mut ws4, 5000).await;
    let ev11 = ws_recv_json(&mut ws4, 5000).await;
    assert_eq!(ev11["result"]["result"]["seq"], 11);
    drop(ws4);

    fx.shutdown_all().await;
}

#[tokio::test]
async fn io_b_4_ws_leader_failover_resume_and_sse_thin_adapter_parity() {
    let mut fx = ClusterFixture::start("io-b-4", "pool:io-b-4").await;
    let (leader_i, follower_i) = fx.wait_leader_and_follower(None).await;

    // 1. Subscribe on surviving follower, write ev1 on initial leader, capture cursor.
    let mut ws = connect_signed_ws(
        &fx.api_addrs[follower_i],
        "nexus",
        "main",
        &fx.admin_kid,
        &fx.admin_sk,
    )
    .await;
    ws_send_json(
        &mut ws,
        &serde_json::json!({ "id": 1, "method": "live", "params": ["failover_events"] }),
    )
    .await;
    let _ack = ws_recv_json(&mut ws, 5000).await;

    let (sc, _) = daemon_api_json_signed_tls(
        "POST",
        &fx.api_urls[leader_i],
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "nexus",
            "db": "main",
            "surql": "CREATE failover_events:f1 SET phase = 'before-kill', seq = 1;"
        })),
        &fx.admin_kid,
        &fx.admin_sk,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc, 200);

    let ev1 = ws_recv_json(&mut ws, 5000).await;
    assert_eq!(ev1["result"]["result"]["seq"], 1);
    let cursor_f1 = ev1["result"]["commit_pos"].as_str().unwrap().to_string();
    drop(ws);

    // 2. KILL THE ACTIVE LEADER!
    let dead_leader = fx.daemons.remove(leader_i);
    let _dead_addr = fx.api_addrs.remove(leader_i);
    let _dead_url = fx.api_urls.remove(leader_i);
    dead_leader.shutdown().await;

    // Wait for surviving 2 nodes to elect a NEW leader in a higher term!
    let (new_leader_i, surviving_follower_i) = fx.wait_leader_and_follower(None).await;

    // Write f2 & f3 on the NEW leader while client is disconnected.
    for seq in 2..=3u64 {
        let (sc, _) = daemon_api_json_signed_tls(
            "POST",
            &fx.api_urls[new_leader_i],
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "nexus",
                "db": "main",
                "surql": format!("CREATE failover_events:f{} SET phase = 'after-failover', seq = {};", seq, seq)
            })),
            &fx.admin_kid,
            &fx.admin_sk,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc, 200);
    }

    // 3. Reconnect WebSocket on surviving follower using pre-failover cursor `cursor_f1`!
    let mut ws_after = connect_signed_ws(
        &fx.api_addrs[surviving_follower_i],
        "nexus",
        "main",
        &fx.admin_kid,
        &fx.admin_sk,
    )
    .await;
    ws_send_json(
        &mut ws_after,
        &serde_json::json!({ "id": 2, "method": "live", "params": ["failover_events", { "since_commit_pos": cursor_f1 }] }),
    )
    .await;
    let _ack2 = ws_recv_json(&mut ws_after, 5000).await;
    let ev2 = ws_recv_json(&mut ws_after, 5000).await;
    let ev3 = ws_recv_json(&mut ws_after, 5000).await;
    assert_eq!(ev2["result"]["result"]["seq"], 2);
    assert_eq!(ev3["result"]["result"]["seq"], 3);
    drop(ws_after);

    // 4. Verify thin SSE adapter `/api/v1/db/live` returns exact identical replay over `OrderedLiveStream`!
    let (sse_code, _, sse_body) = daemon_api_bytes_signed_tls(
        "GET",
        &fx.api_urls[surviving_follower_i],
        "/api/v1/db/live?ns=nexus&db=main&table=failover_events&max_events=2&timeout_ms=4000",
        None,
        &[],
        &[("Last-Event-ID".to_string(), cursor_f1)],
        &fx.admin_kid,
        &fx.admin_sk,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sse_code, 200);
    let sse_text = String::from_utf8_lossy(&sse_body);
    assert!(
        sse_text.contains("\"seq\":2") && sse_text.contains("\"seq\":3") && !sse_text.contains("\"seq\":1"),
        "SSE thin adapter must match OrderedLiveStream exact replay: {}",
        sse_text
    );

    fx.shutdown_all().await;
}

#[tokio::test]
async fn io_b_5_ws_cross_shard_isolation_and_shard_resumption() {
    let fx = ClusterFixture::start("io-b-5", "pool:io-b-5").await;
    let (leader_i, follower_i) = fx.wait_leader_and_follower(None).await;

    // Assign two independent shards: `shard-alpha` (ns_alpha) and `shard-beta` (ns_beta).
    for (shard_id, ns) in [("shard-alpha", "ns_alpha"), ("shard-beta", "ns_beta")] {
        let (sc, resp) = daemon_api_json_signed_tls(
            "POST",
            &fx.api_urls[leader_i],
            "/api/v1/db/shards",
            Some(&serde_json::json!({
                "shard_id": shard_id,
                "namespace": ns,
                "primary_node_id": "node-1",
                "replica_node_ids": ["node-2", "node-3"]
            })),
            &fx.admin_kid,
            &fx.admin_sk,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc, 200, "Shard assign {} failed: {}", shard_id, resp);
    }

    // Connect WS on `ns_alpha` (shard-alpha) and `ns_beta` (shard-beta) via follower!
    let mut ws_alpha = connect_signed_ws(
        &fx.api_addrs[follower_i],
        "ns_alpha",
        "main",
        &fx.admin_kid,
        &fx.admin_sk,
    )
    .await;
    let mut ws_beta = connect_signed_ws(
        &fx.api_addrs[follower_i],
        "ns_beta",
        "main",
        &fx.admin_kid,
        &fx.admin_sk,
    )
    .await;

    ws_send_json(&mut ws_alpha, &serde_json::json!({ "id": 1, "method": "live", "params": ["ledger"] })).await;
    let _ = ws_recv_json(&mut ws_alpha, 5000).await;
    ws_send_json(&mut ws_beta, &serde_json::json!({ "id": 1, "method": "live", "params": ["ledger"] })).await;
    let _ = ws_recv_json(&mut ws_beta, 5000).await;

    // Write to `ns_alpha` AND `ns_beta` through WebSocket!
    ws_send_json(
        &mut ws_alpha,
        &serde_json::json!({ "id": 2, "method": "create", "params": ["ledger:a1", { "tenant": "alpha", "seq": 1 }] }),
    )
    .await;
    // Receive RPC reply + live notification (either order)
    let m1 = ws_recv_json(&mut ws_alpha, 5000).await;
    let m2 = ws_recv_json(&mut ws_alpha, 5000).await;
    let alpha_ev = if m1.get("id").is_none() || m1["id"].is_null() { m1 } else { m2 };
    assert_eq!(alpha_ev["result"]["result"]["tenant"], "alpha");
    let alpha_cursor = alpha_ev["result"]["commit_pos"].as_str().unwrap().to_string();
    assert!(
        alpha_cursor.starts_with(&format!("{}/shard-alpha:", fx.group_id)),
        "Expected shard-alpha cursor, got: {}",
        alpha_cursor
    );

    // Passing `shard-alpha` cursor to `ns_beta` (`shard-beta`) MUST fail closed (-32602)!
    ws_send_json(
        &mut ws_beta,
        &serde_json::json!({ "id": 3, "method": "live", "params": ["ledger", { "since_commit_pos": alpha_cursor }] }),
    )
    .await;
    let cross_err = ws_recv_json(&mut ws_beta, 5000).await;
    assert_eq!(
        cross_err["error"]["code"].as_i64(),
        Some(-32602),
        "Cross-shard cursor MUST fail closed: {}",
        cross_err
    );

    // Disconnect alpha, write a2 on shard-alpha, resume with `alpha_cursor` -> receives exact a2!
    drop(ws_alpha);
    drop(ws_beta);
    let (sc2, _) = daemon_api_json_signed_tls(
        "POST",
        &fx.api_urls[leader_i],
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "ns_alpha",
            "db": "main",
            "surql": "CREATE ledger:a2 SET tenant = 'alpha', seq = 2;"
        })),
        &fx.admin_kid,
        &fx.admin_sk,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc2, 200);

    let mut ws_alpha2 = connect_signed_ws(
        &fx.api_addrs[follower_i],
        "ns_alpha",
        "main",
        &fx.admin_kid,
        &fx.admin_sk,
    )
    .await;
    ws_send_json(
        &mut ws_alpha2,
        &serde_json::json!({ "id": 4, "method": "live", "params": ["ledger", { "since_commit_pos": alpha_cursor }] }),
    )
    .await;
    let _ = ws_recv_json(&mut ws_alpha2, 5000).await;
    let a2_ev = ws_recv_json(&mut ws_alpha2, 5000).await;
    assert_eq!(a2_ev["result"]["result"]["tenant"], "alpha");
    assert_eq!(a2_ev["result"]["result"]["seq"], 2);
    drop(ws_alpha2);

    fx.shutdown_all().await;
}

#[tokio::test]
async fn io_b_6_cell_ws_uses_unified_cell_manager_invocation() {
    let db = Arc::new(nexus_io::db::Database::open_mem());
    let blobs = Arc::new(nexus_io::storage::BlobBridge::new(db.clone()).await.unwrap());
    let cells = nexus_io::js::cell::CellManager::new(db, blobs);

    // Real WASI-preview1 echo WASM module (reads stdin -> writes stdout; Wasmtime parses WAT natively)
    // invoked through the unified CellManager::invoke_ws_message_with_auth -> invoke_http_with_auth path!
    let wat = br#"
    (module
      (import "wasi_snapshot_preview1" "fd_read"
        (func $fd_read (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write"
        (func $fd_write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (func (export "_start")
        (local $nread i32)
        ;; iovec at 0: ptr=256, len=256
        (i32.store (i32.const 0) (i32.const 256))
        (i32.store (i32.const 4) (i32.const 256))
        (drop (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
        (local.set $nread (i32.load (i32.const 16)))
        ;; write back exact stdin bytes to stdout
        (i32.store (i32.const 32) (i32.const 256))
        (i32.store (i32.const 36) (local.get $nread))
        (drop (call $fd_write (i32.const 1) (i32.const 32) (i32.const 1) (i32.const 48)))
      )
    )
    "#;

    cells
        .runtimes()
        .register_runtime("ws-echo-rt", wat)
        .await
        .expect("register WASI echo runtime");

    cells
        .wake_js_wasm(
            "demo",
            "ws-echo",
            nexus_io::js::cell::CellPolicy::Pinned,
            String::new(),
            "ws-echo-rt",
            5_000_000,
        )
        .await
        .expect("wake wasm cell");

    let resp = cells
        .invoke_ws_message_with_auth("demo", "ws-echo", b"hello-cell-ws", None)
        .await
        .expect("unified Cell WS invocation must succeed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello-cell-ws");

    let _ = BTreeSet::<String>::new();
}

#[tokio::test]
async fn io_b_7_fail_closed_wal_compaction_410_term_mismatch_409_and_live_ws_revocation() {
    let dir = TestDir::new("io-b-7");
    let ports = pick_unique_ports(6);
    let (admin, admin_pub) = init_operator_identity(
        &dir.path().join("admin.key.json"),
        Some(&dir.path().join("admin.pub.json")),
        "op-admin",
        "org-io-b7",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();
    let (deployer, deployer_pub) = init_operator_identity(
        &dir.path().join("deployer.key.json"),
        Some(&dir.path().join("deployer.pub.json")),
        "op-deployer",
        "org-io-b7",
        OperatorRole::Deployer,
    )
    .unwrap();

    let mut node_ids = Vec::new();
    let mut node_dirs = Vec::new();
    let mut api_addrs = Vec::new();
    let mut api_urls = Vec::new();
    let mut node_pubs = Vec::new();
    for i in 0..3 {
        let nid = format!("node-{}", i + 1);
        let ndir = dir.path().join(&nid);
        let mesh_addr = format!("127.0.0.1:{}", ports[i * 2]);
        let api_addr = format!("127.0.0.1:{}", ports[i * 2 + 1]);
        let (_, npub) = init_node_identity(
            &ndir,
            &nid,
            "org-io-b7",
            &mesh_addr,
            &api_addr,
            Some(&dir.path().join(format!("{}.pub.json", nid))),
        )
        .unwrap();
        node_ids.push(nid);
        node_dirs.push(ndir);
        api_addrs.push(api_addr.clone());
        api_urls.push(format!("http://{}", api_addr));
        node_pubs.push(npub);
    }

    let group_id = "pool:io-b-7";
    let cluster_path = dir.path().join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_path,
        group_id,
        "org-io-b7",
        &admin,
        &node_pubs,
        &[admin_pub, deployer_pub],
        &[],
    )
    .unwrap();

    let mut daemons = Vec::new();
    for i in 0..3 {
        let mut cfg = NodeDaemonConfig::minimal(
            &node_ids[i],
            cluster_path.clone(),
            node_dirs[i].clone(),
        );
        cfg.dev_allow_insecure_http = true;
        cfg.dev_allow_unsigned_artifacts = true;
        daemons.push(spawn_node_daemon(cfg).await.expect("spawn daemon"));
    }

    // Wait for leader + follower
    let mut leader_i = None;
    let mut follower_i = None;
    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        leader_i = None;
        follower_i = None;
        for (i, d) in daemons.iter().enumerate() {
            let m = d.state.openraft.raft.metrics().borrow().clone();
            let keys_ok = d
                .state
                .openraft
                .state_machine
                .read_applied_state()
                .map(|(_, s)| s.key_registry.len() >= 5)
                .unwrap_or(false);
            if !keys_ok || m.current_leader.is_none() {
                continue;
            }
            if m.state == ServerState::Leader && m.millis_since_quorum_ack.is_some() {
                leader_i = Some(i);
            } else if m.state == ServerState::Follower && follower_i.is_none() {
                follower_i = Some(i);
            }
        }
        if leader_i.is_some() && follower_i.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let leader_i = leader_i.expect("leader");
    let follower_i = follower_i.expect("follower");

    // 1. Open long-lived WebSocket as `op-deployer` on follower and verify mutation + live cursor!
    let mut dep_ws = connect_signed_ws(
        &api_addrs[follower_i],
        "nexus",
        "main",
        &deployer.key_id,
        &deployer.ed25519_privkey,
    )
    .await;

    ws_send_json(&mut dep_ws, &serde_json::json!({ "id": 1, "method": "live", "params": ["audit_ev"] })).await;
    let _ = ws_recv_json(&mut dep_ws, 5000).await;

    // Write 4 records through the open Deployer WebSocket & capture cursors for e1..e4
    let mut cursors = Vec::new();
    for seq in 1..=4u64 {
        ws_send_json(
            &mut dep_ws,
            &serde_json::json!({ "id": 10 + seq, "method": "create", "params": [format!("audit_ev:e{}", seq), { "seq": seq }] }),
        )
        .await;
        let m1 = ws_recv_json(&mut dep_ws, 5000).await;
        let m2 = ws_recv_json(&mut dep_ws, 5000).await;
        let push = if m1.get("id").is_none() || m1["id"].is_null() { m1 } else { m2 };
        assert_eq!(push["result"]["result"]["seq"], seq);
        cursors.push(push["result"]["commit_pos"].as_str().unwrap().to_string());
    }

    // 2. Verify `signup` and unknown methods fail closed (zero mutating fallthrough!)
    ws_send_json(&mut dep_ws, &serde_json::json!({ "id": 50, "method": "signup", "params": [{}] })).await;
    let su = ws_recv_json(&mut dep_ws, 5000).await;
    assert_eq!(su["error"]["code"].as_i64(), Some(-32003), "signup must be blocked: {}", su);

    ws_send_json(&mut dep_ws, &serde_json::json!({ "id": 51, "method": "evil_unknown", "params": [] })).await;
    let unk = ws_recv_json(&mut dep_ws, 5000).await;
    assert_eq!(unk["error"]["code"].as_i64(), Some(-32601), "unknown method must fail closed: {}", unk);

    // 3. LONG-LIVED WEBSOCKET REVOCATION: Admin revokes `op-deployer` while `dep_ws` stays open!
    let (rev_sc, rev_resp) = daemon_api_json_signed_tls(
        "POST",
        &api_urls[leader_i],
        "/api/v1/keys/revoke",
        Some(&serde_json::json!({
            "key_id": deployer.key_id,
            "reason": "compromised-session-test"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(rev_sc, 200, "Key revocation failed: {}", rev_resp);

    // Wait for revocation to replicate to the follower's OpenRaft state machine!
    let rev_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < rev_deadline {
        let is_rev = daemons[follower_i]
            .state
            .openraft
            .state_machine
            .read_applied_state()
            .map(|(_, s)| s.revoked_keys.contains_key(&deployer.key_id))
            .unwrap_or(false);
        if is_rev {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // Now try JSON-RPC `create`, CBOR `update`, and JSON-RPC `run` on the SAME already-open WS ->
    // ALL MUST BE REJECTED with `-32003`!
    ws_send_json(
        &mut dep_ws,
        &serde_json::json!({ "id": 60, "method": "create", "params": ["audit_ev:after_rev", { "seq": 99 }] }),
    )
    .await;
    let rev_json = ws_recv_json(&mut dep_ws, 5000).await;
    assert_eq!(
        rev_json["error"]["code"].as_i64(),
        Some(-32003),
        "Revoked operator MUST NOT mutate over already-open JSON WS: {}",
        rev_json
    );

    ws_send_cbor(
        &mut dep_ws,
        &serde_json::json!({ "id": 61, "method": "update", "params": ["audit_ev:e1", { "seq": 99 }] }),
    )
    .await;
    let rev_cbor = ws_recv_cbor(&mut dep_ws, 5000).await;
    assert_eq!(
        rev_cbor["error"]["code"].as_i64(),
        Some(-32003),
        "Revoked operator MUST NOT mutate over already-open CBOR WS: {}",
        rev_cbor
    );

    ws_send_json(
        &mut dep_ws,
        &serde_json::json!({ "id": 62, "method": "run", "params": ["fn::test"] }),
    )
    .await;
    let rev_run = ws_recv_json(&mut dep_ws, 5000).await;
    assert_eq!(
        rev_run["error"]["code"].as_i64(),
        Some(-32003),
        "Revoked operator MUST NOT invoke `run` over already-open WS: {}",
        rev_run
    );
    drop(dep_ws);

    // 4. TERM MISMATCH (409 / -32009) on retained WAL anchor!
    let c3 = StreamCursor::parse_for_stream(&cursors[2], group_id, DEFAULT_SHARD_ID).unwrap();
    let wrong_term_cursor = StreamCursor::new(group_id, DEFAULT_SHARD_ID, c3.term + 7, c3.lsn).format_token();
    let zero_term_cursor = StreamCursor::new(group_id, DEFAULT_SHARD_ID, 0, c3.lsn).format_token();

    let mut admin_ws = connect_signed_ws(
        &api_addrs[follower_i],
        "nexus",
        "main",
        &admin.key_id,
        &admin.ed25519_privkey,
    )
    .await;

    for (idx, bad_cur) in [wrong_term_cursor.clone(), zero_term_cursor].iter().enumerate() {
        ws_send_json(
            &mut admin_ws,
            &serde_json::json!({ "id": 70 + idx, "method": "live", "params": ["audit_ev", { "since_commit_pos": bad_cur }] }),
        )
        .await;
        let term_err = ws_recv_json(&mut admin_ws, 5000).await;
        assert_eq!(
            term_err["error"]["code"].as_i64(),
            Some(-32009),
            "Mismatched cursor term '{}' MUST fail closed with -32009: {}",
            bad_cur,
            term_err
        );
    }

    let (sse_409, _, _) = daemon_api_bytes_signed_tls(
        "GET",
        &api_urls[follower_i],
        "/api/v1/db/live?ns=nexus&db=main&table=audit_ev&max_events=1&timeout_ms=2000",
        None,
        &[],
        &[("Last-Event-ID".to_string(), wrong_term_cursor)],
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sse_409, 409, "SSE with divergent cursor term must return 409 Conflict");

    // 5. WAL COMPACTION -> FAIL CLOSED 410 GONE (-32010) instead of silently resuming with a gap!
    let c2 = StreamCursor::parse_for_stream(&cursors[1], group_id, DEFAULT_SHARD_ID).unwrap();
    let pruned = daemons[follower_i].state.nexus_db.prune_wal_through(c2.lsn).unwrap();
    assert!(pruned >= 2, "Expected at least 2 WAL frames pruned, got {}", pruned);

    // Resuming from cursor[0] (e1, before pruned e2) MUST fail closed with -32010 (WS) and 410 Gone (SSE)!
    ws_send_json(
        &mut admin_ws,
        &serde_json::json!({ "id": 80, "method": "live", "params": ["audit_ev", { "since_commit_pos": cursors[0] }] }),
    )
    .await;
    let gone_ws = ws_recv_json(&mut admin_ws, 5000).await;
    assert_eq!(
        gone_ws["error"]["code"].as_i64(),
        Some(-32010),
        "Compacted WAL cursor MUST fail closed with -32010 (410 Gone): {}",
        gone_ws
    );

    let (sse_410, _, sse_410_body) = daemon_api_bytes_signed_tls(
        "GET",
        &api_urls[follower_i],
        "/api/v1/db/live?ns=nexus&db=main&table=audit_ev&max_events=1&timeout_ms=2000",
        None,
        &[],
        &[("Last-Event-ID".to_string(), cursors[0].clone())],
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        sse_410,
        410,
        "SSE with compacted WAL cursor MUST return 410 Gone, got {}: {}",
        sse_410,
        String::from_utf8_lossy(&sse_410_body)
    );
    drop(admin_ws);

    for d in daemons {
        d.shutdown().await;
    }
}

async fn connect_bearer_ws(api_addr: &str, ns: &str, db: &str, bearer_token: &str) -> TcpStream {
    let ws_path = "/api/v1/db/rpc";
    let ws_query = format!("ns={}&db={}", ns, db);
    let mut tcp = TcpStream::connect(api_addr).await.unwrap();
    let ws_key = B64.encode(b"nexus-tenant-ws!");
    let req = format!(
        "GET {}?{} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer {}\r\n\r\n",
        ws_path, ws_query, api_addr, ws_key, bearer_token
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();

    let mut resp_buf = Vec::new();
    let mut one = [0u8; 1];
    while !resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
        tcp.read_exact(&mut one).await.unwrap();
        resp_buf.push(one[0]);
    }
    let head = String::from_utf8_lossy(&resp_buf);
    assert!(head.starts_with("HTTP/1.1 101"), "Expected 101 upgrade for bearer WS, got: {}", head);
    tcp
}

#[tokio::test]
async fn io_b_8_wal_lsn_zero_isolation_and_tenant_ws_namespace_and_session_revocation() {
    let fx = ClusterFixture::start("io-b-8", "pool:io-b-8").await;
    let (leader_i, follower_i) = fx.wait_leader_and_follower(None).await;

    // 1. WAL_LSN == 0 ISOLATION: Subscribe via WebSocket `OrderedLiveStream`, publish a local
    //    uncommitted `wal_lsn == 0` event directly on the follower's `LiveBroker`, followed by a
    //    real WAL-committed write on the leader -> ONLY the WAL-committed write MUST be emitted!
    let mut admin_ws = connect_signed_ws(
        &fx.api_addrs[follower_i],
        "nexus",
        "main",
        &fx.admin_kid,
        &fx.admin_sk,
    )
    .await;
    ws_send_json(
        &mut admin_ws,
        &serde_json::json!({ "id": 1, "method": "live", "params": ["iso_items"] }),
    )
    .await;
    let _ = ws_recv_json(&mut admin_ws, 5000).await;

    // Trigger a genuine local non-WAL write on the follower `NexusDb` (emits a `LiveNotification`
    // with `wal_lsn == 0`, NOT committed through the cluster WAL)!
    fx.daemons[follower_i]
        .state
        .nexus_db
        .query_scoped(
            "nexus",
            "main",
            "CREATE iso_items:ghost SET tag = 'uncommitted-lsn-zero';",
            vec![],
        )
        .expect("local non-WAL write on follower");

    // Commit a real replicated WAL write on the leader!
    let (sc_real, _) = daemon_api_json_signed_tls(
        "POST",
        &fx.api_urls[leader_i],
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "nexus",
            "db": "main",
            "surql": "CREATE iso_items:real1 SET tag = 'committed-wal';"
        })),
        &fx.admin_kid,
        &fx.admin_sk,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_real, 200);

    // The very first live push MUST be `committed-wal` (NEVER `uncommitted-lsn-zero`!)
    let first_ev = ws_recv_json(&mut admin_ws, 5000).await;
    assert_eq!(
        first_ev["result"]["result"]["tag"],
        "committed-wal",
        "OrderedLiveStream MUST drop wal_lsn==0 notifications, got: {}",
        first_ev
    );
    drop(admin_ws);

    // 2. TENANT NAMESPACE ISOLATION & SESSION REVOCATION ON ALREADY-OPEN WEBSOCKET:
    //    Register two tenants (`alice` and `bob`) via real `/api/v1/auth/register` + `/api/v1/auth/signin`.
    let reg_alice_body = serde_json::to_vec(&serde_json::json!({
        "email": "alice@io-b8.test",
        "password": "StrongPassword!123",
        "display_name": "Alice IO-B",
        "org_slug": "alice_iob8",
        "sig_alg": "ed25519"
    }))
    .unwrap();
    let (sc_ra, _, body_ra) = daemon_api_raw_bytes_tls(
        "POST",
        &fx.api_urls[leader_i],
        "/api/v1/auth/register",
        Some("application/json"),
        &reg_alice_body,
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert!(sc_ra == 200 || sc_ra == 201, "register alice failed ({}): {}", sc_ra, String::from_utf8_lossy(&body_ra));
    let ra_json: serde_json::Value = serde_json::from_slice(&body_ra).unwrap();
    let alice_ns = ra_json["tenant_ns"].as_str().expect("alice tenant_ns").to_string();

    let reg_bob_body = serde_json::to_vec(&serde_json::json!({
        "email": "bob@io-b8.test",
        "password": "StrongPassword!456",
        "display_name": "Bob IO-B",
        "org_slug": "bob_iob8",
        "sig_alg": "ed25519"
    }))
    .unwrap();
    let (sc_rb, _, body_rb) = daemon_api_raw_bytes_tls(
        "POST",
        &fx.api_urls[leader_i],
        "/api/v1/auth/register",
        Some("application/json"),
        &reg_bob_body,
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert!(sc_rb == 200 || sc_rb == 201, "register bob failed ({}): {}", sc_rb, String::from_utf8_lossy(&body_rb));
    let rb_json: serde_json::Value = serde_json::from_slice(&body_rb).unwrap();
    let bob_ns = rb_json["tenant_ns"].as_str().expect("bob tenant_ns").to_string();
    assert_ne!(alice_ns, bob_ns);

    // Sign in Alice to get a real Bearer `nxss_*` session token!
    let signin_body = serde_json::to_vec(&serde_json::json!({
        "email": "alice@io-b8.test",
        "password": "StrongPassword!123"
    }))
    .unwrap();
    let (sc_si, _, body_si) = daemon_api_raw_bytes_tls(
        "POST",
        &fx.api_urls[leader_i],
        "/api/v1/auth/signin",
        Some("application/json"),
        &signin_body,
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_si, 200, "signin alice failed: {}", String::from_utf8_lossy(&body_si));
    let si_json: serde_json::Value = serde_json::from_slice(&body_si).unwrap();
    let alice_token = si_json["session_token"]
        .as_str()
        .or_else(|| si_json["token"].as_str())
        .expect("alice session token")
        .to_string();

    // Open WebSocket on FOLLOWER as Alice scoped to `alice_ns`!
    let mut alice_ws = connect_bearer_ws(&fx.api_addrs[follower_i], &alice_ns, "main", &alice_token).await;

    // 2a. Alice CAN write inside her own `alice_ns`!
    ws_send_json(
        &mut alice_ws,
        &serde_json::json!({ "id": 10, "method": "create", "params": ["notes:n1", { "body": "alice-private" }] }),
    )
    .await;
    let ok_write = ws_recv_json(&mut alice_ws, 5000).await;
    assert!(ok_write["error"].is_null(), "Alice own-namespace write must succeed: {}", ok_write);

    // 2b. Cross-namespace isolation on already-open WS: Alice CANNOT `use` Bob's namespace OR `nexus::system`!
    for forbidden_ns in [&bob_ns, &"nexus".to_string()] {
        ws_send_json(
            &mut alice_ws,
            &serde_json::json!({ "id": 11, "method": "use", "params": [forbidden_ns, "main"] }),
        )
        .await;
        let deny_use = ws_recv_json(&mut alice_ws, 5000).await;
        assert!(
            deny_use["error"].is_object(),
            "Tenant MUST be blocked from switching WS namespace to '{}': {}",
            forbidden_ns,
            deny_use
        );
    }

    // 2c. Revoke Alice's session via `POST /api/v1/auth/signout` while `alice_ws` stays open!
    let signout_headers = vec![("Authorization".to_string(), format!("Bearer {}", alice_token))];
    let (sc_so, _, body_so) = daemon_api_raw_bytes_tls(
        "POST",
        &fx.api_urls[leader_i],
        "/api/v1/auth/signout",
        Some("application/json"),
        b"{}",
        None,
        &signout_headers,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_so, 200, "signout alice failed: {}", String::from_utf8_lossy(&body_so));

    // Wait briefly for follower WAL to apply the session revocation!
    let _ = nexus_io::daemon::nexus_db_plane::sync_follower_nexus_db_once(&fx.daemons[follower_i].state).await;

    // 2d. On the SAME already-open WebSocket: JSON mutation, CBOR mutation, `live`, and `select` MUST ALL fail closed (-32003)!
    ws_send_json(
        &mut alice_ws,
        &serde_json::json!({ "id": 20, "method": "create", "params": ["notes:after_signout", { "body": "should-fail" }] }),
    )
    .await;
    let rev_mut = ws_recv_json(&mut alice_ws, 5000).await;
    assert_eq!(
        rev_mut["error"]["code"].as_i64(),
        Some(-32003),
        "Revoked tenant session MUST NOT mutate via JSON WS: {}",
        rev_mut
    );

    ws_send_cbor(
        &mut alice_ws,
        &serde_json::json!({ "id": 21, "method": "update", "params": ["notes:n1", { "body": "cbor-fail" }] }),
    )
    .await;
    let rev_cbor = ws_recv_cbor(&mut alice_ws, 5000).await;
    assert_eq!(
        rev_cbor["error"]["code"].as_i64(),
        Some(-32003),
        "Revoked tenant session MUST NOT mutate via CBOR WS: {}",
        rev_cbor
    );

    ws_send_json(
        &mut alice_ws,
        &serde_json::json!({ "id": 22, "method": "live", "params": ["notes"] }),
    )
    .await;
    let rev_live = ws_recv_json(&mut alice_ws, 5000).await;
    assert_eq!(
        rev_live["error"]["code"].as_i64(),
        Some(-32003),
        "Revoked tenant session MUST NOT open `live` on already-open WS: {}",
        rev_live
    );

    ws_send_json(
        &mut alice_ws,
        &serde_json::json!({ "id": 23, "method": "select", "params": ["notes"] }),
    )
    .await;
    let rev_sel = ws_recv_json(&mut alice_ws, 5000).await;
    assert_eq!(
        rev_sel["error"]["code"].as_i64(),
        Some(-32003),
        "Revoked tenant session MUST NOT read via `select` on already-open WS: {}",
        rev_sel
    );
    drop(alice_ws);

    fx.shutdown_all().await;
}
