//! Workstream 1 — Native Multi-Model `NexusDb` Real-Time Streams, Wire Protocols, and
//! Per-Replication-Group Read-Your-Writes (RYW) Consistency Barriers E2E Suite.
//!
//! Verifies empirically across a live 3-node HTTPS TLS 1.3 (`X25519MLKEM768`) cluster:
//! 1. Per-replication-group `CommitPosition` (`{group_id}:{term}:{lsn}`) & `X-Nexus-Min-Commit-Pos` RYW barrier.
//! 2. Authenticated SSE `/api/v1/db/live` on a follower + lossless `Last-Event-ID` WAL reconnect replay.
//! 3. Authenticated WebSocket `/api/v1/db/rpc` (`LIVE SELECT` + replicated write through a follower).
//! 4. Real TCP PostgreSQL v3 (`pgwire`) & MySQL v10 (`mysqlwire`) wire clients replicated across all 3 nodes.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nexus_db::mysqlwire::MySqlWireSession;
use nexus_db::pgwire::PgWireSession;
use nexus_io::daemon::client::{
    daemon_api_bytes_signed_tls, daemon_api_json_signed_tls, daemon_api_raw_bytes_tls,
    decode_pem_blocks, DaemonTlsClientConfig,
};
use nexus_io::daemon::nexus_db_plane::{
    CommitPosition, HEADER_NEXUS_COMMIT_POS, HEADER_NEXUS_MIN_COMMIT_POS,
};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::security::{
    build_rustls_provider_for_profile, init_node_identity, init_operator_identity,
    sign_api_request, CryptoProfile, OperatorRole, HEADER_NEXUS_KEY_ID, HEADER_NEXUS_NONCE,
    HEADER_NEXUS_SIGNATURE, HEADER_NEXUS_SIG_ALG, HEADER_NEXUS_TIMESTAMP,
};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn reserve_port() -> u16 {
    let mut held = Vec::new();
    for _ in 0..128 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let derived_raft = if port <= 55_000 {
            port + 10_000
        } else {
            port.saturating_sub(1_000)
        };
        if std::net::TcpListener::bind(("127.0.0.1", derived_raft)).is_ok() {
            return port;
        }
        held.push(listener);
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("w1-ca.key");
    let ca_cert = dir.join("w1-ca.crt");
    let srv_key = dir.join("w1-srv.key");
    let srv_csr = dir.join("w1-srv.csr");
    let srv_cert = dir.join("w1-srv.crt");
    let ext_file = dir.join("w1-srv.ext");

    let s1 = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=Nexus-W1-Test-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .expect("openssl CA");
    assert!(s1.success());

    let s2 = Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .expect("openssl CSR");
    assert!(s2.success());

    std::fs::write(
        &ext_file,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();

    let s3 = Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            srv_cert.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext_file.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .expect("openssl sign");
    assert!(s3.success());

    (
        std::fs::read(&ca_cert).unwrap(),
        std::fs::read(&srv_cert).unwrap(),
        std::fs::read(&srv_key).unwrap(),
    )
}

/// Build an RFC 6455 masked client WebSocket text frame.
fn encode_ws_client_text_frame(text: &str) -> Vec<u8> {
    let payload = text.as_bytes();
    let mask: [u8; 4] = [0x37, 0xFA, 0x21, 0x3D];
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x81); // FIN + Text opcode
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    frame
}

/// Read one server-to-client RFC 6455 WebSocket text frame (unmasked).
async fn read_ws_server_text_frame<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> anyhow::Result<String> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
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
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(String::from_utf8_lossy(&payload).to_string())
}

/// Build a PostgreSQL v3 Startup packet (`user`, `database`, `ns`).
fn encode_pg_startup(user: &str, database: &str, ns: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&196608u32.to_be_bytes()); // PG protocol 3.0
    for (k, v) in [("user", user), ("database", database), ("ns", ns)] {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let total_len = (4 + body.len()) as i32;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

#[tokio::test]
async fn workstream_1_live_ws_sse_pgwire_mysqlwire_and_ryw_barriers() {
    let root = std::env::temp_dir().join(format!("nexus-w1-db-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(&root);
    let tls = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: Some("localhost".to_string()),
    };

    let (admin, admin_pub) = init_operator_identity(
        &root.join("admin.json"),
        None,
        "op-w1-admin",
        "org-w1",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    for i in 1..=3 {
        let dir = root.join(format!("node-{}", i));
        std::fs::create_dir_all(&dir).unwrap();
        let mesh_addr = format!("127.0.0.1:{}", reserve_port());
        let api_addr = format!("127.0.0.1:{}", reserve_port());
        let (_loc, np) = init_node_identity(
            &dir,
            &format!("node-{}", i),
            "org-w1",
            &mesh_addr,
            &api_addr,
            None,
        )
        .unwrap();
        node_pubs.push(np);
        node_dirs.push(dir);
    }

    let cluster_path = root.join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_path,
        "group-w1",
        "org-w1",
        &admin,
        &node_pubs,
        &[admin_pub],
        &[],
    )
    .unwrap();

    // Bind real TCP PostgreSQL v3 (`pgwire`) and MySQL v10 (`mysqlwire`) listeners on every node!
    let mut pg_addrs = Vec::new();
    let mut mysql_addrs = Vec::new();
    let mut daemons: Vec<SpawnedDaemonHandle> = Vec::new();
    for i in 0..3 {
        let pg_addr = format!("127.0.0.1:{}", reserve_port());
        let my_addr = format!("127.0.0.1:{}", reserve_port());
        let mut cfg = NodeDaemonConfig::minimal(
            node_pubs[i].node_id.clone(),
            cluster_path.clone(),
            node_dirs[i].clone(),
        );
        cfg.tls_cert_pem = Some(srv_pem.clone());
        cfg.tls_key_pem = Some(key_pem.clone());
        cfg.tls_ca_pem = Some(ca_pem.clone());
        cfg.pgwire_addr = Some(pg_addr.clone());
        cfg.mysqlwire_addr = Some(my_addr.clone());
        cfg.wire_require_auth = false;
        pg_addrs.push(pg_addr);
        mysql_addrs.push(my_addr);
        daemons.push(spawn_node_daemon(cfg).await.expect("spawn w1 daemon"));
    }

    // Wait for leader election + bootstrap keys replicated across all 3 nodes.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut leader_idx = None;
    loop {
        let mut ready = 0;
        for (i, d) in daemons.iter().enumerate() {
            let m = d.state.openraft.raft.metrics().borrow().clone();
            if m.current_leader == Some(d.state.raft_node_id) {
                leader_idx = Some(i);
            }
            if let Ok((200, _)) = daemon_api_json_signed_tls(
                "GET",
                &d.api_url,
                "/api/v1/db/status",
                None,
                &admin.key_id,
                &admin.ed25519_privkey,
                Some(&tls),
            )
            .await
            {
                ready += 1;
            }
        }
        if ready == 3 && leader_idx.is_some() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "Cluster ready timeout");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let leader_i = leader_idx.unwrap();
    let follower_i = (leader_i + 1) % 3;
    let follower2_i = (leader_i + 2) % 3;
    let leader_url = daemons[leader_i].api_url.clone();
    let follower_url = daemons[follower_i].api_url.clone();
    let follower2_url = daemons[follower2_i].api_url.clone();

    // =========================================================================
    // 1. Per-Group CommitPosition & Read-Your-Writes (RYW) Consistency Barrier
    // =========================================================================
    let write_body = serde_json::to_vec(&serde_json::json!({
        "ns": "nexus",
        "db": "main",
        "surql": "CREATE accounts:a1 SET owner = 'alice', balance = 500;"
    }))
    .unwrap();
    let (st_w, hdrs_w, body_w) = daemon_api_bytes_signed_tls(
        "POST",
        &leader_url,
        "/api/v1/db/query",
        Some("application/json"),
        &write_body,
        &[],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_w, 200, "Leader write failed: {}", String::from_utf8_lossy(&body_w));
    let commit_pos_hdr = hdrs_w
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(HEADER_NEXUS_COMMIT_POS))
        .map(|(_, v)| v.clone())
        .expect("Mutating response MUST include X-Nexus-Commit-Pos header");
    let commit_pos = CommitPosition::parse_token(&commit_pos_hdr).expect("valid commit pos");
    assert_eq!(commit_pos.group_id, "group-w1");
    assert!(commit_pos.lsn >= 1);

    // Read on follower with exact `X-Nexus-Min-Commit-Pos` -> MUST see `accounts:a1`!
    let read_body = serde_json::to_vec(&serde_json::json!({
        "ns": "nexus",
        "db": "main",
        "surql": "SELECT * FROM accounts:a1;"
    }))
    .unwrap();
    let (st_r, _hdrs_r, body_r) = daemon_api_bytes_signed_tls(
        "POST",
        &follower_url,
        "/api/v1/db/query",
        Some("application/json"),
        &read_body,
        &[(HEADER_NEXUS_MIN_COMMIT_POS.to_string(), commit_pos_hdr.clone())],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_r, 200);
    let r_json: serde_json::Value = serde_json::from_slice(&body_r).unwrap();
    assert_eq!(r_json["outcomes"][0]["result"][0]["owner"], "alice");

    // Wrong replication group in `X-Nexus-Min-Commit-Pos` MUST fail closed with 400!
    let (st_bad_grp, _, _) = daemon_api_bytes_signed_tls(
        "POST",
        &follower_url,
        "/api/v1/db/query",
        Some("application/json"),
        &read_body,
        &[(HEADER_NEXUS_MIN_COMMIT_POS.to_string(), "wrong-group:1:1".to_string())],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_bad_grp, 400, "Wrong replication group MUST fail closed 400");

    // Unreachable future LSN (`lsn + 999`) MUST fail closed with 503 (never return stale data)!
    let future_pos = format!("group-w1:{}:{}", commit_pos.term, commit_pos.lsn + 999);
    let (st_future, _, _) = daemon_api_bytes_signed_tls(
        "POST",
        &follower_url,
        "/api/v1/db/query",
        Some("application/json"),
        &read_body,
        &[(HEADER_NEXUS_MIN_COMMIT_POS.to_string(), future_pos)],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_future, 503, "Future LSN barrier MUST fail closed 503");

    // =========================================================================
    // 2. Authenticated SSE `/api/v1/db/live` on Follower + Lossless WAL Replay
    // =========================================================================
    // Unauthenticated SSE MUST fail closed 401.
    let (st_unauth_sse, _, _) = daemon_api_raw_bytes_tls(
        "GET",
        &follower_url,
        "/api/v1/db/live?ns=nexus&db=main&table=orders&max_events=1&timeout_ms=2000",
        None,
        &[],
        None,
        &[],
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_unauth_sse, 401);

    // Spawn authenticated SSE subscriber on FOLLOWER expecting 1 real-time event!
    let sse_follower_url = follower_url.clone();
    let sse_kid = admin.key_id.clone();
    let sse_sk = admin.ed25519_privkey.clone();
    let sse_tls = tls.clone();
    let sse_task = tokio::spawn(async move {
        daemon_api_bytes_signed_tls(
            "GET",
            &sse_follower_url,
            "/api/v1/db/live?ns=nexus&db=main&table=orders&max_events=1&timeout_ms=6000",
            None,
            &[],
            &[],
            &sse_kid,
            &sse_sk,
            Some(&sse_tls),
        )
        .await
    });

    // Wait briefly for follower SSE subscription to register, then write `orders:o1` on LEADER!
    tokio::time::sleep(Duration::from_millis(250)).await;
    let (st_o1, hdrs_o1, _) = daemon_api_bytes_signed_tls(
        "POST",
        &leader_url,
        "/api/v1/db/query",
        Some("application/json"),
        &serde_json::to_vec(&serde_json::json!({
            "ns": "nexus",
            "db": "main",
            "surql": "CREATE orders:o1 SET sku = 'gpu-a100', qty = 2;"
        }))
        .unwrap(),
        &[],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_o1, 200);
    let o1_pos = hdrs_o1
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(HEADER_NEXUS_COMMIT_POS))
        .map(|(_, v)| v.clone())
        .unwrap();

    let (sse_code, _, sse_body) = sse_task.await.unwrap().unwrap();
    assert_eq!(sse_code, 200);
    let sse_text = String::from_utf8_lossy(&sse_body);
    assert!(
        sse_text.contains("event: live") && sse_text.contains("gpu-a100"),
        "Follower SSE stream missed live CREATE event: {}",
        sse_text
    );

    // Write `orders:o2` while subscriber is DISCONNECTED, then reconnect with `Last-Event-ID: o1_pos`!
    let (st_o2, _) = daemon_api_json_signed_tls(
        "POST",
        &leader_url,
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "nexus",
            "db": "main",
            "surql": "CREATE orders:o2 SET sku = 'replayed-after-disconnect', qty = 7;"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_o2, 200);

    let (sse_rep_code, _, sse_rep_body) = daemon_api_bytes_signed_tls(
        "GET",
        &follower_url,
        "/api/v1/db/live?ns=nexus&db=main&table=orders&max_events=1&timeout_ms=4000",
        None,
        &[],
        &[("Last-Event-ID".to_string(), o1_pos)],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(sse_rep_code, 200);
    let sse_rep_text = String::from_utf8_lossy(&sse_rep_body);
    assert!(
        sse_rep_text.contains("replayed-after-disconnect") && sse_rep_text.contains("\"replay\":true"),
        "SSE Last-Event-ID reconnect replay missed orders:o2: {}",
        sse_rep_text
    );

    // =========================================================================
    // 3. Authenticated WebSocket `/api/v1/db/rpc` (LIVE SELECT + Follower Write)
    // =========================================================================
    // Unauthenticated WS upgrade MUST fail closed 401.
    let (st_unauth_ws, _, _) = daemon_api_raw_bytes_tls(
        "GET",
        &follower_url,
        "/api/v1/db/rpc",
        None,
        &[],
        None,
        &[],
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_unauth_ws, 401);

    // Perform real RFC 6455 WebSocket upgrade over PQ TLS 1.3 (`X25519MLKEM768`) to FOLLOWER!
    let ws_path = "/api/v1/db/rpc";
    let ws_query = "ns=nexus&db=main";
    let ws_sig = sign_api_request(
        &admin.key_id,
        &admin.ed25519_privkey,
        "GET",
        ws_path,
        ws_query,
        &[],
    )
    .unwrap();
    let follower_host_port = daemons[follower_i].state.api_addr.clone();
    let mut root_store = rustls::RootCertStore::empty();
    for der in decode_pem_blocks(&ca_pem).unwrap() {
        root_store
            .add(rustls::pki_types::CertificateDer::from(der))
            .unwrap();
    }
    let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        build_rustls_provider_for_profile(CryptoProfile::HybridPqStandard),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(root_store)
    .with_no_client_auth();
    let tcp_ws = TcpStream::connect(&follower_host_port).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut ws_tls = tokio_rustls::TlsConnector::from(Arc::new(client_cfg))
        .connect(sni, tcp_ws)
        .await
        .unwrap();
    let ws_key = B64.encode(b"nexus-w1-ws-key!");
    let upgrade_req = format!(
        "GET {}?{} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n\r\n",
        ws_path,
        ws_query,
        follower_host_port,
        ws_key,
        HEADER_NEXUS_KEY_ID,
        ws_sig.key_id,
        HEADER_NEXUS_TIMESTAMP,
        ws_sig.timestamp_ms,
        HEADER_NEXUS_NONCE,
        ws_sig.nonce,
        HEADER_NEXUS_SIGNATURE,
        ws_sig.signature,
        HEADER_NEXUS_SIG_ALG,
        ws_sig.sig_alg.as_str(),
    );
    ws_tls.write_all(upgrade_req.as_bytes()).await.unwrap();
    ws_tls.flush().await.unwrap();

    // Read HTTP 101 Switching Protocols response headers.
    let mut resp_buf = Vec::new();
    let mut one = [0u8; 1];
    while !resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
        ws_tls.read_exact(&mut one).await.unwrap();
        resp_buf.push(one[0]);
    }
    let upgrade_head = String::from_utf8_lossy(&resp_buf);
    assert!(
        upgrade_head.starts_with("HTTP/1.1 101"),
        "Expected HTTP 101 WebSocket upgrade, got: {}",
        upgrade_head
    );

    // 3a. Subscribe `LIVE SELECT` on `tasks` over WebSocket!
    let live_cmd = encode_ws_client_text_frame(r#"{"id":1,"method":"live","params":["tasks"]}"#);
    ws_tls.write_all(&live_cmd).await.unwrap();
    ws_tls.flush().await.unwrap();
    let live_ack = read_ws_server_text_frame(&mut ws_tls).await.unwrap();
    assert!(live_ack.contains("\"id\":1"), "Expected live ack: {}", live_ack);

    // 3b. Execute a MUTATING `CREATE tasks:t1` through the FOLLOWER WebSocket!
    let create_cmd = encode_ws_client_text_frame(
        r#"{"id":2,"method":"query","params":["CREATE tasks:t1 SET title = 'ws-replicated';"]}"#,
    );
    ws_tls.write_all(&create_cmd).await.unwrap();
    ws_tls.flush().await.unwrap();
    let msg_a = read_ws_server_text_frame(&mut ws_tls).await.unwrap();
    let msg_b = read_ws_server_text_frame(&mut ws_tls).await.unwrap();
    let combined_ws = format!("{}\n{}", msg_a, msg_b);
    assert!(
        combined_ws.contains("\"id\":2") && combined_ws.contains("ws-replicated"),
        "Expected WS query reply + live push notification, got:\n{}",
        combined_ws
    );
    assert!(
        combined_ws.contains("\"action\":\"CREATE\""),
        "Expected LIVE SELECT CREATE push notification over WS, got:\n{}",
        combined_ws
    );
    drop(ws_tls);

    // Verify `tasks:t1` written via FOLLOWER WebSocket replicated to ALL 3 nodes!
    for u in [&leader_url, &follower_url, &follower2_url] {
        let (sc, j) = daemon_api_json_signed_tls(
            "POST",
            u,
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "nexus",
                "db": "main",
                "surql": "SELECT * FROM tasks:t1;"
            })),
            &admin.key_id,
            &admin.ed25519_privkey,
            Some(&tls),
        )
        .await
        .unwrap();
        assert_eq!(sc, 200);
        assert_eq!(j["outcomes"][0]["result"][0]["title"], "ws-replicated");
    }

    // =========================================================================
    // 4. Real TCP PostgreSQL v3 (`pgwire`) & MySQL v10 (`mysqlwire`) Replication
    // =========================================================================
    // 4a. PostgreSQL v3 client connected to FOLLOWER `pgwire_addr`!
    let mut pg_tcp = TcpStream::connect(&pg_addrs[follower_i]).await.unwrap();
    // Send SSLRequest (len=8, code=80877103) -> expect 'N'
    let mut ssl_req = Vec::new();
    ssl_req.extend_from_slice(&8i32.to_be_bytes());
    ssl_req.extend_from_slice(&80_877_103u32.to_be_bytes());
    pg_tcp.write_all(&ssl_req).await.unwrap();
    let mut ssl_ans = [0u8; 1];
    pg_tcp.read_exact(&mut ssl_ans).await.unwrap();
    assert_eq!(ssl_ans[0], b'N');

    // Send Startup packet -> expect AuthOk ('R') + ReadyForQuery ('Z')
    let startup = encode_pg_startup("nexus", "main", "nexus");
    pg_tcp.write_all(&startup).await.unwrap();
    let mut pg_resp = [0u8; 512];
    let n = pg_tcp.read(&mut pg_resp).await.unwrap();
    assert!(n >= 14 && pg_resp[0] == b'R' && pg_resp[..n].contains(&b'Z'));

    // Send Simple Query ('Q') mutation over PG wire on FOLLOWER!
    let q_frame = PgWireSession::encode_query_frame("CREATE pg_items:p1 SET name = 'from-pgwire';");
    pg_tcp.write_all(&q_frame).await.unwrap();
    let mut pg_q_out = vec![0u8; 4096];
    let qn = pg_tcp.read(&mut pg_q_out).await.unwrap();
    let pg_text = String::from_utf8_lossy(&pg_q_out[..qn]);
    assert!(
        pg_text.contains("from-pgwire") && pg_text.contains("SELECT 1"),
        "Unexpected PG wire response: {:?}",
        pg_text
    );
    drop(pg_tcp);

    // Verify `pg_items:p1` written via PostgreSQL wire protocol replicated to ALL 3 nodes!
    for u in [&leader_url, &follower_url, &follower2_url] {
        let (sc, j) = daemon_api_json_signed_tls(
            "POST",
            u,
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "nexus",
                "db": "main",
                "surql": "SELECT * FROM pg_items:p1;"
            })),
            &admin.key_id,
            &admin.ed25519_privkey,
            Some(&tls),
        )
        .await
        .unwrap();
        assert_eq!(sc, 200);
        assert_eq!(j["outcomes"][0]["result"][0]["name"], "from-pgwire");
    }

    // 4b. MySQL v10 client connected to FOLLOWER 2 `mysqlwire_addr`!
    let mut my_tcp = TcpStream::connect(&mysql_addrs[follower2_i]).await.unwrap();
    let mut greeting_buf = vec![0u8; 512];
    let gn = my_tcp.read(&mut greeting_buf).await.unwrap();
    assert!(gn > 10 && greeting_buf[4] == 10, "Expected MySQL HandshakeV10");

    let hs_pkt = MySqlWireSession::encode_handshake_response("nexus", "", "main");
    my_tcp.write_all(&hs_pkt).await.unwrap();
    let mut ok_buf = vec![0u8; 128];
    let on = my_tcp.read(&mut ok_buf).await.unwrap();
    assert!(on >= 7 && ok_buf[4] == 0x00, "Expected MySQL OK packet");

    let my_q = MySqlWireSession::encode_query_packet(
        "CREATE mysql_items:m1 SET name = 'from-mysqlwire';",
    );
    my_tcp.write_all(&my_q).await.unwrap();
    let mut my_out = vec![0u8; 4096];
    let mn = my_tcp.read(&mut my_out).await.unwrap();
    let my_text = String::from_utf8_lossy(&my_out[..mn]);
    assert!(
        my_text.contains("from-mysqlwire"),
        "Unexpected MySQL wire response: {:?}",
        my_text
    );
    drop(my_tcp);

    // Verify `mysql_items:m1` written via MySQL wire protocol replicated to ALL 3 nodes!
    for u in [&leader_url, &follower_url, &follower2_url] {
        let (sc, j) = daemon_api_json_signed_tls(
            "POST",
            u,
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "nexus",
                "db": "main",
                "surql": "SELECT * FROM mysql_items:m1;"
            })),
            &admin.key_id,
            &admin.ed25519_privkey,
            Some(&tls),
        )
        .await
        .unwrap();
        assert_eq!(sc, 200);
        assert_eq!(j["outcomes"][0]["result"][0]["name"], "from-mysqlwire");
    }

    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root);
}
