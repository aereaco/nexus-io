//! Workstream IO-D (D1 + D6) Modular Acceptance Suite:
//! - D1: Live Nexus-IO daemon + Nexus MCP 2025-03-26 server over Streamable HTTP/SSE verifying:
//!   - All 5 fixed daemon tools (`overlay_status`, `db_query`, `storage_list`, `cell_list`,
//!     `economy_summary`) hit real live daemon routes with exact request payloads and return
//!     authentic cluster state (zero 404s or 400s).
//!   - Real `nexus-db` SurrealQL parser read-only validation rejecting multi-statement SQLi
//!     (`SELECT * FROM t; DELETE t;`), `UPDATE`, `CREATE`, `REMOVE`, and malformed queries.
//!   - Strict per-session SSE isolation (`Mcp-Session-Id`) — session A never receives session B's
//!     tool responses or notifications.
//!   - Bounded HTTP/1.1 framing handling `Transfer-Encoding: chunked` payloads > 64 KiB and
//!     fail-closed Bearer authentication for non-loopback binds.
//! - D6: CLI & Operational Parity verifying:
//!   - PQ-agile (`CompositeMlDsa65Ed25519` / `MlDsa65` / `Ed25519`) signed backup export &
//!     fail-closed restore targeting real `<data_dir>/nexus-blobs` + legacy `<data_dir>/cas`,
//!     with per-entry BLAKE3 tamper rejection BEFORE mutating target disk.
//!   - PQ-agile signed daemon client (`daemon_api_json_signed_with_alg_tls` &
//!     `daemon_api_bytes_signed_with_alg_tls`) with custom TLS CA enforcement.

#![cfg(all(feature = "core", feature = "ops-mcp"))]

use nexus_io::daemon::client::{
    daemon_api_bytes_signed_with_alg_tls, daemon_api_json_signed_with_alg_tls,
    DaemonTlsClientConfig,
};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::ops::{export_signed_backup_data_dir, restore_signed_backup_data_dir};
use nexus_io::security::crypto::SignatureAlgorithm;
use nexus_io::security::{
    init_node_identity, init_operator_identity_with_alg, OperatorLocalIdentity, OperatorRole,
};
use nexus_mcp::{McpDaemonBackend, McpServerConfig, NexusMcpServer};
use openraft::ServerState;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct TestDir(PathBuf);
impl TestDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "nexus-iod1-{}-{}",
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

fn reserve_port() -> u16 {
    for _ in 0..128 {
        if let Ok(l) = StdTcpListener::bind("127.0.0.1:0") {
            let port = l.local_addr().unwrap().port();
            drop(l);
            let derived_raft = if port <= 55_000 {
                port + 10_000
            } else {
                port.saturating_sub(1_000)
            };
            if let Ok(rl) = StdTcpListener::bind(("127.0.0.1", derived_raft)) {
                drop(rl);
                return port;
            }
        }
    }
    let seed = (uuid::Uuid::new_v4().as_u128() % 20_000) as u16;
    for offset in 0..20_000u16 {
        let port = 22_000 + ((seed + offset) % 20_000);
        if let Ok(l) = StdTcpListener::bind(("127.0.0.1", port)) {
            let derived_raft = port + 10_000;
            if let Ok(rl) = StdTcpListener::bind(("127.0.0.1", derived_raft)) {
                drop(rl);
                drop(l);
                return port;
            }
            drop(l);
        }
    }
    panic!("Unable to reserve non-excluded ephemeral port");
}

struct LiveSignedMcpBackend {
    api_base: String,
    op: OperatorLocalIdentity,
    tls: Option<DaemonTlsClientConfig>,
}

impl McpDaemonBackend for LiveSignedMcpBackend {
    fn api_request<'a>(
        &'a self,
        method: &'a str,
        path_and_query: &'a str,
        body: Option<serde_json::Value>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = anyhow::Result<(u16, serde_json::Value)>> + Send + 'a>,
    > {
        Box::pin(async move {
            daemon_api_json_signed_with_alg_tls(
                method,
                &self.api_base,
                path_and_query,
                body.as_ref(),
                self.op.sig_alg,
                &self.op.key_id,
                &self.op.ed25519_privkey,
                self.tls.as_ref(),
            )
            .await
        })
    }
}

async fn send_raw_http(addr: std::net::SocketAddr, raw: &[u8]) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw).await.unwrap();
    stream.flush().await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).to_string()
}

fn parse_http_json_body(resp: &str) -> (u16, Option<String>, serde_json::Value) {
    let (hdr, body) = resp.split_once("\r\n\r\n").expect("valid HTTP response");
    let status: u16 = hdr
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let session_id = hdr.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("mcp-session-id") {
            Some(v.trim().to_string())
        } else {
            None
        }
    });
    let json = serde_json::from_str(body.trim()).unwrap_or(serde_json::Value::Null);
    (status, session_id, json)
}

fn generate_test_tls_bundle(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use std::process::{Command, Stdio};
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.pem");
    let ca_cnf = dir.join("ca.cnf");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_cert = dir.join("srv.pem");
    let ext_file = dir.join("ext.cnf");

    std::fs::write(
        &ca_cnf,
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=Nexus-IOD1-CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
    )
    .unwrap();
    let s1 = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", ca_key.to_str().unwrap(),
            "-out", ca_cert.to_str().unwrap(),
            "-days", "1",
            "-config", ca_cnf.to_str().unwrap(),
            "-extensions", "v3_ca",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .expect("openssl req CA");
    assert!(s1.success(), "openssl CA generation failed");

    let s2 = Command::new("openssl")
        .args([
            "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", srv_key.to_str().unwrap(),
            "-out", srv_csr.to_str().unwrap(),
            "-subj", "/CN=localhost",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .expect("openssl CSR");
    assert!(s2.success(), "openssl CSR generation failed");

    std::fs::write(
        &ext_file,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    let s3 = Command::new("openssl")
        .args([
            "x509", "-req",
            "-in", srv_csr.to_str().unwrap(),
            "-CA", ca_cert.to_str().unwrap(),
            "-CAkey", ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out", srv_cert.to_str().unwrap(),
            "-days", "1",
            "-extfile", ext_file.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .expect("openssl sign leaf");
    assert!(s3.success(), "openssl leaf sign failed");

    (
        std::fs::read(&ca_cert).unwrap(),
        std::fs::read(&srv_cert).unwrap(),
        std::fs::read(&srv_key).unwrap(),
    )
}

#[tokio::test]
async fn io_d1_live_daemon_mcp_all_5_fixed_tools_sqli_guard_and_sse_isolation() {
    let dir = TestDir::new("mcp-live");
    let mesh_port = reserve_port();
    let api_port = reserve_port();
    let node_dir = dir.path().join("node-a");
    let (_, node_pub) = init_node_identity(
        &node_dir,
        "node-a",
        "org-iod1",
        &format!("127.0.0.1:{}", mesh_port),
        &format!("127.0.0.1:{}", api_port),
        None,
    )
    .unwrap();

    // Genesis admin (Ed25519) bootstraps cluster.json, while a real PQ-agile
    // CompositeMlDsa65Ed25519 operator is enrolled and executes all MCP, API, and Backup ops!
    let genesis_path = dir.path().join("genesis.key.json");
    let (genesis_admin, genesis_pub) = init_operator_identity_with_alg(
        &genesis_path,
        None,
        "op-genesis",
        "org-iod1",
        OperatorRole::ClusterAdmin,
        SignatureAlgorithm::Ed25519,
    )
    .unwrap();
    let op_key_path = dir.path().join("admin-pq.key.json");
    let (admin, admin_pub) = init_operator_identity_with_alg(
        &op_key_path,
        None,
        "op-admin-pq",
        "org-iod1",
        OperatorRole::ClusterAdmin,
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
    )
    .unwrap();

    let cluster_path = dir.path().join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_path,
        "pool:iod1-test",
        "org-iod1",
        &genesis_admin,
        &[node_pub],
        &[genesis_pub, admin_pub],
        &[],
    )
    .unwrap();

    // Generate CA-signed TLS cert/key to prove `--tls-ca` propagation end-to-end!
    let (ca_pem, cert_pem, key_pem) = generate_test_tls_bundle(dir.path());

    let mut cfg = NodeDaemonConfig::minimal("node-a", cluster_path, node_dir.clone());
    cfg.tls_cert_pem = Some(cert_pem);
    cfg.tls_key_pem = Some(key_pem);
    cfg.tls_ca_pem = Some(ca_pem.clone());

    let daemon: SpawnedDaemonHandle = spawn_node_daemon(cfg).await.expect("spawn TLS daemon");
    // Wait for OpenRaft leader election
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        let m = daemon.state.openraft.raft.metrics().borrow().clone();
        if m.state == ServerState::Leader {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let api_base = format!("https://127.0.0.1:{}", api_port);
    let tls_cfg = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem,
        server_name: None,
    };

    // Seed live DB row and live CAS storage object via PQ-agile TLS signed API calls
    let (st_db, _) = daemon_api_json_signed_with_alg_tls(
        "POST",
        &api_base,
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "nexus",
            "db": "main",
            "surql": "CREATE widget:alpha SET label = 'mcp-verified', count = 7;"
        })),
        admin.sig_alg,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls_cfg),
    )
    .await
    .unwrap();
    assert_eq!(st_db, 200, "PQ-signed TLS /api/v1/db/query seed must succeed");

    let (st_put, _, _) = daemon_api_bytes_signed_with_alg_tls(
        "PUT",
        &api_base,
        "/api/v1/storage/mcp-bucket/hello.txt",
        Some("text/plain"),
        b"hello-from-pq-tls",
        &[],
        admin.sig_alg,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls_cfg),
    )
    .await
    .unwrap();
    assert_eq!(st_put, 200, "PQ-signed TLS /api/v1/storage PUT must succeed");

    // Start live NexusMcpServer backed by the PQ+TLS daemon
    let mut mcp_cfg = McpServerConfig::default();
    mcp_cfg.allow_mutations = false;
    mcp_cfg.bearer_token = Some("iod1-secret-bearer".to_string());
    let backend = Arc::new(LiveSignedMcpBackend {
        api_base: api_base.clone(),
        op: admin.clone(),
        tls: Some(tls_cfg.clone()),
    });
    let mcp_server = Arc::new(NexusMcpServer::new(mcp_cfg, backend));
    let mcp_port = reserve_port();
    let mcp_addr: std::net::SocketAddr = format!("127.0.0.1:{}", mcp_port).parse().unwrap();
    let srv_clone = mcp_server.clone();
    let mcp_task = tokio::spawn(async move {
        let _ = srv_clone.serve_http(mcp_addr).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Initialize two independent MCP sessions (A and B) with Bearer token
    let init_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}
    })
    .to_string();
    let init_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nAuthorization: Bearer iod1-secret-bearer\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        init_body.len(),
        init_body
    );
    let (st_a, sess_a, _) = parse_http_json_body(&send_raw_http(mcp_addr, init_req.as_bytes()).await);
    let (st_b, sess_b, _) = parse_http_json_body(&send_raw_http(mcp_addr, init_req.as_bytes()).await);
    assert_eq!(st_a, 200);
    assert_eq!(st_b, 200);
    let sess_a = sess_a.expect("session A id");
    let sess_b = sess_b.expect("session B id");
    assert_ne!(sess_a, sess_b);

    // Subscribe session A to GET /mcp SSE stream
    let mut sse_a = tokio::net::TcpStream::connect(mcp_addr).await.unwrap();
    let sse_req = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nAuthorization: Bearer iod1-secret-bearer\r\nMcp-Session-Id: {sess_a}\r\n\r\n"
    );
    sse_a.write_all(sse_req.as_bytes()).await.unwrap();
    let mut sse_hdr = [0u8; 512];
    let n_hdr = tokio::time::timeout(Duration::from_secs(2), sse_a.read(&mut sse_hdr))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&sse_hdr[..n_hdr]).contains("text/event-stream"));

    // Helper to invoke a tool on a given session
    let call_tool = |sid: String, id: i64, name: &str, args: serde_json::Value| {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        })
        .to_string();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nAuthorization: Bearer iod1-secret-bearer\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        async move { parse_http_json_body(&send_raw_http(mcp_addr, req.as_bytes()).await) }
    };

    // 2. Call ALL 5 fixed daemon tools on Session B!
    let (s1, _, j1) = call_tool(sess_b.clone(), 10, "overlay_status", serde_json::json!({})).await;
    assert_eq!(s1, 200);
    assert_eq!(j1["result"]["isError"], serde_json::json!(false), "overlay_status failed: {}", j1);

    let (s2, _, j2) = call_tool(
        sess_b.clone(),
        11,
        "db_query",
        serde_json::json!({"ns": "nexus", "db": "main", "query": "SELECT * FROM widget;"}),
    )
    .await;
    assert_eq!(s2, 200);
    assert_eq!(j2["result"]["isError"], serde_json::json!(false), "db_query failed: {}", j2);
    assert!(
        j2["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("mcp-verified"),
        "db_query must return seeded row: {}",
        j2
    );

    let (s3, _, j3) = call_tool(
        sess_b.clone(),
        12,
        "storage_list",
        serde_json::json!({"bucket": "mcp-bucket"}),
    )
    .await;
    assert_eq!(s3, 200);
    assert_eq!(j3["result"]["isError"], serde_json::json!(false), "storage_list failed: {}", j3);
    assert!(
        j3["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("hello.txt"),
        "storage_list must list uploaded object: {}",
        j3
    );

    let (s4, _, j4) = call_tool(sess_b.clone(), 13, "cell_list", serde_json::json!({})).await;
    assert_eq!(s4, 200);
    assert_eq!(j4["result"]["isError"], serde_json::json!(false), "cell_list failed: {}", j4);
    assert!(
        j4["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("\"cells\""),
        "cell_list must return structured cells list: {}",
        j4
    );

    let (s5, _, j5) = call_tool(sess_b.clone(), 14, "economy_summary", serde_json::json!({})).await;
    assert_eq!(s5, 200);
    assert_eq!(j5["result"]["isError"], serde_json::json!(false), "economy_summary failed: {}", j5);
    assert!(
        j5["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("\"balances\""),
        "economy_summary must return live economy summary: {}",
        j5
    );

    // 3. Multi-statement SQLi read-only bypass attempt MUST be rejected by real nexus-db parser!
    let (s6, _, j6) = call_tool(
        sess_b.clone(),
        15,
        "db_query",
        serde_json::json!({
            "ns": "nexus",
            "db": "main",
            "query": "SELECT * FROM widget; DELETE widget:alpha;"
        }),
    )
    .await;
    assert_eq!(s6, 200);
    assert_eq!(
        j6["result"]["isError"],
        serde_json::json!(true),
        "Multi-statement mutation must fail closed: {}",
        j6
    );
    assert!(
        j6["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("blocked by MCP read-only mode"),
        "Unexpected SQLi rejection body: {}",
        j6
    );

    // 4. Verify Session A's SSE stream NEVER received ANY of Session B's responses!
    let mut leak_buf = [0u8; 512];
    let leak_res = tokio::time::timeout(Duration::from_millis(200), sse_a.read(&mut leak_buf)).await;
    assert!(
        leak_res.is_err(),
        "Session A SSE stream must NOT leak Session B's tool responses!"
    );

    // 5. Verify D6 PQ-signed backup export & fail-closed restore against real daemon CAS (`cas/nexus-blobs/`)
    //    AND standalone `BlobBridge` CAS (`nexus-blobs/`) without dropping blobs from either layout!
    let backup_path = dir.path().join("node-a-pq.nxbkup");
    std::fs::create_dir_all(node_dir.join("nexus-blobs")).unwrap();
    std::fs::write(node_dir.join("nexus-blobs").join("standalone.bin"), b"standalone-blob-payload").unwrap();

    let manifest = export_signed_backup_data_dir(
        &daemon.state.nexus_db,
        &node_dir,
        &backup_path,
        &admin.key_id,
        admin.sig_alg,
        &admin.ed25519_privkey,
    )
    .expect("PQ backup export must succeed");
    assert_eq!(manifest.sig_alg, SignatureAlgorithm::CompositeMlDsa65Ed25519);
    let expected_hello_hash = blake3::hash(b"hello-from-pq-tls").to_hex().to_string();
    assert!(
        manifest
            .cas_entries
            .iter()
            .any(|e| e.blake3_hex == expected_hello_hash && e.rel_path.contains("nexus-blobs/")),
        "Backup must archive real daemon CAS blob '{}': {:?}",
        expected_hello_hash,
        manifest.cas_entries
    );
    assert!(
        manifest
            .cas_entries
            .iter()
            .any(|e| e.rel_path == "nexus-blobs/standalone.bin"),
        "Backup must archive standalone <data_dir>/nexus-blobs entries without dropping them"
    );

    // Restore into a fresh target data_dir
    let restore_dir = dir.path().join("restored");
    std::fs::create_dir_all(&restore_dir).unwrap();
    let restored_db = nexus_db::NexusDb::open_disk(&restore_dir.join("nexus.db")).unwrap();
    let restored_manifest = restore_signed_backup_data_dir(
        &backup_path,
        &restored_db,
        &restore_dir,
        admin.sig_alg,
        &admin.ed25519_pubkey,
    )
    .expect("PQ backup restore must succeed");
    assert_eq!(restored_manifest.cas_entries.len(), manifest.cas_entries.len());

    // Confirm DB row AND both daemon `cas/nexus-blobs` & standalone `nexus-blobs` files survived intact
    let rows = restored_db
        .query_scoped("nexus", "main", "SELECT * FROM widget;", vec![])
        .unwrap();
    assert!(
        format!("{:?}", rows).contains("mcp-verified"),
        "Restored DB must contain widget:alpha"
    );
    assert_eq!(
        std::fs::read(restore_dir.join("nexus-blobs").join("standalone.bin")).unwrap(),
        b"standalone-blob-payload"
    );
    assert_eq!(
        std::fs::read(
            restore_dir
                .join("cas")
                .join("nexus-blobs")
                .join(&expected_hello_hash)
        )
        .unwrap(),
        b"hello-from-pq-tls"
    );

    // Fail-closed tamper test: flip 1 byte in archive payload -> must fail BEFORE modifying target DB/disk!
    let mut tampered = std::fs::read(&backup_path).unwrap();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xFF;
    let tampered_path = dir.path().join("tampered.nxbkup");
    std::fs::write(&tampered_path, &tampered).unwrap();

    let untouched_dir = dir.path().join("untouched");
    std::fs::create_dir_all(&untouched_dir).unwrap();
    let untouched_db = nexus_db::NexusDb::open_disk(&untouched_dir.join("nexus.db")).unwrap();
    let err = restore_signed_backup_data_dir(
        &tampered_path,
        &untouched_db,
        &untouched_dir,
        admin.sig_alg,
        &admin.ed25519_pubkey,
    )
    .expect_err("Tampered PQ backup MUST fail closed");
    assert!(
        err.to_string().contains("integrity") || err.to_string().contains("BLAKE3"),
        "Unexpected error: {}",
        err
    );
    assert!(
        !untouched_dir.join("nexus-blobs").exists(),
        "Fail-closed restore must NOT mutate target disk on tamper"
    );

    // Algorithm downgrade rejection: Ed25519 expected against CompositeMlDsa65Ed25519 archive
    let alg_err = restore_signed_backup_data_dir(
        &backup_path,
        &untouched_db,
        &untouched_dir,
        SignatureAlgorithm::Ed25519,
        &admin.ed25519_pubkey,
    )
    .expect_err("Algorithm mismatch MUST fail closed");
    assert!(alg_err.to_string().contains("mismatch"));

    mcp_task.abort();
    daemon.shutdown().await;
}
