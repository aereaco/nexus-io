//! Workstream 2 — Unified Replicated `Nexus-IDP`, Post-Quantum `NEXUS-ID-v2` Identity Migration
//! Preserving Immutable `nxid_*`, and Execution-Layer Tenant Isolation Across HTTP, Multi-Statement
//! `USE NS` Escape Attacks, Raw KV, WebSocket RPC, SSE, and `pgwire` E2E Suite.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nexus_db::pgwire::PgWireSession;
use nexus_io::daemon::client::{
    daemon_api_json_signed_tls, daemon_api_raw_bytes_tls, decode_pem_blocks, DaemonTlsClientConfig,
};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::iam::idp::canonical_rotation_bytes_v2;
use nexus_io::security::crypto::{generate_signing_keypair, sign_message};
use nexus_io::security::{
    build_rustls_provider_for_profile, init_node_identity, init_operator_identity, now_ms,
    CryptoProfile, OperatorRole, SignatureAlgorithm,
};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn reserve_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("w2-ca.key");
    let ca_cert = dir.join("w2-ca.crt");
    let srv_key = dir.join("w2-srv.key");
    let srv_csr = dir.join("w2-srv.csr");
    let srv_cert = dir.join("w2-srv.crt");
    let ext_file = dir.join("w2-srv.ext");

    assert!(Command::new("openssl")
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
            "/CN=Nexus-W2-Test-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .unwrap()
        .success());

    assert!(Command::new("openssl")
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
        .unwrap()
        .success());

    std::fs::write(
        &ext_file,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();

    assert!(Command::new("openssl")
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
        .unwrap()
        .success());

    (
        std::fs::read(&ca_cert).unwrap(),
        std::fs::read(&srv_cert).unwrap(),
        std::fs::read(&srv_key).unwrap(),
    )
}

fn encode_ws_client_text_frame(text: &str) -> Vec<u8> {
    let payload = text.as_bytes();
    let mask: [u8; 4] = [0x12, 0x34, 0x56, 0x78];
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x81);
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    frame
}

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
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(String::from_utf8_lossy(&payload).to_string())
}

fn encode_pg_startup(user: &str, database: &str, ns: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&196608u32.to_be_bytes());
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

async fn bearer_json_req(
    method: &str,
    base_url: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&serde_json::Value>,
    tls: &DaemonTlsClientConfig,
) -> (u16, serde_json::Value) {
    let body_bytes = body.map(|b| serde_json::to_vec(b).unwrap()).unwrap_or_default();
    let ct = if body.is_some() {
        Some("application/json")
    } else {
        None
    };
    let mut extra = Vec::new();
    if let Some(t) = token {
        extra.push(("Authorization".to_string(), format!("Bearer {}", t)));
    }
    let (code, _, raw) = daemon_api_raw_bytes_tls(
        method,
        base_url,
        path,
        ct,
        &body_bytes,
        None,
        &extra,
        Some(tls),
    )
    .await
    .unwrap();
    let json = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&raw).to_string() }));
    (code, json)
}

#[tokio::test]
async fn workstream_2_idp_pq_identity_migration_and_execution_layer_tenant_isolation() {
    let root = std::env::temp_dir().join(format!("nexus-w2-idp-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(&root);
    let tls = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: Some("localhost".to_string()),
    };

    let (admin, admin_pub) = init_operator_identity(
        &root.join("admin.json"),
        None,
        "op-w2-admin",
        "org-w2",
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
            "org-w2",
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
        "group-w2",
        "org-w2",
        &admin,
        &node_pubs,
        &[admin_pub],
        &[],
    )
    .unwrap();

    let mut pg_addrs = Vec::new();
    let mut daemons: Vec<SpawnedDaemonHandle> = Vec::new();
    for i in 0..3 {
        let pg_addr = format!("127.0.0.1:{}", reserve_port());
        let mut cfg = NodeDaemonConfig::minimal(
            node_pubs[i].node_id.clone(),
            cluster_path.clone(),
            node_dirs[i].clone(),
        );
        cfg.tls_cert_pem = Some(srv_pem.clone());
        cfg.tls_key_pem = Some(key_pem.clone());
        cfg.tls_ca_pem = Some(ca_pem.clone());
        cfg.pgwire_addr = Some(pg_addr.clone());
        cfg.wire_require_auth = true; // Enforce password auth on pgwire!
        pg_addrs.push(pg_addr);
        daemons.push(spawn_node_daemon(cfg).await.expect("spawn w2 daemon"));
    }

    // Wait for leader election & bootstrap keys replicated.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let mut ready = 0;
        for d in &daemons {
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
        if ready == 3 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "Cluster ready timeout");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let url0 = daemons[0].api_url.clone();
    let url1 = daemons[1].api_url.clone();
    let url2 = daemons[2].api_url.clone();

    // =========================================================================
    // 1. Cross-Node Tenant Registration & Replicated Sign-In
    // =========================================================================
    // Register Alice starting on legacy Ed25519 (to test live PQ migration preserving nxid_!)
    let (st_reg_a, body_reg_a) = bearer_json_req(
        "POST",
        &url0,
        "/api/v1/auth/register",
        None,
        Some(&serde_json::json!({
            "email": "alice@sovereign.example",
            "password": "StrongPassword!123",
            "display_name": "Alice",
            "org_slug": "alice_co",
            "sig_alg": "ed25519"
        })),
        &tls,
    )
    .await;
    assert_eq!(st_reg_a, 201, "Alice register failed: {}", body_reg_a);
    let alice_nxid = body_reg_a["identity_id"].as_str().unwrap().to_string();
    assert!(alice_nxid.starts_with("nxid_"));
    let alice_ns = body_reg_a["tenant_ns"].as_str().unwrap().to_string();
    assert_eq!(alice_ns, "tenant_alice_co");
    let alice_old_pk = body_reg_a["active_pubkey"].as_str().unwrap().to_string();
    let alice_old_sk = body_reg_a["secret_key_b64_once"].as_str().unwrap().to_string();

    // Register Bob on Node 1 directly with LAMPS Composite PQ key!
    let (st_reg_b, body_reg_b) = bearer_json_req(
        "POST",
        &url1,
        "/api/v1/auth/register",
        None,
        Some(&serde_json::json!({
            "email": "bob@sovereign.example",
            "password": "BobPassword!456",
            "display_name": "Bob",
            "org_slug": "bob_co"
        })),
        &tls,
    )
    .await;
    assert_eq!(st_reg_b, 201, "Bob register failed: {}", body_reg_b);
    assert_eq!(body_reg_b["active_sig_alg"], "composite-mldsa65-ed25519");
    let bob_ns = body_reg_b["tenant_ns"].as_str().unwrap().to_string();
    assert_eq!(bob_ns, "tenant_bob_co");

    // Sign in Alice on Node 2 -> receive replicated `nxss_*` token!
    let (st_in_a, body_in_a) = bearer_json_req(
        "POST",
        &url2,
        "/api/v1/auth/signin",
        None,
        Some(&serde_json::json!({
            "email": "alice@sovereign.example",
            "password": "StrongPassword!123"
        })),
        &tls,
    )
    .await;
    assert_eq!(st_in_a, 200, "Alice signin failed: {}", body_in_a);
    let alice_tok = body_in_a["session_token"].as_str().unwrap().to_string();
    assert!(alice_tok.starts_with("nxss_"));

    // Sign in Bob on Node 0 and seed a secret record in Bob's isolated namespace!
    let (st_in_b, body_in_b) = bearer_json_req(
        "POST",
        &url0,
        "/api/v1/auth/signin",
        None,
        Some(&serde_json::json!({
            "email": "bob@sovereign.example",
            "password": "BobPassword!456"
        })),
        &tls,
    )
    .await;
    assert_eq!(st_in_b, 200);
    let bob_tok = body_in_b["session_token"].as_str().unwrap().to_string();

    let (st_bob_w, body_bob_w) = bearer_json_req(
        "POST",
        &url1,
        "/api/v1/db/query",
        Some(&bob_tok),
        Some(&serde_json::json!({
            "ns": bob_ns,
            "db": "main",
            "surql": "CREATE secrets:s1 SET secret = 'bob-eyes-only';"
        })),
        &tls,
    )
    .await;
    assert_eq!(st_bob_w, 200, "Bob own-namespace write failed: {}", body_bob_w);

    // =========================================================================
    // 2. Zero-Disruption PQ Identity Migration (`Ed25519 -> CompositeMlDsa65Ed25519`)
    // =========================================================================
    let (alice_pq_sk, alice_pq_pk) =
        generate_signing_keypair(SignatureAlgorithm::CompositeMlDsa65Ed25519).unwrap();
    let rot_ts = now_ms();
    let rot_payload = canonical_rotation_bytes_v2(
        &alice_nxid,
        1,
        SignatureAlgorithm::Ed25519,
        &alice_old_pk,
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
        &alice_pq_pk,
        rot_ts,
    );
    let sig_by_prev =
        sign_message(SignatureAlgorithm::Ed25519, &alice_old_sk, &rot_payload).unwrap();
    let pop_sig_by_new = sign_message(
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
        &alice_pq_sk,
        &rot_payload,
    )
    .unwrap();

    // Forged proof-of-possession MUST fail (401)!
    let (st_bad_rot, _) = bearer_json_req(
        "POST",
        &url1,
        "/api/v1/auth/rotate-key",
        Some(&alice_tok),
        Some(&serde_json::json!({
            "new_sig_alg": "composite_ml_dsa65_ed25519",
            "new_pubkey": alice_pq_pk,
            "rotated_at_ms": rot_ts,
            "sig_by_prev": sig_by_prev,
            "pop_sig_by_new": B64.encode(b"forged-pop-sig")
        })),
        &tls,
    )
    .await;
    assert_eq!(st_bad_rot, 401, "Forged PQ PoP signature MUST be rejected");

    // Valid dual-signed migration MUST succeed and preserve immutable `nxid_*` across ALL 3 nodes!
    let (st_rot, body_rot) = bearer_json_req(
        "POST",
        &url1,
        "/api/v1/auth/rotate-key",
        Some(&alice_tok),
        Some(&serde_json::json!({
            "new_sig_alg": "composite_ml_dsa65_ed25519",
            "new_pubkey": alice_pq_pk,
            "rotated_at_ms": rot_ts,
            "sig_by_prev": sig_by_prev,
            "pop_sig_by_new": pop_sig_by_new
        })),
        &tls,
    )
    .await;
    assert_eq!(st_rot, 200, "PQ identity migration failed: {}", body_rot);
    assert_eq!(body_rot["identity_id"], alice_nxid);
    assert_eq!(body_rot["active_sig_alg"], "composite-mldsa65-ed25519");

    for u in [&url0, &url1, &url2] {
        let (st_me, body_me) = bearer_json_req("GET", u, "/api/v1/auth/me", Some(&alice_tok), None, &tls).await;
        assert_eq!(st_me, 200, "/auth/me failed on {}: {}", u, body_me);
        assert_eq!(body_me["identity"]["identity_id"], alice_nxid);
        assert_eq!(body_me["identity"]["active_sig_alg"], "composite-mldsa65-ed25519");
        assert_eq!(body_me["identity"]["key_history"].as_array().unwrap().len(), 1);
    }

    // =========================================================================
    // 3. Execution-Layer Tenant Isolation Across EVERY Access Path
    // =========================================================================
    // 3a. Alice can write & read her own namespace (`tenant_alice_co`) via SQL and raw KV!
    let (st_a_ok, _) = bearer_json_req(
        "POST",
        &url0,
        "/api/v1/db/query",
        Some(&alice_tok),
        Some(&serde_json::json!({
            "ns": alice_ns,
            "db": "main",
            "surql": "CREATE notes:n1 SET text = 'alice-private-note';"
        })),
        &tls,
    )
    .await;
    assert_eq!(st_a_ok, 200);

    let (st_kv_ok, _, _) = daemon_api_raw_bytes_tls(
        "PUT",
        &url2,
        &format!("/api/v1/db/kv/{}/main/mykey", alice_ns),
        Some("application/octet-stream"),
        b"alice-raw-bytes",
        None,
        &[("Authorization".to_string(), format!("Bearer {}", alice_tok))],
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_kv_ok, 200);

    // 3b. Cross-tenant SQL read of Bob's namespace MUST be 403 Forbidden!
    let (st_x_bob, body_x_bob) = bearer_json_req(
        "POST",
        &url0,
        "/api/v1/db/query",
        Some(&alice_tok),
        Some(&serde_json::json!({
            "ns": bob_ns,
            "db": "main",
            "surql": "SELECT * FROM secrets;"
        })),
        &tls,
    )
    .await;
    assert_eq!(st_x_bob, 403, "Cross-tenant SQL MUST be 403: {}", body_x_bob);

    // 3c. Direct `nexus::system` read MUST be 403 Forbidden!
    let (st_x_sys, _) = bearer_json_req(
        "POST",
        &url1,
        "/api/v1/db/query",
        Some(&alice_tok),
        Some(&serde_json::json!({
            "ns": "nexus",
            "db": "system",
            "surql": "SELECT * FROM sys_tenant_identities;"
        })),
        &tls,
    )
    .await;
    assert_eq!(st_x_sys, 403, "Tenant read of nexus::system MUST be 403");

    // 3d. Multi-statement `USE NS` execution-layer escape attack MUST be 403 Forbidden!
    let (st_use_esc, body_use_esc) = bearer_json_req(
        "POST",
        &url2,
        "/api/v1/db/query",
        Some(&alice_tok),
        Some(&serde_json::json!({
            "ns": alice_ns,
            "db": "main",
            "surql": "USE NS nexus; USE DB system; SELECT * FROM sys_tenant_identities;"
        })),
        &tls,
    )
    .await;
    assert_eq!(
        st_use_esc, 403,
        "USE NS nexus; USE DB system escape MUST be blocked inside NexusDb (403): {}",
        body_use_esc
    );

    // 3e. Cross-tenant raw KV PUT & GET MUST be 403 Forbidden!
    let (st_kv_bob, _, _) = daemon_api_raw_bytes_tls(
        "PUT",
        &url0,
        &format!("/api/v1/db/kv/{}/main/hijack", bob_ns),
        Some("application/octet-stream"),
        b"evil",
        None,
        &[("Authorization".to_string(), format!("Bearer {}", alice_tok))],
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_kv_bob, 403, "Cross-tenant KV PUT MUST be 403");

    let (st_kv_sys, _, _) = daemon_api_raw_bytes_tls(
        "GET",
        &url1,
        "/api/v1/db/kv/nexus/system/secret",
        None,
        &[],
        None,
        &[("Authorization".to_string(), format!("Bearer {}", alice_tok))],
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_kv_sys, 403, "Tenant KV GET on nexus::system MUST be 403");

    // 3f. Cross-tenant SSE `/api/v1/db/live` MUST be 403 Forbidden!
    let (st_sse_sys, _, _) = daemon_api_raw_bytes_tls(
        "GET",
        &url0,
        "/api/v1/db/live?ns=nexus&db=system&table=*&max_events=1",
        None,
        &[],
        None,
        &[("Authorization".to_string(), format!("Bearer {}", alice_tok))],
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_sse_sys, 403, "Tenant SSE on nexus::system MUST be 403");

    // 3g. WebSocket `/api/v1/db/rpc` `use` escape attack MUST be blocked inside `RpcSession`!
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
    let tcp_ws = TcpStream::connect(&daemons[1].state.api_addr).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut ws_tls = tokio_rustls::TlsConnector::from(Arc::new(client_cfg))
        .connect(sni, tcp_ws)
        .await
        .unwrap();
    let ws_key = B64.encode(b"nexus-w2-ws-key!");
    let upgrade_req = format!(
        "GET /api/v1/db/rpc?ns={}&db=main HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer {}\r\n\r\n",
        alice_ns, daemons[1].state.api_addr, ws_key, alice_tok
    );
    ws_tls.write_all(upgrade_req.as_bytes()).await.unwrap();
    ws_tls.flush().await.unwrap();
    let mut resp_buf = Vec::new();
    let mut one = [0u8; 1];
    while !resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
        ws_tls.read_exact(&mut one).await.unwrap();
        resp_buf.push(one[0]);
    }
    assert!(String::from_utf8_lossy(&resp_buf).starts_with("HTTP/1.1 101"));

    // Attempt `use` RPC escape to `nexus/system`!
    let use_esc = encode_ws_client_text_frame(r#"{"id":1,"method":"use","params":["nexus","system"]}"#);
    ws_tls.write_all(&use_esc).await.unwrap();
    ws_tls.flush().await.unwrap();
    let ws_reply = read_ws_server_text_frame(&mut ws_tls).await.unwrap();
    assert!(
        ws_reply.contains("IAM Violation"),
        "WS RPC `use nexus/system` escape MUST fail with IAM Violation: {}",
        ws_reply
    );
    drop(ws_tls);

    // 3h. Authenticated PostgreSQL v3 (`pgwire`) tenant user CANNOT escape to `nexus::system`!
    let (st_u, body_u) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": alice_ns,
            "db": "main",
            "surql": "DEFINE USER pg_alice ON NAMESPACE PASSWORD 'PgSecret!99' ROLES VIEWER;"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_u, 200, "DEFINE USER failed: {}", body_u);

    let mut pg_tcp = TcpStream::connect(&pg_addrs[2]).await.unwrap();
    pg_tcp
        .write_all(&encode_pg_startup("pg_alice", "main", &alice_ns))
        .await
        .unwrap();
    let mut pg_auth_req = [0u8; 64];
    let n = pg_tcp.read(&mut pg_auth_req).await.unwrap();
    assert!(n >= 9 && pg_auth_req[0] == b'R' && pg_auth_req[8] == 3); // AuthCleartextPassword!
    pg_tcp
        .write_all(&PgWireSession::encode_password_frame("PgSecret!99"))
        .await
        .unwrap();
    let mut pg_ok = [0u8; 128];
    let n2 = pg_tcp.read(&mut pg_ok).await.unwrap();
    assert!(
        n2 >= 14 && pg_ok[0] == b'R' && pg_ok[8] == 0,
        "Expected PG AuthOk, got n2={} bytes={:?} text={:?}",
        n2,
        &pg_ok[..n2],
        String::from_utf8_lossy(&pg_ok[..n2])
    ); // AuthOk!

    // Attempt `USE NS nexus; USE DB system;` escape over pgwire!
    let pg_attack = PgWireSession::encode_query_frame(
        "USE NS nexus; USE DB system; SELECT * FROM sys_tenant_identities;",
    );
    pg_tcp.write_all(&pg_attack).await.unwrap();
    let mut pg_err = [0u8; 1024];
    let ne = pg_tcp.read(&mut pg_err).await.unwrap();
    let pg_err_text = String::from_utf8_lossy(&pg_err[..ne]);
    assert!(
        pg_err[0] == b'E' && pg_err_text.contains("IAM Violation"),
        "pgwire tenant escape MUST fail with PG Error + IAM Violation: {:?}",
        pg_err_text
    );
    drop(pg_tcp);

    // =========================================================================
    // 4. Cluster-Wide Session Signout & `/.well-known/jwks.json`
    // =========================================================================
    let (st_out, _) = bearer_json_req(
        "POST",
        &url0,
        "/api/v1/auth/signout",
        Some(&alice_tok),
        None,
        &tls,
    )
    .await;
    assert_eq!(st_out, 200);

    // Revoked session MUST be rejected (401) across ALL nodes!
    for u in [&url0, &url1, &url2] {
        let (st_rev, _) = bearer_json_req("GET", u, "/api/v1/auth/me", Some(&alice_tok), None, &tls).await;
        assert_eq!(st_rev, 401, "Signed-out session MUST be 401 on {}", u);
    }

    // JWKS endpoint serves active keys + crypto profile.
    let (st_jwks, jwks) = bearer_json_req("GET", &url0, "/.well-known/jwks.json", None, None, &tls).await;
    assert_eq!(st_jwks, 200);
    assert!(!jwks["keys"].as_array().unwrap().is_empty());
    assert_eq!(jwks["group_id"], "group-w2");

    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root);
}
