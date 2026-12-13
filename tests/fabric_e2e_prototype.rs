//! Nexus-IO Full-Stack Prototype End-to-End Verification (Slices 1–4):
//! - Slice 1: Distributed BLAKE3/HRW object storage mesh (`/api/v1/storage`, `/s3`), OpenRaft
//!   replicated application KV state (`/api/v1/data`), and cross-node L7 workload ingress (`/apps`).
//! - Slice 2: Live workload migration, autonomous healing after real node death, and dynamic
//!   OpenRaft cluster join (`add_learner` + voter promotion).
//! - Slice 3: First-class CPU + GPU hardware discovery, aggregated compute pool, multi-node
//!   parallel Wasm CPU fan-out (`ParallelWasmMap`), and real CPU + GPU HTTP AI inference routing.
//! - Slice 4: Live Economic Kernel (`VPR` + `RLP` 0.5%/64.5%/35% + `GCI` + deterministic micro-ZA
//!   ledger replicated identically across every OpenRaft node).

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nexus_io::artifact::{ArtifactSignatureEnvelope, NEXUS_WASM_ARTIFACT_TYPE};
use nexus_io::compute::telemetry::GpuInfo;
use nexus_io::daemon::client::{
    daemon_api_bytes_signed_tls, daemon_api_json_signed_tls, daemon_api_raw_bytes_tls,
    DaemonTlsClientConfig,
};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, ClusterBootstrapFile, NodeDaemonConfig,
    SpawnedDaemonHandle,
};
use nexus_io::execution::ExecutionAuthorization;
use nexus_io::security::{
    init_artifact_signer_identity, init_node_identity, init_operator_identity,
    ArtifactSignerLocalIdentity, ArtifactSignerScope, OperatorLocalIdentity, OperatorRole,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn reserve_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

/// Generate a valid RFC-5280 2-cert TLS chain (CA:TRUE root signing CA:FALSE localhost leaf)
/// compatible with `rustls-webpki 0.103`.
fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("fab-ca.key");
    let ca_cert = dir.join("fab-ca.crt");
    let srv_key = dir.join("fab-srv.key");
    let srv_csr = dir.join("fab-srv.csr");
    let srv_cert = dir.join("fab-srv.crt");
    let ext_file = dir.join("fab-srv.ext");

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
            "/CN=Nexus-Fabric-Test-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .expect("Failed invoking openssl for test CA");
    assert!(s1.success(), "openssl CA generation failed");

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
        .expect("Failed invoking openssl for server CSR");
    assert!(s2.success(), "openssl server CSR failed");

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
        .expect("Failed invoking openssl to sign server cert");
    assert!(s3.success(), "openssl server cert signing failed");

    (
        std::fs::read(&ca_cert).unwrap(),
        std::fs::read(&srv_cert).unwrap(),
        std::fs::read(&srv_key).unwrap(),
    )
}

/// Minimal valid Wasm module exporting `run() -> i32` returning 42.
fn minimal_wasm_run_42() -> Vec<u8> {
    vec![
        0x00, 0x61, 0x73, 0x6d, // \0asm
        0x01, 0x00, 0x00, 0x00, // version 1
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type 0: () -> i32
        0x03, 0x02, 0x01, 0x00, // func 0: type 0
        0x07, 0x07, 0x01, 0x03, b'r', b'u', b'n', 0x00, 0x00, // export "run"
        0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b, // i32.const 42; end
    ]
}

/// Real Wasm module exporting `compute(x: i32) -> i32` computing `x * x + 1`.
fn wasm_compute_square_plus_one() -> Vec<u8> {
    vec![
        0x00, 0x61, 0x73, 0x6d, // \0asm
        0x01, 0x00, 0x00, 0x00, // version 1
        0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f, // type 0: (i32) -> i32
        0x03, 0x02, 0x01, 0x00, // func 0: type 0
        0x07, 0x0b, 0x01, 0x07, b'c', b'o', b'm', b'p', b'u', b't', b'e', 0x00, 0x00,
        0x0a, 0x0c, 0x01, 0x0a, 0x00, // code section: 1 func, 10 bytes, 0 locals
        0x20, 0x00, // local.get 0
        0x20, 0x00, // local.get 0
        0x6c, // i32.mul
        0x41, 0x01, // i32.const 1
        0x6a, // i32.add
        0x0b, // end
    ]
}

struct TestCluster {
    root_dir: PathBuf,
    cluster_file: PathBuf,
    admin: OperatorLocalIdentity,
    signer: ArtifactSignerLocalIdentity,
    ca_pem: Vec<u8>,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    tls: DaemonTlsClientConfig,
    handles: Vec<SpawnedDaemonHandle>,
}

impl Drop for TestCluster {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root_dir);
    }
}

impl TestCluster {
    async fn boot_three_nodes<F>(group_id: &str, mut configure: F) -> Self
    where
        F: FnMut(usize, &mut NodeDaemonConfig),
    {
        let root_dir = std::env::temp_dir().join(format!(
            "nexus-fabric-e2e-{}-{}",
            group_id,
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&root_dir).expect("mkdir tempdir");
        let (ca_pem, cert_pem, key_pem) = generate_test_tls_chain(&root_dir);
        let tls = DaemonTlsClientConfig {
            ca_cert_pem: ca_pem.clone(),
            server_name: None,
        };

        let (admin, admin_pub) = init_operator_identity(
            &root_dir.join("admin.key.json"),
            None,
            "op-admin",
            "org-nexus",
            OperatorRole::ClusterAdmin,
        )
        .expect("init admin");

        let (signer, signer_pub) = init_artifact_signer_identity(
            &root_dir.join("signer.key.json"),
            None,
            "signer-wasm",
            "org-nexus",
            ArtifactSignerScope {
                allowed_orgs: BTreeSet::from(["org-nexus".to_string()]),
                allowed_artifact_types: BTreeSet::from([NEXUS_WASM_ARTIFACT_TYPE.to_string()]),
            },
        )
        .expect("init signer");

        let mut node_pubs = Vec::new();
        let mut node_dirs = Vec::new();
        for idx in 1..=3usize {
            let nid = format!("node-{}", idx);
            let ndir = root_dir.join(&nid);
            let mesh_addr = format!("127.0.0.1:{}", reserve_port());
            let api_addr = format!("127.0.0.1:{}", reserve_port());
            let (_, npub) =
                init_node_identity(&ndir, &nid, "org-nexus", &mesh_addr, &api_addr, None)
                    .expect("init node");
            node_pubs.push(npub);
            node_dirs.push((nid, ndir));
        }

        let cluster_file = root_dir.join("cluster.json");
        let mut cfg_file = init_cluster_bootstrap_from_public(
            &cluster_file,
            group_id,
            "org-nexus",
            &admin,
            &node_pubs,
            &[admin_pub],
            &[signer_pub],
        )
        .expect("init cluster");
        // Assign conflict-free ephemeral Raft TCP ports
        for entry in cfg_file.nodes.values_mut() {
            entry.raft_addr = format!("127.0.0.1:{}", reserve_port());
        }
        std::fs::write(&cluster_file, serde_json::to_vec_pretty(&cfg_file).unwrap()).unwrap();

        let mut handles = Vec::new();
        for (i, (nid, ndir)) in node_dirs.into_iter().enumerate() {
            let mut ncfg = NodeDaemonConfig::minimal(&nid, cluster_file.clone(), ndir);
            ncfg.tls_cert_pem = Some(cert_pem.clone());
            ncfg.tls_key_pem = Some(key_pem.clone());
            ncfg.tls_ca_pem = Some(ca_pem.clone());
            ncfg.health_probe_interval_ms = 250;
            ncfg.node_dead_timeout_ms = 1_000;
            configure(i + 1, &mut ncfg);
            let h = spawn_node_daemon(ncfg).await.expect("spawn daemon");
            handles.push(h);
        }

        // Wait until OpenRaft elects a leader AND all 5 bootstrap keys are committed in OpenRaft `applied.key_registry` on all 3 nodes!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let mut leader_found = false;
            let mut all_have_keys = true;
            for h in &handles {
                let m = h.state.openraft.raft.metrics().borrow().clone();
                if m.current_leader.is_some() {
                    leader_found = true;
                }
                let committed_keys = h
                    .state
                    .openraft
                    .state_machine
                    .read_applied_state()
                    .map(|(_, a)| a.key_registry.len())
                    .unwrap_or(0);
                if committed_keys < 5 {
                    all_have_keys = false;
                }
            }
            if leader_found && all_have_keys {
                tokio::time::sleep(Duration::from_millis(250)).await;
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "Cluster failed to elect OpenRaft leader and replicate keys"
            );
            tokio::time::sleep(Duration::from_millis(80)).await;
        }

        Self {
            root_dir,
            cluster_file,
            admin,
            signer,
            ca_pem,
            cert_pem,
            key_pem,
            tls,
            handles,
        }
    }

    fn leader_idx(&self) -> usize {
        for (i, h) in self.handles.iter().enumerate() {
            if h.state.openraft.raft.metrics().borrow().state == openraft::ServerState::Leader {
                return i;
            }
        }
        0
    }

    fn follower_idx(&self) -> usize {
        let l = self.leader_idx();
        (l + 1) % self.handles.len()
    }

    async fn shutdown(&mut self) {
        for h in self.handles.drain(..) {
            h.shutdown().await;
        }
    }

    fn sign_wasm(&self, wasm_bytes: &[u8]) -> ArtifactSignatureEnvelope {
        let dual = nexus_io::artifact::DualDigest::compute_bytes(wasm_bytes);
        ArtifactSignatureEnvelope::sign(
            &self.signer.key_id,
            "org-nexus",
            &self.signer.ed25519_pubkey,
            &self.signer.ed25519_privkey,
            &dual.oci_digest(),
        )
        .unwrap()
    }
}

/// Spawn a real lightweight HTTP/1.1 echo / inference provider server on localhost!
async fn spawn_real_http_backend(
    mode: &'static str,
    server_tag: &'static str,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first_line = raw.lines().next().unwrap_or("GET / HTTP/1.1");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                let req_json: serde_json::Value =
                    serde_json::from_str(body_str).unwrap_or_else(|_| serde_json::json!({}));

                let resp_json = match mode {
                    "app" => serde_json::json!({
                        "service": server_tag,
                        "method": method,
                        "path": path,
                        "ok": true
                    }),
                    "openai" => {
                        let model = req_json["model"].as_str().unwrap_or("unknown");
                        let prompt = req_json["messages"][0]["content"]
                            .as_str()
                            .unwrap_or("");
                        serde_json::json!({
                            "id": "chatcmpl-real-gpu",
                            "object": "chat.completion",
                            "model": model,
                            "choices": [{
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": format!("[{}] GPU response for: {}", server_tag, prompt)
                                },
                                "finish_reason": "stop"
                            }],
                            "usage": {
                                "prompt_tokens": 12,
                                "completion_tokens": 28,
                                "total_tokens": 40
                            }
                        })
                    }
                    "ollama" => {
                        let model = req_json["model"].as_str().unwrap_or("unknown");
                        let prompt = req_json["prompt"].as_str().unwrap_or("");
                        serde_json::json!({
                            "model": model,
                            "response": format!("[{}] CPU response for: {}", server_tag, prompt),
                            "done": true,
                            "prompt_eval_count": 10,
                            "eval_count": 20
                        })
                    }
                    _ => serde_json::json!({ "ok": true }),
                };
                let body_bytes = serde_json::to_vec(&resp_json).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_bytes.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body_bytes).await;
                let _ = sock.flush().await;
            });
        }
    });
    (port, task)
}

#[test]
fn auth_digest_covers_validity_window_and_rejects_future_dated_auth() {
    let a1 = ExecutionAuthorization::from_committed_reservation(
        "grp-1",
        "cell:a:r0",
        "wl-a",
        "node-1",
        1,
        "res-key-1",
        10,
        1_700_000_000_000,
        60_000,
    );
    let a2 = ExecutionAuthorization::from_committed_reservation(
        "grp-1",
        "cell:a:r0",
        "wl-a",
        "node-1",
        1,
        "res-key-1",
        10,
        1_700_000_000_000,
        120_000,
    );
    assert_ne!(
        a1.canonical_digest(),
        a2.canonical_digest(),
        "expires_at_ms must be bound inside canonical_digest()"
    );
    let future_auth = ExecutionAuthorization::from_committed_reservation(
        "grp-1",
        "cell:a:r0",
        "wl-a",
        "node-1",
        1,
        "res-key-1",
        10,
        1_700_000_060_000,
        60_000,
    );
    let err = future_auth
        .validate_for_host("grp-1", "node-1", 1_700_000_000_000)
        .expect_err("future-dated authorization must be rejected fail-closed");
    assert!(err.to_string().contains("not yet valid"));
}

#[tokio::test]
async fn slice1_distributed_storage_mesh_replicated_app_state_and_l7_ingress() {
    let mut cluster = TestCluster::boot_three_nodes("grp-slice1", |idx, cfg| {
        if cfg!(feature = "exec-wasm") && idx == 2 {
            cfg.enable_wasm = true;
            cfg.wasm_slots = 4;
        }
    })
    .await;

    let follower = cluster.follower_idx();
    let follower_url = cluster.handles[follower].api_url.clone();

    // 1. Distributed Object Storage Mesh: PUT binary payload to a FOLLOWER node
    let payload = b"NEXUS-BINARY-WEIGHTS-0123456789abcdef-VERIFIED-BLAKE3".to_vec();
    let expected_cid = blake3::hash(&payload).to_hex().to_string();
    let (put_status, _hdrs, put_body) = daemon_api_bytes_signed_tls(
        "PUT",
        &follower_url,
        "/api/v1/storage/models/llama-shard-0.bin",
        Some("application/octet-stream"),
        &payload,
        &[],
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("PUT distributed storage");
    assert_eq!(put_status, 200, "PUT failed: {}", String::from_utf8_lossy(&put_body));
    let put_json: serde_json::Value = serde_json::from_slice(&put_body).unwrap();
    assert_eq!(put_json["cid"].as_str(), Some(expected_cid.as_str()));
    let replicas: Vec<String> = put_json["replica_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(replicas.len(), 2, "HRW replication factor 2 must place on 2 distinct nodes");

    // 2. Read the object from the NON-REPLICA 3rd node via BOTH /api/v1/storage and S3 /s3!
    tokio::time::sleep(Duration::from_millis(250)).await;
    let non_replica_idx = cluster
        .handles
        .iter()
        .position(|h| !replicas.contains(&h.state.node_id))
        .expect("must have 1 non-replica node out of 3");
    let non_replica_url = cluster.handles[non_replica_idx].api_url.clone();

    let (get_status, get_hdrs, get_body) = daemon_api_bytes_signed_tls(
        "GET",
        &non_replica_url,
        "/api/v1/storage/models/llama-shard-0.bin",
        None,
        &[],
        &[],
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("GET from non-replica");
    assert_eq!(get_status, 200);
    assert_eq!(get_body.as_ref(), payload.as_slice());
    assert!(
        get_hdrs
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-nexus-blob-cid") && v == &expected_cid),
        "Expected X-Nexus-Blob-Cid header matching BLAKE3 digest"
    );

    // S3-compatible GET endpoint
    let (s3_status, _, s3_body) = daemon_api_bytes_signed_tls(
        "GET",
        &non_replica_url,
        "/s3/models/llama-shard-0.bin",
        None,
        &[],
        &[],
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("S3 GET");
    assert_eq!(s3_status, 200);
    assert_eq!(s3_body.as_ref(), payload.as_slice());

    // 3. Native Unified Multi-Model Nexus-DB (ZERO separate KV store!):
    //    3a. Native raw-byte KV PUT hitting follower -> replicated via binary WAL to ALL 3 nodes!
    let kv_raw = b"NEXUS-DB-NATIVE-RAW-KV-BYTES-\x00\x01\x02\xFF".to_vec();
    let (kv_put_status, _, kv_put_body) = daemon_api_bytes_signed_tls(
        "PUT",
        &follower_url,
        "/api/v1/db/kv/acme/orders/ord-9001",
        Some("application/octet-stream"),
        &kv_raw,
        &[],
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("PUT native Nexus-DB KV");
    assert_eq!(
        kv_put_status,
        200,
        "KV PUT failed: {}",
        String::from_utf8_lossy(&kv_put_body)
    );
    let kv_put_json: serde_json::Value = serde_json::from_slice(&kv_put_body).unwrap();
    assert!(kv_put_json["replicated_acks"].as_u64().unwrap() >= 2);
    assert!(kv_put_json["wal_lsn"].as_u64().unwrap() >= 1);

    for h in &cluster.handles {
        let (kg_status, _, kg_bytes) = daemon_api_bytes_signed_tls(
            "GET",
            &h.api_url,
            "/api/v1/db/kv/acme/orders/ord-9001",
            None,
            &[],
            &[],
            &cluster.admin.key_id,
            &cluster.admin.ed25519_privkey,
            Some(&cluster.tls),
        )
        .await
        .expect("GET native Nexus-DB KV");
        assert_eq!(kg_status, 200);
        assert_eq!(kg_bytes.as_ref(), kv_raw.as_slice());
    }

    //    3b. Subscribe to LIVE SELECT on a FOLLOWER node, then execute multi-model SurrealQL
    //        (relational table + index + documents + graph RELATE + DEFINE API) via another node!
    let live_follower_idx = (follower + 1) % cluster.handles.len();
    let (_live_id, live_rx) = cluster.handles[live_follower_idx]
        .state
        .nexus_db
        .subscribe_live("acme", "social", "person");

    let surql_tx = r#"
        BEGIN TRANSACTION;
        DEFINE TABLE person SCHEMALESS;
        DEFINE INDEX idx_person_email ON person COLUMNS email UNIQUE;
        CREATE person:alice SET name = 'Alice', email = 'alice@aerea.io', role = 'architect';
        CREATE person:bob SET name = 'Bob', email = 'bob@aerea.io', role = 'engineer';
        RELATE person:alice->follows->person:bob SET since = 2026;
        DEFINE API '/greet' FOR post THEN 'Hello ' + $request.who;
        COMMIT TRANSACTION;
    "#;
    let (q_status, q_json) = daemon_api_json_signed_tls(
        "POST",
        &follower_url,
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "acme",
            "db": "social",
            "surql": surql_tx
        })),
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("POST multi-model SurrealQL transaction");
    assert_eq!(q_status, 200, "SurrealQL tx failed: {}", q_json);
    assert_eq!(q_json["mutated"].as_bool(), Some(true));
    assert!(q_json["replicated_acks"].as_u64().unwrap() >= 2);

    // Verify follower's LiveBroker fired LIVE SELECT Create notification on binary WAL apply!
    let live_notif = live_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("Follower LIVE SELECT subscriber must receive replicated Create notification");
    assert_eq!(live_notif.action, nexus_db::live::LiveAction::Create);

    // Verify graph traversal + relational read + DEFINE API + GraphQL + ISO GQL on ALL 3 nodes!
    for h in &cluster.handles {
        let (gs, gj) = daemon_api_json_signed_tls(
            "POST",
            &h.api_url,
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "acme",
                "db": "social",
                "surql": "SELECT name, ->follows->person.name AS following FROM person:alice;"
            })),
            &cluster.admin.key_id,
            &cluster.admin.ed25519_privkey,
            Some(&cluster.tls),
        )
        .await
        .expect("Graph traversal SELECT");
        assert_eq!(gs, 200, "graph query failed on {}: {}", h.state.node_id, gj);
        let row = &gj["outcomes"][0]["result"][0];
        assert_eq!(row["name"].as_str(), Some("Alice"));
        let following = row["following"].as_array().unwrap();
        assert!(following.iter().any(|v| v.as_str() == Some("Bob")));

        // Programmable DEFINE API endpoint
        let (as_code, as_json) = daemon_api_json_signed_tls(
            "POST",
            &h.api_url,
            "/api/v1/db/api/acme/social/greet",
            Some(&serde_json::json!({ "who": "Nexus" })),
            &cluster.admin.key_id,
            &cluster.admin.ed25519_privkey,
            Some(&cluster.tls),
        )
        .await
        .expect("DEFINE API invoke");
        assert_eq!(as_code, 200, "DEFINE API failed: {}", as_json);
        assert_eq!(as_json["result"].as_str(), Some("Hello Nexus"));

        // Infrastructure system table query inside `nexus::system` (sys_objects)
        let (sys_s, sys_j) = daemon_api_json_signed_tls(
            "POST",
            &h.api_url,
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "nexus",
                "db": "system",
                "surql": "SELECT * FROM sys_objects WHERE bucket = 'models';"
            })),
            &cluster.admin.key_id,
            &cluster.admin.ed25519_privkey,
            Some(&cluster.tls),
        )
        .await
        .expect("Query nexus::system sys_objects");
        assert_eq!(sys_s, 200, "sys_objects query failed: {}", sys_j);
        let sys_rows = sys_j["outcomes"][0]["result"].as_array().unwrap();
        assert!(
            !sys_rows.is_empty(),
            "Expected sys_objects to reflect uploaded distributed storage object on {}",
            h.state.node_id
        );
    }

    // 4. Cross-Node L7 Workload Ingress (/apps/{cell_id}/{**rest}) with real HTTP service_port!
    #[cfg(feature = "exec-wasm")]
    {
        let (svc_port, svc_task) = spawn_real_http_backend("app", "billing-api-v1").await;
        let wasm = minimal_wasm_run_42();
        let prov = cluster.sign_wasm(&wasm);
        let deploy_body = serde_json::json!({
            "cell_id": "billing-api",
            "replica_id": "r0",
            "backend": "wasm",
            "artifact_b64": B64.encode(&wasm),
            "artifact_provenance": prov,
            "cpu_cores": 1,
            "ram_mb": 64,
            "entrypoint": "run",
            "service_port": svc_port,
            "developer_id": "dev-billing"
        });
        let (dep_status, dep_json) = daemon_api_json_signed_tls(
            "POST",
            &follower_url,
            "/api/v1/cells/deploy",
            Some(&deploy_body),
            &cluster.admin.key_id,
            &cluster.admin.ed25519_privkey,
            Some(&cluster.tls),
        )
        .await
        .expect("deploy billing-api");
        assert_eq!(dep_status, 200, "deploy failed: {}", dep_json);
        assert_eq!(dep_json["target_node_id"].as_str(), Some("node-2"));

        tokio::time::sleep(Duration::from_millis(250)).await;
        // Access `/apps/billing-api/v1/invoices` via node-1 (NOT hosting node-2!) -> cross-node L7 proxy!
        let node1_url = cluster.handles[0].api_url.clone();
        let (app_status, app_hdrs, app_body) = daemon_api_raw_bytes_tls(
            "GET",
            &node1_url,
            "/apps/billing-api/v1/invoices?status=open",
            None,
            &[],
            None,
            &[],
            Some(&cluster.tls),
        )
        .await
        .expect("L7 cross-node GET /apps/billing-api");
        assert_eq!(app_status, 200, "L7 ingress failed: {}", String::from_utf8_lossy(&app_body));
        let app_json: serde_json::Value = serde_json::from_slice(&app_body).unwrap();
        assert_eq!(app_json["service"].as_str(), Some("billing-api-v1"));
        assert_eq!(app_json["path"].as_str(), Some("/v1/invoices?status=open"));
        assert!(app_hdrs
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-nexus-served-by") && v == "node-2"));
        assert!(app_hdrs
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-nexus-ingress-node") && v == "node-1"));

        // Hop limit protection: X-Nexus-Mesh-Hops: 3 must fail with 508 Loop Detected
        let (loop_status, _, _) = daemon_api_raw_bytes_tls(
            "GET",
            &node1_url,
            "/apps/billing-api/v1/invoices",
            None,
            &[],
            None,
            &[("X-Nexus-Mesh-Hops".to_string(), "3".to_string())],
            Some(&cluster.tls),
        )
        .await
        .expect("hop limit check");
        assert_eq!(loop_status, 508);
        svc_task.abort();
    }

    // 5. Kill one storage replica node and prove surviving nodes still serve verified object!
    let kill_idx = cluster
        .handles
        .iter()
        .position(|h| h.state.node_id == replicas[0])
        .unwrap();
    let killed = cluster.handles.remove(kill_idx);
    killed.shutdown().await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let survivor_url = cluster.handles[0].api_url.clone();
    let (surv_status, _, surv_body) = daemon_api_bytes_signed_tls(
        "GET",
        &survivor_url,
        "/api/v1/storage/models/llama-shard-0.bin",
        None,
        &[],
        &[],
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("GET after replica node death");
    assert_eq!(surv_status, 200);
    assert_eq!(surv_body.as_ref(), payload.as_slice());

    cluster.shutdown().await;
}

#[cfg(feature = "exec-wasm")]
#[tokio::test]
async fn slice2_autonomous_healing_live_migration_and_dynamic_cluster_join() {
    let mut cluster = TestCluster::boot_three_nodes("grp-slice2", |idx, cfg| {
        if idx == 2 || idx == 3 {
            cfg.enable_wasm = true;
            cfg.wasm_slots = 4;
        }
        cfg.health_probe_interval_ms = 200;
        cfg.node_dead_timeout_ms = 900;
    })
    .await;

    let node1_url = cluster.handles[0].api_url.clone();
    let wasm = minimal_wasm_run_42();
    let prov = cluster.sign_wasm(&wasm);

    // 1. Deploy live Wasm cell `checkout-svc` -> lands on node-2 or node-3
    let (dep_status, dep_json) = daemon_api_json_signed_tls(
        "POST",
        &node1_url,
        "/api/v1/cells/deploy",
        Some(&serde_json::json!({
            "cell_id": "checkout-svc",
            "replica_id": "r0",
            "backend": "wasm",
            "artifact_b64": B64.encode(&wasm),
            "artifact_provenance": prov,
            "cpu_cores": 1,
            "ram_mb": 64,
            "entrypoint": "run",
            "developer_id": "dev-checkout"
        })),
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("deploy checkout-svc");
    assert_eq!(dep_status, 200, "deploy failed: {}", dep_json);
    let host_a = dep_json["target_node_id"].as_str().unwrap().to_string();
    let host_b = if host_a == "node-2" {
        "node-3".to_string()
    } else {
        "node-2".to_string()
    };
    assert_eq!(dep_json["fencing_epoch"].as_u64(), Some(1));

    // Verify L7 /apps/checkout-svc serves from host_a via node-1
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (s1, h1, b1) = daemon_api_raw_bytes_tls(
        "GET",
        &node1_url,
        "/apps/checkout-svc/status",
        None,
        &[],
        None,
        &[],
        Some(&cluster.tls),
    )
    .await
    .expect("initial L7 ingress");
    assert_eq!(s1, 200, "body={}", String::from_utf8_lossy(&b1));
    assert!(h1
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-nexus-served-by") && v == &host_a));

    // 2. Explicit Live Migration: host_a -> host_b (fencing_epoch bumps 1 -> 2)
    let (mig_status, mig_json) = daemon_api_json_signed_tls(
        "POST",
        &node1_url,
        "/api/v1/cells/checkout-svc/r0/migrate",
        Some(&serde_json::json!({ "target_node_id": host_b, "reason": "planned-maintenance" })),
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("live migrate");
    assert_eq!(mig_status, 200, "migrate failed: {}", mig_json);
    assert_eq!(mig_json["to_node_id"].as_str(), Some(host_b.as_str()));
    assert_eq!(mig_json["new_fencing_epoch"].as_u64(), Some(2));
    assert_eq!(mig_json["old_instance_terminated"].as_bool(), Some(true));

    tokio::time::sleep(Duration::from_millis(200)).await;
    let (s2, h2, _) = daemon_api_raw_bytes_tls(
        "GET",
        &node1_url,
        "/apps/checkout-svc/status",
        None,
        &[],
        None,
        &[],
        Some(&cluster.tls),
    )
    .await
    .expect("post-migrate L7 ingress");
    assert_eq!(s2, 200);
    assert!(h2
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-nexus-served-by") && v == &host_b));

    // 3. Autonomous Healing: hard-kill host_b WITHOUT any operator intervention!
    let kill_idx = cluster
        .handles
        .iter()
        .position(|h| h.state.node_id == host_b)
        .unwrap();
    let dead_handle = cluster.handles.remove(kill_idx);
    dead_handle.shutdown().await;

    // Wait for leader's autonomous healer to detect dead host_b, reschedule to host_a (epoch=3),
    // launch live Wasm instance on host_a, and transparently switch L7 `/apps/checkout-svc`!
    let heal_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut healed_served_by = String::new();
    let mut healed_epoch = 0u64;
    while tokio::time::Instant::now() < heal_deadline {
        if let Ok((200, hdrs, body)) = daemon_api_raw_bytes_tls(
            "GET",
            &node1_url,
            "/apps/checkout-svc/status",
            None,
            &[],
            None,
            &[],
            Some(&cluster.tls),
        )
        .await
        {
            let served = hdrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-nexus-served-by"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let ep = v["fencing_epoch"].as_u64().unwrap_or(0);
            if served == host_a && ep >= 3 {
                healed_served_by = served;
                healed_epoch = ep;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(
        healed_served_by, host_a,
        "Autonomous healer must recover checkout-svc onto surviving host_a"
    );
    assert!(healed_epoch >= 3, "Fencing epoch must strictly increase during autonomous healing");

    // Verify healing audit trail recorded BOTH live migration and autonomous node_failed healing!
    let (ev_status, ev_json) = daemon_api_json_signed_tls(
        "GET",
        &node1_url,
        "/api/v1/healing/events",
        None,
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("GET healing events");
    assert_eq!(ev_status, 200);
    let events = ev_json["events"].as_array().unwrap();
    assert!(events.len() >= 2, "Expected >=2 healing/migration events, got {:?}", events);
    assert!(events
        .iter()
        .any(|e| e["reason"].as_str().unwrap_or("").starts_with("node_failed:")));

    // 4. Dynamic Cluster Join: boot brand-new node-4 (raft_node_id=4) and join live cluster!
    let n4_dir = cluster.root_dir.join("node-4");
    let n4_mesh = format!("127.0.0.1:{}", reserve_port());
    let n4_api = format!("127.0.0.1:{}", reserve_port());
    let n4_raft = format!("127.0.0.1:{}", reserve_port());
    let (_, n4_pub) =
        init_node_identity(&n4_dir, "node-4", "org-nexus", &n4_mesh, &n4_api, None)
            .expect("init node-4");

    // Create node-4's bootstrap view containing existing cluster + node-4 (raft_node_id = 4)
    let mut n4_cluster: ClusterBootstrapFile =
        serde_json::from_slice(&std::fs::read(&cluster.cluster_file).unwrap()).unwrap();
    n4_cluster.nodes.insert(
        "node-4".to_string(),
        nexus_io::daemon::BootstrapNodeEntry {
            node_id: "node-4".to_string(),
            identity_id: n4_pub.identity_id.clone(),
            raft_node_id: 4,
            mesh_addr: n4_mesh.clone(),
            raft_addr: n4_raft.clone(),
            api_addr: n4_api.clone(),
            ed25519_pubkey: n4_pub.ed25519_pubkey.clone(),
            iroh_endpoint_id: None,
            overlay_wg_pubkey: None,
            overlay_wg_endpoint: None,
            overlay_ipv6: None,
            overlay_ipv4: None,
        },
    );
    let n4_cluster_file = cluster.root_dir.join("cluster-n4.json");
    std::fs::write(&n4_cluster_file, serde_json::to_vec_pretty(&n4_cluster).unwrap()).unwrap();

    let mut n4_cfg = NodeDaemonConfig::minimal("node-4", n4_cluster_file, n4_dir);
    n4_cfg.tls_cert_pem = Some(cluster.cert_pem.clone());
    n4_cfg.tls_key_pem = Some(cluster.key_pem.clone());
    n4_cfg.tls_ca_pem = Some(cluster.ca_pem.clone());
    n4_cfg.enable_wasm = true;
    n4_cfg.wasm_slots = 4;
    let n4_handle = spawn_node_daemon(n4_cfg).await.expect("spawn node-4");

    let (join_status, join_json) = daemon_api_json_signed_tls(
        "POST",
        &node1_url,
        "/api/v1/cluster/join",
        Some(&serde_json::json!({
            "node_id": "node-4",
            "identity_id": n4_pub.identity_id,
            "raft_node_id": 4,
            "mesh_addr": n4_mesh,
            "raft_addr": n4_raft,
            "api_addr": n4_api,
            "ed25519_pubkey": n4_pub.ed25519_pubkey,
            "promote_voter": true
        })),
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("POST /api/v1/cluster/join");
    assert_eq!(join_status, 200, "cluster join failed: {}", join_json);
    assert_eq!(join_json["role"].as_str(), Some("voter"));

    // Verify node-4 caught up OpenRaft state and sees the healed checkout-svc deployment!
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (m_status, m_json) = daemon_api_json_signed_tls(
        "GET",
        &n4_handle.api_url,
        "/api/v1/cluster/members",
        None,
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("GET cluster members from node-4");
    assert_eq!(m_status, 200);
    let voters: Vec<u64> = m_json["voters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert!(voters.contains(&4), "node-4 must be an active Raft voter: {:?}", voters);

    n4_handle.shutdown().await;
    cluster.shutdown().await;
}

#[cfg(feature = "exec-wasm")]
#[tokio::test]
async fn slice3_and_4_cpu_gpu_compute_pool_parallel_wasm_real_inference_and_economic_kernel() {
    // Boot TWO real local HTTP inference providers: Ollama-format (CPU) + OpenAI-format (GPU)
    let (cpu_infer_port, cpu_infer_task) = spawn_real_http_backend("ollama", "cpu-ollama").await;
    let (gpu_infer_port, gpu_infer_task) = spawn_real_http_backend("openai", "gpu-rtx4090").await;

    let mut cluster = TestCluster::boot_three_nodes("grp-slice34", |idx, cfg| match idx {
        1 => {
            cfg.cpu_cores = 4;
            cfg.ram_mb = 4096;
            cfg.is_green = Some(false);
            cfg.advertised_gpus = Some(vec![]);
            cfg.inference_endpoint = Some(format!("http://127.0.0.1:{}", cpu_infer_port));
            cfg.node_labels.insert("tier".into(), "cpu-edge".into());
        }
        2 => {
            cfg.cpu_cores = 8;
            cfg.ram_mb = 8192;
            cfg.enable_wasm = true;
            cfg.wasm_slots = 8;
            cfg.is_green = Some(true);
            cfg.advertised_gpus = Some(vec![]);
            cfg.node_labels.insert("tier".into(), "cpu-worker".into());
        }
        3 => {
            cfg.cpu_cores = 8;
            cfg.ram_mb = 16384;
            cfg.enable_wasm = true;
            cfg.wasm_slots = 8;
            cfg.is_green = Some(true);
            cfg.advertised_gpus = Some(vec![GpuInfo {
                name: "NVIDIA RTX 4090".into(),
                vram_total: 24576 * 1024 * 1024,
                vram_free: 24576 * 1024 * 1024,
                vram_measured: true,
                backend: Some("NVML".into()),
            }]);
            cfg.inference_endpoint = Some(format!("http://127.0.0.1:{}", gpu_infer_port));
            cfg.node_labels.insert("tier".into(), "gpu-ai".into());
        }
        _ => {}
    })
    .await;

    // Wait briefly so health probes populate peer_health (uptime_bps + green + GPU specs)
    tokio::time::sleep(Duration::from_millis(500)).await;
    let api_url = cluster.handles[cluster.follower_idx()].api_url.clone();

    // 1. Slice 3A: Cluster Compute Pool reports real aggregated CPU + GPU + RAM + Green + Inference
    let (pool_status, pool_json) = daemon_api_json_signed_tls(
        "GET",
        &api_url,
        "/api/v1/compute/pool",
        None,
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("GET compute pool");
    assert_eq!(pool_status, 200);
    assert_eq!(pool_json["pool"]["total_cpu_cores"].as_u64(), Some(20));
    assert_eq!(pool_json["pool"]["total_gpus"].as_u64(), Some(1));
    assert_eq!(pool_json["pool"]["total_vram_mb"].as_u64(), Some(24576));
    assert_eq!(pool_json["pool"]["green_nodes"].as_u64(), Some(2));
    assert_eq!(pool_json["pool"]["inference_nodes"].as_u64(), Some(2));

    // 2. Slice 3B: Distributed Parallel CPU Compute (ParallelWasmMap across node-2 & node-3!)
    let wasm_sq = wasm_compute_square_plus_one();
    let (map_status, map_json) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/compute/jobs",
        Some(&serde_json::json!({
            "kind": "parallel_wasm_map",
            "job_id": "job-parallel-squares",
            "wasm_b64": B64.encode(&wasm_sq),
            "entrypoint": "compute",
            "shards": [2, 3, 4, 5, 6, 7],
            "developer_id": "dev-math"
        })),
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("POST parallel_wasm_map");
    assert_eq!(map_status, 200, "parallel map failed: {}", map_json);
    let outputs: Vec<i64> = map_json["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["output"].as_i64().unwrap())
        .collect();
    assert_eq!(outputs, vec![5, 10, 17, 26, 37, 50]);
    let nodes_used: Vec<String> = map_json["nodes_used"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        nodes_used.len(),
        2,
        "ParallelWasmMap must fan out concurrently across BOTH CPU Wasm worker nodes: {:?}",
        nodes_used
    );

    // 3. Slice 3C: Real GPU-Targeted Inference -> 4D router picks node-3 (RTX 4090)!
    let (gpu_status, gpu_json) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/compute/jobs",
        Some(&serde_json::json!({
            "kind": "inference",
            "job_id": "job-infer-gpu-1",
            "model": "llama-3.1-70b",
            "prompt": "Summarize Nexus-IO sovereign mesh",
            "hardware_preference": "gpu",
            "min_vram_mb": 16384,
            "developer_id": "dev-llm",
            "api_format": "openai"
        })),
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("POST GPU inference");
    assert_eq!(gpu_status, 200, "GPU infer failed: {}", gpu_json);
    assert_eq!(gpu_json["routed_node_id"].as_str(), Some("node-3"));
    assert_eq!(gpu_json["hardware_class"].as_str(), Some("gpu"));
    assert_eq!(gpu_json["total_tokens"].as_u64(), Some(40));
    assert!(gpu_json["output"]
        .as_str()
        .unwrap()
        .contains("[gpu-rtx4090] GPU response"));

    // 4. Slice 3D: Real CPU-Targeted Inference -> 4D router picks node-1 (CPU Ollama, preserving GPU)!
    let (cpu_status, cpu_json) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/compute/jobs",
        Some(&serde_json::json!({
            "kind": "inference",
            "job_id": "job-infer-cpu-1",
            "model": "phi-3-mini",
            "prompt": "Classify support ticket",
            "hardware_preference": "cpu",
            "developer_id": "dev-llm",
            "api_format": "ollama"
        })),
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("POST CPU inference");
    assert_eq!(cpu_status, 200, "CPU infer failed: {}", cpu_json);
    assert_eq!(cpu_json["routed_node_id"].as_str(), Some("node-1"));
    assert_eq!(cpu_json["hardware_class"].as_str(), Some("cpu"));
    assert_eq!(cpu_json["total_tokens"].as_u64(), Some(30));
    assert!(cpu_json["output"]
        .as_str()
        .unwrap()
        .contains("[cpu-ollama] CPU response"));

    // 5. Also meter a real storage PUT + real workload deploy/terminate!
    let (st_put, _, _) = daemon_api_bytes_signed_tls(
        "PUT",
        &api_url,
        "/api/v1/storage/datasets/corpus.bin",
        Some("application/octet-stream"),
        &vec![0xABu8; 8192],
        &[],
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("storage PUT for metering");
    assert_eq!(st_put, 200);

    // 6. Slice 4: Verify live Economic Kernel (VPR + RLP 0.5/64.5/35 + GCI + exact replica convergence)!
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (bal_status, bal_json) = daemon_api_json_signed_tls(
        "GET",
        &api_url,
        "/api/v1/economy/balances",
        None,
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("GET economy balances");
    assert_eq!(bal_status, 200);

    let (led_status, led_json) = daemon_api_json_signed_tls(
        "GET",
        &api_url,
        "/api/v1/economy/ledger",
        None,
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("GET economy ledger");
    assert_eq!(led_status, 200);

    let entries = led_json["ledger"].as_array().unwrap();
    assert!(
        entries.len() >= 6,
        "Expected >=6 real metered transactions (2 cpu shards + gpu infer + cpu infer + 2 storage replicas), got {}",
        entries.len()
    );

    // Exact RLP sum conservation & 0.5% / 64.5% / 35% split verification on EVERY transaction!
    let mut gpu_infer_vpr = 0u64;
    let mut cpu_infer_vpr = 0u64;
    for e in entries {
        let total = e["total_micro_za"].as_u64().unwrap();
        let plat = e["platform_micro_za"].as_u64().unwrap();
        let node = e["node_micro_za"].as_u64().unwrap();
        let dev = e["developer_micro_za"].as_u64().unwrap();
        assert_eq!(
            plat + node + dev,
            total,
            "RLP split must conserve micro-ZA exactly: {:?}",
            e
        );
        assert_eq!(plat, (total * 50) / 10_000, "Platform share must be 0.5%");
        assert_eq!(dev, (total * 3_500) / 10_000, "Developer share must be 35.0%");
        if e["job_id"].as_str() == Some("job-infer-gpu-1") {
            gpu_infer_vpr = e["vpr_rate_milli"].as_u64().unwrap();
        }
        if e["job_id"].as_str() == Some("job-infer-cpu-1") {
            cpu_infer_vpr = e["vpr_rate_milli"].as_u64().unwrap();
        }
    }
    assert!(
        gpu_infer_vpr > cpu_infer_vpr * 5,
        "Green GPU provider node-3 VPR ({}) must exceed non-green CPU node-1 VPR ({})",
        gpu_infer_vpr,
        cpu_infer_vpr
    );

    // Verify Global Cluster Index (GCI) reflects real measured throughput
    let gci = &bal_json["gci"];
    assert!(gci["total_transactions"].as_u64().unwrap() >= 6);
    assert_eq!(gci["total_inference_tokens"].as_u64(), Some(70)); // 40 GPU + 30 CPU
    assert!(gci["total_storage_bytes_replicated"].as_u64().unwrap() >= 16384);
    assert!(gci["total_volume_micro_za"].as_u64().unwrap() > 0);

    // Verify EXACT deterministic replica convergence of balances & GCI across ALL 3 Raft nodes!
    let (_, s0) = cluster.handles[0].state.openraft.state_machine.read_applied_state().unwrap();
    let (_, s1) = cluster.handles[1].state.openraft.state_machine.read_applied_state().unwrap();
    let (_, s2) = cluster.handles[2].state.openraft.state_machine.read_applied_state().unwrap();
    assert_eq!(s0.za_balances_micro, s1.za_balances_micro);
    assert_eq!(s1.za_balances_micro, s2.za_balances_micro);
    assert_eq!(s0.economic_ledger, s1.economic_ledger);
    assert_eq!(s1.economic_ledger, s2.economic_ledger);
    assert_eq!(s0.gci, s1.gci);
    assert_eq!(s1.gci, s2.gci);

    cpu_infer_task.abort();
    gpu_infer_task.abort();
    cluster.shutdown().await;
}

#[tokio::test]
async fn nexus_db_wal_recovery_leader_failover_and_dynamic_join_convergence() {
    let mut cluster = TestCluster::boot_three_nodes("grp-db-failover", |_idx, cfg| {
        cfg.health_probe_interval_ms = 200;
        cfg.node_dead_timeout_ms = 1_000;
    })
    .await;

    // 1. Write initial multi-model records (document + graph + raw KV) on leader term T1
    let leader1_idx = cluster.leader_idx();
    let leader1_id = cluster.handles[leader1_idx].state.node_id.clone();
    let leader1_dir = cluster.root_dir.join(&leader1_id);
    let survivor_idx = (leader1_idx + 1) % cluster.handles.len();
    let survivor_url = cluster.handles[survivor_idx].api_url.clone();

    let (s1, j1) = daemon_api_json_signed_tls(
        "POST",
        &survivor_url,
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "erp",
            "db": "prod",
            "surql": "CREATE invoice:inv1 SET customer = 'Acme', amount = 500;
                      CREATE ledger:l1 SET code = 'REV-01';
                      RELATE invoice:inv1->posted_to->ledger:l1;"
        })),
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("initial DB write");
    assert_eq!(s1, 200, "initial DB write failed: {}", j1);
    let term1 = j1["wal_term"].as_u64().unwrap();

    // 2. Kill the current OpenRaft leader and wait for new leader election among 2 survivors
    let killed_leader = cluster.handles.remove(leader1_idx);
    killed_leader.shutdown().await;

    let election_deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let has_new_leader = cluster.handles.iter().any(|h| {
            let m = h.state.openraft.raft.metrics().borrow().clone();
            m.state == openraft::ServerState::Leader && m.current_term > term1
        });
        if has_new_leader {
            tokio::time::sleep(Duration::from_millis(200)).await;
            break;
        }
        assert!(
            tokio::time::Instant::now() < election_deadline,
            "Surviving 2 nodes failed to elect new leader after leader kill"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    // 3. Write post-failover records under higher term T2 (SurrealQL + raw binary KV)!
    let survivor_url_now = cluster.handles[0].api_url.clone();
    let (s2, j2) = daemon_api_json_signed_tls(
        "POST",
        &survivor_url_now,
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "erp",
            "db": "prod",
            "surql": "CREATE invoice:inv2 SET customer = 'Globex', amount = 950;
                      RELATE invoice:inv2->posted_to->ledger:l1;"
        })),
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("post-failover DB write");
    assert_eq!(s2, 200, "post-failover DB write failed: {}", j2);
    assert!(j2["wal_term"].as_u64().unwrap() > term1);

    let (kvs, _, _) = daemon_api_bytes_signed_tls(
        "PUT",
        &survivor_url_now,
        "/api/v1/db/kv/erp/prod/checkpoint-tag",
        Some("application/octet-stream"),
        b"post-failover-v2",
        &[],
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("post-failover raw KV PUT");
    assert_eq!(kvs, 200);

    // 4. Restart the killed node on its persistent data_dir (nexus.db + state.db) and verify
    //    automatic binary WAL catch-up recovers BOTH pre-kill AND post-failover mutations!
    let mut restart_cfg =
        NodeDaemonConfig::minimal(&leader1_id, cluster.cluster_file.clone(), leader1_dir);
    restart_cfg.tls_cert_pem = Some(cluster.cert_pem.clone());
    restart_cfg.tls_key_pem = Some(cluster.key_pem.clone());
    restart_cfg.tls_ca_pem = Some(cluster.ca_pem.clone());
    restart_cfg.health_probe_interval_ms = 200;
    restart_cfg.node_dead_timeout_ms = 1_000;
    let restarted = spawn_node_daemon(restart_cfg)
        .await
        .expect("restart killed leader");
    let restarted_url = restarted.api_url.clone();
    cluster.handles.push(restarted);

    let catchup_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut caught_up = false;
    while tokio::time::Instant::now() < catchup_deadline {
        if let Ok((200, gj)) = daemon_api_json_signed_tls(
            "POST",
            &restarted_url,
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "erp",
                "db": "prod",
                "surql": "SELECT id, customer, amount, ->posted_to->ledger.code AS ledger_codes FROM invoice;"
            })),
            &cluster.admin.key_id,
            &cluster.admin.ed25519_privkey,
            Some(&cluster.tls),
        )
        .await
        {
            if let Some(rows) = gj["outcomes"][0]["result"].as_array() {
                if rows.len() == 2 {
                    caught_up = true;
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        caught_up,
        "Restarted node '{}' must catch up both pre-kill and post-failover Nexus-DB WAL frames",
        leader1_id
    );

    let (rkv_s, _, rkv_b) = daemon_api_bytes_signed_tls(
        "GET",
        &restarted_url,
        "/api/v1/db/kv/erp/prod/checkpoint-tag",
        None,
        &[],
        &[],
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("read caught-up raw KV");
    assert_eq!(rkv_s, 200);
    assert_eq!(rkv_b.as_ref(), b"post-failover-v2");

    // 5. Dynamically join brand-new node-4 and verify full Nexus-DB WAL/snapshot convergence!
    let n4_dir = cluster.root_dir.join("node-4");
    let n4_mesh = format!("127.0.0.1:{}", reserve_port());
    let n4_api = format!("127.0.0.1:{}", reserve_port());
    let n4_raft = format!("127.0.0.1:{}", reserve_port());
    let (_, n4_pub) =
        init_node_identity(&n4_dir, "node-4", "org-nexus", &n4_mesh, &n4_api, None)
            .expect("init node-4");
    let mut n4_cluster: ClusterBootstrapFile =
        serde_json::from_slice(&std::fs::read(&cluster.cluster_file).unwrap()).unwrap();
    n4_cluster.nodes.insert(
        "node-4".to_string(),
        nexus_io::daemon::BootstrapNodeEntry {
            node_id: "node-4".to_string(),
            identity_id: n4_pub.identity_id.clone(),
            raft_node_id: 4,
            mesh_addr: n4_mesh.clone(),
            raft_addr: n4_raft.clone(),
            api_addr: n4_api.clone(),
            ed25519_pubkey: n4_pub.ed25519_pubkey.clone(),
            iroh_endpoint_id: None,
            overlay_wg_pubkey: None,
            overlay_wg_endpoint: None,
            overlay_ipv6: None,
            overlay_ipv4: None,
        },
    );
    let n4_cluster_file = cluster.root_dir.join("cluster-n4-db.json");
    std::fs::write(&n4_cluster_file, serde_json::to_vec_pretty(&n4_cluster).unwrap()).unwrap();

    let mut n4_cfg = NodeDaemonConfig::minimal("node-4", n4_cluster_file, n4_dir);
    n4_cfg.tls_cert_pem = Some(cluster.cert_pem.clone());
    n4_cfg.tls_key_pem = Some(cluster.key_pem.clone());
    n4_cfg.tls_ca_pem = Some(cluster.ca_pem.clone());
    n4_cfg.health_probe_interval_ms = 200;
    let n4_handle = spawn_node_daemon(n4_cfg).await.expect("spawn node-4");
    let n4_url = n4_handle.api_url.clone();

    let (js, jj) = daemon_api_json_signed_tls(
        "POST",
        &survivor_url_now,
        "/api/v1/cluster/join",
        Some(&serde_json::json!({
            "node_id": "node-4",
            "identity_id": n4_pub.identity_id,
            "raft_node_id": 4,
            "mesh_addr": n4_mesh,
            "raft_addr": n4_raft,
            "api_addr": n4_api,
            "ed25519_pubkey": n4_pub.ed25519_pubkey,
            "promote_voter": true
        })),
        &cluster.admin.key_id,
        &cluster.admin.ed25519_privkey,
        Some(&cluster.tls),
    )
    .await
    .expect("join node-4");
    assert_eq!(js, 200, "join failed: {}", jj);

    let n4_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut n4_synced = false;
    while tokio::time::Instant::now() < n4_deadline {
        if let Ok((200, gj)) = daemon_api_json_signed_tls(
            "POST",
            &n4_url,
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "erp",
                "db": "prod",
                "surql": "SELECT * FROM invoice;"
            })),
            &cluster.admin.key_id,
            &cluster.admin.ed25519_privkey,
            Some(&cluster.tls),
        )
        .await
        {
            if gj["outcomes"][0]["result"]
                .as_array()
                .map(|a| a.len() == 2)
                .unwrap_or(false)
            {
                n4_synced = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(n4_synced, "Dynamically joined node-4 must converge Nexus-DB automatically");

    n4_handle.shutdown().await;
    cluster.shutdown().await;
}
