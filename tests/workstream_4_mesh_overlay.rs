//! Workstream 4 E2E Verification:
//! Mesh Networking, Post-Quantum WireGuard PSK Rotation (`X-Wing` & `ML-KEM-1024`),
//! Honest Classical vs Hybrid PQ Posture, OpenRaft STUN/NAT Peer Metadata,
//! TLS 1.3 PQ Downgrade Resistance, and Internal Mesh DNS (`<deployment>.<org>.nexus.internal`).

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nexus_io::daemon::client::{daemon_api_json_signed_tls, DaemonTlsClientConfig};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::mesh::openraft_proto::{DurableDeploymentState, NexusRaftCommand};
use nexus_io::security::crypto::{KemAlgorithm, SignatureAlgorithm};
use nexus_io::security::{init_node_identity, init_operator_identity, now_ms, OperatorRole};
use nexus_io::storage::wireguard::{
    accept_authenticated_wg_psk_rotation, initiate_authenticated_wg_psk_rotation, PeerConfig,
    WireGuardInterface, WireGuardPqPosture,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn pick_free_port() -> u16 {
    loop {
        let p = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let raft_p = if p <= 55_000 { p + 10_000 } else { p.saturating_sub(1_000) };
        if std::net::TcpListener::bind(("127.0.0.1", raft_p)).is_ok() {
            return p;
        }
    }
}

fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("w4-ca.key");
    let ca_cert = dir.join("w4-ca.crt");
    let srv_key = dir.join("w4-srv.key");
    let srv_csr = dir.join("w4-srv.csr");
    let srv_cert = dir.join("w4-srv.crt");
    let ext_file = dir.join("w4-srv.ext");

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
            "/CN=Nexus-W4-Test-CA",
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

async fn spawn_echo_http_service() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let body = serde_json::json!({
                    "service": "billing-api",
                    "request_line": req_line,
                    "ok": true
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, handle)
}

#[tokio::test]
async fn workstream_4_pq_wireguard_overlay_stun_metadata_and_internal_mesh_dns() {
    let root = std::env::temp_dir().join(format!("nexus_w4_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&root).unwrap();
    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(&root);
    let tls = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: Some("localhost".to_string()),
    };

    let (admin, admin_pub) = init_operator_identity(
        &root.join("admin.json"),
        None,
        "op-w4-admin",
        "org-mesh",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    for idx in 1..=3 {
        let dir = root.join(format!("mesh-node-{}", idx));
        std::fs::create_dir_all(&dir).unwrap();
        let mesh_addr = format!("127.0.0.1:{}", pick_free_port());
        let api_addr = format!("127.0.0.1:{}", pick_free_port());
        let (_loc, np) = init_node_identity(
            &dir,
            &format!("mesh-node-{}", idx),
            "org-mesh",
            &mesh_addr,
            &api_addr,
            None,
        )
        .unwrap();
        node_pubs.push(np);
        node_dirs.push(dir);
    }

    let cluster_file = root.join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_file,
        "grp-mesh",
        "org-mesh",
        &admin,
        &node_pubs,
        &[admin_pub],
        &[],
    )
    .unwrap();

    let mut daemons: Vec<SpawnedDaemonHandle> = Vec::new();
    for i in 0..3 {
        let mut cfg = NodeDaemonConfig::minimal(
            node_pubs[i].node_id.clone(),
            cluster_file.clone(),
            node_dirs[i].clone(),
        );
        cfg.tls_cert_pem = Some(srv_pem.clone());
        cfg.tls_key_pem = Some(key_pem.clone());
        cfg.tls_ca_pem = Some(ca_pem.clone());
        cfg.overlay_wg = true;
        // Node 1 & 2 advertise X-Wing hybrid KEM; Node 3 advertises pure PQ ML-KEM-1024!
        cfg.overlay_pq_kem = if i == 2 {
            KemAlgorithm::MlKem1024
        } else {
            KemAlgorithm::XWing768
        };
        daemons.push(spawn_node_daemon(cfg).await.expect("spawn w4 daemon"));
    }

    // Wait for all 3 nodes to converge on the same OpenRaft leader AND replicate bootstrap keys
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let leaders: Vec<Option<u64>> = daemons
            .iter()
            .map(|d| d.state.openraft.raft.metrics().borrow().current_leader)
            .collect();
        let all_same_leader = leaders[0].is_some() && leaders.iter().all(|l| *l == leaders[0]);
        let mut ready = 0;
        if all_same_leader {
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
        }
        if ready == 3 {
            break;
        }
        assert!(Instant::now() < deadline, "Cluster leader convergence timeout");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let url0 = daemons[0].api_url.clone();
    let url1 = daemons[1].api_url.clone();
    let url2 = daemons[2].api_url.clone();

    // =========================================================================
    // 1. Honest Initial WireGuard Posture (ClassicalOnly before PSK rotation!)
    // =========================================================================
    let (st, ov0_init) = daemon_api_json_signed_tls(
        "GET",
        &url0,
        "/api/v1/mesh/overlay",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "overlay status failed: {}", ov0_init);
    assert_eq!(ov0_init["local"]["overlay_enabled"], true);
    assert_eq!(
        ov0_init["local"]["pq_posture"]["mode"], "classical_only",
        "Must honestly report classical_only before PQ PSK negotiation!"
    );
    assert_eq!(ov0_init["uapi_has_preshared_key"], false);
    assert!(ov0_init["local"]["mesh_ipv4"]
        .as_str()
        .unwrap()
        .starts_with("100."));
    let org_ula_prefix = ov0_init["org_ula_prefix"]
        .as_str()
        .expect("org_ula_prefix must be present");
    assert!(
        org_ula_prefix.starts_with("fd") && org_ula_prefix.ends_with("::/48"),
        "Expected RFC 4193 /48 org ULA prefix, got {}",
        org_ula_prefix
    );
    let org_prefix_bytes = nexus_io::storage::wireguard::parse_ula_prefix_48(org_ula_prefix).unwrap();
    let local_v6: std::net::Ipv6Addr = ov0_init["local"]["mesh_ipv6"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        &local_v6.octets()[0..6],
        &org_prefix_bytes,
        "Local mesh IPv6 {} must lie inside org RFC 4193 /48 {}",
        local_v6,
        org_ula_prefix
    );

    // Verify PeerConfig::effective_pq_posture refuses to claim HybridPqPsk without non-zero PSK!
    let dishonest_peer = PeerConfig {
        public_key: ov0_init["local"]["wg_pubkey"].as_str().unwrap().to_string(),
        endpoint: Some("203.0.113.10:51820".to_string()),
        _allowed_ips: vec![],
        preshared_key_hex: None,
        pq_posture: WireGuardPqPosture::HybridPqPsk {
            kem_alg: KemAlgorithm::XWing768,
            psk_epoch: 1,
            rotated_at_ms: now_ms(),
            handshake_confirmed_at_ms: 0,
        },
    };
    assert_eq!(
        dishonest_peer.effective_pq_posture(),
        WireGuardPqPosture::ClassicalOnly
    );
    assert!(
        !WireGuardInterface::format_uapi_set_peers(&[dishonest_peer]).contains("preshared_key=")
    );

    // =========================================================================
    // 2. STUN / NAT Peer Endpoint Metadata Committed via OpenRaft
    // =========================================================================
    let (st, ep_resp) = daemon_api_json_signed_tls(
        "POST",
        &url1,
        "/api/v1/mesh/overlay/endpoint",
        Some(&serde_json::json!({
            "public_endpoint": "203.0.113.42:51820",
            "nat_type": "cone"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "update overlay endpoint failed: {}", ep_resp);
    assert_eq!(ep_resp["local"]["public_endpoint"], "203.0.113.42:51820");
    assert_eq!(ep_resp["local"]["nat_type"], "cone");

    // Verify replicated STUN/NAT metadata is visible on Node 0!
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (st, ov0_rep) = daemon_api_json_signed_tls(
        "GET",
        &url0,
        "/api/v1/mesh/overlay",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200);
    let rep_peers = ov0_rep["replicated_overlay_peers"].as_array().unwrap();
    assert!(
        rep_peers
            .iter()
            .any(|p| p["node_id"] == "mesh-node-2" && p["public_endpoint"] == "203.0.113.42:51820"),
        "STUN endpoint must replicate via OpenRaft to all peers: {}",
        ov0_rep
    );

    // =========================================================================
    // 3. Authenticated PQ WireGuard PSK Rotation (X-Wing + ML-KEM-1024)
    // =========================================================================
    let (st, rot1) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/mesh/overlay/rotate-psk",
        Some(&serde_json::json!({})),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "rotate-psk failed: {}", rot1);
    assert_eq!(rot1["ok"], true, "rotate-psk errors: {}", rot1);
    assert_eq!(rot1["pq_posture"]["mode"], "hybrid_pq_psk");
    assert_eq!(rot1["uapi_has_preshared_key"], true);
    let rotated_list = rot1["rotated"].as_array().unwrap();
    assert_eq!(rotated_list.len(), 2, "Expected rotation with both peers");

    // Confirm BOTH initiator (Node 0) and responders (Node 1 X-Wing, Node 2 ML-KEM-1024)
    // derived the EXACT same 256-bit PSK and injected `preshared_key=` into UAPI!
    let (st, ov0_after) = daemon_api_json_signed_tls(
        "GET",
        &url0,
        "/api/v1/mesh/overlay",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200);
    assert_eq!(ov0_after["uapi_has_preshared_key"], true);
    let uapi_lines = ov0_after["uapi_redacted_lines"].as_array().unwrap();
    assert!(uapi_lines
        .iter()
        .any(|l| l.as_str().unwrap_or("").starts_with("preshared_key=<redacted-64hex>")));

    let (st, ov2_after) = daemon_api_json_signed_tls(
        "GET",
        &url2,
        "/api/v1/mesh/overlay",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200);
    assert_eq!(ov2_after["local"]["pq_posture"]["mode"], "hybrid_pq_psk");
    assert_eq!(ov2_after["local"]["pq_posture"]["kem_alg"], "ml_kem1024");
    assert_eq!(ov2_after["uapi_has_preshared_key"], true);

    let n0_to_n2_digest = ov0_after["peer_links"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["node_id"] == "mesh-node-3")
        .unwrap()["psk_confirmation_digest"]
        .as_str()
        .unwrap()
        .to_string();
    let n2_to_n0_digest = ov2_after["peer_links"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["node_id"] == "mesh-node-1")
        .unwrap()["psk_confirmation_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        n0_to_n2_digest, n2_to_n0_digest,
        "Initiator and ML-KEM-1024 responder MUST agree on identical 256-bit WireGuard PSK!"
    );

    // Epoch 2 rotation produces a strictly fresh PSK!
    let (st, rot2) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/mesh/overlay/rotate-psk",
        Some(&serde_json::json!({ "target_node_id": "mesh-node-3" })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200);
    assert_eq!(rot2["rotated"][0]["psk_epoch"], 2);
    assert_ne!(
        rot2["rotated"][0]["psk_confirmation_digest"]
            .as_str()
            .unwrap(),
        n0_to_n2_digest
    );

    // Forged PQ PSK offer MUST fail cryptographic signature verification!
    let (mut forged_offer, _) = initiate_authenticated_wg_psk_rotation(
        "mesh-node-1",
        SignatureAlgorithm::Ed25519,
        &daemons[0].state.current_privkey(),
        "mesh-node-2",
        KemAlgorithm::XWing768,
        &base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &daemons[1].state.overlay.read().unwrap().pq_kem_pubkey_b64,
        )
        .unwrap(),
        99,
        now_ms(),
    )
    .unwrap();
    forged_offer.psk_epoch = 100; // Tamper signed epoch!
    let resp_sk = daemons[1].state.overlay.read().unwrap().pq_kem_sk.clone();
    assert!(
        accept_authenticated_wg_psk_rotation(
            &forged_offer,
            "mesh-node-2",
            &daemons[0].state.ed25519_pubkey.read().unwrap(),
            KemAlgorithm::XWing768,
            &resp_sk,
        )
        .is_err(),
        "Tampered PQ PSK offer MUST fail authentication!"
    );

    // =========================================================================
    // 4. Internal Mesh DNS (`GET /api/v1/mesh/dns`) & `<deployment>.<org>.nexus.internal` Routing
    // =========================================================================
    let (svc_port, svc_handle) = spawn_echo_http_service().await;

    // Commit a live deployment record hosted on `mesh-node-3` into OpenRaft!
    let leader_idx = daemons
        .iter()
        .position(|d| d.state.openraft.raft.metrics().borrow().state == openraft::ServerState::Leader)
        .expect("leader present");
    daemons[leader_idx]
        .state
        .openraft
        .raft
        .client_write(NexusRaftCommand::UpsertDeployment {
            record: DurableDeploymentState {
                cell_id: "billing-api".to_string(),
                replica_id: "r0".to_string(),
                workload_id: "wl-billing-api-r0".to_string(),
                target_node_id: "mesh-node-3".to_string(),
                resource_key: "billing-api:r0".to_string(),
                artifact_cid: "blake3:demo".to_string(),
                backend_tag: "container".to_string(),
                fencing_epoch: 7,
                lease_id: "lease-billing-7".to_string(),
                cpu_cores: 1,
                ram_mb: 256,
                gpu_vram_mb: 0,
                desired_running: true,
                service_port: Some(svc_port),
                developer_id: Some("dev-mesh".to_string()),
                recorded_at_ms: now_ms(),
            },
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Query internal DNS from Node 0 for `billing-api.org-mesh.nexus.internal`!
    let (st, dns_resp) = daemon_api_json_signed_tls(
        "GET",
        &url0,
        "/api/v1/mesh/dns?name=billing-api.org-mesh.nexus.internal",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "DNS query failed: {}", dns_resp);
    assert_eq!(dns_resp["zone"], "org-mesh.nexus.internal");
    assert_eq!(dns_resp["count"], 1);
    let rec = &dns_resp["records"][0];
    assert_eq!(rec["fqdn"], "billing-api.org-mesh.nexus.internal");
    assert_eq!(rec["target_node_id"], "mesh-node-3");
    assert_eq!(rec["fencing_epoch"], 7);
    assert_eq!(rec["pq_posture"]["mode"], "hybrid_pq_psk");
    assert!(rec["ipv4_a"].as_str().unwrap().starts_with("100."));

    // Route an L7 HTTP call via internal DNS FQDN on Node 0 -> transparently served by Node 2!
    let (st_p, hdrs_p, body_p) = nexus_io::daemon::client::daemon_api_bytes_signed_tls(
        "GET",
        &url0,
        "/api/v1/mesh/service/billing-api.org-mesh.nexus.internal/invoices?id=42",
        None,
        &[],
        &[],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(
        st_p,
        200,
        "Internal DNS service proxy failed: {}",
        String::from_utf8_lossy(&body_p)
    );
    let p_json: serde_json::Value = serde_json::from_slice(&body_p).unwrap();
    assert_eq!(p_json["service"], "billing-api");
    assert!(p_json["request_line"]
        .as_str()
        .unwrap()
        .contains("/invoices?id=42"));
    assert!(hdrs_p
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-nexus-served-by") && v == "mesh-node-3"));
    assert!(hdrs_p.iter().any(|(k, v)| k.eq_ignore_ascii_case("x-nexus-dns-fqdn")
        && v == "billing-api.org-mesh.nexus.internal"));

    svc_handle.abort();
    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root);
}
