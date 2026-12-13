#![cfg(all(feature = "core", feature = "net-vpn"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use nexus_io::daemon::client::{daemon_api_json_signed_tls, DaemonTlsClientConfig};
use nexus_io::daemon::{init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig};
use nexus_io::security::crypto::KemAlgorithm;
use nexus_io::security::{init_node_identity, init_operator_identity, OperatorRole};
use nexus_io::storage::wg_dataplane::engine::{
    InboundAction, OutboundAction, WgPacketEngine, WgPeerSpec,
};
use nexus_io::storage::wg_dataplane::WG_SCRATCH_BUF_LEN;
use nexus_io::storage::wireguard::{
    rotate_overlay_identity_atomic, x25519_basepoint, WireGuardPqPosture,
    OVERLAY_IDENTITY_FILE_NAME, OVERLAY_PSKS_FILE_NAME,
};

// =============================================================================
// Counting Global Allocator for Honest ZCZS Hot-Path Measurement
// =============================================================================

struct CountingAlloc;

static COUNT_ENABLED: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNT_ENABLED.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

fn reset_alloc_counters() {
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn make_ipv4_pkt(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = vec![0u8; 20 + payload.len()];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..].copy_from_slice(payload);
    pkt
}

fn make_ipv6_pkt(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let payload_len = payload.len() as u16;
    let mut pkt = vec![0u8; 40 + payload.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..].copy_from_slice(payload);
    pkt
}

fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("s1-ca.key");
    let ca_cert = dir.join("s1-ca.crt");
    let srv_key = dir.join("s1-srv.key");
    let srv_csr = dir.join("s1-srv.csr");
    let srv_cert = dir.join("s1-srv.crt");
    let ext_file = dir.join("s1-srv.ext");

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
            "/CN=Nexus-Stage1-Test-CA",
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

/// Measure EXACT heap allocations during steady-state `boringtun` encrypted IPv4 & IPv6 packet
/// encapsulation and decapsulation (honest ZCZS measurement — never assume zero-alloc!).
#[test]
fn boringtun_hot_path_allocation_measurement() {
    let sk_a: [u8; 32] = rand::random();
    let pk_a = x25519_basepoint(sk_a);
    let sk_b: [u8; 32] = rand::random();
    let pk_b = x25519_basepoint(sk_b);
    let ep_a: SocketAddr = "10.10.10.173:51820".parse().unwrap();
    let ep_b: SocketAddr = "10.10.10.190:51820".parse().unwrap();
    let v4_a = Ipv4Addr::new(100, 64, 1, 1);
    let v4_b = Ipv4Addr::new(100, 64, 1, 2);
    let v6_a: Ipv6Addr = "fd12:3456:789a::1".parse().unwrap();
    let v6_b: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
    let psk = [0x5Au8; 32];

    let mut eng_a = WgPacketEngine::new(sk_a, 100);
    let mut eng_b = WgPacketEngine::new(sk_b, 100);
    eng_a
        .upsert_peer(WgPeerSpec {
            node_id: "b".into(),
            pubkey: pk_b,
            allowed_ips: vec![IpAddr::V4(v4_b), IpAddr::V6(v6_b)],
            endpoint: Some(ep_b),
            preshared_key: Some(psk),
            psk_epoch: 1,
            kem_alg: Some(KemAlgorithm::XWing768),
            rotated_at_ms: 1000,
        })
        .unwrap();
    eng_b
        .upsert_peer(WgPeerSpec {
            node_id: "a".into(),
            pubkey: pk_a,
            allowed_ips: vec![IpAddr::V4(v4_a), IpAddr::V6(v6_a)],
            endpoint: Some(ep_a),
            preshared_key: Some(psk),
            psk_epoch: 1,
            kem_alg: Some(KemAlgorithm::XWing768),
            rotated_at_ms: 1000,
        })
        .unwrap();

    // Pre-allocate packets and scratch buffers outside the measured window.
    let v4_pkt = make_ipv4_pkt(v4_a, v4_b, &[0xAB; 512]);
    let v6_pkt = make_ipv6_pkt(v6_a, v6_b, &[0xCD; 512]);
    let mut enc_buf = [0u8; WG_SCRATCH_BUF_LEN];
    let mut dec_buf = [0u8; WG_SCRATCH_BUF_LEN];

    // Complete initial Noise_IKpsk2 handshake before measuring steady-state transport hot path.
    let hs_init = match eng_a.encapsulate_outbound(&v4_pkt, &mut enc_buf) {
        OutboundAction::SendUdp { packet, .. } => packet.to_vec(),
        other => panic!("Expected HandshakeInit, got {:?}", std::mem::discriminant(&other)),
    };
    let hs_resp = match eng_b.decapsulate_inbound(ep_a, &hs_init, &mut dec_buf) {
        InboundAction::SendUdp { packet, .. } => packet.to_vec(),
        other => panic!("Expected HandshakeResponse, got {:?}", std::mem::discriminant(&other)),
    };
    let _ = eng_a.decapsulate_inbound(ep_b, &hs_resp, &mut dec_buf);
    if let Some((_, queued)) = eng_a.drain_queued_after_handshake(ep_b, &mut enc_buf) {
        let q = queued.to_vec();
        let _ = eng_b.decapsulate_inbound(ep_a, &q, &mut dec_buf);
    }
    assert!(matches!(
        eng_a.peer_posture("b"),
        Some(WireGuardPqPosture::HybridPqPsk { handshake_confirmed_at_ms, .. }) if handshake_confirmed_at_ms > 0
    ));

    // Measure 100 steady-state IPv4 + 100 steady-state IPv6 encrypted roundtrips!
    reset_alloc_counters();
    COUNT_ENABLED.store(true, Ordering::SeqCst);

    for _ in 0..100 {
        let enc_len = match eng_a.encapsulate_outbound(&v4_pkt, &mut enc_buf) {
            OutboundAction::SendUdp { packet, .. } => packet.len(),
            _ => panic!("steady-state IPv4 encapsulate failed"),
        };
        match eng_b.decapsulate_inbound(ep_a, &enc_buf[..enc_len], &mut dec_buf) {
            InboundAction::WriteToTun { packet } => assert_eq!(packet.len(), v4_pkt.len()),
            _ => panic!("steady-state IPv4 decapsulate failed"),
        }

        let enc_len6 = match eng_a.encapsulate_outbound(&v6_pkt, &mut enc_buf) {
            OutboundAction::SendUdp { packet, .. } => packet.len(),
            _ => panic!("steady-state IPv6 encapsulate failed"),
        };
        match eng_b.decapsulate_inbound(ep_a, &enc_buf[..enc_len6], &mut dec_buf) {
            InboundAction::WriteToTun { packet } => assert_eq!(packet.len(), v6_pkt.len()),
            _ => panic!("steady-state IPv6 decapsulate failed"),
        }
    }

    COUNT_ENABLED.store(false, Ordering::SeqCst);
    let total_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let total_bytes = ALLOC_BYTES.load(Ordering::SeqCst);

    println!(
        "[ZCZS-MEASURE] boringtun steady-state 200 encrypted packets (100 IPv4 + 100 IPv6): total_heap_allocs={}, total_heap_bytes={}",
        total_allocs, total_bytes
    );

    // Honest assertion: verify zero heap allocations on steady-state transport packets in WgPacketEngine!
    assert_eq!(
        total_allocs, 0,
        "Expected 0 heap allocations on steady-state boringtun encapsulate/decapsulate hot path (measured {} allocs / {} bytes)",
        total_allocs, total_bytes
    );
}

#[tokio::test]
async fn stage1_persistent_identity_fail_closed_rotation_and_decoupled_interface() {
    let root = std::env::temp_dir().join(format!("nexus-stage1-test-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&root).unwrap();

    let n1_dir = root.join("n1");
    let n2_dir = root.join("n2");
    let op_dir = root.join("op");
    let n1_mesh = format!("127.0.0.1:{}", free_port());
    let n1_api = format!("127.0.0.1:{}", free_port());
    let n2_mesh = format!("127.0.0.1:{}", free_port());
    let n2_api = format!("127.0.0.1:{}", free_port());

    let (_, n1_pub) =
        init_node_identity(&n1_dir, "node-1", "org-aerea", &n1_mesh, &n1_api, None).unwrap();
    let (_, n2_pub) =
        init_node_identity(&n2_dir, "node-2", "org-aerea", &n2_mesh, &n2_api, None).unwrap();
    let (admin_local, admin_pub) = init_operator_identity(
        &op_dir,
        None,
        "org-aerea",
        "op-admin",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let cluster_file = root.join("cluster.json");
    let cluster_cfg = init_cluster_bootstrap_from_public(
        &cluster_file,
        "pool:stage1",
        "org-aerea",
        &admin_local,
        &[n1_pub, n2_pub],
        &[admin_pub],
        &[],
    )
    .unwrap();
    assert!(
        cluster_cfg
            .overlay_ula_prefix
            .as_deref()
            .unwrap_or("")
            .starts_with("fd"),
        "Cluster bootstrap must persist an RFC 4193 /48 org ULA prefix"
    );

    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(&root);
    let tls_client = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: None,
    };

    let make_cfg = |id: &str, dir: PathBuf, wg_port: u16| {
        let mut c = NodeDaemonConfig::minimal(id, cluster_file.clone(), dir);
        c.tls_cert_pem = Some(srv_pem.clone());
        c.tls_key_pem = Some(key_pem.clone());
        c.tls_ca_pem = Some(ca_pem.clone());
        c.overlay_wg = true;
        c.overlay_wg_port = wg_port;
        c.overlay_wg_interface = format!("nexus_t_{}", wg_port);
        c
    };

    let h1 = spawn_node_daemon(make_cfg("node-1", n1_dir.clone(), free_port()))
        .await
        .unwrap();
    let h2 = spawn_node_daemon(make_cfg("node-2", n2_dir.clone(), free_port()))
        .await
        .unwrap();

    // Wait for leader election & overlay peer publication in OpenRaft.
    let mut ov_json = serde_json::Value::Null;
    for _ in 0..40 {
        if let Ok((200, v)) = daemon_api_json_signed_tls(
            "GET",
            &h1.api_url,
            "/api/v1/mesh/overlay",
            None,
            &admin_local.key_id,
            &admin_local.ed25519_privkey,
            Some(&tls_client),
        )
        .await
        {
            let count = v
                .get("replicated_overlay_peers")
                .and_then(|p| p.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            if count >= 2 && v.get("cluster_operational") == Some(&serde_json::Value::Bool(true)) {
                ov_json = v;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    assert_eq!(ov_json["identity_state"], "loaded");
    assert_eq!(ov_json["cluster_operational"], true);
    assert_eq!(ov_json["consensus_transport_ready"], true);
    assert!(
        ov_json["org_ula_prefix"]
            .as_str()
            .unwrap_or("")
            .ends_with("::/48"),
        "Expected RFC 4193 /48 ULA prefix in overlay status: {}",
        ov_json
    );
    // Notice: even if OS TUN creation failed without admin/root (interface_state = Degraded),
    // cluster consensus & overlay diagnostics MUST remain 100% operational!
    assert!(ov_json.get("interface_state").is_some());

    // Capture node-2's persistent overlay identity before restart.
    let (c2, ov2_before) = daemon_api_json_signed_tls(
        "GET",
        &h2.api_url,
        "/api/v1/mesh/overlay",
        None,
        &admin_local.key_id,
        &admin_local.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(c2, 200);
    let n2_wg_pub_before = ov2_before["local"]["wg_pubkey"].as_str().unwrap().to_string();
    let n2_v6_before = ov2_before["local"]["mesh_ipv6"].as_str().unwrap().to_string();
    let n2_v4_before = ov2_before["local"]["mesh_ipv4"].as_str().unwrap().to_string();
    assert!(n2_dir.join(OVERLAY_IDENTITY_FILE_NAME).exists());

    // Verify per-node device advertisement works on BOTH node-1 and node-2!
    let (da1_code, da1_json) = daemon_api_json_signed_tls(
        "POST",
        &h1.api_url,
        "/api/v1/devices/advertise",
        Some(&serde_json::json!({})),
        &admin_local.key_id,
        &admin_local.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(da1_code, 200, "node-1 advertise failed: {}", da1_json);
    assert_eq!(da1_json["node_id"], "node-1");

    let (da2_code, da2_json) = daemon_api_json_signed_tls(
        "POST",
        &h2.api_url,
        "/api/v1/devices/advertise",
        Some(&serde_json::json!({})),
        &admin_local.key_id,
        &admin_local.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(da2_code, 200, "node-2 advertise failed: {}", da2_json);
    assert_eq!(da2_json["node_id"], "node-2");

    // 1. Live authenticated rotation via `POST /api/v1/mesh/overlay/rotate-identity` on node-1
    //    while 2/2 quorum is healthy!
    let n1_pub_before = ov_json["local"]["wg_pubkey"].as_str().unwrap().to_string();
    let (rot_code, rot_json) = daemon_api_json_signed_tls(
        "POST",
        &h1.api_url,
        "/api/v1/mesh/overlay/rotate-identity",
        Some(&serde_json::json!({})),
        &admin_local.key_id,
        &admin_local.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(rot_code, 200, "rotate-identity failed: {}", rot_json);
    assert_ne!(
        rot_json["local"]["wg_pubkey"].as_str().unwrap(),
        n1_pub_before,
        "Explicit rotation must produce a fresh WG identity"
    );
    assert!(rot_json["rotation_generation"].as_u64().unwrap_or(0) >= 2);
    assert_eq!(rot_json["published_to_cluster"], true);

    // 2. Restart node-2 cleanly -> MUST preserve identical WG key, IPv6, and IPv4!
    h2.shutdown().await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    let h2_restarted = spawn_node_daemon(make_cfg("node-2", n2_dir.clone(), free_port()))
        .await
        .unwrap();
    let (c2r, ov2_after) = daemon_api_json_signed_tls(
        "GET",
        &h2_restarted.api_url,
        "/api/v1/mesh/overlay",
        None,
        &admin_local.key_id,
        &admin_local.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(c2r, 200);
    assert_eq!(ov2_after["local"]["wg_pubkey"].as_str().unwrap(), n2_wg_pub_before);
    assert_eq!(ov2_after["local"]["mesh_ipv6"].as_str().unwrap(), n2_v6_before);
    assert_eq!(ov2_after["local"]["mesh_ipv4"].as_str().unwrap(), n2_v4_before);

    // 3. Inject PSK persistence failure on node-2 (directory blocking `overlay_psks.json` rename):
    //    `rotate-psk` MUST report an explicit persistence error (`ok == false`) and preserve working state!
    let psk_block_path = n2_dir.join(OVERLAY_PSKS_FILE_NAME);
    std::fs::create_dir_all(&psk_block_path).unwrap();
    let (fail_rot_code, fail_rot_json) = daemon_api_json_signed_tls(
        "POST",
        &h1.api_url,
        "/api/v1/mesh/overlay/rotate-psk",
        Some(&serde_json::json!({ "target_node_id": "node-2" })),
        &admin_local.key_id,
        &admin_local.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(fail_rot_code, 200);
    assert_eq!(
        fail_rot_json["ok"], false,
        "Failed PSK persistence on responder MUST NOT be reported as durable rotation: {}",
        fail_rot_json
    );
    assert!(
        !fail_rot_json["errors"].as_array().unwrap().is_empty(),
        "Expected explicit persistence error in rotate-psk response: {}",
        fail_rot_json
    );
    std::fs::remove_dir_all(&psk_block_path).unwrap();

    // 4. Clean PQ PSK rotation -> persists durable `overlay_psks.json`, then corrupting it MUST
    //    make node-2 FAIL CLOSED on restart (never silently skip corrupted PSKs)!
    let (ok_rot_code, ok_rot_json) = daemon_api_json_signed_tls(
        "POST",
        &h1.api_url,
        "/api/v1/mesh/overlay/rotate-psk",
        Some(&serde_json::json!({ "target_node_id": "node-2" })),
        &admin_local.key_id,
        &admin_local.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(ok_rot_code, 200);
    assert_eq!(ok_rot_json["ok"], true, "Expected clean rotation after unblocking: {}", ok_rot_json);
    assert!(n2_dir.join(OVERLAY_PSKS_FILE_NAME).exists());

    h2_restarted.shutdown().await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(n2_dir.join(OVERLAY_PSKS_FILE_NAME), b"{corrupt-psk-store").unwrap();
    let fail_corrupt_psk = spawn_node_daemon(make_cfg("node-2", n2_dir.clone(), free_port())).await;
    assert!(
        fail_corrupt_psk.is_err(),
        "Daemon MUST fail closed when overlay_psks.json is corrupted!"
    );
    std::fs::remove_file(n2_dir.join(OVERLAY_PSKS_FILE_NAME)).unwrap();

    // 5. Delete node-2's `overlay_identity.json` while enrolled -> MUST FAIL CLOSED!
    std::fs::remove_file(n2_dir.join(OVERLAY_IDENTITY_FILE_NAME)).unwrap();
    let fail_closed = spawn_node_daemon(make_cfg("node-2", n2_dir.clone(), free_port())).await;
    assert!(
        fail_closed.is_err(),
        "Enrolled node MUST fail closed when overlay_identity.json is deleted!"
    );

    // 6. Explicit offline recovery via `rotate_overlay_identity_atomic` -> writes valid new identity!
    let recovered = rotate_overlay_identity_atomic(
        &n2_dir,
        "node-2",
        "org-aerea",
        &cluster_cfg.nodes["node-2"].ed25519_pubkey,
        KemAlgorithm::XWing768,
    )
    .unwrap();
    assert_ne!(recovered.wg_pubkey_b64, n2_wg_pub_before);

    h1.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}
