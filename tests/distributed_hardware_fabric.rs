//! Piece 2 E2E Verification — Universal Distributed Hardware Capability Fabric:
//! 1. Multi-node peripheral discovery & OpenRaft mesh advertisement (distinct from compute slots)
//! 2. Consent-gated `Exclusive`, `Shared`, and `ExclusiveRadio` peripheral leases
//! 3. Live host & OS supremacy: lease acquisition fails closed without OS consent, and mid-session
//!    OS consent revocation tears down the active session + `NexusSharedArena` ring immediately
//! 4. Physical device disconnect/unplug automatically transitions active leases to `disconnected`
//! 5. General-purpose ZCZS raw binary `NXDF` v1 frame streaming across nodes (zero JSON/base64)
//! 6. Optional negotiated 4-timestamp mesh clock offset sync + `nexus::system` SQL projection

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_io::daemon::client::{
    daemon_api_bytes_signed_tls, daemon_api_json_signed_tls, DaemonTlsClientConfig,
};
use nexus_io::daemon::device_fabric::collect_local_mesh_peripherals;
use nexus_io::daemon::nexus_db_plane::sync_system_tables_to_nexus_db;
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::hardware::fabric::{
    decode_device_frame_borrowed, encode_device_frame, estimate_clock_offset_ns, now_unix_ns,
    DeviceFrameKind, DEVICE_FRAME_FLAG_HAS_MESH_TS,
};
use nexus_io::hardware::{
    ConsentProvider, ConsentRequestResult, ConsentState, HardwareClass, HardwareDevice,
    HardwareProvider, HardwareResponse, HardwareStatus,
};
use nexus_io::iam::capabilities::Capability;
use nexus_io::security::{init_node_identity, init_operator_identity, OperatorRole};
use serde_json::{json, Value};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nexus-hwfabric-{}-{}",
        label,
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn pick_free_port() -> u16 {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static USED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let used = USED.get_or_init(|| Mutex::new(HashSet::new()));
    loop {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        if let Some(rp) = port.checked_add(1000) {
            let mut guard = used.lock().unwrap();
            if guard.contains(&port) || guard.contains(&rp) {
                continue;
            }
            if std::net::TcpListener::bind(("127.0.0.1", rp)).is_ok() {
                guard.insert(port);
                guard.insert(rp);
                return port;
            }
        }
    }
}

fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("df-ca.key");
    let ca_cert = dir.join("df-ca.crt");
    let srv_key = dir.join("df-srv.key");
    let srv_csr = dir.join("df-srv.csr");
    let srv_cert = dir.join("df-srv.crt");
    let ext_file = dir.join("df-srv.ext");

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
            "/CN=Nexus-HWFabric-Test-CA",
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

struct ToggleConsentProvider {
    audio_granted: Arc<AtomicBool>,
    bus_granted: Arc<AtomicBool>,
    sensor_granted: Arc<AtomicBool>,
}

impl ConsentProvider for ToggleConsentProvider {
    fn check_consent(&self, cap: Capability) -> ConsentState {
        let ok = match cap {
            Capability::HwAudio => self.audio_granted.load(Ordering::Acquire),
            Capability::HwBus => self.bus_granted.load(Ordering::Acquire),
            Capability::HwSensor => self.sensor_granted.load(Ordering::Acquire),
            _ => true,
        };
        if ok {
            ConsentState::Granted
        } else {
            ConsentState::Denied
        }
    }
    fn request_consent(&self, _cap: Capability, _reason: &str) -> ConsentRequestResult {
        ConsentRequestResult::Pending
    }
}

struct SimulatedPeripheralProvider {
    name: &'static str,
    devices: Vec<HardwareDevice>,
    present: Arc<AtomicBool>,
}

impl HardwareProvider for SimulatedPeripheralProvider {
    fn provider_name(&self) -> &'static str {
        self.name
    }
    fn list_devices(&self) -> Vec<HardwareDevice> {
        if self.present.load(Ordering::Acquire) {
            self.devices.clone()
        } else {
            vec![]
        }
    }
    fn handles_op(&self, _op: &str) -> bool {
        false
    }
    fn call(&self, op: &str, _payload: &Value) -> HardwareResponse {
        HardwareResponse::err(op, HardwareStatus::UnsupportedOnOs, "stream via device session")
    }
}

#[tokio::test]
async fn distributed_hardware_fabric_leases_consent_zczs_streaming_and_unplug() {
    let tmp = make_temp_dir("e2e");
    let root = tmp.as_path();
    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(root);
    let tls = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: None,
    };

    let (admin, admin_pub) = init_operator_identity(
        &root.join("admin.key.json"),
        Some(&root.join("admin.pub.json")),
        "op-df-admin",
        "org-df",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    for i in 1..=3 {
        let nid = format!("df-node-{}", i);
        let ndir = root.join(&nid);
        let mesh_addr = format!("127.0.0.1:{}", pick_free_port());
        let api_addr = format!("127.0.0.1:{}", pick_free_port());
        let (_, npub) = init_node_identity(
            &ndir,
            &nid,
            "org-df",
            &mesh_addr,
            &api_addr,
            Some(&root.join(format!("{}.pub.json", nid))),
        )
        .unwrap();
        node_pubs.push(npub);
        node_dirs.push(ndir);
    }

    let cluster_file = root.join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_file,
        "grp-df",
        "org-df",
        &admin,
        &node_pubs,
        &[admin_pub],
        &[],
    )
    .unwrap();

    let mut futs = Vec::new();
    for i in 0..3 {
        let mut cfg = NodeDaemonConfig::minimal(
            node_pubs[i].node_id.clone(),
            cluster_file.clone(),
            node_dirs[i].clone(),
        );
        cfg.tls_cert_pem = Some(srv_pem.clone());
        cfg.tls_key_pem = Some(key_pem.clone());
        cfg.tls_ca_pem = Some(ca_pem.clone());
        futs.push(spawn_node_daemon(cfg));
    }
    let daemons: Vec<SpawnedDaemonHandle> = futures::future::try_join_all(futs)
        .await
        .expect("spawn df daemons");

    // Wait for cluster leader & committed keys
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let leaders: Vec<Option<u64>> = daemons
            .iter()
            .map(|d| d.state.openraft.raft.metrics().borrow().current_leader)
            .collect();
        let all_same = leaders[0].is_some() && leaders.iter().all(|l| *l == leaders[0]);
        let all_keys = daemons.iter().all(|d| {
            d.state
                .openraft
                .state_machine
                .read_applied_state()
                .is_ok_and(|(_, s)| s.key_registry.len() >= 4)
        });
        if all_same && all_keys {
            break;
        }
        assert!(Instant::now() < deadline, "Cluster readiness timeout");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    // Register heterogeneous physical peripherals on each node's isolated HardwareRegistry!
    let node1_bt_consent = Arc::new(AtomicBool::new(true));
    let node2_audio_consent = Arc::new(AtomicBool::new(false)); // Initially DENIED!
    let node3_sensor_consent = Arc::new(AtomicBool::new(true));
    let node3_sensor_present = Arc::new(AtomicBool::new(true));

    daemons[0]
        .state
        .hardware
        .register_consent_provider(Arc::new(ToggleConsentProvider {
            audio_granted: Arc::new(AtomicBool::new(true)),
            bus_granted: node1_bt_consent.clone(),
            sensor_granted: Arc::new(AtomicBool::new(true)),
        }));
    daemons[0]
        .state
        .hardware
        .register_provider(Arc::new(SimulatedPeripheralProvider {
            name: "sim-bt-radio",
            present: Arc::new(AtomicBool::new(true)),
            devices: vec![HardwareDevice {
                id: "bt:hci0".into(),
                class: HardwareClass::Bluetooth,
                name: "Raspberry Pi BLE 5.3 Radio".into(),
                vendor: "broadcom".into(),
                os: "linux".into(),
                arch: "aarch64".into(),
                available: true,
                capabilities: vec!["bluetooth.scan".into(), "bluetooth.gatt".into()],
                metadata: BTreeMap::from([("access_mode".into(), json!("exclusive_radio"))]),
            }],
        }))
        .unwrap();

    daemons[1]
        .state
        .hardware
        .register_consent_provider(Arc::new(ToggleConsentProvider {
            audio_granted: node2_audio_consent.clone(),
            bus_granted: Arc::new(AtomicBool::new(true)),
            sensor_granted: Arc::new(AtomicBool::new(true)),
        }));
    daemons[1]
        .state
        .hardware
        .register_provider(Arc::new(SimulatedPeripheralProvider {
            name: "sim-audio-io",
            present: Arc::new(AtomicBool::new(true)),
            devices: vec![
                HardwareDevice {
                    id: "audio:speaker-left".into(),
                    class: HardwareClass::Audio,
                    name: "Studio Monitor Left (48kHz PCM)".into(),
                    vendor: "hifiberry".into(),
                    os: "linux".into(),
                    arch: "aarch64".into(),
                    available: true,
                    capabilities: vec!["audio.playback".into()],
                    metadata: BTreeMap::from([
                        ("access_mode".into(), json!("exclusive")),
                        ("sample_rate_hz".into(), json!(48000)),
                    ]),
                },
                HardwareDevice {
                    id: "audio:mic-array".into(),
                    class: HardwareClass::Audio,
                    name: "Far-Field 4-Mic Array".into(),
                    vendor: "seeed".into(),
                    os: "linux".into(),
                    arch: "aarch64".into(),
                    available: true,
                    capabilities: vec!["audio.capture".into()],
                    metadata: BTreeMap::from([
                        ("access_mode".into(), json!("shared")),
                        ("max_shared_leases".into(), json!(2)),
                    ]),
                },
            ],
        }))
        .unwrap();

    daemons[2]
        .state
        .hardware
        .register_consent_provider(Arc::new(ToggleConsentProvider {
            audio_granted: Arc::new(AtomicBool::new(true)),
            bus_granted: Arc::new(AtomicBool::new(true)),
            sensor_granted: node3_sensor_consent.clone(),
        }));
    daemons[2]
        .state
        .hardware
        .register_provider(Arc::new(SimulatedPeripheralProvider {
            name: "sim-env-sensor",
            present: node3_sensor_present.clone(),
            devices: vec![HardwareDevice {
                id: "sensor:temp-0".into(),
                class: HardwareClass::Sensor,
                name: "BME280 Environmental Sensor".into(),
                vendor: "bosch".into(),
                os: "linux".into(),
                arch: "aarch64".into(),
                available: true,
                capabilities: vec!["sensor.read".into()],
                metadata: BTreeMap::from([("access_mode".into(), json!("shared"))]),
            }],
        }))
        .unwrap();

    // 1. Advertise all 3 nodes' peripherals into the OpenRaft mesh catalog!
    let url0 = daemons[0].api_url.clone();
    let url2 = daemons[2].api_url.clone();
    for d in &daemons {
        let periphs = collect_local_mesh_peripherals(&d.state);
        let (st, js) = daemon_api_json_signed_tls(
            "POST",
            &url0,
            "/api/v1/devices/advertise",
            Some(&json!({ "node_id": d.state.node_id, "peripherals": periphs })),
            &admin.key_id,
            &admin.ed25519_privkey,
            Some(&tls),
        )
        .await
        .unwrap();
        assert_eq!(st, 200, "Advertise failed for {}: {}", d.state.node_id, js);
    }

    tokio::time::sleep(Duration::from_millis(150)).await;
    let (st, audio_list) = daemon_api_json_signed_tls(
        "GET",
        &url2,
        "/api/v1/devices?class=audio",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200);
    let audio_devs = audio_list["devices"].as_array().expect("audio devices array");
    assert!(
        audio_devs.iter().any(|d| d["device_id"] == "audio:mic-array")
            && audio_devs.iter().any(|d| d["device_id"] == "audio:speaker-left"),
        "Expected simulated mic-array and speaker-left (plus any real host audio endpoints): {}",
        audio_list
    );

    // 2. Host OS Consent Supremacy: acquiring mic lease while df-node-2 denies OS consent MUST fail closed (403)!
    let (st_denied, _) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/devices/leases",
        Some(&json!({
            "lease_id": "lease-mic-denied",
            "node_id": "df-node-2",
            "device_id": "audio:mic-array",
            "lessee_id": "app-asr",
            "access_mode": "shared"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_denied, 403, "Lease MUST fail closed when host OS consent is Denied");

    // 3. Grant OS audio consent on df-node-2 -> Shared (max=2), Exclusive, and ExclusiveRadio enforcement!
    node2_audio_consent.store(true, Ordering::Release);

    // Two concurrent Shared leases on mic-array succeed; 3rd fails 409 Conflict!
    for (lid, lessee) in [("lease-mic-1", "app-asr"), ("lease-mic-2", "app-recorder")] {
        let (st, js) = daemon_api_json_signed_tls(
            "POST",
            &url0,
            "/api/v1/devices/leases",
            Some(&json!({
                "lease_id": lid,
                "node_id": "df-node-2",
                "device_id": "audio:mic-array",
                "lessee_id": lessee,
                "access_mode": "shared"
            })),
            &admin.key_id,
            &admin.ed25519_privkey,
            Some(&tls),
        )
        .await
        .unwrap();
        assert_eq!(st, 200, "Shared lease {} failed: {}", lid, js);
    }
    let (st_cap, _) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/devices/leases",
        Some(&json!({
            "lease_id": "lease-mic-3",
            "node_id": "df-node-2",
            "device_id": "audio:mic-array",
            "lessee_id": "app-extra",
            "access_mode": "shared"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_cap, 409, "Exceeding max_shared_leases MUST fail 409 Conflict");

    // Exclusive Speaker lease (with optional clock_sync_enabled=true) succeeds; 2nd fails 409!
    let (st_spk, spk_js) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/devices/leases",
        Some(&json!({
            "lease_id": "lease-spk-1",
            "node_id": "df-node-2",
            "device_id": "audio:speaker-left",
            "lessee_id": "audio-zone-coord",
            "access_mode": "exclusive",
            "clock_sync_enabled": true
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_spk, 200, "Exclusive speaker lease failed: {}", spk_js);
    assert_eq!(spk_js["fencing_epoch"], 1);
    assert_eq!(spk_js["clock_sync_enabled"], true);

    let (st_spk2, _) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/devices/leases",
        Some(&json!({
            "lease_id": "lease-spk-2",
            "node_id": "df-node-2",
            "device_id": "audio:speaker-left",
            "lessee_id": "rogue-app",
            "access_mode": "exclusive"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_spk2, 409, "Second Exclusive speaker lease MUST fail 409 Conflict");

    // ExclusiveRadio Bluetooth lease succeeds; 2nd fails 409!
    let (st_bt, _) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/devices/leases",
        Some(&json!({
            "lease_id": "lease-bt-1",
            "node_id": "df-node-1",
            "device_id": "bt:hci0",
            "lessee_id": "ble-gateway",
            "access_mode": "exclusive_radio"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_bt, 200);

    let (st_bt2, _) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/devices/leases",
        Some(&json!({
            "lease_id": "lease-bt-2",
            "node_id": "df-node-1",
            "device_id": "bt:hci0",
            "lessee_id": "ble-other",
            "access_mode": "exclusive_radio"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_bt2, 409, "Second ExclusiveRadio lease MUST fail 409 Conflict");

    // 4. Optional Negotiated Mesh Clock Offset Sync (4-timestamp probe)
    let t1 = now_unix_ns();
    let (cs_st, cs_js) = daemon_api_json_signed_tls(
        "GET",
        &url0,
        &format!("/api/v1/devices/clock-sync?t1_ns={}", t1),
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    let t4 = now_unix_ns();
    assert_eq!(cs_st, 200);
    let t2 = cs_js["t2_ns"].as_u64().unwrap();
    let t3 = cs_js["t3_ns"].as_u64().unwrap();
    let est = estimate_clock_offset_ns(t1, t2, t3, t4);
    assert!(est.rtt_ns < 5_000_000_000, "Unexpected huge local RTT: {:?}", est);

    // 5. ZCZS Raw Binary `NXDF` v1 Frame Streaming Across Nodes (df-node-1 -> df-node-2 arena -> df-node-3)!
    let raw_pcm = vec![0x00u8, 0x01, 0x7F, 0x80, 0xFE, 0xFF, 0x42, 0x99];
    let playout_ts = now_unix_ns() + 20_000_000;
    let frame = encode_device_frame(DeviceFrameKind::Data, 7, Some(playout_ts), &raw_pcm);

    let (push_st, _, push_body) = daemon_api_bytes_signed_tls(
        "POST",
        &url0, // non-hosting node routes raw binary directly to df-node-2!
        "/api/v1/devices/sessions/lease-spk-1/frames",
        Some("application/octet-stream"),
        &frame,
        &[],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(push_st, 200, "NXDF push failed: {}", String::from_utf8_lossy(&push_body));
    let push_js: Value = serde_json::from_slice(&push_body).unwrap();
    assert_eq!(push_js["host_node_id"], "df-node-2");
    assert_eq!(push_js["wrote_arena_ring"], true);

    let (pop_st, _, popped_bytes) = daemon_api_bytes_signed_tls(
        "GET",
        &url2, // pulled from 3rd node!
        "/api/v1/devices/sessions/lease-spk-1/frames",
        None,
        &[],
        &[],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(pop_st, 200);
    let (dec_hdr, dec_payload) = decode_device_frame_borrowed(&popped_bytes).unwrap();
    assert_eq!(dec_hdr.seq, 7);
    assert_eq!(dec_hdr.mesh_timestamp_ns, playout_ts);
    assert_eq!(dec_hdr.flags & DEVICE_FRAME_FLAG_HAS_MESH_TS, DEVICE_FRAME_FLAG_HAS_MESH_TS);
    assert_eq!(dec_payload, raw_pcm.as_slice());

    // 6. Live Mid-Session OS Consent Revocation -> fails closed 403 AND tears down local session!
    node2_audio_consent.store(false, Ordering::Release);
    let (rev_st, _, _) = daemon_api_bytes_signed_tls(
        "POST",
        &url0,
        "/api/v1/devices/sessions/lease-spk-1/frames",
        Some("application/octet-stream"),
        &frame,
        &[],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(rev_st, 403, "Mid-session OS consent revocation MUST fail closed immediately");
    assert_eq!(
        daemons[1].state.device_sessions.active_session_count(),
        0,
        "Revoked session and arena ring MUST be deterministically cleaned up"
    );

    // 7. Physical Device Unplug -> automatically transitions active lease to `disconnected`!
    let (st_sens, _) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/devices/leases",
        Some(&json!({
            "lease_id": "lease-sensor-1",
            "node_id": "df-node-3",
            "device_id": "sensor:temp-0",
            "lessee_id": "telemetry-agg",
            "access_mode": "shared"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_sens, 200);

    // Unplug BME280 sensor on df-node-3 & re-advertise
    node3_sensor_present.store(false, Ordering::Release);
    let periphs_after_unplug = collect_local_mesh_peripherals(&daemons[2].state);
    let (adv_st, _) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/devices/advertise",
        Some(&json!({ "node_id": "df-node-3", "peripherals": periphs_after_unplug })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(adv_st, 200);

    let (disc_st, _, _) = daemon_api_bytes_signed_tls(
        "POST",
        &url0,
        "/api/v1/devices/sessions/lease-sensor-1/frames",
        Some("application/octet-stream"),
        &frame,
        &[],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(disc_st, 410, "Streaming to disconnected peripheral MUST fail 410 Gone");

    // 8. Explicit Release + `nexus::system` SQL Projection Verification!
    let (rel_st, rel_js) = daemon_api_json_signed_tls(
        "DELETE",
        &url0,
        "/api/v1/devices/leases/lease-spk-1?reason=playback_finished",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(rel_st, 200, "Release lease failed: {}", rel_js);
    assert_eq!(rel_js["state"], "released");

    let leader_idx = daemons
        .iter()
        .position(|d| {
            d.state.openraft.raft.metrics().borrow().current_leader
                == Some(d.state.raft_node_id)
        })
        .unwrap_or(0);
    let st_sync = daemons[leader_idx].state.clone();
    tokio::task::spawn_blocking(move || sync_system_tables_to_nexus_db(&st_sync))
        .await
        .unwrap();

    let (q_st, q_js) = daemon_api_json_signed_tls(
        "POST",
        &daemons[leader_idx].api_url,
        "/api/v1/db/query",
        Some(&json!({
            "ns": "nexus",
            "db": "system",
            "surql": "SELECT * FROM sys_peripherals; SELECT * FROM sys_peripheral_leases;"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(q_st, 200, "nexus::system peripheral SQL query failed: {}", q_js);
    let q_str = q_js.to_string();
    assert!(q_str.contains("audio:speaker-left"), "sys_peripherals missing speaker: {}", q_str);
    assert!(q_str.contains("bt:hci0"), "sys_peripherals missing bt:hci0: {}", q_str);
    assert!(q_str.contains("lease-spk-1"), "sys_peripheral_leases missing lease-spk-1: {}", q_str);
    assert!(q_str.contains("Disconnected"), "sys_peripheral_leases missing Disconnected sensor lease: {}", q_str);

    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&tmp);
}
