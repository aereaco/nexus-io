//! Track 2 E2E Verification — Real Mobile Device Layer (`cdylib`/`staticlib`, `NXHB` v1
//! PQ E2EE Vault & TLS 1.3 Mesh Client, and Zero-Crate Android JNI C-ABI Bridge).

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_io::daemon::client::{daemon_api_json_signed_tls, DaemonTlsClientConfig};
use nexus_io::daemon::device_fabric::collect_local_mesh_peripherals;
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::ffi::{
    decode_host_frame, encode_host_frame, nexus_host_abi_version, nexus_host_dispatch_binary,
    nexus_host_free_buffer, nexus_host_init, nexus_host_shutdown, HostAbiStatus, HostOpCode,
    HOST_FLAG_BINARY, HOST_FLAG_JSON, NEXUS_HOST_ABI_VERSION,
};
use nexus_io::ffi_jni::{
    JByte, JByteArray, JInt, JLong, JObject, JSize, JniEnvPtr,
    Java_io_aerea_nexus_host_NexusNativeAbi_hostAbiVersion,
    Java_io_aerea_nexus_host_NexusNativeAbi_hostDispatchBinary,
    Java_io_aerea_nexus_host_NexusNativeAbi_hostDispatchDirectBuffer,
    Java_io_aerea_nexus_host_NexusNativeAbi_hostInit,
    Java_io_aerea_nexus_host_NexusNativeAbi_hostNotifyLifecycle,
    Java_io_aerea_nexus_host_NexusNativeAbi_hostShutdown, JNI_SLOT_GET_ARRAY_LENGTH,
    JNI_SLOT_GET_BYTE_ARRAY_REGION, JNI_SLOT_GET_DIRECT_BUFFER_ADDRESS,
    JNI_SLOT_GET_DIRECT_BUFFER_CAPACITY, JNI_SLOT_NEW_BYTE_ARRAY, JNI_SLOT_SET_BYTE_ARRAY_REGION,
};
use nexus_io::hardware::fabric::{
    decode_device_frame_borrowed, encode_device_frame, DeviceFrameKind,
};
use nexus_io::hardware::{
    ConsentProvider, ConsentRequestResult, ConsentState, HardwareClass, HardwareDevice,
    HardwareProvider, HardwareResponse, HardwareStatus,
};
use nexus_io::iam::capabilities::Capability;
use nexus_io::security::{init_node_identity, init_operator_identity, OperatorRole};
use serde_json::{json, Value};

fn call_c_abi_dispatch(handle: u64, req: &[u8]) -> (i32, Vec<u8>) {
    let mut out_ptr: *mut u8 = std::ptr::null_mut();
    let mut out_len: usize = 0;
    let status = unsafe {
        nexus_host_dispatch_binary(handle, req.as_ptr(), req.len(), &mut out_ptr, &mut out_len)
    };
    let bytes = if !out_ptr.is_null() && out_len > 0 {
        let copy = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        unsafe { nexus_host_free_buffer(out_ptr, out_len) };
        copy
    } else {
        Vec::new()
    };
    (status, bytes)
}

#[test]
fn mobile_host_pq_e2ee_vault_roundtrip_and_tamper_rejection() {
    assert_eq!(nexus_host_abi_version(), NEXUS_HOST_ABI_VERSION as u32);
    let init_cfg = serde_json::to_vec(&json!({
        "app_id": "io.aerea.nexus.mobile.vaulttest",
        "granted_capabilities": ["hw.info", "os.ui"]
    }))
    .unwrap();
    let h = unsafe { nexus_host_init(init_cfg.as_ptr(), init_cfg.len()) };
    assert!(h > 0, "host_init must return positive handle, got {}", h);
    let handle = h as u64;

    // 1. Generate X-Wing PQ hybrid + XChaCha20-Poly1305 client key bundle inside Rust
    let gen_req = encode_host_frame(
        HostOpCode::VaultGenerateKeys,
        HostAbiStatus::Ok,
        1,
        HOST_FLAG_JSON,
        &serde_json::to_vec(&json!({
            "user_id": "alice-mobile",
            "password": "correct-horse-battery-staple",
            "kem_alg": "xwing",
            "aead_alg": "xchacha20-poly1305",
            "include_recovery_key": true,
            "fast_kdf": true
        }))
        .unwrap(),
    );
    let (st, gen_resp) = call_c_abi_dispatch(handle, &gen_req);
    assert_eq!(st, HostAbiStatus::Ok as i32);
    let (hdr, gen_body) = decode_host_frame(&gen_resp).unwrap();
    assert_eq!(hdr.status, HostAbiStatus::Ok as u32);
    let gen_json: Value = serde_json::from_slice(gen_body).unwrap();
    assert_eq!(gen_json["ok"], true);
    assert_eq!(gen_json["user_id"], "alice-mobile");
    assert!(gen_json.get("secret_key").is_none(), "raw secret key must NEVER cross FFI");
    assert!(gen_json["recovery_key_b64"].as_str().is_some());

    // 2. Seal confidential payload into raw binary NXE2EE01 container (ZCZS)
    let secret_msg = b"TOP-SECRET-MOBILE-PQ-VAULT-PAYLOAD-0xDEADBEEF";
    let seal_req = encode_host_frame(
        HostOpCode::VaultSeal,
        HostAbiStatus::Ok,
        2,
        HOST_FLAG_JSON,
        &serde_json::to_vec(&json!({
            "vault_id": "vault-mobile-1",
            "object_id": "doc-42",
            "owner_id": "alice-mobile",
            "metadata_utf8": r#"{"title":"Medical Record"}"#,
            "plaintext_utf8": std::str::from_utf8(secret_msg).unwrap(),
            "aead_alg": "xchacha20-poly1305"
        }))
        .unwrap(),
    );
    let (st, seal_resp) = call_c_abi_dispatch(handle, &seal_req);
    assert_eq!(st, HostAbiStatus::Ok as i32);
    let (shdr, sbody) = decode_host_frame(&seal_resp).unwrap();
    assert_eq!(shdr.flags & HOST_FLAG_BINARY, HOST_FLAG_BINARY);
    let env_len = u32::from_le_bytes([sbody[0], sbody[1], sbody[2], sbody[3]]) as usize;
    let env_val: Value = serde_json::from_slice(&sbody[4..4 + env_len]).unwrap();
    let container = &sbody[4 + env_len..];
    assert!(container.starts_with(b"NXE2EE01"));
    assert!(
        !container.windows(secret_msg.len()).any(|w| w == secret_msg),
        "plaintext MUST NEVER appear in NXE2EE01 ciphertext container"
    );

    // 3. Open raw NXE2EE01 container via ZCZS VaultOpen opcode
    let open_meta = serde_json::to_vec(&json!({
        "recipient_id": "alice-mobile",
        "object_id": "doc-42",
        "envelope": env_val,
    }))
    .unwrap();
    let mut open_payload = Vec::with_capacity(4 + open_meta.len() + container.len());
    open_payload.extend_from_slice(&(open_meta.len() as u32).to_le_bytes());
    open_payload.extend_from_slice(&open_meta);
    open_payload.extend_from_slice(container);
    let open_req = encode_host_frame(
        HostOpCode::VaultOpen,
        HostAbiStatus::Ok,
        3,
        HOST_FLAG_BINARY,
        &open_payload,
    );
    let (st, open_resp) = call_c_abi_dispatch(handle, &open_req);
    assert_eq!(st, HostAbiStatus::Ok as i32);
    let (ohdr, obody) = decode_host_frame(&open_resp).unwrap();
    assert_eq!(ohdr.flags & HOST_FLAG_BINARY, HOST_FLAG_BINARY);
    let dm_len = u32::from_le_bytes([obody[0], obody[1], obody[2], obody[3]]) as usize;
    let dec_meta = &obody[4..4 + dm_len];
    let dec_pt = &obody[4 + dm_len..];
    assert_eq!(dec_meta, br#"{"title":"Medical Record"}"#);
    assert_eq!(dec_pt, secret_msg);

    // 4. Tamper with 1 byte of ciphertext -> must fail closed!
    let mut tampered_payload = open_payload.clone();
    let last = tampered_payload.len() - 1;
    tampered_payload[last] ^= 0xFF;
    let tamper_req = encode_host_frame(
        HostOpCode::VaultOpen,
        HostAbiStatus::Ok,
        4,
        HOST_FLAG_BINARY,
        &tampered_payload,
    );
    let (st, _) = call_c_abi_dispatch(handle, &tamper_req);
    assert_eq!(st, HostAbiStatus::PermissionDenied as i32);

    // 5. Deterministic shutdown invalidates handle & wipes unlocked vault keys
    assert_eq!(nexus_host_shutdown(handle), HostAbiStatus::Ok as i32);
    let (st_after, _) = call_c_abi_dispatch(handle, &open_req);
    assert_eq!(st_after, HostAbiStatus::InvalidHandle as i32);
}

// =============================================================================
// Live 3-Node HTTPS TLS 1.3 Mesh Peripheral Lease + ZCZS NXDF Streaming Test
// =============================================================================

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nexus-mobile-mesh-{}-{}",
        label,
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn pick_free_port(used: &mut std::collections::HashSet<u16>) -> u16 {
    loop {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        if let Some(rp) = port.checked_add(1000) {
            if !used.contains(&port)
                && !used.contains(&rp)
                && std::net::TcpListener::bind(("127.0.0.1", rp)).is_ok()
            {
                used.insert(port);
                used.insert(rp);
                return port;
            }
        }
    }
}

fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("mob-ca.key");
    let ca_cert = dir.join("mob-ca.crt");
    let ca_cnf = dir.join("mob-ca.cnf");
    let srv_key = dir.join("mob-srv.key");
    let srv_csr = dir.join("mob-srv.csr");
    let srv_cert = dir.join("mob-srv.crt");
    let ext_file = dir.join("mob-srv.ext");

    // Standard OpenSSL 1.1/3.x AND macOS LibreSSL compatible X.509 v3 CA config
    std::fs::write(
        &ca_cnf,
        "[req]\ndistinguished_name = dn\nx509_extensions = v3_ca\nprompt = no\n\n[dn]\nCN = Nexus-Mobile-Test-CA\n\n[v3_ca]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\n",
    )
    .unwrap();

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
            "-config",
            ca_cnf.to_str().unwrap(),
            "-extensions",
            "v3_ca",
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

struct StaticConsent(bool);
impl ConsentProvider for StaticConsent {
    fn check_consent(&self, _cap: Capability) -> ConsentState {
        if self.0 {
            ConsentState::Granted
        } else {
            ConsentState::Denied
        }
    }
    fn request_consent(&self, _cap: Capability, _reason: &str) -> ConsentRequestResult {
        ConsentRequestResult::Granted
    }
}

struct SimAudioSpeaker(Arc<AtomicBool>);
impl HardwareProvider for SimAudioSpeaker {
    fn provider_name(&self) -> &'static str {
        "mobile-test-sim-audio"
    }
    fn list_devices(&self) -> Vec<HardwareDevice> {
        if !self.0.load(Ordering::Acquire) {
            return vec![];
        }
        vec![HardwareDevice {
            id: "rpi-speaker-left".into(),
            class: HardwareClass::Audio,
            name: "Living Room Pi Speaker L".into(),
            vendor: "Aerea Audio".into(),
            os: "linux".into(),
            arch: "aarch64".into(),
            available: true,
            capabilities: vec!["audio.playback".into()],
            metadata: BTreeMap::from([("channels".into(), json!(2))]),
        }]
    }
    fn handles_op(&self, _op: &str) -> bool {
        false
    }
    fn call(&self, op: &str, _payload: &Value) -> HardwareResponse {
        HardwareResponse::err(op, HardwareStatus::UnsupportedOnOs, "stream via NXDF")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mobile_host_live_tls_mesh_peripheral_lease_and_zczs_nxdf_streaming() {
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
        "op-mob-admin",
        "org-mob",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    let mut used_ports = std::collections::HashSet::new();
    for i in 1..=3 {
        let nid = format!("mob-node-{}", i);
        let ndir = root.join(&nid);
        let mesh_addr = format!("127.0.0.1:{}", pick_free_port(&mut used_ports));
        let api_addr = format!("127.0.0.1:{}", pick_free_port(&mut used_ports));
        let (_, npub) = init_node_identity(
            &ndir,
            &nid,
            "org-mob",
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
        "grp-mob",
        "org-mob",
        &admin,
        &node_pubs,
        &[admin_pub],
        &[],
    )
    .unwrap();

    let mut futs = Vec::new();
    let mut api_urls = Vec::new();
    for i in 0..3 {
        api_urls.push(format!("https://{}", node_pubs[i].api_addr));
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
    let handles: Vec<SpawnedDaemonHandle> = futures::future::try_join_all(futs).await.unwrap();
    handles[1]
        .state
        .hardware
        .register_consent_provider(Arc::new(StaticConsent(true)));
    handles[1]
        .state
        .hardware
        .register_provider(Arc::new(SimAudioSpeaker(Arc::new(AtomicBool::new(true)))))
        .unwrap();

    // Wait for leader election & committed key registry
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let leaders: Vec<Option<u64>> = handles
            .iter()
            .map(|d| d.state.openraft.raft.metrics().borrow().current_leader)
            .collect();
        let all_same = leaders[0].is_some() && leaders.iter().all(|l| *l == leaders[0]);
        let all_keys = handles.iter().all(|d| {
            d.state
                .openraft
                .state_machine
                .read_applied_state()
                .is_ok_and(|(_, s)| s.key_registry.len() >= 4)
        });
        if all_same && all_keys {
            break;
        }
        assert!(Instant::now() < deadline, "3-node TLS cluster readiness timeout");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    // Advertise Node 2's speaker into OpenRaft
    let node2_peripherals = collect_local_mesh_peripherals(&handles[1].state);
    let (adv_code, adv_body) = daemon_api_json_signed_tls(
        "POST",
        &api_urls[0],
        "/api/v1/devices/advertise",
        Some(&json!({
            "node_id": "mob-node-2",
            "peripherals": node2_peripherals,
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(adv_code, 200, "advertise failed: {}", adv_body);
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 1. Default-deny mobile host session (no capabilities) MUST reject MeshListDevices locally
    let denied_cfg = serde_json::to_vec(&json!({
        "app_id": "io.aerea.nexus.mobile.denied",
        "granted_capabilities": [],
        "mesh_api_url": api_urls[0],
        "mesh_tls_ca_pem": String::from_utf8_lossy(&ca_pem),
        "mesh_key_id": admin.key_id,
        "mesh_privkey_b64": admin.ed25519_privkey
    }))
    .unwrap();
    let denied_h = unsafe { nexus_host_init(denied_cfg.as_ptr(), denied_cfg.len()) } as u64;
    let list_req = encode_host_frame(
        HostOpCode::MeshListDevices,
        HostAbiStatus::Ok,
        10,
        HOST_FLAG_JSON,
        br#"{"class":"audio"}"#,
    );
    let (st_denied, _) = call_c_abi_dispatch(denied_h, &list_req);
    assert_eq!(st_denied, HostAbiStatus::PermissionDenied as i32);
    assert_eq!(nexus_host_shutdown(denied_h), HostAbiStatus::Ok as i32);

    // 2. Authorized mobile host session drives TLS 1.3 Mesh Discovery -> Lease -> ZCZS NXDF -> Release!
    let mob_cfg = serde_json::to_vec(&json!({
        "app_id": "io.aerea.nexus.mobile.audio",
        "granted_capabilities": ["hw.info", "hw.audio"],
        "mesh_api_url": api_urls[0],
        "mesh_tls_ca_pem": String::from_utf8_lossy(&ca_pem),
        "mesh_key_id": admin.key_id,
        "mesh_privkey_b64": admin.ed25519_privkey
    }))
    .unwrap();
    let mob_h = unsafe { nexus_host_init(mob_cfg.as_ptr(), mob_cfg.len()) };
    assert!(mob_h > 0);
    let mob_handle = mob_h as u64;

    // 2a. MeshListDevices
    let (st, list_resp) = call_c_abi_dispatch(mob_handle, &list_req);
    assert_eq!(st, HostAbiStatus::Ok as i32);
    let (_, list_body) = decode_host_frame(&list_resp).unwrap();
    let list_json: Value = serde_json::from_slice(list_body).unwrap();
    assert!(
        list_json["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device_id"] == "rpi-speaker-left" && d["node_id"] == "mob-node-2"),
        "mobile host must discover Node 2 speaker: {}",
        list_json
    );

    // 2b. MeshAcquirePeripheralLease
    let lease_req = encode_host_frame(
        HostOpCode::MeshAcquirePeripheralLease,
        HostAbiStatus::Ok,
        11,
        HOST_FLAG_JSON,
        &serde_json::to_vec(&json!({
            "lease_id": "mob-lease-spk-1",
            "node_id": "mob-node-2",
            "device_id": "rpi-speaker-left",
            "lessee_id": "android-pixel-9",
            "access_mode": "exclusive",
            "ttl_ms": 60000
        }))
        .unwrap(),
    );
    let (st, lease_resp) = call_c_abi_dispatch(mob_handle, &lease_req);
    assert_eq!(st, HostAbiStatus::Ok as i32);
    let (_, lease_body) = decode_host_frame(&lease_resp).unwrap();
    let lease_json: Value = serde_json::from_slice(lease_body).unwrap();
    let lease_id = lease_json
        .get("lease_id")
        .or_else(|| lease_json.get("lease").and_then(|l| l.get("lease_id")))
        .and_then(|v| v.as_str())
        .unwrap_or("mob-lease-spk-1")
        .to_string();
    assert_eq!(lease_id, "mob-lease-spk-1");

    // 2c. MeshSendDeviceFrame (pure binary NXDF v1 — zero JSON/base64!)
    let pcm_samples: Vec<u8> = (0..128u8).map(|i| i.wrapping_mul(7)).collect();
    let nxdf = encode_device_frame(DeviceFrameKind::Data, 1, None, &pcm_samples);
    let lid_bytes = lease_id.as_bytes();
    let mut send_payload = Vec::with_capacity(2 + lid_bytes.len() + nxdf.len());
    send_payload.extend_from_slice(&(lid_bytes.len() as u16).to_le_bytes());
    send_payload.extend_from_slice(lid_bytes);
    send_payload.extend_from_slice(&nxdf);
    let send_req = encode_host_frame(
        HostOpCode::MeshSendDeviceFrame,
        HostAbiStatus::Ok,
        12,
        HOST_FLAG_BINARY,
        &send_payload,
    );
    let (st, _) = call_c_abi_dispatch(mob_handle, &send_req);
    assert_eq!(st, HostAbiStatus::Ok as i32);

    // 2d. MeshRecvDeviceFrame (returns raw NXDF v1 bytes with HOST_FLAG_BINARY!)
    let recv_req = encode_host_frame(
        HostOpCode::MeshRecvDeviceFrame,
        HostAbiStatus::Ok,
        13,
        HOST_FLAG_BINARY,
        lid_bytes,
    );
    let (st, recv_resp) = call_c_abi_dispatch(mob_handle, &recv_req);
    assert_eq!(st, HostAbiStatus::Ok as i32);
    let (rhdr, rbody) = decode_host_frame(&recv_resp).unwrap();
    assert_eq!(rhdr.flags & HOST_FLAG_BINARY, HOST_FLAG_BINARY);
    let (df_hdr, df_payload) = decode_device_frame_borrowed(rbody).unwrap();
    assert_eq!(df_hdr.seq, 1);
    assert_eq!(df_payload, pcm_samples.as_slice());

    // 2e. MeshReleasePeripheralLease
    let rel_req = encode_host_frame(
        HostOpCode::MeshReleasePeripheralLease,
        HostAbiStatus::Ok,
        14,
        HOST_FLAG_JSON,
        &serde_json::to_vec(&json!({ "lease_id": lease_id })).unwrap(),
    );
    let (st, _) = call_c_abi_dispatch(mob_handle, &rel_req);
    assert_eq!(st, HostAbiStatus::Ok as i32);

    assert_eq!(nexus_host_shutdown(mob_handle), HostAbiStatus::Ok as i32);
    for h in handles {
        h.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

// =============================================================================
// Zero-Crate Android JNI Export Verification (byte[] + ZCZS Direct ByteBuffer)
// =============================================================================

struct FakeJniByteArray {
    data: Vec<u8>,
}

struct FakeDirectByteBuffer {
    data: Vec<u8>,
}

unsafe extern "system" fn mock_get_array_length(_env: JniEnvPtr, arr: JObject) -> JSize {
    let a = &*(arr as *const FakeJniByteArray);
    a.data.len() as JSize
}

unsafe extern "system" fn mock_new_byte_array(_env: JniEnvPtr, len: JSize) -> JByteArray {
    let boxed = Box::new(FakeJniByteArray {
        data: vec![0u8; len.max(0) as usize],
    });
    Box::into_raw(boxed) as JByteArray
}

unsafe extern "system" fn mock_get_byte_array_region(
    _env: JniEnvPtr,
    arr: JByteArray,
    start: JSize,
    len: JSize,
    buf: *mut JByte,
) {
    let a = &*(arr as *const FakeJniByteArray);
    let s = start as usize;
    let l = len as usize;
    std::ptr::copy_nonoverlapping(a.data[s..s + l].as_ptr(), buf as *mut u8, l);
}

unsafe extern "system" fn mock_set_byte_array_region(
    _env: JniEnvPtr,
    arr: JByteArray,
    start: JSize,
    len: JSize,
    buf: *const JByte,
) {
    let a = &mut *(arr as *mut FakeJniByteArray);
    let s = start as usize;
    let l = len as usize;
    std::ptr::copy_nonoverlapping(buf as *const u8, a.data[s..s + l].as_mut_ptr(), l);
}

unsafe extern "system" fn mock_get_direct_buffer_address(
    _env: JniEnvPtr,
    buf: JObject,
) -> *mut c_void {
    let b = &mut *(buf as *mut FakeDirectByteBuffer);
    b.data.as_mut_ptr() as *mut c_void
}

unsafe extern "system" fn mock_get_direct_buffer_capacity(_env: JniEnvPtr, buf: JObject) -> JLong {
    let b = &*(buf as *const FakeDirectByteBuffer);
    b.data.len() as JLong
}

#[test]
fn mobile_jni_c_abi_exports_byte_array_and_zero_copy_direct_buffer() {
    let mut table: [*const c_void; 240] = [std::ptr::null(); 240];
    table[JNI_SLOT_GET_ARRAY_LENGTH] = mock_get_array_length as *const c_void;
    table[JNI_SLOT_NEW_BYTE_ARRAY] = mock_new_byte_array as *const c_void;
    table[JNI_SLOT_GET_BYTE_ARRAY_REGION] = mock_get_byte_array_region as *const c_void;
    table[JNI_SLOT_SET_BYTE_ARRAY_REGION] = mock_set_byte_array_region as *const c_void;
    table[JNI_SLOT_GET_DIRECT_BUFFER_ADDRESS] = mock_get_direct_buffer_address as *const c_void;
    table[JNI_SLOT_GET_DIRECT_BUFFER_CAPACITY] = mock_get_direct_buffer_capacity as *const c_void;

    let mut env_table_ptr: *const *const c_void = table.as_ptr();
    let env: JniEnvPtr = &mut env_table_ptr;

    unsafe {
        assert_eq!(
            Java_io_aerea_nexus_host_NexusNativeAbi_hostAbiVersion(env, std::ptr::null_mut()),
            NEXUS_HOST_ABI_VERSION as JInt
        );

        let mut init_arr = FakeJniByteArray {
            data: serde_json::to_vec(&json!({
                "app_id": "io.aerea.nexus.android.jnitest",
                "granted_capabilities": ["hw.info", "os.ui"]
            }))
            .unwrap(),
        };
        let handle = Java_io_aerea_nexus_host_NexusNativeAbi_hostInit(
            env,
            std::ptr::null_mut(),
            (&mut init_arr as *mut FakeJniByteArray) as JByteArray,
        );
        assert!(handle > 0);

        assert_eq!(
            Java_io_aerea_nexus_host_NexusNativeAbi_hostNotifyLifecycle(
                env,
                std::ptr::null_mut(),
                handle,
                1,
            ),
            HostAbiStatus::Ok as JInt
        );

        // 1. Standard byte[] path
        let ping_frame = encode_host_frame(HostOpCode::Ping, HostAbiStatus::Ok, 99, HOST_FLAG_JSON, b"{}");
        let mut req_arr = FakeJniByteArray {
            data: ping_frame.clone(),
        };
        let resp_ptr = Java_io_aerea_nexus_host_NexusNativeAbi_hostDispatchBinary(
            env,
            std::ptr::null_mut(),
            handle,
            (&mut req_arr as *mut FakeJniByteArray) as JByteArray,
        );
        assert!(!resp_ptr.is_null());
        let resp_arr = Box::from_raw(resp_ptr as *mut FakeJniByteArray);
        let (hdr, body) = decode_host_frame(&resp_arr.data).unwrap();
        assert_eq!(hdr.status, HostAbiStatus::Ok as u32);
        assert_eq!(hdr.req_id, 99);
        let parsed: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["app_id"], "io.aerea.nexus.android.jnitest");

        // 2. ZCZS Direct ByteBuffer path (zero JNI heap array copy!)
        let mut direct_req = FakeDirectByteBuffer { data: ping_frame };
        let mut direct_resp = FakeDirectByteBuffer {
            data: vec![0u8; 4096],
        };
        let written = Java_io_aerea_nexus_host_NexusNativeAbi_hostDispatchDirectBuffer(
            env,
            std::ptr::null_mut(),
            handle,
            (&mut direct_req as *mut FakeDirectByteBuffer) as JObject,
            direct_req.data.len() as JInt,
            (&mut direct_resp as *mut FakeDirectByteBuffer) as JObject,
        );
        assert!(written > 24, "expected >24 bytes written, got {}", written);
        let (dhdr, dbody) = decode_host_frame(&direct_resp.data[..written as usize]).unwrap();
        assert_eq!(dhdr.status, HostAbiStatus::Ok as u32);
        let dparsed: Value = serde_json::from_slice(dbody).unwrap();
        assert_eq!(dparsed["ok"], true);

        assert_eq!(
            Java_io_aerea_nexus_host_NexusNativeAbi_hostShutdown(env, std::ptr::null_mut(), handle),
            HostAbiStatus::Ok as JInt
        );
    }
}
