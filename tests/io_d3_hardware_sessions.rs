//! Workstream IO-D (D3) Modular Acceptance Suite:
//! Hardware Integration, Lease-Scoped Physical Driver Lifecycle & ZCZS Binary Frame Plane:
//! 1. Feature-gated `open_physical_driver_for_device` factory keeps core capability contracts
//!    decoupled from `hw-*` driver flags and honestly distinguishes unsupported/disabled vs
//!    unavailable hardware.
//! 2. Lease acquisition triggers host-side session initialization and reports honest
//!    `driver_attached` + `driver_outcome`; attaching a live `PhysicalDeviceSession` binds its
//!    lifecycle strictly to the lease and deterministically calls `close()` on lease release.
//! 3. `POST /api/v1/devices/sessions/{lease_id}/discard-tx-fault`:
//!    - Rejects (`409 Conflict`) when TX is healthy / NOT fenced.
//!    - Rejects (`403 Forbidden`) an unrelated non-lessee Deployer operator.
//!    - Succeeds (`200 OK`) for the authorized lease owner after a partial-write TX fault,
//!      clearing the TX fence and allowing subsequent `NXDF` v1 binary frames to stream!
//! 4. Multi-node raw `NXDF` v1 binary frame push/pop across peer routing with zero `.to_vec()`.

#![cfg(feature = "core")]

use nexus_io::daemon::client::{daemon_api_bytes_signed_tls, daemon_api_json_signed_tls};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::hardware::drivers::{
    open_physical_driver_for_device, DriverWriteError, PhysicalDeviceSession,
    PhysicalDriverAttachOutcome,
};
use nexus_io::hardware::fabric::{encode_device_frame, DeviceFrameKind};
use nexus_io::hardware::{
    ConsentProvider, ConsentRequestResult, ConsentState, HardwareClass, HardwareDevice,
    HardwareProvider, HardwareResponse, HardwareStatus,
};
use nexus_io::iam::capabilities::Capability;
use nexus_io::security::{init_node_identity, init_operator_identity, OperatorRole};
use openraft::ServerState;
use std::collections::BTreeMap;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct TestDir(PathBuf);
impl TestDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "nexus-iod3-{}-{}",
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
    panic!("Unable to reserve port");
}

struct TestGrantedConsent;
impl ConsentProvider for TestGrantedConsent {
    fn check_consent(&self, _cap: Capability) -> ConsentState {
        ConsentState::Granted
    }
    fn request_consent(&self, _cap: Capability, _reason: &str) -> ConsentRequestResult {
        ConsentRequestResult::Granted
    }
}

struct MockBusProvider;
impl HardwareProvider for MockBusProvider {
    fn provider_name(&self) -> &'static str {
        "mock-bus-provider"
    }
    fn list_devices(&self) -> Vec<HardwareDevice> {
        vec![HardwareDevice {
            id: "serial:mock0".to_string(),
            class: HardwareClass::Serial,
            name: "Mock Serial Controller".to_string(),
            vendor: "nexus-test".to_string(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            available: true,
            capabilities: vec!["serial.io".to_string()],
            metadata: BTreeMap::new(),
        }]
    }
    fn handles_op(&self, _op: &str) -> bool {
        false
    }
    fn call(&self, op: &str, _params: &serde_json::Value) -> HardwareResponse {
        HardwareResponse::err(op, HardwareStatus::UnsupportedOnOs, "use NXDF session")
    }
}

/// Fault-injecting physical driver session proving partial-write TX fencing, owner-gated
/// `discard-tx-fault` recovery, and deterministic `close()` on lease release!
struct FaultablePhysicalDriver {
    device_id: String,
    fail_next_partial: AtomicBool,
    writes_completed: AtomicUsize,
    closed: AtomicBool,
}

impl PhysicalDeviceSession for FaultablePhysicalDriver {
    fn device_id(&self) -> &str {
        &self.device_id
    }
    fn driver_name(&self) -> &'static str {
        "faultable-test-driver"
    }
    fn write_frame(
        &self,
        _kind: DeviceFrameKind,
        payload: &[u8],
    ) -> Result<usize, DriverWriteError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(DriverWriteError::PreWrite("closed".to_string()));
        }
        if self.fail_next_partial.swap(false, Ordering::SeqCst) {
            // Simulate partial write -> MUST fence TX!
            return Ok(payload.len().min(2));
        }
        self.writes_completed.fetch_add(1, Ordering::SeqCst);
        Ok(payload.len())
    }
    fn read_frame(&self, _dst: &mut [u8]) -> Result<usize, String> {
        Ok(0)
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[test]
fn io_d3_driver_factory_honest_classification_without_hw_flags() {
    let outcome = open_physical_driver_for_device("virtual:nonexistent");
    match outcome {
        Err(PhysicalDriverAttachOutcome::UnsupportedOrDisabled { .. }) => {}
        other => panic!(
            "Expected UnsupportedOrDisabled for unknown device, got {:?}",
            other.err()
        ),
    }
}

#[tokio::test]
async fn io_d3_lease_driver_lifecycle_tx_fault_discard_auth_and_cross_node_zczs() {
    let dir = TestDir::new("hw-sessions");
    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    let mut api_ports = Vec::new();

    for i in 0..2 {
        let nid = format!("node-{}", i + 1);
        let ndir = dir.path().join(&nid);
        let mport = reserve_port();
        let aport = reserve_port();
        let (_, npub) = init_node_identity(
            &ndir,
            &nid,
            "org-iod3",
            &format!("127.0.0.1:{}", mport),
            &format!("127.0.0.1:{}", aport),
            None,
        )
        .unwrap();
        node_pubs.push(npub);
        node_dirs.push(ndir);
        api_ports.push(aport);
    }

    let (admin, admin_pub) = init_operator_identity(
        &dir.path().join("admin.key.json"),
        None,
        "op-admin",
        "org-iod3",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();
    let (lessee_op, lessee_pub) = init_operator_identity(
        &dir.path().join("lessee.key.json"),
        None,
        "op-lessee",
        "org-iod3",
        OperatorRole::Deployer,
    )
    .unwrap();
    let (other_op, other_pub) = init_operator_identity(
        &dir.path().join("other.key.json"),
        None,
        "op-other",
        "org-iod3",
        OperatorRole::Deployer,
    )
    .unwrap();

    let cluster_path = dir.path().join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_path,
        "pool:iod3-hw",
        "org-iod3",
        &admin,
        &node_pubs,
        &[admin_pub, lessee_pub, other_pub],
        &[],
    )
    .unwrap();

    let mut daemons: Vec<SpawnedDaemonHandle> = Vec::new();
    for i in 0..2 {
        let mut cfg = NodeDaemonConfig::minimal(
            &node_pubs[i].node_id,
            cluster_path.clone(),
            node_dirs[i].clone(),
        );
        cfg.dev_allow_insecure_http = true;
        daemons.push(spawn_node_daemon(cfg).await.expect("spawn daemon"));
    }

    // Wait for leader election + all 5 enrolled keys (2 nodes + 3 operators)
    let mut leader_idx = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        let mut all_keys = true;
        for (i, d) in daemons.iter().enumerate() {
            let m = d.state.openraft.raft.metrics().borrow().clone();
            if m.state == ServerState::Leader && m.millis_since_quorum_ack.is_some() {
                leader_idx = Some(i);
            }
            let kn = d
                .state
                .openraft
                .state_machine
                .read_applied_state()
                .map(|(_, a)| a.key_registry.len())
                .unwrap_or(0);
            if kn < 5 {
                all_keys = false;
            }
        }
        if leader_idx.is_some() && all_keys {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let leader_idx = leader_idx.expect("leader must elect");
    let host_idx = (leader_idx + 1) % 2; // Host peripheral on the FOLLOWER to test cross-node routing!
    let host_node_id = node_pubs[host_idx].node_id.clone();

    // Register mock serial peripheral on follower (`host_idx`) + explicit OS consent and advertise it
    daemons[host_idx]
        .state
        .hardware
        .register_provider(Arc::new(MockBusProvider))
        .unwrap();
    daemons[host_idx]
        .state
        .hardware
        .register_consent_provider(Arc::new(TestGrantedConsent));
    let host_api = format!("http://127.0.0.1:{}", api_ports[host_idx]);
    let leader_api = format!("http://127.0.0.1:{}", api_ports[leader_idx]);

    let (adv_st, _) = daemon_api_json_signed_tls(
        "POST",
        &host_api,
        "/api/v1/devices/advertise",
        Some(&serde_json::json!({})),
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(adv_st, 200);

    // 1. Acquire lease via LEADER targeting peripheral on FOLLOWER (`host_idx`)!
    let (acq_st, acq_j) = daemon_api_json_signed_tls(
        "POST",
        &leader_api,
        "/api/v1/devices/leases",
        Some(&serde_json::json!({
            "lease_id": "lease-d3-1",
            "node_id": host_node_id,
            "device_id": "serial:mock0",
            "lessee_id": "op-lessee",
            "access_mode": "exclusive",
            "ttl_ms": 60000
        })),
        &lessee_op.key_id,
        &lessee_op.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(acq_st, 200, "Lease acquisition must succeed: {}", acq_j);
    // Honest driver reporting: mock0 has no real OS serial port in core build
    assert_eq!(acq_j["driver_attached"], serde_json::json!(false));
    assert!(acq_j["driver_outcome"].is_object());
    let epoch = acq_j["fencing_epoch"].as_u64().unwrap();

    // 2. Attach our faultable driver to the host's active lease session and verify healthy discard rejects (409)!
    let driver = Arc::new(FaultablePhysicalDriver {
        device_id: "serial:mock0".to_string(),
        fail_next_partial: AtomicBool::new(true),
        writes_completed: AtomicUsize::new(0),
        closed: AtomicBool::new(false),
    });
    daemons[host_idx]
        .state
        .device_sessions
        .attach_physical_driver("lease-d3-1", "serial:mock0", epoch, driver.clone())
        .unwrap();
    assert!(daemons[host_idx]
        .state
        .device_sessions
        .has_physical_driver("lease-d3-1"));

    // Calling discard-tx-fault while TX is healthy (not fenced) MUST return 409 Conflict!
    let (healthy_st, _) = daemon_api_json_signed_tls(
        "POST",
        &leader_api,
        "/api/v1/devices/sessions/lease-d3-1/discard-tx-fault",
        Some(&serde_json::json!({})),
        &lessee_op.key_id,
        &lessee_op.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        healthy_st, 409,
        "discard-tx-fault must reject active unfenced TX with 409"
    );

    // 3. Push raw binary NXDF frame via LEADER -> routes ZCZS to FOLLOWER -> triggers partial write TX fence!
    let frame1 = encode_device_frame(DeviceFrameKind::Data, 1, Some(1000), b"HELLO_SERIAL_123");
    let (push1_st, _, push1_body) = daemon_api_bytes_signed_tls(
        "POST",
        &leader_api,
        "/api/v1/devices/sessions/lease-d3-1/frames",
        Some("application/octet-stream"),
        &frame1,
        &[],
        &lessee_op.key_id,
        &lessee_op.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        push1_st,
        400,
        "Partial driver write must fence TX and fail push: {}",
        String::from_utf8_lossy(&push1_body)
    );
    assert!(daemons[host_idx]
        .state
        .device_sessions
        .is_tx_fenced("lease-d3-1"));

    // 4. Unrelated non-lessee Deployer (`op-other`) MUST be rejected (403 Forbidden)!
    let (forb_st, _) = daemon_api_json_signed_tls(
        "POST",
        &leader_api,
        "/api/v1/devices/sessions/lease-d3-1/discard-tx-fault",
        Some(&serde_json::json!({})),
        &other_op.key_id,
        &other_op.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        forb_st, 403,
        "Non-lessee Deployer must be forbidden from discarding another lessee's TX fault"
    );

    // 5. Lease owner (`op-lessee`) clears the TX fence cleanly via LEADER -> FOLLOWER!
    let (disc_st, disc_j) = daemon_api_json_signed_tls(
        "POST",
        &leader_api,
        "/api/v1/devices/sessions/lease-d3-1/discard-tx-fault",
        Some(&serde_json::json!({})),
        &lessee_op.key_id,
        &lessee_op.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(disc_st, 200, "Lessee discard-tx-fault must succeed: {}", disc_j);
    assert_eq!(disc_j["tx_fenced"], serde_json::json!(false));
    assert!(!daemons[host_idx]
        .state
        .device_sessions
        .is_tx_fenced("lease-d3-1"));

    // 6. Subsequent NXDF frame succeeds and reaches the attached driver!
    let frame2 = encode_device_frame(DeviceFrameKind::Data, 2, Some(2000), b"RECOVERED_OK");
    let (push2_st, _, _) = daemon_api_bytes_signed_tls(
        "POST",
        &leader_api,
        "/api/v1/devices/sessions/lease-d3-1/frames",
        Some("application/octet-stream"),
        &frame2,
        &[],
        &lessee_op.key_id,
        &lessee_op.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(push2_st, 200, "Frame after discard-tx-fault must succeed");
    assert_eq!(driver.writes_completed.load(Ordering::SeqCst), 1);

    // 7. Releasing lease deterministically calls `driver.close()` on the hosting node!
    assert!(!driver.closed.load(Ordering::SeqCst));
    let (rel_st, _) = daemon_api_json_signed_tls(
        "DELETE",
        &leader_api,
        "/api/v1/devices/leases/lease-d3-1",
        None,
        &lessee_op.key_id,
        &lessee_op.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(rel_st, 200);
    assert!(
        driver.closed.load(Ordering::SeqCst),
        "Physical driver MUST be deterministically closed on lease release!"
    );

    for d in daemons {
        d.shutdown().await;
    }
}
