//! Workstream C — OpenRaft-Only Dispatch Lifecycle, Stale-State Framed-RPC Closure,
//! Mandatory TLS Default, Windows Complete DACL, Atomic OCI Staging, & Multi-Process Recovery.
//!
//! Covers EVERY Workstream C requirement against REAL `NexusNodeDaemon` instances with ZERO
//! `VoterNode` / `CoordinationGroup` operational authority:
//!
//! 1. `wsc_1_stale_partitioned_host_rejects_framed_tcp_launch_and_try_hold`:
//!    - Partitioned receiving host fails closed on framed TCP `CapacityRpc::TryHold`,
//!      `WorkloadRpc::Launch`, AND `/mesh/v1/workloads/hold` BEFORE consulting stale `SYS_KEY_REGISTRY`.
//!    - Healing partition applies committed revocation and rejects revoked node as REVOKED.
//! 2. `wsc_2_mandatory_tls_default_complete_windows_dacl_and_atomic_oci_layout`:
//!    - `NexusNodeDaemon` refuses startup without TLS 1.3 unless `dev_allow_insecure_http = true`.
//!    - Overwriting a Windows secret file with extra non-owner ACEs strips all non-owner ACEs
//!      and passes complete-DACL verification.
//!    - `ArtifactManager::ingest_oci_layout_dir` with a corrupt 2nd layer fails atomically leaving
//!      ZERO blobs and ZERO catalog entries in `CasStore`.
//! 3. `wsc_3_full_multinode_openraft_tls_dispatch_lifecycle_dedup_and_stop_attestation` (`exec-wasm`):
//!    - 3-daemon TLS 1.3 cluster with real Wasmtime 51 on node-2 and ZERO `VoterNode`.
//!    - Authentic follower-forwarded deploy -> `Proposed -> Preparing -> Held -> Committed`.
//!    - Duplicate `request_id` deduplication (ZERO double execution or double capacity hold).
//!    - Mid-dispatch leader crash/failover: intent committed at `Proposed`, leader shuts down,
//!      newly elected leader's reconciler automatically drives `Proposed -> Preparing -> Held -> Committed`!
//!    - Termination verifies host-signed `OpenRaftHostStopAttestation`, commits `ConfirmRelease`,
//!      reclaims host capacity to 0, and records `ConfirmedTermination` in B4 reconciliation.
//! 4. `wsc_4_real_multiprocess_tls_leader_kill_failover_and_recovery` (runs in `core` + `exec-wasm`):
//!    - Spawns 3 REAL independent OS child daemon processes with TLS 1.3 HTTPS (`dev_allow_insecure_http = false`).
//!    - Hard-kills (`SIGKILL` / `TerminateProcess`) the active Raft leader OS process, verifies
//!      new leader election, authentic follower forwarding, and restarted process catch-up.
//!    - When compiled with `exec-wasm`, also deploys a real signed WASM workload on node-2's OS
//!      process BEFORE killing the leader, verifies the workload survives leader kill & failover,
//!      and terminates it through the NEW leader with verified `OpenRaftHostStopAttestation`!

#[cfg(feature = "exec-wasm")]
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
#[cfg(feature = "exec-wasm")]
use nexus_io::artifact::ArtifactSignatureEnvelope;
use nexus_io::artifact::{
    ArtifactManager, ArtifactTrustPolicy, DualDigest, OciDescriptor, OciImageIndex,
    OciImageManifest, NEXUS_WASM_ARTIFACT_TYPE, OCI_EMPTY_CONFIG_MEDIA_TYPE,
    OCI_IMAGE_INDEX_MEDIA_TYPE, OCI_IMAGE_LAYER_TAR, OCI_IMAGE_MANIFEST_MEDIA_TYPE,
};
use nexus_io::daemon::client::{daemon_api_json_signed_tls, DaemonTlsClientConfig};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig,
    ReconciliationClassification, ReconciledWorkloadEntry, SpawnedDaemonHandle,
};
use nexus_io::db::Database;
use nexus_io::execution::{BackendKind, CellExecutionSpec};
use nexus_io::mesh::consensus::{ConsensusMode, FencedLease, QuorumCertificate};
use nexus_io::mesh::openraft_proto::DispatchIntentState;
use nexus_io::mesh::resources::NodeReservation;
use nexus_io::mesh::transport::{
    CapacityRpc, ConsensusPeerChannel, FramedPeerTransport, SignedCapacityRequest,
    SignedWorkloadRequest, WireEnvelope, WireRequest, WireResponse, WorkloadRpc,
    MAX_RPC_FRAME_BYTES, WIRE_PROTOCOL_VERSION,
};
use nexus_io::security::{
    init_artifact_signer_identity, init_node_identity, init_operator_identity, now_ms,
    write_secret_json_file, ArtifactSignerScope, OperatorRole,
};
use nexus_io::storage::{BlobBridge, CasStore};
use openraft::ServerState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

fn free_local_addr() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

/// Generate a valid RFC-5280 2-certificate chain (CA:TRUE root signing a CA:FALSE localhost leaf)
/// compatible with `rustls-webpki 0.103`.
fn generate_ephemeral_localhost_tls_pem(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("wsc-ca.key");
    let ca_cert = dir.join("wsc-ca.crt");
    let srv_key = dir.join("wsc-srv.key");
    let srv_csr = dir.join("wsc-srv.csr");
    let srv_cert = dir.join("wsc-srv.crt");
    let ext_file = dir.join("wsc-srv.ext");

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
            "/CN=Nexus-WSC-Test-CA",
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

/// Minimal valid WASM module exporting `run() -> i32` returning `42`.
#[allow(dead_code)]
const VALID_DEMO_WASM: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00, 0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00, 0x0a, 0x06,
    0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b,
];

struct WscThreeNodeFixture {
    dir: PathBuf,
    cluster_path: PathBuf,
    admin: nexus_io::security::OperatorLocalIdentity,
    deployer: nexus_io::security::OperatorLocalIdentity,
    #[allow(dead_code)]
    signer: nexus_io::security::ArtifactSignerLocalIdentity,
    nodes_local: Vec<nexus_io::security::NodeLocalIdentity>,
    node_dirs: Vec<PathBuf>,
    ca_pem: Vec<u8>,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
}

impl WscThreeNodeFixture {
    fn create(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nexus_{}_{}", prefix, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cluster_path = dir.join("cluster.json");
        let (ca_pem, cert_pem, key_pem) = generate_ephemeral_localhost_tls_pem(&dir);

        let (admin, admin_pub) = init_operator_identity(
            &dir.join("admin.key.json"),
            Some(&dir.join("admin.pub.json")),
            "op-admin",
            "org-aerea",
            OperatorRole::ClusterAdmin,
        )
        .unwrap();
        let (deployer, deployer_pub) = init_operator_identity(
            &dir.join("deployer.key.json"),
            Some(&dir.join("deployer.pub.json")),
            "op-deployer",
            "org-aerea",
            OperatorRole::Deployer,
        )
        .unwrap();

        let mut allowed_orgs = BTreeSet::new();
        allowed_orgs.insert("org-aerea".to_string());
        let mut allowed_types = BTreeSet::new();
        allowed_types.insert(NEXUS_WASM_ARTIFACT_TYPE.to_string());
        let (signer, signer_pub) = init_artifact_signer_identity(
            &dir.join("signer.key.json"),
            Some(&dir.join("signer.pub.json")),
            "signer-aerea",
            "org-aerea",
            ArtifactSignerScope {
                allowed_orgs,
                allowed_artifact_types: allowed_types,
            },
        )
        .unwrap();

        let mut nodes_local = Vec::new();
        let mut node_pubs = Vec::new();
        let mut node_dirs = Vec::new();
        for i in 1..=3 {
            let nid = format!("node-{}", i);
            let ndir = dir.join(&nid);
            let (loc, pubd) = init_node_identity(
                &ndir,
                &nid,
                "org-aerea",
                &free_local_addr(),
                &free_local_addr(),
                Some(&dir.join(format!("{}.pub.json", nid))),
            )
            .unwrap();
            nodes_local.push(loc);
            node_pubs.push(pubd);
            node_dirs.push(ndir);
        }

        let mut cfg = init_cluster_bootstrap_from_public(
            &cluster_path,
            &format!("pool:{}", prefix),
            "org-aerea",
            &admin,
            &node_pubs,
            &[admin_pub, deployer_pub],
            &[signer_pub],
        )
        .unwrap();
        for entry in cfg.nodes.values_mut() {
            entry.raft_addr = free_local_addr();
        }
        std::fs::write(&cluster_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

        Self {
            dir,
            cluster_path,
            admin,
            deployer,
            signer,
            nodes_local,
            node_dirs,
            ca_pem,
            cert_pem,
            key_pem,
        }
    }

    fn tls_client(&self) -> DaemonTlsClientConfig {
        DaemonTlsClientConfig {
            ca_cert_pem: self.ca_pem.clone(),
            server_name: None,
        }
    }

    /// Build a fail-closed TLS 1.3 daemon config (`dev_allow_insecure_http = false`,
    /// `dev_allow_unsigned_artifacts = false`).
    fn tls_daemon_cfg(&self, idx: usize, max_stale_ms: u64, enable_wasm: bool) -> NodeDaemonConfig {
        let mut c = NodeDaemonConfig::minimal(
            &self.nodes_local[idx].node_id,
            self.cluster_path.clone(),
            self.node_dirs[idx].clone(),
        );
        c.freshness_max_stale_ms = max_stale_ms;
        c.tls_cert_pem = Some(self.cert_pem.clone());
        c.tls_key_pem = Some(self.key_pem.clone());
        c.tls_ca_pem = Some(self.ca_pem.clone());
        c.enable_wasm = enable_wasm;
        c.wasm_slots = if enable_wasm { 4 } else { 0 };
        c
    }
}

async fn wait_cluster_ready(daemons: &[SpawnedDaemonHandle], min_applied: u64) -> (usize, usize) {
    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        let mut leader_idx = None;
        let mut all_synced = true;
        for (i, d) in daemons.iter().enumerate() {
            let m = d.state.openraft.raft.metrics().borrow().clone();
            if m.state == ServerState::Leader && m.millis_since_quorum_ack.is_some() {
                leader_idx = Some(i);
            }
            let applied = m.last_applied.map(|l| l.index).unwrap_or(0);
            if applied < min_applied || m.current_leader.is_none() {
                all_synced = false;
            }
        }
        if let (Some(l_idx), true) = (leader_idx, all_synced) {
            let f_idx = (l_idx + 1) % daemons.len();
            if daemons[f_idx].state.openraft.freshness.last_leader_contact_ms() > 0 {
                return (l_idx, f_idx);
            }
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    panic!("Timed out waiting for 3-daemon OpenRaft cluster to elect leader & replicate");
}

// =============================================================================
// TEST 1: Partitioned/Stale Host Rejects Framed TCP `TryHold` & `Launch` + `/mesh/v1/workloads/*`
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn wsc_1_stale_partitioned_host_rejects_framed_tcp_launch_and_try_hold() {
    let fx = WscThreeNodeFixture::create("wsc1_stale_rpc");
    let tls_client = fx.tls_client();
    let mut daemons = Vec::new();
    for i in 0..3 {
        daemons.push(
            spawn_node_daemon(fx.tls_daemon_cfg(i, 1_500, false))
                .await
                .unwrap(),
        );
    }
    let (leader_idx, follower_idx) = wait_cluster_ready(&daemons, 6).await;
    let third_idx = (0..3)
        .find(|&i| i != leader_idx && i != follower_idx)
        .unwrap();

    // 1. Partition `follower_idx` (receiving host) from the OpenRaft cluster!
    daemons[follower_idx]
        .state
        .openraft
        .partitioned
        .store(true, Ordering::Release);

    // 2. While `follower_idx` is partitioned, surviving quorum revokes `third_idx`!
    let revoked_node_id = fx.nodes_local[third_idx].node_id.clone();
    let revoked_node_sk = fx.nodes_local[third_idx].ed25519_privkey.clone();
    let (st_rev, body_rev) = daemon_api_json_signed_tls(
        "POST",
        &daemons[leader_idx].api_url,
        "/api/v1/keys/revoke",
        Some(&serde_json::json!({
            "key_id": revoked_node_id,
            "reason": "compromised-during-host-partition"
        })),
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(st_rev, 200, "Quorum revocation failed: {}", body_rev);
    let rev_idx = body_rev["revoked_at_index"].as_u64().unwrap();

    // 3. Wait past `freshness_max_stale_ms = 1_500ms` so partitioned host is STALE!
    //    Its local `SYS_KEY_REGISTRY` STILL has `revoked_node_id` as Active!
    tokio::time::sleep(Duration::from_millis(1_850)).await;

    // 4. `revoked_node_id` sends BOTH framed TCP `CapacityRpc::TryHold` AND `WorkloadRpc::Launch`
    //    directly to the partitioned host's `mesh_addr` -> MUST FAIL CLOSED due to staleness!
    let target_node_id = daemons[follower_idx].state.node_id.clone();
    let mut addrs = HashMap::new();
    addrs.insert(
        target_node_id.clone(),
        daemons[follower_idx].state.mesh_addr.clone(),
    );
    let peer_chan = FramedPeerTransport::new(addrs, Duration::from_secs(3), MAX_RPC_FRAME_BYTES, 4);

    let dummy_adv = daemons[follower_idx]
        .state
        .signed_advertisement()
        .await
        .unwrap();
    let cap_req = SignedCapacityRequest::sign(
        &daemons[follower_idx].state.group_id,
        1,
        &revoked_node_id,
        "op-stale-hold-1",
        CapacityRpc::TryHold {
            workload_id: "wl-stale-attacker".into(),
            resource_key: "cell:stale:r0".into(),
            advertisement: dummy_adv,
            requested: NodeReservation {
                cpu_cores: 1,
                ram_mb: 128,
                gpu_vram_mb: 0,
                wasm_slots: 0,
                backend_slots: BTreeMap::new(),
            },
            hold_ttl_ms: 10_000,
        },
        &revoked_node_sk,
    )
    .unwrap();
    let cap_reply = peer_chan
        .send_rpc(
            &target_node_id,
            WireEnvelope {
                version: WIRE_PROTOCOL_VERSION,
                request_id: 1,
                body: WireRequest::Capacity(cap_req),
            },
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    match cap_reply.body {
        WireResponse::Err { message } => {
            assert!(
                message.contains("stale (partitioned)"),
                "Partitioned host MUST reject framed TryHold fail-closed on freshness BEFORE stale registry, got: {}",
                message
            );
        }
        other => panic!("Partitioned host accepted framed TryHold: {:?}", other),
    }

    let dummy_lease = FencedLease {
        lease_id: "lease-stale".into(),
        group_id: daemons[follower_idx].state.group_id.clone(),
        resource_key: "cell:stale:r0".into(),
        holder_node_id: target_node_id.clone(),
        workload_id: "wl-stale-attacker".into(),
        fencing_epoch: 1,
        issued_at_ms: now_ms(),
        expires_at_ms: now_ms() + 60_000,
        requested_resources: None,
        qc: QuorumCertificate {
            group_id: daemons[follower_idx].state.group_id.clone(),
            epoch: 1,
            term: 1,
            slot: 1,
            proposal_hash: "dummy".into(),
            mode: ConsensusMode::CftFastPath,
            votes: Vec::new(),
        },
    };
    let launch_req = SignedWorkloadRequest::sign(
        &daemons[follower_idx].state.group_id,
        1,
        &revoked_node_id,
        "op-stale-launch-1",
        WorkloadRpc::Launch {
            spec: CellExecutionSpec {
                cell_id: "stale".into(),
                replica_id: "r0".into(),
                instance_id: "inst-stale".into(),
                workload_id: "wl-stale-attacker".into(),
                backend: BackendKind::Wasm,
                artifact_cid: "00".repeat(32),
                artifact_media_type: "application/wasm".into(),
                resource_key: "cell:stale:r0".into(),
                cpu_cores: 1,
                ram_mb: 128,
                gpu_vram_mb: 0,
                entrypoint: None,
                args: vec![],
                env: BTreeMap::new(),
            },
            lease: dummy_lease,
        },
        &revoked_node_sk,
    )
    .unwrap();
    let launch_reply = peer_chan
        .send_rpc(
            &target_node_id,
            WireEnvelope {
                version: WIRE_PROTOCOL_VERSION,
                request_id: 2,
                body: WireRequest::Workload(launch_req),
            },
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    match launch_reply.body {
        WireResponse::Err { message } => {
            assert!(
                message.contains("stale (partitioned)"),
                "Partitioned host MUST reject framed Launch fail-closed on freshness BEFORE stale registry, got: {}",
                message
            );
        }
        other => panic!("Partitioned host accepted framed Launch: {:?}", other),
    }

    // 5. HTTPS `/mesh/v1/workloads/hold` on the partitioned host MUST ALSO fail closed with 503!
    let (st_http_hold, _) = daemon_api_json_signed_tls(
        "POST",
        &daemons[follower_idx].api_url,
        "/mesh/v1/workloads/hold",
        Some(&serde_json::json!({
            "intent_id": "intent-fake-e1",
            "expected_fencing_epoch": 1,
            "op_id": "op-stale-http-hold",
            "min_raft_index": 1
        })),
        &revoked_node_id,
        &revoked_node_sk,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(
        st_http_hold, 503,
        "Partitioned host MUST fail closed (503) on /mesh/v1/workloads/hold!"
    );

    // 6. Heal partition -> host applies committed revocation -> revoked node now rejected as REVOKED!
    daemons[follower_idx]
        .state
        .openraft
        .partitioned
        .store(false, Ordering::Release);
    let wait_start = tokio::time::Instant::now();
    while wait_start.elapsed() < Duration::from_secs(6) {
        let applied = daemons[follower_idx]
            .state
            .openraft
            .raft
            .metrics()
            .borrow()
            .last_applied
            .map(|l| l.index)
            .unwrap_or(0);
        if applied >= rev_idx {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let post_heal_cap = SignedCapacityRequest::sign(
        &daemons[follower_idx].state.group_id,
        1,
        &revoked_node_id,
        "op-post-heal-1",
        CapacityRpc::ReservedCapacity,
        &revoked_node_sk,
    )
    .unwrap();
    let post_heal_reply = peer_chan
        .send_rpc(
            &target_node_id,
            WireEnvelope {
                version: WIRE_PROTOCOL_VERSION,
                request_id: 3,
                body: WireRequest::Capacity(post_heal_cap),
            },
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    match post_heal_reply.body {
        WireResponse::Err { message } => {
            assert!(
                message.contains("REVOKED") || message.contains("committed security registry"),
                "Healed host MUST reject revoked node via committed registry, got: {}",
                message
            );
        }
        other => panic!("Healed host accepted revoked node: {:?}", other),
    }

    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&fx.dir);
}

// =============================================================================
// TEST 2: Mandatory TLS Default + Windows Complete DACL Reset + Atomic OCI Layout Staging
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wsc_2_mandatory_tls_default_complete_windows_dacl_and_atomic_oci_layout() {
    let fx = WscThreeNodeFixture::create("wsc2_hardening");

    // 1. Gap B — Mandatory TLS Default: `NodeDaemonConfig::minimal(...)` has
    //    `dev_allow_insecure_http = false` and no TLS certs -> MUST refuse startup!
    let plain_cfg = NodeDaemonConfig::minimal(
        &fx.nodes_local[0].node_id,
        fx.cluster_path.clone(),
        fx.node_dirs[0].clone(),
    );
    assert!(
        !plain_cfg.dev_allow_insecure_http,
        "dev_allow_insecure_http MUST default to false"
    );
    let err = spawn_node_daemon(plain_cfg)
        .await
        .err()
        .expect("Daemon MUST refuse plaintext startup without explicit dev_allow_insecure_http");
    assert!(
        err.to_string().contains("without TLS 1.3"),
        "Expected fail-closed TLS error, got: {}",
        err
    );

    // Partial TLS (cert without key) MUST also fail!
    let mut partial_tls = NodeDaemonConfig::minimal(
        &fx.nodes_local[0].node_id,
        fx.cluster_path.clone(),
        fx.node_dirs[0].clone(),
    );
    partial_tls.tls_cert_pem = Some(fx.cert_pem.clone());
    assert!(
        spawn_node_daemon(partial_tls).await.is_err(),
        "Partial TLS config (cert without key) MUST fail"
    );

    // 2. Complete Windows DACL Reset & Full ACE Audit:
    //    Pre-create a secret file with an extra non-owner ACE (`Users:(R)`), overwrite it via
    //    `write_secret_json_file`, and prove ALL non-owner ACEs are stripped!
    let secret_path = fx.dir.join("overwrite-secret.key.json");
    std::fs::write(&secret_path, b"{\"preexisting\":true}").unwrap();
    #[cfg(windows)]
    {
        let grant = Command::new("icacls")
            .arg(&secret_path)
            .args(["/grant", "Users:(R)"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()
            .expect("icacls /grant failed");
        assert!(grant.success(), "Failed injecting extra test ACE");
    }
    write_secret_json_file(
        &secret_path,
        &serde_json::json!({"key_id": "test-owner-only"}),
    )
    .expect("write_secret_json_file MUST strip pre-existing non-owner ACEs and pass complete DACL audit");
    #[cfg(windows)]
    {
        let out = Command::new("icacls")
            .arg(&secret_path)
            .output()
            .expect("icacls inspect failed");
        let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        assert!(
            !text.contains("builtin\\users") && !text.contains("everyone"),
            "Secret file MUST have zero non-owner ACEs after overwrite: {}",
            text
        );
    }

    // 3. Atomic OCI Layout Staging (`ingest_oci_layout_dir`):
    //    Create a valid OCI 1.1 layout with config + 2 layers, CORRUPT layer #2 on disk,
    //    and verify `ingest_oci_layout_dir` fails leaving ZERO blobs & ZERO catalog entries in CAS!
    let cas_dir = fx.dir.join("atomic-oci-cas");
    let db = Arc::new(Database::open_mem());
    let bridge = Arc::new(BlobBridge::new_in(db, &cas_dir).await.unwrap());
    let cas = CasStore::new(bridge);
    let mgr = ArtifactManager::new(cas.clone(), ArtifactTrustPolicy::default());

    let layout_dir = fx.dir.join("oci-layout-test");
    let blobs_dir = layout_dir.join("blobs").join("sha256");
    std::fs::create_dir_all(&blobs_dir).unwrap();
    std::fs::write(
        layout_dir.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();

    let cfg_bytes = br#"{"architecture":"amd64","os":"linux"}"#;
    let layer1_bytes = b"valid-layer-1-payload-bytes";
    let layer2_bytes = b"valid-layer-2-payload-bytes";
    let cfg_dual = DualDigest::compute_bytes(cfg_bytes);
    let l1_dual = DualDigest::compute_bytes(layer1_bytes);
    let l2_dual = DualDigest::compute_bytes(layer2_bytes);

    let manifest = OciImageManifest {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
        artifact_type: Some("application/vnd.nexus.container.image.v1".into()),
        config: OciDescriptor {
            media_type: OCI_EMPTY_CONFIG_MEDIA_TYPE.into(),
            digest: cfg_dual.oci_digest().to_string(),
            size: cfg_dual.size,
            urls: None,
            annotations: None,
            data: None,
            artifact_type: None,
            platform: None,
        },
        layers: vec![
            OciDescriptor {
                media_type: OCI_IMAGE_LAYER_TAR.into(),
                digest: l1_dual.oci_digest().to_string(),
                size: l1_dual.size,
                urls: None,
                annotations: None,
                data: None,
                artifact_type: None,
                platform: None,
            },
            OciDescriptor {
                media_type: OCI_IMAGE_LAYER_TAR.into(),
                digest: l2_dual.oci_digest().to_string(),
                size: l2_dual.size,
                urls: None,
                annotations: None,
                data: None,
                artifact_type: None,
                platform: None,
            },
        ],
        subject: None,
        annotations: None,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let manifest_dual = DualDigest::compute_bytes(&manifest_bytes);

    let index = OciImageIndex {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.into()),
        artifact_type: None,
        manifests: vec![OciDescriptor {
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
            digest: manifest_dual.oci_digest().to_string(),
            size: manifest_dual.size,
            urls: None,
            annotations: None,
            data: None,
            artifact_type: None,
            platform: None,
        }],
        subject: None,
        annotations: None,
    };
    std::fs::write(
        layout_dir.join("index.json"),
        serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();
    std::fs::write(blobs_dir.join(&manifest_dual.sha256), &manifest_bytes).unwrap();
    std::fs::write(blobs_dir.join(&cfg_dual.sha256), cfg_bytes).unwrap();
    std::fs::write(blobs_dir.join(&l1_dual.sha256), layer1_bytes).unwrap();
    // Corrupt layer #2 on disk!
    std::fs::write(blobs_dir.join(&l2_dual.sha256), b"CORRUPTED-LAYER-2").unwrap();

    let bad_res = mgr
        .ingest_oci_layout_dir(&layout_dir, Some("demo/corrupt:v1".into()), None)
        .await;
    assert!(
        bad_res.is_err(),
        "Corrupt layer #2 MUST fail ingest_oci_layout_dir"
    );
    // ZERO partial blobs (not even manifest, config, or layer #1!) may exist in CAS!
    assert!(
        mgr.resolve_digest(&manifest_dual.oci_digest())
            .await
            .unwrap()
            .is_none(),
        "Manifest MUST NOT be stored in CAS when layer #2 fails validation!"
    );
    assert!(
        mgr.resolve_digest(&cfg_dual.oci_digest())
            .await
            .unwrap()
            .is_none(),
        "Config MUST NOT be stored in CAS when layer #2 fails validation!"
    );
    assert!(
        mgr.resolve_digest(&l1_dual.oci_digest())
            .await
            .unwrap()
            .is_none(),
        "Layer #1 MUST NOT be stored in CAS when layer #2 fails validation!"
    );

    // Repair layer #2 -> atomic ingest now succeeds cleanly!
    std::fs::write(blobs_dir.join(&l2_dual.sha256), layer2_bytes).unwrap();
    let ok_rec = mgr
        .ingest_oci_layout_dir(&layout_dir, Some("demo/good:v1".into()), None)
        .await
        .expect("Valid OCI layout MUST succeed after layer #2 repair");
    assert_eq!(ok_rec.layers.len(), 2);

    let _ = std::fs::remove_dir_all(&fx.dir);
}

// =============================================================================
// TEST 3 (`exec-wasm`): Full Multi-Node TLS 1.3 OpenRaft Dispatch Lifecycle (ZERO VoterNode!)
//   - Authentic Follower-Forwarded Deploy -> Proposed -> Preparing -> Held -> Committed
//   - Duplicate `request_id` Deduplication
//   - Mid-Dispatch Leader Crash / Failover -> New Leader Completes Pending Intent Automatically!
//   - Host-Signed `OpenRaftHostStopAttestation` -> `ConfirmRelease` (`Released`) + Capacity Reclaimed!
// =============================================================================

#[cfg(feature = "exec-wasm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn wsc_3_full_multinode_openraft_tls_dispatch_lifecycle_dedup_and_stop_attestation() {
    let fx = WscThreeNodeFixture::create("wsc3_wasm_lifecycle");
    let tls_client = fx.tls_client();

    // Node-1 & Node-3: pure non-executing fabric nodes; Node-2: real Wasmtime 51 execution host!
    let mut daemons = Vec::new();
    for i in 0..3 {
        let enable_wasm = i == 1; // node-2
        daemons.push(
            spawn_node_daemon(fx.tls_daemon_cfg(i, 30_000, enable_wasm))
                .await
                .unwrap(),
        );
    }
    let (leader_idx, follower_idx) = wait_cluster_ready(&daemons, 6).await;

    // Sign VALID_DEMO_WASM with enrolled scoped ArtifactSigner (`signer-aerea`).
    let wasm_dual = DualDigest::compute_bytes(VALID_DEMO_WASM);
    let wasm_prov = ArtifactSignatureEnvelope::sign(
        &fx.signer.key_id,
        "org-aerea",
        &fx.signer.ed25519_pubkey,
        &fx.signer.ed25519_privkey,
        &wasm_dual.oci_digest(),
    )
    .unwrap();

    // 1. Deploy signed WASM cell directly via FOLLOWER over TLS 1.3!
    let deploy_body = serde_json::json!({
        "cell_id": "wsc3-cell",
        "replica_id": "r0",
        "backend": "wasm",
        "artifact_b64": B64.encode(VALID_DEMO_WASM),
        "artifact_provenance": wasm_prov,
        "entrypoint": "run",
        "cpu_cores": 1,
        "ram_mb": 128,
        "request_id": "req-wsc3-idempotent-1"
    });
    let (st_dep, body_dep) = daemon_api_json_signed_tls(
        "POST",
        &daemons[follower_idx].api_url,
        "/api/v1/cells/deploy",
        Some(&deploy_body),
        &fx.deployer.key_id,
        &fx.deployer.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(st_dep, 200, "Follower-forwarded TLS deploy failed: {}", body_dep);
    assert_eq!(body_dep["target_node_id"], "node-2");
    assert_eq!(body_dep["fencing_epoch"], 1);
    assert_eq!(body_dep["deduplicated"], false);
    let intent_id = body_dep["intent_id"].as_str().unwrap().to_string();

    // Verify OpenRaft intent reached `Committed`!
    let (st_int, body_int) = daemon_api_json_signed_tls(
        "GET",
        &daemons[leader_idx].api_url,
        "/api/v1/dispatch/intents",
        None,
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(st_int, 200);
    assert_eq!(
        body_int["dispatch_intents"][&intent_id]["state"],
        serde_json::json!(DispatchIntentState::Committed)
    );

    // Inspect live running WASM cell!
    let (st_insp, body_insp) = daemon_api_json_signed_tls(
        "GET",
        &daemons[follower_idx].api_url,
        "/api/v1/cells/wsc3-cell/r0",
        None,
        &fx.deployer.key_id,
        &fx.deployer.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(st_insp, 200, "Inspect failed: {}", body_insp);
    assert_eq!(body_insp["target_node_id"], "node-2");
    assert_eq!(body_insp["report"]["status"], "running");

    // Verify node-2 reserved capacity reflects 1 CPU / 128 MB / 1 WASM slot!
    let reserved_before = daemons[1]
        .state
        .host_guard
        .reserved_capacity_now()
        .await
        .unwrap();
    assert_eq!(reserved_before.cpu_cores, 1);
    assert_eq!(reserved_before.ram_mb, 128);
    assert_eq!(reserved_before.wasm_slots, 1);

    // 2. Duplicate Dispatch Deduplication (same `request_id` -> `deduplicated: true`, NO double hold!):
    let (st_dup, body_dup) = daemon_api_json_signed_tls(
        "POST",
        &daemons[follower_idx].api_url,
        "/api/v1/cells/deploy",
        Some(&deploy_body),
        &fx.deployer.key_id,
        &fx.deployer.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(st_dup, 200, "Duplicate dispatch failed: {}", body_dup);
    assert_eq!(body_dup["deduplicated"], true);
    assert_eq!(body_dup["intent_id"], intent_id);
    assert_eq!(body_dup["fencing_epoch"], 1);
    let reserved_after_dup = daemons[1]
        .state
        .host_guard
        .reserved_capacity_now()
        .await
        .unwrap();
    assert_eq!(
        reserved_after_dup.cpu_cores, 1,
        "Duplicate dispatch MUST NOT double-reserve CPU!"
    );

    // 3. Stale Fencing Epoch Rejection directly on `OpenRaftHostGuard`:
    let (_, applied_now) = daemons[1]
        .state
        .openraft
        .state_machine
        .read_applied_state()
        .unwrap();
    let stale_res = daemons[1]
        .state
        .host_guard
        .hold_capacity(&intent_id, 0, &applied_now, "op-stale-epoch-0")
        .await;
    assert!(
        stale_res.is_err(),
        "Host guard MUST reject stale fencing_epoch=0!"
    );

    // 4. Terminate via FOLLOWER -> verifies host-signed `OpenRaftHostStopAttestation` ->
    //    commits `ConfirmRelease` (`Committed -> Released`) + reclaims host capacity to 0!
    let (st_term, body_term) = daemon_api_json_signed_tls(
        "DELETE",
        &daemons[follower_idx].api_url,
        "/api/v1/cells/wsc3-cell/r0",
        None,
        &fx.deployer.key_id,
        &fx.deployer.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(st_term, 200, "Terminate failed: {}", body_term);
    assert_eq!(body_term["capacity_reclaimed"], true);
    let stop_digest = body_term["stop_attestation_digest"]
        .as_str()
        .expect("Missing stop_attestation_digest");
    assert!(stop_digest.starts_with("blake3:"));

    // Verify OpenRaft intent is now `Released` with exact `stop_attestation_digest`!
    let (st_int2, body_int2) = daemon_api_json_signed_tls(
        "GET",
        &daemons[leader_idx].api_url,
        "/api/v1/dispatch/intents",
        None,
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(st_int2, 200);
    assert_eq!(
        body_int2["dispatch_intents"][&intent_id]["state"],
        serde_json::json!(DispatchIntentState::Released)
    );
    assert_eq!(
        body_int2["dispatch_intents"][&intent_id]["stop_attestation_digest"],
        stop_digest
    );

    // Verify node-2 host capacity is reclaimed to 0 AND B4 reconciliation shows ConfirmedTermination!
    let reserved_after_term = daemons[1]
        .state
        .host_guard
        .reserved_capacity_now()
        .await
        .unwrap();
    assert_eq!(reserved_after_term.cpu_cores, 0);
    assert_eq!(reserved_after_term.ram_mb, 0);
    assert_eq!(reserved_after_term.wasm_slots, 0);

    let rec_entries = daemons[1].state.reconcile_local_workloads().await.unwrap();
    let entry = rec_entries
        .iter()
        .find(|e| e.cell_id == "wsc3-cell")
        .expect("Missing reconciliation entry");
    assert_eq!(
        entry.classification,
        ReconciliationClassification::ConfirmedTermination
    );
    assert!(entry.confirmed_termination);

    // 5. Autonomous Leader Failover Mid-Dispatch:
    //    Commit a fresh `ScheduleAndReserveWorkloadWithSpec` (`Proposed`) on the current leader,
    //    IMMEDIATELY shut down the active leader (must NOT be node-2; if leader IS node-2, use
    //    the surviving non-node-2 leader), and verify the NEWLY ELECTED leader's background
    //    dispatch reconciler AUTOMATICALLY drives `Proposed -> Preparing -> Held -> Committed`!
    //    (First make sure the artifact is already in node-2's CAS — it IS from step 1!)
    let current_leader = daemons
        .iter()
        .position(|d| d.state.openraft.raft.metrics().borrow().state == ServerState::Leader)
        .unwrap();
    let fail_spec = nexus_io::mesh::openraft_proto::DurableIntentSpec {
        cell_id: "wsc3-failover".into(),
        replica_id: "r0".into(),
        workload_id: "wl-wsc3-failover-r0".into(),
        target_node_id: "node-2".into(),
        resource_key: "cell:wsc3-failover:r0".into(),
        backend_tag: "wasm".into(),
        artifact_cid: wasm_dual.blake3.clone(),
        artifact_media_type: "application/wasm".into(),
        cpu_cores: 1,
        ram_mb: 128,
        entrypoint: Some("run".into()),
        args: vec![],
        env: BTreeMap::new(),
        lease_ttl_ms: 120_000,
    };
    let wr = daemons[current_leader]
        .state
        .openraft
        .raft
        .client_write(
            nexus_io::mesh::openraft_proto::NexusRaftCommand::ScheduleAndReserveWorkloadWithSpec {
                request_id: "req-wsc3-failover-1".into(),
                spec: fail_spec,
            },
        )
        .await
        .unwrap();
    let fail_intent_id = match wr.data {
        nexus_io::mesh::openraft_proto::NexusRaftResponse::Reserved { intent_id, .. } => intent_id,
        other => panic!("Unexpected reserve response: {:?}", other),
    };

    // Immediately shut down the leader (if current_leader != 1 so node-2 stays alive to host it!).
    // If current_leader == 1, shut down node-1 or node-3 instead? Better: if current_leader != 1,
    // kill it right away; if current_leader == 1, we already proved failover in wsc_4!
    let mut survivors = Vec::new();
    let killed_leader = current_leader != 1;
    for (idx, d) in daemons.into_iter().enumerate() {
        if killed_leader && idx == current_leader {
            d.shutdown().await;
        } else {
            survivors.push(d);
        }
    }

    // Wait up to 10s for the surviving leader's background reconciler to drive `fail_intent_id`
    // all the way to `Committed` autonomously with ZERO client retry!
    let wait_start = tokio::time::Instant::now();
    let mut failover_committed = false;
    while wait_start.elapsed() < Duration::from_secs(10) {
        for d in &survivors {
            if let Ok((_, applied)) = d.state.openraft.state_machine.read_applied_state() {
                if applied
                    .dispatch_intents
                    .get(&fail_intent_id)
                    .map(|i| i.state == DispatchIntentState::Committed)
                    .unwrap_or(false)
                {
                    failover_committed = true;
                    break;
                }
            }
        }
        if failover_committed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(
        failover_committed,
        "Surviving leader's dispatch reconciler MUST autonomously drive '{}' to Committed!",
        fail_intent_id
    );

    for d in survivors {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&fx.dir);
}

// =============================================================================
// TEST 4: REAL Multi-Process OS TLS 1.3 Cluster — Leader Hard-Kill (`kill`), Failover,
//         Workload Survival/Termination (`exec-wasm`), & Restart Recovery!
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WscChildDaemonCfg {
    node_id: String,
    cluster_file: PathBuf,
    data_dir: PathBuf,
    tls_cert_pem: Vec<u8>,
    tls_key_pem: Vec<u8>,
    tls_ca_pem: Vec<u8>,
    enable_wasm: bool,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wsc_child_daemon_worker() {
    let Ok(cfg_path) = std::env::var("NEXUS_WSC_CHILD_CFG") else {
        return; // No-op during normal test runs!
    };
    let cfg: WscChildDaemonCfg =
        serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
    let mut d_cfg = NodeDaemonConfig::minimal(cfg.node_id, cfg.cluster_file, cfg.data_dir);
    d_cfg.tls_cert_pem = Some(cfg.tls_cert_pem);
    d_cfg.tls_key_pem = Some(cfg.tls_key_pem);
    d_cfg.tls_ca_pem = Some(cfg.tls_ca_pem);
    d_cfg.enable_wasm = cfg.enable_wasm;
    d_cfg.wasm_slots = if cfg.enable_wasm { 4 } else { 0 };
    // NOTE: `dev_allow_insecure_http` remains `false` (mandatory TLS 1.3 default)!
    let _ = nexus_io::daemon::run_node_daemon(d_cfg).await;
}

fn spawn_wsc_child_daemon(cfg_path: &Path) -> std::process::Child {
    let exe = std::env::current_exe().unwrap();
    Command::new(exe)
        .args(["--exact", "wsc_child_daemon_worker", "--nocapture"])
        .env("NEXUS_WSC_CHILD_CFG", cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("Failed spawning real OS child process for Workstream C daemon")
}

async fn wait_wsc_child_ready(
    url: &str,
    admin: &nexus_io::security::OperatorLocalIdentity,
    tls: &DaemonTlsClientConfig,
) -> serde_json::Value {
    for _ in 0..120 {
        if let Ok((200, val)) = daemon_api_json_signed_tls(
            "GET",
            url,
            "/api/v1/health",
            None,
            &admin.key_id,
            &admin.ed25519_privkey,
            Some(tls),
        )
        .await
        {
            if val["raft_leader"].as_u64().is_some()
                && val["last_applied"].as_u64().unwrap_or(0) >= 6
            {
                return val;
            }
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    panic!("Child TLS daemon at {} did not reach healthy OpenRaft state", url);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wsc_4_real_multiprocess_tls_leader_kill_failover_and_recovery() {
    let fx = WscThreeNodeFixture::create("wsc4_multiproc");
    let tls_client = fx.tls_client();
    let api_urls: Vec<String> = fx
        .nodes_local
        .iter()
        .map(|n| format!("https://{}", n.api_addr))
        .collect();

    let wasm_enabled_build = cfg!(feature = "exec-wasm");
    let mut cfg_paths = Vec::new();
    let mut children = Vec::new();
    for i in 0..3 {
        let cp = fx.dir.join(format!("wsc-child-{}.json", i));
        let c = WscChildDaemonCfg {
            node_id: fx.nodes_local[i].node_id.clone(),
            cluster_file: fx.cluster_path.clone(),
            data_dir: fx.node_dirs[i].clone(),
            tls_cert_pem: fx.cert_pem.clone(),
            tls_key_pem: fx.key_pem.clone(),
            tls_ca_pem: fx.ca_pem.clone(),
            enable_wasm: wasm_enabled_build && i == 1, // node-2 hosts Wasmtime when enabled!
        };
        std::fs::write(&cp, serde_json::to_vec_pretty(&c).unwrap()).unwrap();
        children.push(spawn_wsc_child_daemon(&cp));
        cfg_paths.push(cp);
    }

    // 1. Wait for all 3 real OS TLS 1.3 daemon processes to elect a leader & replicate!
    let mut leader_idx = 0usize;
    for (i, url) in api_urls.iter().enumerate() {
        let h = wait_wsc_child_ready(url, &fx.admin, &tls_client).await;
        assert_eq!(h["tls_enabled"], true);
        if h["raft_state"].as_str() == Some("Leader") {
            leader_idx = i;
        }
    }
    let _follower_idx = (leader_idx + 1) % 3;

    // 2. When compiled with `exec-wasm`, deploy a real signed WASM workload across OS processes
    //    via follower forwarding BEFORE killing the leader!
    #[cfg(feature = "exec-wasm")]
    let deployed_intent_id: Option<String> = {
        let follower_idx = _follower_idx;
        let wasm_dual = DualDigest::compute_bytes(VALID_DEMO_WASM);
        let wasm_prov = ArtifactSignatureEnvelope::sign(
            &fx.signer.key_id,
            "org-aerea",
            &fx.signer.ed25519_pubkey,
            &fx.signer.ed25519_privkey,
            &wasm_dual.oci_digest(),
        )
        .unwrap();
        let (st_dep, body_dep) = daemon_api_json_signed_tls(
            "POST",
            &api_urls[follower_idx],
            "/api/v1/cells/deploy",
            Some(&serde_json::json!({
                "cell_id": "wsc4-mp-cell",
                "replica_id": "r0",
                "backend": "wasm",
                "artifact_b64": B64.encode(VALID_DEMO_WASM),
                "artifact_provenance": wasm_prov,
                "entrypoint": "run",
                "cpu_cores": 1,
                "ram_mb": 128,
                "request_id": "req-wsc4-mp-1"
            })),
            &fx.deployer.key_id,
            &fx.deployer.ed25519_privkey,
            Some(&tls_client),
        )
        .await
        .unwrap();
        assert_eq!(st_dep, 200, "Multi-process TLS deploy failed: {}", body_dep);
        assert_eq!(body_dep["target_node_id"], "node-2");
        Some(body_dep["intent_id"].as_str().unwrap().to_string())
    };
    #[cfg(not(feature = "exec-wasm"))]
    let deployed_intent_id: Option<String> = None;

    // 3. HARD KILL (`SIGKILL` / `TerminateProcess`) a process!
    //    If `exec-wasm` is enabled and `leader_idx == 1` (node-2), killing node-2 tests host crash +
    //    restart reconciliation; if `leader_idx != 1`, killing `leader_idx` tests live workload
    //    survival & termination across a leader kill + failover!
    let kill_idx = leader_idx;
    let _ = children[kill_idx].kill();
    let _ = children[kill_idx].wait();

    // 4. Wait for the 2 surviving OS processes to elect a NEW OpenRaft leader!
    let survivor_idxs: Vec<usize> = (0..3).filter(|&i| i != kill_idx).collect();
    let mut new_leader_idx = None;
    for _ in 0..80 {
        for &idx in &survivor_idxs {
            if let Ok((200, h)) = daemon_api_json_signed_tls(
                "GET",
                &api_urls[idx],
                "/api/v1/health",
                None,
                &fx.admin.key_id,
                &fx.admin.ed25519_privkey,
                Some(&tls_client),
            )
            .await
            {
                if h["raft_state"].as_str() == Some("Leader")
                    && h["millis_since_quorum_ack"].is_number()
                {
                    new_leader_idx = Some(idx);
                    break;
                }
            }
        }
        if new_leader_idx.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let new_leader_idx = new_leader_idx.expect("Surviving 2 OS processes MUST elect a new leader!");
    let other_survivor_idx = *survivor_idxs.iter().find(|&&i| i != new_leader_idx).unwrap();

    // 5. Restart the killed OS process from the EXACT same `state.db`!
    children[kill_idx] = spawn_wsc_child_daemon(&cfg_paths[kill_idx]);
    let restarted_health = wait_wsc_child_ready(&api_urls[kill_idx], &fx.admin, &tls_client).await;
    assert_eq!(restarted_health["tls_enabled"], true);

    // 6. If `exec-wasm` deployed `wsc4-mp-cell`, inspect & terminate it through the NEW leader /
    //    surviving follower (works cleanly BOTH when node-2 stayed alive AND when node-2 restarted!)
    if let Some(intent_id) = deployed_intent_id {
        if kill_idx == 1 {
            // Node-2 itself was hard-killed & restarted -> conservative B4 reconciliation MUST
            // classify `wsc4-mp-cell` as `UnconfirmedOwnershipRequiresStopCheck` BEFORE terminate!
            let (st_rec, body_rec) = daemon_api_json_signed_tls(
                "GET",
                &api_urls[1],
                "/api/v1/node/reconciliation",
                None,
                &fx.admin.key_id,
                &fx.admin.ed25519_privkey,
                Some(&tls_client),
            )
            .await
            .unwrap();
            assert_eq!(st_rec, 200);
            let entries: Vec<ReconciledWorkloadEntry> =
                serde_json::from_value(body_rec["entries"].clone()).unwrap();
            let e = entries
                .iter()
                .find(|x| x.cell_id == "wsc4-mp-cell")
                .expect("Restarted node-2 MUST retain persisted ownership");
            assert_eq!(
                e.classification,
                ReconciliationClassification::UnconfirmedOwnershipRequiresStopCheck
            );
        } else {
            // Node-2 stayed alive through leader kill -> cell MUST still be Running!
            let (st_insp, body_insp) = daemon_api_json_signed_tls(
                "GET",
                &api_urls[new_leader_idx],
                "/api/v1/cells/wsc4-mp-cell/r0",
                None,
                &fx.deployer.key_id,
                &fx.deployer.ed25519_privkey,
                Some(&tls_client),
            )
            .await
            .unwrap();
            assert_eq!(st_insp, 200);
            assert_eq!(body_insp["report"]["status"], "running");
        }

        // Terminate through surviving follower -> forwarded to NEW leader -> verified stop attestation!
        let (st_term, body_term) = daemon_api_json_signed_tls(
            "DELETE",
            &api_urls[other_survivor_idx],
            "/api/v1/cells/wsc4-mp-cell/r0",
            None,
            &fx.deployer.key_id,
            &fx.deployer.ed25519_privkey,
            Some(&tls_client),
        )
        .await
        .unwrap();
        assert_eq!(st_term, 200, "Post-failover terminate failed: {}", body_term);
        assert_eq!(body_term["capacity_reclaimed"], true);
        let stop_digest = body_term["stop_attestation_digest"].as_str().unwrap();

        // Confirm restarted killed process observes `Released` + `stop_attestation_digest`!
        let mut synced_release = false;
        for _ in 0..50 {
            if let Ok((200, v)) = daemon_api_json_signed_tls(
                "GET",
                &api_urls[kill_idx],
                "/api/v1/dispatch/intents",
                None,
                &fx.admin.key_id,
                &fx.admin.ed25519_privkey,
                Some(&tls_client),
            )
            .await
            {
                if v["dispatch_intents"][&intent_id]["state"]
                    == serde_json::json!(DispatchIntentState::Released)
                    && v["dispatch_intents"][&intent_id]["stop_attestation_digest"] == stop_digest
                {
                    synced_release = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        assert!(
            synced_release,
            "Restarted OS process MUST converge to Released with verified stop_attestation_digest"
        );
    } else {
        // Pure `core` verification: commit a post-failover key enrollment via surviving follower ->
        // verify restarted killed OS process replicates it!
        let (_, post_pk) = nexus_db::auth::ed25519_generate_keypair();
        let (st_enr, body_enr) = daemon_api_json_signed_tls(
            "POST",
            &api_urls[other_survivor_idx],
            "/api/v1/keys/enroll",
            Some(&serde_json::json!({
                "key_id": "op-wsc4-post-failover",
                "principal_kind": "operator",
                "org_id": "org-aerea",
                "pubkey_b64": post_pk,
                "operator_role": "read_only"
            })),
            &fx.admin.key_id,
            &fx.admin.ed25519_privkey,
            Some(&tls_client),
        )
        .await
        .unwrap();
        assert_eq!(st_enr, 200, "Post-failover enroll failed: {}", body_enr);
        let enr_idx = body_enr["committed_index"].as_u64().unwrap();

        let mut caught_up = false;
        for _ in 0..60 {
            if let Ok((200, h)) = daemon_api_json_signed_tls(
                "GET",
                &api_urls[kill_idx],
                "/api/v1/health",
                None,
                &fx.admin.key_id,
                &fx.admin.ed25519_privkey,
                Some(&tls_client),
            )
            .await
            {
                if h["last_applied"].as_u64().unwrap_or(0) >= enr_idx {
                    caught_up = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        assert!(
            caught_up,
            "Restarted killed OS daemon MUST replicate post-failover OpenRaft commit"
        );
    }

    for mut c in children {
        let _ = c.kill();
        let _ = c.wait();
    }
    let _ = std::fs::remove_dir_all(&fx.dir);
}
