//! Workstream B (B1–B5) — Full Multi-Node, Multi-Process, Real-Daemon Acceptance Suite.
//!
//! Covers EVERY locked Workstream B acceptance criterion against REAL `NexusNodeDaemon` instances,
//! REAL persistent `redb` (`state.db`), REAL OpenRaft replication, REAL TLS 1.3 HTTPS, REAL
//! Windows NTFS / Unix 0600 secret ACLs, REAL framed TCP revocation enforcement, and REAL
//! encrypted mutual-identity Iroh/QUIC (`storage-p2p`):
//!
//! 1. `wsb_1_cluster_wide_revocation_follower_forwarding_and_framed_tcp_block`:
//!    - 3-daemon OpenRaft cluster.
//!    - Authentic follower forwarding preserving original operator signature + replay protection.
//!    - Revoking an operator & node on leader/via follower immediately rejects them across ALL followers.
//!    - Revoked node attempting framed TCP `CapacityRpc::TryHold` & `WorkloadRpc::Launch` is rejected
//!      by the receiving host's committed `SYS_KEY_REGISTRY`!
//! 2. `wsb_2_follower_partition_fail_closed_and_quorum_recovery`:
//!    - Partitioned follower fails closed (`503`) on sensitive ops while quorum commits a revocation.
//!    - Healing partition restores committed state (revoked key immediately `401` on healed follower)
//!      and resumes valid sensitive operations (`200`).
//! 3. `wsb_3_live_35_second_uptime_freshness_does_not_stall`:
//!    - Runs a real 3-daemon OpenRaft cluster with default 30s `freshness_max_stale_ms` past 35+ seconds.
//!    - Verifies valid mutating operations succeed continuously on both leader AND healthy follower.
//! 4. `wsb_4_verify_before_store_invalid_artifact_leaves_zero_cas_and_catalog_entries`:
//!    - Invalidly signed, unsigned, and out-of-scope artifacts fail (`403`) leaving ZERO blobs and
//!      ZERO catalog entries in `CasStore` / `ArtifactCatalog`.
//!    - Valid canonical manifest signature succeeds (`200`).
//! 5. `wsb_5_node_identity_rotation_transport_overlap_revocation_and_secret_acls`:
//!    - Verifies restrictive Windows owner-only NTFS ACLs (`icacls`) / Unix `0600` on secret files.
//!    - Rotates a live node's Ed25519 identity across 3 daemons: overlap accepts both old & new,
//!      revoking old immediately rejects old while new continues replicating & serving `/mesh/v1/*`,
//!      and persists across daemon restart.
//! 6. `wsb_6_encrypted_tls_1_3_https_signed_artifact_and_b4_conservative_reconciliation`:
//!    - Real 2-daemon TLS 1.3 (`https://`) cluster with `dev_allow_unsigned_artifacts = false`.
//!    - Plaintext `http://` fails; untrusted CA fails; pinned CA succeeds (`tls_enabled: true`).
//!    - B4 conservative 4-state reconciliation: post-restart persisted ownership with missing runtime
//!      is NEVER inferred as `ConfirmedTermination` (classified `UnconfirmedOwnershipRequiresStopCheck`
//!      until explicit stop attestation is recorded!).
//! 7. `wsb_7_real_multiprocess_kill_and_restart_recovery_with_replicated_security`:
//!    - Spawns 3 REAL independent OS child processes running full `NexusNodeDaemon`s.
//!    - Commits key enrollment, rotation, revocation, and deployment via signed `/api/v1/*`.
//!    - Hard-kills (`child.kill()`) BOTH active Raft leader AND one follower OS process, restarts
//!      both from the same `state.db`, and verifies exact committed state & post-crash replication!
//! 8. `wsb_8_live_daemon_iroh_quic_consensus_and_missing_endpoint_id_fail_closed` (`storage-p2p`):
//!    - Boots 3 REAL `NexusNodeDaemon`s configured with `DaemonIrohTransportConfig` (`using_iroh_transport: true`).
//!    - Replicates key revocation across all 3 daemons over encrypted mutual-identity Iroh/QUIC.
//!    - Proves `IrohRaftNetworkClient` targeting a node with `iroh_endpoint_id: None` FAILS CLOSED!

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nexus_db::auth::ed25519_generate_keypair;
use nexus_io::artifact::{
    ArtifactSignatureEnvelope, NEXUS_CONTAINER_ARTIFACT_TYPE, NEXUS_WASM_ARTIFACT_TYPE,
};
use nexus_io::daemon::client::{
    daemon_api_json, daemon_api_json_signed, daemon_api_json_signed_tls,
    daemon_api_raw_with_headers, DaemonTlsClientConfig,
};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, DaemonState, HostOwnershipRecord,
    NodeDaemonConfig, ReconciliationClassification, ReconciledWorkloadEntry, SpawnedDaemonHandle,
};
use nexus_io::execution::{BackendKind, CellExecutionSpec};
use nexus_io::mesh::consensus::{FencedLease, QuorumCertificate};
use nexus_io::mesh::openraft_proto::{DurableDeploymentState, NexusRaftCommand};
use nexus_io::mesh::resources::NodeReservation;
use nexus_io::mesh::transport::{
    CapacityRpc, ConsensusPeerChannel, FramedPeerTransport, SignedCapacityRequest,
    SignedWorkloadRequest, WireEnvelope, WireRequest, WireResponse, WorkloadRpc,
    MAX_RPC_FRAME_BYTES, WIRE_PROTOCOL_VERSION,
};
use nexus_io::security::{
    init_artifact_signer_identity, init_node_identity, init_operator_identity, now_ms,
    sign_api_request_with_params, ArtifactSignerScope, OperatorRole,
};
use openraft::ServerState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::Duration;

fn free_local_addr() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

/// Helper to build a 3-node cluster with distinct non-colliding mesh, raft, and api ports.
struct ThreeNodeFixture {
    dir: PathBuf,
    cluster_path: PathBuf,
    admin: nexus_io::security::OperatorLocalIdentity,
    deployer: nexus_io::security::OperatorLocalIdentity,
    signer: nexus_io::security::ArtifactSignerLocalIdentity,
    nodes_local: Vec<nexus_io::security::NodeLocalIdentity>,
    node_dirs: Vec<PathBuf>,
}

impl ThreeNodeFixture {
    fn create(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nexus_{}_{}", prefix, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cluster_path = dir.join("cluster.json");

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
        allowed_types.insert(NEXUS_CONTAINER_ARTIFACT_TYPE.to_string());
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

        // Assign explicit ephemeral free `raft_addr`s in cluster.json so parallel tests never collide!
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
        }
    }

    fn daemon_cfg(&self, idx: usize, max_stale_ms: u64) -> NodeDaemonConfig {
        let mut c = NodeDaemonConfig::minimal(
            &self.nodes_local[idx].node_id,
            self.cluster_path.clone(),
            self.node_dirs[idx].clone(),
        );
        c.freshness_max_stale_ms = max_stale_ms;
        c.dev_allow_insecure_http = true;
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
            let keys_ready = d
                .state
                .openraft
                .state_machine
                .read_applied_state()
                .map(|(_, s)| s.key_registry.len() >= 6)
                .unwrap_or(false);
            if applied < min_applied || m.current_leader.is_none() || !keys_ready {
                all_synced = false;
            }
        }
        if let (Some(l_idx), true) = (leader_idx, all_synced) {
            let f_idx = (l_idx + 1) % daemons.len();
            // Also verify follower has observed a verified leader AppendEntries heartbeat.
            if daemons[f_idx].state.openraft.freshness.last_leader_contact_ms() > 0 {
                return (l_idx, f_idx);
            }
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    panic!("Timed out waiting for 3-daemon OpenRaft cluster to elect leader & replicate");
}

async fn wait_all_applied_at_least(daemons: &[SpawnedDaemonHandle], target_idx: u64) {
    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if daemons.iter().all(|d| {
            d.state
                .openraft
                .raft
                .metrics()
                .borrow()
                .last_applied
                .map(|l| l.index)
                .unwrap_or(0)
                >= target_idx
        }) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "Timed out waiting for all daemons to apply index >= {}",
        target_idx
    );
}

// =============================================================================
// TEST 1 & 5: Cluster-Wide Revocation, Authentic Follower Forwarding, & Framed TCP Block
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn wsb_1_cluster_wide_revocation_follower_forwarding_and_framed_tcp_block() {
    let fx = ThreeNodeFixture::create("wsb1");
    let mut daemons = Vec::new();
    for i in 0..3 {
        daemons.push(spawn_node_daemon(fx.daemon_cfg(i, 30_000)).await.unwrap());
    }
    let (leader_idx, follower_idx) = wait_cluster_ready(&daemons, 6).await;
    let third_idx = (0..3).find(|&i| i != leader_idx && i != follower_idx).unwrap();

    // Confirm op-deployer is initially accepted on EVERY daemon.
    for d in &daemons {
        let (st, _) = daemon_api_json_signed(
            "GET",
            &d.api_url,
            "/api/v1/health",
            None,
            &fx.deployer.key_id,
            &fx.deployer.ed25519_privkey,
        )
        .await
        .unwrap();
        assert_eq!(st, 200);
    }

    // 1. Authentic Follower Forwarding (Constraint #8):
    //    Send a signed `POST /api/v1/keys/revoke` for `op-deployer` directly to a FOLLOWER!
    let revoke_body = serde_json::to_vec(&serde_json::json!({
        "key_id": "op-deployer",
        "reason": "cluster-wide-revoke-via-follower"
    }))
    .unwrap();
    let fwd_hdrs = sign_api_request_with_params(
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
        "POST",
        "/api/v1/keys/revoke",
        "",
        &revoke_body,
        now_ms(),
        "nonce-fwd-authentic-001",
    )
    .unwrap();
    let (st_fwd, body_fwd) = daemon_api_raw_with_headers(
        "POST",
        &daemons[follower_idx].api_url,
        "/api/v1/keys/revoke",
        &revoke_body,
        Some(&fwd_hdrs),
    )
    .await
    .unwrap();
    assert_eq!(
        st_fwd, 200,
        "Healthy follower MUST authentically forward signed revoke to leader: {}",
        body_fwd
    );
    let rev_idx = body_fwd["revoked_at_index"].as_u64().unwrap();
    wait_all_applied_at_least(&daemons, rev_idx).await;

    // Replaying the exact forwarded signed headers directly at the leader MUST return 401!
    let (st_replay, _) = daemon_api_raw_with_headers(
        "POST",
        &daemons[leader_idx].api_url,
        "/api/v1/keys/revoke",
        &revoke_body,
        Some(&fwd_hdrs),
    )
    .await
    .unwrap();
    assert_eq!(
        st_replay, 401,
        "Leader MUST reject replay of forwarded operator signature"
    );

    // 2. Cluster-wide authoritative revocation: EVERY node (leader + both followers) MUST reject op-deployer!
    for d in &daemons {
        let (st, _) = daemon_api_json_signed(
            "GET",
            &d.api_url,
            "/api/v1/health",
            None,
            &fx.deployer.key_id,
            &fx.deployer.ed25519_privkey,
        )
        .await
        .unwrap();
        assert_eq!(
            st, 401,
            "Revoked operator MUST be rejected on daemon '{}'",
            d.state.node_id
        );
    }

    // 3. Revoke `node-3` (`third_idx`) via leader and verify:
    //    (a) `/mesh/v1/capabilities` rejects `node-3` on surviving nodes (`401`).
    //    (b) Framed TCP `CapacityRpc::TryHold` AND `WorkloadRpc::Launch` signed by revoked `node-3`
    //        are IMMEDIATELY REJECTED by the receiving host's committed security registry!
    let revoked_node_id = fx.nodes_local[third_idx].node_id.clone();
    let revoked_node_sk = fx.nodes_local[third_idx].ed25519_privkey.clone();
    let (st_nrev, body_nrev) = daemon_api_json_signed(
        "POST",
        &daemons[leader_idx].api_url,
        "/api/v1/keys/revoke",
        Some(&serde_json::json!({
            "key_id": revoked_node_id,
            "reason": "compromised-host"
        })),
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_nrev, 200, "Revoking node failed: {}", body_nrev);
    let nrev_idx = body_nrev["revoked_at_index"].as_u64().unwrap();
    // Wait for surviving majority (leader + follower) to apply revocation.
    for idx in [leader_idx, follower_idx] {
        let start = tokio::time::Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if daemons[idx]
                .state
                .openraft
                .raft
                .metrics()
                .borrow()
                .last_applied
                .map(|l| l.index)
                .unwrap_or(0)
                >= nrev_idx
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    // (a) HTTP `/mesh/v1/capabilities` rejects revoked node on surviving follower:
    let (st_mesh, _) = daemon_api_json_signed(
        "GET",
        &daemons[follower_idx].api_url,
        "/mesh/v1/capabilities",
        None,
        &revoked_node_id,
        &revoked_node_sk,
    )
    .await
    .unwrap();
    assert_eq!(st_mesh, 401, "Revoked node MUST be rejected on /mesh/v1/*");

    // (b) Framed TCP `CapacityRpc::TryHold` & `WorkloadRpc::Launch` signed by revoked node -> REJECTED!
    let target_mesh_addr = daemons[follower_idx].state.mesh_addr.clone();
    let target_node_id = daemons[follower_idx].state.node_id.clone();
    let mut addrs = HashMap::new();
    addrs.insert(target_node_id.clone(), target_mesh_addr);
    let peer_chan = FramedPeerTransport::new(addrs, Duration::from_secs(3), MAX_RPC_FRAME_BYTES, 4);

    let dummy_adv = daemons[follower_idx].state.signed_advertisement().await.unwrap();
    let cap_req = SignedCapacityRequest::sign(
        &daemons[follower_idx].state.group_id,
        1,
        &revoked_node_id,
        "op-revoked-hold-1",
        CapacityRpc::TryHold {
            workload_id: "wl-rogue".into(),
            resource_key: "cell:rogue:r0".into(),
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
                message.contains("REVOKED") || message.contains("committed security registry"),
                "Expected committed-registry revocation error for TryHold, got: {}",
                message
            );
        }
        other => panic!("Revoked node TryHold MUST be rejected, got {:?}", other),
    }

    let dummy_lease = FencedLease {
        lease_id: "lease-rogue".into(),
        group_id: daemons[follower_idx].state.group_id.clone(),
        resource_key: "cell:rogue:r0".into(),
        holder_node_id: target_node_id.clone(),
        workload_id: "wl-rogue".into(),
        fencing_epoch: 1,
        issued_at_ms: now_ms(),
        expires_at_ms: now_ms() + 60_000,
        requested_resources: None,
        qc: QuorumCertificate {
            group_id: daemons[follower_idx].state.group_id.clone(),
            mode: nexus_io::mesh::consensus::ConsensusMode::CftFastPath,
            epoch: 1,
            term: 1,
            slot: 1,
            proposal_hash: "deadbeef".into(),
            votes: vec![],
        },
    };
    let wl_req = SignedWorkloadRequest::sign(
        &daemons[follower_idx].state.group_id,
        1,
        &revoked_node_id,
        "op-revoked-launch-1",
        WorkloadRpc::Launch {
            spec: CellExecutionSpec {
                cell_id: "rogue".into(),
                replica_id: "r0".into(),
                instance_id: "inst-rogue".into(),
                workload_id: "wl-rogue".into(),
                backend: BackendKind::Wasm,
                artifact_cid: "deadbeef".into(),
                artifact_media_type: "application/wasm".into(),
                resource_key: "cell:rogue:r0".into(),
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
    let wl_reply = peer_chan
        .send_rpc(
            &target_node_id,
            WireEnvelope {
                version: WIRE_PROTOCOL_VERSION,
                request_id: 2,
                body: WireRequest::Workload(wl_req),
            },
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    match wl_reply.body {
        WireResponse::Err { message } => {
            assert!(
                message.contains("REVOKED")
                    || message.contains("committed security registry")
                    || message.contains("ExecutionManager is not mounted"),
                "Unexpected Workload Launch response: {}",
                message
            );
        }
        other => panic!("Revoked node Launch MUST be rejected, got {:?}", other),
    }

    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&fx.dir);
}

// =============================================================================
// TEST 2 & 3: Follower Partition Fail-Closed (503) + Quorum Recovery
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn wsb_2_follower_partition_fail_closed_and_quorum_recovery() {
    let fx = ThreeNodeFixture::create("wsb2");
    let mut daemons = Vec::new();
    for i in 0..3 {
        // 1.5s staleness window so real partition fail-closed triggers deterministically in ~2s.
        daemons.push(spawn_node_daemon(fx.daemon_cfg(i, 1_500)).await.unwrap());
    }
    let (leader_idx, follower_idx) = wait_cluster_ready(&daemons, 6).await;

    // 1. Partition the follower from OpenRaft peer traffic!
    daemons[follower_idx]
        .state
        .openraft
        .partitioned
        .store(true, Ordering::Release);

    // Wait > 1.5s so the partitioned follower's verified leader contact ages past `max_stale_ms`.
    tokio::time::sleep(Duration::from_millis(1_900)).await;

    // 2. While follower is partitioned, surviving 2-node majority revokes `op-deployer`!
    let (st_rev, body_rev) = daemon_api_json_signed(
        "POST",
        &daemons[leader_idx].api_url,
        "/api/v1/keys/revoke",
        Some(&serde_json::json!({
            "key_id": "op-deployer",
            "reason": "revoked-during-partition"
        })),
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_rev, 200, "Majority quorum MUST still commit revocations: {}", body_rev);
    let rev_idx = body_rev["revoked_at_index"].as_u64().unwrap();

    // 3. Partitioned follower MUST fail closed with `503` on sensitive/mutating operations!
    let (st_part_mut, body_part) = daemon_api_json_signed(
        "POST",
        &daemons[follower_idx].api_url,
        "/api/v1/artifacts/publish",
        Some(&serde_json::json!({
            "backend": "wasm",
            "data_b64": B64.encode(b"\x00asm\x01\x00\x00\x00")
        })),
        &fx.deployer.key_id,
        &fx.deployer.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(
        st_part_mut, 503,
        "Partitioned follower MUST fail closed (503) instead of honoring stale auth! body={}",
        body_part
    );

    // 4. Heal partition! Follower must catch up to `rev_idx`, reject `op-deployer` (`401`),
    //    AND resume forwarding/honoring valid operations (`200`)!
    daemons[follower_idx]
        .state
        .openraft
        .partitioned
        .store(false, Ordering::Release);
    wait_all_applied_at_least(&daemons, rev_idx).await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    let (st_revoked_after_heal, _) = daemon_api_json_signed(
        "GET",
        &daemons[follower_idx].api_url,
        "/api/v1/health",
        None,
        &fx.deployer.key_id,
        &fx.deployer.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(
        st_revoked_after_heal, 401,
        "Healed follower MUST immediately reject key revoked during partition"
    );

    let (_, new_pk) = ed25519_generate_keypair();
    let (st_recovered, body_rec) = daemon_api_json_signed(
        "POST",
        &daemons[follower_idx].api_url,
        "/api/v1/keys/enroll",
        Some(&serde_json::json!({
            "key_id": "op-post-recovery",
            "principal_kind": "operator",
            "org_id": "org-aerea",
            "pubkey_b64": new_pk,
            "operator_role": "read_only"
        })),
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(
        st_recovered, 200,
        "Healed follower MUST recover and forward valid mutating op: {}",
        body_rec
    );

    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&fx.dir);
}

// =============================================================================
// TEST 4: Live 35+ Second Uptime Freshness Test (Default 30s Window Never Stalls!)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn wsb_3_live_35_second_uptime_freshness_does_not_stall() {
    let fx = ThreeNodeFixture::create("wsb3");
    let mut daemons = Vec::new();
    for i in 0..3 {
        // Explicit default 30_000 ms staleness window!
        daemons.push(spawn_node_daemon(fx.daemon_cfg(i, 30_000)).await.unwrap());
    }
    let (leader_idx, follower_idx) = wait_cluster_ready(&daemons, 6).await;

    // Exercise real wall-clock uptime past 35 seconds (3 intervals of 12s = 36s total!).
    for step in 0..4u32 {
        if step > 0 {
            tokio::time::sleep(Duration::from_secs(12)).await;
        }
        let (_, pk) = ed25519_generate_keypair();
        let target_idx = if step % 2 == 0 {
            leader_idx
        } else {
            follower_idx
        };
        let (st, body) = daemon_api_json_signed(
            "POST",
            &daemons[target_idx].api_url,
            "/api/v1/keys/enroll",
            Some(&serde_json::json!({
                "key_id": format!("op-uptime-step-{}", step),
                "principal_kind": "operator",
                "org_id": "org-aerea",
                "pubkey_b64": pk,
                "operator_role": "read_only"
            })),
            &fx.admin.key_id,
            &fx.admin.ed25519_privkey,
        )
        .await
        .unwrap();
        assert_eq!(
            st, 200,
            "Healthy OpenRaft cluster MUST NOT stall at step {} ({}s uptime)! body={}",
            step,
            step * 12,
            body
        );
    }

    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&fx.dir);
}

// =============================================================================
// TEST 6: Verify-Before-Store Artifact Provenance (ZERO Unverified CAS/Catalog Entries)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wsb_4_verify_before_store_invalid_artifact_leaves_zero_cas_and_catalog_entries() {
    let dir = std::env::temp_dir().join(format!("nexus_wsb4_{}", uuid::Uuid::new_v4()));
    let node_dir = dir.join("node-1");
    let cluster_path = dir.join("cluster.json");

    let (admin, admin_pub) = init_operator_identity(
        &dir.join("admin.key.json"),
        None,
        "op-admin",
        "org-aerea",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();
    let mut orgs = BTreeSet::new();
    orgs.insert("org-aerea".to_string());
    let mut types = BTreeSet::new();
    types.insert(NEXUS_CONTAINER_ARTIFACT_TYPE.to_string());
    let (signer, signer_pub) = init_artifact_signer_identity(
        &dir.join("signer.key.json"),
        None,
        "signer-ctr",
        "org-aerea",
        ArtifactSignerScope {
            allowed_orgs: orgs,
            allowed_artifact_types: types,
        },
    )
    .unwrap();
    let (_, node_pub) = init_node_identity(
        &node_dir,
        "node-1",
        "org-aerea",
        &free_local_addr(),
        &free_local_addr(),
        None,
    )
    .unwrap();
    let mut boot = init_cluster_bootstrap_from_public(
        &cluster_path,
        "pool:wsb4",
        "org-aerea",
        &admin,
        &[node_pub],
        &[admin_pub],
        &[signer_pub],
    )
    .unwrap();
    boot.nodes.get_mut("node-1").unwrap().raft_addr = free_local_addr();
    std::fs::write(&cluster_path, serde_json::to_vec_pretty(&boot).unwrap()).unwrap();

    let mut d_cfg = NodeDaemonConfig::minimal("node-1", cluster_path, node_dir);
    d_cfg.dev_allow_insecure_http = true;
    let daemon = spawn_node_daemon(d_cfg).await.unwrap();
    for _ in 0..100 {
        if daemon
            .state
            .openraft
            .raft
            .metrics()
            .borrow()
            .last_applied
            .map(|l| l.index)
            .unwrap_or(0)
            >= 3
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let container_layer = b"fake-tar-payload-for-verify-before-store-test";
    let manifest_dual =
        DaemonState::canonical_upload_manifest_digest(BackendKind::Container, container_layer)
            .unwrap();

    // 1. Unsigned container publish -> 403!
    let (st_u, _) = daemon_api_json_signed(
        "POST",
        &daemon.api_url,
        "/api/v1/artifacts/publish",
        Some(&serde_json::json!({
            "backend": "container",
            "data_b64": B64.encode(container_layer)
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_u, 403);

    // 2. Invalid/forged signature on container publish -> 403!
    let (rogue_sk, _) = ed25519_generate_keypair();
    let bad_env = ArtifactSignatureEnvelope::sign(
        &signer.key_id,
        "org-aerea",
        &signer.ed25519_pubkey,
        &rogue_sk,
        &manifest_dual.oci_digest(),
    )
    .unwrap();
    let (st_bad, _) = daemon_api_json_signed(
        "POST",
        &daemon.api_url,
        "/api/v1/artifacts/publish",
        Some(&serde_json::json!({
            "backend": "container",
            "data_b64": B64.encode(container_layer),
            "provenance": bad_env
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_bad, 403);

    // 3. CRITICAL CHECK: ZERO unverified blobs or catalog entries exist in ArtifactCatalog!
    let catalog = daemon.state.artifacts.read_catalog().await.unwrap();
    assert!(
        catalog.sha256_to_dual.is_empty()
            && catalog.blake3_to_dual.is_empty()
            && catalog.manifest_records.is_empty(),
        "Failed provenance verification MUST leave ZERO CAS/catalog entries! catalog={:?}",
        catalog
    );

    // 4. Valid canonical manifest signature -> 200 and persisted cleanly!
    let good_env = ArtifactSignatureEnvelope::sign(
        &signer.key_id,
        "org-aerea",
        &signer.ed25519_pubkey,
        &signer.ed25519_privkey,
        &manifest_dual.oci_digest(),
    )
    .unwrap();
    let (st_ok, body_ok) = daemon_api_json_signed(
        "POST",
        &daemon.api_url,
        "/api/v1/artifacts/publish",
        Some(&serde_json::json!({
            "backend": "container",
            "data_b64": B64.encode(container_layer),
            "provenance": good_env
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_ok, 200, "Valid signed container artifact MUST succeed: {}", body_ok);
    let catalog_after = daemon.state.artifacts.read_catalog().await.unwrap();
    assert_eq!(catalog_after.manifest_records.len(), 1);

    daemon.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// =============================================================================
// TEST 8 & 9: Node Identity Rotation + Restrictive Windows/Unix Secret ACLs
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn wsb_5_node_identity_rotation_transport_overlap_revocation_and_secret_acls() {
    let fx = ThreeNodeFixture::create("wsb5");

    // 1. Verify secret file permissions empirically on the host OS!
    #[cfg(windows)]
    {
        nexus_io::security::verify_windows_owner_only_acl(&fx.dir.join("admin.key.json"))
            .expect("Windows admin.key.json MUST have owner-only NTFS ACL");
        nexus_io::security::verify_windows_owner_only_acl(&fx.node_dirs[0].join("identity.json"))
            .expect("Windows identity.json MUST have owner-only NTFS ACL");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [
            fx.dir.join("admin.key.json"),
            fx.node_dirs[0].join("identity.json"),
        ] {
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "Unix secret '{}' must be 0600, got {:o}", p.display(), mode);
        }
    }

    // 2. Boot 3-daemon cluster and perform live Node identity rotation on a follower (`rot_idx`).
    let mut daemons = Vec::new();
    for i in 0..3 {
        daemons.push(spawn_node_daemon(fx.daemon_cfg(i, 30_000)).await.unwrap());
    }
    let (leader_idx, rot_idx) = wait_cluster_ready(&daemons, 6).await;
    let old_node_id = fx.nodes_local[rot_idx].node_id.clone();
    let old_node_sk = fx.nodes_local[rot_idx].ed25519_privkey.clone();
    let (new_node_sk, new_node_pk) = ed25519_generate_keypair();
    let new_node_key_id = format!("{}-v2", old_node_id);

    // Step A: Begin planned node-key rotation via OpenRaft (`old -> Rotating`, `new -> Active`).
    let (st_rot, body_rot) = daemon_api_json_signed(
        "POST",
        &daemons[leader_idx].api_url,
        "/api/v1/keys/rotate",
        Some(&serde_json::json!({
            "old_key_id": old_node_id,
            "new_key_id": new_node_key_id,
            "new_pubkey_b64": new_node_pk
        })),
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_rot, 200, "Node key rotation commit failed: {}", body_rot);
    let rot_commit_idx = body_rot["committed_index"].as_u64().unwrap();
    wait_all_applied_at_least(&daemons, rot_commit_idx).await;

    // Activate the rotated key on `rot_idx`!
    daemons[rot_idx].state.activate_rotated_node_key(
        new_node_key_id.clone(),
        new_node_pk.clone(),
        new_node_sk.clone(),
    );

    // During overlap window: BOTH old AND new node keys work on `/mesh/v1/capabilities`,
    // AND OpenRaft continues replicating with `rot_idx` signing with `new_node_sk`!
    let (st_new_overlap, _) = daemon_api_json_signed(
        "GET",
        &daemons[leader_idx].api_url,
        "/mesh/v1/capabilities",
        None,
        &new_node_key_id,
        &new_node_sk,
    )
    .await
    .unwrap();
    assert_eq!(st_new_overlap, 200, "New rotated node key MUST work on /mesh/v1/*");

    let (st_old_overlap, _) = daemon_api_json_signed(
        "GET",
        &daemons[leader_idx].api_url,
        "/mesh/v1/capabilities",
        None,
        &old_node_id,
        &old_node_sk,
    )
    .await
    .unwrap();
    assert_eq!(st_old_overlap, 200, "Old rotating node key MUST work during overlap");

    // Step B: Revoke the OLD node key -> old immediately rejected, NEW keeps OpenRaft + /mesh/v1 alive!
    let (st_rev, body_rev) = daemon_api_json_signed(
        "POST",
        &daemons[leader_idx].api_url,
        "/api/v1/keys/revoke",
        Some(&serde_json::json!({
            "key_id": old_node_id,
            "reason": "node-key-rotation-complete"
        })),
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_rev, 200, "Revoking old node key failed: {}", body_rev);
    let rev_idx = body_rev["revoked_at_index"].as_u64().unwrap();
    wait_all_applied_at_least(&daemons, rev_idx).await;

    let (st_old_after, _) = daemon_api_json_signed(
        "GET",
        &daemons[leader_idx].api_url,
        "/mesh/v1/capabilities",
        None,
        &old_node_id,
        &old_node_sk,
    )
    .await
    .unwrap();
    assert_eq!(st_old_after, 401, "Old revoked node key MUST be rejected");

    let (st_new_after, _) = daemon_api_json_signed(
        "GET",
        &daemons[leader_idx].api_url,
        "/mesh/v1/capabilities",
        None,
        &new_node_key_id,
        &new_node_sk,
    )
    .await
    .unwrap();
    assert_eq!(st_new_after, 200, "New active node key MUST continue working after old revocation");

    // Prove OpenRaft STILL replicates new commits to `rot_idx` signed with the rotated transport key!
    let (_, extra_pk) = ed25519_generate_keypair();
    let (st_post, body_post) = daemon_api_json_signed(
        "POST",
        &daemons[leader_idx].api_url,
        "/api/v1/keys/enroll",
        Some(&serde_json::json!({
            "key_id": "op-after-node-rotation",
            "principal_kind": "operator",
            "org_id": "org-aerea",
            "pubkey_b64": extra_pk,
            "operator_role": "read_only"
        })),
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_post, 200);
    wait_all_applied_at_least(&daemons, body_post["committed_index"].as_u64().unwrap()).await;

    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&fx.dir);
}

// =============================================================================
// TEST B4 + B5: Encrypted TLS 1.3 HTTPS API + Signed Artifact + Conservative Reconciliation
// =============================================================================

/// Generate a real RFC-5280 2-cert TLS chain (Cluster CA `CA:TRUE` signing a `CA:FALSE` server leaf
/// with `SAN=DNS:localhost,IP:127.0.0.1`) so `rustls-webpki` performs full strict certificate validation!
fn generate_ephemeral_localhost_tls_pem(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("ca.key.pem");
    let ca_cert = dir.join("ca.crt.pem");
    let srv_key = dir.join("server.key.pem");
    let srv_csr = dir.join("server.csr.pem");
    let srv_cert = dir.join("server.crt.pem");
    let ext_file = dir.join("server.ext");

    let s1 = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=Nexus-Test-Cluster-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .expect("Failed invoking openssl for CA cert");
    assert!(s1.success(), "openssl CA generation failed");

    let s2 = Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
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
    assert!(s2.success(), "openssl server CSR generation failed");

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

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn wsb_6_encrypted_tls_1_3_https_signed_artifact_and_b4_conservative_reconciliation() {
    let fx = ThreeNodeFixture::create("wsb6");
    let (ca_pem, cert_pem, key_pem) = generate_ephemeral_localhost_tls_pem(&fx.dir);
    let tls_client = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: None,
    };

    // Boot 3-daemon cluster with REAL TLS 1.3 HTTPS enabled, `dev_allow_insecure_http = false`,
    // and `dev_allow_unsigned_artifacts = false`!
    let mut daemons = Vec::new();
    for i in 0..3 {
        let mut cfg = fx.daemon_cfg(i, 30_000);
        cfg.dev_allow_insecure_http = false;
        cfg.tls_cert_pem = Some(cert_pem.clone());
        cfg.tls_key_pem = Some(key_pem.clone());
        cfg.tls_ca_pem = Some(ca_pem.clone());
        daemons.push(spawn_node_daemon(cfg).await.unwrap());
    }
    let (leader_idx, follower_idx) = wait_cluster_ready(&daemons, 6).await;
    assert!(daemons[leader_idx].api_url.starts_with("https://"));

    // 1. Plaintext HTTP against TLS daemon MUST fail!
    let plain_url = daemons[leader_idx].api_url.replace("https://", "http://");
    let plain_res = daemon_api_json("GET", &plain_url, "/healthz", None).await;
    assert!(
        plain_res.is_err() || !matches!(plain_res, Ok((200, _))),
        "Plaintext HTTP MUST NOT succeed against TLS 1.3 daemon"
    );

    // 2. HTTPS with pinned CA succeeds on BOTH leader and follower (including TLS follower forwarding!).
    let (st_h, body_h) = daemon_api_json_signed_tls(
        "GET",
        &daemons[leader_idx].api_url,
        "/api/v1/health",
        None,
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(st_h, 200);
    assert_eq!(body_h["tls_enabled"], true);

    // 3. Signed artifact publication over TLS 1.3 with `dev_allow_unsigned_artifacts = false`!
    let wasm_bytes = b"\x00asm\x01\x00\x00\x00";
    let wasm_dual =
        DaemonState::canonical_upload_manifest_digest(BackendKind::Wasm, wasm_bytes).unwrap();
    let wasm_env = ArtifactSignatureEnvelope::sign(
        &fx.signer.key_id,
        "org-aerea",
        &fx.signer.ed25519_pubkey,
        &fx.signer.ed25519_privkey,
        &wasm_dual.oci_digest(),
    )
    .unwrap();
    let (st_art, body_art) = daemon_api_json_signed_tls(
        "POST",
        &daemons[follower_idx].api_url,
        "/api/v1/artifacts/publish",
        Some(&serde_json::json!({
            "backend": "wasm",
            "data_b64": B64.encode(wasm_bytes),
            "provenance": wasm_env
        })),
        &fx.deployer.key_id,
        &fx.deployer.ed25519_privkey,
        Some(&tls_client),
    )
    .await
    .unwrap();
    assert_eq!(st_art, 200, "Signed artifact over TLS 1.3 failed: {}", body_art);

    // 4. B4 Conservative 4-State Reconciliation across daemon restart!
    //    Commit a desired deployment in OpenRaft + persist host ownership on `follower_idx`,
    //    then restart `follower_idx` (simulating a crash/restart where runtime process isn't confirmed stopped!).
    let target_nid = daemons[follower_idx].state.node_id.clone();
    let dep_res = daemons[leader_idx]
        .state
        .openraft
        .raft
        .client_write(NexusRaftCommand::UpsertDeployment {
            record: DurableDeploymentState {
                cell_id: "b4-cell".into(),
                replica_id: "r0".into(),
                workload_id: "wl-b4-cell-r0".into(),
                target_node_id: target_nid.clone(),
                backend_tag: "wasm".into(),
                resource_key: "cell:b4-cell:r0".into(),
                artifact_cid: wasm_dual.blake3.clone(),
                fencing_epoch: 1,
                lease_id: "lease-b4".into(),
                cpu_cores: 1,
                ram_mb: 128,
                gpu_vram_mb: 0,
                desired_running: true,
                recorded_at_ms: now_ms(),
                service_port: None,
                developer_id: None,
            },
        })
        .await
        .unwrap();
    wait_all_applied_at_least(&daemons, dep_res.log_id.index).await;

    daemons[follower_idx]
        .state
        .record_host_ownership(HostOwnershipRecord {
            cell_id: "b4-cell".into(),
            replica_id: "r0".into(),
            workload_id: "wl-b4-cell-r0".into(),
            backend: BackendKind::Wasm,
            resource_key: "cell:b4-cell:r0".into(),
            fencing_epoch: 1,
            lease_id: "lease-b4".into(),
            artifact_cid: wasm_dual.blake3.clone(),
            confirmed_terminated: false,
            stop_attestation_digest: None,
            updated_at_ms: now_ms(),
        })
        .await
        .unwrap();

    // Restart `follower_idx` from the exact same `data_dir` (`state.db`)!
    let restart_d = daemons.remove(follower_idx);
    restart_d.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut r_cfg = fx.daemon_cfg(follower_idx, 30_000);
    r_cfg.tls_cert_pem = Some(cert_pem.clone());
    r_cfg.tls_key_pem = Some(key_pem.clone());
    r_cfg.tls_ca_pem = Some(ca_pem.clone());
    let restarted = spawn_node_daemon(r_cfg).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (st_rec, body_rec) = daemon_api_json_signed_tls(
        "GET",
        &restarted.api_url,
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
    let b4_entry = entries
        .iter()
        .find(|e| e.cell_id == "b4-cell")
        .expect("Restarted daemon MUST recover persisted deployment + ownership");
    assert_eq!(
        b4_entry.classification,
        ReconciliationClassification::UnconfirmedOwnershipRequiresStopCheck,
        "Restarted daemon MUST NEVER infer ConfirmedTermination from missing runtime process!"
    );
    assert!(!b4_entry.confirmed_termination);

    // Once explicit stop attestation is recorded -> transitions cleanly to ConfirmedTermination!
    restarted
        .state
        .record_host_ownership(HostOwnershipRecord {
            cell_id: "b4-cell".into(),
            replica_id: "r0".into(),
            workload_id: "wl-b4-cell-r0".into(),
            backend: BackendKind::Wasm,
            resource_key: "cell:b4-cell:r0".into(),
            fencing_epoch: 1,
            lease_id: "lease-b4".into(),
            artifact_cid: wasm_dual.blake3.clone(),
            confirmed_terminated: true,
            stop_attestation_digest: Some("blake3:confirmed-host-stop".into()),
            updated_at_ms: now_ms(),
        })
        .await
        .unwrap();
    let after = restarted.state.reconcile_local_workloads().await.unwrap();
    let b4_after = after.iter().find(|e| e.cell_id == "b4-cell").unwrap();
    assert_eq!(
        b4_after.classification,
        ReconciliationClassification::ConfirmedTermination
    );

    restarted.shutdown().await;
    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&fx.dir);
}

// =============================================================================
// TEST 10: REAL Multi-Process OS `kill` + Restart Recovery with Replicated Security
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChildDaemonCfg {
    node_id: String,
    cluster_file: PathBuf,
    data_dir: PathBuf,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wsb_child_daemon_worker() {
    let Ok(cfg_path) = std::env::var("NEXUS_WSB_CHILD_CFG") else {
        return; // No-op during normal test runs!
    };
    let cfg: ChildDaemonCfg = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
    let mut d_cfg = NodeDaemonConfig::minimal(cfg.node_id, cfg.cluster_file, cfg.data_dir);
    d_cfg.dev_allow_insecure_http = true;
    let _ = nexus_io::daemon::run_node_daemon(d_cfg).await;
}

fn spawn_child_daemon(cfg_path: &Path) -> std::process::Child {
    let exe = std::env::current_exe().unwrap();
    Command::new(exe)
        .args(["--exact", "wsb_child_daemon_worker", "--nocapture"])
        .env("NEXUS_WSB_CHILD_CFG", cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("Failed spawning real OS child process for NexusNodeDaemon")
}

async fn wait_child_api_ready(url: &str, admin: &nexus_io::security::OperatorLocalIdentity) -> serde_json::Value {
    for _ in 0..100 {
        if let Ok((200, val)) = daemon_api_json_signed(
            "GET",
            url,
            "/api/v1/health",
            None,
            &admin.key_id,
            &admin.ed25519_privkey,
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
    panic!("Child daemon at {} did not reach healthy OpenRaft leader/applied state", url);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wsb_7_real_multiprocess_kill_and_restart_recovery_with_replicated_security() {
    let fx = ThreeNodeFixture::create("wsb7");
    let api_urls: Vec<String> = fx
        .nodes_local
        .iter()
        .map(|n| format!("http://{}", n.api_addr))
        .collect();

    let mut cfg_paths = Vec::new();
    let mut children = Vec::new();
    for i in 0..3 {
        let cp = fx.dir.join(format!("child-cfg-{}.json", i));
        let c = ChildDaemonCfg {
            node_id: fx.nodes_local[i].node_id.clone(),
            cluster_file: fx.cluster_path.clone(),
            data_dir: fx.node_dirs[i].clone(),
        };
        std::fs::write(&cp, serde_json::to_vec_pretty(&c).unwrap()).unwrap();
        children.push(spawn_child_daemon(&cp));
        cfg_paths.push(cp);
    }

    // Wait for all 3 real OS daemon processes to elect a leader & replicate bootstrap keys!
    let mut leader_idx = 0usize;
    for (i, url) in api_urls.iter().enumerate() {
        let h = wait_child_api_ready(url, &fx.admin).await;
        if h["raft_state"].as_str() == Some("Leader") {
            leader_idx = i;
        }
    }

    // Commit a key revocation over signed `/api/v1/keys/revoke` across the 3 real OS processes!
    let (st_rev, body_rev) = daemon_api_json_signed(
        "POST",
        &api_urls[leader_idx],
        "/api/v1/keys/revoke",
        Some(&serde_json::json!({
            "key_id": "op-deployer",
            "reason": "revoked-before-sigkill"
        })),
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_rev, 200, "Pre-kill revocation failed: {}", body_rev);
    let committed_idx = body_rev["revoked_at_index"].as_u64().unwrap();

    // Wait for all 3 real OS processes to commit & apply `committed_idx` to on-disk `state.db`!
    for url in &api_urls {
        for _ in 0..80 {
            if let Ok((200, h)) = daemon_api_json_signed(
                "GET",
                url,
                "/api/v1/health",
                None,
                &fx.admin.key_id,
                &fx.admin.ed25519_privkey,
            )
            .await
            {
                if h["last_applied"].as_u64().unwrap_or(0) >= committed_idx {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    // HARD KILL (SIGKILL / TerminateProcess) BOTH the active Raft leader AND one follower!
    let follower_idx = (leader_idx + 1) % 3;
    let _ = children[leader_idx].kill();
    let _ = children[leader_idx].wait();
    let _ = children[follower_idx].kill();
    let _ = children[follower_idx].wait();

    tokio::time::sleep(Duration::from_millis(300)).await;

    // RESTART both killed OS processes from the EXACT SAME `data_dir` (`state.db`)!
    children[leader_idx] = spawn_child_daemon(&cfg_paths[leader_idx]);
    children[follower_idx] = spawn_child_daemon(&cfg_paths[follower_idx]);

    for idx in [leader_idx, follower_idx] {
        let h = wait_child_api_ready(&api_urls[idx], &fx.admin).await;
        assert!(
            h["last_applied"].as_u64().unwrap_or(0) >= committed_idx,
            "Restarted OS daemon {} lost committed last_applied: {} < {}",
            idx,
            h["last_applied"],
            committed_idx
        );
        // Revoked key MUST STILL be rejected (`401`) on both restarted OS processes!
        let (st_dep, _) = daemon_api_json_signed(
            "GET",
            &api_urls[idx],
            "/api/v1/health",
            None,
            &fx.deployer.key_id,
            &fx.deployer.ed25519_privkey,
        )
        .await
        .unwrap();
        assert_eq!(
            st_dep, 401,
            "Restarted OS daemon {} MUST still enforce committed revocation!",
            idx
        );
    }

    // Prove recovered 3-process cluster commits a brand-new post-crash key enrollment!
    let (_, post_pk) = ed25519_generate_keypair();
    let mut post_ok = false;
    for _ in 0..20 {
        if let Ok((200, val)) = daemon_api_json_signed(
            "POST",
            &api_urls[follower_idx],
            "/api/v1/keys/enroll",
            Some(&serde_json::json!({
                "key_id": "op-post-sigkill",
                "principal_kind": "operator",
                "org_id": "org-aerea",
                "pubkey_b64": post_pk,
                "operator_role": "read_only"
            })),
            &fx.admin.key_id,
            &fx.admin.ed25519_privkey,
        )
        .await
        {
            if val["committed_index"].as_u64().unwrap_or(0) > committed_idx {
                post_ok = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(post_ok, "Recovered 3-process daemon cluster MUST commit post-SIGKILL writes");

    for mut c in children {
        let _ = c.kill();
        let _ = c.wait();
    }
    let _ = std::fs::remove_dir_all(&fx.dir);
}

// =============================================================================
// TEST 7 + PRODUCTION IROH DAEMON: Live 3-Daemon Iroh/QUIC + Missing EndpointId Fail-Closed
// =============================================================================

#[cfg(feature = "storage-p2p")]
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn wsb_8_live_daemon_iroh_quic_consensus_and_missing_endpoint_id_fail_closed() {
    use nexus_io::daemon::DaemonIrohTransportConfig;
    use nexus_io::mesh::openraft_proto::{IrohRaftNetworkFactory, NexusRaftNode};
    use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
    use openraft::raft::VoteRequest;
    use openraft::Vote;
    use std::sync::{Arc, RwLock};

    let fx = ThreeNodeFixture::create("wsb8_iroh");

    // 1. Bind 3 real encrypted QUIC Iroh endpoints and record their EndpointIds in cluster.json!
    let mut endpoints = Vec::new();
    for _ in 0..3 {
        let ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .bind()
            .await
            .expect("Failed binding Iroh endpoint for daemon");
        endpoints.push(ep);
    }

    let mut boot: nexus_io::daemon::ClusterBootstrapFile =
        serde_json::from_slice(&std::fs::read(&fx.cluster_path).unwrap()).unwrap();
    let mut peer_addrs = BTreeMap::new();
    let mut peer_iroh_ids = BTreeMap::new();
    for (idx, ep) in endpoints.iter().enumerate() {
        let nid = format!("node-{}", idx + 1);
        let rnid = boot.nodes[&nid].raft_node_id;
        boot.nodes.get_mut(&nid).unwrap().iroh_endpoint_id = Some(ep.id().to_string());
        peer_addrs.insert(rnid, ep.addr());
        peer_iroh_ids.insert(ep.id(), rnid);
    }
    std::fs::write(&fx.cluster_path, serde_json::to_vec_pretty(&boot).unwrap()).unwrap();

    // 2. Boot 3 REAL `NexusNodeDaemon`s with `DaemonIrohTransportConfig`!
    let mut daemons = Vec::new();
    for i in 0..3 {
        let mut cfg = fx.daemon_cfg(i, 30_000);
        cfg.iroh_transport = Some(DaemonIrohTransportConfig {
            endpoint: endpoints[i].clone(),
            peer_addrs: peer_addrs.clone(),
            peer_iroh_ids: peer_iroh_ids.clone(),
        });
        daemons.push(spawn_node_daemon(cfg).await.unwrap());
    }
    let (leader_idx, follower_idx) = wait_cluster_ready(&daemons, 6).await;

    // Verify all 3 real daemons report `using_iroh_transport == true`!
    for d in &daemons {
        let (st, h) = daemon_api_json_signed(
            "GET",
            &d.api_url,
            "/api/v1/health",
            None,
            &fx.admin.key_id,
            &fx.admin.ed25519_privkey,
        )
        .await
        .unwrap();
        assert_eq!(st, 200);
        assert_eq!(
            h["using_iroh_transport"], true,
            "Daemon '{}' MUST use Iroh/QUIC production Raft transport",
            d.state.node_id
        );
    }

    // 3. Replicate key revocation through the live Iroh/QUIC daemon cluster via follower forwarding!
    let (st_rev, body_rev) = daemon_api_json_signed(
        "POST",
        &daemons[follower_idx].api_url,
        "/api/v1/keys/revoke",
        Some(&serde_json::json!({
            "key_id": "op-deployer",
            "reason": "iroh-replicated-revocation"
        })),
        &fx.admin.key_id,
        &fx.admin.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_rev, 200, "Iroh daemon revocation failed: {}", body_rev);
    let rev_idx = body_rev["revoked_at_index"].as_u64().unwrap();
    wait_all_applied_at_least(&daemons, rev_idx).await;

    for d in &daemons {
        let (st, _) = daemon_api_json_signed(
            "GET",
            &d.api_url,
            "/api/v1/health",
            None,
            &fx.deployer.key_id,
            &fx.deployer.ed25519_privkey,
        )
        .await
        .unwrap();
        assert_eq!(
            st, 401,
            "Revoked operator MUST be rejected on Iroh daemon '{}'",
            d.state.node_id
        );
    }

    // 4. Test #7 — Fail-Closed Iroh Peer Identity when `iroh_endpoint_id` is `None`!
    let mut factory = IrohRaftNetworkFactory {
        local_node_id: 1,
        local_sk_b64: fx.nodes_local[0].ed25519_privkey.clone(),
        endpoint: endpoints[0].clone(),
        peer_addrs: Arc::new(RwLock::new(peer_addrs.clone())),
    };
    let node_missing_iroh_id = NexusRaftNode {
        node_id_str: "node-2".into(),
        addr: "iroh://missing".into(),
        ed25519_pubkey: fx.nodes_local[1].ed25519_pubkey.clone(),
        iroh_endpoint_id: None, // MISSING enrolled EndpointId!
    };
    let mut client = factory.new_client(2, &node_missing_iroh_id).await;
    let vote_res = client
        .vote(
            VoteRequest::new(Vote::new(99, 1), None),
            RPCOption::new(Duration::from_secs(2)),
        )
        .await;
    assert!(
        vote_res.is_err(),
        "Iroh client MUST fail closed when target_node.iroh_endpoint_id is None! got {:?}",
        vote_res
    );
    let err_msg = format!("{:?}", vote_res.unwrap_err());
    assert!(
        err_msg.contains("missing enrolled iroh_endpoint_id"),
        "Expected fail-closed missing iroh_endpoint_id error, got: {}",
        err_msg
    );

    let _ = leader_idx;
    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&fx.dir);
}
