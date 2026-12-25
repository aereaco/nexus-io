//! Workstream IO-A Acceptance Suite: Authoritative Capacity & Fencing (`OpenRaftHostGuard`).
//!
//! Proves all six required invariants end-to-end against durable `redb` storage and live
//! multi-node `NexusNodeDaemon` instances:
//! 1. Durable atomic reservations shared across Cells and Compute against one ceiling.
//! 2. Concurrency safety when competing coordinators race for the same host capacity.
//! 3. Monotonic fencing tokens rejecting stale coordinators on reserve, bind, and release.
//! 4. Explicit `Pending` vs `Bound` lifecycle (`Pending` expires on TTL; `Bound` never expires).
//! 5. Crash/restart recovery: prior-boot orphaned `Compute` holds are reclaimed while `Bound`
//!    `Cell` holds survive untouched.
//! 6. Deterministic cleanup on normal exit, cancellation (`Drop`), and live daemon `429`/`409`
//!    enforcement with automatic multi-node failover.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nexus_io::daemon::client::{daemon_api_bytes_signed_tls, daemon_api_json_signed_tls};
use nexus_io::daemon::host_guard::{
    ComputeCapacityLease, ComputeCapacityRequest, HostCapacityError, HostHoldKind, HostHoldState,
    OpenRaftHostGuard, OpenRaftHostHold, SYS_HOST_HOLDS,
};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::mesh::resources::{NodeCapacityCeiling, NodeReservation};
use nexus_io::security::{init_node_identity, init_operator_identity, now_ms, OperatorRole};
use openraft::ServerState;
use redb::Database as RedbDatabase;

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "nexus-{}-{}",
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

fn pick_unique_ports(count: usize) -> Vec<u16> {
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        ports.push(l.local_addr().unwrap().port());
        listeners.push(l);
    }
    drop(listeners);
    ports
}

fn test_ceiling(cpu: u32, ram_mb: u64, vram_mb: u64) -> NodeCapacityCeiling {
    NodeCapacityCeiling {
        max_cpu_cores: cpu,
        max_ram_mb: ram_mb,
        max_gpu_vram_mb: vram_mb,
        max_wasm_slots: 0,
        max_backend_slots: BTreeMap::new(),
    }
}

async fn wait_cluster_ready(daemons: &[SpawnedDaemonHandle], min_keys: usize) -> usize {
    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        let mut leader_idx = None;
        let mut all_synced = true;
        for (i, d) in daemons.iter().enumerate() {
            let m = d.state.openraft.raft.metrics().borrow().clone();
            if m.state == ServerState::Leader && m.millis_since_quorum_ack.is_some() {
                leader_idx = Some(i);
            }
            let keys_ready = d
                .state
                .openraft
                .state_machine
                .read_applied_state()
                .map(|(_, s)| s.key_registry.len() >= min_keys)
                .unwrap_or(false);
            if m.current_leader.is_none() || !keys_ready {
                all_synced = false;
            }
        }
        if let (Some(l_idx), true) = (leader_idx, all_synced) {
            return l_idx;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    panic!("Timed out waiting for OpenRaft cluster to reach quorum & replicate keys");
}

#[tokio::test]
async fn io_a_1_competing_coordinators_atomic_ceiling_and_zero_oversubscription() {
    let dir = TestDir::new("io-a-1");
    let db = Arc::new(RedbDatabase::create(dir.path().join("state.db")).unwrap());
    let guard = Arc::new(OpenRaftHostGuard::new("node-1", db, test_ceiling(2, 128, 1024)).unwrap());

    // 12 competing coordinators simultaneously race for 1 CPU / 64 MB RAM / 512 MB VRAM each.
    // Ceiling strictly permits at most 2 concurrent holds!
    let mut handles = Vec::new();
    for i in 0..12usize {
        let g = guard.clone();
        handles.push(tokio::spawn(async move {
            ComputeCapacityLease::acquire_and_bind(
                g,
                ComputeCapacityRequest {
                    workload_id: format!("wl-race-{}", i),
                    resource_key: format!("compute:race:{}", i),
                    coordinator_id: format!("coord-{}", i % 4),
                    fencing_epoch: 1,
                    op_id: format!("op-race-{}", i),
                    requested: NodeReservation {
                        cpu_cores: 1,
                        ram_mb: 64,
                        gpu_vram_mb: 512,
                        wasm_slots: 0,
                        backend_slots: BTreeMap::new(),
                    },
                    pending_ttl_ms: 30_000,
                },
            )
            .await
        }));
    }

    let mut winners = Vec::new();
    let mut capacity_denials = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(lease) => winners.push(lease),
            Err(HostCapacityError::CapacityExceeded(_)) => capacity_denials += 1,
            Err(other) => panic!("Unexpected error under contention: {}", other),
        }
    }

    assert_eq!(winners.len(), 2, "Exactly 2 competing coordinators must fit in ceiling");
    assert_eq!(capacity_denials, 10, "Remaining 10 coordinators must get CapacityExceeded");

    let reserved = guard.reserved_capacity_now().await.unwrap();
    assert_eq!(reserved.cpu_cores, 2);
    assert_eq!(reserved.ram_mb, 128);
    assert_eq!(reserved.gpu_vram_mb, 1024);

    // Release 1 winner -> exactly 1 new coordinator can now acquire capacity!
    let released = winners.pop().unwrap().release().await.unwrap();
    assert!(released);

    let replacement = ComputeCapacityLease::acquire_and_bind(
        guard.clone(),
        ComputeCapacityRequest {
            workload_id: "wl-replacement".into(),
            resource_key: "compute:replacement".into(),
            coordinator_id: "coord-9".into(),
            fencing_epoch: 2,
            op_id: "op-replacement".into(),
            requested: NodeReservation {
                cpu_cores: 1,
                ram_mb: 64,
                gpu_vram_mb: 512,
                wasm_slots: 0,
                backend_slots: BTreeMap::new(),
            },
            pending_ttl_ms: 30_000,
        },
    )
    .await
    .expect("Freed capacity must be immediately reusable");

    assert!(replacement.release().await.unwrap());
    for w in winners {
        assert!(w.release().await.unwrap());
    }
    let after = guard.reserved_capacity_now().await.unwrap();
    assert_eq!(after.cpu_cores, 0);
    assert_eq!(after.ram_mb, 0);
    assert_eq!(after.gpu_vram_mb, 0);
}

#[tokio::test]
async fn io_a_2_fencing_rejects_stale_coordinators_on_reserve_bind_and_release() {
    let dir = TestDir::new("io-a-2");
    let db = Arc::new(RedbDatabase::create(dir.path().join("state.db")).unwrap());
    let guard = Arc::new(OpenRaftHostGuard::new("node-1", db, test_ceiling(4, 512, 2048)).unwrap());

    let lease_a = ComputeCapacityLease::acquire_and_bind(
        guard.clone(),
        ComputeCapacityRequest {
            workload_id: "wl-shared".into(),
            resource_key: "compute:gpu:shared".into(),
            coordinator_id: "coord-a".into(),
            fencing_epoch: 5,
            op_id: "op-a-e5".into(),
            requested: NodeReservation {
                cpu_cores: 1,
                ram_mb: 64,
                gpu_vram_mb: 512,
                wasm_slots: 0,
                backend_slots: BTreeMap::new(),
            },
            pending_ttl_ms: 30_000,
        },
    )
    .await
    .unwrap();

    // Stale Coordinator B (epoch 4) must be rejected on reserve, bind, and release!
    let err_res = guard
        .reserve_compute_capacity(ComputeCapacityRequest {
            workload_id: "wl-stale".into(),
            resource_key: "compute:gpu:shared".into(),
            coordinator_id: "coord-b".into(),
            fencing_epoch: 4,
            op_id: "op-b-e4".into(),
            requested: NodeReservation {
                cpu_cores: 1,
                ram_mb: 64,
                gpu_vram_mb: 0,
                wasm_slots: 0,
                backend_slots: BTreeMap::new(),
            },
            pending_ttl_ms: 30_000,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_res, HostCapacityError::StaleFence(_)), "got: {}", err_res);

    let err_bind = guard
        .bind_compute_capacity("wl-shared", "compute:gpu:shared", "coord-b", 4)
        .await
        .unwrap_err();
    assert!(matches!(err_bind, HostCapacityError::StaleFence(_)), "got: {}", err_bind);

    let err_rel_stale = guard
        .release_compute_capacity("wl-shared", "coord-b", 4)
        .await
        .unwrap_err();
    assert!(
        matches!(err_rel_stale, HostCapacityError::StaleFence(_)),
        "got: {}",
        err_rel_stale
    );

    // Non-owner coordinator at SAME epoch 5 also cannot steal release!
    let err_rel_other = guard
        .release_compute_capacity("wl-shared", "coord-c", 5)
        .await
        .unwrap_err();
    assert!(
        matches!(err_rel_other, HostCapacityError::StaleFence(_)),
        "got: {}",
        err_rel_other
    );

    // Owner Coordinator A releases cleanly.
    assert!(lease_a.release().await.unwrap());
    assert_eq!(guard.reserved_capacity_now().await.unwrap().cpu_cores, 0);
}

#[tokio::test]
async fn io_a_3_pending_ttl_expires_but_bound_running_workload_never_expires() {
    let dir = TestDir::new("io-a-3");
    let db = Arc::new(RedbDatabase::create(dir.path().join("state.db")).unwrap());
    let guard = Arc::new(OpenRaftHostGuard::new("node-1", db, test_ceiling(2, 256, 0)).unwrap());

    // 1. Abandoned Pending hold with short 40ms TTL (never bound).
    let pending_hold = guard
        .reserve_compute_capacity(ComputeCapacityRequest {
            workload_id: "wl-abandoned-pending".into(),
            resource_key: "compute:pending".into(),
            coordinator_id: "coord-1".into(),
            fencing_epoch: 1,
            op_id: "op-pend".into(),
            requested: NodeReservation {
                cpu_cores: 1,
                ram_mb: 128,
                gpu_vram_mb: 0,
                wasm_slots: 0,
                backend_slots: BTreeMap::new(),
            },
            pending_ttl_ms: 40,
        })
        .await
        .unwrap();
    assert_eq!(pending_hold.state, HostHoldState::Pending);
    assert!(!pending_hold.is_bound());
    assert!(pending_hold.expires_at_ms.is_some());

    // 2. Active Bound workload with same short 40ms pending TTL, immediately promoted to Bound.
    let bound_lease = ComputeCapacityLease::acquire_pending(
        guard.clone(),
        ComputeCapacityRequest {
            workload_id: "wl-running-bound".into(),
            resource_key: "compute:running".into(),
            coordinator_id: "coord-2".into(),
            fencing_epoch: 1,
            op_id: "op-bound".into(),
            requested: NodeReservation {
                cpu_cores: 1,
                ram_mb: 128,
                gpu_vram_mb: 0,
                wasm_slots: 0,
                backend_slots: BTreeMap::new(),
            },
            pending_ttl_ms: 40,
        },
    )
    .await
    .unwrap();
    let bound_hold = bound_lease.bind().await.unwrap();
    assert_eq!(bound_hold.state, HostHoldState::Bound);
    assert!(bound_hold.is_bound());
    assert!(bound_hold.expires_at_ms.is_none(), "Bound holds must clear TTL");

    // Wait past the 40ms TTL window.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Pending hold is automatically ignored/reclaimed, while Bound hold remains untouched!
    let reserved = guard.reserved_capacity_now().await.unwrap();
    assert_eq!(reserved.cpu_cores, 1, "Expired Pending hold must not count; Bound hold must remain");
    assert_eq!(reserved.ram_mb, 128);

    // Attempting to bind the expired Pending hold fails closed.
    let bind_expired = guard
        .bind_compute_capacity("wl-abandoned-pending", "compute:pending", "coord-1", 1)
        .await
        .unwrap_err();
    assert!(matches!(bind_expired, HostCapacityError::Conflict(_)));

    // 2 CPUs still blocked by live Bound hold; 1 CPU immediately claimable.
    let too_big = guard
        .reserve_compute_capacity(ComputeCapacityRequest {
            workload_id: "wl-too-big".into(),
            resource_key: "compute:toobig".into(),
            coordinator_id: "coord-3".into(),
            fencing_epoch: 1,
            op_id: "op-toobig".into(),
            requested: NodeReservation {
                cpu_cores: 2,
                ram_mb: 64,
                gpu_vram_mb: 0,
                wasm_slots: 0,
                backend_slots: BTreeMap::new(),
            },
            pending_ttl_ms: 30_000,
        })
        .await
        .unwrap_err();
    assert!(matches!(too_big, HostCapacityError::CapacityExceeded(_)));

    let fit = ComputeCapacityLease::acquire_and_bind(
        guard.clone(),
        ComputeCapacityRequest {
            workload_id: "wl-fits-reclaimed".into(),
            resource_key: "compute:fits".into(),
            coordinator_id: "coord-3".into(),
            fencing_epoch: 1,
            op_id: "op-fits".into(),
            requested: NodeReservation {
                cpu_cores: 1,
                ram_mb: 128,
                gpu_vram_mb: 0,
                wasm_slots: 0,
                backend_slots: BTreeMap::new(),
            },
            pending_ttl_ms: 30_000,
        },
    )
    .await
    .expect("Slot freed by expired Pending hold must be claimable");

    assert!(fit.release().await.unwrap());
    assert!(bound_lease.release().await.unwrap());
}

#[tokio::test]
async fn io_a_4_crash_recovery_reclaims_orphaned_compute_but_preserves_bound_cells() {
    let dir = TestDir::new("io-a-4");
    let db_path = dir.path().join("state.db");

    // --- Boot #1 ---
    {
        let db1 = Arc::new(RedbDatabase::create(&db_path).unwrap());
        let guard1 = Arc::new(
            OpenRaftHostGuard::new("node-1", db1.clone(), test_ceiling(4, 512, 2048)).unwrap(),
        );

        let cell_hold = OpenRaftHostHold {
            intent_id: "intent-cell-1".into(),
            workload_id: "cell-wl-1".into(),
            cell_id: "erp".into(),
            replica_id: "r0".into(),
            resource_key: "cell:erp:r0".into(),
            fencing_epoch: 3,
            reservation_key: "res-cell-1".into(),
            requested: NodeReservation {
                cpu_cores: 2,
                ram_mb: 256,
                gpu_vram_mb: 512,
                wasm_slots: 1,
                backend_slots: BTreeMap::new(),
            },
            held_at_ms: now_ms(),
            launched: true,
            kind: HostHoldKind::Cell,
            state: HostHoldState::Bound,
            coordinator_id: "node-1".into(),
            process_boot_id: String::new(),
            expires_at_ms: None,
        };
        let wt = db1.begin_write().unwrap();
        {
            let mut tbl = wt.open_table(SYS_HOST_HOLDS).unwrap();
            let bytes = serde_json::to_vec(&cell_hold).unwrap();
            tbl.insert("cell-wl-1", bytes.as_slice()).unwrap();
        }
        wt.commit().unwrap();

        guard1
            .reserve_compute_capacity(ComputeCapacityRequest {
                workload_id: "compute-crashed-1".into(),
                resource_key: "compute:crashed".into(),
                coordinator_id: "coord-1".into(),
                fencing_epoch: 2,
                op_id: "op-crashed-1".into(),
                requested: NodeReservation {
                    cpu_cores: 2,
                    ram_mb: 256,
                    gpu_vram_mb: 1024,
                    wasm_slots: 0,
                    backend_slots: BTreeMap::new(),
                },
                pending_ttl_ms: 30_000,
            })
            .await
            .unwrap();
        guard1
            .bind_compute_capacity("compute-crashed-1", "compute:crashed", "coord-1", 2)
            .await
            .unwrap();

        let before_crash = guard1.reserved_capacity_now().await.unwrap();
        assert_eq!(before_crash.cpu_cores, 4);
        assert_eq!(before_crash.ram_mb, 512);
        assert_eq!(before_crash.gpu_vram_mb, 1536);

        // Simulate hard process crash (SIGKILL): drop guard1 & db1 WITHOUT releasing the Bound
        // compute hold so it remains persisted in `state.db` under Boot #1's `boot_id`!
    }

    // --- Boot #2 (Restart against same durable state.db) ---
    let db2 = Arc::new(RedbDatabase::open(&db_path).unwrap());
    let guard2 =
        Arc::new(OpenRaftHostGuard::new("node-1", db2, test_ceiling(4, 512, 2048)).unwrap());

    let holds = guard2.read_all_holds().await.unwrap();
    assert_eq!(holds.len(), 1, "Only the persistent Bound Cell hold should remain");
    assert_eq!(holds[0].workload_id, "cell-wl-1");
    assert_eq!(holds[0].kind, HostHoldKind::Cell);
    assert!(holds[0].is_bound());

    let after_restart = guard2.reserved_capacity_now().await.unwrap();
    assert_eq!(after_restart.cpu_cores, 2);
    assert_eq!(after_restart.ram_mb, 256);
    assert_eq!(after_restart.gpu_vram_mb, 512);
}

#[tokio::test]
async fn io_a_5_async_cancellation_drop_releases_durable_hold() {
    let dir = TestDir::new("io-a-5");
    let db = Arc::new(RedbDatabase::create(dir.path().join("state.db")).unwrap());
    let guard = Arc::new(OpenRaftHostGuard::new("node-1", db, test_ceiling(2, 256, 0)).unwrap());

    let g = guard.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let _lease = ComputeCapacityLease::acquire_and_bind(
            g,
            ComputeCapacityRequest {
                workload_id: "wl-cancel-me".into(),
                resource_key: "compute:cancel".into(),
                coordinator_id: "coord-1".into(),
                fencing_epoch: 1,
                op_id: "op-cancel".into(),
                requested: NodeReservation {
                    cpu_cores: 2,
                    ram_mb: 256,
                    gpu_vram_mb: 0,
                    wasm_slots: 0,
                    backend_slots: BTreeMap::new(),
                },
                pending_ttl_ms: 30_000,
            },
        )
        .await
        .unwrap();
        let _ = tx.send(());
        futures::future::pending::<()>().await;
    });

    rx.await.unwrap();
    assert_eq!(guard.reserved_capacity_now().await.unwrap().cpu_cores, 2);

    task.abort();
    let _ = task.await;

    let mut freed = false;
    for _ in 0..40 {
        if guard.reserved_capacity_now().await.unwrap().cpu_cores == 0 {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(freed, "Aborted async task's ComputeCapacityLease Drop did not release hold");
}

#[tokio::test]
async fn io_a_6_live_daemon_capacity_429_stale_fence_409_and_multinode_failover() {
    let dir = TestDir::new("io-a-6");
    let ports = pick_unique_ports(4);

    let (admin, admin_pub) = init_operator_identity(
        &dir.path().join("admin.key.json"),
        Some(&dir.path().join("admin.pub.json")),
        "org-io-a",
        "op-admin",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let mut node_ids = Vec::new();
    let mut node_dirs = Vec::new();
    let mut api_urls = Vec::new();
    let mut node_pubs = Vec::new();
    let mut node_identities = Vec::new();

    for i in 0..2 {
        let nid = format!("node-{}", i + 1);
        let ndir = dir.path().join(&nid);
        let mesh_addr = format!("127.0.0.1:{}", ports[i * 2]);
        let api_addr = format!("127.0.0.1:{}", ports[i * 2 + 1]);
        let (nid_priv, npub) = init_node_identity(
            &ndir,
            &nid,
            "org-io-a",
            &mesh_addr,
            &api_addr,
            Some(&dir.path().join(format!("{}.pub.json", nid))),
        )
        .unwrap();
        node_ids.push(nid);
        node_dirs.push(ndir);
        api_urls.push(format!("http://{}", api_addr));
        node_pubs.push(npub);
        node_identities.push(nid_priv);
    }

    let cluster_path = dir.path().join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_path,
        "pool:io-a-test",
        "org-io-a",
        &admin,
        &node_pubs,
        &[admin_pub],
        &[],
    )
    .unwrap();

    let mut cfg1 = NodeDaemonConfig::minimal("node-1", cluster_path.clone(), node_dirs[0].clone());
    cfg1.cpu_cores = 1;
    cfg1.ram_mb = 128;
    cfg1.dev_allow_insecure_http = true;
    cfg1.dev_allow_unsigned_artifacts = true;

    let mut cfg2 = NodeDaemonConfig::minimal("node-2", cluster_path.clone(), node_dirs[1].clone());
    cfg2.cpu_cores = 4;
    cfg2.ram_mb = 512;
    cfg2.dev_allow_insecure_http = true;
    cfg2.dev_allow_unsigned_artifacts = true;

    let daemons = vec![
        spawn_node_daemon(cfg1).await.expect("spawn node-1"),
        spawn_node_daemon(cfg2).await.expect("spawn node-2"),
    ];

    let leader_idx = wait_cluster_ready(&daemons, 3).await;
    let leader_url = api_urls[leader_idx].clone();

    // 1. Saturate node-1's OpenRaftHostGuard (1 CPU / 128 MB RAM).
    let n1_kid = daemons[0].state.current_node_key_id();
    let n1_sk = daemons[0].state.current_privkey();
    let n2_kid = daemons[1].state.current_node_key_id();
    let n2_sk = daemons[1].state.current_privkey();
    let n1_term = daemons[0]
        .state
        .openraft
        .raft
        .metrics()
        .borrow()
        .current_term
        .max(1);
    let n1_sat_lease = ComputeCapacityLease::acquire_and_bind(
        daemons[0].state.host_guard.clone(),
        ComputeCapacityRequest {
            workload_id: "saturate-node-1".into(),
            resource_key: "compute:sat-n1".into(),
            coordinator_id: n1_kid.clone(),
            fencing_epoch: n1_term,
            op_id: "op-sat-n1".into(),
            requested: NodeReservation {
                cpu_cores: 1,
                ram_mb: 128,
                gpu_vram_mb: 0,
                wasm_slots: 0,
                backend_slots: BTreeMap::new(),
            },
            pending_ttl_ms: 30_000,
        },
    )
    .await
    .unwrap();

    // 2. Direct /mesh/v1/compute/run-stage to saturated node-1 must return HTTP 429!
    let (status_429, _, body_429) = daemon_api_bytes_signed_tls(
        "POST",
        &api_urls[0],
        "/mesh/v1/compute/run-stage",
        Some("application/octet-stream"),
        b"hello",
        &[
            ("X-Nexus-Stage-Op".into(), "reverse_bytes".into()),
            ("X-Nexus-Job-Id".into(), "job-cap".into()),
            ("X-Nexus-Stage-Id".into(), "s0".into()),
            ("X-Nexus-Stage-Cpu".into(), "1".into()),
            ("X-Nexus-Stage-Ram".into(), "64".into()),
            ("X-Nexus-Fencing-Epoch".into(), n1_term.to_string()),
        ],
        &n2_kid,
        &n2_sk,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        status_429,
        429,
        "Saturated node-1 must reject compute with 429 Too Many Requests, got {}: {}",
        status_429,
        String::from_utf8_lossy(&body_429)
    );

    // 3. Stale fencing epoch (0 < current_term >= 1) on node-2 must return HTTP 409 Conflict!
    let (status_409, _, body_409) = daemon_api_bytes_signed_tls(
        "POST",
        &api_urls[1],
        "/mesh/v1/compute/run-stage",
        Some("application/octet-stream"),
        b"hello",
        &[
            ("X-Nexus-Stage-Op".into(), "reverse_bytes".into()),
            ("X-Nexus-Job-Id".into(), "job-stale".into()),
            ("X-Nexus-Stage-Id".into(), "s0".into()),
            ("X-Nexus-Stage-Cpu".into(), "1".into()),
            ("X-Nexus-Stage-Ram".into(), "64".into()),
            ("X-Nexus-Fencing-Epoch".into(), "0".into()),
        ],
        &n1_kid,
        &n1_sk,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        status_409,
        409,
        "Stale coordinator epoch must be rejected with 409 Conflict, got {}: {}",
        status_409,
        String::from_utf8_lossy(&body_409)
    );

    // 4. Live DistributedPipeline via leader automatically places onto unsaturated node-2 and succeeds!
    let pipe_req = serde_json::json!({
        "kind": "distributed_pipeline",
        "job_id": "io-a-failover-pipe",
        "input_b64": B64.encode(b"nexus-capacity"),
        "stages": [{
            "stage_id": "s0",
            "operation": "reverse_bytes",
            "hardware": "cpu",
            "min_cpu": 1,
            "min_ram_mb": 64
        }]
    });
    let (status_ok, pipe_resp) = daemon_api_json_signed_tls(
        "POST",
        &leader_url,
        "/api/v1/compute/jobs",
        Some(&pipe_req),
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(status_ok, 200, "Pipeline should succeed on node-2: {}", pipe_resp);
    assert_eq!(pipe_resp["stages"][0]["executed_on"].as_str(), Some("node-2"));
    assert_eq!(
        B64.decode(pipe_resp["output_b64"].as_str().unwrap()).unwrap(),
        b"yticapac-suxen"
    );

    // Release node-1 saturation hold and confirm exact zero residual holds on both nodes!
    assert!(n1_sat_lease.release().await.unwrap());
    assert_eq!(daemons[0].state.host_guard.reserved_capacity_now().await.unwrap().cpu_cores, 0);
    assert_eq!(daemons[1].state.host_guard.reserved_capacity_now().await.unwrap().cpu_cores, 0);

    for d in daemons {
        d.shutdown().await;
    }
}
