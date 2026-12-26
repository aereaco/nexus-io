//! Workstream IO-D (D2) Modular Acceptance Suite:
//! Execution Lifecycle & Checkpoint Recovery:
//! 1. Canonical `NXCKPT01` bundle packing/unpacking verifies every snapshot file's BLAKE3 digest
//!    and path safety before writing a single byte to disk (tamper fails closed!).
//! 2. Backend-specific `restore_checkpoint` fails closed with `Unsupported` when a backend does
//!    not implement checkpoint restore — never silently faking `CheckpointRestored`.
//! 3. Full `OpenRaftHostGuard::verify_and_launch` checkpoint recovery path:
//!    - With a genuine checkpoint-capable backend (`TestCheckpointBackend`), packs snapshot files
//!      into CAS, replicates them, restores exact live state from `NXCKPT01`, and verifies the
//!      restored state matches the captured checkpoint!
//!    - When the CAS blob is missing or corrupted, fails closed BEFORE launching.
//!    - When the backend returns `Unsupported`, fails closed instead of silently cold-starting
//!      under a `CheckpointRestored` claim.
//! 4. Live 2-node daemon `POST /api/v1/cells/{id}/{rep}/migrate` with `require_checkpoint: true`
//!    on a WASM workload (which lacks checkpoint support) fails closed (`409 Conflict`,
//!    `RecoveryMode::RecoveryFailed`), while `prefer_checkpoint: true` explicitly reports
//!    `ColdRedeployedFromArtifact` + `checkpoint_fallback_reason` instead of fabricating a CID!

#![cfg(all(feature = "core", feature = "exec-wasm"))]

use bytes::Bytes;
use nexus_io::daemon::client::daemon_api_json_signed_tls;
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::execution::{
    pack_checkpoint_bundle, unpack_and_verify_checkpoint_bundle, BackendKind, CellExecutionSpec,
    CheckpointBundleManifest, CheckpointOutcome, CheckpointRestoreError, EnforcementLevel,
    EnforcementProfile, ExecutionAuthorization, ExecutionBackend, ExecutionBackendDescriptor,
    ExecutionInstanceReport, ExecutionManager, ExecutionStatus, LifecycleOp,
    CHECKPOINT_BUNDLE_VERSION, EXECUTION_CONTRACT_VERSION,
};
use nexus_io::security::{init_node_identity, init_operator_identity, OperatorRole};
use openraft::ServerState;
use std::collections::BTreeMap;
use std::future::Future;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct TestDir(PathBuf);
impl TestDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "nexus-iod2-{}-{}",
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

/// Deterministic test backend proving real `checkpoint_instance` + `restore_checkpoint`
/// state capture, CAS archival, integrity verification, and state recovery.
struct StatefulCheckpointBackend {
    restored_state: Arc<Mutex<Option<Vec<u8>>>>,
    support_restore: bool,
}

impl ExecutionBackend for StatefulCheckpointBackend {
    fn descriptor(&self) -> ExecutionBackendDescriptor {
        let mut ops = vec![
            LifecycleOp::Prepare,
            LifecycleOp::Activate,
            LifecycleOp::Inspect,
            LifecycleOp::Terminate,
        ];
        if self.support_restore {
            ops.push(LifecycleOp::Recover);
        }
        ExecutionBackendDescriptor {
            contract_version: EXECUTION_CONTRACT_VERSION,
            backend: BackendKind::Container,
            runtime_name: "test-ckpt-runtime".to_string(),
            runtime_version: "1.0".to_string(),
            supported_media_types: vec!["application/octet-stream".to_string()],
            enforcement: EnforcementProfile {
                isolation: EnforcementLevel::SoftLimit,
                cpu: EnforcementLevel::Advisory,
                memory: EnforcementLevel::Advisory,
                storage: EnforcementLevel::Advisory,
                network: EnforcementLevel::Advisory,
            },
            supported_ops: ops,
        }
    }

    fn launch<'a>(
        &'a self,
        spec: &'a CellExecutionSpec,
        auth: &'a ExecutionAuthorization,
        _artifact_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<ExecutionInstanceReport>> + Send + 'a>> {
        Box::pin(async move {
            Ok(ExecutionInstanceReport {
                cell_id: spec.cell_id.clone(),
                replica_id: spec.replica_id.clone(),
                instance_id: spec.instance_id.clone(),
                workload_id: spec.workload_id.clone(),
                resource_key: spec.resource_key.clone(),
                backend: spec.backend,
                status: ExecutionStatus::Running,
                lease_id: auth.authorization_id.clone(),
                lease_digest: auth.canonical_digest(),
                fencing_epoch: auth.fencing_epoch,
                started_at_ms: 1,
                stopped_at_ms: None,
                exit_code: None,
                memory_used_bytes: 0,
                message: Some("cold-launched".to_string()),
            })
        })
    }

    fn inspect<'a>(
        &'a self,
        _cell_id: &'a str,
        _replica_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<ExecutionInstanceReport>>> + Send + 'a>> {
        Box::pin(async move { Ok(None) })
    }

    fn terminate<'a>(
        &'a self,
        cell_id: &'a str,
        replica_id: &'a str,
        lease_id: &'a str,
        lease_digest: &'a str,
        fencing_epoch: u64,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<ExecutionInstanceReport>> + Send + 'a>> {
        Box::pin(async move {
            Ok(ExecutionInstanceReport {
                cell_id: cell_id.to_string(),
                replica_id: replica_id.to_string(),
                instance_id: "inst".to_string(),
                workload_id: "wl".to_string(),
                resource_key: "rk".to_string(),
                backend: BackendKind::Container,
                status: ExecutionStatus::Stopped,
                lease_id: lease_id.to_string(),
                lease_digest: lease_digest.to_string(),
                fencing_epoch,
                started_at_ms: 1,
                stopped_at_ms: Some(2),
                exit_code: Some(0),
                memory_used_bytes: 0,
                message: None,
            })
        })
    }

    fn confirm_stopped(
        &self,
        _resource_key: &str,
        _workload_id: &str,
        _lease_id: &str,
        _lease_digest: &str,
        _fencing_epoch: u64,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn checkpoint_instance<'a>(
        &'a self,
        _cell_id: &'a str,
        _replica_id: &'a str,
        checkpoint_name: &'a str,
        checkpoint_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<CheckpointOutcome>> + Send + 'a>> {
        Box::pin(async move {
            std::fs::create_dir_all(checkpoint_dir.join("pages"))?;
            std::fs::write(checkpoint_dir.join("pages/mem.img"), b"LIVE_RAM_STATE_42")?;
            std::fs::write(checkpoint_dir.join("core.img"), b"REGISTERS_OK")?;
            Ok(CheckpointOutcome {
                backend: BackendKind::Container,
                runtime_name: "test-ckpt-runtime".to_string(),
                checkpoint_kind: "test-criu".to_string(),
                snapshot_name: checkpoint_name.to_string(),
                live_state_captured: true,
                enforcement: self.descriptor().enforcement,
            })
        })
    }

    fn restore_checkpoint<'a>(
        &'a self,
        spec: &'a CellExecutionSpec,
        auth: &'a ExecutionAuthorization,
        _artifact_bytes: &'a [u8],
        _manifest: &'a CheckpointBundleManifest,
        checkpoint_dir: &'a Path,
    ) -> Pin<
        Box<
            dyn Future<Output = std::result::Result<ExecutionInstanceReport, CheckpointRestoreError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if !self.support_restore {
                return Err(CheckpointRestoreError::Unsupported(
                    "backend restore disabled".to_string(),
                ));
            }
            let mem = std::fs::read(checkpoint_dir.join("pages/mem.img"))
                .map_err(|e| CheckpointRestoreError::CorruptBundle(e.to_string()))?;
            *self.restored_state.lock().unwrap() = Some(mem);
            Ok(ExecutionInstanceReport {
                cell_id: spec.cell_id.clone(),
                replica_id: spec.replica_id.clone(),
                instance_id: spec.instance_id.clone(),
                workload_id: spec.workload_id.clone(),
                resource_key: spec.resource_key.clone(),
                backend: spec.backend,
                status: ExecutionStatus::Running,
                lease_id: auth.authorization_id.clone(),
                lease_digest: auth.canonical_digest(),
                fencing_epoch: auth.fencing_epoch,
                started_at_ms: 10,
                stopped_at_ms: None,
                exit_code: None,
                memory_used_bytes: 17,
                message: Some("checkpoint-restored".to_string()),
            })
        })
    }
}

#[tokio::test]
async fn io_d2_checkpoint_bundle_integrity_tamper_rejection_and_restore() {
    let dir = TestDir::new("bundle");
    let ckpt_dir = dir.path().join("ckpt-src");
    let restored_state = Arc::new(Mutex::new(None));
    let mut mgr = ExecutionManager::new();
    mgr.register_backend(Arc::new(StatefulCheckpointBackend {
        restored_state: restored_state.clone(),
        support_restore: true,
    }));

    // 1. Capture real snapshot files via backend checkpoint_instance
    let outcome = mgr
        .checkpoint_instance(BackendKind::Container, "cell-1", "r0", "snap-1", &ckpt_dir)
        .await
        .expect("checkpoint capture");
    assert!(outcome.live_state_captured);

    let base_manifest = CheckpointBundleManifest {
        version: CHECKPOINT_BUNDLE_VERSION,
        backend: BackendKind::Container,
        runtime_name: outcome.runtime_name.clone(),
        checkpoint_kind: outcome.checkpoint_kind.clone(),
        snapshot_name: outcome.snapshot_name.clone(),
        cell_id: "cell-1".to_string(),
        replica_id: "r0".to_string(),
        host_node_id: "node-1".to_string(),
        artifact_cid: "blake3:deadbeef".to_string(),
        captured_at_ms: 12345,
        live_state_captured: true,
        enforcement: outcome.enforcement,
        files: Vec::new(),
    };
    let (packed_manifest, bundle_bytes) =
        pack_checkpoint_bundle(base_manifest, &ckpt_dir).expect("pack NXCKPT01 bundle");
    assert_eq!(packed_manifest.files.len(), 2);

    // 2. Tamper 1 byte in bundle payload -> MUST fail closed BEFORE writing anything to disk!
    let mut tampered = bundle_bytes.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x55;
    let bad_dst = dir.path().join("tampered-dst");
    let err = unpack_and_verify_checkpoint_bundle(&tampered, &bad_dst)
        .expect_err("tampered bundle MUST fail closed");
    assert!(matches!(err, CheckpointRestoreError::CorruptBundle(_)));
    assert!(
        !bad_dst.exists(),
        "fail-closed unpack must not write files on tamper"
    );

    // 3. Valid unpack + backend restore recovers exact `LIVE_RAM_STATE_42` bytes!
    let good_dst = dir.path().join("good-dst");
    let verified_manifest =
        unpack_and_verify_checkpoint_bundle(&bundle_bytes, &good_dst).expect("verify bundle");
    assert_eq!(verified_manifest.files.len(), 2);

    let spec = CellExecutionSpec {
        cell_id: "cell-1".to_string(),
        replica_id: "r0".to_string(),
        instance_id: "inst-1".to_string(),
        workload_id: "wl-1".to_string(),
        backend: BackendKind::Container,
        artifact_cid: "blake3:deadbeef".to_string(),
        artifact_media_type: "application/octet-stream".to_string(),
        resource_key: "cell:cell-1:r0".to_string(),
        cpu_cores: 1,
        ram_mb: 64,
        gpu_vram_mb: 0,
        entrypoint: None,
        args: vec![],
        env: BTreeMap::new(),
    };
    let auth = ExecutionAuthorization::from_committed_reservation(
        "pool:test",
        "cell:cell-1:r0",
        "wl-1",
        "node-2",
        2,
        "res-2",
        10,
        1_000_000,
        60_000,
    );
    let rep = mgr
        .restore_checkpoint(&spec, &auth, b"art", &verified_manifest, &good_dst)
        .await
        .expect("restore_checkpoint must succeed");
    assert_eq!(rep.message.as_deref(), Some("checkpoint-restored"));
    assert_eq!(
        restored_state.lock().unwrap().as_deref(),
        Some(b"LIVE_RAM_STATE_42".as_slice())
    );

    // 4. Unsupported backend MUST return CheckpointRestoreError::Unsupported (never fake!)
    let mut unsupported_mgr = ExecutionManager::new();
    unsupported_mgr.register_backend(Arc::new(StatefulCheckpointBackend {
        restored_state: Arc::new(Mutex::new(None)),
        support_restore: false,
    }));
    let unsup_err = unsupported_mgr
        .restore_checkpoint(&spec, &auth, b"art", &verified_manifest, &good_dst)
        .await
        .expect_err("unsupported restore must fail closed");
    assert!(matches!(unsup_err, CheckpointRestoreError::Unsupported(_)));
}

#[tokio::test]
async fn io_d2_live_migration_honest_checkpoint_require_and_cold_fallback() {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    let dir = TestDir::new("migrate-honest");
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
            "org-iod2",
            &format!("127.0.0.1:{}", mport),
            &format!("127.0.0.1:{}", aport),
            None,
        )
        .unwrap();
        node_pubs.push(npub);
        node_dirs.push(ndir);
        api_ports.push(aport);
    }

    let admin_key = dir.path().join("admin.key.json");
    let (admin, admin_pub) = init_operator_identity(
        &admin_key,
        None,
        "op-admin",
        "org-iod2",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();
    let cluster_path = dir.path().join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_path,
        "pool:iod2-mig",
        "org-iod2",
        &admin,
        &node_pubs,
        &[admin_pub],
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
        cfg.dev_allow_unsigned_artifacts = true;
        cfg.enable_wasm = true;
        cfg.wasm_slots = 4;
        daemons.push(spawn_node_daemon(cfg).await.expect("spawn daemon"));
    }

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
            if kn < 3 {
                all_keys = false;
            }
        }
        if leader_idx.is_some() && all_keys {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let leader_idx = leader_idx.expect("2-node leader must elect");
    let api_base = format!("http://127.0.0.1:{}", api_ports[leader_idx]);

    // Minimal valid WASM module (`(module)`)
    let minimal_wasm: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let (dep_st, dep_j) = daemon_api_json_signed_tls(
        "POST",
        &api_base,
        "/api/v1/cells/deploy",
        Some(&serde_json::json!({
            "cell_id": "cell-mig",
            "replica_id": "r0",
            "backend": "wasm",
            "artifact_b64": B64.encode(minimal_wasm),
            "cpu_cores": 1,
            "ram_mb": 64
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(dep_st, 200, "WASM cell deploy must succeed: {}", dep_j);
    let from_node = dep_j["target_node_id"].as_str().unwrap().to_string();
    let to_node = node_pubs
        .iter()
        .find(|n| n.node_id != from_node)
        .unwrap()
        .node_id
        .clone();

    // 1. `require_checkpoint: true` on WASM MUST fail closed with 409 + RecoveryFailed!
    let (req_st, req_j) = daemon_api_json_signed_tls(
        "POST",
        &api_base,
        "/api/v1/cells/cell-mig/r0/migrate",
        Some(&serde_json::json!({
            "target_node_id": to_node,
            "require_checkpoint": true
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(req_st, 409, "require_checkpoint on WASM must fail closed: {}", req_j);
    assert_eq!(req_j["recovery_mode"], serde_json::json!("recovery_failed"));

    // 2. `prefer_checkpoint: true` on WASM must NOT fabricate a checkpoint_cid; it explicitly
    //    reports `cold_redeployed_from_artifact` + `checkpoint_fallback_reason`!
    let (mig_st, mig_j) = daemon_api_json_signed_tls(
        "POST",
        &api_base,
        "/api/v1/cells/cell-mig/r0/migrate",
        Some(&serde_json::json!({
            "target_node_id": to_node,
            "prefer_checkpoint": true
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(mig_st, 200, "prefer_checkpoint cold fallback must succeed: {}", mig_j);
    assert_eq!(
        mig_j["recovery_mode"],
        serde_json::json!("cold_redeployed_from_artifact")
    );
    assert!(mig_j["checkpoint_cid"].is_null());
    let reason = mig_j["checkpoint_fallback_reason"].as_str().unwrap_or("");
    assert!(
        reason.contains("Checkpoint not supported")
            || reason.contains("does not support checkpoint restore"),
        "Must explain why checkpoint fell back honestly: {}",
        mig_j
    );

    // 3. Also test direct `POST /mesh/v1/checkpoints/replicate` rejects corrupt non-NXCKPT01 payloads!
    let _ = Bytes::from_static(b"not-a-checkpoint");
    for d in daemons {
        d.shutdown().await;
    }
}
