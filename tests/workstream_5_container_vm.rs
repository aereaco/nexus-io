//! Workstream 5 E2E Verification:
//! Multi-Node Container & VM Artifact Recovery, Honest `RecoveryMode` Classification
//! (`ColdRedeployedFromArtifact` vs `CheckpointRestored` vs `LiveMigrated`),
//! Real QMP `savevm` Checkpointing, Honest CRIU/Live-Migration Fail-Closed Enforcement,
//! and Replicated `EnforcementProfile` Verification.

#![cfg(all(feature = "exec-container", feature = "exec-vm"))]

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nexus_io::artifact::{ArtifactDigest, ArtifactSignatureEnvelope};
use nexus_io::daemon::client::{daemon_api_json_signed_tls, DaemonTlsClientConfig};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, DaemonState, NodeDaemonConfig,
    SpawnedDaemonHandle,
};
use nexus_io::execution::BackendKind;
use nexus_io::security::{
    init_artifact_signer_identity, init_node_identity, init_operator_identity, ArtifactSignerScope,
    OperatorRole,
};

fn pick_free_port() -> u16 {
    loop {
        let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l1.local_addr().unwrap().port();
        if let Some(raft_port) = port.checked_add(1000) {
            if std::net::TcpListener::bind(("127.0.0.1", raft_port)).is_ok() {
                return port;
            }
        }
    }
}

fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("w5-ca.key");
    let ca_cert = dir.join("w5-ca.crt");
    let srv_key = dir.join("w5-srv.key");
    let srv_csr = dir.join("w5-srv.csr");
    let srv_cert = dir.join("w5-srv.crt");
    let ext_file = dir.join("w5-srv.ext");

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
            "/CN=Nexus-W5-Test-CA",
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

fn build_test_container_payload(work_dir: &Path) -> (Vec<u8>, Option<String>, Vec<String>) {
    #[cfg(target_os = "linux")]
    {
        if Path::new("/usr/bin/busybox").exists() {
            let rootfs = work_dir.join("busybox-rootfs");
            let bin_dir = rootfs.join("bin");
            let _ = std::fs::create_dir_all(&bin_dir);
            if std::fs::copy("/usr/bin/busybox", bin_dir.join("busybox")).is_ok() {
                let _ = std::os::unix::fs::symlink("busybox", bin_dir.join("sh"));
                let _ = std::os::unix::fs::symlink("busybox", bin_dir.join("sleep"));
                let tar_path = work_dir.join("busybox-rootfs.tar");
                let ok = Command::new("tar")
                    .args([
                        "-cf",
                        tar_path.to_str().unwrap(),
                        "-C",
                        rootfs.to_str().unwrap(),
                        ".",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                if ok {
                    if let Ok(bytes) = std::fs::read(&tar_path) {
                        return (
                            bytes,
                            Some("/bin/sh".to_string()),
                            vec!["-c".to_string(), "sleep 300".to_string()],
                        );
                    }
                }
            }
        }
    }
    let _ = work_dir;
    (b"NEXUS-OCI-CONTAINER-TAR-PAYLOAD-V1".to_vec(), None, vec![])
}

fn build_test_vm_qcow2_payload(work_dir: &Path) -> Vec<u8> {
    let qcow = work_dir.join("test-vm.qcow2");
    let ok = Command::new("qemu-img")
        .args(["create", "-f", "qcow2", qcow.to_str().unwrap(), "16M"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if ok {
        if let Ok(bytes) = std::fs::read(&qcow) {
            return bytes;
        }
    }
    b"QFI\xfbNEXUS-QCOW2-TEST-IMAGE-V1".to_vec()
}

#[tokio::test]
async fn workstream_5_container_and_vm_artifact_recovery_checkpoint_and_honest_enforcement() {
    let root = std::env::temp_dir().join(format!("nexus_w5_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&root).unwrap();
    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(&root);
    let tls = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: Some("localhost".to_string()),
    };

    let (admin, admin_pub) = init_operator_identity(
        &root.join("admin.json"),
        None,
        "op-w5-admin",
        "org-exec",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let (signer, signer_pub) = init_artifact_signer_identity(
        &root.join("signer.json"),
        None,
        "signer-w5",
        "org-exec",
        ArtifactSignerScope {
            allowed_orgs: BTreeSet::from(["org-exec".to_string()]),
            allowed_artifact_types: BTreeSet::from([
                nexus_io::artifact::NEXUS_CONTAINER_ARTIFACT_TYPE.to_string(),
                nexus_io::artifact::NEXUS_VM_DISK_ARTIFACT_TYPE.to_string(),
            ]),
        },
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    for idx in 1..=3 {
        let dir = root.join(format!("exec-node-{}", idx));
        std::fs::create_dir_all(&dir).unwrap();
        let mesh_addr = format!("127.0.0.1:{}", pick_free_port());
        let api_addr = format!("127.0.0.1:{}", pick_free_port());
        let (_loc, np) = init_node_identity(
            &dir,
            &format!("exec-node-{}", idx),
            "org-exec",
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
        "grp-exec",
        "org-exec",
        &admin,
        &node_pubs,
        &[admin_pub],
        &[signer_pub],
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
        cfg.enable_container = true;
        cfg.container_slots = 4;
        cfg.enable_vm = true;
        cfg.vm_slots = 4;
        cfg.dev_allow_local_exec_fallback = true;
        futs.push(spawn_node_daemon(cfg));
    }
    let daemons: Vec<SpawnedDaemonHandle> = futures::future::try_join_all(futs)
        .await
        .expect("spawn w5 daemons");

    // Wait for leader convergence + bootstrap key replication across all 3 nodes
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let leaders: Vec<Option<u64>> = daemons
            .iter()
            .map(|d| d.state.openraft.raft.metrics().borrow().current_leader)
            .collect();
        let all_same_leader = leaders[0].is_some() && leaders.iter().all(|l| *l == leaders[0]);
        let all_keys_committed = daemons.iter().all(|d| {
            d.state
                .openraft
                .state_machine
                .read_applied_state()
                .is_ok_and(|(_, s)| s.key_registry.len() >= 5)
        });
        let mut ready = 0;
        if all_same_leader && all_keys_committed {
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
        assert!(Instant::now() < deadline, "Cluster ready timeout");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let url0 = daemons[0].api_url.clone();

    // =========================================================================
    // 1. Verify Honest Backend Capabilities & EnforcementProfile Advertisement
    // =========================================================================
    let (st, caps) = daemon_api_json_signed_tls(
        "GET",
        &url0,
        "/api/v1/node/capabilities",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "capabilities failed: {}", caps);
    let backends = caps["capabilities"]["execution_backends"]
        .as_array()
        .unwrap();
    assert!(backends.iter().any(|b| b["backend"] == "container"));
    assert!(backends.iter().any(|b| b["backend"] == "vm"));

    // =========================================================================
    // 2. Container: Signed Deploy -> Honest Checkpoint Fail-Closed -> Strict Live
    //    Migration Rejection (409) -> Multi-Node Artifact Recovery (ColdRedeployedFromArtifact)
    // =========================================================================
    let (ctr_payload, ctr_entry, ctr_args) = build_test_container_payload(&root);
    let ctr_dual =
        DaemonState::canonical_upload_manifest_digest(BackendKind::Container, &ctr_payload)
            .unwrap();
    let ctr_prov = ArtifactSignatureEnvelope::sign(
        &signer.key_id,
        "org-exec",
        &signer.ed25519_pubkey,
        &signer.ed25519_privkey,
        &ArtifactDigest::sha256(&ctr_dual.sha256).unwrap(),
    )
    .unwrap();

    let (st, dep_ctr) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/cells/deploy",
        Some(&serde_json::json!({
            "cell_id": "ctr-web-1",
            "replica_id": "r0",
            "backend": "container",
            "target_node_id": "exec-node-1",
            "artifact_b64": B64.encode(&ctr_payload),
            "artifact_reference": "ghcr.io/aereaco/ctr-web-1:v1",
            "artifact_provenance": ctr_prov,
            "entrypoint": ctr_entry,
            "args": ctr_args,
            "cpu_cores": 1,
            "ram_mb": 128
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "Container deploy failed: {}", dep_ctr);
    let ctr_src_node = dep_ctr["target_node_id"].as_str().unwrap().to_string();
    let ctr_dst_node = if ctr_src_node == "exec-node-2" {
        "exec-node-3"
    } else {
        "exec-node-2"
    };

    // Honest checkpoint check on container without CRIU -> fails closed (501) unless real CRIU present!
    let ctr_caps = backends
        .iter()
        .find(|b| b["backend"] == "container")
        .unwrap();
    let ctr_has_criu = ctr_caps["supported_ops"]
        .as_array()
        .unwrap()
        .iter()
        .any(|op| op == "suspend");
    let (st_ckpt_ctr, body_ckpt_ctr) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/deployments/ctr-web-1/r0/checkpoint",
        Some(&serde_json::json!({ "snapshot_name": "ctr-snap-1" })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    if !ctr_has_criu {
        assert_eq!(
            st_ckpt_ctr, 501,
            "Without CRIU, container checkpoint MUST fail closed (501): {}",
            body_ckpt_ctr
        );
        assert_eq!(body_ckpt_ctr["live_state_captured"], false);
        assert_eq!(
            body_ckpt_ctr["recovery_mode_available"],
            "cold_redeployed_from_artifact"
        );
    }

    // Requesting `require_live_migration: true` on non-live-migratable container MUST fail closed (409)!
    let (st_req_live, body_req_live) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/deployments/ctr-web-1/r0/migrate",
        Some(&serde_json::json!({
            "target_node_id": ctr_dst_node,
            "require_live_migration": true
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(
        st_req_live, 409,
        "require_live_migration MUST fail closed with 409 when live migration unsupported: {}",
        body_req_live
    );

    // Multi-node container move via CAS artifact replication -> honestly classified `cold_redeployed_from_artifact`!
    let (st_mig_ctr, body_mig_ctr) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/deployments/ctr-web-1/r0/migrate",
        Some(&serde_json::json!({
            "target_node_id": ctr_dst_node,
            "require_live_migration": false
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_mig_ctr, 200, "Container migrate failed: {}", body_mig_ctr);
    assert_eq!(body_mig_ctr["from_node_id"], ctr_src_node);
    assert_eq!(body_mig_ctr["to_node_id"], ctr_dst_node);
    assert_eq!(
        body_mig_ctr["recovery_mode"],
        "cold_redeployed_from_artifact"
    );
    assert_eq!(body_mig_ctr["artifact_recovered_from_cas"], true);
    assert!(body_mig_ctr["new_fencing_epoch"].as_u64().unwrap() >= 2);
    assert!(body_mig_ctr["source_enforcement"].is_object());
    assert!(body_mig_ctr["target_enforcement"].is_object());

    // =========================================================================
    // 3. VM: Signed Deploy -> Real QMP `savevm` Checkpoint -> `CheckpointRestored` Move!
    // =========================================================================
    let vm_payload = build_test_vm_qcow2_payload(&root);
    let vm_dual =
        DaemonState::canonical_upload_manifest_digest(BackendKind::Vm, &vm_payload).unwrap();
    let vm_prov = ArtifactSignatureEnvelope::sign(
        &signer.key_id,
        "org-exec",
        &signer.ed25519_pubkey,
        &signer.ed25519_privkey,
        &ArtifactDigest::sha256(&vm_dual.sha256).unwrap(),
    )
    .unwrap();

    let (st, dep_vm) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/cells/deploy",
        Some(&serde_json::json!({
            "cell_id": "vm-db-1",
            "replica_id": "r0",
            "backend": "vm",
            "target_node_id": "exec-node-2",
            "artifact_b64": B64.encode(&vm_payload),
            "artifact_reference": "ghcr.io/aereaco/vm-db-1:v1",
            "artifact_provenance": vm_prov,
            "cpu_cores": 1,
            "ram_mb": 256
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "VM deploy failed: {}", dep_vm);
    let vm_src_node = dep_vm["target_node_id"].as_str().unwrap().to_string();
    let vm_dst_node = if vm_src_node == "exec-node-3" {
        "exec-node-2"
    } else {
        "exec-node-3"
    };

    // Capture a real QMP `savevm` checkpoint via `/api/v1/deployments/vm-db-1/r0/checkpoint`!
    let (st_ckpt_vm, body_ckpt_vm) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/deployments/vm-db-1/r0/checkpoint",
        Some(&serde_json::json!({ "snapshot_name": "vm-qmp-snap-1" })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_ckpt_vm, 200, "VM QMP checkpoint failed: {}", body_ckpt_vm);
    assert_eq!(body_ckpt_vm["ok"], true);
    assert_eq!(body_ckpt_vm["outcome"]["checkpoint_kind"], "qmp_savevm");
    assert_eq!(body_ckpt_vm["outcome"]["live_state_captured"], true);
    assert_eq!(body_ckpt_vm["recovery_mode_on_restore"], "checkpoint_restored");
    let ckpt_cid = body_ckpt_vm["checkpoint_cid"].as_str().unwrap();
    assert!(
        ckpt_cid.len() >= 64,
        "Expected valid BLAKE3 checkpoint CID, got '{}'",
        ckpt_cid
    );

    // Move VM to `vm_dst_node` with `prefer_checkpoint: true`!
    let (st_mig_vm, body_mig_vm) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/deployments/vm-db-1/r0/migrate",
        Some(&serde_json::json!({
            "target_node_id": vm_dst_node,
            "prefer_checkpoint": true
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_mig_vm, 200, "VM migrate failed: {}", body_mig_vm);
    assert_eq!(body_mig_vm["from_node_id"], vm_src_node);
    assert_eq!(body_mig_vm["to_node_id"], vm_dst_node);
    assert_eq!(body_mig_vm["recovery_mode"], "checkpoint_restored");
    assert!(body_mig_vm["checkpoint_cid"].as_str().unwrap().len() >= 64);

    // Verify OpenRaft healing/migration audit log preserves distinct `recovery_mode` entries!
    let (st_ev, ev_json) = daemon_api_json_signed_tls(
        "GET",
        &url0,
        "/api/v1/healing/events",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_ev, 200);
    let events = ev_json["events"].as_array().unwrap();
    assert!(events
        .iter()
        .any(|e| e["cell_id"] == "ctr-web-1" && e["recovery_mode"] == "cold_redeployed_from_artifact"));
    assert!(events
        .iter()
        .any(|e| e["cell_id"] == "vm-db-1" && e["recovery_mode"] == "checkpoint_restored"));

    // Cleanly terminate both deployments
    let _ = daemon_api_json_signed_tls(
        "DELETE",
        &url0,
        "/api/v1/cells/ctr-web-1/r0",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await;
    let _ = daemon_api_json_signed_tls(
        "DELETE",
        &url0,
        "/api/v1/cells/vm-db-1/r0",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await;

    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root);
}
