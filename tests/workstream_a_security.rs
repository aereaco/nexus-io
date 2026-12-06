//! Workstream A — Security, Identity Separation, Durable Replay Protection, Key Lifecycle,
//! Scoped Artifact Provenance Trust, Hardened OpenRaft Auth, and Live Iroh/QUIC Raft Transport.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nexus_db::auth::ed25519_generate_keypair;
use nexus_io::artifact::{
    ArtifactSignatureEnvelope, DualDigest, NEXUS_CONTAINER_ARTIFACT_TYPE,
    NEXUS_WASM_ARTIFACT_TYPE,
};
use nexus_io::daemon::client::{
    daemon_api_json, daemon_api_json_signed, daemon_api_raw_with_headers,
};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig,
};
use nexus_io::mesh::openraft_proto::{
    send_signed_raft_envelope, voter_set, DispatchIntentState, NexusRaftCommand, NexusRaftNode,
    NexusRaftResponse, OpenRaftProtoNode, RaftWireResponse, RaftWireRpc, SignedRaftEnvelope,
    SignedRaftResponseEnvelope,
};
use nexus_io::security::{
    assert_no_private_key_fields, init_artifact_signer_identity, init_node_identity,
    init_operator_identity, now_ms, sign_api_request_with_params, ArtifactSignerScope,
    OperatorRole,
};
use openraft::raft::{AppendEntriesRequest, VoteRequest};
use openraft::{ServerState, Vote};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

fn free_local_addr() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

async fn wait_daemon_healthz(api_url: &str) {
    for _ in 0..40 {
        if let Ok((200, _)) = daemon_api_json("GET", api_url, "/healthz", None).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("Daemon at {} never became ready on /healthz", api_url);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wsa_public_only_cluster_cross_class_isolation_and_durable_replay_across_restart() {
    let dir = std::env::temp_dir().join(format!("nexus_wsa_iso_{}", uuid::Uuid::new_v4()));
    let node_dir = dir.join("node-1");
    let cluster_path = dir.join("cluster.json");

    let (admin_sk, admin_pub) = init_operator_identity(
        &dir.join("admin.key.json"),
        Some(&dir.join("admin.pub.json")),
        "op-admin",
        "org-aerea",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();
    let (deployer_sk, deployer_pub) = init_operator_identity(
        &dir.join("deployer.key.json"),
        Some(&dir.join("deployer.pub.json")),
        "op-deployer",
        "org-aerea",
        OperatorRole::Deployer,
    )
    .unwrap();
    let (reader_sk, reader_pub) = init_operator_identity(
        &dir.join("reader.key.json"),
        Some(&dir.join("reader.pub.json")),
        "op-reader",
        "org-aerea",
        OperatorRole::ReadOnly,
    )
    .unwrap();

    let mut wasm_types = BTreeSet::new();
    wasm_types.insert(NEXUS_WASM_ARTIFACT_TYPE.to_string());
    let mut allowed_orgs = BTreeSet::new();
    allowed_orgs.insert("org-aerea".to_string());
    let (signer_sk, signer_pub) = init_artifact_signer_identity(
        &dir.join("signer.key.json"),
        Some(&dir.join("signer.pub.json")),
        "signer-wasm-1",
        "org-aerea",
        ArtifactSignerScope {
            allowed_orgs,
            allowed_artifact_types: wasm_types,
        },
    )
    .unwrap();

    let mesh_addr = free_local_addr();
    let api_addr = free_local_addr();
    let (node_local, node_pub) = init_node_identity(
        &node_dir,
        "node-1",
        "org-aerea",
        &mesh_addr,
        &api_addr,
        Some(&dir.join("node-1.pub.json")),
    )
    .unwrap();

    init_cluster_bootstrap_from_public(
        &cluster_path,
        "pool:wsa-iso",
        "org-aerea",
        &admin_sk,
        &[node_pub],
        &[admin_pub, deployer_pub, reader_pub],
        &[signer_pub],
    )
    .unwrap();

    // 1. Verify cluster.json contains ZERO private-key fields or secret key material!
    let cluster_bytes = std::fs::read(&cluster_path).unwrap();
    assert_no_private_key_fields(&cluster_bytes).unwrap();
    let cluster_text = String::from_utf8(cluster_bytes).unwrap();
    assert!(!cluster_text.contains(&node_local.ed25519_privkey));
    assert!(!cluster_text.contains(&admin_sk.ed25519_privkey));
    assert!(!cluster_text.contains(&signer_sk.ed25519_privkey));

    // Verify poisoned cluster.json with a private key field fails closed on daemon startup!
    let poisoned_path = dir.join("cluster-poisoned.json");
    let mut poisoned_val: serde_json::Value = serde_json::from_str(&cluster_text).unwrap();
    poisoned_val["nodes"]["node-1"]["ed25519_privkey"] = serde_json::json!("leaked-secret");
    std::fs::write(&poisoned_path, serde_json::to_vec_pretty(&poisoned_val).unwrap()).unwrap();
    let poisoned_res = spawn_node_daemon(NodeDaemonConfig {
        node_id: "node-1".into(),
        cluster_file: poisoned_path,
        data_dir: node_dir.clone(),
        region: "local".into(),
        cpu_cores: 4,
        ram_mb: 4096,
        enable_wasm: false,
        wasm_slots: 0,
        enable_container: false,
        container_slots: 0,
        enable_vm: false,
        vm_slots: 0,
        dev_allow_unsigned_artifacts: false,
        allowed_registries: vec!["ghcr.io".into()],
    })
    .await;
    assert!(
        poisoned_res.is_err(),
        "Daemon MUST refuse to boot from cluster.json containing private keys"
    );

    // 2. Boot real NexusNodeDaemon.
    let cfg = NodeDaemonConfig {
        node_id: "node-1".into(),
        cluster_file: cluster_path.clone(),
        data_dir: node_dir.clone(),
        region: "local".into(),
        cpu_cores: 4,
        ram_mb: 4096,
        enable_wasm: false,
        wasm_slots: 0,
        enable_container: false,
        container_slots: 0,
        enable_vm: false,
        vm_slots: 0,
        dev_allow_unsigned_artifacts: false,
        allowed_registries: vec!["ghcr.io".into()],
    };
    let daemon = spawn_node_daemon(cfg.clone()).await.unwrap();
    let api_url = daemon.api_url.clone();
    wait_daemon_healthz(&api_url).await;

    // 3. Unauthenticated /api/v1/* calls MUST return 401!
    for (m, p) in [
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/node/capabilities"),
        ("GET", "/api/v1/keys"),
        ("POST", "/api/v1/cells/deploy"),
        ("POST", "/api/v1/keys/revoke"),
    ] {
        let (st, _) = daemon_api_json(m, &api_url, p, None).await.unwrap();
        assert_eq!(st, 401, "Unauthenticated {} {} MUST return 401", m, p);
    }

    // 4. Cross-class isolation:
    //    - Node key calling /api/v1/* -> 401
    //    - ArtifactSigner key calling /api/v1/* -> 401
    //    - Operator key calling /mesh/v1/capabilities -> 401
    //    - Node key calling /mesh/v1/capabilities -> 200
    let (st_node_on_api, _) = daemon_api_json_signed(
        "GET",
        &api_url,
        "/api/v1/health",
        None,
        &node_local.node_id,
        &node_local.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_node_on_api, 401, "Node key MUST be rejected on /api/v1/*");

    let (st_signer_on_api, _) = daemon_api_json_signed(
        "GET",
        &api_url,
        "/api/v1/health",
        None,
        &signer_sk.key_id,
        &signer_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(
        st_signer_on_api, 401,
        "ArtifactSigner key MUST be rejected on /api/v1/*"
    );

    let (st_op_on_mesh, _) = daemon_api_json_signed(
        "GET",
        &api_url,
        "/mesh/v1/capabilities",
        None,
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(
        st_op_on_mesh, 401,
        "Operator key MUST be rejected on /mesh/v1/*"
    );

    let (st_node_on_mesh, _) = daemon_api_json_signed(
        "GET",
        &api_url,
        "/mesh/v1/capabilities",
        None,
        &node_local.node_id,
        &node_local.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_node_on_mesh, 200, "Enrolled Node key MUST succeed on /mesh/v1/*");

    // 5. Role-based authorization:
    //    - ReadOnly operator: GET /api/v1/health -> 200; POST /api/v1/cells/deploy -> 403; POST /api/v1/keys/revoke -> 403
    //    - Deployer operator: POST /api/v1/keys/revoke -> 403
    let (st_ro_ok, _) = daemon_api_json_signed(
        "GET",
        &api_url,
        "/api/v1/health",
        None,
        &reader_sk.key_id,
        &reader_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_ro_ok, 200);

    let (st_ro_deploy, _) = daemon_api_json_signed(
        "POST",
        &api_url,
        "/api/v1/cells/deploy",
        Some(&serde_json::json!({"cell_id":"c1","backend":"wasm","artifact_b64":""})),
        &reader_sk.key_id,
        &reader_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_ro_deploy, 403, "ReadOnly operator MUST receive 403 on deploy");

    let (st_dep_revoke, _) = daemon_api_json_signed(
        "POST",
        &api_url,
        "/api/v1/keys/revoke",
        Some(&serde_json::json!({"key_id":"op-reader","reason":"nope"})),
        &deployer_sk.key_id,
        &deployer_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(
        st_dep_revoke, 403,
        "Deployer operator MUST receive 403 on ClusterAdmin key revocation"
    );

    // 6. Path, query, and body tampering MUST return 401!
    let ts = now_ms();
    let signed_health_hdrs = sign_api_request_with_params(
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
        "GET",
        "/api/v1/health",
        "",
        b"",
        ts,
        "nonce-tamper-path",
    )
    .unwrap();
    let (st_diff_path, _) = daemon_api_raw_with_headers(
        "GET",
        &api_url,
        "/api/v1/node/capabilities",
        b"",
        Some(&signed_health_hdrs),
    )
    .await
    .unwrap();
    assert_eq!(st_diff_path, 401, "Signature reused on different path MUST fail");

    let (st_diff_query, _) = daemon_api_raw_with_headers(
        "GET",
        &api_url,
        "/api/v1/health?injected=1",
        b"",
        Some(&signed_health_hdrs),
    )
    .await
    .unwrap();
    assert_eq!(st_diff_query, 401, "Signature reused with altered query MUST fail");

    let orig_body = br#"{"key_id":"op-reader","reason":"orig"}"#;
    let mutated_body = br#"{"key_id":"op-admin","reason":"orig"}"#;
    let signed_post_hdrs = sign_api_request_with_params(
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
        "POST",
        "/api/v1/keys/revoke",
        "",
        orig_body,
        ts,
        "nonce-tamper-body",
    )
    .unwrap();
    let (st_mut_body, _) = daemon_api_raw_with_headers(
        "POST",
        &api_url,
        "/api/v1/keys/revoke",
        mutated_body,
        Some(&signed_post_hdrs),
    )
    .await
    .unwrap();
    assert_eq!(st_mut_body, 401, "Signature with mutated body MUST fail");

    // 7. DURABLE `redb` REPLAY PROTECTION ACROSS DAEMON RESTART!
    let persist_hdrs = sign_api_request_with_params(
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
        "GET",
        "/api/v1/health",
        "",
        b"",
        now_ms(),
        "nonce-durable-across-restart-001",
    )
    .unwrap();
    let (st_first, _) = daemon_api_raw_with_headers(
        "GET",
        &api_url,
        "/api/v1/health",
        b"",
        Some(&persist_hdrs),
    )
    .await
    .unwrap();
    assert_eq!(st_first, 200);

    // Same nonce replayed immediately -> 401!
    let (st_replay_live, _) = daemon_api_raw_with_headers(
        "GET",
        &api_url,
        "/api/v1/health",
        b"",
        Some(&persist_hdrs),
    )
    .await
    .unwrap();
    assert_eq!(st_replay_live, 401, "Immediate replay MUST return 401");

    // SHUT DOWN daemon completely and RESTART on the EXACT same data_dir/state.db!
    daemon.shutdown().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let restarted = spawn_node_daemon(cfg).await.unwrap();
    wait_daemon_healthz(&restarted.api_url).await;

    let (st_replay_after_restart, body_replay) = daemon_api_raw_with_headers(
        "GET",
        &restarted.api_url,
        "/api/v1/health",
        b"",
        Some(&persist_hdrs),
    )
    .await
    .unwrap();
    assert_eq!(
        st_replay_after_restart, 401,
        "Replay AFTER daemon restart MUST still be rejected by durable redb store! body={}",
        body_replay
    );

    restarted.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wsa_key_rotation_revocation_and_partition_freshness_fail_closed() {
    let dir = std::env::temp_dir().join(format!("nexus_wsa_rot_{}", uuid::Uuid::new_v4()));
    let node_dir = dir.join("node-1");
    let cluster_path = dir.join("cluster.json");

    let (admin_sk, admin_pub) = init_operator_identity(
        &dir.join("admin.key.json"),
        Some(&dir.join("admin.pub.json")),
        "op-admin",
        "org-aerea",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();
    let (dep_v1_sk, dep_v1_pub) = init_operator_identity(
        &dir.join("dep-v1.key.json"),
        Some(&dir.join("dep-v1.pub.json")),
        "op-dep-v1",
        "org-aerea",
        OperatorRole::Deployer,
    )
    .unwrap();
    let (dep_v2_priv, dep_v2_pub_b64) = ed25519_generate_keypair();

    let (_, node_pub) = init_node_identity(
        &node_dir,
        "node-1",
        "org-aerea",
        &free_local_addr(),
        &free_local_addr(),
        None,
    )
    .unwrap();
    init_cluster_bootstrap_from_public(
        &cluster_path,
        "pool:wsa-rot",
        "org-aerea",
        &admin_sk,
        &[node_pub],
        &[admin_pub, dep_v1_pub],
        &[],
    )
    .unwrap();

    let cfg = NodeDaemonConfig {
        node_id: "node-1".into(),
        cluster_file: cluster_path,
        data_dir: node_dir,
        region: "local".into(),
        cpu_cores: 4,
        ram_mb: 4096,
        enable_wasm: false,
        wasm_slots: 0,
        enable_container: false,
        container_slots: 0,
        enable_vm: false,
        vm_slots: 0,
        dev_allow_unsigned_artifacts: false,
        allowed_registries: vec!["ghcr.io".into()],
    };
    let daemon = spawn_node_daemon(cfg.clone()).await.unwrap();
    let api_url = daemon.api_url.clone();
    wait_daemon_healthz(&api_url).await;

    // 1. Rotate op-dep-v1 -> op-dep-v2: BOTH work during overlap window!
    let (st_rot, _) = daemon_api_json_signed(
        "POST",
        &api_url,
        "/api/v1/keys/rotate",
        Some(&serde_json::json!({
            "old_key_id": "op-dep-v1",
            "new_key_id": "op-dep-v2",
            "new_pubkey_b64": dep_v2_pub_b64
        })),
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_rot, 200);

    let (st_v1_overlap, _) = daemon_api_json_signed(
        "GET",
        &api_url,
        "/api/v1/health",
        None,
        &dep_v1_sk.key_id,
        &dep_v1_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_v1_overlap, 200, "Rotating key must still work during overlap");

    let (st_v2_overlap, _) = daemon_api_json_signed(
        "GET",
        &api_url,
        "/api/v1/health",
        None,
        "op-dep-v2",
        &dep_v2_priv,
    )
    .await
    .unwrap();
    assert_eq!(st_v2_overlap, 200, "New rotated key must work immediately");

    // 2. Revoke op-dep-v1 -> IMMEDIATELY rejected, op-dep-v2 continues working!
    let (st_rev, _) = daemon_api_json_signed(
        "POST",
        &api_url,
        "/api/v1/keys/revoke",
        Some(&serde_json::json!({
            "key_id": "op-dep-v1",
            "reason": "rotation-complete"
        })),
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_rev, 200);

    let (st_v1_after, _) = daemon_api_json_signed(
        "GET",
        &api_url,
        "/api/v1/health",
        None,
        &dep_v1_sk.key_id,
        &dep_v1_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_v1_after, 401, "Revoked key MUST immediately return 401");

    let (st_v2_after, _) = daemon_api_json_signed(
        "GET",
        &api_url,
        "/api/v1/health",
        None,
        "op-dep-v2",
        &dep_v2_priv,
    )
    .await
    .unwrap();
    assert_eq!(st_v2_after, 200);

    // 3. Partition freshness FAIL-CLOSED check:
    // Simulate quorum partition (last_quorum_contact_ms = 120s ago > 30s max_stale_ms).
    let stale_ts = now_ms().saturating_sub(120_000);
    daemon
        .state
        .security
        .update_freshness(1, stale_ts, None, Some(30_000))
        .await
        .unwrap();

    let (st_stale_mutate, body_stale) = daemon_api_json_signed(
        "POST",
        &api_url,
        "/api/v1/keys/revoke",
        Some(&serde_json::json!({ "key_id": "op-dep-v2", "reason": "stale-attempt" })),
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(
        st_stale_mutate, 503,
        "Partitioned node unable to prove fresh revocation state MUST fail closed (503)! body={}",
        body_stale
    );

    // Restore quorum contact -> sensitive op succeeds again!
    daemon
        .state
        .security
        .update_freshness(2, now_ms(), None, Some(30_000))
        .await
        .unwrap();

    // 4. Restart daemon on same data_dir -> op-dep-v1 MUST remain revoked!
    daemon.shutdown().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let restarted = spawn_node_daemon(cfg).await.unwrap();
    wait_daemon_healthz(&restarted.api_url).await;

    let (st_v1_persisted, _) = daemon_api_json_signed(
        "GET",
        &restarted.api_url,
        "/api/v1/health",
        None,
        &dep_v1_sk.key_id,
        &dep_v1_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(
        st_v1_persisted, 401,
        "Key revocation MUST persist across daemon restart"
    );

    restarted.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wsa_fail_closed_default_and_scoped_artifact_provenance_trust() {
    let dir = std::env::temp_dir().join(format!("nexus_wsa_art_{}", uuid::Uuid::new_v4()));
    let node_dir = dir.join("node-1");
    let cluster_path = dir.join("cluster.json");

    let (admin_sk, admin_pub) = init_operator_identity(
        &dir.join("admin.key.json"),
        None,
        "op-admin",
        "org-aerea",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let mut wasm_only = BTreeSet::new();
    wasm_only.insert(NEXUS_WASM_ARTIFACT_TYPE.to_string());
    let mut org_only = BTreeSet::new();
    org_only.insert("org-aerea".to_string());
    let (signer_sk, signer_pub) = init_artifact_signer_identity(
        &dir.join("signer-wasm.key.json"),
        None,
        "signer-wasm-only",
        "org-aerea",
        ArtifactSignerScope {
            allowed_orgs: org_only,
            allowed_artifact_types: wasm_only,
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
    init_cluster_bootstrap_from_public(
        &cluster_path,
        "pool:wsa-art",
        "org-aerea",
        &admin_sk,
        &[node_pub],
        &[admin_pub],
        &[signer_pub],
    )
    .unwrap();

    // Default `dev_allow_unsigned_artifacts = false` (fail-closed!).
    let daemon = spawn_node_daemon(NodeDaemonConfig {
        node_id: "node-1".into(),
        cluster_file: cluster_path,
        data_dir: node_dir,
        region: "local".into(),
        cpu_cores: 4,
        ram_mb: 4096,
        enable_wasm: false,
        wasm_slots: 0,
        enable_container: false,
        container_slots: 0,
        enable_vm: false,
        vm_slots: 0,
        dev_allow_unsigned_artifacts: false,
        allowed_registries: vec!["ghcr.io".into()],
    })
    .await
    .unwrap();
    let api_url = daemon.api_url.clone();
    wait_daemon_healthz(&api_url).await;

    let wasm_bytes = b"\x00asm\x01\x00\x00\x00";
    let wasm_dual = DualDigest::compute_bytes(wasm_bytes);

    // 1. Unsigned artifact publish MUST fail closed (403)!
    let (st_unsigned, _) = daemon_api_json_signed(
        "POST",
        &api_url,
        "/api/v1/artifacts/publish",
        Some(&serde_json::json!({
            "backend": "wasm",
            "data_b64": B64.encode(wasm_bytes)
        })),
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_unsigned, 403, "Unsigned artifact MUST be rejected by default");

    // 2. Valid in-scope WASM provenance signature (`org-aerea` + `NEXUS_WASM_ARTIFACT_TYPE`) -> 200!
    let good_env = ArtifactSignatureEnvelope::sign(
        &signer_sk.key_id,
        "org-aerea",
        &signer_sk.ed25519_pubkey,
        &signer_sk.ed25519_privkey,
        &wasm_dual.oci_digest(),
    )
    .unwrap();
    let (st_good, _) = daemon_api_json_signed(
        "POST",
        &api_url,
        "/api/v1/artifacts/publish",
        Some(&serde_json::json!({
            "backend": "wasm",
            "data_b64": B64.encode(wasm_bytes),
            "provenance": good_env
        })),
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_good, 200, "In-scope signed WASM artifact MUST succeed");

    // 3. Disallowed org (`org-other`) signed by same signer -> 403!
    let wrong_org_env = ArtifactSignatureEnvelope::sign(
        &signer_sk.key_id,
        "org-other",
        &signer_sk.ed25519_pubkey,
        &signer_sk.ed25519_privkey,
        &wasm_dual.oci_digest(),
    )
    .unwrap();
    let (st_wrong_org, _) = daemon_api_json_signed(
        "POST",
        &api_url,
        "/api/v1/artifacts/publish",
        Some(&serde_json::json!({
            "backend": "wasm",
            "data_b64": B64.encode(wasm_bytes),
            "provenance": wrong_org_env
        })),
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_wrong_org, 403, "Out-of-scope org MUST be rejected");

    // 4. Disallowed artifact_type (Container signed by WASM-only signer!) -> 403!
    let policy = daemon.state.live_artifact_policy().await.unwrap();
    let fake_ctr_digest = DualDigest::compute_bytes(b"container-manifest");
    let ctr_env = ArtifactSignatureEnvelope::sign(
        &signer_sk.key_id,
        "org-aerea",
        &signer_sk.ed25519_pubkey,
        &signer_sk.ed25519_privkey,
        &fake_ctr_digest.oci_digest(),
    )
    .unwrap();
    assert!(
        policy
            .verify_provenance_scoped(
                &fake_ctr_digest,
                Some(NEXUS_CONTAINER_ARTIFACT_TYPE),
                Some(&ctr_env)
            )
            .is_err(),
        "WASM-only signer MUST NOT be allowed to sign Container artifacts"
    );

    // 5. Operator key attempting to sign an artifact -> 403!
    let op_signed_env = ArtifactSignatureEnvelope::sign(
        &admin_sk.key_id,
        "org-aerea",
        &admin_sk.ed25519_pubkey,
        &admin_sk.ed25519_privkey,
        &wasm_dual.oci_digest(),
    )
    .unwrap();
    let (st_op_art, _) = daemon_api_json_signed(
        "POST",
        &api_url,
        "/api/v1/artifacts/publish",
        Some(&serde_json::json!({
            "backend": "wasm",
            "data_b64": B64.encode(wasm_bytes),
            "provenance": op_signed_env
        })),
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_op_art, 403, "Operator key MUST NOT be accepted as ArtifactSigner");

    // 6. Revoke artifact signer -> immediately rejected!
    let (st_rev, _) = daemon_api_json_signed(
        "POST",
        &api_url,
        "/api/v1/keys/revoke",
        Some(&serde_json::json!({
            "key_id": "signer-wasm-only",
            "reason": "compromised"
        })),
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(st_rev, 200);

    let (st_after_rev, _) = daemon_api_json_signed(
        "POST",
        &api_url,
        "/api/v1/artifacts/publish",
        Some(&serde_json::json!({
            "backend": "wasm",
            "data_b64": B64.encode(wasm_bytes),
            "provenance": good_env
        })),
        &admin_sk.key_id,
        &admin_sk.ed25519_privkey,
    )
    .await
    .unwrap();
    assert_eq!(
        st_after_rev, 403,
        "Revoked artifact signer MUST be rejected immediately"
    );

    daemon.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wsa_openraft_bidirectional_auth_sender_consistency_and_post_commit_eviction() {
    let dir = std::env::temp_dir().join(format!("nexus_wsa_raft_{}", uuid::Uuid::new_v4()));
    let keys: Vec<(u64, String, String)> = (1..=4)
        .map(|id| {
            let (sk, pk) = ed25519_generate_keypair();
            (id, sk, pk)
        })
        .collect();
    let initial_pubkeys: BTreeMap<u64, String> = keys[0..3]
        .iter()
        .map(|(id, _, pk)| (*id, pk.clone()))
        .collect();

    let mut nodes = Vec::new();
    for (id, sk, _) in &keys[0..3] {
        nodes.push(
            OpenRaftProtoNode::start(
                *id,
                "127.0.0.1:0",
                &dir.join(format!("raft-{}.redb", id)),
                sk.clone(),
                initial_pubkeys.clone(),
                50,
            )
            .await
            .unwrap(),
        );
    }

    let mut members = BTreeMap::new();
    for (idx, (id, _, pk)) in keys[0..3].iter().enumerate() {
        members.insert(
            *id,
            NexusRaftNode {
                node_id_str: format!("node-{}", id),
                addr: nodes[idx].listener_addr.clone(),
                ed25519_pubkey: pk.clone(),
                iroh_endpoint_id: None,
            },
        );
    }
    nodes[0].raft.initialize(members).await.unwrap();

    // Wait for leader election.
    let mut leader_idx = None;
    for _ in 0..80 {
        for (i, n) in nodes.iter().enumerate() {
            if n.raft.metrics().borrow().state == ServerState::Leader {
                leader_idx = Some(i);
                break;
            }
        }
        if leader_idx.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let leader_idx = leader_idx.expect("No OpenRaft leader elected");

    // 1. Operator key impersonating Node 1 in Raft RPC -> AuthRejected!
    let (op_sk, _) = ed25519_generate_keypair();
    let op_env = SignedRaftEnvelope::sign(
        1,
        RaftWireRpc::Vote(VoteRequest::new(Vote::new(50, 1), None)),
        &op_sk,
    )
    .unwrap();
    let resp_op = send_signed_raft_envelope(&nodes[1].listener_addr, &op_env)
        .await
        .unwrap();
    assert!(matches!(resp_op, RaftWireResponse::AuthRejected { .. }));

    // 2. Enrolled Peer 2 signing a VoteRequest claiming leader_id = 1 -> AuthRejected (sender consistency)!
    let spoof_vote = SignedRaftEnvelope::sign(
        2,
        RaftWireRpc::Vote(VoteRequest::new(Vote::new(50, 1), None)),
        &keys[1].1,
    )
    .unwrap();
    let resp_spoof_vote = send_signed_raft_envelope(&nodes[0].listener_addr, &spoof_vote)
        .await
        .unwrap();
    assert!(
        matches!(resp_spoof_vote, RaftWireResponse::AuthRejected { .. }),
        "Enrolled peer 2 claiming leader_id=1 in Vote MUST be rejected, got {:?}",
        resp_spoof_vote
    );

    let spoof_ae = SignedRaftEnvelope::sign(
        2,
        RaftWireRpc::AppendEntries(AppendEntriesRequest {
            vote: Vote::new(50, 1),
            prev_log_id: None,
            entries: vec![],
            leader_commit: None,
        }),
        &keys[1].1,
    )
    .unwrap();
    let resp_spoof_ae = send_signed_raft_envelope(&nodes[0].listener_addr, &spoof_ae)
        .await
        .unwrap();
    assert!(
        matches!(resp_spoof_ae, RaftWireResponse::AuthRejected { .. }),
        "Enrolled peer 2 claiming leader_id=1 in AppendEntries MUST be rejected, got {:?}",
        resp_spoof_ae
    );

    // 3. Tampered / forged bidirectional Raft response MUST fail verification!
    let forged_resp_env = SignedRaftResponseEnvelope::sign(
        1,
        &RaftWireResponse::AuthRejected {
            reason: "forged".into(),
        },
        &op_sk,
    )
    .unwrap();
    assert!(
        forged_resp_env.verify_and_decode(1, &keys[0].2).is_err(),
        "Forged Raft response signed by wrong key MUST fail verification"
    );

    // 4. TransitionDispatchIntent -> Released MUST be rejected; ConfirmRelease persists stop_attestation_digest!
    let leader = &nodes[leader_idx];
    let r = leader
        .raft
        .client_write(NexusRaftCommand::ScheduleAndReserveWorkload {
            request_id: "wsa-res-1".into(),
            workload_id: "wl-wsa-1".into(),
            cell_id: "cell-wsa-1".into(),
            replica_id: "r0".into(),
            target_node_id: "node-2".into(),
            resource_key: "cell:wsa:1".into(),
            cpu_cores: 1,
            ram_mb: 128,
            backend_tag: "wasm".into(),
        })
        .await
        .unwrap();
    let (epoch, intent_id) = match r.data {
        NexusRaftResponse::Reserved {
            fencing_epoch,
            intent_id,
            ..
        } => (fencing_epoch, intent_id),
        other => panic!("Unexpected: {:?}", other),
    };
    let illegal_rel = leader
        .raft
        .client_write(NexusRaftCommand::TransitionDispatchIntent {
            intent_id: intent_id.clone(),
            expected_fencing_epoch: epoch,
            new_state: DispatchIntentState::Released,
        })
        .await
        .unwrap();
    assert!(
        matches!(illegal_rel.data, NexusRaftResponse::Rejected { .. }),
        "TransitionDispatchIntent MUST NOT allow direct transition to Released"
    );
    let ok_rel = leader
        .raft
        .client_write(NexusRaftCommand::ConfirmRelease {
            workload_id: "wl-wsa-1".into(),
            resource_key: "cell:wsa:1".into(),
            expected_fencing_epoch: epoch,
            stop_attestation_digest: "blake3:verified-stop-att".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        ok_rel.data,
        NexusRaftResponse::Released { released: true, .. }
    ));
    let (_, st) = leader.state_machine.read_applied_state().unwrap();
    assert_eq!(
        st.reservations["cell:wsa:1"].stop_attestation_digest.as_deref(),
        Some("blake3:verified-stop-att")
    );
    assert_eq!(
        st.dispatch_intents[&intent_id].stop_attestation_digest.as_deref(),
        Some("blake3:verified-stop-att")
    );

    // 5. Post-commit membership removal pubkey eviction!
    // Add Node 4 as learner, then remove it via change_membership(retain=false) ->
    // its pubkey MUST be evicted post-commit so future RPCs from Node 4 return AuthRejected!
    let mut pubkeys_with_4 = initial_pubkeys.clone();
    pubkeys_with_4.insert(4, keys[3].2.clone());
    let node4 = OpenRaftProtoNode::start(
        4,
        "127.0.0.1:0",
        &dir.join("raft-4.redb"),
        keys[3].1.clone(),
        pubkeys_with_4,
        50,
    )
    .await
    .unwrap();
    let node4_info = NexusRaftNode {
        node_id_str: "node-4".into(),
        addr: node4.listener_addr.clone(),
        ed25519_pubkey: keys[3].2.clone(),
        iroh_endpoint_id: None,
    };
    leader.raft.add_learner(4, node4_info, true).await.unwrap();
    // Wait until leader has node 4 in peer_pubkeys post-commit:
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(leader.peer_pubkeys.read().unwrap().contains_key(&4));

    // Remove Learner Node 4 from cluster membership (`ChangeMembers::RemoveNodes`) ->
    // its pubkey MUST be evicted post-commit so future RPCs from Node 4 return AuthRejected!
    leader
        .raft
        .change_membership(openraft::ChangeMembers::RemoveNodes(voter_set(&[4])), false)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !leader.peer_pubkeys.read().unwrap().contains_key(&4),
        "Removed node 4 MUST be evicted from peer_pubkeys post-commit!"
    );

    // Subsequent Raft RPC signed by removed Node 4 MUST be rejected fail-closed!
    let evicted_rpc = SignedRaftEnvelope::sign(
        4,
        RaftWireRpc::Vote(VoteRequest::new(Vote::new(100, 4), None)),
        &keys[3].1,
    )
    .unwrap();
    let resp_evicted = send_signed_raft_envelope(&leader.listener_addr, &evicted_rpc)
        .await
        .unwrap();
    assert!(
        matches!(resp_evicted, RaftWireResponse::AuthRejected { .. }),
        "Removed node 4 MUST be rejected after membership eviction, got {:?}",
        resp_evicted
    );

    // Also prove replicated `RevokeKey` evicts a revoked node's pubkey post-commit immediately!
    let target_revoke_id = if leader.node_id == 3 { 2 } else { 3 };
    let target_revoke_sk = &keys[(target_revoke_id - 1) as usize].1;
    let rev_res = leader
        .raft
        .client_write(NexusRaftCommand::RevokeKey {
            key_id: format!("node-{}", target_revoke_id),
            reason: "node-compromised".into(),
        })
        .await
        .unwrap();
    assert!(matches!(rev_res.data, NexusRaftResponse::KeyRevoked { .. }));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !leader
            .peer_pubkeys
            .read()
            .unwrap()
            .contains_key(&target_revoke_id),
        "Revoked node {} MUST be evicted from peer_pubkeys post-commit!",
        target_revoke_id
    );
    let revoked_node_rpc = SignedRaftEnvelope::sign(
        target_revoke_id,
        RaftWireRpc::Vote(VoteRequest::new(Vote::new(101, target_revoke_id), None)),
        target_revoke_sk,
    )
    .unwrap();
    let resp_revoked = send_signed_raft_envelope(&leader.listener_addr, &revoked_node_rpc)
        .await
        .unwrap();
    assert!(
        matches!(resp_revoked, RaftWireResponse::AuthRejected { .. }),
        "Revoked node MUST be rejected on Raft RPC, got {:?}",
        resp_revoked
    );

    node4.shutdown().await;
    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "storage-p2p")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wsa_live_iroh_quic_mutual_identity_openraft_cluster() {
    use nexus_io::mesh::openraft_proto::{
        open_raft_redb, IrohOpenRaftProtocol, IrohRaftNetworkFactory, NexusRaft, RedbRaftLogStore,
        RedbRaftStateMachine, OPENRAFT_ALPN,
    };
    use std::sync::{Arc, RwLock};

    let dir = std::env::temp_dir().join(format!("nexus_wsa_iroh_{}", uuid::Uuid::new_v4()));
    let keys: Vec<(u64, String, String)> = (1..=3)
        .map(|id| {
            let (sk, pk) = ed25519_generate_keypair();
            (id, sk, pk)
        })
        .collect();
    let pubkeys: BTreeMap<u64, String> = keys
        .iter()
        .map(|(id, _, pk)| (*id, pk.clone()))
        .collect();

    // Create 3 real encrypted QUIC Iroh endpoints bound locally (no relay/internet needed!).
    let mut endpoints = Vec::new();
    for _ in 0..3 {
        let ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .bind()
            .await
            .expect("Failed binding local Iroh QUIC endpoint");
        endpoints.push(ep);
    }

    let mut peer_addrs_map: BTreeMap<u64, iroh::EndpointAddr> = BTreeMap::new();
    let mut peer_iroh_ids_map: BTreeMap<iroh::EndpointId, u64> = BTreeMap::new();
    for (idx, ep) in endpoints.iter().enumerate() {
        let nid = (idx + 1) as u64;
        peer_addrs_map.insert(nid, ep.addr());
        peer_iroh_ids_map.insert(ep.id(), nid);
    }

    let mut rafts = Vec::new();
    let mut sms = Vec::new();
    let mut routers = Vec::new();

    for (idx, (nid, sk, _)) in keys.iter().enumerate() {
        let db = open_raft_redb(&dir.join(format!("iroh-raft-{}.redb", nid))).unwrap();
        let pk_arc = Arc::new(RwLock::new(pubkeys.clone()));
        let log_store = RedbRaftLogStore::new(db.clone());
        let sm = RedbRaftStateMachine::new(db, pk_arc.clone());

        let mut cfg = openraft::Config {
            heartbeat_interval: 120,
            election_timeout_min: 300,
            election_timeout_max: 550,
            snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(50),
            ..Default::default()
        };
        cfg = cfg.validate().unwrap();

        let net = IrohRaftNetworkFactory {
            local_node_id: *nid,
            local_sk_b64: sk.clone(),
            endpoint: endpoints[idx].clone(),
            peer_addrs: Arc::new(RwLock::new(peer_addrs_map.clone())),
        };
        let raft = NexusRaft::new(*nid, Arc::new(cfg), net, log_store, sm.clone())
            .await
            .unwrap();

        let proto = IrohOpenRaftProtocol {
            local_node_id: *nid,
            local_sk_b64: sk.clone(),
            raft: raft.clone(),
            peer_pubkeys: pk_arc,
            peer_iroh_ids: Arc::new(RwLock::new(peer_iroh_ids_map.clone())),
        };
        let router = iroh::protocol::Router::builder(endpoints[idx].clone())
            .accept(OPENRAFT_ALPN, proto)
            .spawn();
        rafts.push(raft);
        sms.push(sm);
        routers.push(router);
    }

    // Initialize 3-voter cluster over LIVE ENCRYPTED IROH/QUIC!
    let mut members = BTreeMap::new();
    for (idx, (nid, _, pk)) in keys.iter().enumerate() {
        members.insert(
            *nid,
            NexusRaftNode {
                node_id_str: format!("iroh-node-{}", nid),
                addr: format!("iroh://{}", endpoints[idx].id()),
                ed25519_pubkey: pk.clone(),
                iroh_endpoint_id: Some(endpoints[idx].id().to_string()),
            },
        );
    }
    rafts[0].initialize(members).await.unwrap();

    // Wait for leader election over encrypted Iroh/QUIC!
    let mut leader_idx = None;
    for _ in 0..100 {
        for (i, r) in rafts.iter().enumerate() {
            if r.metrics().borrow().state == ServerState::Leader {
                leader_idx = Some(i);
                break;
            }
        }
        if leader_idx.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let leader_idx = leader_idx.expect("OpenRaft leader MUST be elected over Iroh/QUIC");

    // Commit reservation + key revocation over encrypted Iroh/QUIC and confirm replication on all 3 nodes!
    let res = rafts[leader_idx]
        .client_write(NexusRaftCommand::ScheduleAndReserveWorkload {
            request_id: "iroh-req-1".into(),
            workload_id: "wl-iroh-1".into(),
            cell_id: "cell-iroh-1".into(),
            replica_id: "r0".into(),
            target_node_id: "iroh-node-2".into(),
            resource_key: "cell:iroh:1".into(),
            cpu_cores: 2,
            ram_mb: 512,
            backend_tag: "container".into(),
        })
        .await
        .unwrap();
    let target_index = res.log_id.index;

    for (i, r) in rafts.iter().enumerate() {
        let mut ok = false;
        for _ in 0..80 {
            if r.metrics().borrow().last_applied.map(|l| l.index).unwrap_or(0) >= target_index {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ok, "Iroh/QUIC Raft node {} did not apply committed entry", i + 1);
        let (_, st) = sms[i].read_applied_state().unwrap();
        assert!(st.reservations.contains_key("cell:iroh:1"));
    }

    // Adversarial check: unauthorized 4th Iroh EndpointId connecting on OPENRAFT_ALPN MUST be rejected!
    let rogue_ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .bind()
        .await
        .unwrap();
    let target_addr = endpoints[0].addr();
    let rogue_result = tokio::time::timeout(Duration::from_secs(3), async {
        let conn = rogue_ep.connect(target_addr, OPENRAFT_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&[0, 0, 0, 2, b'{', b'}']).await?;
        let _ = send.finish();
        let mut rbuf = [0u8; 4];
        recv.read_exact(&mut rbuf).await?;
        Ok::<(), anyhow::Error>(())
    })
    .await;
    assert!(
        !matches!(rogue_result, Ok(Ok(()))),
        "Unauthorized Iroh EndpointId MUST be rejected by IrohOpenRaftProtocol"
    );

    let _ = rogue_ep.close().await;
    for r in rafts {
        let _ = r.shutdown().await;
    }
    for rt in routers {
        let _ = rt.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[allow(dead_code)]
fn _unused_path_ref(_: PathBuf) {}
