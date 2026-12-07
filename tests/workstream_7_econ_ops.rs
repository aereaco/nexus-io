//! Workstream 7 E2E Verification:
//! 1. PQ-Signed Binary Backup & Fail-Closed Restore (`NXBKUP01` with `CompositeMlDsa65Ed25519`)
//!    + Cross-Platform OS Service Unit Generation (`systemd`, `launchd`, `windows`)
//! 2. Randomized Storage Proof-of-Possession (`POST /api/v1/economy/challenges/run` + `/mesh/v1/blobs/.../prove`)
//! 3. Cryptographically Signed Node Claims (`EvidenceClassification::SignedNodeClaim`, honest epistemology)
//! 4. Reversible Escrow Disputes -> Appeal -> Dismiss/Refund vs Confirmed Slash
//! 5. Signed Epoch Settlement Receipt & `nexus::system` Projection (`sys_disputes`, `sys_slashes`, `sys_settlements`)
//! 6. Cluster Node Drain (`POST /api/v1/cluster/drain`) & Live Workload Evacuation

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::Bytes;
use nexus_io::artifact::{ArtifactSignatureEnvelope, DualDigest};
use nexus_io::daemon::client::{
    daemon_api_bytes_signed_tls, daemon_api_json_signed_tls, DaemonTlsClientConfig,
};
use nexus_io::daemon::econ_ops::canonical_node_attestation_bytes;
use nexus_io::daemon::nexus_db_plane::sync_system_tables_to_nexus_db;
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::db::Database;
use nexus_io::ops::{export_signed_backup, generate_service_unit, restore_signed_backup};
use nexus_io::security::crypto::{
    generate_signing_keypair, sign_message, verify_message, SignatureAlgorithm,
};
use nexus_io::security::{
    init_artifact_signer_identity, init_node_identity, init_operator_identity, ArtifactSignerScope,
    OperatorRole,
};
use nexus_io::storage::{BlobBridge, CasStore};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nexus-w7-{}-{}",
        label,
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn pick_free_port() -> u16 {
    loop {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        if let Some(rp) = port.checked_add(1000) {
            if std::net::TcpListener::bind(("127.0.0.1", rp)).is_ok() {
                return port;
            }
        }
    }
}

fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("w7-ca.key");
    let ca_cert = dir.join("w7-ca.crt");
    let srv_key = dir.join("w7-srv.key");
    let srv_csr = dir.join("w7-srv.csr");
    let srv_cert = dir.join("w7-srv.crt");
    let ext_file = dir.join("w7-srv.ext");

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
            "/CN=Nexus-W7-Test-CA",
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

fn minimal_wasm_run_42() -> Vec<u8> {
    vec![
        0x00, 0x61, 0x73, 0x6d, // \0asm
        0x01, 0x00, 0x00, 0x00, // version 1
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type 0: () -> i32
        0x03, 0x02, 0x01, 0x00, // func 0: type 0
        0x07, 0x07, 0x01, 0x03, b'r', b'u', b'n', 0x00, 0x00, // export "run"
        0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b, // i32.const 42; end
    ]
}

#[tokio::test]
async fn workstream7_pq_signed_backup_restore_and_service_units() {
    let tmp = make_temp_dir("backup");
    let src_dir = tmp.join("src-node");
    let dst_dir = tmp.join("dst-node");
    let tamper_dir = tmp.join("tamper-node");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&dst_dir).unwrap();
    std::fs::create_dir_all(&tamper_dir).unwrap();

    // 1. Populate source NexusDb (SQL + native KV) & CasStore
    let src_db = nexus_db::NexusDb::open_disk(src_dir.join("nexus.db")).unwrap();
    src_db
        .query_scoped(
            "acme",
            "billing",
            "CREATE invoice:inv1 SET customer = 'Aerea', amount_micro_za = 250000;",
            vec![],
        )
        .unwrap();
    src_db
        .kv_put_raw_wal(1, "acme", "secrets", "k1", b"raw-binary-kv-\x00\xFF".to_vec())
        .unwrap();

    let src_cas_dir = src_dir.join("cas");
    let src_cas = CasStore::new(Arc::new(
        BlobBridge::new_in(Arc::new(Database::from_nexus_db(src_db.clone())), &src_cas_dir)
            .await
            .unwrap(),
    ));
    let blob_payload = b"NEXUS-W7-BACKUP-CAS-PAYLOAD-VERIFIED-BLAKE3".to_vec();
    let cid = src_cas
        .put_verified_blob("backups", "blobs/", Bytes::from(blob_payload.clone()))
        .await
        .unwrap();

    // 2. Export PQ Hybrid Composite (ML-DSA-65 + Ed25519) signed NXBKUP01 archive
    let (sk_b64, pk_b64) =
        generate_signing_keypair(SignatureAlgorithm::CompositeMlDsa65Ed25519).unwrap();
    let (_other_sk, other_pk) =
        generate_signing_keypair(SignatureAlgorithm::CompositeMlDsa65Ed25519).unwrap();
    let archive_path = tmp.join("cluster-backup.nxbkup");
    let manifest = export_signed_backup(
        &src_db,
        &src_cas_dir,
        &archive_path,
        "op-backup-pq",
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
        &sk_b64,
    )
    .expect("export PQ-signed backup");
    assert_eq!(manifest.version, 1);
    assert_eq!(manifest.sig_alg, SignatureAlgorithm::CompositeMlDsa65Ed25519);
    assert!(manifest.nexus_db_snapshot_bytes > 0);
    assert!(!manifest.cas_entries.is_empty());

    // 3. Fail-closed check #1: Tamper 1 byte in archive -> MUST fail BEFORE touching target DB/CAS!
    let tampered_path = tmp.join("cluster-backup-tampered.nxbkup");
    let mut tampered_bytes = std::fs::read(&archive_path).unwrap();
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] ^= 0xFF;
    std::fs::write(&tampered_path, &tampered_bytes).unwrap();

    let tamper_db = nexus_db::NexusDb::open_disk(tamper_dir.join("nexus.db")).unwrap();
    let tamper_cas_dir = tamper_dir.join("cas");
    let err_tamper = restore_signed_backup(
        &tampered_path,
        &tamper_db,
        &tamper_cas_dir,
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
        &pk_b64,
    )
    .expect_err("Tampered archive MUST fail closed");
    assert!(
        err_tamper.to_string().contains("integrity") || err_tamper.to_string().contains("BLAKE3"),
        "Unexpected tamper error: {}",
        err_tamper
    );
    assert!(
        tamper_db.kv_get_raw("acme", "secrets", "k1").unwrap().is_none(),
        "Target DB must remain untouched after failed tamper check"
    );
    assert!(
        !tamper_cas_dir.exists(),
        "Target CAS directory must not be created after failed tamper check"
    );

    // 4. Fail-closed check #2: Wrong public key -> MUST fail signature verification!
    let err_key = restore_signed_backup(
        &archive_path,
        &tamper_db,
        &tamper_cas_dir,
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
        &other_pk,
    )
    .expect_err("Wrong pubkey MUST fail signature verification");
    assert!(
        err_key.to_string().contains("signature"),
        "Unexpected key mismatch error: {}",
        err_key
    );

    // 5. Untampered restore into fresh destination node -> verify SQL, KV, and CAS match byte-for-byte!
    let dst_db = nexus_db::NexusDb::open_disk(dst_dir.join("nexus.db")).unwrap();
    let dst_cas_dir = dst_dir.join("cas");
    let restored_manifest = restore_signed_backup(
        &archive_path,
        &dst_db,
        &dst_cas_dir,
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
        &pk_b64,
    )
    .expect("restore untampered PQ-signed archive");
    assert_eq!(restored_manifest.payload_blake3_hex, manifest.payload_blake3_hex);

    let kv_val = dst_db
        .kv_get_raw("acme", "secrets", "k1")
        .unwrap()
        .expect("restored KV entry");
    assert_eq!(kv_val, b"raw-binary-kv-\x00\xFF");

    let sql_res = dst_db
        .query_scoped("acme", "billing", "SELECT * FROM invoice:inv1;", vec![])
        .unwrap();
    let sql_json = serde_json::to_string(&sql_res).unwrap();
    assert!(sql_json.contains("Aerea"), "Restored SQL row missing: {}", sql_json);
    assert!(sql_json.contains("250000"), "Restored SQL amount missing: {}", sql_json);

    let dst_cas = CasStore::new(Arc::new(
        BlobBridge::new_in(Arc::new(Database::from_nexus_db(dst_db.clone())), &dst_cas_dir)
            .await
            .unwrap(),
    ));
    let restored_blob = dst_cas
        .get_verified_blob("backups", "blobs/", &cid)
        .await
        .expect("restored CAS blob");
    assert_eq!(restored_blob.as_ref(), blob_payload.as_slice());

    // 6. Cross-platform OS service unit generation (`systemd`, `launchd`, `windows`)
    let bin = Path::new("/usr/local/bin/nexus");
    let cf = Path::new("/etc/nexus-io/cluster.json");
    let dd = Path::new("/var/lib/nexus-io/node-1");
    let cert = Path::new("/etc/nexus-io/tls.crt");
    let key = Path::new("/etc/nexus-io/tls.key");

    let sd = generate_service_unit("systemd", bin, "node-1", cf, dd, cert, key).unwrap();
    assert_eq!(sd.platform, "systemd");
    assert!(sd.content.contains("ExecStart="));
    assert!(sd.content.contains("Delegate=yes"));
    assert!(sd.content.contains("--overlay-wg"));

    let ld = generate_service_unit("launchd", bin, "node-1", cf, dd, cert, key).unwrap();
    assert_eq!(ld.platform, "launchd");
    assert!(ld.content.contains("<key>ProgramArguments</key>"));
    assert!(ld.content.contains("io.aerea.nexus.node-1"));

    let win = generate_service_unit("windows", bin, "node-1", cf, dd, cert, key).unwrap();
    assert_eq!(win.platform, "windows-service");
    assert!(win.content.contains("New-Service -Name \"NexusIO-node-1\""));
    assert!(win.content.contains("Start-Service -Name \"NexusIO-node-1\""));
}

#[tokio::test]
async fn workstream7_pos_challenges_node_claims_reversible_disputes_settlement_and_drain() {
    let tmp = make_temp_dir("cluster");
    let root = tmp.as_path();
    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(root);
    let tls = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: None,
    };

    let (admin, admin_pub) = init_operator_identity(
        &root.join("admin.key.json"),
        Some(&root.join("admin.pub.json")),
        "op-w7-admin",
        "org-w7",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();
    let (signer, signer_pub) = init_artifact_signer_identity(
        &root.join("signer.key.json"),
        Some(&root.join("signer.pub.json")),
        "signer-w7",
        "org-w7",
        ArtifactSignerScope {
            allowed_orgs: BTreeSet::from(["org-w7".to_string()]),
            allowed_artifact_types: BTreeSet::from([nexus_io::artifact::NEXUS_WASM_ARTIFACT_TYPE.to_string()]),
        },
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_locals = Vec::new();
    let mut node_dirs = Vec::new();
    for i in 1..=3 {
        let nid = format!("w7-node-{}", i);
        let ndir = root.join(&nid);
        let mesh_addr = format!("127.0.0.1:{}", pick_free_port());
        let api_addr = format!("127.0.0.1:{}", pick_free_port());
        let (nlocal, npub) = init_node_identity(
            &ndir,
            &nid,
            "org-w7",
            &mesh_addr,
            &api_addr,
            Some(&root.join(format!("{}.pub.json", nid))),
        )
        .unwrap();
        node_locals.push(nlocal);
        node_pubs.push(npub);
        node_dirs.push(ndir);
    }

    let cluster_file = root.join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_file,
        "grp-w7",
        "org-w7",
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
        cfg.cpu_cores = 4;
        cfg.ram_mb = 4096;
        cfg.storage_replication_factor = 2;
        #[cfg(feature = "exec-wasm")]
        {
            cfg.enable_wasm = true;
            cfg.wasm_slots = 4;
        }
        futs.push(spawn_node_daemon(cfg));
    }
    let daemons: Vec<SpawnedDaemonHandle> = futures::future::try_join_all(futs)
        .await
        .expect("spawn w7 daemons");

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let leaders: Vec<Option<u64>> = daemons
            .iter()
            .map(|d| d.state.openraft.raft.metrics().borrow().current_leader)
            .collect();
        let key_counts: Vec<usize> = daemons
            .iter()
            .map(|d| {
                d.state
                    .openraft
                    .state_machine
                    .read_applied_state()
                    .map(|(_, s)| s.key_registry.len())
                    .unwrap_or(0)
            })
            .collect();
        let all_same_leader = leaders[0].is_some() && leaders.iter().all(|l| *l == leaders[0]);
        let all_keys = key_counts.iter().all(|&c| c >= 5);
        if all_same_leader && all_keys {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "W7 cluster readiness timeout (leaders={:?}, key_counts={:?})",
            leaders,
            key_counts
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let api_url = daemons[0].api_url.clone();

    // =========================================================================
    // 1. Upload Replicated Blob -> Randomized Storage Proof-of-Possession (PoS)
    // =========================================================================
    let blob_data = b"NEXUS-W7-RANDOMIZED-POS-CHALLENGE-BLOB-0123456789ABCDEF".to_vec();
    let (put_st, _, put_body) = daemon_api_bytes_signed_tls(
        "PUT",
        &api_url,
        "/api/v1/storage/pos-bucket/ledger.bin",
        Some("application/octet-stream"),
        &blob_data,
        &[],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(put_st, 200, "PUT storage failed: {}", String::from_utf8_lossy(&put_body));
    let put_json: serde_json::Value = serde_json::from_slice(&put_body).unwrap();
    let cid = put_json["cid"].as_str().unwrap().to_string();
    let replicas: Vec<String> = put_json["replica_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(replicas.len(), 2);
    let target_replica = replicas[0].clone();

    // Challenge replica HOLDING the blob -> MUST pass with VerifiedStorageChallengeProof!
    let (ch1_st, ch1_json) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/economy/challenges/run",
        Some(&serde_json::json!({
            "target_node_id": target_replica,
            "bucket": "pos-bucket",
            "cid": cid,
            "challenge_window_index": 1
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(ch1_st, 200, "PoS challenge 1 failed: {}", ch1_json);
    assert_eq!(ch1_json["passed"], true, "Replica holding blob must pass PoS: {}", ch1_json);
    assert_eq!(ch1_json["classification"], "verified_storage_challenge_proof");

    // Physically delete the local CAS file on `target_replica` (other replica still holds it!)
    let target_idx = daemons
        .iter()
        .position(|d| d.state.node_id == target_replica)
        .unwrap();
    let cas_root = node_dirs[target_idx].join("cas");
    let mut removed_any = false;
    fn delete_cid_files(dir: &Path, cid: &str, removed: &mut bool) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    delete_cid_files(&p, cid, removed);
                } else if p.to_string_lossy().contains(cid) {
                    let _ = std::fs::remove_file(&p);
                    *removed = true;
                }
            }
        }
    }
    delete_cid_files(&cas_root, &cid, &mut removed_any);
    assert!(removed_any, "Expected to find and delete local CAS blob file on {}", target_replica);

    // Re-challenge `target_replica` -> MUST FAIL (`passed == false`)!
    let (ch2_st, ch2_json) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/economy/challenges/run",
        Some(&serde_json::json!({
            "target_node_id": target_replica,
            "bucket": "pos-bucket",
            "cid": cid,
            "challenge_window_index": 2
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(ch2_st, 200, "PoS challenge 2 RPC failed: {}", ch2_json);
    assert_eq!(
        ch2_json["passed"], false,
        "Replica missing local blob MUST fail PoS challenge: {}",
        ch2_json
    );
    let failed_chal_id = ch2_json["challenge"]["challenge_id"]
        .as_str()
        .unwrap()
        .to_string();

    // =========================================================================
    // 2. Cryptographically Signed Node Claims (`EvidenceClassification::SignedNodeClaim`)
    // =========================================================================
    let claim_ts = nexus_io::security::now_ms();
    let claim_payload = r#"{"gpu_model":"RTX 4090","renewable_claim_pct":100}"#;
    let canonical = canonical_node_attestation_bytes(
        &node_locals[0].node_id,
        "hardware_and_energy_self_claim",
        claim_payload,
        claim_ts,
    );
    let node_sig = sign_message(
        SignatureAlgorithm::Ed25519,
        &node_locals[0].ed25519_privkey,
        &canonical,
    )
    .unwrap();

    let (att_st, att_json) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/economy/attestations",
        Some(&serde_json::json!({
            "node_id": node_locals[0].node_id,
            "claim_kind": "hardware_and_energy_self_claim",
            "claim_payload_json": claim_payload,
            "sig_alg": "ed25519",
            "signature_b64": node_sig,
            "timestamp_ms": claim_ts
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(att_st, 200, "Valid node attestation failed: {}", att_json);
    assert_eq!(att_json["evidence"]["classification"], "signed_node_claim");
    assert_eq!(att_json["evidence"]["verified_signature"], true);
    let note = att_json["evidence"]["epistemology_note"].as_str().unwrap();
    assert!(
        note.contains("does not independently verify physical"),
        "Must preserve honest epistemology disclaimer: {}",
        note
    );

    // Tampered claim with same signature MUST be rejected 403 Forbidden!
    let (bad_att_st, _) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/economy/attestations",
        Some(&serde_json::json!({
            "node_id": node_locals[0].node_id,
            "claim_kind": "hardware_and_energy_self_claim",
            "claim_payload_json": r#"{"gpu_model":"FAKE H100","renewable_claim_pct":100}"#,
            "sig_alg": "ed25519",
            "signature_b64": node_sig,
            "timestamp_ms": claim_ts
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(bad_att_st, 403, "Tampered node claim signature MUST return 403 Forbidden");

    // =========================================================================
    // 3. Reversible Escrow Disputes -> Appeal -> Dismiss/Refund vs Confirmed Slash
    // =========================================================================
    let get_bal = |acct: &str| {
        let (_, applied) = daemons[0]
            .state
            .openraft
            .state_machine
            .read_applied_state()
            .unwrap();
        *applied.za_balances_micro.get(acct).unwrap_or(&0)
    };
    let node_acct = format!("node:{}", target_replica);
    let bal_before = get_bal(&node_acct);
    let plat_before = get_bal("platform:nexus-io");

    // Dispute A: Open -> Appeal -> Dismiss & Refund
    let (d1_st, d1_json) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/economy/disputes",
        Some(&serde_json::json!({
            "dispute_id": "disp-refund-1",
            "node_id": target_replica,
            "reason": "transient_pos_miss",
            "escrow_micro_za": 500,
            "failed_challenge_ids": [failed_chal_id]
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(d1_st, 200, "Open dispute A failed: {}", d1_json);
    assert_eq!(d1_json["state"], "escrowed");
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(get_bal(&node_acct), bal_before - 500);
    assert_eq!(get_bal("escrow:dispute:disp-refund-1"), 500);

    let (ap_st, ap_json) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/economy/disputes/disp-refund-1/appeal",
        Some(&serde_json::json!({
            "appeal_evidence": "Node experienced planned disk swap and re-synced from peer"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(ap_st, 200, "Appeal dispute A failed: {}", ap_json);
    assert_eq!(ap_json["state"], "appealed");

    let (res1_st, res1_json) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/economy/disputes/disp-refund-1/resolve",
        Some(&serde_json::json!({
            "slash": false,
            "resolution_note": "Appeal accepted; refunding escrowed micro-ZA"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(res1_st, 200, "Dismiss dispute A failed: {}", res1_json);
    assert_eq!(res1_json["state"], "dismissed_refunded");
    assert!(res1_json["slash_id"].is_null());
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(get_bal(&node_acct), bal_before, "Refund must restore exact pre-dispute balance");
    assert_eq!(get_bal("escrow:dispute:disp-refund-1"), 0);

    // Dispute B: Open -> Finalize Slash
    let (d2_st, _) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/economy/disputes",
        Some(&serde_json::json!({
            "dispute_id": "disp-slash-2",
            "node_id": target_replica,
            "reason": "confirmed_blob_data_loss",
            "escrow_micro_za": 400,
            "failed_challenge_ids": [failed_chal_id]
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(d2_st, 200);

    let (res2_st, res2_json) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/economy/disputes/disp-slash-2/resolve",
        Some(&serde_json::json!({
            "slash": true,
            "resolution_note": "Data loss confirmed across challenge window"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(res2_st, 200, "Slash dispute B failed: {}", res2_json);
    assert_eq!(res2_json["state"], "slashed_finalized");
    assert!(res2_json["slash_id"].as_str().is_some());
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(get_bal(&node_acct), bal_before - 400);
    assert_eq!(get_bal("escrow:dispute:disp-slash-2"), 0);
    assert_eq!(get_bal("platform:nexus-io"), plat_before + 400);

    // =========================================================================
    // 4. Signed Epoch Settlement & `nexus::system` SQL Projection
    // =========================================================================
    let (settle_st, settle_json) = daemon_api_json_signed_tls(
        "POST",
        &api_url,
        "/api/v1/economy/settle",
        Some(&serde_json::json!({ "epoch_id": "epoch-w7-final" })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(settle_st, 200, "Epoch settle failed: {}", settle_json);
    let receipt = &settle_json["receipt"];
    assert_eq!(receipt["epoch_id"], "epoch-w7-final");
    assert_eq!(receipt["slashes_finalized"], 1);
    assert_eq!(receipt["disputes_open"], 0);
    let digest = receipt["receipt_digest"].as_str().unwrap();
    assert!(digest.starts_with("blake3:"));
    let signer_kid = receipt["signer_key_id"].as_str().unwrap();
    let receipt_sig = receipt["signature_b64"].as_str().unwrap();
    let signer_pub = daemons
        .iter()
        .find(|d| d.state.node_id == signer_kid)
        .unwrap()
        .state
        .current_pubkey();
    verify_message(
        SignatureAlgorithm::Ed25519,
        &signer_pub,
        digest.as_bytes(),
        receipt_sig,
    )
    .expect("Epoch settlement receipt signature MUST verify against signer node pubkey");

    // Sync system tables into NexusDb on leader and verify SQL query over `nexus::system`!
    let wait_leader_idx = || async {
        let dl = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(idx) = daemons.iter().position(|d| {
                d.state.openraft.raft.metrics().borrow().current_leader
                    == Some(d.state.raft_node_id)
            }) {
                return idx;
            }
            assert!(Instant::now() < dl, "Leader unavailable");
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    };
    let leader_idx = wait_leader_idx().await;
    {
        let st_sync = daemons[leader_idx].state.clone();
        tokio::task::spawn_blocking(move || sync_system_tables_to_nexus_db(&st_sync))
            .await
            .unwrap();
    }

    let (q_st, q_json) = daemon_api_json_signed_tls(
        "POST",
        &daemons[leader_idx].api_url,
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "nexus",
            "db": "system",
            "surql": "SELECT * FROM sys_disputes; SELECT * FROM sys_slashes; SELECT * FROM sys_settlements;"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(q_st, 200, "nexus::system SQL query failed: {}", q_json);
    let q_str = q_json.to_string();
    assert!(q_str.contains("disp-refund-1"), "sys_disputes missing disp-refund-1: {}", q_str);
    assert!(q_str.contains("disp-slash-2"), "sys_disputes missing disp-slash-2: {}", q_str);
    assert!(q_str.contains("epoch-w7-final"), "sys_settlements missing epoch-w7-final: {}", q_str);

    // =========================================================================
    // 5. Cluster Drain (`POST /api/v1/cluster/drain`) & Workload Evacuation
    // =========================================================================
    #[cfg(feature = "exec-wasm")]
    {
        let wasm = minimal_wasm_run_42();
        let dual = DualDigest::compute_bytes(&wasm);
        let prov = ArtifactSignatureEnvelope::sign(
            &signer.key_id,
            "org-w7",
            &signer.ed25519_pubkey,
            &signer.ed25519_privkey,
            &dual.oci_digest(),
        )
        .unwrap();

        let mut dep_st = 0u16;
        let mut dep_json = serde_json::Value::Null;
        for _ in 0..5 {
            let cur_leader_idx = wait_leader_idx().await;
            let cur_leader_url = daemons[cur_leader_idx].api_url.clone();
            let (st, js) = daemon_api_json_signed_tls(
                "POST",
                &cur_leader_url,
                "/api/v1/cells/deploy",
                Some(&serde_json::json!({
                    "cell_id": "drain-test-svc",
                    "replica_id": "r0",
                    "backend": "wasm",
                    "artifact_b64": B64.encode(&wasm),
                    "artifact_provenance": prov,
                    "cpu_cores": 1,
                    "ram_mb": 64,
                    "entrypoint": "run",
                    "developer_id": "dev-w7"
                })),
                &admin.key_id,
                &admin.ed25519_privkey,
                Some(&tls),
            )
            .await
            .unwrap();
            dep_st = st;
            dep_json = js;
            if dep_st == 200 {
                break;
            }
            if dep_st == 503 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            break;
        }
        assert_eq!(dep_st, 200, "Deploy drain-test-svc failed: {}", dep_json);
        let host_a = dep_json["target_node_id"].as_str().unwrap().to_string();

        // Drain `host_a` -> must mark draining AND evacuate `drain-test-svc` to a healthy peer!
        let drain_leader_idx = wait_leader_idx().await;
        let drain_leader_url = daemons[drain_leader_idx].api_url.clone();
        let (dr_st, dr_json) = daemon_api_json_signed_tls(
            "POST",
            &drain_leader_url,
            "/api/v1/cluster/drain",
            Some(&serde_json::json!({
                "node_id": host_a,
                "draining": true
            })),
            &admin.key_id,
            &admin.ed25519_privkey,
            Some(&tls),
        )
        .await
        .unwrap();
        assert_eq!(dr_st, 200, "Cluster drain failed: {}", dr_json);
        assert_eq!(dr_json["draining"], true);
        let evacuated = dr_json["evacuated"].as_array().unwrap();
        assert_eq!(
            evacuated.len(),
            1,
            "Expected drain-test-svc to be evacuated off {}: {}",
            host_a,
            dr_json
        );
        let new_host = evacuated[0]["to_node_id"].as_str().unwrap();
        assert_ne!(new_host, host_a, "Evacuated workload must move to a different peer");
        assert_eq!(evacuated[0]["recovery_mode"], "cold_redeployed_from_artifact");

        // Confirm OpenRaft state reflects drained node & updated fencing_epoch == 2!
        tokio::time::sleep(Duration::from_millis(150)).await;
        let final_leader_idx = wait_leader_idx().await;
        let (_, applied) = daemons[final_leader_idx]
            .state
            .openraft
            .state_machine
            .read_applied_state()
            .unwrap();
        assert!(applied.drained_nodes.contains(&host_a));
        let dep_rec = applied
            .deployments
            .get("drain-test-svc:r0")
            .expect("evacuated deployment record");
        assert_eq!(dep_rec.target_node_id, new_host);
        assert_eq!(dep_rec.fencing_epoch, 2);
    }

    for d in daemons {
        d.shutdown().await;
    }
}
