//! NexusDb Multi-Shard Namespace Sharding E2E Verification:
//! 1. OpenRaft `ShardPlacementMap` (`POST /api/v1/db/shards`, `GET /api/v1/db/shards`)
//! 2. True horizontal partitioning: Shard A (`alpha` on node-2/node-3) and Shard B (`beta` on
//!    node-3/node-1) store and replicate WAL ONLY to their assigned nodes (non-holders store 0 shard bytes!)
//! 3. Transparent cross-node routing for SurrealQL & raw-byte KV + per-shard RYW commit barriers
//! 4. Live shard migration (`POST /api/v1/db/shards/{id}/migrate`): fences old primary, streams raw
//!    binary `NXDBSNAP` to new primary + replicas, atomically cuts over, preserves pre/post data
//! 5. `nexus::system` projection (`sys_db_shards`)

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nexus_io::daemon::client::{
    daemon_api_bytes_signed_tls, daemon_api_json_signed_tls, DaemonTlsClientConfig,
};
use nexus_io::daemon::nexus_db_plane::sync_system_tables_to_nexus_db;
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::security::{init_node_identity, init_operator_identity, OperatorRole};
use serde_json::{json, Value};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nexus-sharding-{}-{}",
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
    let ca_key = dir.join("sh-ca.key");
    let ca_cert = dir.join("sh-ca.crt");
    let srv_key = dir.join("sh-srv.key");
    let srv_csr = dir.join("sh-srv.csr");
    let srv_cert = dir.join("sh-srv.crt");
    let ext_file = dir.join("sh-srv.ext");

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
            "/CN=Nexus-Sharding-Test-CA",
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

#[tokio::test]
async fn nexus_db_multi_shard_partitioning_ryw_and_live_migration() {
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
        "op-sh-admin",
        "org-sh",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    for i in 1..=3 {
        let nid = format!("sh-node-{}", i);
        let ndir = root.join(&nid);
        let mesh_addr = format!("127.0.0.1:{}", pick_free_port());
        let api_addr = format!("127.0.0.1:{}", pick_free_port());
        let (_, npub) = init_node_identity(
            &ndir,
            &nid,
            "org-sh",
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
        "grp-sh",
        "org-sh",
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
        .expect("spawn sharding daemons");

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

    let url1 = daemons[0].api_url.clone();
    let url2 = daemons[1].api_url.clone();
    let url3 = daemons[2].api_url.clone();

    // 1. Reserved `nexus` system namespace MUST be rejected from custom sharding!
    let (st_sys, _) = daemon_api_json_signed_tls(
        "POST",
        &url1,
        "/api/v1/db/shards",
        Some(&json!({
            "shard_id": "shard-sys",
            "namespace": "nexus",
            "primary_node_id": "sh-node-1",
            "replica_node_ids": ["sh-node-2"]
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_sys, 400, "System namespace 'nexus' must not be moved to a custom shard");

    // 2. Assign two independent namespace shards across distinct node subsets:
    //    - `shard-alpha` (`alpha`): Primary=sh-node-2, Replica=[sh-node-3] (sh-node-1 is non-holder!)
    //    - `shard-beta`  (`beta`):  Primary=sh-node-3, Replica=[sh-node-1] (sh-node-2 is non-holder!)
    let (st_a, js_a) = daemon_api_json_signed_tls(
        "POST",
        &url1,
        "/api/v1/db/shards",
        Some(&json!({
            "shard_id": "shard-alpha",
            "namespace": "alpha",
            "primary_node_id": "sh-node-2",
            "replica_node_ids": ["sh-node-3"]
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_a, 200, "Assign shard-alpha failed: {}", js_a);

    let (st_b, js_b) = daemon_api_json_signed_tls(
        "POST",
        &url1,
        "/api/v1/db/shards",
        Some(&json!({
            "shard_id": "shard-beta",
            "namespace": "beta",
            "primary_node_id": "sh-node-3",
            "replica_node_ids": ["sh-node-1"]
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_b, 200, "Assign shard-beta failed: {}", js_b);
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 3. Write SurrealQL + raw binary KV into `alpha` through NON-HOLDER `sh-node-1`!
    let (w_a_st, w_a_js) = daemon_api_json_signed_tls(
        "POST",
        &url1,
        "/api/v1/db/query",
        Some(&json!({
            "ns": "alpha",
            "db": "app",
            "surql": "CREATE order:ord1 SET customer = 'AlphaCorp', total = 420;"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(w_a_st, 200, "Sharded write alpha failed: {}", w_a_js);
    assert_eq!(w_a_js["shard_id"], "shard-alpha");
    assert_eq!(w_a_js["commit_pos"]["group_id"], "shard-alpha");
    let alpha_pos_token = format!(
        "shard-alpha:{}:{}",
        w_a_js["commit_pos"]["term"].as_u64().unwrap(),
        w_a_js["commit_pos"]["lsn"].as_u64().unwrap()
    );

    let raw_kv = b"SHARD-ALPHA-RAW-KV-\x00\xDE\xAD\xBE\xEF\xFF".to_vec();
    let (kv_st, _, kv_body) = daemon_api_bytes_signed_tls(
        "PUT",
        &url1, // non-holder routes directly to shard-alpha primary (sh-node-2)!
        "/api/v1/db/kv/alpha/secrets/k1",
        Some("application/octet-stream"),
        &raw_kv,
        &[],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(kv_st, 200, "Sharded KV PUT failed: {}", String::from_utf8_lossy(&kv_body));
    let kv_js: Value = serde_json::from_slice(&kv_body).unwrap();
    assert_eq!(kv_js["shard_id"], "shard-alpha");
    assert_eq!(kv_js["replicated_acks"], 2);

    // Write into `beta` through NON-HOLDER `sh-node-2`!
    let (w_b_st, w_b_js) = daemon_api_json_signed_tls(
        "POST",
        &url2,
        "/api/v1/db/query",
        Some(&json!({
            "ns": "beta",
            "db": "app",
            "surql": "CREATE widget:w1 SET label = 'BetaWidget';"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(w_b_st, 200, "Sharded write beta failed: {}", w_b_js);
    assert_eq!(w_b_js["shard_id"], "shard-beta");

    // Prove TRUE horizontal partitioning on disk:
    // - sh-node-1 MUST NOT have `shards/shard-alpha` on disk!
    // - sh-node-2 MUST NOT have `shards/shard-beta` on disk!
    assert!(
        !node_dirs[0].join("shards").join("shard-alpha").exists(),
        "Non-holder sh-node-1 must NOT store shard-alpha on disk"
    );
    assert!(
        node_dirs[1].join("shards").join("shard-alpha").join("nexus.db").exists(),
        "Primary sh-node-2 must hold shard-alpha on disk"
    );
    assert!(
        node_dirs[2].join("shards").join("shard-alpha").join("nexus.db").exists(),
        "Replica sh-node-3 must hold shard-alpha on disk"
    );
    assert!(
        !node_dirs[1].join("shards").join("shard-beta").exists(),
        "Non-holder sh-node-2 must NOT store shard-beta on disk"
    );

    // 4. Per-shard RYW barrier read on replica `sh-node-3` + transparent proxy read on non-holder `sh-node-1`!
    let r_body = serde_json::to_vec(&json!({
        "ns": "alpha",
        "db": "app",
        "surql": "SELECT * FROM order:ord1;"
    }))
    .unwrap();
    let (r_rep_st, _, r_rep_bytes) = daemon_api_bytes_signed_tls(
        "POST",
        &url3,
        "/api/v1/db/query",
        Some("application/json"),
        &r_body,
        &[("X-Nexus-Min-Commit-Pos".to_string(), alpha_pos_token.clone())],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(r_rep_st, 200, "Replica RYW read failed: {}", String::from_utf8_lossy(&r_rep_bytes));
    assert!(String::from_utf8_lossy(&r_rep_bytes).contains("AlphaCorp"));

    // Cross-shard RYW token mismatch MUST fail 400 Bad Request!
    let (r_bad_st, _, _) = daemon_api_bytes_signed_tls(
        "POST",
        &url3,
        "/api/v1/db/query",
        Some("application/json"),
        &r_body,
        &[("X-Nexus-Min-Commit-Pos".to_string(), "shard-beta:1:1".to_string())],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(r_bad_st, 400, "Mismatched shard RYW commit pos MUST fail closed");

    // Non-holder transparent KV GET proxy from `sh-node-1`!
    let (kv_get_st, _, kv_get_bytes) = daemon_api_bytes_signed_tls(
        "GET",
        &url1,
        "/api/v1/db/kv/alpha/secrets/k1",
        None,
        &[],
        &[],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(kv_get_st, 200);
    assert_eq!(kv_get_bytes.as_ref(), raw_kv.as_slice());

    // 5. LIVE SHARD MIGRATION: move `shard-alpha` from Primary `sh-node-2` + Replica `sh-node-3`
    //    to NEW Primary `sh-node-1` + NEW Replica `sh-node-2`!
    let (mig_st, mig_js) = daemon_api_json_signed_tls(
        "POST",
        &url1,
        "/api/v1/db/shards/shard-alpha/migrate",
        Some(&json!({
            "new_primary_node_id": "sh-node-1",
            "new_replica_node_ids": ["sh-node-2"]
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(mig_st, 200, "Live shard migration failed: {}", mig_js);
    assert_eq!(mig_js["previous_primary"], "sh-node-2");
    assert_eq!(mig_js["new_primary"], "sh-node-1");
    assert!(mig_js["snapshot_bytes"].as_u64().unwrap() > 0);
    assert!(mig_js["fencing_epoch"].as_u64().unwrap() >= 3);
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Verify new primary `sh-node-1` now holds `shard-alpha` on disk AND serves pre-migration data!
    assert!(node_dirs[0].join("shards").join("shard-alpha").join("nexus.db").exists());
    let (kv_post_mig_st, _, kv_post_mig_bytes) = daemon_api_bytes_signed_tls(
        "GET",
        &url1,
        "/api/v1/db/kv/alpha/secrets/k1",
        None,
        &[],
        &[],
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(kv_post_mig_st, 200);
    assert_eq!(kv_post_mig_bytes.as_ref(), raw_kv.as_slice());

    // Post-migration write routed through old primary `sh-node-2` -> lands on NEW primary `sh-node-1`,
    // readable from now-non-holder `sh-node-3`!
    let (w2_st, w2_js) = daemon_api_json_signed_tls(
        "POST",
        &url2,
        "/api/v1/db/query",
        Some(&json!({
            "ns": "alpha",
            "db": "app",
            "surql": "CREATE order:ord2 SET customer = 'PostMigCorp', total = 999;"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(w2_st, 200, "Post-migration write failed: {}", w2_js);

    let (r_post_st, r_post_js) = daemon_api_json_signed_tls(
        "POST",
        &url3,
        "/api/v1/db/query",
        Some(&json!({
            "ns": "alpha",
            "db": "app",
            "surql": "SELECT * FROM order;"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(r_post_st, 200, "Post-migration read failed: {}", r_post_js);
    let r_str = r_post_js.to_string();
    assert!(r_str.contains("AlphaCorp"), "Missing pre-migration row: {}", r_str);
    assert!(r_str.contains("PostMigCorp"), "Missing post-migration row: {}", r_str);

    // 6. Verify `sys_db_shards` projection inside `nexus::system`!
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

    let (sys_st, sys_js) = daemon_api_json_signed_tls(
        "POST",
        &daemons[leader_idx].api_url,
        "/api/v1/db/query",
        Some(&json!({
            "ns": "nexus",
            "db": "system",
            "surql": "SELECT * FROM sys_db_shards;"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(sys_st, 200, "sys_db_shards query failed: {}", sys_js);
    let sys_str = sys_js.to_string();
    assert!(sys_str.contains("shard-alpha") && sys_str.contains("shard-beta"));
    assert!(sys_str.contains("sh-node-1"));

    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&tmp);
}
