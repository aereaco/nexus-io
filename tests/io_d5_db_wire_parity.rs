//! Workstream IO-D (D5) Modular Acceptance Suite:
//! PostgreSQL v3 & MySQL v10 Wire Protocol Parity:
//! 1. Non-loopback plaintext bind guard fails closed unless explicitly protected & opted in.
//! 2. Multi-node 3-node cluster where PG v3 Extended Query (`Parse`/`Bind`/`Execute`/`Sync`)
//!    and MySQL v10 Prepared Statements (`COM_STMT_PREPARE`/`COM_STMT_EXECUTE`) issued against
//!    a FOLLOWER node replicate mutations cluster-wide through leader WAL with true typed
//!    parameter binding (zero string interpolation; SQLi-like values stored verbatim).
//! 3. Unsupported PG binary param format codes and unsupported MySQL binary param types fail
//!    closed with explicit wire protocol errors instead of silently corrupting or running locally.
//! 4. Custom sharded namespace (`sharded_wire`) routed via `resolve_shard_for_namespace` over
//!    both PG v3 (`options=ns=sharded_wire`) and MySQL v10 (`database=sharded_wire/app`).

#![cfg(all(feature = "core", feature = "db-pgwire", feature = "db-mysqlwire"))]

use nexus_db::mysqlwire::MySqlWireSession;
use nexus_db::pgwire::PgWireSession;
use nexus_io::daemon::client::daemon_api_json_signed_tls;
use nexus_io::daemon::nexus_db_wire::validate_wire_listener_bind;
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::security::{init_node_identity, init_operator_identity, OperatorRole};
use openraft::ServerState;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct TestDir(PathBuf);
impl TestDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "nexus-iod5-{}-{}",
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

fn pg_startup_packet(user: &str, database: &str, ns: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes()); // PG v3.0
    for (k, v) in [
        ("user", user),
        ("database", database),
        ("options", &format!("ns={}", ns)),
    ] {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let total_len = (4 + body.len()) as i32;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&body);
    pkt
}

fn pg_frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&((4 + body.len()) as i32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

async fn pg_read_until_ready(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut acc = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if acc.windows(6).any(|w| w == [b'Z', 0, 0, 0, 5, b'I']) {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(2500), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => acc.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    acc
}

async fn mysql_read_reply(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut acc = Vec::new();
    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("mysql reply timeout")
        .expect("mysql read");
    acc.extend_from_slice(&buf[..n]);
    // Drain any immediately coalesced packets
    while let Ok(Ok(more)) =
        tokio::time::timeout(Duration::from_millis(60), stream.read(&mut buf)).await
    {
        if more == 0 {
            break;
        }
        acc.extend_from_slice(&buf[..more]);
    }
    acc
}

#[test]
fn io_d5_non_loopback_plaintext_bind_fails_closed() {
    // Loopback binds allowed with or without auth
    assert!(validate_wire_listener_bind("pgwire", "127.0.0.1:5432", false, false).is_ok());
    assert!(validate_wire_listener_bind("mysqlwire", "[::1]:3306", false, false).is_ok());
    // Non-loopback without auth -> rejected
    assert!(validate_wire_listener_bind("pgwire", "0.0.0.0:5432", false, true).is_err());
    // Non-loopback with auth but without explicit plaintext opt-in -> rejected
    assert!(validate_wire_listener_bind("pgwire", "0.0.0.0:5432", true, false).is_err());
    assert!(validate_wire_listener_bind("mysqlwire", "0.0.0.0:3306", true, false).is_err());
    // Non-loopback with BOTH auth AND explicit opt-in -> allowed
    assert!(validate_wire_listener_bind("pgwire", "0.0.0.0:5432", true, true).is_ok());
}

#[tokio::test]
async fn io_d5_pg_and_mysql_prepared_replicated_and_sharded_parity() {
    let dir = TestDir::new("cluster");
    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    let mut api_ports = Vec::new();
    let mut pg_ports = Vec::new();
    let mut my_ports = Vec::new();

    for i in 0..3 {
        let nid = format!("node-{}", i + 1);
        let ndir = dir.path().join(&nid);
        let mport = reserve_port();
        let aport = reserve_port();
        let pport = reserve_port();
        let myport = reserve_port();
        let (_, npub) = init_node_identity(
            &ndir,
            &nid,
            "org-iod5",
            &format!("127.0.0.1:{}", mport),
            &format!("127.0.0.1:{}", aport),
            None,
        )
        .unwrap();
        node_pubs.push(npub);
        node_dirs.push(ndir);
        api_ports.push(aport);
        pg_ports.push(pport);
        my_ports.push(myport);
    }

    let admin_key = dir.path().join("admin.key.json");
    let (admin, admin_pub) = init_operator_identity(
        &admin_key,
        None,
        "op-admin",
        "org-iod5",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();
    let cluster_path = dir.path().join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_path,
        "pool:iod5-wire",
        "org-iod5",
        &admin,
        &node_pubs,
        &[admin_pub],
        &[],
    )
    .unwrap();

    let mut daemons: Vec<SpawnedDaemonHandle> = Vec::new();
    for i in 0..3 {
        let mut cfg = NodeDaemonConfig::minimal(
            &node_pubs[i].node_id,
            cluster_path.clone(),
            node_dirs[i].clone(),
        );
        cfg.dev_allow_insecure_http = true;
        cfg.pgwire_addr = Some(format!("127.0.0.1:{}", pg_ports[i]));
        cfg.mysqlwire_addr = Some(format!("127.0.0.1:{}", my_ports[i]));
        cfg.wire_require_auth = false;
        daemons.push(spawn_node_daemon(cfg).await.expect("spawn daemon"));
    }

    // Wait for leader election + replicated key_registry readiness (3 nodes + 1 admin = 4 keys)
    let mut leader_idx = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        let mut all_keys_ready = true;
        for (i, d) in daemons.iter().enumerate() {
            let m = d.state.openraft.raft.metrics().borrow().clone();
            if m.state == ServerState::Leader && m.millis_since_quorum_ack.is_some() {
                leader_idx = Some(i);
            }
            let keys_n = d
                .state
                .openraft
                .state_machine
                .read_applied_state()
                .map(|(_, a)| a.key_registry.len())
                .unwrap_or(0);
            if keys_n < 4 {
                all_keys_ready = false;
            }
        }
        if leader_idx.is_some() && all_keys_ready {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let leader_idx = leader_idx.expect("3-node OpenRaft leader must elect");
    let follower_idx = (leader_idx + 1) % 3;
    let other_follower_idx = (leader_idx + 2) % 3;

    // -------------------------------------------------------------------------
    // 1. PG v3 Extended Query Mutation on FOLLOWER -> Replicates Cluster-Wide!
    // -------------------------------------------------------------------------
    let mut pg = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", pg_ports[follower_idx]))
        .await
        .expect("connect follower pgwire");
    pg.write_all(&pg_startup_packet("postgres", "main", "nexus"))
        .await
        .unwrap();
    let startup_resp = pg_read_until_ready(&mut pg).await;
    assert!(startup_resp.contains(&b'Z'), "PG startup must reach ReadyForQuery");

    // Verify binary param format rejection (fail closed!)
    let mut parse_b = Vec::new();
    parse_b.extend_from_slice(b"s_ins\0");
    parse_b.extend_from_slice(b"CREATE pg_item:1 SET title = $1, qty = $2;\0");
    parse_b.extend_from_slice(&0i16.to_be_bytes());
    let mut bad_bind = Vec::new();
    bad_bind.extend_from_slice(b"p_bad\0");
    bad_bind.extend_from_slice(b"s_ins\0");
    bad_bind.extend_from_slice(&1i16.to_be_bytes()); // 1 format code
    bad_bind.extend_from_slice(&1i16.to_be_bytes()); // binary format = 1 (unsupported!)
    bad_bind.extend_from_slice(&0i16.to_be_bytes());
    pg.write_all(&pg_frame(b'P', &parse_b)).await.unwrap();
    pg.write_all(&pg_frame(b'B', &bad_bind)).await.unwrap();
    pg.write_all(&pg_frame(b'S', &[])).await.unwrap();
    let bad_resp = pg_read_until_ready(&mut pg).await;
    assert!(
        String::from_utf8_lossy(&bad_resp).contains("binary parameter format"),
        "PG binary format code must fail closed explicitly: {:?}",
        String::from_utf8_lossy(&bad_resp)
    );

    // Valid PG Extended Query with SQLi-like text param + integer param
    let sqli_title = "safe'; DELETE pg_item; --";
    let mut good_bind = Vec::new();
    good_bind.extend_from_slice(b"p_ok\0");
    good_bind.extend_from_slice(b"s_ins\0");
    good_bind.extend_from_slice(&0i16.to_be_bytes()); // all text
    good_bind.extend_from_slice(&2i16.to_be_bytes()); // 2 params
    good_bind.extend_from_slice(&(sqli_title.len() as i32).to_be_bytes());
    good_bind.extend_from_slice(sqli_title.as_bytes());
    good_bind.extend_from_slice(&2i32.to_be_bytes());
    good_bind.extend_from_slice(b"42");
    good_bind.extend_from_slice(&0i16.to_be_bytes());
    let mut exec_b = Vec::new();
    exec_b.extend_from_slice(b"p_ok\0");
    exec_b.extend_from_slice(&0i32.to_be_bytes());
    pg.write_all(&pg_frame(b'B', &good_bind)).await.unwrap();
    pg.write_all(&pg_frame(b'E', &exec_b)).await.unwrap();
    pg.write_all(&pg_frame(b'S', &[])).await.unwrap();
    let exec_resp = pg_read_until_ready(&mut pg).await;
    let exec_txt = String::from_utf8_lossy(&exec_resp);
    assert!(
        exec_txt.contains("SELECT 1")
            && exec_txt.contains("safe'; DELETE pg_item; --")
            && !exec_txt.contains("SERROR\0"),
        "PG Extended mutation on follower must succeed: {:?}",
        exec_txt
    );

    // Verify mutation replicated to the OTHER follower node via `/api/v1/db/query`!
    let other_api = format!("http://127.0.0.1:{}", api_ports[other_follower_idx]);
    let mut replicated_pg = false;
    for _ in 0..30 {
        let (st, j) = daemon_api_json_signed_tls(
            "POST",
            &other_api,
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "nexus",
                "db": "main",
                "surql": "SELECT * FROM pg_item;"
            })),
            &admin.key_id,
            &admin.ed25519_privkey,
            None,
        )
        .await
        .unwrap();
        if st == 200 && j.to_string().contains("safe'; DELETE pg_item; --") {
            replicated_pg = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(
        replicated_pg,
        "PG Extended prepared mutation on follower MUST replicate cluster-wide to other nodes!"
    );

    // -------------------------------------------------------------------------
    // 2. MySQL v10 Prepared Statement Mutation on FOLLOWER -> Replicates Cluster-Wide!
    // -------------------------------------------------------------------------
    let mut my = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", my_ports[follower_idx]))
        .await
        .expect("connect follower mysqlwire");
    let _greeting = mysql_read_reply(&mut my).await;
    my.write_all(&MySqlWireSession::encode_handshake_response("root", "", "main"))
        .await
        .unwrap();
    let hs_reply = mysql_read_reply(&mut my).await;
    assert_eq!(hs_reply.get(4).copied(), Some(0x00), "MySQL handshake OK");

    // COM_STMT_PREPARE with `?` placeholders (plus `?` inside a string literal that must NOT be rewritten!)
    let prep_sql = b"\x16CREATE my_item:1 SET note = 'what?', label = ?, score = ?;";
    my.write_all(&MySqlWireSession::encode_packet(0, prep_sql))
        .await
        .unwrap();
    let prep_resp = mysql_read_reply(&mut my).await;
    assert_eq!(prep_resp.get(4).copied(), Some(0x00), "COM_STMT_PREPARE OK");
    let stmt_id = u32::from_le_bytes([prep_resp[5], prep_resp[6], prep_resp[7], prep_resp[8]]);
    let num_params = u16::from_le_bytes([prep_resp[11], prep_resp[12]]);
    assert_eq!(num_params, 2, "Quoted '?' must not be counted as a parameter");

    // Verify unsupported binary param type (0xFF) fails closed with MySQL ERR (0xFF header)
    let mut bad_exec = vec![0x17];
    bad_exec.extend_from_slice(&stmt_id.to_le_bytes());
    bad_exec.push(0x00);
    bad_exec.extend_from_slice(&1u32.to_le_bytes());
    bad_exec.push(0x00); // null bitmap
    bad_exec.push(0x01); // new_params_bound
    bad_exec.extend_from_slice(&[0x99, 0x00, 0x08, 0x00]); // unsupported type 0x99
    my.write_all(&MySqlWireSession::encode_packet(0, &bad_exec))
        .await
        .unwrap();
    let bad_my = mysql_read_reply(&mut my).await;
    assert_eq!(
        bad_my.get(4).copied(),
        Some(0xFF),
        "Unsupported MySQL binary param type must return ERR packet"
    );

    // Valid COM_STMT_EXECUTE with SQLi-like UTF-8 string + i64 score
    let my_label = "O'Reilly'; DELETE my_item;";
    let mut exec_pkt = vec![0x17];
    exec_pkt.extend_from_slice(&stmt_id.to_le_bytes());
    exec_pkt.push(0x00);
    exec_pkt.extend_from_slice(&1u32.to_le_bytes());
    exec_pkt.push(0x00); // null bitmap
    exec_pkt.push(0x01); // new_params_bound
    exec_pkt.extend_from_slice(&[0xFD, 0x00, 0x08, 0x00]); // VAR_STRING + LONGLONG
    exec_pkt.push(my_label.len() as u8);
    exec_pkt.extend_from_slice(my_label.as_bytes());
    exec_pkt.extend_from_slice(&99i64.to_le_bytes());
    my.write_all(&MySqlWireSession::encode_packet(0, &exec_pkt))
        .await
        .unwrap();
    let my_res = mysql_read_reply(&mut my).await;
    assert_ne!(
        my_res.get(4).copied(),
        Some(0xFF),
        "MySQL COM_STMT_EXECUTE mutation must succeed: {:?}",
        String::from_utf8_lossy(&my_res)
    );

    // Verify MySQL prepared mutation replicated to the OTHER follower node!
    let mut replicated_my = false;
    for _ in 0..30 {
        let (st, j) = daemon_api_json_signed_tls(
            "POST",
            &other_api,
            "/api/v1/db/query",
            Some(&serde_json::json!({
                "ns": "nexus",
                "db": "main",
                "surql": "SELECT * FROM my_item;"
            })),
            &admin.key_id,
            &admin.ed25519_privkey,
            None,
        )
        .await
        .unwrap();
        let s = j.to_string();
        if st == 200 && s.contains("O'Reilly'; DELETE my_item;") && s.contains("what?") {
            replicated_my = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(
        replicated_my,
        "MySQL COM_STMT_EXECUTE mutation on follower MUST replicate cluster-wide!"
    );

    // -------------------------------------------------------------------------
    // 3. Shard-Aware Routing over PG v3 AND MySQL v10!
    // -------------------------------------------------------------------------
    let leader_api = format!("http://127.0.0.1:{}", api_ports[leader_idx]);
    let (sh_st, sh_j) = daemon_api_json_signed_tls(
        "POST",
        &leader_api,
        "/api/v1/db/shards",
        Some(&serde_json::json!({
            "shard_id": "shard-wire-ns",
            "namespace": "sharded_wire",
            "primary_node_id": node_pubs[leader_idx].node_id,
            "replica_node_ids": [node_pubs[0].node_id, node_pubs[1].node_id, node_pubs[2].node_id]
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sh_st, 200, "Shard creation must succeed: {}", sh_j);
    // Allow OpenRaft placement map to replicate to follower
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Connect over PG v3 targeting `options=ns=sharded_wire` on follower!
    let mut pg_sh =
        tokio::net::TcpStream::connect(format!("127.0.0.1:{}", pg_ports[follower_idx]))
            .await
            .unwrap();
    pg_sh
        .write_all(&pg_startup_packet("postgres", "app", "sharded_wire"))
        .await
        .unwrap();
    let _ = pg_read_until_ready(&mut pg_sh).await;
    pg_sh
        .write_all(&PgWireSession::encode_query_frame(
            "CREATE shard_doc:pg1 SET via = 'pgwire-sharded';",
        ))
        .await
        .unwrap();
    let pg_sh_res = pg_read_until_ready(&mut pg_sh).await;
    let pg_sh_txt = String::from_utf8_lossy(&pg_sh_res);
    assert!(
        pg_sh_txt.contains("SELECT 1") && !pg_sh_txt.contains("SERROR\0"),
        "PG sharded mutation failed: {:?}",
        pg_sh_txt
    );

    // Connect over MySQL v10 targeting `sharded_wire/app` on follower!
    let mut my_sh =
        tokio::net::TcpStream::connect(format!("127.0.0.1:{}", my_ports[follower_idx]))
            .await
            .unwrap();
    let _ = mysql_read_reply(&mut my_sh).await;
    my_sh
        .write_all(&MySqlWireSession::encode_handshake_response(
            "root",
            "",
            "sharded_wire/app",
        ))
        .await
        .unwrap();
    let hs2 = mysql_read_reply(&mut my_sh).await;
    assert_eq!(hs2.get(4).copied(), Some(0x00));
    my_sh
        .write_all(&MySqlWireSession::encode_query_packet(
            "CREATE shard_doc:my1 SET via = 'mysql-sharded';",
        ))
        .await
        .unwrap();
    let my_sh_res = mysql_read_reply(&mut my_sh).await;
    assert_ne!(my_sh_res.get(4).copied(), Some(0xFF));

    // Confirm BOTH rows live in the dedicated shard (`shard-wire-ns`) and NOT in default unsharded DB!
    let (_, shard_rows) = daemon_api_json_signed_tls(
        "POST",
        &leader_api,
        "/api/v1/db/query",
        Some(&serde_json::json!({
            "ns": "sharded_wire",
            "db": "app",
            "surql": "SELECT * FROM shard_doc;"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    let shard_txt = shard_rows.to_string();
    assert!(
        shard_txt.contains("pgwire-sharded") && shard_txt.contains("mysql-sharded"),
        "Both PG and MySQL writes must route to dedicated shard: {}",
        shard_txt
    );
    let default_db_rows = daemons[leader_idx]
        .state
        .nexus_db
        .query_scoped("sharded_wire", "app", "SELECT * FROM shard_doc;", vec![])
        .unwrap();
    assert!(
        default_db_rows.is_empty(),
        "Sharded PG/MySQL writes must NOT leak into the default unsharded NexusDb: {:?}",
        default_db_rows
    );

    for d in daemons {
        d.shutdown().await;
    }
}
