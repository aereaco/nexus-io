//! Workstream IO-C Integrated Acceptance Suite:
//! - Layer 1A: WireGuard `nexus0` interface discovery, precedence, link-local filtering, and bind validation.
//! - Layer 1B: Atomic CAS conditional writes (`If-Match` / `If-None-Match`), BLAKE3 ETag consistency,
//!             on-disk corruption rejection (`BlobIntegrityError`), `ListObjectsV2` pagination,
//!             durable replicated tombstones, and restart survival.
//! - Layer 2: Unified `UxGateway` optional listeners (Port 8000 Surreal direct, Port 3900 S3 direct,
//!            Port 9090 OpenMetrics, `/_nexus/metrics`, `/s3/*`), public auth preservation, fail-closed
//!            non-loopback auth, and explicit bind-failure startup rejection.
//! - Layer 3: Real OpenMetrics 1.0 counters & local-node gauges on gateway AND 3-node `NexusNodeDaemon`.
//! - Layer 4: Structured Nushell `storage status` / `storage list` / `storage delete` commands AND
//!            authenticated daemon `GET /api/v1/storage/status` separating local vs replicated state.

#![cfg(feature = "core")]

use nexus_io::daemon::client::{
    daemon_api_bytes_signed_tls, daemon_api_json_signed_tls, daemon_api_raw_bytes_tls,
};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::db::Database;
use nexus_io::observability::OPENMETRICS_CONTENT_TYPE;
use nexus_io::security::{init_node_identity, init_operator_identity, OperatorRole};
use nexus_io::storage::wireguard::{
    select_overlay_interface_from_addrs, InterfaceAddrEntry, OverlayDiscoverySource,
};
use nexus_io::storage::BlobBridge;
use nexus_io::ux::gateway::{
    is_loopback_bind_addr, validate_bind_addr, GatewayConfig, UxGateway,
};
use openraft::ServerState;
use salvo::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

struct TestDir(PathBuf);
impl TestDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "nexus-ioc-{}-{}",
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
    // Fallback outside Windows Hyper-V ephemeral range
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
    panic!("Unable to reserve non-excluded ephemeral port");
}

async fn spawn_router_on_ephemeral(
    router: Router,
) -> (String, salvo::server::ServerHandle, tokio::task::JoinHandle<()>) {
    let port = reserve_port();
    let addr = format!("127.0.0.1:{}", port);
    let acceptor = TcpListener::new(addr.clone()).try_bind().await.expect("bind router");
    let server = Server::new(acceptor);
    let srv_handle = server.handle();
    let handle = tokio::spawn(async move {
        server.serve(router).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (format!("http://{}", addr), srv_handle, handle)
}

async fn stop_router(srv_handle: salvo::server::ServerHandle, task: tokio::task::JoinHandle<()>) {
    srv_handle.stop_graceful(None);
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

fn extract_header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

#[tokio::test]
async fn io_c_1_wireguard_nexus0_discovery_and_listener_bind_fail_closed() {
    // 1. WireGuard `nexus0` discovery precedence & link-local/loopback filtering
    let addrs = vec![
        InterfaceAddrEntry {
            name: "wg0".into(),
            ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
        },
        InterfaceAddrEntry {
            name: "nexus0".into(),
            ip: IpAddr::V6("fe80::42".parse::<Ipv6Addr>().unwrap()),
        },
        InterfaceAddrEntry {
            name: "nexus0".into(),
            ip: IpAddr::V4(Ipv4Addr::new(100, 64, 5, 6)),
        },
        InterfaceAddrEntry {
            name: "nexus0".into(),
            ip: IpAddr::V6("fdab:cdef:0123::1".parse::<Ipv6Addr>().unwrap()),
        },
    ];
    let discovered = select_overlay_interface_from_addrs(None, Some(51820), &addrs).unwrap();
    assert_eq!(discovered.interface_name, "nexus0");
    assert_eq!(discovered.source, OverlayDiscoverySource::CanonicalNexus0);
    assert_eq!(discovered.ipv4, Some(Ipv4Addr::new(100, 64, 5, 6)));
    assert_eq!(
        discovered.ipv6,
        Some("fdab:cdef:0123::1".parse::<Ipv6Addr>().unwrap())
    );
    assert!(select_overlay_interface_from_addrs(None, None, &[]).is_none());

    // 2. Loopback classification & bind-address validation (fail-closed)
    assert!(is_loopback_bind_addr("127.0.0.1:9090"));
    assert!(is_loopback_bind_addr("[::1]:9090"));
    assert!(is_loopback_bind_addr("localhost:9090"));
    assert!(!is_loopback_bind_addr("0.0.0.0:9090"));
    assert!(!is_loopback_bind_addr("192.168.1.50:9090"));
    assert!(!is_loopback_bind_addr("not-a-valid-bind"));
    assert!(validate_bind_addr("", "metrics_bind").is_err());
    assert!(validate_bind_addr("bad-address-no-port", "s3_direct_bind").is_err());

    // 3. Explicit bind-failure rejection: occupied port MUST cause `UxGateway::start()` to return Err!
    let dir = TestDir::new("bind-fail");
    let db = Arc::new(Database::open_mem());
    let bridge = Arc::new(BlobBridge::new_in(db.clone(), dir.path()).await.unwrap());
    let occupied = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap().to_string();
    let cfg = GatewayConfig {
        enable_https: false,
        enable_http: false,
        enable_s3_direct: true,
        s3_direct_bind: occupied_addr.clone(),
        ..GatewayConfig::default()
    };
    let gw = UxGateway::new(db, bridge, cfg);
    let err = gw
        .start()
        .await
        .expect_err("UxGateway::start MUST fail explicitly when S3 direct port is occupied");
    assert!(
        err.to_string().contains(&occupied_addr),
        "Expected error referencing occupied bind '{}', got: {}",
        occupied_addr,
        err
    );
    drop(occupied);
}

#[tokio::test]
async fn io_c_2_surreal_direct_port_8000_real_rpc_sql_and_public_auth_semantics() {
    let dir = TestDir::new("surreal-8000");
    let db = Arc::new(Database::open_mem());
    let bridge = Arc::new(BlobBridge::new_in(db.clone(), dir.path()).await.unwrap());
    let cfg = GatewayConfig {
        enable_https: false,
        enable_surreal_direct: true,
        ..GatewayConfig::default()
    };
    let gw = UxGateway::new(db.clone(), bridge, cfg);
    let (base, srv_h, handle) = spawn_router_on_ephemeral(gw.build_surreal_direct_router()).await;

    // 1. Pre-recovery: `/ready` and `/sql` return 503, while `/health` returns 200.
    let (sc_h, _, _) = daemon_api_raw_bytes_tls("GET", &base, "/health", None, &[], None, &[], None)
        .await
        .unwrap();
    assert_eq!(sc_h, 200);
    let (sc_r0, _, _) = daemon_api_raw_bytes_tls("GET", &base, "/ready", None, &[], None, &[], None)
        .await
        .unwrap();
    assert_eq!(sc_r0, 503);
    let (sc_pre_sql, _, _) = daemon_api_raw_bytes_tls(
        "POST",
        &base,
        "/sql",
        Some("text/plain"),
        b"RETURN 1;",
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_pre_sql, 503, "/sql must fail closed 503 before storage boot recovery");

    // 2. Complete storage boot recovery -> `/ready` becomes 200.
    gw.reconcile_storage_on_boot().await.unwrap();
    let (sc_r1, _, _) = daemon_api_raw_bytes_tls("GET", &base, "/ready", None, &[], None, &[], None)
        .await
        .unwrap();
    assert_eq!(sc_r1, 200);

    // 3. Unauthenticated `/sql` and `/rpc` MUST be rejected with 401 (never 501 stub!).
    let (sc_unauth_sql, _, _) = daemon_api_raw_bytes_tls(
        "POST",
        &base,
        "/sql",
        Some("text/plain"),
        b"RETURN 1;",
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_unauth_sql, 401);
    let (sc_unauth_rpc, _, _) = daemon_api_raw_bytes_tls(
        "POST",
        &base,
        "/rpc",
        Some("application/json"),
        br#"{"id":1,"method":"info","params":[]}"#,
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_unauth_rpc, 401);

    // 4. Public auth flows (`/signin` & `/signup`) MUST retain their public semantics on Port 8000
    //    (NOT accidentally intercepted with 401 by IamMiddleware!).
    db.inner
        .query_scoped(
            "nexus",
            "main",
            "DEFINE USER ioc_admin ON DATABASE PASSWORD 'StrongPass!2026' ROLES OWNER;",
            vec![],
        )
        .expect("define ioc_admin");

    // `/signup` without AC reaches the public SurrealAuthHandler (403, NOT 401!)
    let (sc_su_pub, _, _) = daemon_api_raw_bytes_tls(
        "POST",
        &base,
        "/signup",
        Some("application/json"),
        br#"{"user":"x","pass":"y"}"#,
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_su_pub, 403, "/signup must reach public SurrealAuthHandler (not 401 IAM block)");

    // Public `/signin` succeeds 200 without any prior Authorization header!
    let signin_body = serde_json::to_vec(&serde_json::json!({
        "user": "ioc_admin",
        "pass": "StrongPass!2026",
        "NS": "nexus",
        "DB": "main"
    }))
    .unwrap();
    let (sc_si, _, body_si) = daemon_api_raw_bytes_tls(
        "POST",
        &base,
        "/signin",
        Some("application/json"),
        &signin_body,
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        sc_si,
        200,
        "Public /signin on Port 8000 must succeed without prior token: {}",
        String::from_utf8_lossy(&body_si)
    );
    let si_json: serde_json::Value = serde_json::from_slice(&body_si).unwrap();
    let token = si_json["token"].as_str().expect("signin JWT token").to_string();

    // 5. Authenticated `POST /sql` and `POST /rpc` execute real NexusDb queries (zero 501 stub)!
    let auth_hdrs = vec![
        ("Authorization".to_string(), format!("Bearer {}", token)),
        ("Surreal-NS".to_string(), "nexus".to_string()),
        ("Surreal-DB".to_string(), "main".to_string()),
    ];
    let (sc_sql, _, body_sql) = daemon_api_raw_bytes_tls(
        "POST",
        &base,
        "/sql",
        Some("text/plain"),
        b"CREATE widgets:w1 SET name = 'port8000-real'; SELECT * FROM widgets:w1;",
        None,
        &auth_hdrs,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_sql, 200, "/sql failed: {}", String::from_utf8_lossy(&body_sql));
    assert!(
        String::from_utf8_lossy(&body_sql).contains("port8000-real"),
        "Unexpected /sql body: {}",
        String::from_utf8_lossy(&body_sql)
    );

    let (sc_rpc, _, body_rpc) = daemon_api_raw_bytes_tls(
        "POST",
        &base,
        "/rpc",
        Some("application/json"),
        br#"{"id":7,"method":"query","params":["SELECT name FROM widgets:w1;"]}"#,
        None,
        &auth_hdrs,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_rpc, 200, "/rpc failed: {}", String::from_utf8_lossy(&body_rpc));
    assert!(
        String::from_utf8_lossy(&body_rpc).contains("port8000-real"),
        "Unexpected /rpc body: {}",
        String::from_utf8_lossy(&body_rpc)
    );

    stop_router(srv_h, handle).await;
}

fn mint_db_jwt(db: &Database, ns: &str, database: &str, user: &str, pass: &str, role: &str) -> String {
    db.inner
        .query_scoped(
            ns,
            database,
            &format!(
                "DEFINE USER {} ON DATABASE PASSWORD '{}' ROLES {};",
                user, pass, role
            ),
            vec![],
        )
        .expect("DEFINE USER");
    db.inner
        .signin_user(ns, database, user, pass)
        .expect("signin_user")
        .0
}

#[tokio::test]
async fn io_c_3_s3_direct_port_3900_primary_s3_cas_pagination_integrity_and_restart() {
    let dir = TestDir::new("s3-3900");
    let db_path = dir.path().join("nexus.db");
    let blob_dir = dir.path().join("blobs");

    // Scope 1: Full S3 CRUD, CAS, pagination, unsupported 501, RBAC, and corruption detection
    let doc_etag: String;
    {
        let db = Arc::new(Database::from_nexus_db(
            nexus_db::NexusDb::open_disk(&db_path).expect("open disk db"),
        ));
        let bridge = Arc::new(BlobBridge::new_in(db.clone(), &blob_dir).await.unwrap());
        let cfg = GatewayConfig {
            enable_https: false,
            enable_rpc: true,
            enable_s3: true,
            enable_s3_direct: true,
            enable_metrics: true,
            ..GatewayConfig::default()
        };
        let gw = UxGateway::new(db.clone(), bridge.clone(), cfg);
        let (main_url, s_main, h_main) = spawn_router_on_ephemeral(gw.build_main_router()).await;
        let (s3_url, s_s3, h_s3) = spawn_router_on_ephemeral(gw.build_s3_direct_router()).await;

        // Pre-recovery: Port 3900 MUST return 503!
        let (sc_pre, _, _) =
            daemon_api_raw_bytes_tls("GET", &s3_url, "/", None, &[], None, &[], None)
                .await
                .unwrap();
        assert_eq!(sc_pre, 503);

        gw.reconcile_storage_on_boot().await.unwrap();

        // Unauthenticated Port 3900 & `/s3/*` MUST return 401!
        let (sc_u1, _, _) =
            daemon_api_raw_bytes_tls("GET", &s3_url, "/media/a.txt", None, &[], None, &[], None)
                .await
                .unwrap();
        assert_eq!(sc_u1, 401);
        let (sc_u2, _, _) = daemon_api_raw_bytes_tls(
            "GET",
            &main_url,
            "/s3/media/a.txt",
            None,
            &[],
            None,
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_u2, 401);

        // Mint a real owner/admin token AND a read-only viewer token via NexusDb auth!
        let admin_tok = mint_db_jwt(&db, "nexus", "system", "s3_owner", "OwnerPass!123", "OWNER");
        let viewer_tok = mint_db_jwt(&db, "nexus", "system", "s3_viewer", "ViewerPass!123", "VIEWER");

        let owner_hdrs = vec![("Authorization".to_string(), format!("Bearer {}", admin_tok))];
        let viewer_hdrs = vec![("Authorization".to_string(), format!("Bearer {}", viewer_tok))];

        // RBAC: Viewer lacks BlobWrite -> 403 on PUT & DELETE!
        let (sc_vput, _, _) = daemon_api_raw_bytes_tls(
            "PUT",
            &s3_url,
            "/media/blocked.txt",
            Some("text/plain"),
            b"nope",
            None,
            &viewer_hdrs,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_vput, 403);

        // CreateBucket on Port 3900 -> ListBuckets via primary `/s3`!
        let (sc_cb, _, _) = daemon_api_raw_bytes_tls(
            "PUT",
            &s3_url,
            "/media",
            None,
            &[],
            None,
            &owner_hdrs,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_cb, 200);

        let (sc_lb, _, body_lb) = daemon_api_raw_bytes_tls(
            "GET",
            &main_url,
            "/s3",
            None,
            &[],
            None,
            &owner_hdrs,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_lb, 200);
        assert!(String::from_utf8_lossy(&body_lb).contains("<Name>media</Name>"));

        // PutObject with If-None-Match: * on Port 3900 -> consistent BLAKE3 ETag across PUT/HEAD/GET!
        let mut put1_hdrs = owner_hdrs.clone();
        put1_hdrs.push(("If-None-Match".to_string(), "*".to_string()));
        let (sc_p1, hdrs_p1, _) = daemon_api_raw_bytes_tls(
            "PUT",
            &s3_url,
            "/media/doc.txt",
            Some("text/plain"),
            b"hello-blake3-v1",
            None,
            &put1_hdrs,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_p1, 200);
        let etag1 = extract_header(&hdrs_p1, "etag").expect("ETag header");
        let cid1 = extract_header(&hdrs_p1, "x-nexus-blob-cid").expect("x-nexus-blob-cid");
        assert_eq!(etag1, format!("\"{}\"", cid1));
        assert_eq!(cid1, blake3::hash(b"hello-blake3-v1").to_hex().to_string());

        // Duplicate If-None-Match: * MUST fail 412 Precondition Failed!
        let (sc_p1_dup, _, _) = daemon_api_raw_bytes_tls(
            "PUT",
            &s3_url,
            "/media/doc.txt",
            Some("text/plain"),
            b"overwrite-attempt",
            None,
            &put1_hdrs,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_p1_dup, 412);

        // If-Match with matching ETag succeeds; wrong ETag fails 412!
        let mut bad_im = owner_hdrs.clone();
        bad_im.push(("If-Match".to_string(), "\"0000\"".to_string()));
        let (sc_bad_im, _, _) = daemon_api_raw_bytes_tls(
            "PUT",
            &s3_url,
            "/media/doc.txt",
            Some("text/plain"),
            b"v2",
            None,
            &bad_im,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_bad_im, 412);

        let mut good_im = owner_hdrs.clone();
        good_im.push(("If-Match".to_string(), etag1));
        let (sc_p2, hdrs_p2, _) = daemon_api_raw_bytes_tls(
            "PUT",
            &s3_url,
            "/media/doc.txt",
            Some("text/plain"),
            b"hello-blake3-v2",
            None,
            &good_im,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_p2, 200);
        doc_etag = extract_header(&hdrs_p2, "x-nexus-blob-cid").unwrap();

        // Cross-surface consistency: HEAD & GET via primary `/s3/media/doc.txt` match Port 3900 PUT!
        let (sc_hd, hdrs_hd, _) = daemon_api_raw_bytes_tls(
            "HEAD",
            &main_url,
            "/s3/media/doc.txt",
            None,
            &[],
            None,
            &viewer_hdrs,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_hd, 200);
        assert_eq!(
            extract_header(&hdrs_hd, "etag").as_deref(),
            Some(format!("\"{}\"", doc_etag).as_str())
        );
        assert_eq!(extract_header(&hdrs_hd, "content-type").as_deref(), Some("text/plain"));

        let (sc_get, hdrs_get, body_get) = daemon_api_raw_bytes_tls(
            "GET",
            &main_url,
            "/s3/media/doc.txt",
            None,
            &[],
            None,
            &viewer_hdrs,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_get, 200);
        assert_eq!(body_get.as_ref(), b"hello-blake3-v2");
        assert_eq!(
            extract_header(&hdrs_get, "etag").as_deref(),
            Some(format!("\"{}\"", doc_etag).as_str())
        );

        // ListObjectsV2 pagination (`max-keys=2` + `continuation-token`) across 5 keys
        for k in ["pg/a", "pg/b", "pg/c", "pg/d", "pg/e"] {
            let (sc, _, _) = daemon_api_raw_bytes_tls(
                "PUT",
                &s3_url,
                &format!("/media/{}", k),
                Some("application/octet-stream"),
                k.as_bytes(),
                None,
                &owner_hdrs,
                None,
            )
            .await
            .unwrap();
            assert_eq!(sc, 200);
        }
        let mut json_hdrs = viewer_hdrs.clone();
        json_hdrs.push(("Accept".to_string(), "application/json".to_string()));
        let mut collected = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let path = match &token {
                Some(t) => format!("/media?list-type=2&prefix=pg/&max-keys=2&continuation-token={}", t),
                None => "/media?list-type=2&prefix=pg/&max-keys=2".to_string(),
            };
            let (sc, _, body) = daemon_api_raw_bytes_tls(
                "GET",
                &s3_url,
                &path,
                None,
                &[],
                None,
                &json_hdrs,
                None,
            )
            .await
            .unwrap();
            assert_eq!(sc, 200);
            let pg: serde_json::Value = serde_json::from_slice(&body).unwrap();
            for o in pg["objects"].as_array().unwrap() {
                collected.push(o["key"].as_str().unwrap().to_string());
            }
            if pg["is_truncated"].as_bool().unwrap() {
                token = pg["next_continuation_token"].as_str().map(String::from);
                assert!(token.is_some());
            } else {
                break;
            }
        }
        assert_eq!(collected, vec!["pg/a", "pg/b", "pg/c", "pg/d", "pg/e"]);

        // Explicitly unsupported S3 features MUST return 501 NotImplemented (never fake!)
        for bad_q in [
            "/media/doc.txt?uploads",
            "/media/doc.txt?acl",
            "/media?policy",
            "/media?versioning",
            "/media?list-type=2&delimiter=/",
        ] {
            let (sc_501, _, body_501) = daemon_api_raw_bytes_tls(
                "GET",
                &s3_url,
                bad_q,
                None,
                &[],
                None,
                &owner_hdrs,
                None,
            )
            .await
            .unwrap();
            assert_eq!(
                sc_501,
                501,
                "Unsupported '{}' must return 501 NotImplemented, got {}: {}",
                bad_q,
                sc_501,
                String::from_utf8_lossy(&body_501)
            );
            assert!(String::from_utf8_lossy(&body_501).contains("NotImplemented"));
        }

        // Durable DELETE tombstone
        let (sc_del, _, _) = daemon_api_raw_bytes_tls(
            "DELETE",
            &s3_url,
            "/media/pg/e",
            None,
            &[],
            None,
            &owner_hdrs,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_del, 204);
        let (sc_after_del, _, _) = daemon_api_raw_bytes_tls(
            "GET",
            &s3_url,
            "/media/pg/e",
            None,
            &[],
            None,
            &viewer_hdrs,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sc_after_del, 404);

        // On-disk CAS corruption MUST fail closed 500 and increment `blob_corrupt_reads`!
        let corrupt_before = nexus_io::observability::global_metrics()
            .snapshot()
            .blob_corrupt_reads;
        if let Some(blob_file) = bridge.local_blob_path(&doc_etag) {
            std::fs::write(&blob_file, b"tampered-on-disk-payload").unwrap();
            let (sc_corrupt, _, body_corrupt) = daemon_api_raw_bytes_tls(
                "GET",
                &s3_url,
                "/media/doc.txt",
                None,
                &[],
                None,
                &viewer_hdrs,
                None,
            )
            .await
            .unwrap();
            assert_eq!(
                sc_corrupt,
                500,
                "Corrupt CAS blob MUST fail closed 500, got {}: {}",
                sc_corrupt,
                String::from_utf8_lossy(&body_corrupt)
            );
            let corrupt_after = nexus_io::observability::global_metrics()
                .snapshot()
                .blob_corrupt_reads;
            assert!(
                corrupt_after > corrupt_before,
                "blob_corrupt_reads must increment on BLAKE3 tamper"
            );
        }

        stop_router(s_main, h_main).await;
        stop_router(s_s3, h_s3).await;
    }

    // Scope 2: Restart persistence — reopen disk DB & BlobBridge and confirm surviving objects + tombstones!
    {
        let db2 = Arc::new(Database::from_nexus_db(
            nexus_db::NexusDb::open_disk(&db_path).expect("reopen disk db"),
        ));
        let bridge2 = Arc::new(BlobBridge::new_in(db2, &blob_dir).await.unwrap());
        assert!(bridge2.list_buckets().await.unwrap().contains(&"media".to_string()));
        assert_eq!(
            bridge2.get_object("media", "pg/a").await.unwrap().unwrap().as_ref(),
            b"pg/a"
        );
        assert!(
            bridge2.get_object("media", "pg/e").await.unwrap().is_none(),
            "Deleted tombstone must survive restart"
        );
    }
}

#[tokio::test]
async fn io_c_4_openmetrics_auth_boundaries_and_3node_daemon_storage_status_and_tombstones() {
    // Part A: Gateway Port 9090 (loopback vs non-loopback auth) & primary `/_nexus/metrics`
    let gdir = TestDir::new("gw-metrics");
    let db = Arc::new(Database::open_mem());
    let bridge = Arc::new(BlobBridge::new_in(db.clone(), gdir.path()).await.unwrap());
    bridge.create_bucket("m-bkt").await.unwrap();
    bridge
        .put_object("m-bkt", "k1", bytes::Bytes::from_static(b"metric-val"))
        .await
        .unwrap();
    let cfg = GatewayConfig {
        enable_https: false,
        enable_metrics: true,
        ..GatewayConfig::default()
    };
    let gw = UxGateway::new(db.clone(), bridge, cfg);
    gw.reconcile_storage_on_boot().await.unwrap();

    let (m_lo_url, s_lo, h_lo) = spawn_router_on_ephemeral(gw.build_metrics_router(false)).await;
    let (m_ext_url, s_ext, h_ext) = spawn_router_on_ephemeral(gw.build_metrics_router(true)).await;
    let (main_url, s_main, h_main) = spawn_router_on_ephemeral(gw.build_main_router()).await;

    // Loopback Port 9090 succeeds with strict OpenMetrics 1.0 format!
    let (sc_lo, hdrs_lo, body_lo) =
        daemon_api_raw_bytes_tls("GET", &m_lo_url, "/metrics", None, &[], None, &[], None)
            .await
            .unwrap();
    assert_eq!(sc_lo, 200);
    assert_eq!(
        extract_header(&hdrs_lo, "content-type").as_deref(),
        Some(OPENMETRICS_CONTENT_TYPE)
    );
    let text_lo = String::from_utf8_lossy(&body_lo);
    assert!(text_lo.ends_with("# EOF\n"));
    assert!(text_lo.contains("nexus_gateway_storage_ready 1\n"));
    assert!(text_lo.contains("nexus_local_storage_objects 1\n"));
    assert!(!text_lo.contains("TODO"));

    // Non-loopback Port 9090 & primary `/_nexus/metrics` MUST fail closed 401 when unauthenticated!
    let (sc_ext_u, _, _) =
        daemon_api_raw_bytes_tls("GET", &m_ext_url, "/metrics", None, &[], None, &[], None)
            .await
            .unwrap();
    assert_eq!(sc_ext_u, 401);
    let (sc_main_u, _, _) = daemon_api_raw_bytes_tls(
        "GET",
        &main_url,
        "/_nexus/metrics",
        None,
        &[],
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_main_u, 401);

    let tok = mint_db_jwt(&db, "nexus", "system", "metrics_reader", "MetricsPass!1", "VIEWER");
    let auth_hdrs = vec![("Authorization".to_string(), format!("Bearer {}", tok))];
    let (sc_ext_ok, _, body_ext_ok) = daemon_api_raw_bytes_tls(
        "GET",
        &m_ext_url,
        "/metrics",
        None,
        &[],
        None,
        &auth_hdrs,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_ext_ok, 200);
    assert!(String::from_utf8_lossy(&body_ext_ok).ends_with("# EOF\n"));

    stop_router(s_lo, h_lo).await;
    stop_router(s_ext, h_ext).await;
    stop_router(s_main, h_main).await;

    // Part B: Live 3-node `NexusNodeDaemon` cluster -> atomic Raft CAS S3, replicated tombstones,
    // authenticated `/metrics` (real OpenRaft/WAL/peers gauges), and `/api/v1/storage/status`!
    let cdir = TestDir::new("daemon-ioc");
    let (admin, admin_pub) = init_operator_identity(
        &cdir.path().join("admin.json"),
        None,
        "op-ioc-admin",
        "org-ioc",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();
    let (reader, reader_pub) = init_operator_identity(
        &cdir.path().join("reader.json"),
        None,
        "op-ioc-reader",
        "org-ioc",
        OperatorRole::ReadOnly,
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    for i in 1..=3 {
        let nd = cdir.path().join(format!("node-{}", i));
        std::fs::create_dir_all(&nd).unwrap();
        let mesh_addr = format!("127.0.0.1:{}", reserve_port());
        let api_addr = format!("127.0.0.1:{}", reserve_port());
        let (_, np) = init_node_identity(
            &nd,
            &format!("node-{}", i),
            "org-ioc",
            &mesh_addr,
            &api_addr,
            None,
        )
        .unwrap();
        node_pubs.push(np);
        node_dirs.push(nd);
    }
    let cluster_path = cdir.path().join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_path,
        "group-ioc",
        "org-ioc",
        &admin,
        &node_pubs,
        &[admin_pub, reader_pub],
        &[],
    )
    .unwrap();

    let mut daemons: Vec<SpawnedDaemonHandle> = Vec::new();
    for i in 0..3 {
        let mut dcfg = NodeDaemonConfig::minimal(
            node_pubs[i].node_id.clone(),
            cluster_path.clone(),
            node_dirs[i].clone(),
        );
        dcfg.dev_allow_insecure_http = true;
        dcfg.dev_allow_unsigned_artifacts = true;
        dcfg.enable_wasm = false;
        daemons.push(spawn_node_daemon(dcfg).await.expect("spawn daemon"));
    }

    // Wait for OpenRaft leader + follower + committed bootstrap key_registry
    let mut leader_i = None;
    let mut follower_i = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while tokio::time::Instant::now() < deadline {
        leader_i = None;
        follower_i = None;
        for (i, d) in daemons.iter().enumerate() {
            let m = d.state.openraft.raft.metrics().borrow().clone();
            let keys_ok = d
                .state
                .openraft
                .state_machine
                .read_applied_state()
                .map(|(_, s)| {
                    s.key_registry.contains_key(&admin.key_id)
                        && s.key_registry.contains_key(&reader.key_id)
                })
                .unwrap_or(false);
            if !keys_ok || m.current_leader.is_none() {
                continue;
            }
            if m.state == ServerState::Leader && m.millis_since_quorum_ack.is_some() {
                leader_i = Some(i);
            } else if m.state == ServerState::Follower && follower_i.is_none() {
                follower_i = Some(i);
            }
        }
        if leader_i.is_some() && follower_i.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let leader_i = leader_i.expect("leader elected");
    let follower_i = follower_i.expect("follower present");

    // 1. Unauthenticated `/metrics` and `/api/v1/storage/status` MUST return 401!
    let (sc_m0, _, _) = daemon_api_raw_bytes_tls(
        "GET",
        &daemons[leader_i].api_url,
        "/metrics",
        None,
        &[],
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_m0, 401);
    let (sc_s0, _, _) = daemon_api_raw_bytes_tls(
        "GET",
        &daemons[leader_i].api_url,
        "/api/v1/storage/status",
        None,
        &[],
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_s0, 401);

    // 2. Consensus-atomic S3 PUT (`If-None-Match: *`) + conflict `412` + `HEAD` + replicated `DELETE` tombstone!
    let (sc_dp1, hdrs_dp1, _) = daemon_api_bytes_signed_tls(
        "PUT",
        &daemons[leader_i].api_url,
        "/api/v1/storage/cluster-bkt/obj1.txt",
        Some("text/plain"),
        b"cluster-cas-v1",
        &[("If-None-Match".to_string(), "*".to_string())],
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_dp1, 200);
    let cluster_cid = extract_header(&hdrs_dp1, "x-nexus-blob-cid").expect("cluster cid");

    let (sc_dp_dup, _, _) = daemon_api_bytes_signed_tls(
        "PUT",
        &daemons[leader_i].api_url,
        "/api/v1/storage/cluster-bkt/obj1.txt",
        Some("text/plain"),
        b"cluster-cas-dup",
        &[("If-None-Match".to_string(), "*".to_string())],
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_dp_dup, 412, "OpenRaft RecordObjectMetadata must enforce atomic If-None-Match: *");

    // Wait for Raft replication to follower & verify HEAD + GET on follower!
    let rep_dl = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < rep_dl {
        let has_obj = daemons[follower_i]
            .state
            .openraft
            .state_machine
            .read_applied_state()
            .map(|(_, s)| s.storage_objects.contains_key("cluster-bkt/obj1.txt"))
            .unwrap_or(false);
        if has_obj {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let (sc_fhead, hdrs_fhead, _) = daemon_api_bytes_signed_tls(
        "HEAD",
        &daemons[follower_i].api_url,
        "/s3/cluster-bkt/obj1.txt",
        None,
        &[],
        &[],
        &reader.key_id,
        &reader.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_fhead, 200);
    assert_eq!(
        extract_header(&hdrs_fhead, "etag").as_deref(),
        Some(format!("\"{}\"", cluster_cid).as_str())
    );

    // Durable replicated DELETE -> tombstones replicate to follower!
    let (sc_ddel, _) = daemon_api_json_signed_tls(
        "DELETE",
        &daemons[leader_i].api_url,
        "/api/v1/storage/cluster-bkt/obj1.txt",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_ddel, 200);

    let tomb_dl = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < tomb_dl {
        let has_tomb = daemons[follower_i]
            .state
            .openraft
            .state_machine
            .read_applied_state()
            .map(|(_, s)| s.storage_tombstones.contains_key("cluster-bkt/obj1.txt"))
            .unwrap_or(false);
        if has_tomb {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // 3. Authenticated ReadOnly `GET /api/v1/storage/status` on FOLLOWER distinguishes local vs replicated!
    let (sc_st, st_json) = daemon_api_json_signed_tls(
        "GET",
        &daemons[follower_i].api_url,
        "/api/v1/storage/status",
        None,
        &reader.key_id,
        &reader.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_st, 200, "storage/status failed: {}", st_json);
    assert!(st_json["local"].is_object());
    assert_eq!(st_json["replicated_metadata"]["object_count"], 0);
    assert!(st_json["replicated_metadata"]["tombstone_count"].as_u64().unwrap() >= 1);
    assert_eq!(st_json["peers"]["configured_peers"], 3);
    assert!(st_json["peers"]["healthy_peers"].as_u64().unwrap() >= 1);
    assert_eq!(st_json["overlay"]["configured_interface"], "nexus0");

    // 4. Authenticated ReadOnly `GET /metrics` on LEADER & FOLLOWER reports honest local node gauges!
    let (sc_lm, hdrs_lm, body_lm) = daemon_api_bytes_signed_tls(
        "GET",
        &daemons[leader_i].api_url,
        "/metrics",
        None,
        &[],
        &[],
        &reader.key_id,
        &reader.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_lm, 200);
    assert_eq!(
        extract_header(&hdrs_lm, "content-type").as_deref(),
        Some(OPENMETRICS_CONTENT_TYPE)
    );
    let lm_text = String::from_utf8_lossy(&body_lm);
    assert!(lm_text.ends_with("# EOF\n"));
    assert!(lm_text.contains("nexus_node_raft_is_leader 1\n"));
    assert!(lm_text.contains("nexus_node_raft_voters 3\n"));
    assert!(lm_text.contains("nexus_node_peers_configured 3\n"));

    let (sc_fm, _, body_fm) = daemon_api_bytes_signed_tls(
        "GET",
        &daemons[follower_i].api_url,
        "/metrics",
        None,
        &[],
        &[],
        &reader.key_id,
        &reader.ed25519_privkey,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_fm, 200);
    let fm_text = String::from_utf8_lossy(&body_fm);
    assert!(fm_text.contains("nexus_node_raft_is_leader 0\n"));

    for d in daemons {
        d.shutdown().await;
    }
}

#[cfg(feature = "ops-shell")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn io_c_5_nushell_storage_status_list_and_delete_operational_commands() {
    use nexus_io::storage::{
        StorageBucketCreateCommand, StorageDeleteCommand, StorageListCommand, StoragePutCommand,
        StorageStatusCommand, WireGuardManager,
    };
    use nu_protocol::engine::{EngineState, Stack, StateWorkingSet};
    use nu_protocol::PipelineData;

    let dir = TestDir::new("nu-storage");
    let db = Arc::new(Database::open_mem());
    let bridge = Arc::new(BlobBridge::new_in(db.clone(), dir.path()).await.unwrap());
    let wg = WireGuardManager::new(db.clone()).await.unwrap();
    let _ = wg.generate_keypair().await.unwrap();
    wg.add_peer("peer-pk-base64-demo", "198.51.100.10:51820")
        .await
        .unwrap();

    let mut engine_state = EngineState::new();
    let mut working_set = StateWorkingSet::new(&engine_state);
    working_set.add_decl(Box::new(StorageBucketCreateCommand {
        bridge: bridge.clone(),
    }));
    working_set.add_decl(Box::new(StoragePutCommand {
        bridge: bridge.clone(),
    }));
    working_set.add_decl(Box::new(StorageListCommand {
        bridge: bridge.clone(),
    }));
    working_set.add_decl(Box::new(StorageDeleteCommand {
        bridge: bridge.clone(),
    }));
    working_set.add_decl(Box::new(StorageStatusCommand {
        bridge: bridge.clone(),
        db: db.clone(),
    }));
    engine_state.merge_delta(working_set.render()).unwrap();

    let eval = |src: &str| -> nu_protocol::Value {
        let mut ws = StateWorkingSet::new(&engine_state);
        let block = nu_parser::parse(&mut ws, None, src.as_bytes(), false);
        assert!(ws.parse_errors.is_empty(), "Parse errors for '{}': {:?}", src, ws.parse_errors);
        let mut es = engine_state.clone();
        es.merge_delta(ws.render()).unwrap();
        let mut stack = Stack::new();
        let out = nu_engine::eval_block::<nu_protocol::debugger::WithoutDebug>(
            &es,
            &mut stack,
            &block,
            PipelineData::empty(),
        )
        .expect("eval nu command");
        out.body.into_value(nu_protocol::Span::test_data()).unwrap()
    };

    let _ = eval("storage bucket create ops-bkt");
    let _ = eval("storage put ops-bkt hello.txt 'world-1'");
    let _ = eval("storage put ops-bkt temp.txt 'world-2'");

    let listed = eval("storage list ops-bkt");
    let rows = listed.as_list().expect("storage list must return Nushell list");
    assert_eq!(rows.len(), 2);

    let del_res = eval("storage delete ops-bkt temp.txt");
    let del_rec = del_res.as_record().expect("storage delete record");
    assert_eq!(del_rec.get("deleted").unwrap().as_bool().unwrap(), true);

    let st_val = eval("storage status");
    let st_rec = st_val
        .as_record()
        .expect("storage status must return structured Nushell record, never a stub string");
    assert_eq!(st_rec.get("status").unwrap().as_str().unwrap(), "ok");
    let local = st_rec.get("local_storage").unwrap().as_record().unwrap();
    assert_eq!(local.get("scope").unwrap().as_str().unwrap(), "local_node_cas");
    assert!(local.get("buckets").unwrap().as_int().unwrap() >= 1);
    assert_eq!(local.get("objects").unwrap().as_int().unwrap(), 1);
    assert_eq!(local.get("tombstones").unwrap().as_int().unwrap(), 1);
    let overlay = st_rec.get("overlay_mesh").unwrap().as_record().unwrap();
    assert_eq!(overlay.get("configured_peers").unwrap().as_int().unwrap(), 1);
    assert_eq!(overlay.get("connected_peers").unwrap().as_int().unwrap(), 0);
}
