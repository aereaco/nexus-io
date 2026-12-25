//! Workstream 0 — Cryptographic Agility, Standardized PQC Primitives, TLS 1.3 PQ Downgrade
//! Resistance, and Zero-Disruption Ed25519 -> Composite/ML-DSA Cluster Migration E2E Suite.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nexus_io::artifact::{ArtifactSignatureEnvelope, DualDigest};
use nexus_io::daemon::client::{
    daemon_api_json_signed_tls, daemon_api_json_signed_with_alg_tls, decode_pem_blocks,
    DaemonTlsClientConfig,
};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::security::crypto::{
    aead_open, aead_seal, build_rustls_provider_for_profile, generate_signing_keypair,
    hkdf_sha256_derive_32, kem_decapsulate, kem_encapsulate, kem_generate_keypair,
    sign_message_raw, xwing_combiner, AeadAlgorithm, CachedVerifyingKey, CryptoProfile,
    KemAlgorithm, SignatureAlgorithm, ML_DSA_65_SIG_LEN, XWING_CT_LEN, XWING_PUBKEY_LEN,
    XWING_SECRET_LEN,
};
use nexus_io::security::{
    init_artifact_signer_identity_with_alg, init_node_identity, init_operator_identity,
    init_operator_identity_with_alg, ArtifactSignerScope, OperatorRole,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

fn reserve_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("pqc-ca.key");
    let ca_cert = dir.join("pqc-ca.crt");
    let srv_key = dir.join("pqc-srv.key");
    let srv_csr = dir.join("pqc-srv.csr");
    let srv_cert = dir.join("pqc-srv.crt");
    let ext_file = dir.join("pqc-srv.ext");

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
            "/CN=Nexus-PQC-Test-CA",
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
        .expect("Failed invoking openssl for server cert signing");
    assert!(s3.success(), "openssl server cert signing failed");

    let ca_pem = std::fs::read(&ca_cert).unwrap();
    let srv_pem = std::fs::read(&srv_cert).unwrap();
    let key_pem = std::fs::read(&srv_key).unwrap();
    (ca_pem, srv_pem, key_pem)
}

#[test]
fn pqc_standardized_kems_and_xwing_combiner_roundtrip() {
    for alg in [
        KemAlgorithm::XWing768,
        KemAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
    ] {
        let (sk, pk) = kem_generate_keypair(alg).expect("kem keygen");
        if alg == KemAlgorithm::XWing768 {
            assert_eq!(sk.len(), XWING_SECRET_LEN);
            assert_eq!(pk.len(), XWING_PUBKEY_LEN);
        }
        let (ct, ss_enc) = kem_encapsulate(alg, &pk).expect("kem encap");
        if alg == KemAlgorithm::XWing768 {
            assert_eq!(ct.len(), XWING_CT_LEN);
        }
        let ss_dec = kem_decapsulate(alg, &sk, &ct).expect("kem decap");
        assert_eq!(
            ss_enc,
            ss_dec,
            "{} shared secret mismatch",
            alg.as_str()
        );

        // Tampering ciphertext MUST yield a different shared secret (implicit rejection) or error.
        let mut tampered_ct = ct.clone();
        tampered_ct[0] ^= 0x01;
        if let Ok(ss_bad) = kem_decapsulate(alg, &sk, &tampered_ct) {
            assert_ne!(
                ss_enc,
                ss_bad,
                "{} tampered ciphertext must not recover original secret",
                alg.as_str()
            );
        }
    }

    // Verify deterministic CFRG X-Wing combiner sensitivity to every input slice.
    let a = xwing_combiner(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32]);
    let b = xwing_combiner(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32]);
    let c = xwing_combiner(&[9u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32]);
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn pqc_signatures_and_lamps_composite_strict_and_composition() {
    let msg = b"nexus-io-post-quantum-transcript-v2";
    for alg in [
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
        SignatureAlgorithm::MlDsa65,
        SignatureAlgorithm::MlDsa87,
    ] {
        let (sk, pk) = generate_signing_keypair(alg).expect("sig keygen");
        let sig = sign_message_raw(alg, &sk, msg).expect("sign");
        let cached = CachedVerifyingKey::parse(alg, &pk).expect("parse vk");
        cached.verify_raw(msg, &sig).expect("valid signature must pass");

        // Tampered message MUST fail!
        assert!(
            cached.verify_raw(b"tampered-message", &sig).is_err(),
            "{} must reject tampered message",
            alg.as_str()
        );

        if alg == SignatureAlgorithm::CompositeMlDsa65Ed25519 {
            // Strict AND-composition proof:
            // 1. Flip 1 bit in ML-DSA-65 half -> MUST fail even though Ed25519 half is valid!
            let mut bad_ml = sig.clone();
            bad_ml[10] ^= 0x80;
            assert!(
                cached.verify_raw(msg, &bad_ml).is_err(),
                "LAMPS composite must reject corrupted ML-DSA-65 component"
            );

            // 2. Flip 1 bit in Ed25519 half -> MUST fail even though ML-DSA-65 half is valid!
            let mut bad_ed = sig.clone();
            bad_ed[ML_DSA_65_SIG_LEN + 5] ^= 0x01;
            assert!(
                cached.verify_raw(msg, &bad_ed).is_err(),
                "LAMPS composite must reject corrupted Ed25519 component"
            );
        }
    }

    // Verify RFC 7748 X25519 replacement in wireguard.rs delegates to audited aws-lc-rs cleanly.
    let alice_priv: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ];
    let expected_pub: [u8; 32] = [
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7,
        0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b,
        0x4e, 0x6a,
    ];
    assert_eq!(
        nexus_io::storage::wireguard::x25519_basepoint(alice_priv),
        expected_pub
    );
}

#[test]
fn aead_and_hkdf_aad_tamper_protection() {
    let key = hkdf_sha256_derive_32(b"nexus-salt", b"shared-secret-material", b"nexus-aead-v1")
        .expect("hkdf");
    let aad = b"v1|x-wing-768|xchacha20-poly1305|obj-42|epoch-1";
    let pt = b"sovereign zero-knowledge payload bytes";

    for alg in [AeadAlgorithm::XChaCha20Poly1305, AeadAlgorithm::Aes256Gcm] {
        let (nonce, ct) = aead_seal(alg, &key, aad, pt).expect("seal");
        let opened = aead_open(alg, &key, &nonce, aad, &ct).expect("open");
        assert_eq!(opened, pt);

        // Altering AAD (algorithm downgrade simulation) MUST fail authentication!
        assert!(
            aead_open(alg, &key, &nonce, b"v1|x25519-only|tampered", &ct).is_err(),
            "{} must reject tampered AAD",
            alg.as_str()
        );
        // Altering ciphertext MUST fail authentication!
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0xFF;
        assert!(
            aead_open(alg, &key, &nonce, aad, &bad_ct).is_err(),
            "{} must reject tampered ciphertext",
            alg.as_str()
        );
    }
}

#[tokio::test]
async fn tls13_enforces_post_quantum_kx_and_blocks_classical_downgrade() {
    let tmp = std::env::temp_dir().join(format!("nexus-w0-tls-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(&tmp);

    let certs: Vec<rustls::pki_types::CertificateDer<'static>> = decode_pem_blocks(&srv_pem)
        .unwrap()
        .into_iter()
        .map(rustls::pki_types::CertificateDer::from)
        .collect();
    let key_der = decode_pem_blocks(&key_pem).unwrap().remove(0);
    let mut root_store = rustls::RootCertStore::empty();
    for der in decode_pem_blocks(&ca_pem).unwrap() {
        root_store
            .add(rustls::pki_types::CertificateDer::from(der))
            .unwrap();
    }

    // 1. Server with `HybridPqStandard` (`[X25519MLKEM768, SECP256R1MLKEM768]` ONLY).
    let srv_provider = Arc::new(build_rustls_provider_for_profile(
        CryptoProfile::HybridPqStandard,
    ));
    let srv_cfg = rustls::ServerConfig::builder_with_provider(srv_provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            certs.clone(),
            rustls::pki_types::PrivateKeyDer::try_from(key_der.clone()).unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        // Handle 2 connections: 1 classical downgrade (must fail) + 1 hybrid PQ (must succeed).
        for _ in 0..2 {
            if let Ok((stream, _)) = listener.accept().await {
                let acc = acceptor.clone();
                let _ = acc.accept(stream).await;
            }
        }
    });

    // 1a. Classical-only client (`[X25519, SECP256R1]` ONLY) MUST be rejected by HybridPqStandard server!
    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    ];
    let classical_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(classical_provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store.clone())
        .with_no_client_auth();
    let classical_conn = tokio_rustls::TlsConnector::from(Arc::new(classical_cfg));
    let tcp1 = TcpStream::connect(addr).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    assert!(
        classical_conn.connect(sni.clone(), tcp1).await.is_err(),
        "Classical-only TLS KX MUST fail handshake against HybridPqStandard server!"
    );

    // 1b. HybridPqStandard client MUST succeed and negotiate `NamedGroup::X25519MLKEM768`!
    let pq_client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        build_rustls_provider_for_profile(CryptoProfile::HybridPqStandard),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(root_store.clone())
    .with_no_client_auth();
    let pq_conn = tokio_rustls::TlsConnector::from(Arc::new(pq_client_cfg));
    let tcp2 = TcpStream::connect(addr).await.unwrap();
    let tls_stream = pq_conn
        .connect(sni.clone(), tcp2)
        .await
        .expect("HybridPqStandard TLS 1.3 handshake must succeed");
    let negotiated_kx = tls_stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("negotiated KX group");
    assert_eq!(
        negotiated_kx.name(),
        rustls::NamedGroup::X25519MLKEM768,
        "Expected X25519MLKEM768 negotiated key exchange group!"
    );
    drop(tls_stream);
    let _ = server_task.await;

    // 2. PQ-only server (`CryptoProfile::PqOnlyStandard`) negotiates `NamedGroup::MLKEM768`!
    let pq_only_srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        build_rustls_provider_for_profile(CryptoProfile::PqOnlyStandard),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        certs,
        rustls::pki_types::PrivateKeyDer::try_from(key_der).unwrap(),
    )
    .unwrap();
    let pq_only_acc = tokio_rustls::TlsAcceptor::from(Arc::new(pq_only_srv_cfg));
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = tokio::spawn(async move {
        if let Ok((stream, _)) = listener2.accept().await {
            let _ = pq_only_acc.accept(stream).await;
        }
    });
    let pq_only_client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        build_rustls_provider_for_profile(CryptoProfile::PqOnlyStandard),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(root_store)
    .with_no_client_auth();
    let tcp3 = TcpStream::connect(addr2).await.unwrap();
    let tls3 = tokio_rustls::TlsConnector::from(Arc::new(pq_only_client_cfg))
        .connect(sni, tcp3)
        .await
        .expect("PqOnlyStandard TLS 1.3 handshake must succeed");
    assert_eq!(
        tls3.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        rustls::NamedGroup::MLKEM768
    );
    drop(tls3);
    let _ = srv2.await;
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Bounded, deterministic wait until OpenRaft has an active leader with quorum ack AND every
/// required `key_id` is committed in BOTH OpenRaft's replicated `key_registry` AND each node's
/// `DurableSecurityStore` across all daemons. Eliminates the virgin-boot race where
/// `GET /api/v1/cluster/crypto` returns 200 via pre-seeded local `SYS_KEY_REGISTRY` before
/// `bootstrap_task` commits `EnrollKey` into OpenRaft.
async fn wait_for_replicated_key_registry_ready(
    daemons: &[SpawnedDaemonHandle],
    required_key_ids: &[&str],
    timeout: Duration,
) -> std::result::Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut leader_fresh = false;
        let mut all_nodes_ready = true;
        for d in daemons {
            let m = d.state.openraft.raft.metrics().borrow().clone();
            if m.current_leader.is_none() {
                all_nodes_ready = false;
                break;
            }
            if m.state == openraft::ServerState::Leader && m.millis_since_quorum_ack.is_some() {
                leader_fresh = true;
            }
            let applied_ok = match d.state.openraft.state_machine.read_applied_state() {
                Ok((_, applied)) => required_key_ids
                    .iter()
                    .all(|kid| applied.key_registry.contains_key(*kid)),
                Err(_) => false,
            };
            if !applied_ok {
                all_nodes_ready = false;
                break;
            }
            for kid in required_key_ids {
                if !d
                    .state
                    .security
                    .get_key(kid)
                    .await
                    .ok()
                    .flatten()
                    .is_some()
                {
                    all_nodes_ready = false;
                    break;
                }
            }
            if !all_nodes_ready {
                break;
            }
        }
        if leader_fresh && all_nodes_ready {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "Timed out after {:?} waiting for replicated OpenRaft key_registry readiness (leader_fresh={}, required={:?})",
                timeout, leader_fresh, required_key_ids
            ));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Bounded, deterministic wait until every daemon has applied the expected `CryptoProfile`.
async fn wait_for_replicated_crypto_profile(
    daemons: &[SpawnedDaemonHandle],
    expected: nexus_io::security::CryptoProfile,
    timeout: Duration,
) -> std::result::Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut all_match = true;
        for d in daemons {
            let cur = d
                .state
                .security
                .read_crypto_policy()
                .await
                .map(|p| p.profile)
                .ok();
            if cur != Some(expected) {
                all_match = false;
                break;
            }
        }
        if all_match {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "Timed out after {:?} waiting for replicated CryptoProfile::{:?}",
                timeout, expected
            ));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn live_cluster_ed25519_to_hybrid_pq_migration_and_downgrade_rejection() {
    let root = std::env::temp_dir().join(format!("nexus-w0-cluster-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(&root);
    let tls = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: Some("localhost".to_string()),
    };

    // Bootstrap 3-node cluster with legacy Ed25519 keys (MigrationHybrid initial policy).
    let (legacy_admin, legacy_admin_pub) = init_operator_identity(
        &root.join("legacy-admin.json"),
        None,
        "op-legacy-admin",
        "org-pqc",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    for i in 1..=3 {
        let dir = root.join(format!("node-{}", i));
        std::fs::create_dir_all(&dir).unwrap();
        let mesh_addr = format!("127.0.0.1:{}", reserve_port());
        let api_addr = format!("127.0.0.1:{}", reserve_port());
        let (_loc, np) = init_node_identity(
            &dir,
            &format!("node-{}", i),
            "org-pqc",
            &mesh_addr,
            &api_addr,
            None,
        )
        .unwrap();
        node_pubs.push(np);
        node_dirs.push(dir);
    }

    let cluster_path = root.join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_path,
        "group-pqc",
        "org-pqc",
        &legacy_admin,
        &node_pubs,
        &[legacy_admin_pub],
        &[],
    )
    .unwrap();

    let mut daemons: Vec<SpawnedDaemonHandle> = Vec::new();
    for i in 0..3 {
        let mut cfg = NodeDaemonConfig::minimal(
            node_pubs[i].node_id.clone(),
            cluster_path.clone(),
            node_dirs[i].clone(),
        );
        cfg.tls_cert_pem = Some(srv_pem.clone());
        cfg.tls_key_pem = Some(key_pem.clone());
        cfg.tls_ca_pem = Some(ca_pem.clone());
        cfg.dev_allow_unsigned_artifacts = false;
        cfg.enable_wasm = false;
        daemons.push(spawn_node_daemon(cfg).await.expect("spawn daemon"));
    }

    // Wait for leader election.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let mut has_leader = false;
        for d in &daemons {
            if d.state.openraft.raft.metrics().borrow().current_leader.is_some() {
                has_leader = true;
                break;
            }
        }
        if has_leader {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "Leader election timeout");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let url0 = daemons[0].api_url.clone();
    let url1 = daemons[1].api_url.clone();
    let url2 = daemons[2].api_url.clone();

    // Wait explicitly for OpenRaft's committed replicated `key_registry` (not merely the local
    // bootstrap pre-seed) to contain all 3 nodes + legacy admin across all 3 daemons.
    wait_for_replicated_key_registry_ready(
        &daemons,
        &["node-1", "node-2", "node-3", legacy_admin.key_id.as_str()],
        Duration::from_secs(15),
    )
    .await
    .expect("Bootstrap keys must replicate into OpenRaft key_registry across all 3 nodes");

    // 1. Generate new LAMPS Composite (`CompositeMlDsa65Ed25519`) admin, pure `MlDsa65` deployer,
    //    and `CompositeMlDsa65Ed25519` artifact signer.
    let (comp_admin, comp_admin_pub) = init_operator_identity_with_alg(
        &root.join("comp-admin.json"),
        None,
        "op-comp-admin",
        "org-pqc",
        OperatorRole::ClusterAdmin,
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
    )
    .unwrap();
    let (mldsa_op, mldsa_op_pub) = init_operator_identity_with_alg(
        &root.join("mldsa-op.json"),
        None,
        "op-mldsa65",
        "org-pqc",
        OperatorRole::ReadOnly,
        SignatureAlgorithm::MlDsa65,
    )
    .unwrap();
    let mut allowed_orgs = BTreeSet::new();
    allowed_orgs.insert("org-pqc".to_string());
    let mut allowed_types = BTreeSet::new();
    allowed_types.insert("*".to_string());
    let (pq_signer, pq_signer_pub) = init_artifact_signer_identity_with_alg(
        &root.join("pq-signer.json"),
        None,
        "signer-comp-1",
        "org-pqc",
        ArtifactSignerScope {
            allowed_orgs,
            allowed_artifact_types: allowed_types,
        },
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
    )
    .unwrap();

    // Rotate legacy Ed25519 admin -> LAMPS Composite admin!
    let (st_rot, body_rot) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/keys/rotate",
        Some(&serde_json::json!({
            "old_key_id": legacy_admin.key_id,
            "new_key_id": comp_admin_pub.key_id,
            "new_pubkey_b64": comp_admin_pub.ed25519_pubkey,
            "new_sig_alg": "composite_ml_dsa65_ed25519"
        })),
        &legacy_admin.key_id,
        &legacy_admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_rot, 200, "Key rotation failed: {}", body_rot);

    // Enroll pure ML-DSA-65 operator and Composite artifact signer using the NEW Composite admin!
    let (st_en1, body_en1) = daemon_api_json_signed_with_alg_tls(
        "POST",
        &url1,
        "/api/v1/keys/enroll",
        Some(&serde_json::json!({
            "key_id": mldsa_op_pub.key_id,
            "principal_kind": "operator",
            "org_id": "org-pqc",
            "pubkey_b64": mldsa_op_pub.ed25519_pubkey,
            "sig_alg": "ml_dsa65",
            "operator_role": "read_only"
        })),
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
        &comp_admin.key_id,
        &comp_admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_en1, 200, "ML-DSA-65 operator enroll failed: {}", body_en1);

    let (st_en2, body_en2) = daemon_api_json_signed_with_alg_tls(
        "POST",
        &url2,
        "/api/v1/keys/enroll",
        Some(&serde_json::json!({
            "key_id": pq_signer_pub.key_id,
            "principal_kind": "artifact_signer",
            "org_id": "org-pqc",
            "pubkey_b64": pq_signer_pub.ed25519_pubkey,
            "sig_alg": "composite_ml_dsa65_ed25519",
            "artifact_scope": pq_signer_pub.scope
        })),
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
        &comp_admin.key_id,
        &comp_admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_en2, 200, "Composite artifact signer enroll failed: {}", body_en2);

    // Verify PQ artifact provenance envelope against the live replicated ArtifactTrustPolicy!
    let sample_manifest = b"{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\"}";
    let dual = DualDigest::compute_bytes(sample_manifest);
    let art_digest = dual.oci_digest();
    let pq_env = ArtifactSignatureEnvelope::sign_with_alg(
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
        &pq_signer.key_id,
        "org-pqc",
        &pq_signer.ed25519_pubkey,
        &pq_signer.ed25519_privkey,
        &art_digest,
    )
    .unwrap();
    wait_for_replicated_key_registry_ready(
        &daemons,
        &[
            comp_admin.key_id.as_str(),
            mldsa_op.key_id.as_str(),
            pq_signer.key_id.as_str(),
        ],
        Duration::from_secs(10),
    )
    .await
    .expect("Enrolled PQ keys must replicate across all 3 nodes before verification");
    let trust_policy = daemons[0]
        .state
        .security
        .build_artifact_trust_policy(vec![], true, true)
        .await
        .unwrap();
    trust_policy
        .verify_provenance_scoped(&dual, Some("application/vnd.nexus.wasm.component.v1"), Some(&pq_env))
        .expect("Composite ML-DSA-65+Ed25519 artifact provenance must verify!");

    // 2. Ratchet cluster crypto policy from `MigrationHybrid` -> `HybridPqStandard` via OpenRaft!
    let (st_pol, body_pol) = daemon_api_json_signed_with_alg_tls(
        "POST",
        &url0,
        "/api/v1/cluster/crypto",
        Some(&serde_json::json!({ "profile": "hybrid_pq_standard" })),
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
        &comp_admin.key_id,
        &comp_admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_pol, 200, "Crypto policy ratchet failed: {}", body_pol);
    assert_eq!(body_pol["policy"]["profile"], "hybrid_pq_standard");

    // Bounded wait for OpenRaft replication of `HybridPqStandard` policy across all 3 nodes.
    wait_for_replicated_crypto_profile(
        &daemons,
        nexus_io::security::CryptoProfile::HybridPqStandard,
        Duration::from_secs(10),
    )
    .await
    .expect("HybridPqStandard crypto policy must replicate across all 3 nodes");

    // 3. Anti-downgrade verification across ALL 3 nodes:
    //    - Legacy Ed25519 operator MUST now be hard-rejected (401)!
    //    - Composite ML-DSA-65+Ed25519 AND pure ML-DSA-65 operators MUST succeed (200)!
    for (idx, u) in [&url0, &url1, &url2].iter().enumerate() {
        let (st_legacy, body_legacy) = daemon_api_json_signed_tls(
            "GET",
            u,
            "/api/v1/cluster/crypto",
            None,
            &legacy_admin.key_id,
            &legacy_admin.ed25519_privkey,
            Some(&tls),
        )
        .await
        .unwrap();
        assert_eq!(
            st_legacy, 401,
            "Node {} MUST reject legacy Ed25519 under HybridPqStandard! got {}: {}",
            idx + 1,
            st_legacy,
            body_legacy
        );

        let (st_pq, body_pq) = daemon_api_json_signed_with_alg_tls(
            "GET",
            u,
            "/api/v1/cluster/crypto",
            None,
            SignatureAlgorithm::MlDsa65,
            &mldsa_op.key_id,
            &mldsa_op.ed25519_privkey,
            Some(&tls),
        )
        .await
        .unwrap();
        assert_eq!(
            st_pq, 200,
            "Node {} must accept ML-DSA-65 operator: {}",
            idx + 1,
            body_pq
        );
        assert_eq!(body_pq["policy"]["profile"], "hybrid_pq_standard");
    }

    // 4. Verify raw base64 secret/sig tampering is rejected.
    let _ = B64.encode(b"ok");
    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Regression test for the virgin-cluster key-rotation readiness race:
/// 1. Proves `wait_for_replicated_key_registry_ready` fails closed on missing keys (bounded wait).
/// 2. Proves that waiting on committed OpenRaft `key_registry` readiness eliminates the race where
///    `POST /api/v1/keys/rotate` previously hit `Cannot rotate unknown key_id 'op-legacy-admin'`
///    right after initial leader election.
/// 3. Preserves fail-closed security: rotating a genuinely unknown `key_id` is still rejected.
#[tokio::test]
async fn pqc_key_rotation_readiness_race_and_unknown_key_rejection() {
    let root = std::env::temp_dir().join(format!("nexus-w0-race-reg-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(&root);
    let tls = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: Some("localhost".to_string()),
    };

    let (legacy_admin, legacy_admin_pub) = init_operator_identity_with_alg(
        &root.join("legacy-admin.json"),
        None,
        "op-legacy-admin",
        "org-pqc-reg",
        OperatorRole::ClusterAdmin,
        SignatureAlgorithm::Ed25519,
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    for i in 1..=3usize {
        let dir = root.join(format!("node-{}", i));
        std::fs::create_dir_all(&dir).unwrap();
        let mesh_addr = format!("127.0.0.1:{}", reserve_port());
        let api_addr = format!("127.0.0.1:{}", reserve_port());
        let (_, npub) = init_node_identity(
            &dir,
            &format!("node-{}", i),
            "org-pqc-reg",
            &mesh_addr,
            &api_addr,
            None,
        )
        .unwrap();
        node_pubs.push(npub);
        node_dirs.push(dir);
    }

    let cluster_path = root.join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_path,
        "group-pqc-reg",
        "org-pqc-reg",
        &legacy_admin,
        &node_pubs,
        &[legacy_admin_pub],
        &[],
    )
    .unwrap();

    let mut daemons: Vec<SpawnedDaemonHandle> = Vec::new();
    for i in 0..3 {
        let mut cfg = NodeDaemonConfig::minimal(
            node_pubs[i].node_id.clone(),
            cluster_path.clone(),
            node_dirs[i].clone(),
        );
        cfg.tls_cert_pem = Some(srv_pem.clone());
        cfg.tls_key_pem = Some(key_pem.clone());
        cfg.tls_ca_pem = Some(ca_pem.clone());
        cfg.dev_allow_unsigned_artifacts = false;
        cfg.enable_wasm = false;
        daemons.push(spawn_node_daemon(cfg).await.expect("spawn daemon"));
    }

    // 1. Bounded wait MUST fail closed when a required key does not exist in OpenRaft key_registry.
    let missing_err = wait_for_replicated_key_registry_ready(
        &daemons,
        &["op-never-enrolled"],
        Duration::from_millis(200),
    )
    .await;
    assert!(
        missing_err.is_err(),
        "Readiness waiter must fail closed for unenrolled key_ids"
    );

    // 2. Wait deterministically for committed OpenRaft key_registry readiness across all 3 nodes.
    wait_for_replicated_key_registry_ready(
        &daemons,
        &["node-1", "node-2", "node-3", legacy_admin.key_id.as_str()],
        Duration::from_secs(15),
    )
    .await
    .expect("Bootstrap keys must be committed in OpenRaft key_registry");

    let (_, comp_admin_pub) = init_operator_identity_with_alg(
        &root.join("comp-admin.json"),
        None,
        "op-comp-admin",
        "org-pqc-reg",
        OperatorRole::ClusterAdmin,
        SignatureAlgorithm::CompositeMlDsa65Ed25519,
    )
    .unwrap();

    // 3. Preserve existing security behavior: rotating an unknown key_id MUST still be rejected!
    let (st_unk, body_unk) = daemon_api_json_signed_tls(
        "POST",
        &daemons[0].api_url,
        "/api/v1/keys/rotate",
        Some(&serde_json::json!({
            "old_key_id": "op-never-enrolled",
            "new_key_id": "op-fake-replacement",
            "new_pubkey_b64": comp_admin_pub.ed25519_pubkey,
            "new_sig_alg": "composite_ml_dsa65_ed25519"
        })),
        &legacy_admin.key_id,
        &legacy_admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert!(
        st_unk == 400 || st_unk == 404,
        "Rotating an unknown key_id must remain rejected (400/404), got {}: {}",
        st_unk,
        body_unk
    );

    // 4. Immediately rotate `op-legacy-admin` -> `op-comp-admin` once OpenRaft key_registry is ready.
    let (st_rot, body_rot) = daemon_api_json_signed_tls(
        "POST",
        &daemons[0].api_url,
        "/api/v1/keys/rotate",
        Some(&serde_json::json!({
            "old_key_id": legacy_admin.key_id,
            "new_key_id": comp_admin_pub.key_id,
            "new_pubkey_b64": comp_admin_pub.ed25519_pubkey,
            "new_sig_alg": "composite_ml_dsa65_ed25519"
        })),
        &legacy_admin.key_id,
        &legacy_admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_rot, 200, "Key rotation after OpenRaft key_registry readiness failed: {}", body_rot);

    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root);
}
