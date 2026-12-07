//! Workstream 3 E2E + Forensic Verification:
//! Zero-Knowledge Client-Side E2EE (`Argon2id` + `XChaCha20-Poly1305` / `AES-256-GCM` +
//! `X-Wing` / `ML-KEM-1024`) & Opaque Vault Backend (`/api/v1/vault/*`).

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::Bytes;
use nexus_io::daemon::client::{
    daemon_api_json_signed_tls, daemon_api_raw_bytes_tls, DaemonTlsClientConfig,
};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::security::crypto::{AeadAlgorithm, KemAlgorithm};
use nexus_io::security::e2ee::{
    create_vault_envelope, decrypt_object_chunked, decrypt_vault_metadata, encrypt_object_chunked,
    generate_client_key_bundle, reencrypt_object_for_migration, rewrap_key_bundle_password,
    rotate_vault_dek, unlock_key_bundle_with_password, unlock_key_bundle_with_recovery,
    unwrap_vault_dek, wrap_dek_for_recipient, EncryptedKeyBundle, VaultEnvelopeHeader,
    VaultKdfParams,
};
use nexus_io::security::{init_node_identity, init_operator_identity, OperatorRole};

fn pick_free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("w3-ca.key");
    let ca_cert = dir.join("w3-ca.crt");
    let srv_key = dir.join("w3-srv.key");
    let srv_csr = dir.join("w3-srv.csr");
    let srv_cert = dir.join("w3-srv.crt");
    let ext_file = dir.join("w3-srv.ext");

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
            "/CN=Nexus-W3-Test-CA",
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

async fn bearer_json(
    method: &str,
    base_url: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&serde_json::Value>,
    tls: &DaemonTlsClientConfig,
) -> (u16, serde_json::Value) {
    let body_bytes = body.map(|b| serde_json::to_vec(b).unwrap()).unwrap_or_default();
    let ct = if body.is_some() {
        Some("application/json")
    } else {
        None
    };
    let mut extra = Vec::new();
    if let Some(t) = token {
        extra.push(("Authorization".to_string(), format!("Bearer {}", t)));
    }
    let (code, _, raw) = daemon_api_raw_bytes_tls(
        method,
        base_url,
        path,
        ct,
        &body_bytes,
        None,
        &extra,
        Some(tls),
    )
    .await
    .expect("HTTP request failed");
    let json = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&raw).to_string() }));
    (code, json)
}

async fn bearer_bytes(
    method: &str,
    base_url: &str,
    path: &str,
    token: &str,
    body: &[u8],
    tls: &DaemonTlsClientConfig,
) -> (u16, Vec<(String, String)>, Bytes) {
    let ct = if body.is_empty() {
        None
    } else {
        Some("application/octet-stream")
    };
    let extra = vec![("Authorization".to_string(), format!("Bearer {}", token))];
    daemon_api_raw_bytes_tls(method, base_url, path, ct, body, None, &extra, Some(tls))
        .await
        .expect("HTTP binary request failed")
}

/// Recursively scan every byte of every file in `root` for any occurrence of `needle`.
fn forensic_dir_contains_bytes(root: &Path, needle: &[u8]) -> Option<String> {
    if !root.exists() {
        return None;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return None;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(hit) = forensic_dir_contains_bytes(&p, needle) {
                return Some(hit);
            }
        } else if let Ok(data) = std::fs::read(&p) {
            if data.windows(needle.len()).any(|w| w == needle) {
                return Some(p.display().to_string());
            }
        }
    }
    None
}

async fn boot_3node_cluster(root: &Path) -> (Vec<SpawnedDaemonHandle>, DaemonTlsClientConfig) {
    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(root);
    let tls = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: Some("localhost".to_string()),
    };

    let (admin, admin_pub) = init_operator_identity(
        &root.join("admin.json"),
        None,
        "op-w3-admin",
        "org-vault",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    for idx in 1..=3 {
        let dir = root.join(format!("vault-node-{}", idx));
        std::fs::create_dir_all(&dir).unwrap();
        let mesh_addr = format!("127.0.0.1:{}", pick_free_port());
        let api_addr = format!("127.0.0.1:{}", pick_free_port());
        let (_loc, np) = init_node_identity(
            &dir,
            &format!("vault-node-{}", idx),
            "org-vault",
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
        "grp-vault",
        "org-vault",
        &admin,
        &node_pubs,
        &[admin_pub],
        &[],
    )
    .unwrap();

    let mut daemons = Vec::new();
    for i in 0..3 {
        let mut cfg = NodeDaemonConfig::minimal(
            node_pubs[i].node_id.clone(),
            cluster_file.clone(),
            node_dirs[i].clone(),
        );
        cfg.tls_cert_pem = Some(srv_pem.clone());
        cfg.tls_key_pem = Some(key_pem.clone());
        cfg.tls_ca_pem = Some(ca_pem.clone());
        cfg.storage_replication_factor = 3;
        daemons.push(spawn_node_daemon(cfg).await.expect("spawn daemon"));
    }

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let leaders: Vec<Option<u64>> = daemons
            .iter()
            .map(|d| d.state.openraft.raft.metrics().borrow().current_leader)
            .collect();
        let all_same_leader = leaders[0].is_some() && leaders.iter().all(|l| *l == leaders[0]);
        let mut ready = 0;
        if all_same_leader {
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
        assert!(Instant::now() < deadline, "Timed out waiting for cluster ready");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    (daemons, tls)
}

#[tokio::test]
async fn workstream_3_zero_knowledge_e2ee_vault_sharing_rotation_recovery_and_forensic_scan() {
    let tmp = std::env::temp_dir().join(format!("nexus_w3_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp).unwrap();

    let (daemons, tls) = boot_3node_cluster(&tmp).await;
    let url0 = daemons[0].api_url.clone();
    let url1 = daemons[1].api_url.clone();
    let url2 = daemons[2].api_url.clone();

    // =========================================================================
    // 1. Register & Sign In Alice & Bob via Nexus-IDP
    // =========================================================================
    let (st, reg_a) = bearer_json(
        "POST",
        &url0,
        "/api/v1/auth/register",
        None,
        Some(&serde_json::json!({
            "email": "alice_vault@sovereign.example",
            "password": "AliceLogin!2026",
            "display_name": "Alice Vault",
            "org_slug": "alice_vault_org"
        })),
        &tls,
    )
    .await;
    assert_eq!(st, 201, "register alice failed: {}", reg_a);
    let alice_id = reg_a["identity_id"].as_str().unwrap().to_string();

    let (st, reg_b) = bearer_json(
        "POST",
        &url1,
        "/api/v1/auth/register",
        None,
        Some(&serde_json::json!({
            "email": "bob_vault@sovereign.example",
            "password": "BobLogin!2026",
            "display_name": "Bob Vault",
            "org_slug": "bob_vault_org"
        })),
        &tls,
    )
    .await;
    assert_eq!(st, 201, "register bob failed: {}", reg_b);
    let bob_id = reg_b["identity_id"].as_str().unwrap().to_string();

    let (st, in_a) = bearer_json(
        "POST",
        &url2,
        "/api/v1/auth/signin",
        None,
        Some(&serde_json::json!({
            "email": "alice_vault@sovereign.example",
            "password": "AliceLogin!2026"
        })),
        &tls,
    )
    .await;
    assert_eq!(st, 200, "signin alice failed: {}", in_a);
    let alice_tok = in_a["session_token"].as_str().unwrap().to_string();

    let (st, in_b) = bearer_json(
        "POST",
        &url0,
        "/api/v1/auth/signin",
        None,
        Some(&serde_json::json!({
            "email": "bob_vault@sovereign.example",
            "password": "BobLogin!2026"
        })),
        &tls,
    )
    .await;
    assert_eq!(st, 200, "signin bob failed: {}", in_b);
    let bob_tok = in_b["session_token"].as_str().unwrap().to_string();

    // =========================================================================
    // 2. Client-Side Argon2id + X-Wing Key Bundles, Multi-Device Unlock & Recovery
    // =========================================================================
    let alice_vault_pw = "ALICE_ZERO_KNOWLEDGE_PASSPHRASE_8841!";
    let alice_kdf = VaultKdfParams::with_costs(1024, 1, 1).unwrap();
    let (alice_bundle, alice_sk, alice_recovery_opt) = generate_client_key_bundle(
        &alice_id,
        alice_vault_pw,
        alice_kdf,
        KemAlgorithm::XWing768,
        AeadAlgorithm::XChaCha20Poly1305,
        true,
    )
    .unwrap();
    let alice_recovery = alice_recovery_opt.expect("recovery key requested");

    let bob_kdf = VaultKdfParams::with_costs(1024, 1, 1).unwrap();
    let (bob_bundle, bob_sk, _) = generate_client_key_bundle(
        &bob_id,
        "BOB_VAULT_PASSPHRASE_7721!",
        bob_kdf,
        KemAlgorithm::XWing768,
        AeadAlgorithm::XChaCha20Poly1305,
        false,
    )
    .unwrap();

    // Upload opaque key bundles to different nodes!
    let (st, put_ka) = bearer_json(
        "PUT",
        &url0,
        "/api/v1/vault/keys",
        Some(&alice_tok),
        Some(&serde_json::to_value(&alice_bundle).unwrap()),
        &tls,
    )
    .await;
    assert_eq!(st, 200, "put alice key bundle failed: {}", put_ka);

    let (st, put_kb) = bearer_json(
        "PUT",
        &url2,
        "/api/v1/vault/keys",
        Some(&bob_tok),
        Some(&serde_json::to_value(&bob_bundle).unwrap()),
        &tls,
    )
    .await;
    assert_eq!(st, 200, "put bob key bundle failed: {}", put_kb);

    // Privacy check: Bob fetches Alice's key from Node 1 -> sees ONLY public KEM key, NEVER ciphertext!
    let (st, bob_sees_alice) = bearer_json(
        "GET",
        &url1,
        &format!("/api/v1/vault/keys/{}", alice_id),
        Some(&bob_tok),
        None,
        &tls,
    )
    .await;
    assert_eq!(st, 200, "bob get alice pubkey failed: {}", bob_sees_alice);
    assert_eq!(bob_sees_alice["scope"], "public_directory");
    assert!(bob_sees_alice.get("bundle").is_none());
    assert_eq!(
        bob_sees_alice["public_key"]["public_key_b64"],
        alice_bundle.public_key_b64
    );

    // Multi-device unlock: Alice fetches her own full bundle from Node 2 and unlocks via password AND recovery key!
    let (st, alice_self_bundle_resp) = bearer_json(
        "GET",
        &url2,
        &format!("/api/v1/vault/keys/{}", alice_id),
        Some(&alice_tok),
        None,
        &tls,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(alice_self_bundle_resp["scope"], "owner_bundle");
    let fetched_bundle: EncryptedKeyBundle =
        serde_json::from_value(alice_self_bundle_resp["bundle"].clone()).unwrap();

    // Wrong password MUST fail AEAD!
    assert!(unlock_key_bundle_with_password(&alice_id, "wrong-password", &fetched_bundle).is_err());
    let unlocked_pw =
        unlock_key_bundle_with_password(&alice_id, alice_vault_pw, &fetched_bundle).unwrap();
    assert_eq!(unlocked_pw.secret_key, alice_sk.secret_key);

    // Recovery key unlock + password reset re-wrapping WITHOUT server escrow!
    let unlocked_rec =
        unlock_key_bundle_with_recovery(&alice_id, &alice_recovery, &fetched_bundle).unwrap();
    assert_eq!(unlocked_rec.secret_key, alice_sk.secret_key);
    let alice_new_pw = "ALICE_RECOVERED_NEW_PASSWORD_9912!";
    let rewrapped_bundle = rewrap_key_bundle_password(
        &unlocked_rec,
        alice_new_pw,
        VaultKdfParams::with_costs(1024, 1, 1).unwrap(),
        AeadAlgorithm::XChaCha20Poly1305,
        fetched_bundle.recovery_wrap.clone(),
    )
    .unwrap();
    let (st, _) = bearer_json(
        "PUT",
        &url1,
        "/api/v1/vault/keys",
        Some(&alice_tok),
        Some(&serde_json::to_value(&rewrapped_bundle).unwrap()),
        &tls,
    )
    .await;
    assert_eq!(st, 200);
    let unlocked_after_reset =
        unlock_key_bundle_with_password(&alice_id, alice_new_pw, &rewrapped_bundle).unwrap();
    assert_eq!(unlocked_after_reset.secret_key, alice_sk.secret_key);

    // =========================================================================
    // 3. Create Opaque Vault + Multi-Chunk Raw Binary Drive Object + Plaintext Guard
    // =========================================================================
    let vault_id = "vault_alpha_01";
    let secret_meta = br#"{"title":"ULTRA_SECRET_VAULT_META_7749","classification":"top-secret"}"#;
    let (env_v1, dek_v1) = create_vault_envelope(
        vault_id,
        &alice_id,
        secret_meta,
        &[(&alice_id, KemAlgorithm::XWing768, &alice_sk.public_key)],
        AeadAlgorithm::XChaCha20Poly1305,
        64 * 1024,
    )
    .unwrap();

    let (st, create_resp) = bearer_json(
        "POST",
        &url0,
        "/api/v1/vault/envelopes",
        Some(&alice_tok),
        Some(&serde_json::to_value(&env_v1).unwrap()),
        &tls,
    )
    .await;
    assert_eq!(st, 201, "create vault failed: {}", create_resp);

    // Server MUST refuse unencrypted plaintext uploads (missing NXE2EE01 header)!
    let (st_plain, _, _) = bearer_bytes(
        "PUT",
        &url0,
        &format!("/api/v1/vault/envelopes/{}/objects/bad_plain", vault_id),
        &alice_tok,
        b"PLAINTEXT_NOT_ALLOWED_ON_VAULT",
        &tls,
    )
    .await;
    assert_eq!(st_plain, 400, "Server must reject raw plaintext upload");

    // Non-member Bob MUST get 403 Forbidden BEFORE sharing!
    let (st_deny, _) = bearer_json(
        "GET",
        &url1,
        &format!("/api/v1/vault/envelopes/{}", vault_id),
        Some(&bob_tok),
        None,
        &tls,
    )
    .await;
    assert_eq!(st_deny, 403, "Non-member Bob must get 403 before share");

    // Encrypt a multi-chunk (>150 KiB = 3 chunks) Drive file with forensic canary strings!
    let mut big_plaintext = Vec::with_capacity(160_000);
    big_plaintext.extend_from_slice(b"FORENSIC_CANARY_PLAINTEXT_ALPHA_9981::");
    for i in 0..155_000usize {
        big_plaintext.push((i % 251) as u8);
    }
    big_plaintext.extend_from_slice(b"::FORENSIC_CANARY_TAIL_OMEGA_4421");

    let obj1_ct = encrypt_object_chunked(
        vault_id,
        "report_q4.bin",
        1,
        AeadAlgorithm::XChaCha20Poly1305,
        &dek_v1,
        64 * 1024,
        &big_plaintext,
    )
    .unwrap();

    // Upload raw binary NXE2EE01 ciphertext to Node 0!
    let (st_obj, _, obj_resp_raw) = bearer_bytes(
        "PUT",
        &url0,
        &format!("/api/v1/vault/envelopes/{}/objects/report_q4.bin", vault_id),
        &alice_tok,
        &obj1_ct,
        &tls,
    )
    .await;
    assert_eq!(
        st_obj,
        200,
        "upload encrypted object failed: {}",
        String::from_utf8_lossy(&obj_resp_raw)
    );
    let obj_resp: serde_json::Value = serde_json::from_slice(&obj_resp_raw).unwrap();
    assert_eq!(obj_resp["descriptor"]["chunk_count"], 3);
    assert_eq!(obj_resp["descriptor"]["key_epoch"], 1);

    // =========================================================================
    // 4. Multi-User Sharing (X-Wing DEK Wrap) & Cross-Node Decryption by Bob
    // =========================================================================
    // Alice looks up Bob's public KEM key from the directory on Node 0 and wraps DEK client-side!
    let (st, bob_dir) = bearer_json(
        "GET",
        &url0,
        &format!("/api/v1/vault/keys/{}", bob_id),
        Some(&alice_tok),
        None,
        &tls,
    )
    .await;
    assert_eq!(st, 200);
    let bob_pub_bytes = B64
        .decode(bob_dir["public_key"]["public_key_b64"].as_str().unwrap())
        .unwrap();
    let bob_wrap = wrap_dek_for_recipient(
        vault_id,
        1,
        &bob_id,
        KemAlgorithm::XWing768,
        &bob_pub_bytes,
        AeadAlgorithm::XChaCha20Poly1305,
        &dek_v1,
    )
    .unwrap();
    let (st, share_resp) = bearer_json(
        "POST",
        &url0,
        &format!("/api/v1/vault/envelopes/{}/share", vault_id),
        Some(&alice_tok),
        Some(&serde_json::json!({ "recipient_wrap": bob_wrap })),
        &tls,
    )
    .await;
    assert_eq!(st, 200, "share vault failed: {}", share_resp);
    assert_eq!(share_resp["recipient_count"], 2);

    // Bob fetches opaque envelope + raw binary ciphertext from Node 2 and decrypts byte-for-byte!
    let (st, bob_env_resp) = bearer_json(
        "GET",
        &url2,
        &format!("/api/v1/vault/envelopes/{}", vault_id),
        Some(&bob_tok),
        None,
        &tls,
    )
    .await;
    assert_eq!(st, 200, "bob get shared envelope failed: {}", bob_env_resp);
    let shared_env: VaultEnvelopeHeader =
        serde_json::from_value(bob_env_resp["envelope"].clone()).unwrap();
    let bob_unwrapped_dek = unwrap_vault_dek(&shared_env, &bob_sk).unwrap();
    assert_eq!(bob_unwrapped_dek, dek_v1);
    let bob_meta = decrypt_vault_metadata(&shared_env, &bob_unwrapped_dek).unwrap();
    assert_eq!(bob_meta, secret_meta);

    let (st_dl, _, downloaded_ct) = bearer_bytes(
        "GET",
        &url2,
        &format!("/api/v1/vault/envelopes/{}/objects/report_q4.bin", vault_id),
        &bob_tok,
        &[],
        &tls,
    )
    .await;
    assert_eq!(st_dl, 200, "bob download ciphertext from node 2 failed");
    let bob_pt = decrypt_object_chunked(
        vault_id,
        "report_q4.bin",
        1,
        &bob_unwrapped_dek,
        &downloaded_ct,
    )
    .unwrap();
    assert_eq!(bob_pt, big_plaintext);

    // Tamper detection: flipping 1 bit in ciphertext MUST fail AEAD authentication!
    let mut tampered = downloaded_ct.to_vec();
    let last = tampered.len() - 5;
    tampered[last] ^= 0x01;
    assert!(
        decrypt_object_chunked(vault_id, "report_q4.bin", 1, &bob_unwrapped_dek, &tampered)
            .is_err(),
        "Tampered ciphertext MUST fail AEAD verification"
    );

    // =========================================================================
    // 5. Key Rotation, Member Revocation & Ciphertext Algorithm Migration
    // =========================================================================
    // Alice rotates vault to epoch 2, revokes Bob, and migrates AEAD to AES-256-GCM!
    let (env_v2, dek_v2) = rotate_vault_dek(
        &shared_env,
        br#"{"title":"ULTRA_SECRET_VAULT_META_7749","epoch":2}"#,
        &[(&alice_id, KemAlgorithm::XWing768, &alice_sk.public_key)],
        AeadAlgorithm::Aes256Gcm,
    )
    .unwrap();
    assert_eq!(env_v2.key_epoch, 2);
    assert_ne!(dek_v2, dek_v1);

    let (st, rot_resp) = bearer_json(
        "POST",
        &url1,
        &format!("/api/v1/vault/envelopes/{}/rotate", vault_id),
        Some(&alice_tok),
        Some(&serde_json::to_value(&env_v2).unwrap()),
        &tls,
    )
    .await;
    assert_eq!(st, 200, "rotate vault failed: {}", rot_resp);
    assert_eq!(rot_resp["key_epoch"], 2);
    assert_eq!(rot_resp["revoked_members"][0], bob_id);

    // Alice uploads a brand-new epoch-2 object AND re-encrypts report_q4.bin to epoch 2 AES-256-GCM!
    let epoch2_secret = b"POST_REVOCATION_SECRET_EPOCH2_5512";
    let epoch2_ct = encrypt_object_chunked(
        vault_id,
        "epoch2_note.txt",
        2,
        AeadAlgorithm::Aes256Gcm,
        &dek_v2,
        64 * 1024,
        epoch2_secret,
    )
    .unwrap();
    let (st_e2, _, _) = bearer_bytes(
        "PUT",
        &url1,
        &format!("/api/v1/vault/envelopes/{}/objects/epoch2_note.txt", vault_id),
        &alice_tok,
        &epoch2_ct,
        &tls,
    )
    .await;
    assert_eq!(st_e2, 200);

    let migrated_obj1_ct = reencrypt_object_for_migration(
        vault_id,
        "report_q4.bin",
        1,
        &dek_v1,
        2,
        AeadAlgorithm::Aes256Gcm,
        &dek_v2,
        64 * 1024,
        &downloaded_ct,
    )
    .unwrap();
    let (st_mig, _, _) = bearer_bytes(
        "PUT",
        &url2,
        &format!("/api/v1/vault/envelopes/{}/objects/report_q4.bin", vault_id),
        &alice_tok,
        &migrated_obj1_ct,
        &tls,
    )
    .await;
    assert_eq!(st_mig, 200);

    // Revoked Bob gets 403 Forbidden from server on BOTH envelope and objects!
    let (st_rev_env, _) = bearer_json(
        "GET",
        &url0,
        &format!("/api/v1/vault/envelopes/{}", vault_id),
        Some(&bob_tok),
        None,
        &tls,
    )
    .await;
    assert_eq!(st_rev_env, 403, "Revoked Bob must get 403 on envelope");

    let (st_rev_obj, _, _) = bearer_bytes(
        "GET",
        &url0,
        &format!("/api/v1/vault/envelopes/{}/objects/epoch2_note.txt", vault_id),
        &bob_tok,
        &[],
        &tls,
    )
    .await;
    assert_eq!(st_rev_obj, 403, "Revoked Bob must get 403 on objects");

    // Cryptographic revocation proof: even with offline copies of env_v2 & epoch2_ct, Bob CANNOT decrypt!
    assert!(unwrap_vault_dek(&env_v2, &bob_sk).is_err());
    assert!(decrypt_object_chunked(vault_id, "epoch2_note.txt", 2, &dek_v1, &epoch2_ct).is_err());

    // Alice downloads migrated report_q4.bin from Node 0 and decrypts under epoch 2 AES-256-GCM!
    let (st_a_dl, _, a_migrated_ct) = bearer_bytes(
        "GET",
        &url0,
        &format!("/api/v1/vault/envelopes/{}/objects/report_q4.bin", vault_id),
        &alice_tok,
        &[],
        &tls,
    )
    .await;
    assert_eq!(st_a_dl, 200);
    let a_pt =
        decrypt_object_chunked(vault_id, "report_q4.bin", 2, &dek_v2, &a_migrated_ct).unwrap();
    assert_eq!(a_pt, big_plaintext);

    // =========================================================================
    // 6. Algorithm Agility: Pure PQ ML-KEM-1024 + AES-256-GCM High-Assurance Vault
    // =========================================================================
    let (pq_bundle, pq_sk, _) = generate_client_key_bundle(
        &alice_id,
        "PQ_HIGH_ASSURANCE_PW_1024!",
        VaultKdfParams::with_costs(1024, 1, 1).unwrap(),
        KemAlgorithm::MlKem1024,
        AeadAlgorithm::Aes256Gcm,
        false,
    )
    .unwrap();
    let _ = pq_bundle;
    let (pq_env, pq_dek) = create_vault_envelope(
        "vault_pq_1024",
        &alice_id,
        br#"{"profile":"pq_high_assurance"}"#,
        &[(&alice_id, KemAlgorithm::MlKem1024, &pq_sk.public_key)],
        AeadAlgorithm::Aes256Gcm,
        64 * 1024,
    )
    .unwrap();
    let (st_pq, _) = bearer_json(
        "POST",
        &url2,
        "/api/v1/vault/envelopes",
        Some(&alice_tok),
        Some(&serde_json::to_value(&pq_env).unwrap()),
        &tls,
    )
    .await;
    assert_eq!(st_pq, 201);
    let (st_pq_get, pq_get_resp) = bearer_json(
        "GET",
        &url0,
        "/api/v1/vault/envelopes/vault_pq_1024",
        Some(&alice_tok),
        None,
        &tls,
    )
    .await;
    assert_eq!(st_pq_get, 200);
    let pq_fetched: VaultEnvelopeHeader =
        serde_json::from_value(pq_get_resp["envelope"].clone()).unwrap();
    assert_eq!(unwrap_vault_dek(&pq_fetched, &pq_sk).unwrap(), pq_dek);

    // =========================================================================
    // 7. RAW DISK FORENSIC ZERO-PLAINTEXT SCAN ACROSS ALL 3 CLUSTER NODES!
    // =========================================================================
    // Shut down daemons cleanly so all redb/CAS buffers are flushed to disk before scanning!
    for d in daemons {
        d.shutdown().await;
    }

    let forensic_canaries: &[&[u8]] = &[
        b"ULTRA_SECRET_VAULT_META_7749",
        b"FORENSIC_CANARY_PLAINTEXT_ALPHA_9981",
        b"FORENSIC_CANARY_TAIL_OMEGA_4421",
        b"POST_REVOCATION_SECRET_EPOCH2_5512",
        alice_vault_pw.as_bytes(),
        alice_new_pw.as_bytes(),
    ];
    for canary in forensic_canaries {
        if let Some(leaked_path) = forensic_dir_contains_bytes(&tmp, canary) {
            panic!(
                "ZERO-KNOWLEDGE VIOLATION: forensic canary '{}' found in raw disk file '{}'",
                String::from_utf8_lossy(canary),
                leaked_path
            );
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
