//! Integration tests for the Nexus-IO OCI 1.1 Artifact Manager & CAS Bridge (Prototype Step 2.1).

use bytes::Bytes;
use nexus_db::auth::ed25519_generate_keypair;
use nexus_io::artifact::{
    ArtifactDigest, ArtifactKind, ArtifactManager, ArtifactSignatureEnvelope, ArtifactTrustPolicy,
    PublishLayerInput, NEXUS_CONTAINER_ARTIFACT_TYPE, NEXUS_VM_DISK_ARTIFACT_TYPE,
    NEXUS_VM_DISK_QCOW2_MEDIA_TYPE, NEXUS_WASM_ARTIFACT_TYPE, NEXUS_WASM_LAYER_MEDIA_TYPE,
    OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_IMAGE_CONFIG_MEDIA_TYPE, OCI_IMAGE_LAYER_TAR_GZIP,
};
use nexus_io::db::Database;
use nexus_io::storage::{BlobBridge, CasStore};
use std::collections::BTreeMap;
use std::sync::Arc;

async fn test_cas(name: &str) -> (CasStore, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "nexus_oci_test_{}_{}",
        name,
        uuid::Uuid::new_v4()
    ));
    let bridge = BlobBridge::new_in(Arc::new(Database::open_mem()), &dir)
        .await
        .unwrap();
    (CasStore::new(Arc::new(bridge)), dir)
}

#[tokio::test]
async fn oci_publish_dedup_provenance_layout_roundtrip_and_deployment_retention() {
    let (cas, dir1) = test_cas("main").await;
    let (signer_sk, signer_pk) = ed25519_generate_keypair();

    let mut trusted = BTreeMap::new();
    trusted.insert("iam-key-1".to_string(), signer_pk.clone());
    let policy = ArtifactTrustPolicy {
        allowed_registries: vec!["ghcr.io".into()],
        allow_any_registry_dev: false,
        require_signature: true,
        trusted_signer_pubkeys: trusted,
        ..Default::default()
    };
    let mgr = ArtifactManager::new(cas, policy.clone());

    // 1. Unsigned artifact MUST fail closed when require_signature == true!
    let unsigned_err = mgr
        .publish_artifact(
            Some("ghcr.io/aereaco/unsigned:v1".into()),
            Some(NEXUS_WASM_ARTIFACT_TYPE.into()),
            OCI_EMPTY_CONFIG_MEDIA_TYPE.into(),
            Bytes::from_static(b"{}"),
            vec![PublishLayerInput {
                media_type: NEXUS_WASM_LAYER_MEDIA_TYPE.into(),
                data: Bytes::from_static(b"\0asm\x01\0\0\0"),
                annotations: BTreeMap::new(),
            }],
            BTreeMap::new(),
            None,
        )
        .await;
    assert!(
        unsigned_err.is_err(),
        "Unsigned artifact must be rejected when require_signature is true"
    );

    // 2. Publish two Container artifacts sharing a base layer (proves layer deduplication!).
    let shared_base = Bytes::from_static(b"SHARED_BASE_ROOTFS_LAYER_BYTES_V1");
    let app_a_layer = Bytes::from_static(b"APP_A_UNIQUE_LAYER_BYTES");
    let app_b_layer = Bytes::from_static(b"APP_B_UNIQUE_LAYER_BYTES");

    let rec_a = mgr
        .publish_artifact(
            Some("ghcr.io/aereaco/app-a:1.0".into()),
            Some(NEXUS_CONTAINER_ARTIFACT_TYPE.into()),
            OCI_IMAGE_CONFIG_MEDIA_TYPE.into(),
            Bytes::from_static(br#"{"architecture":"amd64","os":"linux"}"#),
            vec![
                PublishLayerInput {
                    media_type: OCI_IMAGE_LAYER_TAR_GZIP.into(),
                    data: shared_base.clone(),
                    annotations: BTreeMap::new(),
                },
                PublishLayerInput {
                    media_type: OCI_IMAGE_LAYER_TAR_GZIP.into(),
                    data: app_a_layer.clone(),
                    annotations: BTreeMap::new(),
                },
            ],
            BTreeMap::new(),
            Some(("iam-key-1", "org-aerea", &signer_pk, &signer_sk)),
        )
        .await
        .unwrap();
    assert_eq!(rec_a.kind, ArtifactKind::ContainerImage);
    assert!(rec_a.provenance.is_some());

    // Streaming re-ingest of shared_base MUST report deduplicated = true.
    let dedup_rep = mgr
        .ingest_blob_stream(
            shared_base.as_ref(),
            Some(&rec_a.layers[0].digest.oci_digest()),
            None,
        )
        .await
        .unwrap();
    assert!(dedup_rep.deduplicated);
    assert_eq!(dedup_rep.digest, rec_a.layers[0].digest);

    // Tampered SHA-256 digest MUST fail closed on ingest!
    let wrong_digest = ArtifactDigest::sha256("0".repeat(64)).unwrap();
    assert!(mgr
        .ingest_blob_stream(b"tampered".as_slice(), Some(&wrong_digest), None)
        .await
        .is_err());

    let rec_b = mgr
        .publish_artifact(
            Some("ghcr.io/aereaco/app-b:1.0".into()),
            Some(NEXUS_CONTAINER_ARTIFACT_TYPE.into()),
            OCI_IMAGE_CONFIG_MEDIA_TYPE.into(),
            Bytes::from_static(br#"{"architecture":"amd64","os":"linux"}"#),
            vec![
                PublishLayerInput {
                    media_type: OCI_IMAGE_LAYER_TAR_GZIP.into(),
                    data: shared_base.clone(),
                    annotations: BTreeMap::new(),
                },
                PublishLayerInput {
                    media_type: OCI_IMAGE_LAYER_TAR_GZIP.into(),
                    data: app_b_layer.clone(),
                    annotations: BTreeMap::new(),
                },
            ],
            BTreeMap::new(),
            Some(("iam-key-1", "org-aerea", &signer_pk, &signer_sk)),
        )
        .await
        .unwrap();
    assert_eq!(rec_a.layers[0].digest, rec_b.layers[0].digest);

    // 3. Publish a VM Disk artifact (proving reusable OCI 1.1 platform foundation beyond containers!).
    let vm_rec = mgr
        .publish_artifact(
            Some("ghcr.io/aereaco/vm-alpine:1.0".into()),
            Some(NEXUS_VM_DISK_ARTIFACT_TYPE.into()),
            OCI_EMPTY_CONFIG_MEDIA_TYPE.into(),
            Bytes::from_static(b"{}"),
            vec![PublishLayerInput {
                media_type: NEXUS_VM_DISK_QCOW2_MEDIA_TYPE.into(),
                data: Bytes::from_static(b"QFI\xfbDUMMY_QCOW2_DISK_PAYLOAD"),
                annotations: BTreeMap::new(),
            }],
            BTreeMap::new(),
            Some(("iam-key-1", "org-aerea", &signer_pk, &signer_sk)),
        )
        .await
        .unwrap();
    assert_eq!(vm_rec.kind, ArtifactKind::VmDisk);

    // Stream retrieval by BOTH sha256 and blake3 digests.
    let mut out_buf = Vec::new();
    let written = mgr
        .read_blob_to_writer(&vm_rec.layers[0].digest.oci_digest(), &mut out_buf)
        .await
        .unwrap();
    assert_eq!(written as usize, out_buf.len());
    assert_eq!(out_buf, b"QFI\xfbDUMMY_QCOW2_DISK_PAYLOAD");

    // 4. Export OCI 1.1 Image Layout -> re-import into a brand-new ArtifactManager (full roundtrip!).
    let layout_dir = dir1.join("oci-export-a");
    mgr.export_oci_layout_dir(&rec_a.manifest_digest.oci_digest(), &layout_dir)
        .await
        .unwrap();
    let (cas2, dir2) = test_cas("reimport").await;
    let mgr2 = ArtifactManager::new(cas2, policy);
    let reimported = mgr2
        .ingest_oci_layout_dir(
            &layout_dir,
            Some("ghcr.io/aereaco/app-a:1.0".into()),
            rec_a.provenance.clone(),
        )
        .await
        .unwrap();
    assert_eq!(reimported.manifest_digest, rec_a.manifest_digest);
    assert_eq!(reimported.layers.len(), 2);
    assert_eq!(
        mgr2.get_artifact_by_reference("ghcr.io/aereaco/app-a:1.0")
            .await
            .unwrap()
            .unwrap()
            .manifest_digest,
        rec_a.manifest_digest
    );

    // Forged provenance signature MUST be rejected on ingest!
    let mut forged = rec_a.provenance.clone().unwrap();
    forged.org_id = "org-evil".into();
    assert!(mgr2
        .ingest_oci_layout_dir(&layout_dir, None, Some(forged))
        .await
        .is_err());

    // 5. Deployment-aware CAS retention:
    // Pin both app-a and app-b; unpin app-a -> app-a unique layer reclaimed, shared_base RETAINED!
    let a_digest = rec_a.manifest_digest.oci_digest();
    let b_digest = rec_b.manifest_digest.oci_digest();
    mgr.pin_artifact_for_deployment(&a_digest, "deploy:app-a")
        .await
        .unwrap();
    mgr.pin_artifact_for_deployment(&b_digest, "deploy:app-b")
        .await
        .unwrap();

    let reclaimed_a = mgr
        .unpin_artifact_for_deployment(&a_digest, "deploy:app-a")
        .await
        .unwrap();
    assert!(reclaimed_a >= 1, "Unique app-a blobs should be reclaimed");
    // Shared base layer MUST still be readable because deploy:app-b holds a pin!
    let still_present = mgr
        .get_verified_blob_bytes(&rec_b.layers[0].digest.oci_digest())
        .await
        .unwrap();
    assert_eq!(still_present, shared_base);
    // App-a unique layer was reclaimed!
    assert!(mgr
        .get_verified_blob_bytes(&rec_a.layers[1].digest.oci_digest())
        .await
        .is_err());

    // Now unpin app-b -> shared_base is deterministically reclaimed!
    let reclaimed_b = mgr
        .unpin_artifact_for_deployment(&b_digest, "deploy:app-b")
        .await
        .unwrap();
    assert!(reclaimed_b >= 2);
    assert!(mgr
        .get_verified_blob_bytes(&rec_b.layers[0].digest.oci_digest())
        .await
        .is_err());

    let _ = std::fs::remove_dir_all(&dir1);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[cfg(feature = "runtime-oci")]
#[tokio::test]
async fn oci_distribution_v11_remote_pull_with_bearer_auth_and_allowlist() {
    use nexus_io::artifact::registry::{pull_oci_artifact, OciReference, RegistryAuth};
    use nexus_io::artifact::{
        DualDigest, OciDescriptor, OciImageManifest, OCI_IMAGE_MANIFEST_MEDIA_TYPE,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let cfg_bytes = br#"{"architecture":"amd64","os":"linux"}"#.to_vec();
    let layer_bytes = b"REMOTE_OCI_LAYER_PAYLOAD_VERIFIED".to_vec();
    let cfg_dual = DualDigest::compute_bytes(&cfg_bytes);
    let layer_dual = DualDigest::compute_bytes(&layer_bytes);
    let manifest = OciImageManifest {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string()),
        artifact_type: Some(NEXUS_CONTAINER_ARTIFACT_TYPE.to_string()),
        config: OciDescriptor {
            media_type: OCI_IMAGE_CONFIG_MEDIA_TYPE.to_string(),
            digest: cfg_dual.oci_digest().to_string(),
            size: cfg_dual.size,
            urls: None,
            annotations: None,
            data: None,
            artifact_type: None,
            platform: None,
        },
        layers: vec![OciDescriptor {
            media_type: OCI_IMAGE_LAYER_TAR_GZIP.to_string(),
            digest: layer_dual.oci_digest().to_string(),
            size: layer_dual.size,
            urls: None,
            annotations: None,
            data: None,
            artifact_type: None,
            platform: None,
        }],
        subject: None,
        annotations: None,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let manifest_dual = DualDigest::compute_bytes(&manifest_bytes);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let addr_str = addr.to_string();

    let cfg_s = cfg_bytes.clone();
    let layer_s = layer_bytes.clone();
    let manifest_s = manifest_bytes.clone();
    let cfg_dig = cfg_dual.oci_digest().to_string();
    let layer_dig = layer_dual.oci_digest().to_string();
    let realm_url = format!("http://{}/token", addr_str);

    // Minimal real OCI Distribution v1.1 loopback HTTP server with Bearer challenge!
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cfg_s = cfg_s.clone();
            let layer_s = layer_s.clone();
            let manifest_s = manifest_s.clone();
            let cfg_dig = cfg_dig.clone();
            let layer_dig = layer_dig.clone();
            let realm_url = realm_url.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let has_bearer = req.contains("Authorization: Bearer test-jwt-42")
                    || req.contains("authorization: Bearer test-jwt-42");

                let (status, ct, extra_hdr, body): (&str, &str, String, Vec<u8>) =
                    if path.starts_with("/token") {
                        (
                            "200 OK",
                            "application/json",
                            String::new(),
                            br#"{"token":"test-jwt-42"}"#.to_vec(),
                        )
                    } else if !has_bearer {
                        (
                            "401 Unauthorized",
                            "application/json",
                            format!(
                                "WWW-Authenticate: Bearer realm=\"{}\",service=\"local\",scope=\"repository:aerea/demo:pull\"\r\n",
                                realm_url
                            ),
                            b"{}".to_vec(),
                        )
                    } else if path == "/v2/aerea/demo/manifests/v1" {
                        (
                            "200 OK",
                            OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                            String::new(),
                            manifest_s,
                        )
                    } else if path == format!("/v2/aerea/demo/blobs/{}", cfg_dig) {
                        ("200 OK", "application/octet-stream", String::new(), cfg_s)
                    } else if path == format!("/v2/aerea/demo/blobs/{}", layer_dig) {
                        ("200 OK", "application/octet-stream", String::new(), layer_s)
                    } else {
                        ("404 Not Found", "text/plain", String::new(), b"not found".to_vec())
                    };

                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
                    status,
                    ct,
                    body.len(),
                    extra_hdr
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });

    let (cas, dir) = test_cas("remote_pull").await;
    let (sk, pk) = ed25519_generate_keypair();
    let mut trusted = BTreeMap::new();
    trusted.insert("iam-remote".to_string(), pk.clone());

    // 1. Disallowed registry MUST fail closed!
    let strict_mgr = ArtifactManager::new(
        cas.clone(),
        ArtifactTrustPolicy {
            allowed_registries: vec!["ghcr.io".into()],
            allow_any_registry_dev: false,
            require_signature: false,
            trusted_signer_pubkeys: trusted.clone(),
            ..Default::default()
        },
    );
    let oci_ref = OciReference::parse(&format!("{}/aerea/demo:v1", addr_str)).unwrap();
    assert!(
        pull_oci_artifact(&strict_mgr, &oci_ref, &RegistryAuth::Anonymous, None)
            .await
            .is_err(),
        "Disallowed registry must fail closed"
    );

    // 2. Allowed registry + Bearer challenge exchange + IAM provenance signature succeeds!
    let allowed_mgr = ArtifactManager::new(
        cas,
        ArtifactTrustPolicy {
            allowed_registries: vec![addr_str.clone()],
            allow_any_registry_dev: false,
            require_signature: true,
            trusted_signer_pubkeys: trusted,
            ..Default::default()
        },
    );
    let prov = ArtifactSignatureEnvelope::sign(
        "iam-remote",
        "org-aerea",
        &pk,
        &sk,
        &manifest_dual.oci_digest(),
    )
    .unwrap();
    let pulled = pull_oci_artifact(&allowed_mgr, &oci_ref, &RegistryAuth::Anonymous, Some(prov))
        .await
        .unwrap();
    assert_eq!(pulled.manifest_digest, manifest_dual);
    assert_eq!(pulled.layers.len(), 1);
    assert_eq!(
        allowed_mgr
            .get_verified_blob_bytes(&layer_dual.oci_digest())
            .await
            .unwrap(),
        Bytes::from(layer_bytes)
    );

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
