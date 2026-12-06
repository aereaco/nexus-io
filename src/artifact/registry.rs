//! OCI Distribution Spec v1.1 Registry Client (`#[cfg(feature = "runtime-oci")]`).
//!
//! Supports:
//! - `ArtifactTrustPolicy` registry allowlist enforcement (fail-closed)
//! - Anonymous, Basic, and Bearer (`WWW-Authenticate` realm/service/scope) authentication
//! - OCI 1.1 Image Index + Manifest pull with platform selection
//! - Streaming SHA-256-verified blob ingestion into `ArtifactManager` / `CasStore`
//! - Both HTTPS (rustls + webpki-roots) and loopback HTTP (for local/test registries)

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use hyper::{Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use super::{
    select_manifest_from_index, ArtifactDigest, ArtifactKind, ArtifactManager, ArtifactRecord,
    ArtifactSignatureEnvelope, OciImageIndex, OciImageManifest, OciPlatform, VerifiedLayerRecord,
    DOCKER_MANIFEST_LIST_V2_MEDIA_TYPE, DOCKER_MANIFEST_V2_MEDIA_TYPE, OCI_IMAGE_INDEX_MEDIA_TYPE,
    OCI_IMAGE_MANIFEST_MEDIA_TYPE,
};

/// Parsed OCI Distribution reference (`registry/repository[:tag | @digest]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciReference {
    pub registry: String,
    pub repository: String,
    pub reference: String,
    pub plain_http: bool,
}

impl OciReference {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (plain_http, without_scheme) = if let Some(rest) = trimmed.strip_prefix("http://") {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix("https://") {
            (false, rest)
        } else {
            (false, trimmed)
        };

        let (registry, remainder) = without_scheme.split_once('/').ok_or_else(|| {
            anyhow!(
                "Invalid OCI reference '{}': expected '<registry>/<repo>[:tag|@digest]'",
                raw
            )
        })?;
        if registry.is_empty() || remainder.is_empty() {
            anyhow::bail!("Invalid OCI reference '{}': empty registry or repo", raw);
        }

        let (repository, reference) = if let Some((repo, digest)) = remainder.split_once('@') {
            (repo.to_string(), digest.to_string())
        } else if let Some((repo, tag)) = remainder.rsplit_once(':') {
            (repo.to_string(), tag.to_string())
        } else {
            (remainder.to_string(), "latest".to_string())
        };

        if repository.is_empty() || reference.is_empty() {
            anyhow::bail!("Invalid OCI reference '{}': empty repo or tag/digest", raw);
        }

        let is_loopback = registry.starts_with("127.0.0.1")
            || registry.starts_with("localhost")
            || registry.starts_with("[::1]");

        Ok(Self {
            registry: registry.to_string(),
            repository,
            reference,
            plain_http: plain_http || is_loopback,
        })
    }

    pub fn scheme(&self) -> &'static str {
        if self.plain_http {
            "http"
        } else {
            "https"
        }
    }

    pub fn canonical_string(&self) -> String {
        if self.reference.contains(':') {
            format!("{}/{}@{}", self.registry, self.repository, self.reference)
        } else {
            format!("{}/{}:{}", self.registry, self.repository, self.reference)
        }
    }
}

/// Registry authentication credentials for OCI Distribution v1.1 pulls.
#[derive(Debug, Clone)]
pub enum RegistryAuth {
    Anonymous,
    Basic { username: String, password: String },
    Bearer { token: String },
}

impl RegistryAuth {
    fn header_value(&self) -> Option<String> {
        match self {
            Self::Anonymous => None,
            Self::Basic { username, password } => {
                let encoded = B64.encode(format!("{}:{}", username, password));
                Some(format!("Basic {}", encoded))
            }
            Self::Bearer { token } => Some(format!("Bearer {}", token)),
        }
    }
}

/// Pull an OCI 1.1 artifact/image from a remote or loopback OCI Distribution registry into
/// `ArtifactManager`'s verified CAS store.
pub async fn pull_oci_artifact(
    manager: &ArtifactManager,
    reference: &OciReference,
    auth: &RegistryAuth,
    provenance: Option<ArtifactSignatureEnvelope>,
) -> Result<ArtifactRecord> {
    manager.policy().check_registry_allowed(&reference.registry)?;

    let accept_header = format!(
        "{}, {}, {}, {}",
        OCI_IMAGE_MANIFEST_MEDIA_TYPE,
        OCI_IMAGE_INDEX_MEDIA_TYPE,
        DOCKER_MANIFEST_V2_MEDIA_TYPE,
        DOCKER_MANIFEST_LIST_V2_MEDIA_TYPE
    );

    let manifest_url = format!(
        "{}://{}/v2/{}/manifests/{}",
        reference.scheme(),
        reference.registry,
        reference.repository,
        reference.reference
    );
    let (mut auth_header, mut manifest_ct, mut manifest_bytes) =
        fetch_with_auth(&manifest_url, Some(&accept_header), auth).await?;

    // If the registry returned an OCI Image Index / Docker Manifest List, resolve host platform.
    let is_index = manifest_ct.contains(OCI_IMAGE_INDEX_MEDIA_TYPE)
        || manifest_ct.contains(DOCKER_MANIFEST_LIST_V2_MEDIA_TYPE)
        || serde_json::from_slice::<OciImageIndex>(&manifest_bytes)
            .map(|idx| !idx.manifests.is_empty())
            .unwrap_or(false);

    if is_index {
        let index: OciImageIndex = serde_json::from_slice(&manifest_bytes)
            .context("Failed parsing OCI Image Index from registry")?;
        let host = OciPlatform::current_host();
        let chosen = select_manifest_from_index(&index, &host)
            .ok_or_else(|| anyhow!("OCI Image Index contained no matching manifest"))?;
        let sub_url = format!(
            "{}://{}/v2/{}/manifests/{}",
            reference.scheme(),
            reference.registry,
            reference.repository,
            chosen.digest
        );
        let (h, ct, bytes) = fetch_with_auth(&sub_url, Some(&accept_header), auth).await?;
        auth_header = h;
        manifest_ct = ct;
        manifest_bytes = bytes;
        let expected = ArtifactDigest::parse(&chosen.digest)?;
        let actual = ArtifactDigest::compute_bytes(expected.algorithm, &manifest_bytes);
        if actual != expected {
            anyhow::bail!(
                "Resolved manifest digest mismatch from registry: expected {}, got {}",
                expected,
                actual
            );
        }
    }
    let _ = manifest_ct;

    // Verify manifest digest if reference pinned a digest.
    let expected_manifest_digest = if reference.reference.contains(':') {
        Some(ArtifactDigest::parse(&reference.reference)?)
    } else {
        None
    };

    let manifest_rep = manager
        .ingest_blob_stream(
            manifest_bytes.as_ref(),
            expected_manifest_digest.as_ref(),
            Some(manager.policy().max_manifest_bytes),
        )
        .await?;

    manager
        .policy()
        .verify_provenance(&manifest_rep.digest, provenance.as_ref())?;

    let manifest: OciImageManifest = serde_json::from_slice(&manifest_bytes)
        .context("Failed parsing OCI Image Manifest from registry")?;

    // Pull & verify config blob.
    let cfg_expected = ArtifactDigest::parse(&manifest.config.digest)?;
    let cfg_url = format!(
        "{}://{}/v2/{}/blobs/{}",
        reference.scheme(),
        reference.registry,
        reference.repository,
        manifest.config.digest
    );
    let cfg_bytes = fetch_blob_bytes(&cfg_url, auth_header.as_deref(), auth).await?;
    let cfg_rep = manager
        .ingest_blob_stream(cfg_bytes.as_ref(), Some(&cfg_expected), None)
        .await?;

    // Pull & verify all layers (skipping network download if already deduplicated in local CAS!).
    let mut layer_records = Vec::with_capacity(manifest.layers.len());
    for layer in &manifest.layers {
        let expected = ArtifactDigest::parse(&layer.digest)?;
        let dual = if let Some(existing) = manager.resolve_digest(&expected).await? {
            if manager
                .get_verified_blob_bytes(&existing.cas_digest())
                .await
                .is_ok()
            {
                existing
            } else {
                let blob_url = format!(
                    "{}://{}/v2/{}/blobs/{}",
                    reference.scheme(),
                    reference.registry,
                    reference.repository,
                    layer.digest
                );
                let bytes = fetch_blob_bytes(&blob_url, auth_header.as_deref(), auth).await?;
                manager
                    .ingest_blob_stream(bytes.as_ref(), Some(&expected), None)
                    .await?
                    .digest
            }
        } else {
            let blob_url = format!(
                "{}://{}/v2/{}/blobs/{}",
                reference.scheme(),
                reference.registry,
                reference.repository,
                layer.digest
            );
            let bytes = fetch_blob_bytes(&blob_url, auth_header.as_deref(), auth).await?;
            manager
                .ingest_blob_stream(bytes.as_ref(), Some(&expected), None)
                .await?
                .digest
        };

        layer_records.push(VerifiedLayerRecord {
            media_type: layer.media_type.clone(),
            digest: dual,
            annotations: layer.annotations.clone().unwrap_or_default(),
        });
    }

    let record = ArtifactRecord {
        reference: Some(reference.canonical_string()),
        kind: ArtifactKind::classify(&manifest),
        artifact_type: manifest.artifact_type.clone(),
        manifest_digest: manifest_rep.digest,
        config_digest: Some(cfg_rep.digest),
        config_media_type: manifest.config.media_type.clone(),
        layers: layer_records,
        annotations: manifest.annotations.clone().unwrap_or_default(),
        provenance,
        ingested_at_ms: super::now_ms(),
    };
    manager.persist_artifact_record(&record).await?;
    Ok(record)
}

async fn fetch_blob_bytes(
    url: &str,
    cached_auth: Option<&str>,
    auth: &RegistryAuth,
) -> Result<Bytes> {
    if let Some(hdr) = cached_auth {
        let (status, _, body) = http_get_raw(url, None, Some(hdr)).await?;
        if status.is_success() {
            return Ok(body);
        }
    }
    let (_, _, body) = fetch_with_auth(url, None, auth).await?;
    Ok(body)
}

async fn fetch_with_auth(
    url: &str,
    accept: Option<&str>,
    auth: &RegistryAuth,
) -> Result<(Option<String>, String, Bytes)> {
    let initial_hdr = auth.header_value();
    let (status, headers, body) = http_get_raw(url, accept, initial_hdr.as_deref()).await?;
    if status.is_success() {
        let ct = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        return Ok((initial_hdr, ct, body));
    }

    if status == StatusCode::UNAUTHORIZED {
        if let Some(challenge) = headers
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
        {
            if let Some(bearer) = exchange_bearer_token(challenge, auth).await? {
                let hdr = format!("Bearer {}", bearer);
                let (st2, h2, b2) = http_get_raw(url, accept, Some(&hdr)).await?;
                if st2.is_success() {
                    let ct = h2
                        .get(CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    return Ok((Some(hdr), ct, b2));
                }
                anyhow::bail!(
                    "OCI registry GET '{}' failed after Bearer auth: HTTP {}",
                    url,
                    st2
                );
            }
        }
    }

    anyhow::bail!("OCI registry GET '{}' failed: HTTP {}", url, status);
}

/// Parse `WWW-Authenticate: Bearer realm="...",service="...",scope="..."` and request a token.
pub fn parse_bearer_challenge(header: &str) -> Option<(String, Option<String>, Option<String>)> {
    let trimmed = header.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for part in rest.split(',') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            let val = v.trim().trim_matches('"').to_string();
            match k.trim().to_ascii_lowercase().as_str() {
                "realm" => realm = Some(val),
                "service" => service = Some(val),
                "scope" => scope = Some(val),
                _ => {}
            }
        }
    }
    Some((realm?, service, scope))
}

async fn exchange_bearer_token(challenge: &str, auth: &RegistryAuth) -> Result<Option<String>> {
    let Some((realm, service, scope)) = parse_bearer_challenge(challenge) else {
        return Ok(None);
    };
    let mut token_url = realm;
    let mut sep = if token_url.contains('?') { '&' } else { '?' };
    if let Some(svc) = service {
        token_url.push(sep);
        token_url.push_str(&format!("service={}", svc));
        sep = '&';
    }
    if let Some(sc) = scope {
        token_url.push(sep);
        token_url.push_str(&format!("scope={}", sc));
    }
    let auth_hdr = auth.header_value();
    let (status, _, body) = http_get_raw(&token_url, None, auth_hdr.as_deref()).await?;
    if !status.is_success() {
        anyhow::bail!(
            "OCI Bearer token exchange at '{}' failed: HTTP {}",
            token_url,
            status
        );
    }
    let json: serde_json::Value = serde_json::from_slice(&body)
        .context("Invalid JSON response from OCI Bearer token service")?;
    let tok = json
        .get("token")
        .or_else(|| json.get("access_token"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow!("OCI token response missing 'token' or 'access_token'"))?;
    Ok(Some(tok))
}

async fn http_get_raw(
    url: &str,
    accept: Option<&str>,
    authorization: Option<&str>,
) -> Result<(StatusCode, hyper::HeaderMap, Bytes)> {
    let uri: Uri = url
        .parse()
        .with_context(|| format!("Invalid OCI URL '{}'", url))?;
    let scheme = uri.scheme_str().unwrap_or("https");
    let host = uri
        .host()
        .ok_or_else(|| anyhow!("OCI URL '{}' missing host", url))?
        .to_string();
    let default_port = if scheme == "http" { 80 } else { 443 };
    let port = uri.port_u16().unwrap_or(default_port);
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");

    let mut req_builder = Request::builder()
        .method("GET")
        .uri(path_and_query)
        .header("Host", if uri.port().is_some() { format!("{}:{}", host, port) } else { host.clone() })
        .header("User-Agent", "nexus-io-oci/1.1");
    if let Some(acc) = accept {
        req_builder = req_builder.header(ACCEPT, acc);
    }
    if let Some(auth_val) = authorization {
        req_builder = req_builder.header(AUTHORIZATION, auth_val);
    }
    let req = req_builder.body(Empty::<Bytes>::new())?;

    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("Failed connecting to OCI registry {}:{}", host, port))?;

    let resp = if scheme == "https" {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("Invalid TLS server name '{}'", host))?;
        let tls_stream = connector.connect(server_name, tcp).await?;
        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(req).await?
    } else {
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(req).await?
    };

    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await?.to_bytes();
    Ok((status, headers, body))
}
