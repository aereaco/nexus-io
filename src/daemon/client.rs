//! Thin HTTP/1.1 + HTTPS (TLS 1.3 via `tokio-rustls`) JSON client for the Nexus-IO Daemon
//! Management API (`/api/v1/...`) and signed peer-node internal endpoints (`/mesh/v1/...`).
//!
//! Zero orchestration logic lives in the CLI: all node lifecycle, scheduling, consensus,
//! artifact distribution, and execution management happen inside `NexusNodeDaemon`.
//! Uses `tokio::net::TcpStream` + `tokio-rustls` (already transitive deps of `salvo/rustls`,
//! adding 0 crates to `core`).

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::Bytes;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::security::{
    build_rustls_provider_for_profile, sign_api_request, sign_api_request_with_alg,
    ApiSignatureHeaders, CryptoProfile, SignatureAlgorithm, HEADER_NEXUS_KEY_ID,
    HEADER_NEXUS_NONCE, HEADER_NEXUS_SIGNATURE, HEADER_NEXUS_SIG_ALG, HEADER_NEXUS_TIMESTAMP,
};

/// Optional TLS client verification config for `https://` daemon URLs.
#[derive(Debug, Clone)]
pub struct DaemonTlsClientConfig {
    /// PEM-encoded CA or pinned server certificate trusted for TLS verification.
    pub ca_cert_pem: Vec<u8>,
    /// Optional SNI server name override (defaults to URL host).
    pub server_name: Option<String>,
}

/// Decode all PEM blocks of `-----BEGIN <LABEL>-----` into raw DER byte vectors.
pub fn decode_pem_blocks(pem: &[u8]) -> Result<Vec<Vec<u8>>> {
    let text = std::str::from_utf8(pem).context("PEM input is not valid UTF-8")?;
    let mut blocks = Vec::new();
    let mut in_block = false;
    let mut b64_acc = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----") {
            in_block = true;
            b64_acc.clear();
        } else if trimmed.starts_with("-----END ") && trimmed.ends_with("-----") {
            if in_block {
                let der = B64
                    .decode(b64_acc.as_bytes())
                    .context("Invalid base64 inside PEM block")?;
                blocks.push(der);
                in_block = false;
                b64_acc.clear();
            }
        } else if in_block {
            b64_acc.push_str(trimmed);
        }
    }
    if blocks.is_empty() {
        anyhow::bail!("No PEM certificate/key blocks found");
    }
    Ok(blocks)
}

/// Send an unauthenticated HTTP/1.1 or HTTPS JSON request (used for `/healthz` or negative auth tests).
pub async fn daemon_api_json(
    method: &str,
    base_url: &str,
    path_and_query: &str,
    body: Option<&serde_json::Value>,
) -> Result<(u16, serde_json::Value)> {
    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };
    daemon_api_raw_with_headers(method, base_url, path_and_query, &body_bytes, None).await
}

/// Send an Ed25519-signed HTTP/1.1 or HTTPS JSON request authenticated with a principal's keypair.
pub async fn daemon_api_json_signed(
    method: &str,
    base_url: &str,
    path_and_query: &str,
    body: Option<&serde_json::Value>,
    key_id: &str,
    privkey_b64: &str,
) -> Result<(u16, serde_json::Value)> {
    daemon_api_json_signed_tls(method, base_url, path_and_query, body, key_id, privkey_b64, None)
        .await
}

/// Send an agile-signed (Ed25519, Composite ML-DSA-65+Ed25519, ML-DSA-65/87) JSON request over HTTPS or HTTP.
#[allow(clippy::too_many_arguments)]
pub async fn daemon_api_json_signed_with_alg_tls(
    method: &str,
    base_url: &str,
    path_and_query: &str,
    body: Option<&serde_json::Value>,
    sig_alg: SignatureAlgorithm,
    key_id: &str,
    privkey_b64: &str,
    tls: Option<&DaemonTlsClientConfig>,
) -> Result<(u16, serde_json::Value)> {
    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };
    let (canonical_path, canonical_query) = split_path_query(path_and_query);
    let headers = sign_api_request_with_alg(
        sig_alg,
        key_id,
        privkey_b64,
        method,
        canonical_path,
        canonical_query,
        &body_bytes,
    )?;
    daemon_api_raw_with_headers_tls(
        method,
        base_url,
        path_and_query,
        &body_bytes,
        Some(&headers),
        tls,
    )
    .await
}

/// Send an Ed25519-signed request over HTTPS (with explicit pinned CA/cert PEM) or HTTP.
pub async fn daemon_api_json_signed_tls(
    method: &str,
    base_url: &str,
    path_and_query: &str,
    body: Option<&serde_json::Value>,
    key_id: &str,
    privkey_b64: &str,
    tls: Option<&DaemonTlsClientConfig>,
) -> Result<(u16, serde_json::Value)> {
    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };
    let (canonical_path, canonical_query) = split_path_query(path_and_query);
    let headers = sign_api_request(
        key_id,
        privkey_b64,
        method,
        canonical_path,
        canonical_query,
        &body_bytes,
    )?;
    daemon_api_raw_with_headers_tls(
        method,
        base_url,
        path_and_query,
        &body_bytes,
        Some(&headers),
        tls,
    )
    .await
}

/// Send an HTTP/1.1 request with exact raw body bytes and optional pre-computed signature headers.
pub async fn daemon_api_raw_with_headers(
    method: &str,
    base_url: &str,
    path_and_query: &str,
    body_bytes: &[u8],
    auth_headers: Option<&ApiSignatureHeaders>,
) -> Result<(u16, serde_json::Value)> {
    daemon_api_raw_with_headers_tls(method, base_url, path_and_query, body_bytes, auth_headers, None)
        .await
}

/// Send a signature-algorithm-agile signed request with raw bytes returning zero-copy `Bytes`.
#[allow(clippy::too_many_arguments)]
pub async fn daemon_api_bytes_signed_with_alg_tls(
    method: &str,
    base_url: &str,
    path_and_query: &str,
    content_type: Option<&str>,
    body_bytes: &[u8],
    extra_headers: &[(String, String)],
    sig_alg: SignatureAlgorithm,
    key_id: &str,
    privkey_b64: &str,
    tls: Option<&DaemonTlsClientConfig>,
) -> Result<(u16, Vec<(String, String)>, Bytes)> {
    let (canonical_path, canonical_query) = split_path_query(path_and_query);
    let headers = sign_api_request_with_alg(
        sig_alg,
        key_id,
        privkey_b64,
        method,
        canonical_path,
        canonical_query,
        body_bytes,
    )?;
    daemon_api_raw_bytes_tls(
        method,
        base_url,
        path_and_query,
        content_type,
        body_bytes,
        Some(&headers),
        extra_headers,
        tls,
    )
    .await
}

/// Send an Ed25519-signed request with raw bytes (binary objects, L7 proxy, WAL replication, Wasm shards)
/// returning a zero-copy `Bytes` slice directly over the received HTTP buffer!
#[allow(clippy::too_many_arguments)]
pub async fn daemon_api_bytes_signed_tls(
    method: &str,
    base_url: &str,
    path_and_query: &str,
    content_type: Option<&str>,
    body_bytes: &[u8],
    extra_headers: &[(String, String)],
    key_id: &str,
    privkey_b64: &str,
    tls: Option<&DaemonTlsClientConfig>,
) -> Result<(u16, Vec<(String, String)>, Bytes)> {
    daemon_api_bytes_signed_with_alg_tls(
        method,
        base_url,
        path_and_query,
        content_type,
        body_bytes,
        extra_headers,
        SignatureAlgorithm::Ed25519,
        key_id,
        privkey_b64,
        tls,
    )
    .await
}

/// Send an HTTP/1.1 or HTTPS (TLS 1.3) request returning `(status_code, response_headers, Bytes)`.
/// Transfers ownership of the read buffer into `Bytes` and slices past `\r\n\r\n` with ZERO body copy!
#[allow(clippy::too_many_arguments)]
pub async fn daemon_api_raw_bytes_tls(
    method: &str,
    base_url: &str,
    path_and_query: &str,
    content_type: Option<&str>,
    body_bytes: &[u8],
    auth_headers: Option<&ApiSignatureHeaders>,
    extra_headers: &[(String, String)],
    tls: Option<&DaemonTlsClientConfig>,
) -> Result<(u16, Vec<(String, String)>, Bytes)> {
    let raw_url = base_url.trim().trim_end_matches('/');
    let (use_tls, rest) = if let Some(r) = raw_url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw_url.strip_prefix("http://") {
        (false, r)
    } else {
        (tls.is_some(), raw_url)
    };
    // Strip any base path on base_url if present (e.g. http://127.0.0.1:11434/v1)
    let (authority, base_path) = match rest.split_once('/') {
        Some((auth, p)) => (auth, format!("/{}", p.trim_end_matches('/'))),
        None => (rest, String::new()),
    };
    let default_port = if use_tls { 443 } else { 80 };
    let (host, port): (&str, u16) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().context("Invalid port in URL")?),
        None => (authority, default_port),
    };
    let effective_path = if base_path.is_empty() {
        if path_and_query.is_empty() {
            "/".to_string()
        } else {
            path_and_query.to_string()
        }
    } else if path_and_query.starts_with('/') {
        format!("{}{}", base_path, path_and_query)
    } else if path_and_query.is_empty() {
        base_path
    } else {
        format!("{}/{}", base_path, path_and_query)
    };

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n",
        method, effective_path, host, port
    );
    if let Some(h) = auth_headers {
        req.push_str(&format!(
            "{}: {}\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n",
            HEADER_NEXUS_KEY_ID,
            h.key_id,
            HEADER_NEXUS_TIMESTAMP,
            h.timestamp_ms,
            HEADER_NEXUS_NONCE,
            h.nonce,
            HEADER_NEXUS_SIGNATURE,
            h.signature,
            HEADER_NEXUS_SIG_ALG,
            h.sig_alg.as_str()
        ));
    }
    for (k, v) in extra_headers {
        let kl = k.to_ascii_lowercase();
        if kl == "host"
            || kl == "connection"
            || kl == "content-length"
            || kl == "transfer-encoding"
        {
            continue;
        }
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {}\r\n", ct));
    }
    if !body_bytes.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    let io_timeout = std::time::Duration::from_secs(30);
    let tcp = tokio::time::timeout(io_timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("Timed out connecting to HTTP endpoint {}:{}", host, port))?
        .with_context(|| format!("Failed connecting to HTTP endpoint {}:{}", host, port))?;

    if use_tls {
        let tls_cfg = tls.ok_or_else(|| {
            anyhow!(
                "HTTPS URL '{}' requires a DaemonTlsClientConfig with trusted CA/server cert PEM",
                base_url
            )
        })?;
        let mut root_store = rustls::RootCertStore::empty();
        for der in decode_pem_blocks(&tls_cfg.ca_cert_pem)? {
            root_store
                .add(rustls::pki_types::CertificateDer::from(der))
                .context("Failed adding trusted CA certificate to TLS RootCertStore")?;
        }
        let provider = Arc::new(build_rustls_provider_for_profile(
            CryptoProfile::HybridPqStandard,
        ));
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("Failed configuring PQ TLS 1.3 protocol versions")?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let sni_host = tls_cfg.server_name.as_deref().unwrap_or(host);
        let server_name = rustls::pki_types::ServerName::try_from(sni_host.to_string())
            .map_err(|_| anyhow!("Invalid TLS SNI host '{}'", sni_host))?;
        let mut tls_stream = tokio::time::timeout(io_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow!("TLS handshake timed out for {}:{}", host, port))?
            .context("TLS handshake failed")?;
        tokio::time::timeout(
            io_timeout,
            exchange_http_bytes(&mut tls_stream, req.as_bytes(), body_bytes),
        )
        .await
        .map_err(|_| anyhow!("HTTPS request to {} timed out after 30s", effective_path))?
    } else {
        let mut tcp = tcp;
        tokio::time::timeout(
            io_timeout,
            exchange_http_bytes(&mut tcp, req.as_bytes(), body_bytes),
        )
        .await
        .map_err(|_| anyhow!("HTTP request to {} timed out after 30s", effective_path))?
    }
}

async fn exchange_http_bytes<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    head_bytes: &[u8],
    body_bytes: &[u8],
) -> Result<(u16, Vec<(String, String)>, Bytes)> {
    stream.write_all(head_bytes).await?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("Malformed HTTP response"))?;
    let (status_code, resp_headers, is_chunked) = {
        let head = String::from_utf8_lossy(&raw[..sep]);
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow!("Malformed HTTP status line: {}", status_line))?;

        let mut resp_headers = Vec::new();
        let mut is_chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_string();
                let val = v.trim().to_string();
                if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
                resp_headers.push((key, val));
            }
        }
        (status_code, resp_headers, is_chunked)
    };

    // Ownership transfer: move `raw` directly into `Bytes` and slice past `\r\n\r\n` with ZERO copy!
    let body_decoded = if is_chunked {
        Bytes::from(decode_chunked(&raw[sep + 4..])?)
    } else {
        Bytes::from(raw).slice(sep + 4..)
    };
    Ok((status_code, resp_headers, body_decoded))
}

/// Send an HTTP/1.1 or HTTPS (TLS 1.3) request with exact raw body bytes and pre-computed signature
/// headers (preserves exact original operator signatures when forwarding from followers to leader!).
pub async fn daemon_api_raw_with_headers_tls(
    method: &str,
    base_url: &str,
    path_and_query: &str,
    body_bytes: &[u8],
    auth_headers: Option<&ApiSignatureHeaders>,
    tls: Option<&DaemonTlsClientConfig>,
) -> Result<(u16, serde_json::Value)> {
    let ct = if !body_bytes.is_empty() {
        Some("application/json")
    } else {
        None
    };
    let (status_code, _hdrs, body_decoded) = daemon_api_raw_bytes_tls(
        method,
        base_url,
        path_and_query,
        ct,
        body_bytes,
        auth_headers,
        &[("Accept".to_string(), "application/json".to_string())],
        tls,
    )
    .await?;
    let json: serde_json::Value = if body_decoded.is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_slice(&body_decoded).unwrap_or_else(|_| {
            serde_json::json!({ "raw": String::from_utf8_lossy(&body_decoded).to_string() })
        })
    };
    Ok((status_code, json))
}

pub fn split_path_query(path_and_query: &str) -> (&str, &str) {
    match path_and_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_and_query, ""),
    }
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = std::str::from_utf8(&data[..pos])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let chunk_len = usize::from_str_radix(len_str, 16).unwrap_or(0);
        data = &data[pos + 2..];
        if chunk_len == 0 {
            break;
        }
        if data.len() < chunk_len {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Ok(out)
}
