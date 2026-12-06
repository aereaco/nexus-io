//! Thin HTTP/1.1 + HTTPS (TLS 1.3 via `tokio-rustls`) JSON client for the Nexus-IO Daemon
//! Management API (`/api/v1/...`) and signed peer-node internal endpoints (`/mesh/v1/...`).
//!
//! Zero orchestration logic lives in the CLI: all node lifecycle, scheduling, consensus,
//! artifact distribution, and execution management happen inside `NexusNodeDaemon`.
//! Uses `tokio::net::TcpStream` + `tokio-rustls` (already transitive deps of `salvo/rustls`,
//! adding 0 crates to `core`).

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::security::{
    sign_api_request, ApiSignatureHeaders, HEADER_NEXUS_KEY_ID, HEADER_NEXUS_NONCE,
    HEADER_NEXUS_SIGNATURE, HEADER_NEXUS_TIMESTAMP,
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
    let raw_url = base_url.trim().trim_end_matches('/');
    let (use_tls, rest) = if let Some(r) = raw_url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw_url.strip_prefix("http://") {
        (false, r)
    } else {
        (tls.is_some(), raw_url)
    };
    let default_port = if use_tls { 443 } else { 80 };
    let (host, port): (&str, u16) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().context("Invalid port in --api URL")?),
        None => (rest, default_port),
    };

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}:{}\r\nAccept: application/json\r\nConnection: close\r\n",
        method, path_and_query, host, port
    );
    if let Some(h) = auth_headers {
        req.push_str(&format!(
            "{}: {}\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n",
            HEADER_NEXUS_KEY_ID,
            h.key_id,
            HEADER_NEXUS_TIMESTAMP,
            h.timestamp_ms,
            HEADER_NEXUS_NONCE,
            h.nonce,
            HEADER_NEXUS_SIGNATURE,
            h.signature
        ));
    }
    if !body_bytes.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("\r\n");

    let tcp = TcpStream::connect((host, port))
        .await
        .with_context(|| format!("Failed connecting to Nexus daemon API at {}:{}", host, port))?;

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
        let client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let sni_host = tls_cfg.server_name.as_deref().unwrap_or(host);
        let server_name = rustls::pki_types::ServerName::try_from(sni_host.to_string())
            .map_err(|_| anyhow!("Invalid TLS SNI host '{}'", sni_host))?;
        let mut tls_stream = connector
            .connect(server_name, tcp)
            .await
            .context("TLS handshake with Nexus daemon API failed")?;
        exchange_http_json(&mut tls_stream, req.as_bytes(), body_bytes).await
    } else {
        let mut tcp = tcp;
        exchange_http_json(&mut tcp, req.as_bytes(), body_bytes).await
    }
}

async fn exchange_http_json<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    head_bytes: &[u8],
    body_bytes: &[u8],
) -> Result<(u16, serde_json::Value)> {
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
        .ok_or_else(|| anyhow!("Malformed HTTP response from daemon API"))?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    let status_code: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("Malformed HTTP status line: {}", head))?;

    let body_slice = &raw[sep + 4..];
    let body_decoded = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked(body_slice)?
    } else {
        body_slice.to_vec()
    };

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
