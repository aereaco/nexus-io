//! Thin HTTP/1.1 JSON client for the Nexus-IO Daemon Management API (`/api/v1/...`)
//! and signed peer-node internal endpoints (`/mesh/v1/...`).
//!
//! Zero orchestration logic lives in the CLI: all node lifecycle, scheduling, consensus,
//! artifact distribution, and execution management happen inside `NexusNodeDaemon`.
//! Built directly on `tokio::net::TcpStream` so it compiles in pure `core` with zero extra crates.

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::security::{
    sign_api_request, ApiSignatureHeaders, HEADER_NEXUS_KEY_ID, HEADER_NEXUS_NONCE,
    HEADER_NEXUS_SIGNATURE, HEADER_NEXUS_TIMESTAMP,
};

/// Send an unauthenticated HTTP/1.1 JSON request (used for `/healthz` or negative auth tests).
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

/// Send an Ed25519-signed HTTP/1.1 JSON request authenticated with a principal's keypair
/// (`Operator` key for `/api/v1/*`, or `Node` key for `/mesh/v1/*`).
pub async fn daemon_api_json_signed(
    method: &str,
    base_url: &str,
    path_and_query: &str,
    body: Option<&serde_json::Value>,
    key_id: &str,
    privkey_b64: &str,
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
    daemon_api_raw_with_headers(method, base_url, path_and_query, &body_bytes, Some(&headers)).await
}

/// Send an HTTP/1.1 request with exact raw body bytes and optional pre-computed signature headers.
/// Useful for both normal signed requests and adversarial replay/tamper verification tests.
pub async fn daemon_api_raw_with_headers(
    method: &str,
    base_url: &str,
    path_and_query: &str,
    body_bytes: &[u8],
    auth_headers: Option<&ApiSignatureHeaders>,
) -> Result<(u16, serde_json::Value)> {
    let trimmed = base_url
        .trim()
        .trim_end_matches('/')
        .strip_prefix("http://")
        .unwrap_or(base_url.trim().trim_end_matches('/'));
    let (host, port): (&str, u16) = match trimmed.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().context("Invalid port in --api URL")?),
        None => (trimmed, 80),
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

    let mut stream = TcpStream::connect((host, port))
        .await
        .with_context(|| format!("Failed connecting to Nexus daemon API at {}:{}", host, port))?;
    stream.write_all(req.as_bytes()).await?;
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
