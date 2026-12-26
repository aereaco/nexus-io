use bytes::Bytes;
use salvo::http::{header, Method};
use salvo::prelude::*;
use std::sync::Arc;

use crate::iam::capabilities::{Capability, CapabilitySet};
use crate::observability::global_metrics;
use crate::storage::blob_bridge::{BlobIntegrityError, CasConflictError};
use crate::storage::BlobBridge;
use crate::ux::iam::depot_auth_context;

fn require_blob_capability(depot: &Depot, res: &mut Response, cap: Capability) -> bool {
    let auth = depot_auth_context(depot);
    let caps = CapabilitySet::from_auth_context(auth.as_ref());
    if caps.has(cap) {
        return true;
    }
    global_metrics().inc_iam_auth_denial();
    res.status_code(StatusCode::FORBIDDEN);
    res.render(Json(serde_json::json!({
        "code": 403,
        "details": format!("Missing required capability {:?}", cap)
    })));
    false
}

fn wants_json(req: &Request) -> bool {
    req.headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("application/json"))
        .unwrap_or(false)
}

fn render_s3_error(req: &Request, res: &mut Response, status: StatusCode, code: &str, message: &str) {
    res.status_code(status);
    res.add_header("x-amz-request-id", "nexus-io-gateway", true).ok();
    if wants_json(req) {
        res.render(Json(serde_json::json!({
            "error": {
                "code": code,
                "message": message
            }
        })));
    } else {
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/xml; charset=utf-8"),
        );
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{}</Code><Message>{}</Message></Error>",
            xml_escape(code),
            xml_escape(message)
        );
        res.write_body(Bytes::from(xml)).ok();
    }
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Check for explicitly unsupported AWS S3 sub-resources / query params in Beta.
/// Fails closed with `501 NotImplemented` rather than faking semantics.
fn unsupported_s3_feature(req: &Request) -> Option<&'static str> {
    let query = req.uri().query().unwrap_or("");
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "uploads" | "uploadId" | "partNumber" => {
                return Some("S3 multipart uploads are not implemented in Nexus-IO Beta");
            }
            "acl" => return Some("S3 ACL subresource is not implemented in Nexus-IO Beta"),
            "policy" => return Some("S3 bucket policies are not implemented in Nexus-IO Beta"),
            "versioning" | "versionId" | "versions" => {
                return Some("S3 object versioning is not implemented in Nexus-IO Beta");
            }
            "delimiter" if !v.is_empty() => {
                return Some("ListObjectsV2 'delimiter' grouping is not implemented in Nexus-IO Beta");
            }
            _ => {}
        }
    }
    None
}

/// Unified Beta S3-compatible CAS handler serving both primary gateway `/s3/*` and direct Port 3900.
///
/// **Explicit Beta S3 Contract:**
/// - Supported: `ListBuckets` (`GET /`), `CreateBucket` (`PUT /{bucket}`), `ListObjectsV2`
///   (`GET /{bucket}?prefix=...&max-keys=...&continuation-token=...`), `PutObject` (`PUT /{bucket}/{key}`
///   with atomic `If-Match` / `If-None-Match: *` CAS preconditions), `GetObject` (`GET /{bucket}/{key}`
///   with mandatory BLAKE3 integrity verification), `HeadObject` (`HEAD /{bucket}/{key}`), and
///   `DeleteObject` (`DELETE /{bucket}/{key}` with durable tombstones).
/// - **ETag contract:** `ETag` is the quoted lowercase hexadecimal **BLAKE3** content digest
///   (also echoed raw in `x-nexus-blob-cid`), identical across `PUT`, `GET`, `HEAD`, and `ListObjectsV2`.
/// - Unsupported in Beta (explicit `501 NotImplemented`): multipart uploads, ACLs, bucket policies,
///   versioning, and `ListObjectsV2` `delimiter` grouping.
#[derive(Clone)]
pub struct S3ProxyHandler {
    pub garage: Arc<BlobBridge>,
    /// Path prefix to strip (`Some("/s3")` on primary gateway, `None` on direct Port 3900).
    pub strip_prefix: Option<&'static str>,
}

impl S3ProxyHandler {
    pub fn with_prefix(garage: Arc<BlobBridge>, strip_prefix: Option<&'static str>) -> Self {
        Self {
            garage,
            strip_prefix,
        }
    }

    pub fn direct(garage: Arc<BlobBridge>) -> Self {
        Self {
            garage,
            strip_prefix: None,
        }
    }
}

#[async_trait]
impl Handler for S3ProxyHandler {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        _ctrl: &mut FlowCtrl,
    ) {
        if let Some(reason) = unsupported_s3_feature(req) {
            render_s3_error(req, res, StatusCode::NOT_IMPLEMENTED, "NotImplemented", reason);
            return;
        }

        match req.method() {
            &Method::GET => {
                if !require_blob_capability(depot, res, Capability::BlobRead) {
                    return;
                }
                self.handle_get_or_list(req, res).await;
            }
            &Method::PUT => {
                if !require_blob_capability(depot, res, Capability::BlobWrite) {
                    return;
                }
                self.handle_put(req, res).await;
            }
            &Method::DELETE => {
                if !require_blob_capability(depot, res, Capability::BlobWrite) {
                    return;
                }
                self.handle_delete(req, res).await;
            }
            &Method::HEAD => {
                if !require_blob_capability(depot, res, Capability::BlobRead) {
                    return;
                }
                self.handle_head(req, res).await;
            }
            _ => {
                render_s3_error(
                    req,
                    res,
                    StatusCode::METHOD_NOT_ALLOWED,
                    "MethodNotAllowed",
                    "HTTP method not allowed on S3 endpoint",
                );
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedS3Target {
    Root,
    Bucket(String),
    Object { bucket: String, key: String },
}

impl S3ProxyHandler {
    fn parse_target(&self, req: &Request) -> Option<ParsedS3Target> {
        parse_s3_target(req.uri().path(), self.strip_prefix)
    }

    /// Dispatch `GET /` (ListBuckets), `GET /{bucket}` (ListObjectsV2), or `GET /{bucket}/{key}` (GetObject).
    async fn handle_get_or_list(&self, req: &Request, res: &mut Response) {
        match self.parse_target(req) {
            Some(ParsedS3Target::Root) => self.handle_list_buckets(req, res).await,
            Some(ParsedS3Target::Bucket(bucket)) => self.handle_list_objects(req, res, &bucket).await,
            Some(ParsedS3Target::Object { bucket, key }) => {
                self.handle_get_object(req, res, &bucket, &key).await
            }
            None => render_s3_error(
                req,
                res,
                StatusCode::BAD_REQUEST,
                "InvalidURI",
                "Invalid S3 path (path traversal or malformed bucket/key)",
            ),
        }
    }

    async fn handle_list_buckets(&self, req: &Request, res: &mut Response) {
        global_metrics().inc_s3_list();
        match self.garage.list_buckets().await {
            Ok(mut buckets) => {
                buckets.sort();
                res.status_code(StatusCode::OK);
                res.add_header("x-amz-request-id", "nexus-io-gateway", true).ok();
                if wants_json(req) {
                    res.render(Json(serde_json::json!({ "buckets": buckets })));
                } else {
                    res.headers_mut().insert(
                        header::CONTENT_TYPE,
                        header::HeaderValue::from_static("application/xml; charset=utf-8"),
                    );
                    let mut xml = String::from(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListAllMyBucketsResult><Buckets>",
                    );
                    for b in buckets {
                        xml.push_str("<Bucket><Name>");
                        xml.push_str(&xml_escape(&b));
                        xml.push_str("</Name></Bucket>");
                    }
                    xml.push_str("</Buckets></ListAllMyBucketsResult>");
                    res.write_body(Bytes::from(xml)).ok();
                }
            }
            Err(e) => render_s3_error(
                req,
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                &format!("Failed listing buckets: {}", e),
            ),
        }
    }

    async fn handle_list_objects(&self, req: &Request, res: &mut Response, bucket: &str) {
        global_metrics().inc_s3_list();
        let prefix = req.query::<String>("prefix").filter(|s| !s.is_empty());
        let continuation_token = req
            .query::<String>("continuation-token")
            .filter(|s| !s.is_empty());
        let max_keys = match req.query::<String>("max-keys") {
            Some(raw) => match raw.trim().parse::<usize>() {
                Ok(n) if (1..=1000).contains(&n) => n,
                _ => {
                    render_s3_error(
                        req,
                        res,
                        StatusCode::BAD_REQUEST,
                        "InvalidArgument",
                        "max-keys must be an integer between 1 and 1000",
                    );
                    return;
                }
            },
            None => 1000,
        };

        match self
            .garage
            .list_objects_page(
                bucket,
                prefix.as_deref(),
                max_keys,
                continuation_token.as_deref(),
            )
            .await
        {
            Ok(page) => {
                res.status_code(StatusCode::OK);
                res.add_header("x-amz-request-id", "nexus-io-gateway", true).ok();
                if wants_json(req) {
                    res.render(Json(page));
                } else {
                    res.headers_mut().insert(
                        header::CONTENT_TYPE,
                        header::HeaderValue::from_static("application/xml; charset=utf-8"),
                    );
                    let mut xml = format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>{}</Name><KeyCount>{}</KeyCount><MaxKeys>{}</MaxKeys><IsTruncated>{}</IsTruncated>",
                        xml_escape(&page.bucket),
                        page.objects.len(),
                        page.max_keys,
                        page.is_truncated
                    );
                    if let Some(ref pfx) = page.prefix {
                        xml.push_str("<Prefix>");
                        xml.push_str(&xml_escape(pfx));
                        xml.push_str("</Prefix>");
                    }
                    if let Some(ref next_tok) = page.next_continuation_token {
                        xml.push_str("<NextContinuationToken>");
                        xml.push_str(&xml_escape(next_tok));
                        xml.push_str("</NextContinuationToken>");
                    }
                    for obj in &page.objects {
                        xml.push_str(&format!(
                            "<Contents><Key>{}</Key><ETag>\"{}\"</ETag><Size>{}</Size></Contents>",
                            xml_escape(&obj.key),
                            xml_escape(&obj.etag),
                            obj.size
                        ));
                    }
                    xml.push_str("</ListBucketResult>");
                    res.write_body(Bytes::from(xml)).ok();
                }
            }
            Err(e) => render_s3_error(
                req,
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                &format!("Failed listing objects: {}", e),
            ),
        }
    }

    /// Handle `GET /{bucket}/{key}` with mandatory BLAKE3 integrity verification and zero-copy `Bytes`.
    async fn handle_get_object(&self, req: &Request, res: &mut Response, bucket: &str, key: &str) {
        global_metrics().inc_s3_get();
        match self.garage.get_object_verified_with_meta(bucket, key).await {
            Ok(Some((data, meta))) => {
                res.status_code(StatusCode::OK);
                res.headers_mut().insert(
                    "x-amz-request-id",
                    header::HeaderValue::from_static("nexus-io-gateway"),
                );
                res.headers_mut()
                    .insert(header::CONTENT_LENGTH, header::HeaderValue::from(data.len()));
                res.add_header("ETag", format!("\"{}\"", meta.etag), true).ok();
                res.add_header("x-nexus-blob-cid", meta.etag, true).ok();

                let ct = meta
                    .content_type
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| guess_content_type(key))
                    .unwrap_or("application/octet-stream");
                if let Ok(value) = header::HeaderValue::from_str(ct) {
                    res.headers_mut().insert(header::CONTENT_TYPE, value);
                }

                // Zero-copy Bytes ownership transfer directly into Salvo response body!
                res.write_body(data).ok();
            }
            Ok(None) => render_s3_error(
                req,
                res,
                StatusCode::NOT_FOUND,
                "NoSuchKey",
                &format!("Object not found: {}/{}", bucket, key),
            ),
            Err(e) if e.downcast_ref::<BlobIntegrityError>().is_some() => render_s3_error(
                req,
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "IntegrityFailure",
                &e.to_string(),
            ),
            Err(e) => render_s3_error(
                req,
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                &format!("Error retrieving object: {}", e),
            ),
        }
    }

    /// Handle `PUT /{bucket}` (CreateBucket) or `PUT /{bucket}/{key}` (PutObject with atomic CAS).
    async fn handle_put(&self, req: &mut Request, res: &mut Response) {
        match self.parse_target(req) {
            Some(ParsedS3Target::Bucket(bucket)) => {
                global_metrics().inc_s3_put();
                match self.garage.create_bucket(&bucket).await {
                    Ok(()) => {
                        res.status_code(StatusCode::OK);
                        res.add_header("x-amz-request-id", "nexus-io-gateway", true).ok();
                        res.add_header("Location", format!("/{}", bucket), true).ok();
                    }
                    Err(e) => render_s3_error(
                        req,
                        res,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalError",
                        &format!("Failed creating bucket: {}", e),
                    ),
                }
            }
            Some(ParsedS3Target::Object { bucket, key }) => {
                global_metrics().inc_s3_put();
                // O(1) Bytes refcount clone (zero payload copy) from Salvo request buffer!
                let body: Bytes = match req.payload().await {
                    Ok(data) => data.clone(),
                    Err(e) => {
                        render_s3_error(
                            req,
                            res,
                            StatusCode::BAD_REQUEST,
                            "IncompleteBody",
                            &format!("Failed to read payload: {}", e),
                        );
                        return;
                    }
                };

                let content_type = req
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .or_else(|| guess_content_type(&key).map(String::from));

                let if_match = req
                    .headers()
                    .get(header::IF_MATCH)
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                let if_none_match = req
                    .headers()
                    .get(header::IF_NONE_MATCH)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    == Some("*");

                match self
                    .garage
                    .put_object_cas_with_content_type(
                        &bucket,
                        &key,
                        body,
                        content_type.as_deref(),
                        if_match.as_deref(),
                        if_none_match,
                    )
                    .await
                {
                    Ok(etag) => {
                        res.status_code(StatusCode::OK);
                        res.add_header("x-amz-request-id", "nexus-io-gateway", true).ok();
                        res.add_header("ETag", format!("\"{}\"", etag), true).ok();
                        res.add_header("x-nexus-blob-cid", etag, true).ok();
                    }
                    Err(e) if e.downcast_ref::<CasConflictError>().is_some() => render_s3_error(
                        req,
                        res,
                        StatusCode::PRECONDITION_FAILED,
                        "PreconditionFailed",
                        &e.to_string(),
                    ),
                    Err(e) => render_s3_error(
                        req,
                        res,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalError",
                        &format!("Error storing object: {}", e),
                    ),
                }
            }
            _ => render_s3_error(
                req,
                res,
                StatusCode::BAD_REQUEST,
                "InvalidURI",
                "PUT requires /{bucket} or /{bucket}/{key}",
            ),
        }
    }

    /// Handle `DELETE /{bucket}/{key}` — durable tombstone in `nexus::system`.
    async fn handle_delete(&self, req: &Request, res: &mut Response) {
        let Some(ParsedS3Target::Object { bucket, key }) = self.parse_target(req) else {
            render_s3_error(
                req,
                res,
                StatusCode::BAD_REQUEST,
                "InvalidURI",
                "DELETE requires /{bucket}/{key}",
            );
            return;
        };

        global_metrics().inc_s3_delete();
        match self.garage.delete_object_checked(&bucket, &key).await {
            Ok(_) => {
                res.status_code(StatusCode::NO_CONTENT);
                res.add_header("x-amz-request-id", "nexus-io-gateway", true).ok();
            }
            Err(e) => render_s3_error(
                req,
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                &format!("Error deleting object: {}", e),
            ),
        }
    }

    /// Handle `HEAD /{bucket}/{key}` — object metadata without reading blob bytes.
    async fn handle_head(&self, req: &Request, res: &mut Response) {
        let Some(ParsedS3Target::Object { bucket, key }) = self.parse_target(req) else {
            res.status_code(StatusCode::BAD_REQUEST);
            return;
        };

        global_metrics().inc_s3_head();
        match self.garage.head_object(&bucket, &key).await {
            Ok(Some(meta)) => {
                res.status_code(StatusCode::OK);
                res.add_header(header::CONTENT_LENGTH, meta.size.to_string(), true)
                    .ok();
                res.add_header("ETag", format!("\"{}\"", meta.etag), true).ok();
                res.add_header("x-nexus-blob-cid", meta.etag, true).ok();

                let ct = meta
                    .content_type
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| guess_content_type(&key))
                    .unwrap_or("application/octet-stream");
                res.add_header(header::CONTENT_TYPE, ct, true).ok();
                res.add_header("x-amz-request-id", "nexus-io-gateway", true).ok();
            }
            Ok(None) => {
                res.status_code(StatusCode::NOT_FOUND);
            }
            Err(_) => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
    }
}

fn parse_s3_target(raw_path: &str, strip_prefix: Option<&str>) -> Option<ParsedS3Target> {
    let trimmed = match strip_prefix {
        Some(pfx) => {
            let clean_pfx = pfx.trim_end_matches('/');
            if raw_path == clean_pfx {
                ""
            } else {
                raw_path.strip_prefix(&format!("{}/", clean_pfx))?
            }
        }
        None => raw_path.strip_prefix('/').unwrap_or(raw_path),
    };

    let trimmed = trimmed.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(ParsedS3Target::Root);
    }

    let (bucket, key) = match trimmed.split_once('/') {
        Some((b, k)) => (b, k),
        None => (trimmed, ""),
    };

    if bucket.is_empty()
        || bucket.contains("..")
        || bucket.contains('\\')
        || bucket.contains('\0')
        || key.contains('\0')
        || key.contains('\\')
        || key.split('/').any(|seg| seg == "..")
    {
        return None;
    }

    if key.is_empty() {
        Some(ParsedS3Target::Bucket(bucket.to_string()))
    } else {
        Some(ParsedS3Target::Object {
            bucket: bucket.to_string(),
            key: key.to_string(),
        })
    }
}

/// Guess content type from file extension when no explicit `Content-Type` header was provided.
fn guess_content_type(key: &str) -> Option<&'static str> {
    let extension = key.rsplit('.').next()?;

    match extension.to_lowercase().as_str() {
        "txt" => Some("text/plain"),
        "html" | "htm" => Some("text/html"),
        "css" => Some("text/css"),
        "js" => Some("application/javascript"),
        "json" => Some("application/json"),
        "xml" => Some("application/xml"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "png" => Some("image/png"),
        "gif" => Some("image/gif"),
        "svg" => Some("image/svg+xml"),
        "webp" => Some("image/webp"),
        "mp4" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "mp3" => Some("audio/mpeg"),
        "ogg" => Some("audio/ogg"),
        "wav" => Some("audio/wav"),
        "pdf" => Some("application/pdf"),
        "zip" => Some("application/zip"),
        _ => Some("application/octet-stream"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_path_parser_handles_prefixed_direct_and_blocks_traversal() {
        assert_eq!(parse_s3_target("/s3", Some("/s3")), Some(ParsedS3Target::Root));
        assert_eq!(parse_s3_target("/s3/", Some("/s3")), Some(ParsedS3Target::Root));
        assert_eq!(
            parse_s3_target("/s3/my-bucket", Some("/s3")),
            Some(ParsedS3Target::Bucket("my-bucket".into()))
        );
        assert_eq!(
            parse_s3_target("/s3/my-bucket/dir/file.txt", Some("/s3")),
            Some(ParsedS3Target::Object {
                bucket: "my-bucket".into(),
                key: "dir/file.txt".into(),
            })
        );
        assert_eq!(parse_s3_target("/", None), Some(ParsedS3Target::Root));
        assert_eq!(
            parse_s3_target("/my-bucket/a/b.bin", None),
            Some(ParsedS3Target::Object {
                bucket: "my-bucket".into(),
                key: "a/b.bin".into(),
            })
        );
        assert_eq!(parse_s3_target("/my-bucket/../secret", None), None);
        assert_eq!(parse_s3_target("/../evil/key", None), None);
    }
}
