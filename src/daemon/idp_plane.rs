//! Workstream 2 — Unified Replicated `Nexus-IDP` Plane & Execution-Layer Tenant Isolation
//!
//! Mounts sovereign user/tenant authentication directly on `NexusNodeDaemon`:
//! - `POST /api/v1/auth/register`: creates an immutable `nxid_<BLAKE3>` identity (Ed25519 or PQ
//!   `CompositeMlDsa65Ed25519` / `MlDsa65` / `MlDsa87`), hashes credentials with Argon2id, assigns
//!   an isolated tenant namespace (`tenant_<org_id>`), and commits through `NexusDb` leader WAL.
//! - `POST /api/v1/auth/signin`: verifies Argon2id password, mints a 256-bit `nxss_*` session token
//!   (persisted ONLY as its BLAKE3 hash in replicated `nexus::system`), and returns `X-Nexus-Commit-Pos`.
//! - `GET /api/v1/auth/me`: resolves `Bearer nxss_*` from any node (with RYW barrier support).
//! - `POST /api/v1/auth/rotate-key`: migrates an identity's active key (e.g. `Ed25519 ->
//!   CompositeMlDsa65Ed25519` or `MlDsa65`) via dual-signed continuity + proof-of-possession
//!   (`NEXUS-KEY-ROTATE-v2`) while keeping `identity_id` (`nxid_*`) and tenant memberships immutable.
//! - `POST /api/v1/auth/signout`: revokes the `nxss_*` session cluster-wide via leader WAL.
//! - `GET /.well-known/jwks.json`: serves cluster JWKS + agile PQ key metadata.
//! - `resolve_daemon_db_principal`: unified auth resolver producing a strict `nexus_db::auth::AuthContext`
//!   enforced INSIDE `NexusDb`'s query/KV/RPC/wire execution engine (not merely HTTP middleware!).

use nexus_db::auth::{hash_password, verify_password, AuthContext, AuthLevel, Role};
use nexus_db::Value as DbValue;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::daemon::nexus_db_plane::{
    enforce_read_commit_barrier, execute_cluster_surql_with_auth, set_commit_pos_header,
    sync_follower_nexus_db_once, CommitPosition,
};
use crate::daemon::{authenticate_operator, DaemonState};
use crate::iam::idp::{
    canonical_genesis_bytes, compute_identity_id, verify_agile_identity_transition,
    AgileIdentityKeyTransition,
};
use crate::security::crypto::{fill_random_bytes, generate_signing_keypair, sign_message};
use crate::security::{now_ms, OperatorRole, SignatureAlgorithm};

pub const SYS_TENANT_IDENTITIES_TABLE: &str = "sys_tenant_identities";
pub const SYS_TENANT_SESSIONS_TABLE: &str = "sys_tenant_sessions";
const SESSION_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Unified authenticated principal for all `NexusDb` HTTP, WebSocket, and SSE endpoints.
#[derive(Debug, Clone)]
pub struct ResolvedDbPrincipal {
    pub is_operator: bool,
    pub can_write: bool,
    pub actor_id: String,
    pub tenant_ns: Option<String>,
    pub auth_ctx: AuthContext,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegisterTenantRequest {
    pub email: String,
    pub password: String,
    pub display_name: String,
    #[serde(default)]
    pub org_slug: Option<String>,
    #[serde(default)]
    pub sig_alg: Option<SignatureAlgorithm>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SigninTenantRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RotateIdentityKeyRequest {
    pub new_sig_alg: SignatureAlgorithm,
    pub new_pubkey: String,
    pub rotated_at_ms: u64,
    pub sig_by_prev: String,
    pub pop_sig_by_new: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantSessionRecord {
    pub session_id: String,
    pub token_hash: String,
    pub identity_id: String,
    pub email: String,
    pub org_id: String,
    pub tenant_ns: String,
    pub active_sig_alg: SignatureAlgorithm,
    pub expires_at_ms: u64,
    pub revoked: bool,
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else if ch == '-' || ch == '.' || ch == ' ' {
            out.push('_');
        }
    }
    if out.is_empty() {
        "default".to_string()
    } else {
        out.chars().take(40).collect()
    }
}

fn hash_session_token(token: &str) -> String {
    blake3::hash(token.as_bytes()).to_hex().to_string()
}

fn hash_password_argon2id(password: &str) -> anyhow::Result<String> {
    Ok(hash_password(password))
}

fn verify_password_argon2id(password: &str, hash_str: &str) -> bool {
    verify_password(hash_str, password)
}

fn extract_bearer_token(req: &Request) -> Option<String> {
    req.headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Look up a live, non-revoked, unexpired `nxss_*` tenant session from replicated `nexus::system`.
/// If not yet present on a follower, triggers one WAL catch-up sync before failing closed.
pub async fn resolve_tenant_session(
    st: &Arc<DaemonState>,
    bearer: &str,
) -> Option<TenantSessionRecord> {
    if !bearer.starts_with("nxss_") {
        return None;
    }
    let token_hash = hash_session_token(bearer);
    let query_once = |db: &nexus_db::NexusDb, th: &str| -> Option<TenantSessionRecord> {
        let rows = db
            .query_scoped(
                "nexus",
                "system",
                &format!(
                    "SELECT * FROM {} WHERE token_hash = $th LIMIT 1;",
                    SYS_TENANT_SESSIONS_TABLE
                ),
                vec![("th".to_string(), DbValue::String(th.to_string()))],
            )
            .ok()?;
        let row = rows.into_iter().next()?;
        let json = row.to_json();
        let rec = TenantSessionRecord {
            session_id: json["session_id"].as_str()?.to_string(),
            token_hash: json["token_hash"].as_str()?.to_string(),
            identity_id: json["identity_id"].as_str()?.to_string(),
            email: json["email"].as_str().unwrap_or("").to_string(),
            org_id: json["org_id"].as_str()?.to_string(),
            tenant_ns: json["tenant_ns"].as_str()?.to_string(),
            active_sig_alg: json["active_sig_alg"]
                .as_str()
                .and_then(|s| SignatureAlgorithm::parse(s).ok())
                .unwrap_or(SignatureAlgorithm::Ed25519),
            expires_at_ms: json["expires_at_ms"].as_u64().unwrap_or(0),
            revoked: json["revoked"].as_bool().unwrap_or(false),
        };
        Some(rec)
    };

    let mut found = query_once(&st.nexus_db, &token_hash);
    if found.is_none() {
        let _ = sync_follower_nexus_db_once(st).await;
        found = query_once(&st.nexus_db, &token_hash);
    }
    let rec = found?;
    if rec.revoked || now_ms() > rec.expires_at_ms {
        return None;
    }
    Some(rec)
}

/// Build an execution-layer `AuthContext` strictly confining a tenant to `tenant_ns` (NEVER `nexus::system`).
pub fn tenant_auth_context(rec: &TenantSessionRecord) -> AuthContext {
    AuthContext {
        level: AuthLevel::Namespace(rec.tenant_ns.clone()),
        roles: vec![Role::Editor],
        actor: Some(rec.identity_id.clone()),
        access_name: Some(rec.session_id.clone()),
        token_claims: Some(serde_json::json!({
            "org_id": rec.org_id,
            "tenant_ns": rec.tenant_ns,
            "email": rec.email,
            "sig_alg": rec.active_sig_alg.as_str(),
        })),
    }
}

/// Unified DB auth resolver: accepts EITHER a `Nexus-IDP` `Bearer nxss_*` tenant session token
/// (strictly isolated to `tenant_<org_id>` inside `NexusDb`) OR signed cluster Operator headers.
pub async fn resolve_daemon_db_principal(
    req: &mut Request,
    st: &Arc<DaemonState>,
    min_operator_role: OperatorRole,
    require_fresh_for_operator: bool,
    res: &mut Response,
) -> Option<(ResolvedDbPrincipal, Vec<u8>)> {
    if let Some(bearer) = extract_bearer_token(req) {
        let raw_body = match req.payload_with_max_size(crate::daemon::MAX_API_BODY_BYTES).await {
            Ok(b) => b.to_vec(),
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({
                    "error": format!("Failed reading request body: {}", e)
                })));
                return None;
            }
        };
        let Some(ses) = resolve_tenant_session(st, &bearer).await else {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(serde_json::json!({
                "error": "Invalid, expired, or revoked Nexus-IDP session token"
            })));
            return None;
        };
        let auth_ctx = tenant_auth_context(&ses);
        return Some((
            ResolvedDbPrincipal {
                is_operator: false,
                can_write: true,
                actor_id: ses.identity_id,
                tenant_ns: Some(ses.tenant_ns),
                auth_ctx,
            },
            raw_body,
        ));
    }

    let (op, raw_body) =
        authenticate_operator(req, st, min_operator_role, require_fresh_for_operator, res).await?;
    let can_write = matches!(op.role, OperatorRole::Deployer | OperatorRole::ClusterAdmin);
    Some((
        ResolvedDbPrincipal {
            is_operator: true,
            can_write,
            actor_id: op.key_id,
            tenant_ns: None,
            auth_ctx: AuthContext::system(),
        },
        raw_body,
    ))
}

// =============================================================================
// HTTP Auth Endpoints (`/api/v1/auth/*` & `/.well-known/jwks.json`)
// =============================================================================

/// `POST /api/v1/auth/register` — create a sovereign `nxid_*` identity + tenant namespace,
/// replicated across the entire cluster via `NexusDb`'s atomic WAL.
#[handler]
pub async fn api_auth_register(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let raw_body = match req.payload_with_max_size(1024 * 1024).await {
        Ok(b) => b.to_vec(),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let payload: RegisterTenantRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let email = payload.email.trim().to_ascii_lowercase();
    if email.is_empty() || !email.contains('@') || payload.password.len() < 8 {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": "Valid email and password (>= 8 chars) are required"
        })));
        return;
    }

    // Check cluster crypto policy if a specific sig_alg was requested.
    let sig_alg = payload
        .sig_alg
        .unwrap_or(SignatureAlgorithm::CompositeMlDsa65Ed25519);
    if let Ok(pol) = st.security.read_crypto_policy().await {
        if !pol.profile.allows_signature(sig_alg) {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({
                "error": format!(
                    "Identity signature algorithm '{}' disallowed by active crypto profile '{}'",
                    sig_alg.as_str(),
                    pol.profile.as_str()
                )
            })));
            return;
        }
    }

    // Check duplicate email against replicated `nexus::system`.
    let _ = sync_follower_nexus_db_once(&st).await;
    if let Ok(existing) = st.nexus_db.query_scoped(
        "nexus",
        "system",
        &format!(
            "SELECT identity_id FROM {} WHERE email = $email LIMIT 1;",
            SYS_TENANT_IDENTITIES_TABLE
        ),
        vec![("email".to_string(), DbValue::String(email.clone()))],
    ) {
        if !existing.is_empty() {
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(serde_json::json!({
                "error": format!("Identity with email '{}' already exists", email)
            })));
            return;
        }
    }

    let (sk_b64, pk_b64) = match generate_signing_keypair(sig_alg) {
        Ok(kp) => kp,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let created_at = now_ms();
    let nonce = uuid::Uuid::new_v4().to_string();
    let genesis_bytes = canonical_genesis_bytes(created_at, &nonce, &pk_b64);
    let genesis_sig = match sign_message(sig_alg, &sk_b64, &genesis_bytes) {
        Ok(s) => s,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let identity_id = compute_identity_id(created_at, &nonce, &pk_b64);
    let short_id: String = identity_id.chars().skip(5).take(12).collect();
    let org_slug = payload
        .org_slug
        .as_deref()
        .map(sanitize_slug)
        .unwrap_or_else(|| format!("org_{}", short_id));
    let org_id = format!("org_{}", org_slug);
    let tenant_ns = format!("tenant_{}", org_slug);
    let pw_hash = match hash_password_argon2id(&payload.password) {
        Ok(h) => h,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    let doc_key = format!("{}:{}", SYS_TENANT_IDENTITIES_TABLE, short_id);
    let surql = format!(
        "UPSERT {} CONTENT {{
            identity_id: $identity_id,
            email: $email,
            display_name: $display_name,
            password_hash: $password_hash,
            org_id: $org_id,
            tenant_ns: $tenant_ns,
            genesis_version: $gver,
            genesis_nonce: $gnonce,
            genesis_sig: $gsig,
            active_sig_alg: $sig_alg,
            active_pubkey: $pk,
            key_history: [],
            created_at_ms: $ts,
            status: 'active'
        }};",
        doc_key
    );
    let gver = if sig_alg == SignatureAlgorithm::Ed25519 {
        "NEXUS-ID-v1"
    } else {
        "NEXUS-ID-v2"
    };
    let bindings = vec![
        ("identity_id".into(), DbValue::String(identity_id.clone())),
        ("email".into(), DbValue::String(email.clone())),
        (
            "display_name".into(),
            DbValue::String(payload.display_name.clone()),
        ),
        ("password_hash".into(), DbValue::String(pw_hash)),
        ("org_id".into(), DbValue::String(org_id.clone())),
        ("tenant_ns".into(), DbValue::String(tenant_ns.clone())),
        ("gver".into(), DbValue::String(gver.to_string())),
        ("gnonce".into(), DbValue::String(nonce)),
        ("gsig".into(), DbValue::String(genesis_sig)),
        ("sig_alg".into(), DbValue::String(sig_alg.as_str().to_string())),
        ("pk".into(), DbValue::String(pk_b64.clone())),
        ("ts".into(), DbValue::Int(created_at as i64)),
    ];

    match execute_cluster_surql_with_auth(&st, "nexus", "system", &surql, bindings, None).await {
        Ok((_outcomes, pos)) => {
            set_commit_pos_header(res, &pos);
            res.status_code(StatusCode::CREATED);
            res.render(Json(serde_json::json!({
                "ok": true,
                "identity_id": identity_id,
                "email": email,
                "display_name": payload.display_name,
                "org_id": org_id,
                "tenant_ns": tenant_ns,
                "active_sig_alg": sig_alg.as_str(),
                "active_pubkey": pk_b64,
                "secret_key_b64_once": sk_b64,
                "commit_pos": pos
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `POST /api/v1/auth/signin` — authenticate via Argon2id password and mint a cluster-replicated
/// `nxss_*` session token scoped strictly to the tenant's isolated namespace.
#[handler]
pub async fn api_auth_signin(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let raw_body = match req.payload_with_max_size(1024 * 1024).await {
        Ok(b) => b.to_vec(),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let payload: SigninTenantRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let email = payload.email.trim().to_ascii_lowercase();
    let _ = sync_follower_nexus_db_once(&st).await;

    let rows = match st.nexus_db.query_scoped(
        "nexus",
        "system",
        &format!(
            "SELECT * FROM {} WHERE email = $email LIMIT 1;",
            SYS_TENANT_IDENTITIES_TABLE
        ),
        vec![("email".to_string(), DbValue::String(email.clone()))],
    ) {
        Ok(r) => r,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(row) = rows.into_iter().next() else {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(serde_json::json!({ "error": "Invalid email or password" })));
        return;
    };
    let rec = row.to_json();
    let stored_hash = rec["password_hash"].as_str().unwrap_or("");
    if !verify_password_argon2id(&payload.password, stored_hash) {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(serde_json::json!({ "error": "Invalid email or password" })));
        return;
    }

    let identity_id = rec["identity_id"].as_str().unwrap_or("").to_string();
    let org_id = rec["org_id"].as_str().unwrap_or("").to_string();
    let tenant_ns = rec["tenant_ns"].as_str().unwrap_or("").to_string();
    let active_sig_alg = rec["active_sig_alg"]
        .as_str()
        .unwrap_or("ed25519")
        .to_string();

    let mut tok_rand = [0u8; 32];
    if fill_random_bytes(&mut tok_rand).is_err() {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(Json(serde_json::json!({ "error": "CSPRNG failure" })));
        return;
    }
    let session_token = format!("nxss_{}", hex::encode(tok_rand));
    let token_hash = hash_session_token(&session_token);
    let session_id = format!("ses_{}", uuid::Uuid::new_v4().simple());
    let expires_at = now_ms().saturating_add(SESSION_TTL_MS);

    let surql = format!(
        "UPSERT {}:{} CONTENT {{
            session_id: $sid,
            token_hash: $th,
            identity_id: $iid,
            email: $email,
            org_id: $org_id,
            tenant_ns: $tenant_ns,
            active_sig_alg: $sig_alg,
            expires_at_ms: $exp,
            revoked: false
        }};",
        SYS_TENANT_SESSIONS_TABLE, session_id
    );
    let bindings = vec![
        ("sid".into(), DbValue::String(session_id.clone())),
        ("th".into(), DbValue::String(token_hash)),
        ("iid".into(), DbValue::String(identity_id.clone())),
        ("email".into(), DbValue::String(email.clone())),
        ("org_id".into(), DbValue::String(org_id.clone())),
        ("tenant_ns".into(), DbValue::String(tenant_ns.clone())),
        ("sig_alg".into(), DbValue::String(active_sig_alg.clone())),
        ("exp".into(), DbValue::Int(expires_at as i64)),
    ];

    match execute_cluster_surql_with_auth(&st, "nexus", "system", &surql, bindings, None).await {
        Ok((_, pos)) => {
            set_commit_pos_header(res, &pos);
            res.render(Json(serde_json::json!({
                "ok": true,
                "session_id": session_id,
                "session_token": session_token,
                "identity_id": identity_id,
                "email": email,
                "org_id": org_id,
                "tenant_ns": tenant_ns,
                "active_sig_alg": active_sig_alg,
                "expires_at_ms": expires_at,
                "commit_pos": pos
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /api/v1/auth/me` — inspect authenticated tenant identity & active PQ key algorithm.
#[handler]
pub async fn api_auth_me(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if let Err((code, msg)) = enforce_read_commit_barrier(&st, req).await {
        res.status_code(code);
        res.render(Json(serde_json::json!({ "error": msg })));
        return;
    }
    let Some(bearer) = extract_bearer_token(req) else {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(serde_json::json!({ "error": "Missing Bearer nxss_* token" })));
        return;
    };
    let Some(ses) = resolve_tenant_session(&st, &bearer).await else {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(serde_json::json!({ "error": "Invalid or revoked session" })));
        return;
    };

    let rows = st
        .nexus_db
        .query_scoped(
            "nexus",
            "system",
            &format!(
                "SELECT identity_id, email, display_name, org_id, tenant_ns, active_sig_alg, active_pubkey, key_history FROM {} WHERE identity_id = $iid LIMIT 1;",
                SYS_TENANT_IDENTITIES_TABLE
            ),
            vec![("iid".into(), DbValue::String(ses.identity_id.clone()))],
        )
        .unwrap_or_default();
    let Some(row) = rows.into_iter().next() else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({ "error": "Identity not found" })));
        return;
    };
    let pos = CommitPosition::current(&st);
    set_commit_pos_header(res, &pos);
    res.render(Json(serde_json::json!({
        "ok": true,
        "node_id": st.node_id,
        "identity": row.to_json(),
        "commit_pos": pos
    })));
}

/// `POST /api/v1/auth/rotate-key` — dual-signed agile PQ key migration (`Ed25519 ->
/// CompositeMlDsa65Ed25519` / `MlDsa65` / `MlDsa87`) preserving immutable `nxid_*` identity ID!
#[handler]
pub async fn api_auth_rotate_key(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some(bearer) = extract_bearer_token(req) else {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(serde_json::json!({ "error": "Missing Bearer nxss_* token" })));
        return;
    };
    let raw_body = match req.payload_with_max_size(1024 * 1024).await {
        Ok(b) => b.to_vec(),
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(ses) = resolve_tenant_session(&st, &bearer).await else {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(serde_json::json!({ "error": "Invalid or revoked session" })));
        return;
    };
    let payload: RotateIdentityKeyRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    if let Ok(pol) = st.security.read_crypto_policy().await {
        if !pol.profile.allows_signature(payload.new_sig_alg) {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({
                "error": format!(
                    "Target key algorithm '{}' disallowed by active crypto profile '{}'",
                    payload.new_sig_alg.as_str(),
                    pol.profile.as_str()
                )
            })));
            return;
        }
    }

    let _ = sync_follower_nexus_db_once(&st).await;
    let rows = match st.nexus_db.query_scoped(
        "nexus",
        "system",
        &format!(
            "SELECT * FROM {} WHERE identity_id = $iid LIMIT 1;",
            SYS_TENANT_IDENTITIES_TABLE
        ),
        vec![("iid".into(), DbValue::String(ses.identity_id.clone()))],
    ) {
        Ok(r) => r,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(row) = rows.into_iter().next() else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({ "error": "Identity not found" })));
        return;
    };
    let rec = row.to_json();
    let prev_sig_alg = rec["active_sig_alg"]
        .as_str()
        .and_then(|s| SignatureAlgorithm::parse(s).ok())
        .unwrap_or(SignatureAlgorithm::Ed25519);
    let prev_pubkey = rec["active_pubkey"].as_str().unwrap_or("").to_string();
    let mut history: Vec<serde_json::Value> = rec["key_history"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let seq = (history.len() as u64) + 1;

    let tr = AgileIdentityKeyTransition {
        seq,
        prev_sig_alg,
        prev_pubkey,
        new_sig_alg: payload.new_sig_alg,
        new_pubkey: payload.new_pubkey.clone(),
        rotated_at_ms: payload.rotated_at_ms,
        sig_by_prev: payload.sig_by_prev,
        pop_sig_by_new: payload.pop_sig_by_new,
    };
    if let Err(e) = verify_agile_identity_transition(&ses.identity_id, &tr) {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(serde_json::json!({ "error": e.to_string() })));
        return;
    }

    history.push(serde_json::to_value(&tr).unwrap_or(serde_json::Value::Null));
    let short_id: String = ses.identity_id.chars().skip(5).take(12).collect();
    let surql = format!(
        "UPDATE {}:{} SET active_sig_alg = $alg, active_pubkey = $pk, key_history = $hist;
         UPDATE {}:{} SET active_sig_alg = $alg;",
        SYS_TENANT_IDENTITIES_TABLE, short_id, SYS_TENANT_SESSIONS_TABLE, ses.session_id
    );
    let bindings = vec![
        (
            "alg".into(),
            DbValue::String(payload.new_sig_alg.as_str().to_string()),
        ),
        ("pk".into(), DbValue::String(payload.new_pubkey.clone())),
        ("hist".into(), DbValue::from_json(&serde_json::Value::Array(history))),
    ];
    match execute_cluster_surql_with_auth(&st, "nexus", "system", &surql, bindings, None).await {
        Ok((_, pos)) => {
            set_commit_pos_header(res, &pos);
            res.render(Json(serde_json::json!({
                "ok": true,
                "identity_id": ses.identity_id,
                "org_id": ses.org_id,
                "tenant_ns": ses.tenant_ns,
                "active_sig_alg": payload.new_sig_alg.as_str(),
                "active_pubkey": payload.new_pubkey,
                "transition_seq": seq,
                "commit_pos": pos
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `POST /api/v1/auth/signout` — revoke the caller's `nxss_*` session cluster-wide.
#[handler]
pub async fn api_auth_signout(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some(bearer) = extract_bearer_token(req) else {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(serde_json::json!({ "error": "Missing Bearer nxss_* token" })));
        return;
    };
    let Some(ses) = resolve_tenant_session(&st, &bearer).await else {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render(Json(serde_json::json!({ "error": "Invalid or already-revoked session" })));
        return;
    };
    let surql = format!(
        "UPDATE {}:{} SET revoked = true;",
        SYS_TENANT_SESSIONS_TABLE, ses.session_id
    );
    match execute_cluster_surql_with_auth(&st, "nexus", "system", &surql, vec![], None).await {
        Ok((_, pos)) => {
            set_commit_pos_header(res, &pos);
            res.render(Json(serde_json::json!({
                "ok": true,
                "session_id": ses.session_id,
                "revoked": true,
                "commit_pos": pos
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /.well-known/jwks.json` — expose active cluster public keys & agile PQ metadata.
#[handler]
pub async fn api_well_known_jwks(_req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let policy = st.security.read_crypto_policy().await.unwrap_or_default();
    let keys = st.security.list_keys().await.unwrap_or_default();
    let jwks: Vec<serde_json::Value> = keys
        .into_iter()
        .filter(|k| k.is_usable())
        .map(|k| {
            serde_json::json!({
                "kid": k.key_id,
                "use": "sig",
                "kty": if k.sig_alg == SignatureAlgorithm::Ed25519 { "OKP" } else { "AKP" },
                "alg": k.sig_alg.as_str(),
                "x": k.pubkey_b64,
                "nexus_principal_kind": k.principal_kind,
                "nexus_fingerprint": k.pubkey_fingerprint
            })
        })
        .collect();
    res.render(Json(serde_json::json!({
        "keys": jwks,
        "nexus_crypto_profile": policy.profile.as_str(),
        "group_id": st.group_id
    })));
}
