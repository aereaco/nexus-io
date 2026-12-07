//! Nexus-IO Workstream 3 — Zero-Knowledge Opaque Vault & Encrypted Drive Backend (`/api/v1/vault/*`).
//!
//! STRICT ZERO-KNOWLEDGE INVARIANT:
//! - This module NEVER imports or calls any E2EE decryption, DEK-unwrapping, KDF, or recovery
//!   function. It treats key-bundle ciphertexts, vault metadata ciphertexts, wrapped DEKs, and
//!   `NXE2EE01` object containers as strictly opaque bytes.
//! - Ciphertext objects flow as raw binary `application/octet-stream` (`Bytes`) straight into
//!   `CasStore` (`bucket = "nexus-vault"`) and peer blob replication (`/mesh/v1/blobs/nexus-vault/{cid}`)
//!   with ZERO base64 inflation (ZCZS mandate).
//! - Opaque envelopes and recipient key directory entries replicate across the cluster via
//!   `NexusDb`'s durable ACID WAL (`sys_vault_keys`, `sys_vault_envelopes`, `sys_vault_objects`
//!   in `nexus::system`, unreachable from direct tenant SQL).

use bytes::Bytes;
use nexus_db::value::Value as DbValue;
use salvo::http::header::{HeaderName, HeaderValue};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;

use crate::daemon::fabric::fetch_verified_blob_cluster;
use crate::daemon::idp_plane::resolve_daemon_db_principal;
use crate::daemon::nexus_db_plane::{
    execute_cluster_surql_with_auth, set_commit_pos_header, sync_follower_nexus_db_once,
    CommitPosition,
};
use crate::daemon::{client, DaemonState};
use crate::security::e2ee::{
    inspect_container_header, EncryptedKeyBundle, RecipientDekWrap, VaultEnvelopeHeader,
};
use crate::security::{now_ms, OperatorRole};

pub const VAULT_CAS_BUCKET: &str = "nexus-vault";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultObjectDescriptor {
    pub vault_id: String,
    pub object_id: String,
    pub key_epoch: u64,
    pub aead_alg: String,
    pub chunk_size_bytes: u32,
    pub chunk_count: u32,
    pub cid: String,
    pub size_bytes: u64,
    pub replica_nodes: Vec<String>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareVaultRequest {
    pub recipient_wrap: RecipientDekWrap,
}

fn validate_safe_id(raw: &str, label: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 128 {
        return Err(format!("{} must be 1..=128 characters", label));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "{} contains invalid characters (allowed: [A-Za-z0-9_.-])",
            label
        ));
    }
    Ok(())
}

fn row_str<'a>(row: &'a DbValue, field: &str) -> Option<&'a str> {
    if let DbValue::Object(map) = row {
        if let Some(DbValue::String(s)) = map.get(field) {
            return Some(s.as_str());
        }
    }
    None
}

async fn load_key_bundle(
    st: &Arc<DaemonState>,
    user_id: &str,
) -> Result<Option<EncryptedKeyBundle>, String> {
    let query_once = || -> Result<Option<EncryptedKeyBundle>, String> {
        let rows = st
            .nexus_db
            .query_scoped(
                "nexus",
                "system",
                "SELECT bundle_json FROM sys_vault_keys WHERE user_id = $uid LIMIT 1;",
                vec![("uid".into(), DbValue::String(user_id.to_string()))],
            )
            .map_err(|e| e.to_string())?;
        for row in &rows {
            if let Some(raw) = row_str(row, "bundle_json") {
                let parsed: EncryptedKeyBundle =
                    serde_json::from_str(raw).map_err(|e| e.to_string())?;
                return Ok(Some(parsed));
            }
        }
        Ok(None)
    };
    if let Some(found) = query_once()? {
        return Ok(Some(found));
    }
    let _ = sync_follower_nexus_db_once(st).await;
    query_once()
}

async fn load_vault_envelope(
    st: &Arc<DaemonState>,
    vault_id: &str,
) -> Result<Option<VaultEnvelopeHeader>, String> {
    let query_once = || -> Result<Option<VaultEnvelopeHeader>, String> {
        let rows = st
            .nexus_db
            .query_scoped(
                "nexus",
                "system",
                "SELECT envelope_json FROM sys_vault_envelopes WHERE vault_id = $vid LIMIT 1;",
                vec![("vid".into(), DbValue::String(vault_id.to_string()))],
            )
            .map_err(|e| e.to_string())?;
        for row in &rows {
            if let Some(raw) = row_str(row, "envelope_json") {
                let parsed: VaultEnvelopeHeader =
                    serde_json::from_str(raw).map_err(|e| e.to_string())?;
                return Ok(Some(parsed));
            }
        }
        Ok(None)
    };
    if let Some(found) = query_once()? {
        return Ok(Some(found));
    }
    let _ = sync_follower_nexus_db_once(st).await;
    query_once()
}

async fn load_vault_object_descriptor(
    st: &Arc<DaemonState>,
    vault_id: &str,
    object_id: &str,
) -> Result<Option<VaultObjectDescriptor>, String> {
    let rec_key = format!("{}:{}", vault_id, object_id);
    let query_once = || -> Result<Option<VaultObjectDescriptor>, String> {
        let rows = st
            .nexus_db
            .query_scoped(
                "nexus",
                "system",
                "SELECT descriptor_json FROM sys_vault_objects WHERE rec_key = $rk LIMIT 1;",
                vec![("rk".into(), DbValue::String(rec_key.clone()))],
            )
            .map_err(|e| e.to_string())?;
        for row in &rows {
            if let Some(raw) = row_str(row, "descriptor_json") {
                let parsed: VaultObjectDescriptor =
                    serde_json::from_str(raw).map_err(|e| e.to_string())?;
                return Ok(Some(parsed));
            }
        }
        Ok(None)
    };
    if let Some(found) = query_once()? {
        return Ok(Some(found));
    }
    let _ = sync_follower_nexus_db_once(st).await;
    query_once()
}

fn caller_can_access_vault(envelope: &VaultEnvelopeHeader, actor_id: &str) -> bool {
    if envelope.owner_id == actor_id {
        return true;
    }
    envelope
        .recipient_wraps
        .iter()
        .any(|w| w.recipient_id == actor_id && w.key_epoch == envelope.key_epoch)
}

async fn replicate_vault_blob_to_peers(
    st: &Arc<DaemonState>,
    cid: &str,
    raw_ciphertext: &Bytes,
) -> Vec<String> {
    let mut replicas = vec![st.node_id.clone()];
    let target_rf = st.storage_replication_factor.max(2);
    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let path = format!("/mesh/v1/blobs/{}/{}", VAULT_CAS_BUCKET, cid);

    for entry in st.all_known_nodes() {
        if entry.node_id == st.node_id || replicas.len() >= target_rf {
            continue;
        }
        let url = st.peer_api_url(&entry.api_addr);
        if let Ok((200, _, _)) = client::daemon_api_bytes_signed_tls(
            "PUT",
            &url,
            &path,
            Some("application/octet-stream"),
            raw_ciphertext,
            &[],
            &node_kid,
            &node_sk,
            st.tls_client.as_ref(),
        )
        .await
        {
            replicas.push(entry.node_id);
        }
    }
    replicas
}

// =============================================================================
// 1. Key Bundle & Public PQ KEM Directory Endpoints
// =============================================================================

/// `PUT /api/v1/vault/keys` — Upload or update the authenticated user's opaque `EncryptedKeyBundle`.
#[handler]
pub async fn api_vault_put_keys(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, raw_body)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let bundle: EncryptedKeyBundle = match serde_json::from_slice(&raw_body) {
        Ok(b) => b,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    if !principal.is_operator && bundle.user_id != principal.actor_id {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": "Users may only upload their own encrypted E2EE key bundle"
        })));
        return;
    }
    if let Err(e) = validate_safe_id(&bundle.user_id, "user_id") {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({ "error": e })));
        return;
    }
    let bundle_json = match serde_json::to_string(&bundle) {
        Ok(s) => s,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let now = now_ms() as i64;
    match execute_cluster_surql_with_auth(
        &st,
        "nexus",
        "system",
        "UPSERT type::record('sys_vault_keys', $uid) SET
            user_id = $uid,
            kem_alg = $kalg,
            bundle_json = $bjson,
            updated_at_ms = $now;",
        vec![
            ("uid".into(), DbValue::String(bundle.user_id.clone())),
            ("kalg".into(), DbValue::String(bundle.kem_alg.as_str().to_string())),
            ("bjson".into(), DbValue::String(bundle_json)),
            ("now".into(), DbValue::Int(now)),
        ],
        None,
    )
    .await
    {
        Ok((_, pos)) => {
            set_commit_pos_header(res, &pos);
            res.render(Json(serde_json::json!({
                "ok": true,
                "user_id": bundle.user_id,
                "kem_alg": bundle.kem_alg,
                "version": bundle.version,
                "has_recovery_wrap": bundle.recovery_wrap.is_some(),
                "commit_pos": pos
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /api/v1/vault/keys/{user_id}` — Fetch public KEM key for sharing; ONLY returns the full
/// opaque `EncryptedKeyBundle` (including `ciphertext_b64` / `kdf` / `recovery_wrap`) to its owner!
#[handler]
pub async fn api_vault_get_keys(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, _)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::ReadOnly, false, res).await
    else {
        return;
    };
    let user_id = req.param::<String>("user_id").unwrap_or_default();
    if let Err(e) = validate_safe_id(&user_id, "user_id") {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({ "error": e })));
        return;
    }
    match load_key_bundle(&st, &user_id).await {
        Ok(Some(bundle)) => {
            let pos = CommitPosition::current(&st);
            set_commit_pos_header(res, &pos);
            if principal.actor_id == user_id {
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "scope": "owner_bundle",
                    "public_key": bundle.public_view(),
                    "bundle": bundle,
                    "commit_pos": pos
                })));
            } else {
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "scope": "public_directory",
                    "public_key": bundle.public_view(),
                    "commit_pos": pos
                })));
            }
        }
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({
                "error": format!("No E2EE key bundle registered for '{}'", user_id)
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e })));
        }
    }
}

// =============================================================================
// 2. Opaque Vault Envelope Lifecycle (Create, Read, Share, Rotate/Revoke)
// =============================================================================

/// `POST /api/v1/vault/envelopes` — Store a brand-new client-encrypted `VaultEnvelopeHeader`.
#[handler]
pub async fn api_vault_create_envelope(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, raw_body)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let envelope: VaultEnvelopeHeader = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    if let Err(e) = validate_safe_id(&envelope.vault_id, "vault_id") {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({ "error": e })));
        return;
    }
    if !principal.is_operator && envelope.owner_id != principal.actor_id {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": "Vault owner_id must match authenticated user"
        })));
        return;
    }
    if envelope.key_epoch == 0 || envelope.recipient_wraps.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": "Vault envelope requires key_epoch >= 1 and at least one recipient wrap"
        })));
        return;
    }
    if let Ok(Some(_)) = load_vault_envelope(&st, &envelope.vault_id).await {
        res.status_code(StatusCode::CONFLICT);
        res.render(Json(serde_json::json!({
            "error": format!("Vault '{}' already exists", envelope.vault_id)
        })));
        return;
    }

    let env_json = match serde_json::to_string(&envelope) {
        Ok(s) => s,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let now = now_ms() as i64;
    match execute_cluster_surql_with_auth(
        &st,
        "nexus",
        "system",
        "UPSERT type::record('sys_vault_envelopes', $vid) SET
            vault_id = $vid,
            owner_id = $owner,
            key_epoch = $epoch,
            envelope_json = $ejson,
            updated_at_ms = $now;",
        vec![
            ("vid".into(), DbValue::String(envelope.vault_id.clone())),
            ("owner".into(), DbValue::String(envelope.owner_id.clone())),
            ("epoch".into(), DbValue::Int(envelope.key_epoch as i64)),
            ("ejson".into(), DbValue::String(env_json)),
            ("now".into(), DbValue::Int(now)),
        ],
        None,
    )
    .await
    {
        Ok((_, pos)) => {
            set_commit_pos_header(res, &pos);
            res.status_code(StatusCode::CREATED);
            res.render(Json(serde_json::json!({
                "ok": true,
                "vault_id": envelope.vault_id,
                "key_epoch": envelope.key_epoch,
                "recipient_count": envelope.recipient_wraps.len(),
                "commit_pos": pos
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /api/v1/vault/envelopes/{vault_id}` — Fetch opaque `VaultEnvelopeHeader` (strict ACL!).
#[handler]
pub async fn api_vault_get_envelope(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, _)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::ReadOnly, false, res).await
    else {
        return;
    };
    let vault_id = req.param::<String>("vault_id").unwrap_or_default();
    let envelope = match load_vault_envelope(&st, &vault_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({ "error": "Vault not found" })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e })));
            return;
        }
    };
    if !principal.is_operator && !caller_can_access_vault(&envelope, &principal.actor_id) {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": "Access denied: caller is not an active member of this vault epoch"
        })));
        return;
    }
    let pos = CommitPosition::current(&st);
    set_commit_pos_header(res, &pos);
    res.render(Json(serde_json::json!({
        "ok": true,
        "envelope": envelope,
        "commit_pos": pos
    })));
}

/// `POST /api/v1/vault/envelopes/{vault_id}/share` — Owner adds a PQ-wrapped DEK for another user/device.
#[handler]
pub async fn api_vault_share_envelope(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, raw_body)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let vault_id = req.param::<String>("vault_id").unwrap_or_default();
    let payload: ShareVaultRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let mut envelope = match load_vault_envelope(&st, &vault_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({ "error": "Vault not found" })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e })));
            return;
        }
    };
    if !principal.is_operator && envelope.owner_id != principal.actor_id {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": "Only the vault owner may add recipient DEK wraps"
        })));
        return;
    }
    if payload.recipient_wrap.key_epoch != envelope.key_epoch {
        res.status_code(StatusCode::CONFLICT);
        res.render(Json(serde_json::json!({
            "error": format!(
                "Recipient wrap key_epoch {} does not match current vault key_epoch {}",
                payload.recipient_wrap.key_epoch, envelope.key_epoch
            )
        })));
        return;
    }

    // Replace existing wrap for the same recipient_id if present, otherwise append.
    envelope
        .recipient_wraps
        .retain(|w| w.recipient_id != payload.recipient_wrap.recipient_id);
    envelope.recipient_wraps.push(payload.recipient_wrap);

    let env_json = match serde_json::to_string(&envelope) {
        Ok(s) => s,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let now = now_ms() as i64;
    match execute_cluster_surql_with_auth(
        &st,
        "nexus",
        "system",
        "UPSERT type::record('sys_vault_envelopes', $vid) SET
            vault_id = $vid,
            owner_id = $owner,
            key_epoch = $epoch,
            envelope_json = $ejson,
            updated_at_ms = $now;",
        vec![
            ("vid".into(), DbValue::String(envelope.vault_id.clone())),
            ("owner".into(), DbValue::String(envelope.owner_id.clone())),
            ("epoch".into(), DbValue::Int(envelope.key_epoch as i64)),
            ("ejson".into(), DbValue::String(env_json)),
            ("now".into(), DbValue::Int(now)),
        ],
        None,
    )
    .await
    {
        Ok((_, pos)) => {
            set_commit_pos_header(res, &pos);
            res.render(Json(serde_json::json!({
                "ok": true,
                "vault_id": envelope.vault_id,
                "key_epoch": envelope.key_epoch,
                "recipient_count": envelope.recipient_wraps.len(),
                "commit_pos": pos
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `POST /api/v1/vault/envelopes/{vault_id}/rotate` — Owner commits a monotonic `key_epoch`
/// rotation (e.g. revoking removed members and/or migrating AEAD/KEM algorithms).
#[handler]
pub async fn api_vault_rotate_envelope(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, raw_body)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let vault_id = req.param::<String>("vault_id").unwrap_or_default();
    let next_envelope: VaultEnvelopeHeader = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let current = match load_vault_envelope(&st, &vault_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({ "error": "Vault not found" })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e })));
            return;
        }
    };
    if !principal.is_operator && current.owner_id != principal.actor_id {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": "Only the vault owner may rotate vault keys or revoke members"
        })));
        return;
    }
    if next_envelope.vault_id != current.vault_id || next_envelope.owner_id != current.owner_id {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": "Rotated envelope must preserve vault_id and owner_id"
        })));
        return;
    }
    if next_envelope.key_epoch <= current.key_epoch {
        res.status_code(StatusCode::CONFLICT);
        res.render(Json(serde_json::json!({
            "error": format!(
                "Vault key_epoch must strictly advance (current={}, proposed={})",
                current.key_epoch, next_envelope.key_epoch
            )
        })));
        return;
    }
    if next_envelope.recipient_wraps.is_empty()
        || !next_envelope
            .recipient_wraps
            .iter()
            .all(|w| w.key_epoch == next_envelope.key_epoch)
    {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": "All recipient_wraps in rotated envelope must match the new key_epoch"
        })));
        return;
    }

    let prev_members: BTreeSet<String> = current
        .recipient_wraps
        .iter()
        .map(|w| w.recipient_id.clone())
        .collect();
    let next_members: BTreeSet<String> = next_envelope
        .recipient_wraps
        .iter()
        .map(|w| w.recipient_id.clone())
        .collect();
    let revoked_members: Vec<String> = prev_members.difference(&next_members).cloned().collect();

    let env_json = match serde_json::to_string(&next_envelope) {
        Ok(s) => s,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let now = now_ms() as i64;
    match execute_cluster_surql_with_auth(
        &st,
        "nexus",
        "system",
        "UPSERT type::record('sys_vault_envelopes', $vid) SET
            vault_id = $vid,
            owner_id = $owner,
            key_epoch = $epoch,
            envelope_json = $ejson,
            updated_at_ms = $now;",
        vec![
            ("vid".into(), DbValue::String(next_envelope.vault_id.clone())),
            ("owner".into(), DbValue::String(next_envelope.owner_id.clone())),
            ("epoch".into(), DbValue::Int(next_envelope.key_epoch as i64)),
            ("ejson".into(), DbValue::String(env_json)),
            ("now".into(), DbValue::Int(now)),
        ],
        None,
    )
    .await
    {
        Ok((_, pos)) => {
            set_commit_pos_header(res, &pos);
            res.render(Json(serde_json::json!({
                "ok": true,
                "vault_id": next_envelope.vault_id,
                "previous_epoch": current.key_epoch,
                "key_epoch": next_envelope.key_epoch,
                "aead_alg": next_envelope.aead_alg,
                "recipient_count": next_envelope.recipient_wraps.len(),
                "revoked_members": revoked_members,
                "commit_pos": pos
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

// =============================================================================
// 3. Raw Binary Chunked Ciphertext Object Storage (`CasStore` + Peer Replication)
// =============================================================================

/// `PUT /api/v1/vault/envelopes/{vault_id}/objects/{object_id}` — Store a raw binary `NXE2EE01`
/// chunked ciphertext container directly in `CasStore` (`application/octet-stream`, ZCZS!).
#[handler]
pub async fn api_vault_put_object(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, raw_body)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let vault_id = req.param::<String>("vault_id").unwrap_or_default();
    let object_id = req.param::<String>("object_id").unwrap_or_default();
    if let Err(e) = validate_safe_id(&object_id, "object_id") {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({ "error": e })));
        return;
    }
    let envelope = match load_vault_envelope(&st, &vault_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({ "error": "Vault not found" })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e })));
            return;
        }
    };
    if !principal.is_operator && !caller_can_access_vault(&envelope, &principal.actor_id) {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": "Access denied: caller is not an active member of this vault epoch"
        })));
        return;
    }

    // Fail-closed structural guard: refuse unencrypted plaintext uploads lacking `NXE2EE01` framing!
    let inspected = match inspect_container_header(&raw_body) {
        Ok(h) => h,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({
                "error": format!("Refusing non-E2EE payload: {}", e)
            })));
            return;
        }
    };
    if inspected.object_id != object_id {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": format!(
                "Container object_id '{}' does not match route object_id '{}'",
                inspected.object_id, object_id
            )
        })));
        return;
    }

    let size_bytes = raw_body.len() as u64;
    let raw_bytes = Bytes::from(raw_body); // Move ownership — zero copy!
    let cid = match st
        .cas
        .put_verified_blob(VAULT_CAS_BUCKET, "blobs/", raw_bytes.clone())
        .await
    {
        Ok(c) => c,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let replica_nodes = replicate_vault_blob_to_peers(&st, &cid, &raw_bytes).await;

    let desc = VaultObjectDescriptor {
        vault_id: vault_id.clone(),
        object_id: object_id.clone(),
        key_epoch: inspected.key_epoch,
        aead_alg: inspected.aead_alg.as_str().to_string(),
        chunk_size_bytes: inspected.chunk_size_bytes,
        chunk_count: inspected.chunk_count,
        cid: cid.clone(),
        size_bytes,
        replica_nodes: replica_nodes.clone(),
        updated_at_ms: now_ms(),
    };
    let desc_json = match serde_json::to_string(&desc) {
        Ok(s) => s,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let rec_key = format!("{}:{}", vault_id, object_id);
    match execute_cluster_surql_with_auth(
        &st,
        "nexus",
        "system",
        "UPSERT type::record('sys_vault_objects', $rk) SET
            rec_key = $rk,
            vault_id = $vid,
            object_id = $oid,
            key_epoch = $epoch,
            cid = $cid,
            descriptor_json = $djson;",
        vec![
            ("rk".into(), DbValue::String(rec_key)),
            ("vid".into(), DbValue::String(vault_id)),
            ("oid".into(), DbValue::String(object_id)),
            ("epoch".into(), DbValue::Int(inspected.key_epoch as i64)),
            ("cid".into(), DbValue::String(cid.clone())),
            ("djson".into(), DbValue::String(desc_json)),
        ],
        None,
    )
    .await
    {
        Ok((_, pos)) => {
            set_commit_pos_header(res, &pos);
            res.render(Json(serde_json::json!({
                "ok": true,
                "descriptor": desc,
                "commit_pos": pos
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /api/v1/vault/envelopes/{vault_id}/objects/{object_id}` — Stream raw binary `NXE2EE01`
/// ciphertext bytes from local `CasStore` or cluster peers (`application/octet-stream`, ZCZS!).
#[handler]
pub async fn api_vault_get_object(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, _)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::ReadOnly, false, res).await
    else {
        return;
    };
    let vault_id = req.param::<String>("vault_id").unwrap_or_default();
    let object_id = req.param::<String>("object_id").unwrap_or_default();

    let envelope = match load_vault_envelope(&st, &vault_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({ "error": "Vault not found" })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e })));
            return;
        }
    };
    if !principal.is_operator && !caller_can_access_vault(&envelope, &principal.actor_id) {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": "Access denied: caller is not an active member of this vault epoch"
        })));
        return;
    }

    let desc = match load_vault_object_descriptor(&st, &vault_id, &object_id).await {
        Ok(Some(d)) => d,
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({ "error": "Vault object not found" })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e })));
            return;
        }
    };

    match fetch_verified_blob_cluster(&st, VAULT_CAS_BUCKET, &desc.cid, &desc.replica_nodes).await {
        Ok((bytes, served_by)) => {
            let pos = CommitPosition::current(&st);
            set_commit_pos_header(res, &pos);
            res.headers_mut().insert(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(hv) = HeaderValue::from_str(&desc.cid) {
                res.headers_mut()
                    .insert(HeaderName::from_static("x-nexus-vault-cid"), hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&desc.key_epoch.to_string()) {
                res.headers_mut()
                    .insert(HeaderName::from_static("x-nexus-vault-epoch"), hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&served_by) {
                res.headers_mut()
                    .insert(HeaderName::from_static("x-nexus-served-by"), hv);
            }
            res.write_body(bytes).ok();
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /api/v1/vault/envelopes/{vault_id}/objects` — List opaque object descriptors for a vault.
#[handler]
pub async fn api_vault_list_objects(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, _)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::ReadOnly, false, res).await
    else {
        return;
    };
    let vault_id = req.param::<String>("vault_id").unwrap_or_default();
    let envelope = match load_vault_envelope(&st, &vault_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({ "error": "Vault not found" })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e })));
            return;
        }
    };
    if !principal.is_operator && !caller_can_access_vault(&envelope, &principal.actor_id) {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": "Access denied: caller is not an active member of this vault epoch"
        })));
        return;
    }

    let _ = sync_follower_nexus_db_once(&st).await;
    match st.nexus_db.query_scoped(
        "nexus",
        "system",
        "SELECT descriptor_json FROM sys_vault_objects WHERE vault_id = $vid;",
        vec![("vid".into(), DbValue::String(vault_id.clone()))],
    ) {
        Ok(rows) => {
            let mut objects = Vec::new();
            for row in &rows {
                if let Some(raw) = row_str(row, "descriptor_json") {
                    if let Ok(desc) = serde_json::from_str::<VaultObjectDescriptor>(raw) {
                        objects.push(desc);
                    }
                }
            }
            let pos = CommitPosition::current(&st);
            set_commit_pos_header(res, &pos);
            res.render(Json(serde_json::json!({
                "ok": true,
                "vault_id": vault_id,
                "count": objects.len(),
                "objects": objects,
                "commit_pos": pos
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}
