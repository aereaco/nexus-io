//! Nexus-IO Workstream A — Separated Identities, Durable Key Registry, Replay Protection,
//! Revocation Freshness, and Authenticated `/api/v1/*` Request Verification.
//!
//! Security model (Step 4 Draft v3 — Single-Organization CFT):
//! - Strictly separated principal classes:
//!   - `PrincipalKind::Node`: fabric peer identity (OpenRaft / mesh transport & advertisements).
//!     NEVER accepted as an operator on `/api/v1/*` or as an artifact provenance signer.
//!   - `PrincipalKind::Operator`: human/automation identity with explicit RBAC role
//!     (`ReadOnly`, `Deployer`, `ClusterAdmin`). NEVER accepted as a Raft/mesh peer node.
//!   - `PrincipalKind::ArtifactSigner`: artifact provenance signing identity scoped to explicit
//!     `(allowed_orgs, allowed_artifact_types)`. NEVER accepted for `/api/v1/*` or mesh peer RPCs.
//! - Public-only `cluster.json`: zero private keys ever appear in cluster bootstrap metadata.
//!   Each principal stores its own private key in a local secret file (`0600` on Unix).
//! - Durable `redb`-backed key registry & API replay protection (`sys_key_registry`,
//!   `sys_api_replay_nonces`, `sys_security_meta`) sharing the node's `state.db`.
//! - Fail-closed freshness check for sensitive/mutating operations: a partitioned node that
//!   cannot prove its replicated key/revocation state is fresh rejects sensitive mutations (`503`).

pub mod crypto;
pub mod e2ee;

pub use crypto::{
    build_rustls_provider_for_profile, AeadAlgorithm, CachedVerifyingKey, ClusterCryptoPolicy,
    CryptoProfile, KemAlgorithm, SignatureAlgorithm,
};

use anyhow::{anyhow, Context, Result};
use redb::{Database as RedbDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

// =============================================================================
// 1. Constants & `redb` Table Definitions
// =============================================================================

/// Key registry table: `key_id (utf-8) -> JSON(KeyRegistryEntry)`
pub const SYS_KEY_REGISTRY: TableDefinition<&str, &[u8]> =
    TableDefinition::new("sys_key_registry");

/// Durable API replay-protection nonce table: `"{key_id}\0{nonce}" -> expires_at_ms (u64)`
pub const SYS_API_REPLAY_NONCES: TableDefinition<&str, u64> =
    TableDefinition::new("sys_api_replay_nonces");

/// Security metadata table: `"freshness" -> JSON(SecurityFreshnessState)`
pub const SYS_SECURITY_META: TableDefinition<&str, &[u8]> =
    TableDefinition::new("sys_security_meta");

const META_FRESHNESS_KEY: &str = "freshness";
const META_CRYPTO_POLICY_KEY: &str = "crypto_policy";

/// HTTP headers used for authenticated `/api/v1/*` requests.
pub const HEADER_NEXUS_KEY_ID: &str = "x-nexus-key-id";
pub const HEADER_NEXUS_TIMESTAMP: &str = "x-nexus-timestamp";
pub const HEADER_NEXUS_NONCE: &str = "x-nexus-nonce";
pub const HEADER_NEXUS_SIGNATURE: &str = "x-nexus-signature";
pub const HEADER_NEXUS_SIG_ALG: &str = "x-nexus-sig-alg";

/// Default allowed clock skew for signed API requests (`+/- 60s`).
pub const DEFAULT_API_CLOCK_SKEW_MS: u64 = 60_000;

/// Default replay nonce retention window (at least 2x clock skew + safety buffer = 5 minutes).
pub const DEFAULT_REPLAY_RETENTION_MS: u64 = 300_000;

/// Default maximum staleness allowed before sensitive/mutating API ops fail closed (`30s`).
pub const DEFAULT_SENSITIVE_OP_MAX_STALE_MS: u64 = 30_000;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn pubkey_fingerprint(pubkey_b64: &str) -> String {
    format!("blake3:{}", blake3::hash(pubkey_b64.as_bytes()).to_hex())
}

// =============================================================================
// 2. Principal Classes, Roles, Scopes & Key Lifecycle Types
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Node,
    Operator,
    ArtifactSigner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorRole {
    ReadOnly,
    Deployer,
    ClusterAdmin,
}

impl OperatorRole {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read_only" | "readonly" | "reader" => Ok(Self::ReadOnly),
            "deployer" | "deploy" => Ok(Self::Deployer),
            "cluster_admin" | "clusteradmin" | "admin" => Ok(Self::ClusterAdmin),
            other => anyhow::bail!(
                "Invalid operator role '{}': expected read_only, deployer, or cluster_admin",
                other
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Deployer => "deployer",
            Self::ClusterAdmin => "cluster_admin",
        }
    }

    pub fn allows(&self, required: OperatorRole) -> bool {
        match (self, required) {
            (Self::ClusterAdmin, _) => true,
            (Self::Deployer, Self::ReadOnly | Self::Deployer) => true,
            (Self::ReadOnly, Self::ReadOnly) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArtifactSignerScope {
    /// Organizations this artifact signer is authorized to sign for. Empty = deny all (fail closed).
    pub allowed_orgs: BTreeSet<String>,
    /// OCI `artifactType` values (or `"*"` ONLY if explicitly granted) this signer may sign.
    /// Empty = deny all (fail closed).
    pub allowed_artifact_types: BTreeSet<String>,
}

impl ArtifactSignerScope {
    pub fn allows(&self, org_id: &str, artifact_type: Option<&str>) -> bool {
        if self.allowed_orgs.is_empty() || self.allowed_artifact_types.is_empty() {
            return false;
        }
        if !self.allowed_orgs.contains(org_id) {
            return false;
        }
        let Some(atype) = artifact_type else {
            return self.allowed_artifact_types.contains("*");
        };
        self.allowed_artifact_types.contains("*") || self.allowed_artifact_types.contains(atype)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyLifecycleStatus {
    Active,
    /// Grace/overlap state during planned rotation; still accepted until explicitly revoked.
    Rotating,
    /// Permanently revoked; immediately rejected everywhere.
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyAuditEvent {
    pub timestamp_ms: u64,
    pub committed_index: u64,
    pub actor_key_id: String,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRegistryEntry {
    pub key_id: String,
    pub principal_kind: PrincipalKind,
    pub org_id: String,
    #[serde(default)]
    pub sig_alg: SignatureAlgorithm,
    pub pubkey_b64: String,
    pub pubkey_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_role: Option<OperatorRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_scope: Option<ArtifactSignerScope>,
    /// For `PrincipalKind::Node`: bound OpenRaft numeric node ID (enables replicated transport key rotation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raft_node_id: Option<u64>,
    /// For `PrincipalKind::Node`: bound Iroh/QUIC EndpointId string (enables replicated mutual-identity rotation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh_endpoint_id: Option<String>,
    pub status: KeyLifecycleStatus,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    #[serde(default)]
    pub rotation_audit: Vec<KeyAuditEvent>,
}

impl KeyRegistryEntry {
    pub fn with_sig_alg(mut self, sig_alg: SignatureAlgorithm) -> Self {
        self.sig_alg = sig_alg;
        self
    }

    pub fn new_node(
        key_id: impl Into<String>,
        org_id: impl Into<String>,
        pubkey_b64: impl Into<String>,
    ) -> Self {
        let pk = pubkey_b64.into();
        let fp = pubkey_fingerprint(&pk);
        Self {
            key_id: key_id.into(),
            principal_kind: PrincipalKind::Node,
            org_id: org_id.into(),
            sig_alg: SignatureAlgorithm::Ed25519,
            pubkey_b64: pk,
            pubkey_fingerprint: fp,
            operator_role: None,
            artifact_scope: None,
            raft_node_id: None,
            iroh_endpoint_id: None,
            status: KeyLifecycleStatus::Active,
            created_at_ms: now_ms(),
            revoked_at_index: None,
            revoked_reason: None,
            rotation_audit: vec![],
        }
    }

    pub fn with_node_transport(
        mut self,
        raft_node_id: Option<u64>,
        iroh_endpoint_id: Option<String>,
    ) -> Self {
        self.raft_node_id = raft_node_id;
        self.iroh_endpoint_id = iroh_endpoint_id;
        self
    }

    pub fn new_operator(
        key_id: impl Into<String>,
        org_id: impl Into<String>,
        pubkey_b64: impl Into<String>,
        role: OperatorRole,
    ) -> Self {
        let pk = pubkey_b64.into();
        let fp = pubkey_fingerprint(&pk);
        Self {
            key_id: key_id.into(),
            principal_kind: PrincipalKind::Operator,
            org_id: org_id.into(),
            sig_alg: SignatureAlgorithm::Ed25519,
            pubkey_b64: pk,
            pubkey_fingerprint: fp,
            operator_role: Some(role),
            artifact_scope: None,
            raft_node_id: None,
            iroh_endpoint_id: None,
            status: KeyLifecycleStatus::Active,
            created_at_ms: now_ms(),
            revoked_at_index: None,
            revoked_reason: None,
            rotation_audit: vec![],
        }
    }

    pub fn new_artifact_signer(
        key_id: impl Into<String>,
        org_id: impl Into<String>,
        pubkey_b64: impl Into<String>,
        scope: ArtifactSignerScope,
    ) -> Self {
        let pk = pubkey_b64.into();
        let fp = pubkey_fingerprint(&pk);
        Self {
            key_id: key_id.into(),
            principal_kind: PrincipalKind::ArtifactSigner,
            org_id: org_id.into(),
            sig_alg: SignatureAlgorithm::Ed25519,
            pubkey_b64: pk,
            pubkey_fingerprint: fp,
            operator_role: None,
            artifact_scope: Some(scope),
            raft_node_id: None,
            iroh_endpoint_id: None,
            status: KeyLifecycleStatus::Active,
            created_at_ms: now_ms(),
            revoked_at_index: None,
            revoked_reason: None,
            rotation_audit: vec![],
        }
    }

    pub fn is_usable(&self) -> bool {
        matches!(
            self.status,
            KeyLifecycleStatus::Active | KeyLifecycleStatus::Rotating
        )
    }
}

// =============================================================================
// 3. Per-Principal Local Secret Files & Public Descriptors (Zero Private Keys in Cluster)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeLocalIdentity {
    pub api_version: String,
    pub principal_kind: PrincipalKind,
    pub node_id: String,
    pub identity_id: String,
    pub org_id: String,
    pub mesh_addr: String,
    pub api_addr: String,
    #[serde(default)]
    pub sig_alg: SignatureAlgorithm,
    pub ed25519_pubkey: String,
    pub ed25519_privkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh_endpoint_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePublicDescriptor {
    pub node_id: String,
    pub identity_id: String,
    pub org_id: String,
    pub mesh_addr: String,
    pub api_addr: String,
    #[serde(default)]
    pub sig_alg: SignatureAlgorithm,
    pub ed25519_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh_endpoint_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorLocalIdentity {
    pub api_version: String,
    pub principal_kind: PrincipalKind,
    pub key_id: String,
    pub org_id: String,
    pub role: OperatorRole,
    #[serde(default)]
    pub sig_alg: SignatureAlgorithm,
    pub ed25519_pubkey: String,
    pub ed25519_privkey: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorPublicDescriptor {
    pub key_id: String,
    pub org_id: String,
    pub role: OperatorRole,
    #[serde(default)]
    pub sig_alg: SignatureAlgorithm,
    pub ed25519_pubkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactSignerLocalIdentity {
    pub api_version: String,
    pub principal_kind: PrincipalKind,
    pub key_id: String,
    pub org_id: String,
    pub scope: ArtifactSignerScope,
    #[serde(default)]
    pub sig_alg: SignatureAlgorithm,
    pub ed25519_pubkey: String,
    pub ed25519_privkey: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSignerPublicDescriptor {
    pub key_id: String,
    pub org_id: String,
    pub scope: ArtifactSignerScope,
    #[serde(default)]
    pub sig_alg: SignatureAlgorithm,
    pub ed25519_pubkey: String,
}

/// Write a secret JSON file with restrictive owner-only permissions:
/// - Unix: mode `0600`
/// - Windows: strips inherited ACLs (`/inheritance:r`) and grants Full Control EXCLUSIVELY
///   to the current user's SID via `icacls` (zero `Users` / `Everyone` / `Authenticated Users` ACEs).
pub fn write_secret_json_file<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("Failed creating secret file '{}'", path.display()))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    #[cfg(windows)]
    {
        std::fs::write(path, &bytes)
            .with_context(|| format!("Failed writing secret file '{}'", path.display()))?;
        enforce_windows_owner_only_acl(path)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::write(path, &bytes)
            .with_context(|| format!("Failed writing secret file '{}'", path.display()))?;
    }
    Ok(())
}

/// Resolve the current Windows user's SID (`S-1-5-...`) for owner-only ACL enforcement.
#[cfg(windows)]
pub fn current_windows_user_sid() -> Result<String> {
    let out = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .context("Failed executing `whoami /user` to resolve current Windows SID")?;
    if !out.status.success() {
        anyhow::bail!(
            "`whoami /user` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let line = String::from_utf8_lossy(&out.stdout);
    // Format: `"DOMAIN\User","S-1-5-21-..."`
    let sid = line
        .trim()
        .rsplit(',')
        .next()
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| s.starts_with("S-1-"))
        .ok_or_else(|| anyhow!("Could not parse Windows user SID from `whoami`: '{}'", line))?;
    Ok(sid)
}

/// Apply owner-only restrictive NTFS ACL on Windows: reset any pre-existing explicit ACEs,
/// disable inheritance, and grant Full Control ONLY to the current user SID.
#[cfg(windows)]
pub fn enforce_windows_owner_only_acl(path: &Path) -> Result<()> {
    let sid = current_windows_user_sid()?;
    // 1. Reset any pre-existing explicit ACEs (important when overwriting an existing secret file!).
    let reset = std::process::Command::new("icacls")
        .arg(path)
        .arg("/reset")
        .output()
        .with_context(|| format!("Failed running `icacls /reset` on '{}'", path.display()))?;
    if !reset.status.success() {
        anyhow::bail!(
            "`icacls /reset` failed on '{}': stdout={} stderr={}",
            path.display(),
            String::from_utf8_lossy(&reset.stdout),
            String::from_utf8_lossy(&reset.stderr)
        );
    }
    // 2. Strip all inherited ACEs and grant Full Control exclusively to the current user SID.
    let grant_arg = format!("*{}:(F)", sid);
    let out = std::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant_arg])
        .output()
        .with_context(|| format!("Failed running `icacls` on '{}'", path.display()))?;
    if !out.status.success() {
        anyhow::bail!(
            "`icacls` failed on '{}': stdout={} stderr={}",
            path.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// Resolve the current Windows user's `DOMAIN\User` name (lowercase) for complete DACL inspection.
#[cfg(windows)]
fn current_windows_user_account() -> Result<String> {
    let out = std::process::Command::new("whoami")
        .output()
        .context("Failed executing `whoami`")?;
    if !out.status.success() {
        anyhow::bail!("`whoami` failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .trim()
        .to_ascii_lowercase())
}

/// Verify empirically that a secret file on Windows has a **complete effective DACL** containing
/// EXCLUSIVELY the current user (zero `Everyone`, `Users`, `Administrators`, `SYSTEM`, or any
/// other explicit/inherited principal ACEs!).
#[cfg(windows)]
pub fn verify_windows_owner_only_acl(path: &Path) -> Result<()> {
    let expected_user = current_windows_user_account()?;
    let expected_sid = current_windows_user_sid()?.to_ascii_lowercase();
    let out = std::process::Command::new("icacls")
        .arg(path)
        .output()
        .with_context(|| format!("Failed running `icacls` inspection on '{}'", path.display()))?;
    if !out.status.success() {
        anyhow::bail!(
            "`icacls` inspection failed on '{}': {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let path_str = path.to_string_lossy();
    let mut ace_lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.to_ascii_lowercase().starts_with("successfully processed")
        {
            continue;
        }
        // First line begins with `<path> <PRINCIPAL>:<PERMS>`; subsequent lines are indented `<PRINCIPAL>:<PERMS>`.
        let ace = if let Some(rest) = trimmed.strip_prefix(path_str.as_ref()) {
            rest.trim()
        } else {
            trimmed
        };
        if !ace.is_empty() {
            ace_lines.push(ace.to_string());
        }
    }
    if ace_lines.is_empty() {
        anyhow::bail!("No ACE entries parsed from `icacls` output:\n{}", text);
    }
    if ace_lines.len() != 1 {
        anyhow::bail!(
            "Secret file '{}' DACL MUST contain exactly 1 owner ACE, found {}:\n{}",
            path.display(),
            ace_lines.len(),
            text
        );
    }
    let only_ace = ace_lines[0].to_ascii_lowercase();
    if only_ace.contains("(i)") {
        anyhow::bail!(
            "Secret file '{}' MUST NOT contain inherited ACEs:\n{}",
            path.display(),
            text
        );
    }
    let (principal, perms) = only_ace
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("Malformed ACE line '{}'", ace_lines[0]))?;
    if principal != expected_user && principal != expected_sid {
        anyhow::bail!(
            "Secret file '{}' grants access to unexpected principal '{}' (expected '{}' or '{}'):\n{}",
            path.display(),
            principal,
            expected_user,
            expected_sid,
            text
        );
    }
    if !perms.contains("(f)") {
        anyhow::bail!(
            "Secret file '{}' missing owner Full Control ACE:\n{}",
            path.display(),
            text
        );
    }
    Ok(())
}

pub fn write_public_json_file<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    assert_no_private_key_fields(&bytes)?;
    std::fs::write(path, &bytes)
        .with_context(|| format!("Failed writing public descriptor '{}'", path.display()))?;
    Ok(())
}

/// Guard ensuring public cluster/descriptor JSON contains ZERO private-key field names.
pub fn assert_no_private_key_fields(json_bytes: &[u8]) -> Result<()> {
    let val: serde_json::Value =
        serde_json::from_slice(json_bytes).context("Invalid JSON in public metadata check")?;
    fn scan(v: &serde_json::Value, path: &str) -> Result<()> {
        match v {
            serde_json::Value::Object(map) => {
                for (k, child) in map {
                    let lower = k.to_ascii_lowercase();
                    if lower.contains("privkey")
                        || lower.contains("private_key")
                        || lower.contains("secret_key")
                    {
                        anyhow::bail!(
                            "SECURITY VIOLATION: Private key field '{}.{}' MUST NOT appear in public cluster metadata",
                            path,
                            k
                        );
                    }
                    scan(child, &format!("{}.{}", path, k))?;
                }
            }
            serde_json::Value::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    scan(item, &format!("{}[{}]", path, i))?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    scan(&val, "$")
}

/// Generate a per-node local identity (`<data_dir>/identity.json`) and its public descriptor.
pub fn init_node_identity(
    data_dir: &Path,
    node_id: &str,
    org_id: &str,
    mesh_addr: &str,
    api_addr: &str,
    pub_out: Option<&Path>,
) -> Result<(NodeLocalIdentity, NodePublicDescriptor)> {
    init_node_identity_with_alg(
        data_dir,
        node_id,
        org_id,
        mesh_addr,
        api_addr,
        pub_out,
        SignatureAlgorithm::Ed25519,
    )
}

/// Generate a per-node local identity using an explicit agile signature algorithm (Ed25519,
/// LAMPS Composite ML-DSA-65+Ed25519, ML-DSA-65, or ML-DSA-87).
pub fn init_node_identity_with_alg(
    data_dir: &Path,
    node_id: &str,
    org_id: &str,
    mesh_addr: &str,
    api_addr: &str,
    pub_out: Option<&Path>,
    sig_alg: SignatureAlgorithm,
) -> Result<(NodeLocalIdentity, NodePublicDescriptor)> {
    let (sk, pk) = crypto::generate_signing_keypair(sig_alg)?;
    let identity_id = format!("id-{}", node_id);
    let local = NodeLocalIdentity {
        api_version: "nexus.io/v1".to_string(),
        principal_kind: PrincipalKind::Node,
        node_id: node_id.to_string(),
        identity_id: identity_id.clone(),
        org_id: org_id.to_string(),
        mesh_addr: mesh_addr.to_string(),
        api_addr: api_addr.to_string(),
        sig_alg,
        ed25519_pubkey: pk.clone(),
        ed25519_privkey: sk,
        iroh_endpoint_id: None,
    };
    let public = NodePublicDescriptor {
        node_id: node_id.to_string(),
        identity_id,
        org_id: org_id.to_string(),
        mesh_addr: mesh_addr.to_string(),
        api_addr: api_addr.to_string(),
        sig_alg,
        ed25519_pubkey: pk,
        iroh_endpoint_id: None,
    };
    write_secret_json_file(&data_dir.join("identity.json"), &local)?;
    if let Some(p) = pub_out {
        write_public_json_file(p, &public)?;
    }
    Ok((local, public))
}

/// Generate an operator local secret keypair file and its public descriptor.
pub fn init_operator_identity(
    key_out: &Path,
    pub_out: Option<&Path>,
    key_id: &str,
    org_id: &str,
    role: OperatorRole,
) -> Result<(OperatorLocalIdentity, OperatorPublicDescriptor)> {
    init_operator_identity_with_alg(
        key_out,
        pub_out,
        key_id,
        org_id,
        role,
        SignatureAlgorithm::Ed25519,
    )
}

/// Generate an operator local secret keypair using an explicit agile signature algorithm.
pub fn init_operator_identity_with_alg(
    key_out: &Path,
    pub_out: Option<&Path>,
    key_id: &str,
    org_id: &str,
    role: OperatorRole,
    sig_alg: SignatureAlgorithm,
) -> Result<(OperatorLocalIdentity, OperatorPublicDescriptor)> {
    let (sk, pk) = crypto::generate_signing_keypair(sig_alg)?;
    let local = OperatorLocalIdentity {
        api_version: "nexus.io/v1".to_string(),
        principal_kind: PrincipalKind::Operator,
        key_id: key_id.to_string(),
        org_id: org_id.to_string(),
        role,
        sig_alg,
        ed25519_pubkey: pk.clone(),
        ed25519_privkey: sk,
    };
    let public = OperatorPublicDescriptor {
        key_id: key_id.to_string(),
        org_id: org_id.to_string(),
        role,
        sig_alg,
        ed25519_pubkey: pk,
    };
    write_secret_json_file(key_out, &local)?;
    if let Some(p) = pub_out {
        write_public_json_file(p, &public)?;
    }
    Ok((local, public))
}

/// Generate a scoped artifact signer local secret keypair file and its public descriptor.
pub fn init_artifact_signer_identity(
    key_out: &Path,
    pub_out: Option<&Path>,
    key_id: &str,
    org_id: &str,
    scope: ArtifactSignerScope,
) -> Result<(ArtifactSignerLocalIdentity, ArtifactSignerPublicDescriptor)> {
    init_artifact_signer_identity_with_alg(
        key_out,
        pub_out,
        key_id,
        org_id,
        scope,
        SignatureAlgorithm::Ed25519,
    )
}

/// Generate a scoped artifact signer identity using an explicit agile signature algorithm.
pub fn init_artifact_signer_identity_with_alg(
    key_out: &Path,
    pub_out: Option<&Path>,
    key_id: &str,
    org_id: &str,
    scope: ArtifactSignerScope,
    sig_alg: SignatureAlgorithm,
) -> Result<(ArtifactSignerLocalIdentity, ArtifactSignerPublicDescriptor)> {
    let (sk, pk) = crypto::generate_signing_keypair(sig_alg)?;
    let local = ArtifactSignerLocalIdentity {
        api_version: "nexus.io/v1".to_string(),
        principal_kind: PrincipalKind::ArtifactSigner,
        key_id: key_id.to_string(),
        org_id: org_id.to_string(),
        scope: scope.clone(),
        sig_alg,
        ed25519_pubkey: pk.clone(),
        ed25519_privkey: sk,
    };
    let public = ArtifactSignerPublicDescriptor {
        key_id: key_id.to_string(),
        org_id: org_id.to_string(),
        scope,
        sig_alg,
        ed25519_pubkey: pk,
    };
    write_secret_json_file(key_out, &local)?;
    if let Some(p) = pub_out {
        write_public_json_file(p, &public)?;
    }
    Ok((local, public))
}

// =============================================================================
// 4. Signed `/api/v1/*` Canonical Payload & Verification Errors
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiSignatureHeaders {
    pub key_id: String,
    pub timestamp_ms: u64,
    pub nonce: String,
    pub signature: String,
    pub sig_alg: SignatureAlgorithm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedOperatorPrincipal {
    pub key_id: String,
    pub org_id: String,
    pub role: OperatorRole,
    pub pubkey_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiAuthError {
    /// 401 Unauthorized — missing headers, bad signature, wrong principal class, revoked key,
    /// expired timestamp, or replayed nonce.
    Unauthorized(String),
    /// 403 Forbidden — valid authenticated operator, but role lacks permission for this route.
    Forbidden(String),
    /// 503 Service Unavailable — partitioned node cannot prove key/revocation state freshness
    /// for a sensitive/mutating operation (fail-closed!).
    StaleAuthorizationState(String),
    /// 500 Internal — unexpected storage error.
    Internal(String),
}

impl ApiAuthError {
    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::StaleAuthorizationState(_) => 503,
            Self::Internal(_) => 500,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Unauthorized(m)
            | Self::Forbidden(m)
            | Self::StaleAuthorizationState(m)
            | Self::Internal(m) => m,
        }
    }
}

impl std::fmt::Display for ApiAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message())
    }
}

impl std::error::Error for ApiAuthError {}

/// Compute SHA-256 hex digest of an HTTP request body.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Normalize path & query into the exact canonical signed string.
///
/// Format:
/// ```text
/// NEXUS-API-v1
/// {METHOD_UPPER}
/// {canonical_path}
/// {canonical_query}
/// {sha256_hex(body)}
/// {key_id}
/// {timestamp_ms}
/// {nonce}
/// ```
pub fn canonical_api_signing_payload(
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    key_id: &str,
    timestamp_ms: u64,
    nonce: &str,
) -> Vec<u8> {
    let method_upper = method.trim().to_ascii_uppercase();
    let canonical_path = if path.is_empty() { "/" } else { path };
    let canonical_query = query.trim_start_matches('?');
    let body_hash = sha256_hex(body);
    format!(
        "NEXUS-API-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        method_upper,
        canonical_path,
        canonical_query,
        body_hash,
        key_id,
        timestamp_ms,
        nonce
    )
    .into_bytes()
}

/// Algorithm-bound canonical signing payload:
/// - For legacy `Ed25519`, preserves exact `NEXUS-API-v1` framing for migration compatibility.
/// - For all hybrid/PQ algorithms (`CompositeMlDsa65Ed25519`, `MlDsa65`, `MlDsa87`, `SlhDsa*`),
///   uses `NEXUS-API-v2` with `sig_alg` bound directly into the signed transcript so an attacker
///   cannot strip or downgrade the algorithm header.
#[allow(clippy::too_many_arguments)]
pub fn canonical_api_signing_payload_for_alg(
    alg: SignatureAlgorithm,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    key_id: &str,
    timestamp_ms: u64,
    nonce: &str,
) -> Vec<u8> {
    if alg == SignatureAlgorithm::Ed25519 {
        return canonical_api_signing_payload(
            method,
            path,
            query,
            body,
            key_id,
            timestamp_ms,
            nonce,
        );
    }
    let method_upper = method.trim().to_ascii_uppercase();
    let canonical_path = if path.is_empty() { "/" } else { path };
    let canonical_query = query.trim_start_matches('?');
    let body_hash = sha256_hex(body);
    format!(
        "NEXUS-API-v2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        alg.as_str(),
        method_upper,
        canonical_path,
        canonical_query,
        body_hash,
        key_id,
        timestamp_ms,
        nonce
    )
    .into_bytes()
}

/// Sign an outgoing `/api/v1/*` HTTP request using an operator's Ed25519 private key.
pub fn sign_api_request(
    key_id: &str,
    privkey_b64: &str,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
) -> Result<ApiSignatureHeaders> {
    sign_api_request_with_alg(
        SignatureAlgorithm::Ed25519,
        key_id,
        privkey_b64,
        method,
        path,
        query,
        body,
    )
}

/// Sign an outgoing `/api/v1/*` or `/mesh/v1/*` request using an explicit agile signature algorithm.
pub fn sign_api_request_with_alg(
    sig_alg: SignatureAlgorithm,
    key_id: &str,
    privkey_b64: &str,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
) -> Result<ApiSignatureHeaders> {
    let timestamp_ms = now_ms();
    let nonce = uuid::Uuid::new_v4().to_string();
    sign_api_request_with_params_and_alg(
        sig_alg,
        key_id,
        privkey_b64,
        method,
        path,
        query,
        body,
        timestamp_ms,
        &nonce,
    )
}

/// Deterministic signing helper (also useful in adversarial replay/tamper tests).
#[allow(clippy::too_many_arguments)]
pub fn sign_api_request_with_params(
    key_id: &str,
    privkey_b64: &str,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    timestamp_ms: u64,
    nonce: &str,
) -> Result<ApiSignatureHeaders> {
    sign_api_request_with_params_and_alg(
        SignatureAlgorithm::Ed25519,
        key_id,
        privkey_b64,
        method,
        path,
        query,
        body,
        timestamp_ms,
        nonce,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_api_request_with_params_and_alg(
    sig_alg: SignatureAlgorithm,
    key_id: &str,
    privkey_b64: &str,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    timestamp_ms: u64,
    nonce: &str,
) -> Result<ApiSignatureHeaders> {
    let payload = canonical_api_signing_payload_for_alg(
        sig_alg,
        method,
        path,
        query,
        body,
        key_id,
        timestamp_ms,
        nonce,
    );
    let signature = crypto::sign_message(sig_alg, privkey_b64, &payload)
        .map_err(|e| anyhow!("Failed signing API request with {}: {}", sig_alg.as_str(), e))?;
    Ok(ApiSignatureHeaders {
        key_id: key_id.to_string(),
        timestamp_ms,
        nonce: nonce.to_string(),
        signature,
        sig_alg,
    })
}

// =============================================================================
// 5. Durable `redb`-Backed Security Store (Key Registry, Replay Nonces, Freshness)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFreshnessState {
    pub last_committed_index: u64,
    pub last_quorum_contact_ms: u64,
    pub min_required_index: u64,
    pub enforce_freshness_gate: bool,
    pub max_stale_ms: u64,
}

impl Default for SecurityFreshnessState {
    fn default() -> Self {
        Self {
            last_committed_index: 0,
            last_quorum_contact_ms: now_ms(),
            min_required_index: 0,
            enforce_freshness_gate: true,
            max_stale_ms: DEFAULT_SENSITIVE_OP_MAX_STALE_MS,
        }
    }
}

/// Initialize the three security tables inside an existing `redb::Database`.
pub fn ensure_security_tables(db: &RedbDatabase) -> Result<()> {
    let wt = db.begin_write()?;
    {
        let _ = wt.open_table(SYS_KEY_REGISTRY)?;
        let _ = wt.open_table(SYS_API_REPLAY_NONCES)?;
        let mut meta = wt.open_table(SYS_SECURITY_META)?;
        if meta.get(META_FRESHNESS_KEY)?.is_none() {
            let init = serde_json::to_vec(&SecurityFreshnessState::default())?;
            meta.insert(META_FRESHNESS_KEY, init.as_slice())?;
        }
    }
    wt.commit()?;
    Ok(())
}

/// Open or create a standalone `redb` database with security tables ready.
pub fn open_security_redb(path: &Path) -> Result<Arc<RedbDatabase>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let db = RedbDatabase::create(path)
        .with_context(|| format!("Failed opening security redb at '{}'", path.display()))?;
    ensure_security_tables(&db)?;
    Ok(Arc::new(db))
}

/// Atomically replace `SYS_KEY_REGISTRY` and update `last_committed_index` inside the caller's
/// `redb::WriteTransaction` (invoked exclusively by `RedbRaftStateMachine::apply` and
/// `install_snapshot` so replicated security state commits in the EXACT SAME transaction as
/// `last_applied` and `app_state`!).
pub fn sync_replicated_key_registry_in_txn(
    wt: &redb::WriteTransaction,
    registry: &BTreeMap<String, KeyRegistryEntry>,
    last_applied_index: u64,
) -> Result<()> {
    {
        let mut kt = wt.open_table(SYS_KEY_REGISTRY)?;
        let existing_keys: Vec<String> = kt
            .iter()?
            .filter_map(|item| item.ok().map(|(k, _)| k.value().to_string()))
            .collect();
        for ek in existing_keys {
            if !registry.contains_key(&ek) {
                let _ = kt.remove(ek.as_str())?;
            }
        }
        for (kid, entry) in registry {
            let bytes = serde_json::to_vec(entry)?;
            kt.insert(kid.as_str(), bytes.as_slice())?;
        }
    }
    {
        let mut meta = wt.open_table(SYS_SECURITY_META)?;
        let mut fresh: SecurityFreshnessState = match meta.get(META_FRESHNESS_KEY)? {
            Some(g) => serde_json::from_slice(g.value())?,
            None => SecurityFreshnessState::default(),
        };
        fresh.last_committed_index = last_applied_index;
        let bytes = serde_json::to_vec(&fresh)?;
        meta.insert(META_FRESHNESS_KEY, bytes.as_slice())?;
    }
    Ok(())
}

/// Atomically persist `ClusterCryptoPolicy` inside an existing `redb::WriteTransaction`.
pub fn sync_crypto_policy_in_txn(
    wt: &redb::WriteTransaction,
    policy: &ClusterCryptoPolicy,
) -> Result<()> {
    let mut meta = wt.open_table(SYS_SECURITY_META)?;
    let bytes = serde_json::to_vec(policy)?;
    meta.insert(META_CRYPTO_POLICY_KEY, bytes.as_slice())?;
    Ok(())
}

fn read_crypto_policy_in_table(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<ClusterCryptoPolicy> {
    match meta.get(META_CRYPTO_POLICY_KEY)? {
        Some(g) => Ok(serde_json::from_slice(g.value())?),
        None => Ok(ClusterCryptoPolicy::default()),
    }
}

fn verify_with_cached_key(
    cache: &RwLock<HashMap<(String, String), Arc<CachedVerifyingKey>>>,
    entry: &KeyRegistryEntry,
    payload: &[u8],
    sig_b64: &str,
) -> Result<()> {
    let ck = (entry.key_id.clone(), entry.pubkey_fingerprint.clone());
    let key = {
        let guard = cache.read().unwrap_or_else(|e| e.into_inner());
        guard.get(&ck).cloned()
    };
    let key = match key {
        Some(k) => k,
        None => {
            let parsed = Arc::new(CachedVerifyingKey::parse(entry.sig_alg, &entry.pubkey_b64)?);
            let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
            guard.insert(ck, parsed.clone());
            parsed
        }
    };
    key.verify_b64(payload, sig_b64)
}

#[derive(Clone)]
pub struct DurableSecurityStore {
    db: Arc<RedbDatabase>,
    clock_skew_ms: u64,
    replay_retention_ms: u64,
    nonce_writes_since_prune: Arc<AtomicU64>,
    key_cache: Arc<RwLock<HashMap<(String, String), Arc<CachedVerifyingKey>>>>,
}

impl DurableSecurityStore {
    pub fn new(db: Arc<RedbDatabase>) -> Result<Self> {
        ensure_security_tables(&db)?;
        Ok(Self {
            db,
            clock_skew_ms: DEFAULT_API_CLOCK_SKEW_MS,
            replay_retention_ms: DEFAULT_REPLAY_RETENTION_MS,
            nonce_writes_since_prune: Arc::new(AtomicU64::new(0)),
            key_cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn with_windows(
        db: Arc<RedbDatabase>,
        clock_skew_ms: u64,
        replay_retention_ms: u64,
    ) -> Result<Self> {
        ensure_security_tables(&db)?;
        Ok(Self {
            db,
            clock_skew_ms,
            replay_retention_ms: replay_retention_ms.max(clock_skew_ms.saturating_mul(2)),
            nonce_writes_since_prune: Arc::new(AtomicU64::new(0)),
            key_cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub async fn read_crypto_policy(&self) -> Result<ClusterCryptoPolicy> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> Result<ClusterCryptoPolicy> {
            let rt = db.begin_read()?;
            let meta = rt.open_table(SYS_SECURITY_META)?;
            read_crypto_policy_in_table(&meta)
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    pub async fn set_crypto_policy(&self, policy: ClusterCryptoPolicy) -> Result<()> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let wt = db.begin_write()?;
            sync_crypto_policy_in_txn(&wt, &policy)?;
            wt.commit()?;
            Ok(())
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    pub fn db(&self) -> &Arc<RedbDatabase> {
        &self.db
    }

    /// Enroll or upsert a key in the durable `redb` registry (executed via `spawn_blocking`).
    pub async fn upsert_key(&self, entry: KeyRegistryEntry) -> Result<()> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let bytes = serde_json::to_vec(&entry)?;
            let wt = db.begin_write()?;
            {
                let mut t = wt.open_table(SYS_KEY_REGISTRY)?;
                t.insert(entry.key_id.as_str(), bytes.as_slice())?;
            }
            wt.commit()?;
            Ok(())
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    /// Fetch a key by `key_id` from durable `redb`.
    pub async fn get_key(&self, key_id: &str) -> Result<Option<KeyRegistryEntry>> {
        let db = self.db.clone();
        let kid = key_id.to_string();
        tokio::task::spawn_blocking(move || -> Result<Option<KeyRegistryEntry>> {
            let rt = db.begin_read()?;
            let t = rt.open_table(SYS_KEY_REGISTRY)?;
            match t.get(kid.as_str())? {
                Some(guard) => Ok(Some(serde_json::from_slice(guard.value())?)),
                None => Ok(None),
            }
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    /// List all keys in durable `redb`.
    pub async fn list_keys(&self) -> Result<Vec<KeyRegistryEntry>> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> Result<Vec<KeyRegistryEntry>> {
            let rt = db.begin_read()?;
            let t = rt.open_table(SYS_KEY_REGISTRY)?;
            let mut out = Vec::new();
            for item in t.iter()? {
                let (_, v) = item?;
                out.push(serde_json::from_slice(v.value())?);
            }
            Ok(out)
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    /// Begin a planned key rotation:
    /// - Marks `old_key_id` as `KeyLifecycleStatus::Rotating` (remains accepted during overlap).
    /// - Enrolls `new_entry` (must match the same `principal_kind` and `org_id`) as `Active`.
    /// - Appends durable `KeyAuditEvent` records to both entries in a single atomic `redb` commit.
    pub async fn begin_key_rotation(
        &self,
        old_key_id: &str,
        mut new_entry: KeyRegistryEntry,
        actor_key_id: &str,
        committed_index: u64,
    ) -> Result<(KeyRegistryEntry, KeyRegistryEntry)> {
        let db = self.db.clone();
        let old_id = old_key_id.to_string();
        let actor = actor_key_id.to_string();
        tokio::task::spawn_blocking(move || -> Result<(KeyRegistryEntry, KeyRegistryEntry)> {
            let ts = now_ms();
            let wt = db.begin_write()?;
            let (old_updated, new_saved) = {
                let mut t = wt.open_table(SYS_KEY_REGISTRY)?;
                let mut old_entry: KeyRegistryEntry = match t.get(old_id.as_str())? {
                    Some(g) => serde_json::from_slice(g.value())?,
                    None => anyhow::bail!("Cannot rotate unknown key_id '{}'", old_id),
                };
                if old_entry.status == KeyLifecycleStatus::Revoked {
                    anyhow::bail!("Cannot rotate already-revoked key_id '{}'", old_id);
                }
                if old_entry.principal_kind != new_entry.principal_kind {
                    anyhow::bail!(
                        "Key rotation principal_kind mismatch: old={:?}, new={:?}",
                        old_entry.principal_kind,
                        new_entry.principal_kind
                    );
                }
                if old_entry.org_id != new_entry.org_id {
                    anyhow::bail!(
                        "Key rotation org_id mismatch: old='{}', new='{}'",
                        old_entry.org_id,
                        new_entry.org_id
                    );
                }
                if t.get(new_entry.key_id.as_str())?.is_some() {
                    anyhow::bail!(
                        "Replacement key_id '{}' already exists in key registry",
                        new_entry.key_id
                    );
                }
                old_entry.status = KeyLifecycleStatus::Rotating;
                old_entry.rotation_audit.push(KeyAuditEvent {
                    timestamp_ms: ts,
                    committed_index,
                    actor_key_id: actor.clone(),
                    action: "begin_rotation".to_string(),
                    detail: format!("Superseded by '{}'", new_entry.key_id),
                });
                new_entry.status = KeyLifecycleStatus::Active;
                new_entry.rotation_audit.push(KeyAuditEvent {
                    timestamp_ms: ts,
                    committed_index,
                    actor_key_id: actor,
                    action: "rotated_in".to_string(),
                    detail: format!("Rotates '{}'", old_id),
                });

                let old_bytes = serde_json::to_vec(&old_entry)?;
                let new_bytes = serde_json::to_vec(&new_entry)?;
                t.insert(old_entry.key_id.as_str(), old_bytes.as_slice())?;
                t.insert(new_entry.key_id.as_str(), new_bytes.as_slice())?;
                (old_entry, new_entry)
            };
            wt.commit()?;
            Ok((old_updated, new_saved))
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    /// Revoke a key permanently in a single atomic `redb` transaction and advance freshness index.
    pub async fn revoke_key(
        &self,
        key_id: &str,
        actor_key_id: &str,
        committed_index: u64,
        reason: &str,
    ) -> Result<KeyRegistryEntry> {
        let db = self.db.clone();
        let kid = key_id.to_string();
        let actor = actor_key_id.to_string();
        let reason_s = reason.to_string();
        tokio::task::spawn_blocking(move || -> Result<KeyRegistryEntry> {
            let ts = now_ms();
            let wt = db.begin_write()?;
            let updated = {
                let mut t = wt.open_table(SYS_KEY_REGISTRY)?;
                let mut entry: KeyRegistryEntry = match t.get(kid.as_str())? {
                    Some(g) => serde_json::from_slice(g.value())?,
                    None => anyhow::bail!("Cannot revoke unknown key_id '{}'", kid),
                };
                entry.status = KeyLifecycleStatus::Revoked;
                entry.revoked_at_index = Some(committed_index);
                entry.revoked_reason = Some(reason_s.clone());
                entry.rotation_audit.push(KeyAuditEvent {
                    timestamp_ms: ts,
                    committed_index,
                    actor_key_id: actor,
                    action: "revoked".to_string(),
                    detail: reason_s,
                });
                let bytes = serde_json::to_vec(&entry)?;
                t.insert(entry.key_id.as_str(), bytes.as_slice())?;

                // Advance committed freshness index atomically with the revocation.
                let mut meta = wt.open_table(SYS_SECURITY_META)?;
                let mut fresh: SecurityFreshnessState = match meta.get(META_FRESHNESS_KEY)? {
                    Some(g) => serde_json::from_slice(g.value())?,
                    None => SecurityFreshnessState::default(),
                };
                fresh.last_committed_index = fresh.last_committed_index.max(committed_index);
                fresh.last_quorum_contact_ms = ts;
                let fbytes = serde_json::to_vec(&fresh)?;
                meta.insert(META_FRESHNESS_KEY, fbytes.as_slice())?;
                entry
            };
            wt.commit()?;
            Ok(updated)
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    /// Update the node's proven quorum freshness (called on Raft leader heartbeat / commit).
    pub async fn update_freshness(
        &self,
        committed_index: u64,
        contact_ms: u64,
        min_required_index: Option<u64>,
        max_stale_ms: Option<u64>,
    ) -> Result<SecurityFreshnessState> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> Result<SecurityFreshnessState> {
            let wt = db.begin_write()?;
            let fresh = {
                let mut meta = wt.open_table(SYS_SECURITY_META)?;
                let mut st: SecurityFreshnessState = match meta.get(META_FRESHNESS_KEY)? {
                    Some(g) => serde_json::from_slice(g.value())?,
                    None => SecurityFreshnessState::default(),
                };
                st.last_committed_index = st.last_committed_index.max(committed_index);
                st.last_quorum_contact_ms = contact_ms;
                if let Some(min_idx) = min_required_index {
                    st.min_required_index = min_idx;
                }
                if let Some(ms) = max_stale_ms {
                    st.max_stale_ms = ms;
                }
                let bytes = serde_json::to_vec(&st)?;
                meta.insert(META_FRESHNESS_KEY, bytes.as_slice())?;
                st
            };
            wt.commit()?;
            Ok(fresh)
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    pub async fn read_freshness(&self) -> Result<SecurityFreshnessState> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> Result<SecurityFreshnessState> {
            let rt = db.begin_read()?;
            let meta = rt.open_table(SYS_SECURITY_META)?;
            match meta.get(META_FRESHNESS_KEY)? {
                Some(g) => Ok(serde_json::from_slice(g.value())?),
                None => Ok(SecurityFreshnessState::default()),
            }
        })
        .await
        .map_err(|e| anyhow!("spawn_blocking join error: {}", e))?
    }

    /// Build a live `ArtifactTrustPolicy` from the durable key registry (only non-revoked
    /// `PrincipalKind::ArtifactSigner` keys with their explicit `ArtifactSignerScope`).
    pub async fn build_artifact_trust_policy(
        &self,
        allowed_registries: Vec<String>,
        require_signature: bool,
        allow_any_registry_dev: bool,
    ) -> Result<crate::artifact::ArtifactTrustPolicy> {
        let keys = self.list_keys().await?;
        let crypto_policy = self.read_crypto_policy().await.unwrap_or_default();
        let mut trusted_signer_pubkeys = BTreeMap::new();
        let mut scoped_signers = BTreeMap::new();
        for k in keys {
            if k.principal_kind != PrincipalKind::ArtifactSigner {
                continue;
            }
            let policy_allowed = crypto_policy.profile.allows_signature(k.sig_alg);
            let revoked = k.status == KeyLifecycleStatus::Revoked || !policy_allowed;
            if !revoked {
                trusted_signer_pubkeys.insert(k.key_id.clone(), k.pubkey_b64.clone());
            }
            scoped_signers.insert(
                k.key_id.clone(),
                crate::artifact::ScopedArtifactSigner {
                    pubkey_b64: k.pubkey_b64,
                    sig_alg: k.sig_alg,
                    scope: k.artifact_scope.unwrap_or_default(),
                    revoked,
                },
            );
        }
        Ok(crate::artifact::ArtifactTrustPolicy {
            allowed_registries,
            allow_any_registry_dev,
            require_signature,
            trusted_signer_pubkeys,
            scoped_signers,
            max_manifest_bytes: crate::artifact::DEFAULT_MAX_MANIFEST_BYTES,
            max_blob_bytes: crate::artifact::DEFAULT_MAX_BLOB_BYTES,
        })
    }

    /// Verify a signed `/api/v1/*` request against:
    /// 1. Clock skew bounds (`+/- clock_skew_ms`)
    /// 2. Durable key registry (`PrincipalKind::Operator` ONLY, NOT `Revoked`)
    /// 3. Exact Ed25519 signature over `(method, path, query, sha256(body), key_id, timestamp, nonce)`
    /// 4. Durable `redb` replay-protection nonce table (atomic check-and-insert + expired pruning)
    /// 5. Quorum freshness fail-closed gate (for sensitive/mutating operations)
    /// 6. Operator RBAC role (`role.allows(required_role)`)
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_api_request(
        &self,
        headers: &ApiSignatureHeaders,
        method: &str,
        path: &str,
        query: &str,
        body: &[u8],
        required_role: OperatorRole,
        require_fresh_quorum: bool,
    ) -> std::result::Result<VerifiedOperatorPrincipal, ApiAuthError> {
        self.verify_api_request_at(
            headers,
            method,
            path,
            query,
            body,
            required_role,
            require_fresh_quorum,
            now_ms(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn verify_api_request_at(
        &self,
        headers: &ApiSignatureHeaders,
        method: &str,
        path: &str,
        query: &str,
        body: &[u8],
        required_role: OperatorRole,
        require_fresh_quorum: bool,
        current_ms: u64,
    ) -> std::result::Result<VerifiedOperatorPrincipal, ApiAuthError> {
        if headers.key_id.trim().is_empty()
            || headers.nonce.trim().is_empty()
            || headers.nonce.len() > 128
            || headers.signature.trim().is_empty()
        {
            return Err(ApiAuthError::Unauthorized(
                "Missing or malformed Nexus API authentication headers".to_string(),
            ));
        }

        let skew = current_ms.abs_diff(headers.timestamp_ms);
        if skew > self.clock_skew_ms {
            return Err(ApiAuthError::Unauthorized(format!(
                "API request timestamp outside allowed skew ({}ms > {}ms)",
                skew, self.clock_skew_ms
            )));
        }

        let payload = canonical_api_signing_payload_for_alg(
            headers.sig_alg,
            method,
            path,
            query,
            body,
            &headers.key_id,
            headers.timestamp_ms,
            &headers.nonce,
        );

        let db = self.db.clone();
        let key_cache = self.key_cache.clone();
        let headers_cloned = headers.clone();
        let retention_ms = self.replay_retention_ms;
        let should_prune = self
            .nonce_writes_since_prune
            .fetch_add(1, Ordering::Relaxed)
            % 256
            == 255;

        tokio::task::spawn_blocking(
            move || -> std::result::Result<VerifiedOperatorPrincipal, ApiAuthError> {
                let wt = db
                    .begin_write()
                    .map_err(|e| ApiAuthError::Internal(e.to_string()))?;

                let principal = {
                    let meta = wt
                        .open_table(SYS_SECURITY_META)
                        .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
                    let crypto_policy = read_crypto_policy_in_table(&meta)
                        .map_err(|e| ApiAuthError::Internal(e.to_string()))?;

                    // 1. Freshness gate check BEFORE honoring sensitive/mutating calls!
                    if require_fresh_quorum {
                        let fresh: SecurityFreshnessState = match meta
                            .get(META_FRESHNESS_KEY)
                            .map_err(|e| ApiAuthError::Internal(e.to_string()))?
                        {
                            Some(g) => serde_json::from_slice(g.value())
                                .map_err(|e| ApiAuthError::Internal(e.to_string()))?,
                            None => SecurityFreshnessState::default(),
                        };
                        if fresh.enforce_freshness_gate {
                            let age_ms = current_ms.saturating_sub(fresh.last_quorum_contact_ms);
                            if age_ms > fresh.max_stale_ms {
                                return Err(ApiAuthError::StaleAuthorizationState(format!(
                                    "Node authorization state stale ({}ms > {}ms max) — failing closed for sensitive operation",
                                    age_ms, fresh.max_stale_ms
                                )));
                            }
                            if fresh.last_committed_index < fresh.min_required_index {
                                return Err(ApiAuthError::StaleAuthorizationState(format!(
                                    "Node committed security index {} behind required {} — failing closed",
                                    fresh.last_committed_index, fresh.min_required_index
                                )));
                            }
                        }
                    }

                    // 2. Look up principal in durable key registry.
                    let key_table = wt
                        .open_table(SYS_KEY_REGISTRY)
                        .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
                    let entry: KeyRegistryEntry = match key_table
                        .get(headers_cloned.key_id.as_str())
                        .map_err(|e| ApiAuthError::Internal(e.to_string()))?
                    {
                        Some(g) => serde_json::from_slice(g.value())
                            .map_err(|e| ApiAuthError::Internal(e.to_string()))?,
                        None => {
                            return Err(ApiAuthError::Unauthorized(format!(
                                "Unknown key_id '{}'",
                                headers_cloned.key_id
                            )));
                        }
                    };

                    // 3. Enforce strict principal class isolation: ONLY Operator keys may call /api/v1/*!
                    if entry.principal_kind != PrincipalKind::Operator {
                        return Err(ApiAuthError::Unauthorized(format!(
                            "Principal '{}' has class {:?}; only Operator keys may invoke management APIs",
                            entry.key_id, entry.principal_kind
                        )));
                    }

                    // 4. Reject revoked keys immediately.
                    if !entry.is_usable() {
                        return Err(ApiAuthError::Unauthorized(format!(
                            "Operator key '{}' is revoked (reason: {})",
                            entry.key_id,
                            entry.revoked_reason.as_deref().unwrap_or("revoked")
                        )));
                    }

                    // 4b. Anti-downgrade: header algorithm must match registered key algorithm AND satisfy ClusterCryptoPolicy!
                    if headers_cloned.sig_alg != entry.sig_alg {
                        return Err(ApiAuthError::Unauthorized(format!(
                            "Signature algorithm mismatch for key '{}': request declared '{}', registry binds '{}'",
                            entry.key_id,
                            headers_cloned.sig_alg.as_str(),
                            entry.sig_alg.as_str()
                        )));
                    }
                    if !crypto_policy.profile.allows_signature(entry.sig_alg) {
                        return Err(ApiAuthError::Unauthorized(format!(
                            "Operator key '{}' uses '{}' which is disallowed by active cluster crypto profile '{}'",
                            entry.key_id,
                            entry.sig_alg.as_str(),
                            crypto_policy.profile.as_str()
                        )));
                    }

                    // 5. Verify agile signature over canonical request bytes via cached key.
                    if verify_with_cached_key(
                        &key_cache,
                        &entry,
                        &payload,
                        &headers_cloned.signature,
                    )
                    .is_err()
                    {
                        return Err(ApiAuthError::Unauthorized(format!(
                            "Invalid {} signature for operator key '{}'",
                            entry.sig_alg.as_str(),
                            entry.key_id
                        )));
                    }

                    // 6. Durable replay-protection check & atomic nonce insertion in `redb`!
                    let mut nonce_table = wt
                        .open_table(SYS_API_REPLAY_NONCES)
                        .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
                    let nonce_key = format!("{}\0{}", headers_cloned.key_id, headers_cloned.nonce);
                    if nonce_table
                        .get(nonce_key.as_str())
                        .map_err(|e| ApiAuthError::Internal(e.to_string()))?
                        .is_some()
                    {
                        return Err(ApiAuthError::Unauthorized(format!(
                            "Replay detected: nonce '{}' for key '{}' was already consumed",
                            headers_cloned.nonce, headers_cloned.key_id
                        )));
                    }

                    // Prune expired nonces periodically (every 256 writes) to avoid scanning the
                    // replay table on every authenticated GET/POST request.
                    if should_prune {
                        let mut expired_keys: Vec<String> = Vec::new();
                        {
                            let iter = nonce_table
                                .iter()
                                .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
                            for item in iter {
                                let (k, exp) =
                                    item.map_err(|e| ApiAuthError::Internal(e.to_string()))?;
                                if exp.value() <= current_ms {
                                    expired_keys.push(k.value().to_string());
                                    if expired_keys.len() >= 128 {
                                        break;
                                    }
                                }
                            }
                        }
                        for ek in expired_keys {
                            let _ = nonce_table.remove(ek.as_str());
                        }
                    }

                    let expires_at = current_ms.saturating_add(retention_ms);
                    nonce_table
                        .insert(nonce_key.as_str(), expires_at)
                        .map_err(|e| ApiAuthError::Internal(e.to_string()))?;

                    // 7. Enforce operator RBAC role AFTER authentication & replay commit.
                    let role = entry.operator_role.ok_or_else(|| {
                        ApiAuthError::Forbidden(format!(
                            "Operator key '{}' has no assigned role",
                            entry.key_id
                        ))
                    })?;
                    if !role.allows(required_role) {
                        return Err(ApiAuthError::Forbidden(format!(
                            "Operator '{}' with role '{}' lacks required role '{}'",
                            entry.key_id,
                            role.as_str(),
                            required_role.as_str()
                        )));
                    }

                    VerifiedOperatorPrincipal {
                        key_id: entry.key_id,
                        org_id: entry.org_id,
                        role,
                        pubkey_fingerprint: entry.pubkey_fingerprint,
                    }
                };

                wt.commit()
                    .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
                Ok(principal)
            },
        )
        .await
        .map_err(|e| ApiAuthError::Internal(format!("spawn_blocking join error: {}", e)))?
    }

    /// Verify a signed node-to-node internal HTTP request (`/mesh/v1/*`).
    /// Strictly enforces `PrincipalKind::Node`, rejects `Operator` / `ArtifactSigner` keys,
    /// rejects revoked nodes, verifies Ed25519 signature over canonical request bytes, and
    /// persists the nonce in durable `redb` replay protection.
    pub async fn verify_node_http_request(
        &self,
        headers: &ApiSignatureHeaders,
        method: &str,
        path: &str,
        query: &str,
        body: &[u8],
    ) -> std::result::Result<String, ApiAuthError> {
        let current_ms = now_ms();
        if headers.key_id.trim().is_empty()
            || headers.nonce.trim().is_empty()
            || headers.nonce.len() > 128
            || headers.signature.trim().is_empty()
        {
            return Err(ApiAuthError::Unauthorized(
                "Missing or malformed Nexus node authentication headers".to_string(),
            ));
        }
        let skew = current_ms.abs_diff(headers.timestamp_ms);
        if skew > self.clock_skew_ms {
            return Err(ApiAuthError::Unauthorized(format!(
                "Node HTTP request timestamp outside allowed skew ({}ms > {}ms)",
                skew, self.clock_skew_ms
            )));
        }
        let payload = canonical_api_signing_payload_for_alg(
            headers.sig_alg,
            method,
            path,
            query,
            body,
            &headers.key_id,
            headers.timestamp_ms,
            &headers.nonce,
        );
        let db = self.db.clone();
        let key_cache = self.key_cache.clone();
        let headers_cloned = headers.clone();
        let retention_ms = self.replay_retention_ms;
        tokio::task::spawn_blocking(move || -> std::result::Result<String, ApiAuthError> {
            let wt = db
                .begin_write()
                .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
            let node_key_id = {
                let meta = wt
                    .open_table(SYS_SECURITY_META)
                    .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
                let crypto_policy = read_crypto_policy_in_table(&meta)
                    .map_err(|e| ApiAuthError::Internal(e.to_string()))?;

                let key_table = wt
                    .open_table(SYS_KEY_REGISTRY)
                    .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
                let entry: KeyRegistryEntry = match key_table
                    .get(headers_cloned.key_id.as_str())
                    .map_err(|e| ApiAuthError::Internal(e.to_string()))?
                {
                    Some(g) => serde_json::from_slice(g.value())
                        .map_err(|e| ApiAuthError::Internal(e.to_string()))?,
                    None => {
                        return Err(ApiAuthError::Unauthorized(format!(
                            "Unknown node key_id '{}'",
                            headers_cloned.key_id
                        )));
                    }
                };
                if entry.principal_kind != PrincipalKind::Node {
                    return Err(ApiAuthError::Unauthorized(format!(
                        "Principal '{}' has class {:?}; only Node keys may invoke /mesh/v1/* endpoints",
                        entry.key_id, entry.principal_kind
                    )));
                }
                if !entry.is_usable() {
                    return Err(ApiAuthError::Unauthorized(format!(
                        "Node key '{}' is revoked",
                        entry.key_id
                    )));
                }
                if headers_cloned.sig_alg != entry.sig_alg {
                    return Err(ApiAuthError::Unauthorized(format!(
                        "Node key '{}' algorithm mismatch: request '{}', registry '{}'",
                        entry.key_id,
                        headers_cloned.sig_alg.as_str(),
                        entry.sig_alg.as_str()
                    )));
                }
                if !crypto_policy.profile.allows_signature(entry.sig_alg) {
                    return Err(ApiAuthError::Unauthorized(format!(
                        "Node key '{}' uses '{}' disallowed by active cluster crypto profile '{}'",
                        entry.key_id,
                        entry.sig_alg.as_str(),
                        crypto_policy.profile.as_str()
                    )));
                }
                if verify_with_cached_key(
                    &key_cache,
                    &entry,
                    &payload,
                    &headers_cloned.signature,
                )
                .is_err()
                {
                    return Err(ApiAuthError::Unauthorized(format!(
                        "Invalid {} signature for node '{}'",
                        entry.sig_alg.as_str(),
                        entry.key_id
                    )));
                }
                let mut nonce_table = wt
                    .open_table(SYS_API_REPLAY_NONCES)
                    .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
                let nonce_key = format!("node:{}\0{}", headers_cloned.key_id, headers_cloned.nonce);
                if nonce_table
                    .get(nonce_key.as_str())
                    .map_err(|e| ApiAuthError::Internal(e.to_string()))?
                    .is_some()
                {
                    return Err(ApiAuthError::Unauthorized(format!(
                        "Node request replay detected for key '{}'",
                        headers_cloned.key_id
                    )));
                }
                nonce_table
                    .insert(nonce_key.as_str(), current_ms.saturating_add(retention_ms))
                    .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
                entry.key_id
            };
            wt.commit()
                .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
            Ok(node_key_id)
        })
        .await
        .map_err(|e| ApiAuthError::Internal(format!("spawn_blocking join error: {}", e)))?
    }

    /// Verify a framed fabric RPC (`CapacityRpc` / `WorkloadRpc`) strictly against the committed
    /// `SYS_KEY_REGISTRY`:
    /// - Rejects any unknown or non-`Node` principal.
    /// - Rejects any `Revoked` node immediately (even if it was in bootstrap `cluster.json`!).
    /// - Supports planned node-key rotation by checking the node's usable (`Active` or `Rotating`)
    ///   key(s) matching `node_id` or rotated-from `node_id`.
    pub async fn verify_committed_node_rpc_signer(
        &self,
        claimed_node_id: &str,
        payload: &[u8],
        signature_b64: &str,
    ) -> std::result::Result<KeyRegistryEntry, ApiAuthError> {
        let db = self.db.clone();
        let nid = claimed_node_id.to_string();
        let payload_vec = payload.to_vec();
        let sig = signature_b64.to_string();
        tokio::task::spawn_blocking(move || -> std::result::Result<KeyRegistryEntry, ApiAuthError> {
            let rt = db
                .begin_read()
                .map_err(|e| ApiAuthError::Internal(e.to_string()))?;
            let kt = rt
                .open_table(SYS_KEY_REGISTRY)
                .map_err(|e| ApiAuthError::Internal(e.to_string()))?;

            // Collect candidate entries: exact key_id match OR rotated Node keys bound to the
            // same raft_node_id / base node_id prefix.
            let mut exact_entry: Option<KeyRegistryEntry> = None;
            let mut all_node_entries: Vec<KeyRegistryEntry> = Vec::new();
            for item in kt.iter().map_err(|e| ApiAuthError::Internal(e.to_string()))? {
                let (_, v) = item.map_err(|e| ApiAuthError::Internal(e.to_string()))?;
                let e: KeyRegistryEntry = serde_json::from_slice(v.value())
                    .map_err(|err| ApiAuthError::Internal(err.to_string()))?;
                if e.key_id == nid {
                    exact_entry = Some(e.clone());
                }
                if e.principal_kind == PrincipalKind::Node {
                    all_node_entries.push(e);
                }
            }

            let Some(primary) = exact_entry else {
                return Err(ApiAuthError::Unauthorized(format!(
                    "Node '{}' is not enrolled in committed key registry",
                    nid
                )));
            };
            if primary.principal_kind != PrincipalKind::Node {
                return Err(ApiAuthError::Unauthorized(format!(
                    "Principal '{}' is {:?}, not PrincipalKind::Node",
                    nid, primary.principal_kind
                )));
            }

            // Build candidate usable keys for this node (primary if usable + any usable replacement
            // key sharing the same `raft_node_id`).
            let mut candidates: Vec<KeyRegistryEntry> = Vec::new();
            if primary.is_usable() {
                candidates.push(primary.clone());
            }
            if let Some(rnid) = primary.raft_node_id {
                for e in all_node_entries {
                    if e.key_id != primary.key_id && e.raft_node_id == Some(rnid) && e.is_usable() {
                        candidates.push(e);
                    }
                }
            }

            if candidates.is_empty() {
                return Err(ApiAuthError::Unauthorized(format!(
                    "Node '{}' is REVOKED in committed key registry (reason: {})",
                    nid,
                    primary.revoked_reason.as_deref().unwrap_or("revoked")
                )));
            }

            for cand in candidates {
                if crypto::verify_message(cand.sig_alg, &cand.pubkey_b64, &payload_vec, &sig)
                    .is_ok()
                {
                    return Ok(cand);
                }
            }
            Err(ApiAuthError::Unauthorized(format!(
                "Invalid or revoked signature for node '{}'",
                nid
            )))
        })
        .await
        .map_err(|e| ApiAuthError::Internal(format!("spawn_blocking join error: {}", e)))?
    }
}
