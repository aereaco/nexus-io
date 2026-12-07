//! Nexus-IO OCI 1.1 Artifact Manager & Verified CAS Bridge (ADR-003).
//!
//! Architectural boundary:
//! - **OCI** standardizes how Nexus packages, identifies, transports, and discovers artifacts
//!   (WASM components, OCI container images, VM disks, configuration bundles, Nexus deployments).
//! - **Nexus** standardizes what those artifacts mean, how they are verified against IAM trust,
//!   how they are deduplicated and retained in verified BLAKE3 CAS, and how execution backends
//!   consume them.
//!
//! Digest boundary:
//! - External OCI interoperability uses `sha256:<hex>` (with `blake3:<hex>` also supported).
//! - Internal CAS content addressing uses verified BLAKE3 CIDs (`CasStore`).
//! - Every ingested blob is dual-hashed in a single streaming pass so `sha256 <-> blake3`
//!   mappings are cryptographically verified before publication.

#[cfg(feature = "runtime-oci")]
pub mod registry;

use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::storage::CasStore;

/// Dedicated CAS bucket for OCI artifacts, manifests, configs, layers, and VM disks.
pub const ARTIFACTS_BUCKET: &str = "nexus-artifacts";
pub const ARTIFACT_BLOBS_PREFIX: &str = "blobs/";
pub const ARTIFACT_RECORDS_PREFIX: &str = "records/";
pub const ARTIFACT_CATALOG_KEY: &str = "catalog/index.json";

/// Standard OCI 1.1 media types.
pub const OCI_IMAGE_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_IMAGE_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
pub const OCI_EMPTY_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";
pub const OCI_IMAGE_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
pub const OCI_IMAGE_LAYER_TAR_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const OCI_IMAGE_LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";
pub const DOCKER_MANIFEST_V2_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.v2+json";
pub const DOCKER_MANIFEST_LIST_V2_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.list.v2+json";

/// Nexus-IO typed OCI 1.1 `artifactType` values (reusable across all execution backends).
pub const NEXUS_WASM_ARTIFACT_TYPE: &str = "application/vnd.nexus.wasm.component.v1";
pub const NEXUS_CONTAINER_ARTIFACT_TYPE: &str = "application/vnd.nexus.container.image.v1";
pub const NEXUS_VM_DISK_ARTIFACT_TYPE: &str = "application/vnd.nexus.vm.disk.v1";
pub const NEXUS_CONFIG_ARTIFACT_TYPE: &str = "application/vnd.nexus.config.v1+json";
pub const NEXUS_DEPLOYMENT_ARTIFACT_TYPE: &str = "application/vnd.nexus.deployment.v1+json";

pub const NEXUS_WASM_LAYER_MEDIA_TYPE: &str = "application/vnd.wasm.content.layer.v1+wasm";
pub const NEXUS_VM_DISK_RAW_MEDIA_TYPE: &str = "application/vnd.nexus.vm.disk.v1.raw";
pub const NEXUS_VM_DISK_QCOW2_MEDIA_TYPE: &str = "application/vnd.nexus.vm.disk.v1.qcow2";
pub const NEXUS_VM_KERNEL_MEDIA_TYPE: &str = "application/vnd.nexus.vm.kernel.v1";
pub const NEXUS_VM_INITRD_MEDIA_TYPE: &str = "application/vnd.nexus.vm.initrd.v1";

pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
const STREAM_CHUNK_SIZE: usize = 64 * 1024; // 64 KiB
const MAX_CATALOG_CAS_RETRIES: usize = 8;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// =============================================================================
// 1. Digest Abstraction (SHA-256 <-> BLAKE3 Boundary)
// =============================================================================

/// Supported cryptographic digest algorithms at the OCI/CAS boundary (ADR-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DigestAlgorithm {
    Sha256,
    Blake3,
}

impl DigestAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }
}

/// Algorithm-qualified content digest (`sha256:<64-hex>` or `blake3:<64-hex>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ArtifactDigest {
    pub algorithm: DigestAlgorithm,
    pub value: String,
}

impl ArtifactDigest {
    pub fn sha256(hex_value: impl Into<String>) -> Result<Self> {
        let v = hex_value.into().to_ascii_lowercase();
        validate_hex_64(&v, "sha256")?;
        Ok(Self {
            algorithm: DigestAlgorithm::Sha256,
            value: v,
        })
    }

    pub fn blake3(hex_value: impl Into<String>) -> Result<Self> {
        let v = hex_value.into().to_ascii_lowercase();
        validate_hex_64(&v, "blake3")?;
        Ok(Self {
            algorithm: DigestAlgorithm::Blake3,
            value: v,
        })
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (alg, hex_part) = trimmed
            .split_once(':')
            .ok_or_else(|| anyhow!("Invalid digest '{}': expected '<alg>:<hex>'", raw))?;
        match alg.to_ascii_lowercase().as_str() {
            "sha256" => Self::sha256(hex_part),
            "blake3" => Self::blake3(hex_part),
            other => anyhow::bail!("Unsupported digest algorithm '{}'", other),
        }
    }

    pub fn compute_bytes(algorithm: DigestAlgorithm, data: &[u8]) -> Self {
        match algorithm {
            DigestAlgorithm::Sha256 => {
                let mut h = Sha256::new();
                h.update(data);
                Self {
                    algorithm: DigestAlgorithm::Sha256,
                    value: hex::encode(h.finalize()),
                }
            }
            DigestAlgorithm::Blake3 => Self {
                algorithm: DigestAlgorithm::Blake3,
                value: blake3::hash(data).to_hex().to_string(),
            },
        }
    }
}

impl fmt::Display for ArtifactDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm.as_str(), self.value)
    }
}

fn validate_hex_64(value: &str, alg: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        anyhow::bail!(
            "Invalid {} digest '{}': expected exactly 64 hex characters",
            alg,
            value
        );
    }
    Ok(())
}

/// Cryptographically verified bidirectional digest pair linking an external OCI SHA-256 digest
/// to an internal Nexus CAS BLAKE3 CID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualDigest {
    pub sha256: String,
    pub blake3: String,
    pub size: u64,
}

impl DualDigest {
    pub fn compute_bytes(data: &[u8]) -> Self {
        let mut s = Sha256::new();
        s.update(data);
        let sha256 = hex::encode(s.finalize());
        let blake3 = blake3::hash(data).to_hex().to_string();
        Self {
            sha256,
            blake3,
            size: data.len() as u64,
        }
    }

    pub fn oci_digest(&self) -> ArtifactDigest {
        ArtifactDigest {
            algorithm: DigestAlgorithm::Sha256,
            value: self.sha256.clone(),
        }
    }

    pub fn cas_digest(&self) -> ArtifactDigest {
        ArtifactDigest {
            algorithm: DigestAlgorithm::Blake3,
            value: self.blake3.clone(),
        }
    }

    pub fn matches(&self, digest: &ArtifactDigest) -> bool {
        match digest.algorithm {
            DigestAlgorithm::Sha256 => self.sha256.eq_ignore_ascii_case(&digest.value),
            DigestAlgorithm::Blake3 => self.blake3.eq_ignore_ascii_case(&digest.value),
        }
    }
}

// =============================================================================
// 2. OCI 1.1 Manifest, Index & Descriptor Types
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciPlatform {
    pub architecture: String,
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

impl OciPlatform {
    pub fn current_host() -> Self {
        let os = match std::env::consts::OS {
            "macos" => "darwin",
            other => other,
        }
        .to_string();
        let architecture = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        }
        .to_string();
        Self {
            architecture,
            os,
            variant: None,
        }
    }
}

/// OCI 1.1 Content Descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciDescriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urls: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<OciPlatform>,
}

/// OCI 1.1 Image / Artifact Manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciImageManifest {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    pub config: OciDescriptor,
    #[serde(default)]
    pub layers: Vec<OciDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<OciDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

/// OCI 1.1 Image Index (multi-platform / multi-artifact index).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciImageIndex {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    #[serde(default)]
    pub manifests: Vec<OciDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<OciDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

/// Semantic Nexus classification derived from OCI 1.1 `artifactType`, config, and layer media types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    WasmComponent,
    ContainerImage,
    VmDisk,
    Config,
    Deployment,
    Generic,
}

impl ArtifactKind {
    pub fn classify(manifest: &OciImageManifest) -> Self {
        if let Some(at) = manifest.artifact_type.as_deref() {
            match at {
                NEXUS_WASM_ARTIFACT_TYPE => return Self::WasmComponent,
                NEXUS_CONTAINER_ARTIFACT_TYPE => return Self::ContainerImage,
                NEXUS_VM_DISK_ARTIFACT_TYPE => return Self::VmDisk,
                NEXUS_CONFIG_ARTIFACT_TYPE => return Self::Config,
                NEXUS_DEPLOYMENT_ARTIFACT_TYPE => return Self::Deployment,
                _ => {}
            }
        }
        if manifest.config.media_type == OCI_IMAGE_CONFIG_MEDIA_TYPE
            || manifest
                .config
                .media_type
                .starts_with("application/vnd.docker.container.image.")
        {
            return Self::ContainerImage;
        }
        for l in &manifest.layers {
            if l.media_type == NEXUS_WASM_LAYER_MEDIA_TYPE || l.media_type == "application/wasm" {
                return Self::WasmComponent;
            }
            if l.media_type == NEXUS_VM_DISK_RAW_MEDIA_TYPE
                || l.media_type == NEXUS_VM_DISK_QCOW2_MEDIA_TYPE
                || l.media_type == NEXUS_VM_KERNEL_MEDIA_TYPE
            {
                return Self::VmDisk;
            }
            if l.media_type == OCI_IMAGE_LAYER_TAR_GZIP || l.media_type == OCI_IMAGE_LAYER_TAR {
                return Self::ContainerImage;
            }
        }
        Self::Generic
    }
}

// =============================================================================
// 3. IAM Provenance Signature & Trust Policy
// =============================================================================

/// Agile provenance signature envelope (Ed25519, LAMPS Composite ML-DSA-65+Ed25519, ML-DSA-65/87)
/// verified against Nexus IAM / operator trust roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSignatureEnvelope {
    pub key_id: String,
    pub org_id: String,
    #[serde(default)]
    pub sig_alg: crate::security::SignatureAlgorithm,
    pub signer_pubkey_hex: String,
    /// Canonical OCI manifest digest (`sha256:<hex>` or `blake3:<hex>`).
    pub manifest_digest: String,
    pub signed_at_ms: u64,
    pub signature_hex: String,
}

impl ArtifactSignatureEnvelope {
    pub fn canonical_payload(
        manifest_digest: &str,
        org_id: &str,
        key_id: &str,
        signed_at_ms: u64,
    ) -> Vec<u8> {
        format!(
            "NEXUS-ARTIFACT-SIG-v1\n{}\n{}\n{}\n{}",
            manifest_digest, org_id, key_id, signed_at_ms
        )
        .into_bytes()
    }

    pub fn canonical_payload_for_alg(
        sig_alg: crate::security::SignatureAlgorithm,
        manifest_digest: &str,
        org_id: &str,
        key_id: &str,
        signed_at_ms: u64,
    ) -> Vec<u8> {
        if sig_alg == crate::security::SignatureAlgorithm::Ed25519 {
            return Self::canonical_payload(manifest_digest, org_id, key_id, signed_at_ms);
        }
        format!(
            "NEXUS-ARTIFACT-SIG-v2\n{}\n{}\n{}\n{}\n{}",
            sig_alg.as_str(),
            manifest_digest,
            org_id,
            key_id,
            signed_at_ms
        )
        .into_bytes()
    }

    pub fn sign(
        key_id: impl Into<String>,
        org_id: impl Into<String>,
        signer_pubkey_hex: impl Into<String>,
        signer_privkey_hex: &str,
        manifest_digest: &ArtifactDigest,
    ) -> Result<Self> {
        Self::sign_with_alg(
            crate::security::SignatureAlgorithm::Ed25519,
            key_id,
            org_id,
            signer_pubkey_hex,
            signer_privkey_hex,
            manifest_digest,
        )
    }

    pub fn sign_with_alg(
        sig_alg: crate::security::SignatureAlgorithm,
        key_id: impl Into<String>,
        org_id: impl Into<String>,
        signer_pubkey_hex: impl Into<String>,
        signer_privkey_hex: &str,
        manifest_digest: &ArtifactDigest,
    ) -> Result<Self> {
        let key_id = key_id.into();
        let org_id = org_id.into();
        let signer_pubkey_hex = signer_pubkey_hex.into();
        let digest_str = manifest_digest.to_string();
        let signed_at_ms = now_ms();
        let payload = Self::canonical_payload_for_alg(
            sig_alg,
            &digest_str,
            &org_id,
            &key_id,
            signed_at_ms,
        );
        let signature_hex =
            crate::security::crypto::sign_message(sig_alg, signer_privkey_hex, &payload)
                .map_err(|e| anyhow!("Failed to sign artifact provenance envelope: {}", e))?;
        Ok(Self {
            key_id,
            org_id,
            sig_alg,
            signer_pubkey_hex,
            manifest_digest: digest_str,
            signed_at_ms,
            signature_hex,
        })
    }

    pub fn verify_against(
        &self,
        expected_manifest: &DualDigest,
        trusted_pubkeys: &BTreeMap<String, String>,
    ) -> Result<()> {
        let parsed = ArtifactDigest::parse(&self.manifest_digest)?;
        if !expected_manifest.matches(&parsed) {
            anyhow::bail!(
                "Artifact provenance digest mismatch: signature binds '{}', manifest is sha256:{} / blake3:{}",
                self.manifest_digest,
                expected_manifest.sha256,
                expected_manifest.blake3
            );
        }
        let trusted_pk = trusted_pubkeys.get(&self.key_id).ok_or_else(|| {
            anyhow!(
                "Artifact signer key_id '{}' is not in trusted IAM signer registry",
                self.key_id
            )
        })?;
        if !trusted_pk.eq_ignore_ascii_case(&self.signer_pubkey_hex) {
            anyhow::bail!(
                "Artifact signer pubkey mismatch for key_id '{}'",
                self.key_id
            );
        }
        let payload = Self::canonical_payload_for_alg(
            self.sig_alg,
            &self.manifest_digest,
            &self.org_id,
            &self.key_id,
            self.signed_at_ms,
        );
        crate::security::crypto::verify_message(
            self.sig_alg,
            trusted_pk,
            &payload,
            &self.signature_hex,
        )
        .map_err(|e| {
            anyhow!(
                "Artifact {} provenance signature invalid: {}",
                self.sig_alg.as_str(),
                e
            )
        })?;
        Ok(())
    }
}

/// Scoped artifact provenance signer bound to explicit `(allowed_orgs, allowed_artifact_types)`,
/// agile signature algorithm, and revocation status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedArtifactSigner {
    pub pubkey_b64: String,
    #[serde(default)]
    pub sig_alg: crate::security::SignatureAlgorithm,
    pub scope: crate::security::ArtifactSignerScope,
    #[serde(default)]
    pub revoked: bool,
}

/// Registry and provenance trust policy enforced by `ArtifactManager`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactTrustPolicy {
    /// Allowed registry hostnames (`host` or `host:port`). Empty list fails closed unless `allow_any_registry_dev == true`.
    pub allowed_registries: Vec<String>,
    /// Development-only override permitting arbitrary HTTPS/loopback registries. Defaults to `false`.
    pub allow_any_registry_dev: bool,
    /// When `true`, every ingested/published artifact must carry a valid `ArtifactSignatureEnvelope`
    /// signed by a trusted (and in-scope, non-revoked) signer key.
    pub require_signature: bool,
    /// Trusted IAM signer keys (`key_id -> Ed25519 pubkey`).
    pub trusted_signer_pubkeys: BTreeMap<String, String>,
    /// Workstream A scoped & revocable artifact signers (`key_id -> ScopedArtifactSigner`).
    /// When non-empty, every provenance verification enforces revocation AND `(org_id, artifact_type)` scope!
    #[serde(default)]
    pub scoped_signers: BTreeMap<String, ScopedArtifactSigner>,
    pub max_manifest_bytes: u64,
    pub max_blob_bytes: u64,
}

impl Default for ArtifactTrustPolicy {
    fn default() -> Self {
        Self {
            allowed_registries: vec!["ghcr.io".to_string()],
            allow_any_registry_dev: false,
            require_signature: false,
            trusted_signer_pubkeys: BTreeMap::new(),
            scoped_signers: BTreeMap::new(),
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
        }
    }
}

impl ArtifactTrustPolicy {
    pub fn check_registry_allowed(&self, registry: &str) -> Result<()> {
        if self.allow_any_registry_dev {
            return Ok(());
        }
        let norm = registry.trim().to_ascii_lowercase();
        if self
            .allowed_registries
            .iter()
            .any(|a| a.trim().to_ascii_lowercase() == norm)
        {
            return Ok(());
        }
        anyhow::bail!(
            "Registry '{}' is denied by ArtifactTrustPolicy (allowlist: {:?})",
            registry,
            self.allowed_registries
        );
    }

    pub fn verify_provenance(
        &self,
        manifest_digest: &DualDigest,
        provenance: Option<&ArtifactSignatureEnvelope>,
    ) -> Result<()> {
        self.verify_provenance_scoped(manifest_digest, None, provenance)
    }

    pub fn verify_provenance_scoped(
        &self,
        manifest_digest: &DualDigest,
        artifact_type: Option<&str>,
        provenance: Option<&ArtifactSignatureEnvelope>,
    ) -> Result<()> {
        match provenance {
            Some(env) => {
                if !self.scoped_signers.is_empty() {
                    let signer = self.scoped_signers.get(&env.key_id).ok_or_else(|| {
                        anyhow!(
                            "Artifact signer key_id '{}' is not enrolled in scoped signer policy",
                            env.key_id
                        )
                    })?;
                    if signer.revoked {
                        anyhow::bail!(
                            "Artifact signer key_id '{}' is REVOKED or disallowed by active crypto policy and cannot verify artifacts",
                            env.key_id
                        );
                    }
                    if env.sig_alg != signer.sig_alg {
                        anyhow::bail!(
                            "Artifact signer '{}' algorithm mismatch: envelope declares '{}', registry binds '{}'",
                            env.key_id,
                            env.sig_alg.as_str(),
                            signer.sig_alg.as_str()
                        );
                    }
                    if !signer.scope.allows(&env.org_id, artifact_type) {
                        anyhow::bail!(
                            "Artifact signer '{}' is NOT authorized for org '{}' and artifact_type '{:?}'",
                            env.key_id,
                            env.org_id,
                            artifact_type
                        );
                    }
                    let mut single = BTreeMap::new();
                    single.insert(env.key_id.clone(), signer.pubkey_b64.clone());
                    return env.verify_against(manifest_digest, &single);
                }
                env.verify_against(manifest_digest, &self.trusted_signer_pubkeys)
            }
            None if self.require_signature => {
                anyhow::bail!(
                    "Artifact '{}' rejected: ArtifactTrustPolicy requires a verified IAM signature",
                    manifest_digest.oci_digest()
                )
            }
            None => Ok(()),
        }
    }
}

// =============================================================================
// 4. Durable Artifact Metadata & Catalog Index
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedLayerRecord {
    pub media_type: String,
    pub digest: DualDigest,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// Durable Nexus record for an ingested/published OCI 1.1 artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub kind: ArtifactKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    pub manifest_digest: DualDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_digest: Option<DualDigest>,
    pub config_media_type: String,
    pub layers: Vec<VerifiedLayerRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ArtifactSignatureEnvelope>,
    pub ingested_at_ms: u64,
}

impl ArtifactRecord {
    /// All distinct internal BLAKE3 CAS CIDs owned by this artifact (manifest + config + all layers).
    pub fn all_cas_cids(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        set.insert(self.manifest_digest.blake3.clone());
        if let Some(cfg) = &self.config_digest {
            set.insert(cfg.blake3.clone());
        }
        for layer in &self.layers {
            set.insert(layer.digest.blake3.clone());
        }
        set.into_iter().collect()
    }
}

/// Durable index stored in `CasStore` mapping:
/// - `sha256 -> blake3` for O(1) cross-digest lookup & layer deduplication
/// - `reference -> manifest_blake3` for tag/ref resolution
/// - `manifest_blake3 -> record_key`
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArtifactCatalog {
    pub version: u64,
    /// `sha256_hex -> DualDigest` (every ingested blob: manifests, configs, layers).
    pub sha256_to_dual: BTreeMap<String, DualDigest>,
    /// `blake3_hex -> DualDigest`
    pub blake3_to_dual: BTreeMap<String, DualDigest>,
    /// `reference -> manifest_blake3_hex`
    pub references: BTreeMap<String, String>,
    /// `manifest_sha256_hex -> manifest_blake3_hex`
    pub manifests_by_sha256: BTreeMap<String, String>,
    /// `manifest_blake3_hex -> ArtifactRecord` summary pointer (`records/<blake3>.json`)
    pub manifest_records: BTreeSet<String>,
}

/// Input layer for `ArtifactManager::publish_artifact`.
pub struct PublishLayerInput {
    pub media_type: String,
    pub data: Bytes,
    pub annotations: BTreeMap<String, String>,
}

/// Report returned from streaming blob ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestBlobReport {
    pub digest: DualDigest,
    pub deduplicated: bool,
}

// =============================================================================
// 5. ArtifactManager Implementation
// =============================================================================

/// Authoritative OCI 1.1 Artifact Manager backed by `CasStore`.
#[derive(Clone)]
pub struct ArtifactManager {
    cas: CasStore,
    policy: ArtifactTrustPolicy,
}

impl ArtifactManager {
    pub fn new(cas: CasStore, policy: ArtifactTrustPolicy) -> Self {
        Self { cas, policy }
    }

    pub fn cas(&self) -> &CasStore {
        &self.cas
    }

    pub fn policy(&self) -> &ArtifactTrustPolicy {
        &self.policy
    }

    pub fn with_policy(&self, policy: ArtifactTrustPolicy) -> Self {
        Self {
            cas: self.cas.clone(),
            policy,
        }
    }

    /// Stream-ingest a blob from any `AsyncRead`, computing BOTH SHA-256 and BLAKE3 in a single
    /// pass, enforcing `max_bytes`, verifying `expected_digest` (if provided), deduplicating
    /// against already-stored CAS blobs, and updating the durable digest index.
    pub async fn ingest_blob_stream<R: AsyncRead + Unpin>(
        &self,
        mut reader: R,
        expected_digest: Option<&ArtifactDigest>,
        max_bytes: Option<u64>,
    ) -> Result<IngestBlobReport> {
        let limit = max_bytes.unwrap_or(self.policy.max_blob_bytes);
        let mut sha256_hasher = Sha256::new();
        let mut blake3_hasher = blake3::Hasher::new();
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; STREAM_CHUNK_SIZE];
        let mut total: u64 = 0;

        loop {
            let n = reader
                .read(&mut chunk)
                .await
                .context("Failed reading artifact blob stream")?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > limit {
                anyhow::bail!(
                    "Artifact blob exceeds maximum allowed size ({} > {} bytes)",
                    total,
                    limit
                );
            }
            let slice = &chunk[..n];
            sha256_hasher.update(slice);
            blake3_hasher.update(slice);
            buf.extend_from_slice(slice);
        }

        let dual = DualDigest {
            sha256: hex::encode(sha256_hasher.finalize()),
            blake3: blake3_hasher.finalize().to_hex().to_string(),
            size: total,
        };

        if let Some(exp) = expected_digest {
            if !dual.matches(exp) {
                anyhow::bail!(
                    "Artifact blob digest verification failed: expected {}, got sha256:{} / blake3:{}",
                    exp,
                    dual.sha256,
                    dual.blake3
                );
            }
        }

        // Layer deduplication: check if verified blob already exists in CAS.
        let deduplicated = self
            .cas
            .get_verified_blob(ARTIFACTS_BUCKET, ARTIFACT_BLOBS_PREFIX, &dual.blake3)
            .await
            .is_ok();

        if !deduplicated {
            let stored_cid = self
                .cas
                .put_verified_blob(ARTIFACTS_BUCKET, ARTIFACT_BLOBS_PREFIX, Bytes::from(buf))
                .await?;
            if stored_cid != dual.blake3 {
                anyhow::bail!(
                    "CAS BLAKE3 mismatch on store: computed {}, stored {}",
                    dual.blake3,
                    stored_cid
                );
            }
        }

        self.record_blob_digest(&dual).await?;
        Ok(IngestBlobReport {
            digest: dual,
            deduplicated,
        })
    }

    /// Resolve either a `sha256:<hex>` or `blake3:<hex>` digest to its verified `DualDigest`.
    pub async fn resolve_digest(&self, digest: &ArtifactDigest) -> Result<Option<DualDigest>> {
        let catalog = self.read_catalog().await?;
        let found = match digest.algorithm {
            DigestAlgorithm::Sha256 => catalog.sha256_to_dual.get(&digest.value).cloned(),
            DigestAlgorithm::Blake3 => catalog.blake3_to_dual.get(&digest.value).cloned(),
        };
        Ok(found)
    }

    /// Retrieve a verified blob by `sha256:<hex>` OR `blake3:<hex>` digest.
    /// Re-verifies BLAKE3 on read (and SHA-256 when requested by SHA-256).
    pub async fn get_verified_blob_bytes(&self, digest: &ArtifactDigest) -> Result<Bytes> {
        let blake3_cid = match digest.algorithm {
            DigestAlgorithm::Blake3 => digest.value.clone(),
            DigestAlgorithm::Sha256 => {
                let dual = self
                    .resolve_digest(digest)
                    .await?
                    .ok_or_else(|| anyhow!("Artifact blob '{}' not found in catalog", digest))?;
                dual.blake3
            }
        };
        let bytes = self
            .cas
            .get_verified_blob(ARTIFACTS_BUCKET, ARTIFACT_BLOBS_PREFIX, &blake3_cid)
            .await?;
        if digest.algorithm == DigestAlgorithm::Sha256 {
            let actual = ArtifactDigest::compute_bytes(DigestAlgorithm::Sha256, &bytes);
            if actual != *digest {
                anyhow::bail!(
                    "Artifact SHA-256 verification failed on read: expected {}, got {}",
                    digest,
                    actual
                );
            }
        }
        Ok(bytes)
    }

    /// Stream a verified blob out to any `AsyncWrite` (e.g., staging a VM disk or layer tarball).
    pub async fn read_blob_to_writer<W: AsyncWrite + Unpin>(
        &self,
        digest: &ArtifactDigest,
        mut writer: W,
    ) -> Result<u64> {
        let bytes = self.get_verified_blob_bytes(digest).await?;
        let mut offset = 0usize;
        while offset < bytes.len() {
            let end = (offset + STREAM_CHUNK_SIZE).min(bytes.len());
            writer
                .write_all(&bytes[offset..end])
                .await
                .context("Failed writing artifact blob to output stream")?;
            offset = end;
        }
        writer.flush().await?;
        Ok(bytes.len() as u64)
    }

    /// Compute the exact canonical OCI 1.1 manifest bytes and `DualDigest` offline (without
    /// writing anything to `CasStore`) so external signers can compute & sign the manifest
    /// before uploading.
    pub fn build_canonical_manifest_staged(
        artifact_type: Option<String>,
        config_media_type: &str,
        config_bytes: &[u8],
        layers: &[PublishLayerInput],
        annotations: &BTreeMap<String, String>,
        max_blob_bytes: u64,
        max_manifest_bytes: u64,
    ) -> Result<(OciImageManifest, Vec<u8>, DualDigest, DualDigest, Vec<VerifiedLayerRecord>)> {
        if config_bytes.len() as u64 > max_blob_bytes {
            anyhow::bail!(
                "Artifact config exceeds max_blob_bytes ({} > {})",
                config_bytes.len(),
                max_blob_bytes
            );
        }
        let cfg_dual = DualDigest::compute_bytes(config_bytes);
        let config_desc = OciDescriptor {
            media_type: config_media_type.to_string(),
            digest: cfg_dual.oci_digest().to_string(),
            size: cfg_dual.size,
            urls: None,
            annotations: None,
            data: None,
            artifact_type: None,
            platform: None,
        };

        let mut layer_descs = Vec::with_capacity(layers.len());
        let mut layer_records = Vec::with_capacity(layers.len());
        for layer in layers {
            if layer.data.len() as u64 > max_blob_bytes {
                anyhow::bail!(
                    "Artifact layer exceeds max_blob_bytes ({} > {})",
                    layer.data.len(),
                    max_blob_bytes
                );
            }
            let dual = DualDigest::compute_bytes(&layer.data);
            layer_descs.push(OciDescriptor {
                media_type: layer.media_type.clone(),
                digest: dual.oci_digest().to_string(),
                size: dual.size,
                urls: None,
                annotations: if layer.annotations.is_empty() {
                    None
                } else {
                    Some(layer.annotations.clone())
                },
                data: None,
                artifact_type: None,
                platform: None,
            });
            layer_records.push(VerifiedLayerRecord {
                media_type: layer.media_type.clone(),
                digest: dual,
                annotations: layer.annotations.clone(),
            });
        }

        let manifest = OciImageManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string()),
            artifact_type,
            config: config_desc,
            layers: layer_descs,
            subject: None,
            annotations: if annotations.is_empty() {
                None
            } else {
                Some(annotations.clone())
            },
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        if manifest_bytes.len() as u64 > max_manifest_bytes {
            anyhow::bail!(
                "Canonical OCI manifest exceeds max_manifest_bytes ({} > {})",
                manifest_bytes.len(),
                max_manifest_bytes
            );
        }
        let manifest_dual = DualDigest::compute_bytes(&manifest_bytes);
        Ok((manifest, manifest_bytes, manifest_dual, cfg_dual, layer_records))
    }

    /// Publish a brand-new OCI 1.1 artifact directly into verified CAS, verifying provenance
    /// **BEFORE** writing ANY blob or catalog entry to `CasStore`!
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_artifact(
        &self,
        reference: Option<String>,
        artifact_type: Option<String>,
        config_media_type: String,
        config_bytes: Bytes,
        layers: Vec<PublishLayerInput>,
        annotations: BTreeMap<String, String>,
        provenance_signer: Option<(&str, &str, &str, &str)>, // (key_id, org_id, pubkey_hex, privkey_hex)
    ) -> Result<ArtifactRecord> {
        let (_, _, manifest_dual, _, _) = Self::build_canonical_manifest_staged(
            artifact_type.clone(),
            &config_media_type,
            &config_bytes,
            &layers,
            &annotations,
            self.policy.max_blob_bytes,
            self.policy.max_manifest_bytes,
        )?;
        let provenance = if let Some((key_id, org_id, pk, sk)) = provenance_signer {
            Some(ArtifactSignatureEnvelope::sign(
                key_id,
                org_id,
                pk,
                sk,
                &manifest_dual.oci_digest(),
            )?)
        } else {
            None
        };
        self.publish_artifact_with_envelope(
            reference,
            artifact_type,
            config_media_type,
            config_bytes,
            layers,
            annotations,
            provenance,
        )
        .await
    }

    /// Publish an OCI 1.1 artifact with an externally-supplied `ArtifactSignatureEnvelope`.
    ///
    /// Strict verify-before-store order (Workstream B3):
    /// 1. Validate size bounds & compute canonical manifest + all layer/config digests in staging.
    /// 2. Verify signer identity, revocation status, `(org_id, artifact_type)` scope, and Ed25519
    ///    signature against the canonical manifest digest.
    /// 3. ONLY AFTER verification succeeds: ingest config, layers, manifest, and durable record
    ///    into `CasStore` & `ArtifactCatalog`. Any failure leaves ZERO unverified blobs or catalog entries.
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_artifact_with_envelope(
        &self,
        reference: Option<String>,
        artifact_type: Option<String>,
        config_media_type: String,
        config_bytes: Bytes,
        layers: Vec<PublishLayerInput>,
        annotations: BTreeMap<String, String>,
        provenance: Option<ArtifactSignatureEnvelope>,
    ) -> Result<ArtifactRecord> {
        // 1. Bounded staging + canonical manifest assembly (ZERO writes to CasStore yet!).
        let (manifest, manifest_bytes, manifest_dual, _cfg_dual, layer_records) =
            Self::build_canonical_manifest_staged(
                artifact_type.clone(),
                &config_media_type,
                &config_bytes,
                &layers,
                &annotations,
                self.policy.max_blob_bytes,
                self.policy.max_manifest_bytes,
            )?;

        // 2. Verify provenance BEFORE touching CasStore or ArtifactCatalog!
        self.policy.verify_provenance_scoped(
            &manifest_dual,
            artifact_type.as_deref(),
            provenance.as_ref(),
        )?;

        // 3. Verification succeeded -> commit verified config, layers, manifest, and durable record!
        let cfg_report = self
            .ingest_blob_stream(config_bytes.as_ref(), None, None)
            .await?;
        for layer in layers {
            let _ = self
                .ingest_blob_stream(layer.data.as_ref(), None, None)
                .await?;
        }
        let manifest_rep = self
            .ingest_blob_stream(
                manifest_bytes.as_slice(),
                Some(&manifest_dual.oci_digest()),
                Some(self.policy.max_manifest_bytes),
            )
            .await?;

        let kind = ArtifactKind::classify(&manifest);
        let record = ArtifactRecord {
            reference,
            kind,
            artifact_type,
            manifest_digest: manifest_rep.digest,
            config_digest: Some(cfg_report.digest),
            config_media_type,
            layers: layer_records,
            annotations,
            provenance,
            ingested_at_ms: now_ms(),
        };
        self.persist_artifact_record(&record).await?;
        Ok(record)
    }

    /// Ingest a standard OCI 1.1 Image Layout directory (`oci-layout`, `index.json`,
    /// `blobs/sha256/<hex>`) with full streaming SHA-256 + BLAKE3 verification and provenance checks.
    pub async fn ingest_oci_layout_dir(
        &self,
        layout_dir: &Path,
        reference: Option<String>,
        provenance: Option<ArtifactSignatureEnvelope>,
    ) -> Result<ArtifactRecord> {
        let layout_marker = layout_dir.join("oci-layout");
        if !layout_marker.exists() {
            anyhow::bail!(
                "Not a valid OCI image layout: missing '{}'",
                layout_marker.display()
            );
        }
        let index_bytes = tokio::fs::read(layout_dir.join("index.json"))
            .await
            .context("Failed reading OCI layout index.json")?;
        let index: OciImageIndex = serde_json::from_slice(&index_bytes)
            .context("Failed parsing OCI layout index.json")?;
        let host = OciPlatform::current_host();
        let manifest_desc = select_manifest_from_index(&index, &host)
            .ok_or_else(|| anyhow!("OCI layout index.json contains no usable manifest"))?;
        let expected_manifest_digest = ArtifactDigest::parse(&manifest_desc.digest)?;

        let manifest_path = oci_layout_blob_path(layout_dir, &expected_manifest_digest);
        let manifest_meta = tokio::fs::metadata(&manifest_path)
            .await
            .with_context(|| format!("Missing manifest blob '{}'", manifest_path.display()))?;
        if manifest_meta.len() > self.policy.max_manifest_bytes {
            anyhow::bail!(
                "OCI layout manifest exceeds max_manifest_bytes ({} > {})",
                manifest_meta.len(),
                self.policy.max_manifest_bytes
            );
        }
        let manifest_raw = tokio::fs::read(&manifest_path)
            .await
            .with_context(|| format!("Failed reading manifest blob '{}'", manifest_path.display()))?;
        let manifest_dual = DualDigest::compute_bytes(&manifest_raw);
        if !manifest_dual.matches(&expected_manifest_digest) {
            anyhow::bail!(
                "OCI layout manifest digest mismatch: expected {}, got {}",
                expected_manifest_digest,
                manifest_dual.oci_digest()
            );
        }
        let manifest: OciImageManifest = serde_json::from_slice(&manifest_raw)
            .context("Failed parsing OCI image manifest JSON")?;

        // Verify provenance BEFORE ingesting manifest, config, or layers into CasStore!
        self.policy.verify_provenance_scoped(
            &manifest_dual,
            manifest.artifact_type.as_deref(),
            provenance.as_ref(),
        )?;

        // Stage-all-before-publish: validate config blob AND every layer blob on disk
        // (existence, max_blob_bytes, and exact SHA-256/BLAKE3 digest match) BEFORE writing
        // ANY blob (manifest, config, or layer) into CasStore!
        let cfg_expected = ArtifactDigest::parse(&manifest.config.digest)?;
        let cfg_path = oci_layout_blob_path(layout_dir, &cfg_expected);
        Self::validate_oci_blob_file(&cfg_path, &cfg_expected, self.policy.max_blob_bytes)
            .await
            .with_context(|| format!("Invalid config blob '{}'", cfg_path.display()))?;

        let mut validated_layers = Vec::with_capacity(manifest.layers.len());
        for layer in &manifest.layers {
            let expected = ArtifactDigest::parse(&layer.digest)?;
            let path = oci_layout_blob_path(layout_dir, &expected);
            Self::validate_oci_blob_file(&path, &expected, self.policy.max_blob_bytes)
                .await
                .with_context(|| format!("Invalid layer blob '{}'", path.display()))?;
            validated_layers.push((layer, expected, path));
        }

        // All blobs + manifest + provenance verified -> commit into CasStore.
        let manifest_rep = self
            .ingest_blob_stream(
                manifest_raw.as_slice(),
                Some(&expected_manifest_digest),
                Some(self.policy.max_manifest_bytes),
            )
            .await?;

        let cfg_file = tokio::fs::File::open(&cfg_path)
            .await
            .with_context(|| format!("Missing config blob '{}'", cfg_path.display()))?;
        let cfg_rep = self
            .ingest_blob_stream(cfg_file, Some(&cfg_expected), None)
            .await?;

        let mut layer_records = Vec::with_capacity(validated_layers.len());
        for (layer, expected, path) in validated_layers {
            let file = tokio::fs::File::open(&path)
                .await
                .with_context(|| format!("Missing layer blob '{}'", path.display()))?;
            let rep = self
                .ingest_blob_stream(file, Some(&expected), None)
                .await?;
            layer_records.push(VerifiedLayerRecord {
                media_type: layer.media_type.clone(),
                digest: rep.digest,
                annotations: layer.annotations.clone().unwrap_or_default(),
            });
        }

        let record = ArtifactRecord {
            reference,
            kind: ArtifactKind::classify(&manifest),
            artifact_type: manifest.artifact_type.clone(),
            manifest_digest: manifest_rep.digest,
            config_digest: Some(cfg_rep.digest),
            config_media_type: manifest.config.media_type.clone(),
            layers: layer_records,
            annotations: manifest.annotations.clone().unwrap_or_default(),
            provenance,
            ingested_at_ms: now_ms(),
        };
        self.persist_artifact_record(&record).await?;
        Ok(record)
    }

    async fn validate_oci_blob_file(
        path: &Path,
        expected: &ArtifactDigest,
        max_blob_bytes: u64,
    ) -> Result<DualDigest> {
        let meta = tokio::fs::metadata(path)
            .await
            .with_context(|| format!("Missing OCI blob '{}'", path.display()))?;
        if meta.len() > max_blob_bytes {
            anyhow::bail!(
                "OCI blob '{}' exceeds max_blob_bytes ({} > {})",
                path.display(),
                meta.len(),
                max_blob_bytes
            );
        }
        let mut file = tokio::fs::File::open(path)
            .await
            .with_context(|| format!("Failed opening OCI blob '{}'", path.display()))?;
        let mut sha = Sha256::new();
        let mut b3 = blake3::Hasher::new();
        let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
        let mut total: u64 = 0;
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max_blob_bytes {
                anyhow::bail!(
                    "OCI blob '{}' exceeded max_blob_bytes while streaming ({} > {})",
                    path.display(),
                    total,
                    max_blob_bytes
                );
            }
            sha.update(&buf[..n]);
            b3.update(&buf[..n]);
        }
        let dual = DualDigest {
            sha256: hex::encode(sha.finalize()),
            blake3: b3.finalize().to_hex().to_string(),
            size: total,
        };
        if !dual.matches(expected) {
            anyhow::bail!(
                "OCI blob '{}' digest mismatch: expected {}, got {}",
                path.display(),
                expected,
                dual.oci_digest()
            );
        }
        Ok(dual)
    }

    /// Export a stored artifact back into a standard OCI 1.1 Image Layout directory
    /// (`oci-layout`, `index.json`, `blobs/sha256/<hex>`) for native container/OCI tooling.
    pub async fn export_oci_layout_dir(
        &self,
        artifact_digest: &ArtifactDigest,
        out_dir: &Path,
    ) -> Result<ArtifactRecord> {
        let record = self
            .get_artifact_by_digest(artifact_digest)
            .await?
            .ok_or_else(|| anyhow!("Artifact '{}' not found for export", artifact_digest))?;

        let blobs_sha256 = out_dir.join("blobs").join("sha256");
        tokio::fs::create_dir_all(&blobs_sha256).await?;
        tokio::fs::write(
            out_dir.join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .await?;

        // Export manifest, config, and every layer with verified streaming writes.
        let mut to_export: Vec<&DualDigest> = vec![&record.manifest_digest];
        if let Some(cfg) = &record.config_digest {
            to_export.push(cfg);
        }
        for l in &record.layers {
            to_export.push(&l.digest);
        }
        for dual in to_export {
            let dest = blobs_sha256.join(&dual.sha256);
            let f = tokio::fs::File::create(&dest).await?;
            self.read_blob_to_writer(&dual.oci_digest(), f).await?;
        }

        let index = OciImageIndex {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.to_string()),
            artifact_type: record.artifact_type.clone(),
            manifests: vec![OciDescriptor {
                media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
                digest: record.manifest_digest.oci_digest().to_string(),
                size: record.manifest_digest.size,
                urls: None,
                annotations: if record.annotations.is_empty() {
                    None
                } else {
                    Some(record.annotations.clone())
                },
                data: None,
                artifact_type: record.artifact_type.clone(),
                platform: Some(OciPlatform::current_host()),
            }],
            subject: None,
            annotations: None,
        };
        tokio::fs::write(out_dir.join("index.json"), serde_json::to_vec_pretty(&index)?).await?;
        Ok(record)
    }

    /// Look up a durable `ArtifactRecord` by manifest `sha256:<hex>` or `blake3:<hex>`.
    pub async fn get_artifact_by_digest(
        &self,
        digest: &ArtifactDigest,
    ) -> Result<Option<ArtifactRecord>> {
        let catalog = self.read_catalog().await?;
        let manifest_blake3 = match digest.algorithm {
            DigestAlgorithm::Blake3 => {
                if catalog.manifest_records.contains(&digest.value) {
                    digest.value.clone()
                } else {
                    return Ok(None);
                }
            }
            DigestAlgorithm::Sha256 => match catalog.manifests_by_sha256.get(&digest.value) {
                Some(b3) => b3.clone(),
                None => return Ok(None),
            },
        };
        let key = format!("{}{}.json", ARTIFACT_RECORDS_PREFIX, manifest_blake3);
        Ok(self
            .cas
            .read_manifest::<ArtifactRecord>(ARTIFACTS_BUCKET, &key)
            .await?
            .map(|(rec, _)| rec))
    }

    /// Look up a durable `ArtifactRecord` by reference (e.g., `ghcr.io/aereaco/app:v1`).
    pub async fn get_artifact_by_reference(
        &self,
        reference: &str,
    ) -> Result<Option<ArtifactRecord>> {
        let catalog = self.read_catalog().await?;
        let Some(b3) = catalog.references.get(reference) else {
            return Ok(None);
        };
        self.get_artifact_by_digest(&ArtifactDigest::blake3(b3)?)
            .await
    }

    /// Deployment-aware CAS retention: atomically pin all CAS blobs (manifest + config + layers)
    /// belonging to `artifact_digest` under `deployment_owner_id` in `CasStore`'s 3-state
    /// ownership ledger so GC/reclamation can NEVER remove blobs used by an active deployment.
    pub async fn pin_artifact_for_deployment(
        &self,
        artifact_digest: &ArtifactDigest,
        deployment_owner_id: &str,
    ) -> Result<Vec<String>> {
        let record = self
            .get_artifact_by_digest(artifact_digest)
            .await?
            .ok_or_else(|| anyhow!("Cannot pin unknown artifact '{}'", artifact_digest))?;
        let cids = record.all_cas_cids();
        self.cas
            .acquire_owners_batch(ARTIFACTS_BUCKET, deployment_owner_id, &cids)
            .await?;
        Ok(cids)
    }

    /// Release a deployment's retention pin on an artifact. Any unshared blobs whose owner count
    /// drops to zero are deterministically reclaimed via `CasStore`'s 3-state Drop; shared layers
    /// still pinned by other active deployments remain intact!
    pub async fn unpin_artifact_for_deployment(
        &self,
        artifact_digest: &ArtifactDigest,
        deployment_owner_id: &str,
    ) -> Result<usize> {
        let record = self
            .get_artifact_by_digest(artifact_digest)
            .await?
            .ok_or_else(|| anyhow!("Cannot unpin unknown artifact '{}'", artifact_digest))?;
        let cids = record.all_cas_cids();
        self.cas
            .release_owners_batch(
                ARTIFACTS_BUCKET,
                ARTIFACT_BLOBS_PREFIX,
                deployment_owner_id,
                &cids,
            )
            .await
    }

    pub async fn read_catalog(&self) -> Result<ArtifactCatalog> {
        Ok(self
            .cas
            .read_manifest::<ArtifactCatalog>(ARTIFACTS_BUCKET, ARTIFACT_CATALOG_KEY)
            .await?
            .map(|(c, _)| c)
            .unwrap_or_default())
    }

    async fn record_blob_digest(&self, dual: &DualDigest) -> Result<()> {
        for _ in 0..MAX_CATALOG_CAS_RETRIES {
            let (mut catalog, etag) = match self
                .cas
                .read_manifest::<ArtifactCatalog>(ARTIFACTS_BUCKET, ARTIFACT_CATALOG_KEY)
                .await?
            {
                Some((c, e)) => (c, Some(e)),
                None => (ArtifactCatalog::default(), None),
            };
            if catalog.sha256_to_dual.contains_key(&dual.sha256)
                && catalog.blake3_to_dual.contains_key(&dual.blake3)
            {
                return Ok(());
            }
            catalog.version += 1;
            catalog
                .sha256_to_dual
                .insert(dual.sha256.clone(), dual.clone());
            catalog
                .blake3_to_dual
                .insert(dual.blake3.clone(), dual.clone());
            match self
                .cas
                .commit_manifest_cas(
                    ARTIFACTS_BUCKET,
                    ARTIFACT_CATALOG_KEY,
                    &catalog,
                    etag.as_deref(),
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        anyhow::bail!("CAS contention updating artifact blob catalog")
    }

    async fn persist_artifact_record(&self, record: &ArtifactRecord) -> Result<()> {
        let key = format!(
            "{}{}.json",
            ARTIFACT_RECORDS_PREFIX, record.manifest_digest.blake3
        );
        // Write individual artifact record (idempotent overwrite via current etag if present).
        for _ in 0..MAX_CATALOG_CAS_RETRIES {
            let etag = self
                .cas
                .read_manifest::<ArtifactRecord>(ARTIFACTS_BUCKET, &key)
                .await?
                .map(|(_, e)| e);
            match self
                .cas
                .commit_manifest_cas(ARTIFACTS_BUCKET, &key, record, etag.as_deref())
                .await
            {
                Ok(_) => break,
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        // Atomically register in the durable catalog.
        for _ in 0..MAX_CATALOG_CAS_RETRIES {
            let (mut catalog, etag) = match self
                .cas
                .read_manifest::<ArtifactCatalog>(ARTIFACTS_BUCKET, ARTIFACT_CATALOG_KEY)
                .await?
            {
                Some((c, e)) => (c, Some(e)),
                None => (ArtifactCatalog::default(), None),
            };
            catalog.version += 1;
            catalog.sha256_to_dual.insert(
                record.manifest_digest.sha256.clone(),
                record.manifest_digest.clone(),
            );
            catalog.blake3_to_dual.insert(
                record.manifest_digest.blake3.clone(),
                record.manifest_digest.clone(),
            );
            catalog.manifests_by_sha256.insert(
                record.manifest_digest.sha256.clone(),
                record.manifest_digest.blake3.clone(),
            );
            catalog
                .manifest_records
                .insert(record.manifest_digest.blake3.clone());
            if let Some(ref_name) = &record.reference {
                catalog
                    .references
                    .insert(ref_name.clone(), record.manifest_digest.blake3.clone());
            }
            match self
                .cas
                .commit_manifest_cas(
                    ARTIFACTS_BUCKET,
                    ARTIFACT_CATALOG_KEY,
                    &catalog,
                    etag.as_deref(),
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        anyhow::bail!("CAS contention persisting artifact record into catalog")
    }
}

fn oci_layout_blob_path(layout_dir: &Path, digest: &ArtifactDigest) -> std::path::PathBuf {
    layout_dir
        .join("blobs")
        .join(digest.algorithm.as_str())
        .join(&digest.value)
}

/// Select the best-matching platform manifest from an OCI 1.1 Image Index.
pub fn select_manifest_from_index<'a>(
    index: &'a OciImageIndex,
    host: &OciPlatform,
) -> Option<&'a OciDescriptor> {
    index
        .manifests
        .iter()
        .find(|d| {
            d.platform
                .as_ref()
                .map(|p| p.os == host.os && p.architecture == host.architecture)
                .unwrap_or(false)
        })
        .or_else(|| index.manifests.first())
}
