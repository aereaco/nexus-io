//! Nexus-IO Workstream 3 — Zero-Knowledge Client-Side End-to-End Encryption (E2EE).
//!
//! Architectural Boundary (STRICT ZERO-KNOWLEDGE):
//! - ALL functions in this module execute strictly on the **client** side.
//! - The Nexus-IO daemon (`daemon::vault_plane`) NEVER imports or calls any decryption,
//!   unwrapping, KDF, or key-recovery function from this module.
//! - The server only ever stores and serves opaque ciphertext containers (`NXE2EE01`),
//!   versioned recipient DEK wraps, and client-encrypted private key bundles.
//!
//! Cryptographic Construction (NIST FIPS 203 + IETF X-Wing + RFC 9106 + RFC 5869):
//! - Password KDF: Argon2id (`Version::V0x13`, 256-bit KEK)
//! - Data & Object AEAD: `XChaCha20-Poly1305` (default, 192-bit nonce) or `AES-256-GCM`
//! - Recipient DEK Wrapping: `X-Wing` (`X25519 + ML-KEM-768`, default), `ML-KEM-768`, or `ML-KEM-1024`
//!   + `HKDF-SHA256` with domain-separated info binding `(vault_id, key_epoch, recipient_id, kem_alg, aead_alg)`
//! - Chunked Streaming Container (`NXE2EE01`): raw binary format stored directly in `CasStore`
//!   (ZCZS — zero base64 inflation on blob paths) with counter-derived unique per-chunk nonces
//!   and strict per-chunk AAD preventing reordering, truncation, extension, epoch substitution,
//!   or algorithm downgrade.

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::security::crypto::{
    aead_open, aead_seal, aead_seal_with_nonce, fill_random_bytes, hkdf_sha256_derive_32,
    kem_decapsulate, kem_encapsulate, kem_generate_keypair, AeadAlgorithm, KemAlgorithm,
};

/// Binary magic header for raw chunked E2EE objects stored in `CasStore`.
pub const E2EE_CONTAINER_MAGIC: &[u8; 8] = b"NXE2EE01";
/// Current E2EE envelope & container format version.
pub const E2EE_FORMAT_VERSION: u16 = 1;
/// Default streaming chunk size (64 KiB).
pub const DEFAULT_E2EE_CHUNK_SIZE: u32 = 64 * 1024;

// =============================================================================
// 1. Versioned Public/Opaque Wire Structures (Shared with Vault API)
// =============================================================================

/// RFC 9106 Argon2id KDF parameters stored alongside a client's opaque encrypted key bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKdfParams {
    pub alg: String, // "argon2id"
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
}

impl VaultKdfParams {
    /// Production baseline Argon2id parameters (64 MiB, 3 iterations, 1 lane) with 256-bit CSPRNG salt.
    pub fn production_default() -> Result<Self> {
        Self::with_costs(65_536, 3, 1)
    }

    /// Explicit Argon2id parameters (e.g. interactive or fast test profiles) with 256-bit CSPRNG salt.
    pub fn with_costs(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self> {
        let mut salt = [0u8; 32];
        fill_random_bytes(&mut salt)?;
        Ok(Self {
            alg: "argon2id".to_string(),
            m_cost_kib,
            t_cost,
            p_cost,
            salt_b64: B64.encode(salt),
        })
    }
}

/// Optional high-entropy client recovery-key wrap of the user's KEM secret key.
/// Enables password reset & account recovery WITHOUT server-side key escrow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKeyWrap {
    pub version: u16,
    pub aead_alg: AeadAlgorithm,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// User's KEM public key + opaque password-encrypted private key bundle stored on the server
/// for multi-device synchronization. The server NEVER possesses the password, KEK, or recovery key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedKeyBundle {
    pub version: u16,
    pub user_id: String,
    pub kem_alg: KemAlgorithm,
    pub aead_alg: AeadAlgorithm,
    pub kdf: VaultKdfParams,
    pub public_key_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_wrap: Option<RecoveryKeyWrap>,
}

/// Public-only view returned to other users when sharing a vault (never leaks private bundle fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKemDirectoryEntry {
    pub version: u16,
    pub user_id: String,
    pub kem_alg: KemAlgorithm,
    pub public_key_b64: String,
}

impl EncryptedKeyBundle {
    pub fn public_view(&self) -> PublicKemDirectoryEntry {
        PublicKemDirectoryEntry {
            version: self.version,
            user_id: self.user_id.clone(),
            kem_alg: self.kem_alg,
            public_key_b64: self.public_key_b64.clone(),
        }
    }
}

/// Client-side unlocked KEM secret key (NEVER serialized to disk/network unencrypted).
#[derive(Clone)]
pub struct ClientKemSecretKey {
    pub user_id: String,
    pub kem_alg: KemAlgorithm,
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

impl std::fmt::Debug for ClientKemSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientKemSecretKey")
            .field("user_id", &self.user_id)
            .field("kem_alg", &self.kem_alg)
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

/// Per-recipient (or per-device) KEM-encapsulated 256-bit DEK wrap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientDekWrap {
    pub version: u16,
    pub recipient_id: String,
    pub key_epoch: u64,
    pub kem_alg: KemAlgorithm,
    pub aead_alg: AeadAlgorithm,
    pub kem_ciphertext_b64: String,
    pub nonce_b64: String,
    pub wrapped_dek_b64: String,
}

/// Versioned opaque vault envelope header stored in `NexusDb`.
/// Even the vault's human-readable metadata (title, labels, folder index) is AEAD-encrypted
/// client-side under the vault's epoch DEK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEnvelopeHeader {
    pub version: u16,
    pub vault_id: String,
    pub owner_id: String,
    pub key_epoch: u64,
    pub aead_alg: AeadAlgorithm,
    pub kem_alg: KemAlgorithm,
    pub chunk_size_bytes: u32,
    pub recipient_wraps: Vec<RecipientDekWrap>,
    pub encrypted_metadata_nonce_b64: String,
    pub encrypted_metadata_b64: String,
}

/// Server-side structural header inspection result (ZERO decryption — inspects unencrypted framing only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectedContainerHeader {
    pub version: u16,
    pub aead_alg: AeadAlgorithm,
    pub key_epoch: u64,
    pub chunk_size_bytes: u32,
    pub chunk_count: u32,
    pub object_id: String,
}

// =============================================================================
// 2. Canonical Domain-Separated AAD Builders
// =============================================================================

fn key_bundle_aad(
    version: u16,
    user_id: &str,
    kem_alg: KemAlgorithm,
    aead_alg: AeadAlgorithm,
    public_key_b64: &str,
) -> Vec<u8> {
    format!(
        "NEXUS-E2EE-KEYBUNDLE-v{}|{}|{}|{}|{}",
        version,
        user_id,
        kem_alg.as_str(),
        aead_alg.as_str(),
        public_key_b64
    )
    .into_bytes()
}

fn recovery_wrap_aad(
    version: u16,
    user_id: &str,
    kem_alg: KemAlgorithm,
    aead_alg: AeadAlgorithm,
    public_key_b64: &str,
) -> Vec<u8> {
    format!(
        "NEXUS-E2EE-RECOVERY-v{}|{}|{}|{}|{}",
        version,
        user_id,
        kem_alg.as_str(),
        aead_alg.as_str(),
        public_key_b64
    )
    .into_bytes()
}

fn dek_wrap_info_and_aad(
    version: u16,
    vault_id: &str,
    key_epoch: u64,
    recipient_id: &str,
    kem_alg: KemAlgorithm,
    aead_alg: AeadAlgorithm,
) -> Vec<u8> {
    format!(
        "NEXUS-E2EE-DEK-WRAP-v{}|{}|{}|{}|{}|{}",
        version,
        vault_id,
        key_epoch,
        recipient_id,
        kem_alg.as_str(),
        aead_alg.as_str()
    )
    .into_bytes()
}

fn vault_metadata_aad(
    version: u16,
    vault_id: &str,
    owner_id: &str,
    key_epoch: u64,
    aead_alg: AeadAlgorithm,
) -> Vec<u8> {
    format!(
        "NEXUS-E2EE-VAULT-META-v{}|{}|{}|{}|{}",
        version,
        vault_id,
        owner_id,
        key_epoch,
        aead_alg.as_str()
    )
    .into_bytes()
}

fn chunk_aad(
    version: u16,
    vault_id: &str,
    object_id: &str,
    key_epoch: u64,
    aead_alg: AeadAlgorithm,
    chunk_index: u32,
    is_final: bool,
) -> Vec<u8> {
    format!(
        "NEXUS-E2EE-CHUNK-v{}|{}|{}|{}|{}|{}|{}",
        version,
        vault_id,
        object_id,
        key_epoch,
        aead_alg.as_str(),
        chunk_index,
        if is_final { 1 } else { 0 }
    )
    .into_bytes()
}

fn derive_chunk_nonce(base_nonce: &[u8], chunk_index: u32) -> Vec<u8> {
    let mut nonce = base_nonce.to_vec();
    let idx_bytes = (chunk_index as u64).to_be_bytes();
    let start = nonce.len().saturating_sub(8);
    for (i, b) in idx_bytes.iter().enumerate() {
        nonce[start + i] ^= *b;
    }
    nonce
}

fn aead_alg_to_byte(alg: AeadAlgorithm) -> u8 {
    match alg {
        AeadAlgorithm::XChaCha20Poly1305 => 1,
        AeadAlgorithm::Aes256Gcm => 2,
    }
}

fn aead_alg_from_byte(b: u8) -> Result<AeadAlgorithm> {
    match b {
        1 => Ok(AeadAlgorithm::XChaCha20Poly1305),
        2 => Ok(AeadAlgorithm::Aes256Gcm),
        other => Err(anyhow!("Unknown E2EE container AEAD algorithm byte {}", other)),
    }
}

// =============================================================================
// 3. Client Key Bundle Lifecycle (Argon2id + Recovery Key + Multi-Device Unlock)
// =============================================================================

/// Generate a fresh client KEM keypair (`X-Wing` / `ML-KEM-768` / `ML-KEM-1024`), wrap the secret key
/// with an Argon2id-derived 256-bit KEK, and optionally create an independent 256-bit recovery key wrap.
pub fn generate_client_key_bundle(
    user_id: &str,
    password: &str,
    kdf: VaultKdfParams,
    kem_alg: KemAlgorithm,
    aead_alg: AeadAlgorithm,
    include_recovery_key: bool,
) -> Result<(EncryptedKeyBundle, ClientKemSecretKey, Option<[u8; 32]>)> {
    let (secret_key, public_key) = kem_generate_keypair(kem_alg)?;
    let public_key_b64 = B64.encode(&public_key);
    let salt = B64
        .decode(&kdf.salt_b64)
        .map_err(|e| anyhow!("Invalid KDF salt base64: {}", e))?;
    let kek = nexus_db::auth::argon2id_derive_key_32(
        password.as_bytes(),
        &salt,
        kdf.m_cost_kib,
        kdf.t_cost,
        kdf.p_cost,
    )?;

    let aad = key_bundle_aad(E2EE_FORMAT_VERSION, user_id, kem_alg, aead_alg, &public_key_b64);
    let (nonce, ciphertext) = aead_seal(aead_alg, &kek, &aad, &secret_key)?;

    let (recovery_wrap, recovery_key_opt) = if include_recovery_key {
        let mut recovery_key = [0u8; 32];
        fill_random_bytes(&mut recovery_key)?;
        let rec_aad = recovery_wrap_aad(
            E2EE_FORMAT_VERSION,
            user_id,
            kem_alg,
            aead_alg,
            &public_key_b64,
        );
        let (r_nonce, r_ct) = aead_seal(aead_alg, &recovery_key, &rec_aad, &secret_key)?;
        (
            Some(RecoveryKeyWrap {
                version: E2EE_FORMAT_VERSION,
                aead_alg,
                nonce_b64: B64.encode(&r_nonce),
                ciphertext_b64: B64.encode(&r_ct),
            }),
            Some(recovery_key),
        )
    } else {
        (None, None)
    };

    let bundle = EncryptedKeyBundle {
        version: E2EE_FORMAT_VERSION,
        user_id: user_id.to_string(),
        kem_alg,
        aead_alg,
        kdf,
        public_key_b64,
        nonce_b64: B64.encode(&nonce),
        ciphertext_b64: B64.encode(&ciphertext),
        recovery_wrap,
    };

    let unlocked = ClientKemSecretKey {
        user_id: user_id.to_string(),
        kem_alg,
        public_key,
        secret_key,
    };

    Ok((bundle, unlocked, recovery_key_opt))
}

/// Unlock an `EncryptedKeyBundle` on any client device using the user's password.
pub fn unlock_key_bundle_with_password(
    expected_user_id: &str,
    password: &str,
    bundle: &EncryptedKeyBundle,
) -> Result<ClientKemSecretKey> {
    if bundle.user_id != expected_user_id {
        anyhow::bail!(
            "Key bundle user_id mismatch: expected '{}', got '{}'",
            expected_user_id,
            bundle.user_id
        );
    }
    if !bundle.kdf.alg.eq_ignore_ascii_case("argon2id") {
        anyhow::bail!("Unsupported vault KDF '{}'", bundle.kdf.alg);
    }
    let salt = B64
        .decode(&bundle.kdf.salt_b64)
        .map_err(|e| anyhow!("Invalid KDF salt base64: {}", e))?;
    let kek = nexus_db::auth::argon2id_derive_key_32(
        password.as_bytes(),
        &salt,
        bundle.kdf.m_cost_kib,
        bundle.kdf.t_cost,
        bundle.kdf.p_cost,
    )?;
    let nonce = B64
        .decode(&bundle.nonce_b64)
        .map_err(|e| anyhow!("Invalid bundle nonce base64: {}", e))?;
    let ct = B64
        .decode(&bundle.ciphertext_b64)
        .map_err(|e| anyhow!("Invalid bundle ciphertext base64: {}", e))?;
    let aad = key_bundle_aad(
        bundle.version,
        &bundle.user_id,
        bundle.kem_alg,
        bundle.aead_alg,
        &bundle.public_key_b64,
    );
    let secret_key = aead_open(bundle.aead_alg, &kek, &nonce, &aad, &ct)?;
    let public_key = B64
        .decode(&bundle.public_key_b64)
        .map_err(|e| anyhow!("Invalid bundle public key base64: {}", e))?;
    Ok(ClientKemSecretKey {
        user_id: bundle.user_id.clone(),
        kem_alg: bundle.kem_alg,
        public_key,
        secret_key,
    })
}

/// Unlock an `EncryptedKeyBundle` using the user's offline 256-bit recovery key (no server escrow).
pub fn unlock_key_bundle_with_recovery(
    expected_user_id: &str,
    recovery_key: &[u8; 32],
    bundle: &EncryptedKeyBundle,
) -> Result<ClientKemSecretKey> {
    if bundle.user_id != expected_user_id {
        anyhow::bail!(
            "Key bundle user_id mismatch: expected '{}', got '{}'",
            expected_user_id,
            bundle.user_id
        );
    }
    let wrap = bundle
        .recovery_wrap
        .as_ref()
        .ok_or_else(|| anyhow!("Key bundle has no recovery_wrap configured"))?;
    let nonce = B64
        .decode(&wrap.nonce_b64)
        .map_err(|e| anyhow!("Invalid recovery nonce base64: {}", e))?;
    let ct = B64
        .decode(&wrap.ciphertext_b64)
        .map_err(|e| anyhow!("Invalid recovery ciphertext base64: {}", e))?;
    let aad = recovery_wrap_aad(
        wrap.version,
        &bundle.user_id,
        bundle.kem_alg,
        wrap.aead_alg,
        &bundle.public_key_b64,
    );
    let secret_key = aead_open(wrap.aead_alg, recovery_key, &nonce, &aad, &ct)?;
    let public_key = B64
        .decode(&bundle.public_key_b64)
        .map_err(|e| anyhow!("Invalid bundle public key base64: {}", e))?;
    Ok(ClientKemSecretKey {
        user_id: bundle.user_id.clone(),
        kem_alg: bundle.kem_alg,
        public_key,
        secret_key,
    })
}

/// Re-encrypt an unlocked KEM secret key under a new password (e.g. after recovery-key unlock).
pub fn rewrap_key_bundle_password(
    unlocked: &ClientKemSecretKey,
    new_password: &str,
    new_kdf: VaultKdfParams,
    new_aead_alg: AeadAlgorithm,
    preserve_recovery_wrap: Option<RecoveryKeyWrap>,
) -> Result<EncryptedKeyBundle> {
    let public_key_b64 = B64.encode(&unlocked.public_key);
    let salt = B64
        .decode(&new_kdf.salt_b64)
        .map_err(|e| anyhow!("Invalid new KDF salt base64: {}", e))?;
    let kek = nexus_db::auth::argon2id_derive_key_32(
        new_password.as_bytes(),
        &salt,
        new_kdf.m_cost_kib,
        new_kdf.t_cost,
        new_kdf.p_cost,
    )?;
    let aad = key_bundle_aad(
        E2EE_FORMAT_VERSION,
        &unlocked.user_id,
        unlocked.kem_alg,
        new_aead_alg,
        &public_key_b64,
    );
    let (nonce, ct) = aead_seal(new_aead_alg, &kek, &aad, &unlocked.secret_key)?;
    Ok(EncryptedKeyBundle {
        version: E2EE_FORMAT_VERSION,
        user_id: unlocked.user_id.clone(),
        kem_alg: unlocked.kem_alg,
        aead_alg: new_aead_alg,
        kdf: new_kdf,
        public_key_b64,
        nonce_b64: B64.encode(&nonce),
        ciphertext_b64: B64.encode(&ct),
        recovery_wrap: preserve_recovery_wrap,
    })
}

// =============================================================================
// 4. Vault Envelope Creation, Multi-Recipient PQ DEK Wrapping & Rotation/Revocation
// =============================================================================

/// Wrap a 256-bit vault DEK for a single recipient (or device) using their KEM public key.
pub fn wrap_dek_for_recipient(
    vault_id: &str,
    key_epoch: u64,
    recipient_id: &str,
    recipient_kem_alg: KemAlgorithm,
    recipient_public_key: &[u8],
    aead_alg: AeadAlgorithm,
    dek: &[u8; 32],
) -> Result<RecipientDekWrap> {
    let (kem_ct, shared_secret) = kem_encapsulate(recipient_kem_alg, recipient_public_key)?;
    let info_aad = dek_wrap_info_and_aad(
        E2EE_FORMAT_VERSION,
        vault_id,
        key_epoch,
        recipient_id,
        recipient_kem_alg,
        aead_alg,
    );
    let wrap_key = hkdf_sha256_derive_32(vault_id.as_bytes(), &shared_secret, &info_aad)?;
    let (nonce, wrapped_dek) = aead_seal(aead_alg, &wrap_key, &info_aad, dek)?;
    Ok(RecipientDekWrap {
        version: E2EE_FORMAT_VERSION,
        recipient_id: recipient_id.to_string(),
        key_epoch,
        kem_alg: recipient_kem_alg,
        aead_alg,
        kem_ciphertext_b64: B64.encode(&kem_ct),
        nonce_b64: B64.encode(&nonce),
        wrapped_dek_b64: B64.encode(&wrapped_dek),
    })
}

/// Create a brand-new encrypted vault envelope (epoch 1) with random 256-bit DEK and encrypted metadata.
pub fn create_vault_envelope(
    vault_id: &str,
    owner_id: &str,
    metadata_plaintext: &[u8],
    recipients: &[(&str, KemAlgorithm, &[u8])],
    aead_alg: AeadAlgorithm,
    chunk_size_bytes: u32,
) -> Result<(VaultEnvelopeHeader, [u8; 32])> {
    if recipients.is_empty() {
        anyhow::bail!("Vault must have at least one recipient (typically the owner)");
    }
    let mut dek = [0u8; 32];
    fill_random_bytes(&mut dek)?;
    let key_epoch = 1u64;
    let primary_kem = recipients[0].1;

    let mut wraps = Vec::with_capacity(recipients.len());
    for (rid, kalg, pk) in recipients {
        wraps.push(wrap_dek_for_recipient(
            vault_id, key_epoch, rid, *kalg, pk, aead_alg, &dek,
        )?);
    }

    let meta_aad = vault_metadata_aad(E2EE_FORMAT_VERSION, vault_id, owner_id, key_epoch, aead_alg);
    let (meta_nonce, meta_ct) = aead_seal(aead_alg, &dek, &meta_aad, metadata_plaintext)?;

    let header = VaultEnvelopeHeader {
        version: E2EE_FORMAT_VERSION,
        vault_id: vault_id.to_string(),
        owner_id: owner_id.to_string(),
        key_epoch,
        aead_alg,
        kem_alg: primary_kem,
        chunk_size_bytes: chunk_size_bytes.max(1024),
        recipient_wraps: wraps,
        encrypted_metadata_nonce_b64: B64.encode(&meta_nonce),
        encrypted_metadata_b64: B64.encode(&meta_ct),
    };
    Ok((header, dek))
}

/// Unwrap the 256-bit vault DEK using a recipient's unlocked client KEM secret key.
pub fn unwrap_vault_dek(
    envelope: &VaultEnvelopeHeader,
    recipient_sk: &ClientKemSecretKey,
) -> Result<[u8; 32]> {
    let wrap = envelope
        .recipient_wraps
        .iter()
        .find(|w| w.recipient_id == recipient_sk.user_id && w.key_epoch == envelope.key_epoch)
        .ok_or_else(|| {
            anyhow!(
                "No recipient DEK wrap found for '{}' at epoch {}",
                recipient_sk.user_id,
                envelope.key_epoch
            )
        })?;
    if wrap.kem_alg != recipient_sk.kem_alg {
        anyhow::bail!(
            "Recipient KEM algorithm mismatch: wrap uses {}, secret key uses {}",
            wrap.kem_alg.as_str(),
            recipient_sk.kem_alg.as_str()
        );
    }
    let kem_ct = B64
        .decode(&wrap.kem_ciphertext_b64)
        .map_err(|e| anyhow!("Invalid KEM ciphertext base64: {}", e))?;
    let shared_secret = kem_decapsulate(wrap.kem_alg, &recipient_sk.secret_key, &kem_ct)?;
    let info_aad = dek_wrap_info_and_aad(
        wrap.version,
        &envelope.vault_id,
        wrap.key_epoch,
        &wrap.recipient_id,
        wrap.kem_alg,
        wrap.aead_alg,
    );
    let wrap_key = hkdf_sha256_derive_32(envelope.vault_id.as_bytes(), &shared_secret, &info_aad)?;
    let nonce = B64
        .decode(&wrap.nonce_b64)
        .map_err(|e| anyhow!("Invalid wrapped DEK nonce base64: {}", e))?;
    let ct = B64
        .decode(&wrap.wrapped_dek_b64)
        .map_err(|e| anyhow!("Invalid wrapped DEK ciphertext base64: {}", e))?;
    let raw_dek = aead_open(wrap.aead_alg, &wrap_key, &nonce, &info_aad, &ct)?;
    let dek: [u8; 32] = raw_dek
        .try_into()
        .map_err(|_| anyhow!("Unwrapped DEK must be exactly 32 bytes"))?;
    Ok(dek)
}

/// Decrypt the vault's opaque metadata field using the unwrapped DEK.
pub fn decrypt_vault_metadata(envelope: &VaultEnvelopeHeader, dek: &[u8; 32]) -> Result<Vec<u8>> {
    let nonce = B64
        .decode(&envelope.encrypted_metadata_nonce_b64)
        .map_err(|e| anyhow!("Invalid metadata nonce base64: {}", e))?;
    let ct = B64
        .decode(&envelope.encrypted_metadata_b64)
        .map_err(|e| anyhow!("Invalid metadata ciphertext base64: {}", e))?;
    let aad = vault_metadata_aad(
        envelope.version,
        &envelope.vault_id,
        &envelope.owner_id,
        envelope.key_epoch,
        envelope.aead_alg,
    );
    aead_open(envelope.aead_alg, dek, &nonce, &aad, &ct)
}

/// Rotate the vault DEK to `key_epoch + 1` and re-wrap ONLY for `remaining_recipients`.
/// Any omitted member is cryptographically revoked from all future epochs and re-encrypted objects!
pub fn rotate_vault_dek(
    previous: &VaultEnvelopeHeader,
    new_metadata_plaintext: &[u8],
    remaining_recipients: &[(&str, KemAlgorithm, &[u8])],
    new_aead_alg: AeadAlgorithm,
) -> Result<(VaultEnvelopeHeader, [u8; 32])> {
    if remaining_recipients.is_empty() {
        anyhow::bail!("Vault rotation must retain at least one recipient");
    }
    let next_epoch = previous.key_epoch.saturating_add(1);
    let mut new_dek = [0u8; 32];
    fill_random_bytes(&mut new_dek)?;
    let primary_kem = remaining_recipients[0].1;

    let mut wraps = Vec::with_capacity(remaining_recipients.len());
    for (rid, kalg, pk) in remaining_recipients {
        wraps.push(wrap_dek_for_recipient(
            &previous.vault_id,
            next_epoch,
            rid,
            *kalg,
            pk,
            new_aead_alg,
            &new_dek,
        )?);
    }

    let meta_aad = vault_metadata_aad(
        E2EE_FORMAT_VERSION,
        &previous.vault_id,
        &previous.owner_id,
        next_epoch,
        new_aead_alg,
    );
    let (meta_nonce, meta_ct) =
        aead_seal(new_aead_alg, &new_dek, &meta_aad, new_metadata_plaintext)?;

    let next_header = VaultEnvelopeHeader {
        version: E2EE_FORMAT_VERSION,
        vault_id: previous.vault_id.clone(),
        owner_id: previous.owner_id.clone(),
        key_epoch: next_epoch,
        aead_alg: new_aead_alg,
        kem_alg: primary_kem,
        chunk_size_bytes: previous.chunk_size_bytes,
        recipient_wraps: wraps,
        encrypted_metadata_nonce_b64: B64.encode(&meta_nonce),
        encrypted_metadata_b64: B64.encode(&meta_ct),
    };
    Ok((next_header, new_dek))
}

// =============================================================================
// 5. Raw Binary Chunked Streaming AEAD Container (`NXE2EE01` — ZCZS on CAS)
// =============================================================================

/// Encrypt an arbitrary-size object into the raw binary `NXE2EE01` chunked AEAD container.
/// Returns owned `Bytes` ready for direct zero-base64 `application/octet-stream` upload to `CasStore`.
pub fn encrypt_object_chunked(
    vault_id: &str,
    object_id: &str,
    key_epoch: u64,
    aead_alg: AeadAlgorithm,
    dek: &[u8; 32],
    chunk_size_bytes: u32,
    plaintext: &[u8],
) -> Result<Bytes> {
    let chunk_size = (chunk_size_bytes.max(1024)) as usize;
    let oid_bytes = object_id.as_bytes();
    if oid_bytes.len() > u16::MAX as usize {
        anyhow::bail!("object_id exceeds u16 length");
    }

    let mut base_nonce = vec![0u8; aead_alg.nonce_len()];
    fill_random_bytes(&mut base_nonce)?;

    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(chunk_size).collect()
    };
    let chunk_count = chunks.len() as u32;

    let mut buf = BytesMut::with_capacity(
        64 + oid_bytes.len() + plaintext.len() + (chunks.len() * 24),
    );
    buf.put_slice(E2EE_CONTAINER_MAGIC);
    buf.put_u16(E2EE_FORMAT_VERSION);
    buf.put_u8(aead_alg_to_byte(aead_alg));
    buf.put_u8(0u8); // flags reserved
    buf.put_u64(key_epoch);
    buf.put_u32(chunk_size as u32);
    buf.put_u32(chunk_count);
    buf.put_u8(base_nonce.len() as u8);
    buf.put_slice(&base_nonce);
    buf.put_u16(oid_bytes.len() as u16);
    buf.put_slice(oid_bytes);

    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = idx + 1 == chunks.len();
        let nonce = derive_chunk_nonce(&base_nonce, idx as u32);
        let aad = chunk_aad(
            E2EE_FORMAT_VERSION,
            vault_id,
            object_id,
            key_epoch,
            aead_alg,
            idx as u32,
            is_final,
        );
        let ct = aead_seal_with_nonce(aead_alg, dek, &nonce, &aad, chunk)?;
        buf.put_u32(ct.len() as u32);
        buf.put_slice(&ct);
    }

    Ok(buf.freeze())
}

/// Inspect the unencrypted framing header of an `NXE2EE01` container (used by the zero-knowledge
/// server ONLY to reject accidental unencrypted uploads and index `(key_epoch, aead_alg)`).
pub fn inspect_container_header(container: &[u8]) -> Result<InspectedContainerHeader> {
    if container.len() < 31 {
        anyhow::bail!("E2EE container too short ({} bytes)", container.len());
    }
    if &container[0..8] != E2EE_CONTAINER_MAGIC {
        anyhow::bail!("Invalid E2EE container magic (expected NXE2EE01)");
    }
    let version = u16::from_be_bytes([container[8], container[9]]);
    if version != E2EE_FORMAT_VERSION {
        anyhow::bail!("Unsupported E2EE container version {}", version);
    }
    let aead_alg = aead_alg_from_byte(container[10])?;
    let _flags = container[11];
    let key_epoch = u64::from_be_bytes(container[12..20].try_into().unwrap());
    let chunk_size_bytes = u32::from_be_bytes(container[20..24].try_into().unwrap());
    let chunk_count = u32::from_be_bytes(container[24..28].try_into().unwrap());
    let base_nonce_len = container[28] as usize;
    if base_nonce_len != aead_alg.nonce_len() {
        anyhow::bail!(
            "Invalid E2EE base_nonce_len {} for {}",
            base_nonce_len,
            aead_alg.as_str()
        );
    }
    let oid_len_pos = 29 + base_nonce_len;
    if container.len() < oid_len_pos + 2 {
        anyhow::bail!("Truncated E2EE container object_id header");
    }
    let oid_len = u16::from_be_bytes([container[oid_len_pos], container[oid_len_pos + 1]]) as usize;
    let oid_start = oid_len_pos + 2;
    let oid_end = oid_start + oid_len;
    if container.len() < oid_end {
        anyhow::bail!("Truncated E2EE container object_id bytes");
    }
    let object_id = std::str::from_utf8(&container[oid_start..oid_end])
        .map_err(|_| anyhow!("Non-UTF8 object_id in E2EE container"))?
        .to_string();

    Ok(InspectedContainerHeader {
        version,
        aead_alg,
        key_epoch,
        chunk_size_bytes,
        chunk_count,
        object_id,
    })
}

/// Client-side decryption & full integrity/AAD verification of a raw binary `NXE2EE01` container.
pub fn decrypt_object_chunked(
    expected_vault_id: &str,
    expected_object_id: &str,
    expected_key_epoch: u64,
    dek: &[u8; 32],
    container: &[u8],
) -> Result<Vec<u8>> {
    let hdr = inspect_container_header(container)?;
    if hdr.object_id != expected_object_id {
        anyhow::bail!(
            "E2EE container object_id mismatch: expected '{}', got '{}'",
            expected_object_id,
            hdr.object_id
        );
    }
    if hdr.key_epoch != expected_key_epoch {
        anyhow::bail!(
            "E2EE container key_epoch mismatch: expected {}, got {}",
            expected_key_epoch,
            hdr.key_epoch
        );
    }

    let base_nonce_len = hdr.aead_alg.nonce_len();
    let base_nonce = &container[29..29 + base_nonce_len];
    let mut pos = 29 + base_nonce_len + 2 + hdr.object_id.len();

    let mut plaintext = Vec::new();
    for idx in 0..hdr.chunk_count {
        if pos + 4 > container.len() {
            anyhow::bail!("Truncated E2EE chunk length at chunk {}", idx);
        }
        let ct_len = u32::from_be_bytes(container[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + ct_len > container.len() {
            anyhow::bail!("Truncated E2EE chunk ciphertext at chunk {}", idx);
        }
        let ct = &container[pos..pos + ct_len];
        pos += ct_len;

        let is_final = idx + 1 == hdr.chunk_count;
        let nonce = derive_chunk_nonce(base_nonce, idx);
        let aad = chunk_aad(
            hdr.version,
            expected_vault_id,
            expected_object_id,
            hdr.key_epoch,
            hdr.aead_alg,
            idx,
            is_final,
        );
        let chunk_pt = aead_open(hdr.aead_alg, dek, &nonce, &aad, ct)?;
        plaintext.extend_from_slice(&chunk_pt);
    }
    if pos != container.len() {
        anyhow::bail!(
            "Trailing unauthenticated bytes ({}) in E2EE container",
            container.len() - pos
        );
    }
    Ok(plaintext)
}

/// Client-side ciphertext re-encryption for algorithm or key-epoch migration
/// (e.g. `XChaCha20-Poly1305` epoch 1 -> `AES-256-GCM` epoch 2 after member revocation).
pub fn reencrypt_object_for_migration(
    vault_id: &str,
    object_id: &str,
    old_key_epoch: u64,
    old_dek: &[u8; 32],
    new_key_epoch: u64,
    new_aead_alg: AeadAlgorithm,
    new_dek: &[u8; 32],
    chunk_size_bytes: u32,
    old_container: &[u8],
) -> Result<Bytes> {
    let pt = decrypt_object_chunked(vault_id, object_id, old_key_epoch, old_dek, old_container)?;
    encrypt_object_chunked(
        vault_id,
        object_id,
        new_key_epoch,
        new_aead_alg,
        new_dek,
        chunk_size_bytes,
        &pt,
    )
}
