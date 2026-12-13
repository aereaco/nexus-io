//! Nexus-IO Cryptographic Agility & Post-Quantum Cryptography Spine (Workstream 0)
//!
//! Implements standardized NIST FIPS 203 (ML-KEM), NIST FIPS 204 (ML-DSA), CFRG X-Wing hybrid KEM
//! (`draft-connolly-cfrg-xwing-kem`), IETF LAMPS Composite Signatures (`id-MLDSA65-Ed25519-SHA512`,
//! `draft-ietf-lamps-pq-composite-sigs`), RFC 9106 Argon2id, RFC 5869 HKDF, XChaCha20-Poly1305,
//! AES-256-GCM, and downgrade-resistant TLS 1.3 PQ `rustls::crypto::CryptoProvider` profiles.
//!
//! Zero custom cryptographic constructions: every primitive delegates to audited `aws-lc-rs`,
//! `ed25519-dalek`, `chacha20poly1305`, and `argon2`.

use anyhow::{anyhow, Result};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::agreement::{
    agree, agree_ephemeral, EphemeralPrivateKey, PrivateKey as AgreementPrivateKey,
    UnparsedPublicKey as AgreementUnparsedPublicKey, X25519,
};
use aws_lc_rs::digest::{self, Context as DigestContext, SHA3_256, SHA512};
use aws_lc_rs::hkdf;
use aws_lc_rs::kem::{
    Ciphertext as KemCiphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024, ML_KEM_768,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    KeyPair as _, ParsedPublicKey, PqdsaKeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
    ML_DSA_87_SIGNING,
};
use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL},
    Engine as _,
};

fn decode_b64_compat(input: &str) -> Result<Vec<u8>> {
    B64URL
        .decode(input.as_bytes())
        .or_else(|_| B64.decode(input.as_bytes()))
        .map_err(|e| anyhow!("Invalid base64/base64url key or signature: {}", e))
}
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload as AeadPayload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use nexus_db::auth::{ed25519_generate_keypair, ed25519_sign, ed25519_verify};
use serde::{Deserialize, Serialize};

// =============================================================================
// 1. Canonical Size Constants & Standardized Domain Separators
// =============================================================================

pub const ED25519_PUBKEY_LEN: usize = 32;
pub const ED25519_SEED_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;

pub const ML_DSA_65_PUBKEY_LEN: usize = 1952;
pub const ML_DSA_65_SEED_LEN: usize = 32;
pub const ML_DSA_65_SIG_LEN: usize = 3309;

pub const ML_DSA_87_PUBKEY_LEN: usize = 2592;
pub const ML_DSA_87_SEED_LEN: usize = 32;
pub const ML_DSA_87_SIG_LEN: usize = 4627;

pub const COMPOSITE_MLDSA65_ED25519_PUBKEY_LEN: usize = ML_DSA_65_PUBKEY_LEN + ED25519_PUBKEY_LEN;
pub const COMPOSITE_MLDSA65_ED25519_SEED_LEN: usize = ML_DSA_65_SEED_LEN + ED25519_SEED_LEN;
pub const COMPOSITE_MLDSA65_ED25519_SIG_LEN: usize = ML_DSA_65_SIG_LEN + ED25519_SIG_LEN;

pub const ML_KEM_768_PUBKEY_LEN: usize = 1184;
pub const ML_KEM_768_SECRET_LEN: usize = 2400;
pub const ML_KEM_768_CT_LEN: usize = 1088;

pub const ML_KEM_1024_PUBKEY_LEN: usize = 1568;
pub const ML_KEM_1024_SECRET_LEN: usize = 3168;
pub const ML_KEM_1024_CT_LEN: usize = 1568;

pub const X25519_KEY_LEN: usize = 32;
pub const XWING_PUBKEY_LEN: usize = ML_KEM_768_PUBKEY_LEN + X25519_KEY_LEN;
pub const XWING_SECRET_LEN: usize = ML_KEM_768_SECRET_LEN + X25519_KEY_LEN;
pub const XWING_CT_LEN: usize = ML_KEM_768_CT_LEN + X25519_KEY_LEN;

/// Official CFRG X-Wing combiner label (`draft-connolly-cfrg-xwing-kem` Section 5.2: `0x5c2e2f2f5e5c`).
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// Official IETF LAMPS Composite Signatures prefix (`draft-ietf-lamps-pq-composite-sigs`).
const LAMPS_COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// DER-encoded OID for `id-MLDSA65-Ed25519-SHA512` (`1.3.6.1.5.5.7.6.48`).
const LAMPS_OID_MLDSA65_ED25519_SHA512_DER: &[u8] =
    &[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30];

// =============================================================================
// 2. Versioned Cryptographic Algorithm Identifiers & Security Profiles
// =============================================================================

/// Versioned, agile signature algorithm identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAlgorithm {
    /// Classical Ed25519 (RFC 8032). Quantum-vulnerable; allowed only under `MigrationHybrid`.
    Ed25519,
    /// Standardized IETF LAMPS hybrid composite (`id-MLDSA65-Ed25519-SHA512`).
    CompositeMlDsa65Ed25519,
    /// NIST FIPS 204 ML-DSA-65 (NIST Security Category 3).
    MlDsa65,
    /// NIST FIPS 204 ML-DSA-87 (NIST Security Category 5).
    MlDsa87,
    /// NIST FIPS 205 SLH-DSA-SHA2-128s (reserved; requires optional `crypto-slh-dsa` feature).
    SlhDsaSha2_128s,
    /// NIST FIPS 205 SLH-DSA-SHAKE-256s (reserved; requires optional `crypto-slh-dsa` feature).
    SlhDsaShake256s,
}

impl Default for SignatureAlgorithm {
    fn default() -> Self {
        // Defaulting deserialization to Ed25519 preserves backward compatibility for existing
        // state.db records created before Workstream 0 while policies enforce PQ profiles.
        Self::Ed25519
    }
}

impl SignatureAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::CompositeMlDsa65Ed25519 => "composite-mldsa65-ed25519",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
            Self::SlhDsaShake256s => "slh-dsa-shake-256s",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ed25519" => Ok(Self::Ed25519),
            "composite-mldsa65-ed25519" | "composite_ml_dsa65_ed25519" | "mldsa65-ed25519" => {
                Ok(Self::CompositeMlDsa65Ed25519)
            }
            "ml-dsa-65" | "ml_dsa_65" | "mldsa65" => Ok(Self::MlDsa65),
            "ml-dsa-87" | "ml_dsa_87" | "mldsa87" => Ok(Self::MlDsa87),
            "slh-dsa-sha2-128s" | "slh_dsa_sha2_128s" => Ok(Self::SlhDsaSha2_128s),
            "slh-dsa-shake-256s" | "slh_dsa_shake_256s" => Ok(Self::SlhDsaShake256s),
            other => anyhow::bail!("Unsupported signature algorithm '{}'", other),
        }
    }

    pub fn is_post_quantum_capable(self) -> bool {
        !matches!(self, Self::Ed25519)
    }

    pub fn is_pq_only(self) -> bool {
        matches!(
            self,
            Self::MlDsa65 | Self::MlDsa87 | Self::SlhDsaSha2_128s | Self::SlhDsaShake256s
        )
    }

    pub fn is_category_5(self) -> bool {
        matches!(self, Self::MlDsa87 | Self::SlhDsaShake256s)
    }
}

/// Versioned, agile KEM algorithm identifier for E2EE envelopes and peer key establishment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KemAlgorithm {
    /// Standardized CFRG hybrid KEM (`draft-connolly-cfrg-xwing-kem`: ML-KEM-768 + X25519 + SHA3-256).
    XWing768,
    /// NIST FIPS 203 ML-KEM-768 (NIST Security Category 3).
    MlKem768,
    /// NIST FIPS 203 ML-KEM-1024 (NIST Security Category 5).
    MlKem1024,
}

impl Default for KemAlgorithm {
    fn default() -> Self {
        Self::XWing768
    }
}

impl KemAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::XWing768 => "x-wing-768",
            Self::MlKem768 => "ml-kem-768",
            Self::MlKem1024 => "ml-kem-1024",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "x-wing-768" | "xwing768" | "x_wing_768" => Ok(Self::XWing768),
            "ml-kem-768" | "ml_kem_768" | "mlkem768" => Ok(Self::MlKem768),
            "ml-kem-1024" | "ml_kem_1024" | "mlkem1024" => Ok(Self::MlKem1024),
            other => anyhow::bail!("Unsupported KEM algorithm '{}'", other),
        }
    }
}

/// Versioned symmetric AEAD algorithm identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AeadAlgorithm {
    /// 256-bit XChaCha20-Poly1305 with 192-bit random nonces (default for Drive/Locker/Vault objects).
    XChaCha20Poly1305,
    /// 256-bit AES-256-GCM with 96-bit nonces (NIST SP 800-38D interoperability).
    Aes256Gcm,
}

impl Default for AeadAlgorithm {
    fn default() -> Self {
        Self::XChaCha20Poly1305
    }
}

impl AeadAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => "xchacha20-poly1305",
            Self::Aes256Gcm => "aes-256-gcm",
        }
    }

    pub fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            Self::Aes256Gcm => 12,
        }
    }
}

/// Cluster-wide post-quantum security profile controlling downgrade resistance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoProfile {
    /// Transition bridge allowing legacy Ed25519 keys & classical TLS KX fallback while rotating.
    MigrationHybrid,
    /// Standard hybrid PQ profile: enforces TLS 1.3 `X25519MLKEM768` / `SECP256R1MLKEM768`,
    /// rejects classical-only `Ed25519` signatures, and allows `XWing768` / `MlKem*`.
    HybridPqStandard,
    /// Post-quantum-only profile: enforces `MLKEM768`/`MLKEM1024` TLS KX and `MlDsa*`/`SlhDsa*`.
    PqOnlyStandard,
    /// Category 5 high-assurance profile: enforces `MLKEM1024`, `MlDsa87`/`SlhDsaShake256s`, `MlKem1024`.
    PqHighAssurance,
}

impl Default for CryptoProfile {
    fn default() -> Self {
        Self::HybridPqStandard
    }
}

impl CryptoProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MigrationHybrid => "migration_hybrid",
            Self::HybridPqStandard => "hybrid_pq_standard",
            Self::PqOnlyStandard => "pq_only_standard",
            Self::PqHighAssurance => "pq_high_assurance",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "migration_hybrid" | "migration-hybrid" => Ok(Self::MigrationHybrid),
            "hybrid_pq_standard" | "hybrid-pq-standard" | "hybrid" => Ok(Self::HybridPqStandard),
            "pq_only_standard" | "pq-only-standard" | "pq_only" => Ok(Self::PqOnlyStandard),
            "pq_high_assurance" | "pq-high-assurance" | "high_assurance" => {
                Ok(Self::PqHighAssurance)
            }
            other => anyhow::bail!("Unsupported crypto profile '{}'", other),
        }
    }

    pub fn allows_signature(self, alg: SignatureAlgorithm) -> bool {
        match self {
            Self::MigrationHybrid => true,
            Self::HybridPqStandard => alg.is_post_quantum_capable(),
            Self::PqOnlyStandard => alg.is_pq_only(),
            Self::PqHighAssurance => alg.is_category_5(),
        }
    }

    pub fn allows_kem(self, alg: KemAlgorithm) -> bool {
        match self {
            Self::MigrationHybrid | Self::HybridPqStandard => true,
            Self::PqOnlyStandard => matches!(alg, KemAlgorithm::MlKem768 | KemAlgorithm::MlKem1024),
            Self::PqHighAssurance => matches!(alg, KemAlgorithm::MlKem1024),
        }
    }
}

/// Replicated OpenRaft cluster cryptographic policy enforcing downgrade resistance across all nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterCryptoPolicy {
    pub version: u32,
    pub profile: CryptoProfile,
    pub updated_at_ms: u64,
    pub updated_by: String,
}

impl Default for ClusterCryptoPolicy {
    fn default() -> Self {
        Self {
            version: 1,
            // Existing clusters deserialize cleanly into MigrationHybrid until upgraded to HybridPqStandard+.
            profile: CryptoProfile::MigrationHybrid,
            updated_at_ms: 0,
            updated_by: "bootstrap".to_string(),
        }
    }
}

impl ClusterCryptoPolicy {
    pub fn for_profile(profile: CryptoProfile, updated_by: impl Into<String>, now_ms: u64) -> Self {
        Self {
            version: 1,
            profile,
            updated_at_ms: now_ms,
            updated_by: updated_by.into(),
        }
    }
}

// =============================================================================
// 3. Randomness & Standard X25519 (Replaces Hand-Written Montgomery Ladder)
// =============================================================================

pub fn fill_random_bytes(dest: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(dest)
        .map_err(|_| anyhow!("OS CSPRNG fill failed"))
}

/// Compute RFC 7748 X25519 public key from a 32-byte private scalar using audited `aws-lc-rs`.
pub fn x25519_public_from_scalar(scalar: &[u8; 32]) -> Result<[u8; 32]> {
    let priv_key = AgreementPrivateKey::from_private_key(&X25519, scalar)
        .map_err(|_| anyhow!("Invalid X25519 private scalar"))?;
    let pub_key = priv_key
        .compute_public_key()
        .map_err(|_| anyhow!("Failed computing X25519 public key"))?;
    let out: [u8; 32] = pub_key
        .as_ref()
        .try_into()
        .map_err(|_| anyhow!("Unexpected X25519 public key length"))?;
    Ok(out)
}

// =============================================================================
// 4. Agile Signatures (Ed25519, LAMPS Composite ML-DSA-65+Ed25519, ML-DSA-65/87)
// =============================================================================

/// Build canonical IETF LAMPS Composite pre-hash message:
/// `M' = Prefix || Domain || len(ctx) || ctx || SHA-512(message)`.
fn lamps_composite_m_prime(message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    if ctx.len() > 255 {
        anyhow::bail!("LAMPS composite context exceeds 255 bytes");
    }
    let msg_hash = digest::digest(&SHA512, message);
    let mut out = Vec::with_capacity(
        LAMPS_COMPOSITE_PREFIX.len()
            + LAMPS_OID_MLDSA65_ED25519_SHA512_DER.len()
            + 1
            + ctx.len()
            + msg_hash.as_ref().len(),
    );
    out.extend_from_slice(LAMPS_COMPOSITE_PREFIX);
    out.extend_from_slice(LAMPS_OID_MLDSA65_ED25519_SHA512_DER);
    out.push(ctx.len() as u8);
    out.extend_from_slice(ctx);
    out.extend_from_slice(msg_hash.as_ref());
    Ok(out)
}

/// Generate a keypair for `alg` returning `(secret_key_b64, public_key_b64)`.
pub fn generate_signing_keypair(alg: SignatureAlgorithm) -> Result<(String, String)> {
    match alg {
        SignatureAlgorithm::Ed25519 => {
            let (sk, pk) = ed25519_generate_keypair();
            Ok((sk, pk))
        }
        SignatureAlgorithm::MlDsa65 => {
            let mut seed = [0u8; ML_DSA_65_SEED_LEN];
            fill_random_bytes(&mut seed)?;
            let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed)
                .map_err(|_| anyhow!("ML-DSA-65 key generation failed"))?;
            Ok((B64.encode(seed), B64.encode(kp.public_key().as_ref())))
        }
        SignatureAlgorithm::MlDsa87 => {
            let mut seed = [0u8; ML_DSA_87_SEED_LEN];
            fill_random_bytes(&mut seed)?;
            let kp = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed)
                .map_err(|_| anyhow!("ML-DSA-87 key generation failed"))?;
            Ok((B64.encode(seed), B64.encode(kp.public_key().as_ref())))
        }
        SignatureAlgorithm::CompositeMlDsa65Ed25519 => {
            let mut ml_seed = [0u8; ML_DSA_65_SEED_LEN];
            fill_random_bytes(&mut ml_seed)?;
            let ml_kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &ml_seed)
                .map_err(|_| anyhow!("Composite ML-DSA-65 key generation failed"))?;
            let (ed_sk_b64, ed_pk_b64) = ed25519_generate_keypair();
            let ed_sk = decode_b64_compat(&ed_sk_b64)?;
            let ed_pk = decode_b64_compat(&ed_pk_b64)?;

            let mut comp_sk = Vec::with_capacity(COMPOSITE_MLDSA65_ED25519_SEED_LEN);
            comp_sk.extend_from_slice(&ml_seed);
            comp_sk.extend_from_slice(&ed_sk);

            let mut comp_pk = Vec::with_capacity(COMPOSITE_MLDSA65_ED25519_PUBKEY_LEN);
            comp_pk.extend_from_slice(ml_kp.public_key().as_ref());
            comp_pk.extend_from_slice(&ed_pk);
            Ok((B64.encode(comp_sk), B64.encode(comp_pk)))
        }
        SignatureAlgorithm::SlhDsaSha2_128s | SignatureAlgorithm::SlhDsaShake256s => {
            anyhow::bail!(
                "Signature algorithm '{}' requires optional `crypto-slh-dsa` feature (reserved in core)",
                alg.as_str()
            )
        }
    }
}

/// Sign `message` with `alg` and `secret_key_b64`, returning base64-encoded signature bytes.
pub fn sign_message(
    alg: SignatureAlgorithm,
    secret_key_b64: &str,
    message: &[u8],
) -> Result<String> {
    if alg == SignatureAlgorithm::Ed25519 {
        return ed25519_sign(secret_key_b64, message);
    }
    let sig_bytes = sign_message_raw(alg, secret_key_b64, message)?;
    Ok(B64.encode(sig_bytes))
}

/// Sign `message` returning raw signature bytes (zero base64 overhead for binary internal paths).
pub fn sign_message_raw(
    alg: SignatureAlgorithm,
    secret_key_b64: &str,
    message: &[u8],
) -> Result<Vec<u8>> {
    match alg {
        SignatureAlgorithm::Ed25519 => {
            let sig_b64 = ed25519_sign(secret_key_b64, message)?;
            decode_b64_compat(&sig_b64)
        }
        SignatureAlgorithm::MlDsa65 => {
            let seed = B64
                .decode(secret_key_b64.as_bytes())
                .map_err(|e| anyhow!("Invalid ML-DSA-65 secret key base64: {}", e))?;
            let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed)
                .map_err(|_| anyhow!("Invalid ML-DSA-65 seed"))?;
            let mut sig = vec![0u8; ML_DSA_65_SIG_LEN];
            let written = kp
                .sign(message, &mut sig)
                .map_err(|_| anyhow!("ML-DSA-65 signing failed"))?;
            sig.truncate(written);
            Ok(sig)
        }
        SignatureAlgorithm::MlDsa87 => {
            let seed = B64
                .decode(secret_key_b64.as_bytes())
                .map_err(|e| anyhow!("Invalid ML-DSA-87 secret key base64: {}", e))?;
            let kp = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed)
                .map_err(|_| anyhow!("Invalid ML-DSA-87 seed"))?;
            let mut sig = vec![0u8; ML_DSA_87_SIG_LEN];
            let written = kp
                .sign(message, &mut sig)
                .map_err(|_| anyhow!("ML-DSA-87 signing failed"))?;
            sig.truncate(written);
            Ok(sig)
        }
        SignatureAlgorithm::CompositeMlDsa65Ed25519 => {
            let raw_sk = B64
                .decode(secret_key_b64.as_bytes())
                .map_err(|e| anyhow!("Invalid composite secret key base64: {}", e))?;
            if raw_sk.len() != COMPOSITE_MLDSA65_ED25519_SEED_LEN {
                anyhow::bail!(
                    "Invalid composite secret key length: expected {}, got {}",
                    COMPOSITE_MLDSA65_ED25519_SEED_LEN,
                    raw_sk.len()
                );
            }
            let ml_seed = &raw_sk[..ML_DSA_65_SEED_LEN];
            let ed_sk_b64 = B64URL.encode(&raw_sk[ML_DSA_65_SEED_LEN..]);
            let m_prime = lamps_composite_m_prime(message, &[])?;

            let ml_kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, ml_seed)
                .map_err(|_| anyhow!("Invalid composite ML-DSA-65 seed"))?;
            let mut ml_sig = vec![0u8; ML_DSA_65_SIG_LEN];
            let ml_written = ml_kp
                .sign(&m_prime, &mut ml_sig)
                .map_err(|_| anyhow!("Composite ML-DSA-65 signing failed"))?;
            ml_sig.truncate(ml_written);

            let ed_sig_b64 = ed25519_sign(&ed_sk_b64, &m_prime)?;
            let ed_sig = decode_b64_compat(&ed_sig_b64)?;
            if ml_sig.len() != ML_DSA_65_SIG_LEN || ed_sig.len() != ED25519_SIG_LEN {
                anyhow::bail!("Unexpected composite component signature lengths");
            }
            let mut out = Vec::with_capacity(COMPOSITE_MLDSA65_ED25519_SIG_LEN);
            out.extend_from_slice(&ml_sig);
            out.extend_from_slice(&ed_sig);
            Ok(out)
        }
        SignatureAlgorithm::SlhDsaSha2_128s | SignatureAlgorithm::SlhDsaShake256s => {
            anyhow::bail!(
                "Signature algorithm '{}' requires optional `crypto-slh-dsa` feature",
                alg.as_str()
            )
        }
    }
}

/// Pre-parsed, `Arc`-cacheable verifying key eliminating repeated 1,952–2,592 B key parsing per request.
pub enum CachedVerifyingKey {
    Ed25519 {
        pubkey_b64: String,
    },
    MlDsa65 {
        parsed: ParsedPublicKey,
    },
    MlDsa87 {
        parsed: ParsedPublicKey,
    },
    CompositeMlDsa65Ed25519 {
        ml_parsed: ParsedPublicKey,
        ed_pubkey_b64: String,
    },
}

impl CachedVerifyingKey {
    pub fn parse(alg: SignatureAlgorithm, pubkey_b64: &str) -> Result<Self> {
        match alg {
            SignatureAlgorithm::Ed25519 => {
                let raw = decode_b64_compat(pubkey_b64)?;
                if raw.len() != ED25519_PUBKEY_LEN {
                    anyhow::bail!(
                        "Invalid Ed25519 pubkey length: expected {}, got {}",
                        ED25519_PUBKEY_LEN,
                        raw.len()
                    );
                }
                Ok(Self::Ed25519 {
                    pubkey_b64: B64URL.encode(&raw),
                })
            }
            SignatureAlgorithm::MlDsa65 => {
                let raw = B64
                    .decode(pubkey_b64.as_bytes())
                    .map_err(|e| anyhow!("Invalid ML-DSA-65 pubkey base64: {}", e))?;
                let parsed = ParsedPublicKey::new(&ML_DSA_65, &raw)
                    .map_err(|_| anyhow!("Invalid ML-DSA-65 public key bytes"))?;
                Ok(Self::MlDsa65 { parsed })
            }
            SignatureAlgorithm::MlDsa87 => {
                let raw = B64
                    .decode(pubkey_b64.as_bytes())
                    .map_err(|e| anyhow!("Invalid ML-DSA-87 pubkey base64: {}", e))?;
                let parsed = ParsedPublicKey::new(&ML_DSA_87, &raw)
                    .map_err(|_| anyhow!("Invalid ML-DSA-87 public key bytes"))?;
                Ok(Self::MlDsa87 { parsed })
            }
            SignatureAlgorithm::CompositeMlDsa65Ed25519 => {
                let raw = B64
                    .decode(pubkey_b64.as_bytes())
                    .map_err(|e| anyhow!("Invalid composite pubkey base64: {}", e))?;
                if raw.len() != COMPOSITE_MLDSA65_ED25519_PUBKEY_LEN {
                    anyhow::bail!(
                        "Invalid composite pubkey length: expected {}, got {}",
                        COMPOSITE_MLDSA65_ED25519_PUBKEY_LEN,
                        raw.len()
                    );
                }
                let ml_parsed = ParsedPublicKey::new(&ML_DSA_65, &raw[..ML_DSA_65_PUBKEY_LEN])
                    .map_err(|_| anyhow!("Invalid composite ML-DSA-65 public key component"))?;
                let ed_pubkey_b64 = B64URL.encode(&raw[ML_DSA_65_PUBKEY_LEN..]);
                Ok(Self::CompositeMlDsa65Ed25519 {
                    ml_parsed,
                    ed_pubkey_b64,
                })
            }
            SignatureAlgorithm::SlhDsaSha2_128s | SignatureAlgorithm::SlhDsaShake256s => {
                anyhow::bail!(
                    "Signature algorithm '{}' requires optional `crypto-slh-dsa` feature",
                    alg.as_str()
                )
            }
        }
    }

    pub fn verify_raw(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        match self {
            Self::Ed25519 { pubkey_b64 } => {
                if signature.len() != ED25519_SIG_LEN {
                    anyhow::bail!("Invalid Ed25519 signature length");
                }
                let sig_b64 = B64URL.encode(signature);
                if ed25519_verify(pubkey_b64, message, &sig_b64) {
                    Ok(())
                } else {
                    anyhow::bail!("Ed25519 signature verification failed")
                }
            }
            Self::MlDsa65 { parsed } => parsed
                .verify_sig(message, signature)
                .map_err(|_| anyhow!("ML-DSA-65 signature verification failed")),
            Self::MlDsa87 { parsed } => parsed
                .verify_sig(message, signature)
                .map_err(|_| anyhow!("ML-DSA-87 signature verification failed")),
            Self::CompositeMlDsa65Ed25519 {
                ml_parsed,
                ed_pubkey_b64,
            } => {
                if signature.len() != COMPOSITE_MLDSA65_ED25519_SIG_LEN {
                    anyhow::bail!(
                        "Invalid composite signature length: expected {}, got {}",
                        COMPOSITE_MLDSA65_ED25519_SIG_LEN,
                        signature.len()
                    );
                }
                let m_prime = lamps_composite_m_prime(message, &[])?;
                // Strict AND-composition: BOTH ML-DSA-65 and Ed25519 must succeed!
                ml_parsed
                    .verify_sig(&m_prime, &signature[..ML_DSA_65_SIG_LEN])
                    .map_err(|_| anyhow!("Composite ML-DSA-65 component verification failed"))?;
                let ed_sig_b64 = B64URL.encode(&signature[ML_DSA_65_SIG_LEN..]);
                if !ed25519_verify(ed_pubkey_b64, &m_prime, &ed_sig_b64) {
                    anyhow::bail!("Composite Ed25519 component verification failed");
                }
                Ok(())
            }
        }
    }

    pub fn verify_b64(&self, message: &[u8], signature_b64: &str) -> Result<()> {
        match self {
            Self::Ed25519 { pubkey_b64 } => {
                if ed25519_verify(pubkey_b64, message, signature_b64) {
                    Ok(())
                } else {
                    anyhow::bail!("Ed25519 signature verification failed")
                }
            }
            _ => {
                let raw = B64
                    .decode(signature_b64.as_bytes())
                    .map_err(|e| anyhow!("Invalid signature base64: {}", e))?;
                self.verify_raw(message, &raw)
            }
        }
    }
}

/// One-shot verification helper (prefer `CachedVerifyingKey` on hot paths).
pub fn verify_message(
    alg: SignatureAlgorithm,
    pubkey_b64: &str,
    message: &[u8],
    signature_b64: &str,
) -> Result<()> {
    let key = CachedVerifyingKey::parse(alg, pubkey_b64)?;
    key.verify_b64(message, signature_b64)
}

// =============================================================================
// 5. Standardized KEMs: CFRG X-Wing (ML-KEM-768 + X25519) & FIPS 203 ML-KEM-768/1024
// =============================================================================

/// Official CFRG X-Wing combiner (`draft-connolly-cfrg-xwing-kem`):
/// `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL)`.
pub fn xwing_combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    let mut ctx = DigestContext::new(&SHA3_256);
    ctx.update(ss_m);
    ctx.update(ss_x);
    ctx.update(ct_x);
    ctx.update(pk_x);
    ctx.update(&XWING_LABEL);
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Generate a KEM keypair returning `(decapsulation_secret_bytes, encapsulation_public_bytes)`.
pub fn kem_generate_keypair(alg: KemAlgorithm) -> Result<(Vec<u8>, Vec<u8>)> {
    match alg {
        KemAlgorithm::MlKem768 => {
            let dk = DecapsulationKey::generate(&ML_KEM_768)
                .map_err(|_| anyhow!("ML-KEM-768 key generation failed"))?;
            let ek = dk
                .encapsulation_key()
                .map_err(|_| anyhow!("ML-KEM-768 ek derivation failed"))?;
            let sk_bytes = dk
                .key_bytes()
                .map_err(|_| anyhow!("ML-KEM-768 dk export failed"))?;
            let pk_bytes = ek
                .key_bytes()
                .map_err(|_| anyhow!("ML-KEM-768 ek export failed"))?;
            Ok((sk_bytes.as_ref().to_vec(), pk_bytes.as_ref().to_vec()))
        }
        KemAlgorithm::MlKem1024 => {
            let dk = DecapsulationKey::generate(&ML_KEM_1024)
                .map_err(|_| anyhow!("ML-KEM-1024 key generation failed"))?;
            let ek = dk
                .encapsulation_key()
                .map_err(|_| anyhow!("ML-KEM-1024 ek derivation failed"))?;
            let sk_bytes = dk
                .key_bytes()
                .map_err(|_| anyhow!("ML-KEM-1024 dk export failed"))?;
            let pk_bytes = ek
                .key_bytes()
                .map_err(|_| anyhow!("ML-KEM-1024 ek export failed"))?;
            Ok((sk_bytes.as_ref().to_vec(), pk_bytes.as_ref().to_vec()))
        }
        KemAlgorithm::XWing768 => {
            let (ml_sk, ml_pk) = kem_generate_keypair(KemAlgorithm::MlKem768)?;
            let mut x_sk = [0u8; X25519_KEY_LEN];
            fill_random_bytes(&mut x_sk)?;
            let x_pk = x25519_public_from_scalar(&x_sk)?;

            let mut sk = Vec::with_capacity(XWING_SECRET_LEN);
            sk.extend_from_slice(&ml_sk);
            sk.extend_from_slice(&x_sk);

            let mut pk = Vec::with_capacity(XWING_PUBKEY_LEN);
            pk.extend_from_slice(&ml_pk);
            pk.extend_from_slice(&x_pk);
            Ok((sk, pk))
        }
    }
}

/// Encapsulate to `recipient_pubkey` returning `(ciphertext, shared_secret_32)`.
pub fn kem_encapsulate(alg: KemAlgorithm, recipient_pubkey: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    match alg {
        KemAlgorithm::MlKem768 => {
            let ek = EncapsulationKey::new(&ML_KEM_768, recipient_pubkey)
                .map_err(|_| anyhow!("Invalid ML-KEM-768 encapsulation key"))?;
            let (ct, ss) = ek
                .encapsulate()
                .map_err(|_| anyhow!("ML-KEM-768 encapsulate failed"))?;
            let mut ss_arr = [0u8; 32];
            ss_arr.copy_from_slice(ss.as_ref());
            Ok((ct.as_ref().to_vec(), ss_arr))
        }
        KemAlgorithm::MlKem1024 => {
            let ek = EncapsulationKey::new(&ML_KEM_1024, recipient_pubkey)
                .map_err(|_| anyhow!("Invalid ML-KEM-1024 encapsulation key"))?;
            let (ct, ss) = ek
                .encapsulate()
                .map_err(|_| anyhow!("ML-KEM-1024 encapsulate failed"))?;
            let mut ss_arr = [0u8; 32];
            ss_arr.copy_from_slice(ss.as_ref());
            Ok((ct.as_ref().to_vec(), ss_arr))
        }
        KemAlgorithm::XWing768 => {
            if recipient_pubkey.len() != XWING_PUBKEY_LEN {
                anyhow::bail!(
                    "Invalid X-Wing public key length: expected {}, got {}",
                    XWING_PUBKEY_LEN,
                    recipient_pubkey.len()
                );
            }
            let pk_m = &recipient_pubkey[..ML_KEM_768_PUBKEY_LEN];
            let pk_x = &recipient_pubkey[ML_KEM_768_PUBKEY_LEN..];

            let (ct_m, ss_m) = kem_encapsulate(KemAlgorithm::MlKem768, pk_m)?;
            let rng = SystemRandom::new();
            let eph = EphemeralPrivateKey::generate(&X25519, &rng)
                .map_err(|_| anyhow!("X-Wing ephemeral X25519 generation failed"))?;
            let ct_x_pub = eph
                .compute_public_key()
                .map_err(|_| anyhow!("X-Wing ephemeral X25519 pubkey failed"))?;
            let ct_x: [u8; 32] = ct_x_pub
                .as_ref()
                .try_into()
                .map_err(|_| anyhow!("Unexpected X25519 ephemeral pubkey length"))?;
            let ss_x: [u8; 32] = agree_ephemeral(
                eph,
                AgreementUnparsedPublicKey::new(&X25519, pk_x),
                anyhow!("X-Wing X25519 agreement failed"),
                |shared| {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(shared);
                    Ok(out)
                },
            )?;

            let ss = xwing_combiner(&ss_m, &ss_x, &ct_x, pk_x);
            let mut ct = Vec::with_capacity(XWING_CT_LEN);
            ct.extend_from_slice(&ct_m);
            ct.extend_from_slice(&ct_x);
            Ok((ct, ss))
        }
    }
}

/// Decapsulate `ciphertext` using borrowed slices (zero intermediate ciphertext clone).
pub fn kem_decapsulate(
    alg: KemAlgorithm,
    secret_key: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 32]> {
    match alg {
        KemAlgorithm::MlKem768 => {
            let dk = DecapsulationKey::new(&ML_KEM_768, secret_key)
                .map_err(|_| anyhow!("Invalid ML-KEM-768 decapsulation key"))?;
            let ss = dk
                .decapsulate(KemCiphertext::from(ciphertext))
                .map_err(|_| anyhow!("ML-KEM-768 decapsulation failed"))?;
            let mut out = [0u8; 32];
            out.copy_from_slice(ss.as_ref());
            Ok(out)
        }
        KemAlgorithm::MlKem1024 => {
            let dk = DecapsulationKey::new(&ML_KEM_1024, secret_key)
                .map_err(|_| anyhow!("Invalid ML-KEM-1024 decapsulation key"))?;
            let ss = dk
                .decapsulate(KemCiphertext::from(ciphertext))
                .map_err(|_| anyhow!("ML-KEM-1024 decapsulation failed"))?;
            let mut out = [0u8; 32];
            out.copy_from_slice(ss.as_ref());
            Ok(out)
        }
        KemAlgorithm::XWing768 => {
            if secret_key.len() != XWING_SECRET_LEN {
                anyhow::bail!(
                    "Invalid X-Wing secret key length: expected {}, got {}",
                    XWING_SECRET_LEN,
                    secret_key.len()
                );
            }
            if ciphertext.len() != XWING_CT_LEN {
                anyhow::bail!(
                    "Invalid X-Wing ciphertext length: expected {}, got {}",
                    XWING_CT_LEN,
                    ciphertext.len()
                );
            }
            let sk_m = &secret_key[..ML_KEM_768_SECRET_LEN];
            let sk_x = &secret_key[ML_KEM_768_SECRET_LEN..];
            let ct_m = &ciphertext[..ML_KEM_768_CT_LEN];
            let ct_x = &ciphertext[ML_KEM_768_CT_LEN..];

            let ss_m = kem_decapsulate(KemAlgorithm::MlKem768, sk_m, ct_m)?;
            let priv_x = AgreementPrivateKey::from_private_key(&X25519, sk_x)
                .map_err(|_| anyhow!("Invalid X-Wing X25519 secret key"))?;
            let pk_x_pub = priv_x
                .compute_public_key()
                .map_err(|_| anyhow!("Failed computing X-Wing X25519 pubkey"))?;
            let ss_x: [u8; 32] = agree(
                &priv_x,
                AgreementUnparsedPublicKey::new(&X25519, ct_x),
                anyhow!("X-Wing X25519 decapsulation agreement failed"),
                |shared| {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(shared);
                    Ok(out)
                },
            )?;
            Ok(xwing_combiner(&ss_m, &ss_x, ct_x, pk_x_pub.as_ref()))
        }
    }
}

// =============================================================================
// 6. HKDF-SHA256 & Authenticated Encryption (XChaCha20-Poly1305 / AES-256-GCM)
// =============================================================================

/// Derive a 32-byte key via RFC 5869 HKDF-SHA256.
pub fn hkdf_sha256_derive_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<[u8; 32]> {
    let salt_obj = hkdf::Salt::new(hkdf::HKDF_SHA256, salt);
    let prk = salt_obj.extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, hkdf::HKDF_SHA256)
        .map_err(|_| anyhow!("HKDF-SHA256 expand failed"))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| anyhow!("HKDF-SHA256 output fill failed"))?;
    Ok(out)
}

/// Seal `plaintext` with `aad` using `alg` and a 256-bit key, returning `(nonce, ciphertext)`.
pub fn aead_seal(
    alg: AeadAlgorithm,
    key_32: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut nonce = vec![0u8; alg.nonce_len()];
    fill_random_bytes(&mut nonce)?;
    let ct = aead_seal_with_nonce(alg, key_32, &nonce, aad, plaintext)?;
    Ok((nonce, ct))
}

/// Deterministic-nonce AEAD seal (used for chunked streams with counter-derived nonces).
pub fn aead_seal_with_nonce(
    alg: AeadAlgorithm,
    key_32: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != alg.nonce_len() {
        anyhow::bail!(
            "Invalid {} nonce length: expected {}, got {}",
            alg.as_str(),
            alg.nonce_len(),
            nonce.len()
        );
    }
    match alg {
        AeadAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new(key_32.into());
            let xnonce = XNonce::from_slice(nonce);
            cipher
                .encrypt(
                    xnonce,
                    AeadPayload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| anyhow!("XChaCha20-Poly1305 seal failed"))
        }
        AeadAlgorithm::Aes256Gcm => {
            let unbound = UnboundKey::new(&AES_256_GCM, key_32)
                .map_err(|_| anyhow!("Invalid AES-256-GCM key"))?;
            let key = LessSafeKey::new(unbound);
            let n = Nonce::try_assume_unique_for_key(nonce)
                .map_err(|_| anyhow!("Invalid AES-256-GCM nonce"))?;
            let mut in_out = plaintext.to_vec();
            key.seal_in_place_append_tag(n, Aad::from(aad), &mut in_out)
                .map_err(|_| anyhow!("AES-256-GCM seal failed"))?;
            Ok(in_out)
        }
    }
}

/// Open `ciphertext` with `nonce` and `aad`, failing closed on any AAD or ciphertext tampering.
pub fn aead_open(
    alg: AeadAlgorithm,
    key_32: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != alg.nonce_len() {
        anyhow::bail!(
            "Invalid {} nonce length: expected {}, got {}",
            alg.as_str(),
            alg.nonce_len(),
            nonce.len()
        );
    }
    match alg {
        AeadAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new(key_32.into());
            let xnonce = XNonce::from_slice(nonce);
            cipher
                .decrypt(
                    xnonce,
                    AeadPayload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| anyhow!("XChaCha20-Poly1305 authentication failed"))
        }
        AeadAlgorithm::Aes256Gcm => {
            let unbound = UnboundKey::new(&AES_256_GCM, key_32)
                .map_err(|_| anyhow!("Invalid AES-256-GCM key"))?;
            let key = LessSafeKey::new(unbound);
            let n = Nonce::try_assume_unique_for_key(nonce)
                .map_err(|_| anyhow!("Invalid AES-256-GCM nonce"))?;
            let mut in_out = ciphertext.to_vec();
            let pt = key
                .open_in_place(n, Aad::from(aad), &mut in_out)
                .map_err(|_| anyhow!("AES-256-GCM authentication failed"))?;
            Ok(pt.to_vec())
        }
    }
}

// =============================================================================
// 7. Downgrade-Resistant TLS 1.3 Post-Quantum `rustls::crypto::CryptoProvider`
// =============================================================================

/// Build a `rustls::crypto::CryptoProvider` enforcing the exact key-exchange groups permitted
/// by `profile` so classical-only TLS KX downgrades fail the TLS handshake deterministically.
pub fn build_rustls_provider_for_profile(profile: CryptoProfile) -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{self, kx_group};

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = match profile {
        CryptoProfile::MigrationHybrid => vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::X25519,
            kx_group::SECP384R1,
            kx_group::SECP256R1,
        ],
        CryptoProfile::HybridPqStandard => {
            vec![kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768]
        }
        CryptoProfile::PqOnlyStandard => vec![kx_group::MLKEM768, kx_group::MLKEM1024],
        CryptoProfile::PqHighAssurance => vec![kx_group::MLKEM1024],
    };
    provider
}

#[cfg(test)]
mod xwing_tests {
    use super::*;

    #[test]
    fn cfrg_xwing_combiner_matches_reference_sha3_256_vector() {
        // CFRG draft-connolly-cfrg-xwing-kem Section 5.2:
        // XWingLabel = 0x5c2e2f2f5e5c ("\.//^\")
        // Combiner(ss_M, ss_X, ct_X, pk_X) = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
        assert_eq!(XWING_LABEL, *b"\\.//^\\");
        assert_eq!(XWING_PUBKEY_LEN, 1184 + 32);
        assert_eq!(XWING_CT_LEN, 1088 + 32);

        let ss_m: Vec<u8> = (0u8..32).collect();
        let ss_x: Vec<u8> = (32u8..64).collect();
        let ct_x: Vec<u8> = (64u8..96).collect();
        let pk_x: Vec<u8> = (96u8..128).collect();
        let got = xwing_combiner(&ss_m, &ss_x, &ct_x, &pk_x);
        // Independently verified with Python hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + b"\x5c\x2e\x2f\x2f\x5e\x5c")
        assert_eq!(
            hex::encode(got),
            "0acca09f2fb739bc89668dbcd01ae5aebf9b72c6fe013297e3baa96854468491"
        );
    }

    #[test]
    fn cfrg_xwing_roundtrip_and_negative_tamper_checks() {
        let (sk, pk) = kem_generate_keypair(KemAlgorithm::XWing768).expect("xwing keygen");
        assert_eq!(pk.len(), XWING_PUBKEY_LEN);
        assert_eq!(sk.len(), XWING_SECRET_LEN);

        let (ct, ss_enc) = kem_encapsulate(KemAlgorithm::XWing768, &pk).expect("xwing encap");
        assert_eq!(ct.len(), XWING_CT_LEN);
        let ss_dec = kem_decapsulate(KemAlgorithm::XWing768, &sk, &ct).expect("xwing decap");
        assert_eq!(ss_enc, ss_dec, "X-Wing encap/decap shared secrets must match");

        // Negative 1: 1-bit flip in ML-KEM-768 ciphertext portion MUST produce a different implicit-rejection secret
        let mut ct_bad_ml = ct.clone();
        ct_bad_ml[0] ^= 0x01;
        let ss_bad_ml = kem_decapsulate(KemAlgorithm::XWing768, &sk, &ct_bad_ml).expect("implicit reject");
        assert_ne!(ss_enc, ss_bad_ml);

        // Negative 2: 1-bit flip in X25519 ephemeral ciphertext portion MUST produce a different combined secret
        let mut ct_bad_x = ct.clone();
        ct_bad_x[ML_KEM_768_CT_LEN] ^= 0x01;
        let ss_bad_x = kem_decapsulate(KemAlgorithm::XWing768, &sk, &ct_bad_x).expect("x25519 tampered");
        assert_ne!(ss_enc, ss_bad_x);

        // Negative 3: Truncated key or ciphertext MUST be rejected
        assert!(kem_encapsulate(KemAlgorithm::XWing768, &pk[..100]).is_err());
        assert!(kem_decapsulate(KemAlgorithm::XWing768, &sk, &ct[..100]).is_err());

        // Standalone ML-KEM-1024 is distinct from X-Wing768 (1568-byte pk vs 1216-byte pk)
        let (sk1024, pk1024) = kem_generate_keypair(KemAlgorithm::MlKem1024).expect("mlkem1024 keygen");
        assert_eq!(pk1024.len(), 1568);
        assert!(kem_encapsulate(KemAlgorithm::XWing768, &pk1024).is_err());
        let (ct1024, ss1) = kem_encapsulate(KemAlgorithm::MlKem1024, &pk1024).expect("mlkem1024 encap");
        let ss2 = kem_decapsulate(KemAlgorithm::MlKem1024, &sk1024, &ct1024).expect("mlkem1024 decap");
        assert_eq!(ss1, ss2);
    }
}
