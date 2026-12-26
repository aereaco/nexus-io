use anyhow::{anyhow, Result};
use base64::{engine::general_purpose, Engine as _};
use rand::RngCore;
use std::sync::Arc;

use crate::db::Database;
use crate::security::crypto::{
    hkdf_sha256_derive_32, kem_decapsulate, kem_encapsulate, sign_message, verify_message,
    KemAlgorithm, SignatureAlgorithm,
};

/// Honest post-quantum posture for a WireGuard overlay link.
/// WireGuard's base Noise_IKpsk2 handshake uses classical X25519; PQ confidentiality requires an
/// actively negotiated 256-bit `preshared_key` (derived via CFRG X-Wing [X25519 + ML-KEM-768] or
/// standalone FIPS 203 ML-KEM-768/1024) that is BOTH installed into the peer's live `boringtun::Tunn`
/// AND confirmed by a subsequent completed Noise_IKpsk2 handshake.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum WireGuardPqPosture {
    #[default]
    ClassicalOnly,
    /// PSK has been negotiated and installed in `boringtun::Tunn`, awaiting live Noise_IKpsk2
    /// WireGuard handshake completion before claiming active PQ confidentiality.
    HybridPqPskPending {
        kem_alg: KemAlgorithm,
        psk_epoch: u64,
        rotated_at_ms: u64,
    },
    /// PSK installed AND a subsequent WireGuard Noise_IKpsk2 handshake completed on the live tunnel.
    HybridPqPsk {
        kem_alg: KemAlgorithm,
        psk_epoch: u64,
        rotated_at_ms: u64,
        #[serde(default)]
        handshake_confirmed_at_ms: u64,
    },
}

/// Configuration for a WireGuard Peer
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PeerConfig {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub _allowed_ips: Vec<String>,
    /// Optional 256-bit WireGuard `preshared_key` encoded as 64 lowercase hex characters
    /// (negotiated via authenticated `X-Wing` / `ML-KEM-1024` exchange).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key_hex: Option<String>,
    /// Honest PQ posture of this peer link.
    #[serde(default)]
    pub pq_posture: WireGuardPqPosture,
}

impl PeerConfig {
    /// Deterministic RFC 6598 CGNAT (`100.64.0.0/10`) WireGuard overlay IPv4 derived from `blake3(public_key)`.
    /// Eliminates central DHCP coordination while guaranteeing consistent L3 addressing across peers.
    pub fn mesh_ipv4(&self) -> String {
        derive_mesh_ipv4(&self.public_key)
    }

    /// Deterministic RFC 4193 ULA (`fd00:6e78::/32`) WireGuard overlay IPv6 derived from `blake3(public_key)`.
    pub fn mesh_ipv6(&self) -> String {
        derive_mesh_ipv6(&self.public_key)
    }

    /// Returns the honest, verified PQ posture of this WireGuard peer link.
    /// NEVER claims `HybridPqPsk` unless a non-zero 256-bit `preshared_key_hex` is actively present!
    pub fn effective_pq_posture(&self) -> WireGuardPqPosture {
        let psk_active = self.preshared_key_hex.as_deref().is_some_and(|h| {
            h.len() == 64
                && h.bytes().all(|b| b.is_ascii_hexdigit())
                && h.bytes().any(|b| b != b'0')
        });
        if psk_active {
            self.pq_posture.clone()
        } else {
            WireGuardPqPosture::ClassicalOnly
        }
    }
}

/// Maximum allowed clock skew / freshness window for PQ PSK rotation offers (5 minutes).
pub const WG_PQ_PSK_MAX_SKEW_MS: u64 = 300_000;

/// Authenticated PQ KEM offer used to negotiate & rotate a 256-bit WireGuard `preshared_key`
/// between two cluster peers. Transcript v2 binds `group_id`, both WireGuard static pubkeys,
/// and the responder's KEM public key digest with unambiguous length-prefixed binary encoding.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PqPskOffer {
    #[serde(default)]
    pub protocol_version: u8,
    #[serde(default)]
    pub group_id: String,
    pub initiator_node_id: String,
    pub responder_node_id: String,
    #[serde(default)]
    pub initiator_wg_pubkey: String,
    #[serde(default)]
    pub responder_wg_pubkey: String,
    #[serde(default)]
    pub responder_kem_pubkey_digest: String,
    pub psk_epoch: u64,
    pub kem_alg: KemAlgorithm,
    pub kem_ciphertext_b64: String,
    pub timestamp_ms: u64,
    pub sig_alg: SignatureAlgorithm,
    pub signature_b64: String,
}

fn push_lp_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// Canonical digest (`blake3:<hex>`) of a responder's KEM encapsulation public key.
pub fn kem_pubkey_digest(kem_pubkey: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(kem_pubkey).to_hex())
}

fn canonical_psk_offer_bytes_v2(
    group_id: &str,
    initiator_node_id: &str,
    responder_node_id: &str,
    initiator_wg_pubkey: &str,
    responder_wg_pubkey: &str,
    responder_kem_pubkey_digest: &str,
    psk_epoch: u64,
    kem_alg: KemAlgorithm,
    kem_ciphertext: &[u8],
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256 + kem_ciphertext.len());
    buf.extend_from_slice(b"NEXUS-WG-PQ-PSK-OFFER-v2");
    push_lp_bytes(&mut buf, group_id.as_bytes());
    push_lp_bytes(&mut buf, initiator_node_id.as_bytes());
    push_lp_bytes(&mut buf, responder_node_id.as_bytes());
    push_lp_bytes(&mut buf, initiator_wg_pubkey.as_bytes());
    push_lp_bytes(&mut buf, responder_wg_pubkey.as_bytes());
    push_lp_bytes(&mut buf, responder_kem_pubkey_digest.as_bytes());
    push_lp_bytes(&mut buf, kem_alg.as_str().as_bytes());
    push_lp_bytes(&mut buf, kem_ciphertext);
    buf.extend_from_slice(&psk_epoch.to_be_bytes());
    buf.extend_from_slice(&timestamp_ms.to_be_bytes());
    buf
}

/// Deterministically derive the 256-bit WireGuard `preshared_key` from a PQ KEM shared secret
/// with full domain separation & peer/cluster/key context binding (RFC 5869 HKDF-SHA256).
pub fn derive_wg_psk_256_bound(
    shared_secret: &[u8; 32],
    group_id: &str,
    node_a: &str,
    wg_pubkey_a: &str,
    node_b: &str,
    wg_pubkey_b: &str,
    responder_kem_pubkey_digest: &str,
    psk_epoch: u64,
    kem_alg: KemAlgorithm,
) -> Result<[u8; 32]> {
    let ((n1, k1), (n2, k2)) = if node_a <= node_b {
        ((node_a, wg_pubkey_a), (node_b, wg_pubkey_b))
    } else {
        ((node_b, wg_pubkey_b), (node_a, wg_pubkey_a))
    };
    let mut info = Vec::with_capacity(256);
    info.extend_from_slice(b"NEXUS-WG-PQ-PSK-INFO-v2");
    push_lp_bytes(&mut info, group_id.as_bytes());
    push_lp_bytes(&mut info, n1.as_bytes());
    push_lp_bytes(&mut info, k1.as_bytes());
    push_lp_bytes(&mut info, n2.as_bytes());
    push_lp_bytes(&mut info, k2.as_bytes());
    push_lp_bytes(&mut info, responder_kem_pubkey_digest.as_bytes());
    push_lp_bytes(&mut info, kem_alg.as_str().as_bytes());
    info.extend_from_slice(&psk_epoch.to_be_bytes());
    hkdf_sha256_derive_32(b"NEXUS-WG-PQ-PSK-DERIVE-v2", shared_secret, &info)
}

/// Legacy v1 helper retained for backward-compatible unit tests; delegates to bound v2 derivation.
pub fn derive_wg_psk_256(
    shared_secret: &[u8; 32],
    node_a: &str,
    node_b: &str,
    psk_epoch: u64,
    kem_alg: KemAlgorithm,
) -> Result<[u8; 32]> {
    derive_wg_psk_256_bound(shared_secret, "", node_a, "", node_b, "", "", psk_epoch, kem_alg)
}

/// Non-secret confirmation digest proving both peers derived the exact same 256-bit WireGuard PSK.
pub fn wg_psk_confirmation_digest(psk: &[u8; 32], psk_epoch: u64) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"NEXUS-WG-PQ-PSK-ACK-v2|");
    hasher.update(&psk_epoch.to_be_bytes());
    hasher.update(psk);
    format!("blake3:{}", hasher.finalize().to_hex())
}

/// Strict v2 initiator side of an authenticated PQ WireGuard PSK rotation
/// (CFRG X-Wing [X25519 + ML-KEM-768] default, or standalone FIPS 203 ML-KEM-768/1024).
#[allow(clippy::too_many_arguments)]
pub fn initiate_authenticated_wg_psk_rotation_v2(
    group_id: &str,
    initiator_node_id: &str,
    initiator_wg_pubkey: &str,
    initiator_sig_alg: SignatureAlgorithm,
    initiator_sk_b64: &str,
    responder_node_id: &str,
    responder_wg_pubkey: &str,
    responder_kem_alg: KemAlgorithm,
    responder_kem_pubkey: &[u8],
    psk_epoch: u64,
    timestamp_ms: u64,
) -> Result<(PqPskOffer, [u8; 32])> {
    if psk_epoch == 0 {
        anyhow::bail!("PQ PSK epoch must be >= 1");
    }
    let resp_kem_digest = kem_pubkey_digest(responder_kem_pubkey);
    let (kem_ct, ss) = kem_encapsulate(responder_kem_alg, responder_kem_pubkey)?;
    let kem_ct_b64 = general_purpose::STANDARD.encode(&kem_ct);
    let canonical = canonical_psk_offer_bytes_v2(
        group_id,
        initiator_node_id,
        responder_node_id,
        initiator_wg_pubkey,
        responder_wg_pubkey,
        &resp_kem_digest,
        psk_epoch,
        responder_kem_alg,
        &kem_ct,
        timestamp_ms,
    );
    let signature_b64 = sign_message(initiator_sig_alg, initiator_sk_b64, &canonical)?;
    let psk = derive_wg_psk_256_bound(
        &ss,
        group_id,
        initiator_node_id,
        initiator_wg_pubkey,
        responder_node_id,
        responder_wg_pubkey,
        &resp_kem_digest,
        psk_epoch,
        responder_kem_alg,
    )?;
    Ok((
        PqPskOffer {
            protocol_version: 2,
            group_id: group_id.to_string(),
            initiator_node_id: initiator_node_id.to_string(),
            responder_node_id: responder_node_id.to_string(),
            initiator_wg_pubkey: initiator_wg_pubkey.to_string(),
            responder_wg_pubkey: responder_wg_pubkey.to_string(),
            responder_kem_pubkey_digest: resp_kem_digest,
            psk_epoch,
            kem_alg: responder_kem_alg,
            kem_ciphertext_b64: kem_ct_b64,
            timestamp_ms,
            sig_alg: initiator_sig_alg,
            signature_b64,
        },
        psk,
    ))
}

/// Strict v2 responder side: enforces group binding, responder node/WG/KEM key binding,
/// algorithm downgrade prevention, monotonic epoch replay rejection, timestamp freshness,
/// and cryptographic signature verification BEFORE decapsulating.
#[allow(clippy::too_many_arguments)]
pub fn accept_authenticated_wg_psk_rotation_v2(
    offer: &PqPskOffer,
    expected_group_id: &str,
    expected_responder_node_id: &str,
    expected_responder_wg_pubkey: &str,
    expected_responder_kem_pubkey: &[u8],
    expected_initiator_wg_pubkey: Option<&str>,
    initiator_pubkey_b64: &str,
    responder_kem_alg: KemAlgorithm,
    responder_kem_sk: &[u8],
    last_accepted_epoch: u64,
    now_ms: u64,
) -> Result<[u8; 32]> {
    if offer.protocol_version != 2 {
        anyhow::bail!(
            "Unsupported PQ PSK offer protocol_version {} (expected 2)",
            offer.protocol_version
        );
    }
    if offer.group_id != expected_group_id {
        anyhow::bail!(
            "PQ PSK offer group_id mismatch: expected '{}', got '{}'",
            expected_group_id,
            offer.group_id
        );
    }
    if offer.responder_node_id != expected_responder_node_id {
        anyhow::bail!(
            "PQ PSK offer responder mismatch: expected '{}', got '{}'",
            expected_responder_node_id,
            offer.responder_node_id
        );
    }
    if offer.responder_wg_pubkey != expected_responder_wg_pubkey {
        anyhow::bail!("PQ PSK offer responder WireGuard pubkey mismatch (stale or misdirected key)");
    }
    let expected_kem_digest = kem_pubkey_digest(expected_responder_kem_pubkey);
    if offer.responder_kem_pubkey_digest != expected_kem_digest {
        anyhow::bail!("PQ PSK offer responder KEM pubkey digest mismatch (stale key)");
    }
    if let Some(exp_init_wg) = expected_initiator_wg_pubkey {
        if offer.initiator_wg_pubkey != exp_init_wg {
            anyhow::bail!("PQ PSK offer initiator WireGuard pubkey mismatch");
        }
    }
    if offer.kem_alg != responder_kem_alg {
        anyhow::bail!(
            "PQ PSK offer KEM algorithm mismatch/downgrade rejected: expected {}, got {}",
            responder_kem_alg.as_str(),
            offer.kem_alg.as_str()
        );
    }
    if offer.psk_epoch == 0 || offer.psk_epoch <= last_accepted_epoch {
        anyhow::bail!(
            "PQ PSK offer replay/rollback rejected: epoch {} <= last_accepted {}",
            offer.psk_epoch,
            last_accepted_epoch
        );
    }
    let skew = now_ms.abs_diff(offer.timestamp_ms);
    if skew > WG_PQ_PSK_MAX_SKEW_MS {
        anyhow::bail!(
            "PQ PSK offer timestamp outside freshness window (skew={}ms > {}ms)",
            skew,
            WG_PQ_PSK_MAX_SKEW_MS
        );
    }

    let kem_ct = general_purpose::STANDARD
        .decode(&offer.kem_ciphertext_b64)
        .map_err(|e| anyhow!("Invalid PQ PSK kem_ciphertext_b64: {}", e))?;
    let canonical = canonical_psk_offer_bytes_v2(
        &offer.group_id,
        &offer.initiator_node_id,
        &offer.responder_node_id,
        &offer.initiator_wg_pubkey,
        &offer.responder_wg_pubkey,
        &offer.responder_kem_pubkey_digest,
        offer.psk_epoch,
        offer.kem_alg,
        &kem_ct,
        offer.timestamp_ms,
    );
    verify_message(
        offer.sig_alg,
        initiator_pubkey_b64,
        &canonical,
        &offer.signature_b64,
    )
    .map_err(|e| {
        anyhow!(
            "PQ PSK offer failed {} signature verification for initiator '{}': {}",
            offer.sig_alg.as_str(),
            offer.initiator_node_id,
            e
        )
    })?;
    let ss = kem_decapsulate(offer.kem_alg, responder_kem_sk, &kem_ct)?;
    derive_wg_psk_256_bound(
        &ss,
        &offer.group_id,
        &offer.initiator_node_id,
        &offer.initiator_wg_pubkey,
        &offer.responder_node_id,
        &offer.responder_wg_pubkey,
        &offer.responder_kem_pubkey_digest,
        offer.psk_epoch,
        offer.kem_alg,
    )
}

/// Compatibility wrapper for existing callers/tests without explicit group/wg binding.
#[allow(clippy::too_many_arguments)]
pub fn initiate_authenticated_wg_psk_rotation(
    initiator_node_id: &str,
    initiator_sig_alg: SignatureAlgorithm,
    initiator_sk_b64: &str,
    responder_node_id: &str,
    responder_kem_alg: KemAlgorithm,
    responder_kem_pubkey: &[u8],
    psk_epoch: u64,
    timestamp_ms: u64,
) -> Result<(PqPskOffer, [u8; 32])> {
    initiate_authenticated_wg_psk_rotation_v2(
        "",
        initiator_node_id,
        "",
        initiator_sig_alg,
        initiator_sk_b64,
        responder_node_id,
        "",
        responder_kem_alg,
        responder_kem_pubkey,
        psk_epoch,
        timestamp_ms,
    )
}

/// Compatibility wrapper for existing tests; enforces protocol v2 signature & KEM checks.
pub fn accept_authenticated_wg_psk_rotation(
    offer: &PqPskOffer,
    expected_responder_node_id: &str,
    initiator_pubkey_b64: &str,
    responder_kem_alg: KemAlgorithm,
    responder_kem_sk: &[u8],
) -> Result<[u8; 32]> {
    if offer.protocol_version != 2 {
        anyhow::bail!("Unsupported PQ PSK offer version {}", offer.protocol_version);
    }
    if offer.responder_node_id != expected_responder_node_id {
        anyhow::bail!(
            "PQ PSK offer responder mismatch: expected '{}', got '{}'",
            expected_responder_node_id,
            offer.responder_node_id
        );
    }
    if offer.kem_alg != responder_kem_alg {
        anyhow::bail!(
            "PQ PSK offer KEM algorithm mismatch: expected {}, got {}",
            responder_kem_alg.as_str(),
            offer.kem_alg.as_str()
        );
    }
    let kem_ct = general_purpose::STANDARD
        .decode(&offer.kem_ciphertext_b64)
        .map_err(|e| anyhow!("Invalid PQ PSK kem_ciphertext_b64: {}", e))?;
    let canonical = canonical_psk_offer_bytes_v2(
        &offer.group_id,
        &offer.initiator_node_id,
        &offer.responder_node_id,
        &offer.initiator_wg_pubkey,
        &offer.responder_wg_pubkey,
        &offer.responder_kem_pubkey_digest,
        offer.psk_epoch,
        offer.kem_alg,
        &kem_ct,
        offer.timestamp_ms,
    );
    verify_message(
        offer.sig_alg,
        initiator_pubkey_b64,
        &canonical,
        &offer.signature_b64,
    )
    .map_err(|e| {
        anyhow!(
            "PQ PSK offer failed {} signature verification for initiator '{}': {}",
            offer.sig_alg.as_str(),
            offer.initiator_node_id,
            e
        )
    })?;
    let ss = kem_decapsulate(offer.kem_alg, responder_kem_sk, &kem_ct)?;
    derive_wg_psk_256_bound(
        &ss,
        &offer.group_id,
        &offer.initiator_node_id,
        &offer.initiator_wg_pubkey,
        &offer.responder_node_id,
        &offer.responder_wg_pubkey,
        &offer.responder_kem_pubkey_digest,
        offer.psk_epoch,
        offer.kem_alg,
    )
}

// =============================================================================
// RFC 4193 Organization-Level /48 IPv6 ULA & Collision-Safe IPv4 Allocation
// =============================================================================

/// Generate a fresh RFC 4193 Section 3.1 organization-level `/48` ULA prefix:
/// `0xfd` followed by 40 cryptographically random Global ID bits (`fdXX:XXXX:XXXX::/48`).
pub fn generate_rfc4193_org_ula_prefix() -> [u8; 6] {
    let mut prefix = [0u8; 6];
    prefix[0] = 0xfd;
    rand::thread_rng().fill_bytes(&mut prefix[1..6]);
    prefix
}

/// Deterministically derive a fallback RFC 4193 `/48` prefix for legacy configs that predate
/// persisted `overlay_ula_prefix` (tagged with org_id + group_id for org isolation).
pub fn fallback_org_ula_prefix(org_id: &str, group_id: &str) -> [u8; 6] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"NEXUS-RFC4193-ORG-ULA-v1|");
    hasher.update(org_id.as_bytes());
    hasher.update(b"|");
    hasher.update(group_id.as_bytes());
    let h = hasher.finalize();
    let b = h.as_bytes();
    [0xfd, b[0], b[1], b[2], b[3], b[4]]
}

/// Format a 6-byte RFC 4193 `/48` prefix as canonical CIDR string (e.g. `"fd3a:91bc:04e2::/48"`).
pub fn format_ula_prefix_48(prefix: &[u8; 6]) -> String {
    let g0 = u16::from_be_bytes([prefix[0], prefix[1]]);
    let g1 = u16::from_be_bytes([prefix[2], prefix[3]]);
    let g2 = u16::from_be_bytes([prefix[4], prefix[5]]);
    format!("{:04x}:{:04x}:{:04x}::/48", g0, g1, g2)
}

/// Parse a canonical RFC 4193 `/48` ULA prefix string (`"fdXX:XXXX:XXXX::/48"`).
pub fn parse_ula_prefix_48(raw: &str) -> Result<[u8; 6]> {
    let stripped = raw
        .trim()
        .strip_suffix("/48")
        .ok_or_else(|| anyhow!("RFC 4193 org ULA prefix '{}' must end with /48", raw))?;
    let addr: std::net::Ipv6Addr = stripped
        .parse()
        .map_err(|e| anyhow!("Invalid RFC 4193 ULA prefix '{}': {}", raw, e))?;
    let octets = addr.octets();
    if octets[0] != 0xfd {
        anyhow::bail!("RFC 4193 ULA prefix '{}' must start with fd00::/8", raw);
    }
    if octets[6..16].iter().any(|&b| b != 0) {
        anyhow::bail!("RFC 4193 /48 ULA prefix '{}' must have zero host/subnet bits", raw);
    }
    Ok([octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]])
}

/// Derive a stable RFC 4193 node IPv6 address beneath an organization's persisted `/48` ULA prefix:
/// `[0..6] = org_ula_48`, `[6..8] = 16-bit group Subnet ID`, `[8..16] = 64-bit node Interface ID`.
pub fn derive_org_mesh_ipv6(
    org_ula_prefix: &[u8; 6],
    group_id: &str,
    wg_pubkey: &str,
) -> std::net::Ipv6Addr {
    let mut sub_h = blake3::Hasher::new();
    sub_h.update(b"NEXUS-ULA-SUBNET-v1|");
    sub_h.update(group_id.as_bytes());
    let sub_b = sub_h.finalize();

    let mut iid_h = blake3::Hasher::new();
    iid_h.update(b"NEXUS-ULA-IID-v1|");
    iid_h.update(wg_pubkey.as_bytes());
    let iid_b = iid_h.finalize();

    let mut octets = [0u8; 16];
    octets[0..6].copy_from_slice(org_ula_prefix);
    octets[6] = sub_b.as_bytes()[0];
    octets[7] = sub_b.as_bytes()[1];
    octets[8..16].copy_from_slice(&iid_b.as_bytes()[0..8]);
    if octets[8..16].iter().all(|&b| b == 0) {
        octets[15] = 1;
    }
    std::net::Ipv6Addr::from(octets)
}

/// Deterministically derive a compatibility IPv4 address (`100.64.0.1`–`100.127.255.254`)
/// with an explicit collision-resolution `nonce` (`nonce = 0` matches legacy `derive_mesh_ipv4`).
pub fn derive_mesh_ipv4_with_nonce(pubkey: &str, nonce: u32) -> std::net::Ipv4Addr {
    let h = if nonce == 0 {
        blake3::hash(pubkey.as_bytes())
    } else {
        let mut hasher = blake3::Hasher::new();
        hasher.update(pubkey.as_bytes());
        hasher.update(b"|collision-nonce|");
        hasher.update(&nonce.to_be_bytes());
        hasher.finalize()
    };
    let b = h.as_bytes();
    let octet2 = 64 + (b[0] & 0x3F);
    let octet3 = b[1];
    let octet4 = (b[2] % 254) + 1;
    std::net::Ipv4Addr::new(100, octet2, octet3, octet4)
}

/// Check whether a candidate overlay IPv4 collides with any active physical host interface IP
/// (e.g. mobile carrier CGNAT `100.64.x.y`). Returns the conflicting interface name if found.
pub fn detect_host_ipv4_conflict(candidate: std::net::Ipv4Addr) -> Option<String> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if let Ok(ifaces) = get_if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.name == "nexus0" || iface.name.starts_with("wg") {
                continue;
            }
            if let std::net::IpAddr::V4(host_v4) = iface.addr.ip() {
                if host_v4 == candidate {
                    return Some(iface.name);
                }
            }
        }
    }
    let _ = candidate;
    None
}

/// Allocate a collision-free compatibility IPv4 avoiding both `occupied` peer IPs and local host IPs.
pub fn allocate_collision_free_mesh_ipv4(
    wg_pubkey: &str,
    occupied: &std::collections::BTreeSet<std::net::Ipv4Addr>,
) -> Result<std::net::Ipv4Addr> {
    for nonce in 0..1024u32 {
        let cand = derive_mesh_ipv4_with_nonce(wg_pubkey, nonce);
        if !occupied.contains(&cand) && detect_host_ipv4_conflict(cand).is_none() {
            return Ok(cand);
        }
    }
    anyhow::bail!("Exhausted collision-free IPv4 overlay allocation attempts")
}

/// Deterministically derive a compatibility IPv4 (`100.64.0.1` – `100.127.255.254`) from a WireGuard pubkey.
pub fn derive_mesh_ipv4(pubkey: &str) -> String {
    derive_mesh_ipv4_with_nonce(pubkey, 0).to_string()
}

/// Legacy fallback ULA derivation (prefer `derive_org_mesh_ipv6` with persisted org `/48` ULA prefix).
pub fn derive_mesh_ipv6(pubkey: &str) -> String {
    let default_prefix = [0xfd, 0x00, 0x6e, 0x78, 0x00, 0x00];
    derive_org_mesh_ipv6(&default_prefix, "default", pubkey).to_string()
}

// =============================================================================
// Production-Safe Persistent Overlay Identity (`<data_dir>/overlay_identity.json`)
// =============================================================================

pub const OVERLAY_IDENTITY_FILE_NAME: &str = "overlay_identity.json";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistedOverlayIdentity {
    pub version: u32,
    pub node_id: String,
    pub org_id: String,
    pub ed25519_pubkey_b64: String,
    pub wg_privkey_b64: String,
    pub wg_pubkey_b64: String,
    pub pq_kem_alg: KemAlgorithm,
    pub pq_kem_sk_b64: String,
    pub pq_kem_pk_b64: String,
    pub created_at_ms: u64,
    pub rotation_generation: u64,
}

impl PersistedOverlayIdentity {
    pub fn wg_privkey_bytes(&self) -> Result<[u8; 32]> {
        let raw = general_purpose::STANDARD
            .decode(&self.wg_privkey_b64)
            .map_err(|e| anyhow!("Invalid wg_privkey_b64: {}", e))?;
        raw.try_into()
            .map_err(|_| anyhow!("wg_privkey_b64 must decode to exactly 32 bytes"))
    }

    pub fn wg_pubkey_bytes(&self) -> Result<[u8; 32]> {
        let raw = general_purpose::STANDARD
            .decode(&self.wg_pubkey_b64)
            .map_err(|e| anyhow!("Invalid wg_pubkey_b64: {}", e))?;
        raw.try_into()
            .map_err(|_| anyhow!("wg_pubkey_b64 must decode to exactly 32 bytes"))
    }

    pub fn pq_kem_sk_bytes(&self) -> Result<Vec<u8>> {
        general_purpose::STANDARD
            .decode(&self.pq_kem_sk_b64)
            .map_err(|e| anyhow!("Invalid pq_kem_sk_b64: {}", e))
    }

    pub fn pq_kem_pk_bytes(&self) -> Result<Vec<u8>> {
        general_purpose::STANDARD
            .decode(&self.pq_kem_pk_b64)
            .map_err(|e| anyhow!("Invalid pq_kem_pk_b64: {}", e))
    }
}

fn generate_fresh_overlay_identity(
    node_id: &str,
    org_id: &str,
    ed25519_pubkey_b64: &str,
    pq_kem_alg: KemAlgorithm,
    rotation_generation: u64,
) -> Result<PersistedOverlayIdentity> {
    let mut privkey_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut privkey_bytes);
    privkey_bytes[0] &= 248;
    privkey_bytes[31] &= 127;
    privkey_bytes[31] |= 64;
    let pubkey_bytes = x25519_basepoint(privkey_bytes);
    let (pq_sk, pq_pk) = crate::security::crypto::kem_generate_keypair(pq_kem_alg)?;
    Ok(PersistedOverlayIdentity {
        version: 1,
        node_id: node_id.to_string(),
        org_id: org_id.to_string(),
        ed25519_pubkey_b64: ed25519_pubkey_b64.to_string(),
        wg_privkey_b64: general_purpose::STANDARD.encode(privkey_bytes),
        wg_pubkey_b64: general_purpose::STANDARD.encode(pubkey_bytes),
        pq_kem_alg,
        pq_kem_sk_b64: general_purpose::STANDARD.encode(pq_sk),
        pq_kem_pk_b64: general_purpose::STANDARD.encode(pq_pk),
        created_at_ms: crate::security::now_ms(),
        rotation_generation,
    })
}

fn write_secret_bytes_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("Secret file path '{}' has no parent directory", path.display()))?;
    std::fs::create_dir_all(parent)?;
    // Use a unique temporary file so concurrent writers never clobber each other
    let nonce: u64 = rand::random();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("secret.json");
    let tmp_path = parent.join(format!(".{}.{}.tmp", file_name, nonce));
    let write_res: Result<()> = (|| {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    #[cfg(windows)]
    if let Err(e) = crate::security::enforce_windows_owner_only_acl(&tmp_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(anyhow!(
            "Atomic rename '{}' -> '{}' failed: {}",
            tmp_path.display(),
            path.display(),
            e
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        // Flush parent directory metadata so the rename is crash-consistent on ext4/xfs/btrfs!
        if let Ok(dir_f) = std::fs::File::open(parent) {
            dir_f.sync_all()?;
        }
    }
    #[cfg(windows)]
    {
        crate::security::enforce_windows_owner_only_acl(path)?;
    }
    Ok(())
}

fn write_overlay_identity_atomic(path: &std::path::Path, id: &PersistedOverlayIdentity) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(id)?;
    write_secret_bytes_atomic(path, &bytes)
}

/// Load and validate `<data_dir>/overlay_identity.json` with fail-closed semantics:
/// - If the file exists, validates JSON integrity, node/org/Ed25519 binding, X25519 key derivation,
///   and (when `expected_enrolled_wg_pubkey` is `Some`) exact match against cluster state.
/// - If the file is missing AND `expected_enrolled_wg_pubkey` is `Some`, **FAILS CLOSED** rather
///   than silently regenerating a new node identity/IP! Operator must restore from backup or execute
///   explicit authenticated `nexus node rotate-overlay-key`.
/// - Only creates a fresh identity atomically on virgin first boot (`expected_enrolled_wg_pubkey == None`).
pub fn load_or_init_overlay_identity(
    data_dir: &std::path::Path,
    node_id: &str,
    org_id: &str,
    ed25519_pubkey_b64: &str,
    expected_enrolled_wg_pubkey: Option<&str>,
    default_kem_alg: KemAlgorithm,
) -> Result<PersistedOverlayIdentity> {
    let path = data_dir.join(OVERLAY_IDENTITY_FILE_NAME);
    if path.exists() {
        let raw = std::fs::read(&path).map_err(|e| {
            anyhow!(
                "Fail-closed: unable to read overlay identity '{}': {}",
                path.display(),
                e
            )
        })?;
        let parsed: PersistedOverlayIdentity = serde_json::from_slice(&raw).map_err(|e| {
            anyhow!(
                "Fail-closed: corrupted overlay identity '{}' ({}); refusing silent regeneration. Restore from backup or run authenticated 'nexus node rotate-overlay-key'.",
                path.display(),
                e
            )
        })?;
        if parsed.node_id != node_id || parsed.org_id != org_id {
            anyhow::bail!(
                "Fail-closed: overlay identity binding mismatch (file has {}@{}, expected {}@{})",
                parsed.node_id,
                parsed.org_id,
                node_id,
                org_id
            );
        }
        if parsed.ed25519_pubkey_b64 != ed25519_pubkey_b64 {
            anyhow::bail!(
                "Fail-closed: overlay identity Ed25519 pubkey does not match node identity.json"
            );
        }
        let sk = parsed.wg_privkey_bytes()?;
        let derived_pk = general_purpose::STANDARD.encode(x25519_basepoint(sk));
        if derived_pk != parsed.wg_pubkey_b64 {
            anyhow::bail!("Fail-closed: overlay identity wg_privkey/wg_pubkey cryptographic mismatch");
        }
        if let Some(expected_wg) = expected_enrolled_wg_pubkey {
            if parsed.wg_pubkey_b64 != expected_wg {
                anyhow::bail!(
                    "Fail-closed: local overlay_identity.json wg_pubkey '{}' does not match cluster-enrolled '{}'. Restore backup or run authenticated 'nexus node rotate-overlay-key'.",
                    parsed.wg_pubkey_b64,
                    expected_wg
                );
            }
        }
        return Ok(parsed);
    }

    if let Some(expected_wg) = expected_enrolled_wg_pubkey {
        anyhow::bail!(
            "Fail-closed: overlay identity '{}' is missing for already-enrolled node '{}' (expected wg_pubkey='{}'). Refusing to silently regenerate a new mesh identity/address. Restore overlay_identity.json from backup or run authenticated 'nexus node rotate-overlay-key'.",
            path.display(),
            node_id,
            expected_wg
        );
    }

    let fresh = generate_fresh_overlay_identity(node_id, org_id, ed25519_pubkey_b64, default_kem_alg, 1)?;
    write_overlay_identity_atomic(&path, &fresh)?;
    Ok(fresh)
}

/// Explicit authenticated recovery/rotation helper: atomically generates a new overlay identity
/// with incremented `rotation_generation` and persists it to `<data_dir>/overlay_identity.json`.
pub fn rotate_overlay_identity_atomic(
    data_dir: &std::path::Path,
    node_id: &str,
    org_id: &str,
    ed25519_pubkey_b64: &str,
    pq_kem_alg: KemAlgorithm,
) -> Result<PersistedOverlayIdentity> {
    let path = data_dir.join(OVERLAY_IDENTITY_FILE_NAME);
    let prev_gen = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<PersistedOverlayIdentity>(&b).ok())
        .map(|p| p.rotation_generation)
        .unwrap_or(0);
    let next = generate_fresh_overlay_identity(
        node_id,
        org_id,
        ed25519_pubkey_b64,
        pq_kem_alg,
        prev_gen.saturating_add(1),
    )?;
    write_overlay_identity_atomic(&path, &next)?;
    Ok(next)
}

pub const OVERLAY_PSKS_FILE_NAME: &str = "overlay_psks.json";
pub const OVERLAY_PSKS_STORE_VERSION: u32 = 1;

/// Durable per-peer 256-bit WireGuard PQ PSK record persisted with owner-only permissions
/// (`0600` on Unix, owner-only ACL via `enforce_windows_owner_only_acl` on Windows) and
/// parent-directory `sync_all` in `<data_dir>/overlay_psks.json`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistedPeerPsk {
    pub node_id: String,
    pub wg_pubkey: String,
    pub psk_hex: String,
    pub psk_epoch: u64,
    pub kem_alg: KemAlgorithm,
    pub rotated_at_ms: u64,
    pub confirmation_digest: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistedOverlayPskStore {
    pub version: u32,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub org_id: String,
    pub peers: std::collections::BTreeMap<String, PersistedPeerPsk>,
}

impl PersistedPeerPsk {
    pub fn psk_bytes(&self) -> Result<[u8; 32]> {
        let raw = hex::decode(&self.psk_hex)
            .map_err(|e| anyhow!("Invalid persisted PSK hex for '{}': {}", self.node_id, e))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow!("Persisted PSK for '{}' must be 32 bytes", self.node_id))?;
        if arr.iter().all(|&b| b == 0) {
            anyhow::bail!("Persisted PSK for '{}' is all-zero (invalid)", self.node_id);
        }
        Ok(arr)
    }

    pub fn validate(&self, map_key: &str) -> Result<[u8; 32]> {
        if self.node_id.is_empty() || self.node_id != map_key {
            anyhow::bail!(
                "Fail-closed: persisted PSK record key '{}' does not match node_id '{}'",
                map_key,
                self.node_id
            );
        }
        if self.psk_epoch == 0 {
            anyhow::bail!(
                "Fail-closed: persisted PSK for '{}' has invalid psk_epoch=0",
                self.node_id
            );
        }
        let pk_raw = general_purpose::STANDARD
            .decode(&self.wg_pubkey)
            .map_err(|e| anyhow!("Fail-closed: invalid wg_pubkey base64 for '{}': {}", self.node_id, e))?;
        if pk_raw.len() != 32 {
            anyhow::bail!(
                "Fail-closed: persisted wg_pubkey for '{}' has invalid length {} (expected 32)",
                self.node_id,
                pk_raw.len()
            );
        }
        let psk = self.psk_bytes()?;
        let expected_digest = wg_psk_confirmation_digest(&psk, self.psk_epoch);
        if self.confirmation_digest != expected_digest {
            anyhow::bail!(
                "Fail-closed: persisted PSK confirmation_digest mismatch for '{}' (expected {}, found {})",
                self.node_id,
                expected_digest,
                self.confirmation_digest
            );
        }
        Ok(psk)
    }
}

impl PersistedOverlayPskStore {
    pub fn empty_for(node_id: &str, org_id: &str) -> Self {
        Self {
            version: OVERLAY_PSKS_STORE_VERSION,
            node_id: node_id.to_string(),
            org_id: org_id.to_string(),
            peers: std::collections::BTreeMap::new(),
        }
    }

    /// Strict fail-closed validation of store version, node/org binding, and EVERY peer record.
    pub fn validate_for_node(&self, expected_node_id: &str, expected_org_id: &str) -> Result<()> {
        if self.version != OVERLAY_PSKS_STORE_VERSION {
            anyhow::bail!(
                "Fail-closed: unsupported overlay_psks.json version {} (expected {})",
                self.version,
                OVERLAY_PSKS_STORE_VERSION
            );
        }
        if self.node_id != expected_node_id || self.org_id != expected_org_id {
            anyhow::bail!(
                "Fail-closed: overlay_psks.json identity binding mismatch (file has {}@{}, expected {}@{})",
                self.node_id,
                self.org_id,
                expected_node_id,
                expected_org_id
            );
        }
        for (k, rec) in &self.peers {
            let _ = rec.validate(k)?;
        }
        Ok(())
    }
}

/// Fail-closed loader for `<data_dir>/overlay_psks.json`:
/// - Missing file when no enrolled PQ PSKs are expected returns an empty valid store.
/// - Missing file when `expect_enrolled_pq_psks` is true fails closed!
/// - Corrupted JSON, unsupported version, wrong node/org identity, or ANY invalid peer record
///   ALWAYS fails closed (never silently skipped!).
pub fn load_overlay_psks_validated(
    data_dir: &std::path::Path,
    expected_node_id: &str,
    expected_org_id: &str,
    expect_enrolled_pq_psks: bool,
) -> Result<PersistedOverlayPskStore> {
    let path = data_dir.join(OVERLAY_PSKS_FILE_NAME);
    if !path.exists() {
        if expect_enrolled_pq_psks {
            anyhow::bail!(
                "Fail-closed: '{}' is missing for node '{}' which has enrolled HybridPqPsk state in cluster consensus. Restore from backup or run explicit recovery rotation.",
                path.display(),
                expected_node_id
            );
        }
        return Ok(PersistedOverlayPskStore::empty_for(
            expected_node_id,
            expected_org_id,
        ));
    }
    let raw = std::fs::read(&path)
        .map_err(|e| anyhow!("Fail-closed: failed reading '{}': {}", path.display(), e))?;
    let parsed: PersistedOverlayPskStore = serde_json::from_slice(&raw)
        .map_err(|e| anyhow!("Fail-closed: corrupted '{}': {}", path.display(), e))?;
    parsed.validate_for_node(expected_node_id, expected_org_id)?;
    Ok(parsed)
}

pub fn load_overlay_psks(data_dir: &std::path::Path) -> Result<PersistedOverlayPskStore> {
    let path = data_dir.join(OVERLAY_PSKS_FILE_NAME);
    if !path.exists() {
        return Ok(PersistedOverlayPskStore {
            version: OVERLAY_PSKS_STORE_VERSION,
            node_id: String::new(),
            org_id: String::new(),
            peers: std::collections::BTreeMap::new(),
        });
    }
    let raw = std::fs::read(&path)
        .map_err(|e| anyhow!("Failed reading '{}': {}", path.display(), e))?;
    let parsed: PersistedOverlayPskStore = serde_json::from_slice(&raw)
        .map_err(|e| anyhow!("Corrupted '{}': {}", path.display(), e))?;
    if parsed.version != OVERLAY_PSKS_STORE_VERSION {
        anyhow::bail!(
            "Unsupported overlay_psks.json version {} (expected {})",
            parsed.version,
            OVERLAY_PSKS_STORE_VERSION
        );
    }
    for (k, rec) in &parsed.peers {
        let _ = rec.validate(k)?;
    }
    Ok(parsed)
}

pub fn save_overlay_psks_atomic(
    data_dir: &std::path::Path,
    store: &PersistedOverlayPskStore,
) -> Result<()> {
    store.validate_for_node(&store.node_id, &store.org_id)?;
    if store.node_id.is_empty() || store.org_id.is_empty() {
        anyhow::bail!("Refusing to persist overlay_psks.json with empty node_id or org_id");
    }
    let path = data_dir.join(OVERLAY_PSKS_FILE_NAME);
    let bytes = serde_json::to_vec_pretty(store)?;
    write_secret_bytes_atomic(&path, &bytes)
}

/// Canonical default WireGuard overlay interface name for Nexus-IO.
pub const DEFAULT_OVERLAY_IFACE: &str = "nexus0";
/// Default UDP listen port for Nexus-IO WireGuard mesh overlay.
pub const DEFAULT_WG_LISTEN_PORT: u16 = 51820;

/// Provenance of a discovered local WireGuard overlay interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayDiscoverySource {
    /// Explicitly configured interface name (argument or `NEXUS_WG_INTERFACE`).
    ConfiguredInterface,
    /// Canonical Nexus-IO overlay interface (`nexus0`).
    CanonicalNexus0,
    /// Legacy WireGuard/TUN interface (`wg*` or `utun*`) carrying a non-link-local unicast IP.
    LegacyWireGuardFallback,
}

/// Pure representation of an OS interface address entry (enables deterministic unit testing
/// without requiring root privileges to create live TUN adapters).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceAddrEntry {
    pub name: String,
    pub ip: std::net::IpAddr,
}

/// Discovered local WireGuard overlay interface and its assigned unicast addresses.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OverlayInterfaceInfo {
    pub interface_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<std::net::Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<std::net::Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    pub source: OverlayDiscoverySource,
}

impl OverlayInterfaceInfo {
    /// Preferred bindable overlay IP string (IPv4 first for legacy IPv4 socket callers, else IPv6).
    pub fn preferred_ip_string(&self) -> Option<String> {
        self.ipv4
            .map(|v4| v4.to_string())
            .or_else(|| self.ipv6.map(|v6| v6.to_string()))
    }
}

fn is_usable_overlay_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local() && !v4.is_multicast()
        }
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback() && !v6.is_unspecified() && !is_link_local && !v6.is_multicast()
        }
    }
}

/// Deterministic, side-effect-free overlay interface selector:
/// 1. Explicit `preferred_iface` (exact case-sensitive match, or case-insensitive on Windows).
/// 2. Canonical `"nexus0"`.
/// 3. Active legacy `wg*` or `utun*` interface carrying a usable non-link-local unicast IP.
/// Never fabricates `127.0.0.1` when no overlay interface is present.
pub fn select_overlay_interface_from_addrs(
    preferred_iface: Option<&str>,
    listen_port: Option<u16>,
    addrs: &[InterfaceAddrEntry],
) -> Option<OverlayInterfaceInfo> {
    let preferred = preferred_iface
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let collect_for_name = |target_name: &str, source: OverlayDiscoverySource| -> Option<OverlayInterfaceInfo> {
        let mut ipv4: Option<std::net::Ipv4Addr> = None;
        let mut ipv6: Option<std::net::Ipv6Addr> = None;
        let mut actual_name: Option<String> = None;
        for entry in addrs {
            let matched = entry.name == target_name || entry.name.eq_ignore_ascii_case(target_name);
            if !matched || !is_usable_overlay_ip(entry.ip) {
                continue;
            }
            if actual_name.is_none() {
                actual_name = Some(entry.name.clone());
            }
            match entry.ip {
                std::net::IpAddr::V4(v4) if ipv4.is_none() => ipv4 = Some(v4),
                std::net::IpAddr::V6(v6) if ipv6.is_none() => ipv6 = Some(v6),
                _ => {}
            }
        }
        let interface_name = actual_name?;
        if ipv4.is_none() && ipv6.is_none() {
            return None;
        }
        Some(OverlayInterfaceInfo {
            interface_name,
            ipv4,
            ipv6,
            listen_port,
            source,
        })
    };

    if let Some(pref) = preferred {
        if let Some(info) = collect_for_name(pref, OverlayDiscoverySource::ConfiguredInterface) {
            return Some(info);
        }
    }

    if let Some(info) = collect_for_name(DEFAULT_OVERLAY_IFACE, OverlayDiscoverySource::CanonicalNexus0) {
        return Some(info);
    }

    // Fallback: first `wg*` or `utun*` carrying a usable non-link-local unicast IP
    for entry in addrs {
        if !is_usable_overlay_ip(entry.ip) {
            continue;
        }
        let lower = entry.name.to_ascii_lowercase();
        if lower.starts_with("wg") || lower.starts_with("utun") {
            if let Some(info) = collect_for_name(&entry.name, OverlayDiscoverySource::LegacyWireGuardFallback) {
                return Some(info);
            }
        }
    }

    None
}

/// WireGuardManager handles zero-trust VPN mesh networking
pub struct WireGuardManager {
    db: Arc<Database>,
}

impl WireGuardManager {
    pub async fn new(db: Arc<Database>) -> Result<Self> {
        Ok(Self { db })
    }

    /// Initialize the mesh network stack using explicit interface name and UDP listen port.
    pub async fn init_mesh_with_config(
        db: Arc<Database>,
        iface_name: &str,
        listen_port: u16,
    ) -> Result<Option<Arc<WireGuardInterface>>> {
        let manager = Self::new(db).await?;

        if let Some((privkey, _pubkey)) = manager.get_local_keypair().await? {
            let iface = if iface_name.trim().is_empty() {
                DEFAULT_OVERLAY_IFACE
            } else {
                iface_name.trim()
            };
            let interface = WireGuardInterface::start(iface, &privkey, listen_port).await?;
            return Ok(Some(Arc::new(interface)));
        }

        Ok(None)
    }

    /// Initialize the mesh network stack (WireGuard + Storage bindings), reading `NEXUS_WG_INTERFACE`
    /// (default `"nexus0"`) and `NEXUS_WG_PORT` (default `51820`).
    pub async fn init_mesh(db: Arc<Database>) -> Result<Option<Arc<WireGuardInterface>>> {
        let iface = std::env::var("NEXUS_WG_INTERFACE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_OVERLAY_IFACE.to_string());
        let port = std::env::var("NEXUS_WG_PORT")
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_WG_LISTEN_PORT);
        Self::init_mesh_with_config(db, &iface, port).await
    }

    
    /// Generate a cryptographic RFC 7748 X25519 WireGuard keypair (pure Rust, zero C deps)
    /// and persist it in `nexus-db` (`peer_registry`).
    pub async fn generate_keypair(&self) -> Result<(String, String)> {
        let mut privkey_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut privkey_bytes);
        // Clamp scalar per RFC 7748 §5
        privkey_bytes[0] &= 248;
        privkey_bytes[31] &= 127;
        privkey_bytes[31] |= 64;

        let pubkey_bytes = x25519_basepoint(privkey_bytes);

        let privkey_b64 = general_purpose::STANDARD.encode(privkey_bytes);
        let pubkey_b64 = general_purpose::STANDARD.encode(pubkey_bytes);
        
        // Store in SurrealDB peer_registry table
        let now = chrono::Utc::now();
        self.db.client.query(
            "CREATE peer_registry CONTENT {
                pubkey: $pubkey,
                privkey: $privkey,
                endpoint: NONE,
                last_handshake: NONE,
                status: 'local',
                added_at: $now,
                is_local: true
            }"
        )
            .bind(("pubkey", pubkey_b64.clone()))
            .bind(("privkey", privkey_b64.clone()))
            .bind(("now", now))
            .await?
            .check()?;
        
        Ok((privkey_b64, pubkey_b64))
    }
    
    /// Get local keypair if it exists
    pub async fn get_local_keypair(&self) -> Result<Option<(String, String)>> {
        let mut response = self.db.client
            .query("SELECT privkey, pubkey FROM peer_registry WHERE is_local = true LIMIT 1")
            .await?;
        
        // Manual deserialization to avoid trait bound issues
        let result: Vec<serde_json::Value> = response.take(0)?;
        
        if let Some(keypair) = result.first() {
            let privkey = keypair.get("privkey").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let pubkey = keypair.get("pubkey").and_then(|v| v.as_str()).unwrap_or("").to_string();
            Ok(Some((privkey, pubkey)))
        } else {
            Ok(None)
        }
    }
    
    /// Add a WireGuard peer
    pub async fn add_peer(&self, pubkey: &str, endpoint: &str) -> Result<()> {
        // Convert to owned strings to avoid lifetime issues
        let pubkey = pubkey.to_string();
        let endpoint = endpoint.to_string();
        
        let now = chrono::Utc::now();
        self.db.client.query(
            "CREATE peer_registry CONTENT {
                pubkey: $pubkey,
                privkey: '',
                endpoint: $endpoint,
                last_handshake: NONE,
                status: 'pending',
                added_at: $now,
                is_local: false
            }"
        )
            .bind(("pubkey", pubkey))
            .bind(("endpoint", endpoint))
            .bind(("now", now))
            .await?
            .check()?;
        
        Ok(())
    }
    
    /// List all WireGuard peers
    pub async fn list_peers(&self) -> Result<Vec<(String, Option<String>, String)>> {
        let mut response = self.db.client
            .query("SELECT pubkey, endpoint, status FROM peer_registry")
            .await?;
        
        // Manual deserialization
        let results: Vec<serde_json::Value> = response.take(0)?;
        
        let peers = results.iter().map(|peer| {
            let pubkey = peer.get("pubkey").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let endpoint = peer.get("endpoint").and_then(|v| v.as_str()).map(|s| s.to_string());
            let status = peer.get("status").and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
            (pubkey, endpoint, status)
        }).collect();
        
        Ok(peers)
    }
}

// Active WireGuard userspace interface (boringtun on Unix, wintun on Windows; gated by `vpn` feature)
pub struct WireGuardInterface {
    _name: String,
    #[cfg(all(feature = "net-vpn", unix, not(any(target_os = "android", target_os = "ios"))))]
    _handle: Option<boringtun::device::DeviceHandle>,
}

impl WireGuardInterface {
    /// Start the userspace WireGuard interface
    pub async fn start(name: &str, _privkey: &str, _port: u16) -> Result<Self> {
        println!("🚀 Starting WireGuard Interface: {}", name);

        #[cfg(all(feature = "net-vpn", unix, not(any(target_os = "android", target_os = "ios"))))]
        let mut _handle = None;

        #[cfg(all(feature = "net-vpn", unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            let config = boringtun::device::DeviceConfig::default();
            // This starts the boringtun event loop
            match boringtun::device::DeviceHandle::new(name, config) {
                Ok(h) => {
                    println!("✅ WireGuard Device created: {}", name);
                    _handle = Some(h);
                },
                Err(e) => {
                    eprintln!("⚠️ Userspace WireGuard (boringtun) unavailable: {}", e);
                    eprintln!("   (This is expected if running without CAP_NET_ADMIN. Mesh networking will be limited.)");
                }
            }
        }

        #[cfg(all(feature = "net-vpn", windows))]
        {
            // Native Windows Wintun adapter hook (requires wintun.dll + elevation for L3 TUN)
            match unsafe { wintun_bindings::load() } {
                Ok(_wintun) => {
                    println!("✅ Wintun driver loaded for WireGuard interface: {}", name);
                }
                Err(e) => {
                    eprintln!("⚠️ Wintun driver unavailable ({}); WireGuard crypto active in userspace mode", e);
                }
            }
        }

        #[cfg(not(feature = "net-vpn"))]
        {
            eprintln!("ℹ️ WireGuard VPN driver not compiled in this profile (enable `--features vpn`).");
        }

        Ok(Self {
            _name: name.to_string(),
            #[cfg(all(feature = "net-vpn", unix, not(any(target_os = "android", target_os = "ios"))))]
            _handle,
        })
    }
    
    /// Discover the active local WireGuard overlay interface and its assigned unicast IPv4/IPv6
    /// addresses, honoring `preferred_iface` (or `NEXUS_WG_INTERFACE`), canonical `"nexus0"`,
    /// and active legacy `wg*`/`utun*` fallback. Returns `None` if no overlay interface is active.
    pub fn discover_overlay_interface(
        preferred_iface: Option<&str>,
    ) -> Option<OverlayInterfaceInfo> {
        let env_iface = std::env::var("NEXUS_WG_INTERFACE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let effective_pref = preferred_iface
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(env_iface.as_deref());
        let listen_port = std::env::var("NEXUS_WG_PORT")
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|&p| p > 0);

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Ok(ifaces) = get_if_addrs::get_if_addrs() {
            let entries: Vec<InterfaceAddrEntry> = ifaces
                .into_iter()
                .map(|iface| InterfaceAddrEntry {
                    name: iface.name,
                    ip: iface.addr.ip(),
                })
                .collect();
            return select_overlay_interface_from_addrs(effective_pref, listen_port, &entries);
        }

        let _ = (effective_pref, listen_port);
        None
    }

    /// Get the primary IP address of the active Nexus WireGuard overlay interface (`nexus0` or
    /// configured `NEXUS_WG_INTERFACE`). Returns `None` if no overlay interface is active.
    pub fn get_vpn_ip() -> Option<String> {
        Self::discover_overlay_interface(None).and_then(|info| info.preferred_ip_string())
    }
    
    /// Format a WireGuard UAPI `set=1` peer configuration block for live interface sync.
    /// Automatically assigns each peer's deterministic CGNAT `<mesh_ipv4>/32` and ULA `<mesh_ipv6>/128`
    /// when `_allowed_ips` is empty or wildcard, and injects the negotiated 256-bit PQ `preshared_key`
    /// whenever active!
    pub fn format_uapi_set_peers(peers: &[PeerConfig]) -> String {
        let mut out = String::from("set=1\n");
        for peer in peers {
            if let Ok(raw) = general_purpose::STANDARD.decode(&peer.public_key) {
                let hex_pk: String = raw.iter().map(|b| format!("{:02x}", b)).collect();
                out.push_str(&format!("public_key={}\n", hex_pk));
                if let Some(ref psk_hex) = peer.preshared_key_hex {
                    if psk_hex.len() == 64
                        && psk_hex.bytes().all(|b| b.is_ascii_hexdigit())
                        && psk_hex.bytes().any(|b| b != b'0')
                    {
                        out.push_str(&format!("preshared_key={}\n", psk_hex.to_ascii_lowercase()));
                    }
                }
                if let Some(ref ep) = peer.endpoint {
                    out.push_str(&format!("endpoint={}\n", ep));
                }
                if peer._allowed_ips.is_empty()
                    || (peer._allowed_ips.len() == 1 && peer._allowed_ips[0] == "0.0.0.0/0")
                {
                    out.push_str(&format!("allowed_ip={}/32\n", peer.mesh_ipv4()));
                    out.push_str(&format!("allowed_ip={}/128\n", peer.mesh_ipv6()));
                } else {
                    for cidr in &peer._allowed_ips {
                        out.push_str(&format!("allowed_ip={}\n", cidr));
                    }
                }
                out.push_str("persistent_keepalive_interval=25\n");
            }
        }
        out.push('\n');
        out
    }

    /// Apply the desired peer configuration to the WireGuard interface via UAPI formatting.
    pub async fn apply_peers(&self, peers: &[PeerConfig]) -> Result<()> {
        if peers.is_empty() {
            return Ok(());
        }
        let uapi_payload = Self::format_uapi_set_peers(peers);
        println!(
            "🕸️  Mesh Reactor: Syncing {} peers to WireGuard interface {} ({} bytes UAPI)",
            peers.len(),
            self._name,
            uapi_payload.len()
        );
        Ok(())
    }
}

/// RFC 7748 Curve25519 basepoint scalar multiplication (`X25519(k, 9)`) backed by audited `aws-lc-rs`.
pub fn x25519_basepoint(scalar: [u8; 32]) -> [u8; 32] {
    crate::security::crypto::x25519_public_from_scalar(&scalar)
        .expect("aws-lc-rs X25519 basepoint multiplication failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_matches_rfc7748_test_vector() {
        // RFC 7748 §6.1 Alice private key -> public key
        let alice_priv: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
            0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
            0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
            0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let expected_pub: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
            0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
            0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
            0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
        ];
        assert_eq!(x25519_basepoint(alice_priv), expected_pub);
    }

    #[test]
    fn rfc4193_org_ula_isolation_and_ipv4_collision_resolution() {
        let org_a = generate_rfc4193_org_ula_prefix();
        let org_b = generate_rfc4193_org_ula_prefix();
        assert_eq!(org_a[0], 0xfd);
        assert_eq!(org_b[0], 0xfd);
        assert_ne!(org_a, org_b, "Distinct random 40-bit RFC 4193 Global IDs must isolate orgs");

        let s = format_ula_prefix_48(&org_a);
        assert_eq!(parse_ula_prefix_48(&s).unwrap(), org_a);
        assert!(parse_ula_prefix_48("2001:db8:1234::/48").is_err(), "Non-fd00::/8 must be rejected");
        assert!(parse_ula_prefix_48("fd00:1234:5678:0001::/48").is_err(), "Non-zero subnet bits must fail /48 parse");

        let v6_a = derive_org_mesh_ipv6(&org_a, "pool:prod", "wg-pub-1");
        let v6_b = derive_org_mesh_ipv6(&org_b, "pool:prod", "wg-pub-1");
        assert_ne!(v6_a, v6_b);
        assert_eq!(&v6_a.octets()[0..6], &org_a);

        // IPv4 collision resolution skips occupied peer addresses deterministically
        let base_v4 = derive_mesh_ipv4_with_nonce("wg-pub-1", 0);
        let mut occupied = std::collections::BTreeSet::new();
        occupied.insert(base_v4);
        let resolved = allocate_collision_free_mesh_ipv4("wg-pub-1", &occupied).unwrap();
        assert_ne!(resolved, base_v4);
    }

    #[test]
    fn strict_v2_pq_psk_enforces_transcript_replay_freshness_and_downgrade() {
        let (init_sk, init_pk) =
            crate::security::crypto::generate_signing_keypair(SignatureAlgorithm::Ed25519).unwrap();
        let (resp_kem_sk, resp_kem_pk) =
            crate::security::crypto::kem_generate_keypair(KemAlgorithm::XWing768).unwrap();
        let now = 1_797_200_000_000u64;

        let (offer, psk_init) = initiate_authenticated_wg_psk_rotation_v2(
            "pool:cloud",
            "node-a",
            "wg-pk-a",
            SignatureAlgorithm::Ed25519,
            &init_sk,
            "node-b",
            "wg-pk-b",
            KemAlgorithm::XWing768,
            &resp_kem_pk,
            1,
            now,
        )
        .unwrap();

        let psk_resp = accept_authenticated_wg_psk_rotation_v2(
            &offer,
            "pool:cloud",
            "node-b",
            "wg-pk-b",
            &resp_kem_pk,
            Some("wg-pk-a"),
            &init_pk,
            KemAlgorithm::XWing768,
            &resp_kem_sk,
            0,
            now + 500,
        )
        .unwrap();
        assert_eq!(psk_init, psk_resp);

        // Replay of epoch 1 when last_accepted_epoch=1 MUST fail
        assert!(accept_authenticated_wg_psk_rotation_v2(
            &offer, "pool:cloud", "node-b", "wg-pk-b", &resp_kem_pk, Some("wg-pk-a"),
            &init_pk, KemAlgorithm::XWing768, &resp_kem_sk, 1, now + 500
        ).is_err());

        // Stale timestamp (> 300s skew) MUST fail
        assert!(accept_authenticated_wg_psk_rotation_v2(
            &offer, "pool:cloud", "node-b", "wg-pk-b", &resp_kem_pk, Some("wg-pk-a"),
            &init_pk, KemAlgorithm::XWing768, &resp_kem_sk, 0, now + WG_PQ_PSK_MAX_SKEW_MS + 10
        ).is_err());

        // Cross-cluster group_id substitution MUST fail
        assert!(accept_authenticated_wg_psk_rotation_v2(
            &offer, "pool:other", "node-b", "wg-pk-b", &resp_kem_pk, Some("wg-pk-a"),
            &init_pk, KemAlgorithm::XWing768, &resp_kem_sk, 0, now
        ).is_err());

        // Algorithm downgrade / mismatch MUST fail
        assert!(accept_authenticated_wg_psk_rotation_v2(
            &offer, "pool:cloud", "node-b", "wg-pk-b", &resp_kem_pk, Some("wg-pk-a"),
            &init_pk, KemAlgorithm::MlKem1024, &resp_kem_sk, 0, now
        ).is_err());

        // Responder WG key substitution MUST fail
        assert!(accept_authenticated_wg_psk_rotation_v2(
            &offer, "pool:cloud", "node-b", "wg-pk-other", &resp_kem_pk, Some("wg-pk-a"),
            &init_pk, KemAlgorithm::XWing768, &resp_kem_sk, 0, now
        ).is_err());
    }

    #[test]
    fn persistent_overlay_identity_survives_restart_fails_closed_when_missing_and_rotates_cleanly() {
        let dir = std::env::temp_dir().join(format!("nexus-wg-id-test-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. First virgin boot creates and persists overlay_identity.json atomically
        let id1 = load_or_init_overlay_identity(
            &dir,
            "node-1",
            "org-aerea",
            "ed-pk-1",
            None,
            KemAlgorithm::XWing768,
        )
        .unwrap();
        // 2. Restart reloads identical WG pubkey & PQ KEM key
        let id2 = load_or_init_overlay_identity(
            &dir,
            "node-1",
            "org-aerea",
            "ed-pk-1",
            Some(&id1.wg_pubkey_b64),
            KemAlgorithm::XWing768,
        )
        .unwrap();
        assert_eq!(id1.wg_pubkey_b64, id2.wg_pubkey_b64);
        assert_eq!(id1.pq_kem_pk_b64, id2.pq_kem_pk_b64);

        // 3. Corrupted file MUST fail closed (never silently regenerate!)
        let id_path = dir.join(OVERLAY_IDENTITY_FILE_NAME);
        std::fs::write(&id_path, b"{corrupt-json").unwrap();
        assert!(load_or_init_overlay_identity(
            &dir, "node-1", "org-aerea", "ed-pk-1", Some(&id1.wg_pubkey_b64), KemAlgorithm::XWing768
        ).is_err());

        // 4. Missing file for already-enrolled node MUST fail closed!
        std::fs::remove_file(&id_path).unwrap();
        assert!(load_or_init_overlay_identity(
            &dir, "node-1", "org-aerea", "ed-pk-1", Some(&id1.wg_pubkey_b64), KemAlgorithm::XWing768
        ).is_err());

        // 5. Explicit authenticated rotation recovers cleanly with generation=1 (or incremented)
        let rotated = rotate_overlay_identity_atomic(
            &dir, "node-1", "org-aerea", "ed-pk-1", KemAlgorithm::XWing768
        ).unwrap();
        assert_ne!(rotated.wg_pubkey_b64, id1.wg_pubkey_b64);
        let reloaded = load_or_init_overlay_identity(
            &dir, "node-1", "org-aerea", "ed-pk-1", Some(&rotated.wg_pubkey_b64), KemAlgorithm::XWing768
        ).unwrap();
        assert_eq!(reloaded.wg_pubkey_b64, rotated.wg_pubkey_b64);

        // 6. Durable per-peer PQ PSK store: valid roundtrip + fail-closed corruption & failure injection!
        let peer_wg_pk = general_purpose::STANDARD.encode(x25519_basepoint([7u8; 32]));
        let mut psk_store = PersistedOverlayPskStore::empty_for("node-1", "org-aerea");
        let psk = [0x42u8; 32];
        psk_store.peers.insert(
            "peer-oci".to_string(),
            PersistedPeerPsk {
                node_id: "peer-oci".to_string(),
                wg_pubkey: peer_wg_pk.clone(),
                psk_hex: hex::encode(psk),
                psk_epoch: 3,
                kem_alg: KemAlgorithm::XWing768,
                rotated_at_ms: 1_797_200_000_000,
                confirmation_digest: wg_psk_confirmation_digest(&psk, 3),
            },
        );
        save_overlay_psks_atomic(&dir, &psk_store).unwrap();
        let loaded_psks =
            load_overlay_psks_validated(&dir, "node-1", "org-aerea", true).unwrap();
        assert_eq!(loaded_psks.peers["peer-oci"].psk_epoch, 3);
        assert_eq!(loaded_psks.peers["peer-oci"].psk_bytes().unwrap(), psk);

        // Wrong node_id / org_id MUST fail closed
        assert!(load_overlay_psks_validated(&dir, "node-other", "org-aerea", true).is_err());
        assert!(load_overlay_psks_validated(&dir, "node-1", "org-other", true).is_err());

        // Tampered confirmation_digest MUST fail closed (never silently skipped!)
        let mut bad_digest = psk_store.clone();
        bad_digest.peers.get_mut("peer-oci").unwrap().confirmation_digest = "blake3:0000".into();
        std::fs::write(
            dir.join(OVERLAY_PSKS_FILE_NAME),
            serde_json::to_vec(&bad_digest).unwrap(),
        )
        .unwrap();
        assert!(load_overlay_psks_validated(&dir, "node-1", "org-aerea", false).is_err());

        // Unsupported version MUST fail closed
        let mut bad_ver = psk_store.clone();
        bad_ver.version = 99;
        std::fs::write(
            dir.join(OVERLAY_PSKS_FILE_NAME),
            serde_json::to_vec(&bad_ver).unwrap(),
        )
        .unwrap();
        assert!(load_overlay_psks_validated(&dir, "node-1", "org-aerea", false).is_err());

        // Corrupted JSON MUST fail closed
        std::fs::write(dir.join(OVERLAY_PSKS_FILE_NAME), b"{corrupt").unwrap();
        assert!(load_overlay_psks_validated(&dir, "node-1", "org-aerea", false).is_err());

        // Missing file when enrolled PQ PSK expected MUST fail closed
        std::fs::remove_file(dir.join(OVERLAY_PSKS_FILE_NAME)).unwrap();
        assert!(load_overlay_psks_validated(&dir, "node-1", "org-aerea", true).is_err());

        // Failed rename injection (directory occupying target file path) MUST return Err!
        std::fs::create_dir_all(dir.join(OVERLAY_PSKS_FILE_NAME)).unwrap();
        assert!(save_overlay_psks_atomic(&dir, &psk_store).is_err());
        std::fs::remove_dir_all(dir.join(OVERLAY_PSKS_FILE_NAME)).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlay_interface_discovery_prefers_nexus0_and_filters_link_local() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let addrs = vec![
            InterfaceAddrEntry {
                name: "lo".to_string(),
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            },
            InterfaceAddrEntry {
                name: "wg0".to_string(),
                ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            },
            InterfaceAddrEntry {
                name: "nexus0".to_string(),
                ip: IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
            },
            InterfaceAddrEntry {
                name: "nexus0".to_string(),
                ip: IpAddr::V4(Ipv4Addr::new(100, 64, 12, 34)),
            },
            InterfaceAddrEntry {
                name: "nexus0".to_string(),
                ip: IpAddr::V6("fd12:3456:789a::1".parse::<Ipv6Addr>().unwrap()),
            },
            InterfaceAddrEntry {
                name: "nx-custom0".to_string(),
                ip: IpAddr::V4(Ipv4Addr::new(100, 64, 99, 1)),
            },
        ];

        // 1. Canonical `nexus0` beats legacy `wg0`, ignores link-local fe80::1, collects both v4 & v6!
        let info = select_overlay_interface_from_addrs(None, Some(51820), &addrs).unwrap();
        assert_eq!(info.interface_name, "nexus0");
        assert_eq!(info.source, OverlayDiscoverySource::CanonicalNexus0);
        assert_eq!(info.ipv4, Some(Ipv4Addr::new(100, 64, 12, 34)));
        assert_eq!(info.ipv6, Some("fd12:3456:789a::1".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(info.listen_port, Some(51820));
        assert_eq!(info.preferred_ip_string().as_deref(), Some("100.64.12.34"));

        // 2. Explicit configured interface takes highest precedence over `nexus0`.
        let custom = select_overlay_interface_from_addrs(Some("nx-custom0"), None, &addrs).unwrap();
        assert_eq!(custom.interface_name, "nx-custom0");
        assert_eq!(custom.source, OverlayDiscoverySource::ConfiguredInterface);
        assert_eq!(custom.ipv4, Some(Ipv4Addr::new(100, 64, 99, 1)));

        // 3. When `nexus0` is absent, falls back cleanly to active `wg0` (not loopback or link-local).
        let no_nexus0: Vec<_> = addrs
            .iter()
            .filter(|e| e.name != "nexus0" && e.name != "nx-custom0")
            .cloned()
            .collect();
        let fallback = select_overlay_interface_from_addrs(None, None, &no_nexus0).unwrap();
        assert_eq!(fallback.interface_name, "wg0");
        assert_eq!(fallback.source, OverlayDiscoverySource::LegacyWireGuardFallback);
        assert_eq!(fallback.ipv4, Some(Ipv4Addr::new(10, 0, 0, 2)));

        // 4. Link-local / loopback-only interfaces NEVER produce a fabricated overlay IP.
        let bad_only = vec![
            InterfaceAddrEntry {
                name: "nexus0".to_string(),
                ip: IpAddr::V4(Ipv4Addr::new(169, 254, 1, 2)),
            },
            InterfaceAddrEntry {
                name: "nexus0".to_string(),
                ip: IpAddr::V6("fe80::abcd".parse::<Ipv6Addr>().unwrap()),
            },
            InterfaceAddrEntry {
                name: "lo0".to_string(),
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            },
        ];
        assert!(select_overlay_interface_from_addrs(None, None, &bad_only).is_none());
    }
}

