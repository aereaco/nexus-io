# Nexus-IO Cryptographic Architecture & Post-Quantum Migration Specification

> **Status:** Authoritative Architecture Specification (Workstream 0)
> **Standards Basis:** NIST FIPS 203 (ML-KEM), NIST FIPS 204 (ML-DSA), NIST FIPS 205 (SLH-DSA), NIST SP 800-227 / Transition Guidance, IETF `draft-ietf-tls-ecdhe-mlkem`, IETF CFRG `draft-connolly-cfrg-xwing-kem`, IETF LAMPS `draft-ietf-lamps-pq-composite-sigs`, RFC 9106 (Argon2id), RFC 5869 (HKDF).
> **Terminology:** Nexus-IO implements a **post-quantum capable / quantum-resistant** architecture organized into explicit security profiles. No cryptographic system is claimed to be unconditionally "quantum-proof."

---

## 1. Cryptographic Primitives & Standardized Constructions

Nexus-IO forbids custom or ad-hoc cryptographic constructions. Every primitive and hybrid combiner follows finalized NIST or IETF/CFRG specifications:

| Purpose | Standardized Construction | Standard / Spec | Backing Implementation |
| :--- | :--- | :--- | :--- |
| **Password KDF** | **Argon2id** (tunable versioned header, minimum 64 MiB / `t=3` / `p=1` for user vaults) | RFC 9106 | `argon2` (`core`) |
| **Object & Envelope AEAD** | **XChaCha20-Poly1305** (256-bit key, 192-bit nonce); **AES-256-GCM** for TLS/standards interop | `draft-irtf-cfrg-xchacha` / SP 800-38D | `chacha20poly1305` / `aws-lc-rs::aead::AES_256_GCM` |
| **Key Derivation** | **HKDF-SHA256** / **HKDF-SHA512** | RFC 5869 | `aws-lc-rs::hkdf` (`core`) |
| **Post-Quantum KEM** | **ML-KEM-768** (baseline), **ML-KEM-1024** (high-assurance) | NIST FIPS 203 | `aws-lc-rs::kem::{ML_KEM_768, ML_KEM_1024}` (`core`) |
| **Hybrid KEM (Transition)** | **X-Wing** (`ML-KEM-768` + `X25519` via `SHA3-256(ss_M \|\| ss_X \|\| ct_X \|\| pk_X \|\| 0x5c2e2f2f5e5c)`) | `draft-connolly-cfrg-xwing-kem` | `aws-lc-rs::kem::ML_KEM_768` + `aws-lc-rs::agreement::X25519` + `aws-lc-rs::digest::SHA3_256` (`core`) |
| **TLS 1.3 / QUIC KX** | **`X25519MLKEM768`** (hybrid default), **`MLKEM768` / `MLKEM1024`** (PQ-only) | `draft-ietf-tls-ecdhe-mlkem` / `draft-ietf-tls-mlkem` | `rustls 0.23` + `aws-lc-rs` (`core`) |
| **Post-Quantum Signatures** | **ML-DSA-65** (baseline), **ML-DSA-87** (high-assurance) | NIST FIPS 204 | `aws-lc-rs::signature::{ML_DSA_65*, ML_DSA_87*}` (`core`) |
| **Hybrid Signatures (Transition)** | **LAMPS Composite `id-MLDSA65-Ed25519-SHA512`** (`Prefix \|\| Domain \|\| len(ctx) \|\| ctx \|\| SHA-512(M)`; AND-verified) | `draft-ietf-lamps-pq-composite-sigs` | `aws-lc-rs::signature::ML_DSA_65*` + `ed25519-dalek` + `aws-lc-rs::digest::SHA512` (`core`) |
| **Hash-Based PQ Signatures (Diversity)** | **SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-256s** | NIST FIPS 205 | Reserved in `SignatureAlgorithm` enum in `core`; optional feature `crypto-slh-dsa` |
| **Hashing & Content Addressing** | **BLAKE3** (CAS CIDs, HRW, fingerprints) + **SHA-256 / SHA-512 / SHA3-256** (OCI, JWT, TLS, LAMPS, X-Wing) | FIPS 180-4 / FIPS 202 / BLAKE3 | `blake3`, `sha2`, `aws-lc-rs::digest` (`core`) |

---

## 2. Explicit Security Profiles & Anti-Downgrade Policy

Every cluster stores an authoritative `ClusterCryptoPolicy` in OpenRaft:

| Profile | Allowed TLS 1.3 / QUIC KX | Allowed Signatures | Allowed E2EE KEMs | Downgrade Enforcement |
| :--- | :--- | :--- | :--- | :--- |
| `MigrationHybrid` | `X25519MLKEM768`, `SECP256R1MLKEM768`, classical fallback | `CompositeMlDsa65Ed25519`, `MlDsa65`, `MlDsa87`, `Ed25519` | `XWing768`, `MlKem768`, `MlKem1024` | Explicitly reports migration grace mode; rejects unknown algorithms. |
| `HybridPqStandard` *(default for PQ clusters)* | `X25519MLKEM768`, `SECP256R1MLKEM768` **only** | `CompositeMlDsa65Ed25519`, `MlDsa65`, `MlDsa87`, `SlhDsa*` | `XWing768`, `MlKem768`, `MlKem1024` | Hard-rejects classical-only TLS KX and classical-only `Ed25519` signatures. |
| `PqOnlyStandard` | `MLKEM768`, `MLKEM1024` **only** | `MlDsa65`, `MlDsa87`, `SlhDsa*` | `MlKem768`, `MlKem1024` | Hard-rejects all classical and hybrid primitives. |
| `PqHighAssurance` | `MLKEM1024` **only** | `MlDsa87`, `SlhDsaShake256s` | `MlKem1024` | Enforces NIST Category 5 exclusively. |

### Transcript & AAD Anti-Downgrade Binding
1. Every versioned API/mesh signature, artifact signature, and identity rotation binds `(protocol_version, sig_alg_id, key_id)` directly into the signed canonical bytes. Stripping the ML-DSA component or altering `sig_alg_id` invalidates verification deterministically.
2. Every E2EE ciphertext and wrapped DEK envelope binds `(envelope_version, kem_alg_id, aead_alg_id, object_id, key_epoch, recipient_key_id)` into the AEAD Associated Data (AAD).

---

## 3. Subsystem Inventory & Honest Post-Quantum Posture

| Subsystem | Classical Components | Post-Quantum Status & Honesty Boundary |
| :--- | :--- | :--- |
| **Daemon HTTPS API & Mesh RPC** | X.509 leaf cert signatures (until `rustls-webpki` adds ML-DSA certs) | TLS 1.3 KX enforces `X25519MLKEM768` / `MLKEM768` / `MLKEM1024` (no classical downgrade in `HybridPqStandard`+); peer/operator auth uses `CompositeMlDsa65Ed25519` / `MlDsa65` / `MlDsa87`. |
| **Node / Operator / Artifact Signer Keys** | Legacy `Ed25519` in `MigrationHybrid` | `KeyRegistryEntry` and `ArtifactSignatureEnvelope` support `CompositeMlDsa65Ed25519`, `MlDsa65`, `MlDsa87` with seamless zero-downtime key rotation via `BeginKeyRotation` and OpenRaft policy ratcheting. |
| **Iroh / QUIC Transport (`storage-p2p`)** | `iroh 1.6.0` hardcodes `SignatureScheme::ED25519` for `EndpointId` peer auth | QUIC KX uses PQ `rustls` provider; peer authorization is reinforced at the Nexus protocol layer with hybrid/PQ signatures bound to `EndpointId`. |
| **WireGuard L3 Overlay (`net-vpn`)** | Curve25519 `Noise_IKpsk2` | Hand-written `x25519_scalarmult` removed in favor of `aws-lc-rs::agreement::X25519`. WireGuard is honestly reported as classical-only unless paired with a rotated 256-bit PQ `preshared_key` negotiated via `X-Wing` / `ML-KEM-1024` (Workstream 4). |
| **Nexus-IDP (`nxid_*`)** | `NEXUS-ID-v1` Ed25519 genesis & OIDC `EdDSA` interop | `nxid_<BLAKE3>` remains immutable; `NEXUS-ID-v2` dual-signed key transitions upgrade existing identities to `CompositeMlDsa65Ed25519` / `MlDsa65` without breaking org memberships (Workstream 2). |
| **WebAuthn / FIDO2 (`iam-webauthn`)** | ES256 / EdDSA / RS256 hardware authenticators | Explicitly classified as `ClassicalHardwareFactor` until W3C/FIDO2 PQ standards ship; sessions bind to PQ-signed Nexus session credentials. |
| **Drive / Locker / Vault E2EE** | None on newly created vaults | Client-side zero-knowledge envelope encryption (`Argon2id` + `XChaCha20-Poly1305` DEK + `X-Wing` / `ML-KEM-768` / `ML-KEM-1024` recipient wraps, Workstream 3). Server never holds plaintext or decryption keys. |

---

## 4. Zero-Copy Zero-Serialization (ZCZS) Rules for PQC Payloads

Because ML-KEM-768 (`pk = 1,184 B`, `ct = 1,088 B`) and ML-DSA-65 (`pk = 1,952 B`, `sig = 3,309 B`) are significantly larger than Ed25519:
- Key verification and KEM decapsulation operate on borrowed `&[u8]` slices or `Bytes` without intermediate clones.
- `DurableSecurityStore` caches parsed `Arc<CachedVerifyingKey>` objects keyed by `(key_id, pubkey_fingerprint)` so large ML-DSA keys are decoded once per rotation rather than per request.
- Large E2EE blobs stream in authenticated 64 KiB AEAD chunks directly over raw binary `application/octet-stream` endpoints without base64 expansion or full-object memory duplication.
