# Nexus-IO — Distributed Infrastructure and Device Runtime

> **One authoritative Rust runtime across servers, desktops, mobile devices, and embedded hardware—unifying compute, storage, multi-model database, post-quantum security, networking, native platform adapters, and physical device capabilities.**

**Nexus-IO** is the MIT-licensed **Distributed Infrastructure and Device Runtime** of the **Aerea-Nexus** open-source platform (paired with **Nexus-UX**, the reactive HTML-first client-side application framework runtime).

---

## Core Architecture

- **Control Plane (`OpenRaft`):** Authoritative cluster consensus, membership, monotonic fencing epochs, replicated key registry, durable dispatch intents, peripheral lease coordination, and economic ledger/disputes.
- **Unified Multi-Model Database (`NexusDb`, `crates/nexus-db`):** One native persistent database per node (KV, documents, relational tables/indexes, native graph `RELATE`, full-text search, HNSW vector search, `LIVE SELECT` WS/SSE, `DEFINE API`, GraphQL, ISO GQL, `pgwire`/`mysqlwire`, and `nexus::system` infrastructure tables) with its own atomic ACID WAL and ZCZS binary replication.
- **Post-Quantum Cryptographic Spine:** Standardized NIST FIPS 203 (`ML-KEM-768`/`1024`), FIPS 204 (`ML-DSA-65`/`87`), CFRG `X-Wing`, IETF LAMPS Composite (`ML-DSA-65 + Ed25519`), TLS 1.3 PQ KX, PQ WireGuard PSK rotation, and zero-knowledge client-side PQ E2EE (`Argon2id` + `XChaCha20-Poly1305`/`AES-256-GCM`).
- **First-Class CPU & GPU Mesh Compute + Execution:** 4D placement, heterogeneous multi-node `DistributedPipeline` over raw binary `/mesh/v1/compute/run-stage`, `ParallelInferBatch`, real OS-backed `NexusSharedArena` (Win32 `CreateFileMappingW` / POSIX `shm_open`), Wasmtime 51 (`exec-wasm`), OCI containers (`exec-container`), and QEMU VMs (`exec-vm`).
- **Universal Native Platform & UI Delegation Contract:** One Rust runtime + platform-native WebViews (`WebView2`, `WKWebView`, `WebKitGTK`, `AndroidWebView`) + narrow versioned binary Host ABI (`NXHB` v1 in `include/nexus_host_abi.h`) + selective `ui.present` (`web | native | auto | fallback`) with thin replaceable OS adapters.
- **Universal Distributed Hardware Capability Fabric:** Mesh peripheral discovery, consent-gated `Exclusive` / `Shared` / `ExclusiveRadio` peripheral leases (host & OS consent always supersede mesh leases), general-purpose ZCZS `NXDF` v1 binary device streaming over `NexusSharedArena` SPSC rings, and optional 4-timestamp mesh clock offset sync.

---

## Deployment Profiles & Semantic Feature Domains

- **`core` (`373 unique crates`, budget `<= 450`):** Pure distributed infrastructure & device runtime (OpenRaft, `NexusDb`, `CasStore`/`BlobBridge`, PQ crypto spine, `PlatformAdapter` & `NXHB` v1 Host ABI, Distributed Hardware Capability Fabric contracts, IAM, Economic Kernel).
- **`full`:** `core` + `exec-wasm` + `exec-container` + `exec-vm` + `runtime-all` + `db-all` + `net-all` + `storage-all` + `serve-all` + `ops-all` + `iam-webauthn`.

| Domain | Granular Flags | Bundle Flag |
| :--- | :--- | :--- |
| **Execution** | `exec-wasm`, `exec-container`, `exec-vm`, `runtime-wasm`, `runtime-oci` | `runtime-all` |
| **Database (`nexus-db`)** | `db-auth`, `db-cbor`, `db-fts`, `db-vector`, `db-files`, `db-geo`, `db-crypto`, `db-ml`, `db-graphql`, `db-gql`, `db-pgwire`, `db-mysqlwire`, `db-sqlite` | `db-all` |
| **Network** | `net-http3`, `net-acme`, `net-openapi`, `net-vpn` | `net-all` |
| **Storage** | `storage-p2p`, `storage-s3` | `storage-all` |
| **Serve** | `serve-web`, `serve-proxy` | `serve-all` |
| **Operations** | `ops-shell`, `ops-k8s`, `ops-gpu` | `ops-all` |
| **GUI** | `gui-webview` *(WebView2 / WKWebView / WebKitGTK)* | `gui-all` |
| **Hardware Driver Probes** | `hw-audio`, `hw-embedded`, `hw-bluetooth` | `hw-all` |

---

## Quick Start & Verification

```bash
# Check core crate footprint (must remain <= 450, strict UTF-8 / 0 mojibake)
powershell -ExecutionPolicy Bypass -File scripts/check-footprint.ps1

# Verify universal platform contract & versioned binary Host ABI
cargo test --no-default-features --features core --test platform_host_abi

# Verify distributed hardware capability fabric (leases, host consent, ZCZS binary streams)
cargo test --no-default-features --features core,hw-all --test distributed_hardware_fabric
```

See [docs/PLATFORM_AND_HARDWARE_CONTRACT.md](docs/PLATFORM_AND_HARDWARE_CONTRACT.md) for the three-layer host contract and honest per-platform verification matrix.
