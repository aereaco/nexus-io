# Nexus-IO Beta Release Gate, Support Matrix & Developer Quickstart

**Authoritative Repository:** `aereaco/aerea-nexus` (`io/` subtree mirrored read-only to `aereaco/nexus-io`)
**Target Milestone:** `v0.1.0-beta.1`
**Classification Standard (4-Tier Evidence Model):** Every capability is classified strictly by empirical verification level — never conflating source presence, simulated tests, physical hardware runs, or external security audits:
1. **Implemented in Source:** Code, contracts, and protocol logic exist in the repository.
2. **Verified via Automated Tests (Real vs. Simulated):** Executed in automated local/CI suites; test notes explicitly state whether physical OS devices or simulated/software backends (e.g., Vulkan Lavapipe, `HeadlessAudioProvider`, `HostGrantedConsent`) were used.
3. **Verified on Physical Hardware:** Executed live on real user/cloud hardware (Windows Intel Iris Plus Vulkan GPU, Windows WinMM microphone, Samsung Galaxy A53 5G Android 14 handset, multi-machine LAN cluster, Oracle Cloud Infrastructure Linux server).
4. **Independently Audited:** Third-party cryptographic and security review (**currently Pending for all cryptographic and security-critical paths**).

---

## 1. Beta Release Gate Criteria (Source & Test Traceability)

| Gate | Requirement | Authoritative Source | Acceptance Suite / Workflow | Status |
| :--- | :--- | :--- | :--- | :--- |
| **G1** | OpenRaft CFT control plane (quorum, leadership, term fencing, key enrollment/revocation, durable dispatch, dynamic join) | `io/src/daemon/mod.rs`, `io/src/daemon/fabric.rs` | `workstream_b_acceptance`, `workstream_c_dispatch`, `mesh_multiprocess`, `fault_injection`, `beta_product_e2e` | **Tier 2 Passed** in hosted CI (`verify-beta-acceptance.sh`) |
| **G2** | Unified persistent `NexusDb` (`redb` atomic `nexus_kv`+`nexus_wal`, multi-model queries, sharding, replica recovery) | `io/crates/nexus-db/`, `io/src/daemon/nexus_db_shards.rs` | `cargo test -p nexus-db`, `workstream_1_nexus_db`, `nexus_db_sharding`, `beta_product_e2e` | **Tier 2 Passed** across Linux, Windows, macOS & Linux Beta Acceptance CI |
| **G3** | Hybrid PQ & classical cryptography (Argon2id, XChaCha20-Poly1305, AES-256-GCM, Ed25519, ML-DSA-65/87, X25519, ML-KEM-768/1024, X-Wing 768, TLS 1.3), RBAC/replay defense & signed WASM plugin persistence + offline revocation | `io/src/security/crypto.rs`, `io/src/execution/plugins.rs`, `io/src/iam/capabilities.rs` | `workstream_0_pqc_crypto`, `workstream_a_security`, `workstream_3_e2ee_vault`, `execution::plugins::tests`, `beta_product_e2e` | **Tier 2 Passed** (Ed25519 + ML-DSA-65 + crash durability + offline revocation); **SLH-DSA reserved**; **Tier 4 external audit pending** |
| **G4** | BLAKE3 CAS storage fabric, HRW placement, binary blob transfer & OCI/package pinning | `io/src/storage/cas_store.rs`, `io/src/storage/blob_bridge.rs`, `io/src/artifact/registry.rs` | `workstream_3_e2ee_vault`, `oci_artifact_manager`, `beta_product_e2e` | **Tier 2 Passed** in hosted CI |
| **G5** | CPU & GPU capacity telemetry (honest `vram_measured` reporting, capped free-RAM override), 4D placement, Wasmtime SharedMemory ZCZS & multi-node sharded GPU map with limits, `retry_safe`, and worker-kill failover | `io/src/compute/telemetry.rs`, `io/src/compute/gpu_compute.rs`, `io/src/daemon/compute_econ.rs`, `io/src/execution/wasm.rs` | `compute::telemetry::tests`, `workstream_6_compute_arena`, `beta_product_e2e` | **Tier 2 Passed** (Lavapipe Vulkan in Linux CI) + **Tier 3 Passed** on physical Windows `Intel(R) Iris(R) Plus Graphics` Vulkan GPU |
| **G6** | Cross-process OS `SharedMemory` SPSC ring (ABI v2, v1 rejection, single-atomic PID crash recovery, transactional `try_with_next_frame`) | `io/src/arena.rs` | `arena::tests`, `hardware_drivers_and_zczs` (2-process OS shm) | **Tier 2 Passed** on Linux, Windows & `macos-15` hosted CI |
| **G7** | Distributed hardware capability fabric (leases, consent supremacy, TX/RX separation, zero-drop RX, segmented `NXDF` decode, vectored writes, TX fault fencing) | `io/src/hardware/fabric.rs`, `io/src/hardware/drivers.rs` | `hardware_drivers_and_zczs`, `distributed_hardware_fabric`, `beta_product_e2e` | **Tier 2 Passed** (Linux PTY serial; headless Linux CI uses `HeadlessAudioProvider` + `HostGrantedConsent`) + **Tier 3 Passed** on physical Windows WinMM audio playback & live `waveIn` mic capture |
| **G8** | Narrow binary Host ABI (`NXHB` v1), strict-origin mobile WebView hosts & Nexus-UX native bridge | `io/src/ffi.rs`, `io/src/ffi_jni.rs`, `io/include/nexus_host_abi.h`, `ux/src/modules/scopes/native.ts` | `platform_host_abi`, `mobile_device_layer`, `verify-jvm-jni.sh`, `ux/tests/native_scope_test.ts` | **Tier 2 Build/Host-ABI Passed** across Linux, Windows, macOS, Android NDK/APK, iOS XCFramework/Swift & Deno; **Tier 3 physical Android handset verification in progress** |
| **G9** | Cohesive Developer Beta CLI (`init`, `start`, `join`, `status`, `db`, `devices`, `storage`, `compute`, `plugin`, `deploy`, `inspect`, `backup`, `restore`, `version`) | `io/src/main.rs` | CLI smoke in `verify-beta-acceptance.sh` | **Tier 2 Passed** in hosted CI |
| **G10** | Hosted CI green across supported platform matrix (including full `beta_product_e2e` on Linux CI + Android APK artifact), security scanning & reproducible tag-triggered release pipeline | `.github/workflows/ci-pr.yml`, `ci-main.yml`, `ci-nightly.yml`, `ci-security.yml`, `ci-release.yml`, `io/.cargo/audit.toml` | GitHub Actions `ci-main.yml` + `ci-security.yml` | **All 7 matrix jobs + 2 security checks PASSED**; branch protection & `MIRROR_PUSH_TOKEN` pending operator setup |

---

## 2. Honest Beta Support Matrix

### Platforms & Runtimes
| Platform / Capability | Beta Classification | Notes & Scope Qualification |
| :--- | :--- | :--- |
| **Linux x86-64 & ARM64 (`aarch64`) core fabric** | **Tier 3 Cloud-Verified (Oracle Linux 10 ARM64 + CI x86-64)** | Full OpenRaft CFT control plane, `NexusDb`, CAS, Wasmtime 51, OS shared memory, JVM JNI, and CI acceptance on x86-64 **plus** live native `22 MB` `aarch64` release binary verified on **Oracle Cloud Infrastructure (`aerea-node-0-vnic-0`, Ampere ARM64, 4 vCPU, 22 GiB RAM)**: 3-node TLS 1.3 quorum, multi-model document+graph `RELATE` replicated across nodes (`28–49 µs`, `replicated_acks=3`), ARM `/dev/ttyAMA0` hardware discovery, and live Node-3 kill with 2-node surviving quorum continuity. |
| **Windows x86-64 core fabric** | **Beta-Verified** | Full OpenRaft CFT control plane, `NexusDb`, CAS, Wasmtime, OS shared memory (`CreateFileMappingW`), JVM JNI, and CI acceptance. |
| **Linux Wasm execution (`exec-wasm`) & Shared-Memory ZCZS** | **Beta-Verified** | Wasmtime 51 runtime with `SharedMemory` zero-copy host↔guest transport (`shared_memory_zero_copy` via `/api/v1/compute/wasm/shm-run`) and hot-loadable cryptographically signed WASM plugins (`/api/v1/plugins/*`). |
| **Linux OCI containers (`exec-container`) & QEMU/KVM (`exec-vm`)** | **Beta-Host-Dependent** | Real host backends via `crun`/`runc`/Docker/Podman and QEMU/KVM (`real_host_runtimes_linux.rs`). Checkpoint/restore and live VM migration require host support and fail explicitly when absent. |
| **Windows container / VM execution** | **Experimental** | Host-specific runtime acceptance not yet complete. |
| **macOS desktop (`aarch64-apple-darwin`)** | **Beta-Core-Verified / GUI Experimental** | Core runtime, `shm_open` cross-process ring, LibreSSL TLS mesh, and JVM JNI **passed hosted `macos-15` CI**; desktop `WKWebView`/AppKit UI runtime acceptance remains Experimental. |
| **Android (`arm64-v8a`, `x86_64`)** | **Tier 3 Physical Handset Verified (Core Host & Lifecycle)** | Rust `cdylib` (`3.9 MB` `arm64-v8a/libnexus_io.so`), zero-crate JNI symbol export, and Gradle `:app:assembleDebug` APK (`5.9 MB`) passed hosted CI and were installed & verified live via USB ADB on physical **Samsung Galaxy A53 5G (`SM-A536V`, Android 14, `arm64-v8a`)**: cold launch (`828–1401 ms`, zero crashes), `RECORD_AUDIO`/`CAMERA` OS permission grant & revoke, background→resume, cold destroy/recreate, and untrusted `nexus_url` origin rejection. Physical camera/BLE mobile peripheral drivers remain Post-Beta. |
| **iOS (`aarch64-apple-ios`, `aarch64-apple-ios-sim`)** | **Experimental (Build-Verified)** | Rust `staticlib` `NexusIO.xcframework` and `xcodebuild -scheme NexusHostIOS` **passed hosted CI**; simulator/physical device runtime acceptance remains Experimental. |
| **Desktop Native GUI (`gui-all`: Wry/Tao)** | **Experimental** | Excluded from `core` and `full` headless profiles; requires dedicated desktop runtime acceptance. |

### Consensus, Database, Cryptography & Compute Scope Qualifications
| Subsystem | Beta Classification | Explicit Scope Boundary |
| :--- | :--- | :--- |
| **OpenRaft Control Plane (CFT)** | **Beta-Verified** | Authoritative cluster consensus for Beta. Experimental `mesh/consensus.rs` `CftFastPath` and prototype `BftSigned` are **explicitly excluded from Beta**. |
| **Nexus-DB Core & Sharding** | **Beta-Verified** | Persistent `redb` ACID engine, KV, documents, relational tables/indexes, graph traversals, FTS, HNSW vectors, authenticated `LIVE SELECT`, and multi-shard namespace placement/replication. |
| **SQL/Graph Wire Protocols (PG, MySQL, GraphQL, ISO GQL)** | **Experimental Compatibility** | Functional lightweight protocol handlers; **not** full SurrealDB/PostgreSQL/MySQL feature parity. See crate tests for covered query shapes. |
| **Cryptography (Ed25519, ML-DSA-65/87, X25519, ML-KEM-768/1024, X-Wing 768, Argon2id, XChaCha20-Poly1305, AES-256-GCM)** | **Beta-Verified (Unaudited)** | Standardized NIST FIPS 203/204 + RFC primitives with versioned envelopes and downgrade protection. **Not yet externally audited.** |
| **SLH-DSA (FIPS 205)** | **Reserved / Not Implemented** | Policy identifiers exist; signing returns explicit unsupported error pending `crypto-slh-dsa` implementation. |
| **CPU Compute Mesh** | **Beta-Verified** | Real telemetry (with capped free-RAM overrides), 4D placement, Wasm execution, and parallel fan-out. |
| **GPU Compute Mesh (`exec-gpu`)** | **Tier 3 Physical Multi-PC Verified (Intel Vulkan + NVIDIA RTX 3060)** | Vendor-neutral `wgpu` WGSL compute shader execution (`Intel`, `AMD`, `NVIDIA`, `Apple Metal`, `Vulkan`) wired into 4D placement, raw binary `NXGP` v1 `/mesh/v1/compute/gpu/run`, concurrent multi-node sharded `/api/v1/compute/gpu/map` (`MAX_SHARDS=64`, `32 MiB` cap, `30s` per-shard timeout, `retry_safe`, all-or-nothing aggregation, honest `vram_measured=false -> 0` reporting, automatic worker-kill failover, idempotent per-shard ledger settlement), and CLI `nexus compute gpu-run`. **Tier 2** verified on Linux CI (Lavapipe Vulkan) + **Tier 3** verified live across TWO physical LAN Windows PCs (`Aerea-Surface` `10.10.10.173` `Intel(R) Iris(R) Plus Graphics` routing WGSL compute over TLS 1.3 `NXGP` v1 to `Aerea-Dev` `10.10.10.190` `NVIDIA GeForce RTX 3060 Laptop GPU` + `AMD Radeon(TM) Graphics`, 16/16 f32 lanes exact, ledger settled). |
| **Economic Kernel (`VPR`/`RLP`/`GCI` + Settlement)** | **Beta-Verified (Operational Metering & Signed Settlement)** | Live OpenRaft micro-ZA ledger metering for CPU/GPU/WASM/plugin/storage events, randomized CSPRNG storage Proof-of-Possession, reversible escrow disputes, and PQ-agile signed `EpochSettlementReceipt` verified in `beta_product_e2e` and `econ_ops`. |
| **Extension / Module Model** | **Beta-Verified (Signed Portable WASM Plugins + Profiles)** | Cryptographically signed (Ed25519 + Post-Quantum ML-DSA-65/87), manifest-bound, capability-fenced, fuel/memory-bounded portable WASM plugins with crash-consistent CAS-before-catalog durability (`fsync` + atomic rename + dir sync), startup + live fresh-quorum signature re-verification (offline signer revocation fails closed 403), hot-install/invoke/unload without restart (`/api/v1/plugins/*`, `nexus plugin ...`), and compile-time Cargo feature profiles (`core`, `full`, `exec-gpu`, `hw-*`, `exec-*`). Native dynamic loading remains strictly restricted to trusted platform-level `NXHB` v1 adapters. |

### Physical Peripheral Drivers
| Driver / Class | Beta Classification | Verification Evidence |
| :--- | :--- | :--- |
| **Linux Serial (`termios` + `writev`)** | **Beta-Verified** | Live kernel PTY bidirectional `NXDF` v1 + `termios` error-propagation tests on Linux. |
| **Windows WinMM Audio Playback** | **Beta-Verified** | Live endpoint enumeration + owned-buffer async playback & `WHDR_DONE` reclamation on Windows. |
| **Windows WinMM Audio Capture (`waveIn`)** | **Beta-Verified** | Real `WindowsWaveInDriver` (`waveInOpen`/`waveInAddBuffer`/`waveInStart`/owned ring reclamation) verified live on Windows in `beta_product_e2e`. |
| **Camera Discovery & Capture (`hw-camera`)** | **Tier 1/2 Implemented (Physical Capture Pending)** | Windows Win32 `avicap32.dll` (`WindowsCameraCaptureDriver` dynamic capture) + Linux `/dev/video*` V4L2 zero-copy `mmap` capture driver (`LinuxV4l2CameraDriver`) compiled on Windows/Linux; physical webcam frame capture test pending physical camera run. |
| **Linux GPIO v2, I²C, SPI, ALSA PCM** | **Tier 1 Implemented (Physical SBC Pending)** | Kernel UAPI/ioctls implemented; **not yet verified on physical SBC/Raspberry Pi hardware**. |
| **Bluetooth HCI + BLE GATT (`hw-bluetooth`)** | **Tier 2 Codec Verified / Tier 1 Driver** | Complete cross-OS Bluetooth Core ATT/GATT binary codec (`ble_gatt::AttPdu`, verified) + Linux `AF_BLUETOOTH`/`BTPROTO_L2CAP` ATT channel driver (`LinuxBleGattDriver`) + raw HCI socket; physical BLE peripheral pairing/GATT test pending physical hardware. |
| **NFC, Biometrics, Mobile Hardware Drivers** | **Tier 1/2 Contracts + Build-Verified Hosts** | Authorization & capability contracts + Android/iOS OS consent & native UI adapters (`alert`/`confirm`/`clipboard`/`haptics`/`date-picker`/`share-sheet`, strict origin enforcement on both Android & iOS) implemented; physical Samsung Galaxy A53 5G (`SM-A536V`, Android 14) verification ready via CI APK artifact + USB ADB; physical iOS verification pending macOS/iPhone host. |

---

## 3. Public ABI & Wire Versioning Policy (Beta Contract)

1. **Host Integration ABI (`NXHB` v1 — `io/include/nexus_host_abi.h`, `NEXUS_HOST_ABI_VERSION = 1`):**
   - Fixed 24-byte little-endian header (`magic = "NXHB"`, `abi_version = 1`, `opcode`, `status`, `req_id`, `payload_len`, `flags`).
   - Strict validation of magic, version, length, and request-ID correlation before payload access.
   - Backward-compatible additions during `0.1.x` Beta may only append new opcodes (`>= 19`); changing header layout or existing opcode semantics requires bumping `NEXUS_HOST_ABI_VERSION` to `2`.
2. **Device Streaming Plane (`NXDF` v1 — `DEVICE_FRAME_VERSION = 1`):**
   - Fixed 32-byte little-endian header (`magic = "NXDF"`, `version = 1`, `kind`, `flags`, `payload_len`, `seq`, `mesh_timestamp_ns`) + raw binary payload.
   - Supports zero-allocation segmented decoding across circular ring wraparound (`decode_device_frame_segmented`) and explicit vectored vs. contiguous-only driver boundaries (`DriverWriteError::PreWrite` — never hidden allocation).
3. **Cross-Process Shared-Memory Ring (`SHM_RING_VERSION = 2`):**
   - Fixed 192-byte, 64-byte cache-line aligned `ShmRingHeader` (`magic = "NXSR"`, `version = 2`) with single-atomic `producer_owner_pid` / `consumer_owner_pid` crash-safe locks.
   - `SpscRingBuffer::attach_shared()` strictly rejects legacy v1 or mismatched layouts with `ArenaError::IncompatibleVersion`.
4. **Daemon Control API (`/api/v1/*`):**
   - All mutating and sensitive endpoints require Ed25519/PQ signed operator requests with nonce/timestamp replay protection and role enforcement (`ReadOnly`, `Deployer`, `ClusterAdmin`).
   - **Security Defaults:** TLS is required unless `--dev-allow-insecure-http` is explicitly passed; signed artifacts are required unless `--dev-allow-unsigned-artifacts` is explicitly passed; Android WebView bridge enforces an explicit trusted-origin allowlist (never `*`).

---

## 4. Developer Beta Quickstart

### 1. Build or Install the `nexus` Binary
```bash
cd io
cargo build --release --no-default-features --features "core,exec-wasm,hw-all" --bin nexus
./target/release/nexus --version
```

### 2. Initialize Operator Identity, Nodes, and Signed Cluster Bootstrap
```bash
# 1. Create cluster-admin operator identity
nexus operator init --id op-admin --role cluster_admin \
  --out ./admin.key.json --pub-out ./admin.pub.json

# 2. Initialize node-1 identity
nexus node init --id node-1 --data-dir ./data-node-1 \
  --mesh-addr 127.0.0.1:7101 --api-addr 127.0.0.1:8101 \
  --pub-out ./node-1.pub.json

# 3. Create signed public-only cluster.json
nexus cluster init --out ./cluster.json --group pool:beta-dev \
  --admin-key ./admin.key.json \
  --node-pubs ./node-1.pub.json \
  --operator-pubs ./admin.pub.json
```

### 3. Start Node & Inspect Cluster / Database / Devices
```bash
# Start node-1 (for local dev HTTP; omit --dev-allow-insecure-http and pass --tls-cert/--tls-key/--tls-ca for TLS)
nexus node start --id node-1 --cluster ./cluster.json --data-dir ./data-node-1 \
  --wasm --dev-allow-insecure-http

# In a second terminal: check quorum & cluster status
export NEXUS_OPERATOR_KEY=./admin.key.json
nexus status --api http://127.0.0.1:8101

# Run persistent Nexus-DB queries
nexus db status --api http://127.0.0.1:8101
nexus db query --api http://127.0.0.1:8101 --ns app --db main \
  -q "CREATE item:1 SET name = 'hello-beta'; SELECT * FROM item;"

# Advertise & inspect physical peripherals
nexus devices advertise --api http://127.0.0.1:8101
nexus devices list --api http://127.0.0.1:8101

# Dynamically join node-2 into the running cluster
nexus node init --id node-2 --data-dir ./data-node-2 \
  --mesh-addr 127.0.0.1:7102 --api-addr 127.0.0.1:8102 \
  --pub-out ./node-2.pub.json
nexus node join --api http://127.0.0.1:8101 --node-pub ./node-2.pub.json --raft-id 2 --promote-voter

# Deploy & inspect a Wasm Cell, and export/restore a signed backup
nexus deploy --api http://127.0.0.1:8101 --cell-id hello --backend wasm --artifact ./hello.wasm
nexus inspect --api http://127.0.0.1:8101 --cell-id hello
nexus backup export --data-dir ./data-node-1 --out ./node-1.nxbkup

# IDE & MCP Tooling (Native Rust — 0 extra runtimes; excluded from `core`/mobile profiles)
nexus completions bash          # bash | zsh | fish | powershell
nexus mcp init-config --editor vscode   # antigravity | vscode | cursor | claude | zed
nexus mcp serve --stdio         # MCP 2025-03-26 stdio server (read-only by default)
nexus mcp serve --http 127.0.0.1:8787   # Streamable HTTP + SSE (also serves Nexus-UX $mcp / data-debug)
nexus lsp                       # Unified LSP 3.17 server (nexus.toml, .surql, Nexus-UX HTML)
```

---

## 5. Additional Verified Capabilities (Full Maturity & IDE/MCP Tooling)

| Capability | Authoritative Source | Verification Evidence |
| :--- | :--- | :--- |
| **Persistent Raft TCP Peer-Restart Teardown** | `io/src/mesh/openraft_proto.rs` | `wsc_6` & `wsc_8` restart recovery suites pass cleanly; `ListenerShutdownGuard` + `Fatal` socket drop prevent stale sockets on peer reboot |
| **Zero-Vulnerability RustSec Supply Chain** | `io/Cargo.toml`, `io/Cargo.lock`, `io/.cargo/audit.toml` | `wasmtime 51.0.2`, `wry 0.58.2`, `tao 0.38.0`; `cargo audit` passes with **0 vulnerabilities** |
| **SCIM 2.0 Full RFC 7643/7644 Parity** | `io/src/iam/scim.rs` | Sorting (`sortBy`/`sortOrder`), pagination (`startIndex`/`count`), weak ETags (`W/"..."`) + `If-Match` 412 enforcement, `/scim/v2/Bulk` verified in `iam::scim::tests` |
| **SAML 2.0 XML-DSig Exc-C14N Crypto** | `io/src/iam/federation.rs`, `io/crates/nexus-db/src/auth.rs` | Exclusive XML Canonicalization + SHA-256 `<DigestValue>` + RSA-SHA256 / ECDSA-P256-SHA256 / Ed25519 SPKI/X.509 signature verification verified in `iam::federation::tests` |
| **Zero-Slowdown CFT Boundary (`ConsensusEngineContract`)** | `io/src/mesh/consensus.rs` | OpenRaft CFT remains 1-RTT 0%-BFT-overhead control plane; pluggable trait preserves future opt-in per-zone BFT settlement |
| **PostgreSQL Extended Query & MySQL Prepared Statements** | `io/crates/nexus-db/src/pgwire.rs`, `mysqlwire.rs` | PG v3 `Parse`/`Bind`/`Describe`/`Execute`/`Sync`/`Close` + typed OIDs + `ParameterStatus`; MySQL `COM_STMT_PREPARE`/`EXECUTE`/`CLOSE` + driver bootstrap verified (`13/13` `nexus-db` tests) |
| **CAS Bit-Rot Scrub & Peer Anti-Entropy Repair** | `io/src/storage/cas_store.rs` | `CasStore::scrub_and_repair_bucket()` detects BLAKE3 corruption, rejects forged peer data fail-closed, and heals from verified peers |
| **Hard OS Kernel Isolation (Windows Job Objects + Linux cgroup v2)** | `io/src/compute/enforcement.rs` | Real Windows `CreateJobObjectW` hard CPU+memory caps (`HardIsolated`) + Linux delegated cgroup v2 (`cpu.max`, `memory.max`, `pids.max`, `cgroup.procs`) |
| **iOS `NEPacketTunnelProvider` Mesh Host** | `io/mobile/ios/NexusPacketTunnelProvider.swift`, `Package.swift` | Per-peer `/32` IPv4 + `/128` IPv6 ULA split-tunneling, `NWPathMonitor` roaming hooks, unchanged-route no-op (CI Xcode build-verified; physical iPhone pending Apple hardware) |
| **Native Rust MCP Server (`nexus-mcp`)** | `io/crates/nexus-mcp/`, `plugins/aerea-nexus/` | MCP 2025-03-26 `stdio` + Streamable HTTP/SSE (`/mcp` with Origin validation & Nexus-UX `$mcp`/`data-debug` bridge), read-only default + `--allow-mutations`, 19 tools, `init-config` |
| **Unified Rust LSP (`nexus-lsp`) & Multi-IDE Tooling** | `io/crates/nexus-lsp/`, `schemas/`, `editors/` | LSP 3.17 backed by real `toml` + `nexus_db::parser::parse_surql` + Nexus-UX directive validators, canonical JSON Schemas, VS Code/Antigravity extension (`editors/vscode/`), Neovim, Zed & JetBrains configs |
| **One-Command SHA-256 Installers & Shell Completions** | `io/scripts/install.sh`, `io/scripts/install.ps1`, `io/src/main.rs` | Fail-closed `SHA256SUMS.txt` verification + `nexus completions <bash\|zsh\|fish\|powershell>` |
