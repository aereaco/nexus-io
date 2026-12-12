# Nexus-IO Platform Integration & Distributed Hardware Contract

## 1. Formal Ecosystem Positioning

| Project | Formal Role | Responsibility |
| :--- | :--- | :--- |
| **Nexus-UX** | *Reactive HTML-First Client-Side Application Framework Runtime* | Declarative HTML reactivity, DOM ownership, component model, and `nativeScope.present()` delegation/fallback. |
| **Nexus-IO** | *Distributed Infrastructure and Device Runtime* | Authoritative Rust runtime unifying consensus (OpenRaft), unified `NexusDb`, BLAKE3 CAS storage, PQ security/E2EE, CPU/GPU compute mesh, workload execution, economic kernel, native platform adapters, and distributed physical peripherals. |
| **Aerea-Nexus** | *Open-Source Distributed Application and Cloud Platform* | Integrated product ecosystem, applications, administration, and eventual SaaS offering built on Nexus-UX + Nexus-IO. |

---

## 2. Three-Layer Host Integration Separation

Nexus-IO strictly separates three host-integration layers while sharing one narrow Rust integration contract (`src/hardware/platform.rs`, `src/ffi.rs`, `include/nexus_host_abi.h`):

1. **Native UI Delegation (`PlatformLayer::NativeUi`):**
   - Selective presentation of platform-native UI (`date-picker`, `file-picker`, `context-menu`, `share-sheet`, `biometric-prompt`, `notification`, `system-tray`, `haptics`, etc.) via `ui.present`.
   - Policies: `web` | `native` | `auto` | `fallback`. HTML/browser-native controls remain the default when they already deliver the expected experience (e.g., `<input type="date">` on desktop).
2. **Native OS Capabilities (`PlatformLayer::NativeOsCapability`):**
   - OS application lifecycle (`Launching -> Foreground -> Background -> Suspended -> Terminating`), dynamic live OS consent (`C_effective = C_req ∩ C_op ∩ C_IAM ∩ C_OS`), clipboard, notifications, and haptics.
3. **Distributed Physical Hardware (`PlatformLayer::PhysicalHardware`):**
   - Physical peripherals (audio, cameras, Bluetooth, sensors, GPIO/I²C/SPI/serial) coordinated across the mesh via `src/hardware/fabric.rs` and `src/daemon/device_fabric.rs`.
   - Peripheral leases (`Exclusive`, `Shared`, `ExclusiveRadio`) are strictly distinct from CPU/GPU compute scheduling slots, and **never** override local host availability, OS permissions, user consent, or physical disconnection.
   - General-purpose ZCZS raw binary `NXDF` v1 framing over `NexusSharedArena` SPSC rings; optional 4-timestamp mesh clock sync (`clock_sync_enabled`) only for apps that negotiate timing guarantees.

---

## 3. Narrow Versioned Binary Host ABI (`NXHB` v1) & Mobile Device Layer

- C header & Clang module: `include/nexus_host_abi.h`, `include/module.modulemap` | Rust implementation: `src/ffi.rs` + zero-crate JNI bridge `src/ffi_jni.rs`.
- Crate outputs: `[lib] crate-type = ["rlib", "cdylib", "staticlib"]` emitting native shared (`nexus_io.dll` / `libnexus_io.so`) and static (`nexus_io.lib` / `libnexus_io.a`) artifacts with **0 extra crates** (`core = 373 / 450`).
- Entrypoints: `nexus_host_abi_version`, `nexus_host_init`, `nexus_host_register_adapter`, `nexus_host_notify_lifecycle`, `nexus_host_dispatch_binary`, `nexus_host_free_buffer`, `nexus_host_shutdown`, plus Android/JVM JNI exports (`Java_io_aerea_nexus_host_NexusNativeAbi_*`, including zero-copy off-heap `ByteBuffer.allocateDirect` via `hostDispatchDirectBuffer` and live Rust → JVM `PlatformAdapter` callback registration via `hostRegisterAdapter`).
- Zero-Base64 WebView Bridges: `ux/src/modules/scopes/native.ts` (`nativeScope`) natively encodes/decodes raw binary `NXHB` v1 frames (`Uint8Array` / `ArrayBuffer`) and talks directly to Android (`WebMessageChannel` → off-heap `ByteBuffer.allocateDirect`), iOS (`WKURLSchemeHandler` `nexus-host://nxhb` `application/octet-stream`), and Desktop hosts.
- Opcodes (`1..=18`):
  - Core Platform & Local DB (`1..=10`): `Ping`, `PlatformCapabilities`, `PresentNativeUi`, `InvokeOsCapability`, `CommitUiOps`, `ListPeripherals`, `CheckConsent`, `AuthorizedDbQuery`, `NotifyLifecycle`, `PollEvents`.
  - Client-Side PQ E2EE Vault (`11..=13`): `VaultGenerateKeys` (`X-Wing-768`/`ML-KEM-768`/`ML-KEM-1024` + `Argon2id` + `XChaCha20-Poly1305`/`AES-256-GCM`; unlocked secret keys stay pinned in Rust and NEVER cross FFI), `VaultSeal` (ZCZS raw `NXE2EE01` binary framing), `VaultOpen`.
  - Signed TLS 1.3 Mesh Hardware Client (`14..=18`): `MeshListDevices`, `MeshAcquirePeripheralLease`, `MeshReleasePeripheralLease`, `MeshSendDeviceFrame` (raw binary `NXDF` v1), `MeshRecvDeviceFrame` (raw binary `NXDF` v1).
- Zero-Crate OS Physical Peripheral Drivers (`src/hardware/drivers.rs`, gated behind `hw-audio` / `hw-embedded` / `hw-bluetooth`, `0` extra crates):
  - Linux kernel ABI: `LinuxSerialDriver` (`termios` raw 8N1 + POSIX I/O), `LinuxGpioV2Driver` (`GPIO_V2_*` ioctls), `LinuxI2cDriver` (`I2C_SLAVE`), `LinuxSpiDriver` (`SPI_IOC_MESSAGE`), `LinuxAlsaPcmDriver` (`/dev/snd/pcm*`), `LinuxBluetoothHciDriver` (`AF_BLUETOOTH`/`BTPROTO_HCI`).
  - Windows WinMM (`winmm.dll`): `probe_windows_audio_devices` (`waveOut`/`waveIn` endpoint discovery) and `WindowsWaveOutDriver` (`waveOutOpen`/`waveOutWrite` PCM playback).
  - Real `TransportMode::SharedMemory` OS-backed `SpscRingBuffer` (`shm_open`/`mmap` on Unix, `CreateFileMappingW`/`MapViewOfFile` on Windows) with zero-allocation `write_framed_atomic` and single-store `read_framed_bytes` (no duplicate `VecDeque`).
- Static Rust adapters (Desktop/Embedded) register directly without FFI; thin mobile host projects (`mobile/android/` Gradle project + `build-android-ndk.sh`, `mobile/ios/` Swift Package + `NexusHostViewController.swift` + `build-xcframework.sh`) bridge OS lifecycle, WebView, permissions (`checkOsPermission` + `requestOsPermission`), and selective native UI without duplicating any Nexus runtime logic.
- Every operation enforces session `CapabilitySet`, live `ConsentProvider`, and scoped `NexusDb` `(allowed_db_ns, allowed_db_name)` inside Rust—never handing unrestricted DB/vault/mesh internals across FFI.

---

## 4. Honest Platform & Capability Verification Matrix

Windows and Linux/WSL2 test passes (plus JDK 20 JVM JNI loading & live Rust → Java callbacks against `nexus_io.dll` and live Linux kernel PTY serial I/O on WSL2) prove Rust runtime logic, OS shared-memory rings, C-ABI/JNI binary compatibility, and Windows/Linux integration only—they do **not** claim on-device runtime verification on macOS, Android emulator/hardware, iOS simulator/hardware, or physical Raspberry Pi/SBC GPIO/I²C/SPI/BlueZ hardware.

| Target / Subsystem | Implementation Status | Empirical Verification Status |
| :--- | :--- | :--- |
| **Rust Core Runtime (`core`, 373/450 crates, `rlib`/`cdylib`/`staticlib`)** | Implemented | **Verified** on Windows (`nexus_io.dll` + `nexus_io.lib`) & Linux WSL2 (`libnexus_io.so` + `libnexus_io.a`) |
| **Unified `NexusDb` (Multi-Model + Multi-Shard Namespace Sharding & Fenced Live Migration)** | Implemented | **Verified** on Windows & Linux (WSL2) (`nexus_db_sharding.rs` + `workstream_0..7`) |
| **Universal `PlatformAdapter` & `ui.present` Strategy Negotiation + `Nexus-UX` `nativeScope`** | Implemented (`NXHB` v1 binary end-to-end) | **Verified** on Windows & Linux (WSL2) (`platform_host_abi.rs`, `deno check native.ts`) |
| **Versioned Binary Host ABI (`NXHB` v1, Opcodes `1..=18`: UI, DB, PQ E2EE Vault, TLS 1.3 Mesh `NXDF`)** | Implemented | **Verified** on Windows & Linux (WSL2) (`platform_host_abi.rs`, `mobile_device_layer.rs`) |
| **Zero-Crate JNI Bridge (`src/ffi_jni.rs`: `byte[]`, ZCZS `ByteBuffer.allocateDirect`, live `hostRegisterAdapter` callbacks)** | Implemented | **Verified** in Rust mock-`JNIEnv` (Windows + WSL2) **and** live inside **JDK 20 JVM** (including Rust → Java `nativeInvoke` + `checkOsPermission`) |
| **ZCZS OS `SharedMemory` SPSC Ring & Distributed Hardware Fabric (`NXDF`, Leases, Host Supremacy)** | Implemented (zero duplicate queue, zero per-frame `Vec`) | **Verified** on Windows & Linux (WSL2) (`arena::tests`, `hardware_drivers_and_zczs.rs`, `distributed_hardware_fabric.rs`) |
| **Physical OS Peripheral Drivers (`src/hardware/drivers.rs`, `hw-audio`/`hw-embedded`/`hw-bluetooth`)** | Implemented (Linux Serial/GPIOv2/I²C/SPI/ALSA/BlueZ + Windows WinMM Audio) | **Verified** live Linux kernel PTY Serial I/O (`WSL2`) & live Windows WinMM audio discovery (4 endpoints on Windows); physical Raspberry Pi GPIO/I²C/SPI/ALSA/BlueZ acceptance requires SBC hardware |
| **Windows Desktop Shell (`WebView2` / Win32)** | Implemented (`gui-webview` optional) | **Verified** (Rust core + Win32 shm + WinMM audio + shell tests on Windows) |
| **Linux Desktop & Server (`WebKitGTK` / `crun` / `qemu` / `hw-*` kernel drivers)** | Implemented | **Verified** on Linux WSL2 (including `crun` + `qemu-system-x86_64` + POSIX shm + real PTY serial driver) |
| **macOS (`WKWebView` / AppKit / `launchd`)** | Adapter & unit generation implemented | **Not yet runtime-verified** (requires macOS host + Xcode) |
| **Android (`mobile/android/` Gradle Host + `hostRegisterAdapter` + `WebMessageChannel` + `build-android-ndk.sh`)** | Complete Gradle host project + JNI callback bridge + NDK packaging script | **JNI binary ABI & live Rust → JVM callbacks verified on JDK 20; Android APK/emulator not yet verified** (requires Android SDK/NDK + emulator/device) |
| **iOS (`mobile/ios/Package.swift` + `WKURLSchemeHandler` + `request_consent` + `UIDatePicker` + `build-xcframework.sh`)** | Complete Swift Package + VTable adapter + zero-Base64 scheme handler + XCFramework script | **C-ABI verified on Windows/Linux; iOS simulator/device not yet verified** (requires macOS + Xcode) |
