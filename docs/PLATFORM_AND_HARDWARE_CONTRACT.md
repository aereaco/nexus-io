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

## 3. Narrow Versioned Binary Host ABI (`NXHB` v1)

- C header: `include/nexus_host_abi.h` | Rust implementation: `src/ffi.rs`.
- Entrypoints: `nexus_host_abi_version`, `nexus_host_init`, `nexus_host_register_adapter`, `nexus_host_notify_lifecycle`, `nexus_host_dispatch_binary`, `nexus_host_free_buffer`, `nexus_host_shutdown`.
- Static Rust adapters (Desktop/Embedded) register directly without FFI; thin mobile host adapters (`mobile/android/NexusHostActivity.kt`, `mobile/ios/NexusHostViewController.swift`) bridge OS lifecycle, WebView, permissions, and selective native UI without duplicating any Nexus runtime logic.
- Every operation enforces session `CapabilitySet`, live `ConsentProvider`, and scoped `NexusDb` `(allowed_db_ns, allowed_db_name)` inside Rust—never handing unrestricted DB/vault/mesh internals across FFI.

---

## 4. Honest Platform & Capability Verification Matrix

Windows and Linux/WSL2 test passes prove Rust runtime logic and Windows/Linux integration only—they do **not** claim runtime verification on macOS, Android, iOS, or physical embedded SBC hardware.

| Target / Subsystem | Implementation Status | Empirical Verification Status |
| :--- | :--- | :--- |
| **Rust Core Runtime (`core`, 373/450 crates)** | Implemented | **Verified** on Windows & Linux (WSL2) |
| **Unified `NexusDb` + PQ Spine + Vault + Overlay + Compute + Econ** | Implemented | **Verified** on Windows & Linux (WSL2) (`workstream_0..7` + `fabric_e2e_prototype`) |
| **Universal `PlatformAdapter` & `ui.present` Strategy Negotiation** | Implemented | **Verified** on Windows & Linux (WSL2) (`platform_host_abi.rs`, `hardware::*`) |
| **Versioned Binary Host ABI (`NXHB` v1) + Dynamic C-ABI VTable** | Implemented | **Verified** on Windows & Linux (WSL2) (`platform_host_abi.rs`) |
| **Distributed Hardware Fabric (Leases, Host Supremacy, `NXDF` ZCZS, Clock Sync)** | Implemented | **Verified** on Windows & Linux (WSL2) (`distributed_hardware_fabric.rs`, `core` & `core,hw-all`) |
| **Windows Desktop Shell (`WebView2` / Win32)** | Implemented (`gui-webview` optional) | **Verified** (Rust core + Win32 shm + shell tests on Windows) |
| **Linux Desktop & Server (`WebKitGTK` / `crun` / `qemu` / `hw-*` sysfs)** | Implemented | **Verified** on Linux WSL2 (including real `crun` + `qemu-system-x86_64` + POSIX shm) |
| **macOS (`WKWebView` / AppKit / `launchd`)** | Adapter & unit generation implemented | **Not yet runtime-verified** (requires macOS host + Xcode) |
| **Android (`AndroidWebView` + thin Kotlin/JNI host)** | Thin host scaffold + C-ABI contract implemented | **Not yet on-device verified** (requires Android SDK/NDK + emulator/device acceptance) |
| **iOS (`WKWebView` + thin Swift host + `build-xcframework.sh`)** | Thin host scaffold + XCFramework packaging script | **Not yet on-device verified** (requires macOS + Xcode + iOS simulator/device acceptance) |
| **Embedded Linux / SBC (Raspberry Pi GPIO/I²C/SPI/ALSA/BlueZ)** | Feature-gated probes (`hw-embedded`, `hw-audio`, `hw-bluetooth`) + `NXDF` plane | **Not yet verified on physical SBC hardware** (Linux sysfs/dev probes compile & pass on WSL2; requires physical Raspberry Pi acceptance) |
