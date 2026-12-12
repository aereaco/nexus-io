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
- Entrypoints: `nexus_host_abi_version`, `nexus_host_init`, `nexus_host_register_adapter`, `nexus_host_notify_lifecycle`, `nexus_host_dispatch_binary`, `nexus_host_free_buffer`, `nexus_host_shutdown`, plus Android/JVM JNI exports (`Java_io_aerea_nexus_host_NexusNativeAbi_*`, including off-heap `ByteBuffer.allocateDirect` via `hostDispatchDirectBuffer` and live Rust → JVM `PlatformAdapter` callback registration via `hostRegisterAdapter`).
- Binary WebView Bridges (Zero Base64, Non-Blocking Async UI):
  - `ux/src/modules/scopes/native.ts` (`nativeScope`) strictly validates `NXHB` v1 magic, ABI version (`1`), exact length (rejecting both truncated payloads and trailing bytes), `(opcode, reqId)` correlation, and `status === 0`.
  - Android (`NexusHostActivity.kt`): `androidx.webkit:webkit:1.12.1` `WebViewCompat.addWebMessageListener` (`TYPE_ARRAY_BUFFER` when supported) hops immediately to a background `HandlerThread("nexus-nxhb-worker")`; Rust always authorizes first, and interactive dialogs run asynchronously on the Main thread (zero worker/UI blocking). Honest boundary note: WebView `ArrayBuffer` → Kotlin `ByteArray` → off-heap `ByteBuffer.allocateDirect` → Rust incurs one explicit WebView/JVM copy.
  - iOS (`NexusHostViewController.swift`): `WKURLSchemeHandler` (`nexus-host://nxhb`) dispatches Rust calls on a background `DispatchQueue`, uses an exactly-once locked `ActiveSchemeTask` guard (handling cancellation & `deinit`), and presents UIKit modals (`UIDatePicker`, `UIActivityViewController` with `completionWithItemsHandler`) asynchronously on `DispatchQueue.main`.
- Cross-Process OS Shared-Memory SPSC Ring (`src/arena.rs`) & Separate TX/RX Device Sessions (`src/hardware/fabric.rs`):
  - `ShmRingHeader` (`#[repr(C, align(64))]`, 192 bytes = 3 cache lines) stores `magic`, `version`, `header_size`, `init_state` (Release/Acquire init gate), `data_capacity`, `data_mask`, `creator_pid`, `producer_pid`/`consumer_pid` (explicit crash recovery), `lifecycle_gate`, and cache-line-isolated `write_pos`/`producer_active` + `read_pos`/`consumer_active` directly inside the OS mapping (`shm_open`+`mmap` / `CreateFileMappingW`+`MapViewOfFile`).
  - `SpscRingBuffer::attach_shared()` validates header layout & revocation across independent OS processes; `with_next_frame()` provides a zero-allocation borrowed consumer whose slices cannot outlive the consumer reservation.
  - `LocalDeviceSessionManager` maintains strictly separate `tx_ring` and `rx_ring` segments, enforces observable deterministic backpressure (never calling consumer reads from `push_frame`), and reports partial physical driver writes explicitly without blind retries.
- Zero-Crate OS Physical Peripheral Drivers (`src/hardware/drivers.rs`, gated behind `hw-audio` / `hw-embedded` / `hw-bluetooth`, `0` extra crates):
  - Linux kernel ABI: `LinuxSerialDriver` (strict `termios` error propagation), `LinuxGpioV2Driver` (`GPIO_V2_*` ioctls), `LinuxI2cDriver` (`I2C_SLAVE`), `LinuxSpiDriver` (zero-alloc simplex `SPI_IOC_MESSAGE`), `LinuxAlsaPcmDriver` (verified 608B/136B/24B `<sound/asound.h>` UAPI `HW_REFINE` → `HW_PARAMS` → `SW_PARAMS` → `PREPARE` → `WRITEI_FRAMES`/`READI_FRAMES`), and `LinuxBluetoothHciDriver` (`AF_BLUETOOTH`/`BTPROTO_HCI`).
  - Windows WinMM (`winmm.dll`): `probe_windows_audio_devices` (`waveOut`/`waveIn` discovery) and `WindowsWaveOutDriver` (heap-pinned `in_flight` queue reclaimed strictly after `WHDR_DONE` + `waveOutUnprepareHeader == MMSYSERR_NOERROR`, with `waveOutReset` draining before `waveOutClose`).

---

## 4. Honest Platform & Capability Verification Matrix

Windows and Linux/WSL2 test passes prove only what they actually execute. Compilation and mock/JVM tests do **not** claim on-device runtime acceptance on Android emulators/devices, macOS/iOS Xcode simulators/devices, or physical Raspberry Pi/SBC GPIO/I²C/SPI/ALSA/BlueZ hardware.

| Target / Subsystem | Implementation Status | Empirically Verified | Remains Unverified (External Toolchain / Hardware Required) |
| :--- | :--- | :--- | :--- |
| **Rust Core Runtime (`core`, 373/450 crates, `rlib`/`cdylib`/`staticlib`)** | Implemented (`0` new crates) | Windows (`nexus_io.dll`/`lib`) & Linux WSL2 (`libnexus_io.so`/`.a`) + `check-footprint.ps1` | Cross-compiled Android NDK `.so` & macOS/iOS `.a`/`XCFramework` runtime |
| **Cross-Process `ShmRingHeader` SPSC Ring & Zero-Copy `with_next_frame`** | Implemented (`192B` 3-cache-line in-shm header, `attach_shared`) | **2 independent OS processes** exchanging 32 wrap-around frames on **both** Windows (`CreateFileMappingW`) & Linux WSL2 (`shm_open`+`mmap`) | 32-bit targets / embedded ARMv7/ARM64 hardware |
| **TX/RX Device Sessions, Backpressure & Partial-Write Semantics** | Implemented (`tx_ring`/`rx_ring` split, no producer-side eviction) | Windows & Linux WSL2 (`hardware_drivers_and_zczs.rs`, `distributed_hardware_fabric.rs`) | Sustained real-time multi-device audio/video load on physical SBCs |
| **`Nexus-UX` `nativeScope` Strict `NXHB` v1 Validation** | Implemented (`native.ts`) | `deno check` + `deno test ux/tests/native_scope_test.ts` (3/3 passed) | Live WebView end-to-end inside Android/iOS/macOS WebViews |
| **Windows WinMM Audio (`hw-audio`)** | Implemented (discovery + owned-buffer playback; capture not yet implemented) | **Live Windows physical playback** (`audio:winmm:out:0`, 1764B PCM silence + `WHDR_DONE` reclamation) + 4 real endpoints probed | Windows WinMM/WASAPI capture driver |
| **Linux Kernel Drivers (`hw-embedded`, `hw-audio`, `hw-bluetooth`)** | Implemented (Serial, GPIO v2, I²C, zero-alloc SPI, ALSA UAPI, BlueZ HCI) | **Live Linux WSL2 kernel PTY serial** bidirectional `NXDF` I/O + strict `tcgetattr` error rejection + compile-time ALSA 608B/136B/24B UAPI checks | Physical Raspberry Pi/SBC GPIO, I²C, SPI, ALSA soundcard, and BlueZ GATT/HCI hardware |
| **Android Host (`mobile/android/` Gradle + `WebViewCompat` + `HandlerThread` + JNI)** | Implemented (non-blocking async UI + `hostRegisterAdapter`) | Rust JNI exports & live Rust → Java callbacks verified inside **JDK 20 JVM** against `nexus_io.dll` | Android Gradle/NDK build + Android emulator & physical device runtime acceptance |
| **iOS Host (`mobile/ios/` Swift Package + `WKURLSchemeHandler` + async UIKit)** | Implemented (off-main dispatch, `ActiveSchemeTask` guard, real share completion) | Rust C-ABI verified on Windows & Linux WSL2 | macOS + Xcode Swift compilation, `XCFramework` build, iOS simulator & device runtime acceptance |
| **macOS (`WKWebView` / AppKit / `launchd`)** | Adapter & unit generation implemented | Compiles in Rust | macOS host + Xcode runtime acceptance |
