//! Real Zero-Crate OS Physical Peripheral Drivers (`hw-audio`, `hw-embedded`, `hw-bluetooth`).
//!
//! Architectural invariants:
//! - Adds **ZERO** external crates to `core` (`373 <= 450` hard ceiling).
//! - Separates physical device operation (`PhysicalDeviceSession`) from discovery
//!   (`probe_local_os_peripherals`) and mesh lease coordination (`LocalDeviceSessionManager`).
//! - Linux (`target_os = "linux"`): direct POSIX / Linux kernel ABI (`termios` with strict error
//!   propagation, `GPIO_V2_*`, `I2C_SLAVE`, zero-alloc simplex `SPI_IOC_MESSAGE`, device-negotiated
//!   ALSA `SNDRV_PCM_IOCTL_HW_REFINE`/`HW_PARAMS`/`SW_PARAMS`/`PREPARE`/`WRITEI_FRAMES`/`READI_FRAMES`,
//!   and `AF_BLUETOOTH`/`BTPROTO_HCI`).
//! - Windows (`target_os = "windows"`): direct WinMM (`winmm.dll`) audio endpoint enumeration
//!   (`waveOut`/`waveIn`) and completion-reclaimed owned-buffer `WindowsWaveOutDriver` playback
//!   (never freeing a buffer while WinMM retains ownership).

use crate::hardware::fabric::DeviceFrameKind;

/// Explicit failure-mode contract for physical peripheral writes (`PhysicalDeviceSession`).
///
/// Callers (`LocalDeviceSessionManager`) use this distinction to preserve non-idempotent
/// physical device safety:
/// - `WouldBlock`: Non-blocking OS device/socket/PCM/queue was not ready (`EAGAIN`/`EWOULDBLOCK`
///   or bounded in-flight buffer limit). **Guarantees 0 bytes written and 0 device-side effects.**
///   Caller safely retains the frame in `tx_ring` without fencing TX.
/// - `PreWrite`: Validation, closed handle, unsupported contiguous-only boundary, or pre-flight
///   check failed strictly BEFORE issuing any OS hardware write/ioctl. **Guarantees 0 bytes
///   written and 0 device-side effects.** Caller safely retains the frame without fencing TX.
/// - `Ambiguous`: An OS syscall/ioctl/DMA submission failed where the driver CANNOT guarantee
///   zero bytes or zero device-side effects occurred. Caller MUST retain the frame AND fence
///   subsequent TX until explicitly inspected/resolved or discarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverWriteError {
    WouldBlock(String),
    PreWrite(String),
    Ambiguous(String),
}

impl std::fmt::Display for DriverWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WouldBlock(msg) => write!(f, "WouldBlock: {}", msg),
            Self::PreWrite(msg) => write!(f, "PreWrite: {}", msg),
            Self::Ambiguous(msg) => write!(f, "Ambiguous: {}", msg),
        }
    }
}

impl std::error::Error for DriverWriteError {}

/// Live physical hardware device I/O session attached to an authorized `LocalDeviceSessionManager`
/// lease. Implementations own real OS file descriptors or handles and deterministically release
/// them on `close()` / `Drop`.
pub trait PhysicalDeviceSession: Send + Sync {
    fn device_id(&self) -> &str;
    fn driver_name(&self) -> &'static str;

    /// Whether this driver natively accepts two disjoint payload segments (`write_frame_vectored`)
    /// across circular ring wraparound without requiring a contiguous slice.
    /// Drivers returning `false` explicitly require contiguous input (no hidden allocation fallback).
    fn supports_vectored_write(&self) -> bool {
        false
    }

    /// Write raw contiguous payload bytes from a validated `NXDF` v1 frame to the physical peripheral.
    ///
    /// Delivery contract:
    /// - `Ok(n)` where `n == payload.len()`: full delivery succeeded (caller commits consumer cursor).
    /// - `Ok(0)`: zero progress (not assumed to be `EAGAIN`); caller retains frame without fencing.
    /// - `Ok(n)` where `0 < n < payload.len()`: partial write; hardware already received `n` bytes.
    ///   Caller MUST retain the frame, record the structured failure, and fence TX.
    /// - `Err(DriverWriteError::WouldBlock(_))` / `Err(DriverWriteError::PreWrite(_))`:
    ///   guaranteed 0 bytes written and 0 device side-effects; caller retains without fencing.
    /// - `Err(DriverWriteError::Ambiguous(_))`:
    ///   zero side-effects CANNOT be guaranteed; caller MUST retain AND fence TX.
    fn write_frame(&self, kind: DeviceFrameKind, payload: &[u8]) -> Result<usize, DriverWriteError>;

    /// Zero-allocation vectored write of two disjoint payload segments (`seg1`, `seg2`) borrowed
    /// directly from a circular SPSC ring across wraparound.
    ///
    /// Contract:
    /// - Single-segment payloads delegate directly to `write_frame`.
    /// - Split payloads (`!seg1.is_empty() && !seg2.is_empty()`):
    ///   - Scatter-gather drivers override this method (e.g. POSIX `writev`) and preserve exact
    ///     partial-write counts across BOTH segments (`0..=seg1.len() + seg2.len()`).
    ///   - Contiguous-only drivers (default) NEVER silently allocate or concatenate; they return
    ///     `Err(DriverWriteError::PreWrite(...))` making the contiguous boundary explicit.
    fn write_frame_vectored(
        &self,
        kind: DeviceFrameKind,
        seg1: &[u8],
        seg2: &[u8],
    ) -> Result<usize, DriverWriteError> {
        if seg2.is_empty() {
            return self.write_frame(kind, seg1);
        }
        if seg1.is_empty() {
            return self.write_frame(kind, seg2);
        }
        Err(DriverWriteError::PreWrite(format!(
            "Driver '{}' ({}) requires contiguous payload ({} + {} bytes span ring wraparound; no hidden allocation fallback)",
            self.driver_name(),
            self.device_id(),
            seg1.len(),
            seg2.len()
        )))
    }

    /// Non-blocking read of raw bytes from the physical peripheral into `dst` (`0` if no data ready).
    fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String>;
    /// Deterministic release of the underlying OS file descriptor / handle.
    fn close(&self);
}

/// Structured outcome when attempting to attach a real OS physical peripheral driver to an
/// authorized lease session (IO-D3). Core capability/authorization contracts remain 100%
/// independent of `hw-*` driver feature flags; this enum honestly distinguishes missing/disabled
/// driver support from unavailable hardware, denied OS permissions, and driver init errors.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PhysicalDriverAttachOutcome {
    Attached { driver_name: String },
    UnsupportedOrDisabled { reason: String },
    DeviceUnavailable { reason: String },
    PermissionDenied { reason: String },
    InitError { reason: String },
}

fn classify_driver_open_error(err: String) -> PhysicalDriverAttachOutcome {
    let lower = err.to_ascii_lowercase();
    if lower.contains("errno=13")
        || lower.contains("errno=1)")
        || lower.contains("permission")
        || lower.contains("access denied")
    {
        PhysicalDriverAttachOutcome::PermissionDenied { reason: err }
    } else if lower.contains("errno=2)")
        || lower.contains("errno=19")
        || lower.contains("errno=6)")
        || lower.contains("errno=16")
        || lower.contains("no such")
        || lower.contains("unavailable")
        || lower.contains("not found")
        || lower.contains("busy")
    {
        PhysicalDriverAttachOutcome::DeviceUnavailable { reason: err }
    } else {
        PhysicalDriverAttachOutcome::InitError { reason: err }
    }
}

/// Feature-gated OS physical peripheral driver factory matching canonical probed device IDs
/// (`serial:*`, `bus:spidev*`, `audio:alsa:*`, `bt:hci*`, `camera:v4l2:*`, `audio:winmm:out:*`,
/// `audio:winmm:in:*`, `camera:win32:*`).
///
/// Never fabricates a virtual driver; returns an explicit `PhysicalDriverAttachOutcome` when the
/// relevant `hw-*` feature is not compiled, the device requires runtime bus parameters (e.g. I2C
/// slave address or GPIO line offsets), or the OS hardware cannot be opened.
pub fn open_physical_driver_for_device(
    device_id: &str,
) -> Result<std::sync::Arc<dyn PhysicalDeviceSession>, PhysicalDriverAttachOutcome> {
    #[cfg(all(target_os = "linux", feature = "hw-embedded"))]
    {
        if let Some(tty) = device_id.strip_prefix("serial:") {
            let path = format!("/dev/{}", tty);
            return linux::LinuxSerialDriver::open(device_id, &path, 115_200)
                .map(|d| std::sync::Arc::new(d) as std::sync::Arc<dyn PhysicalDeviceSession>)
                .map_err(classify_driver_open_error);
        }
        if let Some(spi) = device_id.strip_prefix("bus:") {
            if spi.starts_with("spidev") {
                let path = format!("/dev/{}", spi);
                return linux::LinuxSpiDriver::open(device_id, &path, 1_000_000, 0)
                    .map(|d| std::sync::Arc::new(d) as std::sync::Arc<dyn PhysicalDeviceSession>)
                    .map_err(classify_driver_open_error);
            }
            if spi.starts_with("i2c-") {
                return Err(PhysicalDriverAttachOutcome::UnsupportedOrDisabled {
                    reason: format!(
                        "I2C bus '{}' requires explicit slave address configuration before opening",
                        device_id
                    ),
                });
            }
        }
        if device_id.starts_with("gpio:") {
            return Err(PhysicalDriverAttachOutcome::UnsupportedOrDisabled {
                reason: format!(
                    "GPIO controller '{}' requires explicit line offset/direction configuration",
                    device_id
                ),
            });
        }
    }

    #[cfg(all(target_os = "linux", feature = "hw-audio"))]
    if let Some(card_s) = device_id.strip_prefix("audio:alsa:") {
        if let Ok(card) = card_s.parse::<u32>() {
            return linux::LinuxAlsaPcmDriver::open(device_id, card, 0, false, 48_000, 2)
                .map(|d| std::sync::Arc::new(d) as std::sync::Arc<dyn PhysicalDeviceSession>)
                .map_err(classify_driver_open_error);
        }
    }

    #[cfg(all(target_os = "linux", feature = "hw-bluetooth"))]
    if let Some(hci_name) = device_id.strip_prefix("bt:") {
        if let Some(num_s) = hci_name.strip_prefix("hci") {
            if let Ok(hci_id) = num_s.parse::<u16>() {
                return linux::LinuxBluetoothHciDriver::open(device_id, hci_id)
                    .map(|d| std::sync::Arc::new(d) as std::sync::Arc<dyn PhysicalDeviceSession>)
                    .map_err(classify_driver_open_error);
            }
        }
    }

    #[cfg(all(target_os = "linux", feature = "hw-camera"))]
    if let Some(v_num) = device_id.strip_prefix("camera:v4l2:") {
        let path = format!("/dev/video{}", v_num);
        return camera::LinuxV4l2CameraDriver::open(device_id, &path, 640, 480)
            .map(|d| std::sync::Arc::new(d) as std::sync::Arc<dyn PhysicalDeviceSession>)
            .map_err(classify_driver_open_error);
    }

    #[cfg(all(target_os = "windows", feature = "hw-audio"))]
    {
        if let Some(idx_s) = device_id.strip_prefix("audio:winmm:out:") {
            if let Ok(idx) = idx_s.parse::<u32>() {
                return windows_audio::WindowsWaveOutDriver::open(device_id, idx, 48_000, 2, 16)
                    .map(|d| std::sync::Arc::new(d) as std::sync::Arc<dyn PhysicalDeviceSession>)
                    .map_err(classify_driver_open_error);
            }
        }
        if let Some(idx_s) = device_id.strip_prefix("audio:winmm:in:") {
            if let Ok(idx) = idx_s.parse::<u32>() {
                return windows_audio::WindowsWaveInDriver::open(device_id, idx, 48_000, 2, 16)
                    .map(|d| std::sync::Arc::new(d) as std::sync::Arc<dyn PhysicalDeviceSession>)
                    .map_err(classify_driver_open_error);
            }
        }
    }

    #[cfg(all(target_os = "windows", feature = "hw-camera"))]
    if let Some(idx_s) = device_id.strip_prefix("camera:win32:") {
        if let Ok(idx) = idx_s.parse::<u16>() {
            return camera::WindowsCameraCaptureDriver::open(device_id, idx)
                .map(|d| std::sync::Arc::new(d) as std::sync::Arc<dyn PhysicalDeviceSession>)
                .map_err(classify_driver_open_error);
        }
    }

    let _ = classify_driver_open_error;
    Err(PhysicalDriverAttachOutcome::UnsupportedOrDisabled {
        reason: format!(
            "No compiled OS physical driver matches device '{}' on {}/{}",
            device_id,
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
    })
}

// =============================================================================
// 1. Linux Kernel ABI Physical Peripheral Drivers (Zero External Crates!)
// =============================================================================

#[cfg(target_os = "linux")]
pub mod linux {
    use super::{DriverWriteError, PhysicalDeviceSession};
    use crate::hardware::fabric::DeviceFrameKind;
    use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CString};
    use std::sync::atomic::{AtomicI32, Ordering};

    const O_RDWR: c_int = 0x0002;
    const O_NOCTTY: c_int = 0x0100;
    const O_NONBLOCK: c_int = 0x0800;
    const O_CLOEXEC: c_int = 0x80000;
    const EAGAIN: c_int = 11;

    #[repr(C)]
    struct IoVec {
        iov_base: *const c_void,
        iov_len: usize,
    }

    extern "C" {
        fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
        fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        fn writev(fd: c_int, iov: *const IoVec, iovcnt: c_int) -> isize;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn __errno_location() -> *mut c_int;
    }

    #[inline]
    fn last_errno() -> c_int {
        unsafe { *__errno_location() }
    }

    // -------------------------------------------------------------------------
    // 1a. Linux Serial / UART / PTY Driver (`hw-embedded`, strict `termios` I/O)
    // -------------------------------------------------------------------------
    #[cfg(feature = "hw-embedded")]
    #[repr(C)]
    struct Termios {
        c_iflag: u32,
        c_oflag: u32,
        c_cflag: u32,
        c_lflag: u32,
        c_line: u8,
        c_cc: [u8; 32],
        c_ispeed: u32,
        c_ospeed: u32,
    }

    #[cfg(feature = "hw-embedded")]
    extern "C" {
        fn tcgetattr(fd: c_int, termios_p: *mut Termios) -> c_int;
        fn tcsetattr(fd: c_int, optional_actions: c_int, termios_p: *const Termios) -> c_int;
        fn cfmakeraw(termios_p: *mut Termios);
        fn cfsetispeed(termios_p: *mut Termios, speed: u32) -> c_int;
        fn cfsetospeed(termios_p: *mut Termios, speed: u32) -> c_int;
    }

    #[cfg(feature = "hw-embedded")]
    fn baud_to_speed_const(baud: u32) -> Result<u32, String> {
        match baud {
            9600 => Ok(0o000015),
            19200 => Ok(0o000016),
            38400 => Ok(0o000017),
            57600 => Ok(0o010001),
            115200 => Ok(0o010002),
            230400 => Ok(0o010003),
            other => Err(format!("Unsupported standard baud rate {}", other)),
        }
    }

    /// Real Linux Serial / UART / PTY driver (`termios` raw 8N1 + strict error propagation).
    #[cfg(feature = "hw-embedded")]
    pub struct LinuxSerialDriver {
        device_id: String,
        fd: AtomicI32,
    }

    #[cfg(feature = "hw-embedded")]
    impl LinuxSerialDriver {
        pub fn open(device_id: impl Into<String>, path: &str, baud: u32) -> Result<Self, String> {
            let spd = baud_to_speed_const(baud)?;
            let cpath = CString::new(path).map_err(|_| "Invalid serial path".to_string())?;
            let fd = unsafe { open(cpath.as_ptr(), O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC) };
            if fd < 0 {
                return Err(format!("open('{}') failed (errno={})", path, last_errno()));
            }
            let mut tio: Termios = unsafe { std::mem::zeroed() };
            if unsafe { tcgetattr(fd, &mut tio) } != 0 {
                let e = last_errno();
                unsafe {
                    close(fd);
                }
                return Err(format!("tcgetattr('{}') failed (errno={})", path, e));
            }
            unsafe {
                cfmakeraw(&mut tio);
            }
            if unsafe { cfsetispeed(&mut tio, spd) } != 0
                || unsafe { cfsetospeed(&mut tio, spd) } != 0
            {
                let e = last_errno();
                unsafe {
                    close(fd);
                }
                return Err(format!("cfset[io]speed({}, baud={}) failed (errno={})", path, baud, e));
            }
            if unsafe { tcsetattr(fd, 0 /* TCSANOW */, &tio) } != 0 {
                let e = last_errno();
                unsafe {
                    close(fd);
                }
                return Err(format!("tcsetattr('{}') failed (errno={})", path, e));
            }
            Ok(Self {
                device_id: device_id.into(),
                fd: AtomicI32::new(fd),
            })
        }
    }

    #[cfg(feature = "hw-embedded")]
    impl PhysicalDeviceSession for LinuxSerialDriver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "linux-serial-termios"
        }
        fn supports_vectored_write(&self) -> bool {
            true
        }
        fn write_frame(
            &self,
            _kind: DeviceFrameKind,
            payload: &[u8],
        ) -> Result<usize, DriverWriteError> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err(DriverWriteError::PreWrite("Serial device closed".into()));
            }
            let n = unsafe { write(fd, payload.as_ptr() as *const c_void, payload.len()) };
            if n < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Err(DriverWriteError::WouldBlock(
                        "Serial device non-blocking write would block (EAGAIN)".into(),
                    ));
                }
                return Err(DriverWriteError::Ambiguous(format!(
                    "Serial write failed (errno={})",
                    e
                )));
            }
            Ok(n as usize)
        }
        /// Zero-copy POSIX `writev` scatter-gather directly from both circular-ring segments.
        fn write_frame_vectored(
            &self,
            kind: DeviceFrameKind,
            seg1: &[u8],
            seg2: &[u8],
        ) -> Result<usize, DriverWriteError> {
            if seg2.is_empty() {
                return self.write_frame(kind, seg1);
            }
            if seg1.is_empty() {
                return self.write_frame(kind, seg2);
            }
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err(DriverWriteError::PreWrite("Serial device closed".into()));
            }
            let iov = [
                IoVec {
                    iov_base: seg1.as_ptr() as *const c_void,
                    iov_len: seg1.len(),
                },
                IoVec {
                    iov_base: seg2.as_ptr() as *const c_void,
                    iov_len: seg2.len(),
                },
            ];
            let n = unsafe { writev(fd, iov.as_ptr(), 2) };
            if n < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Err(DriverWriteError::WouldBlock(
                        "Serial device non-blocking writev would block (EAGAIN)".into(),
                    ));
                }
                return Err(DriverWriteError::Ambiguous(format!(
                    "Serial writev failed (errno={})",
                    e
                )));
            }
            Ok(n as usize)
        }
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("Serial device closed".into());
            }
            let n = unsafe { read(fd, dst.as_mut_ptr() as *mut c_void, dst.len()) };
            if n < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Ok(0);
                }
                return Err(format!("Serial read failed (errno={})", e));
            }
            Ok(n as usize)
        }
        fn close(&self) {
            let fd = self.fd.swap(-1, Ordering::AcqRel);
            if fd >= 0 {
                unsafe {
                    close(fd);
                }
            }
        }
    }

    #[cfg(feature = "hw-embedded")]
    impl Drop for LinuxSerialDriver {
        fn drop(&mut self) {
            self.close();
        }
    }

    // -------------------------------------------------------------------------
    // 1b. Linux GPIO v2 Character Device Driver (`hw-embedded`, `/dev/gpiochip*`)
    // -------------------------------------------------------------------------
    #[cfg(feature = "hw-embedded")]
    #[repr(C)]
    struct GpioV2LineAttribute {
        id: u32,
        padding: u32,
        value: u64,
    }

    #[cfg(feature = "hw-embedded")]
    #[repr(C)]
    struct GpioV2LineConfigAttribute {
        attr: GpioV2LineAttribute,
        mask: u64,
    }

    #[cfg(feature = "hw-embedded")]
    #[repr(C)]
    struct GpioV2LineConfig {
        flags: u64,
        num_attrs: u32,
        padding: [u32; 5],
        attrs: [GpioV2LineConfigAttribute; 10],
    }

    #[cfg(feature = "hw-embedded")]
    #[repr(C)]
    struct GpioV2LineRequest {
        offsets: [u32; 64],
        consumer: [u8; 32],
        config: GpioV2LineConfig,
        num_lines: u32,
        event_buffer_size: u32,
        padding: [u32; 5],
        fd: i32,
    }

    #[cfg(feature = "hw-embedded")]
    #[repr(C)]
    struct GpioV2LineValues {
        bits: u64,
        mask: u64,
    }

    #[cfg(feature = "hw-embedded")]
    const GPIO_V2_GET_LINE_IOCTL: c_ulong = 0xc250_b407;
    #[cfg(feature = "hw-embedded")]
    const GPIO_V2_LINE_GET_VALUES_IOCTL: c_ulong = 0xc010_b40e;
    #[cfg(feature = "hw-embedded")]
    const GPIO_V2_LINE_SET_VALUES_IOCTL: c_ulong = 0xc010_b40f;
    #[cfg(feature = "hw-embedded")]
    const GPIO_V2_LINE_FLAG_INPUT: u64 = 1 << 2;
    #[cfg(feature = "hw-embedded")]
    const GPIO_V2_LINE_FLAG_OUTPUT: u64 = 1 << 3;

    #[cfg(feature = "hw-embedded")]
    pub struct LinuxGpioV2Driver {
        device_id: String,
        line_fd: AtomicI32,
        line_mask: u64,
    }

    #[cfg(feature = "hw-embedded")]
    impl LinuxGpioV2Driver {
        pub fn open(
            device_id: impl Into<String>,
            chip_path: &str,
            offsets: &[u32],
            output: bool,
        ) -> Result<Self, String> {
            if offsets.is_empty() || offsets.len() > 64 {
                return Err("GPIO v2 requires 1..=64 line offsets".into());
            }
            let cpath = CString::new(chip_path).map_err(|_| "Invalid gpiochip path".to_string())?;
            let chip_fd = unsafe { open(cpath.as_ptr(), O_RDWR | O_CLOEXEC) };
            if chip_fd < 0 {
                return Err(format!("open('{}') failed (errno={})", chip_path, last_errno()));
            }
            let mut req: GpioV2LineRequest = unsafe { std::mem::zeroed() };
            for (i, &off) in offsets.iter().enumerate() {
                req.offsets[i] = off;
            }
            let tag = b"nexus-io-gpio";
            req.consumer[..tag.len()].copy_from_slice(tag);
            req.num_lines = offsets.len() as u32;
            req.config.flags = if output {
                GPIO_V2_LINE_FLAG_OUTPUT
            } else {
                GPIO_V2_LINE_FLAG_INPUT
            };
            let rc = unsafe { ioctl(chip_fd, GPIO_V2_GET_LINE_IOCTL, &mut req as *mut _) };
            let err = last_errno();
            unsafe {
                close(chip_fd);
            }
            if rc < 0 || req.fd < 0 {
                return Err(format!("GPIO_V2_GET_LINE_IOCTL failed (errno={})", err));
            }
            let mask = if offsets.len() == 64 {
                u64::MAX
            } else {
                (1u64 << offsets.len()) - 1
            };
            Ok(Self {
                device_id: device_id.into(),
                line_fd: AtomicI32::new(req.fd),
                line_mask: mask,
            })
        }
    }

    #[cfg(feature = "hw-embedded")]
    impl PhysicalDeviceSession for LinuxGpioV2Driver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "linux-gpio-v2-ioctl"
        }
        fn supports_vectored_write(&self) -> bool {
            true
        }
        fn write_frame(
            &self,
            kind: DeviceFrameKind,
            payload: &[u8],
        ) -> Result<usize, DriverWriteError> {
            self.write_frame_vectored(kind, payload, &[])
        }
        /// Zero-heap-allocation stack extraction of `[bits: u64 LE][opt mask: u64 LE]` across segments.
        fn write_frame_vectored(
            &self,
            _kind: DeviceFrameKind,
            seg1: &[u8],
            seg2: &[u8],
        ) -> Result<usize, DriverWriteError> {
            let fd = self.line_fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err(DriverWriteError::PreWrite("GPIO line handle closed".into()));
            }
            let total = seg1.len() + seg2.len();
            if total < 8 {
                return Err(DriverWriteError::PreWrite(
                    "GPIO write requires at least 8 bytes ([bits: u64 LE])".into(),
                ));
            }
            let mut stack_buf = [0u8; 16];
            let copy_len = total.min(16);
            let n1 = seg1.len().min(copy_len);
            stack_buf[..n1].copy_from_slice(&seg1[..n1]);
            if n1 < copy_len {
                let n2 = copy_len - n1;
                stack_buf[n1..copy_len].copy_from_slice(&seg2[..n2]);
            }
            let bits = u64::from_le_bytes(stack_buf[0..8].try_into().unwrap());
            let mask = if total >= 16 {
                u64::from_le_bytes(stack_buf[8..16].try_into().unwrap()) & self.line_mask
            } else {
                self.line_mask
            };
            let mut vals = GpioV2LineValues { bits, mask };
            let rc = unsafe { ioctl(fd, GPIO_V2_LINE_SET_VALUES_IOCTL, &mut vals as *mut _) };
            if rc < 0 {
                return Err(DriverWriteError::Ambiguous(format!(
                    "GPIO_V2_LINE_SET_VALUES failed (errno={})",
                    last_errno()
                )));
            }
            Ok(total)
        }
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            let fd = self.line_fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("GPIO line handle closed".into());
            }
            if dst.len() < 16 {
                return Err("GPIO read buffer must be >= 16 bytes".into());
            }
            let mut vals = GpioV2LineValues {
                bits: 0,
                mask: self.line_mask,
            };
            let rc = unsafe { ioctl(fd, GPIO_V2_LINE_GET_VALUES_IOCTL, &mut vals as *mut _) };
            if rc < 0 {
                return Err(format!("GPIO_V2_LINE_GET_VALUES failed (errno={})", last_errno()));
            }
            dst[0..8].copy_from_slice(&vals.bits.to_le_bytes());
            dst[8..16].copy_from_slice(&vals.mask.to_le_bytes());
            Ok(16)
        }
        fn close(&self) {
            let fd = self.line_fd.swap(-1, Ordering::AcqRel);
            if fd >= 0 {
                unsafe {
                    close(fd);
                }
            }
        }
    }

    #[cfg(feature = "hw-embedded")]
    impl Drop for LinuxGpioV2Driver {
        fn drop(&mut self) {
            self.close();
        }
    }

    // -------------------------------------------------------------------------
    // 1c. Linux I2C & Zero-Alloc SPI Bus Drivers (`hw-embedded`)
    // -------------------------------------------------------------------------
    #[cfg(feature = "hw-embedded")]
    const I2C_SLAVE: c_ulong = 0x0703;

    #[cfg(feature = "hw-embedded")]
    pub struct LinuxI2cDriver {
        device_id: String,
        fd: AtomicI32,
    }

    #[cfg(feature = "hw-embedded")]
    impl LinuxI2cDriver {
        pub fn open(
            device_id: impl Into<String>,
            bus_path: &str,
            slave_addr: u16,
        ) -> Result<Self, String> {
            let cpath = CString::new(bus_path).map_err(|_| "Invalid i2c path".to_string())?;
            let fd = unsafe { open(cpath.as_ptr(), O_RDWR | O_CLOEXEC) };
            if fd < 0 {
                return Err(format!("open('{}') failed (errno={})", bus_path, last_errno()));
            }
            if unsafe { ioctl(fd, I2C_SLAVE, slave_addr as c_ulong) } < 0 {
                let e = last_errno();
                unsafe {
                    close(fd);
                }
                return Err(format!("ioctl(I2C_SLAVE, 0x{:02x}) failed (errno={})", slave_addr, e));
            }
            Ok(Self {
                device_id: device_id.into(),
                fd: AtomicI32::new(fd),
            })
        }
    }

    #[cfg(feature = "hw-embedded")]
    impl PhysicalDeviceSession for LinuxI2cDriver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "linux-i2c-dev"
        }
        /// Linux `i2c-dev` requires one contiguous `write()` per atomic I2C bus transaction.
        fn write_frame(
            &self,
            _kind: DeviceFrameKind,
            payload: &[u8],
        ) -> Result<usize, DriverWriteError> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err(DriverWriteError::PreWrite("I2C device closed".into()));
            }
            let n = unsafe { write(fd, payload.as_ptr() as *const c_void, payload.len()) };
            if n < 0 {
                return Err(DriverWriteError::Ambiguous(format!(
                    "I2C write failed (errno={})",
                    last_errno()
                )));
            }
            Ok(n as usize)
        }
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("I2C device closed".into());
            }
            let n = unsafe { read(fd, dst.as_mut_ptr() as *mut c_void, dst.len()) };
            if n < 0 {
                return Err(format!("I2C read failed (errno={})", last_errno()));
            }
            Ok(n as usize)
        }
        fn close(&self) {
            let fd = self.fd.swap(-1, Ordering::AcqRel);
            if fd >= 0 {
                unsafe {
                    close(fd);
                }
            }
        }
    }

    #[cfg(feature = "hw-embedded")]
    impl Drop for LinuxI2cDriver {
        fn drop(&mut self) {
            self.close();
        }
    }

    #[cfg(feature = "hw-embedded")]
    #[repr(C)]
    struct SpiIocTransfer {
        tx_buf: u64,
        rx_buf: u64,
        len: u32,
        speed_hz: u32,
        delay_usecs: u16,
        bits_per_word: u8,
        cs_change: u8,
        tx_nbits: u8,
        rx_nbits: u8,
        word_delay_usecs: u8,
        pad: u8,
    }

    #[cfg(feature = "hw-embedded")]
    const SPI_IOC_WR_MODE: c_ulong = 0x4001_6b01;
    #[cfg(feature = "hw-embedded")]
    const SPI_IOC_WR_MAX_SPEED_HZ: c_ulong = 0x4004_6b04;
    #[cfg(feature = "hw-embedded")]
    const SPI_IOC_MESSAGE_1: c_ulong = 0x4020_6b00;

    #[cfg(feature = "hw-embedded")]
    pub struct LinuxSpiDriver {
        device_id: String,
        fd: AtomicI32,
        speed_hz: u32,
    }

    #[cfg(feature = "hw-embedded")]
    impl LinuxSpiDriver {
        pub fn open(
            device_id: impl Into<String>,
            dev_path: &str,
            speed_hz: u32,
            mode: u8,
        ) -> Result<Self, String> {
            let cpath = CString::new(dev_path).map_err(|_| "Invalid spidev path".to_string())?;
            let fd = unsafe { open(cpath.as_ptr(), O_RDWR | O_CLOEXEC) };
            if fd < 0 {
                return Err(format!("open('{}') failed (errno={})", dev_path, last_errno()));
            }
            if unsafe { ioctl(fd, SPI_IOC_WR_MODE, &mode as *const u8) } < 0 {
                let e = last_errno();
                unsafe {
                    close(fd);
                }
                return Err(format!("SPI_IOC_WR_MODE({}) failed (errno={})", mode, e));
            }
            if unsafe { ioctl(fd, SPI_IOC_WR_MAX_SPEED_HZ, &speed_hz as *const u32) } < 0 {
                let e = last_errno();
                unsafe {
                    close(fd);
                }
                return Err(format!("SPI_IOC_WR_MAX_SPEED_HZ({}) failed (errno={})", speed_hz, e));
            }
            Ok(Self {
                device_id: device_id.into(),
                fd: AtomicI32::new(fd),
                speed_hz,
            })
        }

        fn submit_transfer(
            &self,
            tx_ptr: u64,
            rx_ptr: u64,
            len: usize,
        ) -> Result<usize, DriverWriteError> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err(DriverWriteError::PreWrite("SPI device closed".into()));
            }
            if len > u32::MAX as usize {
                return Err(DriverWriteError::PreWrite(
                    "SPI transfer exceeds u32::MAX".into(),
                ));
            }
            let mut tr = SpiIocTransfer {
                tx_buf: tx_ptr,
                rx_buf: rx_ptr,
                len: len as u32,
                speed_hz: self.speed_hz,
                delay_usecs: 0,
                bits_per_word: 8,
                cs_change: 0,
                tx_nbits: 0,
                rx_nbits: 0,
                word_delay_usecs: 0,
                pad: 0,
            };
            if unsafe { ioctl(fd, SPI_IOC_MESSAGE_1, &mut tr as *mut _) } < 0 {
                return Err(DriverWriteError::Ambiguous(format!(
                    "SPI_IOC_MESSAGE(1) failed (errno={})",
                    last_errno()
                )));
            }
            Ok(len)
        }

        pub fn transfer_full_duplex(&self, tx: &[u8], rx: &mut [u8]) -> Result<usize, String> {
            let len = tx.len().min(rx.len());
            self.submit_transfer(tx.as_ptr() as u64, rx.as_mut_ptr() as u64, len)
                .map_err(|e| e.to_string())
        }
    }

    #[cfg(feature = "hw-embedded")]
    impl PhysicalDeviceSession for LinuxSpiDriver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "linux-spidev-ioctl"
        }
        /// Zero-allocation simplex TX (`rx_buf = 0` per Linux `spidev` kernel ABI; contiguous-only).
        fn write_frame(
            &self,
            _kind: DeviceFrameKind,
            payload: &[u8],
        ) -> Result<usize, DriverWriteError> {
            self.submit_transfer(payload.as_ptr() as u64, 0, payload.len())
        }
        /// Zero-allocation simplex RX (`tx_buf = 0` per Linux `spidev` kernel ABI).
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            self.submit_transfer(0, dst.as_mut_ptr() as u64, dst.len())
                .map_err(|e| e.to_string())
        }
        fn close(&self) {
            let fd = self.fd.swap(-1, Ordering::AcqRel);
            if fd >= 0 {
                unsafe {
                    close(fd);
                }
            }
        }
    }

    #[cfg(feature = "hw-embedded")]
    impl Drop for LinuxSpiDriver {
        fn drop(&mut self) {
            self.close();
        }
    }

    // -------------------------------------------------------------------------
    // 1d. Linux ALSA PCM Driver (`hw-audio`, verified `<sound/asound.h>` UAPI!)
    //     Negotiates `HW_REFINE` -> `HW_PARAMS` -> `SW_PARAMS` -> `PREPARE` and
    //     uses `WRITEI_FRAMES` / `READI_FRAMES` (`SndXferi`).
    // -------------------------------------------------------------------------
    #[cfg(feature = "hw-audio")]
    pub const SNDRV_PCM_IOCTL_HW_REFINE: c_ulong = 0xc260_4110;
    #[cfg(feature = "hw-audio")]
    pub const SNDRV_PCM_IOCTL_HW_PARAMS: c_ulong = 0xc260_4111;
    #[cfg(feature = "hw-audio")]
    pub const SNDRV_PCM_IOCTL_SW_PARAMS: c_ulong = 0xc088_4113;
    #[cfg(feature = "hw-audio")]
    pub const SNDRV_PCM_IOCTL_PREPARE: c_ulong = 0x4140;
    #[cfg(feature = "hw-audio")]
    pub const SNDRV_PCM_IOCTL_DROP: c_ulong = 0x4143;
    #[cfg(feature = "hw-audio")]
    pub const SNDRV_PCM_IOCTL_WRITEI_FRAMES: c_ulong = 0x4018_4150;
    #[cfg(feature = "hw-audio")]
    pub const SNDRV_PCM_IOCTL_READI_FRAMES: c_ulong = 0x8018_4151;

    #[cfg(feature = "hw-audio")]
    const ALSA_MASK_ACCESS: usize = 0;
    #[cfg(feature = "hw-audio")]
    const ALSA_MASK_FORMAT: usize = 1;
    #[cfg(feature = "hw-audio")]
    const ALSA_INT_CHANNELS: usize = 10 - 8; // SNDRV_PCM_HW_PARAM_CHANNELS - FIRST_INTERVAL
    #[cfg(feature = "hw-audio")]
    const ALSA_INT_RATE: usize = 11 - 8;
    #[cfg(feature = "hw-audio")]
    const ALSA_INT_PERIOD_SIZE: usize = 13 - 8;
    #[cfg(feature = "hw-audio")]
    const ALSA_INT_BUFFER_SIZE: usize = 17 - 8;

    #[cfg(feature = "hw-audio")]
    const ALSA_ACCESS_RW_INTERLEAVED: u32 = 3;
    #[cfg(feature = "hw-audio")]
    pub const ALSA_FORMAT_S16_LE: u32 = 2;
    #[cfg(feature = "hw-audio")]
    pub const ALSA_FORMAT_S32_LE: u32 = 10;
    #[cfg(feature = "hw-audio")]
    pub const ALSA_FORMAT_FLOAT_LE: u32 = 14;

    #[cfg(feature = "hw-audio")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SndMask {
        pub bits: [u32; 8],
    }

    #[cfg(feature = "hw-audio")]
    impl SndMask {
        fn any() -> Self {
            Self {
                bits: [0xFFFF_FFFF; 8],
            }
        }
        fn has_bit(&self, bit: u32) -> bool {
            let word = (bit / 32) as usize;
            let shift = bit % 32;
            word < 8 && (self.bits[word] & (1u32 << shift)) != 0
        }
        fn set_only(&mut self, bit: u32) {
            self.bits = [0; 8];
            let word = (bit / 32) as usize;
            let shift = bit % 32;
            if word < 8 {
                self.bits[word] = 1u32 << shift;
            }
        }
    }

    #[cfg(feature = "hw-audio")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SndInterval {
        pub min: u32,
        pub max: u32,
        pub flags: u32,
    }

    #[cfg(feature = "hw-audio")]
    impl SndInterval {
        fn any() -> Self {
            Self {
                min: 0,
                max: u32::MAX,
                flags: 0,
            }
        }
        fn set_exact(&mut self, v: u32) {
            self.min = v;
            self.max = v;
            self.flags = 0x4; // integer
        }
    }

    /// Exact 608-byte Linux 64-bit `struct snd_pcm_hw_params` (verified against `<sound/asound.h>`).
    #[cfg(feature = "hw-audio")]
    #[repr(C)]
    pub struct SndPcmHwParams {
        pub flags: u32,
        pub masks: [SndMask; 3],
        pub mres: [SndMask; 5],
        pub intervals: [SndInterval; 12],
        pub ires: [SndInterval; 9],
        pub rmask: u32,
        pub cmask: u32,
        pub info: u32,
        pub msbits: u32,
        pub rate_num: u32,
        pub rate_den: u32,
        pub fifo_size: usize,
        pub reserved: [u8; 64],
    }

    /// Exact 136-byte Linux 64-bit `struct snd_pcm_sw_params` (verified against `<sound/asound.h>`).
    #[cfg(feature = "hw-audio")]
    #[repr(C)]
    pub struct SndPcmSwParams {
        pub tstamp_mode: c_int,
        pub period_step: c_uint,
        pub sleep_min: c_uint,
        pub avail_min: usize,
        pub xfer_align: usize,
        pub start_threshold: usize,
        pub stop_threshold: usize,
        pub silence_threshold: usize,
        pub silence_size: usize,
        pub boundary: usize,
        pub proto: c_uint,
        pub tstamp_type: c_uint,
        pub reserved: [u8; 56],
    }

    /// Exact 24-byte Linux 64-bit `struct snd_xferi` (verified against `<sound/asound.h>`).
    #[cfg(feature = "hw-audio")]
    #[repr(C)]
    pub struct SndXferi {
        pub result: isize,
        pub buf: *mut c_void,
        pub frames: usize,
    }

    #[cfg(all(feature = "hw-audio", target_pointer_width = "64"))]
    const _: () = {
        assert!(std::mem::size_of::<SndMask>() == 32);
        assert!(std::mem::size_of::<SndInterval>() == 12);
        assert!(std::mem::size_of::<SndPcmHwParams>() == 608);
        assert!(std::mem::size_of::<SndPcmSwParams>() == 136);
        assert!(std::mem::size_of::<SndXferi>() == 24);
    };

    #[cfg(feature = "hw-audio")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AlsaNegotiatedConfig {
        pub format: u32,
        pub bytes_per_sample: usize,
        pub channels: u32,
        pub sample_rate: u32,
        pub period_frames: u32,
        pub buffer_frames: u32,
    }

    #[cfg(feature = "hw-audio")]
    pub struct LinuxAlsaPcmDriver {
        device_id: String,
        fd: AtomicI32,
        capture: bool,
        negotiated: AlsaNegotiatedConfig,
    }

    #[cfg(feature = "hw-audio")]
    impl LinuxAlsaPcmDriver {
        /// Open an ALSA PCM device, refine actual kernel-supported capabilities via `HW_REFINE`,
        /// negotiate format/channels/rate/periods within device bounds, apply `HW_PARAMS` +
        /// `SW_PARAMS` + `PREPARE`, and fail cleanly (closing `fd`) if any ioctl fails.
        pub fn open(
            device_id: impl Into<String>,
            card: u32,
            device: u32,
            capture: bool,
            preferred_rate: u32,
            preferred_channels: u32,
        ) -> Result<Self, String> {
            let dir = if capture { 'c' } else { 'p' };
            let path = format!("/dev/snd/pcmC{}D{}{}", card, device, dir);
            let cpath = CString::new(path.as_str()).map_err(|_| "Invalid ALSA path".to_string())?;
            let fd = unsafe { open(cpath.as_ptr(), O_RDWR | O_NONBLOCK | O_CLOEXEC) };
            if fd < 0 {
                return Err(format!("open('{}') failed (errno={})", path, last_errno()));
            }

            let mut hw = SndPcmHwParams {
                flags: 0,
                masks: [SndMask::any(); 3],
                mres: [SndMask { bits: [0; 8] }; 5],
                intervals: [SndInterval::any(); 12],
                ires: [SndInterval { min: 0, max: 0, flags: 0 }; 9],
                rmask: 0xFFFF_FFFF,
                cmask: 0,
                info: 0,
                msbits: 0,
                rate_num: 0,
                rate_den: 0,
                fifo_size: 0,
                reserved: [0u8; 64],
            };

            // 1. Query actual supported hardware capabilities via SNDRV_PCM_IOCTL_HW_REFINE!
            if unsafe { ioctl(fd, SNDRV_PCM_IOCTL_HW_REFINE, &mut hw as *mut _) } < 0 {
                let e = last_errno();
                unsafe {
                    close(fd);
                }
                return Err(format!("ALSA HW_REFINE('{}') failed (errno={})", path, e));
            }
            if !hw.masks[ALSA_MASK_ACCESS].has_bit(ALSA_ACCESS_RW_INTERLEAVED) {
                unsafe {
                    close(fd);
                }
                return Err(format!("ALSA '{}' does not support RW_INTERLEAVED access", path));
            }
            hw.masks[ALSA_MASK_ACCESS].set_only(ALSA_ACCESS_RW_INTERLEAVED);

            // Negotiate sample format dynamically from kernel-supported mask (never hardcode blindly!)
            let (fmt, bps) = if hw.masks[ALSA_MASK_FORMAT].has_bit(ALSA_FORMAT_S16_LE) {
                (ALSA_FORMAT_S16_LE, 2usize)
            } else if hw.masks[ALSA_MASK_FORMAT].has_bit(ALSA_FORMAT_S32_LE) {
                (ALSA_FORMAT_S32_LE, 4usize)
            } else if hw.masks[ALSA_MASK_FORMAT].has_bit(ALSA_FORMAT_FLOAT_LE) {
                (ALSA_FORMAT_FLOAT_LE, 4usize)
            } else {
                unsafe {
                    close(fd);
                }
                return Err(format!(
                    "ALSA '{}' supports none of S16_LE/S32_LE/FLOAT_LE (mask0=0x{:08x})",
                    path, hw.masks[ALSA_MASK_FORMAT].bits[0]
                ));
            };
            hw.masks[ALSA_MASK_FORMAT].set_only(fmt);

            let ch_range = hw.intervals[ALSA_INT_CHANNELS];
            let channels = preferred_channels.clamp(ch_range.min.max(1), ch_range.max.max(1));
            hw.intervals[ALSA_INT_CHANNELS].set_exact(channels);

            let rate_range = hw.intervals[ALSA_INT_RATE];
            let sample_rate = preferred_rate.clamp(rate_range.min.max(8000), rate_range.max.max(8000));
            hw.intervals[ALSA_INT_RATE].set_exact(sample_rate);

            hw.rmask = 0xFFFF_FFFF;
            if unsafe { ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &mut hw as *mut _) } < 0 {
                let e = last_errno();
                unsafe {
                    close(fd);
                }
                return Err(format!("ALSA HW_PARAMS('{}') failed (errno={})", path, e));
            }

            let period_frames = hw.intervals[ALSA_INT_PERIOD_SIZE].min.max(256);
            let buffer_frames = hw.intervals[ALSA_INT_BUFFER_SIZE]
                .min
                .max(period_frames.saturating_mul(2));

            // 2. Apply SNDRV_PCM_IOCTL_SW_PARAMS
            let mut sw: SndPcmSwParams = unsafe { std::mem::zeroed() };
            sw.period_step = 1;
            sw.avail_min = period_frames as usize;
            sw.xfer_align = 1;
            sw.start_threshold = if capture { 1 } else { period_frames as usize };
            sw.stop_threshold = buffer_frames as usize;
            if unsafe { ioctl(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &mut sw as *mut _) } < 0 {
                let e = last_errno();
                unsafe {
                    close(fd);
                }
                return Err(format!("ALSA SW_PARAMS('{}') failed (errno={})", path, e));
            }

            // 3. Prepare stream (strictly checked!)
            if unsafe { ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) } < 0 {
                let e = last_errno();
                unsafe {
                    close(fd);
                }
                return Err(format!("ALSA PREPARE('{}') failed (errno={})", path, e));
            }

            Ok(Self {
                device_id: device_id.into(),
                fd: AtomicI32::new(fd),
                capture,
                negotiated: AlsaNegotiatedConfig {
                    format: fmt,
                    bytes_per_sample: bps,
                    channels,
                    sample_rate,
                    period_frames,
                    buffer_frames,
                },
            })
        }

        pub fn negotiated_config(&self) -> AlsaNegotiatedConfig {
            self.negotiated
        }
    }

    #[cfg(feature = "hw-audio")]
    impl PhysicalDeviceSession for LinuxAlsaPcmDriver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "linux-alsa-pcm"
        }
        /// ALSA `WRITEI_FRAMES` requires a contiguous frame-aligned interleaved PCM slice.
        fn write_frame(
            &self,
            _kind: DeviceFrameKind,
            payload: &[u8],
        ) -> Result<usize, DriverWriteError> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err(DriverWriteError::PreWrite("ALSA PCM closed".into()));
            }
            if self.capture {
                return Err(DriverWriteError::PreWrite(
                    "Cannot write_frame to capture-only ALSA PCM stream".into(),
                ));
            }
            let frame_bytes = (self.negotiated.channels as usize) * self.negotiated.bytes_per_sample;
            if frame_bytes == 0 || payload.len() % frame_bytes != 0 {
                return Err(DriverWriteError::PreWrite(format!(
                    "ALSA PCM payload ({} bytes) must be a multiple of frame size ({} bytes)",
                    payload.len(),
                    frame_bytes
                )));
            }
            let mut xfer = SndXferi {
                result: 0,
                buf: payload.as_ptr() as *mut c_void,
                frames: payload.len() / frame_bytes,
            };
            if unsafe { ioctl(fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES, &mut xfer as *mut _) } < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Err(DriverWriteError::WouldBlock(
                        "ALSA WRITEI_FRAMES would block (EAGAIN)".into(),
                    ));
                }
                return Err(DriverWriteError::Ambiguous(format!(
                    "ALSA WRITEI_FRAMES failed (errno={})",
                    e
                )));
            }
            Ok((xfer.result.max(0) as usize) * frame_bytes)
        }
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("ALSA PCM closed".into());
            }
            if !self.capture {
                return Ok(0);
            }
            let frame_bytes = (self.negotiated.channels as usize) * self.negotiated.bytes_per_sample;
            let frames = dst.len() / frame_bytes.max(1);
            if frames == 0 {
                return Ok(0);
            }
            let mut xfer = SndXferi {
                result: 0,
                buf: dst.as_mut_ptr() as *mut c_void,
                frames,
            };
            if unsafe { ioctl(fd, SNDRV_PCM_IOCTL_READI_FRAMES, &mut xfer as *mut _) } < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Ok(0);
                }
                return Err(format!("ALSA READI_FRAMES failed (errno={})", e));
            }
            Ok((xfer.result.max(0) as usize) * frame_bytes)
        }
        fn close(&self) {
            let fd = self.fd.swap(-1, Ordering::AcqRel);
            if fd >= 0 {
                unsafe {
                    let _ = ioctl(fd, SNDRV_PCM_IOCTL_DROP);
                    close(fd);
                }
            }
        }
    }

    #[cfg(feature = "hw-audio")]
    impl Drop for LinuxAlsaPcmDriver {
        fn drop(&mut self) {
            self.close();
        }
    }

    // -------------------------------------------------------------------------
    // 1e. Linux BlueZ Raw HCI Socket Driver (`hw-bluetooth`, `AF_BLUETOOTH`)
    // -------------------------------------------------------------------------
    #[cfg(feature = "hw-bluetooth")]
    const AF_BLUETOOTH: c_int = 31;
    #[cfg(feature = "hw-bluetooth")]
    const SOCK_RAW_NONBLOCK: c_int = 3 | 0x0800 | 0x80000;
    #[cfg(feature = "hw-bluetooth")]
    const BTPROTO_HCI: c_int = 1;

    #[cfg(feature = "hw-bluetooth")]
    #[repr(C)]
    struct SockAddrHci {
        hci_family: u16,
        hci_dev: u16,
        hci_channel: u16,
    }

    #[cfg(feature = "hw-bluetooth")]
    extern "C" {
        fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        fn bind(sockfd: c_int, addr: *const c_void, addrlen: c_uint) -> c_int;
    }

    #[cfg(feature = "hw-bluetooth")]
    pub struct LinuxBluetoothHciDriver {
        device_id: String,
        fd: AtomicI32,
    }

    #[cfg(feature = "hw-bluetooth")]
    impl LinuxBluetoothHciDriver {
        pub fn open(device_id: impl Into<String>, hci_dev_id: u16) -> Result<Self, String> {
            let fd = unsafe { socket(AF_BLUETOOTH, SOCK_RAW_NONBLOCK, BTPROTO_HCI) };
            if fd < 0 {
                return Err(format!("socket(AF_BLUETOOTH) failed (errno={})", last_errno()));
            }
            let addr = SockAddrHci {
                hci_family: AF_BLUETOOTH as u16,
                hci_dev: hci_dev_id,
                hci_channel: 0,
            };
            if unsafe {
                bind(
                    fd,
                    (&addr as *const SockAddrHci) as *const c_void,
                    std::mem::size_of::<SockAddrHci>() as c_uint,
                )
            } < 0
            {
                let e = last_errno();
                unsafe {
                    close(fd);
                }
                return Err(format!("bind(hci{}) failed (errno={})", hci_dev_id, e));
            }
            Ok(Self {
                device_id: device_id.into(),
                fd: AtomicI32::new(fd),
            })
        }
    }

    #[cfg(feature = "hw-bluetooth")]
    impl PhysicalDeviceSession for LinuxBluetoothHciDriver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "linux-bluez-hci"
        }
        fn supports_vectored_write(&self) -> bool {
            true
        }
        fn write_frame(
            &self,
            _kind: DeviceFrameKind,
            payload: &[u8],
        ) -> Result<usize, DriverWriteError> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err(DriverWriteError::PreWrite(
                    "BlueZ HCI socket closed".into(),
                ));
            }
            let n = unsafe { write(fd, payload.as_ptr() as *const c_void, payload.len()) };
            if n < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Err(DriverWriteError::WouldBlock(
                        "BlueZ HCI socket write would block (EAGAIN)".into(),
                    ));
                }
                return Err(DriverWriteError::Ambiguous(format!(
                    "HCI write failed (errno={})",
                    e
                )));
            }
            Ok(n as usize)
        }
        /// Zero-copy kernel `writev` scatter-gather into one atomic `AF_BLUETOOTH` raw HCI packet.
        fn write_frame_vectored(
            &self,
            kind: DeviceFrameKind,
            seg1: &[u8],
            seg2: &[u8],
        ) -> Result<usize, DriverWriteError> {
            if seg2.is_empty() {
                return self.write_frame(kind, seg1);
            }
            if seg1.is_empty() {
                return self.write_frame(kind, seg2);
            }
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err(DriverWriteError::PreWrite(
                    "BlueZ HCI socket closed".into(),
                ));
            }
            let iov = [
                IoVec {
                    iov_base: seg1.as_ptr() as *const c_void,
                    iov_len: seg1.len(),
                },
                IoVec {
                    iov_base: seg2.as_ptr() as *const c_void,
                    iov_len: seg2.len(),
                },
            ];
            let n = unsafe { writev(fd, iov.as_ptr(), 2) };
            if n < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Err(DriverWriteError::WouldBlock(
                        "BlueZ HCI socket writev would block (EAGAIN)".into(),
                    ));
                }
                return Err(DriverWriteError::Ambiguous(format!(
                    "HCI writev failed (errno={})",
                    e
                )));
            }
            Ok(n as usize)
        }
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("BlueZ HCI socket closed".into());
            }
            let n = unsafe { read(fd, dst.as_mut_ptr() as *mut c_void, dst.len()) };
            if n < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Ok(0);
                }
                return Err(format!("HCI read failed (errno={})", e));
            }
            Ok(n as usize)
        }
        fn close(&self) {
            let fd = self.fd.swap(-1, Ordering::AcqRel);
            if fd >= 0 {
                unsafe {
                    close(fd);
                }
            }
        }
    }

    #[cfg(feature = "hw-bluetooth")]
    impl Drop for LinuxBluetoothHciDriver {
        fn drop(&mut self) {
            self.close();
        }
    }
}

// =============================================================================
// 2. Windows WinMM Audio Discovery & Safe Owned-Buffer PCM Playback Driver
// =============================================================================

#[cfg(all(target_os = "windows", feature = "hw-audio"))]
pub mod windows_audio {
    use super::{DriverWriteError, PhysicalDeviceSession};
    use crate::hardware::fabric::DeviceFrameKind;
    use crate::hardware::{HardwareClass, HardwareDevice};
    use std::collections::{BTreeMap, VecDeque};
    use std::ffi::c_void;
    use std::sync::Mutex;

    const MMSYSERR_NOERROR: u32 = 0;
    const WHDR_DONE: u32 = 0x0000_0001;
    const MAX_INFLIGHT_BUFFERS: usize = 32;

    #[repr(C)]
    struct WaveOutCapsW {
        w_mid: u16,
        w_pid: u16,
        v_driver_version: u32,
        sz_pname: [u16; 32],
        dw_formats: u32,
        w_channels: u16,
        w_reserved1: u16,
        dw_support: u32,
    }

    #[repr(C)]
    struct WaveInCapsW {
        w_mid: u16,
        w_pid: u16,
        v_driver_version: u32,
        sz_pname: [u16; 32],
        dw_formats: u32,
        w_channels: u16,
        w_reserved1: u16,
    }

    #[repr(C)]
    struct WaveFormatEx {
        w_format_tag: u16,
        n_channels: u16,
        n_samples_per_sec: u32,
        n_avg_bytes_per_sec: u32,
        n_block_align: u16,
        w_bits_per_sample: u16,
        cb_size: u16,
    }

    #[repr(C)]
    struct WaveHdr {
        lp_data: *mut u8,
        dw_buffer_length: u32,
        dw_bytes_recorded: u32,
        dw_user: usize,
        dw_flags: u32,
        dw_loops: u32,
        lp_next: *mut WaveHdr,
        reserved: usize,
    }

    #[link(name = "winmm")]
    extern "system" {
        fn waveOutGetNumDevs() -> u32;
        fn waveOutGetDevCapsW(u_device_id: usize, pwoc: *mut WaveOutCapsW, cbwoc: u32) -> u32;
        fn waveInGetNumDevs() -> u32;
        fn waveInGetDevCapsW(u_device_id: usize, pwic: *mut WaveInCapsW, cbwic: u32) -> u32;
        fn waveOutOpen(
            phwo: *mut *mut c_void,
            u_device_id: u32,
            pwfx: *const WaveFormatEx,
            dw_callback: usize,
            dw_instance: usize,
            fdw_open: u32,
        ) -> u32;
        fn waveOutPrepareHeader(hwo: *mut c_void, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveOutWrite(hwo: *mut c_void, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveOutUnprepareHeader(hwo: *mut c_void, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveOutReset(hwo: *mut c_void) -> u32;
        fn waveOutClose(hwo: *mut c_void) -> u32;
        fn waveInOpen(
            phwi: *mut *mut c_void,
            u_device_id: u32,
            pwfx: *const WaveFormatEx,
            dw_callback: usize,
            dw_instance: usize,
            fdw_open: u32,
        ) -> u32;
        fn waveInPrepareHeader(hwi: *mut c_void, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveInAddBuffer(hwi: *mut c_void, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveInStart(hwi: *mut c_void) -> u32;
        fn waveInStop(hwi: *mut c_void) -> u32;
        fn waveInReset(hwi: *mut c_void) -> u32;
        fn waveInUnprepareHeader(hwi: *mut c_void, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveInClose(hwi: *mut c_void) -> u32;
    }

    fn utf16_nul_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    /// Enumerate real physical Windows playback (`waveOut`) and capture (`waveIn`) audio devices.
    pub fn probe_windows_audio_devices() -> Vec<HardwareDevice> {
        let mut out = Vec::new();
        let arch = std::env::consts::ARCH.to_string();

        let num_out = unsafe { waveOutGetNumDevs() };
        for i in 0..num_out {
            let mut caps: WaveOutCapsW = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                waveOutGetDevCapsW(
                    i as usize,
                    &mut caps,
                    std::mem::size_of::<WaveOutCapsW>() as u32,
                )
            };
            if rc == MMSYSERR_NOERROR {
                let name = utf16_nul_to_string(&caps.sz_pname);
                out.push(HardwareDevice {
                    id: format!("audio:winmm:out:{}", i),
                    class: HardwareClass::Audio,
                    name,
                    vendor: "windows-winmm".into(),
                    os: "windows".into(),
                    arch: arch.clone(),
                    available: true,
                    capabilities: vec!["audio.playback".into()],
                    metadata: BTreeMap::from([
                        ("access_mode".into(), serde_json::json!("exclusive")),
                        ("channels".into(), serde_json::json!(caps.w_channels)),
                        ("direction".into(), serde_json::json!("playback")),
                    ]),
                });
            }
        }

        let num_in = unsafe { waveInGetNumDevs() };
        for i in 0..num_in {
            let mut caps: WaveInCapsW = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                waveInGetDevCapsW(
                    i as usize,
                    &mut caps,
                    std::mem::size_of::<WaveInCapsW>() as u32,
                )
            };
            if rc == MMSYSERR_NOERROR {
                let name = utf16_nul_to_string(&caps.sz_pname);
                out.push(HardwareDevice {
                    id: format!("audio:winmm:in:{}", i),
                    class: HardwareClass::Audio,
                    name,
                    vendor: "windows-winmm".into(),
                    os: "windows".into(),
                    arch: arch.clone(),
                    available: true,
                    capabilities: vec!["audio.capture".into()],
                    metadata: BTreeMap::from([
                        ("access_mode".into(), serde_json::json!("shared")),
                        ("channels".into(), serde_json::json!(caps.w_channels)),
                        ("direction".into(), serde_json::json!("capture")),
                    ]),
                });
            }
        }

        out
    }

    /// Heap-pinned PCM buffer + `WaveHdr` kept alive until WinMM sets `WHDR_DONE` AND
    /// `waveOutUnprepareHeader` returns `MMSYSERR_NOERROR`. Never freed while in use by WinMM.
    struct InFlightWaveBuffer {
        _pcm: Box<[u8]>,
        hdr: Box<WaveHdr>,
    }

    // SAFETY: Protected by `WindowsWaveOutDriver`'s internal `Mutex<WaveOutInner>`.
    unsafe impl Send for InFlightWaveBuffer {}

    struct WaveOutInner {
        hwo: usize,
        in_flight: VecDeque<InFlightWaveBuffer>,
    }

    /// Real Windows WinMM PCM audio playback driver (`waveOutOpen` / `waveOutWrite`) with
    /// completion-driven buffer reclamation and zero use-after-free hazard on async playback or close.
    pub struct WindowsWaveOutDriver {
        device_id: String,
        inner: Mutex<WaveOutInner>,
    }

    impl WindowsWaveOutDriver {
        pub fn open(
            device_id: impl Into<String>,
            winmm_dev_id: u32,
            sample_rate: u32,
            channels: u16,
            bits_per_sample: u16,
        ) -> Result<Self, String> {
            let block_align = channels * (bits_per_sample / 8);
            let fmt = WaveFormatEx {
                w_format_tag: 1, // WAVE_FORMAT_PCM
                n_channels: channels,
                n_samples_per_sec: sample_rate,
                n_avg_bytes_per_sec: sample_rate * (block_align as u32),
                n_block_align: block_align,
                w_bits_per_sample: bits_per_sample,
                cb_size: 0,
            };
            let mut hwo: *mut c_void = std::ptr::null_mut();
            let rc = unsafe { waveOutOpen(&mut hwo, winmm_dev_id, &fmt, 0, 0, 0) };
            if rc != MMSYSERR_NOERROR || hwo.is_null() {
                return Err(format!("waveOutOpen(dev={}) failed (mmresult={})", winmm_dev_id, rc));
            }
            Ok(Self {
                device_id: device_id.into(),
                inner: Mutex::new(WaveOutInner {
                    hwo: hwo as usize,
                    in_flight: VecDeque::new(),
                }),
            })
        }

        fn reclaim_completed_locked(inner: &mut WaveOutInner) -> usize {
            let hwo = inner.hwo as *mut c_void;
            if hwo.is_null() {
                return 0;
            }
            let hdr_sz = std::mem::size_of::<WaveHdr>() as u32;
            let mut reclaimed = 0usize;
            let mut remaining = VecDeque::with_capacity(inner.in_flight.len());
            while let Some(mut buf) = inner.in_flight.pop_front() {
                let flags = unsafe { std::ptr::read_volatile(&buf.hdr.dw_flags) };
                if (flags & WHDR_DONE) != 0 {
                    let rc = unsafe {
                        waveOutUnprepareHeader(hwo, &mut *buf.hdr as *mut WaveHdr, hdr_sz)
                    };
                    if rc == MMSYSERR_NOERROR {
                        reclaimed += 1;
                        drop(buf); // Safe: WinMM confirmed WHDR_DONE AND unprepared cleanly!
                        continue;
                    }
                }
                remaining.push_back(buf);
            }
            inner.in_flight = remaining;
            reclaimed
        }

        pub fn in_flight_count(&self) -> usize {
            self.inner
                .lock()
                .map(|mut g| {
                    Self::reclaim_completed_locked(&mut g);
                    g.in_flight.len()
                })
                .unwrap_or(0)
        }
    }

    impl PhysicalDeviceSession for WindowsWaveOutDriver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "windows-winmm-waveout"
        }
        fn supports_vectored_write(&self) -> bool {
            // WinMM async DMA requires an owned heap-pinned buffer surviving until WHDR_DONE;
            // `write_frame_vectored` copies `(seg1, seg2)` directly into that single DMA buffer
            // with zero extra intermediate concatenation.
            true
        }
        fn write_frame(
            &self,
            kind: DeviceFrameKind,
            payload: &[u8],
        ) -> Result<usize, DriverWriteError> {
            self.write_frame_vectored(kind, payload, &[])
        }
        fn write_frame_vectored(
            &self,
            _kind: DeviceFrameKind,
            seg1: &[u8],
            seg2: &[u8],
        ) -> Result<usize, DriverWriteError> {
            let total = seg1.len() + seg2.len();
            if total == 0 {
                return Ok(0);
            }
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| DriverWriteError::PreWrite("WinMM handle lock poisoned".to_string()))?;
            let hwo = inner.hwo as *mut c_void;
            if hwo.is_null() {
                return Err(DriverWriteError::PreWrite(
                    "WinMM waveOut handle closed".into(),
                ));
            }
            Self::reclaim_completed_locked(&mut inner);
            if inner.in_flight.len() >= MAX_INFLIGHT_BUFFERS {
                return Err(DriverWriteError::WouldBlock(format!(
                    "WinMM waveOut in-flight buffer limit ({}) reached (backpressure)",
                    MAX_INFLIGHT_BUFFERS
                )));
            }

            // Explicit WinMM async DMA ownership boundary: single owned buffer directly filled
            // from `(seg1, seg2)` so WinMM DMA never borrows ring memory after return.
            let mut vec = Vec::with_capacity(total);
            vec.extend_from_slice(seg1);
            if !seg2.is_empty() {
                vec.extend_from_slice(seg2);
            }
            let mut pcm = vec.into_boxed_slice();
            let mut hdr = Box::new(WaveHdr {
                lp_data: pcm.as_mut_ptr(),
                dw_buffer_length: pcm.len() as u32,
                dw_bytes_recorded: 0,
                dw_user: 0,
                dw_flags: 0,
                dw_loops: 0,
                lp_next: std::ptr::null_mut(),
                reserved: 0,
            });
            let hdr_sz = std::mem::size_of::<WaveHdr>() as u32;
            let rc_prep = unsafe { waveOutPrepareHeader(hwo, &mut *hdr as *mut WaveHdr, hdr_sz) };
            if rc_prep != MMSYSERR_NOERROR {
                return Err(DriverWriteError::PreWrite(format!(
                    "waveOutPrepareHeader failed (mmresult={})",
                    rc_prep
                )));
            }
            let rc_wr = unsafe { waveOutWrite(hwo, &mut *hdr as *mut WaveHdr, hdr_sz) };
            if rc_wr != MMSYSERR_NOERROR {
                // Only unprepare if submission failed immediately; keep pinned if still playing.
                let rc_un =
                    unsafe { waveOutUnprepareHeader(hwo, &mut *hdr as *mut WaveHdr, hdr_sz) };
                if rc_un != MMSYSERR_NOERROR {
                    inner.in_flight.push_back(InFlightWaveBuffer { _pcm: pcm, hdr });
                }
                return Err(DriverWriteError::Ambiguous(format!(
                    "waveOutWrite failed (mmresult={})",
                    rc_wr
                )));
            }
            let written = pcm.len();
            inner
                .in_flight
                .push_back(InFlightWaveBuffer { _pcm: pcm, hdr });
            Ok(written)
        }
        fn read_frame(&self, _dst: &mut [u8]) -> Result<usize, String> {
            Ok(0)
        }
        fn close(&self) {
            if let Ok(mut inner) = self.inner.lock() {
                let hwo = inner.hwo as *mut c_void;
                if hwo.is_null() {
                    return;
                }
                // 1. Halt active DMA playback so WinMM transitions all pending buffers to WHDR_DONE.
                let _ = unsafe { waveOutReset(hwo) };
                // 2. Poll until EVERY submitted header is WHDR_DONE and cleanly unprepared.
                for _ in 0..200 {
                    Self::reclaim_completed_locked(&mut inner);
                    if inner.in_flight.is_empty() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                // 3. Only close and free if all buffers were safely unprepared; never UAF on a wedged driver!
                if inner.in_flight.is_empty() {
                    let rc = unsafe { waveOutClose(hwo) };
                    if rc == MMSYSERR_NOERROR {
                        inner.hwo = 0;
                    }
                } else {
                    // Soundness invariant: leak unreleased driver-owned buffers rather than UAF.
                    while let Some(leaked) = inner.in_flight.pop_front() {
                        std::mem::forget(leaked);
                    }
                    inner.hwo = 0;
                }
            }
        }
    }

    impl Drop for WindowsWaveOutDriver {
        fn drop(&mut self) {
            self.close();
        }
    }

    struct WaveInInner {
        hwi: usize,
        buffers: VecDeque<InFlightWaveBuffer>,
    }

    /// Real Windows WinMM PCM audio capture driver (`waveInOpen` / `waveInAddBuffer` / `waveInStart`)
    /// with heap-pinned owned capture ring buffers and completion-verified teardown (zero UAF).
    pub struct WindowsWaveInDriver {
        device_id: String,
        inner: Mutex<WaveInInner>,
    }

    impl WindowsWaveInDriver {
        pub fn open(
            device_id: impl Into<String>,
            winmm_dev_id: u32,
            sample_rate: u32,
            channels: u16,
            bits_per_sample: u16,
        ) -> Result<Self, String> {
            const CAPTURE_RING_SLOTS: usize = 6;
            const CAPTURE_SLOT_BYTES: usize = 4096;

            let block_align = channels * (bits_per_sample / 8);
            let fmt = WaveFormatEx {
                w_format_tag: 1, // WAVE_FORMAT_PCM
                n_channels: channels,
                n_samples_per_sec: sample_rate,
                n_avg_bytes_per_sec: sample_rate * (block_align as u32),
                n_block_align: block_align,
                w_bits_per_sample: bits_per_sample,
                cb_size: 0,
            };
            let mut hwi: *mut c_void = std::ptr::null_mut();
            let rc = unsafe { waveInOpen(&mut hwi, winmm_dev_id, &fmt, 0, 0, 0) };
            if rc != MMSYSERR_NOERROR || hwi.is_null() {
                return Err(format!(
                    "waveInOpen(dev={}) failed (mmresult={})",
                    winmm_dev_id, rc
                ));
            }
            let hdr_sz = std::mem::size_of::<WaveHdr>() as u32;
            let mut buffers: VecDeque<InFlightWaveBuffer> =
                VecDeque::with_capacity(CAPTURE_RING_SLOTS);
            for _ in 0..CAPTURE_RING_SLOTS {
                let mut pcm = vec![0u8; CAPTURE_SLOT_BYTES].into_boxed_slice();
                let mut hdr = Box::new(WaveHdr {
                    lp_data: pcm.as_mut_ptr(),
                    dw_buffer_length: pcm.len() as u32,
                    dw_bytes_recorded: 0,
                    dw_user: 0,
                    dw_flags: 0,
                    dw_loops: 0,
                    lp_next: std::ptr::null_mut(),
                    reserved: 0,
                });
                let rc_prep =
                    unsafe { waveInPrepareHeader(hwi, &mut *hdr as *mut WaveHdr, hdr_sz) };
                if rc_prep != MMSYSERR_NOERROR {
                    let _ = unsafe { waveInReset(hwi) };
                    for mut b in buffers.drain(..) {
                        let _ = unsafe {
                            waveInUnprepareHeader(hwi, &mut *b.hdr as *mut WaveHdr, hdr_sz)
                        };
                    }
                    let _ = unsafe { waveInClose(hwi) };
                    return Err(format!(
                        "waveInPrepareHeader failed (mmresult={})",
                        rc_prep
                    ));
                }
                let rc_add = unsafe { waveInAddBuffer(hwi, &mut *hdr as *mut WaveHdr, hdr_sz) };
                if rc_add != MMSYSERR_NOERROR {
                    let _ = unsafe {
                        waveInUnprepareHeader(hwi, &mut *hdr as *mut WaveHdr, hdr_sz)
                    };
                    let _ = unsafe { waveInReset(hwi) };
                    for mut b in buffers.drain(..) {
                        let _ = unsafe {
                            waveInUnprepareHeader(hwi, &mut *b.hdr as *mut WaveHdr, hdr_sz)
                        };
                    }
                    let _ = unsafe { waveInClose(hwi) };
                    return Err(format!("waveInAddBuffer failed (mmresult={})", rc_add));
                }
                buffers.push_back(InFlightWaveBuffer { _pcm: pcm, hdr });
            }
            let rc_start = unsafe { waveInStart(hwi) };
            if rc_start != MMSYSERR_NOERROR {
                let _ = unsafe { waveInReset(hwi) };
                for mut b in buffers.drain(..) {
                    let _ =
                        unsafe { waveInUnprepareHeader(hwi, &mut *b.hdr as *mut WaveHdr, hdr_sz) };
                }
                let _ = unsafe { waveInClose(hwi) };
                return Err(format!("waveInStart failed (mmresult={})", rc_start));
            }
            Ok(Self {
                device_id: device_id.into(),
                inner: Mutex::new(WaveInInner {
                    hwi: hwi as usize,
                    buffers,
                }),
            })
        }

        pub fn queued_buffer_count(&self) -> usize {
            self.inner.lock().map(|g| g.buffers.len()).unwrap_or(0)
        }
    }

    impl PhysicalDeviceSession for WindowsWaveInDriver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "windows-winmm-wavein"
        }
        fn write_frame(
            &self,
            _kind: DeviceFrameKind,
            _payload: &[u8],
        ) -> Result<usize, DriverWriteError> {
            Err(DriverWriteError::PreWrite(
                "Cannot write_frame to capture-only WindowsWaveInDriver".into(),
            ))
        }
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            if dst.is_empty() {
                return Ok(0);
            }
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "WinMM waveIn lock poisoned".to_string())?;
            let hwi = inner.hwi as *mut c_void;
            if hwi.is_null() {
                return Err("WinMM waveIn handle closed".into());
            }
            let hdr_sz = std::mem::size_of::<WaveHdr>() as u32;
            let ready = inner
                .buffers
                .front()
                .map(|b| (unsafe { std::ptr::read_volatile(&b.hdr.dw_flags) } & WHDR_DONE) != 0)
                .unwrap_or(false);
            if !ready {
                return Ok(0);
            }
            let mut buf = inner.buffers.pop_front().unwrap();
            let recorded =
                (unsafe { std::ptr::read_volatile(&buf.hdr.dw_bytes_recorded) } as usize)
                    .min(buf._pcm.len());
            let copy_len = recorded.min(dst.len());
            if copy_len > 0 {
                dst[..copy_len].copy_from_slice(&buf._pcm[..copy_len]);
            }
            // Re-submit the pinned buffer cleanly back to WinMM capture ring!
            buf.hdr.dw_bytes_recorded = 0;
            buf.hdr.dw_flags &= !WHDR_DONE;
            let rc_add = unsafe { waveInAddBuffer(hwi, &mut *buf.hdr as *mut WaveHdr, hdr_sz) };
            inner.buffers.push_back(buf);
            if rc_add != MMSYSERR_NOERROR {
                return Err(format!("waveInAddBuffer requeue failed (mmresult={})", rc_add));
            }
            Ok(copy_len)
        }
        fn close(&self) {
            if let Ok(mut inner) = self.inner.lock() {
                let hwi = inner.hwi as *mut c_void;
                if hwi.is_null() {
                    return;
                }
                let hdr_sz = std::mem::size_of::<WaveHdr>() as u32;
                let _ = unsafe { waveInStop(hwi) };
                let _ = unsafe { waveInReset(hwi) };
                for _ in 0..200 {
                    let mut remaining = VecDeque::with_capacity(inner.buffers.len());
                    while let Some(mut buf) = inner.buffers.pop_front() {
                        let flags = unsafe { std::ptr::read_volatile(&buf.hdr.dw_flags) };
                        if (flags & WHDR_DONE) != 0 {
                            let rc = unsafe {
                                waveInUnprepareHeader(hwi, &mut *buf.hdr as *mut WaveHdr, hdr_sz)
                            };
                            if rc == MMSYSERR_NOERROR {
                                drop(buf);
                                continue;
                            }
                        }
                        remaining.push_back(buf);
                    }
                    inner.buffers = remaining;
                    if inner.buffers.is_empty() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                if inner.buffers.is_empty() {
                    let rc = unsafe { waveInClose(hwi) };
                    if rc == MMSYSERR_NOERROR {
                        inner.hwi = 0;
                    }
                } else {
                    // Soundness invariant: never UAF a driver-owned capture buffer.
                    while let Some(leaked) = inner.buffers.pop_front() {
                        std::mem::forget(leaked);
                    }
                    inner.hwi = 0;
                }
            }
        }
    }

    impl Drop for WindowsWaveInDriver {
        fn drop(&mut self) {
            self.close();
        }
    }
}

// =============================================================================
// 3. Cross-Platform Camera Discovery & Capture (Windows Win32 + Linux V4L2 MMAP)
// =============================================================================

#[cfg(feature = "hw-camera")]
pub mod camera {
    use crate::hardware::{HardwareClass, HardwareDevice};
    use std::collections::BTreeMap;

    #[cfg(target_os = "windows")]
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryA(lp_lib_file_name: *const u8) -> *mut std::ffi::c_void;
        fn GetProcAddress(
            h_module: *mut std::ffi::c_void,
            lp_proc_name: *const u8,
        ) -> *const std::ffi::c_void;
        fn FreeLibrary(h_lib_module: *mut std::ffi::c_void) -> i32;
    }

    #[cfg(target_os = "windows")]
    pub fn probe_local_cameras() -> Vec<HardwareDevice> {
        type CapGetDriverDescFn = unsafe extern "system" fn(u16, *mut u16, i32, *mut u16, i32) -> i32;
        let mut out = Vec::new();
        let arch = std::env::consts::ARCH.to_string();
        let hmod = unsafe { LoadLibraryA(b"avicap32.dll\0".as_ptr()) };
        if hmod.is_null() {
            return out;
        }
        let proc = unsafe { GetProcAddress(hmod, b"capGetDriverDescriptionW\0".as_ptr()) };
        if !proc.is_null() {
            let cap_fn: CapGetDriverDescFn = unsafe { std::mem::transmute(proc) };
            for idx in 0u16..10 {
                let mut name_buf = [0u16; 128];
                let mut ver_buf = [0u16; 128];
                let ok = unsafe {
                    cap_fn(
                        idx,
                        name_buf.as_mut_ptr(),
                        name_buf.len() as i32,
                        ver_buf.as_mut_ptr(),
                        ver_buf.len() as i32,
                    )
                };
                if ok != 0 {
                    let nlen = name_buf.iter().position(|&c| c == 0).unwrap_or(name_buf.len());
                    let vlen = ver_buf.iter().position(|&c| c == 0).unwrap_or(ver_buf.len());
                    let name = String::from_utf16_lossy(&name_buf[..nlen]);
                    let ver = String::from_utf16_lossy(&ver_buf[..vlen]);
                    out.push(HardwareDevice {
                        id: format!("camera:win32:{}", idx),
                        class: HardwareClass::Camera,
                        name,
                        vendor: "windows-avicap32".into(),
                        os: "windows".into(),
                        arch: arch.clone(),
                        available: true,
                        capabilities: vec!["camera.capture".into(), "video.stream".into()],
                        metadata: BTreeMap::from([
                            ("access_mode".into(), serde_json::json!("exclusive")),
                            ("driver_version".into(), serde_json::json!(ver)),
                            ("index".into(), serde_json::json!(idx)),
                        ]),
                    });
                }
            }
        }
        unsafe {
            FreeLibrary(hmod);
        }
        out
    }

    #[cfg(target_os = "windows")]
    #[link(name = "user32")]
    extern "system" {
        fn SendMessageW(
            hwnd: *mut std::ffi::c_void,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize;
        fn DestroyWindow(hwnd: *mut std::ffi::c_void) -> i32;
    }

    #[cfg(target_os = "windows")]
    #[repr(C)]
    struct VideoHdr {
        lp_data: *mut u8,
        dw_buffer_length: u32,
        dw_bytes_used: u32,
        dw_time_captured: u32,
        dw_user: usize,
        dw_flags: u32,
        dw_reserved: [usize; 4],
    }

    #[cfg(target_os = "windows")]
    static WIN_CAM_LATEST_FRAME: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

    #[cfg(target_os = "windows")]
    unsafe extern "system" fn win_cam_frame_callback(
        _hwnd: *mut std::ffi::c_void,
        vhdr: *mut VideoHdr,
    ) -> isize {
        if !vhdr.is_null() {
            let hdr = &*vhdr;
            if !hdr.lp_data.is_null() && hdr.dw_bytes_used > 0 {
                let len = (hdr.dw_bytes_used as usize).min(hdr.dw_buffer_length as usize);
                let bytes = std::slice::from_raw_parts(hdr.lp_data as *const u8, len);
                if let Ok(mut slot) = WIN_CAM_LATEST_FRAME.lock() {
                    slot.clear();
                    slot.extend_from_slice(bytes);
                }
            }
        }
        1
    }

    /// Real Windows camera capture driver using dynamic `avicap32.dll` (`capCreateCaptureWindowW`)
    /// + `WM_CAP_DRIVER_CONNECT` + `WM_CAP_SET_CALLBACK_FRAME` + `WM_CAP_GRAB_FRAME_NOSTOP`.
    #[cfg(target_os = "windows")]
    pub struct WindowsCameraCaptureDriver {
        device_id: String,
        hwnd: std::sync::atomic::AtomicUsize,
        hmod: std::sync::atomic::AtomicUsize,
    }

    #[cfg(target_os = "windows")]
    impl WindowsCameraCaptureDriver {
        pub fn open(device_id: impl Into<String>, driver_index: u16) -> Result<Self, String> {
            type CapCreateWinFn = unsafe extern "system" fn(
                *const u16,
                u32,
                i32,
                i32,
                i32,
                i32,
                *mut std::ffi::c_void,
                i32,
            ) -> *mut std::ffi::c_void;
            const WM_CAP_SET_CALLBACK_FRAME: u32 = 0x0405;
            const WM_CAP_DRIVER_CONNECT: u32 = 0x040A;
            const WM_CAP_DRIVER_DISCONNECT: u32 = 0x040B;

            let hmod = unsafe { LoadLibraryA(b"avicap32.dll\0".as_ptr()) };
            if hmod.is_null() {
                return Err("avicap32.dll unavailable on this Windows host".into());
            }
            let proc = unsafe { GetProcAddress(hmod, b"capCreateCaptureWindowW\0".as_ptr()) };
            if proc.is_null() {
                unsafe { FreeLibrary(hmod) };
                return Err("capCreateCaptureWindowW not exported by avicap32.dll".into());
            }
            let create_fn: CapCreateWinFn = unsafe { std::mem::transmute(proc) };
            let title: Vec<u16> = "NexusCam\0".encode_utf16().collect();
            let hwnd = unsafe { create_fn(title.as_ptr(), 0, 0, 0, 320, 240, std::ptr::null_mut(), 0) };
            if hwnd.is_null() {
                unsafe { FreeLibrary(hmod) };
                return Err("capCreateCaptureWindowW returned NULL".into());
            }
            let connected = unsafe { SendMessageW(hwnd, WM_CAP_DRIVER_CONNECT, driver_index as usize, 0) };
            if connected == 0 {
                unsafe {
                    DestroyWindow(hwnd);
                    FreeLibrary(hmod);
                }
                return Err(format!("WM_CAP_DRIVER_CONNECT({}) failed", driver_index));
            }
            let cb_ok = unsafe {
                SendMessageW(
                    hwnd,
                    WM_CAP_SET_CALLBACK_FRAME,
                    0,
                    win_cam_frame_callback as *const () as usize as isize,
                )
            };
            if cb_ok == 0 {
                unsafe {
                    SendMessageW(hwnd, WM_CAP_DRIVER_DISCONNECT, 0, 0);
                    DestroyWindow(hwnd);
                    FreeLibrary(hmod);
                }
                return Err("WM_CAP_SET_CALLBACK_FRAME failed".into());
            }
            Ok(Self {
                device_id: device_id.into(),
                hwnd: std::sync::atomic::AtomicUsize::new(hwnd as usize),
                hmod: std::sync::atomic::AtomicUsize::new(hmod as usize),
            })
        }
    }

    #[cfg(target_os = "windows")]
    impl super::PhysicalDeviceSession for WindowsCameraCaptureDriver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "windows-avicap32-capture"
        }
        fn write_frame(
            &self,
            _kind: crate::hardware::fabric::DeviceFrameKind,
            _payload: &[u8],
        ) -> Result<usize, super::DriverWriteError> {
            Err(super::DriverWriteError::PreWrite(
                "WindowsCameraCaptureDriver is capture-only".into(),
            ))
        }
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            use std::sync::atomic::Ordering;
            const WM_CAP_GRAB_FRAME_NOSTOP: u32 = 0x043D;
            let hwnd = self.hwnd.load(Ordering::Acquire) as *mut std::ffi::c_void;
            if hwnd.is_null() {
                return Err("Windows camera capture closed".into());
            }
            let ok = unsafe { SendMessageW(hwnd, WM_CAP_GRAB_FRAME_NOSTOP, 0, 0) };
            if ok == 0 {
                return Ok(0);
            }
            let mut slot = WIN_CAM_LATEST_FRAME
                .lock()
                .map_err(|_| "Windows camera frame lock poisoned".to_string())?;
            let n = slot.len().min(dst.len());
            if n > 0 {
                dst[..n].copy_from_slice(&slot[..n]);
                slot.clear();
            }
            Ok(n)
        }
        fn close(&self) {
            use std::sync::atomic::Ordering;
            const WM_CAP_SET_CALLBACK_FRAME: u32 = 0x0405;
            const WM_CAP_DRIVER_DISCONNECT: u32 = 0x040B;
            let hwnd = self.hwnd.swap(0, Ordering::AcqRel) as *mut std::ffi::c_void;
            if !hwnd.is_null() {
                unsafe {
                    SendMessageW(hwnd, WM_CAP_SET_CALLBACK_FRAME, 0, 0);
                    SendMessageW(hwnd, WM_CAP_DRIVER_DISCONNECT, 0, 0);
                    DestroyWindow(hwnd);
                }
            }
            let hmod = self.hmod.swap(0, Ordering::AcqRel) as *mut std::ffi::c_void;
            if !hmod.is_null() {
                unsafe { FreeLibrary(hmod) };
            }
        }
    }

    #[cfg(target_os = "windows")]
    impl Drop for WindowsCameraCaptureDriver {
        fn drop(&mut self) {
            use super::PhysicalDeviceSession;
            self.close();
        }
    }

    #[cfg(target_os = "linux")]
    pub fn probe_local_cameras() -> Vec<HardwareDevice> {
        let mut out = Vec::new();
        let arch = std::env::consts::ARCH.to_string();
        if let Ok(entries) = std::fs::read_dir("/dev") {
            for ent in entries.flatten() {
                let fname = ent.file_name().to_string_lossy().to_string();
                if let Some(num) = fname.strip_prefix("video") {
                    if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                        let sys_name = std::fs::read_to_string(format!(
                            "/sys/class/video4linux/{}/name",
                            fname
                        ))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|_| format!("V4L2 Camera ({})", fname));
                        out.push(HardwareDevice {
                            id: format!("camera:v4l2:{}", num),
                            class: HardwareClass::Camera,
                            name: sys_name,
                            vendor: "linux-v4l2".into(),
                            os: "linux".into(),
                            arch: arch.clone(),
                            available: true,
                            capabilities: vec!["camera.capture".into(), "video.stream".into()],
                            metadata: BTreeMap::from([
                                ("device_path".into(), serde_json::json!(format!("/dev/{}", fname))),
                                ("access_mode".into(), serde_json::json!("exclusive")),
                            ]),
                        });
                    }
                }
            }
        }
        out
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    pub fn probe_local_cameras() -> Vec<HardwareDevice> {
        Vec::new()
    }

    /// Real Linux V4L2 zero-copy kernel `mmap` video capture driver (`VIDIOC_QUERYCAP` /
    /// `VIDIOC_S_FMT` / `VIDIOC_REQBUFS` / `VIDIOC_QBUF` / `VIDIOC_DQBUF` / `VIDIOC_STREAMON`).
    #[cfg(target_os = "linux")]
    pub struct LinuxV4l2CameraDriver {
        device_id: String,
        fd: std::sync::atomic::AtomicI32,
        mapped: std::sync::Mutex<Vec<(*mut std::ffi::c_void, usize)>>,
    }

    #[cfg(target_os = "linux")]
    unsafe impl Send for LinuxV4l2CameraDriver {}
    #[cfg(target_os = "linux")]
    unsafe impl Sync for LinuxV4l2CameraDriver {}

    #[cfg(target_os = "linux")]
    impl LinuxV4l2CameraDriver {
        pub fn open(
            device_id: impl Into<String>,
            video_path: &str,
            width: u32,
            height: u32,
        ) -> Result<Self, String> {
            use std::ffi::{c_int, c_ulong, c_void, CString};
            const O_RDWR: c_int = 2;
            const O_NONBLOCK: c_int = 0x800;
            const O_CLOEXEC: c_int = 0x80000;
            const PROT_READ: c_int = 1;
            const PROT_WRITE: c_int = 2;
            const MAP_SHARED: c_int = 1;
            const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
            const V4L2_MEMORY_MMAP: u32 = 1;
            const V4L2_PIX_FMT_YUYV: u32 = u32::from_le_bytes(*b"YUYV");
            const VIDIOC_S_FMT: c_ulong = 0xC0D0_5605;
            const VIDIOC_REQBUFS: c_ulong = 0xC014_5608;
            const VIDIOC_QUERYBUF: c_ulong = 0xC058_5609;
            const VIDIOC_QBUF: c_ulong = 0xC058_560F;
            const VIDIOC_STREAMON: c_ulong = 0x4004_5612;

            #[repr(C)]
            struct V4l2PixFormat {
                width: u32,
                height: u32,
                pixelformat: u32,
                field: u32,
                bytesperline: u32,
                sizeimage: u32,
                colorspace: u32,
                priv_: u32,
                flags: u32,
                encoding: u32,
                quantization: u32,
                xfer_func: u32,
            }
            #[repr(C)]
            struct V4l2Format {
                type_: u32,
                _pad: u32,
                fmt: V4l2PixFormat,
                _rest: [u8; 152],
            }
            #[repr(C)]
            struct V4l2RequestBuffers {
                count: u32,
                type_: u32,
                memory: u32,
                capabilities: u32,
                flags: u8,
                reserved: [u8; 3],
            }
            #[repr(C)]
            struct V4l2Buffer {
                index: u32,
                type_: u32,
                bytesused: u32,
                flags: u32,
                field: u32,
                _pad0: u32,
                timestamp_sec: i64,
                timestamp_usec: i64,
                timecode: [u32; 4],
                sequence: u32,
                memory: u32,
                m_offset: u64,
                length: u32,
                reserved2: u32,
                request_fd: i32,
                _pad1: u32,
            }
            extern "C" {
                fn open(path: *const std::ffi::c_char, oflag: c_int, ...) -> c_int;
                fn close(fd: c_int) -> c_int;
                fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
                fn mmap(
                    addr: *mut c_void,
                    len: usize,
                    prot: c_int,
                    flags: c_int,
                    fd: c_int,
                    offset: i64,
                ) -> *mut c_void;
                fn munmap(addr: *mut c_void, len: usize) -> c_int;
            }

            let cpath = CString::new(video_path).map_err(|_| "Invalid V4L2 path".to_string())?;
            let fd = unsafe { open(cpath.as_ptr(), O_RDWR | O_NONBLOCK | O_CLOEXEC) };
            if fd < 0 {
                return Err(format!("open('{}') failed", video_path));
            }
            let mut fmt: V4l2Format = unsafe { std::mem::zeroed() };
            fmt.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            fmt.fmt.width = width.max(160);
            fmt.fmt.height = height.max(120);
            fmt.fmt.pixelformat = V4L2_PIX_FMT_YUYV;
            fmt.fmt.field = 1; // V4L2_FIELD_NONE
            if unsafe { ioctl(fd, VIDIOC_S_FMT, &mut fmt as *mut _) } < 0 {
                unsafe { close(fd) };
                return Err(format!("VIDIOC_S_FMT failed on '{}'", video_path));
            }
            let mut req: V4l2RequestBuffers = unsafe { std::mem::zeroed() };
            req.count = 4;
            req.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            req.memory = V4L2_MEMORY_MMAP;
            if unsafe { ioctl(fd, VIDIOC_REQBUFS, &mut req as *mut _) } < 0 || req.count == 0 {
                unsafe { close(fd) };
                return Err(format!("VIDIOC_REQBUFS failed on '{}'", video_path));
            }
            let mut mapped = Vec::with_capacity(req.count as usize);
            for i in 0..req.count {
                let mut buf: V4l2Buffer = unsafe { std::mem::zeroed() };
                buf.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE;
                buf.memory = V4L2_MEMORY_MMAP;
                buf.index = i;
                if unsafe { ioctl(fd, VIDIOC_QUERYBUF, &mut buf as *mut _) } < 0 {
                    for (p, l) in mapped {
                        unsafe { munmap(p, l) };
                    }
                    unsafe { close(fd) };
                    return Err("VIDIOC_QUERYBUF failed".into());
                }
                let ptr = unsafe {
                    mmap(
                        std::ptr::null_mut(),
                        buf.length as usize,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED,
                        fd,
                        buf.m_offset as i64,
                    )
                };
                if ptr == (-1isize as *mut c_void) {
                    for (p, l) in mapped {
                        unsafe { munmap(p, l) };
                    }
                    unsafe { close(fd) };
                    return Err("V4L2 mmap failed".into());
                }
                mapped.push((ptr, buf.length as usize));
                if unsafe { ioctl(fd, VIDIOC_QBUF, &mut buf as *mut _) } < 0 {
                    for (p, l) in mapped {
                        unsafe { munmap(p, l) };
                    }
                    unsafe { close(fd) };
                    return Err("VIDIOC_QBUF failed".into());
                }
            }
            let mut btype = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            if unsafe { ioctl(fd, VIDIOC_STREAMON, &mut btype as *mut _) } < 0 {
                for (p, l) in mapped {
                    unsafe { munmap(p, l) };
                }
                unsafe { close(fd) };
                return Err("VIDIOC_STREAMON failed".into());
            }
            Ok(Self {
                device_id: device_id.into(),
                fd: std::sync::atomic::AtomicI32::new(fd),
                mapped: std::sync::Mutex::new(mapped),
            })
        }
    }

    #[cfg(target_os = "linux")]
    impl super::PhysicalDeviceSession for LinuxV4l2CameraDriver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "linux-v4l2-mmap"
        }
        fn write_frame(
            &self,
            _kind: crate::hardware::fabric::DeviceFrameKind,
            _payload: &[u8],
        ) -> Result<usize, super::DriverWriteError> {
            Err(super::DriverWriteError::PreWrite(
                "V4L2 camera driver is capture-only".into(),
            ))
        }
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            use std::ffi::{c_int, c_ulong};
            use std::sync::atomic::Ordering;
            const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
            const V4L2_MEMORY_MMAP: u32 = 1;
            const VIDIOC_QBUF: c_ulong = 0xC058_560F;
            const VIDIOC_DQBUF: c_ulong = 0xC058_5611;

            #[repr(C)]
            struct V4l2Buffer {
                index: u32,
                type_: u32,
                bytesused: u32,
                flags: u32,
                field: u32,
                _pad0: u32,
                timestamp_sec: i64,
                timestamp_usec: i64,
                timecode: [u32; 4],
                sequence: u32,
                memory: u32,
                m_offset: u64,
                length: u32,
                reserved2: u32,
                request_fd: i32,
                _pad1: u32,
            }
            extern "C" {
                fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
            }
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("V4L2 camera closed".into());
            }
            let mut buf: V4l2Buffer = unsafe { std::mem::zeroed() };
            buf.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            buf.memory = V4L2_MEMORY_MMAP;
            if unsafe { ioctl(fd, VIDIOC_DQBUF, &mut buf as *mut _) } < 0 {
                return Ok(0); // EAGAIN non-blocking frame not ready
            }
            let mapped = self.mapped.lock().map_err(|_| "V4L2 lock poisoned")?;
            let copied = if let Some(&(ptr, len)) = mapped.get(buf.index as usize) {
                let avail = (buf.bytesused as usize).min(len).min(dst.len());
                if avail > 0 {
                    let src = unsafe { std::slice::from_raw_parts(ptr as *const u8, avail) };
                    dst[..avail].copy_from_slice(src);
                }
                avail
            } else {
                0
            };
            drop(mapped);
            let _ = unsafe { ioctl(fd, VIDIOC_QBUF, &mut buf as *mut _) };
            Ok(copied)
        }
        fn close(&self) {
            use std::ffi::{c_int, c_ulong, c_void};
            use std::sync::atomic::Ordering;
            const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
            const VIDIOC_STREAMOFF: c_ulong = 0x4004_5613;
            extern "C" {
                fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
                fn munmap(addr: *mut c_void, len: usize) -> c_int;
                fn close(fd: c_int) -> c_int;
            }
            let fd = self.fd.swap(-1, Ordering::AcqRel);
            if fd >= 0 {
                let mut btype = V4L2_BUF_TYPE_VIDEO_CAPTURE;
                let _ = unsafe { ioctl(fd, VIDIOC_STREAMOFF, &mut btype as *mut _) };
                if let Ok(mut mapped) = self.mapped.lock() {
                    for (p, l) in mapped.drain(..) {
                        unsafe { munmap(p, l) };
                    }
                }
                unsafe { close(fd) };
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for LinuxV4l2CameraDriver {
        fn drop(&mut self) {
            use super::PhysicalDeviceSession;
            self.close();
        }
    }
}

// =============================================================================
// 4. Bluetooth Low Energy (BLE) GATT / ATT Binary Protocol & Linux L2CAP Driver
// =============================================================================

pub mod ble_gatt {
    //! Bluetooth Core Specification Attribute Protocol (ATT / GATT) zero-crate binary codec
    //! (works across all OSes) + Linux kernel `AF_BLUETOOTH`/`BTPROTO_L2CAP` ATT channel driver.

    pub const ATT_OP_ERROR_RSP: u8 = 0x01;
    pub const ATT_OP_EXCHANGE_MTU_REQ: u8 = 0x02;
    pub const ATT_OP_EXCHANGE_MTU_RSP: u8 = 0x03;
    pub const ATT_OP_READ_BY_TYPE_REQ: u8 = 0x08;
    pub const ATT_OP_READ_BY_TYPE_RSP: u8 = 0x09;
    pub const ATT_OP_READ_REQ: u8 = 0x0A;
    pub const ATT_OP_READ_RSP: u8 = 0x0B;
    pub const ATT_OP_READ_BY_GROUP_TYPE_REQ: u8 = 0x10;
    pub const ATT_OP_READ_BY_GROUP_TYPE_RSP: u8 = 0x11;
    pub const ATT_OP_WRITE_REQ: u8 = 0x12;
    pub const ATT_OP_WRITE_RSP: u8 = 0x13;
    pub const ATT_OP_HANDLE_VALUE_NTF: u8 = 0x1B;
    pub const ATT_OP_HANDLE_VALUE_IND: u8 = 0x1D;
    pub const ATT_OP_HANDLE_VALUE_CFM: u8 = 0x1E;
    pub const ATT_OP_WRITE_CMD: u8 = 0x52;

    pub const GATT_PRIMARY_SERVICE_UUID: u16 = 0x2800;
    pub const GATT_CHARACTERISTIC_UUID: u16 = 0x2803;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct GattServiceRecord {
        pub start_handle: u16,
        pub end_handle: u16,
        /// 2-byte (16-bit) or 16-byte (128-bit) little-endian Bluetooth UUID bytes.
        pub uuid_bytes: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct GattCharacteristicRecord {
        pub decl_handle: u16,
        pub properties: u8,
        pub value_handle: u16,
        /// 2-byte (16-bit) or 16-byte (128-bit) little-endian Bluetooth UUID bytes.
        pub uuid_bytes: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum AttPdu {
        ErrorResponse {
            req_opcode: u8,
            handle: u16,
            error_code: u8,
        },
        ExchangeMtuRequest {
            client_rx_mtu: u16,
        },
        ExchangeMtuResponse {
            server_rx_mtu: u16,
        },
        DiscoverPrimaryServicesRequest {
            start_handle: u16,
            end_handle: u16,
        },
        DiscoverPrimaryServicesResponse {
            services: Vec<GattServiceRecord>,
        },
        DiscoverCharacteristicsRequest {
            start_handle: u16,
            end_handle: u16,
        },
        DiscoverCharacteristicsResponse {
            characteristics: Vec<GattCharacteristicRecord>,
        },
        ReadCharacteristicRequest {
            handle: u16,
        },
        ReadCharacteristicResponse {
            value: Vec<u8>,
        },
        WriteCharacteristicRequest {
            handle: u16,
            value: Vec<u8>,
            without_response: bool,
        },
        WriteCharacteristicResponse,
        HandleValueNotification {
            handle: u16,
            value: Vec<u8>,
        },
        HandleValueIndication {
            handle: u16,
            value: Vec<u8>,
        },
        HandleValueConfirmation,
    }

    impl AttPdu {
        pub fn encode(&self) -> Vec<u8> {
            match self {
                Self::ErrorResponse {
                    req_opcode,
                    handle,
                    error_code,
                } => {
                    let h = handle.to_le_bytes();
                    vec![ATT_OP_ERROR_RSP, *req_opcode, h[0], h[1], *error_code]
                }
                Self::ExchangeMtuRequest { client_rx_mtu } => {
                    let m = client_rx_mtu.to_le_bytes();
                    vec![ATT_OP_EXCHANGE_MTU_REQ, m[0], m[1]]
                }
                Self::ExchangeMtuResponse { server_rx_mtu } => {
                    let m = server_rx_mtu.to_le_bytes();
                    vec![ATT_OP_EXCHANGE_MTU_RSP, m[0], m[1]]
                }
                Self::DiscoverPrimaryServicesRequest {
                    start_handle,
                    end_handle,
                } => {
                    let s = start_handle.to_le_bytes();
                    let e = end_handle.to_le_bytes();
                    let u = GATT_PRIMARY_SERVICE_UUID.to_le_bytes();
                    vec![ATT_OP_READ_BY_GROUP_TYPE_REQ, s[0], s[1], e[0], e[1], u[0], u[1]]
                }
                Self::DiscoverPrimaryServicesResponse { services } => {
                    let uuid_len = services.first().map(|s| s.uuid_bytes.len()).unwrap_or(2);
                    let entry_len = (4 + uuid_len) as u8;
                    let mut out = Vec::with_capacity(2 + services.len() * (entry_len as usize));
                    out.push(ATT_OP_READ_BY_GROUP_TYPE_RSP);
                    out.push(entry_len);
                    for s in services {
                        out.extend_from_slice(&s.start_handle.to_le_bytes());
                        out.extend_from_slice(&s.end_handle.to_le_bytes());
                        out.extend_from_slice(&s.uuid_bytes[..uuid_len.min(s.uuid_bytes.len())]);
                    }
                    out
                }
                Self::DiscoverCharacteristicsRequest {
                    start_handle,
                    end_handle,
                } => {
                    let s = start_handle.to_le_bytes();
                    let e = end_handle.to_le_bytes();
                    let u = GATT_CHARACTERISTIC_UUID.to_le_bytes();
                    vec![ATT_OP_READ_BY_TYPE_REQ, s[0], s[1], e[0], e[1], u[0], u[1]]
                }
                Self::DiscoverCharacteristicsResponse { characteristics } => {
                    let uuid_len = characteristics.first().map(|c| c.uuid_bytes.len()).unwrap_or(2);
                    let entry_len = (5 + uuid_len) as u8;
                    let mut out =
                        Vec::with_capacity(2 + characteristics.len() * (entry_len as usize));
                    out.push(ATT_OP_READ_BY_TYPE_RSP);
                    out.push(entry_len);
                    for c in characteristics {
                        out.extend_from_slice(&c.decl_handle.to_le_bytes());
                        out.push(c.properties);
                        out.extend_from_slice(&c.value_handle.to_le_bytes());
                        out.extend_from_slice(&c.uuid_bytes[..uuid_len.min(c.uuid_bytes.len())]);
                    }
                    out
                }
                Self::ReadCharacteristicRequest { handle } => {
                    let h = handle.to_le_bytes();
                    vec![ATT_OP_READ_REQ, h[0], h[1]]
                }
                Self::ReadCharacteristicResponse { value } => {
                    let mut out = Vec::with_capacity(1 + value.len());
                    out.push(ATT_OP_READ_RSP);
                    out.extend_from_slice(value);
                    out
                }
                Self::WriteCharacteristicRequest {
                    handle,
                    value,
                    without_response,
                } => {
                    let h = handle.to_le_bytes();
                    let mut out = Vec::with_capacity(3 + value.len());
                    out.push(if *without_response {
                        ATT_OP_WRITE_CMD
                    } else {
                        ATT_OP_WRITE_REQ
                    });
                    out.extend_from_slice(&h);
                    out.extend_from_slice(value);
                    out
                }
                Self::WriteCharacteristicResponse => vec![ATT_OP_WRITE_RSP],
                Self::HandleValueNotification { handle, value } => {
                    let h = handle.to_le_bytes();
                    let mut out = Vec::with_capacity(3 + value.len());
                    out.push(ATT_OP_HANDLE_VALUE_NTF);
                    out.extend_from_slice(&h);
                    out.extend_from_slice(value);
                    out
                }
                Self::HandleValueIndication { handle, value } => {
                    let h = handle.to_le_bytes();
                    let mut out = Vec::with_capacity(3 + value.len());
                    out.push(ATT_OP_HANDLE_VALUE_IND);
                    out.extend_from_slice(&h);
                    out.extend_from_slice(value);
                    out
                }
                Self::HandleValueConfirmation => vec![ATT_OP_HANDLE_VALUE_CFM],
            }
        }

        pub fn decode(raw: &[u8]) -> Result<Self, String> {
            if raw.is_empty() {
                return Err("Empty ATT PDU".into());
            }
            match raw[0] {
                ATT_OP_ERROR_RSP if raw.len() >= 5 => Ok(Self::ErrorResponse {
                    req_opcode: raw[1],
                    handle: u16::from_le_bytes([raw[2], raw[3]]),
                    error_code: raw[4],
                }),
                ATT_OP_EXCHANGE_MTU_REQ if raw.len() == 3 => Ok(Self::ExchangeMtuRequest {
                    client_rx_mtu: u16::from_le_bytes([raw[1], raw[2]]),
                }),
                ATT_OP_EXCHANGE_MTU_RSP if raw.len() == 3 => Ok(Self::ExchangeMtuResponse {
                    server_rx_mtu: u16::from_le_bytes([raw[1], raw[2]]),
                }),
                ATT_OP_READ_BY_GROUP_TYPE_REQ if raw.len() >= 7 => {
                    Ok(Self::DiscoverPrimaryServicesRequest {
                        start_handle: u16::from_le_bytes([raw[1], raw[2]]),
                        end_handle: u16::from_le_bytes([raw[3], raw[4]]),
                    })
                }
                ATT_OP_READ_BY_GROUP_TYPE_RSP if raw.len() >= 2 => {
                    let entry_len = raw[1] as usize;
                    if entry_len < 6 || (raw.len() - 2) % entry_len != 0 {
                        return Err("Malformed ATT READ_BY_GROUP_TYPE_RSP length".into());
                    }
                    let mut services = Vec::new();
                    for chunk in raw[2..].chunks_exact(entry_len) {
                        services.push(GattServiceRecord {
                            start_handle: u16::from_le_bytes([chunk[0], chunk[1]]),
                            end_handle: u16::from_le_bytes([chunk[2], chunk[3]]),
                            uuid_bytes: chunk[4..].to_vec(),
                        });
                    }
                    Ok(Self::DiscoverPrimaryServicesResponse { services })
                }
                ATT_OP_READ_BY_TYPE_REQ if raw.len() >= 7 => {
                    Ok(Self::DiscoverCharacteristicsRequest {
                        start_handle: u16::from_le_bytes([raw[1], raw[2]]),
                        end_handle: u16::from_le_bytes([raw[3], raw[4]]),
                    })
                }
                ATT_OP_READ_BY_TYPE_RSP if raw.len() >= 2 => {
                    let entry_len = raw[1] as usize;
                    if entry_len < 7 || (raw.len() - 2) % entry_len != 0 {
                        return Err("Malformed ATT READ_BY_TYPE_RSP length".into());
                    }
                    let mut characteristics = Vec::new();
                    for chunk in raw[2..].chunks_exact(entry_len) {
                        characteristics.push(GattCharacteristicRecord {
                            decl_handle: u16::from_le_bytes([chunk[0], chunk[1]]),
                            properties: chunk[2],
                            value_handle: u16::from_le_bytes([chunk[3], chunk[4]]),
                            uuid_bytes: chunk[5..].to_vec(),
                        });
                    }
                    Ok(Self::DiscoverCharacteristicsResponse { characteristics })
                }
                ATT_OP_READ_REQ if raw.len() == 3 => Ok(Self::ReadCharacteristicRequest {
                    handle: u16::from_le_bytes([raw[1], raw[2]]),
                }),
                ATT_OP_READ_RSP => Ok(Self::ReadCharacteristicResponse {
                    value: raw[1..].to_vec(),
                }),
                ATT_OP_WRITE_REQ if raw.len() >= 3 => Ok(Self::WriteCharacteristicRequest {
                    handle: u16::from_le_bytes([raw[1], raw[2]]),
                    value: raw[3..].to_vec(),
                    without_response: false,
                }),
                ATT_OP_WRITE_CMD if raw.len() >= 3 => Ok(Self::WriteCharacteristicRequest {
                    handle: u16::from_le_bytes([raw[1], raw[2]]),
                    value: raw[3..].to_vec(),
                    without_response: true,
                }),
                ATT_OP_WRITE_RSP => Ok(Self::WriteCharacteristicResponse),
                ATT_OP_HANDLE_VALUE_NTF if raw.len() >= 3 => Ok(Self::HandleValueNotification {
                    handle: u16::from_le_bytes([raw[1], raw[2]]),
                    value: raw[3..].to_vec(),
                }),
                ATT_OP_HANDLE_VALUE_IND if raw.len() >= 3 => Ok(Self::HandleValueIndication {
                    handle: u16::from_le_bytes([raw[1], raw[2]]),
                    value: raw[3..].to_vec(),
                }),
                ATT_OP_HANDLE_VALUE_CFM if raw.len() == 1 => Ok(Self::HandleValueConfirmation),
                other => Err(format!("Unsupported/malformed ATT opcode 0x{:02x}", other)),
            }
        }
    }

    /// Real Linux kernel BLE L2CAP ATT channel (`AF_BLUETOOTH`, `BTPROTO_L2CAP`, CID `0x0004`)
    /// driver for direct BLE GATT peripheral communication over `PhysicalDeviceSession`.
    #[cfg(all(target_os = "linux", feature = "hw-bluetooth"))]
    pub struct LinuxBleGattDriver {
        device_id: String,
        fd: std::sync::atomic::AtomicI32,
    }

    #[cfg(all(target_os = "linux", feature = "hw-bluetooth"))]
    impl LinuxBleGattDriver {
        pub fn connect(
            device_id: impl Into<String>,
            peer_mac_le: [u8; 6],
            random_addr: bool,
        ) -> Result<Self, String> {
            use std::ffi::c_int;
            const AF_BLUETOOTH: c_int = 31;
            const SOCK_SEQPACKET: c_int = 5;
            const SOCK_NONBLOCK: c_int = 0x800;
            const SOCK_CLOEXEC: c_int = 0x80000;
            const BTPROTO_L2CAP: c_int = 0;
            const L2CAP_CID_ATT: u16 = 0x0004;
            const BDADDR_LE_PUBLIC: u8 = 1;
            const BDADDR_LE_RANDOM: u8 = 2;

            #[repr(C)]
            struct SockAddrL2 {
                l2_family: u16,
                l2_psm: u16,
                l2_bdaddr: [u8; 6],
                l2_cid: u16,
                l2_bdaddr_type: u8,
            }
            extern "C" {
                fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
                fn connect(fd: c_int, addr: *const SockAddrL2, len: u32) -> c_int;
                fn close(fd: c_int) -> c_int;
            }
            let fd = unsafe {
                socket(
                    AF_BLUETOOTH,
                    SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC,
                    BTPROTO_L2CAP,
                )
            };
            if fd < 0 {
                return Err("socket(AF_BLUETOOTH, BTPROTO_L2CAP) failed".into());
            }
            let addr = SockAddrL2 {
                l2_family: AF_BLUETOOTH as u16,
                l2_psm: 0,
                l2_bdaddr: peer_mac_le,
                l2_cid: L2CAP_CID_ATT.to_le(),
                l2_bdaddr_type: if random_addr {
                    BDADDR_LE_RANDOM
                } else {
                    BDADDR_LE_PUBLIC
                },
            };
            let rc = unsafe {
                connect(
                    fd,
                    &addr as *const SockAddrL2,
                    std::mem::size_of::<SockAddrL2>() as u32,
                )
            };
            // EINPROGRESS (115) is valid on SOCK_NONBLOCK connect
            if rc < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err != 115 {
                    unsafe { close(fd) };
                    return Err(format!("L2CAP ATT connect failed (errno={})", err));
                }
            }
            Ok(Self {
                device_id: device_id.into(),
                fd: std::sync::atomic::AtomicI32::new(fd),
            })
        }
    }

    #[cfg(all(target_os = "linux", feature = "hw-bluetooth"))]
    impl super::PhysicalDeviceSession for LinuxBleGattDriver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "linux-bluez-ble-gatt"
        }
        fn write_frame(
            &self,
            _kind: crate::hardware::fabric::DeviceFrameKind,
            payload: &[u8],
        ) -> Result<usize, super::DriverWriteError> {
            use std::ffi::{c_int, c_void};
            use std::sync::atomic::Ordering;
            extern "C" {
                fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
            }
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err(super::DriverWriteError::PreWrite("BLE GATT socket closed".into()));
            }
            let n = unsafe { write(fd, payload.as_ptr() as *const c_void, payload.len()) };
            if n < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if e == 11 {
                    return Err(super::DriverWriteError::WouldBlock("BLE GATT EAGAIN".into()));
                }
                return Err(super::DriverWriteError::Ambiguous(format!(
                    "BLE GATT write failed (errno={})",
                    e
                )));
            }
            Ok(n as usize)
        }
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            use std::ffi::{c_int, c_void};
            use std::sync::atomic::Ordering;
            extern "C" {
                fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
            }
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("BLE GATT socket closed".into());
            }
            let n = unsafe { read(fd, dst.as_mut_ptr() as *mut c_void, dst.len()) };
            if n < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if e == 11 {
                    return Ok(0);
                }
                return Err(format!("BLE GATT read failed (errno={})", e));
            }
            Ok(n as usize)
        }
        fn close(&self) {
            use std::ffi::c_int;
            use std::sync::atomic::Ordering;
            extern "C" {
                fn close(fd: c_int) -> c_int;
            }
            let fd = self.fd.swap(-1, Ordering::AcqRel);
            if fd >= 0 {
                unsafe { close(fd) };
            }
        }
    }

    #[cfg(all(target_os = "linux", feature = "hw-bluetooth"))]
    impl Drop for LinuxBleGattDriver {
        fn drop(&mut self) {
            use super::PhysicalDeviceSession;
            self.close();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn ble_gatt_att_pdu_roundtrip_all_core_ops() {
            let cases = vec![
                AttPdu::ExchangeMtuRequest { client_rx_mtu: 247 },
                AttPdu::ExchangeMtuResponse { server_rx_mtu: 247 },
                AttPdu::DiscoverPrimaryServicesRequest {
                    start_handle: 0x0001,
                    end_handle: 0xFFFF,
                },
                AttPdu::DiscoverPrimaryServicesResponse {
                    services: vec![GattServiceRecord {
                        start_handle: 0x0001,
                        end_handle: 0x000F,
                        uuid_bytes: vec![0x0D, 0x18], // Heart Rate Service 0x180D
                    }],
                },
                AttPdu::DiscoverCharacteristicsRequest {
                    start_handle: 0x0010,
                    end_handle: 0x0020,
                },
                AttPdu::DiscoverCharacteristicsResponse {
                    characteristics: vec![GattCharacteristicRecord {
                        decl_handle: 0x0011,
                        properties: 0x12, // Read + Notify
                        value_handle: 0x0012,
                        uuid_bytes: vec![0x37, 0x2A], // Heart Rate Measurement 0x2A37
                    }],
                },
                AttPdu::ReadCharacteristicRequest { handle: 0x0012 },
                AttPdu::ReadCharacteristicResponse {
                    value: b"Nexus-Sensor-42".to_vec(),
                },
                AttPdu::WriteCharacteristicRequest {
                    handle: 0x0015,
                    value: vec![0x01, 0x00],
                    without_response: false,
                },
                AttPdu::WriteCharacteristicRequest {
                    handle: 0x0016,
                    value: vec![0xDE, 0xAD],
                    without_response: true,
                },
                AttPdu::WriteCharacteristicResponse,
                AttPdu::HandleValueNotification {
                    handle: 0x0018,
                    value: vec![0x11, 0x22, 0x33],
                },
                AttPdu::HandleValueIndication {
                    handle: 0x0019,
                    value: vec![0x44, 0x55],
                },
                AttPdu::HandleValueConfirmation,
                AttPdu::ErrorResponse {
                    req_opcode: ATT_OP_READ_REQ,
                    handle: 0x0012,
                    error_code: 0x05,
                },
            ];
            for pdu in cases {
                let enc = pdu.encode();
                let dec = AttPdu::decode(&enc).expect("ATT PDU decode failed");
                assert_eq!(dec, pdu);
            }
        }
    }
}
