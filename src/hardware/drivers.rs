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
}
