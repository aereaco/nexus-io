//! Real Zero-Crate OS Physical Peripheral Drivers (`hw-audio`, `hw-embedded`, `hw-bluetooth`).
//!
//! Architectural invariants:
//! - Adds **ZERO** external crates to `core` (`373 <= 450` hard ceiling).
//! - Separates physical device operation (`PhysicalDeviceSession`) from discovery
//!   (`probe_local_os_peripherals`) and mesh lease coordination (`LocalDeviceSessionManager`).
//! - Linux (`target_os = "linux"`): direct POSIX / Linux kernel ABI (`termios`, `GPIO_V2_*`,
//!   `I2C_SLAVE`, `SPI_IOC_MESSAGE`, `/dev/snd/pcm*`, `AF_BLUETOOTH`/`BTPROTO_HCI`).
//! - Windows (`target_os = "windows"`): direct WinMM (`winmm.dll`) audio endpoint enumeration
//!   (`waveOutGetNumDevs`/`waveOutGetDevCapsW`, `waveInGetNumDevs`/`waveInGetDevCapsW`) and
//!   real PCM playback stream (`waveOutOpen`/`waveOutWrite`).

use crate::hardware::fabric::DeviceFrameKind;

/// Live physical hardware device I/O session attached to an authorized `LocalDeviceSessionManager`
/// lease. Implementations own real OS file descriptors or handles and deterministically release
/// them on `close()` / `Drop`.
pub trait PhysicalDeviceSession: Send + Sync {
    fn device_id(&self) -> &str;
    fn driver_name(&self) -> &'static str;
    /// Write raw payload bytes from a validated `NXDF` v1 frame to the physical peripheral.
    fn write_frame(&self, kind: DeviceFrameKind, payload: &[u8]) -> Result<usize, String>;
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
    use super::PhysicalDeviceSession;
    use crate::hardware::fabric::DeviceFrameKind;
    use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CString};
    use std::sync::atomic::{AtomicI32, Ordering};

    const O_RDWR: c_int = 0x0002;
    const O_NOCTTY: c_int = 0x0100;
    const O_NONBLOCK: c_int = 0x0800;
    const O_CLOEXEC: c_int = 0x80000;
    const EAGAIN: c_int = 11;

    extern "C" {
        fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
        fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn __errno_location() -> *mut c_int;
    }

    #[inline]
    fn last_errno() -> c_int {
        unsafe { *__errno_location() }
    }

    // -------------------------------------------------------------------------
    // 1a. Linux Serial / UART / PTY Driver (`hw-embedded`, real `termios` I/O)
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
    fn baud_to_speed_const(baud: u32) -> u32 {
        match baud {
            9600 => 0o000015,
            19200 => 0o000016,
            38400 => 0o000017,
            57600 => 0o010001,
            115200 => 0o010002,
            230400 => 0o010003,
            _ => 0o010002, // default 115200
        }
    }

    /// Real Linux Serial / UART / PTY driver (`termios` raw 8N1 + non-blocking POSIX I/O).
    #[cfg(feature = "hw-embedded")]
    pub struct LinuxSerialDriver {
        device_id: String,
        fd: AtomicI32,
    }

    #[cfg(feature = "hw-embedded")]
    impl LinuxSerialDriver {
        pub fn open(device_id: impl Into<String>, path: &str, baud: u32) -> Result<Self, String> {
            let cpath = CString::new(path).map_err(|_| "Invalid serial path".to_string())?;
            let fd = unsafe { open(cpath.as_ptr(), O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC) };
            if fd < 0 {
                return Err(format!("open('{}') failed (errno={})", path, last_errno()));
            }
            let mut tio: Termios = unsafe { std::mem::zeroed() };
            if unsafe { tcgetattr(fd, &mut tio) } == 0 {
                unsafe {
                    cfmakeraw(&mut tio);
                    let spd = baud_to_speed_const(baud);
                    let _ = cfsetispeed(&mut tio, spd);
                    let _ = cfsetospeed(&mut tio, spd);
                    let _ = tcsetattr(fd, 0 /* TCSANOW */, &tio);
                }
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
        fn write_frame(&self, _kind: DeviceFrameKind, payload: &[u8]) -> Result<usize, String> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("Serial device closed".into());
            }
            let n = unsafe { write(fd, payload.as_ptr() as *const c_void, payload.len()) };
            if n < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Ok(0);
                }
                return Err(format!("Serial write failed (errno={})", e));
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
        /// Payload: `[bits: u64 LE]` or `[bits: u64 LE][mask: u64 LE]`.
        fn write_frame(&self, _kind: DeviceFrameKind, payload: &[u8]) -> Result<usize, String> {
            let fd = self.line_fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("GPIO line handle closed".into());
            }
            if payload.len() < 8 {
                return Err("GPIO write requires at least 8 bytes ([bits: u64 LE])".into());
            }
            let bits = u64::from_le_bytes(payload[0..8].try_into().unwrap());
            let mask = if payload.len() >= 16 {
                u64::from_le_bytes(payload[8..16].try_into().unwrap()) & self.line_mask
            } else {
                self.line_mask
            };
            let mut vals = GpioV2LineValues { bits, mask };
            let rc = unsafe { ioctl(fd, GPIO_V2_LINE_SET_VALUES_IOCTL, &mut vals as *mut _) };
            if rc < 0 {
                return Err(format!("GPIO_V2_LINE_SET_VALUES failed (errno={})", last_errno()));
            }
            Ok(payload.len())
        }
        /// Writes 16 bytes `[bits: u64 LE][mask: u64 LE]` into `dst`.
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
    // 1c. Linux I2C & SPI Bus Drivers (`hw-embedded`, `/dev/i2c-*` & `/dev/spidev*`)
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
        fn write_frame(&self, _kind: DeviceFrameKind, payload: &[u8]) -> Result<usize, String> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("I2C device closed".into());
            }
            let n = unsafe { write(fd, payload.as_ptr() as *const c_void, payload.len()) };
            if n < 0 {
                return Err(format!("I2C write failed (errno={})", last_errno()));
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
            let _ = unsafe { ioctl(fd, SPI_IOC_WR_MODE, &mode as *const u8) };
            let _ = unsafe { ioctl(fd, SPI_IOC_WR_MAX_SPEED_HZ, &speed_hz as *const u32) };
            Ok(Self {
                device_id: device_id.into(),
                fd: AtomicI32::new(fd),
                speed_hz,
            })
        }

        pub fn transfer_full_duplex(&self, tx: &[u8], rx: &mut [u8]) -> Result<usize, String> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("SPI device closed".into());
            }
            let len = tx.len().min(rx.len());
            let mut tr = SpiIocTransfer {
                tx_buf: tx.as_ptr() as u64,
                rx_buf: rx.as_mut_ptr() as u64,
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
                return Err(format!("SPI_IOC_MESSAGE(1) failed (errno={})", last_errno()));
            }
            Ok(len)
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
        fn write_frame(&self, _kind: DeviceFrameKind, payload: &[u8]) -> Result<usize, String> {
            let mut rx = vec![0u8; payload.len()];
            self.transfer_full_duplex(payload, &mut rx)
        }
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            let tx = vec![0u8; dst.len()];
            self.transfer_full_duplex(&tx, dst)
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
    // 1d. Linux ALSA PCM Character Device Driver (`hw-audio`, `/dev/snd/pcm*`)
    // -------------------------------------------------------------------------
    #[cfg(feature = "hw-audio")]
    const SNDRV_PCM_IOCTL_PREPARE: c_ulong = 0x4140;
    #[cfg(feature = "hw-audio")]
    const SNDRV_PCM_IOCTL_DROP: c_ulong = 0x4143;

    #[cfg(feature = "hw-audio")]
    pub struct LinuxAlsaPcmDriver {
        device_id: String,
        fd: AtomicI32,
    }

    #[cfg(feature = "hw-audio")]
    impl LinuxAlsaPcmDriver {
        pub fn open(
            device_id: impl Into<String>,
            card: u32,
            device: u32,
            capture: bool,
        ) -> Result<Self, String> {
            let dir = if capture { 'c' } else { 'p' };
            let path = format!("/dev/snd/pcmC{}D{}{}", card, device, dir);
            let cpath = CString::new(path.as_str()).map_err(|_| "Invalid ALSA path".to_string())?;
            let fd = unsafe { open(cpath.as_ptr(), O_RDWR | O_NONBLOCK | O_CLOEXEC) };
            if fd < 0 {
                return Err(format!("open('{}') failed (errno={})", path, last_errno()));
            }
            let _ = unsafe { ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) };
            Ok(Self {
                device_id: device_id.into(),
                fd: AtomicI32::new(fd),
            })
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
        fn write_frame(&self, _kind: DeviceFrameKind, payload: &[u8]) -> Result<usize, String> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("ALSA PCM closed".into());
            }
            let n = unsafe { write(fd, payload.as_ptr() as *const c_void, payload.len()) };
            if n < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Ok(0);
                }
                return Err(format!("ALSA PCM write failed (errno={})", e));
            }
            Ok(n as usize)
        }
        fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("ALSA PCM closed".into());
            }
            let n = unsafe { read(fd, dst.as_mut_ptr() as *mut c_void, dst.len()) };
            if n < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Ok(0);
                }
                return Err(format!("ALSA PCM read failed (errno={})", e));
            }
            Ok(n as usize)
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
        fn write_frame(&self, _kind: DeviceFrameKind, payload: &[u8]) -> Result<usize, String> {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err("BlueZ HCI socket closed".into());
            }
            let n = unsafe { write(fd, payload.as_ptr() as *const c_void, payload.len()) };
            if n < 0 {
                let e = last_errno();
                if e == EAGAIN {
                    return Ok(0);
                }
                return Err(format!("HCI write failed (errno={})", e));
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
// 2. Windows WinMM Audio Discovery & Real PCM Playback Driver (Zero Extra Crates!)
// =============================================================================

#[cfg(all(target_os = "windows", feature = "hw-audio"))]
pub mod windows_audio {
    use super::PhysicalDeviceSession;
    use crate::hardware::fabric::DeviceFrameKind;
    use crate::hardware::{HardwareClass, HardwareDevice};
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::sync::Mutex;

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
            if rc == 0 {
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
            if rc == 0 {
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

    /// Real Windows WinMM PCM audio playback driver (`waveOutOpen` / `waveOutWrite`).
    pub struct WindowsWaveOutDriver {
        device_id: String,
        handle: Mutex<usize>, // raw HWAVEOUT stored as usize for Send+Sync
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
            if rc != 0 || hwo.is_null() {
                return Err(format!("waveOutOpen(dev={}) failed (mmresult={})", winmm_dev_id, rc));
            }
            Ok(Self {
                device_id: device_id.into(),
                handle: Mutex::new(hwo as usize),
            })
        }
    }

    impl PhysicalDeviceSession for WindowsWaveOutDriver {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn driver_name(&self) -> &'static str {
            "windows-winmm-waveout"
        }
        fn write_frame(&self, _kind: DeviceFrameKind, payload: &[u8]) -> Result<usize, String> {
            let guard = self.handle.lock().map_err(|_| "WinMM handle lock poisoned".to_string())?;
            let hwo = (*guard) as *mut c_void;
            if hwo.is_null() {
                return Err("WinMM waveOut handle closed".into());
            }
            let mut pcm = payload.to_vec();
            let mut hdr = WaveHdr {
                lp_data: pcm.as_mut_ptr(),
                dw_buffer_length: pcm.len() as u32,
                dw_bytes_recorded: 0,
                dw_user: 0,
                dw_flags: 0,
                dw_loops: 0,
                lp_next: std::ptr::null_mut(),
                reserved: 0,
            };
            let hdr_sz = std::mem::size_of::<WaveHdr>() as u32;
            let rc_prep = unsafe { waveOutPrepareHeader(hwo, &mut hdr, hdr_sz) };
            if rc_prep != 0 {
                return Err(format!("waveOutPrepareHeader failed (mmresult={})", rc_prep));
            }
            let rc_wr = unsafe { waveOutWrite(hwo, &mut hdr, hdr_sz) };
            // Wait briefly for WHDR_DONE (0x1) so stack buffer remains valid before unpreparing.
            let mut spins = 0u32;
            while (unsafe { std::ptr::read_volatile(&hdr.dw_flags) } & 0x1) == 0 && spins < 500 {
                std::thread::sleep(std::time::Duration::from_millis(1));
                spins += 1;
            }
            unsafe {
                let _ = waveOutUnprepareHeader(hwo, &mut hdr, hdr_sz);
            }
            if rc_wr != 0 {
                return Err(format!("waveOutWrite failed (mmresult={})", rc_wr));
            }
            Ok(pcm.len())
        }
        fn read_frame(&self, _dst: &mut [u8]) -> Result<usize, String> {
            Ok(0)
        }
        fn close(&self) {
            if let Ok(mut guard) = self.handle.lock() {
                let hwo = (*guard) as *mut c_void;
                if !hwo.is_null() {
                    *guard = 0;
                    unsafe {
                        let _ = waveOutReset(hwo);
                        let _ = waveOutClose(hwo);
                    }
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
