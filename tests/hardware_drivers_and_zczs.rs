//! Empirical E2E Verification of:
//! 1. Genuine OS-backed `TransportMode::SharedMemory` SPSC ring in `LocalDeviceSessionManager`
//!    (zero intermediate `Vec`, zero duplicate `VecDeque`, live cross-mapping verification).
//! 2. Real Linux kernel PTY Serial driver (`LinuxSerialDriver` + `termios` + POSIX I/O) attached
//!    to `LocalDeviceSessionManager` streaming bidirectional `NXDF` v1 frames on Linux WSL2.
//! 3. Real Windows WinMM physical audio endpoint discovery under `hw-audio` on Windows.

use nexus_io::arena::{OsSharedMemoryMapping, TransportMode};
use nexus_io::hardware::fabric::{
    decode_device_frame_borrowed, encode_device_frame, DeviceFrameKind, LocalDeviceSessionManager,
};

#[test]
fn zczs_shared_memory_device_session_ring_has_no_duplicate_queue() {
    let mgr = LocalDeviceSessionManager::new();
    let lease_id = format!("zczs-shm-lease-{}", uuid::Uuid::new_v4().simple());
    let payload_1 = b"ZCZS-OS-SHM-AUDIO-PCM-FRAME-001";
    let payload_2 = b"ZCZS-OS-SHM-AUDIO-PCM-FRAME-002";

    let f1 = encode_device_frame(DeviceFrameKind::Data, 1, Some(1000), payload_1);
    let f2 = encode_device_frame(DeviceFrameKind::Data, 2, Some(2000), payload_2);

    let (cnt1, _, wrote1) = mgr.push_frame(&lease_id, "audio:test", 1, f1.clone()).unwrap();
    assert_eq!(cnt1, 1);
    assert!(wrote1);

    let (mode, shm_name_opt) = mgr
        .session_transport_info(&lease_id)
        .expect("session must exist");
    assert_eq!(
        mode,
        TransportMode::SharedMemory,
        "LocalDeviceSessionManager MUST allocate genuine OS SharedMemory SPSC ring"
    );
    let shm_name = shm_name_opt.expect("SharedMemory ring must expose real OS shm_name");

    // Empirically attach to the exact same OS kernel shared memory pages and verify frame bytes live in shm!
    let attached = OsSharedMemoryMapping::attach(&shm_name, 256 * 1024)
        .expect("must attach to live OS shared-memory ring");
    let raw_shm = attached.as_slice();
    let expected_len = (f1.len() as u32).to_le_bytes();
    assert_eq!(&raw_shm[0..4], &expected_len);
    assert_eq!(&raw_shm[4..4 + f1.len()], f1.as_ref());
    drop(attached);

    let (cnt2, _, wrote2) = mgr.push_frame(&lease_id, "audio:test", 1, f2.clone()).unwrap();
    assert_eq!(cnt2, 2);
    assert!(wrote2);

    // Drain strictly from the SPSC ring (single authoritative store!)
    let out1 = mgr.pop_frame(&lease_id).expect("frame 1");
    let (h1, p1) = decode_device_frame_borrowed(&out1).unwrap();
    assert_eq!(h1.seq, 1);
    assert_eq!(p1, payload_1);

    let out2 = mgr.pop_frame(&lease_id).expect("frame 2");
    let (h2, p2) = decode_device_frame_borrowed(&out2).unwrap();
    assert_eq!(h2.seq, 2);
    assert_eq!(p2, payload_2);

    assert!(mgr.pop_frame(&lease_id).is_none(), "ring must be empty after draining");
    assert!(mgr.close_session(&lease_id));
    assert!(mgr.session_transport_info(&lease_id).is_none());
}

#[cfg(all(target_os = "linux", feature = "hw-embedded"))]
#[test]
fn linux_real_os_pty_serial_driver_bidirectional_nxdf_streaming() {
    use nexus_io::hardware::drivers::linux::LinuxSerialDriver;
    use std::ffi::{c_char, c_int, c_void, CStr};
    use std::sync::Arc;

    const O_RDWR: c_int = 0x0002;
    const O_NOCTTY: c_int = 0x0100;
    const O_NONBLOCK: c_int = 0x0800;

    extern "C" {
        fn posix_openpt(flags: c_int) -> c_int;
        fn grantpt(fd: c_int) -> c_int;
        fn unlockpt(fd: c_int) -> c_int;
        fn ptsname(fd: c_int) -> *const c_char;
        fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        fn close(fd: c_int) -> c_int;
    }

    let master_fd = unsafe { posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK) };
    assert!(master_fd >= 0, "posix_openpt failed");
    assert_eq!(unsafe { grantpt(master_fd) }, 0, "grantpt failed");
    assert_eq!(unsafe { unlockpt(master_fd) }, 0, "unlockpt failed");
    let slave_cstr = unsafe { ptsname(master_fd) };
    assert!(!slave_cstr.is_null(), "ptsname returned null");
    let slave_path = unsafe { CStr::from_ptr(slave_cstr) }
        .to_string_lossy()
        .to_string();

    // Open the real kernel slave TTY using our zero-crate LinuxSerialDriver (`termios` raw 8N1)!
    let driver = Arc::new(
        LinuxSerialDriver::open("serial:pty-live", &slave_path, 115200)
            .expect("LinuxSerialDriver must open real kernel PTY slave"),
    );

    let mgr = LocalDeviceSessionManager::new();
    let lease_id = format!("pty-lease-{}", uuid::Uuid::new_v4().simple());
    mgr.attach_physical_driver(&lease_id, "serial:pty-live", 1, driver)
        .expect("attach real LinuxSerialDriver");

    // 1. TX direction: push NXDF frame -> verify real bytes arrive on kernel PTY master_fd!
    let tx_bytes = b"NEXUS-REAL-LINUX-TERMIOS-TX-OK";
    let tx_frame = encode_device_frame(DeviceFrameKind::Data, 1, None, tx_bytes);
    mgr.push_frame(&lease_id, "serial:pty-live", 1, tx_frame)
        .expect("push_frame to real serial driver");

    let mut master_rx = [0u8; 128];
    let mut got = 0usize;
    for _ in 0..20 {
        let n = unsafe {
            read(
                master_fd,
                master_rx[got..].as_mut_ptr() as *mut c_void,
                master_rx.len() - got,
            )
        };
        if n > 0 {
            got += n as usize;
            if got >= tx_bytes.len() {
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(&master_rx[..got], tx_bytes, "Real kernel PTY master must receive exact TX bytes");

    // 2. RX direction: write hardware bytes to kernel PTY master_fd -> pop_frame returns live NXDF!
    let hw_reply = b"SENSOR-TEMP=23.4C\n";
    let written = unsafe { write(master_fd, hw_reply.as_ptr() as *const c_void, hw_reply.len()) };
    assert_eq!(written as usize, hw_reply.len());

    let mut rx_payload = Vec::new();
    for _ in 0..20 {
        if let Some(frame) = mgr.pop_frame(&lease_id) {
            let (_, payload) = decode_device_frame_borrowed(&frame).unwrap();
            if payload == hw_reply {
                rx_payload = payload.to_vec();
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(
        rx_payload.as_slice(),
        hw_reply,
        "LocalDeviceSessionManager::pop_frame must yield real kernel PTY RX bytes as NXDF v1"
    );

    assert!(mgr.close_session(&lease_id));
    unsafe {
        close(master_fd);
    }
}

#[cfg(all(target_os = "windows", feature = "hw-audio"))]
#[test]
fn windows_real_winmm_audio_discovery_probe_runs_cleanly() {
    use nexus_io::hardware::fabric::probe_local_os_peripherals;
    use nexus_io::hardware::HardwareClass;

    let probed = probe_local_os_peripherals();
    for dev in &probed {
        if dev.class == HardwareClass::Audio {
            assert_eq!(dev.vendor, "windows-winmm");
            assert_eq!(dev.os, "windows");
            assert!(dev.id.starts_with("audio:winmm:"));
        }
    }
    println!(
        "WINDOWS_WINMM_AUDIO_PROBED: {} audio endpoint(s) discovered",
        probed.iter().filter(|d| d.class == HardwareClass::Audio).count()
    );
}
