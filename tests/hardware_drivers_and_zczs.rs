//! Stage 1 Empirical E2E Verification:
//! 1. True TWO-PROCESS OS kernel `SharedMemory` SPSC ring synchronization:
//!    - Spawns a real independent OS child process (`std::process::Command`) that attaches via
//!      `SpscRingBuffer::attach_shared` to TWO OS shared-memory rings (parent->child & child->parent),
//!      consumes frames published by the parent via zero-copy `with_next_frame` (including wrap-around!),
//!      and publishes echoed frames back via the in-shm `ShmRingHeader` atomic cursors!
//! 2. Explicit TX/RX SPSC separation, observable deterministic backpressure (no producer-side
//!    consumer reads), and non-retried partial physical write error semantics.
//! 3. Real Linux kernel PTY Serial driver (`LinuxSerialDriver` + `termios`) live bidirectional
//!    `NXDF` v1 I/O on Linux WSL2.
//! 4. Real Windows WinMM physical audio endpoint discovery under `hw-audio` on Windows.

use nexus_io::arena::{NexusSharedArena, SpscRingBuffer, TransportMode};
use nexus_io::hardware::drivers::PhysicalDeviceSession;
use nexus_io::hardware::fabric::{
    decode_device_frame_borrowed, encode_device_frame, DeviceFrameKind, LocalDeviceSessionManager,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Helper child-process test entry point (no-op unless `NEXUS_SHM_CHILD_TX` & `NEXUS_SHM_CHILD_RX` are set).
#[test]
fn zczs_cross_process_shm_ring_child_worker() {
    let Ok(tx_name) = std::env::var("NEXUS_SHM_CHILD_TX") else {
        return;
    };
    let Ok(rx_name) = std::env::var("NEXUS_SHM_CHILD_RX") else {
        return;
    };
    let cap: usize = std::env::var("NEXUS_SHM_CHILD_CAP")
        .unwrap()
        .parse()
        .unwrap();
    let expected_frames: usize = std::env::var("NEXUS_SHM_CHILD_COUNT")
        .unwrap()
        .parse()
        .unwrap();

    // Independent OS process attaches strictly via `attach_shared` (validates ShmRingHeader!)
    let parent_to_child =
        SpscRingBuffer::attach_shared(&tx_name, cap).expect("child attach parent->child shm ring");
    let child_to_parent =
        SpscRingBuffer::attach_shared(&rx_name, cap).expect("child attach child->parent shm ring");

    let mut processed = 0usize;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while processed < expected_frames {
        assert!(
            std::time::Instant::now() < deadline,
            "child timed out after {}/{} frames",
            processed,
            expected_frames
        );
        // Zero-copy borrowed consumption (`with_next_frame`) across wraparound!
        let maybe_echo = parent_to_child
            .with_next_frame(|seg1, seg2| {
                let mut reply = Vec::with_capacity(seg1.len() + seg2.len() + 5);
                reply.extend_from_slice(b"ECHO:");
                reply.extend_from_slice(seg1);
                reply.extend_from_slice(seg2);
                reply
            })
            .expect("child with_next_frame");
        if let Some(reply) = maybe_echo {
            loop {
                match child_to_parent.write_framed_atomic(&reply) {
                    Ok(_) => break,
                    Err(nexus_io::arena::ArenaError::BufferFull) => {
                        std::thread::yield_now();
                    }
                    Err(e) => panic!("child write_framed_atomic failed: {:?}", e),
                }
            }
            processed += 1;
        } else {
            std::thread::yield_now();
        }
    }
}

#[test]
fn zczs_two_independent_os_processes_spsc_shared_memory_ring() {
    let arena = NexusSharedArena::new();
    let owner = format!("two-proc-{}", uuid::Uuid::new_v4().simple());
    // Intentionally small 256-byte ring so 32 frames force multiple circular wraparounds!
    let cap = 256usize;
    let frame_count = 32usize;

    let p2c_desc = arena
        .alloc_ring(&owner, "p2c", cap, TransportMode::SharedMemory)
        .expect("alloc parent->child OS SharedMemory ring");
    let c2p_desc = arena
        .alloc_ring(&owner, "c2p", cap, TransportMode::SharedMemory)
        .expect("alloc child->parent OS SharedMemory ring");

    let p2c_name = p2c_desc.shm_name.clone().expect("p2c shm_name");
    let c2p_name = c2p_desc.shm_name.clone().expect("c2p shm_name");
    let p2c_ring = arena.get_ring(p2c_desc.handle, Some(&owner)).unwrap();
    let c2p_ring = arena.get_ring(c2p_desc.handle, Some(&owner)).unwrap();

    // Spawn a REAL independent OS child process running this exact test binary!
    let exe = std::env::current_exe().expect("current test exe");
    let mut child = std::process::Command::new(exe)
        .args(["--exact", "zczs_cross_process_shm_ring_child_worker", "--nocapture"])
        .env("NEXUS_SHM_CHILD_TX", &p2c_name)
        .env("NEXUS_SHM_CHILD_RX", &c2p_name)
        .env("NEXUS_SHM_CHILD_CAP", cap.to_string())
        .env("NEXUS_SHM_CHILD_COUNT", frame_count.to_string())
        .spawn()
        .expect("spawn independent OS child process");

    let mut received = 0usize;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    for seq in 0..frame_count {
        let msg = format!("CROSS-PROC-SHM-FRAME-{:03}-WRAPAROUND", seq);
        loop {
            assert!(
                std::time::Instant::now() < deadline,
                "parent timed out writing seq {}",
                seq
            );
            match p2c_ring.write_framed_atomic(msg.as_bytes()) {
                Ok(_) => break,
                Err(nexus_io::arena::ArenaError::BufferFull) => {
                    // Drain any echoed replies concurrently so small 256B rings never deadlock
                    if let Ok(Some(echo_ok)) = c2p_ring.with_next_frame(|s1, s2| {
                        let mut full = Vec::with_capacity(s1.len() + s2.len());
                        full.extend_from_slice(s1);
                        full.extend_from_slice(s2);
                        let expected =
                            format!("ECHO:CROSS-PROC-SHM-FRAME-{:03}-WRAPAROUND", received);
                        assert_eq!(full.as_slice(), expected.as_bytes());
                        true
                    }) {
                        if echo_ok {
                            received += 1;
                        }
                    }
                    std::thread::yield_now();
                }
                Err(e) => panic!("parent write_framed_atomic failed: {:?}", e),
            }
        }
    }

    while received < frame_count {
        assert!(
            std::time::Instant::now() < deadline,
            "parent timed out draining replies ({}/{})",
            received,
            frame_count
        );
        if let Ok(Some(true)) = c2p_ring.with_next_frame(|s1, s2| {
            let mut full = Vec::with_capacity(s1.len() + s2.len());
            full.extend_from_slice(s1);
            full.extend_from_slice(s2);
            let expected = format!("ECHO:CROSS-PROC-SHM-FRAME-{:03}-WRAPAROUND", received);
            assert_eq!(full.as_slice(), expected.as_bytes());
            true
        }) {
            received += 1;
        } else {
            std::thread::yield_now();
        }
    }

    let status = child.wait().expect("wait on child OS process");
    assert!(status.success(), "child OS process failed: {:?}", status);
    assert_eq!(arena.revoke_owner(&owner), 2);
}

struct PartialWriteTestDriver {
    writes_attempted: Arc<AtomicUsize>,
    max_write_bytes: usize,
}

impl PhysicalDeviceSession for PartialWriteTestDriver {
    fn device_id(&self) -> &str {
        "partial-test-dev"
    }
    fn driver_name(&self) -> &'static str {
        "partial-write-test"
    }
    fn write_frame(&self, _kind: DeviceFrameKind, payload: &[u8]) -> Result<usize, String> {
        self.writes_attempted.fetch_add(1, Ordering::AcqRel);
        Ok(payload.len().min(self.max_write_bytes))
    }
    fn read_frame(&self, _dst: &mut [u8]) -> Result<usize, String> {
        Ok(0)
    }
    fn close(&self) {}
}

#[test]
fn device_session_explicit_backpressure_and_no_blind_partial_write_retry() {
    let mgr = LocalDeviceSessionManager::new();
    let lease_id = format!("bp-lease-{}", uuid::Uuid::new_v4().simple());

    // Allocate a tiny 128-byte ring to verify observable deterministic backpressure!
    mgr.ensure_session_with_capacity(&lease_id, "dev:bp", 1, 128)
        .unwrap();
    let (tx_mode, tx_shm) = mgr.session_transport_info(&lease_id).unwrap();
    let (rx_mode, rx_shm) = mgr.session_rx_transport_info(&lease_id).unwrap();
    assert_eq!(tx_mode, TransportMode::SharedMemory);
    assert_eq!(rx_mode, TransportMode::SharedMemory);
    assert!(tx_shm.is_some() && rx_shm.is_some());
    assert_ne!(tx_shm, rx_shm, "TX and RX rings must be distinct OS shared-memory segments");

    // Frame size = 32B NXDF header + 32B payload = 64B (+ 4B length prefix = 68B) -> 1 fits, 2nd backpressures!
    let f1 = encode_device_frame(DeviceFrameKind::Data, 1, None, &[0xAA; 32]);
    let f2 = encode_device_frame(DeviceFrameKind::Data, 2, None, &[0xBB; 32]);

    assert!(mgr.push_frame(&lease_id, "dev:bp", 1, f1).is_ok());
    let bp_err = mgr
        .push_frame(&lease_id, "dev:bp", 1, f2.clone())
        .expect_err("2nd frame MUST return deterministic backpressure error, never evicting via producer!");
    assert!(bp_err.contains("backpressure"), "unexpected error: {}", bp_err);
    assert_eq!(mgr.session_backpressure_rejects(&lease_id), 1);

    // Zero-copy consumer (`with_next_frame`) drains frame 1 -> now frame 2 fits!
    let seq1 = mgr
        .with_next_frame(&lease_id, |s1, s2| {
            assert!(s2.is_empty());
            let (h, p) = decode_device_frame_borrowed(s1).unwrap();
            assert_eq!(p, &[0xAA; 32]);
            h.seq
        })
        .expect("frame 1 must still be intact (not evicted by producer!)");
    assert_eq!(seq1, 1);
    assert!(mgr.push_frame(&lease_id, "dev:bp", 1, f2).is_ok());
    assert!(mgr.close_session(&lease_id));

    // Partial physical write MUST fail explicitly after 1 attempt (never blindly retrying!)
    let partial_lease = format!("partial-lease-{}", uuid::Uuid::new_v4().simple());
    let attempts = Arc::new(AtomicUsize::new(0));
    mgr.attach_physical_driver(
        &partial_lease,
        "partial-test-dev",
        1,
        Arc::new(PartialWriteTestDriver {
            writes_attempted: attempts.clone(),
            max_write_bytes: 4,
        }),
    )
    .unwrap();
    let f_big = encode_device_frame(DeviceFrameKind::Data, 1, None, &[0x55; 16]);
    let err = mgr
        .push_frame(&partial_lease, "partial-test-dev", 1, f_big)
        .expect_err("partial write must return explicit error");
    assert!(err.contains("Partial physical write") && err.contains("4/16"));
    assert_eq!(
        attempts.load(Ordering::Acquire),
        1,
        "partial write MUST NOT be blindly retried"
    );
    assert!(mgr.close_session(&partial_lease));
}

struct FullFlowTestDriver {
    writes_completed: Arc<AtomicUsize>,
    bytes_written: Arc<AtomicUsize>,
    reads_attempted: Arc<AtomicUsize>,
    rx_chunk: Vec<u8>,
}

impl PhysicalDeviceSession for FullFlowTestDriver {
    fn device_id(&self) -> &str {
        "flow-test-dev"
    }
    fn driver_name(&self) -> &'static str {
        "flow-test"
    }
    fn write_frame(&self, _kind: DeviceFrameKind, payload: &[u8]) -> Result<usize, String> {
        self.writes_completed.fetch_add(1, Ordering::AcqRel);
        self.bytes_written.fetch_add(payload.len(), Ordering::AcqRel);
        Ok(payload.len())
    }
    fn read_frame(&self, dst: &mut [u8]) -> Result<usize, String> {
        self.reads_attempted.fetch_add(1, Ordering::AcqRel);
        let n = self.rx_chunk.len().min(dst.len());
        dst[..n].copy_from_slice(&self.rx_chunk[..n]);
        Ok(n)
    }
    fn close(&self) {}
}

#[test]
fn atomic_shm_crash_recovery_zero_drop_rx_backpressure_and_sustained_tx_flush() {
    // 1. Single-atomic crash recovery: simulated crashed PID 999999 blocks writes until recovered ONLY with matching PID!
    let arena = NexusSharedArena::new();
    let owner = format!("crash-rec-{}", uuid::Uuid::new_v4().simple());
    let desc = arena
        .alloc_ring(&owner, "crash-ring", 256, TransportMode::SharedMemory)
        .unwrap();
    let ring = arena.get_ring(desc.handle, Some(&owner)).unwrap();
    assert!(ring.try_lock_producer_as_pid(999_999));
    assert_eq!(ring.side_owner_pids(), (999_999, 0));
    assert_eq!(
        ring.write_framed_atomic(b"blocked").err(),
        Some(nexus_io::arena::ArenaError::Busy)
    );
    // Wrong PID MUST NOT steal the lock
    assert!(!ring.recover_crashed_producer(123_456));
    assert_eq!(ring.side_owner_pids(), (999_999, 0));
    // Exact dead PID recovers atomically in one CAS
    assert!(ring.recover_crashed_producer(999_999));
    assert_eq!(ring.side_owner_pids(), (0, 0));
    assert!(ring.write_framed_atomic(b"recovered-ok").is_ok());
    assert_eq!(arena.revoke_owner(&owner), 1);

    // 2. Sustained TX streaming (> 2x tx_ring capacity) through attached driver NEVER fills tx_ring,
    //    AND RX backpressure NEVER calls `drv.read_frame()` when rx_ring has no room (0 dropped bytes)!
    let mgr = LocalDeviceSessionManager::new();
    let lease_id = format!("flow-lease-{}", uuid::Uuid::new_v4().simple());
    mgr.ensure_session_with_capacity(&lease_id, "flow-test-dev", 1, 128)
        .unwrap();
    let writes_done = Arc::new(AtomicUsize::new(0));
    let bytes_done = Arc::new(AtomicUsize::new(0));
    let reads_done = Arc::new(AtomicUsize::new(0));
    mgr.attach_physical_driver(
        &lease_id,
        "flow-test-dev",
        1,
        Arc::new(FullFlowTestDriver {
            writes_completed: writes_done.clone(),
            bytes_written: bytes_done.clone(),
            reads_attempted: reads_done.clone(),
            rx_chunk: vec![0x7E; 64],
        }),
    )
    .unwrap();

    // Push 10 x 64B frames (640B > 5x 128B tx_ring capacity) -> explicit physical driver consumer drains every frame!
    for seq in 1..=10u64 {
        let f = encode_device_frame(DeviceFrameKind::Data, seq, None, &[seq as u8; 32]);
        mgr.push_frame(&lease_id, "flow-test-dev", 1, f)
            .expect("sustained TX through attached driver must drain tx_ring continuously");
    }
    assert_eq!(writes_done.load(Ordering::Acquire), 10);
    assert_eq!(bytes_done.load(Ordering::Acquire), 320);

    // Fill 128B rx_ring with 1 read (36B overhead + 64B payload = 100B -> only 28B free <= 36B overhead!)
    let n1 = mgr.poll_driver_rx(&lease_id).unwrap();
    assert_eq!(n1, 64);
    assert_eq!(reads_done.load(Ordering::Acquire), 1);

    // Second poll_driver_rx MUST return backpressure WITHOUT invoking drv.read_frame() (reads_done stays 1!)
    let rx_bp = mgr
        .poll_driver_rx(&lease_id)
        .expect_err("full rx_ring must return backpressure");
    assert!(rx_bp.contains("RX ring full") && rx_bp.contains("not read"));
    assert_eq!(
        reads_done.load(Ordering::Acquire),
        1,
        "drv.read_frame MUST NOT be called when rx_ring cannot hold a frame (zero dropped device bytes)"
    );

    // Draining rx_ring via pop_frame frees capacity so next poll succeeds cleanly
    let rx_frame = mgr.pop_frame(&lease_id).expect("rx frame 1 intact");
    let (_, rx_payload) = decode_device_frame_borrowed(&rx_frame).unwrap();
    assert_eq!(rx_payload, &[0x7E; 64]);
    let n2 = mgr.poll_driver_rx(&lease_id).unwrap();
    assert_eq!(n2, 64);
    assert_eq!(reads_done.load(Ordering::Acquire), 2);
    assert!(mgr.close_session(&lease_id));
}

#[cfg(all(target_os = "linux", feature = "hw-embedded"))]
#[test]
fn linux_real_os_pty_serial_driver_bidirectional_nxdf_streaming() {
    use nexus_io::hardware::drivers::linux::LinuxSerialDriver;
    use std::ffi::{c_char, c_int, c_void, CStr};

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

    // 2. RX direction: write hardware bytes to kernel PTY master_fd -> pop_frame drains strictly RX ring!
    let hw_reply = b"SENSOR-TEMP=23.4C\n";
    let written = unsafe { write(master_fd, hw_reply.as_ptr() as *const c_void, hw_reply.len()) };
    assert_eq!(written as usize, hw_reply.len());

    let mut rx_payload = Vec::new();
    for _ in 0..20 {
        if let Some(frame) = mgr.pop_frame(&lease_id) {
            let (_, payload) = decode_device_frame_borrowed(&frame).unwrap();
            assert_eq!(payload, hw_reply, "RX ring must NEVER mix with TX ring!");
            rx_payload = payload.to_vec();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(rx_payload.as_slice(), hw_reply);

    assert!(mgr.close_session(&lease_id));
    unsafe {
        close(master_fd);
    }

    // Verify strict termios error propagation: opening a regular file MUST fail `tcgetattr` (ENOTTY)!
    let tmp_file = std::env::temp_dir().join(format!(
        "nexus-not-a-tty-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::write(&tmp_file, b"not a tty").unwrap();
    let err = LinuxSerialDriver::open("serial:bad", tmp_file.to_str().unwrap(), 115200)
        .err()
        .expect("opening a regular file MUST fail strict tcgetattr validation");
    assert!(err.contains("tcgetattr"), "unexpected error: {}", err);
    let _ = std::fs::remove_file(&tmp_file);
}

#[cfg(all(target_os = "windows", feature = "hw-audio"))]
#[test]
fn windows_real_winmm_audio_discovery_and_safe_playback_lifecycle() {
    use nexus_io::hardware::drivers::windows_audio::WindowsWaveOutDriver;
    use nexus_io::hardware::fabric::probe_local_os_peripherals;
    use nexus_io::hardware::HardwareClass;

    let probed = probe_local_os_peripherals();
    let mut playback_count = 0usize;
    for dev in &probed {
        if dev.class == HardwareClass::Audio {
            assert_eq!(dev.vendor, "windows-winmm");
            assert_eq!(dev.os, "windows");
            assert!(dev.id.starts_with("audio:winmm:"));
            if dev.id.starts_with("audio:winmm:out:") {
                playback_count += 1;
            }
        }
    }
    println!(
        "WINDOWS_WINMM_AUDIO_PROBED: {} audio endpoint(s) ({} playback)",
        probed.iter().filter(|d| d.class == HardwareClass::Audio).count(),
        playback_count
    );

    // If a real Windows playback endpoint is present, exercise real owned-buffer WinMM playback & reclamation!
    if playback_count > 0 {
        let drv = WindowsWaveOutDriver::open("audio:winmm:out:0", 0, 44100, 2, 16)
            .expect("open real Windows WinMM playback device 0");
        // 10ms of 44.1kHz stereo 16-bit PCM silence (441 frames * 4 bytes = 1764 bytes)
        let silence = vec![0u8; 441 * 4];
        let written = drv.write_frame(DeviceFrameKind::Data, &silence).unwrap();
        assert_eq!(written, silence.len());
        // Wait for async hardware completion and verify safe reclamation via WHDR_DONE!
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while drv.in_flight_count() > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            drv.in_flight_count(),
            0,
            "submitted WinMM buffer must reclaim cleanly after WHDR_DONE"
        );
        drv.close();
        println!("WINDOWS_WINMM_PLAYBACK_OK: submitted 1764B PCM silence & reclaimed cleanly");
    }
}
