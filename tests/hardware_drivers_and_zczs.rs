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

use nexus_io::arena::{
    ArenaError, FrameConsumeDecision, NexusSharedArena, OsSharedMemoryMapping, ShmRingHeader,
    SpscRingBuffer, TransportMode, SHM_RING_HEADER_SIZE, SHM_RING_MAGIC, SHM_RING_VERSION,
};
use nexus_io::hardware::drivers::{DriverWriteError, PhysicalDeviceSession};
use nexus_io::hardware::fabric::{
    decode_device_frame_borrowed, decode_device_frame_segmented, encode_device_frame,
    DeviceFrameKind, LocalDeviceSessionManager, TxFailureKind,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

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
    fn write_frame(
        &self,
        _kind: DeviceFrameKind,
        payload: &[u8],
    ) -> Result<usize, DriverWriteError> {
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
    fn supports_vectored_write(&self) -> bool {
        true
    }
    fn write_frame(
        &self,
        _kind: DeviceFrameKind,
        payload: &[u8],
    ) -> Result<usize, DriverWriteError> {
        self.writes_completed.fetch_add(1, Ordering::AcqRel);
        self.bytes_written.fetch_add(payload.len(), Ordering::AcqRel);
        Ok(payload.len())
    }
    fn write_frame_vectored(
        &self,
        _kind: DeviceFrameKind,
        seg1: &[u8],
        seg2: &[u8],
    ) -> Result<usize, DriverWriteError> {
        let total = seg1.len() + seg2.len();
        self.writes_completed.fetch_add(1, Ordering::AcqRel);
        self.bytes_written.fetch_add(total, Ordering::AcqRel);
        Ok(total)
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

// =============================================================================
// Focused Regression Suite: SHM ABI v2, Transactional TX Retention & Fencing,
// Zero-Allocation Segmented NXDF Decode, and Vectored Wraparound Writes
// =============================================================================

#[test]
fn shm_attach_shared_rejects_legacy_v1_mapping() {
    assert_eq!(SHM_RING_VERSION, 2, "SHM_RING_VERSION must be bumped to 2");

    // 1. Construct a REAL OS shared-memory mapping carrying a valid header except legacy version = 1
    let cap = 256usize;
    let total_len = SHM_RING_HEADER_SIZE + cap;
    let tag = format!("v1_reject_{}_{}", std::process::id(), uuid::Uuid::new_v4().simple());
    let mut legacy_mapping =
        OsSharedMemoryMapping::create(&tag, total_len).expect("create real OS shm mapping");
    {
        let ptr = legacy_mapping.as_mut_slice().as_mut_ptr();
        assert_eq!(
            (ptr as usize) % std::mem::align_of::<ShmRingHeader>(),
            0,
            "OS shm mapping must be 64-byte aligned"
        );
        // SAFETY: We hold exclusive ownership of this newly created OS shm mapping.
        let hdr = unsafe { &mut *(ptr as *mut ShmRingHeader) };
        hdr.magic = SHM_RING_MAGIC;
        hdr.version = 1; // Legacy ABI v1!
        hdr.header_size = SHM_RING_HEADER_SIZE as u32;
        hdr.data_capacity = cap as u64;
        hdr.data_mask = (cap - 1) as u64;
        hdr.creator_pid = std::process::id().max(1);
        hdr.reserved_0 = 0;
        hdr.lifecycle_gate.store(0, Ordering::Relaxed);
        hdr.write_pos.store(0, Ordering::Relaxed);
        hdr.producer_owner_pid.store(0, Ordering::Relaxed);
        hdr.read_pos.store(0, Ordering::Relaxed);
        hdr.consumer_owner_pid.store(0, Ordering::Relaxed);
        hdr.init_state.store(1 /* SHM_INIT_READY */, Ordering::Release);
    }

    // Exercise the REAL `SpscRingBuffer::attach_shared()` OS attach + validation path!
    let err = SpscRingBuffer::attach_shared(legacy_mapping.name(), cap)
        .err()
        .expect("attach_shared MUST reject legacy v1 shared-memory mapping");
    assert_eq!(
        err,
        ArenaError::IncompatibleVersion {
            expected: 2,
            found: 1,
        }
    );

    // 2. Contrast: a current v2 ring attaches cleanly through the exact same path
    let arena = NexusSharedArena::new();
    let owner = format!("v2-ok-{}", uuid::Uuid::new_v4().simple());
    let desc = arena
        .alloc_ring(&owner, "v2-ring", cap, TransportMode::SharedMemory)
        .unwrap();
    let v2_peer = SpscRingBuffer::attach_shared(desc.shm_name.as_deref().unwrap(), cap)
        .expect("v2 mapping must attach cleanly");
    drop(v2_peer);
    assert_eq!(arena.revoke_owner(&owner), 1);
}

#[test]
fn shm_try_with_next_frame_retain_preserves_cursor_and_commit_advances() {
    let arena = NexusSharedArena::new();
    let owner = format!("try-consume-{}", uuid::Uuid::new_v4().simple());
    let desc = arena
        .alloc_ring(&owner, "txn-ring", 256, TransportMode::SharedMemory)
        .unwrap();
    let ring = arena.get_ring(desc.handle, Some(&owner)).unwrap();

    let f1 = encode_device_frame(DeviceFrameKind::Data, 101, None, b"FRAME-ONE");
    let f2 = encode_device_frame(DeviceFrameKind::Data, 102, None, b"FRAME-TWO");
    ring.write_framed_atomic(&f1).unwrap();
    ring.write_framed_atomic(&f2).unwrap();
    let initial_avail = ring.available_read();

    // Retain twice: read_pos MUST NOT advance and exact seq 101 stays at head!
    for _ in 0..2 {
        let seen = ring
            .try_with_next_frame(|s1, s2| {
                let (h, p1, p2) = decode_device_frame_segmented(s1, s2).unwrap();
                assert!(p2.is_empty());
                assert_eq!(p1, b"FRAME-ONE");
                FrameConsumeDecision::Retain(h.seq)
            })
            .unwrap();
        assert_eq!(seen, Some(101));
        assert_eq!(
            ring.available_read(),
            initial_avail,
            "Retain MUST leave read_pos completely unchanged"
        );
    }

    // Commit frame 101 -> advances read_pos so next frame is 102
    let committed_1 = ring
        .try_with_next_frame(|s1, s2| {
            let (h, p1, p2) = decode_device_frame_segmented(s1, s2).unwrap();
            assert!(p2.is_empty());
            assert_eq!(p1, b"FRAME-ONE");
            FrameConsumeDecision::Commit(h.seq)
        })
        .unwrap();
    assert_eq!(committed_1, Some(101));
    assert!(ring.available_read() < initial_avail);

    // Commit frame 102 -> ring becomes empty
    let committed_2 = ring
        .try_with_next_frame(|s1, s2| {
            let (h, p1, p2) = decode_device_frame_segmented(s1, s2).unwrap();
            assert!(p2.is_empty());
            assert_eq!(p1, b"FRAME-TWO");
            FrameConsumeDecision::Commit(h.seq)
        })
        .unwrap();
    assert_eq!(committed_2, Some(102));
    assert_eq!(ring.available_read(), 0);
    assert_eq!(
        ring.try_with_next_frame(|_, _| FrameConsumeDecision::Commit(()))
            .unwrap(),
        None
    );
    assert_eq!(arena.revoke_owner(&owner), 1);
}

#[derive(Clone)]
enum ScriptedWriteMode {
    Full,
    ZeroProgress,
    WouldBlock,
    PreWrite,
    Partial(usize),
    Ambiguous,
}

struct ScriptedVectoredDriver {
    vectored: bool,
    mode: Arc<Mutex<ScriptedWriteMode>>,
    attempts: Arc<AtomicUsize>,
    delivered_chunks: Arc<Mutex<Vec<(usize, usize, Vec<u8>)>>>,
}

impl PhysicalDeviceSession for ScriptedVectoredDriver {
    fn device_id(&self) -> &str {
        "scripted-dev"
    }
    fn driver_name(&self) -> &'static str {
        if self.vectored {
            "scripted-vectored"
        } else {
            "scripted-contiguous-only"
        }
    }
    fn supports_vectored_write(&self) -> bool {
        self.vectored
    }
    fn write_frame(
        &self,
        _kind: DeviceFrameKind,
        payload: &[u8],
    ) -> Result<usize, DriverWriteError> {
        self.attempts.fetch_add(1, Ordering::AcqRel);
        let mode = self.mode.lock().unwrap().clone();
        match mode {
            ScriptedWriteMode::Full => {
                self.delivered_chunks
                    .lock()
                    .unwrap()
                    .push((payload.len(), 0, payload.to_vec()));
                Ok(payload.len())
            }
            ScriptedWriteMode::ZeroProgress => Ok(0),
            ScriptedWriteMode::WouldBlock => {
                Err(DriverWriteError::WouldBlock("device EAGAIN".into()))
            }
            ScriptedWriteMode::PreWrite => {
                Err(DriverWriteError::PreWrite("pre-flight validation rejected".into()))
            }
            ScriptedWriteMode::Partial(limit) => {
                let n = payload.len().min(limit);
                self.delivered_chunks
                    .lock()
                    .unwrap()
                    .push((n, 0, payload[..n].to_vec()));
                Ok(n)
            }
            ScriptedWriteMode::Ambiguous => {
                Err(DriverWriteError::Ambiguous("kernel EIO during bus transfer".into()))
            }
        }
    }
    fn write_frame_vectored(
        &self,
        kind: DeviceFrameKind,
        seg1: &[u8],
        seg2: &[u8],
    ) -> Result<usize, DriverWriteError> {
        if !self.vectored {
            // Exercise exact trait default contiguous-only contract (no hidden allocation!)
            if seg2.is_empty() {
                return self.write_frame(kind, seg1);
            }
            if seg1.is_empty() {
                return self.write_frame(kind, seg2);
            }
            return Err(DriverWriteError::PreWrite(format!(
                "Driver '{}' ({}) requires contiguous payload ({} + {} bytes span ring wraparound; no hidden allocation fallback)",
                self.driver_name(),
                self.device_id(),
                seg1.len(),
                seg2.len()
            )));
        }
        self.attempts.fetch_add(1, Ordering::AcqRel);
        let mode = self.mode.lock().unwrap().clone();
        let total = seg1.len() + seg2.len();
        match mode {
            ScriptedWriteMode::Full => {
                let mut combined = Vec::with_capacity(total);
                combined.extend_from_slice(seg1);
                combined.extend_from_slice(seg2);
                self.delivered_chunks
                    .lock()
                    .unwrap()
                    .push((seg1.len(), seg2.len(), combined));
                Ok(total)
            }
            ScriptedWriteMode::ZeroProgress => Ok(0),
            ScriptedWriteMode::WouldBlock => {
                Err(DriverWriteError::WouldBlock("vectored EAGAIN".into()))
            }
            ScriptedWriteMode::PreWrite => {
                Err(DriverWriteError::PreWrite("vectored pre-write rejected".into()))
            }
            ScriptedWriteMode::Partial(limit) => {
                // Preserve exact partial-write semantics across BOTH segments:
                // - If `limit <= seg1.len()`, seg2 is never touched.
                // - If `limit > seg1.len()`, all of seg1 + `(limit - seg1.len())` of seg2 are written.
                let n1 = seg1.len().min(limit);
                let n2 = if limit > seg1.len() {
                    seg2.len().min(limit - seg1.len())
                } else {
                    0
                };
                let mut written = Vec::with_capacity(n1 + n2);
                written.extend_from_slice(&seg1[..n1]);
                if n2 > 0 {
                    written.extend_from_slice(&seg2[..n2]);
                }
                self.delivered_chunks
                    .lock()
                    .unwrap()
                    .push((n1, n2, written));
                Ok(n1 + n2)
            }
            ScriptedWriteMode::Ambiguous => Err(DriverWriteError::Ambiguous(
                "vectored writev EIO (unknown bytes delivered)".into(),
            )),
        }
    }
    fn read_frame(&self, _dst: &mut [u8]) -> Result<usize, String> {
        Ok(0)
    }
    fn close(&self) {}
}

#[test]
fn tx_zero_progress_wouldblock_and_prewrite_retain_frame_without_fencing() {
    let mgr = LocalDeviceSessionManager::new();
    let lease_id = format!("retain-nonfenced-{}", uuid::Uuid::new_v4().simple());
    let mode = Arc::new(Mutex::new(ScriptedWriteMode::ZeroProgress));
    let attempts = Arc::new(AtomicUsize::new(0));
    let delivered = Arc::new(Mutex::new(Vec::new()));

    mgr.attach_physical_driver(
        &lease_id,
        "scripted-dev",
        1,
        Arc::new(ScriptedVectoredDriver {
            vectored: true,
            mode: mode.clone(),
            attempts: attempts.clone(),
            delivered_chunks: delivered.clone(),
        }),
    )
    .unwrap();

    for (seq, test_mode, expected_kind, payload) in [
        (10u64, ScriptedWriteMode::ZeroProgress, TxFailureKind::ZeroProgress, b"ZERO-PROG".as_slice()),
        (11u64, ScriptedWriteMode::WouldBlock, TxFailureKind::WouldBlock, b"WOULD-BLK".as_slice()),
        (12u64, ScriptedWriteMode::PreWrite, TxFailureKind::PreWriteError, b"PRE-WRITE".as_slice()),
    ] {
        *mode.lock().unwrap() = test_mode;
        let frame = encode_device_frame(DeviceFrameKind::Data, seq, None, payload);
        let err = mgr
            .push_frame(&lease_id, "scripted-dev", 1, frame)
            .expect_err("non-full outcome must return Err");
        assert!(!err.is_empty());
        assert!(
            !mgr.is_tx_fenced(&lease_id),
            "{:?} must NOT fence TX (guaranteed 0 side-effects)",
            expected_kind
        );
        assert!(
            mgr.tx_pending_bytes(&lease_id) > 0,
            "{:?} must retain frame in tx_ring",
            expected_kind
        );
        let rec = mgr.last_tx_failure(&lease_id).expect("failure record present");
        assert_eq!(rec.seq, seq);
        assert_eq!(rec.kind, expected_kind);
        assert_eq!(rec.requested_bytes, payload.len());
        assert_eq!(rec.written_bytes, 0);
        assert!(rec.retained_in_ring);
        assert!(!rec.tx_fenced);

        // Once driver becomes ready, explicit `retry_retained_tx` delivers the exact retained frame!
        *mode.lock().unwrap() = ScriptedWriteMode::Full;
        let flushed = mgr
            .retry_retained_tx(&lease_id)
            .expect("retry_retained_tx must succeed once device is ready");
        assert_eq!(flushed, payload.len());
        assert_eq!(mgr.tx_pending_bytes(&lease_id), 0);
        assert_eq!(mgr.last_tx_failure(&lease_id), None);
        assert_eq!(delivered.lock().unwrap().last().unwrap().2.as_slice(), payload);
    }

    assert!(mgr.close_session(&lease_id));
}

#[test]
fn tx_partial_write_and_ambiguous_error_retain_fence_and_explicit_discard_clears() {
    let mgr = LocalDeviceSessionManager::new();
    let lease_id = format!("fenced-fault-{}", uuid::Uuid::new_v4().simple());
    let mode = Arc::new(Mutex::new(ScriptedWriteMode::Partial(5)));
    let attempts = Arc::new(AtomicUsize::new(0));
    let delivered = Arc::new(Mutex::new(Vec::new()));

    mgr.attach_physical_driver(
        &lease_id,
        "scripted-dev",
        1,
        Arc::new(ScriptedVectoredDriver {
            vectored: true,
            mode: mode.clone(),
            attempts: attempts.clone(),
            delivered_chunks: delivered.clone(),
        }),
    )
    .unwrap();

    // 1. Partial write (5 / 16 bytes) -> retains exact frame, records failure, fences TX!
    let f42 = encode_device_frame(DeviceFrameKind::Data, 42, None, b"0123456789ABCDEF");
    let err = mgr
        .push_frame(&lease_id, "scripted-dev", 1, f42.clone())
        .expect_err("partial write must fail");
    assert!(err.contains("Partial physical write") && err.contains("5/16"));
    assert!(mgr.is_tx_fenced(&lease_id));
    assert!(mgr.tx_pending_bytes(&lease_id) > 0);
    let rec = mgr.last_tx_failure(&lease_id).unwrap();
    assert_eq!(rec.seq, 42);
    assert_eq!(rec.kind, TxFailureKind::PartialWrite);
    assert_eq!(rec.requested_bytes, 16);
    assert_eq!(rec.written_bytes, 5);
    assert!(rec.retained_in_ring);
    assert!(rec.tx_fenced);
    assert_eq!(attempts.load(Ordering::Acquire), 1);

    // Subsequent push_frame AND retry_retained_tx MUST be fenced (driver NOT called again!)
    let f43 = encode_device_frame(DeviceFrameKind::Data, 43, None, b"NEXT-FRAME");
    let push_blocked = mgr
        .push_frame(&lease_id, "scripted-dev", 1, f43.clone())
        .expect_err("fenced session MUST reject push_frame");
    assert!(push_blocked.contains("fenced"));
    let retry_blocked = mgr
        .retry_retained_tx(&lease_id)
        .expect_err("fenced session MUST reject retry_retained_tx");
    assert!(retry_blocked.contains("fenced"));
    assert_eq!(
        attempts.load(Ordering::Acquire),
        1,
        "fenced session must NEVER invoke driver on push or retry"
    );

    // Explicit discard returns exact retained seq 42 frame, clears fence, unblocks TX!
    let discarded = mgr
        .discard_faulted_tx_frame(&lease_id)
        .unwrap()
        .expect("retained faulted frame must be returned");
    let (dh, dp) = decode_device_frame_borrowed(&discarded).unwrap();
    assert_eq!(dh.seq, 42);
    assert_eq!(dp, b"0123456789ABCDEF");
    assert!(!mgr.is_tx_fenced(&lease_id));
    assert_eq!(mgr.last_tx_failure(&lease_id), None);
    assert_eq!(mgr.tx_pending_bytes(&lease_id), 0);

    // Next frame succeeds cleanly now that fault is resolved!
    *mode.lock().unwrap() = ScriptedWriteMode::Full;
    mgr.push_frame(&lease_id, "scripted-dev", 1, f43)
        .expect("TX must succeed after explicit discard clears fence");
    assert_eq!(mgr.tx_pending_bytes(&lease_id), 0);

    // 2. Ambiguous driver error -> ALSO retains exact frame and fences TX!
    *mode.lock().unwrap() = ScriptedWriteMode::Ambiguous;
    let attempts_before = attempts.load(Ordering::Acquire);
    let f99 = encode_device_frame(DeviceFrameKind::Data, 99, None, b"AMBIGUOUS-IO");
    let amb_err = mgr
        .push_frame(&lease_id, "scripted-dev", 1, f99)
        .expect_err("ambiguous error must fail");
    assert!(amb_err.contains("Ambiguous"));
    assert!(mgr.is_tx_fenced(&lease_id));
    let amb_rec = mgr.last_tx_failure(&lease_id).unwrap();
    assert_eq!(amb_rec.seq, 99);
    assert_eq!(amb_rec.kind, TxFailureKind::AmbiguousDriverError);
    assert_eq!(amb_rec.written_bytes, 0);
    assert!(amb_rec.retained_in_ring);
    assert!(amb_rec.tx_fenced);

    // Fenced against replay/push until explicitly discarded
    assert!(mgr.retry_retained_tx(&lease_id).is_err());
    assert_eq!(attempts.load(Ordering::Acquire), attempts_before + 1);
    let amb_discarded = mgr.discard_faulted_tx_frame(&lease_id).unwrap().unwrap();
    let (ah, ap) = decode_device_frame_borrowed(&amb_discarded).unwrap();
    assert_eq!(ah.seq, 99);
    assert_eq!(ap, b"AMBIGUOUS-IO");
    assert!(!mgr.is_tx_fenced(&lease_id));
    assert!(mgr.close_session(&lease_id));
}

#[test]
fn segmented_nxdf_decode_zero_copy_across_every_wraparound_split_and_ring_wrap() {
    let payload: Vec<u8> = (0u8..40).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect();
    let frame = encode_device_frame(DeviceFrameKind::Data, 777, Some(123_456_789), &payload);
    assert_eq!(frame.len(), 72); // 32B header + 40B payload

    // Test EVERY single wraparound cut point `0..=72` (header split, exact boundary 32, payload split!)
    for split in 0..=frame.len() {
        let (seg1, seg2) = frame.split_at(split);
        let (hdr, p1, p2) = decode_device_frame_segmented(seg1, seg2)
            .unwrap_or_else(|e| panic!("split={} failed: {}", split, e));
        assert_eq!(hdr.seq, 777);
        assert_eq!(hdr.mesh_timestamp_ns, 123_456_789);
        assert_eq!(hdr.payload_len as usize, payload.len());
        assert_eq!(p1.len() + p2.len(), payload.len());

        // Verify exact payload content
        let mut reconstructed = Vec::with_capacity(payload.len());
        reconstructed.extend_from_slice(p1);
        reconstructed.extend_from_slice(p2);
        assert_eq!(reconstructed, payload, "mismatch at split={}", split);

        // Verify zero-copy borrowing: returned slices MUST point strictly inside `seg1`/`seg2`!
        let f_start = frame.as_ptr() as usize;
        let f_end = f_start + frame.len();
        if !p1.is_empty() {
            let p1_addr = p1.as_ptr() as usize;
            assert!(
                p1_addr >= f_start && p1_addr + p1.len() <= f_end,
                "p1 must borrow directly from input ring slice at split={}",
                split
            );
        }
        if !p2.is_empty() {
            let p2_addr = p2.as_ptr() as usize;
            assert!(
                p2_addr >= f_start && p2_addr + p2.len() <= f_end,
                "p2 must borrow directly from input ring slice at split={}",
                split
            );
        }
    }

    // Exercise REAL circular ring wraparound covering BOTH header-split AND payload-split!
    let arena = NexusSharedArena::new();
    let owner = format!("seg-wrap-{}", uuid::Uuid::new_v4().simple());
    let desc = arena
        .alloc_ring(&owner, "wrap-128", 128, TransportMode::SharedMemory)
        .unwrap();
    let ring = arena.get_ring(desc.handle, Some(&owner)).unwrap();

    let mut saw_header_split = false;
    let mut saw_payload_split = false;
    // Frame = 4B len + 32B hdr + 21B payload = 57B (coprime with 128B -> sweeps every wrap offset!)
    for seq in 1..=20u64 {
        let pay: Vec<u8> = (0u8..21).map(|b| b.wrapping_add(seq as u8)).collect();
        let f = encode_device_frame(DeviceFrameKind::Data, seq, None, &pay);
        ring.write_framed_atomic(&f).unwrap();
        let ok = ring
            .with_next_frame(|seg1, seg2| {
                if !seg2.is_empty() && seg1.len() < 32 {
                    saw_header_split = true;
                }
                let (h, p1, p2) = decode_device_frame_segmented(seg1, seg2).unwrap();
                if !p1.is_empty() && !p2.is_empty() {
                    saw_payload_split = true;
                }
                assert_eq!(h.seq, seq);
                let mut got = Vec::new();
                got.extend_from_slice(p1);
                got.extend_from_slice(p2);
                assert_eq!(got, pay);
                true
            })
            .unwrap();
        assert_eq!(ok, Some(true));
    }
    assert!(saw_header_split, "must have exercised header split across ring wraparound");
    assert!(saw_payload_split, "must have exercised payload split across ring wraparound");
    assert_eq!(arena.revoke_owner(&owner), 1);
}

#[test]
fn vectored_tx_writes_across_wraparound_partial_boundaries_and_explicit_contiguous_boundary() {
    let mgr = LocalDeviceSessionManager::new();
    let lease_id = format!("vec-wrap-{}", uuid::Uuid::new_v4().simple());
    // Tiny 128-byte ring so we can deterministically position payload right across byte 128!
    mgr.ensure_session_with_capacity(&lease_id, "scripted-dev", 1, 128)
        .unwrap();

    let mode = Arc::new(Mutex::new(ScriptedWriteMode::Full));
    let attempts = Arc::new(AtomicUsize::new(0));
    let delivered = Arc::new(Mutex::new(Vec::new()));
    mgr.attach_physical_driver(
        &lease_id,
        "scripted-dev",
        1,
        Arc::new(ScriptedVectoredDriver {
            vectored: true,
            mode: mode.clone(),
            attempts: attempts.clone(),
            delivered_chunks: delivered.clone(),
        }),
    )
    .unwrap();

    // Prime ring position to byte 84 (1 frame of 4B len + 32B hdr + 48B pay = 84B).
    // Next frame starts at offset 84:
    //   84..88  = 4B ring length prefix
    //   88..120 = 32B NXDF header (contiguous in seg1!)
    //   120..128 = 8B of payload (`p1.len() == 8`)
    //   0..12   = 12B of payload (`p2.len() == 12`, total payload = 20B)!
    let prime = encode_device_frame(DeviceFrameKind::Data, 1, None, &[0x11; 48]);
    mgr.push_frame(&lease_id, "scripted-dev", 1, prime).unwrap();

    // 1. Full vectored write across wraparound (p1=8B, p2=12B)
    let split_payload: Vec<u8> = (0u8..20).map(|i| 0xA0 + i).collect();
    let f_wrap = encode_device_frame(DeviceFrameKind::Data, 2, None, &split_payload);
    mgr.push_frame(&lease_id, "scripted-dev", 1, f_wrap)
        .expect("vectored driver must deliver wrapped payload with zero copy");
    {
        let log = delivered.lock().unwrap();
        let (s1, s2, bytes) = log.last().unwrap();
        assert_eq!((*s1, *s2), (8, 12), "payload MUST span ring wraparound (8B + 12B)");
        assert_eq!(bytes, &split_payload);
    }

    // Now cursor is at (84 + 4 + 32 + 20) % 128 = 140 % 128 = 12.
    // Push 72B total (4 + 32 + 36) -> cursor advances to 84 again!
    let align_to_84 = encode_device_frame(DeviceFrameKind::Data, 3, None, &[0x22; 36]);
    mgr.push_frame(&lease_id, "scripted-dev", 1, align_to_84).unwrap();

    // 2. Partial write strictly inside `seg1` (limit = 5 < p1.len() = 8 -> seg2 untouched!)
    *mode.lock().unwrap() = ScriptedWriteMode::Partial(5);
    let f_part1 = encode_device_frame(DeviceFrameKind::Data, 4, None, &split_payload);
    let err1 = mgr
        .push_frame(&lease_id, "scripted-dev", 1, f_part1)
        .expect_err("partial write inside seg1 must fail and fence");
    assert!(err1.contains("5/20"));
    {
        let log = delivered.lock().unwrap();
        let (n1, n2, bytes) = log.last().unwrap();
        assert_eq!((*n1, *n2), (5, 0), "seg2 MUST NOT be touched when seg1 partially writes");
        assert_eq!(bytes.as_slice(), &split_payload[..5]);
    }
    let rec1 = mgr.last_tx_failure(&lease_id).unwrap();
    assert_eq!(rec1.seq, 4);
    assert_eq!(rec1.kind, TxFailureKind::PartialWrite);
    assert_eq!(rec1.written_bytes, 5);
    assert!(mgr.is_tx_fenced(&lease_id));
    let disc1 = mgr.discard_faulted_tx_frame(&lease_id).unwrap().unwrap();
    assert_eq!(decode_device_frame_borrowed(&disc1).unwrap().0.seq, 4);

    // Cursor is now at 12 again; push 72B (36B pay) to return to offset 84!
    *mode.lock().unwrap() = ScriptedWriteMode::Full;
    let align_again = encode_device_frame(DeviceFrameKind::Data, 5, None, &[0x33; 36]);
    mgr.push_frame(&lease_id, "scripted-dev", 1, align_again).unwrap();

    // 3. Partial write spanning the `seg1`/`seg2` boundary (limit = 8 + 4 = 12 out of 20!)
    *mode.lock().unwrap() = ScriptedWriteMode::Partial(12);
    let f_part_span = encode_device_frame(DeviceFrameKind::Data, 6, None, &split_payload);
    let err2 = mgr
        .push_frame(&lease_id, "scripted-dev", 1, f_part_span)
        .expect_err("partial write spanning seg1/seg2 boundary must fail and fence");
    assert!(err2.contains("12/20"));
    {
        let log = delivered.lock().unwrap();
        let (n1, n2, bytes) = log.last().unwrap();
        assert_eq!((*n1, *n2), (8, 4), "must record full seg1 (8B) + partial seg2 (4B)");
        assert_eq!(bytes.as_slice(), &split_payload[..12]);
    }
    let rec2 = mgr.last_tx_failure(&lease_id).unwrap();
    assert_eq!(rec2.seq, 6);
    assert_eq!(rec2.kind, TxFailureKind::PartialWrite);
    assert_eq!(rec2.requested_bytes, 20);
    assert_eq!(rec2.written_bytes, 12);
    assert!(mgr.is_tx_fenced(&lease_id));
    let disc2 = mgr.discard_faulted_tx_frame(&lease_id).unwrap().unwrap();
    let (dh2, dp2) = decode_device_frame_borrowed(&disc2).unwrap();
    assert_eq!(dh2.seq, 6);
    assert_eq!(dp2, split_payload.as_slice());
    assert!(mgr.close_session(&lease_id));

    // 4. Explicit contiguous-only driver boundary (no hidden Vec concatenation fallback!)
    let contig_lease = format!("contig-only-{}", uuid::Uuid::new_v4().simple());
    mgr.ensure_session_with_capacity(&contig_lease, "scripted-dev", 1, 128)
        .unwrap();
    let contig_attempts = Arc::new(AtomicUsize::new(0));
    mgr.attach_physical_driver(
        &contig_lease,
        "scripted-dev",
        1,
        Arc::new(ScriptedVectoredDriver {
            vectored: false,
            mode: Arc::new(Mutex::new(ScriptedWriteMode::Full)),
            attempts: contig_attempts.clone(),
            delivered_chunks: Arc::new(Mutex::new(Vec::new())),
        }),
    )
    .unwrap();
    // Contiguous frame succeeds cleanly (moves cursor to 84)
    let p_ok = encode_device_frame(DeviceFrameKind::Data, 1, None, &[0x44; 48]);
    mgr.push_frame(&contig_lease, "scripted-dev", 1, p_ok).unwrap();
    assert_eq!(contig_attempts.load(Ordering::Acquire), 1);

    // Wrapped payload MUST fail explicitly with PreWriteError (no hidden copy, not fenced, frame retained!)
    let p_wrapped = encode_device_frame(DeviceFrameKind::Data, 2, None, &split_payload);
    let contig_err = mgr
        .push_frame(&contig_lease, "scripted-dev", 1, p_wrapped)
        .expect_err("contiguous-only driver must reject split payload without hidden allocation");
    assert!(
        contig_err.contains("requires contiguous payload"),
        "unexpected error: {}",
        contig_err
    );
    assert!(!mgr.is_tx_fenced(&contig_lease));
    let contig_rec = mgr.last_tx_failure(&contig_lease).unwrap();
    assert_eq!(contig_rec.kind, TxFailureKind::PreWriteError);
    assert_eq!(contig_rec.seq, 2);
    assert!(contig_rec.retained_in_ring);
    assert_eq!(
        contig_attempts.load(Ordering::Acquire),
        1,
        "write_frame MUST NOT have been called via hidden concatenation"
    );
    assert!(mgr.close_session(&contig_lease));
}
