//! General-Purpose Shared Memory Arena (`NexusSharedArena`) & Lock-Free SPSC Ring Buffers
//!
//! Serves the entire Nexus-IO universal host runtime:
//! - Native hardware streams (camera, audio, sensors, GPU/NPU)
//! - Wasm application cells (currently `PortableCopy` direct linear-memory transfer;
//!   `SharedMemory` is explicitly gated as `UnsupportedTransport` until real imported
//!   Wasm shared-memory mapping is implemented)
//! - Native UI binary operation batches (`UiOp` stream)
//! - Database / `BlobBridge` payloads and inter-node transfer staging
//!
//! Concurrency, Ownership & Safety Invariants:
//! 1. **Globally Unique Execution Owner Identity (`ArenaOwnerId`):** Every cell execution mints a
//!    unique `(app, cell_id, monotonic_exec_seq)` identity via `mint_owner_id()`, so two concurrent
//!    invocations of the same cell can NEVER collide or revoke each other's handles.
//! 2. **Explicitly Bounded Generation-Validated Handles:** Slot IDs are bounded `u32` (never
//!    silently truncating a `u64` in the compact `(generation << 32) | id` C-ABI) paired with a
//!    monotonic `u32` generation incremented on revocation.
//! 3. **Enforced SPSC Exclusivity:** `SpscRingBuffer` enforces single-producer and single-consumer
//!    exclusivity at runtime via atomic `producer_active` / `consumer_active` RAII guards
//!    (`Err(ArenaError::Busy)` on concurrent same-side access), making `Sync` sound without
//!    relying on caller discipline. Typed `RingProducer` / `RingConsumer` endpoints are also
//!    available via `split_ring()`.
//! 4. **Linearized Race-Free Revocation (`LifecycleGate`):** Both `ArenaRegion` and `SpscRingBuffer`
//!    embed a 64-bit atomic lifecycle state (`bit 63 = REVOKED_BIT`, `bits 0..63 = active_ops`).
//!    Every read/write atomically enters the gate before touching memory and exits afterward.
//!    `revoke_and_drain()` sets `REVOKED_BIT` (`AcqRel`) and waits until `active_ops == 0`,
//!    guaranteeing zero in-flight operations remain and zero post-revocation cursor publications
//!    can ever occur.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

const REVOKED_BIT: u64 = 1u64 << 63;
const ACTIVE_MASK: u64 = !REVOKED_BIT;

/// Linearized lock-free lifecycle gate (`bit 63 = revoked`, `bits 0..63 = active_ops`).
struct LifecycleGate {
    state: AtomicU64,
}

struct OpGuard<'a> {
    gate: &'a LifecycleGate,
}

impl Drop for OpGuard<'_> {
    fn drop(&mut self) {
        self.gate.state.fetch_sub(1, Ordering::Release);
    }
}

impl LifecycleGate {
    const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    #[inline]
    fn is_revoked(&self) -> bool {
        (self.state.load(Ordering::Acquire) & REVOKED_BIT) != 0
    }

    /// Atomically acquire an active-operation permit, failing immediately if `REVOKED_BIT` is set.
    #[inline]
    fn try_enter(&self) -> Result<OpGuard<'_>, ArenaError> {
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            if (cur & REVOKED_BIT) != 0 {
                return Err(ArenaError::Revoked);
            }
            if (cur & ACTIVE_MASK) == ACTIVE_MASK {
                return Err(ArenaError::Busy);
            }
            match self.state.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(OpGuard { gate: self }),
                Err(next) => cur = next,
            }
        }
    }

    /// Linearization point for revocation: sets `REVOKED_BIT` atomically and drains all in-flight
    /// operations (`active_ops == 0`) before returning.
    fn revoke_and_drain(&self) {
        self.state.fetch_or(REVOKED_BIT, Ordering::AcqRel);
        while (self.state.load(Ordering::Acquire) & ACTIVE_MASK) != 0 {
            std::thread::yield_now();
        }
    }
}

/// Explicit data-plane transport mode behind the same logical arena interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    /// Genuine OS-backed shared memory mapping (`shm_open` + `mmap(MAP_SHARED)` on Unix;
    /// `CreateFileMappingW` + `MapViewOfFile` on Windows). Used selectively where cross-process
    /// IPC genuinely eliminates copies (supported for flat `ArenaRegion` buffers).
    SharedMemory,
    /// Portable direct-copy baseline (direct host <-> guest linear memory transfer, zero serialization).
    PortableCopy,
}

/// Globally unique owner identity incorporating `(app, cell_id, monotonic_exec_seq)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ArenaOwnerId {
    pub app: String,
    pub cell_id: String,
    pub exec_seq: u64,
}

impl ArenaOwnerId {
    pub fn as_canonical(&self) -> String {
        format!("cell:{}/{}#{}", self.app, self.cell_id, self.exec_seq)
    }
}

/// Generation-validated handle to a flat `ArenaRegion` (explicitly bounded `u32` ID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SharedBufferHandle {
    pub id: u32,
    pub generation: u32,
}

/// Generation-validated handle to a lock-free `SpscRingBuffer` (explicitly bounded `u32` ID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RingBufferHandle {
    pub id: u32,
    pub generation: u32,
}

impl RingBufferHandle {
    /// Lossless pack into 64-bit C-ABI handle: `(generation: u32 << 32) | (id: u32)`.
    #[inline]
    pub fn pack_i64(self) -> i64 {
        (((self.generation as u64) << 32) | (self.id as u64)) as i64
    }

    /// Lossless unpack from 64-bit C-ABI handle.
    #[inline]
    pub fn unpack_i64(raw: i64) -> Self {
        let u = raw as u64;
        Self {
            id: (u & 0xFFFF_FFFF) as u32,
            generation: ((u >> 32) & 0xFFFF_FFFF) as u32,
        }
    }
}

/// Metadata describing an allocated buffer region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BufferDescriptor {
    pub handle: SharedBufferHandle,
    pub owner_id: String,
    pub label: String,
    pub capacity: usize,
    pub transport: TransportMode,
    /// OS shared-memory object name (`"/nxshm_..."` on Unix, `"Local\\nxshm_..."` on Windows)
    /// when `transport == TransportMode::SharedMemory`, allowing another OS process to attach
    /// zero-copy to the exact same physical memory pages!
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_name: Option<String>,
}

/// Metadata describing a streaming SPSC ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamDescriptor {
    pub handle: RingBufferHandle,
    pub owner_id: String,
    pub label: String,
    pub capacity: usize,
    pub transport: TransportMode,
    /// OS shared-memory object name (`"/nxshm_..."` on Unix, `"Local\\nxshm_..."` on Windows)
    /// when `transport == TransportMode::SharedMemory`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_name: Option<String>,
}

/// RAII-style lease referencing an active buffer region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferLease {
    pub handle: SharedBufferHandle,
    pub owner_id: String,
    pub capacity: usize,
    pub shm_name: Option<String>,
}

/// Typed arena errors (never panics on guest bounds, concurrency conflicts, or stale handles).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArenaError {
    NotFound,
    Revoked,
    PermissionDenied,
    OutOfBounds,
    InvalidCapacity,
    IncompatibleVersion { expected: u32, found: u32 },
    BufferFull,
    Busy,
    UnsupportedTransport,
    HandleExhausted,
}

impl std::fmt::Display for ArenaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "Arena handle not found"),
            Self::Revoked => write!(f, "Arena handle revoked or generation mismatch"),
            Self::PermissionDenied => write!(f, "Caller does not own this arena handle"),
            Self::OutOfBounds => write!(f, "Offset/length out of arena region bounds"),
            Self::InvalidCapacity => write!(f, "Invalid arena capacity"),
            Self::IncompatibleVersion { expected, found } => write!(
                f,
                "Incompatible shared-memory ring ABI version (expected v{}, found v{})",
                expected, found
            ),
            Self::BufferFull => write!(f, "Ring buffer full"),
            Self::Busy => write!(f, "Concurrent same-side SPSC access rejected"),
            Self::UnsupportedTransport => {
                write!(f, "TransportMode::SharedMemory is not yet implemented; use PortableCopy")
            }
            Self::HandleExhausted => write!(f, "Arena u32 handle space exhausted"),
        }
    }
}

/// Explicit consumer commit/retain decision for `SpscRingBuffer::try_with_next_frame`.
/// - `Commit(R)`: advances `read_pos` (`Release`) past the inspected frame.
/// - `Retain(R)`: leaves `read_pos` completely untouched so the exact frame stays at the head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameConsumeDecision<R> {
    Commit(R),
    Retain(R),
}

impl std::error::Error for ArenaError {}

// =============================================================================
// Real OS-Backed Cross-Process Shared Memory Mapping (Zero New Cargo Deps!)
// =============================================================================

/// Genuine OS kernel shared-memory mapping (`shm_open`/`mmap` on Unix,
/// `CreateFileMappingW`/`MapViewOfFile` on Windows) backing `TransportMode::SharedMemory`.
pub struct OsSharedMemoryMapping {
    name: String,
    ptr: *mut u8,
    len: usize,
    #[cfg(all(unix, not(target_os = "android")))]
    is_owner: bool,
    #[cfg(windows)]
    handle: *mut std::ffi::c_void,
    #[cfg(all(unix, not(target_os = "android")))]
    fd: i32,
}

unsafe impl Send for OsSharedMemoryMapping {}
unsafe impl Sync for OsSharedMemoryMapping {}

impl OsSharedMemoryMapping {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    #[cfg(target_os = "android")]
    pub fn create(_unique_tag: &str, _len: usize) -> Result<Self, ArenaError> {
        // Android Bionic libc does not provide POSIX `shm_open`/`shm_unlink`; callers explicitly
        // fall back to `TransportMode::PortableCopy` until ashmem/ASharedMemory is wired.
        Err(ArenaError::UnsupportedTransport)
    }

    #[cfg(target_os = "android")]
    pub fn attach(_name: &str, _len: usize) -> Result<Self, ArenaError> {
        Err(ArenaError::UnsupportedTransport)
    }

    #[cfg(all(unix, not(target_os = "android")))]
    pub fn create(unique_tag: &str, len: usize) -> Result<Self, ArenaError> {
        use std::ffi::{c_char, CString};

        // Platform-accurate POSIX `fcntl.h` flags (Linux vs macOS/BSD differ on O_CREAT/O_EXCL!).
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const O_CREAT: i32 = 0x0200;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const O_EXCL: i32 = 0x0800;

        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        const O_CREAT: i32 = 0x0040;
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        const O_EXCL: i32 = 0x0080;

        const O_RDWR: i32 = 0x0002;
        const PROT_READ: i32 = 0x1;
        const PROT_WRITE: i32 = 0x2;
        const MAP_SHARED: i32 = 0x01;

        #[cfg_attr(target_os = "linux", link(name = "rt"))]
        extern "C" {
            // Variadic signature is mandatory on macOS Apple Silicon (aarch64-apple-darwin) ABI
            // where `shm_open(const char*, int, ...)` passes `mode` on the stack!
            fn shm_open(name: *const c_char, oflag: i32, ...) -> i32;
            fn shm_unlink(name: *const c_char) -> i32;
            fn ftruncate(fd: i32, length: i64) -> i32;
            fn close(fd: i32) -> i32;
            fn mmap(
                addr: *mut std::ffi::c_void,
                length: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut std::ffi::c_void;
        }

        if len == 0 {
            return Err(ArenaError::InvalidCapacity);
        }
        // macOS enforces `PSHMNAMLEN == 31` bytes (including leading '/' and NUL).
        // Keep object names strictly <= 27 bytes across all Unix platforms via BLAKE3 compaction.
        let name = if unique_tag.len() <= 22 && !unique_tag.contains('/') {
            format!("/nx_{}", unique_tag)
        } else {
            let h = blake3::hash(unique_tag.as_bytes());
            format!("/nx_{}", &h.to_hex()[..22])
        };
        let c_name = CString::new(name.as_str()).map_err(|_| ArenaError::InvalidCapacity)?;
        let fd = unsafe { shm_open(c_name.as_ptr(), O_CREAT | O_RDWR | O_EXCL, 0o600u32) };
        if fd < 0 {
            return Err(ArenaError::UnsupportedTransport);
        }
        if unsafe { ftruncate(fd, len as i64) } != 0 {
            unsafe {
                close(fd);
                shm_unlink(c_name.as_ptr());
            }
            return Err(ArenaError::InvalidCapacity);
        }
        let mapped = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd,
                0,
            )
        };
        if mapped.is_null() || mapped == (-1isize as *mut std::ffi::c_void) {
            unsafe {
                close(fd);
                shm_unlink(c_name.as_ptr());
            }
            return Err(ArenaError::UnsupportedTransport);
        }
        Ok(Self {
            name,
            ptr: mapped as *mut u8,
            len,
            is_owner: true,
            fd,
        })
    }

    #[cfg(all(unix, not(target_os = "android")))]
    pub fn attach(name: &str, len: usize) -> Result<Self, ArenaError> {
        use std::ffi::{c_char, CString};

        const O_RDWR: i32 = 0x0002;
        const PROT_READ: i32 = 0x1;
        const PROT_WRITE: i32 = 0x2;
        const MAP_SHARED: i32 = 0x01;

        #[cfg_attr(target_os = "linux", link(name = "rt"))]
        extern "C" {
            fn shm_open(name: *const c_char, oflag: i32, ...) -> i32;
            fn close(fd: i32) -> i32;
            fn mmap(
                addr: *mut std::ffi::c_void,
                length: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut std::ffi::c_void;
        }

        if len == 0 {
            return Err(ArenaError::InvalidCapacity);
        }
        let c_name = CString::new(name).map_err(|_| ArenaError::NotFound)?;
        let fd = unsafe { shm_open(c_name.as_ptr(), O_RDWR, 0o600u32) };
        if fd < 0 {
            return Err(ArenaError::NotFound);
        }
        let mapped = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd,
                0,
            )
        };
        if mapped.is_null() || mapped == (-1isize as *mut std::ffi::c_void) {
            unsafe {
                close(fd);
            }
            return Err(ArenaError::UnsupportedTransport);
        }
        Ok(Self {
            name: name.to_string(),
            ptr: mapped as *mut u8,
            len,
            is_owner: false,
            fd,
        })
    }

    #[cfg(windows)]
    pub fn create(unique_tag: &str, len: usize) -> Result<Self, ArenaError> {
        const INVALID_HANDLE_VALUE: *mut std::ffi::c_void = -1isize as *mut std::ffi::c_void;
        const PAGE_READWRITE: u32 = 0x04;
        const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;

        #[link(name = "kernel32")]
        extern "system" {
            fn CreateFileMappingW(
                hfile: *mut std::ffi::c_void,
                attrs: *mut std::ffi::c_void,
                protect: u32,
                max_size_high: u32,
                max_size_low: u32,
                name: *const u16,
            ) -> *mut std::ffi::c_void;
            fn MapViewOfFile(
                hfile_mapping: *mut std::ffi::c_void,
                desired_access: u32,
                file_offset_high: u32,
                file_offset_low: u32,
                bytes_to_map: usize,
            ) -> *mut std::ffi::c_void;
            fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
            fn GetLastError() -> u32;
        }
        const ERROR_ALREADY_EXISTS: u32 = 183;

        if len == 0 {
            return Err(ArenaError::InvalidCapacity);
        }
        let name = format!("Local\\nxshm_{}", unique_tag);
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let len_u64 = len as u64;
        let handle = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null_mut(),
                PAGE_READWRITE,
                (len_u64 >> 32) as u32,
                (len_u64 & 0xFFFF_FFFF) as u32,
                wide.as_ptr(),
            )
        };
        if handle.is_null() {
            return Err(ArenaError::UnsupportedTransport);
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(handle);
            }
            return Err(ArenaError::Busy);
        }
        let view = unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, len) };
        if view.is_null() {
            unsafe {
                CloseHandle(handle);
            }
            return Err(ArenaError::UnsupportedTransport);
        }
        Ok(Self {
            name,
            ptr: view as *mut u8,
            len,
            handle,
        })
    }

    #[cfg(windows)]
    pub fn attach(name: &str, len: usize) -> Result<Self, ArenaError> {
        const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;

        #[link(name = "kernel32")]
        extern "system" {
            fn OpenFileMappingW(
                desired_access: u32,
                inherit_handle: i32,
                name: *const u16,
            ) -> *mut std::ffi::c_void;
            fn MapViewOfFile(
                hfile_mapping: *mut std::ffi::c_void,
                desired_access: u32,
                file_offset_high: u32,
                file_offset_low: u32,
                bytes_to_map: usize,
            ) -> *mut std::ffi::c_void;
            fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        }

        if len == 0 {
            return Err(ArenaError::InvalidCapacity);
        }
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, wide.as_ptr()) };
        if handle.is_null() {
            return Err(ArenaError::NotFound);
        }
        let view = unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, len) };
        if view.is_null() {
            unsafe {
                CloseHandle(handle);
            }
            return Err(ArenaError::UnsupportedTransport);
        }
        Ok(Self {
            name: name.to_string(),
            ptr: view as *mut u8,
            len,
            handle,
        })
    }
}

impl Drop for OsSharedMemoryMapping {
    fn drop(&mut self) {
        #[cfg(all(unix, not(target_os = "android")))]
        unsafe {
            #[cfg_attr(target_os = "linux", link(name = "rt"))]
            extern "C" {
                fn munmap(addr: *mut std::ffi::c_void, length: usize) -> i32;
                fn close(fd: i32) -> i32;
                fn shm_unlink(name: *const std::ffi::c_char) -> i32;
            }
            munmap(self.ptr as *mut std::ffi::c_void, self.len);
            close(self.fd);
            if self.is_owner {
                if let Ok(c_name) = std::ffi::CString::new(self.name.as_str()) {
                    shm_unlink(c_name.as_ptr());
                }
            }
        }
        #[cfg(windows)]
        unsafe {
            #[link(name = "kernel32")]
            extern "system" {
                fn UnmapViewOfFile(base_addr: *const std::ffi::c_void) -> i32;
                fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
            }
            UnmapViewOfFile(self.ptr as *const std::ffi::c_void);
            CloseHandle(self.handle);
        }
    }
}

enum ArenaBacking {
    Heap(Vec<u8>),
    OsShared(OsSharedMemoryMapping),
}

impl ArenaBacking {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Heap(v) => v.as_slice(),
            Self::OsShared(m) => m.as_slice(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Heap(v) => v.as_mut_slice(),
            Self::OsShared(m) => m.as_mut_slice(),
        }
    }
}

/// Backing storage for a flat buffer region with linearized revocation gate.
pub struct ArenaRegion {
    pub descriptor: BufferDescriptor,
    gate: LifecycleGate,
    data: RwLock<ArenaBacking>,
}

impl ArenaRegion {
    #[inline]
    pub fn is_revoked(&self) -> bool {
        self.gate.is_revoked()
    }

    pub(crate) fn revoke_and_drain(&self) {
        self.gate.revoke_and_drain();
    }

    /// Zero-copy read borrow of the mapped region slice while holding the linearized lifecycle gate.
    pub fn with_read_slice<F, R>(&self, f: F) -> Result<R, ArenaError>
    where
        F: FnOnce(&[u8]) -> R,
    {
        let _guard = self.gate.try_enter()?;
        let backing = self.data.read().map_err(|_| ArenaError::Revoked)?;
        Ok(f(backing.as_slice()))
    }

    pub fn write_at(&self, offset: usize, src: &[u8]) -> Result<usize, ArenaError> {
        let _guard = self.gate.try_enter()?;
        let mut backing = self.data.write().map_err(|_| ArenaError::Revoked)?;
        let buf = backing.as_mut_slice();
        let end = offset.checked_add(src.len()).ok_or(ArenaError::OutOfBounds)?;
        if end > buf.len() {
            return Err(ArenaError::OutOfBounds);
        }
        buf[offset..end].copy_from_slice(src);
        Ok(src.len())
    }

    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> Result<usize, ArenaError> {
        let _guard = self.gate.try_enter()?;
        let backing = self.data.read().map_err(|_| ArenaError::Revoked)?;
        let buf = backing.as_slice();
        let end = offset.checked_add(dst.len()).ok_or(ArenaError::OutOfBounds)?;
        if end > buf.len() {
            return Err(ArenaError::OutOfBounds);
        }
        dst.copy_from_slice(&buf[offset..end]);
        Ok(dst.len())
    }
}

/// Versioned, cache-line-isolated cross-process SPSC ring header placed at offset `0..192`
/// of an OS shared-memory mapping (or boxed heap backing for `PortableCopy`).
///
/// Cross-process atomic contract:
/// - Requires lock-free 32-bit and 64-bit atomics (`target_has_atomic = "32"` and `"64"`).
/// - Requires cache-coherent shared virtual memory mappings (`MAP_SHARED` / `MapViewOfFile`).
/// - Creator writes immutable fields and zeroes cursors BEFORE `Release`-storing `init_state = 1`.
/// - Attacher `Acquire`-loads `init_state == 1` and validates `magic`, `version`, `header_size`,
///   `data_capacity`, `data_mask`, and non-revoked `lifecycle_gate` before accessing data bytes.
/// - Producer (`write_pos`, `producer_owner_pid`) and consumer (`read_pos`, `consumer_owner_pid`)
///   live on separate 64-byte cache lines to prevent false sharing across CPU cores and OS processes.
/// - ABI v2 (`SHM_RING_VERSION = 2`): single-atomic `producer_owner_pid` / `consumer_owner_pid`
///   crash-safe side locks (replacing v1's separate active-flag + PID fields).
pub const SHM_RING_MAGIC: [u8; 4] = *b"NXSR";
pub const SHM_RING_VERSION: u32 = 2;
pub const SHM_RING_HEADER_SIZE: usize = 192;
const SHM_INIT_UNINIT: u32 = 0;
const SHM_INIT_READY: u32 = 1;
const SHM_INIT_REVOKED: u32 = 2;

#[repr(C, align(64))]
pub struct ShmRingHeader {
    // Cache line 0 (0..64): Immutable descriptor + initialization & revocation state
    pub magic: [u8; 4],
    pub version: u32,
    pub header_size: u32,
    pub init_state: AtomicU32,
    pub data_capacity: u64,
    pub data_mask: u64,
    pub creator_pid: u32,
    pub reserved_0: u32,
    pub lifecycle_gate: AtomicU64,
    pub _pad0: [u8; 16],

    // Cache line 1 (64..128): Producer-hot synchronization state
    // `producer_owner_pid`: `0` = unlocked, non-zero OS PID = exclusively held by that PID
    // (single atomic CAS acquires, single atomic store releases, single atomic CAS recovers!).
    pub write_pos: AtomicU64,
    pub producer_owner_pid: AtomicU32,
    pub _pad1: [u8; 52],

    // Cache line 2 (128..192): Consumer-hot synchronization state
    // `consumer_owner_pid`: `0` = unlocked, non-zero OS PID = exclusively held by that PID.
    pub read_pos: AtomicU64,
    pub consumer_owner_pid: AtomicU32,
    pub _pad2: [u8; 52],
}

const _: () = {
    assert!(std::mem::size_of::<ShmRingHeader>() == SHM_RING_HEADER_SIZE);
    assert!(std::mem::align_of::<ShmRingHeader>() == 64);
    assert!(cfg!(target_has_atomic = "32"));
    assert!(cfg!(target_has_atomic = "64"));
};

struct ShmOpGuard<'a> {
    gate: &'a AtomicU64,
}

impl Drop for ShmOpGuard<'_> {
    fn drop(&mut self) {
        self.gate.fetch_sub(1, Ordering::Release);
    }
}

#[inline]
fn try_enter_shm_gate(gate: &AtomicU64) -> Result<ShmOpGuard<'_>, ArenaError> {
    let mut cur = gate.load(Ordering::Relaxed);
    loop {
        if (cur & REVOKED_BIT) != 0 {
            return Err(ArenaError::Revoked);
        }
        if (cur & ACTIVE_MASK) == ACTIVE_MASK {
            return Err(ArenaError::Busy);
        }
        match gate.compare_exchange_weak(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => return Ok(ShmOpGuard { gate }),
            Err(next) => cur = next,
        }
    }
}

/// Crash-safe single-atomic SPSC side lock (`0` = unlocked, non-zero OS PID = owned by that PID).
/// Because lock acquisition and owner-PID publication occur in ONE atomic `CAS(0 -> pid)`, a
/// process crash at ANY instruction can never leave an active lock without an identifiable owner.
struct ShmSideGuard<'a> {
    owner_pid: &'a AtomicU32,
}

impl<'a> ShmSideGuard<'a> {
    #[inline]
    fn try_acquire(owner_pid: &'a AtomicU32) -> Result<Self, ArenaError> {
        let my_pid = std::process::id().max(1);
        owner_pid
            .compare_exchange(0, my_pid, Ordering::Acquire, Ordering::Relaxed)
            .map(|_| Self { owner_pid })
            .map_err(|_| ArenaError::Busy)
    }
}

impl Drop for ShmSideGuard<'_> {
    fn drop(&mut self) {
        self.owner_pid.store(0, Ordering::Release);
    }
}

enum RingBacking {
    Heap {
        header: Box<ShmRingHeader>,
        data: Box<[std::cell::UnsafeCell<u8>]>,
    },
    OsShared(OsSharedMemoryMapping),
}

impl RingBacking {
    #[inline]
    fn header(&self) -> &ShmRingHeader {
        match self {
            Self::Heap { header, .. } => header,
            Self::OsShared(mapping) => {
                // SAFETY: `OsSharedMemoryMapping` is page-aligned (>= 4096B, validated % 64 == 0
                // on create/attach) and starts with a validated `ShmRingHeader`.
                unsafe { &*(mapping.ptr as *const ShmRingHeader) }
            }
        }
    }

    #[inline]
    fn data_mut_ptr(&self) -> *mut u8 {
        match self {
            Self::Heap { data, .. } => data.as_ptr() as *mut u8,
            Self::OsShared(mapping) => unsafe { mapping.ptr.add(SHM_RING_HEADER_SIZE) },
        }
    }
}

/// Lock-free Single-Producer Single-Consumer (SPSC) byte ring buffer with:
/// - True cross-process OS kernel shared-memory backing (`TransportMode::SharedMemory`) where
///   `ShmRingHeader` (`write_pos`, `read_pos`, `lifecycle_gate`, `producer_active`, `consumer_active`,
///   and PID ownership slots) lives inside the OS shared-memory mapping at bytes `0..192`.
/// - Runtime-enforced single-producer / single-consumer exclusivity across threads AND OS processes.
/// - Linearized cross-process revocation gate (`lifecycle_gate`) preventing post-revocation writes/reads.
/// - Zero-allocation producer (`write_framed_atomic`) AND zero-allocation borrowed consumer
///   (`with_next_frame`) whose slices cannot outlive the consumer reservation.
pub struct SpscRingBuffer {
    pub descriptor: StreamDescriptor,
    mask: usize,
    storage: RingBacking,
}

// SAFETY:
// 1. `producer_active` (Acquire/Release CAS) guarantees at most ONE thread executes `write()` at any time.
// 2. `consumer_active` (Acquire/Release CAS) guarantees at most ONE thread executes `read()` at any time.
// 3. The sole active producer only writes indices in `[write_pos, read_pos + cap)` before releasing `write_pos`.
// 4. The sole active consumer only reads indices in `[read_pos, write_pos)` after acquiring `write_pos`
//    and before releasing `read_pos`.
// Therefore, no two threads can ever access the same `UnsafeCell<u8>` slot concurrently.
unsafe impl Send for SpscRingBuffer {}
unsafe impl Sync for SpscRingBuffer {}

/// Exclusive typed producer endpoint for compile-time SPSC ownership.
pub struct RingProducer {
    ring: Arc<SpscRingBuffer>,
}

/// Exclusive typed consumer endpoint for compile-time SPSC ownership.
pub struct RingConsumer {
    ring: Arc<SpscRingBuffer>,
}

impl RingProducer {
    #[inline]
    pub fn write(&mut self, src: &[u8]) -> Result<usize, ArenaError> {
        self.ring.write(src)
    }

    #[inline]
    pub fn handle(&self) -> RingBufferHandle {
        self.ring.descriptor.handle
    }
}

impl RingConsumer {
    #[inline]
    pub fn read(&mut self, dst: &mut [u8]) -> Result<usize, ArenaError> {
        self.ring.read(dst)
    }

    #[inline]
    pub fn handle(&self) -> RingBufferHandle {
        self.ring.descriptor.handle
    }
}

impl SpscRingBuffer {
    fn init_header_in_place(hdr: &mut ShmRingHeader, cap: usize) {
        hdr.magic = SHM_RING_MAGIC;
        hdr.version = SHM_RING_VERSION;
        hdr.header_size = SHM_RING_HEADER_SIZE as u32;
        hdr.init_state.store(SHM_INIT_UNINIT, Ordering::Relaxed);
        hdr.data_capacity = cap as u64;
        hdr.data_mask = (cap - 1) as u64;
        hdr.creator_pid = std::process::id().max(1);
        hdr.reserved_0 = 0;
        hdr.lifecycle_gate.store(0, Ordering::Relaxed);
        hdr._pad0 = [0u8; 16];
        hdr.write_pos.store(0, Ordering::Relaxed);
        hdr.producer_owner_pid.store(0, Ordering::Relaxed);
        hdr._pad1 = [0u8; 52];
        hdr.read_pos.store(0, Ordering::Relaxed);
        hdr.consumer_owner_pid.store(0, Ordering::Relaxed);
        hdr._pad2 = [0u8; 52];
        // Release fence: all immutable metadata & zeroed cursors visible before READY.
        hdr.init_state.store(SHM_INIT_READY, Ordering::Release);
    }

    pub fn new(descriptor: StreamDescriptor) -> Result<Self, ArenaError> {
        if descriptor.capacity == 0 || descriptor.capacity > (64 * 1024 * 1024) {
            return Err(ArenaError::InvalidCapacity);
        }
        let cap = descriptor.capacity.next_power_of_two();
        let mut desc = descriptor;
        desc.capacity = cap;
        let storage = match desc.transport {
            TransportMode::PortableCopy => {
                let mut vec = Vec::with_capacity(cap);
                for _ in 0..cap {
                    vec.push(std::cell::UnsafeCell::new(0u8));
                }
                let mut header = Box::new(unsafe { std::mem::zeroed::<ShmRingHeader>() });
                Self::init_header_in_place(&mut header, cap);
                desc.shm_name = None;
                RingBacking::Heap {
                    header,
                    data: vec.into_boxed_slice(),
                }
            }
            TransportMode::SharedMemory => {
                let total_len = SHM_RING_HEADER_SIZE
                    .checked_add(cap)
                    .ok_or(ArenaError::InvalidCapacity)?;
                let tag = format!(
                    "ring_{}_{}_{}",
                    std::process::id(),
                    desc.handle.id,
                    uuid::Uuid::new_v4().simple()
                );
                let mapping = OsSharedMemoryMapping::create(&tag, total_len)?;
                if (mapping.ptr as usize) % std::mem::align_of::<ShmRingHeader>() != 0 {
                    return Err(ArenaError::UnsupportedTransport);
                }
                // SAFETY: Creator holds exclusive ownership until `SHM_INIT_READY` is Release-stored.
                unsafe {
                    let hdr = &mut *(mapping.ptr as *mut ShmRingHeader);
                    Self::init_header_in_place(hdr, cap);
                }
                desc.shm_name = Some(mapping.name().to_string());
                RingBacking::OsShared(mapping)
            }
        };
        Ok(Self {
            descriptor: desc,
            mask: cap - 1,
            storage,
        })
    }

    /// Attach a second OS process (or independent peer) to an existing OS `SharedMemory` SPSC ring.
    /// Validates alignment, `SHM_INIT_READY` release state, magic, version, header size, power-of-two
    /// capacity/mask, and non-revoked lifecycle gate before returning.
    pub fn attach_shared(shm_name: &str, expected_data_capacity: usize) -> Result<Self, ArenaError> {
        if expected_data_capacity == 0 || expected_data_capacity > (64 * 1024 * 1024) {
            return Err(ArenaError::InvalidCapacity);
        }
        let cap = expected_data_capacity.next_power_of_two();
        let total_len = SHM_RING_HEADER_SIZE
            .checked_add(cap)
            .ok_or(ArenaError::InvalidCapacity)?;
        let mapping = OsSharedMemoryMapping::attach(shm_name, total_len)?;
        if (mapping.ptr as usize) % std::mem::align_of::<ShmRingHeader>() != 0 {
            return Err(ArenaError::UnsupportedTransport);
        }
        // SAFETY: Mapping is at least `SHM_RING_HEADER_SIZE` bytes and 64-byte aligned.
        let hdr = unsafe { &*(mapping.ptr as *const ShmRingHeader) };
        let init = hdr.init_state.load(Ordering::Acquire);
        if init != SHM_INIT_READY {
            return Err(ArenaError::Revoked);
        }
        if hdr.magic != SHM_RING_MAGIC {
            return Err(ArenaError::InvalidCapacity);
        }
        if hdr.version != SHM_RING_VERSION {
            return Err(ArenaError::IncompatibleVersion {
                expected: SHM_RING_VERSION,
                found: hdr.version,
            });
        }
        if hdr.header_size != SHM_RING_HEADER_SIZE as u32
            || hdr.data_capacity != cap as u64
            || hdr.data_mask != (cap - 1) as u64
        {
            return Err(ArenaError::InvalidCapacity);
        }
        if (hdr.lifecycle_gate.load(Ordering::Acquire) & REVOKED_BIT) != 0 {
            return Err(ArenaError::Revoked);
        }
        Ok(Self {
            descriptor: StreamDescriptor {
                handle: RingBufferHandle {
                    id: 0,
                    generation: 1,
                },
                owner_id: format!("attached:pid:{}", std::process::id()),
                label: shm_name.to_string(),
                capacity: cap,
                transport: TransportMode::SharedMemory,
                shm_name: Some(shm_name.to_string()),
            },
            mask: cap - 1,
            storage: RingBacking::OsShared(mapping),
        })
    }

    /// Explicit crash-recovery helper for a supervisor that has verified `dead_pid` is no longer alive.
    /// Single atomic `CAS(dead_pid -> 0)` clears producer ownership ONLY if held by `dead_pid`.
    pub fn recover_crashed_producer(&self, dead_pid: u32) -> bool {
        if dead_pid == 0 {
            return false;
        }
        self.storage
            .header()
            .producer_owner_pid
            .compare_exchange(dead_pid, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Explicit crash-recovery helper for a supervisor that has verified `dead_pid` is no longer alive.
    /// Single atomic `CAS(dead_pid -> 0)` clears consumer ownership ONLY if held by `dead_pid`.
    pub fn recover_crashed_consumer(&self, dead_pid: u32) -> bool {
        if dead_pid == 0 {
            return false;
        }
        self.storage
            .header()
            .consumer_owner_pid
            .compare_exchange(dead_pid, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Inspect current producer/consumer lock owner PIDs (`0` = unlocked) for diagnostics/recovery.
    pub fn side_owner_pids(&self) -> (u32, u32) {
        let hdr = self.storage.header();
        (
            hdr.producer_owner_pid.load(Ordering::Acquire),
            hdr.consumer_owner_pid.load(Ordering::Acquire),
        )
    }

    /// Test-only / supervisor helper to simulate a crashed owner PID holding a side lock.
    pub fn try_lock_producer_as_pid(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        self.storage
            .header()
            .producer_owner_pid
            .compare_exchange(0, pid, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    #[inline]
    unsafe fn write_at_cursor(&self, cursor: usize, src: &[u8]) {
        if src.is_empty() {
            return;
        }
        let base = self.storage.data_mut_ptr();
        let cap = self.capacity();
        let start = cursor & self.mask;
        let first = src.len().min(cap - start);
        std::ptr::copy_nonoverlapping(src.as_ptr(), base.add(start), first);
        if first < src.len() {
            std::ptr::copy_nonoverlapping(src.as_ptr().add(first), base, src.len() - first);
        }
    }

    #[inline]
    unsafe fn read_at_cursor(&self, cursor: usize, dst: &mut [u8]) {
        if dst.is_empty() {
            return;
        }
        let base = self.storage.data_mut_ptr() as *const u8;
        let cap = self.capacity();
        let start = cursor & self.mask;
        let first = dst.len().min(cap - start);
        std::ptr::copy_nonoverlapping(base.add(start), dst.as_mut_ptr(), first);
        if first < dst.len() {
            std::ptr::copy_nonoverlapping(base, dst.as_mut_ptr().add(first), dst.len() - first);
        }
    }

    #[inline]
    pub fn is_revoked(&self) -> bool {
        let hdr = self.storage.header();
        (hdr.lifecycle_gate.load(Ordering::Acquire) & REVOKED_BIT) != 0
            || hdr.init_state.load(Ordering::Acquire) == SHM_INIT_REVOKED
    }

    pub(crate) fn revoke_and_drain(&self) {
        let hdr = self.storage.header();
        hdr.init_state.store(SHM_INIT_REVOKED, Ordering::Release);
        hdr.lifecycle_gate.fetch_or(REVOKED_BIT, Ordering::AcqRel);
        while (hdr.lifecycle_gate.load(Ordering::Acquire) & ACTIVE_MASK) != 0 {
            std::thread::yield_now();
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.mask + 1
    }

    #[inline]
    pub fn available_read(&self) -> usize {
        if self.is_revoked() {
            return 0;
        }
        let hdr = self.storage.header();
        let w = hdr.write_pos.load(Ordering::Acquire);
        let r = hdr.read_pos.load(Ordering::Relaxed);
        w.saturating_sub(r) as usize
    }

    #[inline]
    pub fn available_write(&self) -> usize {
        if self.is_revoked() {
            return 0;
        }
        let hdr = self.storage.header();
        let w = hdr.write_pos.load(Ordering::Relaxed);
        let r = hdr.read_pos.load(Ordering::Acquire);
        self.capacity().saturating_sub(w.saturating_sub(r) as usize)
    }

    /// Producer write: acquires both the cross-process `lifecycle_gate` and exclusive
    /// `producer_active` guard, writes up to `src.len()` bytes via contiguous wrap-around copy,
    /// and publishes `write_pos` (`Release`).
    pub fn write(&self, src: &[u8]) -> Result<usize, ArenaError> {
        let hdr = self.storage.header();
        let _op_guard = try_enter_shm_gate(&hdr.lifecycle_gate)?;
        let _side_guard = ShmSideGuard::try_acquire(&hdr.producer_owner_pid)?;

        let w = hdr.write_pos.load(Ordering::Relaxed);
        let r = hdr.read_pos.load(Ordering::Acquire);
        let cap = self.capacity() as u64;
        let free = cap.saturating_sub(w.saturating_sub(r)) as usize;
        let n = src.len().min(free);
        if n == 0 {
            return Ok(0);
        }
        // SAFETY: Enforced by `ShmSideGuard` (sole producer across threads/processes) and `[w, r + cap)` bounds.
        unsafe {
            self.write_at_cursor(w as usize, &src[..n]);
        }
        hdr.write_pos
            .store(w.wrapping_add(n as u64), Ordering::Release);
        Ok(n)
    }

    /// Zero-allocation atomic framed write: writes `[len: u32 LE][frame]` directly into the ring
    /// in one cursor publication without allocating any intermediate `Vec`.
    /// Returns `Err(ArenaError::BufferFull)` if the entire frame does not fit.
    pub fn write_framed_atomic(&self, frame: &[u8]) -> Result<usize, ArenaError> {
        let hdr = self.storage.header();
        let _op_guard = try_enter_shm_gate(&hdr.lifecycle_gate)?;
        let _side_guard = ShmSideGuard::try_acquire(&hdr.producer_owner_pid)?;

        let total = 4usize
            .checked_add(frame.len())
            .ok_or(ArenaError::OutOfBounds)?;
        let w = hdr.write_pos.load(Ordering::Relaxed);
        let r = hdr.read_pos.load(Ordering::Acquire);
        let free = (self.capacity() as u64).saturating_sub(w.saturating_sub(r)) as usize;
        if total > free {
            return Err(ArenaError::BufferFull);
        }
        let len_hdr = (frame.len() as u32).to_le_bytes();
        // SAFETY: Enforced by `ShmSideGuard` (sole producer) and `total <= free`.
        unsafe {
            self.write_at_cursor(w as usize, &len_hdr);
            self.write_at_cursor((w as usize).wrapping_add(4), frame);
        }
        hdr.write_pos
            .store(w.wrapping_add(total as u64), Ordering::Release);
        Ok(total)
    }

    /// Consumer read: acquires both the cross-process `lifecycle_gate` and exclusive
    /// `consumer_active` guard, reads up to `dst.len()` bytes after `Acquire` on `write_pos`,
    /// and publishes `read_pos` (`Release`).
    pub fn read(&self, dst: &mut [u8]) -> Result<usize, ArenaError> {
        let hdr = self.storage.header();
        let _op_guard = try_enter_shm_gate(&hdr.lifecycle_gate)?;
        let _side_guard = ShmSideGuard::try_acquire(&hdr.consumer_owner_pid)?;

        let r = hdr.read_pos.load(Ordering::Relaxed);
        let w = hdr.write_pos.load(Ordering::Acquire);
        let avail = w.saturating_sub(r) as usize;
        let n = dst.len().min(avail);
        if n == 0 {
            return Ok(0);
        }
        // SAFETY: Enforced by `ShmSideGuard` (sole consumer) and `[r, w)` bounds.
        unsafe {
            self.read_at_cursor(r as usize, &mut dst[..n]);
        }
        hdr.read_pos
            .store(r.wrapping_add(n as u64), Ordering::Release);
        Ok(n)
    }

    /// Zero-copy, zero-allocation transactional borrowed consumer: borrows the next framed message
    /// directly from the ring's shared memory as `(seg1, seg2)` (`seg2` is empty unless the frame
    /// wraps around the end of the circular buffer) and invokes `f(seg1, seg2)` synchronously while
    /// holding BOTH `lifecycle_gate` and `consumer_owner_pid`.
    ///
    /// Commit semantics:
    /// - `FrameConsumeDecision::Commit(out)` advances `read_pos` (`Release`) past the frame.
    /// - `FrameConsumeDecision::Retain(out)` leaves `read_pos` untouched so the exact frame and
    ///   sequence remain intact at the head of the ring.
    ///
    /// Soundness:
    /// - The borrowed slices lie strictly inside `[r + 4, w)`, which the producer CANNOT write
    ///   until `read_pos` is Release-stored AFTER `f` returns `Commit`.
    /// - HRTB closure signature prevents borrowed slices from escaping the consumer reservation.
    pub fn try_with_next_frame<F, R>(&self, f: F) -> Result<Option<R>, ArenaError>
    where
        F: FnOnce(&[u8], &[u8]) -> FrameConsumeDecision<R>,
    {
        let hdr = self.storage.header();
        let _op_guard = try_enter_shm_gate(&hdr.lifecycle_gate)?;
        let _side_guard = ShmSideGuard::try_acquire(&hdr.consumer_owner_pid)?;

        let r = hdr.read_pos.load(Ordering::Relaxed);
        let w = hdr.write_pos.load(Ordering::Acquire);
        let avail = w.saturating_sub(r) as usize;
        if avail < 4 {
            return Ok(None);
        }
        let mut len_hdr = [0u8; 4];
        unsafe {
            self.read_at_cursor(r as usize, &mut len_hdr);
        }
        let frame_len = u32::from_le_bytes(len_hdr) as usize;
        let total = 4usize
            .checked_add(frame_len)
            .ok_or(ArenaError::OutOfBounds)?;
        if total > self.capacity() {
            return Err(ArenaError::OutOfBounds);
        }
        if avail < total {
            return Ok(None);
        }
        let cap = self.capacity();
        let base = self.storage.data_mut_ptr() as *const u8;
        let start = ((r as usize).wrapping_add(4)) & self.mask;
        let first = frame_len.min(cap - start);
        let second = frame_len - first;
        // SAFETY: `[r, r + total) ⊆ [r, w)` is strictly disjoint from producer's `[w, r + cap)`,
        // and `read_pos` is NOT advanced unless `f(seg1, seg2)` returns `FrameConsumeDecision::Commit`.
        let (seg1, seg2) = unsafe {
            let s1 = std::slice::from_raw_parts(base.add(start), first);
            let s2 = if second > 0 {
                std::slice::from_raw_parts(base, second)
            } else {
                &[]
            };
            (s1, s2)
        };
        match f(seg1, seg2) {
            FrameConsumeDecision::Commit(out) => {
                hdr.read_pos
                    .store(r.wrapping_add(total as u64), Ordering::Release);
                Ok(Some(out))
            }
            FrameConsumeDecision::Retain(out) => Ok(Some(out)),
        }
    }

    /// Zero-copy, zero-allocation borrowed consumer that unconditionally commits `read_pos`
    /// after `f(seg1, seg2)` returns. For fallible delivery where a frame must remain intact
    /// on failure, use `try_with_next_frame`.
    pub fn with_next_frame<F, R>(&self, f: F) -> Result<Option<R>, ArenaError>
    where
        F: FnOnce(&[u8], &[u8]) -> R,
    {
        self.try_with_next_frame(|seg1, seg2| FrameConsumeDecision::Commit(f(seg1, seg2)))
    }

    /// Owned framed consumer read: copies one complete `[len: u32 LE][frame]` into an owned
    /// `bytes::Bytes` buffer (explicit boundary copy for callers that must transfer ownership
    /// across async/network boundaries; use `with_next_frame` for zero-copy in-place consumption).
    pub fn read_framed_bytes(&self) -> Result<Option<bytes::Bytes>, ArenaError> {
        self.with_next_frame(|seg1, seg2| {
            let mut buf = bytes::BytesMut::with_capacity(seg1.len() + seg2.len());
            buf.extend_from_slice(seg1);
            if !seg2.is_empty() {
                buf.extend_from_slice(seg2);
            }
            buf.freeze()
        })
    }
}

struct BufferSlot {
    generation: u32,
    region: Option<Arc<ArenaRegion>>,
}

struct RingSlot {
    generation: u32,
    ring: Option<Arc<SpscRingBuffer>>,
    endpoints_split: bool,
}

/// Process-wide general-purpose arena & SPSC ring buffer registry.
pub struct NexusSharedArena {
    next_id: AtomicU32,
    next_exec_seq: AtomicU64,
    buffers: RwLock<HashMap<u32, BufferSlot>>,
    rings: RwLock<HashMap<u32, RingSlot>>,
}

static GLOBAL_ARENA: OnceLock<Arc<NexusSharedArena>> = OnceLock::new();

impl Default for NexusSharedArena {
    fn default() -> Self {
        Self::new()
    }
}

impl NexusSharedArena {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU32::new(1),
            next_exec_seq: AtomicU64::new(1),
            buffers: RwLock::new(HashMap::new()),
            rings: RwLock::new(HashMap::new()),
        }
    }

    pub fn global() -> Arc<Self> {
        GLOBAL_ARENA
            .get_or_init(|| Arc::new(Self::new()))
            .clone()
    }

    fn alloc_slot_id(&self) -> Result<u32, ArenaError> {
        let mut cur = self.next_id.load(Ordering::Relaxed);
        loop {
            if cur == 0 || cur == u32::MAX {
                return Err(ArenaError::HandleExhausted);
            }
            match self.next_id.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(cur),
                Err(next) => cur = next,
            }
        }
    }

    /// Mint a globally unique execution owner identity (`app`, `cell_id`, monotonic `exec_seq`).
    pub fn mint_owner_id(&self, app: impl Into<String>, cell_id: impl Into<String>) -> ArenaOwnerId {
        ArenaOwnerId {
            app: app.into(),
            cell_id: cell_id.into(),
            exec_seq: self.next_exec_seq.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Allocate a flat `ArenaRegion` owned by `owner_id`.
    /// - `TransportMode::PortableCopy`: fast in-process heap buffer.
    /// - `TransportMode::SharedMemory`: real OS-backed shared-memory segment (`shm_open`+`mmap` on
    ///   Unix, `CreateFileMappingW`+`MapViewOfFile` on Windows) selectively used where cross-process
    ///   IPC eliminates copies!
    pub fn alloc_buffer(
        &self,
        owner_id: impl Into<String>,
        label: impl Into<String>,
        capacity: usize,
        transport: TransportMode,
    ) -> Result<BufferLease, ArenaError> {
        if capacity == 0 || capacity > (64 * 1024 * 1024) {
            return Err(ArenaError::InvalidCapacity);
        }
        let id = self.alloc_slot_id()?;
        let generation = 1u32;
        let handle = SharedBufferHandle { id, generation };
        let owner = owner_id.into();

        let (backing, shm_name) = match transport {
            TransportMode::PortableCopy => (ArenaBacking::Heap(vec![0u8; capacity]), None),
            TransportMode::SharedMemory => {
                let tag = format!(
                    "{}_{}_{}",
                    std::process::id(),
                    id,
                    uuid::Uuid::new_v4().simple()
                );
                let mapping = OsSharedMemoryMapping::create(&tag, capacity)?;
                let name = mapping.name().to_string();
                (ArenaBacking::OsShared(mapping), Some(name))
            }
        };

        let region = Arc::new(ArenaRegion {
            descriptor: BufferDescriptor {
                handle,
                owner_id: owner.clone(),
                label: label.into(),
                capacity,
                transport,
                shm_name: shm_name.clone(),
            },
            gate: LifecycleGate::new(),
            data: RwLock::new(backing),
        });
        let mut map = self.buffers.write().map_err(|_| ArenaError::Revoked)?;
        map.insert(
            id,
            BufferSlot {
                generation,
                region: Some(region),
            },
        );
        Ok(BufferLease {
            handle,
            owner_id: owner,
            capacity,
            shm_name,
        })
    }

    /// Allocate a lock-free `SpscRingBuffer` owned by `owner_id`.
    /// Supports both `TransportMode::SharedMemory` (OS kernel shared memory) and `PortableCopy`.
    pub fn alloc_ring(
        &self,
        owner_id: impl Into<String>,
        label: impl Into<String>,
        capacity: usize,
        transport: TransportMode,
    ) -> Result<StreamDescriptor, ArenaError> {
        let id = self.alloc_slot_id()?;
        let generation = 1u32;
        let handle = RingBufferHandle { id, generation };
        let desc = StreamDescriptor {
            handle,
            owner_id: owner_id.into(),
            label: label.into(),
            capacity,
            transport,
            shm_name: None,
        };
        let ring = Arc::new(SpscRingBuffer::new(desc)?);
        let actual_desc = ring.descriptor.clone();
        let mut map = self.rings.write().map_err(|_| ArenaError::Revoked)?;
        map.insert(
            id,
            RingSlot {
                generation,
                ring: Some(ring),
                endpoints_split: false,
            },
        );
        Ok(actual_desc)
    }

    /// Split a ring handle into one exclusive `(RingProducer, RingConsumer)` pair (can only be called once).
    pub fn split_ring(
        &self,
        handle: RingBufferHandle,
        caller_owner: Option<&str>,
    ) -> Result<(RingProducer, RingConsumer), ArenaError> {
        let mut map = self.rings.write().map_err(|_| ArenaError::Revoked)?;
        let slot = map.get_mut(&handle.id).ok_or(ArenaError::NotFound)?;
        if slot.generation != handle.generation {
            return Err(ArenaError::Revoked);
        }
        if slot.endpoints_split {
            return Err(ArenaError::Busy);
        }
        let ring = slot.ring.as_ref().ok_or(ArenaError::Revoked)?;
        if ring.is_revoked() {
            return Err(ArenaError::Revoked);
        }
        if let Some(caller) = caller_owner {
            if ring.descriptor.owner_id != caller {
                return Err(ArenaError::PermissionDenied);
            }
        }
        slot.endpoints_split = true;
        Ok((
            RingProducer { ring: ring.clone() },
            RingConsumer { ring: ring.clone() },
        ))
    }

    /// Resolve a generation-validated flat buffer region.
    pub fn get_buffer(
        &self,
        handle: SharedBufferHandle,
        caller_owner: Option<&str>,
    ) -> Result<Arc<ArenaRegion>, ArenaError> {
        let map = self.buffers.read().map_err(|_| ArenaError::Revoked)?;
        let slot = map.get(&handle.id).ok_or(ArenaError::NotFound)?;
        if slot.generation != handle.generation {
            return Err(ArenaError::Revoked);
        }
        let region = slot.region.as_ref().ok_or(ArenaError::Revoked)?;
        if region.is_revoked() {
            return Err(ArenaError::Revoked);
        }
        if let Some(caller) = caller_owner {
            if region.descriptor.owner_id != caller {
                return Err(ArenaError::PermissionDenied);
            }
        }
        Ok(region.clone())
    }

    /// Resolve a generation-validated SPSC ring buffer.
    pub fn get_ring(
        &self,
        handle: RingBufferHandle,
        caller_owner: Option<&str>,
    ) -> Result<Arc<SpscRingBuffer>, ArenaError> {
        let map = self.rings.read().map_err(|_| ArenaError::Revoked)?;
        let slot = map.get(&handle.id).ok_or(ArenaError::NotFound)?;
        if slot.generation != handle.generation {
            return Err(ArenaError::Revoked);
        }
        let ring = slot.ring.as_ref().ok_or(ArenaError::Revoked)?;
        if ring.is_revoked() {
            return Err(ArenaError::Revoked);
        }
        if let Some(caller) = caller_owner {
            if ring.descriptor.owner_id != caller {
                return Err(ArenaError::PermissionDenied);
            }
        }
        Ok(ring.clone())
    }

    /// Revoke a single ring buffer handle, draining all in-flight ops before returning.
    pub fn revoke_ring(&self, handle: RingBufferHandle) -> bool {
        let taken = if let Ok(mut map) = self.rings.write() {
            if let Some(slot) = map.get_mut(&handle.id) {
                if slot.generation == handle.generation {
                    if let Some(ring) = slot.ring.take() {
                        slot.generation = slot.generation.wrapping_add(1);
                        Some(ring)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some(ring) = taken {
            ring.revoke_and_drain();
            true
        } else {
            false
        }
    }

    /// Deterministically revoke ALL buffers and SPSC rings owned by `owner_id`, draining all
    /// in-flight operations before returning so zero post-revocation reads/writes can occur.
    pub fn revoke_owner(&self, owner_id: &str) -> usize {
        let mut taken_buffers = Vec::new();
        let mut taken_rings = Vec::new();

        if let Ok(mut map) = self.buffers.write() {
            for slot in map.values_mut() {
                let matches = slot
                    .region
                    .as_ref()
                    .map(|r| r.descriptor.owner_id == owner_id)
                    .unwrap_or(false);
                if matches {
                    if let Some(reg) = slot.region.take() {
                        slot.generation = slot.generation.wrapping_add(1);
                        taken_buffers.push(reg);
                    }
                }
            }
        }
        if let Ok(mut map) = self.rings.write() {
            for slot in map.values_mut() {
                let matches = slot
                    .ring
                    .as_ref()
                    .map(|r| r.descriptor.owner_id == owner_id)
                    .unwrap_or(false);
                if matches {
                    if let Some(r) = slot.ring.take() {
                        slot.generation = slot.generation.wrapping_add(1);
                        taken_rings.push(r);
                    }
                }
            }
        }

        let count = taken_buffers.len() + taken_rings.len();
        for reg in taken_buffers {
            reg.revoke_and_drain();
        }
        for ring in taken_rings {
            ring.revoke_and_drain();
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spsc_ring_wraparound_ordering_and_inflight_revocation() {
        let arena = NexusSharedArena::new();
        let owner_a = arena.mint_owner_id("erp", "sensor").as_canonical();
        let owner_b = arena.mint_owner_id("erp", "sensor").as_canonical();
        assert_ne!(owner_a, owner_b);

        // Genuine OS kernel SharedMemory SPSC ring with in-shm atomic header + attach_shared + zero-copy with_next_frame!
        let shm_ring_desc = arena
            .alloc_ring(&owner_a, "ipc.ring", 4096, TransportMode::SharedMemory)
            .expect("OS shared memory SPSC ring allocation must succeed");
        let shm_ring_name = shm_ring_desc
            .shm_name
            .clone()
            .expect("SharedMemory ring must expose OS shm_name");
        let shm_ring = arena.get_ring(shm_ring_desc.handle, Some(&owner_a)).unwrap();
        shm_ring.write_framed_atomic(b"RING-SHM-ZCZS").unwrap();

        let peer_ring = SpscRingBuffer::attach_shared(&shm_ring_name, 4096)
            .expect("attach_shared must validate in-shm ShmRingHeader");
        let consumed = peer_ring
            .with_next_frame(|seg1, seg2| {
                assert!(seg2.is_empty());
                assert_eq!(seg1, b"RING-SHM-ZCZS");
                seg1.len()
            })
            .unwrap();
        assert_eq!(consumed, Some(13));
        assert_eq!(shm_ring.available_read(), 0, "peer read_pos must advance creator view");
        drop(peer_ring);
        assert_eq!(arena.revoke_owner(&owner_a), 1);

        let shm_lease = arena
            .alloc_buffer(&owner_a, "ipc.shared", 4096, TransportMode::SharedMemory)
            .expect("OS shared memory buffer allocation must succeed");
        let shm_name = shm_lease.shm_name.clone().expect("shm_name present");
        let shm_reg = arena.get_buffer(shm_lease.handle, Some(&owner_a)).unwrap();
        shm_reg.write_at(0, b"OS-SHARED-ZCZS-PAYLOAD").unwrap();
        let attached = OsSharedMemoryMapping::attach(&shm_name, 4096).unwrap();
        assert_eq!(&attached.as_slice()[..22], b"OS-SHARED-ZCZS-PAYLOAD");
        drop(attached);
        assert_eq!(arena.revoke_owner(&owner_a), 1);

        let stream_a = arena
            .alloc_ring(&owner_a, "imu.stream", 16, TransportMode::PortableCopy)
            .unwrap();
        let stream_b = arena
            .alloc_ring(&owner_b, "imu.stream", 16, TransportMode::PortableCopy)
            .unwrap();

        let (mut prod_a, mut cons_a) = arena.split_ring(stream_a.handle, Some(&owner_a)).unwrap();
        // Second split MUST fail with Busy
        assert_eq!(
            arena.split_ring(stream_a.handle, Some(&owner_a)).err(),
            Some(ArenaError::Busy)
        );
        let ring_b = arena.get_ring(stream_b.handle, Some(&owner_b)).unwrap();

        // Cross-owner access MUST be rejected
        assert_eq!(
            arena.get_ring(stream_a.handle, Some(&owner_b)).err(),
            Some(ArenaError::PermissionDenied)
        );

        // Wraparound test on stream_a via exclusive typed endpoints
        assert_eq!(prod_a.write(b"0123456789").unwrap(), 10);
        let mut out = [0u8; 6];
        assert_eq!(cons_a.read(&mut out).unwrap(), 6);
        assert_eq!(&out, b"012345");
        assert_eq!(prod_a.write(b"ABCDEFGHIJKL").unwrap(), 12);
        let mut out2 = [0u8; 16];
        assert_eq!(cons_a.read(&mut out2).unwrap(), 16);
        assert_eq!(&out2, b"6789ABCDEFGHIJKL");

        // Revoking owner_a drains and invalidates stream_a immediately without affecting owner_b
        assert_eq!(arena.revoke_owner(&owner_a), 1);
        assert_eq!(prod_a.write(b"x").err(), Some(ArenaError::Revoked));
        assert_eq!(cons_a.read(&mut out).err(), Some(ArenaError::Revoked));
        assert_eq!(
            arena.get_ring(stream_a.handle, Some(&owner_a)).err(),
            Some(ArenaError::Revoked)
        );
        assert_eq!(ring_b.write(b"still-live").unwrap(), 10);
    }

    #[test]
    fn concurrent_spsc_producer_consumer_and_race_free_revocation_stress() {
        let arena = Arc::new(NexusSharedArena::new());
        let owner = arena.mint_owner_id("stress", "stream").as_canonical();
        let stream = arena
            .alloc_ring(&owner, "stress.ring", 256, TransportMode::PortableCopy)
            .unwrap();
        let ring = arena.get_ring(stream.handle, Some(&owner)).unwrap();

        // Concurrent producer + consumer + competing producer + concurrent revocation
        let r_prod1 = ring.clone();
        let r_prod2 = ring.clone();
        let r_cons = ring.clone();
        let arena_rev = arena.clone();
        let owner_rev = owner.clone();

        let t_p1 = std::thread::spawn(move || {
            let mut saw_revoked = false;
            for _ in 0..5_000 {
                match r_prod1.write(b"abcd") {
                    Ok(_) | Err(ArenaError::Busy) => {}
                    Err(ArenaError::Revoked) => {
                        saw_revoked = true;
                        break;
                    }
                    Err(e) => panic!("Unexpected producer error: {:?}", e),
                }
            }
            saw_revoked
        });

        let t_p2 = std::thread::spawn(move || {
            for _ in 0..5_000 {
                match r_prod2.write(b"wxyz") {
                    Ok(_) | Err(ArenaError::Busy) => {}
                    Err(ArenaError::Revoked) => break,
                    Err(e) => panic!("Unexpected competing producer error: {:?}", e),
                }
            }
        });

        let t_cons = std::thread::spawn(move || {
            let mut buf = [0u8; 32];
            for _ in 0..5_000 {
                match r_cons.read(&mut buf) {
                    Ok(_) | Err(ArenaError::Busy) => {}
                    Err(ArenaError::Revoked) => break,
                    Err(e) => panic!("Unexpected consumer error: {:?}", e),
                }
            }
        });

        std::thread::sleep(std::time::Duration::from_millis(2));
        assert_eq!(arena_rev.revoke_owner(&owner_rev), 1);

        // Immediately after `revoke_owner` returns, NO write or read may ever succeed
        assert_eq!(ring.write(b"post-revoke").err(), Some(ArenaError::Revoked));
        let mut post = [0u8; 8];
        assert_eq!(ring.read(&mut post).err(), Some(ArenaError::Revoked));

        let _ = t_p1.join().unwrap();
        t_p2.join().unwrap();
        t_cons.join().unwrap();
    }

    #[test]
    fn flat_buffer_bounds_and_inflight_revocation() {
        let arena = NexusSharedArena::new();
        let owner = arena.mint_owner_id("erp", "ui").as_canonical();
        let lease = arena
            .alloc_buffer(&owner, "ui.ops", 64, TransportMode::PortableCopy)
            .unwrap();
        let reg = arena.get_buffer(lease.handle, Some(&owner)).unwrap();
        assert_eq!(reg.write_at(0, b"nexus-zczs").unwrap(), 10);
        assert_eq!(reg.write_at(60, b"overflow!").err(), Some(ArenaError::OutOfBounds));

        let mut dst = [0u8; 10];
        assert_eq!(reg.read_at(0, &mut dst).unwrap(), 10);
        assert_eq!(&dst, b"nexus-zczs");

        assert_eq!(arena.revoke_owner(&owner), 1);
        assert_eq!(reg.write_at(0, b"nope").err(), Some(ArenaError::Revoked));
        assert_eq!(reg.read_at(0, &mut dst).err(), Some(ArenaError::Revoked));
    }
}
