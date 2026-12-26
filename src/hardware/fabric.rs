//! Universal Distributed Hardware Capability Fabric
//!
//! Architectural contracts (strictly distinct from CPU/GPU compute scheduling):
//! 1. **Peripheral Ownership Semantics (`PeripheralAccessMode`)**:
//!    - `Exclusive`: Single active lease (e.g., speaker output, GPIO output pin, UART).
//!    - `Shared`: Multiple concurrent read/stream leases up to `max_shared_leases` (e.g., sensor, mic).
//!    - `ExclusiveRadio`: Exclusive local radio controller & pairing state (e.g., Bluetooth adapter).
//! 2. **Host & OS Supremacy**: A mesh lease coordinates access across nodes, but NEVER overrides
//!    physical device presence, OS permissions (`ConsentProvider`), user consent, or host revocation.
//! 3. **General-Purpose ZCZS Binary Device Streaming (`NXDF` v1)**:
//!    - Fixed 32-byte binary header + raw `Bytes` payload (zero JSON/base64 wrapping).
//!    - Local session rings backed by `NexusSharedArena` SPSC ring buffers with deterministic
//!      cleanup (`revoke_owner`) on close, revocation, or disconnect.
//! 4. **Optional Negotiated Clock Sync**: Pure integer 4-timestamp offset/RTT estimator for
//!    applications that opt into timing guarantees (never required for ordinary peripheral sessions).
//! 5. **Driver-Flag Independence**: All capability, lease, authorization, and streaming contracts
//!    compile unconditionally in `core`. Feature flags (`hw-audio`, `hw-embedded`, `hw-bluetooth`)
//!    only gate optional OS peripheral discovery probes.

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::arena::{FrameConsumeDecision, NexusSharedArena, RingBufferHandle, TransportMode};
use crate::hardware::drivers::{DriverWriteError, PhysicalDeviceSession};
use crate::hardware::{requires_os_consent, HardwareClass, HardwareDevice};
use crate::iam::capabilities::Capability;

// =============================================================================
// 1. Peripheral Ownership & Lease Data Model (Distinct from Compute Slots)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeripheralAccessMode {
    /// Only one active lessee at a time (speakers, GPIO output pins, serial ports).
    Exclusive,
    /// Multiple concurrent authorized lessees up to `max_shared_leases` (sensors, authorized mics).
    Shared,
    /// Exclusive ownership of a local radio & its pairing state (Bluetooth/BLE controller).
    ExclusiveRadio,
}

impl PeripheralAccessMode {
    pub fn default_for_class(class: HardwareClass) -> Self {
        match class {
            HardwareClass::Bluetooth | HardwareClass::Nfc => Self::ExclusiveRadio,
            HardwareClass::Sensor | HardwareClass::Location | HardwareClass::Power | HardwareClass::SystemInfo => {
                Self::Shared
            }
            _ => Self::Exclusive,
        }
    }
}

/// Map a `HardwareClass` to its required Nexus `Capability` for peripheral leases & sessions.
pub fn required_capability_for_hardware_class(class: HardwareClass) -> Capability {
    match class {
        HardwareClass::Audio => Capability::HwAudio,
        HardwareClass::Camera => Capability::HwCamera,
        HardwareClass::Sensor | HardwareClass::Location | HardwareClass::Power => {
            Capability::HwSensor
        }
        HardwareClass::Biometrics => Capability::HwBiometrics,
        HardwareClass::Gpu => Capability::HwGpu,
        HardwareClass::OsUi | HardwareClass::Display => Capability::OsUi,
        HardwareClass::SystemInfo | HardwareClass::Storage | HardwareClass::Network => {
            Capability::HwInfo
        }
        HardwareClass::Bluetooth
        | HardwareClass::Usb
        | HardwareClass::Serial
        | HardwareClass::Gpio
        | HardwareClass::Nfc => Capability::HwBus,
    }
}

/// Mesh-advertised descriptor for a physical peripheral hosted by `node_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeripheralDescriptor {
    pub node_id: String,
    pub device_id: String,
    pub class: HardwareClass,
    pub name: String,
    pub vendor: String,
    pub access_mode: PeripheralAccessMode,
    #[serde(default = "default_max_shared")]
    pub max_shared_leases: u32,
    pub requires_os_consent: bool,
    pub available: bool,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
    pub advertised_at_ms: u64,
}

fn default_max_shared() -> u32 {
    8
}

impl MeshPeripheralDescriptor {
    pub fn from_hardware_device(node_id: &str, dev: &HardwareDevice, now_ms: u64) -> Self {
        let cap = required_capability_for_hardware_class(dev.class);
        let access_mode = dev
            .metadata
            .get("access_mode")
            .and_then(|v| v.as_str())
            .and_then(|s| match s {
                "exclusive" => Some(PeripheralAccessMode::Exclusive),
                "shared" => Some(PeripheralAccessMode::Shared),
                "exclusive_radio" => Some(PeripheralAccessMode::ExclusiveRadio),
                _ => None,
            })
            .unwrap_or_else(|| PeripheralAccessMode::default_for_class(dev.class));
        let max_shared = dev
            .metadata
            .get("max_shared_leases")
            .and_then(|v| v.as_u64())
            .map(|n| n.clamp(1, 64) as u32)
            .unwrap_or(if access_mode == PeripheralAccessMode::Shared {
                8
            } else {
                1
            });
        Self {
            node_id: node_id.to_string(),
            device_id: dev.id.clone(),
            class: dev.class,
            name: dev.name.clone(),
            vendor: dev.vendor.clone(),
            access_mode,
            max_shared_leases: max_shared,
            requires_os_consent: requires_os_consent(cap),
            available: dev.available,
            capabilities: dev.capabilities.clone(),
            metadata: dev.metadata.clone(),
            advertised_at_ms: now_ms,
        }
    }

    pub fn catalog_key(&self) -> String {
        format!("{}/{}", self.node_id, self.device_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeripheralLeaseState {
    Active,
    Released,
    RevokedByHost,
    Disconnected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeripheralLeaseRecord {
    pub lease_id: String,
    pub node_id: String,
    pub device_id: String,
    pub lessee_id: String,
    pub access_mode: PeripheralAccessMode,
    pub fencing_epoch: u64,
    pub expires_at_ms: u64,
    pub state: PeripheralLeaseState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_reason: Option<String>,
    /// True ONLY when the application explicitly negotiated mesh clock sync for this session.
    #[serde(default)]
    pub clock_sync_enabled: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub committed_index: u64,
}

// =============================================================================
// 2. ZCZS General-Purpose Binary Device Streaming Protocol (`NXDF` v1)
// =============================================================================

pub const DEVICE_FRAME_MAGIC: [u8; 4] = *b"NXDF";
pub const DEVICE_FRAME_VERSION: u16 = 1;
pub const DEVICE_FRAME_FLAG_HAS_MESH_TS: u32 = 1 << 0;

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceFrameKind {
    Data = 1,
    Control = 2,
    ClockPing = 3,
    ClockPong = 4,
    EndOfStream = 5,
}

impl DeviceFrameKind {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Data),
            2 => Some(Self::Control),
            3 => Some(Self::ClockPing),
            4 => Some(Self::ClockPong),
            5 => Some(Self::EndOfStream),
            _ => None,
        }
    }
}

/// Fixed 32-byte binary header for zero-copy device stream frames (audio PCM, camera frames,
/// BLE GATT notifications, sensor packets, GPIO pin masks, serial bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceFrameHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub kind: u16,
    pub flags: u32,
    pub payload_len: u32,
    pub seq: u64,
    pub mesh_timestamp_ns: u64,
}

impl DeviceFrameHeader {
    pub const SIZE: usize = 32;

    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.magic);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.kind.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        out[16..24].copy_from_slice(&self.seq.to_le_bytes());
        out[24..32].copy_from_slice(&self.mesh_timestamp_ns.to_le_bytes());
        out
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            magic: [bytes[0], bytes[1], bytes[2], bytes[3]],
            version: u16::from_le_bytes([bytes[4], bytes[5]]),
            kind: u16::from_le_bytes([bytes[6], bytes[7]]),
            flags: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            payload_len: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            seq: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
            mesh_timestamp_ns: u64::from_le_bytes(bytes[24..32].try_into().ok()?),
        })
    }
}

/// Encode a ZCZS `NXDF` v1 binary frame with zero base64 or JSON serialization.
pub fn encode_device_frame(
    kind: DeviceFrameKind,
    seq: u64,
    mesh_timestamp_ns: Option<u64>,
    payload: &[u8],
) -> Bytes {
    let flags = if mesh_timestamp_ns.is_some() {
        DEVICE_FRAME_FLAG_HAS_MESH_TS
    } else {
        0
    };
    let hdr = DeviceFrameHeader {
        magic: DEVICE_FRAME_MAGIC,
        version: DEVICE_FRAME_VERSION,
        kind: kind as u16,
        flags,
        payload_len: payload.len() as u32,
        seq,
        mesh_timestamp_ns: mesh_timestamp_ns.unwrap_or(0),
    };
    let mut buf = BytesMut::with_capacity(DeviceFrameHeader::SIZE + payload.len());
    buf.put_slice(&hdr.to_le_bytes());
    buf.put_slice(payload);
    buf.freeze()
}

/// Zero-copy borrowed decode of an `NXDF` v1 binary frame from a contiguous slice.
pub fn decode_device_frame_borrowed(raw: &[u8]) -> Result<(DeviceFrameHeader, &[u8]), String> {
    let (hdr, p1, p2) = decode_device_frame_segmented(raw, &[])?;
    debug_assert!(p2.is_empty());
    Ok((hdr, p1))
}

/// Zero-allocation segmented decode of an `NXDF` v1 binary frame across two circular-ring slices
/// `(seg1, seg2)`.
///
/// - Decodes the fixed 32-byte header into a stack `[u8; 32]` (ZERO heap allocation even when the
///   header itself straddles circular ring wraparound).
/// - Returns borrowed `(payload_seg1, payload_seg2)` pointing directly into `(seg1, seg2)`.
/// - When the entire payload is contiguous in one segment, returns `(hdr, payload, &[])`.
pub fn decode_device_frame_segmented<'a>(
    seg1: &'a [u8],
    seg2: &'a [u8],
) -> Result<(DeviceFrameHeader, &'a [u8], &'a [u8]), String> {
    let total_len = seg1
        .len()
        .checked_add(seg2.len())
        .ok_or_else(|| "NXDF segmented frame length overflow".to_string())?;
    if total_len < DeviceFrameHeader::SIZE {
        return Err("Truncated NXDF device frame header".to_string());
    }

    let mut hdr_buf = [0u8; DeviceFrameHeader::SIZE];
    let h1 = seg1.len().min(DeviceFrameHeader::SIZE);
    hdr_buf[..h1].copy_from_slice(&seg1[..h1]);
    if h1 < DeviceFrameHeader::SIZE {
        let h2 = DeviceFrameHeader::SIZE - h1;
        hdr_buf[h1..].copy_from_slice(&seg2[..h2]);
    }

    let hdr = DeviceFrameHeader::from_le_bytes(&hdr_buf)
        .ok_or_else(|| "Truncated NXDF device frame header".to_string())?;
    if hdr.magic != DEVICE_FRAME_MAGIC {
        return Err("Invalid NXDF device frame magic".to_string());
    }
    if hdr.version != DEVICE_FRAME_VERSION {
        return Err(format!(
            "Unsupported NXDF device frame version {}",
            hdr.version
        ));
    }
    let payload_len = hdr.payload_len as usize;
    let end = DeviceFrameHeader::SIZE
        .checked_add(payload_len)
        .ok_or_else(|| "NXDF payload length overflow".to_string())?;
    if total_len < end {
        return Err(format!(
            "Truncated NXDF payload (needed {} bytes, have {})",
            end, total_len
        ));
    }

    if payload_len == 0 {
        return Ok((hdr, &[], &[]));
    }

    if seg1.len() >= DeviceFrameHeader::SIZE {
        let rem1 = &seg1[DeviceFrameHeader::SIZE..];
        let p1_len = payload_len.min(rem1.len());
        let p1 = &rem1[..p1_len];
        let p2_len = payload_len - p1_len;
        let p2 = &seg2[..p2_len];
        if p1.is_empty() {
            Ok((hdr, p2, &[]))
        } else {
            Ok((hdr, p1, p2))
        }
    } else {
        let h2 = DeviceFrameHeader::SIZE - seg1.len();
        Ok((hdr, &seg2[h2..h2 + payload_len], &[]))
    }
}

// =============================================================================
// 3. Optional Negotiated Mesh Clock Offset Estimator (NTP/PTP 4-Timestamp)
// =============================================================================

pub fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockSyncEstimate {
    /// Estimated clock offset to add to local clock to match coordinator clock (`(t2-t1 + t3-t4) / 2`).
    pub offset_ns: i64,
    /// Measured network round-trip time excluding remote processing (`(t4-t1) - (t3-t2)`).
    pub rtt_ns: u64,
}

/// Compute clock offset & RTT from a standard 4-timestamp exchange (`t1` client send,
/// `t2` server receive, `t3` server send, `t4` client receive).
pub fn estimate_clock_offset_ns(t1: u64, t2: u64, t3: u64, t4: u64) -> ClockSyncEstimate {
    let d1 = (t2 as i128) - (t1 as i128);
    let d2 = (t3 as i128) - (t4 as i128);
    let offset = ((d1 + d2) / 2).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let total = (t4 as i128).saturating_sub(t1 as i128);
    let remote = (t3 as i128).saturating_sub(t2 as i128);
    let rtt = (total - remote).max(0) as u64;
    ClockSyncEstimate {
        offset_ns: offset,
        rtt_ns: rtt,
    }
}

// =============================================================================
// 4. Local Host Device Session Manager (`NexusSharedArena` SPSC Ring Backed)
// =============================================================================

/// Classification of an explicit TX delivery failure on an attached physical peripheral driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxFailureKind {
    /// Driver returned `Ok(0)` (zero progress; distinct from `EAGAIN`). Frame retained, TX not fenced.
    ZeroProgress,
    /// Driver returned `DriverWriteError::WouldBlock` (guaranteed 0 side-effects). Frame retained, TX not fenced.
    WouldBlock,
    /// Pre-write / validation / contiguous-boundary rejection before OS I/O (guaranteed 0 side-effects). Frame retained, TX not fenced.
    PreWriteError,
    /// Hardware received `0 < written < requested` bytes. Frame retained AND TX fenced to prevent duplicate device actions.
    PartialWrite,
    /// OS write/ioctl failed where zero side-effects cannot be guaranteed. Frame retained AND TX fenced.
    AmbiguousDriverError,
    /// Corrupt NXDF frame at head of TX ring. Frame retained AND TX fenced.
    CorruptFrame,
}

/// Structured record of the most recent physical TX failure preserved for caller inspection & resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxFailureRecord {
    pub seq: u64,
    pub requested_bytes: usize,
    pub written_bytes: usize,
    pub kind: TxFailureKind,
    pub error: String,
    pub retained_in_ring: bool,
    pub tx_fenced: bool,
}

struct ActiveDeviceSession {
    lease_id: String,
    device_id: String,
    fencing_epoch: u64,
    owner_tag: String,
    /// Outbound (app/mesh -> host/physical driver) SPSC ring.
    tx_ring: RingBufferHandle,
    tx_transport: TransportMode,
    tx_shm_name: Option<String>,
    /// Inbound (physical driver -> app/mesh consumer) SPSC ring (strictly separate from `tx_ring`).
    rx_ring: RingBufferHandle,
    rx_transport: TransportMode,
    rx_shm_name: Option<String>,
    physical_driver: Option<Arc<dyn PhysicalDeviceSession>>,
    rx_seq: u64,
    frames_in: u64,
    bytes_in: u64,
    backpressure_rejects: u64,
    /// Set to `true` after a `PartialWrite`, `AmbiguousDriverError`, or `CorruptFrame` fault.
    /// Blocks all subsequent `push_frame` and `retry_retained_tx` calls until explicitly resolved
    /// via `discard_faulted_tx_frame()` or `close_session()`.
    tx_fenced: bool,
    last_tx_failure: Option<TxFailureRecord>,
}

/// Manages active local peripheral streaming sessions on a host node with separate TX and RX
/// OS-backed `NexusSharedArena` SPSC rings (`TransportMode::SharedMemory`, falling back explicitly
/// to `PortableCopy` only if OS shm is unavailable).
///
/// Strict SPSC & delivery invariants:
/// - `push_frame` NEVER performs consumer reads on `tx_ring`; full rings return observable
///   deterministic backpressure errors immediately.
/// - Capacity is checked BEFORE writing to an attached physical driver so a backpressured frame
///   never mutates physical hardware.
/// - Physical driver partial writes (`written < payload.len()`) fail explicitly with exact byte
///   counts and are NEVER blindly retried (avoiding duplicate physical side-effects).
/// - When a physical driver is attached, `pop_frame` drains ONLY `rx_ring` (populated via
///   `poll_driver_rx`); when no physical driver is attached, `pop_frame` drains ONLY `tx_ring`.
#[derive(Default)]
pub struct LocalDeviceSessionManager {
    sessions: RwLock<BTreeMap<String, ActiveDeviceSession>>,
}

impl LocalDeviceSessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_session_ring(
        owner_tag: &str,
        label: &str,
        capacity: usize,
    ) -> Result<crate::arena::StreamDescriptor, String> {
        match NexusSharedArena::global().alloc_ring(
            owner_tag,
            label,
            capacity,
            TransportMode::SharedMemory,
        ) {
            Ok(d) => Ok(d),
            Err(_) => NexusSharedArena::global()
                .alloc_ring(owner_tag, label, capacity, TransportMode::PortableCopy)
                .map_err(|e| format!("Failed to allocate device session SPSC ring: {}", e)),
        }
    }

    pub fn ensure_session(
        &self,
        lease_id: &str,
        device_id: &str,
        fencing_epoch: u64,
    ) -> Result<(), String> {
        self.ensure_session_with_capacity(lease_id, device_id, fencing_epoch, 256 * 1024)
    }

    pub fn ensure_session_with_capacity(
        &self,
        lease_id: &str,
        device_id: &str,
        fencing_epoch: u64,
        ring_capacity: usize,
    ) -> Result<(), String> {
        let mut map = self
            .sessions
            .write()
            .map_err(|_| "Device session map lock poisoned".to_string())?;
        if let Some(existing) = map.get(lease_id) {
            if existing.fencing_epoch == fencing_epoch {
                return Ok(());
            }
            // Stale epoch -> tear down old session first!
            if let Some(ref drv) = existing.physical_driver {
                drv.close();
            }
            NexusSharedArena::global().revoke_owner(&existing.owner_tag);
        }
        let owner_tag = format!("dev-session:{}:e{}", lease_id, fencing_epoch);
        let tx_desc =
            Self::alloc_session_ring(&owner_tag, &format!("{}:tx", device_id), ring_capacity)?;
        let rx_desc =
            Self::alloc_session_ring(&owner_tag, &format!("{}:rx", device_id), ring_capacity)?;
        map.insert(
            lease_id.to_string(),
            ActiveDeviceSession {
                lease_id: lease_id.to_string(),
                device_id: device_id.to_string(),
                fencing_epoch,
                owner_tag,
                tx_ring: tx_desc.handle,
                tx_transport: tx_desc.transport,
                tx_shm_name: tx_desc.shm_name,
                rx_ring: rx_desc.handle,
                rx_transport: rx_desc.transport,
                rx_shm_name: rx_desc.shm_name,
                physical_driver: None,
                rx_seq: 0,
                frames_in: 0,
                bytes_in: 0,
                backpressure_rejects: 0,
                tx_fenced: false,
                last_tx_failure: None,
            },
        );
        Ok(())
    }

    /// Attach a real OS physical peripheral driver (`LinuxSerialDriver`, `LinuxGpioV2Driver`,
    /// `LinuxI2cDriver`, `LinuxSpiDriver`, `LinuxAlsaPcmDriver`, `LinuxBluetoothHciDriver`,
    /// `WindowsWaveOutDriver`) to an active lease session!
    pub fn attach_physical_driver(
        &self,
        lease_id: &str,
        device_id: &str,
        fencing_epoch: u64,
        driver: Arc<dyn PhysicalDeviceSession>,
    ) -> Result<(), String> {
        self.ensure_session(lease_id, device_id, fencing_epoch)?;
        let mut map = self
            .sessions
            .write()
            .map_err(|_| "Device session map lock poisoned".to_string())?;
        let sess = map
            .get_mut(lease_id)
            .ok_or_else(|| format!("Device session '{}' not found", lease_id))?;
        if let Some(old) = sess.physical_driver.replace(driver) {
            old.close();
        }
        Ok(())
    }

    /// Attempt to open & attach a real OS physical driver via `open_physical_driver_for_device`.
    /// Only eagerly allocates a local session + SHM arena ring when a real physical driver
    /// actually opens (avoiding wasted SHM rings for idle leases without OS drivers; those lazily
    /// allocate on first `push_frame` or explicit `attach_physical_driver`).
    pub fn open_session_with_physical_driver(
        &self,
        lease_id: &str,
        device_id: &str,
        fencing_epoch: u64,
    ) -> Result<crate::hardware::drivers::PhysicalDriverAttachOutcome, String> {
        if let Some(existing_name) = self.physical_driver_name(lease_id) {
            return Ok(crate::hardware::drivers::PhysicalDriverAttachOutcome::Attached {
                driver_name: existing_name.to_string(),
            });
        }
        match crate::hardware::drivers::open_physical_driver_for_device(device_id) {
            Ok(drv) => {
                let dname = drv.driver_name().to_string();
                self.attach_physical_driver(lease_id, device_id, fencing_epoch, drv)?;
                Ok(crate::hardware::drivers::PhysicalDriverAttachOutcome::Attached {
                    driver_name: dname,
                })
            }
            Err(outcome) => Ok(outcome),
        }
    }

    /// Returns `true` if a real physical driver is currently attached to this lease session.
    pub fn has_physical_driver(&self, lease_id: &str) -> bool {
        self.sessions
            .read()
            .ok()
            .and_then(|m| m.get(lease_id).map(|s| s.physical_driver.is_some()))
            .unwrap_or(false)
    }

    /// Returns the attached physical driver name (if any) for observability.
    pub fn physical_driver_name(&self, lease_id: &str) -> Option<&'static str> {
        self.sessions
            .read()
            .ok()
            .and_then(|m| {
                m.get(lease_id)
                    .and_then(|s| s.physical_driver.as_ref().map(|d| d.driver_name()))
            })
    }

    /// Inspect `(tx_fenced, last_tx_failure)` for an active lease session.
    pub fn session_tx_fault_status(
        &self,
        lease_id: &str,
    ) -> Option<(bool, Option<TxFailureRecord>)> {
        let map = self.sessions.read().ok()?;
        let s = map.get(lease_id)?;
        Some((s.tx_fenced, s.last_tx_failure.clone()))
    }

    /// Inspect the active TX ring transport mode (`SharedMemory` vs `PortableCopy`) and OS `shm_name`.
    pub fn session_transport_info(&self, lease_id: &str) -> Option<(TransportMode, Option<String>)> {
        let map = self.sessions.read().ok()?;
        let s = map.get(lease_id)?;
        Some((s.tx_transport, s.tx_shm_name.clone()))
    }

    /// Inspect the active RX ring transport mode and OS `shm_name`.
    pub fn session_rx_transport_info(
        &self,
        lease_id: &str,
    ) -> Option<(TransportMode, Option<String>)> {
        let map = self.sessions.read().ok()?;
        let s = map.get(lease_id)?;
        Some((s.rx_transport, s.rx_shm_name.clone()))
    }

    /// Inspect deterministic backpressure rejection counter for observability.
    pub fn session_backpressure_rejects(&self, lease_id: &str) -> u64 {
        self.sessions
            .read()
            .ok()
            .and_then(|m| m.get(lease_id).map(|s| s.backpressure_rejects))
            .unwrap_or(0)
    }

    /// Inspect structured metadata for the last TX failure on this session (if any).
    pub fn last_tx_failure(&self, lease_id: &str) -> Option<TxFailureRecord> {
        self.sessions
            .read()
            .ok()
            .and_then(|m| m.get(lease_id).and_then(|s| s.last_tx_failure.clone()))
    }

    /// Returns `true` when the session's TX path is fenced after a partial write or ambiguous
    /// driver error and requires explicit `discard_faulted_tx_frame()` or `close_session()`.
    pub fn is_tx_fenced(&self, lease_id: &str) -> bool {
        self.sessions
            .read()
            .ok()
            .and_then(|m| m.get(lease_id).map(|s| s.tx_fenced))
            .unwrap_or(false)
    }

    /// Number of unconsumed bytes currently queued/retained in the session's TX SPSC ring.
    pub fn tx_pending_bytes(&self, lease_id: &str) -> usize {
        let map = match self.sessions.read() {
            Ok(m) => m,
            Err(_) => return 0,
        };
        let Some(sess) = map.get(lease_id) else {
            return 0;
        };
        NexusSharedArena::global()
            .get_ring(sess.tx_ring, Some(&sess.owner_tag))
            .map(|r| r.available_read())
            .unwrap_or(0)
    }

    /// Explicit TX-ring consumer for an attached physical driver:
    /// - Uses `try_with_next_frame` so `read_pos` advances ONLY on `FrameConsumeDecision::Commit`.
    /// - Uses zero-allocation `decode_device_frame_segmented` + `drv.write_frame_vectored(kind, p1, p2)`.
    /// - Retains the exact frame in `tx_ring` on any non-full outcome:
    ///   - `Ok(0)` / `WouldBlock` / `PreWrite`: retained without fencing (`retry_retained_tx` allowed).
    ///   - `PartialWrite` (`0 < n < total`) / `Ambiguous` / `CorruptFrame`: retained AND sets
    ///     `tx_fenced = true` so subsequent `push_frame` and automatic/explicit replay are blocked
    ///     until `discard_faulted_tx_frame()` or `close_session()`.
    fn flush_driver_tx_locked(sess: &mut ActiveDeviceSession) -> Result<usize, String> {
        if sess.tx_fenced {
            let reason = sess
                .last_tx_failure
                .as_ref()
                .map(|f| f.error.as_str())
                .unwrap_or("prior fault");
            return Err(format!(
                "Device session '{}' TX is fenced ({}); inspect last_tx_failure() and call discard_faulted_tx_frame() or close_session()",
                sess.lease_id, reason
            ));
        }
        let Some(ref drv) = sess.physical_driver else {
            return Ok(0);
        };
        let drv = drv.clone();
        let ring = NexusSharedArena::global()
            .get_ring(sess.tx_ring, Some(&sess.owner_tag))
            .map_err(|e| format!("Device session TX ring unavailable: {}", e))?;

        let mut total_delivered = 0usize;
        while ring.available_read() > 0 {
            let outcome = ring
                .try_with_next_frame(|seg1, seg2| -> FrameConsumeDecision<Result<usize, TxFailureRecord>> {
                    let (hdr, p1, p2) = match decode_device_frame_segmented(seg1, seg2) {
                        Ok(decoded) => decoded,
                        Err(e) => {
                            return FrameConsumeDecision::Retain(Err(TxFailureRecord {
                                seq: 0,
                                requested_bytes: seg1.len() + seg2.len(),
                                written_bytes: 0,
                                kind: TxFailureKind::CorruptFrame,
                                error: format!(
                                    "Corrupt NXDF frame in TX ring for '{}': {}",
                                    drv.device_id(),
                                    e
                                ),
                                retained_in_ring: true,
                                tx_fenced: true,
                            }));
                        }
                    };
                    let requested = p1.len() + p2.len();
                    let kind =
                        DeviceFrameKind::from_u16(hdr.kind).unwrap_or(DeviceFrameKind::Data);
                    match drv.write_frame_vectored(kind, p1, p2) {
                        Ok(written) if written == requested => {
                            FrameConsumeDecision::Commit(Ok(written))
                        }
                        Ok(0) => FrameConsumeDecision::Retain(Err(TxFailureRecord {
                            seq: hdr.seq,
                            requested_bytes: requested,
                            written_bytes: 0,
                            kind: TxFailureKind::ZeroProgress,
                            error: format!(
                                "Physical driver '{}' made zero progress (0/{} bytes for seq {}); frame retained in TX ring",
                                drv.device_id(),
                                requested,
                                hdr.seq
                            ),
                            retained_in_ring: true,
                            tx_fenced: false,
                        })),
                        Ok(written) => FrameConsumeDecision::Retain(Err(TxFailureRecord {
                            seq: hdr.seq,
                            requested_bytes: requested,
                            written_bytes: written,
                            kind: TxFailureKind::PartialWrite,
                            error: format!(
                                "Partial physical write on '{}' ({}/{} bytes written for seq {}); frame retained and TX fenced (not retried to avoid duplicate device action)",
                                drv.device_id(),
                                written,
                                requested,
                                hdr.seq
                            ),
                            retained_in_ring: true,
                            tx_fenced: true,
                        })),
                        Err(DriverWriteError::WouldBlock(msg)) => {
                            FrameConsumeDecision::Retain(Err(TxFailureRecord {
                                seq: hdr.seq,
                                requested_bytes: requested,
                                written_bytes: 0,
                                kind: TxFailureKind::WouldBlock,
                                error: msg,
                                retained_in_ring: true,
                                tx_fenced: false,
                            }))
                        }
                        Err(DriverWriteError::PreWrite(msg)) => {
                            FrameConsumeDecision::Retain(Err(TxFailureRecord {
                                seq: hdr.seq,
                                requested_bytes: requested,
                                written_bytes: 0,
                                kind: TxFailureKind::PreWriteError,
                                error: msg,
                                retained_in_ring: true,
                                tx_fenced: false,
                            }))
                        }
                        Err(DriverWriteError::Ambiguous(msg)) => {
                            FrameConsumeDecision::Retain(Err(TxFailureRecord {
                                seq: hdr.seq,
                                requested_bytes: requested,
                                written_bytes: 0,
                                kind: TxFailureKind::AmbiguousDriverError,
                                error: format!(
                                    "Ambiguous physical driver error on '{}' for seq {}: {}; frame retained and TX fenced",
                                    drv.device_id(),
                                    hdr.seq,
                                    msg
                                ),
                                retained_in_ring: true,
                                tx_fenced: true,
                            }))
                        }
                    }
                })
                .map_err(|e| format!("TX ring consumer read failed: {}", e))?;

            match outcome {
                Some(Ok(written)) => {
                    sess.last_tx_failure = None;
                    total_delivered += written;
                }
                Some(Err(rec)) => {
                    let msg = rec.error.clone();
                    if rec.tx_fenced {
                        sess.tx_fenced = true;
                    }
                    sess.last_tx_failure = Some(rec);
                    return Err(msg);
                }
                None => break,
            }
        }
        Ok(total_delivered)
    }

    /// Explicitly retry delivering a retained non-fenced TX frame (e.g., after `ZeroProgress`,
    /// `WouldBlock`, or a resolved `PreWriteError`). Refuses to replay if the session is fenced
    /// (`PartialWrite` / `AmbiguousDriverError`).
    pub fn retry_retained_tx(&self, lease_id: &str) -> Result<usize, String> {
        let mut map = self
            .sessions
            .write()
            .map_err(|_| "Device session map lock poisoned".to_string())?;
        let sess = map
            .get_mut(lease_id)
            .ok_or_else(|| format!("Device session '{}' not found", lease_id))?;
        Self::flush_driver_tx_locked(sess)
    }

    /// Explicitly resolve a TX fault (or discard a retained head frame): consumes and returns the
    /// retained frame at the head of `tx_ring`, clears `tx_fenced` and `last_tx_failure`, and
    /// re-enables subsequent TX submissions.
    pub fn discard_faulted_tx_frame(&self, lease_id: &str) -> Result<Option<Bytes>, String> {
        let mut map = self
            .sessions
            .write()
            .map_err(|_| "Device session map lock poisoned".to_string())?;
        let sess = map
            .get_mut(lease_id)
            .ok_or_else(|| format!("Device session '{}' not found", lease_id))?;
        let ring = NexusSharedArena::global()
            .get_ring(sess.tx_ring, Some(&sess.owner_tag))
            .map_err(|e| format!("Device session TX ring unavailable: {}", e))?;
        let discarded = ring
            .read_framed_bytes()
            .map_err(|e| format!("Failed to discard retained TX frame: {}", e))?;
        sess.tx_fenced = false;
        sess.last_tx_failure = None;
        Ok(discarded)
    }

    /// Push a validated raw `NXDF` binary frame onto the session's outbound `tx_ring`.
    /// - Immediately rejects if `tx_fenced == true` (after partial write or ambiguous driver error)
    ///   without touching `tx_ring` or physical hardware.
    /// - Enforces strict SPSC ownership (never calls consumer reads from producer path on overflow).
    /// - Checks `tx_ring` capacity BEFORE enqueuing or touching any physical hardware.
    /// - When a physical driver is attached, `flush_driver_tx_locked` delivers via zero-allocation
    ///   `try_with_next_frame` + `decode_device_frame_segmented` + `write_frame_vectored`.
    pub fn push_frame(
        &self,
        lease_id: &str,
        device_id: &str,
        fencing_epoch: u64,
        raw_frame: Bytes,
    ) -> Result<(u64, u64, bool), String> {
        let (_hdr, _payload) = decode_device_frame_borrowed(&raw_frame)?;
        self.ensure_session(lease_id, device_id, fencing_epoch)?;

        let mut map = self
            .sessions
            .write()
            .map_err(|_| "Device session map lock poisoned".to_string())?;
        let sess = map
            .get_mut(lease_id)
            .ok_or_else(|| format!("Device session '{}' not found", lease_id))?;

        // 0. Fence guard BEFORE touching `tx_ring` or physical hardware!
        if sess.tx_fenced {
            let reason = sess
                .last_tx_failure
                .as_ref()
                .map(|f| f.error.as_str())
                .unwrap_or("prior fault");
            return Err(format!(
                "Device session '{}' TX is fenced ({}); inspect last_tx_failure() and call discard_faulted_tx_frame() or close_session()",
                lease_id, reason
            ));
        }

        let ring = NexusSharedArena::global()
            .get_ring(sess.tx_ring, Some(&sess.owner_tag))
            .map_err(|e| format!("Device session TX ring unavailable: {}", e))?;

        // 1. Deterministic backpressure check BEFORE touching `tx_ring` or physical hardware!
        let needed = 4usize
            .checked_add(raw_frame.len())
            .ok_or_else(|| "NXDF frame size overflow".to_string())?;
        if ring.available_write() < needed {
            sess.backpressure_rejects += 1;
            return Err(format!(
                "Device session '{}' TX ring full (backpressure: needed {} bytes, free {} bytes)",
                lease_id,
                needed,
                ring.available_write()
            ));
        }

        // 2. Enqueue framed bytes into `tx_ring` via zero-allocation `write_framed_atomic`.
        match ring.write_framed_atomic(&raw_frame) {
            Ok(_) => {}
            Err(crate::arena::ArenaError::BufferFull) => {
                sess.backpressure_rejects += 1;
                return Err(format!(
                    "Device session '{}' TX ring full (backpressure)",
                    lease_id
                ));
            }
            Err(e) => return Err(format!("TX ring write failed: {}", e)),
        }

        // 3. Explicit physical-driver consumer drains `tx_ring` zero-copy with transactional commit/retain.
        if sess.physical_driver.is_some() {
            Self::flush_driver_tx_locked(sess)?;
        }

        sess.frames_in += 1;
        sess.bytes_in += raw_frame.len() as u64;
        Ok((sess.frames_in, sess.bytes_in, true))
    }

    /// Explicit single-producer RX poll: checks `rx_ring` available write space BEFORE reading
    /// from the physical driver so bytes are NEVER consumed from hardware and then dropped on
    /// backpressure! Caps the read slice to `(avail - 36).min(4096)` so enqueue is guaranteed.
    pub fn poll_driver_rx(&self, lease_id: &str) -> Result<usize, String> {
        let mut map = self
            .sessions
            .write()
            .map_err(|_| "Device session map lock poisoned".to_string())?;
        let sess = map
            .get_mut(lease_id)
            .ok_or_else(|| format!("Device session '{}' not found", lease_id))?;
        let Some(ref drv) = sess.physical_driver else {
            return Ok(0);
        };
        let ring = NexusSharedArena::global()
            .get_ring(sess.rx_ring, Some(&sess.owner_tag))
            .map_err(|e| format!("Device session RX ring unavailable: {}", e))?;

        // Overhead per framed NXDF message in ring: 4B length prefix + 32B DeviceFrameHeader = 36B.
        const RX_FRAME_OVERHEAD: usize = 4 + DeviceFrameHeader::SIZE;
        let avail = ring.available_write();
        if avail <= RX_FRAME_OVERHEAD {
            sess.backpressure_rejects += 1;
            return Err(format!(
                "Device session '{}' RX ring full (backpressure: free {} bytes); physical device not read",
                lease_id, avail
            ));
        }
        let max_payload = (avail - RX_FRAME_OVERHEAD).min(4096);
        let mut rx_buf = [0u8; 4096];
        let n = drv.read_frame(&mut rx_buf[..max_payload])?;
        if n == 0 {
            return Ok(0);
        }
        sess.rx_seq += 1;
        let frame = encode_device_frame(
            DeviceFrameKind::Data,
            sess.rx_seq,
            Some(now_unix_ns()),
            &rx_buf[..n],
        );
        match ring.write_framed_atomic(&frame) {
            Ok(_) => Ok(n),
            Err(crate::arena::ArenaError::BufferFull) => {
                sess.backpressure_rejects += 1;
                Err(format!(
                    "Device session '{}' RX ring full (backpressure)",
                    lease_id
                ))
            }
            Err(e) => Err(format!("RX ring write failed: {}", e)),
        }
    }

    /// Zero-copy borrowed consumer over the active consumer ring (`rx_ring` when a physical driver
    /// is attached; `tx_ring` for software/mesh loopback sessions).
    pub fn with_next_frame<F, R>(&self, lease_id: &str, f: F) -> Option<R>
    where
        F: FnOnce(&[u8], &[u8]) -> R,
    {
        let has_driver = self
            .sessions
            .read()
            .ok()?
            .get(lease_id)?
            .physical_driver
            .is_some();
        if has_driver {
            let _ = self.poll_driver_rx(lease_id);
        }
        let map = self.sessions.read().ok()?;
        let sess = map.get(lease_id)?;
        let handle = if has_driver {
            sess.rx_ring
        } else {
            sess.tx_ring
        };
        let ring = NexusSharedArena::global()
            .get_ring(handle, Some(&sess.owner_tag))
            .ok()?;
        ring.with_next_frame(f).ok().flatten()
    }

    /// Drain the next raw `NXDF` binary frame from the session's authoritative consumer ring
    /// (`rx_ring` when a physical driver is attached; `tx_ring` when no physical driver is attached).
    pub fn pop_frame(&self, lease_id: &str) -> Option<Bytes> {
        let has_driver = self
            .sessions
            .read()
            .ok()?
            .get(lease_id)?
            .physical_driver
            .is_some();
        if has_driver {
            let _ = self.poll_driver_rx(lease_id);
        }
        let map = self.sessions.read().ok()?;
        let sess = map.get(lease_id)?;
        let handle = if has_driver {
            sess.rx_ring
        } else {
            sess.tx_ring
        };
        let ring = NexusSharedArena::global()
            .get_ring(handle, Some(&sess.owner_tag))
            .ok()?;
        ring.read_framed_bytes().ok().flatten()
    }

    /// Deterministic teardown on lease release, host consent revocation, or hardware disconnect.
    pub fn close_session(&self, lease_id: &str) -> bool {
        let removed = self
            .sessions
            .write()
            .ok()
            .and_then(|mut m| m.remove(lease_id));
        if let Some(sess) = removed {
            if let Some(drv) = sess.physical_driver {
                drv.close();
            }
            NexusSharedArena::global().revoke_owner(&sess.owner_tag);
            let _ = (&sess.lease_id, &sess.device_id);
            true
        } else {
            false
        }
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.read().map(|m| m.len()).unwrap_or(0)
    }
}

// =============================================================================
// 5. Feature-Gated Local OS Peripheral Discovery Probes (0 New Crates in `core`)
// =============================================================================

/// Probe real host physical peripherals enabled by feature flags (`hw-audio`, `hw-embedded`,
/// `hw-bluetooth`) without adding external crates to `core`. Always safe/non-blocking.
pub fn probe_local_os_peripherals() -> Vec<HardwareDevice> {
    #[allow(unused_mut)]
    let mut out = Vec::new();
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();

    #[cfg(feature = "hw-audio")]
    {
        #[cfg(target_os = "windows")]
        {
            out.extend(crate::hardware::drivers::windows_audio::probe_windows_audio_devices());
        }
        #[cfg(target_os = "linux")]
        if let Ok(cards) = std::fs::read_to_string("/proc/asound/cards") {
            for line in cards.lines() {
                let trimmed = line.trim();
                if let Some((idx_s, rest)) = trimmed.split_once(' ') {
                    if idx_s.chars().all(|c| c.is_ascii_digit()) && !idx_s.is_empty() {
                        out.push(HardwareDevice {
                            id: format!("audio:alsa:{}", idx_s),
                            class: HardwareClass::Audio,
                            name: rest.trim().to_string(),
                            vendor: "linux-alsa".into(),
                            os: os.clone(),
                            arch: arch.clone(),
                            available: true,
                            capabilities: vec!["audio.playback".into(), "audio.capture".into()],
                            metadata: BTreeMap::from([(
                                "access_mode".into(),
                                serde_json::json!("exclusive"),
                            )]),
                        });
                    }
                }
            }
        }
    }

    #[cfg(feature = "hw-embedded")]
    {
        #[cfg(target_os = "linux")]
        if let Ok(entries) = std::fs::read_dir("/dev") {
            for ent in entries.flatten() {
                let fname = ent.file_name().to_string_lossy().to_string();
                if fname.starts_with("gpiochip") {
                    out.push(HardwareDevice {
                        id: format!("gpio:{}", fname),
                        class: HardwareClass::Gpio,
                        name: format!("Linux GPIO Controller ({})", fname),
                        vendor: "linux-gpio".into(),
                        os: os.clone(),
                        arch: arch.clone(),
                        available: true,
                        capabilities: vec!["gpio.read".into(), "gpio.write".into()],
                        metadata: BTreeMap::from([
                            ("device_path".into(), serde_json::json!(format!("/dev/{}", fname))),
                            ("access_mode".into(), serde_json::json!("exclusive")),
                        ]),
                    });
                } else if fname.starts_with("i2c-") || fname.starts_with("spidev") {
                    out.push(HardwareDevice {
                        id: format!("bus:{}", fname),
                        class: HardwareClass::Gpio,
                        name: format!("Linux Embedded Bus ({})", fname),
                        vendor: "linux-bus".into(),
                        os: os.clone(),
                        arch: arch.clone(),
                        available: true,
                        capabilities: vec!["bus.transfer".into()],
                        metadata: BTreeMap::from([
                            ("device_path".into(), serde_json::json!(format!("/dev/{}", fname))),
                            ("access_mode".into(), serde_json::json!("exclusive")),
                        ]),
                    });
                } else if fname.starts_with("ttyUSB")
                    || fname.starts_with("ttyACM")
                    || fname.starts_with("ttyAMA")
                {
                    out.push(HardwareDevice {
                        id: format!("serial:{}", fname),
                        class: HardwareClass::Serial,
                        name: format!("Serial Port ({})", fname),
                        vendor: "linux-serial".into(),
                        os: os.clone(),
                        arch: arch.clone(),
                        available: true,
                        capabilities: vec!["serial.io".into()],
                        metadata: BTreeMap::from([
                            ("device_path".into(), serde_json::json!(format!("/dev/{}", fname))),
                            ("access_mode".into(), serde_json::json!("exclusive")),
                        ]),
                    });
                }
            }
        }
    }

    #[cfg(feature = "hw-bluetooth")]
    {
        #[cfg(target_os = "linux")]
        if let Ok(entries) = std::fs::read_dir("/sys/class/bluetooth") {
            for ent in entries.flatten() {
                let fname = ent.file_name().to_string_lossy().to_string();
                if fname.starts_with("hci") {
                    out.push(HardwareDevice {
                        id: format!("bt:{}", fname),
                        class: HardwareClass::Bluetooth,
                        name: format!("Bluetooth Controller ({})", fname),
                        vendor: "linux-bluez".into(),
                        os: os.clone(),
                        arch: arch.clone(),
                        available: true,
                        capabilities: vec!["bluetooth.scan".into(), "bluetooth.gatt".into()],
                        metadata: BTreeMap::from([(
                            "access_mode".into(),
                            serde_json::json!("exclusive_radio"),
                        )]),
                    });
                }
            }
        }
    }

    #[cfg(feature = "hw-camera")]
    {
        out.extend(crate::hardware::drivers::camera::probe_local_cameras());
    }

    let _ = (&os, &arch);
    out
}
