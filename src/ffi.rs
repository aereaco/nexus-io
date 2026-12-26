//! Narrow, Versioned, Binary Host Integration ABI (`NEXUS_HOST_ABI_VERSION = 1`)
//!
//! One authoritative Rust runtime (`Nexus-IO`), one narrow binary boundary across
//! **Windows, macOS, Linux, Android, iOS, and Embedded**:
//! - Static Rust adapters (Desktop/Embedded) register directly via `HardwareRegistry::register_platform_adapter`.
//! - Dynamic thin OS host shells (Android JNI / iOS Swift) attach via `nexus_host_register_adapter`.
//! - All authorization (`CapabilitySet`), live OS consent (`ConsentProvider`), `NexusDb` scoping,
//!   PQ security, and lifecycle ownership remain strictly enforced inside Rust—never handing raw
//!   unrestricted database, vault, or mesh internals across the FFI boundary.
//!
//! Binary Frame Layout (`NexusHostFrameHeader`, 24 bytes little-endian):
//!   [0..4]   magic = b"NXHB"
//!   [4..6]   abi_version = 1 (u16 LE)
//!   [6..8]   opcode (u16 LE, see `HostOpCode`)
//!   [8..12]  status (u32 LE, 0 = Ok)
//!   [12..16] req_id (u32 LE)
//!   [16..20] payload_len (u32 LE)
//!   [20..24] flags (u32 LE: bit 0 = raw binary, bit 1 = UTF-8 JSON)
//!   [24..]   payload bytes (`payload_len` bytes)

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use once_cell::sync::OnceCell;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::{c_void, CStr, CString};
use std::os::raw::c_char;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::arena::NexusSharedArena;
use crate::daemon::client::{
    daemon_api_bytes_signed_tls, daemon_api_json_signed_tls, DaemonTlsClientConfig,
};
use crate::db::Database;
use crate::hardware::fabric::decode_device_frame_borrowed;
use crate::hardware::os_native::UiEvent;
use crate::hardware::platform::{
    AppLifecycleState, NativeUiCapability, NativeUiCapabilityDescriptor,
    NativeUiPresentationOutcome, NativeUiPresentationRequest, PlatformAdapter,
    PresentationResolution, TargetPlatform,
};
use crate::hardware::{
    ConsentProvider, ConsentRequestResult, ConsentState, HardwareRegistry, HardwareResponse,
    HardwareStatus, OsShellProvider,
};
use crate::iam::capabilities::{Capability, CapabilitySet};
use crate::security::crypto::{AeadAlgorithm, KemAlgorithm};
use crate::security::e2ee::{
    create_vault_envelope, decrypt_object_chunked, decrypt_vault_metadata, encrypt_object_chunked,
    generate_client_key_bundle, unlock_key_bundle_with_password, unwrap_vault_dek,
    ClientKemSecretKey, EncryptedKeyBundle, VaultEnvelopeHeader, VaultKdfParams,
    DEFAULT_E2EE_CHUNK_SIZE,
};
use crate::ux::native_gui::NativeWebViewEngine;

// =============================================================================
// 1. Versioned Binary Host ABI Constants & Header (`NXHB` v1)
// =============================================================================

pub const NEXUS_HOST_ABI_VERSION: u16 = 1;
pub const NEXUS_HOST_FRAME_MAGIC: [u8; 4] = *b"NXHB";
pub const HOST_FLAG_BINARY: u32 = 1 << 0;
pub const HOST_FLAG_JSON: u32 = 1 << 1;

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOpCode {
    Ping = 1,
    PlatformCapabilities = 2,
    PresentNativeUi = 3,
    InvokeOsCapability = 4,
    CommitUiOps = 5,
    ListPeripherals = 6,
    CheckConsent = 7,
    AuthorizedDbQuery = 8,
    NotifyLifecycle = 9,
    PollEvents = 10,
    VaultGenerateKeys = 11,
    VaultSeal = 12,
    VaultOpen = 13,
    MeshListDevices = 14,
    MeshAcquirePeripheralLease = 15,
    MeshReleasePeripheralLease = 16,
    MeshSendDeviceFrame = 17,
    MeshRecvDeviceFrame = 18,
    /// Capability-negotiated live WireGuard PQ overlay & embedded node status
    /// (advertised in `abi_capabilities` as `"nxhb.v1.mesh_overlay"`).
    MeshOverlayStatus = 19,
}

impl HostOpCode {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Ping),
            2 => Some(Self::PlatformCapabilities),
            3 => Some(Self::PresentNativeUi),
            4 => Some(Self::InvokeOsCapability),
            5 => Some(Self::CommitUiOps),
            6 => Some(Self::ListPeripherals),
            7 => Some(Self::CheckConsent),
            8 => Some(Self::AuthorizedDbQuery),
            9 => Some(Self::NotifyLifecycle),
            10 => Some(Self::PollEvents),
            11 => Some(Self::VaultGenerateKeys),
            12 => Some(Self::VaultSeal),
            13 => Some(Self::VaultOpen),
            14 => Some(Self::MeshListDevices),
            15 => Some(Self::MeshAcquirePeripheralLease),
            16 => Some(Self::MeshReleasePeripheralLease),
            17 => Some(Self::MeshSendDeviceFrame),
            18 => Some(Self::MeshRecvDeviceFrame),
            19 => Some(Self::MeshOverlayStatus),
            _ => None,
        }
    }
}

/// Explicit capability negotiation list for NXHB v1 hosts (preserving the exact 24-byte
/// `NexusHostFrameHeader` while letting hosts discover optional extensions cleanly).
pub fn advertised_abi_capabilities() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut caps = vec![
        "nxhb.v1.core",
        "nxhb.v1.vault",
        "nxhb.v1.mesh_devices",
        "nxhb.v1.ios_packet_tunnel",
    ];
    #[cfg(feature = "net-vpn")]
    caps.push("nxhb.v1.mesh_overlay");
    caps
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostAbiStatus {
    Ok = 0,
    InvalidHandle = 1,
    InvalidFrame = 2,
    UnsupportedVersion = 3,
    UnknownOpcode = 4,
    PermissionDenied = 5,
    ConsentRequired = 6,
    UnsupportedOnOs = 7,
    HeadlessMode = 8,
    InvalidPayload = 9,
    InternalError = 10,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NexusHostFrameHeader {
    pub magic: [u8; 4],
    pub abi_version: u16,
    pub opcode: u16,
    pub status: u32,
    pub req_id: u32,
    pub payload_len: u32,
    pub flags: u32,
}

impl NexusHostFrameHeader {
    pub const SIZE: usize = 24;

    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.magic);
        out[4..6].copy_from_slice(&self.abi_version.to_le_bytes());
        out[6..8].copy_from_slice(&self.opcode.to_le_bytes());
        out[8..12].copy_from_slice(&self.status.to_le_bytes());
        out[12..16].copy_from_slice(&self.req_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.payload_len.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            magic: [bytes[0], bytes[1], bytes[2], bytes[3]],
            abi_version: u16::from_le_bytes([bytes[4], bytes[5]]),
            opcode: u16::from_le_bytes([bytes[6], bytes[7]]),
            status: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            req_id: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            payload_len: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            flags: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        })
    }
}

pub fn encode_host_frame(
    opcode: HostOpCode,
    status: HostAbiStatus,
    req_id: u32,
    flags: u32,
    payload: &[u8],
) -> Vec<u8> {
    let hdr = NexusHostFrameHeader {
        magic: NEXUS_HOST_FRAME_MAGIC,
        abi_version: NEXUS_HOST_ABI_VERSION,
        opcode: opcode as u16,
        status: status as u32,
        req_id,
        payload_len: payload.len() as u32,
        flags,
    };
    let mut out = Vec::with_capacity(NexusHostFrameHeader::SIZE + payload.len());
    out.extend_from_slice(&hdr.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn decode_host_frame(raw: &[u8]) -> Result<(NexusHostFrameHeader, &[u8]), HostAbiStatus> {
    let hdr = NexusHostFrameHeader::from_le_bytes(raw).ok_or(HostAbiStatus::InvalidFrame)?;
    if hdr.magic != NEXUS_HOST_FRAME_MAGIC {
        return Err(HostAbiStatus::InvalidFrame);
    }
    if hdr.abi_version != NEXUS_HOST_ABI_VERSION {
        return Err(HostAbiStatus::UnsupportedVersion);
    }
    let end = NexusHostFrameHeader::SIZE
        .checked_add(hdr.payload_len as usize)
        .ok_or(HostAbiStatus::InvalidFrame)?;
    if raw.len() < end {
        return Err(HostAbiStatus::InvalidFrame);
    }
    Ok((hdr, &raw[NexusHostFrameHeader::SIZE..end]))
}

// =============================================================================
// 2. Host Session Configuration & Dynamic C-ABI Platform Adapter VTable
// =============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostInitConfig {
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub org_id: String,
    /// Optional local persistent disk `NexusDb` path (when omitted, uses in-memory `NexusDb`).
    #[serde(default)]
    pub db_path: Option<String>,
    /// Scoped namespace/database allowed for `AuthorizedDbQuery` (fail-closed if omitted on DB op).
    #[serde(default)]
    pub allowed_db_ns: Option<String>,
    #[serde(default)]
    pub allowed_db_name: Option<String>,
    /// Explicit capabilities granted to this host session (default-deny: empty = zero capabilities!).
    #[serde(default)]
    pub granted_capabilities: Vec<String>,
    /// Optional remote Nexus-IO mesh daemon API URL (e.g. `https://127.0.0.1:8443`).
    #[serde(default)]
    pub mesh_api_url: Option<String>,
    /// Optional PEM-encoded CA certificate for TLS 1.3 verification of `mesh_api_url`.
    #[serde(default)]
    pub mesh_tls_ca_pem: Option<String>,
    /// Optional operator key ID for signed `/api/v1/*` mesh requests.
    #[serde(default)]
    pub mesh_key_id: Option<String>,
    /// Optional operator Ed25519 private key (base64) for signed `/api/v1/*` mesh requests.
    #[serde(default)]
    pub mesh_privkey_b64: Option<String>,
}

fn parse_capability_name(raw: &str) -> Option<Capability> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "db.read" | "db_read" => Some(Capability::DbRead),
        "db.write" | "db_write" => Some(Capability::DbWrite),
        "hw.info" | "hw_info" => Some(Capability::HwInfo),
        "hw.camera" | "hw_camera" => Some(Capability::HwCamera),
        "hw.audio" | "hw_audio" => Some(Capability::HwAudio),
        "hw.gpu" | "hw_gpu" => Some(Capability::HwGpu),
        "hw.sensor" | "hw_sensor" => Some(Capability::HwSensor),
        "hw.biometrics" | "hw_biometrics" => Some(Capability::HwBiometrics),
        "hw.bus" | "hw_bus" => Some(Capability::HwBus),
        "os.ui" | "os_ui" => Some(Capability::OsUi),
        "os.clipboard" | "os_clipboard" => Some(Capability::OsClipboard),
        _ => None,
    }
}

/// Narrow C-ABI vtable for thin dynamic native adapters (Android JNI / iOS Swift).
/// Static Rust adapters do NOT require this vtable.
pub type HostAdapterInvokeFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    op_ptr: *const u8,
    op_len: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32;

pub type HostAdapterCheckConsentFn =
    unsafe extern "C" fn(user_data: *mut c_void, cap_ptr: *const u8, cap_len: usize) -> u32;

pub type HostAdapterRequestConsentFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    cap_ptr: *const u8,
    cap_len: usize,
    reason_ptr: *const u8,
    reason_len: usize,
) -> u32;

pub type HostAdapterFreeFn = unsafe extern "C" fn(user_data: *mut c_void, ptr: *mut u8, len: usize);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NexusPlatformAdapterVTable {
    pub abi_version: u16,
    /// `TargetPlatform` discriminant: 0=Windows, 1=MacOs, 2=Linux, 3=Android, 4=Ios, 5=EmbeddedLinux
    pub target_platform: u16,
    pub adapter_name_ptr: *const u8,
    pub adapter_name_len: usize,
    pub user_data: *mut c_void,
    pub invoke_native: Option<HostAdapterInvokeFn>,
    pub check_consent: Option<HostAdapterCheckConsentFn>,
    pub request_consent: Option<HostAdapterRequestConsentFn>,
    pub free_result: Option<HostAdapterFreeFn>,
}

// SAFETY: Host adapters registering callbacks through the C-ABI contract guarantee thread-safe
// dispatch (or internal main-thread marshalling such as Android Handler / iOS DispatchQueue.main).
unsafe impl Send for NexusPlatformAdapterVTable {}
unsafe impl Sync for NexusPlatformAdapterVTable {}

struct FfiDynamicPlatformAdapter {
    name: String,
    platform: TargetPlatform,
    vtable: NexusPlatformAdapterVTable,
    lifecycle: AtomicU32,
}

impl FfiDynamicPlatformAdapter {
    fn invoke_raw(&self, op: &str, payload: &Value) -> HardwareResponse {
        let Some(func) = self.vtable.invoke_native else {
            return HardwareResponse::err(
                op,
                HardwareStatus::UnsupportedOnOs,
                "Dynamic host adapter registered without invoke_native callback",
            );
        };
        let payload_bytes = serde_json::to_vec(payload).unwrap_or_default();
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        let rc = unsafe {
            func(
                self.vtable.user_data,
                op.as_ptr(),
                op.len(),
                payload_bytes.as_ptr(),
                payload_bytes.len(),
                &mut out_ptr,
                &mut out_len,
            )
        };
        let data = if !out_ptr.is_null() && out_len > 0 {
            let slice = unsafe { std::slice::from_raw_parts(out_ptr, out_len) };
            let parsed = serde_json::from_slice::<Value>(slice)
                .unwrap_or_else(|_| json!({ "raw_bytes_len": out_len }));
            if let Some(free_fn) = self.vtable.free_result {
                unsafe { free_fn(self.vtable.user_data, out_ptr, out_len) };
            }
            parsed
        } else {
            json!({})
        };
        if rc == 0 {
            HardwareResponse::ok(op, data)
        } else {
            HardwareResponse::err(
                op,
                HardwareStatus::Error,
                format!("Host adapter '{}' returned status code {}", self.name, rc),
            )
        }
    }

    fn cap_name(cap: Capability) -> &'static str {
        match cap {
            Capability::HwInfo => "hw.info",
            Capability::HwCamera => "hw.camera",
            Capability::HwAudio => "hw.audio",
            Capability::HwGpu => "hw.gpu",
            Capability::HwSensor => "hw.sensor",
            Capability::HwBiometrics => "hw.biometrics",
            Capability::HwBus => "hw.bus",
            Capability::OsUi => "os.ui",
            Capability::OsClipboard => "os.clipboard",
            _ => "other",
        }
    }
}

impl ConsentProvider for FfiDynamicPlatformAdapter {
    fn check_consent(&self, cap: Capability) -> ConsentState {
        let Some(func) = self.vtable.check_consent else {
            return ConsentState::NotDetermined;
        };
        let name = Self::cap_name(cap);
        match unsafe { func(self.vtable.user_data, name.as_ptr(), name.len()) } {
            1 => ConsentState::Granted,
            2 => ConsentState::Denied,
            3 => ConsentState::Restricted,
            4 => ConsentState::Unsupported,
            _ => ConsentState::NotDetermined,
        }
    }

    fn request_consent(&self, cap: Capability, reason: &str) -> ConsentRequestResult {
        let Some(func) = self.vtable.request_consent else {
            return ConsentRequestResult::Unsupported;
        };
        let name = Self::cap_name(cap);
        match unsafe {
            func(
                self.vtable.user_data,
                name.as_ptr(),
                name.len(),
                reason.as_ptr(),
                reason.len(),
            )
        } {
            1 => ConsentRequestResult::Granted,
            2 => ConsentRequestResult::Denied,
            3 => ConsentRequestResult::Pending,
            _ => ConsentRequestResult::Unsupported,
        }
    }
}

impl OsShellProvider for FfiDynamicPlatformAdapter {
    fn backend_name(&self) -> &'static str {
        match self.platform {
            TargetPlatform::Android => "Android Thin JNI Host Adapter",
            TargetPlatform::Ios => "iOS Thin Swift/UIKit Host Adapter",
            TargetPlatform::MacOs => "macOS AppKit Thin Host Adapter",
            TargetPlatform::Windows => "Windows WinUI/Win32 Thin Host Adapter",
            TargetPlatform::Linux => "Linux GTK/Portal Thin Host Adapter",
            TargetPlatform::EmbeddedLinux => "Embedded Linux Host Adapter",
            _ => "Dynamic FFI Host Adapter",
        }
    }

    fn is_headless(&self) -> bool {
        false
    }

    fn supported_ops(&self) -> Vec<String> {
        vec![
            "ui.capabilities".into(),
            "ui.present".into(),
            "ui.notify.send".into(),
            "ui.haptics.impact".into(),
            "ui.share".into(),
            "ui.dialog.open_file".into(),
            "ui.clipboard.read".into(),
            "ui.clipboard.write".into(),
        ]
    }

    fn handle_shell(&self, op: &str, payload: &Value) -> HardwareResponse {
        self.invoke_raw(op, payload)
    }
}

impl PlatformAdapter for FfiDynamicPlatformAdapter {
    fn adapter_id(&self) -> &str {
        &self.name
    }

    fn target_platform(&self) -> TargetPlatform {
        self.platform
    }

    fn webview_engine(&self) -> NativeWebViewEngine {
        match self.platform {
            TargetPlatform::Android => NativeWebViewEngine::AndroidWebView,
            TargetPlatform::Ios | TargetPlatform::MacOs => NativeWebViewEngine::WKWebView,
            TargetPlatform::Windows => NativeWebViewEngine::WebView2,
            TargetPlatform::Linux | TargetPlatform::EmbeddedLinux => NativeWebViewEngine::WebKitGtk,
            _ => NativeWebViewEngine::Unsupported,
        }
    }

    fn is_headless(&self) -> bool {
        false
    }

    fn lifecycle_state(&self) -> AppLifecycleState {
        AppLifecycleState::from_u32(self.lifecycle.load(Ordering::Acquire))
            .unwrap_or(AppLifecycleState::Foreground)
    }

    fn on_lifecycle_event(&self, state: AppLifecycleState) {
        self.lifecycle.store(state as u32, Ordering::Release);
    }

    fn discover_ui_capabilities(&self) -> Vec<NativeUiCapabilityDescriptor> {
        let is_mobile = self.platform.is_mobile();
        let mk = |cap: NativeUiCapability, avail: bool, prefer_auto: bool, consent: bool| {
            NativeUiCapabilityDescriptor {
                capability: cap,
                family: cap.family(),
                native_available: avail,
                prefer_native_in_auto: prefer_auto,
                html_fallback_available: true,
                requires_os_consent: consent,
                fallback_hint: cap.html_fallback_hint().to_string(),
                notes: None,
            }
        };
        vec![
            mk(NativeUiCapability::DatePicker, is_mobile, is_mobile, false),
            mk(NativeUiCapability::TimePicker, is_mobile, is_mobile, false),
            mk(NativeUiCapability::FilePicker, true, true, false),
            mk(NativeUiCapability::ShareSheet, is_mobile, is_mobile, false),
            mk(NativeUiCapability::BiometricPrompt, is_mobile, is_mobile, true),
            mk(NativeUiCapability::Haptics, is_mobile, is_mobile, false),
            mk(NativeUiCapability::Notification, true, true, false),
            mk(NativeUiCapability::CameraPicker, is_mobile, is_mobile, true),
            mk(NativeUiCapability::ContextMenu, !is_mobile, !is_mobile, false),
        ]
    }

    fn present_native_ui(&self, req: &NativeUiPresentationRequest) -> HardwareResponse {
        let res = self.invoke_raw(
            "ui.present",
            &json!({
                "capability": req.capability.as_str(),
                "strategy": req.strategy,
                "params": req.params,
            }),
        );
        if res.status != HardwareStatus::Ok {
            return res;
        }
        let outcome = NativeUiPresentationOutcome {
            capability: req.capability,
            requested_strategy: req.strategy,
            resolution: PresentationResolution::NativeAdapter,
            cancelled: res.data.get("cancelled").and_then(|v| v.as_bool()).unwrap_or(false),
            value: res.data,
            fallback_hint: Some(req.capability.html_fallback_hint().to_string()),
            adapter_id: self.name.clone(),
            platform: self.platform,
        };
        HardwareResponse::ok("ui.present", json!(outcome))
    }

    fn check_os_permission(&self, cap: Capability) -> ConsentState {
        ConsentProvider::check_consent(self, cap)
    }

    fn request_os_permission(&self, cap: Capability, rationale: &str) -> ConsentRequestResult {
        ConsentProvider::request_consent(self, cap, rationale)
    }

    fn supported_os_ops(&self) -> Vec<String> {
        OsShellProvider::supported_ops(self)
    }

    fn invoke_os_capability(&self, op: &str, payload: &Value) -> HardwareResponse {
        self.invoke_raw(op, payload)
    }
}

// =============================================================================
// 3. Authoritative Rust Host Session Registry (Lifecycle-Safe & Authorized)
// =============================================================================

const MAX_TUNNEL_QUEUE_PACKETS: usize = 1024;
const MAX_IP_PACKET_BYTES: usize = 65_535;
const MIN_IPV4_HEADER_BYTES: usize = 20;
const MIN_IPV6_HEADER_BYTES: usize = 40;

#[derive(Debug, Default)]
struct TunnelBridgeState {
    attached: bool,
    config_json: Option<Value>,
    outbound_packets: VecDeque<(i32, Vec<u8>)>,
    inbound_packets: VecDeque<(i32, Vec<u8>)>,
    last_transport: Option<String>,
    network_transitions: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTunnelSnapshot {
    pub attached: bool,
    pub outbound_queued: usize,
    pub inbound_queued: usize,
    pub last_transport: Option<String>,
    pub network_transitions: u64,
}

struct HostSession {
    handle_id: u64,
    owner_tag: String,
    config: HostInitConfig,
    capabilities: CapabilitySet,
    db: Database,
    hardware: Arc<HardwareRegistry>,
    events: RwLock<VecDeque<UiEvent>>,
    next_event_seq: AtomicU64,
    /// Unlocked client-side PQ KEM secret keys pinned strictly inside Rust memory (never sent across FFI).
    vault_keys: RwLock<BTreeMap<String, ClientKemSecretKey>>,
    /// Dedicated lazily-created Tokio runtime for synchronous C-ABI / JNI / Swift mesh client calls.
    mesh_rt: std::sync::Mutex<Option<tokio::runtime::Runtime>>,
    /// Stage 4: Embedded authoritative `NexusNodeDaemon` (real OpenRaft learner + local persistent
    /// `NexusDb` + PQ-WireGuard `LiveWgTunnel` + shared `HardwareRegistry`), managed exclusively by Rust.
    embedded_daemon: std::sync::Mutex<Option<crate::daemon::SpawnedDaemonHandle>>,
    /// IO-D4: Bidirectional iOS/Mobile `NEPacketTunnelProvider` packet-tunnel bridge state.
    tunnel_bridge: std::sync::Mutex<TunnelBridgeState>,
}

impl Drop for HostSession {
    fn drop(&mut self) {
        let daemon = self
            .embedded_daemon
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        if let Some(d) = daemon {
            if let Ok(guard) = self.mesh_rt.lock() {
                if let Some(ref rt) = *guard {
                    rt.block_on(d.shutdown());
                }
            }
        }
        if let Ok(mut guard) = self.mesh_rt.lock() {
            if let Some(rt) = guard.take() {
                // Safe even if `nexus_host_shutdown` is invoked from inside another Tokio runtime!
                rt.shutdown_background();
            }
        }
    }
}

impl HostSession {
    fn mesh_client_params(&self) -> Result<(&str, &str, &str, Option<DaemonTlsClientConfig>), &'static str> {
        let url = self
            .config
            .mesh_api_url
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or("mesh_api_url not configured in HostInitConfig")?;
        let key_id = self
            .config
            .mesh_key_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or("mesh_key_id not configured in HostInitConfig")?;
        let privkey = self
            .config
            .mesh_privkey_b64
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or("mesh_privkey_b64 not configured in HostInitConfig")?;
        let tls = self
            .config
            .mesh_tls_ca_pem
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|pem| DaemonTlsClientConfig {
                ca_cert_pem: pem.as_bytes().to_vec(),
                server_name: None,
            });
        Ok((url, key_id, privkey, tls))
    }

    /// Execute an async mesh client call safely from ANY thread (Android JNI, iOS GCD, C, or Tokio).
    fn run_mesh_future<F, T>(&self, fut: F) -> Result<T, String>
    where
        F: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let handle = {
            let mut guard = self
                .mesh_rt
                .lock()
                .map_err(|_| "Host mesh runtime lock poisoned".to_string())?;
            if guard.is_none() {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_name("nexus-host-mesh")
                    .enable_all()
                    .build()
                    .map_err(|e| format!("Failed to create host mesh runtime: {}", e))?;
                *guard = Some(rt);
            }
            guard.as_ref().unwrap().handle().clone()
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        handle.spawn(async move {
            let out = fut.await;
            let _ = tx.send(out);
        });
        rx.recv()
            .map_err(|_| "Host mesh async task cancelled".to_string())
    }
}

fn parse_kem_alg(raw: Option<&str>) -> KemAlgorithm {
    match raw.unwrap_or("x-wing-768").trim().to_ascii_lowercase().as_str() {
        "ml-kem-768" | "ml_kem_768" | "mlkem768" => KemAlgorithm::MlKem768,
        "ml-kem-1024" | "ml_kem_1024" | "mlkem1024" => KemAlgorithm::MlKem1024,
        _ => KemAlgorithm::XWing768,
    }
}

fn parse_aead_alg(raw: Option<&str>) -> AeadAlgorithm {
    match raw
        .unwrap_or("xchacha20-poly1305")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "aes-256-gcm" | "aes_256_gcm" | "aes256gcm" => AeadAlgorithm::Aes256Gcm,
        _ => AeadAlgorithm::XChaCha20Poly1305,
    }
}

fn http_status_to_abi(code: u16) -> HostAbiStatus {
    match code {
        200..=299 => HostAbiStatus::Ok,
        401 | 403 => HostAbiStatus::PermissionDenied,
        400 | 404 | 409 | 410 => HostAbiStatus::InvalidPayload,
        _ => HostAbiStatus::InternalError,
    }
}

static NEXT_HOST_HANDLE: AtomicU64 = AtomicU64::new(1);
static HOST_SESSIONS: OnceCell<RwLock<BTreeMap<u64, Arc<HostSession>>>> = OnceCell::new();

fn sessions_map() -> &'static RwLock<BTreeMap<u64, Arc<HostSession>>> {
    HOST_SESSIONS.get_or_init(|| RwLock::new(BTreeMap::new()))
}

fn hw_status_to_abi(st: HardwareStatus) -> HostAbiStatus {
    match st {
        HardwareStatus::Ok => HostAbiStatus::Ok,
        HardwareStatus::PermissionDenied => HostAbiStatus::PermissionDenied,
        HardwareStatus::ConsentRequired => HostAbiStatus::ConsentRequired,
        HardwareStatus::UnsupportedOnOs => HostAbiStatus::UnsupportedOnOs,
        HardwareStatus::HeadlessMode => HostAbiStatus::HeadlessMode,
        HardwareStatus::InvalidRequest => HostAbiStatus::InvalidPayload,
        _ => HostAbiStatus::InternalError,
    }
}

/// Rust-native binary dispatch used by BOTH FFI callers (`nexus_host_dispatch_binary`) and Rust tests.
pub fn dispatch_host_binary_frame(handle_id: u64, req_frame: &[u8]) -> Vec<u8> {
    let (hdr, payload) = match decode_host_frame(req_frame) {
        Ok(v) => v,
        Err(err) => {
            return encode_host_frame(
                HostOpCode::Ping,
                err,
                0,
                HOST_FLAG_JSON,
                br#"{"error":"invalid binary host frame"}"#,
            );
        }
    };
    let Some(opcode) = HostOpCode::from_u16(hdr.opcode) else {
        return encode_host_frame(
            HostOpCode::Ping,
            HostAbiStatus::UnknownOpcode,
            hdr.req_id,
            HOST_FLAG_JSON,
            br#"{"error":"unknown host opcode"}"#,
        );
    };
    let session = sessions_map()
        .read()
        .ok()
        .and_then(|m| m.get(&handle_id).cloned());
    let Some(session) = session else {
        return encode_host_frame(
            opcode,
            HostAbiStatus::InvalidHandle,
            hdr.req_id,
            HOST_FLAG_JSON,
            br#"{"error":"invalid or closed host session handle"}"#,
        );
    };

    match opcode {
        HostOpCode::Ping => {
            let body = serde_json::to_vec(&json!({
                "ok": true,
                "abi_version": NEXUS_HOST_ABI_VERSION,
                "abi_capabilities": advertised_abi_capabilities(),
                "handle_id": session.handle_id,
                "app_id": session.config.app_id,
                "profile": crate::runtime::CapabilityRegistry::active_profile(),
            }))
            .unwrap_or_default();
            encode_host_frame(opcode, HostAbiStatus::Ok, hdr.req_id, HOST_FLAG_JSON, &body)
        }
        HostOpCode::PlatformCapabilities => {
            let resp = session
                .hardware
                .dispatch_authorized(&session.capabilities, "platform.capabilities", &json!({}));
            let mut val = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
            if let Some(obj) = val.as_object_mut() {
                obj.insert("abi_version".into(), json!(NEXUS_HOST_ABI_VERSION));
                obj.insert("abi_capabilities".into(), json!(advertised_abi_capabilities()));
            }
            let body = serde_json::to_vec(&val).unwrap_or_default();
            encode_host_frame(
                opcode,
                hw_status_to_abi(resp.status),
                hdr.req_id,
                HOST_FLAG_JSON,
                &body,
            )
        }
        HostOpCode::PresentNativeUi => {
            let req_val: Value = match serde_json::from_slice(payload) {
                Ok(v) => v,
                Err(_) => {
                    return encode_host_frame(
                        opcode,
                        HostAbiStatus::InvalidPayload,
                        hdr.req_id,
                        HOST_FLAG_JSON,
                        br#"{"error":"invalid JSON payload for PresentNativeUi"}"#,
                    );
                }
            };
            let resp = session
                .hardware
                .dispatch_authorized(&session.capabilities, "ui.present", &req_val);
            let body = serde_json::to_vec(&resp).unwrap_or_default();
            encode_host_frame(
                opcode,
                hw_status_to_abi(resp.status),
                hdr.req_id,
                HOST_FLAG_JSON,
                &body,
            )
        }
        HostOpCode::InvokeOsCapability => {
            let req_val: Value = match serde_json::from_slice(payload) {
                Ok(v) => v,
                Err(_) => {
                    return encode_host_frame(
                        opcode,
                        HostAbiStatus::InvalidPayload,
                        hdr.req_id,
                        HOST_FLAG_JSON,
                        br#"{"error":"invalid JSON payload for InvokeOsCapability"}"#,
                    );
                }
            };
            let op = req_val.get("op").and_then(|v| v.as_str()).unwrap_or("");
            let inner = req_val.get("payload").cloned().unwrap_or_else(|| json!({}));
            let resp = session
                .hardware
                .dispatch_authorized(&session.capabilities, op, &inner);
            let body = serde_json::to_vec(&resp).unwrap_or_default();
            encode_host_frame(
                opcode,
                hw_status_to_abi(resp.status),
                hdr.req_id,
                HOST_FLAG_JSON,
                &body,
            )
        }
        HostOpCode::CommitUiOps => {
            if !session.capabilities.has(Capability::OsUi) {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::PermissionDenied,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"Missing OsUi capability for CommitUiOps"}"#,
                );
            }
            // Zero JSON conversion: passes raw packed UiOpHeader bytes straight into retained UI tree!
            let resp = session.hardware.commit_ui_ops(payload);
            let body = serde_json::to_vec(&resp).unwrap_or_default();
            encode_host_frame(
                opcode,
                hw_status_to_abi(resp.status),
                hdr.req_id,
                HOST_FLAG_JSON,
                &body,
            )
        }
        HostOpCode::ListPeripherals => {
            let filter: Value = if payload.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(payload).unwrap_or_else(|_| json!({}))
            };
            let resp = session
                .hardware
                .dispatch_authorized(&session.capabilities, "hw.list", &filter);
            let body = serde_json::to_vec(&resp).unwrap_or_default();
            encode_host_frame(
                opcode,
                hw_status_to_abi(resp.status),
                hdr.req_id,
                HOST_FLAG_JSON,
                &body,
            )
        }
        HostOpCode::CheckConsent => {
            let req_val: Value = serde_json::from_slice(payload).unwrap_or_else(|_| json!({}));
            let cap_str = req_val.get("capability").and_then(|v| v.as_str()).unwrap_or("");
            let Some(cap) = parse_capability_name(cap_str) else {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"unknown capability name"}"#,
                );
            };
            let consent = session.hardware.check_os_consent(cap);
            let body = serde_json::to_vec(&json!({
                "capability": cap_str,
                "consent": consent,
            }))
            .unwrap_or_default();
            encode_host_frame(opcode, HostAbiStatus::Ok, hdr.req_id, HOST_FLAG_JSON, &body)
        }
        HostOpCode::AuthorizedDbQuery => {
            let req_val: Value = match serde_json::from_slice(payload) {
                Ok(v) => v,
                Err(_) => {
                    return encode_host_frame(
                        opcode,
                        HostAbiStatus::InvalidPayload,
                        hdr.req_id,
                        HOST_FLAG_JSON,
                        br#"{"error":"invalid JSON payload for AuthorizedDbQuery"}"#,
                    );
                }
            };
            let ns = req_val.get("ns").and_then(|v| v.as_str()).unwrap_or("");
            let db_name = req_val.get("db").and_then(|v| v.as_str()).unwrap_or("");
            let surql = req_val.get("surql").and_then(|v| v.as_str()).unwrap_or("");

            // Fail-closed namespace & database scoping!
            if let Some(ref allowed_ns) = session.config.allowed_db_ns {
                if ns != allowed_ns {
                    return encode_host_frame(
                        opcode,
                        HostAbiStatus::PermissionDenied,
                        hdr.req_id,
                        HOST_FLAG_JSON,
                        br#"{"error":"Host session denied access outside its scoped namespace"}"#,
                    );
                }
            }
            if let Some(ref allowed_db) = session.config.allowed_db_name {
                if db_name != allowed_db {
                    return encode_host_frame(
                        opcode,
                        HostAbiStatus::PermissionDenied,
                        hdr.req_id,
                        HOST_FLAG_JSON,
                        br#"{"error":"Host session denied access outside its scoped database"}"#,
                    );
                }
            }
            let is_mut = nexus_db::NexusDb::is_mutating_surql(surql).unwrap_or(true);
            let needed = if is_mut {
                Capability::DbWrite
            } else {
                Capability::DbRead
            };
            if !session.capabilities.has(needed) {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::PermissionDenied,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"Host session missing required DB capability"}"#,
                );
            }
            match session.db.inner.query_scoped_multi(ns, db_name, surql, vec![]) {
                Ok(outcomes) => {
                    let arr: Vec<Value> = outcomes
                        .into_iter()
                        .map(|o| {
                            json!({
                                "status": o.status,
                                "result": o.result.iter().map(|v| v.to_json()).collect::<Vec<_>>()
                            })
                        })
                        .collect();
                    let body = serde_json::to_vec(&json!({ "ok": true, "results": arr }))
                        .unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::Ok, hdr.req_id, HOST_FLAG_JSON, &body)
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "ok": false, "error": e.to_string() }))
                        .unwrap_or_default();
                    encode_host_frame(
                        opcode,
                        HostAbiStatus::InvalidPayload,
                        hdr.req_id,
                        HOST_FLAG_JSON,
                        &body,
                    )
                }
            }
        }
        HostOpCode::NotifyLifecycle => {
            if payload.len() < 4 {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"expected 4-byte u32 lifecycle state"}"#,
                );
            }
            let state_raw = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let Some(state) = AppLifecycleState::from_u32(state_raw) else {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"unknown lifecycle state"}"#,
                );
            };
            session.hardware.notify_lifecycle(state);
            let seq = session.next_event_seq.fetch_add(1, Ordering::AcqRel) + 1;
            if let Ok(mut q) = session.events.write() {
                if q.len() >= 512 {
                    q.pop_front();
                }
                q.push_back(UiEvent {
                    seq,
                    node_id: 0,
                    event_type: "lifecycle".into(),
                    payload: format!("{:?}", state).to_ascii_lowercase(),
                });
            }
            let body = serde_json::to_vec(&json!({ "ok": true, "lifecycle_state": state }))
                .unwrap_or_default();
            encode_host_frame(opcode, HostAbiStatus::Ok, hdr.req_id, HOST_FLAG_JSON, &body)
        }
        HostOpCode::PollEvents => {
            let drained: Vec<UiEvent> = session
                .events
                .write()
                .map(|mut q| q.drain(..).collect())
                .unwrap_or_default();
            let body = serde_json::to_vec(&json!({ "events": drained })).unwrap_or_default();
            encode_host_frame(opcode, HostAbiStatus::Ok, hdr.req_id, HOST_FLAG_JSON, &body)
        }
        HostOpCode::VaultGenerateKeys => {
            let req_val: Value = match serde_json::from_slice(payload) {
                Ok(v) => v,
                Err(_) => {
                    return encode_host_frame(
                        opcode,
                        HostAbiStatus::InvalidPayload,
                        hdr.req_id,
                        HOST_FLAG_JSON,
                        br#"{"error":"invalid JSON payload for VaultGenerateKeys"}"#,
                    );
                }
            };
            let user_id = req_val.get("user_id").and_then(|v| v.as_str()).unwrap_or("");
            let password = req_val.get("password").and_then(|v| v.as_str()).unwrap_or("");
            if user_id.is_empty() || password.is_empty() {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"user_id and password are required"}"#,
                );
            }
            let kem_alg = parse_kem_alg(req_val.get("kem_alg").and_then(|v| v.as_str()));
            let aead_alg = parse_aead_alg(req_val.get("aead_alg").and_then(|v| v.as_str()));
            let include_recovery = req_val
                .get("include_recovery_key")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let fast_kdf = req_val
                .get("fast_kdf")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let kdf = if fast_kdf {
                VaultKdfParams::with_costs(1024, 1, 1)
            } else {
                VaultKdfParams::production_default()
            };
            let kdf = match kdf {
                Ok(k) => k,
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                    return encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body);
                }
            };
            match generate_client_key_bundle(user_id, password, kdf, kem_alg, aead_alg, include_recovery) {
                Ok((bundle, unlocked_sk, rec_key)) => {
                    let pub_b64 = bundle.public_key_b64.clone();
                    if let Ok(mut keys) = session.vault_keys.write() {
                        keys.insert(user_id.to_string(), unlocked_sk);
                    }
                    let body = serde_json::to_vec(&json!({
                        "ok": true,
                        "user_id": user_id,
                        "kem_alg": kem_alg,
                        "aead_alg": aead_alg,
                        "public_key_b64": pub_b64,
                        "bundle": bundle,
                        "recovery_key_b64": rec_key.map(|k| B64.encode(k)),
                    }))
                    .unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::Ok, hdr.req_id, HOST_FLAG_JSON, &body)
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
            }
        }
        HostOpCode::VaultSeal => {
            let req_val: Value = match serde_json::from_slice(payload) {
                Ok(v) => v,
                Err(_) => {
                    return encode_host_frame(
                        opcode,
                        HostAbiStatus::InvalidPayload,
                        hdr.req_id,
                        HOST_FLAG_JSON,
                        br#"{"error":"invalid JSON payload for VaultSeal"}"#,
                    );
                }
            };
            let vault_id = req_val.get("vault_id").and_then(|v| v.as_str()).unwrap_or("");
            let object_id = req_val.get("object_id").and_then(|v| v.as_str()).unwrap_or("");
            let owner_id = req_val.get("owner_id").and_then(|v| v.as_str()).unwrap_or("");
            if vault_id.is_empty() || object_id.is_empty() || owner_id.is_empty() {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"vault_id, object_id, and owner_id are required"}"#,
                );
            }
            let aead_alg = parse_aead_alg(req_val.get("aead_alg").and_then(|v| v.as_str()));
            let chunk_size = req_val
                .get("chunk_size_bytes")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
                .unwrap_or(DEFAULT_E2EE_CHUNK_SIZE);
            let metadata_bytes = req_val
                .get("metadata_utf8")
                .and_then(|v| v.as_str())
                .unwrap_or("{}")
                .as_bytes()
                .to_vec();
            let plaintext: Vec<u8> = if let Some(b64) = req_val.get("plaintext_b64").and_then(|v| v.as_str()) {
                match B64.decode(b64) {
                    Ok(b) => b,
                    Err(e) => {
                        let body = serde_json::to_vec(&json!({ "error": format!("invalid plaintext_b64: {}", e) })).unwrap_or_default();
                        return encode_host_frame(opcode, HostAbiStatus::InvalidPayload, hdr.req_id, HOST_FLAG_JSON, &body);
                    }
                }
            } else if let Some(s) = req_val.get("plaintext_utf8").and_then(|v| v.as_str()) {
                s.as_bytes().to_vec()
            } else {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"plaintext_utf8 or plaintext_b64 is required"}"#,
                );
            };

            let mut owned_recipients: Vec<(String, KemAlgorithm, Vec<u8>)> = Vec::new();
            if let Some(arr) = req_val.get("recipients").and_then(|v| v.as_array()) {
                for r in arr {
                    let rid = r.get("recipient_id").and_then(|v| v.as_str()).unwrap_or("");
                    let kalg = parse_kem_alg(r.get("kem_alg").and_then(|v| v.as_str()));
                    let pk_b64 = r.get("public_key_b64").and_then(|v| v.as_str()).unwrap_or("");
                    if let Ok(pk) = B64.decode(pk_b64) {
                        if !rid.is_empty() && !pk.is_empty() {
                            owned_recipients.push((rid.to_string(), kalg, pk));
                        }
                    }
                }
            }
            if owned_recipients.is_empty() {
                if let Ok(keys) = session.vault_keys.read() {
                    if let Some(sk) = keys.get(owner_id) {
                        owned_recipients.push((owner_id.to_string(), sk.kem_alg, sk.public_key.clone()));
                    }
                }
            }
            if owned_recipients.is_empty() {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::PermissionDenied,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"No unlocked owner key or explicit recipients provided for VaultSeal"}"#,
                );
            }
            let rec_refs: Vec<(&str, KemAlgorithm, &[u8])> = owned_recipients
                .iter()
                .map(|(id, alg, pk)| (id.as_str(), *alg, pk.as_slice()))
                .collect();
            match create_vault_envelope(
                vault_id,
                owner_id,
                &metadata_bytes,
                &rec_refs,
                aead_alg,
                chunk_size,
            ) {
                Ok((envelope, dek)) => {
                    match encrypt_object_chunked(
                        vault_id,
                        object_id,
                        envelope.key_epoch,
                        aead_alg,
                        &dek,
                        envelope.chunk_size_bytes,
                        &plaintext,
                    ) {
                        Ok(container) => {
                            let env_bytes = serde_json::to_vec(&envelope).unwrap_or_default();
                            // ZCZS binary response: [env_json_len: u32 LE][env_json_utf8][raw NXE2EE01 bytes]
                            let mut out = Vec::with_capacity(4 + env_bytes.len() + container.len());
                            out.extend_from_slice(&(env_bytes.len() as u32).to_le_bytes());
                            out.extend_from_slice(&env_bytes);
                            out.extend_from_slice(&container);
                            encode_host_frame(opcode, HostAbiStatus::Ok, hdr.req_id, HOST_FLAG_BINARY, &out)
                        }
                        Err(e) => {
                            let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                            encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                        }
                    }
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
            }
        }
        HostOpCode::VaultOpen => {
            // ZCZS binary request: [meta_json_len: u32 LE][meta_json_utf8][raw NXE2EE01 container bytes]
            if payload.len() < 4 {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"VaultOpen requires [meta_json_len: u32 LE][meta_json][NXE2EE01 bytes]"}"#,
                );
            }
            let meta_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
            if payload.len() < 4 + meta_len {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"VaultOpen truncated metadata header"}"#,
                );
            }
            let meta_slice = &payload[4..4 + meta_len];
            let container = &payload[4 + meta_len..];

            #[derive(Deserialize)]
            struct VaultOpenMeta {
                recipient_id: String,
                object_id: String,
                envelope: VaultEnvelopeHeader,
                #[serde(default)]
                password: Option<String>,
                #[serde(default)]
                bundle: Option<EncryptedKeyBundle>,
            }

            let meta: VaultOpenMeta = match serde_json::from_slice(meta_slice) {
                Ok(m) => m,
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": format!("invalid VaultOpen metadata: {}", e) })).unwrap_or_default();
                    return encode_host_frame(opcode, HostAbiStatus::InvalidPayload, hdr.req_id, HOST_FLAG_JSON, &body);
                }
            };

            let maybe_sk = session
                .vault_keys
                .read()
                .ok()
                .and_then(|m| m.get(&meta.recipient_id).cloned());
            let sk = match maybe_sk {
                Some(k) => k,
                None => match (meta.password.as_deref(), meta.bundle.as_ref()) {
                    (Some(pw), Some(bundle)) => {
                        match unlock_key_bundle_with_password(&meta.recipient_id, pw, bundle) {
                            Ok(unlocked) => {
                                if let Ok(mut keys) = session.vault_keys.write() {
                                    keys.insert(meta.recipient_id.clone(), unlocked.clone());
                                }
                                unlocked
                            }
                            Err(e) => {
                                let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                                return encode_host_frame(opcode, HostAbiStatus::PermissionDenied, hdr.req_id, HOST_FLAG_JSON, &body);
                            }
                        }
                    }
                    _ => {
                        return encode_host_frame(
                            opcode,
                            HostAbiStatus::PermissionDenied,
                            hdr.req_id,
                            HOST_FLAG_JSON,
                            br#"{"error":"Recipient key not unlocked in host session; provide password + bundle"}"#,
                        );
                    }
                },
            };

            let dek = match unwrap_vault_dek(&meta.envelope, &sk) {
                Ok(d) => d,
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                    return encode_host_frame(opcode, HostAbiStatus::PermissionDenied, hdr.req_id, HOST_FLAG_JSON, &body);
                }
            };
            let dec_meta = match decrypt_vault_metadata(&meta.envelope, &dek) {
                Ok(m) => m,
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                    return encode_host_frame(opcode, HostAbiStatus::PermissionDenied, hdr.req_id, HOST_FLAG_JSON, &body);
                }
            };
            let dec_pt = match decrypt_object_chunked(
                &meta.envelope.vault_id,
                &meta.object_id,
                meta.envelope.key_epoch,
                &dek,
                container,
            ) {
                Ok(pt) => pt,
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                    return encode_host_frame(opcode, HostAbiStatus::PermissionDenied, hdr.req_id, HOST_FLAG_JSON, &body);
                }
            };
            // ZCZS binary response: [dec_meta_len: u32 LE][dec_meta_bytes][dec_plaintext_bytes]
            let mut out = Vec::with_capacity(4 + dec_meta.len() + dec_pt.len());
            out.extend_from_slice(&(dec_meta.len() as u32).to_le_bytes());
            out.extend_from_slice(&dec_meta);
            out.extend_from_slice(&dec_pt);
            encode_host_frame(opcode, HostAbiStatus::Ok, hdr.req_id, HOST_FLAG_BINARY, &out)
        }
        HostOpCode::MeshListDevices => {
            if !session.capabilities.has(Capability::HwInfo) {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::PermissionDenied,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"Missing HwInfo capability for MeshListDevices"}"#,
                );
            }
            let (url, key_id, privkey, tls) = match session.mesh_client_params() {
                Ok(v) => v,
                Err(msg) => {
                    let body = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default();
                    return encode_host_frame(opcode, HostAbiStatus::InvalidPayload, hdr.req_id, HOST_FLAG_JSON, &body);
                }
            };
            let mut path = "/api/v1/devices".to_string();
            if !payload.is_empty() {
                if let Ok(v) = serde_json::from_slice::<Value>(payload) {
                    let mut qs = Vec::new();
                    if let Some(c) = v.get("class").and_then(|x| x.as_str()) {
                        qs.push(format!("class={}", c));
                    }
                    if let Some(n) = v.get("node_id").and_then(|x| x.as_str()) {
                        qs.push(format!("node_id={}", n));
                    }
                    if !qs.is_empty() {
                        path = format!("{}?{}", path, qs.join("&"));
                    }
                }
            }
            let url = url.to_string();
            let key_id = key_id.to_string();
            let privkey = privkey.to_string();
            match session.run_mesh_future(async move {
                daemon_api_json_signed_tls("GET", &url, &path, None, &key_id, &privkey, tls.as_ref()).await
            }) {
                Ok(Ok((code, body_val))) => {
                    let body = serde_json::to_vec(&body_val).unwrap_or_default();
                    encode_host_frame(opcode, http_status_to_abi(code), hdr.req_id, HOST_FLAG_JSON, &body)
                }
                Ok(Err(e)) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
            }
        }
        HostOpCode::MeshAcquirePeripheralLease => {
            let has_hw_cap = session.capabilities.has(Capability::HwBus)
                || session.capabilities.has(Capability::HwAudio)
                || session.capabilities.has(Capability::HwCamera)
                || session.capabilities.has(Capability::HwSensor);
            if !has_hw_cap {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::PermissionDenied,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"Missing hardware peripheral capability for MeshAcquirePeripheralLease"}"#,
                );
            }
            let req_val: Value = match serde_json::from_slice(payload) {
                Ok(v) => v,
                Err(_) => {
                    return encode_host_frame(
                        opcode,
                        HostAbiStatus::InvalidPayload,
                        hdr.req_id,
                        HOST_FLAG_JSON,
                        br#"{"error":"invalid JSON payload for MeshAcquirePeripheralLease"}"#,
                    );
                }
            };
            let (url, key_id, privkey, tls) = match session.mesh_client_params() {
                Ok(v) => v,
                Err(msg) => {
                    let body = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default();
                    return encode_host_frame(opcode, HostAbiStatus::InvalidPayload, hdr.req_id, HOST_FLAG_JSON, &body);
                }
            };
            let url = url.to_string();
            let key_id = key_id.to_string();
            let privkey = privkey.to_string();
            match session.run_mesh_future(async move {
                daemon_api_json_signed_tls(
                    "POST",
                    &url,
                    "/api/v1/devices/leases",
                    Some(&req_val),
                    &key_id,
                    &privkey,
                    tls.as_ref(),
                )
                .await
            }) {
                Ok(Ok((code, body_val))) => {
                    let body = serde_json::to_vec(&body_val).unwrap_or_default();
                    encode_host_frame(opcode, http_status_to_abi(code), hdr.req_id, HOST_FLAG_JSON, &body)
                }
                Ok(Err(e)) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
            }
        }
        HostOpCode::MeshReleasePeripheralLease => {
            let req_val: Value = match serde_json::from_slice(payload) {
                Ok(v) => v,
                Err(_) => {
                    return encode_host_frame(
                        opcode,
                        HostAbiStatus::InvalidPayload,
                        hdr.req_id,
                        HOST_FLAG_JSON,
                        br#"{"error":"invalid JSON payload for MeshReleasePeripheralLease"}"#,
                    );
                }
            };
            let lease_id = req_val.get("lease_id").and_then(|v| v.as_str()).unwrap_or("");
            if lease_id.is_empty() {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"lease_id is required"}"#,
                );
            }
            let (url, key_id, privkey, tls) = match session.mesh_client_params() {
                Ok(v) => v,
                Err(msg) => {
                    let body = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default();
                    return encode_host_frame(opcode, HostAbiStatus::InvalidPayload, hdr.req_id, HOST_FLAG_JSON, &body);
                }
            };
            let url = url.to_string();
            let key_id = key_id.to_string();
            let privkey = privkey.to_string();
            let path = format!("/api/v1/devices/leases/{}", lease_id);
            match session.run_mesh_future(async move {
                daemon_api_json_signed_tls("DELETE", &url, &path, None, &key_id, &privkey, tls.as_ref()).await
            }) {
                Ok(Ok((code, body_val))) => {
                    let body = serde_json::to_vec(&body_val).unwrap_or_default();
                    encode_host_frame(opcode, http_status_to_abi(code), hdr.req_id, HOST_FLAG_JSON, &body)
                }
                Ok(Err(e)) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
            }
        }
        HostOpCode::MeshSendDeviceFrame => {
            // Pure ZCZS binary payload: [lease_id_len: u16 LE][lease_id_utf8][raw NXDF v1 frame]
            if payload.len() < 2 {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"MeshSendDeviceFrame requires [lease_id_len: u16 LE][lease_id][NXDF]"}"#,
                );
            }
            let lid_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
            if payload.len() < 2 + lid_len {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"MeshSendDeviceFrame truncated lease_id"}"#,
                );
            }
            let Ok(lease_id) = std::str::from_utf8(&payload[2..2 + lid_len]) else {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"MeshSendDeviceFrame lease_id is not UTF-8"}"#,
                );
            };
            let nxdf_slice = &payload[2 + lid_len..];
            if let Err(e) = decode_device_frame_borrowed(nxdf_slice) {
                let body = serde_json::to_vec(&json!({ "error": format!("invalid NXDF v1 frame: {}", e) })).unwrap_or_default();
                return encode_host_frame(opcode, HostAbiStatus::InvalidPayload, hdr.req_id, HOST_FLAG_JSON, &body);
            }
            let (url, key_id, privkey, tls) = match session.mesh_client_params() {
                Ok(v) => v,
                Err(msg) => {
                    let body = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default();
                    return encode_host_frame(opcode, HostAbiStatus::InvalidPayload, hdr.req_id, HOST_FLAG_JSON, &body);
                }
            };
            let url = url.to_string();
            let key_id = key_id.to_string();
            let privkey = privkey.to_string();
            let path = format!("/api/v1/devices/sessions/{}/frames", lease_id);
            let nxdf_owned = nxdf_slice.to_vec();
            match session.run_mesh_future(async move {
                daemon_api_bytes_signed_tls(
                    "POST",
                    &url,
                    &path,
                    Some("application/octet-stream"),
                    &nxdf_owned,
                    &[],
                    &key_id,
                    &privkey,
                    tls.as_ref(),
                )
                .await
            }) {
                Ok(Ok((code, _, body))) => {
                    encode_host_frame(opcode, http_status_to_abi(code), hdr.req_id, HOST_FLAG_JSON, &body)
                }
                Ok(Err(e)) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
            }
        }
        HostOpCode::MeshRecvDeviceFrame => {
            let lease_id = if payload.starts_with(b"{") {
                serde_json::from_slice::<Value>(payload)
                    .ok()
                    .and_then(|v| v.get("lease_id").and_then(|s| s.as_str()).map(|s| s.to_string()))
                    .unwrap_or_default()
            } else {
                String::from_utf8_lossy(payload).trim().to_string()
            };
            if lease_id.is_empty() {
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::InvalidPayload,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    br#"{"error":"lease_id is required for MeshRecvDeviceFrame"}"#,
                );
            }
            let (url, key_id, privkey, tls) = match session.mesh_client_params() {
                Ok(v) => v,
                Err(msg) => {
                    let body = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default();
                    return encode_host_frame(opcode, HostAbiStatus::InvalidPayload, hdr.req_id, HOST_FLAG_JSON, &body);
                }
            };
            let url = url.to_string();
            let key_id = key_id.to_string();
            let privkey = privkey.to_string();
            let path = format!("/api/v1/devices/sessions/{}/frames", lease_id);
            match session.run_mesh_future(async move {
                daemon_api_bytes_signed_tls(
                    "GET",
                    &url,
                    &path,
                    None,
                    &[],
                    &[],
                    &key_id,
                    &privkey,
                    tls.as_ref(),
                )
                .await
            }) {
                Ok(Ok((code, _, body))) => {
                    let flag = if (200..=299).contains(&code) {
                        HOST_FLAG_BINARY
                    } else {
                        HOST_FLAG_JSON
                    };
                    encode_host_frame(opcode, http_status_to_abi(code), hdr.req_id, flag, &body)
                }
                Ok(Err(e)) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e })).unwrap_or_default();
                    encode_host_frame(opcode, HostAbiStatus::InternalError, hdr.req_id, HOST_FLAG_JSON, &body)
                }
            }
        }
        HostOpCode::MeshOverlayStatus => {
            #[cfg(not(feature = "net-vpn"))]
            {
                let body = serde_json::to_vec(&json!({
                    "error": "MeshOverlayStatus requires net-vpn capability (not compiled in this build)",
                    "abi_capabilities": advertised_abi_capabilities(),
                }))
                .unwrap_or_default();
                return encode_host_frame(
                    opcode,
                    HostAbiStatus::UnsupportedOnOs,
                    hdr.req_id,
                    HOST_FLAG_JSON,
                    &body,
                );
            }
            #[cfg(feature = "net-vpn")]
            {
                let status_val = embedded_mesh_overlay_status_json(&session);
                let body = serde_json::to_vec(&status_val).unwrap_or_default();
                encode_host_frame(opcode, HostAbiStatus::Ok, hdr.req_id, HOST_FLAG_JSON, &body)
            }
        }
    }
}

/// Configuration for spawning a genuine embedded `NexusNodeDaemon` (non-voting OpenRaft learner
/// + local persistent `NexusDb` + PQ-WireGuard `LiveWgTunnel` + shared `HardwareRegistry`) inside
/// a mobile/native host process via Rust FFI/JNI.
#[derive(Debug, Clone, Deserialize)]
pub struct EmbeddedMeshNodeConfig {
    pub node_id: String,
    pub cluster_file: String,
    pub data_dir: String,
    #[serde(default = "default_mobile_region")]
    pub region: String,
    #[serde(default = "default_mobile_cpu")]
    pub cpu_cores: u32,
    #[serde(default = "default_mobile_ram")]
    pub ram_mb: u64,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    pub tls_ca_path: Option<String>,
    #[serde(default = "default_wg_port")]
    pub overlay_wg_port: u16,
    #[serde(default = "default_wg_if")]
    pub overlay_wg_interface: String,
    #[serde(default)]
    pub overlay_static_peers: BTreeMap<String, String>,
    pub overlay_relay_peer: Option<String>,
    pub stun_server: Option<String>,
    #[serde(default)]
    pub initial_resource_labels: BTreeMap<String, String>,
}

fn default_mobile_region() -> String {
    "mobile-android".to_string()
}
fn default_mobile_cpu() -> u32 {
    8
}
fn default_mobile_ram() -> u64 {
    6144
}
fn default_wg_port() -> u16 {
    crate::storage::wg_dataplane::WG_DEFAULT_UDP_PORT
}
fn default_wg_if() -> String {
    "tun0".to_string()
}

/// Request payload for `prepare_embedded_overlay_identity`.
#[derive(Debug, Clone, Deserialize)]
pub struct PrepareOverlayIdentityRequest {
    pub node_id: String,
    pub org_id: String,
    pub group_id: String,
    pub data_dir: String,
    pub overlay_ula_prefix: Option<String>,
    #[serde(default)]
    pub occupied_ipv4: Vec<String>,
}

/// Initialize or fail-closed load the mobile node's persistent Ed25519 identity + X25519/X-Wing-768
/// `overlay_identity.json` BEFORE Android constructs `VpnService.Builder` (so Kotlin knows the
/// exact local IPv4 `/32`, RFC 4193 `/48` IPv6 ULA `/128`, and WG pubkey without owning any keys!).
pub fn prepare_embedded_overlay_identity(req_json: &[u8]) -> Result<Value, String> {
    let req: PrepareOverlayIdentityRequest =
        serde_json::from_slice(req_json).map_err(|e| format!("Invalid prepare config JSON: {}", e))?;
    let data_dir = std::path::PathBuf::from(&req.data_dir);
    std::fs::create_dir_all(&data_dir).map_err(|e| format!("Failed creating data_dir: {}", e))?;

    // 1. Load or create persistent Ed25519 node identity (`<data_dir>/identity.json`) first
    //    so `overlay_identity.json` is cryptographically bound to this node's Ed25519 pubkey!
    let id_path = data_dir.join("identity.json");
    let node_ed25519_pubkey = if id_path.exists() {
        let raw = std::fs::read(&id_path).map_err(|e| format!("Failed reading identity.json: {}", e))?;
        let parsed: crate::security::NodeLocalIdentity =
            serde_json::from_slice(&raw).map_err(|e| format!("Corrupt identity.json: {}", e))?;
        parsed.ed25519_pubkey
    } else {
        let pub_path = data_dir.join("node.pub.json");
        let (local, _pub) = crate::security::init_node_identity(
            &data_dir,
            &req.node_id,
            &req.org_id,
            "127.0.0.1:7443",
            "127.0.0.1:8443",
            Some(&pub_path),
        )
        .map_err(|e| format!("init_node_identity failed: {}", e))?;
        local.ed25519_pubkey
    };

    // 2. Load or create persistent X25519 + X-Wing-768 overlay identity (`<data_dir>/overlay_identity.json`)
    let ov_id = crate::storage::wireguard::load_or_init_overlay_identity(
        &data_dir,
        &req.node_id,
        &req.org_id,
        &node_ed25519_pubkey,
        None,
        crate::security::KemAlgorithm::XWing768,
    )
    .map_err(|e| format!("load_or_init_overlay_identity failed: {}", e))?;

    let ula_prefix = req
        .overlay_ula_prefix
        .as_deref()
        .and_then(|s| crate::storage::wireguard::parse_ula_prefix_48(s).ok())
        .unwrap_or_else(crate::storage::wireguard::generate_rfc4193_org_ula_prefix);
    let occupied: std::collections::BTreeSet<std::net::Ipv4Addr> = req
        .occupied_ipv4
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    let ipv4 = crate::storage::wireguard::allocate_collision_free_mesh_ipv4(
        &ov_id.wg_pubkey_b64,
        &occupied,
    )
    .map_err(|e| format!("allocate_collision_free_mesh_ipv4 failed: {}", e))?;
    let ipv6 = crate::storage::wireguard::derive_org_mesh_ipv6(
        &ula_prefix,
        &req.group_id,
        &ov_id.wg_pubkey_b64,
    );

    Ok(json!({
        "ok": true,
        "node_id": req.node_id,
        "org_id": req.org_id,
        "group_id": req.group_id,
        "ed25519_pubkey": node_ed25519_pubkey,
        "wg_pubkey": ov_id.wg_pubkey_b64,
        "pq_kem_alg": format!("{:?}", ov_id.pq_kem_alg),
        "pq_kem_pubkey_b64": ov_id.pq_kem_pk_b64,
        "overlay_ipv4": ipv4.to_string(),
        "overlay_ipv6": ipv6.to_string(),
    }))
}

#[cfg(feature = "net-vpn")]
fn embedded_mesh_overlay_status_json(session: &HostSession) -> Value {
    let guard = match session.embedded_daemon.lock() {
        Ok(g) => g,
        Err(_) => return json!({ "running": false, "error": "embedded_daemon lock poisoned" }),
    };
    let Some(ref handle) = *guard else {
        return json!({ "running": false, "abi_capabilities": advertised_abi_capabilities() });
    };
    let st = &handle.state;
    let dp = st
        .wg_tunnel
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|t| t.snapshot()));
    let metrics = st.openraft.raft.metrics().borrow().clone();
    let voters: Vec<u64> = metrics.membership_config.voter_ids().collect();
    let is_voter = voters.contains(&st.raft_node_id);
    let (wal_term, wal_lsn) = st.nexus_db.wal_head().unwrap_or((0, 0));
    let dyn_labels = st
        .dynamic_resource_labels
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    json!({
        "running": true,
        "node_id": st.node_id,
        "api_url": handle.api_url,
        "raft_node_id": st.raft_node_id,
        "raft_role": if is_voter { "voter" } else { "learner" },
        "raft_term": metrics.current_term,
        "raft_leader": metrics.current_leader,
        "raft_last_applied": metrics.last_applied.map(|id| id.index).unwrap_or(0),
        "nexus_db_wal_term": wal_term,
        "nexus_db_wal_lsn": wal_lsn,
        "dynamic_resource_labels": dyn_labels,
        "live_dataplane": dp,
    })
}

/// Start (or cleanly restart) the genuine embedded `NexusNodeDaemon` inside `handle_id` with
/// OS-provided external TUN fd + mandatory `VpnService.protect(udpFd)` hook.
#[cfg(feature = "net-vpn")]
pub fn start_embedded_mesh_node(
    handle_id: u64,
    cfg_json: &[u8],
    external_tun: crate::storage::wg_dataplane::ExternalTunConfig,
) -> Result<Value, String> {
    let session = sessions_map()
        .read()
        .map_err(|_| "Host session registry lock poisoned".to_string())?
        .get(&handle_id)
        .cloned()
        .ok_or_else(|| "Invalid host session handle".to_string())?;

    let req: EmbeddedMeshNodeConfig =
        serde_json::from_slice(cfg_json).map_err(|e| format!("Invalid mesh node config: {}", e))?;

    // Stop any previously running embedded daemon idempotently before starting a fresh one.
    let _ = stop_embedded_mesh_node(handle_id);

    let mut cfg = crate::daemon::NodeDaemonConfig::minimal(
        req.node_id.clone(),
        std::path::PathBuf::from(&req.cluster_file),
        std::path::PathBuf::from(&req.data_dir),
    );
    cfg.region = req.region;
    cfg.cpu_cores = req.cpu_cores.max(1);
    cfg.ram_mb = req.ram_mb.max(512);
    cfg.overlay_wg = true;
    cfg.overlay_wg_port = req.overlay_wg_port;
    cfg.overlay_wg_interface = req.overlay_wg_interface;
    cfg.overlay_static_peers = req.overlay_static_peers;
    cfg.overlay_relay = false; // Mobile devices are never public relays
    cfg.overlay_relay_peer = req.overlay_relay_peer;
    cfg.stun_server = req.stun_server;
    cfg.node_labels = req.initial_resource_labels.clone();
    cfg.node_labels
        .entry("device_class".into())
        .or_insert_with(|| "mobile".into());
    cfg.external_tun = Some(external_tun);
    cfg.shared_hardware = Some(session.hardware.clone());

    if let (Some(cert_p), Some(key_p)) = (req.tls_cert_path.as_ref(), req.tls_key_path.as_ref()) {
        cfg.tls_cert_pem = Some(
            std::fs::read(cert_p).map_err(|e| format!("Failed reading tls_cert_path '{}': {}", cert_p, e))?,
        );
        cfg.tls_key_pem = Some(
            std::fs::read(key_p).map_err(|e| format!("Failed reading tls_key_path '{}': {}", key_p, e))?,
        );
    }
    if let Some(ca_p) = req.tls_ca_path.as_ref() {
        cfg.tls_ca_pem = Some(
            std::fs::read(ca_p).map_err(|e| format!("Failed reading tls_ca_path '{}': {}", ca_p, e))?,
        );
    }
    if cfg.tls_cert_pem.is_none() || cfg.tls_key_pem.is_none() {
        return Err("TLS certificate and key paths are required (fail-closed TLS 1.3)".into());
    }

    let initial_labels = req.initial_resource_labels;
    let spawned = session
        .run_mesh_future(async move { crate::daemon::spawn_node_daemon(cfg).await })?
        .map_err(|e| format!("spawn_node_daemon failed: {}", e))?;

    if !initial_labels.is_empty() {
        spawned.state.update_dynamic_resource_labels(initial_labels);
    }
    let ov_info = spawned
        .state
        .overlay
        .read()
        .map(|o| (o.mesh_ipv4.clone(), o.mesh_ipv6.clone(), o.wg_pubkey.clone()))
        .unwrap_or_default();
    let api_url = spawned.api_url.clone();
    let node_id = spawned.state.node_id.clone();

    if let Ok(mut guard) = session.embedded_daemon.lock() {
        *guard = Some(spawned);
    }

    Ok(json!({
        "ok": true,
        "node_id": node_id,
        "api_url": api_url,
        "overlay_ipv4": ov_info.0,
        "overlay_ipv6": ov_info.1,
        "wg_pubkey": ov_info.2,
    }))
}

/// Notify the embedded mobile node's WireGuard data plane of an OS network transition (Wi-Fi <-> 5G).
#[cfg(feature = "net-vpn")]
pub fn notify_embedded_network_changed(handle_id: u64) -> Result<(), String> {
    let session = sessions_map()
        .read()
        .map_err(|_| "Host session registry lock poisoned".to_string())?
        .get(&handle_id)
        .cloned()
        .ok_or_else(|| "Invalid host session handle".to_string())?;
    let tunnel = session
        .embedded_daemon
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref().and_then(|h| {
                h.state
                    .wg_tunnel
                    .read()
                    .ok()
                    .and_then(|tg| tg.as_ref().cloned())
            })
        })
        .ok_or_else(|| "No active WireGuard tunnel on host session".to_string())?;
    tunnel
        .on_network_changed()
        .map_err(|e| format!("on_network_changed failed: {}", e))
}

/// Update dynamic Android OS/hardware constraints (battery, thermal, background restriction,
/// permissions, active network interface) on the running embedded `NexusNodeDaemon`.
pub fn update_embedded_mobile_resources(handle_id: u64, labels_json: &[u8]) -> Result<(), String> {
    let session = sessions_map()
        .read()
        .map_err(|_| "Host session registry lock poisoned".to_string())?
        .get(&handle_id)
        .cloned()
        .ok_or_else(|| "Invalid host session handle".to_string())?;
    let map: BTreeMap<String, String> = serde_json::from_slice(labels_json)
        .map_err(|e| format!("Invalid mobile resource labels JSON: {}", e))?;
    if let Ok(guard) = session.embedded_daemon.lock() {
        if let Some(ref handle) = *guard {
            handle.state.update_dynamic_resource_labels(map);
            return Ok(());
        }
    }
    Ok(())
}

/// Cleanly stop the embedded `NexusNodeDaemon` & WireGuard tunnel (called on `VpnService.onRevoke()`,
/// `onDestroy()`, or user toggle). Idempotent on repeated calls.
pub fn stop_embedded_mesh_node(handle_id: u64) -> Result<(), String> {
    let session = sessions_map()
        .read()
        .map_err(|_| "Host session registry lock poisoned".to_string())?
        .get(&handle_id)
        .cloned()
        .ok_or_else(|| "Invalid host session handle".to_string())?;
    let daemon = session
        .embedded_daemon
        .lock()
        .map_err(|_| "embedded_daemon lock poisoned".to_string())?
        .take();
    if let Some(d) = daemon {
        let _ = session.run_mesh_future(async move {
            d.shutdown().await;
        });
    }
    Ok(())
}

/// Rust-native helper to initialize a host session directly (used by both FFI and tests).
pub fn init_host_session(cfg: HostInitConfig) -> Result<u64, String> {
    let db = if let Some(ref p) = cfg.db_path {
        let ndb = nexus_db::NexusDb::open_disk(p).map_err(|e| e.to_string())?;
        Database::from_nexus_db(ndb)
    } else {
        Database::open_mem()
    };
    let caps = CapabilitySet::from_iter(
        cfg.granted_capabilities
            .iter()
            .filter_map(|s| parse_capability_name(s)),
    );
    let handle_id = NEXT_HOST_HANDLE.fetch_add(1, Ordering::AcqRel);
    let owner_tag = format!("ffi-host-{}-{}", cfg.app_id, handle_id);
    let session = Arc::new(HostSession {
        handle_id,
        owner_tag,
        config: cfg,
        capabilities: caps,
        db,
        hardware: Arc::new(HardwareRegistry::new()),
        events: RwLock::new(VecDeque::new()),
        next_event_seq: AtomicU64::new(0),
        vault_keys: RwLock::new(BTreeMap::new()),
        mesh_rt: std::sync::Mutex::new(None),
        embedded_daemon: std::sync::Mutex::new(None),
        tunnel_bridge: std::sync::Mutex::new(TunnelBridgeState::default()),
    });
    sessions_map()
        .write()
        .map_err(|_| "Host session registry lock poisoned".to_string())?
        .insert(handle_id, session);
    Ok(handle_id)
}

/// Rust-native helper to register a static `PlatformAdapter` on a specific host session.
pub fn register_static_session_adapter(
    handle_id: u64,
    adapter: Arc<dyn PlatformAdapter>,
    consent: Option<Arc<dyn ConsentProvider>>,
) -> Result<(), String> {
    let session = sessions_map()
        .read()
        .map_err(|_| "Host session registry lock poisoned".to_string())?
        .get(&handle_id)
        .cloned()
        .ok_or_else(|| "Invalid host session handle".to_string())?;
    session.hardware.register_platform_adapter(adapter);
    if let Some(c) = consent {
        session.hardware.register_consent_provider(c);
    }
    Ok(())
}

/// Rust-native deterministic teardown of a host session (revokes shared arena handles & frees DB).
pub fn shutdown_host_session(handle_id: u64) -> bool {
    let removed = sessions_map()
        .write()
        .ok()
        .and_then(|mut m| m.remove(&handle_id));
    if let Some(sess) = removed {
        NexusSharedArena::global().revoke_owner(&sess.owner_tag);
        true
    } else {
        false
    }
}

// =============================================================================
// 4. Exported Narrow C-ABI Functions (`nexus_host_*`)
// =============================================================================

#[no_mangle]
pub extern "C" fn nexus_host_abi_version() -> u32 {
    NEXUS_HOST_ABI_VERSION as u32
}

/// Initialize an authorized Nexus-IO host session from a UTF-8 JSON `HostInitConfig`.
/// Returns `> 0` handle ID on success, or negative error code on failure.
///
/// # Safety
/// If `config_len > 0`, `config_ptr` must point to `config_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn nexus_host_init(config_ptr: *const u8, config_len: usize) -> i64 {
    let cfg = if config_ptr.is_null() || config_len == 0 {
        HostInitConfig::default()
    } else {
        let slice = std::slice::from_raw_parts(config_ptr, config_len);
        match serde_json::from_slice::<HostInitConfig>(slice) {
            Ok(c) => c,
            Err(_) => return -(HostAbiStatus::InvalidPayload as i64),
        }
    };
    match init_host_session(cfg) {
        Ok(id) => id as i64,
        Err(_) => -(HostAbiStatus::InternalError as i64),
    }
}

/// Attach a dynamic C-ABI platform adapter (Android JNI / iOS Swift) to `host_handle`.
///
/// # Safety
/// `vtable` callbacks and `user_data` must remain valid until `nexus_host_shutdown(host_handle)`.
#[no_mangle]
pub unsafe extern "C" fn nexus_host_register_adapter(
    host_handle: u64,
    vtable: NexusPlatformAdapterVTable,
) -> i32 {
    if vtable.abi_version != NEXUS_HOST_ABI_VERSION {
        return HostAbiStatus::UnsupportedVersion as i32;
    }
    let name = if !vtable.adapter_name_ptr.is_null() && vtable.adapter_name_len > 0 {
        let bytes = std::slice::from_raw_parts(vtable.adapter_name_ptr, vtable.adapter_name_len);
        String::from_utf8_lossy(bytes).to_string()
    } else {
        "ffi-platform-adapter".to_string()
    };
    let platform = match vtable.target_platform {
        0 => TargetPlatform::Windows,
        1 => TargetPlatform::MacOs,
        2 => TargetPlatform::Linux,
        3 => TargetPlatform::Android,
        4 => TargetPlatform::Ios,
        5 => TargetPlatform::EmbeddedLinux,
        _ => TargetPlatform::Unknown,
    };
    let adapter = Arc::new(FfiDynamicPlatformAdapter {
        name,
        platform,
        vtable,
        lifecycle: AtomicU32::new(AppLifecycleState::Foreground as u32),
    });
    let session = sessions_map()
        .read()
        .ok()
        .and_then(|m| m.get(&host_handle).cloned());
    let Some(session) = session else {
        return HostAbiStatus::InvalidHandle as i32;
    };
    session.hardware.register_platform_adapter(adapter.clone());
    session.hardware.register_shell_provider(adapter.clone());
    session.hardware.register_consent_provider(adapter);
    HostAbiStatus::Ok as i32
}

/// Forward an OS lifecycle transition (`AppLifecycleState` as u32) into the host session.
#[no_mangle]
pub extern "C" fn nexus_host_notify_lifecycle(host_handle: u64, state: u32) -> i32 {
    let frame = encode_host_frame(
        HostOpCode::NotifyLifecycle,
        HostAbiStatus::Ok,
        0,
        HOST_FLAG_BINARY,
        &state.to_le_bytes(),
    );
    let resp = dispatch_host_binary_frame(host_handle, &frame);
    decode_host_frame(&resp)
        .map(|(h, _)| h.status as i32)
        .unwrap_or(HostAbiStatus::InternalError as i32)
}

/// Dispatch a versioned `NXHB` v1 binary request frame into the Rust runtime.
/// Allocates an owned response buffer written to `*out_ptr` / `*out_len`; caller MUST free
/// it with `nexus_host_free_buffer(*out_ptr, *out_len)`.
///
/// # Safety
/// `req_ptr` must be readable for `req_len` bytes; `out_ptr` and `out_len` must be valid writable pointers.
#[no_mangle]
pub unsafe extern "C" fn nexus_host_dispatch_binary(
    host_handle: u64,
    req_ptr: *const u8,
    req_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if req_ptr.is_null() || out_ptr.is_null() || out_len.is_null() {
        return HostAbiStatus::InvalidFrame as i32;
    }
    let req_slice = std::slice::from_raw_parts(req_ptr, req_len);
    let resp_vec = dispatch_host_binary_frame(host_handle, req_slice);
    let status = decode_host_frame(&resp_vec)
        .map(|(h, _)| h.status as i32)
        .unwrap_or(HostAbiStatus::InternalError as i32);
    let mut boxed = resp_vec.into_boxed_slice();
    *out_len = boxed.len();
    *out_ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    status
}

/// Free a response buffer allocated by `nexus_host_dispatch_binary`.
///
/// # Safety
/// `(ptr, len)` must have been returned by `nexus_host_dispatch_binary` and not previously freed.
#[no_mangle]
pub unsafe extern "C" fn nexus_host_free_buffer(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let slice = std::ptr::slice_from_raw_parts_mut(ptr, len);
        let _ = Box::from_raw(slice);
    }
}

/// Deterministically shut down a host session and reclaim its arena & DB resources.
#[no_mangle]
pub extern "C" fn nexus_host_shutdown(host_handle: u64) -> i32 {
    if shutdown_host_session(host_handle) {
        HostAbiStatus::Ok as i32
    } else {
        HostAbiStatus::InvalidHandle as i32
    }
}

// =============================================================================
// 4b. IO-D4: Capability-Negotiated iOS/Mobile Packet Tunnel C-ABI Extension
// =============================================================================

/// Validate raw IPv4/IPv6 packet header against minimum RFC lengths and version nibble.
fn validate_ip_tunnel_packet(pkt: &[u8]) -> Result<u8, HostAbiStatus> {
    if pkt.is_empty() || pkt.len() > MAX_IP_PACKET_BYTES {
        return Err(HostAbiStatus::InvalidPayload);
    }
    let version = pkt[0] >> 4;
    match version {
        4 if pkt.len() >= MIN_IPV4_HEADER_BYTES => Ok(4),
        6 if pkt.len() >= MIN_IPV6_HEADER_BYTES => Ok(6),
        _ => Err(HostAbiStatus::InvalidPayload),
    }
}

/// Rust-native helper to enqueue a decrypted inbound IP packet for delivery to the mobile TUN flow.
pub fn host_tunnel_enqueue_inbound(
    handle_id: u64,
    address_family: i32,
    packet: Vec<u8>,
) -> Result<(), HostAbiStatus> {
    validate_ip_tunnel_packet(&packet)?;
    let session = sessions_map()
        .read()
        .map_err(|_| HostAbiStatus::InternalError)?
        .get(&handle_id)
        .cloned()
        .ok_or(HostAbiStatus::InvalidHandle)?;
    let mut tb = session
        .tunnel_bridge
        .lock()
        .map_err(|_| HostAbiStatus::InternalError)?;
    if !tb.attached {
        return Err(HostAbiStatus::InvalidHandle);
    }
    if tb.inbound_packets.len() >= MAX_TUNNEL_QUEUE_PACKETS {
        tb.inbound_packets.pop_front();
    }
    tb.inbound_packets.push_back((address_family, packet));
    Ok(())
}

/// Rust-native helper to pop an outbound IP packet forwarded from the mobile TUN flow.
pub fn host_tunnel_pop_outbound(handle_id: u64) -> Result<Option<(i32, Vec<u8>)>, HostAbiStatus> {
    let session = sessions_map()
        .read()
        .map_err(|_| HostAbiStatus::InternalError)?
        .get(&handle_id)
        .cloned()
        .ok_or(HostAbiStatus::InvalidHandle)?;
    let mut tb = session
        .tunnel_bridge
        .lock()
        .map_err(|_| HostAbiStatus::InternalError)?;
    if !tb.attached {
        return Err(HostAbiStatus::InvalidHandle);
    }
    Ok(tb.outbound_packets.pop_front())
}

/// Rust-native observability snapshot of a host session's packet-tunnel bridge.
pub fn host_tunnel_snapshot(handle_id: u64) -> Option<HostTunnelSnapshot> {
    let session = sessions_map().read().ok()?.get(&handle_id)?.clone();
    let tb = session.tunnel_bridge.lock().ok()?;
    Some(HostTunnelSnapshot {
        attached: tb.attached,
        outbound_queued: tb.outbound_packets.len(),
        inbound_queued: tb.inbound_packets.len(),
        last_transport: tb.last_transport.clone(),
        network_transitions: tb.network_transitions,
    })
}

/// Attach a mobile `NEPacketTunnelProvider` packet-tunnel bridge to `host_handle`.
///
/// # Safety
/// If `config_len > 0`, `config_ptr` must point to `config_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn nexus_host_tunnel_attach(
    host_handle: u64,
    config_ptr: *const u8,
    config_len: usize,
) -> i32 {
    let parsed_cfg = if !config_ptr.is_null() && config_len > 0 {
        let slice = std::slice::from_raw_parts(config_ptr, config_len);
        match serde_json::from_slice::<Value>(slice) {
            Ok(v) => Some(v),
            Err(_) => return -(HostAbiStatus::InvalidPayload as i32),
        }
    } else {
        None
    };
    let session = sessions_map()
        .read()
        .ok()
        .and_then(|m| m.get(&host_handle).cloned());
    let Some(session) = session else {
        return -(HostAbiStatus::InvalidHandle as i32);
    };
    let Ok(mut tb) = session.tunnel_bridge.lock() else {
        return -(HostAbiStatus::InternalError as i32);
    };
    tb.attached = true;
    tb.config_json = parsed_cfg;
    tb.outbound_packets.clear();
    tb.inbound_packets.clear();
    HostAbiStatus::Ok as i32
}

/// Forward a raw IPv4/IPv6 packet read from iOS `NEPacketTunnelFlow` into Rust.
///
/// # Safety
/// `pkt_ptr` must be readable for `pkt_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn nexus_host_tunnel_push_outbound(
    host_handle: u64,
    pkt_ptr: *const u8,
    pkt_len: usize,
    address_family: i32,
) -> i32 {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return -(HostAbiStatus::InvalidPayload as i32);
    }
    let pkt = std::slice::from_raw_parts(pkt_ptr, pkt_len);
    if let Err(st) = validate_ip_tunnel_packet(pkt) {
        return -(st as i32);
    }
    let session = sessions_map()
        .read()
        .ok()
        .and_then(|m| m.get(&host_handle).cloned());
    let Some(session) = session else {
        return -(HostAbiStatus::InvalidHandle as i32);
    };
    let Ok(mut tb) = session.tunnel_bridge.lock() else {
        return -(HostAbiStatus::InternalError as i32);
    };
    if !tb.attached {
        return -(HostAbiStatus::InvalidHandle as i32);
    }
    if tb.outbound_packets.len() >= MAX_TUNNEL_QUEUE_PACKETS {
        tb.outbound_packets.pop_front();
    }
    tb.outbound_packets.push_back((address_family, pkt.to_vec()));
    HostAbiStatus::Ok as i32
}

/// Pop the next decrypted inbound IP packet from Rust into caller-owned `out_buf`.
/// Returns `0` if a packet was written, `1` if queue is empty, or negative `HostAbiStatus` on error.
///
/// # Safety
/// `out_buf` must be writable for `out_cap` bytes; `out_len` and `out_af` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn nexus_host_tunnel_pop_inbound(
    host_handle: u64,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    out_af: *mut i32,
) -> i32 {
    if out_buf.is_null() || out_len.is_null() || out_af.is_null() {
        return -(HostAbiStatus::InvalidFrame as i32);
    }
    let session = sessions_map()
        .read()
        .ok()
        .and_then(|m| m.get(&host_handle).cloned());
    let Some(session) = session else {
        return -(HostAbiStatus::InvalidHandle as i32);
    };
    let Ok(mut tb) = session.tunnel_bridge.lock() else {
        return -(HostAbiStatus::InternalError as i32);
    };
    if !tb.attached {
        return -(HostAbiStatus::InvalidHandle as i32);
    }
    let Some((af, pkt)) = tb.inbound_packets.front() else {
        *out_len = 0;
        *out_af = 0;
        return 1; // Queue empty
    };
    if pkt.len() > out_cap {
        *out_len = pkt.len();
        *out_af = *af;
        return -(HostAbiStatus::InvalidPayload as i32);
    }
    let (af, pkt) = tb.inbound_packets.pop_front().unwrap();
    std::ptr::copy_nonoverlapping(pkt.as_ptr(), out_buf, pkt.len());
    *out_len = pkt.len();
    *out_af = af;
    0
}

/// Notify Rust of a mobile network transition (`wifi` / `cellular` / `ethernet` / `other`).
/// Emits a structured host event and triggers `on_network_changed()` on any active WireGuard tunnel.
///
/// # Safety
/// If `transport_len > 0`, `transport_ptr` must be readable for `transport_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn nexus_host_tunnel_notify_network_transition(
    host_handle: u64,
    transport_ptr: *const u8,
    transport_len: usize,
) -> i32 {
    let transport = if !transport_ptr.is_null() && transport_len > 0 {
        let slice = std::slice::from_raw_parts(transport_ptr, transport_len);
        String::from_utf8_lossy(slice).trim().to_string()
    } else {
        "unknown".to_string()
    };
    let session = sessions_map()
        .read()
        .ok()
        .and_then(|m| m.get(&host_handle).cloned());
    let Some(session) = session else {
        return -(HostAbiStatus::InvalidHandle as i32);
    };
    {
        let Ok(mut tb) = session.tunnel_bridge.lock() else {
            return -(HostAbiStatus::InternalError as i32);
        };
        if !tb.attached {
            return -(HostAbiStatus::InvalidHandle as i32);
        }
        tb.last_transport = Some(transport.clone());
        tb.network_transitions = tb.network_transitions.saturating_add(1);
    }
    let seq = session.next_event_seq.fetch_add(1, Ordering::AcqRel) + 1;
    if let Ok(mut q) = session.events.write() {
        if q.len() >= 512 {
            q.pop_front();
        }
        q.push_back(UiEvent {
            seq,
            node_id: 0,
            event_type: "tunnel.network_transition".into(),
            payload: transport,
        });
    }
    #[cfg(feature = "net-vpn")]
    {
        let _ = notify_embedded_network_changed(host_handle);
    }
    HostAbiStatus::Ok as i32
}

/// Detach the mobile packet-tunnel bridge and clear queued packets idempotently.
#[no_mangle]
pub extern "C" fn nexus_host_tunnel_detach(host_handle: u64) -> i32 {
    let session = sessions_map()
        .read()
        .ok()
        .and_then(|m| m.get(&host_handle).cloned());
    let Some(session) = session else {
        return -(HostAbiStatus::InvalidHandle as i32);
    };
    let Ok(mut tb) = session.tunnel_bridge.lock() else {
        return -(HostAbiStatus::InternalError as i32);
    };
    tb.attached = false;
    tb.outbound_packets.clear();
    tb.inbound_packets.clear();
    HostAbiStatus::Ok as i32
}

// =============================================================================
// 5. Legacy Compatibility C-ABI Symbols (Preserved for Existing Callers)
// =============================================================================

static EMBEDDED_DB: OnceCell<Database> = OnceCell::new();

/// Returns the static Nexus-IO + `nexus-db` version string (caller must free with `nexus_io_free_string`).
#[no_mangle]
pub extern "C" fn nexus_io_version() -> *mut c_char {
    let v = format!(
        "nexus-io 0.1.0 ({} / {})",
        crate::runtime::CapabilityRegistry::active_profile(),
        crate::ux::native_gui::NativeWebViewEngine::current().as_str()
    );
    CString::new(v).unwrap().into_raw()
}

/// Initialize the embedded in-memory `nexus-db` runtime for mobile/native host apps.
/// Returns `0` on success.
#[no_mangle]
pub extern "C" fn nexus_io_init_mem() -> i32 {
    let _ = EMBEDDED_DB.get_or_init(Database::open_mem);
    0
}

/// Execute a SurrealQL query against `(ns, db)` and return a JSON string
/// (caller must free with `nexus_io_free_string`).
///
/// # Safety
/// `ns`, `db`, and `surql` must be valid null-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn nexus_io_query_json(
    ns: *const c_char,
    db: *const c_char,
    surql: *const c_char,
) -> *mut c_char {
    if ns.is_null() || db.is_null() || surql.is_null() {
        return CString::new(r#"{"status":"ERR","result":"null pointer argument"}"#)
            .unwrap()
            .into_raw();
    }
    let ns_str = CStr::from_ptr(ns).to_string_lossy();
    let db_str = CStr::from_ptr(db).to_string_lossy();
    let sql_str = CStr::from_ptr(surql).to_string_lossy();
    let database = EMBEDDED_DB.get_or_init(Database::open_mem);

    let payload = match database.inner.query_scoped_multi(&ns_str, &db_str, &sql_str, vec![]) {
        Ok(outcomes) => {
            let arr: Vec<serde_json::Value> = outcomes
                .into_iter()
                .map(|o| {
                    serde_json::json!({
                        "time": format!("{}µs", o.time_us),
                        "status": o.status,
                        "result": o.result.iter().map(|v| v.to_json()).collect::<Vec<_>>()
                    })
                })
                .collect();
            serde_json::to_string(&arr).unwrap_or_else(|_| "[]".to_string())
        }
        Err(e) => serde_json::json!([{ "status": "ERR", "result": e.to_string() }]).to_string(),
    };
    CString::new(payload).unwrap_or_default().into_raw()
}

/// Free a string previously returned by `nexus_io_version` or `nexus_io_query_json`.
///
/// # Safety
/// `ptr` must have been returned by a Nexus-IO FFI function and not freed previously.
#[no_mangle]
pub unsafe extern "C" fn nexus_io_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}
