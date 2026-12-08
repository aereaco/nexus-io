//! Universal Native Platform Integration & UI Delegation Contract
//!
//! Strictly separates three complementary layers while letting them share one narrow host
//! integration infrastructure across **Windows, macOS, Linux, Android, iOS, and Embedded**:
//!
//! 1. **Native UI Delegation (`PlatformLayer::NativeUi`)**: Selective platform-rendered interface
//!    elements (`date-picker`, `file-picker`, `context-menu`, `share-sheet`, `biometric-prompt`,
//!    `system-tray`, etc.) with explicit `PresentationStrategy` (`web | native | auto | fallback`).
//!    HTML/browser-native controls remain the default unless native delegation is intentionally
//!    requested or `auto` resolves a materially better platform-supported capability.
//! 2. **Native OS Capabilities (`PlatformLayer::NativeOsCapability`)**: OS-managed services,
//!    application lifecycle (`Launching -> Foreground -> Background -> Suspended -> Terminating`),
//!    dynamic OS consent (`C_effective = C_req ∩ C_op ∩ C_IAM ∩ C_OS`), clipboard, notifications,
//!    and haptics.
//! 3. **Physical Hardware Capabilities (`PlatformLayer::PhysicalHardware`)**: Physical peripherals
//!    (audio, cameras, Bluetooth, sensors, GPIO/I2C/SPI/serial) discovered locally or via host
//!    adapters and coordinated across the mesh via consent-gated peripheral leases (see `fabric.rs`).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

use crate::hardware::{
    ConsentRequestResult, ConsentState, HardwareDevice, HardwareResponse, HardwareStatus,
};
use crate::iam::capabilities::Capability;
use crate::ux::native_gui::NativeWebViewEngine;

/// Strict architectural separation of the three host integration layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformLayer {
    /// Platform-rendered interface elements (pickers, context menus, share sheets, dialogs).
    NativeUi,
    /// OS-managed services, permissions, lifecycle, clipboard, notifications, haptics.
    NativeOsCapability,
    /// Physical devices & peripherals (speakers, mics, cameras, Bluetooth, sensors, GPIO).
    PhysicalHardware,
}

/// Canonical target platform classification for Nexus-IO host adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    Windows,
    MacOs,
    Linux,
    Android,
    Ios,
    EmbeddedLinux,
    Web,
    Unknown,
}

impl TargetPlatform {
    pub fn current() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "android")]
        {
            Self::Android
        }
        #[cfg(target_os = "ios")]
        {
            Self::Ios
        }
        #[cfg(target_os = "linux")]
        {
            // Detect embedded SBC Linux (e.g. Raspberry Pi / ARM device-tree) honestly
            if std::path::Path::new("/proc/device-tree/model").exists()
                || std::env::var("NEXUS_EMBEDDED").as_deref() == Ok("1")
            {
                Self::EmbeddedLinux
            } else {
                Self::Linux
            }
        }
        #[cfg(not(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "android",
            target_os = "ios",
            target_os = "linux"
        )))]
        {
            Self::Unknown
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::MacOs => "macos",
            Self::Linux => "linux",
            Self::Android => "android",
            Self::Ios => "ios",
            Self::EmbeddedLinux => "embedded_linux",
            Self::Web => "web",
            Self::Unknown => "unknown",
        }
    }

    pub const fn is_mobile(self) -> bool {
        matches!(self, Self::Android | Self::Ios)
    }

    pub const fn is_desktop(self) -> bool {
        matches!(self, Self::Windows | Self::MacOs | Self::Linux)
    }
}

/// Authoritative application lifecycle state reported by the native host OS into Rust.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppLifecycleState {
    Launching = 0,
    Foreground = 1,
    Background = 2,
    Suspended = 3,
    Terminating = 4,
}

impl AppLifecycleState {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Launching),
            1 => Some(Self::Foreground),
            2 => Some(Self::Background),
            3 => Some(Self::Suspended),
            4 => Some(Self::Terminating),
            _ => None,
        }
    }
}

/// Rendering and delegation policy for `ui.present` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresentationStrategy {
    /// Always render using HTML / Nexus-UX controls (default for standard form elements).
    Web,
    /// Require platform-native UI delegation; fail closed if unsupported by host adapter.
    Native,
    /// Select native UI delegation only when the host explicitly prefers native for this
    /// capability; otherwise keep HTML/browser-native rendering.
    Auto,
    /// Attempt native UI delegation if available, transparently falling back to HTML if not.
    Fallback,
}

impl Default for PresentationStrategy {
    fn default() -> Self {
        Self::Auto
    }
}

impl PresentationStrategy {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "web" | "html" => Self::Web,
            "native" => Self::Native,
            "fallback" => Self::Fallback,
            _ => Self::Auto,
        }
    }
}

/// Capability families for universal native UI delegation across Desktop, Mobile, and Embedded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeUiFamily {
    Input,
    Navigation,
    SystemDialog,
    Security,
    Accessibility,
    Interaction,
    Media,
    Desktop,
    Mobile,
    Embedded,
}

/// Canonical native UI capabilities discoverable and negotiable via `ui.present`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NativeUiCapability {
    DatePicker,
    TimePicker,
    DateTimePicker,
    ColorPicker,
    FilePicker,
    SaveFilePicker,
    ContactPicker,
    ContextMenu,
    NativeMenu,
    WindowControls,
    AlertDialog,
    ConfirmDialog,
    PrintDialog,
    Notification,
    BiometricPrompt,
    PasskeyPrompt,
    CredentialPrompt,
    AccessibilityAction,
    Haptics,
    CameraPicker,
    MediaPicker,
    SystemTray,
    ShareSheet,
    PhysicalIndicator,
    TouchPanel,
}

impl NativeUiCapability {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "date-picker" | "datepicker" | "date" => Some(Self::DatePicker),
            "time-picker" | "timepicker" | "time" => Some(Self::TimePicker),
            "datetime-picker" | "date-time-picker" | "datetime" => Some(Self::DateTimePicker),
            "color-picker" | "colorpicker" | "color" => Some(Self::ColorPicker),
            "file-picker" | "filepicker" | "open-file" => Some(Self::FilePicker),
            "save-file-picker" | "save-file" => Some(Self::SaveFilePicker),
            "contact-picker" | "contacts" => Some(Self::ContactPicker),
            "context-menu" | "contextmenu" => Some(Self::ContextMenu),
            "native-menu" | "menu" => Some(Self::NativeMenu),
            "window-controls" | "window" => Some(Self::WindowControls),
            "alert-dialog" | "alert" => Some(Self::AlertDialog),
            "confirm-dialog" | "confirm" => Some(Self::ConfirmDialog),
            "print-dialog" | "print" => Some(Self::PrintDialog),
            "notification" | "notify" => Some(Self::Notification),
            "biometric-prompt" | "biometrics" => Some(Self::BiometricPrompt),
            "passkey-prompt" | "passkey" => Some(Self::PasskeyPrompt),
            "credential-prompt" | "credentials" => Some(Self::CredentialPrompt),
            "accessibility-action" | "accessibility" => Some(Self::AccessibilityAction),
            "haptics" | "haptic" => Some(Self::Haptics),
            "camera-picker" => Some(Self::CameraPicker),
            "media-picker" => Some(Self::MediaPicker),
            "system-tray" | "tray" => Some(Self::SystemTray),
            "share-sheet" | "share" => Some(Self::ShareSheet),
            "physical-indicator" | "led" => Some(Self::PhysicalIndicator),
            "touch-panel" => Some(Self::TouchPanel),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DatePicker => "date-picker",
            Self::TimePicker => "time-picker",
            Self::DateTimePicker => "date-time-picker",
            Self::ColorPicker => "color-picker",
            Self::FilePicker => "file-picker",
            Self::SaveFilePicker => "save-file-picker",
            Self::ContactPicker => "contact-picker",
            Self::ContextMenu => "context-menu",
            Self::NativeMenu => "native-menu",
            Self::WindowControls => "window-controls",
            Self::AlertDialog => "alert-dialog",
            Self::ConfirmDialog => "confirm-dialog",
            Self::PrintDialog => "print-dialog",
            Self::Notification => "notification",
            Self::BiometricPrompt => "biometric-prompt",
            Self::PasskeyPrompt => "passkey-prompt",
            Self::CredentialPrompt => "credential-prompt",
            Self::AccessibilityAction => "accessibility-action",
            Self::Haptics => "haptics",
            Self::CameraPicker => "camera-picker",
            Self::MediaPicker => "media-picker",
            Self::SystemTray => "system-tray",
            Self::ShareSheet => "share-sheet",
            Self::PhysicalIndicator => "physical-indicator",
            Self::TouchPanel => "touch-panel",
        }
    }

    pub const fn family(self) -> NativeUiFamily {
        match self {
            Self::DatePicker
            | Self::TimePicker
            | Self::DateTimePicker
            | Self::ColorPicker
            | Self::FilePicker
            | Self::SaveFilePicker
            | Self::ContactPicker => NativeUiFamily::Input,
            Self::ContextMenu | Self::NativeMenu | Self::WindowControls => {
                NativeUiFamily::Navigation
            }
            Self::AlertDialog | Self::ConfirmDialog | Self::PrintDialog | Self::Notification => {
                NativeUiFamily::SystemDialog
            }
            Self::BiometricPrompt | Self::PasskeyPrompt | Self::CredentialPrompt => {
                NativeUiFamily::Security
            }
            Self::AccessibilityAction => NativeUiFamily::Accessibility,
            Self::Haptics => NativeUiFamily::Interaction,
            Self::CameraPicker | Self::MediaPicker => NativeUiFamily::Media,
            Self::SystemTray => NativeUiFamily::Desktop,
            Self::ShareSheet => NativeUiFamily::Mobile,
            Self::PhysicalIndicator | Self::TouchPanel => NativeUiFamily::Embedded,
        }
    }

    /// Map this native UI presentation capability to its strictly required Nexus `Capability`.
    pub const fn required_capability(self) -> Capability {
        match self {
            Self::BiometricPrompt | Self::PasskeyPrompt | Self::CredentialPrompt => {
                Capability::HwBiometrics
            }
            Self::CameraPicker => Capability::HwCamera,
            Self::PhysicalIndicator | Self::TouchPanel => Capability::HwBus,
            _ => Capability::OsUi,
        }
    }

    /// Suggested HTML-native fallback control when `web` or `fallback` is selected.
    pub const fn html_fallback_hint(self) -> &'static str {
        match self {
            Self::DatePicker => "<input type=\"date\">",
            Self::TimePicker => "<input type=\"time\">",
            Self::DateTimePicker => "<input type=\"datetime-local\">",
            Self::ColorPicker => "<input type=\"color\">",
            Self::FilePicker => "<input type=\"file\">",
            Self::SaveFilePicker => "File System Access / download link",
            Self::ContextMenu | Self::NativeMenu => "HTML popover menu",
            Self::AlertDialog | Self::ConfirmDialog => "<dialog>",
            Self::PrintDialog => "window.print()",
            Self::Notification => "Web Notification API / toast",
            Self::ShareSheet => "navigator.share() / copy link",
            Self::PasskeyPrompt => "navigator.credentials.get()",
            Self::CameraPicker => "<input type=\"file\" accept=\"image/*\" capture>",
            Self::MediaPicker => "<input type=\"file\" accept=\"image/*,video/*,audio/*\">",
            _ => "html-custom-fallback",
        }
    }
}

/// Honest per-capability discovery descriptor advertised by a `PlatformAdapter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeUiCapabilityDescriptor {
    pub capability: NativeUiCapability,
    pub family: NativeUiFamily,
    /// Whether the host adapter can natively present this capability right now.
    pub native_available: bool,
    /// Whether `strategy = auto` should prefer native presentation over HTML on this platform.
    /// Keeps HTML/browser-native controls as default where HTML already provides the right UX!
    pub prefer_native_in_auto: bool,
    /// Whether an HTML fallback exists in Nexus-UX when native is unavailable or `web` is chosen.
    pub html_fallback_available: bool,
    /// Whether live OS consent is required prior to invoking this capability.
    pub requires_os_consent: bool,
    pub fallback_hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Request payload for `ui.present` (aligned across Rust, FFI binary ABI, HTTP `/_nexus/hardware/call`, and Nexus-UX).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeUiPresentationRequest {
    pub capability: NativeUiCapability,
    #[serde(default)]
    pub strategy: PresentationStrategy,
    #[serde(default)]
    pub params: Value,
    #[serde(default = "default_true")]
    pub fallback_allowed: bool,
}

fn default_true() -> bool {
    true
}

impl NativeUiPresentationRequest {
    pub fn from_json(payload: &Value) -> Result<Self, String> {
        let cap_raw = payload
            .get("capability")
            .or_else(|| payload.get("component"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing required 'capability' (or 'component') field".to_string())?;
        let capability = NativeUiCapability::parse(cap_raw)
            .ok_or_else(|| format!("Unknown native UI capability '{}'", cap_raw))?;
        let strategy = payload
            .get("strategy")
            .or_else(|| payload.get("presentation"))
            .and_then(|v| v.as_str())
            .map(PresentationStrategy::parse)
            .unwrap_or(PresentationStrategy::Auto);
        let fallback_allowed = payload
            .get("fallback_allowed")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let params = payload.get("params").cloned().unwrap_or_else(|| payload.clone());
        Ok(Self {
            capability,
            strategy,
            params,
            fallback_allowed,
        })
    }
}

/// How the runtime resolved a `ui.present` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresentationResolution {
    NativeAdapter,
    HtmlFallback,
    Unavailable,
}

/// Standardized outcome returned by `ui.present`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeUiPresentationOutcome {
    pub capability: NativeUiCapability,
    pub requested_strategy: PresentationStrategy,
    pub resolution: PresentationResolution,
    pub cancelled: bool,
    pub value: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_hint: Option<String>,
    pub adapter_id: String,
    pub platform: TargetPlatform,
}

/// Full negotiated platform capability snapshot (explicitly separates all 3 architectural layers).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformCapabilitiesSnapshot {
    pub adapter_id: String,
    pub platform: TargetPlatform,
    pub arch: String,
    pub webview_engine: NativeWebViewEngine,
    pub webview_compiled: bool,
    pub lifecycle_state: AppLifecycleState,
    pub headless: bool,
    /// Layer 1: Native UI Delegation capabilities & default `auto` preferences.
    pub native_ui: Vec<NativeUiCapabilityDescriptor>,
    /// Layer 2: Supported Native OS Capability operation namespaces.
    pub native_os_ops: Vec<String>,
    /// Layer 3: Host-reported physical peripheral count (full descriptors via `hw.list` / mesh fabric).
    pub host_peripheral_count: usize,
    #[serde(default)]
    pub platform_constraints: BTreeMap<String, Value>,
}

/// Universal replaceable Native Platform Integration Contract.
///
/// Implemented statically in Rust for Desktop/Embedded platforms OR bridged via the narrow C-ABI
/// vtable for Android (JNI) and iOS (Swift) host shells. All policy, IAM, NexusDb, PQ crypto,
/// and mesh logic remain strictly owned by Rust.
pub trait PlatformAdapter: Send + Sync {
    fn adapter_id(&self) -> &str;
    fn target_platform(&self) -> TargetPlatform;
    fn webview_engine(&self) -> NativeWebViewEngine;
    fn is_headless(&self) -> bool;

    fn lifecycle_state(&self) -> AppLifecycleState;
    fn on_lifecycle_event(&self, state: AppLifecycleState);

    /// Layer 1: Honest discovery of native UI delegation capabilities on this host.
    fn discover_ui_capabilities(&self) -> Vec<NativeUiCapabilityDescriptor>;

    /// Layer 1: Execute a native UI presentation request after strategy negotiation & auth checks.
    fn present_native_ui(&self, req: &NativeUiPresentationRequest) -> HardwareResponse;

    /// Layer 2: Live OS permission check (never permanently cached).
    fn check_os_permission(&self, cap: Capability) -> ConsentState;

    /// Layer 2: Native OS permission prompt request.
    fn request_os_permission(&self, cap: Capability, rationale: &str) -> ConsentRequestResult;

    /// Layer 2: Native OS service operations (notifications, clipboard, haptics, share, etc.).
    fn supported_os_ops(&self) -> Vec<String>;
    fn invoke_os_capability(&self, op: &str, payload: &Value) -> HardwareResponse;

    /// Layer 3: Optional host-adapter physical peripherals (e.g. Android/iOS camera/BLE/sensors).
    fn discover_host_peripherals(&self) -> Vec<HardwareDevice> {
        Vec::new()
    }

    /// Honest platform constraints (e.g. W^X on iOS, background execution limits on mobile).
    fn platform_constraints(&self) -> BTreeMap<String, Value> {
        let mut map = BTreeMap::new();
        map.insert("is_mobile".into(), json!(self.target_platform().is_mobile()));
        map.insert(
            "containers_supported".into(),
            json!(matches!(
                self.target_platform(),
                TargetPlatform::Linux | TargetPlatform::EmbeddedLinux
            )),
        );
        map.insert(
            "wx_strict_jit_disabled".into(),
            json!(self.target_platform() == TargetPlatform::Ios),
        );
        map
    }

    /// Build a complete 3-layer capability snapshot for negotiation.
    fn capabilities_snapshot(&self) -> PlatformCapabilitiesSnapshot {
        PlatformCapabilitiesSnapshot {
            adapter_id: self.adapter_id().to_string(),
            platform: self.target_platform(),
            arch: std::env::consts::ARCH.to_string(),
            webview_engine: self.webview_engine(),
            webview_compiled: cfg!(feature = "gui-webview"),
            lifecycle_state: self.lifecycle_state(),
            headless: self.is_headless(),
            native_ui: self.discover_ui_capabilities(),
            native_os_ops: self.supported_os_ops(),
            host_peripheral_count: self.discover_host_peripherals().len(),
            platform_constraints: self.platform_constraints(),
        }
    }
}

/// Core deterministic strategy resolver shared across ALL platforms (Desktop, Mobile, Embedded, Web).
///
/// Guarantees:
/// - `PresentationStrategy::Web` ALWAYS keeps HTML rendering without invoking native UI.
/// - `PresentationStrategy::Native` requires `native_available == true` (fails closed otherwise).
/// - `PresentationStrategy::Auto` delegates to native ONLY when `native_available && prefer_native_in_auto`,
///   keeping HTML-native controls as default whenever HTML already provides the right experience.
/// - `PresentationStrategy::Fallback` tries native when available, otherwise cleanly signals HTML fallback.
pub fn negotiate_and_present_ui(
    adapter: &dyn PlatformAdapter,
    req: &NativeUiPresentationRequest,
) -> HardwareResponse {
    let caps = adapter.discover_ui_capabilities();
    let desc = caps.iter().find(|d| d.capability == req.capability);
    let native_available = desc.is_some_and(|d| d.native_available) && !adapter.is_headless();
    let prefer_native = desc.is_some_and(|d| d.prefer_native_in_auto);
    let hint = desc
        .map(|d| d.fallback_hint.clone())
        .unwrap_or_else(|| req.capability.html_fallback_hint().to_string());

    let use_native = match req.strategy {
        PresentationStrategy::Web => false,
        PresentationStrategy::Native => {
            if !native_available {
                return HardwareResponse::err(
                    "ui.present",
                    if adapter.is_headless() {
                        HardwareStatus::HeadlessMode
                    } else {
                        HardwareStatus::UnsupportedOnOs
                    },
                    format!(
                        "Native UI capability '{}' is unavailable on {} (strategy=native, no fallback permitted)",
                        req.capability.as_str(),
                        adapter.target_platform().as_str()
                    ),
                );
            }
            true
        }
        PresentationStrategy::Auto => native_available && prefer_native,
        PresentationStrategy::Fallback => native_available,
    };

    if use_native {
        let mut resp = adapter.present_native_ui(req);
        if resp.status == HardwareStatus::Ok {
            return resp;
        }
        // If native failed and fallback is allowed (for Auto/Fallback), degrade cleanly to HTML!
        if req.strategy != PresentationStrategy::Native && req.fallback_allowed {
            let outcome = NativeUiPresentationOutcome {
                capability: req.capability,
                requested_strategy: req.strategy,
                resolution: PresentationResolution::HtmlFallback,
                cancelled: false,
                value: Value::Null,
                fallback_hint: Some(hint),
                adapter_id: adapter.adapter_id().to_string(),
                platform: adapter.target_platform(),
            };
            resp = HardwareResponse::ok("ui.present", json!(outcome));
        }
        return resp;
    }

    // HTML/Web path (intentional Web strategy, Auto preferring HTML, or Fallback when native unavailable)
    let html_fallback_ok = desc.map(|d| d.html_fallback_available).unwrap_or(true);
    let resolution = if html_fallback_ok && req.fallback_allowed {
        PresentationResolution::HtmlFallback
    } else {
        PresentationResolution::Unavailable
    };
    let outcome = NativeUiPresentationOutcome {
        capability: req.capability,
        requested_strategy: req.strategy,
        resolution,
        cancelled: false,
        value: Value::Null,
        fallback_hint: Some(hint),
        adapter_id: adapter.adapter_id().to_string(),
        platform: adapter.target_platform(),
    };
    HardwareResponse::ok("ui.present", json!(outcome))
}
