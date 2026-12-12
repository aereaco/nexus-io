//! Piece 1 Verification:
//! 1. Universal Native Platform Integration Contract (`PlatformAdapter`, 3-layer separation)
//! 2. Selective Native UI Delegation (`ui.present` with `web | native | auto | fallback` policies)
//! 3. Narrow Versioned Binary Host ABI (`NXHB` v1: `nexus_host_init`, `nexus_host_register_adapter`,
//!    `nexus_host_dispatch_binary`, `nexus_host_notify_lifecycle`, `nexus_host_free_buffer`,
//!    `nexus_host_shutdown`) across Desktop + simulated dynamic Android/iOS C-ABI adapters
//! 4. Strict Rust-Side Authorization & Live OS Consent Enforcement (zero unrestricted DB/hardware exposure)

use nexus_io::ffi::{
    decode_host_frame, encode_host_frame, nexus_host_abi_version, nexus_host_dispatch_binary,
    nexus_host_free_buffer, nexus_host_init, nexus_host_notify_lifecycle,
    nexus_host_register_adapter, nexus_host_shutdown, HostAbiStatus, HostInitConfig, HostOpCode,
    NexusPlatformAdapterVTable, HOST_FLAG_BINARY, HOST_FLAG_JSON, NEXUS_HOST_ABI_VERSION,
};
use nexus_io::hardware::os_native::{MobilePlatformBridge, MobileShellAdapter};
use nexus_io::hardware::platform::{AppLifecycleState, NativeUiCapability, PresentationStrategy};
use nexus_io::hardware::{
    ConsentRequestResult, ConsentState, HardwareRegistry, HardwareResponse, HardwareStatus,
    UiOpCode, UiOpHeader, UI_OP_PROTOCOL_VERSION,
};
use nexus_io::iam::capabilities::{Capability, CapabilitySet};
use serde_json::{json, Value};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct MockIosBridge {
    biometrics_granted: AtomicBool,
}

impl MobilePlatformBridge for MockIosBridge {
    fn platform_name(&self) -> &'static str {
        "iOS UIKit / SwiftUI Adapter"
    }
    fn check_mobile_permission(&self, cap: Capability) -> ConsentState {
        if cap == Capability::HwBiometrics {
            if self.biometrics_granted.load(Ordering::Acquire) {
                ConsentState::Granted
            } else {
                ConsentState::Denied
            }
        } else {
            ConsentState::Granted
        }
    }
    fn request_mobile_permission(&self, _cap: Capability, _rationale: &str) -> ConsentRequestResult {
        ConsentRequestResult::Pending
    }
    fn invoke_native_shell(&self, op: &str, payload: &Value) -> HardwareResponse {
        HardwareResponse::ok(
            op,
            json!({
                "uikit_presented": true,
                "capability": payload.get("capability"),
                "selected_date": "2026-12-08",
                "cancelled": false
            }),
        )
    }
}

#[test]
fn universal_platform_ui_delegation_respects_strategy_and_consent() {
    // 1. Desktop default adapter: HTML-native controls stay default (`auto` -> `html_fallback`) for DatePicker!
    let desktop_reg = HardwareRegistry::new();
    let ui_caps = CapabilitySet::from_iter([Capability::HwInfo, Capability::OsUi]);

    let snap_resp = desktop_reg.dispatch_authorized(&ui_caps, "platform.capabilities", &json!({}));
    assert_eq!(snap_resp.status, HardwareStatus::Ok);
    assert!(snap_resp.data["native_ui"].is_array());
    assert!(snap_resp.data["native_os_ops"].is_array());

    // Desktop DatePicker with `strategy: auto` -> keeps HTML `<input type="date">`!
    let auto_date = desktop_reg.dispatch_authorized(
        &ui_caps,
        "ui.present",
        &json!({ "capability": "date-picker", "strategy": "auto" }),
    );
    assert_eq!(auto_date.status, HardwareStatus::Ok);
    assert_eq!(auto_date.data["resolution"], "html_fallback");
    assert_eq!(auto_date.data["fallback_hint"], "<input type=\"date\">");

    // Desktop DatePicker with `strategy: native` -> fails closed (`UnsupportedOnOs` or `HeadlessMode`)!
    let forced_native = desktop_reg.dispatch_authorized(
        &ui_caps,
        "ui.present",
        &json!({ "capability": "date-picker", "strategy": "native" }),
    );
    assert!(matches!(
        forced_native.status,
        HardwareStatus::UnsupportedOnOs | HardwareStatus::HeadlessMode
    ));

    // 2. Mobile iOS adapter registered via universal `PlatformAdapter`:
    //    `auto` delegates DatePicker to UIKit, while `web` explicitly keeps HTML!
    let ios_bridge = Arc::new(MockIosBridge {
        biometrics_granted: AtomicBool::new(false),
    });
    let ios_adapter = Arc::new(MobileShellAdapter::new(ios_bridge.clone()));
    let mobile_reg = HardwareRegistry::new();
    mobile_reg.register_platform_adapter(ios_adapter.clone());
    mobile_reg.register_consent_provider(ios_adapter);

    let ios_auto = mobile_reg.dispatch_authorized(
        &ui_caps,
        "ui.present",
        &json!({ "capability": "date-picker", "strategy": "auto" }),
    );
    assert_eq!(ios_auto.status, HardwareStatus::Ok);
    assert_eq!(ios_auto.data["resolution"], "native_adapter");
    assert_eq!(ios_auto.data["platform"], "ios");
    assert_eq!(ios_auto.data["value"]["selected_date"], "2026-12-08");

    let ios_web = mobile_reg.dispatch_authorized(
        &ui_caps,
        "ui.present",
        &json!({ "capability": "date-picker", "strategy": "web" }),
    );
    assert_eq!(ios_web.status, HardwareStatus::Ok);
    assert_eq!(ios_web.data["resolution"], "html_fallback");

    // 3. Security-sensitive native UI (`biometric-prompt`) enforces BOTH Capability::HwBiometrics AND live OS consent!
    let bio_denied_cap = mobile_reg.dispatch_authorized(
        &ui_caps, // missing HwBiometrics!
        "ui.present",
        &json!({ "capability": "biometric-prompt", "strategy": "auto" }),
    );
    assert_eq!(bio_denied_cap.status, HardwareStatus::PermissionDenied);

    let bio_caps = CapabilitySet::from_iter([Capability::OsUi, Capability::HwBiometrics]);
    let bio_denied_os = mobile_reg.dispatch_authorized(
        &bio_caps,
        "ui.present",
        &json!({ "capability": "biometric-prompt", "strategy": "auto" }),
    );
    assert_eq!(bio_denied_os.status, HardwareStatus::ConsentRequired);

    // Grant OS biometric consent -> succeeds; revoke -> fails closed immediately!
    ios_bridge.biometrics_granted.store(true, Ordering::Release);
    let bio_ok = mobile_reg.dispatch_authorized(
        &bio_caps,
        "ui.present",
        &json!({ "capability": "biometric-prompt", "strategy": "auto" }),
    );
    assert_eq!(bio_ok.status, HardwareStatus::Ok);
    assert_eq!(bio_ok.data["resolution"], "native_adapter");

    ios_bridge.biometrics_granted.store(false, Ordering::Release);
    let bio_revoked = mobile_reg.dispatch_authorized(
        &bio_caps,
        "ui.present",
        &json!({ "capability": "biometric-prompt", "strategy": "auto" }),
    );
    assert_eq!(bio_revoked.status, HardwareStatus::ConsentRequired);

    // Verify helper enums round-trip cleanly
    assert_eq!(NativeUiCapability::parse("file-picker"), Some(NativeUiCapability::FilePicker));
    assert_eq!(PresentationStrategy::parse("fallback"), PresentationStrategy::Fallback);
}

// Simulated Android JNI C-ABI callbacks for testing `nexus_host_register_adapter`
unsafe extern "C" fn mock_android_invoke(
    _user_data: *mut c_void,
    op_ptr: *const u8,
    op_len: usize,
    _payload_ptr: *const u8,
    _payload_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let op = std::str::from_utf8(std::slice::from_raw_parts(op_ptr, op_len)).unwrap_or("");
    let resp = serde_json::to_vec(&json!({
        "android_jni_callback": true,
        "op": op,
        "value": "2026-12-08",
        "cancelled": false
    }))
    .unwrap();
    let mut boxed = resp.into_boxed_slice();
    *out_len = boxed.len();
    *out_ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    0
}

unsafe extern "C" fn mock_android_check_consent(
    user_data: *mut c_void,
    cap_ptr: *const u8,
    cap_len: usize,
) -> u32 {
    let flag = &*(user_data as *const AtomicBool);
    let cap = std::str::from_utf8(std::slice::from_raw_parts(cap_ptr, cap_len)).unwrap_or("");
    if cap == "hw.biometrics" {
        if flag.load(Ordering::Acquire) { 1 } else { 2 }
    } else {
        1
    }
}

unsafe extern "C" fn mock_android_free(_user_data: *mut c_void, ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let slice = std::ptr::slice_from_raw_parts_mut(ptr, len);
        let _ = Box::from_raw(slice);
    }
}

#[test]
fn narrow_binary_host_abi_enforces_scoping_consent_binary_uiops_and_lifecycle() {
    assert_eq!(nexus_host_abi_version(), NEXUS_HOST_ABI_VERSION as u32);

    let db_dir = std::env::temp_dir().join(format!("nexus-ffi-abi-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&db_dir).unwrap();
    let db_path = db_dir.join("host.db");

    let cfg = HostInitConfig {
        app_id: "io.aerea.testapp".into(),
        org_id: "org-test".into(),
        db_path: Some(db_path.to_string_lossy().to_string()),
        allowed_db_ns: Some("tenant_a".into()),
        allowed_db_name: Some("app".into()),
        granted_capabilities: vec![
            "hw.info".into(),
            "os.ui".into(),
            "hw.biometrics".into(),
            "db.read".into(),
            "db.write".into(),
        ],
        ..Default::default()
    };
    let cfg_bytes = serde_json::to_vec(&cfg).unwrap();
    let handle_i64 = unsafe { nexus_host_init(cfg_bytes.as_ptr(), cfg_bytes.len()) };
    assert!(handle_i64 > 0, "nexus_host_init failed: {}", handle_i64);
    let handle = handle_i64 as u64;

    // Register dynamic thin Android adapter vtable over C-ABI
    let consent_flag = Box::new(AtomicBool::new(false));
    let adapter_name = b"android-thin-jni-v1";
    let vtable = NexusPlatformAdapterVTable {
        abi_version: NEXUS_HOST_ABI_VERSION,
        target_platform: 3, // Android
        adapter_name_ptr: adapter_name.as_ptr(),
        adapter_name_len: adapter_name.len(),
        user_data: (&*consent_flag as *const AtomicBool) as *mut c_void,
        invoke_native: Some(mock_android_invoke),
        check_consent: Some(mock_android_check_consent),
        request_consent: None,
        free_result: Some(mock_android_free),
    };
    assert_eq!(
        unsafe { nexus_host_register_adapter(handle, vtable) },
        HostAbiStatus::Ok as i32
    );

    let call_abi = |opcode: HostOpCode, req_id: u32, flags: u32, payload: &[u8]| -> (u32, Value) {
        let req = encode_host_frame(opcode, HostAbiStatus::Ok, req_id, flags, payload);
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        let rc = unsafe {
            nexus_host_dispatch_binary(handle, req.as_ptr(), req.len(), &mut out_ptr, &mut out_len)
        };
        assert!(!out_ptr.is_null() && out_len > 0);
        let resp_bytes = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        unsafe { nexus_host_free_buffer(out_ptr, out_len) };
        let (hdr, body) = decode_host_frame(&resp_bytes).expect("valid NXHB response frame");
        assert_eq!(hdr.req_id, req_id);
        assert_eq!(hdr.status as i32, rc);
        let val: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        (hdr.status, val)
    };

    // 1. Ping & PlatformCapabilities
    let (st, ping) = call_abi(HostOpCode::Ping, 1, HOST_FLAG_JSON, b"");
    assert_eq!(st, HostAbiStatus::Ok as u32);
    assert_eq!(ping["app_id"], "io.aerea.testapp");

    let (st, caps) = call_abi(HostOpCode::PlatformCapabilities, 2, HOST_FLAG_JSON, b"");
    assert_eq!(st, HostAbiStatus::Ok as u32);
    assert_eq!(caps["data"]["platform"], "android");
    assert_eq!(caps["data"]["webview_engine"], "android_web_view");

    // 2. Native UI delegation via C-ABI adapter callback (`date-picker`, `strategy=auto`)
    let date_req = serde_json::to_vec(&json!({ "capability": "date-picker", "strategy": "auto" })).unwrap();
    let (st, date_res) = call_abi(HostOpCode::PresentNativeUi, 3, HOST_FLAG_JSON, &date_req);
    assert_eq!(st, HostAbiStatus::Ok as u32);
    assert_eq!(date_res["data"]["resolution"], "native_adapter");
    assert_eq!(date_res["data"]["value"]["android_jni_callback"], true);

    // 3. Biometrics blocked until live Android consent callback returns Granted!
    let bio_req = serde_json::to_vec(&json!({ "capability": "biometric-prompt", "strategy": "auto" })).unwrap();
    let (st, _) = call_abi(HostOpCode::PresentNativeUi, 4, HOST_FLAG_JSON, &bio_req);
    assert_eq!(st, HostAbiStatus::ConsentRequired as u32);

    consent_flag.store(true, Ordering::Release);
    let (st, bio_ok) = call_abi(HostOpCode::PresentNativeUi, 5, HOST_FLAG_JSON, &bio_req);
    assert_eq!(st, HostAbiStatus::Ok as u32);
    assert_eq!(bio_ok["data"]["resolution"], "native_adapter");

    // 4. Raw binary UiOpHeader batch (zero JSON round-trip!)
    let mut ui_batch = Vec::new();
    let op_hdr = UiOpHeader {
        version: UI_OP_PROTOCOL_VERSION,
        opcode: UiOpCode::CreateNode as u16,
        payload_len: 6,
        node_id: 101,
    };
    ui_batch.extend_from_slice(&op_hdr.to_le_bytes());
    ui_batch.extend_from_slice(b"button");
    let (st, ui_res) = call_abi(HostOpCode::CommitUiOps, 6, HOST_FLAG_BINARY, &ui_batch);
    assert_eq!(st, HostAbiStatus::Ok as u32);
    assert_eq!(ui_res["data"]["ops_validated"], 1);

    // 5. Scoped persistent disk `NexusDb` via AuthorizedDbQuery:
    //    - In-scope write + read succeeds
    //    - Cross-namespace access fails closed (`PermissionDenied`)!
    let write_q = serde_json::to_vec(&json!({
        "ns": "tenant_a",
        "db": "app",
        "surql": "CREATE note:n1 SET body = 'hello-mobile';"
    }))
    .unwrap();
    let (st, w_res) = call_abi(HostOpCode::AuthorizedDbQuery, 7, HOST_FLAG_JSON, &write_q);
    assert_eq!(st, HostAbiStatus::Ok as u32);
    assert_eq!(w_res["ok"], true);

    let cross_ns_q = serde_json::to_vec(&json!({
        "ns": "tenant_b",
        "db": "app",
        "surql": "SELECT * FROM note;"
    }))
    .unwrap();
    let (st, _) = call_abi(HostOpCode::AuthorizedDbQuery, 8, HOST_FLAG_JSON, &cross_ns_q);
    assert_eq!(st, HostAbiStatus::PermissionDenied as u32);

    // 6. Lifecycle transitions & event polling
    assert_eq!(
        nexus_host_notify_lifecycle(handle, AppLifecycleState::Background as u32),
        HostAbiStatus::Ok as i32
    );
    let (st, evs) = call_abi(HostOpCode::PollEvents, 9, HOST_FLAG_JSON, b"");
    assert_eq!(st, HostAbiStatus::Ok as u32);
    assert_eq!(evs["events"][0]["event_type"], "lifecycle");
    assert_eq!(evs["events"][0]["payload"], "background");

    // 7. Deterministic shutdown invalidates handle immediately!
    assert_eq!(nexus_host_shutdown(handle), HostAbiStatus::Ok as i32);
    let (st, _) = call_abi(HostOpCode::Ping, 10, HOST_FLAG_JSON, b"");
    assert_eq!(st, HostAbiStatus::InvalidHandle as u32);

    let _ = std::fs::remove_dir_all(&db_dir);
}
