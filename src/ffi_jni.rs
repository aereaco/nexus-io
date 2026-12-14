//! Zero-Extra-Crate Standard Android / JVM JNI C-ABI Bridge (`io.aerea.nexus.host.NexusNativeAbi`).
//!
//! Architectural invariant:
//! - Adds **ZERO** external crates to `core` (`373 <= 450` hard ceiling).
//! - Uses the immutable Java 1.1+ / NDK `JNINativeInterface` & `JNIInvokeInterface` vtable offsets
//!   verified directly against official JDK `jni.h`:
//!   - `JNIEnv`: `ExceptionClear=17`, `NewGlobalRef=21`, `DeleteGlobalRef=22`, `DeleteLocalRef=23`,
//!     `GetObjectClass=31`, `GetMethodID=33`, `CallObjectMethodA=36`, `CallIntMethodA=51`,
//!     `NewStringUTF=167`, `GetArrayLength=171`, `NewByteArray=176`, `GetByteArrayRegion=200`,
//!     `SetByteArrayRegion=208`, `GetJavaVM=219`, `ExceptionCheck=228`,
//!     `GetDirectBufferAddress=230`, `GetDirectBufferCapacity=231`.
//!   - `JavaVM`: `AttachCurrentThread=4`, `DetachCurrentThread=5`, `GetEnv=6`,
//!     `AttachCurrentThreadAsDaemon=7`.
//! - Exposes BOTH `byte[]` dispatch (`hostDispatchBinary`), zero-copy off-heap `ByteBuffer.allocateDirect`
//!   dispatch (`hostDispatchDirectBuffer`), AND live Kotlin/Java `PlatformAdapter` callback registration
//!   (`hostRegisterAdapter`) bridging `nativeInvoke`, `checkOsPermission`, and `requestOsPermission`
//!   back into Rust's `HardwareRegistry`.

use once_cell::sync::OnceCell;
use std::collections::BTreeMap;
use std::ffi::{c_void, CString};
use std::os::raw::c_char;
use std::sync::{Arc, Mutex};

use crate::ffi::{
    dispatch_host_binary_frame, nexus_host_abi_version, nexus_host_init,
    nexus_host_notify_lifecycle, nexus_host_register_adapter, nexus_host_shutdown,
    prepare_embedded_overlay_identity, stop_embedded_mesh_node, update_embedded_mobile_resources,
    HostAbiStatus, NexusPlatformAdapterVTable, NEXUS_HOST_ABI_VERSION,
};

pub type JBoolean = u8;
pub type JInt = i32;
pub type JLong = i64;
pub type JSize = i32;
pub type JByte = i8;
pub type JObject = *mut c_void;
pub type JClass = JObject;
pub type JString = JObject;
pub type JByteArray = JObject;
pub type JMethodId = *mut c_void;

/// Verified immutable `JNINativeInterface` slot indices (Java 1.1+ / Android NDK `jni.h`).
pub const JNI_SLOT_EXCEPTION_CLEAR: usize = 17;
pub const JNI_SLOT_NEW_GLOBAL_REF: usize = 21;
pub const JNI_SLOT_DELETE_GLOBAL_REF: usize = 22;
pub const JNI_SLOT_DELETE_LOCAL_REF: usize = 23;
pub const JNI_SLOT_GET_OBJECT_CLASS: usize = 31;
pub const JNI_SLOT_GET_METHOD_ID: usize = 33;
pub const JNI_SLOT_CALL_OBJECT_METHOD_A: usize = 36;
pub const JNI_SLOT_CALL_BOOLEAN_METHOD_A: usize = 39;
pub const JNI_SLOT_CALL_INT_METHOD_A: usize = 51;
pub const JNI_SLOT_NEW_STRING_UTF: usize = 167;
pub const JNI_SLOT_GET_ARRAY_LENGTH: usize = 171;
pub const JNI_SLOT_NEW_BYTE_ARRAY: usize = 176;
pub const JNI_SLOT_GET_BYTE_ARRAY_REGION: usize = 200;
pub const JNI_SLOT_SET_BYTE_ARRAY_REGION: usize = 208;
pub const JNI_SLOT_GET_JAVA_VM: usize = 219;
pub const JNI_SLOT_EXCEPTION_CHECK: usize = 228;
pub const JNI_SLOT_GET_DIRECT_BUFFER_ADDRESS: usize = 230;
pub const JNI_SLOT_GET_DIRECT_BUFFER_CAPACITY: usize = 231;

/// Verified immutable `JNIInvokeInterface` (`JavaVM`) slot indices (`jni.h`).
pub const JAVAVM_SLOT_GET_ENV: usize = 6;
pub const JAVAVM_SLOT_ATTACH_CURRENT_THREAD_AS_DAEMON: usize = 7;

const JNI_OK: JInt = 0;
const JNI_EDETACHED: JInt = -2;
const JNI_VERSION_1_6: JInt = 0x0001_0006;

/// Raw pointer to the `JNINativeInterface` function table (`JNIEnv*`).
pub type JniEnvPtr = *mut *const *const c_void;
/// Raw pointer to the `JNIInvokeInterface` function table (`JavaVM*`).
pub type JavaVmPtr = *mut *const *const c_void;

#[repr(C)]
#[derive(Clone, Copy)]
pub union JValue {
    pub l: JObject,
    pub i: JInt,
    pub j: JLong,
}

type ExceptionClearFn = unsafe extern "system" fn(env: JniEnvPtr);
type ExceptionCheckFn = unsafe extern "system" fn(env: JniEnvPtr) -> JBoolean;
type NewGlobalRefFn = unsafe extern "system" fn(env: JniEnvPtr, obj: JObject) -> JObject;
type DeleteGlobalRefFn = unsafe extern "system" fn(env: JniEnvPtr, obj: JObject);
type DeleteLocalRefFn = unsafe extern "system" fn(env: JniEnvPtr, obj: JObject);
type GetObjectClassFn = unsafe extern "system" fn(env: JniEnvPtr, obj: JObject) -> JClass;
type GetMethodIdFn = unsafe extern "system" fn(
    env: JniEnvPtr,
    clazz: JClass,
    name: *const c_char,
    sig: *const c_char,
) -> JMethodId;
type CallObjectMethodAFn = unsafe extern "system" fn(
    env: JniEnvPtr,
    obj: JObject,
    method_id: JMethodId,
    args: *const JValue,
) -> JObject;
type CallBooleanMethodAFn = unsafe extern "system" fn(
    env: JniEnvPtr,
    obj: JObject,
    method_id: JMethodId,
    args: *const JValue,
) -> JBoolean;
type CallIntMethodAFn = unsafe extern "system" fn(
    env: JniEnvPtr,
    obj: JObject,
    method_id: JMethodId,
    args: *const JValue,
) -> JInt;
type NewStringUtfFn = unsafe extern "system" fn(env: JniEnvPtr, utf: *const c_char) -> JString;
type GetArrayLengthFn = unsafe extern "system" fn(env: JniEnvPtr, array: JObject) -> JSize;
type NewByteArrayFn = unsafe extern "system" fn(env: JniEnvPtr, len: JSize) -> JByteArray;
type GetByteArrayRegionFn = unsafe extern "system" fn(
    env: JniEnvPtr,
    array: JByteArray,
    start: JSize,
    len: JSize,
    buf: *mut JByte,
);
type SetByteArrayRegionFn = unsafe extern "system" fn(
    env: JniEnvPtr,
    array: JByteArray,
    start: JSize,
    len: JSize,
    buf: *const JByte,
);
type GetJavaVmFn = unsafe extern "system" fn(env: JniEnvPtr, vm: *mut JavaVmPtr) -> JInt;
type GetDirectBufferAddressFn =
    unsafe extern "system" fn(env: JniEnvPtr, buf: JObject) -> *mut c_void;
type GetDirectBufferCapacityFn = unsafe extern "system" fn(env: JniEnvPtr, buf: JObject) -> JLong;

type VmGetEnvFn =
    unsafe extern "system" fn(vm: JavaVmPtr, penv: *mut *mut c_void, version: JInt) -> JInt;
type VmAttachDaemonFn =
    unsafe extern "system" fn(vm: JavaVmPtr, penv: *mut *mut c_void, args: *mut c_void) -> JInt;

#[inline]
unsafe fn jni_slot(env: JniEnvPtr, slot: usize) -> Option<*const c_void> {
    if env.is_null() {
        return None;
    }
    let table = *env;
    if table.is_null() {
        return None;
    }
    let ptr = *table.add(slot);
    if ptr.is_null() {
        None
    } else {
        Some(ptr)
    }
}

#[inline]
unsafe fn vm_slot(vm: JavaVmPtr, slot: usize) -> Option<*const c_void> {
    if vm.is_null() {
        return None;
    }
    let table = *vm;
    if table.is_null() {
        return None;
    }
    let ptr = *table.add(slot);
    if ptr.is_null() {
        None
    } else {
        Some(ptr)
    }
}

unsafe fn attach_env(vm: JavaVmPtr) -> Option<JniEnvPtr> {
    let get_env: VmGetEnvFn = std::mem::transmute(vm_slot(vm, JAVAVM_SLOT_GET_ENV)?);
    let mut env_void: *mut c_void = std::ptr::null_mut();
    let rc = get_env(vm, &mut env_void, JNI_VERSION_1_6);
    if rc == JNI_OK && !env_void.is_null() {
        return Some(env_void as JniEnvPtr);
    }
    if rc == JNI_EDETACHED {
        let attach: VmAttachDaemonFn =
            std::mem::transmute(vm_slot(vm, JAVAVM_SLOT_ATTACH_CURRENT_THREAD_AS_DAEMON)?);
        if attach(vm, &mut env_void, std::ptr::null_mut()) == JNI_OK && !env_void.is_null() {
            return Some(env_void as JniEnvPtr);
        }
    }
    None
}

unsafe fn clear_exception_if_any(env: JniEnvPtr) -> bool {
    if let Some(chk_ptr) = jni_slot(env, JNI_SLOT_EXCEPTION_CHECK) {
        let chk: ExceptionCheckFn = std::mem::transmute(chk_ptr);
        if chk(env) != 0 {
            if let Some(clr_ptr) = jni_slot(env, JNI_SLOT_EXCEPTION_CLEAR) {
                let clr: ExceptionClearFn = std::mem::transmute(clr_ptr);
                clr(env);
            }
            return true;
        }
    }
    false
}

unsafe fn delete_local_ref(env: JniEnvPtr, obj: JObject) {
    if !obj.is_null() {
        if let Some(ptr) = jni_slot(env, JNI_SLOT_DELETE_LOCAL_REF) {
            let del: DeleteLocalRefFn = std::mem::transmute(ptr);
            del(env, obj);
        }
    }
}

unsafe fn make_jstring(env: JniEnvPtr, s: &str) -> Option<JString> {
    let f: NewStringUtfFn = std::mem::transmute(jni_slot(env, JNI_SLOT_NEW_STRING_UTF)?);
    let cstr = CString::new(s).ok()?;
    let js = f(env, cstr.as_ptr());
    if js.is_null() {
        None
    } else {
        Some(js)
    }
}

unsafe fn copy_from_jbyte_array(env: JniEnvPtr, arr: JByteArray) -> Option<Vec<u8>> {
    if arr.is_null() {
        return Some(Vec::new());
    }
    let get_len: GetArrayLengthFn =
        std::mem::transmute(jni_slot(env, JNI_SLOT_GET_ARRAY_LENGTH)?);
    let len = get_len(env, arr);
    if len <= 0 {
        return Some(Vec::new());
    }
    let get_region: GetByteArrayRegionFn =
        std::mem::transmute(jni_slot(env, JNI_SLOT_GET_BYTE_ARRAY_REGION)?);
    let mut out = vec![0u8; len as usize];
    get_region(env, arr, 0, len, out.as_mut_ptr() as *mut JByte);
    Some(out)
}

unsafe fn copy_to_jbyte_array(env: JniEnvPtr, bytes: &[u8]) -> JByteArray {
    let Some(new_ptr) = jni_slot(env, JNI_SLOT_NEW_BYTE_ARRAY) else {
        return std::ptr::null_mut();
    };
    let new_arr: NewByteArrayFn = std::mem::transmute(new_ptr);
    let len = bytes.len().min(i32::MAX as usize) as JSize;
    let arr = new_arr(env, len);
    if arr.is_null() || len == 0 {
        return arr;
    }
    let Some(set_ptr) = jni_slot(env, JNI_SLOT_SET_BYTE_ARRAY_REGION) else {
        return arr;
    };
    let set_region: SetByteArrayRegionFn = std::mem::transmute(set_ptr);
    set_region(env, arr, 0, len, bytes.as_ptr() as *const JByte);
    arr
}

// =============================================================================
// Live Kotlin/Java PlatformAdapter Callback Bridge (Rust -> JVM/Android)
// =============================================================================

struct JniAdapterState {
    vm: JavaVmPtr,
    global_adapter: JObject,
    m_invoke: Option<JMethodId>,
    m_check_consent: Option<JMethodId>,
    m_request_consent: Option<JMethodId>,
}

unsafe impl Send for JniAdapterState {}
unsafe impl Sync for JniAdapterState {}

static JNI_ADAPTERS: OnceCell<Mutex<BTreeMap<u64, Box<JniAdapterState>>>> = OnceCell::new();

fn jni_adapters_map() -> &'static Mutex<BTreeMap<u64, Box<JniAdapterState>>> {
    JNI_ADAPTERS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

unsafe extern "C" fn jni_cb_invoke_native(
    user_data: *mut c_void,
    op_ptr: *const u8,
    op_len: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if user_data.is_null() || op_ptr.is_null() {
        return -1;
    }
    let st = &*(user_data as *const JniAdapterState);
    let Some(mid) = st.m_invoke else {
        return -2;
    };
    let Some(env) = attach_env(st.vm) else {
        return -3;
    };
    let op = std::str::from_utf8(std::slice::from_raw_parts(op_ptr, op_len)).unwrap_or("");
    let payload = if !payload_ptr.is_null() && payload_len > 0 {
        std::slice::from_raw_parts(payload_ptr, payload_len)
    } else {
        &[]
    };
    let Some(op_js) = make_jstring(env, op) else {
        return -4;
    };
    let payload_jarr = copy_to_jbyte_array(env, payload);
    let Some(call_ptr) = jni_slot(env, JNI_SLOT_CALL_OBJECT_METHOD_A) else {
        delete_local_ref(env, op_js);
        delete_local_ref(env, payload_jarr);
        return -5;
    };
    let call_obj: CallObjectMethodAFn = std::mem::transmute(call_ptr);
    let args = [JValue { l: op_js }, JValue { l: payload_jarr }];
    let res_obj = call_obj(env, st.global_adapter, mid, args.as_ptr());
    let had_exc = clear_exception_if_any(env);
    delete_local_ref(env, op_js);
    delete_local_ref(env, payload_jarr);
    if had_exc || res_obj.is_null() {
        return -6;
    }
    let bytes = copy_from_jbyte_array(env, res_obj).unwrap_or_default();
    delete_local_ref(env, res_obj);
    if !bytes.is_empty() && !out_ptr.is_null() && !out_len.is_null() {
        let mut boxed = bytes.into_boxed_slice();
        *out_len = boxed.len();
        *out_ptr = boxed.as_mut_ptr();
        std::mem::forget(boxed);
    }
    0
}

unsafe extern "C" fn jni_cb_check_consent(
    user_data: *mut c_void,
    cap_ptr: *const u8,
    cap_len: usize,
) -> u32 {
    if user_data.is_null() || cap_ptr.is_null() {
        return 0;
    }
    let st = &*(user_data as *const JniAdapterState);
    let Some(mid) = st.m_check_consent else {
        return 0;
    };
    let Some(env) = attach_env(st.vm) else {
        return 0;
    };
    let cap = std::str::from_utf8(std::slice::from_raw_parts(cap_ptr, cap_len)).unwrap_or("");
    let Some(cap_js) = make_jstring(env, cap) else {
        return 0;
    };
    let Some(call_ptr) = jni_slot(env, JNI_SLOT_CALL_INT_METHOD_A) else {
        delete_local_ref(env, cap_js);
        return 0;
    };
    let call_int: CallIntMethodAFn = std::mem::transmute(call_ptr);
    let args = [JValue { l: cap_js }];
    let rc = call_int(env, st.global_adapter, mid, args.as_ptr());
    let had_exc = clear_exception_if_any(env);
    delete_local_ref(env, cap_js);
    if had_exc || rc < 0 {
        0
    } else {
        rc as u32
    }
}

unsafe extern "C" fn jni_cb_request_consent(
    user_data: *mut c_void,
    cap_ptr: *const u8,
    cap_len: usize,
    reason_ptr: *const u8,
    reason_len: usize,
) -> u32 {
    if user_data.is_null() || cap_ptr.is_null() {
        return 0;
    }
    let st = &*(user_data as *const JniAdapterState);
    let Some(mid) = st.m_request_consent else {
        return 0;
    };
    let Some(env) = attach_env(st.vm) else {
        return 0;
    };
    let cap = std::str::from_utf8(std::slice::from_raw_parts(cap_ptr, cap_len)).unwrap_or("");
    let reason = if !reason_ptr.is_null() && reason_len > 0 {
        std::str::from_utf8(std::slice::from_raw_parts(reason_ptr, reason_len)).unwrap_or("")
    } else {
        ""
    };
    let Some(cap_js) = make_jstring(env, cap) else {
        return 0;
    };
    let Some(reason_js) = make_jstring(env, reason) else {
        delete_local_ref(env, cap_js);
        return 0;
    };
    let Some(call_ptr) = jni_slot(env, JNI_SLOT_CALL_INT_METHOD_A) else {
        delete_local_ref(env, cap_js);
        delete_local_ref(env, reason_js);
        return 0;
    };
    let call_int: CallIntMethodAFn = std::mem::transmute(call_ptr);
    let args = [JValue { l: cap_js }, JValue { l: reason_js }];
    let rc = call_int(env, st.global_adapter, mid, args.as_ptr());
    let had_exc = clear_exception_if_any(env);
    delete_local_ref(env, cap_js);
    delete_local_ref(env, reason_js);
    if had_exc || rc < 0 {
        0
    } else {
        rc as u32
    }
}

unsafe extern "C" fn jni_cb_free_result(_user_data: *mut c_void, ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let slice = std::ptr::slice_from_raw_parts_mut(ptr, len);
        let _ = Box::from_raw(slice);
    }
}

unsafe fn lookup_optional_method(
    env: JniEnvPtr,
    clazz: JClass,
    name: &str,
    sig: &str,
) -> Option<JMethodId> {
    let get_mid: GetMethodIdFn = std::mem::transmute(jni_slot(env, JNI_SLOT_GET_METHOD_ID)?);
    let c_name = CString::new(name).ok()?;
    let c_sig = CString::new(sig).ok()?;
    let mid = get_mid(env, clazz, c_name.as_ptr(), c_sig.as_ptr());
    if clear_exception_if_any(env) || mid.is_null() {
        None
    } else {
        Some(mid)
    }
}

// =============================================================================
// Exported Standard JNI Symbols (`io.aerea.nexus.host.NexusNativeAbi`)
// =============================================================================

/// `io.aerea.nexus.host.NexusNativeAbi.hostAbiVersion() -> Int`
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostAbiVersion(
    _env: JniEnvPtr,
    _class: JClass,
) -> JInt {
    nexus_host_abi_version() as JInt
}

/// `io.aerea.nexus.host.NexusNativeAbi.hostInit(configJson: ByteArray) -> Long`
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostInit(
    env: JniEnvPtr,
    _class: JClass,
    config_json: JByteArray,
) -> JLong {
    let Some(cfg_bytes) = copy_from_jbyte_array(env, config_json) else {
        return -(HostAbiStatus::InvalidPayload as JLong);
    };
    nexus_host_init(cfg_bytes.as_ptr(), cfg_bytes.len())
}

/// Register a live Kotlin/Java platform adapter object with Rust's `HardwareRegistry`.
/// Expected methods on `adapterObj`:
/// - `nativeInvoke(String op, byte[] payload) -> byte[]`
/// - `checkOsPermission(String capability) -> int`
/// - `requestOsPermission(String capability, String rationale) -> int`
///
/// `io.aerea.nexus.host.NexusNativeAbi.hostRegisterAdapter(handle: Long, adapterObj: Any) -> Int`
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostRegisterAdapter(
    env: JniEnvPtr,
    _class: JClass,
    handle: JLong,
    adapter_obj: JObject,
) -> JInt {
    if handle <= 0 || adapter_obj.is_null() {
        return HostAbiStatus::InvalidHandle as JInt;
    }
    let Some(get_vm_ptr) = jni_slot(env, JNI_SLOT_GET_JAVA_VM) else {
        return HostAbiStatus::InternalError as JInt;
    };
    let get_vm: GetJavaVmFn = std::mem::transmute(get_vm_ptr);
    let mut vm: JavaVmPtr = std::ptr::null_mut();
    if get_vm(env, &mut vm) != JNI_OK || vm.is_null() {
        return HostAbiStatus::InternalError as JInt;
    }

    let Some(new_gref_ptr) = jni_slot(env, JNI_SLOT_NEW_GLOBAL_REF) else {
        return HostAbiStatus::InternalError as JInt;
    };
    let new_gref: NewGlobalRefFn = std::mem::transmute(new_gref_ptr);
    let global_adapter = new_gref(env, adapter_obj);
    if global_adapter.is_null() {
        return HostAbiStatus::InternalError as JInt;
    }

    let Some(get_cls_ptr) = jni_slot(env, JNI_SLOT_GET_OBJECT_CLASS) else {
        return HostAbiStatus::InternalError as JInt;
    };
    let get_cls: GetObjectClassFn = std::mem::transmute(get_cls_ptr);
    let clazz = get_cls(env, adapter_obj);
    let m_invoke = lookup_optional_method(env, clazz, "nativeInvoke", "(Ljava/lang/String;[B)[B");
    let m_check = lookup_optional_method(env, clazz, "checkOsPermission", "(Ljava/lang/String;)I");
    let m_req = lookup_optional_method(
        env,
        clazz,
        "requestOsPermission",
        "(Ljava/lang/String;Ljava/lang/String;)I",
    );
    delete_local_ref(env, clazz);

    let mut boxed = Box::new(JniAdapterState {
        vm,
        global_adapter,
        m_invoke,
        m_check_consent: m_check,
        m_request_consent: m_req,
    });
    let user_data_ptr = (&mut *boxed as *mut JniAdapterState) as *mut c_void;

    let adapter_name = b"android-jni-host";
    let vtable = NexusPlatformAdapterVTable {
        abi_version: NEXUS_HOST_ABI_VERSION,
        target_platform: 3, // TargetPlatform::Android
        adapter_name_ptr: adapter_name.as_ptr(),
        adapter_name_len: adapter_name.len(),
        user_data: user_data_ptr,
        invoke_native: Some(jni_cb_invoke_native),
        check_consent: Some(jni_cb_check_consent),
        request_consent: Some(jni_cb_request_consent),
        free_result: Some(jni_cb_free_result),
    };
    let rc = nexus_host_register_adapter(handle as u64, vtable);
    if rc == HostAbiStatus::Ok as i32 {
        if let Ok(mut map) = jni_adapters_map().lock() {
            if let Some(old) = map.insert(handle as u64, boxed) {
                if let Some(del_ptr) = jni_slot(env, JNI_SLOT_DELETE_GLOBAL_REF) {
                    let del: DeleteGlobalRefFn = std::mem::transmute(del_ptr);
                    del(env, old.global_adapter);
                }
            }
        }
    } else if let Some(del_ptr) = jni_slot(env, JNI_SLOT_DELETE_GLOBAL_REF) {
        let del: DeleteGlobalRefFn = std::mem::transmute(del_ptr);
        del(env, boxed.global_adapter);
    }
    rc
}

/// `io.aerea.nexus.host.NexusNativeAbi.hostNotifyLifecycle(handle: Long, state: Int) -> Int`
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostNotifyLifecycle(
    _env: JniEnvPtr,
    _class: JClass,
    handle: JLong,
    state: JInt,
) -> JInt {
    if handle <= 0 || state < 0 {
        return HostAbiStatus::InvalidHandle as JInt;
    }
    nexus_host_notify_lifecycle(handle as u64, state as u32)
}

/// `io.aerea.nexus.host.NexusNativeAbi.hostDispatchBinary(handle: Long, reqFrame: ByteArray) -> ByteArray`
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostDispatchBinary(
    env: JniEnvPtr,
    _class: JClass,
    handle: JLong,
    req_frame: JByteArray,
) -> JByteArray {
    if handle <= 0 {
        return std::ptr::null_mut();
    }
    let Some(req_bytes) = copy_from_jbyte_array(env, req_frame) else {
        return std::ptr::null_mut();
    };
    let resp_bytes = dispatch_host_binary_frame(handle as u64, &req_bytes);
    copy_to_jbyte_array(env, &resp_bytes)
}

/// ZCZS Direct `ByteBuffer` dispatch (ZERO JVM heap allocation, ZERO `GetByteArrayRegion` copy!):
/// `io.aerea.nexus.host.NexusNativeAbi.hostDispatchDirectBuffer(handle: Long, reqBuf: ByteBuffer, reqLen: Int, respBuf: ByteBuffer) -> Int`
///
/// Returns positive written response byte count on success, or negative `-required_len` if `respBuf`
/// is too small, or `0` on invalid pointers/handle.
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostDispatchDirectBuffer(
    env: JniEnvPtr,
    _class: JClass,
    handle: JLong,
    req_buf: JObject,
    req_len: JInt,
    resp_buf: JObject,
) -> JInt {
    if handle <= 0 || req_buf.is_null() || resp_buf.is_null() || req_len <= 0 {
        return 0;
    }
    let Some(addr_ptr) = jni_slot(env, JNI_SLOT_GET_DIRECT_BUFFER_ADDRESS) else {
        return 0;
    };
    let Some(cap_ptr) = jni_slot(env, JNI_SLOT_GET_DIRECT_BUFFER_CAPACITY) else {
        return 0;
    };
    let get_addr: GetDirectBufferAddressFn = std::mem::transmute(addr_ptr);
    let get_cap: GetDirectBufferCapacityFn = std::mem::transmute(cap_ptr);

    let req_addr = get_addr(env, req_buf) as *const u8;
    let req_cap = get_cap(env, req_buf);
    let resp_addr = get_addr(env, resp_buf) as *mut u8;
    let resp_cap = get_cap(env, resp_buf);
    if req_addr.is_null() || resp_addr.is_null() || req_cap < req_len as JLong || resp_cap <= 0 {
        return 0;
    }

    let req_slice = std::slice::from_raw_parts(req_addr, req_len as usize);
    let resp_bytes = dispatch_host_binary_frame(handle as u64, req_slice);
    if resp_bytes.len() > resp_cap as usize {
        return -(resp_bytes.len().min(i32::MAX as usize) as JInt);
    }
    std::ptr::copy_nonoverlapping(resp_bytes.as_ptr(), resp_addr, resp_bytes.len());
    resp_bytes.len() as JInt
}

/// `io.aerea.nexus.host.NexusNativeAbi.hostShutdown(handle: Long) -> Int`
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostShutdown(
    env: JniEnvPtr,
    _class: JClass,
    handle: JLong,
) -> JInt {
    if handle <= 0 {
        return HostAbiStatus::InvalidHandle as JInt;
    }
    let rc = nexus_host_shutdown(handle as u64);
    if let Ok(mut map) = jni_adapters_map().lock() {
        if let Some(old) = map.remove(&(handle as u64)) {
            if let Some(del_ptr) = jni_slot(env, JNI_SLOT_DELETE_GLOBAL_REF) {
                let del: DeleteGlobalRefFn = std::mem::transmute(del_ptr);
                del(env, old.global_adapter);
            }
        }
    }
    rc
}

// =============================================================================
// Stage 4: Android VpnService (`protect` + Dynamic Routes) & Embedded Learner Node
// =============================================================================

#[cfg(feature = "net-vpn")]
struct JniVpnServiceBridge {
    vm: JavaVmPtr,
    global_vpn: JObject,
    m_protect: JMethodId,
    m_reconfigure_routes: Option<JMethodId>,
}

#[cfg(feature = "net-vpn")]
unsafe impl Send for JniVpnServiceBridge {}
#[cfg(feature = "net-vpn")]
unsafe impl Sync for JniVpnServiceBridge {}

#[cfg(feature = "net-vpn")]
impl Drop for JniVpnServiceBridge {
    fn drop(&mut self) {
        unsafe {
            if let Some(env) = attach_env(self.vm) {
                if let Some(del_ptr) = jni_slot(env, JNI_SLOT_DELETE_GLOBAL_REF) {
                    let del: DeleteGlobalRefFn = std::mem::transmute(del_ptr);
                    del(env, self.global_vpn);
                }
            }
        }
    }
}

#[cfg(feature = "net-vpn")]
impl JniVpnServiceBridge {
    fn protect_udp_fd(&self, fd: i32) -> anyhow::Result<()> {
        unsafe {
            let env = attach_env(self.vm)
                .ok_or_else(|| anyhow::anyhow!("JNI attach_env failed during VpnService.protect"))?;
            let call_bool: CallBooleanMethodAFn = std::mem::transmute(
                jni_slot(env, JNI_SLOT_CALL_BOOLEAN_METHOD_A)
                    .ok_or_else(|| anyhow::anyhow!("Missing JNI CallBooleanMethodA slot"))?,
            );
            let args = [JValue { i: fd as JInt }];
            let ok = call_bool(env, self.global_vpn, self.m_protect, args.as_ptr());
            if clear_exception_if_any(env) {
                anyhow::bail!("Java exception thrown inside VpnService.protect({})", fd);
            }
            if ok == 0 {
                anyhow::bail!("VpnService.protect({}) returned false", fd);
            }
            Ok(())
        }
    }

    fn reconfigure_routes(&self, ips: &[std::net::IpAddr]) -> anyhow::Result<i32> {
        let Some(mid) = self.m_reconfigure_routes else {
            anyhow::bail!("reconfigureVpnRoutes(String) not present on VpnService");
        };
        let ip_list: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
        let json_str = serde_json::to_string(&ip_list)?;
        unsafe {
            let env = attach_env(self.vm)
                .ok_or_else(|| anyhow::anyhow!("JNI attach_env failed during reconfigureVpnRoutes"))?;
            let call_int: CallIntMethodAFn = std::mem::transmute(
                jni_slot(env, JNI_SLOT_CALL_INT_METHOD_A)
                    .ok_or_else(|| anyhow::anyhow!("Missing JNI CallIntMethodA slot"))?,
            );
            let Some(jstr) = make_jstring(env, &json_str) else {
                anyhow::bail!("Failed creating JNI string for dynamic route list");
            };
            let args = [JValue { l: jstr }];
            let new_fd = call_int(env, self.global_vpn, mid, args.as_ptr());
            delete_local_ref(env, jstr);
            if clear_exception_if_any(env) {
                anyhow::bail!("Java exception thrown inside reconfigureVpnRoutes");
            }
            // `-2` is the explicit host sentinel meaning routes are already identical (no-op).
            if new_fd == -2 {
                return Ok(-2);
            }
            if new_fd < 0 {
                anyhow::bail!("reconfigureVpnRoutes returned invalid fd {}", new_fd);
            }
            Ok(new_fd as i32)
        }
    }
}

/// `io.aerea.nexus.host.NexusNativeAbi.hostPrepareOverlayIdentity(configJson: ByteArray) -> ByteArray`
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostPrepareOverlayIdentity(
    env: JniEnvPtr,
    _class: JClass,
    config_json: JByteArray,
) -> JByteArray {
    let Some(cfg_bytes) = copy_from_jbyte_array(env, config_json) else {
        return copy_to_jbyte_array(env, br#"{"ok":false,"error":"invalid configJson byte array"}"#);
    };
    let body = match prepare_embedded_overlay_identity(&cfg_bytes) {
        Ok(v) => serde_json::to_vec(&v).unwrap_or_default(),
        Err(e) => serde_json::to_vec(&serde_json::json!({ "ok": false, "error": e })).unwrap_or_default(),
    };
    copy_to_jbyte_array(env, &body)
}

/// `io.aerea.nexus.host.NexusNativeAbi.hostStartMeshNode(handle: Long, tunFd: Int, vpnServiceObj: Any, configJson: ByteArray) -> ByteArray`
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostStartMeshNode(
    env: JniEnvPtr,
    _class: JClass,
    handle: JLong,
    tun_fd: JInt,
    vpn_service_obj: JObject,
    config_json: JByteArray,
) -> JByteArray {
    #[cfg(not(feature = "net-vpn"))]
    {
        let _ = (handle, tun_fd, vpn_service_obj, config_json);
        return copy_to_jbyte_array(
            env,
            br#"{"ok":false,"error":"libnexus_io.so was compiled without net-vpn feature"}"#,
        );
    }
    #[cfg(feature = "net-vpn")]
    {
        if handle <= 0 || vpn_service_obj.is_null() {
            return copy_to_jbyte_array(
                env,
                br#"{"ok":false,"error":"invalid host handle or null VpnService object"}"#,
            );
        }
        let Some(cfg_bytes) = copy_from_jbyte_array(env, config_json) else {
            return copy_to_jbyte_array(env, br#"{"ok":false,"error":"invalid configJson"}"#);
        };
        let Some(get_vm_ptr) = jni_slot(env, JNI_SLOT_GET_JAVA_VM) else {
            return copy_to_jbyte_array(env, br#"{"ok":false,"error":"JNI GetJavaVM missing"}"#);
        };
        let get_vm: GetJavaVmFn = std::mem::transmute(get_vm_ptr);
        let mut vm: JavaVmPtr = std::ptr::null_mut();
        if get_vm(env, &mut vm) != JNI_OK || vm.is_null() {
            return copy_to_jbyte_array(env, br#"{"ok":false,"error":"JNI GetJavaVM failed"}"#);
        }
        let Some(new_gref_ptr) = jni_slot(env, JNI_SLOT_NEW_GLOBAL_REF) else {
            return copy_to_jbyte_array(env, br#"{"ok":false,"error":"JNI NewGlobalRef missing"}"#);
        };
        let new_gref: NewGlobalRefFn = std::mem::transmute(new_gref_ptr);
        let global_vpn = new_gref(env, vpn_service_obj);
        if global_vpn.is_null() {
            return copy_to_jbyte_array(env, br#"{"ok":false,"error":"JNI NewGlobalRef failed"}"#);
        }
        let Some(get_cls_ptr) = jni_slot(env, JNI_SLOT_GET_OBJECT_CLASS) else {
            return copy_to_jbyte_array(env, br#"{"ok":false,"error":"JNI GetObjectClass missing"}"#);
        };
        let get_cls: GetObjectClassFn = std::mem::transmute(get_cls_ptr);
        let clazz = get_cls(env, vpn_service_obj);
        let m_protect = lookup_optional_method(env, clazz, "protect", "(I)Z");
        let m_reconfig = lookup_optional_method(env, clazz, "reconfigureVpnRoutes", "(Ljava/lang/String;)I");
        delete_local_ref(env, clazz);

        let Some(m_protect) = m_protect else {
            if let Some(del_ptr) = jni_slot(env, JNI_SLOT_DELETE_GLOBAL_REF) {
                let del: DeleteGlobalRefFn = std::mem::transmute(del_ptr);
                del(env, global_vpn);
            }
            return copy_to_jbyte_array(
                env,
                br#"{"ok":false,"error":"VpnService.protect(int) method not found via JNI -- failing closed"}"#,
            );
        };

        let bridge = Arc::new(JniVpnServiceBridge {
            vm,
            global_vpn,
            m_protect,
            m_reconfigure_routes: m_reconfig,
        });
        let b_prot = bridge.clone();
        let b_routes = bridge.clone();
        let ext = crate::storage::wg_dataplane::ExternalTunConfig {
            tun_fd: tun_fd as i32,
            protect_socket: Arc::new(move |udp_fd| b_prot.protect_udp_fd(udp_fd)),
            on_routes_changed: m_reconfig
                .map(|_| Arc::new(move |ips: &[std::net::IpAddr]| b_routes.reconfigure_routes(ips))
                    as crate::storage::wg_dataplane::RoutesChangedFn),
        };
        let body = match crate::ffi::start_embedded_mesh_node(handle as u64, &cfg_bytes, ext) {
            Ok(v) => serde_json::to_vec(&v).unwrap_or_default(),
            Err(e) => {
                serde_json::to_vec(&serde_json::json!({ "ok": false, "error": e })).unwrap_or_default()
            }
        };
        copy_to_jbyte_array(env, &body)
    }
}

/// `io.aerea.nexus.host.NexusNativeAbi.hostNotifyNetworkChanged(handle: Long) -> Int`
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostNotifyNetworkChanged(
    _env: JniEnvPtr,
    _class: JClass,
    handle: JLong,
) -> JInt {
    #[cfg(not(feature = "net-vpn"))]
    {
        let _ = handle;
        return HostAbiStatus::UnsupportedOnOs as JInt;
    }
    #[cfg(feature = "net-vpn")]
    {
        if handle <= 0 {
            return HostAbiStatus::InvalidHandle as JInt;
        }
        match crate::ffi::notify_embedded_network_changed(handle as u64) {
            Ok(()) => HostAbiStatus::Ok as JInt,
            Err(_) => HostAbiStatus::InternalError as JInt,
        }
    }
}

/// `io.aerea.nexus.host.NexusNativeAbi.hostUpdateMobileResources(handle: Long, labelsJson: ByteArray) -> Int`
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostUpdateMobileResources(
    env: JniEnvPtr,
    _class: JClass,
    handle: JLong,
    labels_json: JByteArray,
) -> JInt {
    if handle <= 0 {
        return HostAbiStatus::InvalidHandle as JInt;
    }
    let Some(bytes) = copy_from_jbyte_array(env, labels_json) else {
        return HostAbiStatus::InvalidPayload as JInt;
    };
    match update_embedded_mobile_resources(handle as u64, &bytes) {
        Ok(()) => HostAbiStatus::Ok as JInt,
        Err(_) => HostAbiStatus::InvalidPayload as JInt,
    }
}

/// `io.aerea.nexus.host.NexusNativeAbi.hostStopMeshNode(handle: Long) -> Int`
#[no_mangle]
pub unsafe extern "system" fn Java_io_aerea_nexus_host_NexusNativeAbi_hostStopMeshNode(
    _env: JniEnvPtr,
    _class: JClass,
    handle: JLong,
) -> JInt {
    if handle <= 0 {
        return HostAbiStatus::InvalidHandle as JInt;
    }
    match stop_embedded_mesh_node(handle as u64) {
        Ok(()) => HostAbiStatus::Ok as JInt,
        Err(_) => HostAbiStatus::InternalError as JInt,
    }
}
