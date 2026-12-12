//! Zero-Extra-Crate Standard Android / JVM JNI C-ABI Bridge (`io.aerea.nexus.host.NexusNativeAbi`).
//!
//! Architectural invariant:
//! - Adds **ZERO** external crates to `core` (`373 <= 450` hard ceiling).
//! - Uses the immutable Java 1.1+ / NDK `JNINativeInterface` vtable offsets verified against
//!   official `jni.h` (`GetArrayLength=171`, `NewByteArray=176`, `GetByteArrayRegion=200`,
//!   `SetByteArrayRegion=208`, `GetDirectBufferAddress=230`, `GetDirectBufferCapacity=231`).
//! - Exposes BOTH standard `byte[]` dispatch (`hostDispatchBinary`) AND zero-copy off-heap
//!   `java.nio.ByteBuffer.allocateDirect(...)` dispatch (`hostDispatchDirectBuffer`) for ZCZS
//!   streaming of `NXHB` / `NXDF` / `NXE2EE01` binary payloads across the JVM/Android boundary.
//! - Contains ZERO Nexus application, DB, vault, or mesh logic—every symbol is an ultra-thin
//!   forwarder into the authoritative Rust runtime (`crate::ffi`).

use std::ffi::c_void;

use crate::ffi::{
    dispatch_host_binary_frame, nexus_host_abi_version, nexus_host_init,
    nexus_host_notify_lifecycle, nexus_host_shutdown, HostAbiStatus,
};

pub type JInt = i32;
pub type JLong = i64;
pub type JSize = i32;
pub type JByte = i8;
pub type JObject = *mut c_void;
pub type JClass = JObject;
pub type JByteArray = JObject;

/// Verified immutable `JNINativeInterface` slot indices (Java 1.1+ / Android NDK `jni.h`).
pub const JNI_SLOT_GET_ARRAY_LENGTH: usize = 171;
pub const JNI_SLOT_NEW_BYTE_ARRAY: usize = 176;
pub const JNI_SLOT_GET_BYTE_ARRAY_REGION: usize = 200;
pub const JNI_SLOT_SET_BYTE_ARRAY_REGION: usize = 208;
pub const JNI_SLOT_GET_DIRECT_BUFFER_ADDRESS: usize = 230;
pub const JNI_SLOT_GET_DIRECT_BUFFER_CAPACITY: usize = 231;

/// Raw pointer to the `JNINativeInterface` function table (`JNIEnv*` = pointer to pointer to slots).
pub type JniEnvPtr = *mut *const *const c_void;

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
type GetDirectBufferAddressFn =
    unsafe extern "system" fn(env: JniEnvPtr, buf: JObject) -> *mut c_void;
type GetDirectBufferCapacityFn = unsafe extern "system" fn(env: JniEnvPtr, buf: JObject) -> JLong;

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
    _env: JniEnvPtr,
    _class: JClass,
    handle: JLong,
) -> JInt {
    if handle <= 0 {
        return HostAbiStatus::InvalidHandle as JInt;
    }
    nexus_host_shutdown(handle as u64)
}
