#!/usr/bin/env bash
# Reusable CI verification script: Live JVM JNI Callback & Direct ByteBuffer Smoke Test.
# Loads the real compiled cdylib (`nexus_io.dll` / `libnexus_io.so` / `libnexus_io.dylib`)
# inside a real JDK JVM and verifies `hostRegisterAdapter`, Rust -> Java callbacks, and
# off-heap `ByteBuffer.allocateDirect` dispatch.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [[ -f "$IO_ROOT/target/debug/nexus_io.dll" ]]; then
  LIB_PATH="$IO_ROOT/target/debug/nexus_io.dll"
elif [[ -f "$IO_ROOT/target/debug/libnexus_io.so" ]]; then
  LIB_PATH="$IO_ROOT/target/debug/libnexus_io.so"
elif [[ -f "$IO_ROOT/target/debug/libnexus_io.dylib" ]]; then
  LIB_PATH="$IO_ROOT/target/debug/libnexus_io.dylib"
else
  echo "ERROR: Compiled cdylib not found in $IO_ROOT/target/debug" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
mkdir -p "$TMP_DIR/io/aerea/nexus/host"

cat > "$TMP_DIR/io/aerea/nexus/host/NexusNativeAbi.java" <<'JAVA'
package io.aerea.nexus.host;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

public class NexusNativeAbi {
    public static native int hostAbiVersion();
    public static native long hostInit(byte[] configJson);
    public static native int hostRegisterAdapter(long handle, Object adapterObj);
    public static native int hostNotifyLifecycle(long handle, int state);
    public static native byte[] hostDispatchBinary(long handle, byte[] reqFrame);
    public static native int hostDispatchDirectBuffer(long handle, ByteBuffer reqBuf, int reqLen, ByteBuffer respBuf);
    public static native int hostShutdown(long handle);

    public static class TestAdapter {
        public int invokeCount = 0;
        public int consentCount = 0;

        public byte[] nativeInvoke(String op, byte[] payload) {
            invokeCount++;
            String p = new String(payload, StandardCharsets.UTF_8);
            if ("ui.present".equals(op) && p.contains("date-picker")) {
                return "{\"deferred_async\":true,\"capability\":\"date-picker\"}".getBytes(StandardCharsets.UTF_8);
            }
            return "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
        }

        public int checkOsPermission(String capability) {
            consentCount++;
            return "hw.audio".equals(capability) ? 1 : 2;
        }

        public int requestOsPermission(String capability, String rationale) {
            return 3;
        }
    }

    static byte[] makeFrame(short opcode, int reqId, String json) {
        byte[] payload = json.getBytes(StandardCharsets.UTF_8);
        ByteBuffer frame = ByteBuffer.allocate(24 + payload.length).order(ByteOrder.LITTLE_ENDIAN);
        frame.put(new byte[]{'N','X','H','B'});
        frame.putShort((short) 1);
        frame.putShort(opcode);
        frame.putInt(0);
        frame.putInt(reqId);
        frame.putInt(payload.length);
        frame.putInt(2);
        frame.put(payload);
        return frame.array();
    }

    static String dispatchDirect(long handle, byte[] reqBytes) {
        ByteBuffer dReq = ByteBuffer.allocateDirect(4096);
        dReq.put(reqBytes);
        ByteBuffer dResp = ByteBuffer.allocateDirect(8192);
        int written = hostDispatchDirectBuffer(handle, dReq, reqBytes.length, dResp);
        if (written <= 24) throw new AssertionError("Direct dispatch failed: " + written);
        byte[] out = new byte[written - 24];
        dResp.position(24);
        dResp.get(out);
        return new String(out, StandardCharsets.UTF_8);
    }

    public static void main(String[] args) {
        System.load(args[0]);
        if (hostAbiVersion() != 1) throw new AssertionError("ABI version != 1");

        byte[] cfg = "{\"app_id\":\"io.aerea.ci.jni\",\"granted_capabilities\":[\"hw.info\",\"os.ui\",\"hw.audio\"]}".getBytes(StandardCharsets.UTF_8);
        long handle = hostInit(cfg);
        if (handle <= 0) throw new AssertionError("hostInit failed: " + handle);

        TestAdapter adapter = new TestAdapter();
        if (hostRegisterAdapter(handle, adapter) != 0) throw new AssertionError("hostRegisterAdapter failed");
        if (hostNotifyLifecycle(handle, 1) != 0) throw new AssertionError("hostNotifyLifecycle failed");

        String uiResp = dispatchDirect(handle, makeFrame((short) 3, 101,
            "{\"capability\":\"date-picker\",\"strategy\":\"native\",\"params\":{}}"));
        if (!uiResp.contains("deferred_async") || !uiResp.contains("android-jni-host") || adapter.invokeCount != 1) {
            throw new AssertionError("Unexpected Rust->JVM ui.present response: " + uiResp);
        }

        String consentResp = dispatchDirect(handle, makeFrame((short) 7, 102, "{\"capability\":\"hw.audio\"}"));
        if (!consentResp.contains("\"granted\"") || adapter.consentCount != 1) {
            throw new AssertionError("Unexpected Rust->JVM checkOsPermission response: " + consentResp);
        }

        if (hostShutdown(handle) != 0) throw new AssertionError("hostShutdown failed");
        System.out.println("CI_JVM_JNI_OK: " + args[0]);
    }
}
JAVA

# Convert MSYS/Git Bash path on Windows to native Windows path for System.load(...)
LOAD_PATH="$LIB_PATH"
if command -v cygpath >/dev/null 2>&1; then
  LOAD_PATH="$(cygpath -w "$LIB_PATH")"
fi

javac "$TMP_DIR/io/aerea/nexus/host/NexusNativeAbi.java"
java -cp "$TMP_DIR" io.aerea.nexus.host.NexusNativeAbi "$LOAD_PATH"
