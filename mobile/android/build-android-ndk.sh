#!/usr/bin/env bash
# Packaging helper: cross-compiles Rust `libnexus_io.so` for Android arm64-v8a and x86_64
# and installs the shared libraries into `app/src/main/jniLibs/<abi>/libnexus_io.so`.
#
# NOTE: Rust owns the entire runtime; Kotlin/JNI is strictly a thin host shell.
# Requires Android NDK (`ANDROID_NDK_HOME`) + `cargo-ndk` (or NDK clang linkers configured)
# and rustup targets `aarch64-linux-android` & `x86_64-linux-android`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
JNI_OUT="$SCRIPT_DIR/app/src/main/jniLibs"

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  echo "ERROR: ANDROID_NDK_HOME is not set. Install Android NDK and export ANDROID_NDK_HOME." >&2
  exit 1
fi

mkdir -p "$JNI_OUT/arm64-v8a" "$JNI_OUT/x86_64"
cd "$IO_ROOT"

ANDROID_MIN_SDK="${ANDROID_MIN_SDK:-26}"

if command -v cargo-ndk >/dev/null 2>&1; then
  cargo ndk -p "$ANDROID_MIN_SDK" -t arm64-v8a -t x86_64 -o "$JNI_OUT" \
    build --release --no-default-features --features "core" --lib
else
  cargo build --release --no-default-features --features "core" --target aarch64-linux-android --lib
  cargo build --release --no-default-features --features "core" --target x86_64-linux-android --lib
  cp "$IO_ROOT/target/aarch64-linux-android/release/libnexus_io.so" "$JNI_OUT/arm64-v8a/libnexus_io.so"
  cp "$IO_ROOT/target/x86_64-linux-android/release/libnexus_io.so" "$JNI_OUT/x86_64/libnexus_io.so"
fi

echo "Installed Android libnexus_io.so into $JNI_OUT/{arm64-v8a,x86_64}"
