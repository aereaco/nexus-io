#!/usr/bin/env bash
# Packaging helper: cross-compiles Rust `libnexus_io.so` for Android arm64-v8a and x86_64
# directly using Android NDK's LLVM clang toolchain (no `cargo-ndk` dependency) and installs
# the shared libraries into `app/src/main/jniLibs/<abi>/libnexus_io.so`.
#
# NOTE: Rust owns the entire runtime; Kotlin/JNI is strictly a thin host shell.
# Requires Android NDK (`ANDROID_NDK_HOME`) and rustup targets `aarch64-linux-android` & `x86_64-linux-android`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
JNI_OUT="$SCRIPT_DIR/app/src/main/jniLibs"
ANDROID_MIN_SDK="${ANDROID_MIN_SDK:-26}"

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  echo "ERROR: ANDROID_NDK_HOME is not set. Install Android NDK and export ANDROID_NDK_HOME." >&2
  exit 1
fi

HOST_OS="$(uname -s)"
case "$HOST_OS" in
  Linux)  HOST_TAG="linux-x86_64" ;;
  Darwin) HOST_TAG="darwin-x86_64" ;;
  *)      echo "ERROR: Unsupported host OS '$HOST_OS' for Android NDK build" >&2; exit 1 ;;
esac

TOOLCHAIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/${HOST_TAG}/bin"
if [[ ! -d "$TOOLCHAIN" ]]; then
  echo "ERROR: Android NDK LLVM toolchain directory not found at $TOOLCHAIN" >&2
  exit 1
fi

export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
export ANDROID_NDK="$ANDROID_NDK_HOME"

# Explicit versioned NDK target triples (matching `minSdk = 26` in app/build.gradle.kts)
export CC_aarch64_linux_android="${TOOLCHAIN}/aarch64-linux-android${ANDROID_MIN_SDK}-clang"
export CXX_aarch64_linux_android="${TOOLCHAIN}/aarch64-linux-android${ANDROID_MIN_SDK}-clang++"
export AR_aarch64_linux_android="${TOOLCHAIN}/llvm-ar"
export RANLIB_aarch64_linux_android="${TOOLCHAIN}/llvm-ranlib"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${CC_aarch64_linux_android}"

export CC_x86_64_linux_android="${TOOLCHAIN}/x86_64-linux-android${ANDROID_MIN_SDK}-clang"
export CXX_x86_64_linux_android="${TOOLCHAIN}/x86_64-linux-android${ANDROID_MIN_SDK}-clang++"
export AR_x86_64_linux_android="${TOOLCHAIN}/llvm-ar"
export RANLIB_x86_64_linux_android="${TOOLCHAIN}/llvm-ranlib"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="${CC_x86_64_linux_android}"

for cc_bin in "$CC_aarch64_linux_android" "$CC_x86_64_linux_android" "$AR_aarch64_linux_android"; do
  if [[ ! -x "$cc_bin" ]]; then
    echo "ERROR: Required NDK toolchain binary missing or not executable: $cc_bin" >&2
    exit 1
  fi
done

mkdir -p "$JNI_OUT/arm64-v8a" "$JNI_OUT/x86_64"
cd "$IO_ROOT"

cargo rustc --release --no-default-features --features "core,net-vpn" --target aarch64-linux-android --lib --crate-type cdylib
cargo rustc --release --no-default-features --features "core,net-vpn" --target x86_64-linux-android --lib --crate-type cdylib

cp "$IO_ROOT/target/aarch64-linux-android/release/libnexus_io.so" "$JNI_OUT/arm64-v8a/libnexus_io.so"
cp "$IO_ROOT/target/x86_64-linux-android/release/libnexus_io.so" "$JNI_OUT/x86_64/libnexus_io.so"

echo "Installed Android libnexus_io.so into $JNI_OUT/{arm64-v8a,x86_64}"
