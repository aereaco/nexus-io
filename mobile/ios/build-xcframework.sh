#!/usr/bin/env bash
# Packaging helper: builds Rust `libnexus_io.a` for iOS device + simulator and packages
# an Apple XCFramework together with `io/include/nexus_host_abi.h`.
#
# NOTE: XCFramework is strictly a build/packaging artifact; Rust owns the runtime.
# Requires macOS with Xcode Command Line Tools and rustup iOS targets installed.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="${1:-$IO_ROOT/target/ios-xcframework}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: Building an iOS XCFramework requires macOS + Xcode (current host: $(uname -s))." >&2
  exit 1
fi

cd "$IO_ROOT"
# Build strictly `staticlib` (`libnexus_io.a`) for Apple XCFramework packaging (avoiding iOS `cdylib` linking).
cargo rustc --release --no-default-features --features "core" --target aarch64-apple-ios --lib --crate-type staticlib
cargo rustc --release --no-default-features --features "core" --target aarch64-apple-ios-sim --lib --crate-type staticlib

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

xcodebuild -create-xcframework \
  -library "$IO_ROOT/target/aarch64-apple-ios/release/libnexus_io.a" \
  -headers "$IO_ROOT/include" \
  -library "$IO_ROOT/target/aarch64-apple-ios-sim/release/libnexus_io.a" \
  -headers "$IO_ROOT/include" \
  -output "$OUT_DIR/NexusIO.xcframework"

echo "Built XCFramework at $OUT_DIR/NexusIO.xcframework"
