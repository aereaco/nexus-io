#!/usr/bin/env bash
# Reusable CI verification script: Nexus-DB + Core Runtime + Module Isolation + Native/SHM Tests.
# Runs identically locally and on Linux, Windows (Git Bash), and macOS GitHub Actions runners.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$IO_ROOT"

echo "=== [1/5] Strict UTF-8 / Encoding Check ==="
python3 - <<'PY'
import pathlib, sys
bad = []
for root in ["src", "crates", "tests", "include", "mobile"]:
    p = pathlib.Path(root)
    if not p.exists():
        continue
    for f in p.rglob("*"):
        if f.is_file() and f.suffix in {".rs", ".h", ".kt", ".swift", ".kts", ".xml", ".toml", ".md", ".sh", ".modulemap"}:
            try:
                f.read_bytes().decode("utf-8")
            except UnicodeDecodeError as e:
                bad.append((str(f), str(e)))
if bad:
    print("ERROR: Non-UTF8 source files detected:", bad, file=sys.stderr)
    sys.exit(1)
print("UTF-8 check OK")
PY

echo "=== [2/5] Module Isolation Check (core must not pull optional GUI/WASM/GPU/Shell crates) ==="
CORE_TREE="$(cargo tree --no-default-features --features core --prefix none --edges normal)"
for forbidden in "wasmtime " "wry " "tao " "nvml-wrapper " "nu-engine " "nexus-mcp " "nexus-lsp "; do
  if echo "$CORE_TREE" | grep -q "^${forbidden}"; then
    echo "ERROR: Forbidden optional crate '${forbidden}' leaked into 'core' profile!" >&2
    exit 1
  fi
done
CORE_CRATE_COUNT="$(echo "$CORE_TREE" | awk '{print $1}' | sort -u | wc -l | tr -d ' ')"
echo "Module isolation OK (core unique crates: ${CORE_CRATE_COUNT})"

echo "=== [3/5] Nexus-DB Standalone Crate (minimal & full) ==="
cargo test -p nexus-db --no-default-features
cargo test -p nexus-db --features full

echo "=== [4/5] Build Core Library Artifacts (rlib + cdylib + staticlib) ==="
cargo build --no-default-features --features "core,hw-all" --lib

echo "=== [5/5] Core Unit, Cross-Process SHM, Platform ABI & Mobile Layer Tests ==="
cargo test --no-default-features --features "core,hw-all" --lib arena::tests -- --nocapture
cargo test --no-default-features --features "core,hw-all" --lib hardware:: -- --nocapture
cargo test --no-default-features --features "core,hw-all" \
  --test hardware_drivers_and_zczs \
  --test platform_host_abi \
  --test mobile_device_layer \
  -- --nocapture
