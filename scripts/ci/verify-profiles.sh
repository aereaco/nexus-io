#!/usr/bin/env bash
# Reusable CI verification script: Modular Profile Matrix & Distributed Integration Tests.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$IO_ROOT"

echo "=== [1/4] Verify Modular Feature Compositions Compile ==="
cargo check --no-default-features --features "core" --lib
cargo check --no-default-features --features "core,hw-all" --lib
cargo check --no-default-features --features "core,exec-wasm" --lib
cargo check --no-default-features --features "full" --bins

echo "=== [2/4] NexusDb Multi-Shard Namespace Sharding & Fenced Migration ==="
cargo test --no-default-features --features "core" --test nexus_db_sharding -- --nocapture

echo "=== [3/4] Distributed Hardware Fabric (3-Node TLS Leases, Host Supremacy, NXDF) ==="
cargo test --no-default-features --features "core,hw-all" --test distributed_hardware_fabric -- --nocapture

echo "=== [4/4] All Profile & Distributed Integration Checks Passed ==="
