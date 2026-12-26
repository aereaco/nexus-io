#!/usr/bin/env bash
# Consolidated Nexus-IO Beta Acceptance Gate.
# Runs independently diagnosable suites covering control plane, PQC/IAM security,
# persistent Nexus-DB & sharding, CAS/Vault E2EE, CPU/Wasm/Arena compute,
# distributed hardware fabric (SHM ABI v2, TX fencing, NXDF, NXHB v1),
# fault injection, and multi-process recovery.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$IO_ROOT"

echo "=== [1/8] Unit Correctness: Telemetry Capacity Cap & SHM Arena ==="
cargo test --no-default-features --features "core,hw-all" --lib compute::telemetry::tests -- --nocapture
cargo test --no-default-features --features "core,hw-all" --lib arena::tests -- --nocapture

echo "=== [2/8] Cryptography & Security (Track 0 PQC + Workstream A IAM/Replay) ==="
cargo test --no-default-features --features "core" --test workstream_0_pqc_crypto -- --nocapture
cargo test --no-default-features --features "core" --test workstream_a_security -- --nocapture

echo "=== [3/8] OpenRaft Control Plane & Durable Dispatch (Workstreams B & C) ==="
cargo test --no-default-features --features "core,exec-wasm" --test workstream_b_acceptance -- --test-threads=1 --nocapture
cargo test --no-default-features --features "core,exec-wasm" --test workstream_c_dispatch -- --test-threads=1 --nocapture

echo "=== [4/9] Unified Nexus-DB, Ordered WebSocket/SSE, Sharding, Gateway/S3/Metrics & Vault (Workstreams 1, IO-B, IO-C & 3) ==="
cargo test --no-default-features --features "core" --test workstream_1_nexus_db -- --nocapture
cargo test --no-default-features --features "core,exec-wasm" --test io_b_ordered_websocket -- --test-threads=1 --nocapture
cargo test --no-default-features --features "core,ops-shell" --test io_c_gateway_storage_metrics -- --test-threads=1 --nocapture
cargo test --no-default-features --features "core" --test nexus_db_sharding -- --nocapture
cargo test --no-default-features --features "core" --test workstream_3_e2ee_vault -- --nocapture

echo "=== [5/9] Compute Placement, Authoritative Capacity Guard, Arena & Wasm Execution (IO-A + Workstream 6) ==="
cargo test --no-default-features --features "core,exec-wasm,exec-gpu" --test io_a_capacity_authority -- --nocapture
cargo test --no-default-features --features "core,exec-wasm" --test workstream_6_compute_arena -- --nocapture

echo "=== [6/8] Cross-Process SHM v2, Physical Drivers, Leases, NXDF & Host ABI ==="
cargo test --no-default-features --features "core,hw-all" \
  --test hardware_drivers_and_zczs \
  --test distributed_hardware_fabric \
  --test platform_host_abi \
  --test mobile_device_layer \
  -- --nocapture

echo "=== [7/9] Fault Injection & Multi-Process Recovery ==="
cargo test --no-default-features --features "core,exec-wasm" --test fault_injection -- --test-threads=1 --nocapture
cargo test --no-default-features --features "core,exec-wasm" --test mesh_multiprocess -- --test-threads=1 --nocapture

echo "=== [8/9] Integrated 3-Node TLS Beta Product E2E (GPU Map, SHM ZCZS, Signed Plugins, PoS, Settlement, Failover) ==="
cargo test --no-default-features --features "core,exec-wasm,exec-gpu,hw-all" --lib execution::plugins::tests -- --nocapture
cargo test --no-default-features --features "core,hw-all" --lib hardware::drivers::ble_gatt::tests -- --nocapture
cargo test --no-default-features --features "core,exec-wasm,exec-gpu,hw-all" --test beta_product_e2e -- --test-threads=1 --nocapture

echo "=== [9/10] Workstream IO-D Modular Acceptance Suites (D1-D6: MCP, CLI/PQ Backup, Wire Parity, Checkpoints, HW Drivers, Mobile ABI) ==="
cargo test -p nexus-db --features "pgwire,mysqlwire" wire -- --nocapture
cargo test --no-default-features --features "core,ops-mcp" --test io_d1_mcp_and_cli -- --nocapture
cargo test --no-default-features --features "core,db-pgwire,db-mysqlwire" --test io_d5_db_wire_parity -- --nocapture
cargo test --no-default-features --features "core,exec-wasm" --test io_d2_checkpoint_recovery -- --nocapture
cargo test --no-default-features --features "core" --test io_d3_hardware_sessions -- --nocapture
cargo test --no-default-features --features "core" --test io_d4_mobile_abi -- --nocapture

echo "=== [10/10] Native MCP/LSP Crates & CLI Binary Smoke (--version, help, completions, mcp, lsp, ops-shell) ==="
cargo test -p nexus-mcp -- --nocapture
cargo test -p nexus-lsp -- --nocapture
cargo build --no-default-features --features "core,exec-wasm,exec-gpu,hw-all,ops-mcp,ops-lsp" --bin nexus
./target/debug/nexus --version
./target/debug/nexus help | grep -q "node join"
./target/debug/nexus help | grep -q "devices"
./target/debug/nexus help | grep -q "db query|status"
./target/debug/nexus help | grep -q "mcp serve"
./target/debug/nexus help | grep -q "completions"
./target/debug/nexus completions bash | grep -q "_nexus_completions"
cargo check --no-default-features --features "core,ops-shell,ops-mcp,ops-lsp" --bin nexus

echo "=== ALL NEXUS-IO BETA ACCEPTANCE SUITES PASSED ==="
