#!/usr/bin/env bash
set -euo pipefail

NEXUS_BIN="${NEXUS_BIN:-/home/aerea/.nexus-linux-target/debug/nexus}"
DEMO_DIR="$(mktemp -d /tmp/nexus-4proc-demo.XXXXXX)"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill "$p" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  rm -rf "$DEMO_DIR"
}
trap cleanup EXIT

echo "=== 1. Preparing real WASM, OCI busybox tar, and QEMU qcow2 artifacts ==="
printf '\x00\x61\x73\x6d\x01\x00\x00\x00\x01\x05\x01\x60\x00\x01\x7f\x03\x02\x01\x00\x07\x07\x01\x03\x72\x75\x6e\x00\x00\x0a\x06\x01\x04\x00\x41\x2a\x0b' > "$DEMO_DIR/demo.wasm"

mkdir -p "$DEMO_DIR/bb-src/bin" "$DEMO_DIR/bb-src/proc" "$DEMO_DIR/bb-src/dev"
cp /bin/busybox "$DEMO_DIR/bb-src/bin/busybox"
ln -sf busybox "$DEMO_DIR/bb-src/bin/sh"
ln -sf busybox "$DEMO_DIR/bb-src/bin/sleep"
tar -cf "$DEMO_DIR/busybox.tar" -C "$DEMO_DIR/bb-src" .

qemu-img create -q -f qcow2 "$DEMO_DIR/disk.qcow2" 16M

echo "=== 2. Initializing separated per-node & operator identities + public-only cluster.json ==="
"$NEXUS_BIN" operator init --id op-admin --role cluster_admin --org org-aerea --out "$DEMO_DIR/admin.key.json" --pub-out "$DEMO_DIR/admin.pub.json"
"$NEXUS_BIN" node init --id node-1 --org org-aerea --data-dir "$DEMO_DIR/d1" --mesh-addr 127.0.0.1:7101 --api-addr 127.0.0.1:8101 --pub-out "$DEMO_DIR/n1.pub.json"
"$NEXUS_BIN" node init --id node-2 --org org-aerea --data-dir "$DEMO_DIR/d2" --mesh-addr 127.0.0.1:7102 --api-addr 127.0.0.1:8102 --pub-out "$DEMO_DIR/n2.pub.json"
"$NEXUS_BIN" node init --id node-3 --org org-aerea --data-dir "$DEMO_DIR/d3" --mesh-addr 127.0.0.1:7103 --api-addr 127.0.0.1:8103 --pub-out "$DEMO_DIR/n3.pub.json"
"$NEXUS_BIN" node init --id node-4 --org org-aerea --data-dir "$DEMO_DIR/d4" --mesh-addr 127.0.0.1:7104 --api-addr 127.0.0.1:8104 --pub-out "$DEMO_DIR/n4.pub.json"

"$NEXUS_BIN" cluster init \
  --out "$DEMO_DIR/cluster.json" \
  --group "pool:live-4proc" \
  --org "org-aerea" \
  --admin-key "$DEMO_DIR/admin.key.json" \
  --node-pubs "$DEMO_DIR/n1.pub.json,$DEMO_DIR/n2.pub.json,$DEMO_DIR/n3.pub.json,$DEMO_DIR/n4.pub.json" \
  --operator-pubs "$DEMO_DIR/admin.pub.json"

export NEXUS_OPERATOR_KEY="$DEMO_DIR/admin.key.json"

echo "=== 3. Starting 4 independent OS Nexus daemon processes ==="
"$NEXUS_BIN" node start --id node-1 --cluster "$DEMO_DIR/cluster.json" --data-dir "$DEMO_DIR/d1" --cpu 32 --ram-mb 65536 --dev-allow-unsigned-artifacts --dev-allow-insecure-http > "$DEMO_DIR/n1.log" 2>&1 &
PIDS+=($!)
"$NEXUS_BIN" node start --id node-2 --cluster "$DEMO_DIR/cluster.json" --data-dir "$DEMO_DIR/d2" --cpu 8 --ram-mb 16384 --wasm --dev-allow-unsigned-artifacts --dev-allow-insecure-http > "$DEMO_DIR/n2.log" 2>&1 &
PIDS+=($!)
"$NEXUS_BIN" node start --id node-3 --cluster "$DEMO_DIR/cluster.json" --data-dir "$DEMO_DIR/d3" --cpu 8 --ram-mb 16384 --container --dev-allow-unsigned-artifacts --dev-allow-insecure-http > "$DEMO_DIR/n3.log" 2>&1 &
PIDS+=($!)
"$NEXUS_BIN" node start --id node-4 --cluster "$DEMO_DIR/cluster.json" --data-dir "$DEMO_DIR/d4" --cpu 16 --ram-mb 32768 --vm --dev-allow-unsigned-artifacts --dev-allow-insecure-http > "$DEMO_DIR/n4.log" 2>&1 &
PIDS+=($!)

for port in 8101 8102 8103 8104; do
  for _ in $(seq 1 40); do
    if "$NEXUS_BIN" node capabilities --api "http://127.0.0.1:$port" >/dev/null 2>&1; then
      break
    fi
    sleep 0.25
  done
done

echo "--- Daemon startup logs ---"
cat "$DEMO_DIR/n1.log" "$DEMO_DIR/n2.log" "$DEMO_DIR/n3.log" "$DEMO_DIR/n4.log" | grep "READY" || true

echo "=== 4. Querying live mesh status via signed thin CLI (node-1 /api/v1/mesh/status) ==="
"$NEXUS_BIN" mesh status --api http://127.0.0.1:8101 | grep -E '"node_count"|"term"|"runtime_name"|"backend"' | head -n 20

echo "=== 5. Deploying WASM Cell -> routes to node-2 (Wasmtime 51) ==="
"$NEXUS_BIN" deploy --api http://127.0.0.1:8101 --cell-id demo-wasm --backend wasm --artifact "$DEMO_DIR/demo.wasm" --entrypoint run --cpu 1 --ram-mb 128

echo "=== 6. Deploying HardIsolated Container Cell -> routes to node-3 (real crun 1.8.1) ==="
"$NEXUS_BIN" deploy --api http://127.0.0.1:8101 --cell-id demo-crun --backend container --artifact "$DEMO_DIR/busybox.tar" --entrypoint /bin/sh --args "-c,sleep 60" --cpu 1 --ram-mb 128 --hard-isolated

echo "=== 7. Deploying HardIsolated KVM/QEMU VM Cell -> routes to node-4 (real qemu-system-x86_64 + /dev/kvm) ==="
"$NEXUS_BIN" deploy --api http://127.0.0.1:8101 --cell-id demo-kvm --backend vm --artifact "$DEMO_DIR/disk.qcow2" --cpu 1 --ram-mb 128 --hard-isolated

echo "=== 8. Inspecting all 3 live Cells across independent OS processes ==="
"$NEXUS_BIN" cell inspect --api http://127.0.0.1:8101 --cell-id demo-wasm
"$NEXUS_BIN" cell inspect --api http://127.0.0.1:8101 --cell-id demo-crun
"$NEXUS_BIN" cell inspect --api http://127.0.0.1:8101 --cell-id demo-kvm

echo "=== 9. Terminating all 3 live Cells & reclaiming capacity via HostExecutionStopAttestation ==="
"$NEXUS_BIN" cell terminate --api http://127.0.0.1:8101 --cell-id demo-wasm
"$NEXUS_BIN" cell terminate --api http://127.0.0.1:8101 --cell-id demo-crun
"$NEXUS_BIN" cell terminate --api http://127.0.0.1:8101 --cell-id demo-kvm

echo "=== ALL 4 INDEPENDENT OS PROCESSES VERIFIED END-TO-END (SIGNED WORKSTREAM A) ==="
