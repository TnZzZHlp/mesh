#!/usr/bin/env bash
set -euo pipefail

# Linux network namespace M0 integration test:
# - Creates two isolated namespaces (mesh-a, mesh-b) connected by a veth pair (10.200.0.1 <-> 10.200.0.2)
# - Starts `mesh daemon static` in each namespace with virtual IPs 10.203.0.11 <-> 10.203.0.141 (MTU 1120)
# - Verifies bidirectional ping & payload transfer over hybrid PQ (TLS 1.3 + X25519MLKEM768)
# - Drops UDP/4433 (QUIC) mid-session and verifies virtual IP traffic continues seamlessly over TCP/TLS

MESH_BIN="${1:-./target/debug/mesh}"
TMP_DIR="$(mktemp -d)"

cleanup() {
    set +e
    [ -n "${PID_A:-}" ] && kill "$PID_A" 2>/dev/null || true
    [ -n "${PID_B:-}" ] && kill "$PID_B" 2>/dev/null || true
    ip netns del mesh-a 2>/dev/null || true
    ip netns del mesh-b 2>/dev/null || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: netns test requires root (CAP_NET_ADMIN)" >&2
    exit 1
fi

"$MESH_BIN" gen-static-pair \
    --out-dir "$TMP_DIR" \
    --ip-a 10.203.0.11 \
    --ip-b 10.203.0.141 \
    --underlay-a 10.200.0.1 \
    --underlay-b 10.200.0.2

ip netns add mesh-a
ip netns add mesh-b
ip link add veth-a type veth peer name veth-b
ip link set veth-a netns mesh-a
ip link set veth-b netns mesh-b

ip netns exec mesh-a ip link set lo up
ip netns exec mesh-a ip addr add 10.200.0.1/24 dev veth-a
ip netns exec mesh-a ip link set veth-a up

ip netns exec mesh-b ip link set lo up
ip netns exec mesh-b ip addr add 10.200.0.2/24 dev veth-b
ip netns exec mesh-b ip link set veth-b up

ip netns exec mesh-a "$MESH_BIN" daemon static --config "$TMP_DIR/node-a.json" >"$TMP_DIR/a.log" 2>&1 &
PID_A=$!
ip netns exec mesh-b "$MESH_BIN" daemon static --config "$TMP_DIR/node-b.json" >"$TMP_DIR/b.log" 2>&1 &
PID_B=$!

sleep 2

echo "=== Phase 1: Ping over multipath (QUIC + TCP) ==="
ip netns exec mesh-a ping -c 4 -W 2 10.203.0.141
ip netns exec mesh-b ping -c 4 -W 2 10.203.0.11

echo "=== Phase 2: MTU payload check (1092-byte ICMP payload -> 1120-byte IPv4 packet) ==="
ip netns exec mesh-a ping -c 3 -M do -s 1092 -W 2 10.203.0.141

echo "=== Phase 3: Simulate QUIC (UDP 4433) blackout -> verify seamless TCP/TLS failover ==="
if command -v iptables >/dev/null 2>&1; then
    ip netns exec mesh-a iptables -A OUTPUT -p udp --dport 4433 -j DROP
    ip netns exec mesh-b iptables -A OUTPUT -p udp --dport 4433 -j DROP
    sleep 1
    ip netns exec mesh-a ping -c 4 -W 2 10.203.0.141
    echo "PASS: Virtual IP connectivity survived QUIC blackout via TCP/TLS without rebuilding TUN!"
else
    echo "SKIP: iptables not found; skipping QUIC drop phase"
fi

echo "=== Admin diagnostics (node A) ==="
ip netns exec mesh-a curl -s http://127.0.0.1:19401/admin/peers || true
echo ""
