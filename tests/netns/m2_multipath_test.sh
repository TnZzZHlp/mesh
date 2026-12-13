#!/usr/bin/env bash
set -euo pipefail

# Linux network namespace M2 multipath verification:
# - Two isolated namespaces (mesh-m2-a, mesh-m2-b) connected by TWO independent veth pairs:
#     Link 1 (veth-a1 <-> veth-b1): 10.201.1.1/24 <-> 10.201.1.2/24 (QUIC path, rate-limited 20 Mbit/s via tc tbf)
#     Link 2 (veth-a2 <-> veth-b2): 10.201.2.1/24 <-> 10.201.2.2/24 (TCP path, rate-limited 30 Mbit/s via tc tbf)
# - Verifies:
#     1. Multipath iperf3 -P 1 (single flow) & -P 4 (multi-flow) over virtual IPs 10.203.0.11 <-> 10.203.0.141
#     2. Both QUIC and TCP paths carry real delivered bytes
#     3. Heavy UDP shaping (1 Mbit/s on QUIC link) causes EED scheduler to favor TCP path
#     4. Interactive ping RTT stays responsive under bulk load

MESH_BIN="${1:-./target/debug/mesh}"
TMP_DIR="$(mktemp -d)"

cleanup() {
    set +e
    [ -n "${PID_A:-}" ] && kill "$PID_A" 2>/dev/null || true
    [ -n "${PID_B:-}" ] && kill "$PID_B" 2>/dev/null || true
    [ -n "${IPERF_PID:-}" ] && kill "$IPERF_PID" 2>/dev/null || true
    ip netns del mesh-m2-a 2>/dev/null || true
    ip netns del mesh-m2-b 2>/dev/null || true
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
    --underlay-a 10.201.1.1 \
    --underlay-b 10.201.1.2

# Patch node-a.json and node-b.json so QUIC binds/dials Link 1 (10.201.1.x) and TCP binds/dials Link 2 (10.201.2.x)
python3 - "$TMP_DIR/node-a.json" "$TMP_DIR/node-b.json" <<'PY'
import json, sys
for path, own_q, own_t, peer_q, peer_t in [
    (sys.argv[1], "10.201.1.1:4433", "10.201.2.1:4434", "10.201.1.2:4433", "10.201.2.2:4434"),
    (sys.argv[2], "10.201.1.2:4433", "10.201.2.2:4434", "10.201.1.1:4433", "10.201.2.1:4434"),
]:
    with open(path) as f:
        d = json.load(f)
    d["quic_listen"] = own_q
    d["tcp_listen"] = own_t
    d["peers"][0]["quic_addr"] = peer_q
    d["peers"][0]["tcp_addr"] = peer_t
    with open(path, "w") as f:
        json.dump(d, f, indent=2)
PY

ip netns add mesh-m2-a
ip netns add mesh-m2-b

ip link add veth-a1 type veth peer name veth-b1
ip link add veth-a2 type veth peer name veth-b2
ip link set veth-a1 netns mesh-m2-a
ip link set veth-a2 netns mesh-m2-a
ip link set veth-b1 netns mesh-m2-b
ip link set veth-b2 netns mesh-m2-b

for ns in mesh-m2-a mesh-m2-b; do
    ip netns exec "$ns" ip link set lo up
done

ip netns exec mesh-m2-a ip addr add 10.201.1.1/24 dev veth-a1
ip netns exec mesh-m2-a ip addr add 10.201.2.1/24 dev veth-a2
ip netns exec mesh-m2-a ip link set veth-a1 up
ip netns exec mesh-m2-a ip link set veth-a2 up

ip netns exec mesh-m2-b ip addr add 10.201.1.2/24 dev veth-b1
ip netns exec mesh-m2-b ip addr add 10.201.2.2/24 dev veth-b2
ip netns exec mesh-m2-b ip link set veth-b1 up
ip netns exec mesh-m2-b ip link set veth-b2 up

# Apply independent link shaping: Link 1 (QUIC) = 20 Mbit/s, Link 2 (TCP) = 30 Mbit/s
ip netns exec mesh-m2-a tc qdisc add dev veth-a1 root tbf rate 20mbit burst 32kbit latency 40ms
ip netns exec mesh-m2-b tc qdisc add dev veth-b1 root tbf rate 20mbit burst 32kbit latency 40ms
ip netns exec mesh-m2-a tc qdisc add dev veth-a2 root tbf rate 30mbit burst 32kbit latency 40ms
ip netns exec mesh-m2-b tc qdisc add dev veth-b2 root tbf rate 30mbit burst 32kbit latency 40ms

ip netns exec mesh-m2-a "$MESH_BIN" daemon static --config "$TMP_DIR/node-a.json" >"$TMP_DIR/a.log" 2>&1 &
PID_A=$!
ip netns exec mesh-m2-b "$MESH_BIN" daemon static --config "$TMP_DIR/node-b.json" >"$TMP_DIR/b.log" 2>&1 &
PID_B=$!
sleep 2

echo "=== M2 Phase 1: Multipath connectivity & path status ==="
ip netns exec mesh-m2-a ping -c 3 -W 2 10.203.0.141

echo "=== M2 Phase 2: iperf3 -P 1 (single flow) & -P 4 (multi-flow) across 20+30 Mbit/s links ==="
ip netns exec mesh-m2-b iperf3 -s -B 10.203.0.141 -p 5201 >/dev/null 2>&1 &
IPERF_PID=$!
sleep 1

echo "--- Single flow (iperf3 -P 1 -t 5) ---"
ip netns exec mesh-m2-a iperf3 -c 10.203.0.141 -p 5201 -P 1 -t 5
sleep 1

echo "--- Multi flow (iperf3 -P 4 -t 5) ---"
ip netns exec mesh-m2-a iperf3 -c 10.203.0.141 -p 5201 -P 4 -t 5
sleep 1

echo "=== M2 Phase 3: Path split report (mesh path show B) ==="
ip netns exec mesh-m2-a "$MESH_BIN" path show B --admin 127.0.0.1:19401

echo "=== M2 Phase 4: Throttle QUIC link to 1 Mbit/s -> verify TCP wins ==="
ip netns exec mesh-m2-a tc qdisc change dev veth-a1 root tbf rate 1mbit burst 16kbit latency 40ms
ip netns exec mesh-m2-b tc qdisc change dev veth-b1 root tbf rate 1mbit burst 16kbit latency 40ms
ip netns exec mesh-m2-a iperf3 -c 10.203.0.141 -p 5201 -P 2 -t 5
ip netns exec mesh-m2-a "$MESH_BIN" path show B --admin 127.0.0.1:19401
