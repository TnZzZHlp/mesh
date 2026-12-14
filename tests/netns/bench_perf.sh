#!/usr/bin/env bash
set -euo pipefail

# Performance benchmark suite in isolated Linux netns:
# 1. Unthrottled raw throughput (iperf3 -P 1 and -P 4 over dual QUIC+TCP)
# 2. Shaped 40 + 60 Mbit/s independent dual links (single-flow -P 1 & multi-flow -P 4)
#    Target from v0.1 spec: >= 80% of combined goodput (>= 80 Mbit/s) and > best single path + 15%

MESH_BIN="${1:-./target/release/mesh}"
TMP_DIR="$(mktemp -d)"

cleanup() {
    set +e
    [ -n "${PID_A:-}" ] && kill "$PID_A" 2>/dev/null || true
    [ -n "${PID_B:-}" ] && kill "$PID_B" 2>/dev/null || true
    [ -n "${IPERF_PID:-}" ] && kill "$IPERF_PID" 2>/dev/null || true
    ip netns del mesh-bench-a 2>/dev/null || true
    ip netns del mesh-bench-b 2>/dev/null || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

"$MESH_BIN" gen-static-pair \
    --out-dir "$TMP_DIR" \
    --ip-a 10.203.0.11 \
    --ip-b 10.203.0.141 \
    --underlay-a 10.202.1.1 \
    --underlay-b 10.202.1.2 >/dev/null

python3 - "$TMP_DIR/node-a.json" "$TMP_DIR/node-b.json" <<'PY'
import json, sys
for path, own_q, own_t, peer_q, peer_t in [
    (sys.argv[1], "10.202.1.1:4433", "10.202.2.1:4434", "10.202.1.2:4433", "10.202.2.2:4434"),
    (sys.argv[2], "10.202.1.2:4433", "10.202.2.2:4434", "10.202.1.1:4433", "10.202.2.1:4434"),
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

ip netns add mesh-bench-a
ip netns add mesh-bench-b
ip link add vb-a1 type veth peer name vb-b1
ip link add vb-a2 type veth peer name vb-b2
ip link set vb-a1 netns mesh-bench-a
ip link set vb-a2 netns mesh-bench-a
ip link set vb-b1 netns mesh-bench-b
ip link set vb-b2 netns mesh-bench-b

for ns in mesh-bench-a mesh-bench-b; do
    ip netns exec "$ns" ip link set lo up
done
ip netns exec mesh-bench-a ip addr add 10.202.1.1/24 dev vb-a1
ip netns exec mesh-bench-a ip addr add 10.202.2.1/24 dev vb-a2
ip netns exec mesh-bench-a ip link set vb-a1 up
ip netns exec mesh-bench-a ip link set vb-a2 up
ip netns exec mesh-bench-b ip addr add 10.202.1.2/24 dev vb-b1
ip netns exec mesh-bench-b ip addr add 10.202.2.2/24 dev vb-b2
ip netns exec mesh-bench-b ip link set vb-b1 up
ip netns exec mesh-bench-b ip link set vb-b2 up

ip netns exec mesh-bench-a "$MESH_BIN" daemon static --config "$TMP_DIR/node-a.json" >"$TMP_DIR/a.log" 2>&1 &
PID_A=$!
ip netns exec mesh-bench-b "$MESH_BIN" daemon static --config "$TMP_DIR/node-b.json" >"$TMP_DIR/b.log" 2>&1 &
PID_B=$!
sleep 2

ip netns exec mesh-bench-b iperf3 -s -B 10.203.0.141 -p 5201 >/dev/null 2>&1 &
IPERF_PID=$!
sleep 0.5

echo "=== [1] UNTHROTTLED iperf3 -P 1 (5s) ==="
ip netns exec mesh-bench-a iperf3 -c 10.203.0.141 -p 5201 -P 1 -t 5 | tail -n 5
sleep 0.5

echo "=== [2] UNTHROTTLED iperf3 -P 4 (5s) ==="
ip netns exec mesh-bench-a iperf3 -c 10.203.0.141 -p 5201 -P 4 -t 5 | tail -n 5
sleep 0.5

echo "=== [2b] Path breakdown after unthrottled ==="
ip netns exec mesh-bench-a "$MESH_BIN" path show B --admin 127.0.0.1:19401

echo "=== [3] SHAPED 40 + 60 Mbit/s independent links ==="
ip netns exec mesh-bench-a tc qdisc add dev vb-a1 root tbf rate 40mbit burst 64kbit latency 40ms
ip netns exec mesh-bench-b tc qdisc add dev vb-b1 root tbf rate 40mbit burst 64kbit latency 40ms
ip netns exec mesh-bench-a tc qdisc add dev vb-a2 root tbf rate 60mbit burst 96kbit latency 40ms
ip netns exec mesh-bench-b tc qdisc add dev vb-b2 root tbf rate 60mbit burst 96kbit latency 40ms

for streams in 1 4; do
    echo "--- Shaped 40+60M iperf3 -P $streams (6s) ---"
    ip netns exec mesh-bench-a python3 - "$MESH_BIN" "$streams" <<'PY'
import json
import subprocess
import sys
import time


def counters():
    stats = json.loads(subprocess.check_output(["tc", "-j", "-s", "qdisc", "show"]))
    return {q["dev"]: q for q in stats if q["kind"] == "tbf"}, time.monotonic()


devices = {"Quic": "vb-a1", "Tcp": "vb-a2"}
previous, start = counters()
last = start
with subprocess.Popen(["iperf3", "-c", "10.203.0.141", "-p", "5201", "-P", sys.argv[2],
                       "-t", "6"], stdout=subprocess.PIPE, text=True) as client:
    for second in range(1, 7):
        try:
            client.wait(timeout=max(0, start + second - time.monotonic()))
        except subprocess.TimeoutExpired:
            pass
        current, now = counters()
        rates = {dev: (q["bytes"] - previous[dev]["bytes"]) * 8e-6 / (now - last)
                 for dev, q in current.items()}
        paths = subprocess.check_output([sys.argv[1], "path", "show", "B", "--admin",
                                         "127.0.0.1:19401"], text=True)
        for line in paths.splitlines():
            fields = line.split()
            if len(fields) < 6 or fields[1] not in devices:
                continue
            dev = devices[fields[1]]
            share = rates[dev] / (sum(rates.values()) or 1)
            drops = current[dev]["drops"] - previous[dev]["drops"]
            print(f"{now-start:.1f}s {fields[1]} {rates[dev]:.2f} Mbps wire "
                  f"RTT {fields[5]} ms share {share:.1%} drops {drops} "
                  f"backlog {current[dev]['backlog']} B", flush=True)
        previous, last = current, now
        if client.poll() is not None:
            break
    output, _ = client.communicate()
    print("\n".join(output.splitlines()[-5:]))
    sys.exit(client.returncode)
PY
    sleep 0.5
done

echo "=== [3b] Path breakdown after 40+60M ==="
ip netns exec mesh-bench-a "$MESH_BIN" path show B --admin 127.0.0.1:19401
