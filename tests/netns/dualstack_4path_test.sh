#!/usr/bin/env bash
set -euo pipefail

# Verifies that `mesh host` + `mesh join` automatically discover and establish ALL 4 paths
# simultaneously over a dual-stack IPv4 + IPv6 link:
#   - IPv4 QUIC
#   - IPv4 TCP
#   - IPv6 QUIC
#   - IPv6 TCP

MESH_BIN="${1:-./target/debug/mesh}"
TMP_DIR="$(mktemp -d)"

cleanup() {
    set +e
    [ -n "${PID_A:-}" ] && kill "$PID_A" 2>/dev/null || true
    [ -n "${PID_B:-}" ] && kill "$PID_B" 2>/dev/null || true
    ip netns del mesh-ds-a 2>/dev/null || true
    ip netns del mesh-ds-b 2>/dev/null || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

ip netns add mesh-ds-a
ip netns add mesh-ds-b
ip link add eth-ds-a type veth peer name eth-ds-b
ip link set eth-ds-a netns mesh-ds-a
ip link set eth-ds-b netns mesh-ds-b

ip netns exec mesh-ds-a ip link set lo up
ip netns exec mesh-ds-a ip addr add 10.205.0.1/24 dev eth-ds-a
ip netns exec mesh-ds-a ip -6 addr add fd00:205::1/64 dev eth-ds-a nodad
ip netns exec mesh-ds-a ip link set eth-ds-a up

ip netns exec mesh-ds-b ip link set lo up
ip netns exec mesh-ds-b ip addr add 10.205.0.2/24 dev eth-ds-b
ip netns exec mesh-ds-b ip -6 addr add fd00:205::2/64 dev eth-ds-b nodad
ip netns exec mesh-ds-b ip link set eth-ds-b up

mkdir -p "$TMP_DIR/a" "$TMP_DIR/b"

ip netns exec mesh-ds-a "$MESH_BIN" host \
    --data-dir "$TMP_DIR/a" \
    --control-port 18443 \
    --bootstrap-port 18444 \
    --quic-port 14433 \
    --tcp-port 14434 \
    >"$TMP_DIR/a.log" 2>&1 &
PID_A=$!

NET_ID=""
for _ in $(seq 1 20); do
    NET_ID=$(awk '/Network ID:/ {print $3; exit}' "$TMP_DIR/a.log" 2>/dev/null || true)
    [ -n "$NET_ID" ] && break
    sleep 0.5
done

ip netns exec mesh-ds-b "$MESH_BIN" join "$NET_ID" \
    --bootstrap 10.205.0.1:18444 \
    --data-dir "$TMP_DIR/b" \
    --quic-port 14433 \
    --tcp-port 14434 \
    >"$TMP_DIR/b.log" 2>&1 &
PID_B=$!

PEER_ID=""
for _ in $(seq 1 20); do
    PEER_ID=$("$MESH_BIN" pending --data-dir "$TMP_DIR/a" 2>/dev/null | awk '$2 == "pending" {print $4; exit}' || true)
    [ -n "$PEER_ID" ] && break
    sleep 0.5
done
"$MESH_BIN" approve "$PEER_ID" --data-dir "$TMP_DIR/a"
sleep 6

echo "=== Dual-stack 4-path check (expect V4 Quic, V4 Tcp, V6 Quic, V6 Tcp all Healthy) ==="
ip netns exec mesh-ds-a ping -c 4 -W 2 10.203.0.3
ip netns exec mesh-ds-a "$MESH_BIN" path show 10.203.0.3 --admin 127.0.0.1:19400
