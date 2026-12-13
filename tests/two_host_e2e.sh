#!/usr/bin/env bash
set -euo pipefail

# End-to-end M1+M2 verification across TWO REAL Debian hosts:
#   Local host:  192.168.2.10 (Controller + Node A -> 10.203.0.2)
#   Remote host: root@192.168.2.51:999 (Node B -> 10.203.0.3)
# Strictly uses overlay CIDR 10.203.0.0/24; never modifies LAN, ZeroTier, or default routes.

MESH_BIN="${1:-./target/debug/mesh}"
LOCAL_IP="192.168.2.10"
REMOTE_HOST="root@192.168.2.51"
REMOTE_IP="192.168.2.51"
SSH_PORT="999"
SSH_OPTS="-p ${SSH_PORT} -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5"

LOCAL_DIR="/tmp/mesh-e2e-local"
REMOTE_DIR="/tmp/mesh-e2e-remote"

cleanup() {
    set +e
    iptables -D OUTPUT -p udp --dport 14433 -j DROP 2>/dev/null || true
    [ -n "${CTRL_PID:-}" ] && kill "$CTRL_PID" 2>/dev/null || true
    [ -n "${DAEMON_A_PID:-}" ] && kill "$DAEMON_A_PID" 2>/dev/null || true
    ssh $SSH_OPTS "$REMOTE_HOST" "pkill -f '[m]esh-e2e-remote/mesh' 2>/dev/null || true; rm -rf '${REMOTE_DIR}'" 2>/dev/null || true
    rm -rf "$LOCAL_DIR"
    sleep 1
}
trap cleanup EXIT

rm -rf "$LOCAL_DIR"
mkdir -p "$LOCAL_DIR"
ssh $SSH_OPTS "$REMOTE_HOST" "pkill -f '[m]esh-e2e-remote/mesh' 2>/dev/null || true; rm -rf '${REMOTE_DIR}' && mkdir -p '${REMOTE_DIR}'"
scp -P "$SSH_PORT" -o StrictHostKeyChecking=no "$MESH_BIN" "${REMOTE_HOST}:${REMOTE_DIR}/mesh" >/dev/null

echo "=== Step 1: Create network & start hybrid-PQ HTTPS Controller + Bootstrap on ${LOCAL_IP} ==="
CREATE_OUT=$("$MESH_BIN" network create --db "$LOCAL_DIR/control.db" --cidr 10.203.0.0/24)
echo "$CREATE_OUT"
NET_ID=$(echo "$CREATE_OUT" | awk '/Network ID:/ {print $3}')
NET_UUID=$(echo "$CREATE_OUT" | awk '/Network UUID:/ {print $3}')

"$MESH_BIN" controller \
    --db "$LOCAL_DIR/control.db" \
    --network-uuid "$NET_UUID" \
    --listen "${LOCAL_IP}:18443" \
    --bootstrap-listen "${LOCAL_IP}:18444" \
    --advertise-url "https://${LOCAL_IP}:18443" \
    >"$LOCAL_DIR/controller.log" 2>&1 &
CTRL_PID=$!
sleep 1

echo "=== Step 2: Bootstrap & Challenge-Response Join on both hosts ==="
ID_A_OUT=$("$MESH_BIN" identity init --path "$LOCAL_DIR/id-a.pem")
NODE_A=$(echo "$ID_A_OUT" | awk '/Node ID:/ {print $3}')
"$MESH_BIN" network join \
    --network-id "$NET_ID" \
    --bootstrap-addr "${LOCAL_IP}:18444" \
    --identity "$LOCAL_DIR/id-a.pem" \
    --state "$LOCAL_DIR/net-a.json" \
    --nickname local-10

ID_B_OUT=$(ssh $SSH_OPTS "$REMOTE_HOST" "${REMOTE_DIR}/mesh identity init --path ${REMOTE_DIR}/id-b.pem")
NODE_B=$(echo "$ID_B_OUT" | awk '/Node ID:/ {print $3}')
ssh $SSH_OPTS "$REMOTE_HOST" "${REMOTE_DIR}/mesh network join \
    --network-id '${NET_ID}' \
    --bootstrap-addr '${LOCAL_IP}:18444' \
    --identity '${REMOTE_DIR}/id-b.pem' \
    --state '${REMOTE_DIR}/net-b.json' \
    --nickname remote-51"

echo "=== Step 3: Admin lists pending requests & approves both members ==="
"$MESH_BIN" member list --db "$LOCAL_DIR/control.db" --network-uuid "$NET_UUID"
"$MESH_BIN" member approve --db "$LOCAL_DIR/control.db" --network-uuid "$NET_UUID" --node-id "$NODE_A"
"$MESH_BIN" member approve --db "$LOCAL_DIR/control.db" --network-uuid "$NET_UUID" --node-id "$NODE_B"

echo "=== Step 4: Start full dynamic M1/M2 daemons on both hosts ==="
"$MESH_BIN" daemon run \
    --identity "$LOCAL_DIR/id-a.pem" \
    --state "$LOCAL_DIR/net-a.json" \
    --tun-name mesh0 \
    --quic-port 14433 \
    --tcp-port 14434 \
    --admin-listen 127.0.0.1:19400 \
    --poll-secs 3 \
    --advertise-ip "$LOCAL_IP" \
    >"$LOCAL_DIR/daemon-a.log" 2>&1 &
DAEMON_A_PID=$!

ssh $SSH_OPTS "$REMOTE_HOST" "nohup ${REMOTE_DIR}/mesh daemon run \
    --identity '${REMOTE_DIR}/id-b.pem' \
    --state '${REMOTE_DIR}/net-b.json' \
    --tun-name mesh0 \
    --quic-port 14433 \
    --tcp-port 14434 \
    --admin-listen 127.0.0.1:19400 \
    --poll-secs 3 \
    --advertise-ip '${REMOTE_IP}' \
    >'${REMOTE_DIR}/daemon-b.log' 2>&1 </dev/null &"

echo "Waiting 5s for CSR cert issuance, snapshot sync, and parallel QUIC+TCP probing..."
sleep 5

echo "=== Step 5: Inspect peers & paths via CLI ==="
"$MESH_BIN" peer list --admin 127.0.0.1:19400
"$MESH_BIN" path show remote-51 --admin 127.0.0.1:19400

echo "=== Step 6: Bidirectional ping & full 1120-byte MTU check across real LAN ==="
ping -c 4 -W 2 10.203.0.3
ssh $SSH_OPTS "$REMOTE_HOST" "ping -c 4 -W 2 10.203.0.2"
ping -c 3 -M do -s 1092 -W 2 10.203.0.3

echo "=== Step 7: Real SSH over virtual IP 10.203.0.3:999 ==="
ssh -p "$SSH_PORT" -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5 root@10.203.0.3 "hostname && ip -br addr show mesh0"

echo "=== Step 8: Live QUIC (UDP 14433) blackout -> verify TCP/TLS failover without rebuilding TUN ==="
iptables -A OUTPUT -p udp --dport 14433 -j DROP
sleep 3
ping -c 4 -W 2 10.203.0.3
ssh -p "$SSH_PORT" -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5 root@10.203.0.3 "echo 'SSH_OVER_TCP_FAILOVER_OK'"
"$MESH_BIN" path show remote-51 --admin 127.0.0.1:19400
iptables -D OUTPUT -p udp --dport 14433 -j DROP

echo "=== Step 9: Prometheus /metrics sample ==="
curl -s http://127.0.0.1:19400/metrics

echo "=== Step 10: Revoke remote-51 -> verify immediate data-plane cutoff ==="
"$MESH_BIN" member revoke --db "$LOCAL_DIR/control.db" --network-uuid "$NET_UUID" --node-id "$NODE_B"
sleep 5
if ping -c 2 -W 1 10.203.0.3 >/dev/null 2>&1; then
    echo "FAIL: revoked peer 10.203.0.3 is still reachable!" >&2
    exit 1
else
    echo "PASS: revoked peer 10.203.0.3 is cleanly cut off!"
fi

echo "=== ALL TWO-HOST E2E CHECKS PASSED ==="
