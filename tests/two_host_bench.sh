#!/usr/bin/env bash
set -euo pipefail

# Real two-host release performance benchmark:
#   Local:  192.168.2.10 (Controller + Node A -> 10.203.0.2)
#   Remote: root@192.168.2.51:999 (Node B -> 10.203.0.3)
# Raw physical LAN ceiling measured earlier: 928.0 Mbits/sec

MESH_BIN="${1:-./target/release/mesh}"
LOCAL_IP="192.168.2.10"
REMOTE_HOST="root@192.168.2.51"
REMOTE_IP="192.168.2.51"
SSH_PORT="999"
SSH_OPTS="-p ${SSH_PORT} -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5"

LOCAL_DIR="/tmp/mesh-bench-local"
REMOTE_DIR="/tmp/mesh-bench-remote"

cleanup() {
    set +e
    [ -n "${CTRL_PID:-}" ] && kill "$CTRL_PID" 2>/dev/null || true
    [ -n "${DAEMON_A_PID:-}" ] && kill "$DAEMON_A_PID" 2>/dev/null || true
    ssh $SSH_OPTS "$REMOTE_HOST" "pkill -x mesh 2>/dev/null || true; pkill -f '[1]5203' 2>/dev/null || true; rm -rf '${REMOTE_DIR}'" 2>/dev/null || true
    rm -rf "$LOCAL_DIR"
}
trap cleanup EXIT

rm -rf "$LOCAL_DIR"
mkdir -p "$LOCAL_DIR"
ssh $SSH_OPTS "$REMOTE_HOST" "pkill -x mesh 2>/dev/null || true; rm -rf '${REMOTE_DIR}' && mkdir -p '${REMOTE_DIR}'"
scp -P "$SSH_PORT" -o StrictHostKeyChecking=no "$MESH_BIN" "${REMOTE_HOST}:${REMOTE_DIR}/mesh" >/dev/null

CREATE_OUT=$("$MESH_BIN" network create --db "$LOCAL_DIR/control.db" --cidr 10.203.0.0/24)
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

NODE_A=$("$MESH_BIN" identity init --path "$LOCAL_DIR/id-a.pem" | awk '/Node ID:/ {print $3}')
"$MESH_BIN" network join --network-id "$NET_ID" --bootstrap-addr "${LOCAL_IP}:18444" --identity "$LOCAL_DIR/id-a.pem" --state "$LOCAL_DIR/net-a.json" --nickname local-10 >/dev/null

NODE_B=$(ssh $SSH_OPTS "$REMOTE_HOST" "${REMOTE_DIR}/mesh identity init --path ${REMOTE_DIR}/id-b.pem" | awk '/Node ID:/ {print $3}')
ssh $SSH_OPTS "$REMOTE_HOST" "${REMOTE_DIR}/mesh network join --network-id '${NET_ID}' --bootstrap-addr '${LOCAL_IP}:18444' --identity '${REMOTE_DIR}/id-b.pem' --state '${REMOTE_DIR}/net-b.json' --nickname remote-51" >/dev/null

"$MESH_BIN" member approve --db "$LOCAL_DIR/control.db" --network-uuid "$NET_UUID" --node-id "$NODE_A" >/dev/null
"$MESH_BIN" member approve --db "$LOCAL_DIR/control.db" --network-uuid "$NET_UUID" --node-id "$NODE_B" >/dev/null

"$MESH_BIN" daemon run \
    --identity "$LOCAL_DIR/id-a.pem" \
    --state "$LOCAL_DIR/net-a.json" \
    --tun-name mesh0 \
    --quic-port 14433 \
    --tcp-port 14434 \
    --admin-listen 127.0.0.1:19400 \
    --poll-secs 5 \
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
    --poll-secs 5 \
    --advertise-ip '${REMOTE_IP}' \
    >'${REMOTE_DIR}/daemon-b.log' 2>&1 </dev/null &"

sleep 4

echo "=== Real Two-Host Latency (10.203.0.2 -> 10.203.0.3) ==="
ping -c 5 -W 2 10.203.0.3 | tail -n 2

# Start multi-connection TCP sink server on remote virtual IP 10.203.0.3:15203
ssh $SSH_OPTS "$REMOTE_HOST" "nohup python3 -c '
import socket, threading
def handle(c):
    try:
        while c.recv(65536): pass
    finally:
        c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"10.203.0.3\", 15203))
s.listen(32)
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
' >/dev/null 2>&1 </dev/null &"
sleep 0.5

echo "=== Real Two-Host Throughput: Single Flow (-P 1, 5s) over 10.203.0.3 ==="
python3 -c '
import socket, time
s = socket.create_connection(("10.203.0.3", 15203), timeout=5)
buf = b"x" * 65536
t0 = time.monotonic()
sent = 0
while time.monotonic() - t0 < 5.0:
    sent += s.send(buf)
s.close()
dt = time.monotonic() - t0
print(f"Mesh P=1: {sent * 8 / dt / 1e6:.1f} Mbits/sec ({sent / 1e6:.1f} MB in {dt:.2f}s)")
'
sleep 0.5

echo "=== Real Two-Host Throughput: Multi Flow (-P 4, 5s) over 10.203.0.3 ==="
python3 -c '
import socket, time, threading
totals = [0]*4
def worker(idx):
    s = socket.create_connection(("10.203.0.3", 15203), timeout=5)
    buf = b"x" * 65536
    t0 = time.monotonic()
    sent = 0
    while time.monotonic() - t0 < 5.0:
        sent += s.send(buf)
    s.close()
    totals[idx] = sent
t0 = time.monotonic()
threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
for t in threads: t.start()
for t in threads: t.join()
dt = time.monotonic() - t0
total = sum(totals)
print(f"Mesh P=4: {total * 8 / dt / 1e6:.1f} Mbits/sec ({total / 1e6:.1f} MB in {dt:.2f}s)")
'

echo "=== Real Two-Host Path Breakdown (mesh path show remote-51) ==="
"$MESH_BIN" path show remote-51 --admin 127.0.0.1:19400
