#!/usr/bin/env bash
set -euo pipefail

# Real two-host ZERO-IP Iroh bootstrap test:
#   192.168.2.10: `mesh host --data-dir /tmp/mesh-iroh-a`
#   192.168.2.51: `mesh join <Network_ID> --data-dir /tmp/mesh-iroh-b` (NO --bootstrap flag!)
#   192.168.2.10: `mesh approve <NODE_B> --data-dir /tmp/mesh-iroh-a`
#   Verifies ping 10.203.0.2 <-> 10.203.0.3 after zero-config Iroh discovery!

MESH_BIN="${1:-./target/debug/mesh}"
REMOTE_HOST="root@192.168.2.51"
SSH_PORT="999"
SSH_OPTS="-p ${SSH_PORT} -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5"

LOCAL_DIR="/tmp/mesh-iroh-a"
REMOTE_DIR="/tmp/mesh-iroh-b"

cleanup() {
    set +e
    [ -n "${HOST_PID:-}" ] && kill "$HOST_PID" 2>/dev/null || true
    ssh $SSH_OPTS "$REMOTE_HOST" "pkill -x mesh 2>/dev/null || true; rm -rf '${REMOTE_DIR}'" 2>/dev/null || true
    rm -rf "$LOCAL_DIR"
}
trap cleanup EXIT

rm -rf "$LOCAL_DIR"
mkdir -p "$LOCAL_DIR"
ssh $SSH_OPTS "$REMOTE_HOST" "pkill -x mesh 2>/dev/null || true; rm -rf '${REMOTE_DIR}' && mkdir -p '${REMOTE_DIR}'"
scp -P "$SSH_PORT" -o StrictHostKeyChecking=no "$MESH_BIN" "${REMOTE_HOST}:${REMOTE_DIR}/mesh" >/dev/null

echo "=== 1. Starting mesh host on 192.168.2.10 ==="
"$MESH_BIN" host \
    --data-dir "$LOCAL_DIR" \
    --control-port 18443 \
    --bootstrap-port 18444 \
    --quic-port 14433 \
    --tcp-port 14434 \
    >"$LOCAL_DIR/host.log" 2>&1 &
HOST_PID=$!

# Wait for Network ID to appear in host.log
NET_ID=""
for _ in $(seq 1 20); do
    NET_ID=$(awk '/Network ID:/ {print $3; exit}' "$LOCAL_DIR/host.log" 2>/dev/null || true)
    if [ -n "$NET_ID" ]; then
        break
    fi
    sleep 0.5
done
if [ -z "$NET_ID" ]; then
    echo "ERROR: mesh host did not print Network ID; log:" >&2
    cat "$LOCAL_DIR/host.log" >&2
    exit 1
fi
cat "$LOCAL_DIR/host.log"

echo "=== 2. Running mesh join <NET_ID> on 192.168.2.51 (NO --bootstrap flag!) ==="
ssh $SSH_OPTS "$REMOTE_HOST" "nohup ${REMOTE_DIR}/mesh join '${NET_ID}' \
    --data-dir '${REMOTE_DIR}' \
    --quic-port 14433 \
    --tcp-port 14434 \
    >'${REMOTE_DIR}/join.log' 2>&1 </dev/null &"

# Wait for remote peer to appear in `mesh pending`
PEER_ID=""
for _ in $(seq 1 25); do
    PEER_ID=$("$MESH_BIN" pending --data-dir "$LOCAL_DIR" 2>/dev/null | awk '$2 == "pending" {print $4; exit}' || true)
    if [ -n "$PEER_ID" ]; then
        break
    fi
    sleep 1
done
if [ -z "$PEER_ID" ]; then
    echo "ERROR: remote peer did not appear via Iroh bootstrap; remote join.log:" >&2
    ssh $SSH_OPTS "$REMOTE_HOST" "cat '${REMOTE_DIR}/join.log'" >&2 || true
    exit 1
fi
echo "Remote peer discovered & joined via Iroh! Node ID: $PEER_ID"

echo "=== 3. Approving remote peer on host (mesh approve) ==="
"$MESH_BIN" approve "$PEER_ID" --data-dir "$LOCAL_DIR"

echo "Waiting 5s for automatic cert pickup, TUN bring-up, and QUIC+TCP probing..."
sleep 5

echo "=== 4. Verifying bidirectional ping over virtual IPs 10.203.0.2 <-> 10.203.0.3 ==="
ping -c 4 -W 2 10.203.0.3
"$MESH_BIN" path show 10.203.0.3 --admin 127.0.0.1:19400
echo "=== ZERO-CONFIG IROH HOST + JOIN PASSED ==="
