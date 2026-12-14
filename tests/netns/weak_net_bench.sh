#!/usr/bin/env bash
set -euo pipefail

# Subway / Weak-Network Benchmark Suite (Linux netns + tc netem)
# Compares Mesh (single cellular-like underlay carrying QUIC + TCP) directly against
# Direct TCP (Shadowsocks-equivalent theoretical ceiling) under:
#   A. Mild weak net:   80ms +/- 40ms jitter, 5% random loss, 2 Mbit/s
#   B. Severe weak net: 120ms +/- 60ms jitter, 10% bursty loss (25% corr), 1 Mbit/s
#   C. Tunnel blackout: 6s and 12s total 100% packet drop mid-stream -> survival & recovery time
#   D. Bufferbloat:     1.5 Mbit/s saturated upload + concurrent interactive probes & path survival

MESH_BIN="${1:-./target/release/mesh}"
TMP_DIR="$(mktemp -d)"

cleanup() {
    set +e
    [ -n "${PID_A:-}" ] && kill "$PID_A" 2>/dev/null || true
    [ -n "${PID_B:-}" ] && kill "$PID_B" 2>/dev/null || true
    [ -n "${SRV_DIRECT_PID:-}" ] && kill "$SRV_DIRECT_PID" 2>/dev/null || true
    [ -n "${SRV_MESH_PID:-}" ] && kill "$SRV_MESH_PID" 2>/dev/null || true
    ip netns del mesh-wn-a 2>/dev/null || true
    ip netns del mesh-wn-b 2>/dev/null || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: requires root (CAP_NET_ADMIN)" >&2
    exit 1
fi

if [ ! -x "$MESH_BIN" ]; then
    echo "ERROR: mesh binary not found at $MESH_BIN" >&2
    exit 1
fi

# Clean any leftover namespaces
ip netns del mesh-wn-a 2>/dev/null || true
ip netns del mesh-wn-b 2>/dev/null || true

"$MESH_BIN" gen-static-pair \
    --out-dir "$TMP_DIR" \
    --ip-a 10.203.0.11 \
    --ip-b 10.203.0.141 \
    --underlay-a 10.205.0.1 \
    --underlay-b 10.205.0.2 >/dev/null

ip netns add mesh-wn-a
ip netns add mesh-wn-b
ip link add vwn-a type veth peer name vwn-b
ip link set vwn-a netns mesh-wn-a
ip link set vwn-b netns mesh-wn-b

ip netns exec mesh-wn-a ip link set lo up
ip netns exec mesh-wn-a ip addr add 10.205.0.1/24 dev vwn-a
ip netns exec mesh-wn-a ip link set vwn-a up

ip netns exec mesh-wn-b ip link set lo up
ip netns exec mesh-wn-b ip addr add 10.205.0.2/24 dev vwn-b
ip netns exec mesh-wn-b ip link set vwn-b up

# Write Python measurement helper
cat > "$TMP_DIR/probe.py" <<'PY'
import json
import socket
import struct
import sys
import threading
import time

def run_server(bind_ip, port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_ip, port))
    srv.listen(32)

    def handle(conn):
        try:
            mode = conn.recv(1)
            if not mode:
                return
            if mode == b'T':  # throughput sink: read until EOF and report exact received bytes
                total = 0
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                try:
                    conn.sendall(struct.pack("!Q", total))
                except Exception:
                    pass
            elif mode == b'B':  # blackout stream: echo 1-byte ack per 4KB block
                buf = b""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    while len(buf) >= 4096:
                        buf = buf[4096:]
                        conn.sendall(b'A')
            elif mode == b'R':  # interactive echo RPC
                while True:
                    hdr = conn.recv(8)
                    if len(hdr) < 8:
                        break
                    conn.sendall(hdr)
        except Exception:
            pass
        finally:
            conn.close()

    while True:
        conn, _ = srv.accept()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        threading.Thread(target=handle, args=(conn,), daemon=True).start()

def run_throughput(target_ip, port, duration):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(10.0)
    t0 = time.monotonic()
    try:
        s.connect((target_ip, port))
        s.sendall(b'T')
    except Exception as e:
        return {"ok": False, "error": str(e), "mbps": 0.0, "bytes": 0}
    s.settimeout(5.0)
    payload = b'x' * 16384
    sent = 0
    end = time.monotonic() + duration
    err = None
    while time.monotonic() < end:
        try:
            n = s.send(payload)
            if n <= 0:
                err = "eof"
                break
            sent += n
        except socket.timeout:
            continue
        except Exception as e:
            err = str(e)
            break
    try:
        s.shutdown(socket.SHUT_WR)
        s.settimeout(8.0)
        buf = b""
        while len(buf) < 8:
            chunk = s.recv(8 - len(buf))
            if not chunk:
                break
            buf += chunk
        if len(buf) == 8:
            sent = struct.unpack("!Q", buf)[0]
    except Exception:
        pass
    elapsed = max(time.monotonic() - t0, 0.001)
    s.close()
    mbps = (sent * 8.0) / (elapsed * 1e6)
    return {"ok": err is None, "error": err, "mbps": round(mbps, 3), "bytes": sent, "elapsed": round(elapsed, 2)}

def run_interactive(target_ip, port, duration, interval=0.2):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5.0)
    try:
        s.connect((target_ip, port))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(b'R')
    except Exception as e:
        return {"ok": False, "error": str(e), "sent": 0, "recv": 0, "p50_ms": None, "p95_ms": None}
    s.settimeout(3.0)
    rtts = []
    sent = 0
    recv = 0
    end = time.monotonic() + duration
    seq = 0
    while time.monotonic() < end:
        seq += 1
        sent += 1
        t0 = time.monotonic()
        try:
            s.sendall(struct.pack("!Q", seq))
            data = b""
            while len(data) < 8:
                chunk = s.recv(8 - len(data))
                if not chunk:
                    raise EOFError("closed")
                data += chunk
            rtts.append((time.monotonic() - t0) * 1000.0)
            recv += 1
        except Exception:
            break
        rem = interval - (time.monotonic() - t0)
        if rem > 0:
            time.sleep(rem)
    s.close()
    rtts.sort()
    p50 = round(rtts[len(rtts)//2], 1) if rtts else None
    p95 = round(rtts[int(len(rtts)*0.95)], 1) if rtts else None
    return {"ok": recv == sent and sent > 0, "sent": sent, "recv": recv, "p50_ms": p50, "p95_ms": p95}

def run_blackout_stream(target_ip, port, pre_s, blackout_s, post_s):
    """Stream 4KB blocks continuously, log last ack before blackout and first ack after blackout."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect((target_ip, port))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(b'B')
    except Exception as e:
        return {"survived": False, "error": f"connect: {e}", "recovery_s": None}
    s.setblocking(False)
    t_start = time.monotonic()
    blackout_end = t_start + pre_s + blackout_s
    t_end = blackout_end + post_s
    block = b'b' * 4096
    acks_pre = 0
    acks_post = 0
    first_post_ack = None
    err = None
    in_flight = 0
    while time.monotonic() < t_end:
        now = time.monotonic()
        if in_flight < 4:
            try:
                n = s.send(block)
                if n == len(block):
                    in_flight += 1
            except BlockingIOError:
                pass
            except Exception as e:
                err = str(e)
                break
        try:
            data = s.recv(64)
            if not data:
                err = "eof"
                break
            cnt = len(data)
            in_flight = max(0, in_flight - cnt)
            if now < t_start + pre_s:
                acks_pre += cnt
            elif now >= blackout_end:
                acks_post += cnt
                if first_post_ack is None:
                    first_post_ack = now - blackout_end
        except BlockingIOError:
            pass
        except Exception as e:
            err = str(e)
            break
        time.sleep(0.02)
    s.close()
    return {
        "survived": err is None and acks_post > 0,
        "error": err,
        "acks_pre": acks_pre,
        "acks_post": acks_post,
        "recovery_s": round(first_post_ack, 2) if first_post_ack is not None else None,
    }

cmd = sys.argv[1]
if cmd == "server":
    run_server(sys.argv[2], int(sys.argv[3]))
elif cmd == "throughput":
    print(json.dumps(run_throughput(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]))))
elif cmd == "interactive":
    print(json.dumps(run_interactive(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]))))
elif cmd == "blackout":
    print(json.dumps(run_blackout_stream(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]), float(sys.argv[6]))))
PY

# Start mesh daemons
ip netns exec mesh-wn-a "$MESH_BIN" daemon static --config "$TMP_DIR/node-a.json" >"$TMP_DIR/a.log" 2>&1 &
PID_A=$!
ip netns exec mesh-wn-b "$MESH_BIN" daemon static --config "$TMP_DIR/node-b.json" >"$TMP_DIR/b.log" 2>&1 &
PID_B=$!
sleep 2

# Start probe servers in mesh-wn-b (one on direct underlay IP, one on mesh virtual IP)
ip netns exec mesh-wn-b python3 "$TMP_DIR/probe.py" server 10.205.0.2 18080 &
SRV_DIRECT_PID=$!
ip netns exec mesh-wn-b python3 "$TMP_DIR/probe.py" server 10.203.0.141 18081 &
SRV_MESH_PID=$!
sleep 0.5

set_netem() {
    local args="$1"
    ip netns exec mesh-wn-a tc qdisc replace dev vwn-a root netem $args
    ip netns exec mesh-wn-b tc qdisc replace dev vwn-b root netem $args
}

clear_netem() {
    ip netns exec mesh-wn-a tc qdisc del dev vwn-a root 2>/dev/null || true
    ip netns exec mesh-wn-b tc qdisc del dev vwn-b root 2>/dev/null || true
}

show_paths() {
    ip netns exec mesh-wn-a "$MESH_BIN" path show B --admin 127.0.0.1:19401 2>/dev/null || true
}

echo "================================================================"
echo " [A] SUBWAY MILD WEAK NET: 80ms+/-40ms, 5% loss, 2 Mbit/s"
echo "================================================================"
set_netem "delay 40ms 20ms distribution normal loss 2.5% rate 2mbit"
sleep 1
echo -n "Direct TCP throughput (10s): "
ip netns exec mesh-wn-a python3 "$TMP_DIR/probe.py" throughput 10.205.0.2 18080 10
sleep 1
echo -n "Mesh       throughput (10s): "
ip netns exec mesh-wn-a python3 "$TMP_DIR/probe.py" throughput 10.203.0.141 18081 10
sleep 1
echo -n "Direct TCP interactive (6s): "
ip netns exec mesh-wn-a python3 "$TMP_DIR/probe.py" interactive 10.205.0.2 18080 6
echo -n "Mesh       interactive (6s): "
ip netns exec mesh-wn-a python3 "$TMP_DIR/probe.py" interactive 10.203.0.141 18081 6
show_paths

echo ""
echo "================================================================"
echo " [B] SUBWAY SEVERE WEAK NET: 120ms+/-60ms, 10% bursty loss, 1 Mbit/s"
echo "================================================================"
set_netem "delay 60ms 30ms loss 5% 25% rate 1mbit"
sleep 1
echo -n "Direct TCP throughput (10s): "
ip netns exec mesh-wn-a python3 "$TMP_DIR/probe.py" throughput 10.205.0.2 18080 10
sleep 1
echo -n "Mesh       throughput (10s): "
ip netns exec mesh-wn-a python3 "$TMP_DIR/probe.py" throughput 10.203.0.141 18081 10
sleep 1
echo -n "Direct TCP interactive (6s): "
ip netns exec mesh-wn-a python3 "$TMP_DIR/probe.py" interactive 10.205.0.2 18080 6
echo -n "Mesh       interactive (6s): "
ip netns exec mesh-wn-a python3 "$TMP_DIR/probe.py" interactive 10.203.0.141 18081 6
show_paths

echo ""
echo "================================================================"
echo " [C1] SUBWAY TUNNEL BLACKOUT: 6s total drop mid-stream"
echo "================================================================"
set_netem "delay 30ms 10ms loss 1% rate 2mbit"
sleep 1

run_blackout_test() {
    local label="$1"
    local ip="$2"
    local port="$3"
    local bdur="$4"
    local out_file="$TMP_DIR/bo_out.json"
    ip netns exec mesh-wn-a python3 "$TMP_DIR/probe.py" blackout "$ip" "$port" 3 "$bdur" 8 > "$out_file" &
    local cpid=$!
    sleep 3
    ip netns exec mesh-wn-a iptables -I OUTPUT -o vwn-a -j DROP
    ip netns exec mesh-wn-b iptables -I OUTPUT -o vwn-b -j DROP
    sleep "$bdur"
    ip netns exec mesh-wn-a iptables -D OUTPUT -o vwn-a -j DROP
    ip netns exec mesh-wn-b iptables -D OUTPUT -o vwn-b -j DROP
    wait "$cpid"
    echo -n "$label: "
    cat "$out_file"
}

run_blackout_test "Direct TCP (6s blackout)" 10.205.0.2 18080 6
run_blackout_test "Mesh       (6s blackout)" 10.203.0.141 18081 6
show_paths

echo ""
echo "================================================================"
echo " [C2] SUBWAY TUNNEL BLACKOUT: 12s total drop mid-stream"
echo "================================================================"
run_blackout_test "Direct TCP (12s blackout)" 10.205.0.2 18080 12
run_blackout_test "Mesh       (12s blackout)" 10.203.0.141 18081 12
show_paths

echo ""
echo "================================================================"
echo " [D] BUFFERBLOAT + PROBE SURVIVAL: 1.5 Mbit/s saturated + interactive"
echo "================================================================"
set_netem "delay 40ms 10ms rate 1500kbit"
sleep 1
ip netns exec mesh-wn-a python3 "$TMP_DIR/probe.py" throughput 10.203.0.141 18081 10 > "$TMP_DIR/bb_tp.json" &
BB_TP_PID=$!
sleep 1
echo -n "Mesh interactive during saturation (8s): "
ip netns exec mesh-wn-a python3 "$TMP_DIR/probe.py" interactive 10.203.0.141 18081 8
wait "$BB_TP_PID"
echo -n "Mesh saturated throughput (10s): "
cat "$TMP_DIR/bb_tp.json"
show_paths

clear_netem
