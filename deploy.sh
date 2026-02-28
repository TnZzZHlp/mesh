#!/usr/bin/env bash
set -euo pipefail

PORT=999
BIN_NAME="mesh"
PROFILE="release"   # 改成 debug 如需
SERVERS=(
  192.168.255.201
  69.63.193.86
)

echo "==> Building ($PROFILE)"
cargo build --$PROFILE

BIN_PATH="./target/$PROFILE/$BIN_NAME"

if [ ! -f "$BIN_PATH" ]; then
  echo "Binary not found: $BIN_PATH"
  exit 1
fi

deploy_one() {
  local host=$1
  echo "==> Deploying to $host"

  ssh -p $PORT root@$host "pkill -x $BIN_NAME || true"

  rsync -az --rsh="ssh -p $PORT" \
    "$BIN_PATH" root@$host:/root/$BIN_NAME.new

  ssh -p $PORT root@$host "
    mv /root/$BIN_NAME.new /root/$BIN_NAME &&
    nohup /root/$BIN_NAME >/dev/null 2>&1 &
  "

  echo "==> $host done"
}

# 并发执行
for h in "${SERVERS[@]}"; do
  deploy_one "$h" &
done

wait
echo "==> All deployments finished"
