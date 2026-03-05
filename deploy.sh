#!/usr/bin/env bash
set -euo pipefail

PORT=999
BIN_NAME="mesh"
PROFILE="release"
SERVERS=(
  159.75.182.249
)
FREEBSD_SERVERS=(
  192.168.2.1
)

echo "==> Building native ($PROFILE)"
cargo build --profile $PROFILE 

echo "==> Building FreeBSD ($PROFILE)"
cross b --profile $PROFILE --target x86_64-unknown-freebsd

deploy_one() {
  local host=$1
  local bin_path=$2
  echo "==> Deploying to $host"

  ssh -p $PORT root@$host "service mesh stop || true"

  rsync -az --rsh="ssh -p $PORT" \
    "$bin_path" root@$host:/usr/local/bin/$BIN_NAME.new

  ssh -p $PORT root@$host "
    mv /usr/local/bin/$BIN_NAME.new /usr/local/bin/$BIN_NAME &&
    service mesh start
  "

   rsync -az --rsh="ssh -p $PORT" \
     "$bin_path" root@$host:/root/$BIN_NAME

  echo "==> $host done"
}

for h in "${SERVERS[@]}"; do
  deploy_one "$h" "./target/$PROFILE/$BIN_NAME" &
done

for h in "${FREEBSD_SERVERS[@]}"; do
  deploy_one "$h" "./target/x86_64-unknown-freebsd/$PROFILE/$BIN_NAME" &
done

wait
echo "==> All deployments finished"