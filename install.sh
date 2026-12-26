#!/bin/sh
set -eu

[ "$(uname -s)" = Linux ] || { echo 'Linux required' >&2; exit 1; }
cd "$(dirname "$0")"
if [ -f ./mesh ]; then
    binary=./mesh
else
    [ -f crates/mesh-cli/Cargo.toml ] || { echo 'Place mesh beside install.sh or run from a Mesh checkout.' >&2; exit 1; }
    for tool in cargo npm; do
        command -v "$tool" >/dev/null || { echo "Missing build tool: $tool" >&2; exit 1; }
    done
    (cd web && npm ci && npm run build)
    cargo build --locked --release -p mesh-cli --bin mesh --target-dir target
    binary=target/release/mesh
fi
chmod +x "$binary"
"$binary" --version

bindir=${MESH_BIN_DIR:-/usr/local/bin}
case "$bindir" in /*) ;; *) echo 'MESH_BIN_DIR must be absolute' >&2; exit 1 ;; esac
run_as=
if [ "$(id -u)" != 0 ] && [ ! -w "$bindir" ]; then
    command -v sudo >/dev/null || { echo "Need root privileges or sudo to install into $bindir" >&2; exit 1; }
    run_as=sudo
fi
$run_as mkdir -p "$bindir"
[ ! -d "$bindir/mesh" ] || { echo "$bindir/mesh is a directory" >&2; exit 1; }
staged=$($run_as mktemp "$bindir/.mesh.XXXXXXXX")
trap '$run_as rm -f "$staged"' EXIT
$run_as install -m 0755 "$binary" "$staged"
$run_as mv -f "$staged" "$bindir/mesh"
printf 'Installed %s/mesh\nStart: sudo %s/mesh host\nJoin: sudo %s/mesh join NETWORK_ID\n' "$bindir" "$bindir" "$bindir"
