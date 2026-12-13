#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
main=android/app/src/main
mkdir -p android/build
out=$(mktemp -d android/build/ndk.XXXXXX)
trap 'rm -rf "$out"' EXIT
abis=(arm64-v8a armeabi-v7a x86_64)
cargo ndk -P 26 "${abis[@]/#/--target=}" -o "$out" build --lib -p mesh-android-ffi "$@"
for abi in "${abis[@]}"; do
  mkdir -p "$main/jniLibs/$abi"
  mv "$out/$abi/libmesh_android_ffi.so" "$main/jniLibs/$abi/"
done
cargo run -p mesh-android-ffi --features bindgen --bin uniffi-bindgen -- generate --library \
  "$main/jniLibs/arm64-v8a/libmesh_android_ffi.so" --language kotlin --out-dir "$main/generated" --no-format
