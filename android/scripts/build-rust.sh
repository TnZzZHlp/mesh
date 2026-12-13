#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
case "${1:---release}" in
  --release)
    profile=(--release)
    ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}/ndk/29.0.14206865}}
    strip_tool=("$ndk"/toolchains/llvm/prebuilt/*/bin/llvm-strip)
    [[ -x ${strip_tool[0]} ]] || { echo 'Set ANDROID_NDK_HOME to the NDK directory' >&2; exit 1; }
    export ANDROID_NDK_HOME="$ndk" CARGO_PROFILE_RELEASE_STRIP=false
    ;;
  --debug) profile=() ;;
  *) echo 'Usage: build-rust.sh [--release|--debug]' >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || exit 2
main=android/app/src/main
mkdir -p android/build
out=$(mktemp -d android/build/ndk.XXXXXX)
trap 'rm -rf "$out"' EXIT
abis=(arm64-v8a armeabi-v7a x86_64)
cargo ndk -P 26 "${abis[@]/#/--target=}" -o "$out/libs" build --locked --lib -p mesh-android-ffi "${profile[@]}"
for abi in "${abis[@]}"; do
  cargo run --locked -p mesh-android-ffi --features bindgen --bin uniffi-bindgen -- generate --library \
    "$out/libs/$abi/libmesh_android_ffi.so" --language kotlin --out-dir "$out/$abi" --no-format
  test -s "$out/$abi/uniffi/mesh_android_ffi/mesh_android_ffi.kt"
  if [[ $abi != "${abis[0]}" ]]; then
    diff -qr "$out/${abis[0]}" "$out/$abi"
  fi
  if [[ ${#profile[@]} -gt 0 ]]; then
    "${strip_tool[0]}" --strip-unneeded "$out/libs/$abi/libmesh_android_ffi.so"
  fi
done
rm -rf "$main/generated"
mv "$out/${abis[0]}" "$main/generated"
for abi in "${abis[@]}"; do
  mkdir -p "$main/jniLibs/$abi"
  mv "$out/libs/$abi/libmesh_android_ffi.so" "$main/jniLibs/$abi/"
done
