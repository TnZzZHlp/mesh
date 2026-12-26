#!/usr/bin/env bash
set -euo pipefail

# Build and sign the Mesh Android release APK (Rust FFI + UniFFI + Gradle assembleRelease + apksigner verify).
#
# Signing credentials (via flags, env vars, or optional .env file):
#   MESH_KEYSTORE_PATH      Path to JKS/PKCS12 keystore (or MESH_KEYSTORE_BASE64)
#   MESH_KEYSTORE_PASSWORD  Keystore password
#   MESH_KEY_ALIAS          Key alias
#   MESH_KEY_PASSWORD       Key password (defaults to MESH_KEYSTORE_PASSWORD)
#
# Quick local usage (auto-creates a persistent local keystore if none is configured):
#   ./android/scripts/build-release-apk.sh --auto-keystore
#   ./android/scripts/build-release-apk.sh --arm64-only --auto-keystore

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"

ARM64_ONLY=true
SKIP_RUST=false
AUTO_KEYSTORE=false
OUT_PATH=""
ENV_FILE=""
CLI_KEYSTORE_PATH=""
CLI_KEYSTORE_PASSWORD=""
CLI_KEY_ALIAS=""
CLI_KEY_PASSWORD=""
DEFAULT_LOCAL_KEYSTORE="${HOME}/.config/mesh/android-release.keystore"
DEFAULT_LOCAL_ENV="${HOME}/.config/mesh/android-signing.env"

usage() {
  cat <<'EOF'
Usage: build-release-apk.sh [options]

Options:
  --arm64-only            Build only arm64-v8a (default)
  --all-abis              Build all ABIs (arm64-v8a, armeabi-v7a, x86_64)
  --skip-rust             Skip Rust FFI & UniFFI generation (reuse existing jniLibs)
  --keystore <path>       Keystore file path (overrides MESH_KEYSTORE_PATH)
  --store-pass <pass>     Keystore password (overrides MESH_KEYSTORE_PASSWORD)
  --key-alias <alias>     Key alias (overrides MESH_KEY_ALIAS)
  --key-pass <pass>       Key password (overrides MESH_KEY_PASSWORD)
  --env-file <path>       Load signing env vars from a file (auto-discovers .env, android/.env, ~/.config/mesh/android-signing.env)
  --auto-keystore         Reuse or auto-generate a persistent local keystore in ~/.config/mesh/
  -o, --output <path>     Copy final signed APK (and .sha256) to this path or directory
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arm64-only) ARM64_ONLY=true; shift ;;
    --all-abis) ARM64_ONLY=false; shift ;;
    --skip-rust) SKIP_RUST=true; shift ;;
    --auto-keystore) AUTO_KEYSTORE=true; shift ;;
    --keystore) CLI_KEYSTORE_PATH="${2:?missing --keystore value}"; shift 2 ;;
    --store-pass) CLI_KEYSTORE_PASSWORD="${2:?missing --store-pass value}"; shift 2 ;;
    --key-alias) CLI_KEY_ALIAS="${2:?missing --key-alias value}"; shift 2 ;;
    --key-pass) CLI_KEY_PASSWORD="${2:?missing --key-pass value}"; shift 2 ;;
    --env-file) ENV_FILE="${2:?missing --env-file value}"; shift 2 ;;
    -o|--output) OUT_PATH="${2:?missing --output value}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

load_env_file() {
  local file="$1"
  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*($|#) ]] && continue
    line="${line#export }"
    [[ "$line" == *=* ]] || continue
    key="${line%%=*}"
    val="${line#*=}"
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    if [[ "$val" =~ ^\"(.*)\"$ ]]; then
      val="${BASH_REMATCH[1]}"
    elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
      val="${BASH_REMATCH[1]}"
    fi
    if [[ -z "${!key:-}" ]]; then
      export "$key=$val"
    fi
  done < "$file"
}

# Load env file: explicit --env-file first, otherwise auto-discover common env files
if [[ -n "$ENV_FILE" ]]; then
  [[ -f "$ENV_FILE" ]] || { echo "ERROR: env file not found: $ENV_FILE" >&2; exit 1; }
  echo "==> Loading env file: $ENV_FILE"
  load_env_file "$ENV_FILE"
else
  for candidate in \
    "$REPO_ROOT/.env" \
    "$REPO_ROOT/android/.env" \
    "$REPO_ROOT/.env.local" \
    "$REPO_ROOT/android/.env.local" \
    "$DEFAULT_LOCAL_ENV"; do
    if [[ -f "$candidate" ]]; then
      echo "==> Auto-loaded env file: $candidate"
      load_env_file "$candidate"
    fi
  done
fi

# CLI flags take highest precedence
[[ -n "$CLI_KEYSTORE_PATH" ]] && export MESH_KEYSTORE_PATH="$CLI_KEYSTORE_PATH"
[[ -n "$CLI_KEYSTORE_PASSWORD" ]] && export MESH_KEYSTORE_PASSWORD="$CLI_KEYSTORE_PASSWORD"
[[ -n "$CLI_KEY_ALIAS" ]] && export MESH_KEY_ALIAS="$CLI_KEY_ALIAS"
[[ -n "$CLI_KEY_PASSWORD" ]] && export MESH_KEY_PASSWORD="$CLI_KEY_PASSWORD"

# Resolve relative MESH_KEYSTORE_PATH against repo root if needed
if [[ -n "${MESH_KEYSTORE_PATH:-}" && ! -f "$MESH_KEYSTORE_PATH" && -f "$REPO_ROOT/$MESH_KEYSTORE_PATH" ]]; then
  export MESH_KEYSTORE_PATH="$REPO_ROOT/$MESH_KEYSTORE_PATH"
fi

# Resolve Android SDK & NDK
ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [[ -z "$ANDROID_HOME" ]]; then
  for candidate in /root/android-sdk "$HOME/Android/Sdk" "$HOME/android-sdk"; do
    if [[ -d "$candidate" ]]; then
      ANDROID_HOME="$candidate"
      break
    fi
  done
fi
[[ -n "$ANDROID_HOME" && -d "$ANDROID_HOME" ]] || {
  echo "ERROR: Android SDK not found. Set ANDROID_HOME." >&2
  exit 1
}
export ANDROID_HOME
export ANDROID_SDK_ROOT="$ANDROID_HOME"

NDK_VERSION="${NDK_VERSION:-29.0.14206865}"
ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-$ANDROID_HOME/ndk/$NDK_VERSION}}"
if [[ ! -d "$ANDROID_NDK_HOME" ]]; then
  echo "ERROR: Android NDK $NDK_VERSION not found at $ANDROID_NDK_HOME" >&2
  exit 1
fi
export ANDROID_NDK_HOME

# Locate apksigner
APKSIGNER=""
for ver in 35.0.0 36.0.0 37.0.0 34.0.0; do
  if [[ -x "$ANDROID_HOME/build-tools/$ver/apksigner" ]]; then
    APKSIGNER="$ANDROID_HOME/build-tools/$ver/apksigner"
    break
  fi
done
if [[ -z "$APKSIGNER" ]]; then
  APKSIGNER="$(find "$ANDROID_HOME/build-tools" -maxdepth 2 -name apksigner -perm -111 2>/dev/null | sort -V | tail -n 1 || true)"
fi
[[ -n "$APKSIGNER" && -x "$APKSIGNER" ]] || {
  echo "ERROR: apksigner not found under $ANDROID_HOME/build-tools" >&2
  exit 1
}

# Prepare signing credentials
TEMP_KEYSTORE=""
cleanup() {
  if [[ -n "$TEMP_KEYSTORE" && -f "$TEMP_KEYSTORE" ]]; then
    rm -f "$TEMP_KEYSTORE"
  fi
}
trap cleanup EXIT

if [[ -z "${MESH_KEYSTORE_PATH:-}" && -n "${MESH_KEYSTORE_BASE64:-}" ]]; then
  umask 077
  TEMP_KEYSTORE="$(mktemp /tmp/mesh-release-XXXXXX.keystore)"
  printf '%s' "$MESH_KEYSTORE_BASE64" | base64 --decode > "$TEMP_KEYSTORE"
  export MESH_KEYSTORE_PATH="$TEMP_KEYSTORE"
  unset MESH_KEYSTORE_BASE64
fi

if [[ -z "${MESH_KEYSTORE_PATH:-}" && "$AUTO_KEYSTORE" == "true" ]]; then
  mkdir -p "$(dirname "$DEFAULT_LOCAL_KEYSTORE")"
  chmod 700 "$(dirname "$DEFAULT_LOCAL_KEYSTORE")"
  if [[ ! -f "$DEFAULT_LOCAL_KEYSTORE" ]]; then
    command -v keytool >/dev/null 2>&1 || { echo "ERROR: keytool not found in PATH" >&2; exit 1; }
    gen_pass="$(openssl rand -hex 24 2>/dev/null || tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32)"
    echo "==> Generating persistent local release keystore at $DEFAULT_LOCAL_KEYSTORE"
    keytool -genkeypair -v \
      -keystore "$DEFAULT_LOCAL_KEYSTORE" \
      -storetype PKCS12 \
      -keyalg RSA -keysize 2048 -validity 10000 \
      -alias mesh-release \
      -storepass "$gen_pass" \
      -keypass "$gen_pass" \
      -dname "CN=Mesh Android Release, O=Mesh, C=CN" >/dev/null
    umask 077
    cat > "$DEFAULT_LOCAL_ENV" <<EOF
MESH_KEYSTORE_PATH=$DEFAULT_LOCAL_KEYSTORE
MESH_KEYSTORE_PASSWORD=$gen_pass
MESH_KEY_ALIAS=mesh-release
MESH_KEY_PASSWORD=$gen_pass
EOF
    echo "==> Saved local signing config to $DEFAULT_LOCAL_ENV (mode 600)"
  fi
  set -a
  # shellcheck disable=SC1090
  source "$DEFAULT_LOCAL_ENV"
  set +a
fi

if [[ -n "${MESH_KEYSTORE_PASSWORD:-}" && -z "${MESH_KEY_PASSWORD:-}" ]]; then
  export MESH_KEY_PASSWORD="$MESH_KEYSTORE_PASSWORD"
fi

for var in MESH_KEYSTORE_PATH MESH_KEYSTORE_PASSWORD MESH_KEY_ALIAS MESH_KEY_PASSWORD; do
  if [[ -z "${!var:-}" ]]; then
    echo "ERROR: missing signing credential: $var" >&2
    echo "Provide --keystore/--store-pass/--key-alias/--key-pass, set MESH_* env vars, or pass --auto-keystore." >&2
    exit 1
  fi
done
[[ -f "$MESH_KEYSTORE_PATH" ]] || {
  echo "ERROR: keystore file does not exist: $MESH_KEYSTORE_PATH" >&2
  exit 1
}

# Step 1: Build Rust FFI & generate Kotlin UniFFI bindings
if [[ "$SKIP_RUST" == "false" ]]; then
  if [[ "$ARM64_ONLY" == "true" ]]; then
    echo "==> [1/3] Building Rust FFI (release, arm64-v8a only)..."
    strip_tool=("$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-strip)
    [[ -x "${strip_tool[0]}" ]] || { echo "ERROR: llvm-strip not found in $ANDROID_NDK_HOME" >&2; exit 1; }
    export CARGO_PROFILE_RELEASE_STRIP=false
    main=android/app/src/main
    mkdir -p android/build
    ndk_out="$(mktemp -d android/build/ndk.XXXXXX)"
    trap 'rm -rf "$ndk_out"; cleanup' EXIT
    cargo ndk -P 26 --target=arm64-v8a -o "$ndk_out/libs" build --locked --lib -p mesh-android-ffi --release
    cargo run --locked -p mesh-android-ffi --features bindgen --bin uniffi-bindgen -- generate --library \
      "$ndk_out/libs/arm64-v8a/libmesh_android_ffi.so" --language kotlin --out-dir "$ndk_out/arm64-v8a" --no-format
    test -s "$ndk_out/arm64-v8a/uniffi/mesh_android_ffi/mesh_android_ffi.kt"
    "${strip_tool[0]}" --strip-unneeded "$ndk_out/libs/arm64-v8a/libmesh_android_ffi.so"
    rm -rf "$main/generated"
    mv "$ndk_out/arm64-v8a" "$main/generated"
    mkdir -p "$main/jniLibs/arm64-v8a"
    mv "$ndk_out/libs/arm64-v8a/libmesh_android_ffi.so" "$main/jniLibs/arm64-v8a/"
  else
    echo "==> [1/3] Building Rust FFI (release, all ABIs: arm64-v8a, armeabi-v7a, x86_64)..."
    ./android/scripts/build-rust.sh --release
  fi
else
  echo "==> [1/3] Skipping Rust FFI build (--skip-rust)"
fi

# Step 2: Assemble signed release APK via Gradle
echo "==> [2/3] Assembling signed release APK..."
gradle_args=(--no-daemon :app:assembleRelease)
if [[ "$ARM64_ONLY" == "true" ]]; then
  gradle_args+=(-Parm64Only=true)
fi
(cd android && ./gradlew "${gradle_args[@]}")

APK_PATH="$REPO_ROOT/android/app/build/outputs/apk/release/app-release.apk"
[[ -f "$APK_PATH" ]] || {
  echo "ERROR: signed release APK not found at $APK_PATH" >&2
  exit 1
}

# Step 3: Verify APK signature, native libs, and generate SHA-256
echo "==> [3/3] Verifying signature and native libraries..."
"$APKSIGNER" verify --verbose --print-certs "$APK_PATH"

if [[ "$ARM64_ONLY" == "true" ]]; then
  expected_abis=(arm64-v8a)
else
  expected_abis=(arm64-v8a armeabi-v7a x86_64)
fi
apk_entries="$(unzip -Z1 "$APK_PATH")"
for abi in "${expected_abis[@]}"; do
  if ! grep -Fxq "lib/$abi/libmesh_android_ffi.so" <<< "$apk_entries"; then
    echo "ERROR: missing lib/$abi/libmesh_android_ffi.so inside $APK_PATH" >&2
    exit 1
  fi
done

(cd "$(dirname "$APK_PATH")" && sha256sum "$(basename "$APK_PATH")" > "$(basename "$APK_PATH").sha256")

FINAL_APK="$APK_PATH"
if [[ -n "$OUT_PATH" ]]; then
  if [[ -d "$OUT_PATH" || "$OUT_PATH" == */ ]]; then
    mkdir -p "$OUT_PATH"
    FINAL_APK="${OUT_PATH%/}/mesh-release.apk"
  else
    mkdir -p "$(dirname "$OUT_PATH")"
    FINAL_APK="$OUT_PATH"
  fi
  cp -f "$APK_PATH" "$FINAL_APK"
  (cd "$(dirname "$FINAL_APK")" && sha256sum "$(basename "$FINAL_APK")" > "$(basename "$FINAL_APK").sha256")
fi

echo ""
echo "=== Release APK Ready ==="
echo "APK:    $FINAL_APK"
echo "Size:   $(du -h "$FINAL_APK" | awk '{print $1}')"
echo "SHA256: $(awk '{print $1}' "$FINAL_APK.sha256")"
