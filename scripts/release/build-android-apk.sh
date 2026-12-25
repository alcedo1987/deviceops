#!/usr/bin/env bash
# Build, audit, and package the alcedo DeviceOps Android release APK (arm64-v8a + armeabi-v7a, with libtorrent P2P).
#
# Usage:
#   bash scripts/release/build-android-apk.sh --version 0.1.0-preview --version-code 100 --out-dir dist/android
#
# Optional signing environment variables:
#   ANDROID_KEYSTORE_PATH, ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS, ANDROID_KEY_PASSWORD
#   (when set, Gradle produces a signed APK and apksigner verification is enforced)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
AGENT_ROOT="$REPO_ROOT/device-agent"
ANDROID_ROOT="$AGENT_ROOT/android"

VERSION=""
VERSION_CODE="100"
OUT_DIR="$REPO_ROOT/dist/android"
NDK_VERSION="${NDK_VERSION:-30.0.14904198}"
EXPECTED_WRAPPER_SHA256="d3b261c2820e9e3d8d639ed084900f11f4a86050a8f83342ade7b6bc9b0d2bdd"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)      shift; VERSION="${1:?missing --version}" ;;
    --version-code) shift; VERSION_CODE="${1:?missing --version-code}" ;;
    --out-dir)      shift; OUT_DIR="${1:?missing --out-dir}" ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "ERROR: --version must be SemVer without leading v; got '$VERSION'" >&2
  exit 2
fi

if [[ -z "${ANDROID_HOME:-}" ]]; then
  for candidate in "${ANDROID_SDK_ROOT:-}" "$HOME/Software/Android/SDK" "$HOME/Library/Android/sdk" "/usr/local/lib/android/sdk"; do
    if [[ -n "$candidate" && -d "$candidate" ]]; then
      export ANDROID_HOME="$candidate"
      break
    fi
  done
fi
if [[ -z "${ANDROID_HOME:-}" || ! -d "$ANDROID_HOME" ]]; then
  echo "ERROR: ANDROID_HOME not found" >&2
  exit 1
fi

WRAPPER_JAR="$ANDROID_ROOT/gradle/wrapper/gradle-wrapper.jar"
if [[ ! -f "$WRAPPER_JAR" ]]; then
  echo "ERROR: missing $WRAPPER_JAR" >&2
  exit 1
fi
ACTUAL_WRAPPER_SHA256="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$WRAPPER_JAR")"
if [[ "$ACTUAL_WRAPPER_SHA256" != "$EXPECTED_WRAPPER_SHA256" ]]; then
  echo "ERROR: gradle-wrapper.jar SHA-256 mismatch: got $ACTUAL_WRAPPER_SHA256 expected $EXPECTED_WRAPPER_SHA256" >&2
  exit 1
fi
echo "==> Verified official Gradle 8.5 gradle-wrapper.jar ($ACTUAL_WRAPPER_SHA256)"

if [[ ! -f "$ANDROID_ROOT/grpc-android-prebuilt/arm64-v8a/lib/cmake/grpc/gRPCConfig.cmake" || ! -f "$ANDROID_ROOT/grpc-android-prebuilt/armeabi-v7a/lib/cmake/grpc/gRPCConfig.cmake" ]]; then
  echo "==> Building Android gRPC prebuilts (arm64-v8a, armeabi-v7a)"
  bash "$AGENT_ROOT/scripts/build-grpc-android.sh"
fi

if [[ ! -f "$ANDROID_ROOT/libtorrent-android-prebuilt/arm64-v8a/lib/libtorrent-rasterbar.a" || ! -f "$ANDROID_ROOT/libtorrent-android-prebuilt/armeabi-v7a/lib/libtorrent-rasterbar.a" ]]; then
  echo "==> Building Android libtorrent prebuilts (arm64-v8a, armeabi-v7a)"
  bash "$AGENT_ROOT/scripts/build-libtorrent-android.sh"
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

echo "==> Running Android JVM unit tests + building normalRelease APK (version=$VERSION code=$VERSION_CODE)"
(
  cd "$ANDROID_ROOT"
  ./gradlew --no-daemon \
    -PdeviceOpsVersionName="$VERSION" \
    -PdeviceOpsVersionCode="$VERSION_CODE" \
    :app:testNormalReleaseUnitTest \
    :app:exportNormalReleaseDependencies \
    :app:assembleNormalRelease
)

APK_DIR="$ANDROID_ROOT/app/build/outputs/apk/normal/release"
SIGNED=0
if [[ -n "${ANDROID_KEYSTORE_PATH:-}" ]]; then
  APK_SRC="$APK_DIR/app-normal-release.apk"
  SIGNED=1
  OUT_APK="$OUT_DIR/deviceops-agent-android-${VERSION}.apk"
else
  APK_SRC="$APK_DIR/app-normal-release-unsigned.apk"
  OUT_APK="$OUT_DIR/deviceops-agent-android-${VERSION}-unsigned.apk"
fi

if [[ ! -f "$APK_SRC" ]]; then
  echo "ERROR: expected APK not found: $APK_SRC" >&2
  ls -la "$APK_DIR" >&2 || true
  exit 1
fi

cp -f "$APK_SRC" "$OUT_APK"

AUDIT_ARGS=(--apk "$OUT_APK" --android-home "$ANDROID_HOME" --ndk-version "$NDK_VERSION")
if [[ "$SIGNED" == "1" ]]; then
  AUDIT_ARGS+=(--require-signed)
fi
python3 -B "$REPO_ROOT/scripts/release/audit-android-apk.py" "${AUDIT_ARGS[@]}"

# Export Android third-party notice bundle alongside the APK
NOTICES_STAGE="$(mktemp -d /tmp/deviceops-android-notices.XXXXXX)"
trap 'rm -rf "$NOTICES_STAGE"' EXIT
cp "$REPO_ROOT/LICENSE" "$REPO_ROOT/NOTICE" "$REPO_ROOT/THIRD_PARTY_NOTICES.md" "$NOTICES_STAGE/"
cp "$ANDROID_ROOT/app/build/outputs/licenses/normal-release-dependencies.txt" "$NOTICES_STAGE/"
if [[ -d "$ANDROID_ROOT/grpc-android-prebuilt/THIRD_PARTY_LICENSES" ]]; then
  cp -a "$ANDROID_ROOT/grpc-android-prebuilt/THIRD_PARTY_LICENSES" "$NOTICES_STAGE/grpc-android-licenses"
fi
if [[ -d "$ANDROID_ROOT/libtorrent-android-prebuilt/THIRD_PARTY_LICENSES" ]]; then
  cp -a "$ANDROID_ROOT/libtorrent-android-prebuilt/THIRD_PARTY_LICENSES" "$NOTICES_STAGE/libtorrent-android-licenses"
fi

NOTICES_TAR="$OUT_DIR/deviceops-agent-android-${VERSION}-notices.tar.gz"
tar -czf "$NOTICES_TAR" -C "$NOTICES_STAGE" .

(
  cd "$OUT_DIR"
  python3 -B - "$(basename "$OUT_APK")" "$(basename "$NOTICES_TAR")" <<'PY'
import hashlib, pathlib, sys
for name in sys.argv[1:]:
    digest = hashlib.sha256(pathlib.Path(name).read_bytes()).hexdigest()
    pathlib.Path(name + ".sha256").write_text(f"{digest}  {name}\n", encoding="ascii")
    print(f"{digest}  {name}")
PY
)
echo "==> Android release artifacts ready -> $OUT_DIR"
