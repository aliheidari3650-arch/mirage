#!/usr/bin/env bash
# Build native libturbo_ffi.so (arm64-v8a, armeabi-v7a) via cargo-ndk and assemble
# the Android Mirage VPN .apk (and .aab when release signing is configured).
#
# Prerequisites:
#   - Android SDK + NDK (ANDROID_NDK_HOME)
#   - cargo-ndk (`cargo install cargo-ndk --locked`)
#   - Rust targets: aarch64-linux-android, armv7-linux-androideabi
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-0.1.1}"
OUT_DIR="${OUT_DIR:-dist}"
BUILD_TYPE="${BUILD_TYPE:-release}" # release or debug
ANDROID_API="${ANDROID_API:-26}"

# Prefer Android NDK r27 (then r28/r26/r29) when multiple NDKs are installed
# so ANDROID_NDK_HOME and ANDROID_NDK_ROOT stay aligned and compatible with boring-sys.
NDK_ROOT_DIR="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/usr/local/lib/android/sdk}}/ndk"
if [[ -d "$NDK_ROOT_DIR" ]]; then
    COMPAT_NDK="$(find "$NDK_ROOT_DIR" -mindepth 1 -maxdepth 1 -type d -name '27.*' | sort -V | tail -n 1 || true)"
    if [[ -z "$COMPAT_NDK" ]]; then
        COMPAT_NDK="$(find "$NDK_ROOT_DIR" -mindepth 1 -maxdepth 1 -type d \( -name '28.*' -o -name '26.*' -o -name '29.*' \) | sort -V | tail -n 1 || true)"
    fi
    if [[ -n "$COMPAT_NDK" ]]; then
        export ANDROID_NDK_HOME="$COMPAT_NDK"
        export ANDROID_NDK_ROOT="$COMPAT_NDK"
    fi
fi
if [[ -z "${ANDROID_NDK_HOME:-}" && -n "${ANDROID_NDK_LATEST_HOME:-}" ]]; then
    export ANDROID_NDK_HOME="$ANDROID_NDK_LATEST_HOME"
    export ANDROID_NDK_ROOT="$ANDROID_NDK_LATEST_HOME"
fi

# Ensure bindgen (used by boring-sys) receives versioned Android target triples
# so NDK r28+/r30+ headers (sys/cdefs.h) compile cleanly.
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="${BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android:---target=aarch64-linux-android${ANDROID_API}}"
export BINDGEN_EXTRA_CLANG_ARGS_armv7_linux_androideabi="${BINDGEN_EXTRA_CLANG_ARGS_armv7_linux_androideabi:---target=armv7a-linux-androideabi${ANDROID_API}}"

echo "==> Using ANDROID_NDK_HOME=${ANDROID_NDK_HOME:-<auto>} (API ${ANDROID_API})"
echo "==> Building Rust native FFI library for Android (arm64-v8a, armeabi-v7a)..."
cargo ndk \
    --platform "$ANDROID_API" \
    -t arm64-v8a \
    -t armeabi-v7a \
    -o android/app/src/main/jniLibs \
    build --locked --profile android-release -p turbo-ffi

# Remove unused dependency cdylib copied by cargo-ndk (tun-rs is statically linked).
rm -f android/app/src/main/jniLibs/*/libtun_rs.so

mkdir -p "$OUT_DIR"
pushd android >/dev/null
echo "==> Running Android JVM unit tests..."
./gradlew --no-daemon testDebugUnitTest
if [[ "$BUILD_TYPE" == "release" && ( -n "${ANDROID_KEYSTORE_PATH:-}" || -f keystore.properties ) ]]; then
    echo "==> Building signed Android Release APK + AAB..."
    ./gradlew --no-daemon assembleRelease bundleRelease
    cp app/build/outputs/apk/release/app-release.apk \
        "$ROOT_DIR/$OUT_DIR/Mirage-${VERSION}-android.apk"
    cp app/build/outputs/bundle/release/app-release.aab \
        "$ROOT_DIR/$OUT_DIR/Mirage-${VERSION}-android.aab"
else
    echo "==> Building Android Debug APK (configure ANDROID_KEYSTORE_* for signed release)..."
    ./gradlew --no-daemon assembleDebug
    cp app/build/outputs/apk/debug/app-debug.apk \
        "$ROOT_DIR/$OUT_DIR/Mirage-${VERSION}-android-debug.apk"
fi
popd >/dev/null

echo "==> Android packages ready in $OUT_DIR/:"
ls -lh "$OUT_DIR"/Mirage-*-android*
