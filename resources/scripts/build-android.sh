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

VERSION="${VERSION:-0.1.0}"
OUT_DIR="${OUT_DIR:-dist}"
BUILD_TYPE="${BUILD_TYPE:-release}" # release or debug

echo "==> Building Rust native FFI library for Android (arm64-v8a, armeabi-v7a)..."
cargo ndk \
    -t arm64-v8a \
    -t armeabi-v7a \
    -o android/app/src/main/jniLibs \
    build --locked --profile android-release -p turbo-ffi

mkdir -p "$OUT_DIR"
pushd android >/dev/null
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
