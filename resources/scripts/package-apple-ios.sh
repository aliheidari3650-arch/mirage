#!/usr/bin/env bash
# Build and package the native SwiftUI iPhone/iPad app (Turbo.app + TurboTunnel.appex) into an .ipa.
# Requires macOS with Xcode 15+ and the aarch64-apple-ios Rust target installed.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-0.1.0}"
MARKETING_VER="${VERSION#v}"
MARKETING_VER="${MARKETING_VER%%-*}"
OUT_DIR="${OUT_DIR:-dist}"
SIGN_ARGS="${SIGN_ARGS:-CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO}"

export IPHONEOS_DEPLOYMENT_TARGET=17.0

echo "==> Building libturbo_ffi.a for iOS (aarch64-apple-ios)..."
cargo rustc --locked -p turbo-ffi --target aarch64-apple-ios --release --crate-type staticlib

echo "==> Building SwiftUI iOS Turbo.app (MARKETING_VERSION=$MARKETING_VER)..."
DERIVED="$ROOT_DIR/target/xcode-ios"
rm -rf "$DERIVED"
xcodebuild \
    -project apple/Turbo/Turbo.xcodeproj \
    -scheme Turbo \
    -configuration Release \
    -sdk iphoneos \
    -arch arm64 \
    -derivedDataPath "$DERIVED" \
    MARKETING_VERSION="$MARKETING_VER" \
    $SIGN_ARGS \
    build

APP_PATH="$DERIVED/Build/Products/Release-iphoneos/Turbo.app"
if [[ ! -d "$APP_PATH" ]]; then
    echo "ERROR: Built iOS Turbo.app not found at $APP_PATH" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
IPA_STAGE="$(mktemp -d)"
trap 'rm -rf "$IPA_STAGE"' EXIT
mkdir -p "$IPA_STAGE/Payload"
cp -R "$APP_PATH" "$IPA_STAGE/Payload/Mirage.app"

IPA_OUT="$ROOT_DIR/$OUT_DIR/Mirage-${VERSION}-ios-arm64.ipa"
rm -f "$IPA_OUT"
(cd "$IPA_STAGE" && zip -qry "$IPA_OUT" Payload)
echo "==> Native iPhone/iPad IPA created: $IPA_OUT"
