#!/usr/bin/env bash
# Build and package the native SwiftUI Apple macOS app (Turbo.app + TurboTunnel.appex) into a .dmg.
# Requires macOS with Xcode 15+ and Rust Apple targets installed.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-0.1.1}"
MARKETING_VER="${VERSION#v}"
MARKETING_VER="${MARKETING_VER%%-*}"
OUT_DIR="${OUT_DIR:-dist}"
SIGN_ARGS="${SIGN_ARGS:-CODE_SIGNING_ALLOWED=NO}"

export MACOSX_DEPLOYMENT_TARGET=14.0

echo "==> Building libturbo_ffi.a for macOS (arm64 + x86_64)..."
cargo rustc --locked -p turbo-ffi --target aarch64-apple-darwin --release --crate-type staticlib
cargo rustc --locked -p turbo-ffi --target x86_64-apple-darwin --release --crate-type staticlib

echo "==> Building SwiftUI macOS Turbo.app (MARKETING_VERSION=$MARKETING_VER)..."
DERIVED="$ROOT_DIR/target/xcode-macos"
rm -rf "$DERIVED"
xcodebuild \
    -project apple/Turbo/Turbo.xcodeproj \
    -scheme Turbo \
    -configuration Release \
    -sdk macosx \
    -derivedDataPath "$DERIVED" \
    MARKETING_VERSION="$MARKETING_VER" \
    $SIGN_ARGS \
    build

APP_PATH="$DERIVED/Build/Products/Release/Turbo.app"
if [[ ! -d "$APP_PATH" ]]; then
    echo "ERROR: Built Turbo.app not found at $APP_PATH" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
DMG_STAGE="$(mktemp -d)"
trap 'rm -rf "$DMG_STAGE"' EXIT
cp -R "$APP_PATH" "$DMG_STAGE/Mirage.app"
ln -s /Applications "$DMG_STAGE/Applications"

DMG_OUT="$OUT_DIR/Mirage-${VERSION}-macos-swiftui.dmg"
rm -f "$DMG_OUT"
hdiutil create -volname "Mirage VPN" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_OUT"
echo "==> Native macOS DMG created: $DMG_OUT"
