#!/usr/bin/env bash
# Build installable Linux packages for Debian/Ubuntu (.deb), Fedora/RHEL (.rpm),
# and portable tarball (.tar.gz) from compiled release binaries.
#
# Usage:
#   ./resources/scripts/build-linux-packages.sh [--skip-build] [--version 0.1.0] [--out dist]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

if [[ -t 1 && -z "${NO_COLOR:-}" && -f "resources/common/banner.ansi" ]]; then
    cat "resources/common/banner.ansi"
elif [[ -f "resources/common/banner.txt" ]]; then
    cat "resources/common/banner.txt"
fi

SKIP_BUILD="${SKIP_BUILD:-0}"
OUT_DIR="dist"
VERSION=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-build) SKIP_BUILD=1; shift ;;
        --version) VERSION="$2"; shift 2 ;;
        --out) OUT_DIR="$2"; shift 2 ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [[ -z "$VERSION" ]]; then
    VERSION="$(cargo metadata --format-version 1 --no-deps | jq -r '.packages[] | select(.name=="turbo-vpn-gui") | .version')"
fi
VERSION="${VERSION#v}"

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
    x86_64)  DEB_ARCH="amd64"; RPM_ARCH="x86_64" ;;
    aarch64) DEB_ARCH="arm64"; RPM_ARCH="aarch64" ;;
    *) echo "Unsupported architecture: $ARCH_RAW" >&2; exit 1 ;;
esac

if [[ "$SKIP_BUILD" != "1" ]]; then
    echo "==> Building release binaries (turbo, turbo-client-gui, turbo-client-daemon)..."
    cargo build --release --locked \
        -p turbo-vpn --bin turbo \
        -p turbo-vpn-gui --bin turbo-client-gui --bin turbo-client-daemon \
        --features turbo-vpn/jemalloc,turbo-vpn/offload
fi

for bin in turbo turbo-client-gui turbo-client-daemon; do
    if [[ ! -x "target/release/$bin" ]]; then
        echo "Missing release binary: target/release/$bin" >&2
        exit 1
    fi
done

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

DESKTOP_ENTRY="[Desktop Entry]
Name=Mirage VPN
GenericName=Stealth VPN Client
Comment=Censorship-resistant multi-transport VPN (TLS, WebSocket, gRPC, QUIC)
Exec=/usr/bin/turbo-client-gui
Icon=mirage-turbo
Terminal=false
Type=Application
Categories=Network;Security;Utility;
Keywords=vpn;stealth;tunnel;privacy;mirage;turbo;
StartupWMClass=turbo-client-gui
"

# 1. Portable tarball
echo "==> Creating portable Linux tarball..."
TAR_STAGE="$WORK_DIR/tarball"
mkdir -p "$TAR_STAGE"
cp target/release/turbo target/release/turbo-client-gui target/release/turbo-client-daemon "$TAR_STAGE/"
cp examples/client.toml "$TAR_STAGE/client-example.toml"
cp examples/server.toml "$TAR_STAGE/server-example.toml"
cp resources/scripts/turbo-ctl.sh "$TAR_STAGE/turbo-ctl"
chmod 0755 "$TAR_STAGE/turbo-ctl"
tar -czf "$OUT_DIR/mirage-turbo-${VERSION}-linux-${RPM_ARCH}.tar.gz" -C "$TAR_STAGE" .

# 2. Debian / Ubuntu (.deb)
if command -v dpkg-deb >/dev/null 2>&1; then
    echo "==> Building Debian/Ubuntu .deb package (${DEB_ARCH})..."
    DEB_ROOT="$WORK_DIR/deb"
    mkdir -p "$DEB_ROOT/DEBIAN" \
             "$DEB_ROOT/usr/bin" \
             "$DEB_ROOT/usr/share/applications" \
             "$DEB_ROOT/usr/share/icons/hicolor/256x256/apps" \
             "$DEB_ROOT/usr/share/doc/mirage-turbo"

    install -m 0755 target/release/turbo "$DEB_ROOT/usr/bin/turbo"
    install -m 0755 target/release/turbo-client-gui "$DEB_ROOT/usr/bin/turbo-client-gui"
    install -m 0755 target/release/turbo-client-daemon "$DEB_ROOT/usr/bin/turbo-client-daemon"
    install -m 0755 resources/scripts/turbo-ctl.sh "$DEB_ROOT/usr/bin/turbo-ctl"
    printf '%s' "$DESKTOP_ENTRY" > "$DEB_ROOT/usr/share/applications/mirage-turbo.desktop"
    chmod 0644 "$DEB_ROOT/usr/share/applications/mirage-turbo.desktop"
    if [[ -f "resources/common/icon.png" ]]; then
        install -m 0644 resources/common/icon.png "$DEB_ROOT/usr/share/icons/hicolor/256x256/apps/mirage-turbo.png"
    fi
    install -m 0644 LICENCE "$DEB_ROOT/usr/share/doc/mirage-turbo/copyright"

    INSTALLED_SIZE="$(du -sk "$DEB_ROOT/usr" | awk '{print $1}')"
    cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: mirage-turbo
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6, libgcc-s1, ca-certificates
Recommends: polkitd | policykit-1
Maintainer: Mirage VPN <security@mirage-vpn.local>
Homepage: https://github.com/aliheidari3650-arch/mirage
Description: Censorship-resistant stealth VPN client, server, and web panel
 Mirage (Turbo) is a modern, multi-transport VPN supporting TLS, WebSocket,
 gRPC, and QUIC with BoringSSL Chrome fingerprinting, anti-probing camouflage,
 and a built-in browser management panel.
EOF
    chmod 0644 "$DEB_ROOT/DEBIAN/control"

    dpkg-deb --build --root-owner-group "$DEB_ROOT" \
        "$OUT_DIR/mirage-turbo_${VERSION}_${DEB_ARCH}.deb"
else
    echo "WARNING: dpkg-deb not installed; skipping .deb build" >&2
fi

# 3. Fedora / RHEL (.rpm)
if command -v rpmbuild >/dev/null 2>&1; then
    echo "==> Building Fedora/RHEL .rpm package (${RPM_ARCH})..."
    RPM_TOP="$WORK_DIR/rpmbuild"
    mkdir -p "$RPM_TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

    cp target/release/turbo target/release/turbo-client-gui target/release/turbo-client-daemon "$RPM_TOP/SOURCES/"
    cp resources/scripts/turbo-ctl.sh "$RPM_TOP/SOURCES/turbo-ctl"
    cp LICENCE "$RPM_TOP/SOURCES/LICENCE"
    if [[ -f "resources/common/icon.png" ]]; then
        cp resources/common/icon.png "$RPM_TOP/SOURCES/mirage-turbo.png"
    fi
    printf '%s' "$DESKTOP_ENTRY" > "$RPM_TOP/SOURCES/mirage-turbo.desktop"

    cat > "$RPM_TOP/SPECS/mirage-turbo.spec" <<EOF
%global debug_package %{nil}
Name:           mirage-turbo
Version:        ${VERSION}
Release:        1
Summary:        Censorship-resistant stealth VPN client, server, and web panel
License:        AGPL-3.0-or-later
URL:            https://github.com/aliheidari3650-arch/mirage
Requires:       ca-certificates

%description
Mirage (Turbo) is a modern, stealth multi-transport VPN supporting TLS,
WebSocket, gRPC, and QUIC with anti-probing camouflage, a native desktop UI,
and a built-in browser management panel.

%install
mkdir -p %{buildroot}/usr/bin
mkdir -p %{buildroot}/usr/share/applications
mkdir -p %{buildroot}/usr/share/icons/hicolor/256x256/apps
mkdir -p %{buildroot}/usr/share/licenses/%{name}
install -m 0755 %{_sourcedir}/turbo %{buildroot}/usr/bin/turbo
install -m 0755 %{_sourcedir}/turbo-client-gui %{buildroot}/usr/bin/turbo-client-gui
install -m 0755 %{_sourcedir}/turbo-client-daemon %{buildroot}/usr/bin/turbo-client-daemon
install -m 0755 %{_sourcedir}/turbo-ctl %{buildroot}/usr/bin/turbo-ctl
install -m 0644 %{_sourcedir}/mirage-turbo.desktop %{buildroot}/usr/share/applications/mirage-turbo.desktop
install -m 0644 %{_sourcedir}/mirage-turbo.png %{buildroot}/usr/share/icons/hicolor/256x256/apps/mirage-turbo.png
install -m 0644 %{_sourcedir}/LICENCE %{buildroot}/usr/share/licenses/%{name}/LICENCE

%files
%license /usr/share/licenses/%{name}/LICENCE
/usr/bin/turbo
/usr/bin/turbo-client-gui
/usr/bin/turbo-client-daemon
/usr/bin/turbo-ctl
/usr/share/applications/mirage-turbo.desktop
/usr/share/icons/hicolor/256x256/apps/mirage-turbo.png
EOF

    rpmbuild -bb \
        --define "_topdir $RPM_TOP" \
        --target "$RPM_ARCH" \
        "$RPM_TOP/SPECS/mirage-turbo.spec"

    cp "$RPM_TOP/RPMS/$RPM_ARCH"/mirage-turbo-*.rpm \
        "$OUT_DIR/mirage-turbo-${VERSION}-1.${RPM_ARCH}.rpm"
else
    echo "WARNING: rpmbuild not installed; skipping .rpm build" >&2
fi

(cd "$OUT_DIR" && sha256sum mirage-turbo* > SHA256SUMS-linux.txt)
echo "==> Linux packages ready in $OUT_DIR/:"
ls -lh "$OUT_DIR"/mirage-turbo* "$OUT_DIR/SHA256SUMS-linux.txt"
