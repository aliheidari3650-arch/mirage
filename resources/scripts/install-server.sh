#!/usr/bin/env bash
# Turbo VPN — Linux Server & Desktop Installer (Debian/Ubuntu, Fedora/RHEL, Generic Linux)
# Displays the Turbo Dragon brand banner, verifies SHA-256 checksums, installs the native
# package (.deb / .rpm / tarball), and optionally configures the systemd server service.
#
# Usage:
#   sudo ./resources/scripts/install-server.sh [--local-dir dist] [--version v0.1.0] [--no-systemd]
set -euo pipefail

REPO="${TURBO_REPO:-aliheidari3650-arch/mirage}"
LOCAL_DIR=""
VERSION=""
SETUP_SYSTEMD=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --local-dir) LOCAL_DIR="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --no-systemd) SETUP_SYSTEMD=0; shift ;;
        -h|--help)
            echo "Usage: sudo $0 [--local-dir dist] [--version v0.1.0] [--no-systemd]"
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." 2>/dev/null && pwd || true)"

show_banner() {
    local use_color=0
    if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-}" != "dumb" ]]; then
        use_color=1
    fi
    if [[ "$use_color" -eq 1 && -f "$ROOT_DIR/resources/common/banner.ansi" ]]; then
        cat "$ROOT_DIR/resources/common/banner.ansi"
    elif [[ -f "$ROOT_DIR/resources/common/banner.txt" ]]; then
        cat "$ROOT_DIR/resources/common/banner.txt"
    else
        cat <<'EOF'

  ████████╗██╗   ██╗██████╗ ██████╗  ██████╗
  ╚══██╔══╝██║   ██║██╔══██╗██╔══██╗██╔═══██╗
     ██║   ██║   ██║██████╔╝██████╔╝██║   ██║
     ██║   ██║   ██║██╔══██╗██╔══██╗██║   ██║
     ██║   ╚██████╔╝██║  ██║██████╔╝╚██████╔╝
     ╚═╝    ╚═════╝ ╚═╝  ╚═╝╚═════╝  ╚═════╝
  ───────────────────────────────────────────
  Turbo VPN • Stealth L3 VPN (BoringSSL + QUIC/JLS)
  https://github.com/aliheidari3650-arch/mirage

EOF
    fi
}

show_banner

if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: Please run this installer as root (e.g. sudo $0)." >&2
    exit 1
fi

ARCH="$(uname -m)"
if [[ "$ARCH" != "x86_64" && "$ARCH" != "amd64" ]]; then
    echo "ERROR: Prebuilt Linux packages currently target x86_64 (detected: $ARCH)." >&2
    exit 1
fi

install_from_dir() {
    local dir="$1"
    if command -v apt-get >/dev/null 2>&1 && ls "$dir"/*.deb >/dev/null 2>&1; then
        local pkg
        pkg="$(ls -1 "$dir"/*.deb | head -n1)"
        echo "==> Installing Debian/Ubuntu package: $pkg"
        apt-get install -y "$pkg"
    elif command -v dnf >/dev/null 2>&1 && ls "$dir"/*.rpm >/dev/null 2>&1; then
        local pkg
        pkg="$(ls -1 "$dir"/*.rpm | head -n1)"
        echo "==> Installing Fedora/RHEL package: $pkg"
        dnf install -y "$pkg"
    elif command -v rpm >/dev/null 2>&1 && ls "$dir"/*.rpm >/dev/null 2>&1; then
        local pkg
        pkg="$(ls -1 "$dir"/*.rpm | head -n1)"
        echo "==> Installing RPM package: $pkg"
        rpm -Uvh --replacepkgs "$pkg"
    elif ls "$dir"/*linux-x86_64.tar.gz >/dev/null 2>&1; then
        local tgz
        tgz="$(ls -1 "$dir"/*linux-x86_64.tar.gz | head -n1)"
        echo "==> Installing portable binaries from: $tgz"
        tar -xzf "$tgz" -C /usr/local/bin/
        chmod 0755 /usr/local/bin/turbo /usr/local/bin/turbo-client-gui /usr/local/bin/turbo-client-daemon 2>/dev/null || true
    else
        echo "ERROR: No compatible .deb, .rpm, or .tar.gz package found in $dir" >&2
        exit 1
    fi
}

if [[ -n "$LOCAL_DIR" ]]; then
    install_from_dir "$LOCAL_DIR"
else
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT

    if [[ -z "$VERSION" ]]; then
        echo "==> Querying latest release from github.com/${REPO}..."
        VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
        if [[ -z "$VERSION" ]]; then
            echo "ERROR: Could not determine latest release tag. Pass --version <tag> or --local-dir dist." >&2
            exit 1
        fi
    fi

    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
    echo "==> Downloading SHA256SUMS.txt for ${VERSION}..."
    curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "$TMP_DIR/SHA256SUMS.txt"

    if command -v apt-get >/dev/null 2>&1; then
        ASSET="turbo-${VERSION}-linux-x86_64.deb"
    elif command -v dnf >/dev/null 2>&1 || command -v rpm >/dev/null 2>&1; then
        ASSET="turbo-${VERSION}-linux-x86_64.rpm"
    else
        ASSET="turbo-${VERSION}-linux-x86_64.tar.gz"
    fi

    echo "==> Downloading ${ASSET}..."
    curl -fsSL "${BASE_URL}/${ASSET}" -o "$TMP_DIR/${ASSET}"

    echo "==> Verifying SHA-256 checksum..."
    (cd "$TMP_DIR" && grep -F "  ${ASSET}" SHA256SUMS.txt | sha256sum -c -)

    install_from_dir "$TMP_DIR"
fi

echo "==> Preparing /etc/turbo configuration directory (0750)..."
install -d -m 0750 /etc/turbo

if [[ "$SETUP_SYSTEMD" -eq 1 && -d /run/systemd/system ]]; then
    TURBO_BIN="$(command -v turbo || echo /usr/bin/turbo)"
    echo "==> Writing hardened systemd service: /etc/systemd/system/turbo-server.service"
    cat >/etc/systemd/system/turbo-server.service <<EOF
[Unit]
Description=Turbo Stealth L3 VPN Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${TURBO_BIN} server --config /etc/turbo/server.toml
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/etc/turbo

[Install]
WantedBy=multi-user.target
EOF

    cat >/etc/sysctl.d/99-turbo-vpn.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
    sysctl --system >/dev/null 2>&1 || true
    systemctl daemon-reload
    echo "==> Service installed! Place your config at /etc/turbo/server.toml, then run:"
    echo "    sudo systemctl enable --now turbo-server"
fi

echo ""
echo "✅ Turbo VPN installation complete!"
