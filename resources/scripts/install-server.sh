#!/usr/bin/env bash
# Turbo VPN — One-Command Server & Web Management Panel Installer
# Supports Debian, Ubuntu, Fedora, RHEL, and generic x86_64/arm64 Linux servers.
#
# Usage:
#   sudo ./resources/scripts/install-server.sh
#   sudo ./resources/scripts/install-server.sh --auto
#   sudo ./resources/scripts/install-server.sh --local-dir dist [--auto]
#   sudo ./resources/scripts/install-server.sh --version v0.1.0
set -euo pipefail

REPO="${TURBO_REPO:-aliheidari3650-arch/mirage}"
LOCAL_DIR=""
VERSION=""
AUTO_MODE=0
NO_SYSTEMD=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --local-dir) LOCAL_DIR="$2"; shift 2 ;;
        --version)   VERSION="$2"; shift 2 ;;
        --auto|-y)   AUTO_MODE=1; shift ;;
        --no-systemd) NO_SYSTEMD=1; shift ;;
        -h|--help)
            cat <<EOF
Turbo VPN Server & Web Panel Installer
Usage: sudo $0 [options]
  --auto, -y          Non-interactive setup with smart defaults & random admin password
  --local-dir <dir>   Install from local dist/ folder (.deb / .rpm / .tar.gz)
  --version <tag>     Install a specific GitHub release tag (e.g. v0.1.0)
  --no-systemd        Skip systemd unit installation
EOF
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." 2>/dev/null && pwd || true)"

show_banner() {
    if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-}" != "dumb" && -f "$ROOT_DIR/resources/common/banner.ansi" ]]; then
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
  Turbo VPN • Stealth L3 Server + Web Panel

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
    echo "ERROR: Prebuilt packages currently target x86_64 (detected: $ARCH)." >&2
    exit 1
fi

prompt_default() {
    local label="$1" default="$2" varname="$3" input=""
    if [[ "$AUTO_MODE" -eq 1 || ! -t 0 ]]; then
        printf -v "$varname" '%s' "$default"
        return
    fi
    read -r -p "  ${label} [${default}]: " input || true
    printf -v "$varname" '%s' "${input:-$default}"
}

detect_public_ip() {
    local ip=""
    ip="$(curl -fsS --max-time 4 https://api.ipify.org 2>/dev/null || true)"
    if [[ -z "$ip" ]]; then
        ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1); exit}' || true)"
    fi
    echo "${ip:-127.0.0.1}"
}

detect_egress_iface() {
    ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1); exit}' || echo "eth0"
}

ensure_runtime_tools() {
    if ! command -v openssl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
        echo "==> Installing required utilities (openssl, jq, ca-certificates)..."
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update -qq && apt-get install -y -qq openssl jq ca-certificates curl
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y -q openssl jq ca-certificates curl
        fi
    fi
}

install_from_dir() {
    local dir="$1"
    if command -v apt-get >/dev/null 2>&1 && ls "$dir"/*.deb >/dev/null 2>&1; then
        local pkg; pkg="$(ls -1 "$dir"/*.deb | head -n1)"
        echo "==> Installing Debian/Ubuntu package: $pkg"
        apt-get install -y "$pkg"
    elif command -v dnf >/dev/null 2>&1 && ls "$dir"/*.rpm >/dev/null 2>&1; then
        local pkg; pkg="$(ls -1 "$dir"/*.rpm | head -n1)"
        echo "==> Installing Fedora/RHEL package: $pkg"
        dnf install -y "$pkg"
    elif command -v rpm >/dev/null 2>&1 && ls "$dir"/*.rpm >/dev/null 2>&1; then
        local pkg; pkg="$(ls -1 "$dir"/*.rpm | head -n1)"
        echo "==> Installing RPM package: $pkg"
        rpm -Uvh --replacepkgs "$pkg"
    elif ls "$dir"/*linux-x86_64.tar.gz >/dev/null 2>&1; then
        local tgz; tgz="$(ls -1 "$dir"/*linux-x86_64.tar.gz | head -n1)"
        echo "==> Installing portable binaries from: $tgz"
        tar -xzf "$tgz" -C /usr/local/bin/
        chmod 0755 /usr/local/bin/turbo /usr/local/bin/turbo-client-gui /usr/local/bin/turbo-client-daemon 2>/dev/null || true
    else
        echo "ERROR: No compatible .deb, .rpm, or .tar.gz package found in $dir" >&2
        exit 1
    fi
}

ensure_runtime_tools

# Step 1: Install turbo binary (skip download if already installed and --local-dir not passed? No, always install requested source)
if [[ -n "$LOCAL_DIR" ]]; then
    install_from_dir "$LOCAL_DIR"
elif command -v turbo >/dev/null 2>&1 && [[ -z "$VERSION" ]]; then
    echo "==> Using existing turbo binary: $(command -v turbo)"
else
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT
    if [[ -z "$VERSION" ]]; then
        echo "==> Fetching latest release from github.com/${REPO}..."
        VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | jq -r '.tag_name // empty')"
        if [[ -z "$VERSION" ]]; then
            echo "ERROR: Could not query latest release. Use --local-dir dist or --version <tag>." >&2
            exit 1
        fi
    fi
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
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

TURBO_BIN="$(command -v turbo || echo /usr/bin/turbo)"
if [[ ! -x "$TURBO_BIN" ]]; then
    echo "ERROR: turbo binary not found after installation." >&2
    exit 1
fi

# Step 2: Simple 3-step Interactive Setup (smart defaults on Enter!)
DETECTED_IP="$(detect_public_ip)"
EGRESS_IF="$(detect_egress_iface)"

echo ""
echo "━━━ Quick Server & Web Panel Setup (press Enter to accept defaults) ━━━"
prompt_default "1/6 Server Public Domain or IP" "$DETECTED_IP" PUBLIC_HOST
prompt_default "2/6 VPN Port" "443" VPN_PORT
prompt_default "3/6 Decoy SNI (Camouflage Website)" "www.microsoft.com" TARGET_SNI
prompt_default "4/6 Server Mode [1=Direct QUIC+TCP, 2=CDN WS+gRPC, 3=Hybrid]" "1" TOPO_MODE
prompt_default "5/6 Web Panel Access [1=HTTPS+Secret Path (Browser), 2=Localhost SSH Tunnel]" "1" PANEL_MODE
prompt_default "6/6 Web Panel Port" "2053" PANEL_PORT

ADMIN_USER="admin"
ADMIN_PASS=""
if [[ "$AUTO_MODE" -eq 0 && -t 0 ]]; then
    read -r -p "      Panel Admin Username [admin]: " inp_user || true
    ADMIN_USER="${inp_user:-admin}"
    read -r -s -p "      Panel Admin Password [Enter = auto-generate strong 18-char password]: " inp_pass || true
    echo ""
    ADMIN_PASS="$inp_pass"
fi

# Step 3: Generate Certificates, SPKI Pin & CSPRNG Secrets
echo ""
echo "==> Generating TLS certificate, SPKI Pin, and camouflage secrets in /etc/turbo..."
install -d -m 0750 /etc/turbo
CERT_FILE="/etc/turbo/server_cert.pem"
KEY_FILE="/etc/turbo/server_key.pem"
USERS_FILE="/etc/turbo/users"
SERVER_TOML="/etc/turbo/server.toml"
PANEL_JSON="/etc/turbo/panel.json"

if [[ ! -f "$CERT_FILE" || ! -f "$KEY_FILE" ]]; then
    umask 077
    openssl ecparam -name prime256v1 -genkey -noout -out "$KEY_FILE"
    openssl req -new -x509 -key "$KEY_FILE" -out "$CERT_FILE" -days 1095 \
        -subj "/CN=${TARGET_SNI}" 2>/dev/null
    chmod 0600 "$KEY_FILE"
    chmod 0644 "$CERT_FILE"
fi

if [[ ! -f "$USERS_FILE" ]]; then
    install -m 0600 /dev/null "$USERS_FILE"
fi

SPKI_PIN="$("$TURBO_BIN" pin --cert "$CERT_FILE" 2>/dev/null | tail -n1 | tr -d '[:space:]')"
CAMO_SECRET="$(openssl rand -hex 32)"
JLS_PASSWORD="$(openssl rand -hex 16)"
JLS_IV="$(openssl rand -hex 12)"
INNER_KEY="$(openssl rand -hex 32)"

QUIC_ENABLED="true"
WS_ENABLED="false"
GRPC_ENABLED="false"
INNER_ENC="true"
case "$TOPO_MODE" in
    2) QUIC_ENABLED="false"; WS_ENABLED="true"; GRPC_ENABLED="true" ;;
    3) QUIC_ENABLED="true";  WS_ENABLED="true"; GRPC_ENABLED="true" ;;
esac

if [[ ! -f "$SERVER_TOML" ]]; then
    umask 077
    cat >"$SERVER_TOML" <<EOF
# Auto-generated by Turbo Server Installer
name = "turbo0"
certificate_file = "${CERT_FILE}"
certificate_key_file = "${KEY_FILE}"
bind_address = "::0"
bind_port = ${VPN_PORT}
quic_enabled = ${QUIC_ENABLED}
quic_bind_port = ${VPN_PORT}
tunnel_network = "10.11.12.1/24"
tunnel_network_v6 = "fd00:1112::1/64"
isolate_clients = true

post_up = [
    "sysctl -w net.ipv4.ip_forward=1",
    "sysctl -w net.ipv6.conf.all.forwarding=1",
    "iptables -A FORWARD -i %i -j ACCEPT",
    "iptables -A FORWARD -o %i -j ACCEPT",
    "iptables -t nat -A POSTROUTING -s 10.11.12.0/24 -o ${EGRESS_IF} -j MASQUERADE",
]
post_down = [
    "iptables -D FORWARD -i %i -j ACCEPT",
    "iptables -D FORWARD -o %i -j ACCEPT",
    "iptables -t nat -D POSTROUTING -s 10.11.12.0/24 -o ${EGRESS_IF} -j MASQUERADE",
]

[authentication]
users_file = "${USERS_FILE}"

[connection]
mtu = 1280
outer_mtu = 1420
tcp_nodelay = true
timeout_s = 30

[obfuscation]
enabled = true
padding_probability = 0.15
padding_min = 40
padding_max = 1200
tls_record_padding = true
inner_encryption = ${INNER_ENC}

[camouflage]
mode = "turbo"
target_sni = "${TARGET_SNI}"
secret = "${CAMO_SECRET}"
jls_password = "${JLS_PASSWORD}"
jls_iv = "${JLS_IV}"
inner_key = "${INNER_KEY}"

[websocket]
enabled = ${WS_ENABLED}
path = "/ws"

[grpc]
enabled = ${GRPC_ENABLED}
path = "/mirage.MirageTunnel/Stream"

[log]
level = "info"
EOF
    chmod 0600 "$SERVER_TOML"
fi

# Step 4: Initialize Hardened Web Management Panel (Argon2id + CSPRNG Secret Path)
echo "==> Initializing Turbo Web Management Panel..."
if [[ "$PANEL_MODE" == "2" ]]; then
    PANEL_BIND="127.0.0.1:${PANEL_PORT}"
    PANEL_TLS_ARGS=()
else
    PANEL_BIND="0.0.0.0:${PANEL_PORT}"
    PANEL_TLS_ARGS=(--tls-cert "$CERT_FILE" --tls-key "$KEY_FILE")
fi

if [[ -n "$ADMIN_PASS" ]]; then
    PANEL_OUT="$(printf '%s' "$ADMIN_PASS" | "$TURBO_BIN" panel init \
        --config "$PANEL_JSON" \
        --server-config "$SERVER_TOML" \
        --bind "$PANEL_BIND" \
        --public-host "$PUBLIC_HOST" \
        --username "$ADMIN_USER" \
        --password-stdin \
        "${PANEL_TLS_ARGS[@]}" \
        --json)"
else
    PANEL_OUT="$("$TURBO_BIN" panel init \
        --config "$PANEL_JSON" \
        --server-config "$SERVER_TOML" \
        --bind "$PANEL_BIND" \
        --public-host "$PUBLIC_HOST" \
        --username "$ADMIN_USER" \
        "${PANEL_TLS_ARGS[@]}" \
        --json)"
fi

FINAL_URL="$(printf '%s' "$PANEL_OUT" | jq -r '.panel_url')"
FINAL_USER="$(printf '%s' "$PANEL_OUT" | jq -r '.admin_username')"
FINAL_PASS="$(printf '%s' "$PANEL_OUT" | jq -r '.admin_password')"

# Step 5: Kernel BBR, Forwarding, Firewall & Systemd Units
echo "==> Applying kernel BBR + IP forwarding sysctl settings..."
cat >/etc/sysctl.d/99-turbo-vpn.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
sysctl --system >/dev/null 2>&1 || true

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${VPN_PORT}/tcp" >/dev/null 2>&1 || true
    ufw allow "${VPN_PORT}/udp" >/dev/null 2>&1 || true
    if [[ "$PANEL_MODE" != "2" ]]; then
        ufw allow "${PANEL_PORT}/tcp" >/dev/null 2>&1 || true
    fi
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${VPN_PORT}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port="${VPN_PORT}/udp" >/dev/null 2>&1 || true
    if [[ "$PANEL_MODE" != "2" ]]; then
        firewall-cmd --permanent --add-port="${PANEL_PORT}/tcp" >/dev/null 2>&1 || true
    fi
    firewall-cmd --reload >/dev/null 2>&1 || true
fi

# Install turbo-ctl management menu
if [[ -f "$SCRIPT_DIR/turbo-ctl.sh" ]]; then
    install -m 0755 "$SCRIPT_DIR/turbo-ctl.sh" /usr/local/bin/turbo-ctl
fi

if [[ "$NO_SYSTEMD" -eq 0 && -d /run/systemd/system ]]; then
    echo "==> Installing hardened systemd services (turbo-server + turbo-panel)..."
    cat >/etc/systemd/system/turbo-server.service <<EOF
[Unit]
Description=Turbo Stealth L3 VPN Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${TURBO_BIN} server --config ${SERVER_TOML}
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

    cat >/etc/systemd/system/turbo-panel.service <<EOF
[Unit]
Description=Turbo VPN Web Management Panel
After=network-online.target turbo-server.service
Wants=network-online.target

[Service]
Type=simple
Environment=TURBO_NO_BANNER=1
ExecStart=${TURBO_BIN} panel serve --config ${PANEL_JSON}
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/etc/turbo

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now turbo-server.service turbo-panel.service
fi

# Step 6: Print Crystal-Clear Credentials Summary Box
echo ""
echo "╔══════════════════════════════════════════════════════════════════════╗"
echo "║               TURBO VPN SERVER & WEB PANEL READY                     ║"
echo "╠══════════════════════════════════════════════════════════════════════╣"
printf "║  Panel URL : %-56s║\n" "$FINAL_URL"
printf "║  Username  : %-56s║\n" "$FINAL_USER"
printf "║  Password  : %-56s║\n" "$FINAL_PASS"
echo "╠══════════════════════════════════════════════════════════════════════╣"
printf "║  VPN Host  : %-56s║\n" "${PUBLIC_HOST}:${VPN_PORT} (SNI: ${TARGET_SNI})"
printf "║  SPKI Pin  : %-56s║\n" "${SPKI_PIN}"
printf "║  CLI Menu  : %-56s║\n" "sudo turbo-ctl"
echo "╚══════════════════════════════════════════════════════════════════════╝"
if [[ "$PANEL_MODE" == "2" ]]; then
    echo ""
    echo "  🔒 Localhost Stealth Mode active! Open an SSH tunnel from your computer:"
    echo "     ssh -L ${PANEL_PORT}:127.0.0.1:${PANEL_PORT} root@${PUBLIC_HOST}"
    echo "     Then open: ${FINAL_URL}"
else
    echo ""
    echo "  ℹ️  Self-signed HTTPS certificate is used by default — accept the browser warning once."
    echo "  ⚠️  Save your Panel URL & Password now (stored as Argon2id hash only)."
fi
echo ""
