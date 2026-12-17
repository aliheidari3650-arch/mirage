#!/usr/bin/env bash
# Turbo VPN — Interactive Terminal Control Menu (`sudo turbo-ctl`)
set -euo pipefail

PANEL_JSON="${TURBO_PANEL_CONFIG:-/etc/turbo/panel.json}"
SERVER_TOML="${TURBO_SERVER_CONFIG:-/etc/turbo/server.toml}"
USERS_FILE="${TURBO_USERS_FILE:-/etc/turbo/users}"
CERT_FILE="${TURBO_CERT_FILE:-/etc/turbo/server_cert.pem}"
TURBO_BIN="$(command -v turbo || echo /usr/bin/turbo)"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Please run as root: sudo turbo-ctl" >&2
    exit 1
fi

show_menu() {
    echo ""
    echo "╔══════════════════════════════════════════════╗"
    echo "║         TURBO VPN — SERVER CONTROL           ║"
    echo "╠══════════════════════════════════════════════╣"
    echo "║  1) Show Web Panel URL & SPKI Pin            ║"
    echo "║  2) Reset Web Panel Admin Password           ║"
    echo "║  3) Rotate Panel Secret URL Path             ║"
    echo "║  4) Add VPN Client User (CLI)                ║"
    echo "║  5) Service Status (VPN + Panel)             ║"
    echo "║  6) Restart VPN Core & Web Panel             ║"
    echo "║  7) View Live Server Logs                    ║"
    echo "║  8) Uninstall Turbo Server & Panel           ║"
    echo "║  0) Exit                                     ║"
    echo "╚══════════════════════════════════════════════╝"
}

while true; do
    show_menu
    read -r -p "Select option [0-8]: " choice || exit 0
    case "$choice" in
        1)
            echo ""
            "$TURBO_BIN" panel info --config "$PANEL_JSON" || true
            if [[ -f "$CERT_FILE" ]]; then
                echo "SPKI Pin     : $("$TURBO_BIN" pin --cert "$CERT_FILE" 2>/dev/null | tail -n1)"
            fi
            ;;
        2)
            read -r -s -p "New admin password [Enter = auto-generate]: " pw || true
            echo ""
            if [[ -n "$pw" ]]; then
                printf '%s' "$pw" | "$TURBO_BIN" panel passwd --config "$PANEL_JSON" --password-stdin
            else
                "$TURBO_BIN" panel passwd --config "$PANEL_JSON"
            fi
            systemctl restart turbo-panel.service 2>/dev/null || true
            ;;
        3)
            "$TURBO_BIN" panel passwd --config "$PANEL_JSON" --rotate-path
            systemctl restart turbo-panel.service 2>/dev/null || true
            ;;
        4)
            "$TURBO_BIN" users --add "$USERS_FILE"
            ;;
        5)
            systemctl status turbo-server.service turbo-panel.service --no-pager || true
            ;;
        6)
            systemctl restart turbo-server.service turbo-panel.service
            echo "✅ Restarted turbo-server and turbo-panel."
            ;;
        7)
            journalctl -u turbo-server.service -u turbo-panel.service -n 60 --no-pager || true
            ;;
        8)
            read -r -p "Remove Turbo services and /etc/turbo? [y/N]: " yn || true
            if [[ "$yn" =~ ^[Yy]$ ]]; then
                systemctl disable --now turbo-server.service turbo-panel.service 2>/dev/null || true
                rm -f /etc/systemd/system/turbo-server.service /etc/systemd/system/turbo-panel.service /etc/sysctl.d/99-turbo-vpn.conf /usr/local/bin/turbo-ctl
                systemctl daemon-reload 2>/dev/null || true
                rm -rf /etc/turbo
                echo "✅ Turbo Server & Web Panel removed."
                exit 0
            fi
            ;;
        0) exit 0 ;;
        *) echo "Invalid selection." ;;
    esac
done
