#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_BIN="/usr/local/bin/netusage"
RELEASE_BIN="${SCRIPT_DIR}/target/release/netusage"
UNIT_SRC="${SCRIPT_DIR}/packaging/systemd/netusage-collector.service"
UNIT_DST="/etc/systemd/system/netusage-collector.service"
DB_DIR="/var/lib/netusage"

if [[ "${1:-}" == "--uninstall" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        exec sudo bash "$0" --uninstall
    fi
    systemctl disable --now netusage-collector.service 2>/dev/null || true
    rm -f "$TARGET_BIN" "$UNIT_DST"
    systemctl daemon-reload || true
    echo "[✓] Uninstalled netusage command and collector service."
    exit 0
fi

# Build release binary as the invoking (non-root) user when possible so cargo cache stays user-owned
if [[ "$EUID" -ne 0 ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
    if ! command -v cargo >/dev/null 2>&1; then
        echo "cargo not found. Install Rust via https://rustup.rs or 'sudo pacman -S rust'." >&2
        exit 1
    fi
    echo "[*] Building netusage (release)..."
    (cd "$SCRIPT_DIR" && cargo build --release)
    exec sudo bash "$0" "$@"
fi

if [[ ! -x "$RELEASE_BIN" ]]; then
    echo "Release binary not found at $RELEASE_BIN. Run 'cargo build --release' first." >&2
    exit 1
fi

chmod +x "${SCRIPT_DIR}/packaging/hyprland/toggle-netusage.sh"
install -m 0755 "$RELEASE_BIN" "$TARGET_BIN"
echo "[✓] Installed binary: $TARGET_BIN (from $RELEASE_BIN)"

mkdir -p "$DB_DIR"
OWNER_USER="${SUDO_USER:-root}"
chown -R "$OWNER_USER":"$OWNER_USER" "$DB_DIR"
chmod 0775 "$DB_DIR"

# Install Hyprland toggle script into invoking user's local share
if [[ -n "${SUDO_USER:-}" ]]; then
    USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    HYPR_SHARE="${USER_HOME}/.local/share/netusage"
    mkdir -p "$HYPR_SHARE"
    cp "${SCRIPT_DIR}/packaging/hyprland/toggle-netusage.sh" "${HYPR_SHARE}/toggle-netusage.sh"
    chown -R "$SUDO_USER":"$SUDO_USER" "$HYPR_SHARE"
    chmod +x "${HYPR_SHARE}/toggle-netusage.sh"
    echo "[✓] Installed Hyprland toggle helper: ${HYPR_SHARE}/toggle-netusage.sh"
fi

if [[ "${1:-}" == "--with-service" ]]; then
    cp "$UNIT_SRC" "$UNIT_DST"
    if [[ "$OWNER_USER" != "root" ]]; then
        sed -i "/^\[Service\]/a User=${OWNER_USER}\nGroup=${OWNER_USER}" "$UNIT_DST"
    fi
    systemctl daemon-reload
    systemctl enable --now netusage-collector.service
    systemctl restart netusage-collector.service
    echo "[✓] Enabled & restarted netusage-collector.service (user=${OWNER_USER})"
else
    echo ""
    echo "Optional: install/restart the background App->Domain collector service:"
    echo "  ./install.sh --with-service"
fi

echo ""
echo "Launch the TUI anytime with:"
echo "  netusage"
