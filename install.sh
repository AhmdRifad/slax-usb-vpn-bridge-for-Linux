#!/bin/bash
set -euo pipefail

# Slax (Debian-based) installer for Slax USB VPN Bridge v2.0
# Installs python3-tk, iproute2, iptables, tun2socks, desktop launcher, and optional udev hotplug.

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root: sudo bash install.sh"
    exit 1
fi

echo "[1/5] Installing required Debian packages..."
apt-get update
apt-get install -y python3 python3-tk iproute2 iptables curl unzip kmod
apt-get install -y adb || true

echo "[2/5] Detecting CPU architecture for tun2socks..."
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) T2S_ARCH="amd64" ;;
    aarch64|arm64) T2S_ARCH="arm64" ;;
    i386|i686) T2S_ARCH="386" ;;
    armv7l) T2S_ARCH="armv7" ;;
    *)
        echo "Unsupported architecture: $ARCH"
        exit 1
        ;;
esac

echo "[3/5] Installing tun2socks (linux-$T2S_ARCH)..."
if [ ! -x /usr/local/bin/tun2socks ]; then
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT
    LATEST_URL="$(curl -fsSL https://api.github.com/repos/xjasonlyu/tun2socks/releases/latest \
        | grep -o "https://[^\"]*tun2socks-linux-${T2S_ARCH}\.zip" | head -n 1)"
    if [ -z "$LATEST_URL" ]; then
        echo "Could not find release asset for linux-${T2S_ARCH}."
        exit 1
    fi
    curl -fL "$LATEST_URL" -o "$TMP_DIR/tun2socks.zip"
    unzip -q "$TMP_DIR/tun2socks.zip" -d "$TMP_DIR"
    install -m 0755 "$TMP_DIR/tun2socks-linux-${T2S_ARCH}" /usr/local/bin/tun2socks
else
    echo "tun2socks already installed at /usr/local/bin/tun2socks (skipping download)."
fi

echo "[4/5] Installing slax-vpn-bridge and desktop launcher..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$SCRIPT_DIR/slax_vpn_bridge.py" ]; then
    install -m 0755 "$SCRIPT_DIR/slax_vpn_bridge.py" /usr/local/bin/slax-vpn-bridge
fi

cat <<'EOF' > /usr/share/applications/slax-vpn-bridge.desktop
[Desktop Entry]
Name=Slax USB VPN Bridge
Comment=Share Android SNI VPN over USB Tethering
Exec=pkexec /usr/local/bin/slax-vpn-bridge
Icon=network-vpn
Terminal=false
Type=Application
Categories=Network;
EOF

echo "[5/5] Installing USB hotplug helper (opt-in via /etc/slax-vpn-autoconnect)..."
cat <<'EOF' > /usr/local/bin/slax-vpn-hotplug.sh
#!/bin/bash
[ -f /etc/slax-vpn-autoconnect ] || exit 0
pkill -f "/usr/local/bin/slax-vpn-bridge --cli" || true
sleep 3
nohup /usr/local/bin/slax-vpn-bridge --cli --watchdog >/var/log/slax-vpn-bridge.log 2>&1 &
EOF
chmod +x /usr/local/bin/slax-vpn-hotplug.sh

cat <<'EOF' > /etc/udev/rules.d/99-slax-usb-vpn.rules
ACTION=="add", SUBSYSTEM=="net", KERNEL=="usb*|rndis*", RUN+="/usr/local/bin/slax-vpn-hotplug.sh"
EOF

if command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules || true
fi

echo "Done!"
echo "  Launch GUI: sudo slax-vpn-bridge"
echo "  Enable USB auto-start on plug-in: sudo touch /etc/slax-vpn-autoconnect"
