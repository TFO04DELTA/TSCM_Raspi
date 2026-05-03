#!/usr/bin/env bash
# ============================================================
#  TSCM Sweep Tool — Raspberry Pi 3 Installer
#  Installs system deps, Python env, and configures hardware
# ============================================================
set -e
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; NC='\033[0m'

banner() {
  echo -e "${CYAN}"
  echo "  ╔══════════════════════════════════════╗"
  echo "  ║  TSCM SWEEP — Raspberry Pi Installer ║"
  echo "  ╚══════════════════════════════════════╝"
  echo -e "${NC}"
}

step() { echo -e "\n${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err()  { echo -e "${RED}[✗]${NC} $1"; }

banner

# ── 1. System packages ────────────────────────────────────────
step "Updating package lists..."
sudo apt-get update -qq

step "Installing RTL-SDR tools..."
sudo apt-get install -y rtl-sdr librtlsdr-dev

step "Installing wireless / monitor mode tools..."
sudo apt-get install -y aircrack-ng wireless-tools iw

step "Installing Bluetooth tools..."
sudo apt-get install -y bluetooth bluez bluez-tools

step "Installing build tools..."
sudo apt-get install -y python3-pip python3-venv python3-dev git libusb-1.0-0-dev

# ── 2. RTL-SDR udev rules ─────────────────────────────────────
step "Setting up RTL-SDR udev rules (no-sudo usage)..."
cat <<'EOF' | sudo tee /etc/udev/rules.d/rtl-sdr.rules > /dev/null
SUBSYSTEM=="usb", ATTRS{idVendor}=="0bda", ATTRS{idProduct}=="2832", GROUP="plugdev", MODE="0666", SYMLINK+="rtl_sdr"
SUBSYSTEM=="usb", ATTRS{idVendor}=="0bda", ATTRS{idProduct}=="2838", GROUP="plugdev", MODE="0666", SYMLINK+="rtl_sdr"
EOF
sudo udevadm control --reload-rules
sudo usermod -aG plugdev "$USER"

# ── 3. Blacklist DVB-T kernel module (frees RTL-SDR) ─────────
step "Blacklisting dvb_usb_rtl28xxu kernel module..."
echo "blacklist dvb_usb_rtl28xxu" | sudo tee /etc/modprobe.d/rtlsdr-blacklist.conf > /dev/null

# ── 4. Python virtual environment ─────────────────────────────
step "Creating Python virtual environment..."
python3 -m venv venv
source venv/bin/activate

step "Installing Python dependencies..."
pip install --upgrade pip -q
pip install -r requirements.txt -q

# ── 5. Sniffle BLE Sniffer ────────────────────────────────────
step "Cloning Sniffle BLE sniffer..."
if [ ! -d "sniffle" ]; then
  git clone --depth=1 https://github.com/nccgroup/Sniffle.git sniffle 2>/dev/null || \
    warn "Could not clone Sniffle — install manually from https://github.com/nccgroup/Sniffle"
fi
if [ -d "sniffle" ]; then
  pip install -r sniffle/requirements.txt -q 2>/dev/null || true
fi

# ── 6. Alfa adapter monitor mode helper ───────────────────────
step "Creating Alfa monitor mode helper script..."
cat <<'EOF' > alfa_monitor.sh
#!/bin/bash
# Start/stop monitor mode on Alfa adapter
IFACE=${1:-wlan1}
ACTION=${2:-start}
if [ "$ACTION" = "start" ]; then
  sudo airmon-ng check kill
  sudo airmon-ng start "$IFACE"
  echo "Monitor mode started on ${IFACE}mon"
else
  sudo airmon-ng stop "${IFACE}mon"
  sudo systemctl restart NetworkManager 2>/dev/null || true
  echo "Monitor mode stopped"
fi
EOF
chmod +x alfa_monitor.sh

# ── 7. Systemd service (optional autostart) ───────────────────
step "Creating systemd service (disabled by default)..."
INSTALL_DIR="$(pwd)"
cat <<EOF | sudo tee /etc/systemd/system/tscm.service > /dev/null
[Unit]
Description=TSCM Sweep Tool
After=network.target

[Service]
Type=simple
User=$USER
WorkingDirectory=$INSTALL_DIR
ExecStart=$INSTALL_DIR/venv/bin/python $INSTALL_DIR/app.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
warn "Service created but NOT enabled — run: sudo systemctl enable tscm"

# ── 8. Done ───────────────────────────────────────────────────
echo ""
echo -e "${GREEN}╔═══════════════════════════════════════╗${NC}"
echo -e "${GREEN}║         INSTALLATION COMPLETE         ║${NC}"
echo -e "${GREEN}╚═══════════════════════════════════════╝${NC}"
echo ""
echo "  Hardware setup:"
echo "   • RTL-SDR dongle   → USB port (any)"
echo "   • Sniffle CC1352   → USB (auto-detected on /dev/ttyACM0)"
echo "   • Alfa adapter     → USB (appears as wlan1)"
echo ""
echo "  To run:"
echo "   source venv/bin/activate"
echo "   python app.py"
echo ""
echo "  Access UI at:  http://$(hostname -I | awk '{print $1}'):5000"
echo ""
warn "Reboot recommended to apply udev rules and blacklist"
