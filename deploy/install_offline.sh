#!/usr/bin/env bash
set -euo pipefail

# Run on the offline Linux host to install dependencies and check runtime permissions.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/4] Checking Python version ..."
python3 - << 'EOF'
import sys
if sys.version_info < (3, 10):
    raise SystemExit(f"Python 3.10+ required, got {sys.version}")
print(f"Python {sys.version.split()[0]} OK")
EOF

echo "[2/4] Installing Python wheels offline ..."
if [ ! -d "deploy/wheels" ]; then
  echo "ERROR: deploy/wheels directory not found. Run deploy/pack_offline.sh online first." >&2
  exit 1
fi
pip3 install --no-index --find-links=deploy/wheels/ -r requirements.txt

echo "[3/4] Checking tcpdump ..."
if command -v tcpdump >/dev/null 2>&1; then
  echo "tcpdump found: $(command -v tcpdump)"
else
  echo "WARNING: tcpdump not found. PCAP capture will be skipped until tcpdump is installed."
fi

echo "[4/4] Checking raw socket privileges ..."
PYTHON_BIN="$(command -v python3)"
if [ "$(id -u)" -eq 0 ]; then
  echo "Running as root: raw socket & tcpdump privileges OK."
elif command -v getcap >/dev/null 2>&1 && getcap "$PYTHON_BIN" 2>/dev/null | grep -q "cap_net_raw"; then
  echo "cap_net_raw detected on $PYTHON_BIN: raw socket privileges OK."
else
  echo "WARNING: Current user is non-root and $PYTHON_BIN lacks cap_net_raw."
  echo "Scapy raw IP/IPv6 packet crafting and tcpdump require root or capabilities:"
  echo "  sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f "$PYTHON_BIN")"
  echo "  sudo setcap cap_net_raw,cap_net_admin=eip $(command -v tcpdump || echo /usr/sbin/tcpdump)"
fi

mkdir -p backend/reports
echo "Installation complete. Start server with: python3 backend/main.py"
