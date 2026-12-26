#!/usr/bin/env bash
set -euo pipefail

# Run on an online machine to prepare offline deployment bundle.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/3] Downloading Python wheels to deploy/wheels/ ..."
mkdir -p deploy/wheels
pip3 download -r requirements.txt -d deploy/wheels/

echo "[2/3] Building frontend dist/ ..."
if command -v npm >/dev/null 2>&1; then
  cd "$ROOT_DIR/frontend"
  npm install
  npm run build
  cd "$ROOT_DIR"
else
  echo "ERROR: npm is not installed on this machine." >&2
  exit 1
fi

echo "[3/3] Offline bundle ready."
echo "Copy the entire twamp-autotest/ directory to the offline Linux host and run:"
echo "  bash deploy/install_offline.sh"
