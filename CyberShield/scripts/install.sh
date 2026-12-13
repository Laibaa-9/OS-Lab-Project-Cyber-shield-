#!/usr/bin/env bash
# CyberShield - installs build dependencies (Ubuntu/Debian) and builds the project.
set -e
cd "$(dirname "$0")/.."

echo ">>> Installing packages..."
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libgtk-3-dev clamav

echo ">>> Updating the ClamAV signature database..."
sudo systemctl stop clamav-freshclam 2>/dev/null || true
sudo freshclam || echo "freshclam failed (check the network connection); the rest of the project is unaffected."
sudo systemctl start clamav-freshclam 2>/dev/null || true

echo ">>> Building..."
make

echo ""
echo ">>> Installation complete. Start CyberShield with: ./scripts/run.sh"
