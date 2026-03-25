#!/bin/bash
# Setup script: Configure passwordless sudo for Fluent Bit log access
# Usage: bash setup_fluent_bit_sudo.sh

set -e

echo "=== Setting up Fluent Bit with sudoers access ==="
echo ""

# Get current user
CURRENT_USER=${SUDO_USER:-${USER}}
if [ -z "$CURRENT_USER" ]; then
    CURRENT_USER=$(whoami)
fi

echo "[1/3] Adding $CURRENT_USER to 'adm' group (for /var/log/audit access)..."
sudo usermod -aG adm "$CURRENT_USER"
echo "✓ User added to adm group"
echo ""

echo "[2/3] Creating passwordless sudo rule for Fluent Bit..."
echo "$CURRENT_USER ALL=(ALL) NOPASSWD: /usr/local/bin/fluent-bit" | sudo tee /etc/sudoers.d/fluent-bit-nopass > /dev/null
sudo chmod 0440 /etc/sudoers.d/fluent-bit-nopass
echo "✓ Sudoers file created: /etc/sudoers.d/fluent-bit-nopass"
echo ""

echo "[3/3] Validating sudoers syntax..."
sudo visudo -c -f /etc/sudoers.d/fluent-bit-nopass && echo "✓ Sudoers configuration is valid" || echo "✗ Sudoers validation failed!"
echo ""

echo "=== Setup Complete ==="
echo ""
echo "IMPORTANT: You must log out and log back in for group changes to take effect."
echo "Then restart the collector:"
echo ""
echo "  python scripts/fluent_bit_log_collector.py --device-id kali-vm-01 --host 192.168.29.60 --port 8000"
echo ""
