#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g. sudo bash uninstall.sh)." >&2
  exit 1
fi

echo "==> Stopping and removing serverpulse-api.service"
systemctl disable --now serverpulse-api.service 2>/dev/null || true
rm -f /etc/systemd/system/serverpulse-api.service
systemctl daemon-reload

rm -rf /opt/serverpulse-api
echo "==> Removed /opt/serverpulse-api"
echo "    Note: /etc/serverpulse-api/config.json was preserved. Delete manually if no longer needed."
