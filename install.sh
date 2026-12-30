#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/serverpulse-api"
CONFIG_DIR="/etc/serverpulse-api"
CONFIG_FILE="${CONFIG_DIR}/config.json"
SERVICE_FILE="/etc/systemd/system/serverpulse-api.service"
PORT="${SERVERPULSE_PORT:-8787}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g. sudo bash install.sh)." >&2
  exit 1
fi

echo "==> Installing ServerPulse API to ${INSTALL_DIR}"
mkdir -p "${INSTALL_DIR}" "${CONFIG_DIR}"
cp "${SCRIPT_DIR}/server.py" "${INSTALL_DIR}/server.py"
chmod 0755 "${INSTALL_DIR}/server.py"

if [[ -f "${CONFIG_FILE}" ]]; then
  echo "==> Preserving existing config at ${CONFIG_FILE}"
else
  echo "==> Generating initial config at ${CONFIG_FILE}"
  TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
  HOSTNAME="$(hostname)"
  DOCKER_ENABLED="$(command -v docker >/dev/null 2>&1 && echo true || echo false)"
  cat > "${CONFIG_FILE}" <<EOF
{
  "bind": "0.0.0.0",
  "port": ${PORT},
  "server_name": "${HOSTNAME}",
  "token": "${TOKEN}",
  "drives": [],
  "filesystems": ["/"],
  "backup": {"enabled": false},
  "remote_nas": {"enabled": false},
  "docker": {"enabled": ${DOCKER_ENABLED}},
  "services": [],
  "allow_power_actions": false
}
EOF
  chmod 0600 "${CONFIG_FILE}"
fi

cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=ServerPulse Monitoring & Control API
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=CONTROL_API_CONFIG=${CONFIG_FILE}
ExecStart=/usr/bin/python3 ${INSTALL_DIR}/server.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now serverpulse-api.service

echo ""
echo "==> ServerPulse API installed and running!"
echo "    Config: ${CONFIG_FILE} (mode 0600)"
echo "    Status: systemctl status serverpulse-api.service"
echo ""
CONTROL_API_CONFIG="${CONFIG_FILE}" python3 "${INSTALL_DIR}/server.py" --show-qr
