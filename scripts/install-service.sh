#!/usr/bin/env bash
# Install Xlocks as a systemd service on the server PC (may bind port 53 without being root).
# Usage: sudo scripts/install-service.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
RUN_USER="${SUDO_USER:?run it with sudo from your normal account}"
RUN_HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[[ -x "$ROOT/.venv/bin/xlocks" ]] || { echo "run ./setup.sh first" >&2; exit 1; }
[[ -f "$RUN_HOME/.xlocks/config.toml" ]] || echo "Note: no $RUN_HOME/.xlocks/config.toml yet (see config.lan.example.toml)"

cat > /etc/systemd/system/xlocks.service <<UNIT
[Unit]
Description=Xlocks DNS sinkhole and HTTPS inspection proxy
After=network-online.target
Wants=network-online.target

[Service]
User=$RUN_USER
Environment=XLOCKS_HOME=$RUN_HOME/.xlocks
ExecStart=$ROOT/.venv/bin/xlocks start
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now xlocks
echo "Installed. Logs: journalctl -u xlocks -f   Stop: sudo systemctl stop xlocks"
