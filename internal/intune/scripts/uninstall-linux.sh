#!/bin/bash
# Removes the Numbat agent, its credential and its local log. Remove the endpoint in Numbat as well.
set -euo pipefail

[[ "$(id -u)" == "0" ]] || { echo "Run this script as root." >&2; exit 1; }

systemctl disable --now numbat-agent.service 2>/dev/null || true
rm -f /etc/systemd/system/numbat-agent.service /usr/local/bin/numbat-agent
systemctl daemon-reload
rm -rf /var/lib/numbat /var/log/numbat
echo "The Numbat agent is removed."
