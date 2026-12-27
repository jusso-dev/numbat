#!/bin/bash
# Installs the Numbat agent, enrols this endpoint, and keeps the agent running with systemd.
# Run it again to upgrade. An endpoint that is already enrolled keeps its place in Numbat.
# The agent only reports. Auto-Heal changes Windows endpoints, and never Linux ones.
set -euo pipefail

SERVER_URL={{sh .ServerURL}}
ENROL_TOKEN={{sh .EnrolmentToken}}
RING={{sh .Ring}}

INSTALL_BIN="/usr/local/bin/numbat-agent"
STATE_DIR="/var/lib/numbat"
LOG_DIR="/var/log/numbat"
UNIT="/etc/systemd/system/numbat-agent.service"

fail() { echo "$1" >&2; exit 1; }

[[ "$(id -u)" == "0" ]] || fail "Run this script as root."
command -v systemctl >/dev/null || fail "This script needs systemd."
case "$(uname -m)" in
  aarch64 | arm64) NAME="numbat-agent-linux-arm64"; EXPECTED={{sh (sha "numbat-agent-linux-arm64")}} ;;
  x86_64)          NAME="numbat-agent-linux-amd64"; EXPECTED={{sh (sha "numbat-agent-linux-amd64")}} ;;
  *)               fail "The Numbat agent does not support this kind of processor." ;;
esac
[[ "$EXPECTED" =~ ^[0-9a-f]{64}$ ]] || fail "This Numbat server does not host ${NAME}, so there is no checksum to verify it with. Nothing was installed."

# Verify the agent before it goes anywhere it could run from.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
curl --fail --silent --show-error --location{{if .HTTPSOnly}} --proto '=https'{{end}} --output "$WORK/numbat-agent" "${SERVER_URL}/downloads/${NAME}"
ACTUAL="$(sha256sum "$WORK/numbat-agent" | cut -d ' ' -f 1)"
[[ "$ACTUAL" == "$EXPECTED" ]] || fail "The agent does not match its checksum, so it was not installed. Expected ${EXPECTED}, got ${ACTUAL}."

mkdir -p "$STATE_DIR" "$LOG_DIR"
chmod 700 "$STATE_DIR"
chmod 750 "$LOG_DIR"
install -m 755 "$WORK/numbat-agent" "$INSTALL_BIN"

# The token goes in the environment because every user can see command lines.
NUMBAT_ENROL_TOKEN="$ENROL_TOKEN" "$INSTALL_BIN" --server "$SERVER_URL" --ring "$RING" \
  --state-file "$STATE_DIR/agent-state.json" --local-audit-log "$LOG_DIR/agent-audit.jsonl" --once

cat > "$UNIT" <<UNIT
[Unit]
Description=Numbat agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=${INSTALL_BIN} --state-file ${STATE_DIR}/agent-state.json --local-audit-log ${LOG_DIR}/agent-audit.jsonl
Restart=on-failure
RestartSec=30
ProtectSystem=strict
NoNewPrivileges=true
ReadWritePaths=${STATE_DIR} ${LOG_DIR}
ProtectHome=read-only
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictRealtime=true

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable numbat-agent.service
systemctl restart numbat-agent.service
echo "The Numbat agent is installed and enrolled."
