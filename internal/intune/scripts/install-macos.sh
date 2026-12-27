#!/bin/bash
# Installs the Numbat agent, enrols this Mac, and runs the agent every 15 minutes.
# Run it again to upgrade. A Mac that is already enrolled keeps its place in Numbat.
# The agent only reports. Auto-Heal changes Windows endpoints, and never Macs.
set -euo pipefail

SERVER_URL={{sh .ServerURL}}
ENROL_TOKEN={{sh .EnrolmentToken}}
RING={{sh .Ring}}

# Homebrew makes /usr/local/bin writable by a user on Intel Macs, so a service that runs as root cannot live there.
INSTALL_DIR="/Library/Numbat"
STATE_DIR="/Library/Application Support/Numbat"
LABEL="io.github.jusso-dev.numbat-agent"
PLIST="/Library/LaunchDaemons/${LABEL}.plist"

fail() { echo "$1" >&2; exit 1; }

[[ "$(id -u)" == "0" ]] || fail "Run this script as root."
case "$(uname -m)" in
  arm64)  NAME="numbat-agent-darwin-arm64"; EXPECTED={{sh (sha "numbat-agent-darwin-arm64")}} ;;
  x86_64) NAME="numbat-agent-darwin-amd64"; EXPECTED={{sh (sha "numbat-agent-darwin-amd64")}} ;;
  *)      fail "The Numbat agent does not support this kind of Mac." ;;
esac
[[ "$EXPECTED" =~ ^[0-9a-f]{64}$ ]] || fail "This Numbat server does not host ${NAME}, so there is no checksum to verify it with. Nothing was installed."

# Verify the agent before it goes anywhere it could run from.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
curl --fail --silent --show-error --location{{if .HTTPSOnly}} --proto '=https'{{end}} --output "$WORK/numbat-agent" "${SERVER_URL}/downloads/${NAME}"
ACTUAL="$(shasum -a 256 "$WORK/numbat-agent" | cut -d ' ' -f 1)"
[[ "$ACTUAL" == "$EXPECTED" ]] || fail "The agent does not match its checksum, so it was not installed. Expected ${EXPECTED}, got ${ACTUAL}."

mkdir -p "$INSTALL_DIR" "$STATE_DIR"
chown root:wheel "$INSTALL_DIR" "$STATE_DIR"
chmod 755 "$INSTALL_DIR"
chmod 700 "$STATE_DIR"
install -m 755 "$WORK/numbat-agent" "$INSTALL_DIR/numbat-agent"

# The token goes in the environment because every user can see command lines.
NUMBAT_ENROL_TOKEN="$ENROL_TOKEN" "$INSTALL_DIR/numbat-agent" --server "$SERVER_URL" --ring "$RING" \
  --state-file "$STATE_DIR/agent-state.json" --local-audit-log "$STATE_DIR/agent-audit.jsonl" --once

cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${INSTALL_DIR}/numbat-agent</string>
    <string>--state-file</string>
    <string>${STATE_DIR}/agent-state.json</string>
    <string>--local-audit-log</string>
    <string>${STATE_DIR}/agent-audit.jsonl</string>
    <string>--once</string>
  </array>
  <key>StartInterval</key><integer>900</integer>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
PLIST
chmod 644 "$PLIST"

# launchd takes a moment to let go of the earlier version when upgrading.
launchctl bootout "system/${LABEL}" 2>/dev/null || true
for attempt in 1 2 3 4 5; do
  launchctl bootstrap system "$PLIST" && break
  [[ "$attempt" != "5" ]] || fail "The agent is installed, but launchd would not start it."
  sleep 2
done
echo "The Numbat agent is installed and enrolled."
