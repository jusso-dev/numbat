#!/bin/bash
# Removes the Numbat agent, its credential and its local log. Remove the endpoint in Numbat as well.
set -euo pipefail

[[ "$(id -u)" == "0" ]] || { echo "Run this script as root." >&2; exit 1; }

launchctl bootout system/io.github.jusso-dev.numbat-agent 2>/dev/null || true
rm -f /Library/LaunchDaemons/io.github.jusso-dev.numbat-agent.plist
rm -rf /Library/Numbat "/Library/Application Support/Numbat"
echo "The Numbat agent is removed."
