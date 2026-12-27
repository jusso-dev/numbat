Numbat agent {{.AgentVersion}}
Server: {{.ServerURL}}
Ring: {{.Ring}}
Auto-Heal: {{if .AllowAutoHeal}}allowed on Windows{{else}}off{{end}}

KEEP THIS FOLDER PRIVATE. The install scripts hold an enrolment token. Anyone with it can add endpoints to Numbat
until it expires or you revoke it.

WINDOWS WITH INTUNE
1. Get IntuneWinAppUtil.exe from https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool and put it in this folder.
2. Run build-intunewin.ps1.
3. In Intune, add a Windows app (Win32) from out\install-numbat-agent.intunewin:
   Install command     powershell.exe -NoProfile -ExecutionPolicy Bypass -File install-numbat-agent.ps1
   Uninstall command   powershell.exe -NoProfile -ExecutionPolicy Bypass -File uninstall-numbat-agent.ps1
   Install behaviour   System
   Detection rule      Custom script, detect-numbat-agent.ps1, run as 64-bit

ONE WINDOWS ENDPOINT
Run install-numbat-agent.ps1 as an administrator.

MACOS
Add install-macos.sh to Intune as a shell script that does not run as the signed-in user, or run it with sudo.

LINUX
Run install-linux.sh as root. It needs systemd.

INTUNE REMEDIATIONS
The intune-remediations folder has pairs of scripts for Intune Remediations. They fix common settings on endpoints where
the agent only reports. In Intune, set "Run script in 64-bit PowerShell" to Yes and "Run this script using the logged-on
credentials" to No.
