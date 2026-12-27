# Install the Numbat Agent

The agent runs on Windows, macOS and Linux. It reports what is installed and how the endpoint is configured. It cannot
change anything unless you allow Auto-Heal when you create its install scripts.

You need the `operator` or `admin` role.

## 1. Create install scripts

Open **Deploy agents** and enter:

- **The address endpoints use to reach Numbat.** It must be HTTPS, and other endpoints must be able to reach it.
- **A name for this group of endpoints.** Make separate scripts for each group, so you can revoke one without affecting the others.
- **Their ring.** Fixes reach `canary` first, then `pilot`, then `broad`.
- **Whether Auto-Heal may fix them.** Leave this off to begin with.

The scripts hold an enrolment token. Anyone who has it can add endpoints to Numbat until it expires or you revoke it, so
keep them private. Numbat stores only a hash of the token. You can also say how many endpoints may join with it, so that a copy is no use once your own have joined. The token decides which group
an endpoint is in.

## 2. Install the agent

### Windows with Intune

1. Select **Download the package** and extract it. It has the scripts, the agent and a README.
2. Put Microsoft's [IntuneWinAppUtil.exe](https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool) in the folder and run `build-intunewin.ps1`.
3. In Intune, add a **Windows app (Win32)** from `out\install-numbat-agent.intunewin`:

| Setting | Value |
| --- | --- |
| Install command | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File install-numbat-agent.ps1` |
| Uninstall command | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File uninstall-numbat-agent.ps1` |
| Install behaviour | System |
| Detection rule | Custom script, `detect-numbat-agent.ps1`, run as 64-bit |

The agent runs as SYSTEM every 15 minutes, from a scheduled task.

### One Windows endpoint

Run `install-numbat-agent.ps1` as an administrator.

### macOS

Add `install-macos.sh` to Intune as a shell script that does not run as the signed-in user, or run it with `sudo`. The agent
is installed in `/Library/Numbat` and runs every 15 minutes as a LaunchDaemon.

### Linux

Run `install-linux.sh` as root. The agent runs as a systemd service, and systemd stops it from writing anywhere except its
own folders. Auto-Heal only changes Windows endpoints, so on Linux and macOS the agent only reports.

## What the scripts check

- The agent is compared with its SHA-256 checksum before it is installed. If they differ, nothing is installed.
- If your server does not host the agent for a platform, the script for it installs nothing.
- If the endpoint cannot enrol, the script says so and fails, so Intune reports it.

## Upgrade or remove the agent

Create new scripts after upgrading the server and run them again. Endpoints that are already enrolled keep their place in Numbat.

Do the same when:

- The server has a new address. The endpoints move to it and keep their place.
- The server no longer recognises an endpoint, because it was removed in Numbat, or the server was restored from an older backup. The endpoint enrols again.

To remove the agent, use the uninstall script for the platform, then remove the endpoint in Numbat.

## 3. Check that it worked

The endpoint appears under **Endpoints** within a minute or so. If it does not, run the agent with `--self-check` on the
endpoint. **Deploy agents** shows the full command for each platform. It says whether the endpoint can reach the server, and whether the server recognises it.

`--export-diagnostics --diagnostics-out <file>` writes a file you can send to support. It leaves out the credential.

If endpoints reach Numbat through a proxy, set `HTTPS_PROXY`, and `NO_PROXY` if you need it, for the system account. The agent uses them.

## Before you enrol anything

- `numbat-agent --print-telemetry` prints exactly what the agent would send, and sends nothing.
- `numbat-agent --check-attack-surface --json=false` lists weaknesses on the endpoint, and sends nothing.
- **Deploy agents** lists the checksum of each agent, for App Control for Business or AppLocker rules.

## Before you turn on Auto-Heal

Auto-Heal changes Windows settings with PowerShell, and updates or removes apps with [Winget](https://learn.microsoft.com/en-us/windows/package-manager/winget/).

Two settings keep a secret in Microsoft Entra ID, so Numbat only offers them on endpoints that are joined to it: BitLocker, which keeps the recovery key there, and [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview), which keeps the administrator password there and needs Windows Server 2019 or later.

Apps have limits that come from Winget:

- **Winget has to be there.** It comes with Windows 11, current versions of Windows 10 and Windows Server 2025. Windows Server 2022 and earlier do not have it.
- **The app has to be installed for the whole computer.** The agent runs as the system account, which cannot change a copy that one person installed for themselves.
- **Microsoft does not support the Winget command in the system account.** Its [troubleshooting page](https://learn.microsoft.com/en-us/windows/package-manager/winget/troubleshooting) says so. The agent starts it directly, which works on many computers and not on all of them. Try it on your canary endpoints first, and use Intune for apps where it does not work.

The agent reports when Winget is missing or does not start. Numbat then leaves those endpoints out of app fixes and says why, both before a fix is requested and on the page of the endpoint. After a fix, the next inventory has to show the new version before Numbat counts it as done.

## Fix settings with Intune instead of Auto-Heal

The package has an `intune-remediations` folder with pairs of scripts for Intune Remediations. Use them where Auto-Heal is
off. Each pair has one script that finds endpoints with the problem and one that fixes it:

- SMBv1 is on
- Office macros from the internet can run
- A Windows Firewall profile is off
- Defender real-time protection is off
- Windows LAPS is not managing the local administrator password
- Attack surface reduction rules do not block
- Controlled folder access is off

The script that fixes a setting is the one that Auto-Heal runs, so there is only one version of each fix to review. BitLocker is not here, because Intune has its own disk encryption policy.

When you add a pair in Intune, under **Devices > Scripts and remediations**:

- Set **Run script in 64-bit PowerShell** to **Yes**. Intune suggests No, and then Windows shows the scripts a different part of the registry. They stop and say so if you forget.
- Set **Run this script using the logged-on credentials** to **No**.
- Intune only knows "has the problem" and "does not". If a script cannot check a setting, it reports the problem and says why in its output. The pair for macros can only see the settings of people who are signed in, so it reports no problem when nobody is. The pair for Windows LAPS leaves endpoints alone that keep the password in Active Directory, because its fix would move it to Entra ID.

## What the Windows Agent Reads

Everything the agent looks at on Windows is in one read-only PowerShell script, `internal/agent/collect_windows.ps1`, which is compiled into the agent. Run `numbat-agent.exe --print-telemetry` to see its exact output on a device before you enrol it.

- It runs with the `RemoteSigned` execution policy and never asks for `Bypass`.
- It reads what applies, and not only what was set on the device. For the firewall, that is the result after Group Policy.
- If Defender is in passive mode, another antivirus product is in charge. The agent reports that product. Windows Server does not say what else protects it, so where Defender is off or passive there, the antivirus state is shown as not known.
- Windows LAPS counts as on when a policy for it applies and its event log says that it worked in the last week. If the log says nothing about that week, the result is shown as not known.
- For Office macros, it reads Cloud Policy first, and then what Group Policy or Intune set.
- It makes no network requests. Pending updates come from what Windows already knows.
- Each part of the inventory can fail on its own. If one does, for example because the BitLocker module is missing, the endpoint page names it and keeps the last known values. A failed read is never treated as a fix.
- Software installed for a single user is included, as are Microsoft Store and MSIX apps.

The installer limits `C:\ProgramData\Numbat`, which holds the device's credential and signing key, to SYSTEM and Administrators.
