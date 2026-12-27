# Architecture and trust

This page is for people deciding whether Numbat can run in their environment. It says what Numbat is made of, what it can do to your systems, and what stops it from doing more.

## What it is made of

| Part | What it does | Where it runs |
| --- | --- | --- |
| `numbat-server` | Holds the data, the API and the console | One container in your own environment |
| `numbat-agent` | Reports on one endpoint, and makes approved fixes if you allow it | Windows, macOS and Linux endpoints |
| `numbat-scanner` | Scans a network the server cannot reach, and sends the results to it | A machine on that network |
| `numbat-feeds` | Makes a file of vulnerability data for a server with no internet access | Any connected computer |

The server keeps everything in one SQLite database file. There is no other service to run, and nothing is hosted anywhere else.

## What leaves your environment

Nothing, until you turn something on. **Settings** lists every system Numbat is set up to contact and what it sends there, worked out from the live configuration, so you can compare it with your firewall logs.

| If you turn on | It contacts | It sends |
| --- | --- | --- |
| Sign-in with Entra ID | Microsoft | A one-time sign-in code |
| Microsoft 365 checks | Microsoft Graph and Defender | Read requests only |
| Daily vulnerability data | Microsoft, NVD, CISA, FIRST, SOFA, OSV and the Linux distributions, at [these addresses](vulnerability-data.md) | The same list of products from every Numbat server, whatever you have installed |
| Alerts or tickets | The addresses you enter | The alert or ticket, which can name endpoints and vulnerabilities |
| Scheduled scans | The addresses you enter | Scan traffic |

A scan connects to well-known ports and asks some services one harmless question, such as whether a database answers without a password. It never tries a password, and changes nothing.

Vulnerability data comes with the server, and can be [updated from a file](vulnerability-data.md) instead of downloaded.

## What the agent can do

**It only reads, unless you say otherwise twice.** The installer has to allow Auto-Heal on the endpoint, and the server has to allow it for that endpoint. If either has not, the agent refuses the task, whatever the server says.

**It has four actions and no others, all of them for Windows.** On Linux and macOS it only reports, and on Linux systemd gives it a read-only system. There is no remote shell, and it never runs a command that the server wrote.

| Action | What limits it |
| --- | --- |
| Update an app with Winget | The package ID has to be a valid one, and the app has to be [within Winget's reach](intune-deployment.md#before-you-turn-on-auto-heal) |
| Install an MSI | HTTPS only, and the file has to match a SHA-256 checksum |
| Remove an app | It has to be installed under that name |
| Change a Windows setting | A fixed list that is built into the agent |

**You can check it before you trust it.** These two commands run on any computer and contact nothing:

- `numbat-agent --print-telemetry` prints exactly what would be sent.
- `numbat-agent --check-attack-surface --json=false` lists what an attacker could use on that computer.

The messages between agent and server are plain JSON over HTTPS, defined in [`pkg/protocol`](../pkg/protocol).

## How a fix reaches an endpoint

1. **Someone asks.** They see the exact command and every endpoint it would change first.
2. **Someone else approves.** The person who asked cannot, unless you turn that on for admins, who then have to give a reason.
3. **It waits for its maintenance window,** if you have one. An approver can release it early, with a reason. The release lasts 24 hours.
4. **The server signs it** for one endpoint, when that endpoint collects it. The signature lasts an hour. The agent checks it against the key it was enrolled with, and that it names this endpoint.
5. **It goes to canary endpoints first,** then pilot, then everyone else. Someone has to start each group. That is refused until at least one endpoint in the current group is confirmed as changed, and none is still waiting to be checked. For an urgent fix, an approver who did not ask for it can go on without that, with a reason.
6. **The next inventory proves it.** An agent saying it worked is not enough: the fix counts only when the change shows up.
7. **It stops itself.** If more than a quarter of a group fails, nothing else runs, and Numbat sends an alert. The agent stops waiting for a fix that is not done after 90 minutes, and reports it as failed.

Each fix has a change record to download, with who asked, who approved, the command, and what happened on each endpoint.

## How attack paths are worked out

Numbat looks for 23 kinds of path from somewhere an attacker could start, such as an internet-facing flaw or a phishing email, to something that matters. It uses only what the agents, scans and Microsoft 365 have already reported, and it never tries an attack.

To say what a fix would achieve, Numbat takes that weakness away and works out the paths again. Something that only slows an attacker down is listed as making a path harder, not as breaking it.

## What stops the server from being misused

- **Sign-in:** Entra ID, with a role from an app role or a group. Someone with no role gets nothing. Sessions end after 8 hours, or an hour without use.
- **Roles:** every request is checked against [the role's permissions](security-and-cryptography.md#rbac-permission-matrix), and refusals are recorded.
- **The audit log:** each entry holds a hash of the one before, and the newest is sealed every 15 minutes with a key that is not in the database. [What each layer catches](security-and-cryptography.md#the-audit-log).
- **Secrets:** the signing key, webhook addresses and ticketing passwords are encrypted in the database.
- **The container:** runs as a user with no privileges. The supplied Docker Compose file also makes its file system read-only.

The limits are in [security and cryptography](security-and-cryptography.md). The main one is that anyone who can change both the database and the server's session secret can rewrite the audit log, so send a copy of it to your SIEM.
