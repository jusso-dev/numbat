# Configuration

Numbat reads its settings from environment variables. Keep the ones marked **secret** in Azure Key Vault or your own secret store.

## Required

The server will not start without these.

| Variable | Purpose |
| --- | --- |
| `NUMBAT_ENTRA_TENANT_ID` | Your Entra ID tenant |
| `NUMBAT_ENTRA_CLIENT_ID` | The app registration used for sign-in |
| `NUMBAT_ENTRA_REDIRECT_URI` | `https://<your address>/api/v1/auth/oidc/callback` |
| `NUMBAT_SESSION_SECRET` | **Secret.** At least 32 random characters. Signs sessions, [seals the audit log](security-and-cryptography.md#the-audit-log), and encrypts the Auto-Heal signing key. Make one with `openssl rand -base64 48` |

**Keep a copy of the session secret somewhere safe.** Without it, a restored backup cannot use its signing key, and you would have to enrol every endpoint again. To change it, move the old value to `NUMBAT_SESSION_SECRET_PREVIOUS`, set the new one and restart. Numbat then encrypts its signing key with the new one, and seals the approvals of fixes with it again. If you leave the old value out, Numbat does not start. You can remove the old value after that restart, once you no longer need to check audit log seals made with it.

You will also want these:

| Variable | Purpose |
| --- | --- |
| `NUMBAT_ENTRA_CLIENT_SECRET` | **Secret.** Client secret for the app registration |
| `NUMBAT_ENTRA_GROUP_ROLE_MAP` | Who gets which role, as `groupObjectId=role` pairs separated by commas. Roles are `viewer`, `auditor`, `analyst`, `operator`, `approver` and `admin`. Numbat will not start if one is misspelt. App roles with those names work too |
| `NUMBAT_ENTRA_DEFAULT_ROLE` | People with no group or app role are refused. Set this to `viewer` to let everyone in your tenant see everything Numbat has found |
| `NUMBAT_COOKIE_SECURE` | Limits session cookies to HTTPS. On by default when the redirect URI starts with `https://` |
| `NUMBAT_SESSION_HOURS` | How long before people have to sign in again. The default is `8` |
| `NUMBAT_SESSION_IDLE_MINUTES` | Signs people out after this long without use. The default is `60` |
| `NUMBAT_CONFIRM_MINUTES` | How old a sign-in can be to approve or run fixes, enrol endpoints, accept risks and change settings. After that, Numbat checks with Entra ID again first. The default is `60` |
| `NUMBAT_PROXY_COUNT` | How many reverse proxies are in front of Numbat, so that the audit log, rate limits and origin checks see the real caller and public host. Use `1` for Azure Container Apps ingress on its own. When greater than `0`, `X-Forwarded-Host` is also read from the rightmost `NUMBAT_PROXY_COUNT` hop and strictly validated (hostname, IPv4 or bracketed IPv6 with optional port `1..65535`); proxies must overwrite or append it so callers cannot spoof it. With the default of `0`, both `X-Forwarded-For` and `X-Forwarded-Host` are ignored |

## Server

| Variable | Default | Purpose |
| --- | --- | --- |
| `NUMBAT_ADDR` | `127.0.0.1:8480` | Address to listen on |
| `NUMBAT_DB_PATH` | `./numbat.db` | Database file. Use a local disk or an NFS share, never SMB. Only one server can use it at a time |
| `NUMBAT_BACKUP_DIR` | `backups` beside the database | Where the daily [backups](operations-and-monitoring.md#3-backups) go |
| `NUMBAT_BACKUP_KEEP` | `14` | How many backups to keep |
| `NUMBAT_HISTORY_DAYS` | `400` | How long to keep scans and alerts. The audit log and daily totals are always kept |
| `NUMBAT_WEB_DIR` | `./web/dist` | Built console files |
| `NUMBAT_DOWNLOADS_DIR` | `/app/downloads` | Agent binaries offered for download |
| `NUMBAT_ORGANISATION_NAME` | | Name shown in the console and reports |
| `NUMBAT_TIMEZONE` | `Australia/Sydney` | The time zone for dates in reports, change records and alerts, such as `Australia/Perth`. The console uses the time zone of each person's browser, and the audit log uses UTC |
| `NUMBAT_DEPLOYMENT_REGION` | | Region shown in the console and reports |

## Connections to other services

Nothing is contacted unless you configure it. The one exception is a scan you start, which connects to the target you give it.

| Variable | Default | Purpose |
| --- | --- | --- |
| `NUMBAT_ONLINE_FEEDS` | `false` | Download [vulnerability data](vulnerability-data.md) daily |
| `NUMBAT_NVD_API_KEY` | | **Secret.** Optional NVD key, for faster downloads |
| `NUMBAT_CA_CERT` | | Extra certificate authority (PEM file) to trust for Entra ID sign-in and vulnerability data downloads |
| `NUMBAT_GRAPH_TENANT_ID`, `NUMBAT_GRAPH_CLIENT_ID` | | App registration for Microsoft 365. See [permissions](azure-container-apps.md) |
| `NUMBAT_GRAPH_CLIENT_SECRET` | | **Secret.** Client secret for Microsoft 365 |
| `NUMBAT_ATLASSIAN_SITE` | | [Check what strangers can see in Jira and Confluence](cloud-settings.md#jira-and-confluence), such as `https://agency.atlassian.net`. No sign-in is needed |
| `NUMBAT_AZURE_DEVOPS_ORG` | | [Check how Azure DevOps is set up](cloud-settings.md#azure-devops): the name of your organisation. It uses the app registration for Microsoft 365 |
| `NUMBAT_AZURE` | `false` | [Check how Azure is set up](cloud-settings.md#azure), with the same app registration |
| `NUMBAT_ENTRA_AUTHORITY_HOST` | `https://login.microsoftonline.com` | Change this for a national cloud |
| `NUMBAT_ALERT_HMAC_SECRET` | | **Secret.** Signs outgoing webhooks, so the receiver can check they came from Numbat |

## Ephemeral container state sync

These settings are optional. Leave `NUMBAT_STATE_URL` unset when running with a persistent local disk, NFS share, or Docker volume. See [Deploying to Cloudflare](cloudflare.md) for how Cloudflare Containers uses them with R2.

| Variable | Default | Purpose |
| --- | --- | --- |
| `NUMBAT_STATE_URL` | | Endpoint used to restore the database at startup and upload atomic SQLite snapshots, such as `http://numbat-state.internal/db`. Plain `http://` is allowed only for `.internal`, `localhost`, `127.0.0.1`, or `::1` unless `NUMBAT_STATE_ALLOW_HTTP=true` |
| `NUMBAT_STATE_TOKEN` | | **Secret.** Bearer token sent as `Authorization: Bearer <token>` to the state gateway. Never logged |
| `NUMBAT_STATE_EPOCH` | | Optional monotonic fencing value sent as `X-Numbat-Epoch` so a stale container receives `409 Conflict` and shuts down instead of overwriting newer state |
| `NUMBAT_STATE_SYNC_INTERVAL` | `30s` | How often changed databases are snapshotted and uploaded (minimum `5s`) |
| `NUMBAT_STATE_ALLOW_HTTP` | `false` | Allows plain `http://` state endpoints outside `.internal` and loopback hosts. Leave off in production |

## Lowering the guard

These exist for testing and unusual sites. Leave them off in production.

| Variable | What it allows |
| --- | --- |
| `NUMBAT_ALLOW_SELF_APPROVAL` | Approving your own Auto-Heal request |
| `NUMBAT_ALLOW_ALERT_HTTP`, `NUMBAT_ALLOW_PSA_HTTP` | Webhooks without TLS |
| `NUMBAT_DEMO_MODE` | Sample data, and sign-in as anyone without a password |
| `NUMBAT_DEMO_ALLOW_REMOTE` | Reaching demo mode from other machines |
