# Operations, Observability, and Disaster Recovery

This runbook covers day-2 sovereign operations for `numbat-server` running inside Azure Container Apps, AKS, or Docker Compose.

## 1. Prometheus & Azure Monitor Metrics Scraping

Numbat exposes real-time estate health, overdue fixes, Auto-Heal rollout statuses, and cryptographic audit chain validity at:

```text
GET /api/v1/metrics
```

The endpoint requires standard RBAC authentication (`devices:read` permission) so internal telemetry is never leaked publicly. Configure your in-VNet Prometheus or Azure Monitor Managed Prometheus scraper with a scoped service token (or `viewer` identity) to collect:

- `numbat_zero_trust_score_pct`, once an endpoint has reported, and `numbat_compliance_checks` by `framework` and `result`
- `numbat_vulns_open_total`, `numbat_vulns_kev_total`, `numbat_vulns_artex_total`
- `numbat_vulns_overdue_48h` and `numbat_vulns_overdue_14d`
- `numbat_attack_paths_total`, `numbat_attack_paths_critical`, `numbat_attack_path_exposure_score`, `numbat_attack_path_choke_points_total`, `numbat_attack_path_quick_wins_total`, and `numbat_attack_path_vectors_enabled_total`
- `numbat_attack_path_suppressions_active`, `numbat_attack_path_assignments_total`, and `numbat_attack_path_assignments_overdue`
- `numbat_audit_chain_valid` (`1` = intact SHA-256 hash chain; alert immediately if `0`)
- `numbat_heal_jobs_total{status="halted"}` and `numbat_heal_jobs_total{status="paused"}`

## 2. Alerts and tickets

Add alert channels under **Settings**, and ticketing systems under **Auto-Heal**. Both need an `https://` address, which can be inside your network.

Numbat sends these alerts:

| Alert | When |
| --- | --- |
| `audit.chain_corrupted` | The audit log was altered. Repeated every 15 minutes until it is dealt with |
| `sla.48h_breach` | A 48 hour patching deadline was missed. Once a day |
| `attack_path.critical_discovered` | A scan found a new critical attack path |
| `attack_path.risk_gate_breached` | Attack paths passed the limit set on a scheduled scan |
| `attack_path.sla_overdue` | Assigned work is overdue, or an accepted risk runs out within 72 hours. Once a day |
| `scan.new_critical_exposure` | A scheduled scan found something new and serious |
| `heal.ring_halted` | Too many failures stopped a rollout, or someone did |
| `heal.approval_invalid` | Numbat did not run a fix, because its approval was not recorded by this server or the fix was changed afterwards |
| `m365.sync_failed` | Microsoft 365 could not be read. Once a day |
| `cloud.read_failed` | A cloud service could not be read. Once a day |
| `vuln.feeds_stale` | Vulnerability data is over a week old. Once a day |

If the other system does not answer, Numbat tries again for about a day. If it refuses the message, Numbat stops, shows the reason, and you can send it again once you have fixed the cause.

Set `NUMBAT_ALERT_HMAC_SECRET` to have every alert signed. The receiver can then check the `X-Numbat-Signature-256` header, which holds `sha256=` and the HMAC-SHA256 of the request body.

Failed Auto-Heal work raises a ticket in ServiceNow, Jira, Zendesk or a webhook. Give Numbat an account that can only create tickets.

## 3. Backups

Numbat copies its whole database once a day, checks that the copy is readable, and keeps the newest 14 in a `backups` folder beside the database. It warns you on the Overview page, and with an alert, if this stops working.

**Those copies are on the same disk as the database.** They protect you from mistakes and a damaged file, not from losing the disk. Copy the folder somewhere else as well, for example with Azure Backup or share snapshots. Secrets inside a backup stay encrypted, but it does hold your inventory and findings, so protect it like the server itself.

An administrator can make a backup at any time with `POST /api/v1/settings/database-backups`, for example before an upgrade. Change the folder with `NUMBAT_BACKUP_DIR`, and how many are kept with `NUMBAT_BACKUP_KEEP`.

### Restoring one

1. Stop Numbat.
2. Run the server once with `--restore latest`, or the name of an older backup. It checks the backup, puts it in place, keeps the old database beside it, and exits. With Docker Compose:

   ```bash
   docker compose stop numbat-server
   docker compose run --rm numbat-server --restore latest
   ```

   Elsewhere, run the same image with the same `/data` volume and those arguments. On Azure Container Apps, set them on the container, wait for `Restored` in its log, then take them away again.
3. Start Numbat with the same `NUMBAT_SESSION_SECRET` as when the backup was made.

If the disk was lost, put a copy of the backup in the `backups` folder first. When everything works, delete the old database, which is called `numbat.db.before-restore-` and the time.

Numbat notices that it is running on a restored backup, and pauses every Auto-Heal rollout, because someone may have stopped one since the backup was made. Look at each one before you resume it.

Agents reconnect by themselves. Endpoints enrolled after the backup was made have to be enrolled again, by running the install script, and audit entries made since then are only in your SIEM or exports.

## 4. Health checks

**Settings**, then **Health**, shows whether the server is set up properly and working, with problems first. It covers the audit log, sign-in, backups, vulnerability data, alerts, agent files, Microsoft 365 and maintenance windows. Look at it before you enrol real endpoints, and after each upgrade. The same results are at:

```text
GET /api/v1/settings/health
```

## 5. Replace the key that signs fixes

Agents only run a fix signed by the key they trust. To replace it, open **Settings** and select **Replace the key**, as an `admin`.

1. The old key vouches for the new one, and the audit log records `security.signing_key.rotated`.
2. Agents move to the new key at their next check-in, and write `agent.signing_key.updated` to their local log. Agents refuse a key that the old one did not vouch for.
3. Fixes that are waiting are signed with the new key when an agent collects them.

## 6. Settings copies, history and automation

- **Settings copy**: **Settings**, then **Download a copy**, gives you a JSON file of maintenance windows, saved fixes, schedules, alert channels, ticketing systems, accepted risks and attack path settings. It holds no secrets. **Compare with an earlier copy** lists what has changed since. It is a record for change control. To recover a server, restore a [database backup](#3-backups).
- **Checking a file**: Numbat records the SHA-256 of every report, evidence pack, settings copy and agent package in its audit log. Use **Check a report someone gave you** on the **Reports** page, or `GET /api/v1/audit/files/<sha256>`.
- **History**: scans and alerts are kept for `NUMBAT_HISTORY_DAYS`. The audit log and daily totals are always kept.
- **Vulnerability data**: See [Vulnerability data](vulnerability-data.md) for automatic downloads, and for importing a file into an isolated network.
- **Checking for attack paths in a pipeline**: `numbat-scanner --type attack-path --server https://numbat.example.gov.au --fail-on-critical` ends with code 2 when there is a critical path, which stops the pipeline. `--max-critical 5` allows some. `--cab-out`, `--sarif-out` and `--runbooks-dir` write a change request, a file for code scanning tools and a runbook for each serious path.
