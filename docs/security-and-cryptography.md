# Security, Threat Model, and Cryptography

## Cryptographic Controls

| Control | Algorithm | Purpose |
|---|---|---|
| Auto-Heal Task Signing | Ed25519 (`crypto/ed25519`) | Signs each task manifest for one named device at the moment that device collects it, valid for one hour. `numbat-agent` checks the signature against its pinned key, checks the task was signed for its own device ID, and journals the task before running it so it cannot run twice. |
| Signing Key Rotation | Ed25519 endorsement chain | When an admin rotates the key, the old key signs the new one. Agents only move their pinned key along an unbroken chain of these endorsements, so taking over the server or its TLS certificate is not enough to introduce a new key. Agents that were offline for several rotations can still catch up. If the old key is lost or stolen, enrol the devices again. |
| MSI Package Integrity | SHA-256 (`crypto/sha256`) | The agent downloads the package to its own folder, which only the system and administrators can use, and checks its digest before it runs `msiexec.exe`. |
| Audit log chain | SHA-256 | Each entry includes the hash of the one before it, so an edit, deletion or insertion breaks everything after it. See [the audit log](#the-audit-log). |
| Secrets in the database | AES-256-GCM | Encrypts the Auto-Heal signing key, webhook addresses and ticketing credentials with a key derived from `NUMBAT_SESSION_SECRET`, so a stolen database or backup does not give them away. The API never returns them. |
| Audit log seals | HMAC-SHA256 | Signs the newest entry every 15 minutes with a key derived from `NUMBAT_SESSION_SECRET`, which is not in the database. |
| Alert Webhook Signing | HMAC-SHA256 (`X-Numbat-Signature-256`) | Authenticates outbound Microsoft Teams Adaptive Card and generic webhook notifications. |
| Approvals | AES-256-GCM as a seal | Ties each approval to the endpoint, the command, the package and the approver, with a key derived from `NUMBAT_SESSION_SECRET`, which is not in the database. |
| Agents and evidence packs | SHA-256 | `SHA256SUMS.txt` and `X-Numbat-SHA256` pin the agents under `/downloads/`. `MANIFEST.sha256` lists the checksum of every file in an evidence pack. |
| Sessions | HMAC-SHA256 | Signs `HttpOnly`, `SameSite=Lax` cookies with a secret that is not in the database. Each session is also recorded, so signing out, being signed out by an admin, 8 hours, or an hour without use ends it on the server. |
| API tokens | SHA-256 at rest | Let collectors and pipelines use the API. They expire, can be revoked, and can only be a collector, viewer or analyst. Changing endpoints or approving changes always needs a person. |
| Entra ID OIDC SSO | RS256 JWKS + PKCE S256 | Verifies Microsoft Entra ID v2.0 `id_token` signatures against Entra's JWKS keys and validates `iss`, `aud`, `tid`, `exp`, `nbf` and `nonce`. A sign-in only completes in the browser that started it. |
| Enrolment & Agent Tokens | SHA-256 at rest | Only SHA-256 hashes of enrolment and agent bearer tokens are stored in SQLite. Plaintext enrolment tokens are displayed once on creation and can be revoked immediately via `POST /api/v1/intune/tokens/{id}/revoke`. |

## The audit log

Numbat checks the whole log at startup, every 15 minutes and whenever you ask. It raises a critical alert if anything is wrong.

What each layer catches:

| Someone with | Tries to | Caught by |
| --- | --- | --- |
| The database | Change, insert or delete some entries | The chain |
| The database | Rewrite the whole log, or cut entries off the end | The seals |
| The database, while Numbat is running | Remove recent entries that are not sealed yet | Numbat remembers the last entry it wrote, and records `audit.log.altered` |
| The database and the session secret | Rewrite and reseal the log | Only a copy kept elsewhere |

For the last case, keep a copy outside the server. Each seal is written to the server's own log as `audit log sealed: entry=... hash=...`, so sending that log to Azure Monitor or your SIEM is enough to prove a later rewrite. Exports in CSV, JSONL and Microsoft Sentinel's CEF always contain every matching entry.

If you [change `NUMBAT_SESSION_SECRET`](configuration.md), seals made with the old one can be checked for as long as you keep it in `NUMBAT_SESSION_SECRET_PREVIOUS`.

To check an entry yourself, take the JSONL export and compute the SHA-256 of the text `numbat-audit-v2` followed by these fields in order: `prev_hash`, `seq`, `id`, `timestamp`, `actor_id`, `actor_email`, `actor_role`, `action`, `resource_type`, `resource_id`, `outcome`, `ip_address`, `details_json`. Write each one as its length in bytes (8 bytes, big-endian), then the text. The result is `entry_hash`.

## RBAC Permission Matrix

- **viewer**: Read-only access to dashboards, endpoints, vulnerabilities, scans, M365 posture, and report exports. Suitable for external auditors and board delegates.
- **collector**: Uploads scan results, and nothing else. Only for API tokens.
- **analyst**: Viewer permissions plus CVE feed evaluation, external/LAN/OWASP scanning, Auto-Heal Dry-Run planning, and audit log viewing.
- **operator**: Analyst permissions plus device ring/opt-in management, requesting live Auto-Heal jobs, promoting approved rings, M365 sync, and Intune packaging. Cannot approve Auto-Heal jobs.
- **approver**: Dedicated four-eyes governance role permitted to approve or reject pending Auto-Heal jobs, let an urgent one go to the next ring before it is proven, and view audit logs, without modifying settings or running rollouts.
- **admin**: Full tenancy administration including maintenance windows, PSA webhook configuration, RBAC settings, and approvals, all recorded in the hash-chained audit ledger. Admins cannot approve their own requests unless the deployment sets `NUMBAT_ALLOW_SELF_APPROVAL=true`. Each self-approval then needs a written reason and is flagged on the job and its evidence certificate.

## Threat Model Mitigations

- **Compromised or Cloned Endpoint**: An agent can only report on tasks that were signed for and collected by that same device, using a fixed list of result statuses. Refused reports are written to the audit ledger.
- **False Success**: A "succeeded" report is treated as a claim. Numbat marks a fix as verified only when the endpoint's next inventory shows the change. Fixes that never show up count as failures towards the ring's halt threshold.

- **Somebody can write to the database, but does not have `NUMBAT_SESSION_SECRET`**: They cannot get anything onto an endpoint that nobody approved. When somebody approves a fix, Numbat seals what they approved, for each endpoint, with a key derived from the secret. Before it signs a task, it checks that seal, and that the approval is not older than 30 days. A fix that was added or changed in the database is stopped, recorded, and raises the alert `heal.approval_invalid`. If a request changes while an approver is reading it, their approval does not count, and they see the new one. Changes to old audit entries break the hash chain. They can still delete data, ask for something in another name, or run an approved fix again on the same endpoints for 30 days, even if somebody has stopped it.
- **Somebody loses their role in Entra ID while they are signed in**: Entra ID only says which role somebody has when they sign in. To approve or run a fix, enrol endpoints or change how they are treated, accept a risk, vouch for a control or change a setting, a sign-in must not be older than an hour (`NUMBAT_CONFIRM_MINUTES`). If it is, Numbat checks with Entra ID again. If they have no role any more, all of their sessions end. Stopping a rollout, ending a session and revoking a token never need this, so they work when Entra ID does not. Until their session ends, after 8 hours at most, they can still see what they could before. An admin can end it at once under **Settings**.
- **Somebody asks for one thing and has another one approved**: The approver always sees the command, and for a package the site that it comes from. The command is part of the signed task. The agent works it out again from the other parts, and does nothing if they differ.
- **Supply-Chain / Arbitrary Remote Code Execution via Agent**: `numbat-agent` rejects arbitrary commands and only executes validated Winget package IDs, SHA-256-pinned HTTPS MSIs, or fixed compiled-in benchmark hardening fixes.
- **Fleet-Wide Outage from Bad Patch**: Staged Canary -> Pilot -> Broad ring rollouts with automatic failure-threshold halting (default 25%) isolate faults before reaching broad production endpoints.
- **Spreadsheet Formula Injection & Script Injection**: Every CSV export (Vulnerabilities, Compliance frameworks, Audit Ledger, Attack Path Work Items, and Ranked Choke Points) neutralises leading `=`, `+`, `-`, `@`, `\t`, and `\r` formula triggers. All generated Intune PowerShell and shell scripts strictly sanitise tenant parameters, enforce TLS 1.2+, and forbid `Invoke-Expression`, `DownloadString`, or certificate bypass flags.
- **Kubernetes & Container Egress Isolation**: Production Kubernetes manifests ship one restrictive `NetworkPolicy` (`numbat-server`), which only lets your ingress controller connect, `automountServiceAccountToken: false`, `RuntimeDefault` seccomp profiles, non-root UID `65532`, read-only root filesystems, and automated deployment invariant tests (`TestSovereignDeploymentSecurityInvariants`).
