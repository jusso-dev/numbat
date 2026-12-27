![The Numbat console: what needs attention first, how protected the endpoints are, and which fixes break the most attack paths](docs/images/numbat-hero.png)

# Numbat

Numbat finds what is vulnerable across your Windows, macOS and Linux endpoints, shows how an attacker could use it, and fixes what you approve. It runs entirely inside your own environment.

Built for organisations that run on Microsoft, and for Australian government.

## What it does

- **Vulnerability management.** Matches installed software and operating system builds against data from Microsoft, NVD, CISA and FIRST. Findings are ranked by real risk and tracked against Essential Eight deadlines.
- **Attack paths.** Shows how weaknesses chain together from an entry point to something that matters, and which single fix breaks the most paths.
- **Auto-Heal.** Updates applications with Winget and applies Windows hardening, in rings, with approval.
- **Attack surface scanning.** Checks your public services, internal networks and web applications.
- **Cloud settings.** Finds what is set up wrong in Azure: open networks, unprotected public interfaces, Application Gateway WAF and TLS gaps, Front Door WAF policies, Azure Firewall Threat Intelligence, API Management public access and legacy TLS, Recovery Services and Backup vault soft delete and immutability, public storage, disks, databases, registries, AI services, AI Search, Azure Bot services, Machine Learning workspaces, Data Factories, Synapse workspaces, Databricks workspaces, Data Explorer clusters, Purview accounts, Azure Maps accounts, SignalR, Web PubSub, Communication Services and Relay services, Batch accounts, Virtual Desktop host pools and workspaces, Log Analytics workspaces, Application Insights components, Managed Grafana workspaces, IoT hubs, App Configuration stores, messaging namespaces, Event Grid topics, domains and namespaces, and Automation accounts, cross-tenant storage replication, storage accounts defaulting to shared keys, virtual machine and scale set encryption and Trusted Launch gaps, PostgreSQL and Synapse password sign-in, Cosmos DB metadata write lock, open AKS API servers and missing network or Azure Policy add-ons, Container Apps allowing plain HTTP, Container Apps environments allowing public network access, Static Web Apps allowing public network access, web app remote debugging, older TLS (including Cosmos DB, Redis Enterprise and web app SCM endpoints) and unencrypted Redis ports, legacy key vault access and Managed HSM purge/network gaps, too many owners, and Defender plans (including Resource Manager, CloudPosture and virtual machine scale sets) that are off. Does the same for Azure DevOps: public projects, code that nobody reviews, stale pull request approvals, unresolved comment merges, missing build validation, public status badges, classic pipeline creation, fork pull request comment gates, and pipelines that reach too far. Finds what strangers can see in Jira and Confluence.
- **Microsoft 365.** Reviews Conditional Access (including sign-in risk, user risk, administrator session controls and security info registration protection), MFA, Intune device compliance, disk encryption, stale check-ins and jailbroken or rooted mobile devices, administrator roles (including guest role holders), app permissions, secrets and credential lifetime policy, Entra ID tenant settings (app registration, risky app consent, tenant creation, security group creation, BitLocker key self-service, unmanaged email sign-up, legacy MSOnline PowerShell), admin consent workflow, device registration MFA, Entra join local administrator restrictions, Entra LAPS and cross-tenant B2B and inbound trust policies, SMS and Voice sign-in methods, unified policy migration, Authenticator push context and registration campaign, FIDO2/passkey enablement and Email OTP restriction, SharePoint and OneDrive sharing, external sharing domain restrictions, guest invitation account matching, idle sign-out and unmanaged device sync, Defender sensor health and alerts, Secure Score and email protection (explicit SPF, DKIM and DMARC checks).
- **Compliance.** Assesses the Essential Eight requirement by requirement, and guides an assessment against ASD Essentials, which replaces it. Has evidence for ISM, CIS, ISO 27001, NIST CSF and Cyber Essentials, plus a 20-query Defender XDR and Microsoft Sentinel hunting pack and signed evidence packs (`10-cloud-settings.csv`, `11-m365-checks.csv`). Anything not assessed is shown as not assessed.

| How an attacker could get in, and what breaks it | Fixes that stop when something goes wrong |
| --- | --- |
| ![An attack path from a phishing email to control of Microsoft 365, with the fix that breaks it](docs/images/attack-path.png) | ![A rollout that stopped itself after an endpoint failed, and another waiting for approval](docs/images/auto-heal.png) |

The pictures show the sample organisation that comes with Numbat.

## Why you can run it in your environment

- **Your data stays with you.** Numbat has no vendor cloud and sends no telemetry to anyone. It works with no internet access at all.
- **Agents only read by default.** Auto-Heal needs the endpoint to opt in and your enrolment token to allow it. There is no remote shell: agents accept a short fixed list of actions and refuse anything else.
- **Every change is approved and signed.** Someone other than the requester approves it, the server signs it, and the agent checks the signature. A fix counts as done only when the next inventory confirms it.
- **Everything is on the record.** Sign-ins, scans, approvals and results go into a hash-chained audit log that you can export to Microsoft Sentinel.
- **You can check for yourself.** The agent is a small Go program with an [open protocol](pkg/protocol). Run it with `--print-telemetry` to see exactly what it would send, before you enrol anything.
- **Everybody can use it.** Every page works with a keyboard and on a phone. Each change is checked against the rules of WCAG 2.2 A and AA that a program can check. No program finds everything, so tell us if something does not work with your screen reader.

## Try it with sample data

You need Go 1.26, Node.js 22 and pnpm.

```bash
cd web && pnpm install && pnpm build && cd ..
go run ./cmd/numbat-server --demo-mode --db ./numbat-demo.db
```

Open <http://127.0.0.1:8480> and choose a sample person to sign in as.

With Docker:

```bash
docker compose -f docker-compose.yml -f docker-compose.demo.yml up --build
```

Demo mode has no passwords. Numbat will not start in demo mode on a database that holds real devices, or alongside Entra ID or Microsoft Graph settings.

## Run it for real

1. Register an app in Entra ID and deploy the server: [Azure guide](docs/azure-container-apps.md), [Cloudflare guide](docs/cloudflare.md), or `docker compose up --build` with the [required settings](docs/configuration.md#required).
2. Choose how to keep vulnerability data current: [vulnerability data](docs/vulnerability-data.md).
3. Roll out the agent: [Intune guide](docs/intune-deployment.md).

Every setting is listed in [configuration](docs/configuration.md).

## See what the agent does

Neither command contacts a server.

```bash
go run ./cmd/numbat-agent --print-telemetry
go run ./cmd/numbat-agent --check-attack-surface --json=false
```

## Scan an internal network

Run the collector somewhere that can reach the network:

```bash
go run ./cmd/numbat-scanner --type lan --target 10.42.10.0/24 --collector-name cbr-lan-01
```

It lists what each machine offers to the others, and asks well-known services one harmless question, such as whether Redis answers without a password. It never tries a password, and changes nothing.

To send the results to Numbat, create an API token with the collector role and add `--server https://<your address>` with the token in `NUMBAT_API_TOKEN`.

The same tool can fail a build pipeline on new attack paths. See `numbat-scanner --help`.

## Documentation

- [Architecture and trust](docs/architecture-and-trust.md)
- [Security and cryptography](docs/security-and-cryptography.md)
- [Configuration](docs/configuration.md)
- [Vulnerability data](docs/vulnerability-data.md)
- [Cloud settings](docs/cloud-settings.md)
- [Compliance](docs/compliance.md)
- [Deploying to Azure](docs/azure-container-apps.md)
- [Deploying to Cloudflare](docs/cloudflare.md)
- [Deploying the agent with Intune](docs/intune-deployment.md)
- [Operations and recovery](docs/operations-and-monitoring.md)

## Development

`./deploy/scripts/verify.sh` runs every check: Go vet and race tests, agent builds for each platform, frontend tests, and browser tests against a live server.
