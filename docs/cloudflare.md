# Deploying to Cloudflare

There are two ways to run Numbat with Cloudflare. Choose based on your data residency requirements, recovery point objective, and whether Numbat needs direct access to private corporate networks.

| | Cloudflare Containers + R2 | Cloudflare Tunnel + Docker Compose |
| --- | --- | --- |
| Best for | Low-ops internet-facing deployments without managing a VM | Organisations with strict residency, zero-RPO SQLite durability, or internal LAN scanning |
| Database storage | Ephemeral container disk synced as atomic SHA-256-verified snapshots to Cloudflare R2 (`numbat.db`) via a fenced Worker gateway (`StateGateway`) | Persistent local Docker volume (`numbat_data:/data`) with SQLite WAL and `synchronous = FULL` |
| RPO on graceful stop | Near zero (final shutdown snapshot flushed to R2 before exit) | Zero (every committed transaction is fsynced locally) |
| RPO on hard crash | Up to `NUMBAT_STATE_SYNC_INTERVAL` (default 30 seconds) of recent writes since the last successful upload | Zero for committed SQLite transactions |
| LAN scanning | Not directly possible from Cloudflare's network. Run `numbat-scanner` on an internal host and upload results over HTTPS | Supported directly by enabling the `collector` profile alongside `numbat-server` |
| Data residency / Oceania | `locationHint: "oc"` on the R2 bucket and Durable Object is a best-effort placement hint, not a hard Australian residency guarantee. R2 does not offer an Australia-only jurisdiction | Full control: host Docker on your own Australian server or cloud VM |
| Cost and plan | Requires a Workers Paid plan (usage-based Container compute, Durable Object SQLite storage, and R2 storage/operations) | Free Tunnel and Cloudflare Access (Zero Trust free tier covers up to 50 users), plus your own host |
| Template | [`deploy/cloudflare`](../deploy/cloudflare) | [`docker-compose.cloudflare.yml`](../docker-compose.cloudflare.yml) |

> If your policy mandates strict Australian data residency (for example IRAP-assessed hosting in Sydney or Melbourne) or requires zero data loss on sudden power failure, run **Cloudflare Tunnel + Docker Compose** on Australian infrastructure or deploy to [Azure](azure-container-apps.md).

## Option 1: Cloudflare Containers + R2

### How state sync works

`deploy/cloudflare/src/index.ts` runs a singleton Durable Object (`NumbatServer`) attached to a native Cloudflare Container (`schedulingPolicy: "durable-object"`):

1. On each cold start, `NumbatServer` increments a monotonic `epoch` in Durable Object SQLite storage and generates a random 32-byte per-boot bearer token (`NUMBAT_STATE_TOKEN`).
2. Before starting the container, it calls `container.interceptOutboundHttp("numbat-state.internal", gateway)` to route `http://numbat-state.internal/db` directly to the `StateGateway` `WorkerEntrypoint`.
3. `numbat-server` downloads the existing snapshot from R2 before opening `/data/numbat.db`, verifies its SHA-256 digest and SQLite `PRAGMA integrity_check(1)`, and refuses to boot if R2 returns an error other than `404`.
4. While running, `numbat-server` streams periodic atomic `VACUUM INTO` snapshots (every `NUMBAT_STATE_SYNC_INTERVAL`, default `30s`) and a final snapshot on `SIGTERM` directly through `StateGateway` into R2 without buffering the database in Worker memory.
5. `StateGateway` rejects any `PUT /db` whose `X-Numbat-Epoch` does not match both the gateway boot props and `NumbatServer.getActiveEpoch()` with `409 Conflict`, preventing a stale container from overwriting newer state.
6. A cron trigger (`*/15 * * * *`) calls `wakeForSchedule()` so Numbat's 15-minute scheduler still runs cloud, Microsoft 365, feed, and audit-log sealing tasks when the console is idle.

The Worker also strips any caller-supplied `X-Numbat-Client-IP` and `X-Forwarded-For` headers, populates `X-Forwarded-For` solely from Cloudflare's edge-authenticated `CF-Connecting-IP`, and enforces `NUMBAT_DEMO_MODE=false`, `NUMBAT_COOKIE_SECURE=true`, and `NUMBAT_PROXY_COUNT=1` so environment settings cannot accidentally downgrade them. With `NUMBAT_PROXY_COUNT=1`, `numbat-server` also validates `X-Forwarded-Host` from the rightmost hop before origin checks.

### Prerequisites

- Node.js 22.19 or newer and pnpm 10
- Docker (needed locally for building/pushing the container image)
- A Cloudflare Workers Paid account with R2 enabled
- A Microsoft Entra ID app registration (see [Register an app in Entra ID](azure-container-apps.md#1-register-an-app-in-entra-id))

### Step 1: Install dependencies and verify locally

```bash
cd deploy/cloudflare
pnpm install
pnpm typecheck
pnpm test
```

Always prefer the local `cf` binary installed in `deploy/cloudflare/node_modules/.bin/cf` (run via `pnpm exec cf ...`), because older global `cf` builds may lack current `cloudflare.config.ts` or `r2 buckets` commands.

### Step 2: Create the R2 bucket

```bash
pnpm exec cf r2 buckets create --name numbat-state --location-hint oc
```

**Important note on R2 versioning and backups.** Cloudflare R2 does not natively provide S3-style object versioning for overwritten keys. Because `StateGateway` updates the single `numbat.db` key on each sync:

- Do **not** apply an R2 bucket lock rule directly to `numbat.db`, or normal state sync uploads will be blocked from overwriting it.
- Keep an out-of-band backup of `numbat.db` in a separate bucket (for example via R2 Event Notifications triggering a backup Worker, or a scheduled S3-API/`rclone` copy into a dated key prefix protected by retention locks or lifecycle rules).
- Remember that restoring any R2 snapshot requires the exact same `NUMBAT_SESSION_SECRET` that sealed it.

### Step 3: Configure non-secret settings and secrets

1. Edit `deploy/cloudflare/cloudflare.config.ts` and fill in your non-secret settings:
   - `NUMBAT_ORGANISATION_NAME`
   - `NUMBAT_TIMEZONE` (default `Australia/Sydney`)
   - `NUMBAT_DEPLOYMENT_REGION` (default `oc`)
   - `NUMBAT_ENTRA_TENANT_ID`, `NUMBAT_ENTRA_CLIENT_ID`, `NUMBAT_ENTRA_REDIRECT_URI`, `NUMBAT_ENTRA_GROUP_ROLE_MAP`
   - Optional Microsoft 365 / Azure / DevOps / Atlassian / feed settings (`NUMBAT_GRAPH_TENANT_ID`, `NUMBAT_GRAPH_CLIENT_ID`, `NUMBAT_AZURE`, `NUMBAT_AZURE_DEVOPS_ORG`, `NUMBAT_ATLASSIAN_SITE`, `NUMBAT_ONLINE_FEEDS`)
   - Container tuning (`NUMBAT_CONTAINER_INSTANCE`, default `standard-1`; `NUMBAT_CONTAINER_SLEEP_MS`, default `1800000` / 30 minutes, clamped to 5 minutes to 6 hours; `NUMBAT_DO_LOCATION_HINT`, default `oc`)
   - Note that `cloudflare.config.ts` configures `dockerfile: "./Dockerfile"` with `buildContext: "../.."`, so Docker builds from the repository root automatically. Keep `deploy/cloudflare/Dockerfile` stages aligned with the root `Dockerfile`.
2. Copy the example secrets file and fill in real values (never commit `.dev.vars`):

```bash
cp .dev.vars.example .dev.vars
# Generate a strong session secret and store an offline copy securely:
openssl rand -base64 48
```

### Step 4: Deploy with `cf`

```bash
pnpm exec cf deploy --secrets-file .dev.vars
```

To inspect the build without deploying, run `pnpm exec cf deploy --dry-run`. Do **not** add a `wrangler.jsonc` or `wrangler.toml` file in `deploy/cloudflare/`; `cloudflare.config.ts` is the single source of truth.

### Step 5: Configure Entra ID and Cloudflare Access

1. In your Entra ID app registration, add the Web redirect URI:
   `https://<your-numbat-domain>/api/v1/auth/oidc/callback`
2. If you attach a custom domain in `cloudflare.config.ts`, set `NUMBAT_ENTRA_REDIRECT_URI` to match it exactly.
3. If you place **Cloudflare Access** (Zero Trust) in front of the console, keep your console protected by Entra ID SSO, and create explicit **Bypass** applications (or separate route policies) for machine endpoints that do not use interactive browser cookies:
   - `/api/v1/agent/*`: endpoints authenticate with Numbat enrolment tokens and Ed25519 device credentials (note: `numbat-agent` does not send Cloudflare Access service-token headers natively).
   - `/downloads/*`: agent binaries and `SHA256SUMS.txt` downloaded by Intune and endpoint install scripts.
   - `/api/v1/health`: unauthenticated liveness probe.
4. For `numbat-scanner` uploads from internal networks or CI pipelines, either bypass the collector endpoint if protected by Numbat collector bearer tokens or add Cloudflare Access Service Token headers at your proxy.

### Step 6: Verify state sync health

Sign in as an administrator and open **Settings**, then **Health**. Look for the **Remote state** (`state-sync`) check:

- `pass`: last snapshot upload to R2 succeeded.
- `warn`: first sync has not completed yet, or a single transient upload error occurred.
- `fail`: uploads are failing repeatedly or this instance was fenced (`409 Conflict`). Check Worker and container logs immediately.

## Option 2: Cloudflare Tunnel + Docker Compose

Use this option when you want local disk durability, strict Australian hosting control, or direct internal LAN scanning.

### Step 1: Create a tunnel

1. In Cloudflare Zero Trust, go to **Networks > Tunnels** and create a remotely managed tunnel.
2. Add a public hostname (for example `numbat.example.gov.au`) pointing to the Docker internal origin:
   `http://numbat-server:8480`
3. Copy the tunnel token into your secret manager or `.env` as `CLOUDFLARE_TUNNEL_TOKEN` (never commit `.env`).
4. In `docker-compose.cloudflare.yml`, verify the pinned `cloudflare/cloudflared` image tag against the official [Docker Hub tags](https://hub.docker.com/r/cloudflare/cloudflared/tags) before deploying.

### Step 2: Configure `.env` and start the stack

Ensure `.env` contains all required settings from [Configuration](configuration.md#required), including `NUMBAT_ENTRA_REDIRECT_URI=https://<your-numbat-domain>/api/v1/auth/oidc/callback` and `CLOUDFLARE_TUNNEL_TOKEN`.

```bash
docker compose -f docker-compose.yml -f docker-compose.cloudflare.yml up --build -d
```

The overlay:

- Sets `NUMBAT_PROXY_COUNT: "1"` on `numbat-server` so audit logs and rate limits trust the caller IP forwarded by `cloudflared`.
- Keeps `127.0.0.1:8480:8480` bound only on loopback from `docker-compose.yml`, so the container is never directly exposed to the public internet.
- Runs `cloudflared` read-only with `no-new-privileges:true` and `--no-autoupdate`.

### Step 3: Cloudflare Access rules

Follow the same Cloudflare Access rules as Option 1 above: bypass `/api/v1/agent/*`, `/downloads/*`, and `/api/v1/health` if you put Zero Trust Access in front of the hostname.
