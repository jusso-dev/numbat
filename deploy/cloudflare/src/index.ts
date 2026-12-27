import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";

export const STATE_HOST = "numbat-state.internal";
export const STATE_URL = `http://${STATE_HOST}/db`;
export const STATE_PATH = "/db";
export const STATE_OBJECT_KEY = "numbat.db";
export const PRIMARY_DO_NAME = "primary";
export const CONTAINER_PORT = 8480;

const EPOCH_STORAGE_KEY = "state_epoch";
const DEFAULT_SLEEP_MS = 30 * 60 * 1000;
const MIN_SLEEP_MS = 5 * 60 * 1000;
const MAX_SLEEP_MS = 6 * 60 * 60 * 1000;
const HEALTH_POLL_ATTEMPTS = 60;
const HEALTH_POLL_INITIAL_MS = 150;
const HEALTH_POLL_MAX_MS = 1000;

const HEX_SHA256_RE = /^[0-9a-f]{64}$/i;
const POSITIVE_INT_RE = /^[0-9]+$/;

const VALID_INSTANCE_TYPES = new Set([
  "lite",
  "basic",
  "standard-1",
  "standard-2",
  "standard-3",
  "standard-4",
] as const);

type NamedInstanceType =
  | "lite"
  | "basic"
  | "standard-1"
  | "standard-2"
  | "standard-3"
  | "standard-4";

const VALID_LOCATION_HINTS = new Set<DurableObjectLocationHint>([
  "wnam",
  "enam",
  "sam",
  "weur",
  "eeur",
  "apac",
  "apac-ne",
  "apac-se",
  "oc",
  "afr",
  "me",
]);

const PASSTHROUGH_ENV_KEYS = [
  "NUMBAT_ORGANISATION_NAME",
  "NUMBAT_TIMEZONE",
  "NUMBAT_DEPLOYMENT_REGION",
  "NUMBAT_ENTRA_TENANT_ID",
  "NUMBAT_ENTRA_CLIENT_ID",
  "NUMBAT_ENTRA_REDIRECT_URI",
  "NUMBAT_ENTRA_GROUP_ROLE_MAP",
  "NUMBAT_GRAPH_TENANT_ID",
  "NUMBAT_GRAPH_CLIENT_ID",
  "NUMBAT_AZURE",
  "NUMBAT_AZURE_DEVOPS_ORG",
  "NUMBAT_ATLASSIAN_SITE",
  "NUMBAT_ONLINE_FEEDS",
  "NUMBAT_SESSION_SECRET",
  "NUMBAT_ENTRA_CLIENT_SECRET",
  "NUMBAT_GRAPH_CLIENT_SECRET",
  "NUMBAT_ALERT_HMAC_SECRET",
  "NUMBAT_NVD_API_KEY",
] as const;

export interface Env {
  NUMBAT_STATE: R2Bucket;
  NUMBAT_DEMO_MODE?: string;
  NUMBAT_COOKIE_SECURE?: string;
  NUMBAT_PROXY_COUNT?: string;
  NUMBAT_ORGANISATION_NAME?: string;
  NUMBAT_TIMEZONE?: string;
  NUMBAT_DEPLOYMENT_REGION?: string;
  NUMBAT_ENTRA_TENANT_ID?: string;
  NUMBAT_ENTRA_CLIENT_ID?: string;
  NUMBAT_ENTRA_REDIRECT_URI?: string;
  NUMBAT_ENTRA_GROUP_ROLE_MAP?: string;
  NUMBAT_GRAPH_TENANT_ID?: string;
  NUMBAT_GRAPH_CLIENT_ID?: string;
  NUMBAT_AZURE?: string;
  NUMBAT_AZURE_DEVOPS_ORG?: string;
  NUMBAT_ATLASSIAN_SITE?: string;
  NUMBAT_ONLINE_FEEDS?: string;
  NUMBAT_CONTAINER_INSTANCE?: string;
  NUMBAT_CONTAINER_SLEEP_MS?: string;
  NUMBAT_DO_LOCATION_HINT?: string;
  NUMBAT_SESSION_SECRET?: string;
  NUMBAT_ENTRA_CLIENT_SECRET?: string;
  NUMBAT_GRAPH_CLIENT_SECRET?: string;
  NUMBAT_ALERT_HMAC_SECRET?: string;
  NUMBAT_NVD_API_KEY?: string;
}

export interface StateGatewayProps {
  bootToken: string;
  epoch: number;
  instanceName?: string;
}

declare global {
  namespace Cloudflare {
    interface GlobalProps {
      mainModule: typeof import("./index.ts");
      durableNamespaces: "NumbatServer";
    }
  }
}

function bytesToHex(bytes: Uint8Array | ArrayBuffer): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (let i = 0; i < view.length; i++) {
    out += view[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function generateBootToken(): string {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function parseSleepMs(raw?: string): number {
  if (!raw || raw.trim() === "") {
    return DEFAULT_SLEEP_MS;
  }
  const parsed = Number(raw.trim());
  if (!Number.isFinite(parsed)) {
    return DEFAULT_SLEEP_MS;
  }
  const rounded = Math.trunc(parsed);
  if (rounded < MIN_SLEEP_MS) {
    return MIN_SLEEP_MS;
  }
  if (rounded > MAX_SLEEP_MS) {
    return MAX_SLEEP_MS;
  }
  return rounded;
}

export function parseInstanceType(raw?: string): NamedInstanceType {
  const trimmed = raw?.trim();
  if (trimmed && VALID_INSTANCE_TYPES.has(trimmed as NamedInstanceType)) {
    return trimmed as NamedInstanceType;
  }
  return "standard-1";
}

export function parseLocationHint(raw?: string): DurableObjectLocationHint | undefined {
  const trimmed = raw?.trim().toLowerCase();
  if (trimmed && VALID_LOCATION_HINTS.has(trimmed as DurableObjectLocationHint)) {
    return trimmed as DurableObjectLocationHint;
  }
  return undefined;
}

function parseBearerToken(header: string | null): string | null {
  if (!header) {
    return null;
  }
  const space = header.indexOf(" ");
  if (space <= 0) {
    return null;
  }
  const scheme = header.slice(0, space);
  if (scheme.toLowerCase() !== "bearer") {
    return null;
  }
  const token = header.slice(space + 1).trim();
  return token.length > 0 ? token : null;
}

/**
 * Compares two secrets in constant time without leaking token length by
 * hashing both UTF-8 inputs with SHA-256 and comparing the fixed 32-byte digests.
 */
export async function constantTimeTokenEqual(expected: string, actual: string): Promise<boolean> {
  if (!expected || !actual) {
    return false;
  }
  const encoder = new TextEncoder();
  const [expectedDigest, actualDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
    crypto.subtle.digest("SHA-256", encoder.encode(actual)),
  ]);
  const a = new Uint8Array(expectedDigest);
  const b = new Uint8Array(actualDigest);
  const subtleWithTimingSafe = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (left: ArrayBufferView, right: ArrayBufferView) => boolean;
  };
  if (typeof subtleWithTimingSafe.timingSafeEqual === "function") {
    return subtleWithTimingSafe.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function sanitiseClientIP(raw: string | null): string | null {
  if (!raw) {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes(",") || /[\r\n\0]/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

function sanitiseSyncReason(raw: string | null): "periodic" | "shutdown" {
  const value = raw?.trim().toLowerCase();
  if (value === "shutdown") {
    return "shutdown";
  }
  return "periodic";
}

function parseContentLength(header: string | null): number | null {
  if (!header) {
    return null;
  }
  const trimmed = header.trim();
  if (!POSITIVE_INT_RE.test(trimmed)) {
    return null;
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value <= 0) {
    return null;
  }
  return value;
}

function buildForwardedRequest(targetUrl: string, request: Request, headers: Headers): Request {
  const hasBody = request.method !== "GET" && request.method !== "HEAD" && request.body !== null;
  if (!hasBody) {
    return new Request(targetUrl, {
      method: request.method,
      headers,
      redirect: "manual",
    });
  }
  const init: RequestInit & { duplex: "half" } = {
    method: request.method,
    headers,
    body: request.body,
    redirect: "manual",
    duplex: "half",
  };
  return new Request(targetUrl, init);
}

function buildPrimaryStub(
  env: Env,
  ctx: { exports: Cloudflare.Exports },
): DurableObjectStub<NumbatServer> {
  const locationHint = parseLocationHint(env.NUMBAT_DO_LOCATION_HINT);
  return ctx.exports.NumbatServer.getByName(
    PRIMARY_DO_NAME,
    locationHint ? { locationHint } : undefined,
  );
}

function buildContainerEnv(env: Env, bootToken: string, epoch: number): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of PASSTHROUGH_ENV_KEYS) {
    const val = env[key];
    if (typeof val === "string" && val.length > 0) {
      out[key] = val;
    }
  }
  // Security invariants and state-sync bindings are always enforced here so
  // deployment env values cannot accidentally downgrade them.
  out.NUMBAT_DEMO_MODE = "false";
  out.NUMBAT_COOKIE_SECURE = "true";
  out.NUMBAT_PROXY_COUNT = "1";
  out.NUMBAT_ADDR = `:${CONTAINER_PORT}`;
  out.NUMBAT_DB_PATH = "/data/numbat.db";
  out.NUMBAT_WEB_DIR = "/app/web/dist";
  out.NUMBAT_DOWNLOADS_DIR = "/app/downloads";
  out.NUMBAT_STATE_URL = STATE_URL;
  out.NUMBAT_STATE_TOKEN = bootToken;
  out.NUMBAT_STATE_EPOCH = String(epoch);
  return out;
}

async function waitForHealth(container: Container): Promise<void> {
  const port = container.getTcpPort(CONTAINER_PORT);
  let delayMs = HEALTH_POLL_INITIAL_MS;
  let lastStatus = 0;

  for (let attempt = 0; attempt < HEALTH_POLL_ATTEMPTS; attempt++) {
    try {
      const resp = await port.fetch(new Request("http://container/api/v1/health"));
      lastStatus = resp.status;
      await resp.body?.cancel();
      if (resp.ok) {
        return;
      }
    } catch {
      lastStatus = 0;
    }
    if (attempt < HEALTH_POLL_ATTEMPTS - 1) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
      delayMs = Math.min(Math.trunc(delayMs * 1.5), HEALTH_POLL_MAX_MS);
    }
  }

  throw new Error(
    `Numbat container failed health check on /api/v1/health (last status ${lastStatus})`,
  );
}

/**
 * Internal egress gateway bound to the container's outbound HTTP calls for
 * `numbat-state.internal`. Authenticates each boot with a random bearer token,
 * fences writes by monotonic epoch, and streams SQLite snapshots directly to
 * and from R2 without buffering the database in Worker memory.
 */
export class StateGateway extends WorkerEntrypoint<Env, StateGatewayProps> {
  async fetch(request: Request): Promise<Response> {
    const providedToken = parseBearerToken(request.headers.get("Authorization"));
    const expectedToken = this.ctx.props?.bootToken ?? "";
    if (!providedToken || !(await constantTimeTokenEqual(expectedToken, providedToken))) {
      return new Response("Unauthorised\n", { status: 401 });
    }

    const url = new URL(request.url);
    if (url.pathname !== STATE_PATH) {
      return new Response("Not Found\n", { status: 404 });
    }

    if (request.method === "GET") {
      return this.handleGet();
    }
    if (request.method === "PUT") {
      return this.handlePut(request);
    }
    return new Response("Method Not Allowed\n", {
      status: 405,
      headers: { Allow: "GET, PUT" },
    });
  }

  private async handleGet(): Promise<Response> {
    const obj = await this.env.NUMBAT_STATE.get(STATE_OBJECT_KEY);
    if (!obj) {
      return new Response("Not Found\n", { status: 404 });
    }

    const headers = new Headers();
    headers.set("Content-Type", "application/octet-stream");
    if (typeof obj.size === "number" && Number.isFinite(obj.size)) {
      headers.set("Content-Length", String(obj.size));
    }

    const metaSha = obj.customMetadata?.sha256?.trim().toLowerCase();
    if (metaSha && HEX_SHA256_RE.test(metaSha)) {
      headers.set("X-Numbat-Sha256", metaSha);
    } else if (obj.checksums?.sha256) {
      headers.set("X-Numbat-Sha256", bytesToHex(obj.checksums.sha256));
    }

    return new Response(obj.body, { status: 200, headers });
  }

  private async handlePut(request: Request): Promise<Response> {
    const contentLength = parseContentLength(request.headers.get("Content-Length"));
    if (contentLength === null) {
      return new Response("Content-Length must be a positive integer\n", { status: 400 });
    }

    const shaHeader = request.headers.get("X-Numbat-Sha256")?.trim().toLowerCase() ?? "";
    if (!HEX_SHA256_RE.test(shaHeader)) {
      return new Response("X-Numbat-Sha256 must be a 64-character hex digest\n", { status: 400 });
    }

    if (!request.body) {
      return new Response("Request body is required\n", { status: 400 });
    }

    const propsEpoch = this.ctx.props?.epoch;
    const epochHeader = request.headers.get("X-Numbat-Epoch")?.trim() ?? "";
    if (
      typeof propsEpoch !== "number" ||
      !Number.isInteger(propsEpoch) ||
      propsEpoch <= 0 ||
      epochHeader !== String(propsEpoch)
    ) {
      return new Response("Stale or mismatched epoch\n", { status: 409 });
    }

    const instanceName = this.ctx.props?.instanceName || PRIMARY_DO_NAME;
    const stub = this.ctx.exports.NumbatServer.getByName(instanceName);
    const activeEpoch = await stub.getActiveEpoch();
    if (activeEpoch !== propsEpoch) {
      return new Response("Stale epoch\n", { status: 409 });
    }

    const reason = sanitiseSyncReason(request.headers.get("X-Numbat-Sync-Reason"));
    await this.env.NUMBAT_STATE.put(STATE_OBJECT_KEY, request.body, {
      sha256: shaHeader,
      httpMetadata: {
        contentType: "application/octet-stream",
      },
      customMetadata: {
        epoch: String(propsEpoch),
        syncedAt: new Date().toISOString(),
        reason,
      },
    });

    return new Response(null, { status: 204 });
  }
}

/**
 * Singleton Durable Object managing the Numbat container lifecycle,
 * monotonic state-sync epochs, and trusted proxy header forwarding.
 */
export class NumbatServer extends DurableObject<Env> {
  async getActiveEpoch(): Promise<number> {
    const stored = await this.ctx.storage.get<number>(EPOCH_STORAGE_KEY);
    return typeof stored === "number" && Number.isInteger(stored) ? stored : 0;
  }

  private getContainer(): Container {
    if (!this.ctx.container) {
      throw new Error("Container binding is unavailable on this Durable Object");
    }
    return this.ctx.container;
  }

  private async ensureRunning(): Promise<Container> {
    return this.ctx.blockConcurrencyWhile(async () => {
      const container = this.getContainer();
      if (container.running) {
        return container;
      }

      const previous = (await this.ctx.storage.get<number>(EPOCH_STORAGE_KEY)) ?? 0;
      const epoch = previous + 1;
      await this.ctx.storage.put(EPOCH_STORAGE_KEY, epoch);

      const bootToken = generateBootToken();
      const gateway = this.ctx.exports.StateGateway({
        props: {
          bootToken,
          epoch,
          instanceName: PRIMARY_DO_NAME,
        },
      });

      // Register the outbound HTTP intercept before starting the container so
      // numbat-server's boot-time GET /db always reaches StateGateway.
      await container.interceptOutboundHttp(STATE_HOST, gateway);

      const image = container.images.numbat;
      if (!image) {
        throw new Error("Container image 'numbat' is not configured");
      }

      container.start({
        image,
        instance: parseInstanceType(this.env.NUMBAT_CONTAINER_INSTANCE),
        env: buildContainerEnv(this.env, bootToken, epoch),
        enableInternet: true,
      });

      await container.setInactivityTimeout(parseSleepMs(this.env.NUMBAT_CONTAINER_SLEEP_MS));
      await waitForHealth(container);
      return container;
    });
  }

  async fetch(request: Request): Promise<Response> {
    const container = await this.ensureRunning();
    await container.setInactivityTimeout(parseSleepMs(this.env.NUMBAT_CONTAINER_SLEEP_MS));

    const url = new URL(request.url);
    const headers = new Headers(request.headers);
    const trustedClientIP = sanitiseClientIP(headers.get("X-Numbat-Client-IP"));

    headers.delete("X-Numbat-Client-IP");
    headers.delete("X-Forwarded-For");
    headers.delete("X-Forwarded-Proto");
    headers.delete("X-Forwarded-Host");

    if (trustedClientIP) {
      headers.set("X-Forwarded-For", trustedClientIP);
    }
    headers.set("X-Forwarded-Proto", "https");
    headers.set("X-Forwarded-Host", url.host);

    const forwarded = buildForwardedRequest(
      `http://container${url.pathname}${url.search}`,
      request,
      headers,
    );

    return container.getTcpPort(CONTAINER_PORT).fetch(forwarded);
  }

  async wakeForSchedule(): Promise<{ ok: boolean; status: number }> {
    const container = await this.ensureRunning();
    await container.setInactivityTimeout(parseSleepMs(this.env.NUMBAT_CONTAINER_SLEEP_MS));
    const resp = await container.getTcpPort(CONTAINER_PORT).fetch(
      new Request("http://container/api/v1/health"),
    );
    await resp.body?.cancel();
    return { ok: resp.ok, status: resp.status };
  }
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const stub = buildPrimaryStub(env, ctx);
    const headers = new Headers(request.headers);
    const connectingIP = sanitiseClientIP(headers.get("CF-Connecting-IP"));

    // Always strip any caller-supplied X-Numbat-Client-IP before populating it
    // from Cloudflare's edge-authenticated CF-Connecting-IP header.
    headers.delete("X-Numbat-Client-IP");
    if (connectingIP) {
      headers.set("X-Numbat-Client-IP", connectingIP);
    }

    const sanitized = buildForwardedRequest(request.url, request, headers);

    return stub.fetch(sanitized);
  },

  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    const stub = buildPrimaryStub(env, ctx);
    ctx.waitUntil(stub.wakeForSchedule());
  },
} satisfies ExportedHandler<Env>;
