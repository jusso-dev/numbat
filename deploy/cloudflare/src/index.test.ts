import { beforeEach, describe, expect, it, vi } from "vitest";

// Mock the Workers runtime base classes so the module runs directly under Node Vitest.
vi.mock("cloudflare:workers", () => {
  class DurableObject<Env = unknown, Props = unknown> {
    protected ctx: DurableObjectState<Props>;
    protected env: Env;
    constructor(ctx: DurableObjectState<Props>, env: Env) {
      this.ctx = ctx;
      this.env = env;
    }
  }
  class WorkerEntrypoint<Env = unknown, Props = unknown> {
    protected ctx: ExecutionContext<Props>;
    protected env: Env;
    constructor(ctx: ExecutionContext<Props>, env: Env) {
      this.ctx = ctx;
      this.env = env;
    }
  }
  return { DurableObject, WorkerEntrypoint };
});

import worker, {
  CONTAINER_PORT,
  NumbatServer,
  PRIMARY_DO_NAME,
  STATE_HOST,
  STATE_OBJECT_KEY,
  STATE_URL,
  StateGateway,
  constantTimeTokenEqual,
  parseInstanceType,
  parseLocationHint,
  parseSleepMs,
  type Env,
  type StateGatewayProps,
} from "./index.ts";

function makeHex(byte: number): string {
  return byte.toString(16).padStart(2, "0").repeat(32);
}

function hexToArrayBuffer(hex: string): ArrayBuffer {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes.buffer;
}

function makeMockR2() {
  const store = new Map<
    string,
    {
      body: ReadableStream<Uint8Array> | ArrayBuffer;
      size: number;
      customMetadata?: Record<string, string>;
      checksums: { sha256?: ArrayBuffer };
    }
  >();
  const putCalls: Array<{
    key: string;
    value: unknown;
    options?: R2PutOptions;
  }> = [];

  const bucket = {
    async get(key: string) {
      const entry = store.get(key);
      if (!entry) {
        return null;
      }
      return {
        key,
        size: entry.size,
        body:
          entry.body instanceof ReadableStream
            ? entry.body
            : new Response(entry.body).body!,
        customMetadata: entry.customMetadata,
        checksums: entry.checksums,
      };
    },
    async put(key: string, value: unknown, options?: R2PutOptions) {
      putCalls.push({ key, value, options });
      return { key };
    },
  } as unknown as R2Bucket;

  return { bucket, store, putCalls };
}

function makeStateGateway(
  props: StateGatewayProps,
  bucket: R2Bucket,
  activeEpoch = props.epoch,
) {
  const getByName = vi.fn(() => ({
    getActiveEpoch: vi.fn(async () => activeEpoch),
  }));
  const ctx = {
    props,
    exports: {
      NumbatServer: { getByName },
    },
  } as unknown as ExecutionContext<StateGatewayProps>;
  const env = { NUMBAT_STATE: bucket } as Env;
  return { gateway: new StateGateway(ctx, env), getByName };
}

describe("helper parsers and token comparison", () => {
  it("clamps container inactivity sleep timeout between 5 minutes and 6 hours", () => {
    expect(parseSleepMs(undefined)).toBe(1_800_000);
    expect(parseSleepMs("")).toBe(1_800_000);
    expect(parseSleepMs("not-a-number")).toBe(1_800_000);
    expect(parseSleepMs("1000")).toBe(300_000);
    expect(parseSleepMs("99999999")).toBe(21_600_000);
    expect(parseSleepMs("3600000")).toBe(3_600_000);
  });

  it("validates container instance types and location hints", () => {
    expect(parseInstanceType("standard-2")).toBe("standard-2");
    expect(parseInstanceType("invalid")).toBe("standard-1");
    expect(parseInstanceType(undefined)).toBe("standard-1");
    expect(parseLocationHint("OC")).toBe("oc");
    expect(parseLocationHint("apac")).toBe("apac");
    expect(parseLocationHint("mars")).toBeUndefined();
    expect(parseLocationHint("")).toBeUndefined();
  });

  it("compares tokens in constant time without length errors", async () => {
    const token = makeHex(0xab);
    expect(await constantTimeTokenEqual(token, token)).toBe(true);
    expect(await constantTimeTokenEqual(token, makeHex(0xac))).toBe(false);
    expect(await constantTimeTokenEqual(token, "short")).toBe(false);
    expect(await constantTimeTokenEqual("", "")).toBe(false);
  });
});

describe("default Worker fetch and scheduled routing", () => {
  it("strips caller-supplied X-Numbat-Client-IP and populates it from CF-Connecting-IP", async () => {
    let seenRequest: Request | null = null;
    const getByName = vi.fn(() => ({
      fetch: vi.fn(async (req: Request) => {
        seenRequest = req;
        return new Response("ok", { status: 200 });
      }),
      wakeForSchedule: vi.fn(async () => ({ ok: true, status: 200 })),
    }));
    const ctx = {
      exports: { NumbatServer: { getByName } },
      waitUntil: vi.fn(),
    } as unknown as ExecutionContext;
    const env = {
      NUMBAT_STATE: makeMockR2().bucket,
      NUMBAT_DO_LOCATION_HINT: "oc",
    } as Env;

    const req = new Request("https://numbat.example.gov.au/api/v1/health?x=1", {
      method: "POST",
      headers: {
        "CF-Connecting-IP": "203.0.113.42",
        "X-Numbat-Client-IP": "198.51.100.99",
      },
      body: JSON.stringify({ hello: "world" }),
    });

    const resp = await worker.fetch(req, env, ctx);
    expect(resp.status).toBe(200);
    expect(getByName).toHaveBeenCalledWith(PRIMARY_DO_NAME, { locationHint: "oc" });
    expect(seenRequest).not.toBeNull();
    expect(seenRequest!.headers.get("X-Numbat-Client-IP")).toBe("203.0.113.42");
    expect(seenRequest!.redirect).toBe("manual");
  });

  it("removes spoofed X-Numbat-Client-IP when CF-Connecting-IP is absent or malformed", async () => {
    const seen: Array<string | null> = [];
    const getByName = vi.fn(() => ({
      fetch: vi.fn(async (req: Request) => {
        seen.push(req.headers.get("X-Numbat-Client-IP"));
        return new Response("ok");
      }),
    }));
    const ctx = {
      exports: { NumbatServer: { getByName } },
      waitUntil: vi.fn(),
    } as unknown as ExecutionContext;
    const env = {
      NUMBAT_STATE: makeMockR2().bucket,
      NUMBAT_DO_LOCATION_HINT: "unknown-region",
    } as Env;

    await worker.fetch(
      new Request("https://numbat.example.gov.au/", {
        headers: { "X-Numbat-Client-IP": "198.51.100.7" },
      }),
      env,
      ctx,
    );
    await worker.fetch(
      new Request("https://numbat.example.gov.au/", {
        headers: {
          "CF-Connecting-IP": "203.0.113.1, 198.51.100.2",
          "X-Numbat-Client-IP": "198.51.100.7",
        },
      }),
      env,
      ctx,
    );

    expect(getByName).toHaveBeenCalledWith(PRIMARY_DO_NAME, undefined);
    expect(seen).toEqual([null, null]);
  });

  it("wakes the singleton Durable Object on cron trigger", async () => {
    const wakeForSchedule = vi.fn(async () => ({ ok: true, status: 200 }));
    const getByName = vi.fn(() => ({ wakeForSchedule }));
    const waitUntil = vi.fn();
    const ctx = {
      exports: { NumbatServer: { getByName } },
      waitUntil,
    } as unknown as ExecutionContext;
    const env = {
      NUMBAT_STATE: makeMockR2().bucket,
      NUMBAT_DO_LOCATION_HINT: "oc",
    } as Env;

    await worker.scheduled({ cron: "*/15 * * * *", scheduledTime: 1, noRetry: vi.fn() }, env, ctx);
    expect(getByName).toHaveBeenCalledWith(PRIMARY_DO_NAME, { locationHint: "oc" });
    expect(wakeForSchedule).toHaveBeenCalledTimes(1);
    expect(waitUntil).toHaveBeenCalledTimes(1);
  });
});

describe("StateGateway", () => {
  const bootToken = makeHex(0x11);
  const sha = makeHex(0xaa);

  it("rejects missing, non-Bearer, and incorrect tokens with 401", async () => {
    const { bucket } = makeMockR2();
    const { gateway } = makeStateGateway({ bootToken, epoch: 1 }, bucket);

    for (const auth of [undefined, `Basic ${bootToken}`, `Bearer ${makeHex(0x22)}`]) {
      const headers = new Headers();
      if (auth) {
        headers.set("Authorization", auth);
      }
      const resp = await gateway.fetch(new Request(STATE_URL, { headers }));
      expect(resp.status).toBe(401);
      expect(await resp.text()).not.toContain(bootToken);
    }
  });

  it("returns 404 on unknown paths and 405 on unsupported methods", async () => {
    const { bucket } = makeMockR2();
    const { gateway } = makeStateGateway({ bootToken, epoch: 1 }, bucket);
    const auth = { Authorization: `Bearer ${bootToken}` };

    const notFound = await gateway.fetch(new Request(`http://${STATE_HOST}/other`, { headers: auth }));
    expect(notFound.status).toBe(404);

    const notAllowed = await gateway.fetch(
      new Request(STATE_URL, { method: "DELETE", headers: auth }),
    );
    expect(notAllowed.status).toBe(405);
    expect(notAllowed.headers.get("Allow")).toBe("GET, PUT");
  });

  it("returns 404 on GET /db when R2 object does not exist", async () => {
    const { bucket } = makeMockR2();
    const { gateway } = makeStateGateway({ bootToken, epoch: 1 }, bucket);
    const resp = await gateway.fetch(
      new Request(STATE_URL, { headers: { Authorization: `Bearer ${bootToken}` } }),
    );
    expect(resp.status).toBe(404);
  });

  it("streams GET /db with lowercase X-Numbat-Sha256 from customMetadata or checksums", async () => {
    const { bucket, store } = makeMockR2();
    const payload = new TextEncoder().encode("sqlite-header-bytes");
    store.set(STATE_OBJECT_KEY, {
      body: payload.buffer,
      size: payload.byteLength,
      customMetadata: { sha256: sha.toUpperCase() },
      checksums: {},
    });

    const { gateway } = makeStateGateway({ bootToken, epoch: 1 }, bucket);
    const resp = await gateway.fetch(
      new Request(STATE_URL, { headers: { Authorization: `Bearer ${bootToken}` } }),
    );
    expect(resp.status).toBe(200);
    expect(resp.headers.get("X-Numbat-Sha256")).toBe(sha);
    expect(resp.headers.get("Content-Length")).toBe(String(payload.byteLength));
    expect(await resp.text()).toBe("sqlite-header-bytes");

    store.set(STATE_OBJECT_KEY, {
      body: payload.buffer,
      size: payload.byteLength,
      customMetadata: {},
      checksums: { sha256: hexToArrayBuffer(sha) },
    });
    const resp2 = await gateway.fetch(
      new Request(STATE_URL, { headers: { Authorization: `Bearer ${bootToken}` } }),
    );
    expect(resp2.status).toBe(200);
    expect(resp2.headers.get("X-Numbat-Sha256")).toBe(sha);
  });

  it("validates Content-Length and X-Numbat-Sha256 on PUT /db", async () => {
    const { bucket, putCalls } = makeMockR2();
    const { gateway } = makeStateGateway({ bootToken, epoch: 3 }, bucket);
    const baseHeaders = {
      Authorization: `Bearer ${bootToken}`,
      "X-Numbat-Epoch": "3",
      "X-Numbat-Sha256": sha,
    };

    for (const length of [undefined, "0", "-5", "12abc"]) {
      const headers = new Headers(baseHeaders);
      if (length !== undefined) {
        headers.set("Content-Length", length);
      }
      const resp = await gateway.fetch(
        new Request(STATE_URL, { method: "PUT", headers, body: "data" }),
      );
      expect(resp.status).toBe(400);
    }

    const badSha = await gateway.fetch(
      new Request(STATE_URL, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${bootToken}`,
          "Content-Length": "4",
          "X-Numbat-Epoch": "3",
          "X-Numbat-Sha256": "not-hex",
        },
        body: "data",
      }),
    );
    expect(badSha.status).toBe(400);
    expect(putCalls).toHaveLength(0);
  });

  it("returns 409 when epoch mismatches props or active Durable Object epoch", async () => {
    const { bucket, putCalls } = makeMockR2();

    const mismatchProps = makeStateGateway({ bootToken, epoch: 4 }, bucket, 4);
    const resp1 = await mismatchProps.gateway.fetch(
      new Request(STATE_URL, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${bootToken}`,
          "Content-Length": "4",
          "X-Numbat-Sha256": sha,
          "X-Numbat-Epoch": "3",
        },
        body: "data",
      }),
    );
    expect(resp1.status).toBe(409);
    expect(mismatchProps.getByName).not.toHaveBeenCalled();

    const staleActive = makeStateGateway({ bootToken, epoch: 4 }, bucket, 5);
    const resp2 = await staleActive.gateway.fetch(
      new Request(STATE_URL, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${bootToken}`,
          "Content-Length": "4",
          "X-Numbat-Sha256": sha,
          "X-Numbat-Epoch": "4",
        },
        body: "data",
      }),
    );
    expect(resp2.status).toBe(409);
    expect(staleActive.getByName).toHaveBeenCalledWith(PRIMARY_DO_NAME);
    expect(putCalls).toHaveLength(0);
  });

  it("streams request.body directly into R2 without buffering and returns 204", async () => {
    const { bucket, putCalls } = makeMockR2();
    const { gateway } = makeStateGateway({ bootToken, epoch: 7 }, bucket, 7);

    const req = new Request(STATE_URL, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${bootToken}`,
        "Content-Length": "11",
        "X-Numbat-Sha256": sha.toUpperCase(),
        "X-Numbat-Epoch": "7",
        "X-Numbat-Sync-Reason": "shutdown",
      },
      body: "hello world",
    });
    const originalBody = req.body;
    const resp = await gateway.fetch(req);
    expect(resp.status).toBe(204);
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0].key).toBe(STATE_OBJECT_KEY);
    expect(putCalls[0].value).toBe(originalBody);
    expect(putCalls[0].options?.sha256).toBe(sha);
    expect(putCalls[0].options?.customMetadata?.epoch).toBe("7");
    expect(putCalls[0].options?.customMetadata?.reason).toBe("shutdown");
    expect(putCalls[0].options?.customMetadata?.syncedAt).toBeTruthy();

    const periodicReq = new Request(STATE_URL, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${bootToken}`,
        "Content-Length": "4",
        "X-Numbat-Sha256": sha,
        "X-Numbat-Epoch": "7",
        "X-Numbat-Sync-Reason": "unexpected-value",
      },
      body: "test",
    });
    expect((await gateway.fetch(periodicReq)).status).toBe(204);
    expect(putCalls[1].options?.customMetadata?.reason).toBe("periodic");
  });
});

describe("NumbatServer Durable Object lifecycle", () => {
  let events: string[];
  let storedEpoch: number | undefined;
  let running: boolean;
  let startOptions: ContainerStartupOptions | undefined;
  let lastForwarded: Request | undefined;
  let healthResponses: number[];
  let sleepTimeouts: Array<number | bigint>;
  let gatewayProps: StateGatewayProps | undefined;

  function makeDO(envOverrides: Partial<Env> = {}) {
    const mockContainer = {
      get running() {
        return running;
      },
      images: { numbat: "registry.cloudflare.com/numbat:test" },
      async interceptOutboundHttp(addr: string, _binding: Fetcher) {
        events.push(`intercept:${addr}`);
      },
      start(options?: ContainerStartupOptions) {
        events.push("start");
        running = true;
        startOptions = options;
      },
      async setInactivityTimeout(durationMs: number | bigint) {
        events.push(`sleep:${durationMs}`);
        sleepTimeouts.push(durationMs);
      },
      getTcpPort(port: number) {
        expect(port).toBe(CONTAINER_PORT);
        return {
          async fetch(req: Request) {
            const url = new URL(req.url);
            if (url.pathname === "/api/v1/health") {
              events.push("health");
              const status = healthResponses.shift() ?? 200;
              return new Response(status === 200 ? '{"status":"ok"}' : "starting", { status });
            }
            events.push(`proxy:${url.pathname}${url.search}`);
            lastForwarded = req;
            return new Response("proxied", { status: 200 });
          },
        } as unknown as Fetcher;
      },
    } as unknown as Container;

    const ctx = {
      container: mockContainer,
      storage: {
        async get<T>(_key: string) {
          return storedEpoch as T | undefined;
        },
        async put(_key: string, value: number) {
          storedEpoch = value;
          events.push(`epoch:${value}`);
        },
      },
      async blockConcurrencyWhile<T>(fn: () => Promise<T>) {
        events.push("lock:enter");
        try {
          return await fn();
        } finally {
          events.push("lock:exit");
        }
      },
      exports: {
        StateGateway(opts: { props: StateGatewayProps }) {
          gatewayProps = opts.props;
          events.push(`gateway:${opts.props.epoch}`);
          return {} as Fetcher;
        },
      },
    } as unknown as DurableObjectState;

    const env = {
      NUMBAT_STATE: makeMockR2().bucket,
      NUMBAT_ORGANISATION_NAME: "Example Org",
      NUMBAT_SESSION_SECRET: "unit-test-placeholder-secret-value-000000",
      NUMBAT_CONTAINER_INSTANCE: "standard-2",
      NUMBAT_CONTAINER_SLEEP_MS: "60000", // clamped to 300000
      ...envOverrides,
    } as Env;

    return new NumbatServer(ctx, env);
  }

  beforeEach(() => {
    events = [];
    storedEpoch = undefined;
    running = false;
    startOptions = undefined;
    lastForwarded = undefined;
    healthResponses = [503, 200];
    sleepTimeouts = [];
    gatewayProps = undefined;
  });

  it("registers outbound intercept strictly before start, enforces hardening invariants, and sanitises proxy headers", async () => {
    const server = makeDO({
      NUMBAT_DEMO_MODE: "true",
      NUMBAT_COOKIE_SECURE: "false",
      NUMBAT_PROXY_COUNT: "0",
    });

    const resp = await server.fetch(
      new Request("https://numbat.example.gov.au/api/v1/auth/me?tab=1", {
        headers: {
          "X-Numbat-Client-IP": "203.0.113.55",
          "X-Forwarded-For": "198.51.100.1, 198.51.100.2",
          "X-Forwarded-Proto": "http",
          "X-Forwarded-Host": "evil.example",
        },
      }),
    );

    expect(resp.status).toBe(200);
    expect(events.indexOf("lock:enter")).toBe(0);
    expect(events.indexOf(`intercept:${STATE_HOST}`)).toBeLessThan(events.indexOf("start"));
    expect(events.indexOf("start")).toBeLessThan(events.indexOf("health"));
    expect(events.indexOf("lock:exit")).toBeLessThan(events.indexOf("proxy:/api/v1/auth/me?tab=1"));

    expect(startOptions?.instance).toBe("standard-2");
    expect(startOptions?.enableInternet).toBe(true);
    expect(startOptions?.env?.NUMBAT_DEMO_MODE).toBe("false");
    expect(startOptions?.env?.NUMBAT_COOKIE_SECURE).toBe("true");
    expect(startOptions?.env?.NUMBAT_PROXY_COUNT).toBe("1");
    expect(startOptions?.env?.NUMBAT_ADDR).toBe(":8480");
    expect(startOptions?.env?.NUMBAT_DB_PATH).toBe("/data/numbat.db");
    expect(startOptions?.env?.NUMBAT_STATE_URL).toBe(STATE_URL);
    expect(startOptions?.env?.NUMBAT_STATE_EPOCH).toBe("1");
    expect(startOptions?.env?.NUMBAT_STATE_TOKEN).toMatch(/^[0-9a-f]{64}$/);
    expect(startOptions?.env?.NUMBAT_STATE_TOKEN).toBe(gatewayProps?.bootToken);
    expect(gatewayProps?.epoch).toBe(1);
    expect(startOptions?.env?.NUMBAT_ORGANISATION_NAME).toBe("Example Org");
    expect(sleepTimeouts.every((ms) => ms === 300_000)).toBe(true);

    expect(lastForwarded?.headers.get("X-Forwarded-For")).toBe("203.0.113.55");
    expect(lastForwarded?.headers.get("X-Forwarded-Proto")).toBe("https");
    expect(lastForwarded?.headers.get("X-Forwarded-Host")).toBe("numbat.example.gov.au");
    expect(lastForwarded?.headers.get("X-Numbat-Client-IP")).toBeNull();
    expect(lastForwarded?.redirect).toBe("manual");
  });

  it("increments epoch and rotates bootToken on restart after container stop, but not on warm requests", async () => {
    const server = makeDO();
    healthResponses = [200];
    await server.fetch(new Request("https://numbat.example.gov.au/"));
    const firstToken = gatewayProps?.bootToken;
    expect(await server.getActiveEpoch()).toBe(1);

    // Warm POST request with body reuses running container without incrementing epoch.
    await server.fetch(
      new Request("https://numbat.example.gov.au/api/v1/agent/checkin", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Numbat-Client-IP": "203.0.113.88",
        },
        body: JSON.stringify({ agent: "ok" }),
      }),
    );
    expect(await server.getActiveEpoch()).toBe(1);
    expect(gatewayProps?.bootToken).toBe(firstToken);
    expect(await lastForwarded?.text()).toBe('{"agent":"ok"}');

    // Simulate container stop and cold wake via scheduled ping.
    running = false;
    healthResponses = [200, 200];
    const wake = await server.wakeForSchedule();
    expect(wake).toEqual({ ok: true, status: 200 });
    expect(await server.getActiveEpoch()).toBe(2);
    expect(gatewayProps?.bootToken).toMatch(/^[0-9a-f]{64}$/);
    expect(gatewayProps?.bootToken).not.toBe(firstToken);
  });

  it("returns 0 from getActiveEpoch before first boot", async () => {
    const server = makeDO();
    expect(await server.getActiveEpoch()).toBe(0);
  });
});
