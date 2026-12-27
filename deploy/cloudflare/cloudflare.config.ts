import { bindings, defineConfig, defineContainer, exports, triggers } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const numbatContainer = defineContainer({
  name: "numbat-server",
  schedulingPolicy: "durable-object",
  images: {
    numbat: {
      dockerfile: "./Dockerfile",
      buildContext: "../..",
    },
  },
});

export default defineConfig({
  worker: {
    name: "numbat",
    compatibilityDate: "2026-12-25",
    entrypoint,
    observability: {
      enabled: true,
    },
    triggers: [
      // Wake the singleton container every 15 minutes so scheduled cloud,
      // Microsoft 365, feed and audit-seal tasks run even when idle.
      triggers.scheduled({ schedule: "*/15 * * * *" }),
    ],
    env: {
      NUMBAT_STATE: bindings.r2({ name: "numbat-state" }),

      // Production hardening defaults (also enforced in NumbatServer.ensureRunning).
      NUMBAT_DEMO_MODE: bindings.text("false"),
      NUMBAT_COOKIE_SECURE: bindings.text("true"),
      NUMBAT_PROXY_COUNT: bindings.text("1"),

      // Non-secret deployment settings. Override here or in mode-specific config.
      NUMBAT_ORGANISATION_NAME: bindings.text(""),
      NUMBAT_TIMEZONE: bindings.text("Australia/Sydney"),
      NUMBAT_DEPLOYMENT_REGION: bindings.text("oc"),
      NUMBAT_ENTRA_TENANT_ID: bindings.text(""),
      NUMBAT_ENTRA_CLIENT_ID: bindings.text(""),
      NUMBAT_ENTRA_REDIRECT_URI: bindings.text(""),
      NUMBAT_ENTRA_GROUP_ROLE_MAP: bindings.text(""),
      NUMBAT_GRAPH_TENANT_ID: bindings.text(""),
      NUMBAT_GRAPH_CLIENT_ID: bindings.text(""),
      NUMBAT_AZURE: bindings.text("false"),
      NUMBAT_AZURE_DEVOPS_ORG: bindings.text(""),
      NUMBAT_ATLASSIAN_SITE: bindings.text(""),
      NUMBAT_ONLINE_FEEDS: bindings.text("false"),

      // Container runtime tuning.
      NUMBAT_CONTAINER_INSTANCE: bindings.text("standard-1"),
      NUMBAT_CONTAINER_SLEEP_MS: bindings.text("1800000"),
      NUMBAT_DO_LOCATION_HINT: bindings.text("oc"),

      // Secrets supplied out-of-band via `cf deploy --secrets-file` or dashboard.
      NUMBAT_SESSION_SECRET: bindings.secret(),
      NUMBAT_ENTRA_CLIENT_SECRET: bindings.secret(),
      NUMBAT_GRAPH_CLIENT_SECRET: bindings.secret(),
      NUMBAT_ALERT_HMAC_SECRET: bindings.secret(),
      NUMBAT_NVD_API_KEY: bindings.secret(),
    },
    exports: {
      default: exports.worker(),
      NumbatServer: exports.durableObject({
        storage: "sqlite",
        container: numbatContainer,
      }),
      StateGateway: exports.worker(),
    },
  },
  containers: [numbatContainer],
});
