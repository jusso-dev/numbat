import { defineConfig } from "vite";
import { cloudflare } from "@cloudflare/vite-plugin";

export default defineConfig({
  plugins: process.env.VITEST
    ? []
    : [
        cloudflare({
          containers: true,
        }),
      ],
});
