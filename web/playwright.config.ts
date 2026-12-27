import { defineConfig } from '@playwright/test'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

function findCachedChromium(): string | undefined {
  const cacheDir = path.join(os.homedir(), 'Library', 'Caches', 'ms-playwright')
  if (!fs.existsSync(cacheDir)) return undefined
  const dirs = fs
    .readdirSync(cacheDir)
    .filter((d) => d.startsWith('chromium-'))
    .sort()
    .reverse()
  for (const dir of dirs) {
    for (const arch of ['chrome-mac-arm64', 'chrome-mac-x64', 'chrome-mac']) {
      const candidate = path.join(
        cacheDir,
        dir,
        arch,
        'Google Chrome for Testing.app',
        'Contents',
        'MacOS',
        'Google Chrome for Testing',
      )
      if (fs.existsSync(candidate)) return candidate
    }
  }
  return undefined
}

const executablePath = process.env.PLAYWRIGHT_CHROMIUM_PATH || findCachedChromium()

export default defineConfig({
  testDir: './e2e',
  timeout: 45_000,
  retries: 0,
  // Lets --shard split the single spec file. Each shard runs one worker against its own server.
  fullyParallel: true,
  workers: 1,
  outputDir: process.env.PLAYWRIGHT_OUTPUT_DIR || 'test-results',
  use: {
    baseURL: process.env.NUMBAT_E2E_URL || 'http://127.0.0.1:18480',
    headless: true,
    launchOptions: executablePath ? { executablePath } : undefined,
    trace: 'retain-on-failure',
  },
})
