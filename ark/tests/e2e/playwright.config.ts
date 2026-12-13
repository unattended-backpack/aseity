import { defineConfig } from '@playwright/test'

// The extension is loaded unpacked into a real Chromium and a real Firefox, one
// at a time, headed (Chromium loads extensions only when headed), under xvfb.
// `make test-ark` builds both before this runs.
export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: [['list']],
  timeout: 120_000,
  outputDir: './test-results',
})
