import { defineConfig } from 'vitest/config'

// Unit tests cover pure TypeScript helpers and run in a plain node environment.
// Tests that exercise the WASM core or the extension runtime are handled by the
// Playwright end to end suite instead.
export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
})
