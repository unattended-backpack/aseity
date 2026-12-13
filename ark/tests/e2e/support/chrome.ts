import { chromium, type BrowserContext } from '@playwright/test'
import { existsSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { asJson, type Background } from './background'

const here = dirname(fileURLToPath(import.meta.url))
export const chromeBuild = resolve(here, '../../../packages/ark/.output/chrome-mv3')
const systemChromium = process.env.CHROMIUM_BIN ?? '/usr/bin/chromium'
const executablePath = existsSync(systemChromium) ? systemChromium : undefined

/** A fresh Chromium profile with Ark loaded, and its service worker. */
export async function launchChrome(): Promise<Background & { context: BrowserContext; extensionId: string }> {
  const context = await chromium.launchPersistentContext('', {
    headless: false,
    executablePath,
    args: [
      `--disable-extensions-except=${chromeBuild}`,
      `--load-extension=${chromeBuild}`,
      '--no-sandbox',
    ],
  })
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'))
  return {
    browser: 'chrome',
    context,
    extensionId: new URL(worker.url()).host,
    async run<T>(expression: string) {
      return JSON.parse((await worker.evaluate(asJson(expression))) as string) as T
    },
    close: () => context.close(),
  }
}
