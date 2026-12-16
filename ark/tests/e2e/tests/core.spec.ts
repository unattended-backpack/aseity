import { expect, test } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Background } from '../support/background'
import { launchChrome } from '../support/chrome'
import { launchFirefox } from '../support/firefox'

// The gate of M1: in each browser, the extension's background loads the core
// and makes, for a secret and a message, the public key and the signature the
// signer `pqsa` makes for them, byte for byte.

const here = dirname(fileURLToPath(import.meta.url))
const pqsa = resolve(here, '../../../target/release/pqsa')
const secret = '0x' + '5e'.repeat(32)
const message = '0x' + '0123456789abcdef'.repeat(4) + 'deadbeefcafef00d'

/** What the signer makes for `secret` and `message`. */
function expected(): { publicKey: string; signature: string } {
  const key = join(mkdtempSync(join(tmpdir(), 'ark-e2e-')), 'test.key')
  writeFileSync(key, secret + '\n', { mode: 0o600 })
  const run = (...args: string[]) => execFileSync(pqsa, args, { encoding: 'utf8' }).trim()
  return { publicKey: run('pubkey', key), signature: run('sign', key, message) }
}

for (const [name, launch] of [
  ['chrome', launchChrome],
  ['firefox', launchFirefox],
] as const) {
  test(`${name}: the background signs as the signer does`, async () => {
    const want = expected()
    const background: Background = await launch()
    try {
      await expect
        .poll(() => background.run<boolean>('typeof globalThis.arkSelfTest === "function"'), {
          timeout: 15_000,
        })
        .toBe(true)
      const got = await background.run<{ publicKey: string; signature: string }>(
        `globalThis.arkSelfTest(${JSON.stringify(secret)}, ${JSON.stringify(message)})`,
      )
      expect(got.publicKey).toBe(want.publicKey)
      expect(got.signature.length).toBe(2 + 2 * 6772)
      expect(got.signature).toBe(want.signature)
    } finally {
      await background.close()
    }
  })
}
