import { expect, test } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Background } from '../support/background'
import { balance, local, setBalance } from '../support/chain'
import { launchChrome } from '../support/chrome'
import { serveDapp } from '../support/dapp'
import { launchFirefox } from '../support/firefox'

// The gate of M6, in each browser: a page finds Ark by EIP-6963, is refused
// before it connects, connects, sends, batches two calls (EIP-5792), has three
// sent in sequence on one approval and a sequence stopped at its failing call, has a
// message and typed data signed, and is refused when the holder declines. The
// holder's answers go through the approval window's own path; the signatures
// are checked on chain, by the vault's ERC-1271.

const here = dirname(fileURLToPath(import.meta.url))
const typed = (JSON.parse(readFileSync(resolve(here, '../../../wallet/core/tests/typed.json'), 'utf8')) as { document: object; hash: string }[])[0]!
const PASSWORD = 'correct horse battery staple'
const MILLI = 10n ** 15n

type Answer<T> = { ok: true; value: T } | { ok: false; error: string }
interface Approval { id: string; kind: string; origin: string; lines: { text: string }[] }

const cast = (...args: string[]) =>
  execFileSync('cast', args, { encoding: 'utf8', env: { ...process.env, FOUNDRY_DISABLE_NIGHTLY_WARNING: '1' } }).trim()

/** Whether the vault's ERC-1271 check takes a signature of a hash. */
const valid = (vault: string, hash: string, signature: string) =>
  cast('call', vault, 'isValidSignature(bytes32,bytes)(bytes4)', hash, signature, '--rpc-url', local) === '0x1626ba7e'

async function prepare(bg: Background): Promise<void> {
  await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
  await bg.run('globalThis.arkTest.reset()')
  const created = await bg.run<Answer<{ account: string }>>(`globalThis.arkTest.create(${JSON.stringify(PASSWORD)})`)
  if (!created.ok) throw new Error(created.error)
  // The node, given once Ark is unlocked: its chain is the one it answers.
  const given = await bg.run<Answer<{ status: { head: string } }>>(`globalThis.arkTest.handle(${JSON.stringify({ type: 'ark:node', url: local })})`)
  if (!given.ok) throw new Error(given.error)
  await setBalance(created.value.account, 10n ** 18n)
  await setBalance(given.value.status.head, 10n ** 16n)
}

/** Answers the holder's approvals as they come: every one approved, but a send of 0.000123 Ether. */
async function holder(bg: Background, stop: Promise<unknown>, seen: Approval[]): Promise<void> {
  let stopped = false
  void stop.then(() => (stopped = true))
  while (!stopped) {
    for (const approval of await bg.run<Approval[]>('globalThis.arkTest.approvals()')) {
      if (seen.some((s) => s.id === approval.id)) continue
      seen.push(approval)
      const decline = approval.lines.some((l) => l.text.includes('0.000123 Ether'))
      await bg.run(`globalThis.arkTest.decide(${JSON.stringify(approval.id)}, ${!decline})`)
    }
    await new Promise((r) => setTimeout(r, 300))
  }
}

for (const [name, launch] of [
  ['chrome', launchChrome],
  ['firefox', launchFirefox],
] as const) {
  test(`${name}: a page connects, sends, batches, signs, and is declined`, async () => {
    test.setTimeout(300_000)
    const to = '0x' + randomBytes(20).toString('hex')
    const other = '0x' + randomBytes(20).toString('hex')
    const dapp = await serveDapp({ to, other, typed: typed.document })
    const bg = await launch()
    try {
      await prepare(bg)
      const seen: Approval[] = []
      const answering = holder(bg, dapp.done, seen)
      await bg.run(`(globalThis.browser ?? globalThis.chrome).tabs.create({ url: ${JSON.stringify(dapp.url)} }).then(() => true)`)
      const results = await Promise.race([
        dapp.done,
        new Promise<never>((_, reject) => setTimeout(() => reject(new Error(`the page stalled after: ${dapp.steps.join(', ')}`)), 240_000)),
      ])
      await answering
      expect(results.error).toBeUndefined()
      expect(results.name).toBe('Ark')
      expect(results.accountsBefore).toEqual([])
      expect((results.signBefore as { code: number }).code).toBe(4100)
      expect(results.chainId).toBe('0x539')
      const vault = results.account as string
      expect((results.receipt as { status: string }).status).toBe('0x1')
      expect((results.calls as { status: number }).status).toBe(200)
      const sequence = results.sequence as { status: number; atomic: boolean; receipts: { status: string }[] }
      expect(sequence.status).toBe(200)
      expect(sequence.atomic).toBe(false)
      expect(sequence.receipts.map((r) => r.status)).toEqual(['0x1', '0x1', '0x1'])
      const failing = results.failing as { status: number; receipts: unknown[]; error?: string }
      expect(failing.status).toBe(600)
      expect(failing.receipts).toHaveLength(1)
      expect(failing.error).toMatch(/^transaction 2:/)
      // One by one, two batched, three in sequence, and the first of the sequence that failed; never its third.
      expect(await balance(to)).toBe(5n * MILLI)
      expect(await balance(other)).toBe(3n * MILLI)
      expect((results.declined as { code: number }).code).toBe(4001)
      expect(seen.map((a) => a.kind)).toEqual(['connect', 'send', 'send', 'send', 'send', 'sign', 'sign', 'send'])
      expect(seen.every((a) => a.origin === new URL(dapp.url).origin)).toBe(true)
      expect(valid(vault, cast('hash-message', 'hello ark'), results.personal as string)).toBe(true)
      expect(valid(vault, typed.hash, results.typed as string)).toBe(true)
      expect(valid(vault, cast('hash-message', 'hello arc'), results.personal as string)).toBe(false)
    } finally {
      await bg.close()
      await dapp.close()
    }
  })
}
