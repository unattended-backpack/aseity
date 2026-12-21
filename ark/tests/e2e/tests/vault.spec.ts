import { expect, test } from '@playwright/test'
import { randomBytes } from 'node:crypto'
import type { Background } from '../support/background'
import { launchChrome } from '../support/chrome'
import { launchFirefox } from '../support/firefox'
import { local, rpc, balance, setBalance } from '../support/chain'
import { proxy } from '../support/proxy'

// The gates of M4 and M5, in each browser, against the local chain (`make up`):
// a vault made and sealed; created on chain by its first send, through the
// EntryPoint; two direct sends; a rotation, after which the new key signs; a
// stall, which nothing resolves but the holder signing again at a fee they
// chose; the lock. Then the backup Chrome exported before the rotation opens in
// Firefox, to the same vault: its seed makes the rotated key again, which signs.
//
// Each step goes through the background's own request handler, the one the
// popup asks.

const PASSWORD = 'correct horse battery staple'
const FUND = 10n ** 16n
const MILLI = 10n ** 15n

type Answer<T> = { ok: true; value: T } | { ok: false; error: string }
interface State {
  stage: string
  account?: string
  status?: { deployed: boolean; head: string; headIndex: number; next: string; balance: string }
  liveKey?: number
  keyCount?: number
  history: { hash: string; status: string; kind: string; replaces?: string; lines: { text: string }[] }[]
  error?: string
  notice?: string
}

/** One request of the background's handler: its value, or a failure naming its error. */
async function ask<T = State>(bg: Background, request: object): Promise<T> {
  const answer = await bg.run<Answer<T>>(`globalThis.arkTest.handle(${JSON.stringify(request)})`)
  if (!answer.ok) throw new Error(answer.error)
  return answer.value
}

async function refused(bg: Background, request: object): Promise<string> {
  const answer = await bg.run<Answer<unknown>>(`globalThis.arkTest.handle(${JSON.stringify(request)})`)
  expect(answer.ok, 'expected a refusal').toBe(false)
  return (answer as { error: string }).error
}

async function hook<T = State>(bg: Background, call: string): Promise<T> {
  const answer = await bg.run<Answer<T>>(`globalThis.arkTest.${call}`)
  if (!answer.ok) throw new Error(answer.error)
  return answer.value
}

/** Refreshes until nothing is pending, as the popup does every few seconds. */
async function settled(bg: Background): Promise<State> {
  let state = await ask(bg, { type: 'ark:refresh' })
  for (let i = 0; i < 20 && state.history.some((e) => e.status === 'pending'); i++) {
    await new Promise((r) => setTimeout(r, 500))
    state = await ask(bg, { type: 'ark:refresh' })
  }
  expect(state.history.filter((e) => e.status === 'pending')).toEqual([])
  return state
}

async function ready(bg: Background): Promise<void> {
  await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
  await bg.run('globalThis.arkTest.reset()')
}

/** Gives Ark the node, once unlocked (it checks the node, and asks nothing locked): its chain is the one it answers. */
const useNode = (bg: Background, url = local): Promise<State> => ask(bg, { type: 'ark:node', url })

const pay = (to: string, value: bigint) => [{ to, value: value.toString(), data: '0x' }]
const fresh = (): string => '0x' + randomBytes(20).toString('hex')

/** The whole life of a vault in one browser; returns its backup and address. */
async function life(bg: Background): Promise<{ sealed: string; account: string }> {
  await ready(bg)
  let state = await hook(bg, `create(${JSON.stringify(PASSWORD)})`)
  expect(state.stage).toBe('unlocked')
  state = await useNode(bg)
  const account = state.account!
  expect(state.status!.deployed).toBe(false)
  expect(state.status!.headIndex).toBe(0)

  // The first send is refused until the head holds its fund, and says so.
  await setBalance(account, 10n ** 18n)
  const to = fresh()
  expect(await refused(bg, { type: 'ark:send', calls: pay(to, MILLI) })).toMatch(/the relay account cannot afford gas\./)
  await setBalance(state.status!.head, FUND)

  // Created through the EntryPoint, by its first send.
  const preview = await ask<{ lines: { text: string }[] }>(bg, { type: 'ark:preview', calls: pay(to, MILLI) })
  expect(preview.lines[0]!.text).toContain('Send 0.001 Ether to')
  // One line a call: the relay chain's fund is not among them.
  expect(preview.lines).toHaveLength(1)
  // At the price its Sign and Send view shows: the node's base fee doubled (the vault is not yet made), its priority
  // fee, and the gas the node estimates before the key signs, with the room the core leaves; the transaction carries
  // that limit, and pays at most that price.
  type Gas = { base: string | null; priority: string; chosen: { base: string; priority: string } | null; created: boolean | null }
  const first = await ask<Gas>(bg, { type: 'ark:gas' })
  expect(first.created).toBe(false)
  const firstLimit = await ask<string>(bg, { type: 'ark:gas-limit', calls: pay(to, MILLI) })
  expect(BigInt(firstLimit)).toBeGreaterThan(100_000n)
  const firstPrice = { base: (2n * BigInt(first.base!)).toString(), priority: first.priority, limit: firstLimit }
  state = await ask(bg, { type: 'ark:send', calls: pay(to, MILLI), price: firstPrice })
  expect(state.history[0]!.kind).toBe('EntryPoint')
  const creation = (await rpc('eth_getTransactionByHash', [state.history[0]!.hash])) as { gas: string; maxFeePerGas: string; maxPriorityFeePerGas: string }
  expect(BigInt(creation.gas)).toBe(BigInt(firstLimit))
  expect(BigInt(creation.maxFeePerGas)).toBe(BigInt(firstPrice.base) + BigInt(firstPrice.priority))
  expect(BigInt(creation.maxPriorityFeePerGas)).toBe(BigInt(firstPrice.priority))
  state = await settled(bg)
  expect(state.status!.deployed).toBe(true)
  expect(await balance(to)).toBe(MILLI)

  // Two direct sends.
  for (const n of [2n, 3n]) {
    // The second at a gas price of the holder's own: kept, the send goes at it (a direct send's legacy price, the
    // base fee chosen and the priority fee on it), and the estimate is followed again once it is dropped.
    const before = await ask<Gas>(bg, { type: 'ark:gas' })
    expect(before.chosen).toBeNull()
    expect(before.created).toBe(true)
    expect(BigInt(before.base!)).toBeGreaterThan(0n)
    const chosen = { base: (BigInt(before.base!) * 3n).toString(), priority: '300000000' }
    // Either alone is kept alone: the other follows the node.
    if (n === 2n) {
      expect((await ask<Gas>(bg, { type: 'ark:gas-set', chosen: { priority: '300000000' } })).chosen).toEqual({ priority: '300000000' })
      expect((await ask<Gas>(bg, { type: 'ark:gas-set', chosen: null })).chosen).toBeNull()
    }
    if (n === 3n) expect((await ask<Gas>(bg, { type: 'ark:gas-set', chosen })).chosen).toEqual(chosen)
    // The first at the price its view shows: the limit estimated before the key signs is enough, and not far over; a
    // limit below what the signed transaction needs is refused, and nothing is sent.
    const limit = n === 2n ? await ask<string>(bg, { type: 'ark:gas-limit', calls: pay(to, MILLI) }) : null
    if (n === 2n) {
      const low = { base: ((BigInt(before.base!) * 9n) / 8n).toString(), priority: before.priority, limit: '30000' }
      expect(await refused(bg, { type: 'ark:send', calls: pay(to, MILLI), price: low })).toMatch(/a gas limit of 30000 is below the \d+ this transaction needs; nothing was sent\./)
    }
    const price = limit ? { base: ((BigInt(before.base!) * 9n) / 8n).toString(), priority: before.priority, limit } : undefined
    const sent = await ask<State>(bg, { type: 'ark:send', calls: pay(to, MILLI), ...(price ? { price } : {}) })
    if (n === 2n) {
      const tx = (await rpc('eth_getTransactionByHash', [sent.history[0]!.hash])) as { gas: string; gasPrice: string }
      expect(BigInt(tx.gas)).toBe(BigInt(limit!))
      expect(BigInt(tx.gasPrice)).toBe(BigInt(price!.base) + BigInt(price!.priority))
      const receipt = (await rpc('eth_getTransactionReceipt', [sent.history[0]!.hash])) as { gasUsed: string; status: string } | null
      if (receipt) {
        expect(receipt.status).toBe('0x1')
        expect(BigInt(receipt.gasUsed) * 6n / 5n).toBeGreaterThan(BigInt(limit!))
      }
    }
    if (n === 3n) {
      const tx = (await rpc('eth_getTransactionByHash', [sent.history[0]!.hash])) as { gasPrice: string }
      expect(BigInt(tx.gasPrice)).toBe(BigInt(chosen.base) + BigInt(chosen.priority))
      expect((await ask<Gas>(bg, { type: 'ark:gas-set', chosen: null })).chosen).toBeNull()
    }
    state = await settled(bg)
    expect(await balance(to)).toBe(n * MILLI)
  }
  expect(state.history.filter((e) => e.kind === 'direct' && e.status === 'landed').length).toBe(2)

  // The backup, before the rotation: the seed makes the rotated key again from it (the Firefox test below).
  const early = await ask<{ sealed: string; account: string }>(bg, { type: 'ark:export' })

  // A rotation: the new key is sealed first, and signs once the rotation lands.
  const rotation = await ask<{ lines: { text: string }[] }>(bg, { type: 'ark:rotate-preview' })
  expect(rotation.lines[0]!.text).toContain('Rotate this vault to a new key')
  await ask(bg, { type: 'ark:rotate' })
  state = await settled(bg)
  expect(state.keyCount).toBe(2)
  expect(state.liveKey).toBe(1)
  await ask(bg, { type: 'ark:send', calls: pay(to, MILLI) })
  state = await settled(bg)
  expect(await balance(to)).toBe(4n * MILLI)

  // A stall: nothing but the holder's new fee moves it.
  await rpc('evm_setAutomine', [false])
  try {
    state = await ask(bg, { type: 'ark:send', calls: pay(to, MILLI) })
    const stalled = state.history[0]!
    expect(stalled.status).toBe('pending')
    for (let i = 0; i < 3; i++) state = await ask(bg, { type: 'ark:refresh' })
    expect(state.history.find((e) => e.hash === stalled.hash)!.status).toBe('pending')
    expect(state.history.filter((e) => e.status === 'pending').length).toBe(1)
    expect(await refused(bg, { type: 'ark:send', calls: pay(to, 1n) })).toMatch(/has not landed yet/)
    const fees = await ask<{ least: string; paid: string }>(bg, { type: 'ark:fees', hash: stalled.hash })
    expect(BigInt(fees.least)).toBe((BigInt(fees.paid) * 9n) / 8n + 1n)
    const low = (BigInt(fees.least) - 1n).toString()
    expect(await refused(bg, { type: 'ark:resign', hash: stalled.hash, fee: low })).toMatch(/at least/)
    state = await ask(bg, { type: 'ark:resign', hash: stalled.hash, fee: fees.least })
    expect(state.history[0]!.replaces).toBe(stalled.hash)
    await rpc('evm_mine', [])
  } finally {
    await rpc('evm_setAutomine', [true])
  }
  state = await settled(bg)
  const replacement = state.history.find((e) => e.replaces)!
  expect(replacement.status).toBe('landed')
  expect(state.history.find((e) => e.hash === replacement.replaces)!.status).toBe('replaced')
  expect(await balance(to)).toBe(5n * MILLI)

  // Locked, nothing signs; a wrong password does not open it.
  state = await ask(bg, { type: 'ark:lock' })
  expect(state.stage).toBe('locked')
  expect(await refused(bg, { type: 'ark:send', calls: pay(to, 1n) })).toMatch(/locked/)
  await expect(hook(bg, `unlock("not the password")`)).rejects.toThrow(/password is wrong/)
  state = await hook(bg, `unlock(${JSON.stringify(PASSWORD)})`)
  expect(state.stage).toBe('unlocked')

  return early
}

test.describe.serial('the vault', () => {
  let backup: { sealed: string; account: string } | undefined

  test('chrome: a vault, from onboarding to a stall re-signed', async () => {
    const bg = await launchChrome()
    try {
      backup = await life(bg)
    } finally {
      await bg.close()
    }
  })

  test('firefox: a vault, from onboarding to a stall re-signed', async () => {
    const bg = await launchFirefox()
    try {
      await life(bg)
    } finally {
      await bg.close()
    }
  })

  test("firefox: Chrome's backup, from before the rotation, opens to the same vault, and its rotated key signs", async () => {
    expect(backup, 'the Chrome test ran first').toBeDefined()
    const bg = await launchFirefox()
    try {
      await ready(bg)
      let state = await hook(bg, `import(${JSON.stringify(backup!.sealed)}, ${JSON.stringify(PASSWORD)})`)
      state = await useNode(bg)
      expect(state.account).toBe(backup!.account)
      expect(state.liveKey).toBe(1)
      const to = fresh()
      await ask(bg, { type: 'ark:send', calls: pay(to, MILLI) })
      state = await settled(bg)
      expect(await balance(to)).toBe(MILLI)
    } finally {
      await bg.close()
    }
  })
})

for (const [name, launch] of [
  ['chrome', launchChrome],
  ['firefox', launchFirefox],
] as const) {
  test(`${name}: a send whose answer the node lost is pending, and is signed again`, async () => {
    const node = await proxy()
    const bg = await launch()
    try {
      await ready(bg)
      let state = await hook(bg, `create(${JSON.stringify(PASSWORD)})`)
      state = await useNode(bg, node.url)
      await setBalance(state.account!, 10n ** 18n)
      await setBalance(state.status!.head, FUND)
      const to = fresh()
      node.dropSends = true
      expect(await refused(bg, { type: 'ark:send', calls: pay(to, MILLI) })).toMatch(/may or may not have been sent/)
      node.dropSends = false
      state = await ask(bg, { type: 'ark:state' })
      const lost = state.history[0]!
      expect(lost.status).toBe('pending')
      expect(lost.lines[0]!.text).toContain('Send 0.001 Ether to')
      expect(await refused(bg, { type: 'ark:send', calls: pay(to, 1n) })).toMatch(/has not landed yet/)
      const fees = await ask<{ least: string }>(bg, { type: 'ark:fees', hash: lost.hash })
      state = await ask(bg, { type: 'ark:resign', hash: lost.hash, fee: fees.least })
      expect(state.history[0]!.replaces).toBe(lost.hash)
      state = await settled(bg)
      expect(state.history.find((e) => e.replaces === lost.hash)!.status).toBe('landed')
      expect(await balance(to)).toBe(MILLI)
    } finally {
      await bg.close()
      await node.close()
    }
  })
}
