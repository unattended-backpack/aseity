import { expect, test } from '@playwright/test'
import { launchChrome } from '../support/chrome'
import { local } from '../support/chain'

// A pcs page's hub, in Chrome: the page asks which operators the holder chose (none yet), then suggests two and a
// node; the holder, in Ark's request, ticks one; the page is told that one, and Ark keeps it in its settings, where
// the holder forgets it again. Nothing suggested is ticked by Ark, and a page not connected is told nothing.

const PASSWORD = 'correct horse battery staple'
const ORIGIN = 'https://hub.example'
const HUB = '0x000000008fda0205633d4363c9430ffd398357a6'
type Answer<T> = { ok: true; value: T } | { ok: false; error: string }
interface Approval { id: string; kind: string; hub?: { chainId: number; hub: string; node: string | null; operators: string[] } }

test('chrome: a page suggests its hub\'s operators, and the holder chooses one', async () => {
  const bg = await launchChrome()
  try {
    await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await bg.run('globalThis.arkTest.reset()')
    await bg.run(`globalThis.arkTest.handle(${JSON.stringify({ type: 'ark:settings', settings: { chainId: 1337, lockMinutes: 30 } })})`)
    const created = await bg.run<Answer<unknown>>(`globalThis.arkTest.create(${JSON.stringify(PASSWORD)})`)
    expect(created.ok).toBe(true)
    const ask = (method: string, params: unknown) =>
      bg.run<unknown>(`globalThis.arkTest.request(${JSON.stringify(ORIGIN)}, ${JSON.stringify(method)}, ${JSON.stringify(params)}).then((r) => ({ r }), (e) => ({ e: e.message, code: e.code }))`)
    /** Starts a request, answers its approval with `answer`, and gives what the page is told. */
    const answered = async (method: string, params: unknown, answer: (a: Approval) => string) => {
      await bg.run(`(globalThis.__pending = globalThis.arkTest.request(${JSON.stringify(ORIGIN)}, ${JSON.stringify(method)}, ${JSON.stringify(params)}).then((r) => ({ r }), (e) => ({ e: e.message, code: e.code })), true)`)
      let approval: Approval | undefined
      await expect.poll(async () => (approval = (await bg.run<Approval[]>('globalThis.arkTest.approvals()'))[0]) !== undefined).toBe(true)
      await bg.run(answer(approval!))
      return bg.run<{ r?: unknown; e?: string; code?: number }>('globalThis.__pending')
    }

    // A page not connected is told nothing.
    expect(await ask('pcs_operators', [{ chainId: 1337, hub: HUB }])).toMatchObject({ code: 4100 })
    const connected = await answered('eth_requestAccounts', [], (a) => `globalThis.arkTest.decide(${JSON.stringify(a.id)}, true)`)
    expect(connected.r).toHaveLength(1)

    expect(await ask('pcs_operators', [{ chainId: 1337, hub: HUB }])).toEqual({ r: { decided: false, operators: [] } })
    const suggested = ['wss://one.example', 'https://two.example', 'not a url']
    let seen: Approval | undefined
    const chosen = await answered('pcs_connectHub', [{ chainId: 1337, hub: HUB, node: local, operators: suggested }], (a) => {
      seen = a
      return `globalThis.arkTest.decide(${JSON.stringify(a.id)}, true, ${JSON.stringify({ node: local, operators: ['https://two.example'] })})`
    })
    expect(seen?.kind).toBe('hub')
    expect(seen?.hub).toEqual({ chainId: 1337, hub: HUB, node: local, operators: ['wss://one.example', 'https://two.example'] })
    expect(chosen.r).toEqual({ operators: ['https://two.example'], node: true })
    expect(await ask('pcs_operators', [{ chainId: 1337, hub: HUB }])).toEqual({ r: { decided: true, operators: ['https://two.example'] } })
    const state = await bg.run<Answer<{ settings: { rpcUrl: string; operators: Record<string, string[]> } }>>(`globalThis.arkTest.handle({ type: 'ark:state' })`)
    expect(state.ok && state.value.settings.rpcUrl).toBe(local)
    expect(state.ok && state.value.settings.operators).toEqual({ [`1337:${HUB}`]: ['https://two.example'] })

    // Declined, nothing changes; forgotten in Ark's settings, the page is asked again.
    const declined = await answered('pcs_connectHub', [{ chainId: 1337, hub: HUB, operators: suggested }], (a) => `globalThis.arkTest.decide(${JSON.stringify(a.id)}, false)`)
    expect(declined.code).toBe(4001)
    await bg.run(`globalThis.arkTest.handle(${JSON.stringify({ type: 'ark:operator-remove', key: `1337:${HUB}` })})`)
    expect(await ask('pcs_operators', [{ chainId: 1337, hub: HUB }])).toEqual({ r: { decided: false, operators: [] } })
  } finally {
    await bg.close()
  }
})
