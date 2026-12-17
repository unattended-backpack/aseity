import { expect, test } from '@playwright/test'
import { launchChrome } from '../support/chrome'
import { local } from '../support/chain'

// A pcs page's hub, in Chrome: the page asks which operators the holder chose (none yet), then suggests two and a
// node; the holder, in Ark's request, ticks one; the page is told that one, and Ark keeps it in its settings, where
// the holder forgets it again. Nothing suggested is ticked by Ark, and a page not connected is told nothing.
//
// Ark starts with no node, so no chain: the page's eth_chainId, reads and sends are refused as disconnected (4900),
// and a switch to a chain with no node as unrecognized (4902). The node the holder gives in the hub's request must
// answer the hub's chain: one on another chain leaves the request open, saying why. Given, its chain is Ark's.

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
    const created = await bg.run<Answer<unknown>>(`globalThis.arkTest.create(${JSON.stringify(PASSWORD)})`)
    expect(created.ok).toBe(true)
    const ask = (method: string, params: unknown) =>
      bg.run<unknown>(`globalThis.arkTest.request(${JSON.stringify(ORIGIN)}, ${JSON.stringify(method)}, ${JSON.stringify(params)}).then((r) => ({ r }), (e) => ({ e: e.message, code: e.code }))`)
    /** Starts a request, answers its approval with `answer`, and gives what the page is told (`told`: once it is). */
    const answered = async (method: string, params: unknown, answer: (a: Approval) => string, told = true) => {
      await bg.run(`(globalThis.__pending = globalThis.arkTest.request(${JSON.stringify(ORIGIN)}, ${JSON.stringify(method)}, ${JSON.stringify(params)}).then((r) => ({ r }), (e) => ({ e: e.message, code: e.code })), true)`)
      let approval: Approval | undefined
      await expect.poll(async () => (approval = (await bg.run<Approval[]>('globalThis.arkTest.approvals()'))[0]) !== undefined).toBe(true)
      await bg.run(answer(approval!))
      return told ? bg.run<{ r?: unknown; e?: string; code?: number }>('globalThis.__pending') : undefined
    }

    // A page not connected is told nothing.
    expect(await ask('pcs_operators', [{ chainId: 1337, hub: HUB }])).toMatchObject({ code: 4100 })
    const connected = await answered('eth_requestAccounts', [], (a) => `globalThis.arkTest.decide(${JSON.stringify(a.id)}, true)`)
    expect(connected.r).toHaveLength(1)

    // No node yet, so no chain: nothing that needs one is answered, and the holder is asked nothing for it.
    expect(await ask('eth_chainId', [])).toMatchObject({ code: 4900 })
    expect(await ask('net_version', [])).toMatchObject({ code: 4900 })
    expect(await ask('eth_blockNumber', [])).toMatchObject({ code: 4900 })
    expect(await ask('eth_sendTransaction', [{ to: HUB, value: '0x1' }])).toMatchObject({ code: 4900 })
    expect(await ask('wallet_switchEthereumChain', [{ chainId: '0x539' }])).toMatchObject({ code: 4902 })
    expect(await bg.run<Approval[]>('globalThis.arkTest.approvals()')).toEqual([])

    expect(await ask('pcs_operators', [{ chainId: 1337, hub: HUB }])).toEqual({ r: { decided: false, operators: [], node: false } })
    // A hub on another chain than the node's: the node is refused, and the request stays open until declined.
    const mismatch = await answered('pcs_connectHub', [{ chainId: 11155111, hub: HUB, operators: [] }], (a) => {
      expect(a.hub?.node).toBe('')
      return `globalThis.arkTest.decide(${JSON.stringify(a.id)}, true, ${JSON.stringify({ node: local, operators: ['https://two.example'] })}).then(() => true, (e) => (globalThis.__refused = e.message, true))`
    }, false)
    expect(mismatch).toBeUndefined()
    expect(await bg.run<string>('globalThis.__refused')).toMatch(/is on chain 1337, and this hub is on Sepolia/)
    // A node that is no RPC URL is refused as well, never dropped; the request stays open.
    const notUrl = await bg.run<string>(`globalThis.arkTest.decide(${JSON.stringify((await bg.run<Approval[]>('globalThis.arkTest.approvals()'))[0]!.id)}, true, ${JSON.stringify({ node: 'localhost:8545', operators: ['https://two.example'] })}).then(() => 'kept', (e) => e.message)`)
    expect(notUrl).toMatch(/An RPC URL starts with/)
    // Nor is an operator that is none.
    const notOperator = await bg.run<string>(`globalThis.arkTest.decide(${JSON.stringify((await bg.run<Approval[]>('globalThis.arkTest.approvals()'))[0]!.id)}, true, ${JSON.stringify({ node: local, operators: ['two.example'] })}).then(() => 'kept', (e) => e.message)`)
    expect(notOperator).toMatch(/An operator URL starts with/)
    const open = await bg.run<Approval[]>('globalThis.arkTest.approvals()')
    expect(open).toHaveLength(1)
    await bg.run(`globalThis.arkTest.decide(${JSON.stringify(open[0]!.id)}, false)`)
    expect(await bg.run('globalThis.__pending')).toMatchObject({ code: 4001 })
    expect(await ask('eth_chainId', [])).toMatchObject({ code: 4900 })

    const suggested = ['wss://one.example', 'https://two.example', 'not a url']
    let seen: Approval | undefined
    const chosen = await answered('pcs_connectHub', [{ chainId: 1337, hub: HUB, node: local, operators: suggested }], (a) => {
      seen = a
      return `globalThis.arkTest.decide(${JSON.stringify(a.id)}, true, ${JSON.stringify({ node: local, operators: ['https://two.example'] })})`
    })
    expect(seen?.kind).toBe('hub')
    expect(seen?.hub).toEqual({ chainId: 1337, hub: HUB, node: local, operators: ['wss://one.example', 'https://two.example'], chosen: [] })
    expect(chosen.r).toEqual({ operators: ['https://two.example'], node: true })
    expect(await ask('pcs_operators', [{ chainId: 1337, hub: HUB }])).toEqual({ r: { decided: true, operators: ['https://two.example'], node: true } })
    const state = await bg.run<Answer<{ settings: { chainId: number; rpcUrl: string; operators: Record<string, string[]> } }>>(`globalThis.arkTest.handle({ type: 'ark:state' })`)
    expect(state.ok && state.value.settings.rpcUrl).toBe(local)
    // The node given is Ark's, and its chain, the one it answered, is Ark's chain.
    expect(state.ok && state.value.settings.chainId).toBe(1337)
    expect(await ask('eth_chainId', [])).toEqual({ r: '0x539' })
    expect(await ask('wallet_switchEthereumChain', [{ chainId: '0x539' }])).toEqual({ r: null })
    expect(await ask('wallet_switchEthereumChain', [{ chainId: '0xaa36a7' }])).toMatchObject({ code: 4902 })
    expect(state.ok && state.value.settings.operators).toEqual({ [`1337:${HUB}`]: ['https://two.example'] })

    // Listed in Ark's settings under the site that asked; its last removed, the box stays to add another, still the site's.
    const ark = await bg.context.newPage()
    await ark.goto(`chrome-extension://${bg.extensionId}/popup.html`)
    await ark.getByRole('button', { name: 'Settings' }).click()
    const box = ark.locator('.hub-operators')
    await expect(box).toContainText('Operators for hub.example')
    await box.getByRole('button', { name: 'Remove https://two.example' }).click()
    await expect(box).toContainText('No operators.')
    await expect(box).toContainText('Operators for hub.example')
    expect(await ask('pcs_operators', [{ chainId: 1337, hub: HUB }])).toEqual({ r: { decided: false, operators: [], node: true } })
    await box.locator('input.operator').fill('https://two.example')
    await box.locator('.add-operator').click()
    await expect(box.locator('.site span')).toHaveText(['https://two.example'])
    await ark.reload()
    await ark.getByRole('button', { name: 'Settings' }).click()
    await expect(box).toContainText('Operators for hub.example')
    await ark.close()

    // Declined, nothing changes; removed in Ark's settings, the page asks again.
    const declined = await answered('pcs_connectHub', [{ chainId: 1337, hub: HUB, operators: suggested }], (a) => `globalThis.arkTest.decide(${JSON.stringify(a.id)}, false)`)
    expect(declined.code).toBe(4001)
    await bg.run(`globalThis.arkTest.handle(${JSON.stringify({ type: 'ark:operator-remove', key: `1337:${HUB}`, url: 'https://two.example' })})`)
    expect(await ask('pcs_operators', [{ chainId: 1337, hub: HUB }])).toEqual({ r: { decided: false, operators: [], node: true } })
  } finally {
    await bg.close()
  }
})
