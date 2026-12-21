import { expect, test } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { launchChrome } from '../support/chrome'

// Ark with the pcs hub: `make ark-up` at the root of pcs starts one chain with
// both, and `make test-ark-hub` runs this. The page the hub's operator serves
// finds Ark by EIP-6963 and connects; the vault posts a message to a
// Brainfuck machine through the machine's vault, the relay pays for it, and
// the operator runs the message as the vault's.

const page = process.env.ARK_HUB_PAGE
const node = process.env.ARK_LOCAL_RPC ?? 'http://127.0.0.1:18571'
const PASSWORD = 'correct horse battery staple'
// The development mnemonic's third account, which `make ark-fund` also sends from.
const FUNDER = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a'

type Answer<T> = { ok: true; value: T } | { ok: false; error: string }
const cast = (...args: string[]) =>
  execFileSync('cast', args, { encoding: 'utf8', env: { ...process.env, FOUNDRY_DISABLE_NIGHTLY_WARNING: '1' } }).trim()

test.skip(!page, 'ARK_HUB_PAGE names the page of a running `make ark-up`')

test('chrome: the pcs page connects to Ark and the vault posts to a machine', async () => {
  const state = await (await fetch(page + '/api/state')).json()
  const bf = state.hub.machines.findIndex((m: { kind: string }) => m.kind === 'brainfuck')
  expect(bf).toBeGreaterThanOrEqual(0)
  const vault = state.hub.machines[bf].creator as string

  const bg = await launchChrome()
  try {
    await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await bg.run('globalThis.arkTest.reset()')
    const created = await bg.run<Answer<{ account: string }>>(`globalThis.arkTest.create(${JSON.stringify(PASSWORD)})`)
    if (!created.ok) throw new Error(created.error)
    // The node, given once Ark is unlocked: its chain is the one it answers.
    const given = await bg.run<Answer<{ status: { head: string } }>>(`globalThis.arkTest.handle(${JSON.stringify({ type: 'ark:node', url: node })})`)
    if (!given.ok) throw new Error(given.error)
    const { account } = created.value
    const { status } = given.value
    for (const to of [account, status.head]) cast('send', to, '--value', '1ether', '--rpc-url', node, '--private-key', FUNDER)

    // Every approval the page asks for is given; what each send said is kept.
    let done = false
    const sends: string[][] = []
    const answering = (async () => {
      const seen = new Set<string>()
      while (!done) {
        for (const a of await bg.run<{ id: string; kind: string; lines?: { text: string }[]; hub?: { operators: string[] } }[]>('globalThis.arkTest.approvals()')) {
          if (seen.has(a.id)) continue
          seen.add(a.id)
          // A send as the holder reads it when they answer it: after a hub's request answered before it.
          if (a.kind === 'send') {
            const now = (await bg.run<(typeof a)[]>('globalThis.arkTest.approvals()')).find((b) => b.id === a.id) ?? a
            sends.push((now.lines ?? []).map((l) => l.text))
          }
          // The hub's request: the holder ticks every operator the page suggests (none is ticked for them).
          const choice = a.kind === 'hub' ? `, ${JSON.stringify({ operators: a.hub?.operators ?? [] })}` : ''
          await bg.run(`globalThis.arkTest.decide(${JSON.stringify(a.id)}, true${choice})`)
        }
        await new Promise((r) => setTimeout(r, 300))
      }
    })()

    const tab = await bg.context.newPage()
    await tab.goto(page!)
    // A Brainfuck message: a head of the program's length and the input's, then the program padded to whole cells.
    const data = cast('calldata', 'post(bytes)', '0x04' + '00'.repeat(15) + Buffer.from('+++.').toString('hex') + '00'.repeat(12))
    const result = await tab.evaluate(async ({ vault, data }) => {
      const found: { info: { name: string }; provider: { request(a: { method: string; params?: unknown[] }): Promise<unknown> } }[] = []
      addEventListener('eip6963:announceProvider', (e) => found.push((e as CustomEvent).detail))
      dispatchEvent(new Event('eip6963:requestProvider'))
      await new Promise((r) => setTimeout(r, 1000))
      const ark = found.find((f) => f.info.name === 'Ark')
      if (!ark) return { error: 'no Ark among ' + found.map((f) => f.info.name).join(', ') }
      const [from] = (await ark.provider.request({ method: 'eth_requestAccounts' })) as string[]
      const chain = await ark.provider.request({ method: 'eth_chainId' })
      const hash = await ark.provider.request({ method: 'eth_sendTransaction', params: [{ from, to: vault, data, value: '0x0' }] })
      return { from, chain, hash }
    }, { vault, data })
    done = true
    await answering
    if ('error' in result) throw new Error(result.error)
    // Asked straight, with no hub chosen in Ark, the machine's vault is no contract Ark knows: its function is named,
    // and warned of.
    expect(sends.map((l) => l.map((t) => t.toLowerCase()))).toEqual([[`calling \`post\` on \`${vault.toLowerCase()}\`, which is no contract of a hub you use.`]])
    expect(result.chain).toBe('0x539')
    expect(result.from.toLowerCase()).toBe(account.toLowerCase())
    // eth_sendTransaction answers with the relay's transaction, once the relay has sent it.
    const mined = String(result.hash).toLowerCase()

    // The operator ran the message on the machine, from the vault, in the transaction Ark's relay sent: +++. writes
    // one byte (the machine's tape is kept between messages, so which byte depends on what came before).
    await expect
      .poll(async () => {
        const s = await (await fetch(page + '/api/state')).json()
        const run = s.hub.timeline.find((m: { machine: number; origin: string; at: { tx: string } }) =>
          m.machine === bf && m.origin === account.toLowerCase() && m.at.tx === mined)
        return run ? run.program + ' ' + run.output_len : null
      }, { timeout: 90_000 })
      .toBe('0x2b2b2b2e 1')
  } finally {
    await bg.close()
  }
})

test('chrome: the pcs page\'s own Connect and Post send through Ark', async () => {
  const state = await (await fetch(page + '/api/state')).json()
  const bf = state.hub.machines.findIndex((m: { kind: string }) => m.kind === 'brainfuck')
  expect(bf).toBeGreaterThanOrEqual(0)

  const bg = await launchChrome()
  try {
    await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await bg.run('globalThis.arkTest.reset()')
    const created = await bg.run<Answer<{ account: string }>>(`globalThis.arkTest.create(${JSON.stringify(PASSWORD)})`)
    if (!created.ok) throw new Error(created.error)
    // The node, given once Ark is unlocked: its chain is the one it answers.
    const given = await bg.run<Answer<{ status: { head: string } }>>(`globalThis.arkTest.handle(${JSON.stringify({ type: 'ark:node', url: node })})`)
    if (!given.ok) throw new Error(given.error)
    const { account } = created.value
    const { status } = given.value
    for (const to of [account, status.head]) cast('send', to, '--value', '1ether', '--rpc-url', node, '--private-key', FUNDER)

    let done = false
    const sends: string[][] = []
    const answering = (async () => {
      const seen = new Set<string>()
      while (!done) {
        for (const a of await bg.run<{ id: string; kind: string; lines?: { text: string }[]; hub?: { operators: string[] } }[]>('globalThis.arkTest.approvals()')) {
          if (seen.has(a.id)) continue
          seen.add(a.id)
          // A send as the holder reads it when they answer it: after a hub's request answered before it.
          if (a.kind === 'send') {
            const now = (await bg.run<(typeof a)[]>('globalThis.arkTest.approvals()')).find((b) => b.id === a.id) ?? a
            sends.push((now.lines ?? []).map((l) => l.text))
          }
          // The hub's request: the holder ticks every operator the page suggests (none is ticked for them).
          const choice = a.kind === 'hub' ? `, ${JSON.stringify({ operators: a.hub?.operators ?? [] })}` : ''
          await bg.run(`globalThis.arkTest.decide(${JSON.stringify(a.id)}, true${choice})`)
        }
        await new Promise((r) => setTimeout(r, 300))
      }
    })()

    const tab = await bg.context.newPage()
    await tab.goto(page + '/#/machine/' + bf)
    // A first visit asks nothing of any node or operator: the reader chooses a signer, here the Ark extension (the
    // injected signer); Ark asks which of the hub's operators to use, and the holder ticks them.
    await tab.locator('#use-injected').click()
    const postButton = tab.getByRole('button', { name: 'Post to Machine Inbox' })
    await expect(postButton).toBeEnabled({ timeout: 30_000 })
    await tab.locator('#post-message').fill('++.')
    await postButton.click()
    const tx = tab.locator('.toast-tx .mono')
    await expect(tx).toHaveText(/^0x[0-9a-f]{64}$/, { timeout: 90_000 })
    const mined = (await tx.textContent())!.toLowerCase()
    // Said in a toast at the bottom left, ended as a success; a press dismisses it.
    const said = tab.locator('.toast').filter({ has: tab.locator('.toast-tx') })
    await expect(said).toHaveClass(/good/)
    await expect(said.locator('.toast-text')).toHaveText(/^Posted in block [\d,]+ for [\d,]+ gas\.$/)
    if (process.env.ARK_SHOT) await tab.screenshot({ path: process.env.ARK_SHOT + '.toast.png' })
    await said.locator('.toast-text').click()
    await expect(said).toHaveCount(0)
    done = true
    await answering
    if (process.env.ARK_SHOT) {
      await tab.setViewportSize({ width: 1280, height: 900 })
      await tab.waitForTimeout(4000)
      await tab.evaluate(() => { for (const e of [document.scrollingElement, document.body, document.documentElement]) if (e) e.scrollTop = 0 })
      await tab.screenshot({ path: process.env.ARK_SHOT + '.machine.png', clip: { x: 0, y: 0, width: 1280, height: 260 } })
      await tab.setViewportSize({ width: 1280, height: 2600 })
      await tab.waitForTimeout(800)
      await tab.screenshot({ path: process.env.ARK_SHOT + '.machine-full.png' })
      const shielded = state.hub.machines.findIndex((m: { kind: string }) => m.kind === 'shielded')
      if (shielded >= 0) {
        await tab.goto(page + '/#/machine/' + shielded)
        await tab.waitForTimeout(5000)
        await tab.screenshot({ path: process.env.ARK_SHOT + '.shielded.png' })
      }
      await tab.goto(page + '/#/')
      await tab.waitForTimeout(5000)
      const tall = await tab.evaluate(() => Math.max(document.body.scrollHeight, document.documentElement.scrollHeight))
      await tab.setViewportSize({ width: 1280, height: Math.min(tall, 6000) })
      await tab.waitForTimeout(1000)
      await tab.screenshot({ path: process.env.ARK_SHOT + '.hub.png' })
      await tab.setViewportSize({ width: 1280, height: 900 })
      await tab.goto(page + '/#/machine/' + bf)
    }
    // Through the hub the holder chose operators for, the machine's vault is known by the hub, and the call named.
    expect(sends).toHaveLength(1)
    expect(sends[0]).toHaveLength(1)
    expect(sends[0]![0]).toMatch(new RegExp(`^Post a message to machine ${bf} through its vault \`0x[0-9a-fA-F]{40}\`\\.$`))

    await expect
      .poll(async () => {
        const s = await (await fetch(page + '/api/state')).json()
        const run = s.hub.timeline.find((m: { machine: number; origin: string; at: { tx: string } }) =>
          m.machine === bf && m.origin === account.toLowerCase() && m.at.tx === mined)
        return run ? run.program + ' ' + run.output_len : null
      }, { timeout: 90_000 })
      .toBe('0x2b2b2e 1')
  } finally {
    await bg.close()
  }
})

// A reload after connecting connects again, to the wallet chosen, with no prompt; Ark locked shows the page no account,
// so the page reads nothing and its button says Connect, which asks only for Ark's password; the switch back to the
// page's own signer leaves the extension for good.
test('chrome: a reload reconnects; locked, the page says so; switched back, it stays so', async () => {
  test.setTimeout(120_000)
  const bg = await launchChrome()
  try {
    await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await bg.run('globalThis.arkTest.reset()')
    await bg.run(`globalThis.arkTest.create("correct horse battery staple")`)
    await bg.run(`globalThis.arkTest.handle(${JSON.stringify({ type: 'ark:node', url: node })})`)
    let done = false
    const answering = (async () => {
      const seen = new Set<string>()
      while (!done) {
        for (const a of await bg.run<{ id: string; kind: string; hub?: { operators: string[] } }[]>('globalThis.arkTest.approvals()')) {
          if (seen.has(a.id)) continue
          seen.add(a.id)
                    if (a.kind === 'unlock') continue
          const choice = a.kind === 'hub' ? `, ${JSON.stringify({ operators: a.hub?.operators ?? [] })}` : ''
          await bg.run(`globalThis.arkTest.decide(${JSON.stringify(a.id)}, true${choice})`)
        }
        await new Promise((r) => setTimeout(r, 200))
      }
    })()
    const tab = await bg.context.newPage()
    await tab.goto(page)
    await tab.locator('#use-injected').click()
    await expect(tab.locator('a.machine-row').first()).toBeVisible({ timeout: 20_000 })
    const t = Date.now()
    await tab.reload()
    let sawPrompt = false
    while (Date.now() - t < 20_000 && (await tab.locator('a.machine-row').count()) === 0) {
      if (await tab.locator('#no-node').count()) sawPrompt = true
      await tab.waitForTimeout(50)
    }
    expect(await tab.locator('a.machine-row').count()).toBeGreaterThan(0)
    expect(sawPrompt).toBe(false)
    await expect(tab.locator('aside.wallet-drawer.open')).toHaveCount(0)
    await bg.run(`globalThis.arkTest.handle({ type: 'ark:lock' })`)
    await tab.reload(); await tab.waitForTimeout(3000)
    // Ark locked shows the page no account: the page reads nothing, the switch stays on the extension, and its button
    // says Connect, which asks only for Ark's password.
    await expect(tab.locator('#no-node')).toBeVisible({ timeout: 10_000 })
    await expect(tab.locator('#use-injected')).toHaveAttribute('aria-pressed', 'true')
    await expect(tab.locator('#account')).toHaveText('Connect')
    await expect(tab.locator('aside.wallet-drawer.open')).toHaveCount(0)
    const asking = bg.context.waitForEvent('page', { predicate: (p) => p.url().includes('/approval.html'), timeout: 15_000 })
    await tab.locator('#account').click()
    const w = await asking
    await w.locator('#password').fill('correct horse battery staple')
    await w.click('#unlock')
    const t2 = Date.now()
    await expect(tab.locator('a.machine-row').first()).toBeVisible({ timeout: 20_000 })
    expect(Date.now() - t2).toBeLessThan(10_000)
    await expect.poll(() => w.isClosed(), { timeout: 10_000 }).toBe(true)
    // The switch back to the page's own signer leaves the extension, for good: it has no account here, so no node.
    await tab.locator('#use-embedded').click()
    await expect(tab.locator('#use-embedded')).toHaveAttribute('aria-pressed', 'true')
    await expect(tab.locator('#no-node')).toBeVisible({ timeout: 10_000 })
    await expect(tab.locator('#account')).toHaveText('Create Account')
    await tab.reload()
    await expect(tab.locator('#use-embedded')).toHaveAttribute('aria-pressed', 'true')
    await expect(tab.locator('#no-node')).toBeVisible({ timeout: 10_000 })
    done = true
    await answering
  } finally {
    await bg.close()
  }
})

// A first visit with Ark given no node, so no chain: the page connects (Ark answers its eth_chainId as disconnected,
// 4900), then asks for the hub's node and operators; the node the holder gives there is Ark's, on the hub's chain,
// and the page reads the chain through it.
test('chrome: with no node in Ark, the hub\'s request gives it, and the page reads through it', async () => {
  test.setTimeout(120_000)
  const bg = await launchChrome()
  try {
    await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await bg.run('globalThis.arkTest.reset()')
    await bg.run(`globalThis.arkTest.create(${JSON.stringify(PASSWORD)})`)
    let done = false
    const kinds: string[] = []
    const answering = (async () => {
      const seen = new Set<string>()
      while (!done) {
        for (const a of await bg.run<{ id: string; kind: string; hub?: { node: string | null; operators: string[] } }[]>('globalThis.arkTest.approvals()')) {
          if (seen.has(a.id)) continue
          seen.add(a.id)
          kinds.push(a.kind)
          const choice = a.kind === 'hub' ? `, ${JSON.stringify({ node, operators: a.hub?.operators ?? [] })}` : ''
          await bg.run(`globalThis.arkTest.decide(${JSON.stringify(a.id)}, true${choice})`)
        }
        await new Promise((r) => setTimeout(r, 200))
      }
    })()
    const tab = await bg.context.newPage()
    await tab.goto(page!)
    await tab.locator('#use-injected').click()
    await expect(tab.locator('a.machine-row').first()).toBeVisible({ timeout: 30_000 })
    done = true
    await answering
    expect(kinds).toEqual(['connect', 'hub'])
    const state = await bg.run<Answer<{ settings: { chainId: number; rpcUrl: string } }>>(`globalThis.arkTest.handle({ type: 'ark:state' })`)
    expect(state.ok && state.value.settings).toMatchObject({ chainId: 1337, rpcUrl: node })
  } finally {
    await bg.close()
  }
})

// A node disconnected in the wallet, the operators chosen kept: the page goes back to its choice, asks nothing until
// it is made, and then asks for the node again, suggesting its own, with the operators as they were chosen.
// A fresh Ark, with no vault: connecting the page opens Ark's own window to make one, and then asks to connect.
test('chrome: connecting to an Ark with no vault opens it to make one', async () => {
  test.setTimeout(120_000)
  const bg = await launchChrome()
  try {
    await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await bg.run('globalThis.arkTest.reset()')
    const tab = await bg.context.newPage()
    await tab.goto(page!)
    const opening = bg.context.waitForEvent('page', { predicate: (p) => p.url().includes('/popup.html'), timeout: 15_000 })
    await tab.locator('#use-injected').click()
    const w = await opening
    // Its own window, filled: the views as wide as the window, the foot at its bottom.
    await expect(w.locator('body')).toHaveClass('panel')
    await w.locator('#password').waitFor()
    // Pressed again while the account is made, on the page and straight to Ark: one request still, answered once.
    await tab.locator('#account').click()
    await tab.locator('#account').click()
    const origin = new URL(page!).origin
    await bg.run(`(globalThis.again = globalThis.arkTest.request(${JSON.stringify(origin)}, 'eth_requestAccounts', []).then((v) => v, (e) => e.message), true)`)
    await w.locator('#password').fill(PASSWORD)
    await w.locator('#again').fill(PASSWORD)
    await w.locator('#create').click()
    type Waiting = { id: string; kind: string; hub?: { operators: string[] } }
    const waiting = () => bg.run<Waiting[]>('globalThis.arkTest.approvals()')
    await expect.poll(async () => (await waiting()).map((a) => a.kind), { timeout: 20_000 }).toEqual(['connect'])
    await tab.waitForTimeout(1500)
    expect((await waiting()).map((a) => a.kind)).toEqual(['connect'])
    await bg.run(`globalThis.arkTest.decide(${JSON.stringify((await waiting())[0]!.id)}, true)`)
    expect(await bg.run<unknown>('globalThis.again')).toEqual([expect.stringMatching(/^0x[0-9a-fA-F]{40}$/)])
    // Ark's window shows the page that opened it, as its side panel would, not its own window's none.
    await expect(w.locator('section.page')).toContainText(origin)
    await expect.poll(async () => (await waiting()).map((a) => a.kind), { timeout: 20_000 }).toEqual(['hub'])
    const asked = (await waiting())[0]!
    await bg.run(`globalThis.arkTest.decide(${JSON.stringify(asked.id)}, true, ${JSON.stringify({ node, operators: asked.hub!.operators })})`)
    await expect(tab.locator('a.machine-row').first()).toBeVisible({ timeout: 30_000 })
    await expect(tab.locator('#account')).toHaveText(/0x[0-9a-f]{6}…[0-9a-f]{6}/)
    // With the extension in use, the wallet's button opens Ark itself, in its own window: the drawer stays shut.
    await w.close()
    const again = bg.context.waitForEvent('page', { predicate: (p) => p.url().includes('/popup.html'), timeout: 15_000 })
    await tab.locator('#account').click()
    const shown = await again
    await expect(shown.locator('section.page')).toContainText(origin)
    await expect(tab.locator('aside.wallet-drawer.open')).toHaveCount(0)
  } finally {
    await bg.close()
  }
})

// Switching to the extension while the page's own signer asks something: the request is declined, the drawer shut,
// and the page says nothing of the declined request.
test('chrome: Injected declines what the drawer asks, and shuts it', async () => {
  test.setTimeout(120_000)
  const bg = await launchChrome()
  try {
    const tab = await bg.context.newPage()
    await tab.goto(page!)
    await tab.locator('#account').click()
    await tab.locator('#password').fill(PASSWORD)
    await tab.locator('#again').fill(PASSWORD)
    await tab.locator('#create').click()
    await expect(tab.locator('#hub-node')).toBeVisible({ timeout: 20_000 })
    await tab.locator('#use-injected').click()
    await expect(tab.locator('#use-injected')).toHaveAttribute('aria-pressed', 'true')
    await expect(tab.locator('aside.wallet-drawer.open')).toHaveCount(0)
    await expect(tab.locator('#hub-node')).toHaveCount(0)
    await expect(tab.locator('#no-node .note')).toHaveText('')
  } finally {
    await bg.close()
  }
})

test('chrome: a node disconnected in Ark is asked for again when the page connects', async () => {
  test.setTimeout(120_000)
  const bg = await launchChrome()
  try {
    await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await bg.run('globalThis.arkTest.reset()')
    await bg.run(`globalThis.arkTest.create(${JSON.stringify(PASSWORD)})`)
    type Waiting = { id: string; kind: string; hub?: { node: string | null; operators: string[]; chosen: string[] } }
    const waiting = () => bg.run<Waiting[]>('globalThis.arkTest.approvals()')
    const next = async (kind: string): Promise<Waiting> => {
      await expect.poll(async () => (await waiting()).map((a) => a.kind), { timeout: 15_000 }).toEqual([kind])
      return (await waiting())[0]!
    }
    const decide = (a: Waiting, choice?: object) => bg.run(`globalThis.arkTest.decide(${JSON.stringify(a.id)}, true${choice ? `, ${JSON.stringify(choice)}` : ''})`)
    const tab = await bg.context.newPage()
    await tab.goto(page!)
    await tab.locator('#use-injected').click()
    await decide(await next('connect'))
    const first = await next('hub')
    const operators = first.hub!.operators
    await decide(first, { node, operators })
    await expect(tab.locator('a.machine-row').first()).toBeVisible({ timeout: 30_000 })

    await expect(tab.locator('#chain .said')).toHaveText('Node connected.')
    await bg.run(`globalThis.arkTest.handle({ type: 'ark:node', url: '' })`)
    await expect(tab.locator('#no-node')).toBeVisible({ timeout: 10_000 })
    await expect(tab.locator('#chain .said')).toHaveText('No node.')
    await tab.waitForTimeout(1500)
    expect(await waiting()).toEqual([])
    await tab.locator('#set-node').click()
    const again = await next('hub')
    expect(again.hub).toMatchObject({ node: first.hub!.node, operators, chosen: operators })
    await decide(again, { node, operators })
    await expect(tab.locator('a.machine-row').first()).toBeVisible({ timeout: 30_000 })
  } finally {
    await bg.close()
  }
})

test('chrome: the same in the page\'s own signer', async () => {
  test.setTimeout(120_000)
  const bg = await launchChrome()
  try {
    const tab = await bg.context.newPage()
    await tab.goto(page!)
    // The page's own signer is the one in use from the first: its button opens the drawer, to make an account.
    await expect(tab.locator('#use-embedded')).toHaveAttribute('aria-pressed', 'true')
    await expect(tab.locator('#account')).toHaveText('Create Account')
    await tab.locator('#account').click()
    await tab.locator('#password').fill(PASSWORD)
    await tab.locator('#again').fill(PASSWORD)
    await tab.locator('#create').click()
    const url = tab.locator('#hub-node')
    await expect(url).toBeVisible({ timeout: 20_000 })
    const operator = await tab.locator('.suggested .mono').last().innerText()
    await url.fill(node)
    await tab.locator('input.operator').fill(operator)
    await tab.locator('#approve').click()
    await expect(tab.locator('a.machine-row').first()).toBeVisible({ timeout: 30_000 })

    // A post from the page, answered in the drawer: its gas price keeps a field's focus and what is typed in it across
    // a read of the estimate; declined, nothing is sent.
    const state = await (await fetch(page + '/api/state')).json()
    const bf = state.hub.machines.findIndex((m: { kind: string }) => m.kind === 'brainfuck')
    await tab.goto(page + '/#/machine/' + bf)
    const postButton = tab.getByRole('button', { name: 'Post to Machine Inbox' })
    await expect(postButton).toBeEnabled({ timeout: 30_000 })
    await tab.locator('#post-message').fill('++.')
    await postButton.click()
    const tipField = tab.locator('#gas-priority')
    await expect(tipField).toHaveValue(/^\d+(\.\d+)?$/, { timeout: 20_000 })
    await tipField.click()
    await tipField.press('ControlOrMeta+a')
    await tipField.pressSequentially('0.25', { delay: 1500 })
    await expect(tipField).toBeFocused()
    await expect(tipField).toHaveValue('0.25')
    await tab.locator('#gas-use-estimate').click()
    await expect(tipField).not.toHaveValue('0.25')
    await tab.locator('#decline').click()
    await expect(tab.locator('#gas-priority')).toHaveCount(0)
    await tab.goto(page!)
    await expect(tab.locator('a.machine-row').first()).toBeVisible({ timeout: 30_000 })
    // Back on the hub's page, the drawer open again, as it was.
    if (!(await tab.locator('aside.wallet-drawer.open').count())) await tab.locator('#account').click()

    await tab.getByRole('button', { name: 'Settings' }).click()
    await tab.locator('#node-disconnect').click()
    await expect(tab.locator('#no-node')).toBeVisible({ timeout: 10_000 })
    await tab.waitForTimeout(1500)
    await expect(url).toHaveCount(0)
    await tab.locator('#set-node').click()
    await expect(url).toBeVisible({ timeout: 10_000 })
    await expect(tab.getByText('The page suggests:').first()).toBeVisible()
    await expect(tab.locator('.operator-list .site span')).toHaveText([operator])
    await expect(tab.locator('#approve')).toBeDisabled()
    await url.fill(node)
    await tab.locator('#approve').click()
    await expect(tab.locator('a.machine-row').first()).toBeVisible({ timeout: 30_000 })

    // The operators, in the settings still open: one added and removed at once, what is no URL refused where it was typed, and
    // the last removed, which the page says, asking for nothing until it is told to.
    const box = tab.locator('.hub-operators')
    const listed = box.locator('.operator-list .site span')
    await expect(listed).toHaveText([operator])
    await expect(box.locator('.standing')).toHaveText('Connected.', { timeout: 10_000 })
    await expect(tab.locator('#chain .said')).toHaveText('Node connected.')
    await expect(tab.locator('#operator .said')).toHaveText('Operator connected.')
    await box.locator('input.operator').fill('two.example')
    await box.locator('.add-operator').click()
    await expect(box.locator('.note')).toContainText('An operator URL starts with')
    await expect(box.locator('input.operator')).toHaveValue('two.example')
    await box.locator('input.operator').fill('https://two.example')
    await box.locator('input.operator').press('Enter')
    await expect(listed).toHaveText([operator, 'https://two.example'])
    await expect(box.locator('input.operator')).toHaveValue('')
    await expect(box.locator('.add-operator')).toBeDisabled()
    await box.getByRole('button', { name: 'Remove https://two.example' }).click()
    await expect(listed).toHaveText([operator])
    await box.getByRole('button', { name: `Remove ${operator}` }).click()
    await expect(box).toContainText('No operators.')
    await expect(box.locator('.standing')).toHaveText('Not connected.')
    await expect(tab.locator('#operator .said')).toHaveText('No operator.')
    await expect(tab.locator('#post-pool')).toHaveText('Set Operator')
    await expect(tab.locator('#approve')).toHaveCount(0)
    await box.locator('input.operator').fill(operator)
    await box.locator('.add-operator').click()
    await expect(tab.locator('#operator .said')).toHaveText('Operator connected.')
    await box.getByRole('button', { name: `Remove ${operator}` }).click()
    await tab.locator('#set-operator').click()
    await expect(tab.locator('#approve')).toBeVisible()
  } finally {
    await bg.close()
  }
})

// A call Ark cannot read, at Ark's narrowest: what it is in one plain line, each address on one line however narrow,
// the call's data whole in a box of its own, and no line of the relay chain's working. Nothing scrolls sideways.
test('chrome: a call Ark cannot read is said plainly, its data shown whole, at the narrowest', async () => {
  test.setTimeout(120_000)
  const bg = await launchChrome()
  try {
    await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await bg.run('globalThis.arkTest.reset()')
    const created = await bg.run<Answer<{ account: string }>>(`globalThis.arkTest.create(${JSON.stringify(PASSWORD)})`)
    if (!created.ok) throw new Error(created.error)
    const given = await bg.run<Answer<{ status: { head: string } }>>(`globalThis.arkTest.handle(${JSON.stringify({ type: 'ark:node', url: node })})`)
    if (!given.ok) throw new Error(given.error)
    const origin = 'http://127.0.0.1:9'
    await bg.run(`(globalThis.connecting = globalThis.arkTest.request(${JSON.stringify(origin)}, 'eth_requestAccounts', []), true)`)
    await expect.poll(() => bg.run<number>('globalThis.arkTest.approvals().length'), { timeout: 10_000 }).toBe(1)
    const [connect] = await bg.run<{ id: string }[]>('globalThis.arkTest.approvals()')
    await bg.run(`globalThis.arkTest.decide(${JSON.stringify(connect!.id)}, true)`)
    await bg.run('globalThis.connecting')

    const to = '0x' + 'ab'.repeat(20)
    const data = '0xdeadbeef' + '00'.repeat(31) + '01' + 'ff'.repeat(96)
    const asking = bg.context.waitForEvent('page', { predicate: (p) => p.url().includes('/approval.html'), timeout: 15_000 })
    const tx = { from: created.value.account, to, data, value: '0x0' }
    await bg.run(`(globalThis.sent = globalThis.arkTest.request(${JSON.stringify(origin)}, 'eth_sendTransaction', [${JSON.stringify(tx)}]).then((v) => v, (e) => e.message), true)`)
    const w = await asking
    await w.setViewportSize({ width: 300, height: 640 })
    const warning = w.locator('.line.warning')
    await expect(warning).toHaveCount(1, { timeout: 10_000 })
    await expect(warning).toHaveText(new RegExp(`^⚠ Calling unknown function 0xdeadbeef on ${to}\\.$`, 'i'))
    await expect(warning.locator('code')).toHaveText('0xdeadbeef')
    const shown = await w.locator('body').innerText()
    expect(shown).not.toContain('A page asks the vault to send')
    expect(shown).not.toContain('relay chain')
    // The page asking, then what it does, over a rule; then From, To and Value; no chain, no balance.
    const names = await w.locator('.fact > b').allInnerTexts()
    expect(names).toEqual(['From', 'To', 'Value', 'Data'])
    await expect(w.locator('.call-to')).toHaveText(to)
    await expect(w.locator('.call-value')).toHaveText('0 Ether')
    expect(await w.evaluate(() => {
      const review = document.querySelector('section.review')!
      const [first, second] = [...review.children], rule = review.querySelector('hr.divide')!
      return first!.classList.contains('origin') && second!.classList.contains('warning') && rule.previousElementSibling === second
    })).toBe(true)
    await expect(w.locator('pre.calldata')).toHaveText(data)
    // The gas, above the data: the node's estimate in every box, followed while the holder changes nothing; the total
    // the limit at the whole price.
    const base = w.locator('#gas-base'), priority = w.locator('#gas-priority'), limit = w.locator('#gas-limit'), use = w.locator('#gas-use-estimate')
    await expect(base).toHaveValue(/^\d+(\.\d+)?$/, { timeout: 10_000 })
    await expect(priority).toHaveValue(/^\d+(\.\d+)?$/)
    await expect(limit).toHaveValue(/^\d+$/, { timeout: 15_000 })
    // Use Gas Estimate, a link on Value's line.
    expect(await w.evaluate(() => {
      const link = document.querySelector('#gas-use-estimate')!.getBoundingClientRect(), value = document.querySelector('.call-value')!.getBoundingClientRect()
      return Math.abs(link.bottom - value.bottom) < 6 && link.left > value.right
    })).toBe(true)
    await expect(use).toHaveText('Use Gas Estimate')
    const gweiWei = (t: string) => BigInt(t.split('.')[0]!) * 10n ** 9n + BigInt((t.split('.')[1] ?? '').padEnd(9, '0'))
    const etherOf = (wei: bigint) => { const f = (wei % 10n ** 18n).toString().padStart(18, '0').slice(0, 9).replace(/0+$/, ''); return `${wei / 10n ** 18n}${f ? '.' + f : ''}` }
    const totalNow = async () => etherOf(BigInt(await limit.inputValue()) * (gweiWei(await base.inputValue()) + gweiWei(await priority.inputValue())))
    await expect(w.locator('#gas-total')).toHaveText(await totalNow())
    expect(await w.locator('.gas').innerText()).not.toMatch(/Estimate:|Gas Price/)
    if (process.env.ARK_SHOT) await w.locator('section.review').screenshot({ path: process.env.ARK_SHOT })
    expect(await w.evaluate(() => {
      const gas = document.querySelector('.gas')!, data = [...document.querySelectorAll('.fact > b')].find((b) => b.textContent === 'Data')!
      return Boolean(gas.compareDocumentPosition(data) & Node.DOCUMENT_POSITION_FOLLOWING)
    })).toBe(true)
    // A limit of the holder's own, this send's alone: the total follows it as it is typed; below the node's estimate,
    // a warning says the send would be refused.
    const estimated = await limit.inputValue()
    await limit.fill('21000')
    await expect(w.locator('#gas-total')).toHaveText(await totalNow())
    await limit.press('Enter')
    await expect(w.locator('.gas-warning')).toContainText(`The node estimates ${estimated} gas`)
    // Nothing but a number goes in a box: what else is typed or pasted is not let in, and the total is always one.
    await limit.fill('21000x')
    await expect(limit).toHaveValue('21000')
    await limit.press('Backspace')
    await limit.press('Backspace')
    await limit.press('Backspace')
    await limit.press('Backspace')
    await limit.press('Backspace')
    await expect(limit).toHaveValue('')
    await expect(w.locator('#gas-total')).toHaveText(/^\d+(\.\d+)?$/)
    await limit.press('Enter')
    await expect(limit).toHaveValue('21000')
    await use.click()
    await expect(limit).toHaveValue(estimated)
    await expect(w.locator('.gas-warning')).toHaveText('')
    // The priority fee changed alone, typed slowly across a read of the estimate: the field keeps its focus and what
    // is typed, and only it is kept; the base fee still follows the node.
    const chosenNow = () => bg.run<unknown>(`globalThis.arkTest.handle({ type: 'ark:gas' }).then((a) => a.value.chosen)`)
    await priority.click()
    await priority.press('ControlOrMeta+a')
    await priority.pressSequentially('0.25', { delay: 1500 })
    await expect(priority).toBeFocused()
    await expect(priority).toHaveValue('0.25')
    await priority.press('Enter')
    if (process.env.ARK_SHOT) await w.screenshot({ path: process.env.ARK_SHOT + '.chosen.png', fullPage: true })
    await expect.poll(chosenNow).toEqual({ priority: '250000000' })
    // A base fee pasted that is no number is not let in.
    const baseBefore = await base.inputValue()
    await base.fill('5,5')
    await expect(base).toHaveValue(baseBefore)
    await expect(priority).toHaveValue('0.25')
    // Use Gas Estimate follows the node again, in both.
    await use.click()
    await expect.poll(chosenNow).toBeNull()
    await expect(priority).not.toHaveValue('0.25')
    // Each address on one line, inside the window; nothing wider than it.
    expect(await w.evaluate(() => [...document.querySelectorAll<HTMLElement>('.addr')].every((e) => e.getBoundingClientRect().height < 24 && e.getBoundingClientRect().right <= 300))).toBe(true)
    expect(await w.evaluate(() => [...document.querySelectorAll('main, body, html')].every((e) => e.scrollWidth <= e.clientWidth))).toBe(true)
    // Signed and sent from the window, at a limit of the holder's own: the transaction carries the limit and the price
    // the boxes show (the vault's first send, through the EntryPoint: the most it pays per gas, and its priority fee).
    for (const a of [created.value.account, given.value.status.head]) cast('send', a, '--value', '1ether', '--rpc-url', node, '--private-key', FUNDER)
    const own = String(BigInt(await limit.inputValue()) + 1000n)
    await limit.fill(own)
    await limit.press('Enter')
    const [baseWei, priorityWei] = [gweiWei(await base.inputValue()), gweiWei(await priority.inputValue())]
    await w.click('#approve', { noWaitAfter: true }).catch(() => undefined)
    await expect.poll(() => bg.run<string>('globalThis.sent'), { timeout: 60_000 }).toMatch(/^0x[0-9a-f]{64}$/)
    const hash = await bg.run<string>('globalThis.sent')
    const onChain = JSON.parse(cast('tx', hash, '--json', '--rpc-url', node)) as { gas: string; maxFeePerGas: string; maxPriorityFeePerGas: string }
    expect(BigInt(onChain.gas)).toBe(BigInt(own))
    expect(BigInt(onChain.maxFeePerGas)).toBe(baseWei + priorityWei)
    expect(BigInt(onChain.maxPriorityFeePerGas)).toBe(priorityWei)
  } finally {
    await bg.close()
  }
})

test('chrome: Coins is the account in use\'s: Ark gives its key, and makes and proves a transfer and a withdrawal, paid once settled with no pin', async () => {
  // It settles too, which proves a batch and aggregates.
  test.setTimeout(1_200_000)
  const state = await (await fetch(page + '/api/state')).json()
  const coins = state.hub.machines.findIndex((m: { kind: string }) => m.kind === 'coins')
  expect(coins).toBeGreaterThanOrEqual(0)

  const bg = await launchChrome()
  try {
    await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await bg.run('globalThis.arkTest.reset()')
    const created = await bg.run<Answer<{ account: string }>>(`globalThis.arkTest.create(${JSON.stringify(PASSWORD)})`)
    if (!created.ok) throw new Error(created.error)
    const given = await bg.run<Answer<{ status: { head: string } }>>(`globalThis.arkTest.handle(${JSON.stringify({ type: 'ark:node', url: node })})`)
    if (!given.ok) throw new Error(given.error)
    const { account } = created.value
    for (const to of [account, given.value.status.head]) cast('send', to, '--value', '1ether', '--rpc-url', node, '--private-key', FUNDER)

    // Every approval approved; what Ark said of each coins payment, kept.
    let done = false
    const said: string[][] = []
    const answering = (async () => {
      const seen = new Set<string>()
      while (!done) {
        for (const a of await bg.run<{ id: string; kind: string; title?: string; lines?: { text: string }[]; hub?: { operators: string[] } }[]>('globalThis.arkTest.approvals()')) {
          if (seen.has(a.id)) continue
          seen.add(a.id)
          if (a.kind === 'shielded') said.push([a.title ?? '', ...(a.lines ?? []).map((l) => l.text)])
          const choice = a.kind === 'hub' ? `, ${JSON.stringify({ operators: a.hub?.operators ?? [] })}` : ''
          await bg.run(`globalThis.arkTest.decide(${JSON.stringify(a.id)}, true${choice})`)
        }
        await new Promise((r) => setTimeout(r, 300))
      }
    })()

    const tab = await bg.context.newPage()
    await tab.goto(page + '/#/machine/' + coins)
    await tab.locator('#use-injected').click()
    const box = tab.locator('section.shielded-wallet').filter({ has: tab.getByRole('heading', { name: 'Coins Account' }) })
    // Ark gives the account's key, shown whole where it fits.
    const key = box.locator('.address .mono.fill')
    await expect(key).toHaveAttribute('title', /^0x[0-9a-f]{64}$/, { timeout: 30_000 })
    const mine = (await key.getAttribute('title'))!
    await expect(box.locator('.held .sum')).toHaveText('0 Ether')

    const sum = box.locator('.held .sum')
    const lastToast = tab.locator('.toast').last()
    // A deposit, posted through the vault: one coin of it.
    await box.getByLabel('Ether to deposit').fill('0.1')
    await box.getByRole('button', { name: 'Deposit', exact: true }).click()
    await expect(sum).toHaveText('0.1 Ether', { timeout: 90_000 })
    await expect(box.locator('.held .note')).toHaveText('spendable, in 1 coin')

    // A transfer to another key: Ark asks, proves, and the page hands it over; the change comes back at once.
    const other = '0x' + '22'.repeat(32)
    await box.getByLabel('The key paid').fill(other)
    await box.getByLabel('Ether transferred').fill('0.01')
    await box.getByRole('button', { name: 'Transfer', exact: true }).click()
    await expect(lastToast).toHaveClass(/good/, { timeout: 120_000 })
    await expect(sum).toHaveText('0.09 Ether', { timeout: 60_000 })

    // A withdrawal to the vault's own account, the same way.
    await box.getByLabel('Ether withdrawn').fill('0.02')
    await box.getByRole('button', { name: 'Withdraw', exact: true }).click()
    await expect(lastToast).toHaveClass(/good/, { timeout: 120_000 })
    await expect(sum).toHaveText('0.07 Ether', { timeout: 60_000 })

    // Posted and settled, the withdrawal is an exit, executed under the settled state with no pin.
    const exits = tab.locator('section').filter({ has: tab.getByRole('heading', { name: 'Exits' }) })
    // The To cell may show the address shortened to fit; its title holds it whole.
    const row = exits.locator('tbody tr').filter({ has: tab.locator('td.exit-to [title="' + account.toLowerCase() + '"]') }).last()
    await tab.locator('#post-pool').click()
    await expect(row).toContainText('Not settled yet', { timeout: 120_000 })
    const settle = tab.locator('#settle')
    await settle.click()
    await expect(settle).toHaveText(/^Settle in/, { timeout: 600_000 })
    await settle.click()
    await expect(row.getByRole('button', { name: 'Execute' })).toBeVisible({ timeout: 300_000 })
    // The exit pays the account itself, its owner: it may give it up as well.
    await expect(row.getByRole('button', { name: 'Give Up' })).toBeVisible()
    const pins = tab.locator('section').filter({ has: tab.getByRole('heading', { name: 'Pinned States' }) })
    const first = pins.locator('tbody tr').first()
    await expect(first).toContainText('settled, not pinned')
    const before = await pins.locator('tbody tr').count()
    await row.getByRole('button', { name: 'Execute' }).click()
    await expect(row).toContainText('Done', { timeout: 120_000 })
    await expect(first).toContainText('settled, not pinned')

    // Pinned: the settled state's row becomes the pin's, with its transaction; pressed, it is Verify a Fact's state.
    await pins.getByRole('button', { name: 'Pin', exact: true }).click()
    await expect(pins.getByRole('button', { name: 'Pinned', exact: true })).toBeVisible({ timeout: 120_000 })
    await expect(first).not.toContainText('settled, not pinned')
    await expect(pins.locator('tbody tr')).toHaveCount(before)
    await first.locator('td.num').click()
    await expect(tab.locator('#fact-at')).toHaveValue(/^0x[0-9a-f]{64}$/)

    done = true
    await answering
    expect(said.map((s) => s[0])).toEqual(['A page asks for a coins payment', 'A page asks for a coins withdrawal'])
    expect(said[0][1]).toBe(`Pay 10000000000000000 wei (0.01 Ether) from your coins on machine ${coins} to the key 0x22222222...22222222, on chain 1337.`)
    expect(said[1][1]).toBe(`Withdraw 20000000000000000 wei (0.02 Ether) from your coins on machine ${coins} to ${account.toLowerCase()}, on chain 1337.`)
    expect(said[1]).not.toContain('That account is not this vault.')
    // Holders names the account's key as the account.
    await expect(tab.locator('.holders td[title="' + mine + '"]')).not.toHaveText(/^0x/)
    if (process.env.ARK_SHOT) await box.screenshot({ path: process.env.ARK_SHOT + '.coins.png' })
  } finally {
    await bg.close()
  }
})
