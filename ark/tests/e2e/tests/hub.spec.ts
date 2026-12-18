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

    // Every approval the page asks for is given.
    let done = false
    const answering = (async () => {
      const seen = new Set<string>()
      while (!done) {
        for (const a of await bg.run<{ id: string; kind: string; hub?: { operators: string[] } }[]>('globalThis.arkTest.approvals()')) {
          if (seen.has(a.id)) continue
          seen.add(a.id)
          // The hub's request: the holder ticks every operator the page suggests (none is ticked for them).
          const choice = a.kind === 'hub' ? `, ${JSON.stringify({ operators: a.hub?.operators ?? [] })}` : ''
          await bg.run(`globalThis.arkTest.decide(${JSON.stringify(a.id)}, true${choice})`)
        }
        await new Promise((r) => setTimeout(r, 300))
      }
    })()

    const tab = await bg.context.newPage()
    await tab.goto(page!)
    const data = cast('calldata', 'post(bytes,bytes)', '0x' + Buffer.from('+++.').toString('hex'), '0x')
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
    const answering = (async () => {
      const seen = new Set<string>()
      while (!done) {
        for (const a of await bg.run<{ id: string; kind: string; hub?: { operators: string[] } }[]>('globalThis.arkTest.approvals()')) {
          if (seen.has(a.id)) continue
          seen.add(a.id)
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
    await tab.locator('#post-first').fill('++.')
    await postButton.click()
    const tx = tab.locator('.note.tx .mono')
    await expect(tx).toHaveText(/^0x[0-9a-f]{64}$/, { timeout: 90_000 })
    const mined = (await tx.textContent())!.toLowerCase()
    done = true
    await answering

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
    await expect(tab.locator('.card').first()).toBeVisible({ timeout: 20_000 })
    const t = Date.now()
    await tab.reload()
    let sawPrompt = false
    while (Date.now() - t < 20_000 && (await tab.locator('.card').count()) === 0) {
      if (await tab.locator('#no-node').count()) sawPrompt = true
      await tab.waitForTimeout(50)
    }
    expect(await tab.locator('.card').count()).toBeGreaterThan(0)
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
    await expect(tab.locator('.card').first()).toBeVisible({ timeout: 20_000 })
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
    await expect(tab.locator('.card').first()).toBeVisible({ timeout: 30_000 })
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
    await expect(tab.locator('.card').first()).toBeVisible({ timeout: 30_000 })
    await expect(tab.locator('#account')).toHaveText(/0x[0-9a-f]{4}…[0-9a-f]{4}/)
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
    await expect(tab.locator('.card').first()).toBeVisible({ timeout: 30_000 })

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
    await expect(tab.locator('.card').first()).toBeVisible({ timeout: 30_000 })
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
    await expect(tab.locator('.card').first()).toBeVisible({ timeout: 30_000 })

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
    await expect(tab.locator('.card').first()).toBeVisible({ timeout: 30_000 })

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
    await tab.locator('#operator').getByRole('button', { name: 'Set Operator' }).click()
    await expect(tab.locator('#approve')).toBeVisible()
  } finally {
    await bg.close()
  }
})
