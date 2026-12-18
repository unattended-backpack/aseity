import { expect, test } from '@playwright/test'
import { launchChrome } from '../support/chrome'

// Ark's accounts, in Chrome's popup: a second vault beside the first, under Ark's one password, asked once; switching
// between them; one lock and one unlock for both; a rename; a removal. The first account keeps the keys Ark kept its
// one vault under before it held several, so a vault made before is the first account, as it was.

const FIRST = 'correct horse battery staple'

test('chrome: two accounts, switched, renamed and one removed', async () => {
  const chrome = await launchChrome()
  try {
    await expect.poll(() => chrome.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await chrome.run('globalThis.arkTest.reset()')
    const page = chrome.context.pages()[0] ?? (await chrome.context.newPage())
    await page.bringToFront()
    await page.setViewportSize({ width: 380, height: 600 })
    await page.goto(`chrome-extension://${chrome.extensionId}/popup.html`)
    const address = async () => (await page.locator('.fact > span').first().innerText()).trim()

    // Before the first account is made, there are no accounts to choose among: the button is not there.
    await expect(page.locator('#password')).toBeVisible({ timeout: 20_000 })
    await expect(page.locator('#accounts')).toBeHidden()
    await page.fill('#password', FIRST)
    await page.fill('#again', FIRST)
    await page.click('#create')
    await expect(page.locator('#accounts')).toHaveText('Account 1', { timeout: 20_000 })
    await expect(page.locator('.fact > span').first()).toHaveText(/^0x[0-9a-fA-F]{40}$/)
    // At its narrowest, as the side panel or Ark's own window, an "i"'s note stays inside: nothing scrolls sideways.
    const narrow = await chrome.context.newPage()
    await narrow.setViewportSize({ width: 300, height: 600 })
    await narrow.goto(`chrome-extension://${chrome.extensionId}/popup.html?window`)
    await expect(narrow.locator('button.tip-i').first()).toBeVisible({ timeout: 20_000 })
    for (const i of await narrow.locator('button.tip-i').all()) {
      await i.hover()
      const box = await narrow.locator('.tip:hover > .tip-box').boundingBox()
      expect(box).not.toBeNull()
      expect(box!.x).toBeGreaterThanOrEqual(0)
      expect(box!.x + box!.width).toBeLessThanOrEqual(300)
      expect(await narrow.evaluate(() => [...document.querySelectorAll('main, body, html')].every((e) => e.scrollWidth <= e.clientWidth))).toBe(true)
    }
    await narrow.close()
    await page.bringToFront()
    const first = await address()

    // A second account: a vault of its own, sealed under Ark's password, which is not asked again.
    await page.click('#accounts')
    await page.click('#add-account')
    await expect(page.locator('#create')).toHaveText('Create Account')
    await expect(page.locator('#accounts')).toHaveText('Account 2')
    await expect(page.locator('#password')).toHaveCount(0)
    await page.click('#create')
    await expect(page.locator('.fact > span').first()).toHaveText(/^0x[0-9a-fA-F]{40}$/, { timeout: 20_000 })
    const second = await address()
    expect(second).not.toBe(first)

    // Each account's keys are its own: the first's where Ark always kept them, the second's under its id.
    const keys = await chrome.run<string[]>('chrome.storage.local.get(null).then((all) => Object.keys(all))')
    expect(keys).toContain('vault')
    expect(keys.filter((k) => /^acct:[0-9a-f-]+:vault$/.test(k))).toHaveLength(1)
    expect(keys).toEqual(expect.arrayContaining(['accounts', 'current']))

    // Back to the first: still unlocked in this session, its own vault.
    await page.click('#accounts')
    await page.locator('.account-row:not(.current) button.use').click()
    await expect(page.locator('#accounts')).toHaveText('Account 1', { timeout: 10_000 })
    await expect(page.locator('.fact > span').first()).toHaveText(first)

    // One lock locks both; one password opens both.
    // Locked, Ark shows nothing of its accounts and offers nothing but its password: no account chip, no address,
    // no name, and its pages are told none of them.
    await page.click('#lock')
    await expect(page.getByText('Ark is locked. Its password opens every account.')).toBeVisible()
    await expect(page.locator('#accounts')).toBeHidden()
    await expect(page.locator('.fact')).toHaveCount(0)
    const body = await page.locator('body').innerText()
    expect(body).not.toContain(first.slice(2, 10))
    expect(body).not.toContain('Account 1')
    const told = await page.evaluate(() => (globalThis as unknown as { chrome: { runtime: { sendMessage: (m: unknown) => Promise<{ value: Record<string, unknown> }> } } }).chrome.runtime.sendMessage({ type: 'ark:state' }))
    expect(told.value.locked).toBe(true)
    expect(told.value.accounts).toBeUndefined()
    expect(told.value.account).toBeUndefined()
    await page.fill('#password', FIRST)
    await page.click('#unlock')
    await expect(page.locator('.fact > span').first()).toHaveText(first, { timeout: 20_000 })
    await page.click('#accounts')
    await page.locator('.account-row:not(.current) button.use').click()
    await expect(page.locator('.fact > span').first()).toHaveText(second, { timeout: 10_000 })

    // Renamed, then removed; the first, locked, is the one in use again.
    await page.click('#accounts')
    await page.locator('.account-row.current').getByRole('button', { name: 'Rename' }).click()
    await page.fill('#account-name', 'Savings')
    await page.getByRole('button', { name: 'Save' }).click()
    await expect(page.locator('.account-row.current b')).toHaveText('Savings')
    await page.locator('.account-row.current').getByRole('button', { name: 'Remove' }).click()
    await page.click('#remove-account')
    await expect(page.locator('.account-row')).toHaveCount(1, { timeout: 10_000 })
    await expect(page.locator('.account-row.current b')).toHaveText('Account 1')
    const after = await chrome.run<string[]>('chrome.storage.local.get(null).then((all) => Object.keys(all))')
    expect(after.filter((k) => k.startsWith('acct:'))).toHaveLength(0)
    expect(after).toContain('vault')
  } finally {
    await chrome.close()
  }
})

// A connected page asks Ark to open (`ark_open`): Ark's own window, showing what Ark would anyway; locked, only its
// password. The page is answered when the holder closes it. A page not connected is refused.
test('chrome: a page opens Ark, locked, and is answered when it closes', async () => {
  const chrome = await launchChrome()
  const origin = 'http://127.0.0.1:9'
  try {
    await expect.poll(() => chrome.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await chrome.run('globalThis.arkTest.reset()')
    const created = await chrome.run<{ ok: boolean; value: { account: string } }>(`globalThis.arkTest.create(${JSON.stringify(FIRST)})`)
    expect(created.ok).toBe(true)
    const refused = await chrome.run<string>(`globalThis.arkTest.request(${JSON.stringify(origin)}, 'ark_open', []).then(() => 'opened', (e) => e.message)`)
    expect(refused).toContain('Connect to Ark first')

    // Connected, then locked.
    await chrome.run(`(globalThis.connecting = globalThis.arkTest.request(${JSON.stringify(origin)}, 'eth_requestAccounts', []), true)`)
    await expect.poll(() => chrome.run<number>('globalThis.arkTest.approvals().length'), { timeout: 10_000 }).toBe(1)
    const [approval] = await chrome.run<{ id: string }[]>('globalThis.arkTest.approvals()')
    await chrome.run(`globalThis.arkTest.decide(${JSON.stringify(approval!.id)}, true)`)
    await chrome.run('globalThis.connecting')
    await chrome.run(`globalThis.arkTest.handle({ type: 'ark:lock' })`)

    const opening = chrome.context.waitForEvent('page', { predicate: (p) => p.url().endsWith('/popup.html?window') })
    await chrome.run(`(globalThis.opened = 'waiting', globalThis.arkTest.request(${JSON.stringify(origin)}, 'ark_open', []).then((v) => (globalThis.opened = v)), true)`)
    const ark = await opening
    await expect(ark.getByText('Ark is locked. Its password opens every account.')).toBeVisible({ timeout: 10_000 })
    await expect(ark.locator('#accounts')).toBeHidden()
    expect(await ark.locator('body').innerText()).not.toContain(created.value.account.slice(2, 10))
    expect(await chrome.run<string>('globalThis.opened')).toBe('waiting')
    await ark.close()
    await expect.poll(() => chrome.run<unknown>('globalThis.opened'), { timeout: 10_000 }).toBe(true)

    // A request while Ark is locked: its window shows the password and nothing of the request or the vault.
    const asking = chrome.context.waitForEvent('page', { predicate: (p) => p.url().includes('/approval.html') })
    await chrome.run(`(globalThis.other = globalThis.arkTest.request('http://127.0.0.1:10', 'eth_requestAccounts', []).then(() => 'connected', (e) => e.message), true)`)
    const window = await asking
    await expect(window.getByText('Ark is locked. Its password opens every account.')).toBeVisible({ timeout: 10_000 })
    const shown = await window.locator('body').innerText()
    expect(shown).not.toContain(created.value.account.slice(2, 10))
    expect(shown).not.toContain('127.0.0.1:10')
    await expect(window.locator('#approve')).toHaveCount(0)
    await window.fill('#password', FIRST)
    await window.click('#unlock')
    await expect(window.locator('#approve')).toBeVisible({ timeout: 20_000 })
    // Declined, the window closes, which may be before the click is done with it: what the page is told is the check.
    await window.click('#decline', { noWaitAfter: true }).catch(() => undefined)
    await expect.poll(() => chrome.run<string>('globalThis.other'), { timeout: 10_000 }).toContain('declined')
  } finally {
    await chrome.close()
  }
})
