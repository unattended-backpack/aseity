import { expect, test } from '@playwright/test'
import { launchChrome } from '../support/chrome'

// Ark's accounts, in Chrome's popup: all from one seed, so account n is the same account each time it is made. The
// dropdown above the vault's box: searched, switched at once, the seed's next added, one deleted after it asks; one
// lock and one unlock for all; every account deleted, Ark is as new, and its backup makes them all again.

const FIRST = 'correct horse battery staple'

test('chrome: accounts from one seed, in the dropdown: added, switched, deleted and restored', async () => {
  const chrome = await launchChrome()
  try {
    await expect.poll(() => chrome.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await chrome.run('globalThis.arkTest.reset()')
    const page = chrome.context.pages()[0] ?? (await chrome.context.newPage())
    await page.bringToFront()
    await page.setViewportSize({ width: 380, height: 600 })
    await page.goto(`chrome-extension://${chrome.extensionId}/popup.html`)
    const address = async () => (await page.locator('.fact > span').first().innerText()).trim()
    const rows = page.locator('.account-row')

    // Before the first account is made, there are no accounts to choose among: the dropdown is not there.
    await expect(page.locator('#password')).toBeVisible({ timeout: 20_000 })
    await expect(page.locator('#accounts')).toHaveCount(0)
    await page.fill('#password', FIRST)
    await page.fill('#again', FIRST)
    await page.click('#create')
    await expect(page.locator('.fact > span').first()).toHaveText(/^0x[0-9a-fA-F]{40}$/, { timeout: 20_000 })
    const first = await address()
    // An address copied turns green for a moment, then back.
    const copy = page.locator('button.copy.hex').first()
    await copy.click()
    await expect(copy).toHaveAttribute('data-copied', 'true')
    await expect(copy).not.toHaveAttribute('data-copied', /./, { timeout: 4_000 })
    // Unnamed, an account goes by its address.
    await expect(page.locator('#accounts')).toContainText(first.slice(0, 6))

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

    // The seed's next account, made at once from the dropdown, under Ark's password, which is not asked again.
    await page.click('#accounts')
    await expect(page.locator('#account-search')).toBeVisible()
    // Open, the dropdown stands over the rest of Ark, dimmed behind it; a press on the dimmed view shuts it.
    const dim = await page.locator('.account-dim').boundingBox()
    expect(dim).toEqual({ x: 0, y: 0, width: 380, height: 600 })
    if (process.env.ARK_SHOT) {
      await page.setViewportSize({ width: 480, height: 600 })
      await page.screenshot({ path: process.env.ARK_SHOT })
      const side = await chrome.context.newPage()
      await side.setViewportSize({ width: 300, height: 600 })
      await side.goto(`chrome-extension://${chrome.extensionId}/popup.html?window`)
      await side.click('#accounts')
      await side.screenshot({ path: process.env.ARK_SHOT + '.300.png' })
      await side.close()
      await page.setViewportSize({ width: 380, height: 600 })
      await page.bringToFront()
    }
    await page.mouse.click(190, 580)
    await expect(page.locator('#account-search')).toHaveCount(0)
    await page.click('#accounts')
    await expect(page.locator('#account-search')).toBeVisible()
    await page.click('#add-account')
    await expect(page.locator('.fact > span').first()).not.toHaveText(first, { timeout: 20_000 })
    await expect(page.locator('#account-search')).toHaveCount(0)
    const second = await address()
    expect(second).toMatch(/^0x[0-9a-fA-F]{40}$/)
    await expect(page.locator('#password')).toHaveCount(0)

    // Searched, and switched at once.
    await page.click('#accounts')
    await expect(rows).toHaveCount(2)
    await page.fill('#account-search', first.slice(2, 12).toLowerCase())
    await expect(rows).toHaveCount(1)
    await rows.first().locator('button.account-use').click()
    await expect(page.locator('.fact > span').first()).toHaveText(first, { timeout: 10_000 })

    // Renamed with its pencil: the dropdown goes by the name, searched by it too; Escape leaves it as it was.
    await page.click('#accounts')
    await page.locator('.account-row', { hasText: first }).locator('button.pencil').click()
    await page.locator('#account-name').fill('Savings')
    await page.keyboard.press('Enter')
    await expect(page.locator('#accounts')).toHaveText(/Savings/, { timeout: 10_000 })
    await page.locator('.account-row', { hasText: 'Savings' }).locator('button.pencil').click()
    await page.locator('#account-name').fill('Other')
    await page.keyboard.press('Escape')
    await expect(page.locator('#account-name')).toHaveCount(0)
    await expect(page.locator('.account-row', { hasText: 'Savings' })).toHaveCount(1)
    await page.fill('#account-search', 'savi')
    await expect(rows).toHaveCount(1)
    await page.keyboard.press('Escape')

    // At the side panel's narrowest, each address in the dropdown and in the delete question is one line.
    const slim = await chrome.context.newPage()
    await slim.setViewportSize({ width: 300, height: 600 })
    await slim.goto(`chrome-extension://${chrome.extensionId}/popup.html?window`)
    await slim.locator('#accounts').click()
    await expect(slim.locator('.account-row')).toHaveCount(2)
    const oneLine = () => slim.evaluate(() => [...document.querySelectorAll<HTMLElement>('.addr')].every((e) => e.getBoundingClientRect().height < 24 && e.getBoundingClientRect().right <= 300))
    expect(await oneLine()).toBe(true)
    await slim.locator('button.trash').last().click()
    await expect(slim.locator('#delete-cancel')).toBeVisible()
    expect(await oneLine()).toBe(true)
    expect(await slim.evaluate(() => [...document.querySelectorAll('main, body, html')].every((e) => e.scrollWidth <= e.clientWidth))).toBe(true)
    await slim.close()
    await page.bringToFront()

    // One lock locks all; one password opens all. Locked, nothing of the accounts is shown or told.
    await page.click('#lock')
    await expect(page.locator('#unlock')).toBeVisible()
    expect(await page.locator('body').innerText()).not.toContain('is locked')
    await expect(page.locator('#accounts')).toHaveCount(0)
    await expect(page.locator('.fact')).toHaveCount(0)
    expect(await page.locator('body').innerText()).not.toContain(first.slice(2, 10))
    const told = await page.evaluate(() => (globalThis as unknown as { chrome: { runtime: { sendMessage: (m: unknown) => Promise<{ value: Record<string, unknown> }> } } }).chrome.runtime.sendMessage({ type: 'ark:state' }))
    expect(told.value.locked).toBe(true)
    expect(told.value.accounts).toBeUndefined()
    expect(told.value.account).toBeUndefined()
    await page.fill('#password', FIRST)
    await page.click('#unlock')
    await expect(page.locator('.fact > span').first()).toHaveText(first, { timeout: 20_000 })

    // Deleted after it asks, naming it; Cancel keeps it.
    await page.click('#accounts')
    const secondRow = page.locator('.account-row', { hasText: second })
    await secondRow.locator('button.trash').click()
    await expect(page.locator('.account-menu .line')).toHaveText(new RegExp(`^Are you sure you want to delete\\s*${second}\\?$`))
    await page.click('#delete-cancel')
    await expect(rows).toHaveCount(2)
    await secondRow.locator('button.trash').click()
    await page.click('#delete-account')
    await expect(rows).toHaveCount(1, { timeout: 10_000 })
    // Added again, it is the same account: the seed's account 1 again.
    await page.click('#add-account')
    await expect(page.locator('.fact > span').first()).toHaveText(second, { timeout: 20_000 })

    // The backup: the seed, and the accounts made from it.
    const backup = await chrome.run<{ ok: boolean; value: { sealed: string } }>(`globalThis.arkTest.handle({ type: 'ark:export' })`)
    expect(backup.ok).toBe(true)

    // Every account deleted: Ark stays open with its password and seed, and says it has no accounts.
    for (let n = 2; n > 0; n--) {
      // The dropdown stays open after a delete, for the next.
      if (!(await page.locator('#account-search').count())) await page.click('#accounts')
      await expect(rows).toHaveCount(n)
      await rows.first().locator('button.trash').click()
      await page.click('#delete-account')
      if (n > 1) await expect(rows).toHaveCount(n - 1, { timeout: 10_000 })
    }
    await expect(page.locator('.no-accounts')).toHaveText(/No accounts\./, { timeout: 10_000 })
    await expect(page.locator('#again')).toHaveCount(0)
    // Locked and opened again with no account: the password opens the seed.
    await page.click('#lock')
    await page.fill('#password', FIRST)
    await page.click('#unlock')
    await expect(page.locator('.no-accounts')).toBeVisible({ timeout: 20_000 })
    // Add Account brings back the seed's first account, the same.
    await page.click('#add-account')
    await expect(page.locator('.fact > span').first()).toHaveText(first, { timeout: 20_000 })

    // Ark wiped: as new.
    await chrome.run('globalThis.arkTest.reset()')
    await page.reload()
    await expect(page.locator('#again')).toBeVisible({ timeout: 10_000 })

    // Restored from the backup, both accounts are made again, the same.
    await page.click('#import')
    await page.locator('input[type=file]').setInputFiles({ name: 'ark-backup.json', mimeType: 'application/json', buffer: Buffer.from(backup.value.sealed) })
    await page.fill('#password', FIRST)
    await page.click('#import')
    await expect(page.locator('.fact > span').first()).toHaveText(first, { timeout: 30_000 })
    await page.click('#accounts')
    await expect(rows).toHaveCount(2)
    await expect(page.locator('.account-row', { hasText: second })).toHaveCount(1)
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

    const opening = chrome.context.waitForEvent('page', { predicate: (p) => p.url().includes('/popup.html?window') })
    await chrome.run(`(globalThis.opened = 'waiting', globalThis.arkTest.request(${JSON.stringify(origin)}, 'ark_open', []).then((v) => (globalThis.opened = v)), true)`)
    const ark = await opening
    await expect(ark.locator('#unlock')).toBeVisible({ timeout: 10_000 })
    expect(await ark.locator('body').innerText()).not.toContain('is locked')
    await expect(ark.locator('#accounts')).toBeHidden()
    expect(await ark.locator('body').innerText()).not.toContain(created.value.account.slice(2, 10))
    expect(await chrome.run<string>('globalThis.opened')).toBe('waiting')
    await ark.close()
    await expect.poll(() => chrome.run<unknown>('globalThis.opened'), { timeout: 10_000 }).toBe(true)

    // A request while Ark is locked: its window shows the password and nothing of the request or the vault.
    const asking = chrome.context.waitForEvent('page', { predicate: (p) => p.url().includes('/approval.html') })
    await chrome.run(`(globalThis.other = globalThis.arkTest.request('http://127.0.0.1:10', 'eth_requestAccounts', []).then(() => 'connected', (e) => e.message), true)`)
    const window = await asking
    await expect(window.locator('#unlock')).toBeVisible({ timeout: 10_000 })
    expect(await window.locator('body').innerText()).not.toContain('is locked')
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
