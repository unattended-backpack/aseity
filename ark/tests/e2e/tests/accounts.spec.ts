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
    const address = async () => (await page.locator('.fact span').first().innerText()).trim()

    await page.fill('#password', FIRST)
    await page.fill('#again', FIRST)
    await page.click('#create')
    await expect(page.locator('#accounts')).toHaveText('Account 1', { timeout: 20_000 })
    await expect(page.locator('.fact span').first()).toHaveText(/^0x[0-9a-fA-F]{40}$/)
    const first = await address()

    // A second account: a vault of its own, sealed under Ark's password, which is not asked again.
    await page.click('#accounts')
    await page.click('#add-account')
    await expect(page.getByText('A new vault')).toBeVisible()
    await expect(page.locator('#accounts')).toHaveText('Account 2')
    await expect(page.locator('#password')).toHaveCount(0)
    await page.click('#create')
    await expect(page.locator('.fact span').first()).toHaveText(/^0x[0-9a-fA-F]{40}$/, { timeout: 20_000 })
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
    await expect(page.locator('.fact span').first()).toHaveText(first)

    // One lock locks both; one password opens both.
    await page.click('#lock')
    await expect(page.getByText('Locked', { exact: true })).toBeVisible()
    await page.click('#accounts')
    await page.locator('.account-row:not(.current) button.use').click()
    await expect(page.getByText('Locked', { exact: true })).toBeVisible({ timeout: 10_000 })
    await page.fill('#password', FIRST)
    await page.click('#unlock')
    await expect(page.locator('.fact span').first()).toHaveText(second, { timeout: 20_000 })
    await page.click('#accounts')
    await page.locator('.account-row:not(.current) button.use').click()
    await expect(page.locator('.fact span').first()).toHaveText(first, { timeout: 10_000 })
    await page.click('#accounts')
    await page.locator('.account-row:not(.current) button.use').click()
    await expect(page.locator('.fact span').first()).toHaveText(second, { timeout: 10_000 })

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
