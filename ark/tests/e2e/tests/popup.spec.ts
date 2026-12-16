import { createServer } from 'node:net'
import type { AddressInfo } from 'node:net'
import { expect, test, type Page } from '@playwright/test'
import { randomBytes } from 'node:crypto'
import { launchChrome } from '../support/chrome'
import { local, balance, setBalance } from '../support/chain'

// The popup's own markup, in Chrome, opened as a tab: onboarding, the vault,
// a send through the clear-signing view, the history, the settings, and
// the lock. Screenshots of each view go to test-results/popup.

const PASSWORD = 'correct horse battery staple'

/** A screenshot, retried: Chromium sometimes cannot capture a page for a moment after it changes. */
async function shot(page: Page, name: string): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    try {
      await page.screenshot({ path: `test-results/popup/${name}.png` })
      return
    } catch (error) {
      if (attempt >= 10) throw error
      await page.waitForTimeout(300)
    }
  }
}

test('chrome: the popup, from onboarding to the lock', async () => {
  const chrome = await launchChrome()
  try {
    await expect.poll(() => chrome.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await chrome.run('globalThis.arkTest.reset()')
    // The persistent context's own first tab, brought to the front: a tab behind another cannot be captured.
    const page = chrome.context.pages()[0] ?? (await chrome.context.newPage())
    await page.bringToFront()
    await page.setViewportSize({ width: 360, height: 540 })
    await page.goto(`chrome-extension://${chrome.extensionId}/popup.html`)

    await expect(page.locator('#create')).toHaveText('Create Account')
    await shot(page, '1-welcome')
    await page.fill('#password', 'too short')
    await page.fill('#again', 'too short')
    await page.click('#create')
    await expect(page.getByText(/at least 12 characters/).last()).toBeVisible()
    await page.fill('#password', PASSWORD)
    await page.fill('#again', PASSWORD)
    await page.click('#create')

    // No node until one is given: the box, empty, and nothing to send with.
    await expect(page.locator('#standing')).toHaveText('Not connected.', { timeout: 20_000 })
    await expect(page.locator('#rpc')).toHaveValue('')
    await expect(page.locator('#send')).toBeDisabled()
    const account = (await page.locator('.fact span').first().innerText()).trim()
    expect(account).toMatch(/^0x[0-9a-fA-F]{40}$/)
    await shot(page, '2-no-node')
    // Ark starts on Sepolia: the local node is refused for its chain, and one that does not answer is refused.
    await page.fill('#rpc', local)
    await page.click('#use')
    await expect(page.getByText(/is on .*1337.*Ark is set to Sepolia/)).toBeVisible({ timeout: 10_000 })
    await page.fill('#rpc', 'http://127.0.0.1:9')
    await page.click('#use')
    await expect(page.getByText(/No answer from 127.0.0.1:9/)).toBeVisible({ timeout: 10_000 })
    // A node that takes the connection and never answers is given up on.
    const silent = createServer((socket) => socket.on('error', () => undefined))
    await new Promise<void>((resolve) => silent.listen(0, '127.0.0.1', resolve))
    const port = (silent.address() as AddressInfo).port
    await page.fill('#rpc', `http://127.0.0.1:${port}`)
    await page.click('#use')
    await expect(page.locator('#use')).toHaveText('Checking')
    await expect(page.getByText(new RegExp(`No answer from 127.0.0.1:${port} within 10 seconds`))).toBeVisible({ timeout: 20_000 })
    await expect(page.locator('#use')).toHaveText('Use')
    silent.close()
    // The local chain: its suggestion, copied into the box, is used.
    await page.getByRole('button', { name: 'Settings' }).click()
    await page.selectOption('#chain', '1337')
    await page.click('#save')
    await expect(page.locator('.suggested')).toContainText(local)
    await page.getByRole('button', { name: '← Back' }).click()
    await page.fill('#rpc', local)
    await page.click('#use')
    await expect(page.locator('#send')).toBeEnabled({ timeout: 20_000 })
    await expect(page.locator('#rpc')).toHaveCount(0)
    await shot(page, '2-new-vault')

    // Fund the vault and the head, as a faucet would.
    const state = await chrome.run<{ ok: true; value: { status: { head: string } } }>(
      `globalThis.arkTest.handle({ type: 'ark:state' })`,
    )
    await setBalance(account, 10n ** 18n)
    await setBalance(state.value.status.head, 10n ** 16n)
    await page.reload()

    const to = '0x' + randomBytes(20).toString('hex')
    await page.click('#send')
    await page.fill('#to', to)
    await page.fill('#amount', '0.0025')
    await page.click('#review')
    await expect(page.getByText('What you sign')).toBeVisible()
    await expect(page.locator('.review .line').first()).toContainText('Send 0.0025 ETH to')
    await shot(page, '3-review')
    await page.click('#confirm')
    await expect.poll(() => balance(to), { timeout: 30_000 }).toBe(25n * 10n ** 14n)
    // Landed, as the popup's own look on the home screen records it; the history view does not look again by itself.
    await expect
      .poll(
        async () => {
          const s = await chrome.run<{ value: { history: { status: string; lines: { text: string }[] }[] } }>(`globalThis.arkTest.handle({ type: 'ark:state' })`)
          return s.value.history.some((e) => e.status === 'landed' && e.lines.some((l) => l.text.includes('Send 0.0025 ETH')))
        },
        { timeout: 30_000 },
      )
      .toBe(true)
    await expect(page.locator('.pending')).toHaveCount(0, { timeout: 20_000 })
    await shot(page, '4-sent')

    await page.getByRole('button', { name: 'History' }).click()
    await expect(page.locator('.entry.landed', { hasText: 'Send 0.0025 ETH' })).toHaveCount(1)
    await shot(page, '5-history')
    await page.getByRole('button', { name: '← Back' }).click()

    await page.getByRole('button', { name: 'Settings' }).click()
    await expect(page.locator('#rotate')).toBeEnabled()
    await expect(page.locator('#standing')).toHaveText('Connected.')
    await shot(page, '6-settings')
    // Forgotten, nothing is read; given again, the vault is back.
    await page.click('#forget')
    await expect(page.locator('#standing')).toHaveText('Not connected.')
    await page.fill('#rpc', local)
    await page.click('#use')
    await expect(page.locator('#standing')).toHaveText('Connected.', { timeout: 10_000 })
    await page.getByRole('button', { name: '← Back' }).click()

    await page.click('#lock')
    await expect(page.locator('#unlock')).toBeVisible()
    await shot(page, '7-locked')
    await page.fill('#password', 'not the password')
    await page.click('#unlock')
    await expect(page.getByText(/password is wrong/)).toBeVisible({ timeout: 20_000 })
    await page.fill('#password', PASSWORD)
    await page.click('#unlock')
    await expect(page.locator('#send')).toBeEnabled({ timeout: 20_000 })

    await page.evaluate(() => (document.documentElement.dataset.theme = 'dark'))
    await page.waitForTimeout(500)
    await shot(page, '8-dark')
  } finally {
    await chrome.close()
  }
})
