import { expect, test } from '@playwright/test'
import { launchChrome } from '../support/chrome'
import { local } from '../support/chain'

// The Ethereum RPC URL's box, in Chrome's popup page: its one button connects to the URL typed, or disconnects from
// the node in use; its line says which chain the node is on.

test('chrome: a node connected, changed and disconnected from its box', async () => {
  const chrome = await launchChrome()
  try {
    await expect.poll(() => chrome.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await chrome.run('globalThis.arkTest.reset()')
    const page = chrome.context.pages()[0] ?? (await chrome.context.newPage())
    await page.setViewportSize({ width: 460, height: 900 })
    await page.goto(`chrome-extension://${chrome.extensionId}/popup.html`)
    await page.fill('#password', 'correct horse battery staple')
    await page.fill('#again', 'correct horse battery staple')
    await page.click('#create')

    // No node: the home asks for one, and there is nothing to connect to until it is typed.
    const button = page.locator('.rpc .stack button')
    await expect(page.locator('#standing')).toHaveText('Not connected.', { timeout: 20_000 })
    await expect(button).toHaveText('Connect')
    await expect(button).toBeDisabled()
    await page.locator('#rpc').pressSequentially(local)
    await button.click()
    await expect(page.locator('.rpc')).toHaveCount(0, { timeout: 10_000 })

    await page.getByRole('button', { name: 'Settings' }).click()
    await expect(page.locator('#standing')).toHaveText('Connected to chain 1337.')
    await expect(button).toHaveText('Disconnect')
    const height = (await button.boundingBox())!.height

    // Another URL typed: connected to. Enter on the node's own URL disconnects nothing.
    await page.locator('#rpc').press('Enter')
    await expect(page.locator('#standing')).toHaveText('Connected to chain 1337.')
    await page.locator('#rpc').press('End')
    await page.locator('#rpc').pressSequentially('/')
    await expect(button).toHaveText('Connect')
    expect((await button.boundingBox())!.height).toBe(height)
    await button.click()
    await expect(button).toHaveText('Disconnect', { timeout: 10_000 })
    const rpcUrl = () => chrome.run<string>('chrome.storage.local.get("settings").then((s) => s.settings.rpcUrl)')
    expect(await rpcUrl()).toBe(`${local}/`)

    // Disconnected: the URL stays in the box, one press from connected again.
    await button.click()
    await expect(page.locator('#standing')).toHaveText('Not connected.')
    expect(await rpcUrl()).toBe('')
    await expect(page.locator('#rpc')).toHaveValue(`${local}/`)
    await button.click()
    await expect(page.locator('#standing')).toHaveText('Connected to chain 1337.', { timeout: 10_000 })
  } finally {
    await chrome.close()
  }
})
