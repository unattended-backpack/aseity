import { expect, test } from '@playwright/test'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { launchChrome } from '../support/chrome'

// The websites Ark connects to, in Chrome's popup page: the one in the active tab, connected and disconnected from
// Ark's home without its asking; and the settings' list of them all, folded, sorted, searched and emptied at once.

test('chrome: the current page connected from Ark, and the connected pages listed', async () => {
  const server = createServer((_, response) => response.writeHead(200, { 'content-type': 'text/html' }).end(`<script>
    window.told = []
    addEventListener('eip6963:announceProvider', (e) => { window.ark = e.detail.provider; window.ark.on('accountsChanged', (a) => window.told.push(a)) }, { once: true })
    dispatchEvent(new Event('eip6963:requestProvider'))
  </script>`))
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const chrome = await launchChrome()
  try {
    await expect.poll(() => chrome.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await chrome.run('globalThis.arkTest.reset()')
    const site = chrome.context.pages()[0] ?? (await chrome.context.newPage())
    await site.goto(origin)
    // Ark's views in a window of their own, following the site's window as the side panel beside it would.
    const windowId = await chrome.run<number>('chrome.windows.getLastFocused().then((w) => w.id)')
    const opened = chrome.context.waitForEvent('page')
    await chrome.run(`chrome.windows.create({ url: 'about:blank', width: 460, height: 900 }).then((w) => w.id)`)
    const ark = await opened
    await ark.addInitScript((id) => {
      ;(globalThis as any).chrome.windows.getCurrent = async () => ({ id })
    }, windowId)
    await ark.goto(`chrome-extension://${chrome.extensionId}/popup.html`)
    await ark.fill('#password', 'correct horse battery staple')
    await ark.fill('#again', 'correct horse battery staple')
    await ark.click('#create')
    const box = ark.locator('section.page')
    await expect(box).toContainText(origin, { timeout: 20_000 })
    await expect(box).toContainText('Not Connected')

    // Connected without the page asking: it is told the account, and may read it; then disconnected, and told so.
    await ark.click('#connect')
    await expect(ark.locator('#connect')).toHaveText('Disconnect')
    const account = (await ark.locator('.fact > span').first().innerText()).trim()
    await expect.poll(() => site.evaluate(() => (window as any).told.at(-1)?.[0])).toBe(account)
    expect(await site.evaluate(() => (window as any).ark.request({ method: 'eth_accounts' }))).toEqual([account])
    await ark.click('#connect')
    await expect(ark.locator('#connect')).toHaveText('Connect')
    await expect.poll(() => site.evaluate(() => (window as any).told.at(-1))).toEqual([])
    expect(await site.evaluate(() => (window as any).ark.request({ method: 'eth_accounts' }))).toEqual([])

    // Another page by now than the one shown: nothing is connected.
    const other = await chrome.run<{ ok: boolean }>(`globalThis.arkTest.handle({ type: 'ark:connect', origin: 'https://example.com', windowId: ${windowId} })`)
    expect(other.ok).toBe(false)
    // A tab that is no website.
    await site.goto('about:blank')
    await expect(box).toContainText('No website is open in this tab.')
    await expect(ark.locator('#connect')).toBeDisabled()
    await site.goto(origin)
    await expect(box).toContainText(origin)

    // The list: folded, then every page by name, searched without its box changing height, and emptied.
    const many = Array.from({ length: 40 }, (_, i) => `https://site${String(i).padStart(2, '0')}.example`)
    await chrome.run(`chrome.storage.local.set({ permissions: ${JSON.stringify(['https://www.beta.example', 'http://alpha.example', ...many].reverse())} }).then(() => true)`)
    await ark.reload()
    await ark.getByRole('button', { name: 'Settings' }).click()
    await expect(ark.locator('#app > section').last()).toContainText('Connected Pages (42)')
    await expect(ark.locator('.page-list')).toHaveCount(0)
    await ark.click('#pages')
    expect((await ark.locator('.page-list .site span').allInnerTexts()).slice(0, 3)).toEqual(['http://alpha.example', 'https://www.beta.example', many[0]])
    const before = await ark.locator('.page-list').boundingBox()
    await ark.locator('#find-page').pressSequentially('BETA')
    await expect(ark.locator('.page-list .site')).toHaveCount(1)
    expect((await ark.locator('.page-list').boundingBox())!.height).toBe(before!.height)
    await ark.locator('.page-list .site button').click()
    await expect(ark.locator('#pages')).toContainText('(41)')
    await ark.click('#disconnect-all')
    await expect(ark.locator('#pages')).toContainText('(0)')
    expect(await chrome.run('chrome.storage.local.get("permissions").then((s) => s.permissions)')).toEqual([])
  } finally {
    await chrome.close()
    server.close()
  }
})
