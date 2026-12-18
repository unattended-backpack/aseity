import { expect, test } from '@playwright/test'
import { randomBytes } from 'node:crypto'
import { launchChrome } from '../support/chrome'
import { local, setBalance } from '../support/chain'

type Answer<T> = { ok: true; value: T } | { ok: false; error: string }
type State = { account?: string; status?: { head: string }; history: { status: string }[] }

const PASSWORD = 'correct horse battery staple'

// History on the home view: its last panel, filling the view to its foot and scrolling within itself, every send in it.
test('chrome: history is the home view\'s last panel, filling it to the foot', async () => {
  test.setTimeout(180_000)
  const chrome = await launchChrome()
  const bg = chrome
  const ask = async <T = State>(request: object): Promise<T> => {
    const answer = await bg.run<Answer<T>>(`globalThis.arkTest.handle(${JSON.stringify(request)})`)
    if (!answer.ok) throw new Error(answer.error)
    return answer.value
  }
  try {
    await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await bg.run('globalThis.arkTest.reset()')
    const created = await bg.run<Answer<State>>(`globalThis.arkTest.create(${JSON.stringify(PASSWORD)})`)
    if (!created.ok) throw new Error(created.error)
    let state = await ask({ type: 'ark:node', url: local })
    await setBalance(state.account!, 10n ** 18n)
    await setBalance(state.status!.head, 10n ** 16n)
    for (let n = 0; n < 4; n++) {
      await ask({ type: 'ark:send', calls: [{ to: '0x' + randomBytes(20).toString('hex'), value: '1000000000000000', data: '0x' }] })
      for (let i = 0; i < 20 && (state = await ask({ type: 'ark:refresh' })).history.some((e) => e.status === 'pending'); i++) await new Promise((r) => setTimeout(r, 500))
    }
    // As the side panel shows it, taller than the popup: room left under the panels above.
    const page = chrome.context.pages()[0] ?? (await chrome.context.newPage())
    await page.setViewportSize({ width: 420, height: 1000 })
    await page.goto(`chrome-extension://${chrome.extensionId}/popup.html?window`)
    const history = page.locator('section.history')
    await expect(history.locator('.entry')).toHaveCount(state.history.length, { timeout: 15_000 })
    if (process.env.ARK_SHOT) await page.screenshot({ path: process.env.ARK_SHOT })
    // The last panel, its foot the views' foot (the footer, if any, under them), scrolling within itself; nothing left
    // for the view itself to scroll.
    const fits = await page.evaluate(() => {
      const panel = document.querySelector('section.history')!, app = document.querySelector('#app')!, main = document.querySelector('main')!
      return {
        last: app.lastElementChild === panel,
        gap: Math.abs(panel.getBoundingClientRect().bottom - app.getBoundingClientRect().bottom),
        scrolls: getComputedStyle(panel).overflowY,
        mainScrolls: main.scrollHeight > main.clientHeight,
      }
    })
    expect(fits).toEqual({ last: true, gap: expect.any(Number), scrolls: 'auto', mainScrolls: false })
    expect(fits.gap).toBeLessThan(1)
    await expect(page.locator('#app button', { hasText: /^History$/ })).toHaveCount(0)
  } finally {
    await bg.close()
  }
})
