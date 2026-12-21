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
      // The last at the price a Sign and Send view would show: its page shows the base gas and the priority gas.
      const gas = n === 3 ? await ask<{ base: string; priority: string }>({ type: 'ark:gas' }) : null
      const price = gas ? { price: { base: ((BigInt(gas.base) * 9n) / 8n).toString(), priority: gas.priority } } : {}
      // The one before it calls a function by its data: its row names it.
      const data = n === 2 ? '0xa9059cbb' + '00'.repeat(12) + randomBytes(20).toString('hex') + '00'.repeat(31) + '01' : '0x'
      await ask({ type: 'ark:send', calls: [{ to: '0x' + randomBytes(20).toString('hex'), value: '1000000000000000', data }], ...price })
      for (let i = 0; i < 20 && (state = await ask({ type: 'ark:refresh' })).history.some((e) => e.status === 'pending'); i++) await new Promise((r) => setTimeout(r, 500))
    }
    // As the side panel shows it, taller than the popup: room left under the panels above.
    const page = chrome.context.pages()[0] ?? (await chrome.context.newPage())
    await page.setViewportSize({ width: 420, height: 1000 })
    await page.goto(`chrome-extension://${chrome.extensionId}/popup.html?window`)
    const history = page.locator('section.history')
    await expect(history.locator('.entry-row')).toHaveCount(state.history.length, { timeout: 15_000 })
    if (process.env.ARK_SHOT) await page.screenshot({ path: process.env.ARK_SHOT })
    // The last panel, its foot the views' foot (the footer, if any, under them), scrolling within itself; nothing left
    // for the view itself to scroll.
    const fits = await page.evaluate(() => {
      const panel = document.querySelector('section.history')!, app = document.querySelector('#app')!, main = document.querySelector('main')!
      return {
        last: [...app.querySelectorAll(':scope > section, :scope > .alarm')].at(-1) === panel && (panel.nextElementSibling as HTMLElement).getBoundingClientRect().height === 0,
        // Above it, the same gap as between the other boxes.
        above: Math.round(panel.getBoundingClientRect().top - app.querySelector(':scope > .alarm')!.getBoundingClientRect().bottom),
        gap: Math.abs(panel.getBoundingClientRect().bottom - app.getBoundingClientRect().bottom),
        scrolls: getComputedStyle(panel).overflowY,
        mainScrolls: main.scrollHeight > main.clientHeight,
      }
    })
    expect(fits).toEqual({ last: true, above: 12, gap: expect.any(Number), scrolls: 'auto', mainScrolls: false })
    expect(fits.gap).toBeLessThan(1)
    // Each row in brief: its square, when (12s ago), its value; what it calls, whole on one line; the function, if any.
    const row = history.locator('.entry-row').first()
    await expect(row.locator('.entry-when')).toHaveText(/^\d+s ago$/)
    await expect(row.locator('.entry-value')).toHaveText('0.001 Ether')
    expect(await row.locator('.entry-line').allInnerTexts()).toEqual([expect.stringMatching(/^→0x[0-9a-fA-F]{40}$/), 'ƒ0x'])
    expect(await history.locator('.entry-row').nth(1).locator('.entry-line').allInnerTexts()).toEqual([expect.stringMatching(/^→0x[0-9a-fA-F]{40}$/), 'ƒtransfer'])
    // Every row's value exact: the relay's own moves too.
    expect(await history.locator('.entry-row').evaluateAll((rows) => rows.every((r) => /^\d+(\.\d+)? Ether$/.test(r.querySelector('.entry-value')?.textContent ?? '')))).toBe(true)
    // Nothing cut and nothing wider than the row; no text under 10px.
    expect(await row.evaluate((r) => [...r.querySelectorAll<HTMLElement>('.entry-line')].every((l) => l.scrollWidth <= l.clientWidth && parseFloat(getComputedStyle(l).fontSize) >= 10))).toBe(true)
    expect(await history.innerText()).not.toMatch(/direct|EntryPoint|sweep|fund|·|Hash|all it held|Value/)
    // Every row the same height; pointed at, its rules keep their grey.
    expect(new Set(await history.locator('.entry-row').evaluateAll((rows) => rows.map((r) => Math.round(r.getBoundingClientRect().height)))).size).toBe(1)
    const rule = () => history.locator('.entry-row').nth(1).evaluate((r) => getComputedStyle(r).borderTopColor)
    const grey = await rule()
    await history.locator('.entry-row').nth(1).hover()
    expect(await rule()).toBe(grey)
    expect(await history.locator('.entry-row').nth(1).evaluate((r) => getComputedStyle(r).backgroundColor)).not.toBe('rgba(0, 0, 0, 0)')
    if (process.env.ARK_SHOT) await page.screenshot({ path: process.env.ARK_SHOT + '.hover.png' })
    // The verse, on two lines at most, however narrow.
    for (const width of [420, 300]) {
      await page.setViewportSize({ width, height: 1000 })
      await expect.poll(() => page.locator('.verse').evaluate((v) => Math.round((v.clientHeight - 12) / parseFloat(getComputedStyle(v).lineHeight)))).toBeLessThanOrEqual(2)
    }
    await page.setViewportSize({ width: 420, height: 1000 })
    // History, in full, from its button; a row pressed opens the transaction at length.
    await page.click('#history')
    await expect(page.locator('section.history-all .entry-row')).toHaveCount(state.history.length)
    await page.locator('section.history-all .entry-row').first().click()
    const facts = await page.locator('.entry-page .fact > b').allInnerTexts()
    expect(facts).toEqual(['Chain', 'Date', 'Status', 'Hash', 'From', 'To', 'Value', 'Relay Address i', 'Data'])
    await expect(page.locator('.entry-page .origin')).toHaveText(/^Sent from /)
    await expect(page.locator('.entry-page .gas-name')).toHaveText(['Base Gas', 'Priority Gas', 'Gas Limit', 'Gas Used', 'Total Cost'])
    if (process.env.ARK_SHOT) await page.screenshot({ path: process.env.ARK_SHOT + '.entry.png', fullPage: true })
    await page.getByRole('button', { name: '← Back' }).click()
    await expect(page.locator('section.history-all')).toBeVisible()
    // Send: the account it is sent from, and what it holds, to read; then To, Value and Data.
    await page.getByRole('button', { name: '← Back' }).click()
    await page.click('#send')
    expect(await page.locator('.fact > b').allInnerTexts()).toEqual(['Account From', 'Account Balance'])
    expect(await page.locator('form label').allInnerTexts()).toEqual(['To', 'Value', 'Data'])
    if (process.env.ARK_SHOT) await page.screenshot({ path: process.env.ARK_SHOT + '.send.png' })
  } finally {
    await bg.close()
  }
})
