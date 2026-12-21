import { expect, test } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { launchChrome } from '../support/chrome'

// No horizontal scrollbar, at any width down to Ark's narrowest: the page, each table and each box fit their width, a
// table too wide for its columns stacks, and every settlement's cells keep to one line.

type Answer<T> = { ok: true; value: T } | { ok: false; error: string }
const page = process.env.ARK_HUB_PAGE
const node = process.env.ARK_LOCAL_RPC ?? 'http://127.0.0.1:18571'
const PASSWORD = 'correct horse battery staple'
const FUNDER = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a'
const cast = (...args: string[]) => execFileSync('cast', args, { encoding: 'utf8', env: { ...process.env, FOUNDRY_DISABLE_NIGHTLY_WARNING: '1' } }).trim()

test.skip(!page, 'ARK_HUB_PAGE names the page of a running `make ark-up`')

test('chrome: nothing on the hub\'s page or a machine\'s scrolls sideways, down to 320px, and a settlement is one line', async () => {
  test.setTimeout(300_000)
  const state = await (await fetch(page + '/api/state')).json()
  const machines: number[] = state.hub.machines.map((_: unknown, k: number) => k)
  const bg = await launchChrome()
  try {
    await expect.poll(() => bg.run<boolean>('typeof globalThis.arkTest === "object"'), { timeout: 15_000 }).toBe(true)
    await bg.run('globalThis.arkTest.reset()')
    const created = await bg.run<Answer<{ account: string }>>(`globalThis.arkTest.create(${JSON.stringify(PASSWORD)})`)
    if (!created.ok) throw new Error(created.error)
    const given = await bg.run<Answer<{ status: { head: string } }>>(`globalThis.arkTest.handle(${JSON.stringify({ type: 'ark:node', url: node })})`)
    if (!given.ok) throw new Error(given.error)
    for (const to of [created.value.account, given.value.status.head]) cast('send', to, '--value', '1ether', '--rpc-url', node, '--private-key', FUNDER)
    let done = false
    const answering = (async () => {
      const seen = new Set<string>()
      while (!done) {
        for (const a of await bg.run<{ id: string; kind: string; hub?: { operators: string[] } }[]>('globalThis.arkTest.approvals()')) {
          if (seen.has(a.id)) continue
          seen.add(a.id)
          const choice = a.kind === 'hub' ? `, ${JSON.stringify({ operators: a.hub?.operators ?? [] })}` : ''
          await bg.run(`globalThis.arkTest.decide(${JSON.stringify(a.id)}, true${choice})`)
        }
        await new Promise((r) => setTimeout(r, 200))
      }
    })()
    const tab = await bg.context.newPage()
    await tab.setViewportSize({ width: 1280, height: 900 })
    // Connected once, as a reader would be; then each page loaded afresh, watched from its first paint.
    await tab.goto(page!)
    await tab.locator('#use-injected').click()
    await expect(tab.locator('a.machine-row').first()).toBeVisible({ timeout: 30_000 })
    await tab.waitForTimeout(3000)
    const report: string[] = []
    for (const width of [1280, 700, 500, 320]) {
      await tab.setViewportSize({ width, height: 900 })
      for (const at of ['#/', ...machines.map((m) => '#/machine/' + m)]) {
        await tab.goto('about:blank')
        await tab.goto(page + '/' + at)
        await tab.waitForTimeout(4000)
        const found = await tab.evaluate(() => {
          const out: string[] = []
          const root = document.scrollingElement!
          if (root.scrollWidth > root.clientWidth + 1) out.push('the page is ' + root.scrollWidth + 'px wide')
          for (const el of document.querySelectorAll<HTMLElement>('body *')) {
            const style = getComputedStyle(el)
            if (el.closest('.tape, .wallet-drawer')) continue
            if ((style.overflowX === 'auto' || style.overflowX === 'scroll') && el.scrollWidth > el.clientWidth + 1) out.push('scrolls sideways: ' + el.className)
          }
          for (const table of document.querySelectorAll('table')) {
            if (table.scrollWidth > (table.parentElement as HTMLElement).clientWidth + 1) out.push('a table wider than its box: ' + table.className)
          }
          const settlements = [...document.querySelectorAll('section')].find((s) => s.querySelector('h2')?.textContent === 'Settlements')
          for (const td of settlements?.querySelectorAll<HTMLElement>('tbody tr:not(.settled-list):not(.empty-row) td') ?? []) {
            const line = parseFloat(getComputedStyle(td).lineHeight) || 20
            const inner = td.clientHeight - parseFloat(getComputedStyle(td).paddingTop) - parseFloat(getComputedStyle(td).paddingBottom)
            if (inner > line * 1.5) out.push('a settlement cell on more than one line: ' + (td.dataset.head ?? '') + ' ' + inner + 'px')
          }
          return out
        })
        report.push(...found.map((f) => `${width}px ${at}: ${f}`))
      }
    }
    console.log(report.join('\n') || 'nothing scrolls sideways')
    done = true
    await answering
    expect(report).toEqual([])
  } finally {
    await bg.close()
  }
})
