import { expect, test } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { launchChrome } from '../support/chrome'

// Nothing on the page moves as it loads and as the chain is read: every layout shift Chromium sees on the hub's page and
// on each machine's, over their first seconds, is listed with what moved, and their sum is held near none.

type Answer<T> = { ok: true; value: T } | { ok: false; error: string }
const page = process.env.ARK_HUB_PAGE
const node = process.env.ARK_LOCAL_RPC ?? 'http://127.0.0.1:18571'
const PASSWORD = 'correct horse battery staple'
const FUNDER = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a'
const cast = (...args: string[]) => execFileSync('cast', args, { encoding: 'utf8', env: { ...process.env, FOUNDRY_DISABLE_NIGHTLY_WARNING: '1' } }).trim()

test.skip(!page, 'ARK_HUB_PAGE names the page of a running `make ark-up`')

/** Records every layout shift not caused by input, with what moved: installed before the page's own scripts. */
const WATCH = `
  window.__shifts = [];
  const name = (n) => !n || !n.tagName ? String(n && n.nodeName) : n.tagName.toLowerCase() + (n.id ? '#' + n.id : '') + (typeof n.className === 'string' && n.className ? '.' + n.className.trim().split(/\\s+/).join('.') : '');
  new PerformanceObserver((list) => {
    for (const e of list.getEntries()) {
      if (e.hadRecentInput) continue;
      window.__shifts.push({ at: Math.round(e.startTime), value: e.value, moved: e.sources.map((s) => name(s.node) + ' ' + Math.round(s.previousRect.x) + ',' + Math.round(s.previousRect.y) + '+' + Math.round(s.previousRect.height) + ' -> ' + Math.round(s.currentRect.x) + ',' + Math.round(s.currentRect.y) + '+' + Math.round(s.currentRect.height)) });
    }
  }).observe({ type: 'layout-shift', buffered: true });
`

test('chrome: nothing on the hub\'s page or a machine\'s moves as it loads', async () => {
  test.setTimeout(240_000)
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
    await tab.addInitScript(WATCH)
    const report: string[] = []
    let total = 0
    for (const at of ['#/', ...machines.map((m) => '#/machine/' + m)]) {
      await tab.goto('about:blank')
      await tab.goto(page + '/' + at)
      await tab.waitForTimeout(10_000)
      const shifts = await tab.evaluate(() => (window as unknown as { __shifts: { at: number; value: number; moved: string[] }[] }).__shifts)
      const sum = shifts.reduce((s, e) => s + e.value, 0)
      total += sum
      report.push(`${at}: ${sum.toFixed(4)}`, ...shifts.map((e) => `  ${e.at} ms ${e.value.toFixed(4)}: ${e.moved.join('; ')}`))
    }
    console.log(report.join('\n'))
    done = true
    await answering
    expect(total).toBeLessThan(Number(process.env.ARK_SHIFT_LIMIT ?? '0.01'))
  } finally {
    await bg.close()
  }
})
