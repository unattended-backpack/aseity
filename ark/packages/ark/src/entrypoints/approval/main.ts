import { browser } from '#imports'
import '../../styles/ark.css'
import { ask } from '../../lib/ask'
import { chainName } from '../../lib/chains'
import { fact, h } from '../../lib/dom'
import { open } from '../../lib/keystore'
import type { Approval } from '../../lib/messages'
import { apply } from '../../lib/theme'
import type { State } from '../../lib/types'
import { ether } from '../../lib/units'

// The approval window: one page's request, as the background read it, and the
// holder's answer. The origin shown is the browser's account of the page; the
// lines are the core's reading of the calls. Closing the window declines.

apply()
const app = document.getElementById('app')!
const id = new URLSearchParams(location.search).get('id') ?? ''
let note = ''

async function show(): Promise<void> {
  let approval: Approval
  let state: State
  try {
    ;[approval, state] = await Promise.all([ask({ type: 'ark:pending-approval', id }), ask({ type: 'ark:state' })])
  } catch (error) {
    app.replaceChildren(h('section', {}, h('p', { class: 'note bad' }, error instanceof Error ? error.message : String(error))))
    return
  }
  const answer = (approve: boolean) => void ask({ type: 'ark:approval', id, approve }).finally(() => window.close())
  const locked = state.stage !== 'unlocked'
  const password = h('input', { type: 'password', id: 'password', autocomplete: 'current-password' })
  const unlock = async (event: Event) => {
    event.preventDefault()
    try {
      const kept = (await browser.storage.local.get('vault')).vault as { sealed: string }
      const { sealed: _, ...opened } = await open(kept.sealed, password.value)
      await ask({ type: 'ark:unlock', opened })
      note = ''
    } catch (error) {
      note = error instanceof Error ? error.message : String(error)
    }
    void show()
  }
  const parts: (HTMLElement | false)[] = [
    h(
      'section',
      { class: 'review' },
      h('h2', {}, approval.title),
      h('p', { class: 'origin' }, approval.origin),
      fact('Chain', chainName(state.settings.chainId)),
      // Locked, the window shows nothing of the vault until the holder unlocks it here.
      !locked && state.account ? fact('Vault', state.account, state.balance ? ` · ${ether(state.balance)} ETH` : '') : false,
      ...approval.lines.map((l) => h('p', { class: l.warning ? 'line warning' : 'line' }, l.warning ? '⚠ ' : '', l.text)),
      approval.detail ? h('pre', { class: 'detail' }, approval.detail) : false,
      approval.needsVault && state.status && !state.status.deployed
        ? h('p', { class: 'line warning' }, '⚠ The vault does not exist on this chain yet; nothing could check this signature.')
        : false,
    ),
    locked
      ? h(
          'section',
          {},
          h('h2', {}, 'Unlock to answer'),
          h('form', { onsubmit: (e) => void unlock(e) }, password, h('div', { class: 'row' }, h('button', { type: 'submit', class: 'primary' }, 'Unlock'))),
        )
      : false,
    h('p', { class: 'note bad' }, note),
    h(
      'div',
      { class: 'row' },
      h('button', { type: 'button', class: 'primary', id: 'approve', disabled: locked && approval.kind !== 'connect', onclick: () => answer(true) }, approval.kind === 'connect' ? 'Connect' : approval.kind === 'switch' ? 'Switch' : approval.kind === 'send' ? 'Sign and send' : approval.kind === 'shielded' ? 'Prove and hand over' : 'Sign'),
      h('button', { type: 'button', id: 'decline', onclick: () => answer(false) }, 'Decline'),
    ),
  ]
  app.replaceChildren(...parts.filter((p): p is HTMLElement => p !== false))
}

void show()

// Chrome stops an idle service worker after thirty seconds, and with it the
// request this window answers: a word to it every twenty keeps it while the
// holder reads.
setInterval(() => void ask({ type: 'ark:ping' }).catch(() => undefined), 20_000)
