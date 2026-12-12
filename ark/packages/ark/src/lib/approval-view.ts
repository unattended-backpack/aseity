import { browser } from '#imports'
import { ask } from './ask'
import { chainName } from './chains'
import { fact, h } from './dom'
import { open } from './keystore'
import type { Approval } from './messages'
import type { State } from './types'
import { ether } from './units'

// One page's request, as the background read it, and the holder's answer: drawn
// in Ark's approval window, or in the side panel when one is open in the page's
// window. The origin shown is the browser's account of the page; the lines are
// the core's reading of the calls, or Ark's own. `done` runs once it is answered.

export async function showApproval(app: HTMLElement, id: string, done: () => void): Promise<void> {
  let note = ''
  const draw = async (): Promise<void> => {
    let approval: Approval
    let state: State
    try {
      ;[approval, state] = await Promise.all([ask({ type: 'ark:pending-approval', id }), ask({ type: 'ark:state' })])
    } catch (error) {
      app.replaceChildren(h('section', {}, h('p', { class: 'note bad' }, error instanceof Error ? error.message : String(error))))
      return
    }
    const answer = (approve: boolean) => void ask({ type: 'ark:approval', id, approve }).finally(done)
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
      void draw()
    }
    const parts: (HTMLElement | false)[] = [
      h(
        'section',
        { class: 'review' },
        h('h2', {}, approval.title),
        h('p', { class: 'origin' }, approval.origin),
        fact('Chain', chainName(state.settings.chainId)),
        // Locked, nothing of the vault is shown until the holder unlocks it here.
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
    if (locked) password.focus()
  }
  await draw()
}
