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
    const answer = (approve: boolean) =>
      void ask({ type: 'ark:approval', id, approve, ...(approve && approval.hub ? { choice: chosen() } : {}) }).finally(done)
    // A hub's node and operators: the holder types or pastes them in; what the page suggests is listed beside, to copy.
    const hub = approval.hub
    const copyButton = (text: string): HTMLElement =>
      h('button', { type: 'button', class: 'link', onclick: (e) => (void navigator.clipboard.writeText(text), ((e.currentTarget as HTMLElement).textContent = 'Copied')) }, 'Copy')
    const suggested = (urls: string[]): HTMLElement | false =>
      urls.length ? h('div', { class: 'suggested' }, h('p', { class: 'soft small' }, 'The page suggests:'), ...urls.map((u) => h('div', {}, h('span', { class: 'mono' }, u), copyButton(u)))) : false
    const nodeInput = hub && hub.node !== null
      ? h('input', { type: 'text', id: 'hub-node', value: '', placeholder: 'https://', autocomplete: 'off', spellcheck: 'false' })
      : null
    // The operators chosen: a list of boxes, one added or removed at a time.
    const list = h('div', { class: 'operator-list' })
    const addRow = (value = '') => {
      const input = h('input', { type: 'text', class: 'operator', value, placeholder: 'wss:// or https://', autocomplete: 'off', spellcheck: 'false' })
      const row = h('div', { class: 'operator-row' }, input, h('button', { type: 'button', class: 'link', onclick: () => row.remove() }, 'Remove'))
      list.append(row)
      input.focus()
    }
    const chosen = () => ({
      ...(nodeInput && nodeInput.value.trim() ? { node: nodeInput.value.trim() } : {}),
      operators: [...list.querySelectorAll('input.operator')].map((i) => (i as HTMLInputElement).value.trim()).filter(Boolean),
    })
    const hubParts: (HTMLElement | false)[] = hub
      ? [
          nodeInput
            ? h(
                'section',
                {},
                h('h2', {}, `Node for ${chainName(hub.chainId)}`),
                h('p', { class: 'soft small' }, 'Ark has none for this chain. The node sees every address and machine you ask about: use one you run or trust. Paste its URL; empty, none.'),
                nodeInput,
                suggested(hub.node ? [hub.node] : []),
              )
            : false,
          h(
            'section',
            { class: 'operators' },
            h('h2', {}, 'Operators for this hub'),
            h('p', { class: 'soft small' }, 'An operator sees the payments you hand it and the machines you watch, and posts nothing for you. Add those you choose; none is asked anything until you do. None is a choice too.'),
            list,
            h('div', { class: 'row' }, h('button', { type: 'button', id: 'add-operator', onclick: () => addRow() }, 'Add an operator')),
            suggested(hub.operators),
          ),
        ]
      : []
    const locked = state.stage !== 'unlocked'
    const password = h('input', { type: 'password', id: 'password', autocomplete: 'current-password' })
    const unlock = async (event: Event) => {
      event.preventDefault()
      try {
        const { sealed } = await ask({ type: 'ark:sealed' })
        const { sealed: _, ...opened } = await open(sealed, password.value)
        await ask({ type: 'ark:unlock', opened })
        note = ''
      } catch (error) {
        note = error instanceof Error ? error.message : String(error)
      }
      void draw()
    }
    // Ark locked: the way back in, and nothing else. The request is shown once Ark is open; declining needs nothing.
    if (state.locked) {
      app.replaceChildren(
        h(
          'section',
          {},
          h('h2', {}, 'Locked'),
          h('p', { class: 'soft small' }, 'Ark is locked. Its password opens every account; a page\'s request waits behind it.'),
          h('form', { onsubmit: (e) => void unlock(e) }, h('label', { for: 'password' }, 'Ark\'s password'), password, h('div', { class: 'row' }, h('button', { type: 'submit', class: 'primary', id: 'unlock' }, 'Unlock'))),
        ),
        h('p', { class: 'note bad' }, note),
        h('div', { class: 'row' }, h('button', { type: 'button', id: 'decline', onclick: () => answer(false) }, 'Decline')),
      )
      password.focus()
      return
    }
    // A page asked only that Ark be unlocked: unlocked, that is the answer.
    if (approval.kind === 'unlock') {
      answer(true)
      return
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
      ...hubParts,
      locked && approval.kind !== 'hub'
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
        h('button', { type: 'button', class: 'primary', id: 'approve', disabled: locked && approval.kind !== 'connect' && approval.kind !== 'hub', onclick: () => answer(true) }, approval.kind === 'connect' ? 'Connect' : approval.kind === 'switch' ? 'Switch' : approval.kind === 'send' ? 'Sign and send' : approval.kind === 'shielded' ? 'Prove and hand over' : approval.kind === 'hub' ? 'Use these' : 'Sign'),
        h('button', { type: 'button', id: 'decline', onclick: () => answer(false) }, 'Decline'),
      ),
    ]
    app.replaceChildren(...parts.filter((p): p is HTMLElement => p !== false))
    if (locked && approval.kind !== 'hub') password.focus()
  }
  await draw()
}
