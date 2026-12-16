import { it, signer } from './name'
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

const TRASH_SVG =
  '<svg aria-hidden="true" viewBox="0 0 20 20" fill="none"><path d="M3.5 5.5h13M8 5.5V3.5h4v2M5.5 5.5l.8 11h7.4l.8-11M8.5 8.5v5.5M11.5 8.5v5.5" stroke="currentColor" stroke-width="1.6"/></svg>'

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
      urls.length ? h('div', { class: 'suggested' }, h('p', { class: 'soft' }, 'The page suggests:'), ...urls.map((u) => h('div', {}, h('span', { class: 'mono' }, u), copyButton(u)))) : false
    const nodeInput = hub && hub.node !== null
      ? h('input', { type: 'text', id: 'hub-node', value: '', placeholder: 'wss:// or https://', autocomplete: 'off', spellcheck: 'false' })
      : null
    // The operators chosen: a list of numbered boxes, one added or deleted at a time.
    const list = h('div', { class: 'operator-list' })
    const renumber = () => list.querySelectorAll('.number').forEach((n, i) => (n.textContent = String(i + 1)))
    const addRow = (value = '', focus = true) => {
      const input = h('input', { type: 'text', class: 'operator', value, placeholder: 'wss:// or https://', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Operator URL' })
      const remove = h('button', { type: 'button', class: 'icon delete', title: 'Delete', 'aria-label': 'Delete this operator', onclick: () => (row.remove(), renumber()) })
      remove.innerHTML = TRASH_SVG
      const row = h('div', { class: 'operator-row numbered' }, h('span', { class: 'number', 'aria-hidden': 'true' }), input, remove)
      list.append(row)
      renumber()
      if (focus) input.focus()
    }
    const chosen = () => ({
      ...(nodeInput && nodeInput.value.trim() ? { node: nodeInput.value.trim() } : {}),
      operators: [...list.querySelectorAll('input.operator')].map((i) => (i as HTMLInputElement).value.trim()).filter(Boolean),
    })
    // The hub's request is the node and the operators themselves: the boxes to fill, in the request's own box.
    const hubParts: (HTMLElement | false)[] = hub
      ? [
          h('p', { class: 'soft' }, nodeInput ? 'This page requires you provide your Ethereum RPC URL and Operator URL.' : 'This page requires you provide your Operator URL.'),
          ...(nodeInput
            ? [
                h('hr', { class: 'divide' }),
                h('p', { class: 'soft' }, 'Provide an Ethereum node that you run and trust. Your security and privacy depend on it.'),
                h('label', { for: 'hub-node' }, 'Ethereum RPC URL'),
                nodeInput,
                suggested(hub.node ? [hub.node] : []),
              ]
            : []),
          h('hr', { class: 'divide' }),
          h('p', { class: 'soft' }, 'Operators form an offchain mempool of provers and relayers. Provide one you run and trust. Your privacy depends on it.'),
          h('label', {}, 'Operator URLs'),
          list,
          h('div', { class: 'stack' }, h('button', { type: 'button', id: 'add-operator', onclick: () => addRow() }, 'Add Another Operator')),
          suggested(hub.operators),
        ]
      : []
    // One box to start: most hubs have one operator.
    if (hub) addRow('', false)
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
    // Ark locked: the way back in, and nothing else. The request is shown once Ark is open, to approve or decline.
    if (state.locked) {
      app.replaceChildren(
        h(
          'section',
          {},
          h('p', { class: 'soft' }, signer.name ? `${signer.name} is locked. Its password opens every account.` : 'Locked. The password opens every account.'),
          h('form', { onsubmit: (e) => void unlock(e) }, h('label', { for: 'password' }, 'Password'), password, h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'primary', id: 'unlock' }, 'Unlock'))),
        ),
        h('p', { class: 'note bad' }, note),
      )
      password.focus()
      return
    }
    // A page asked only that Ark be unlocked: unlocked, that is the answer.
    if (approval.kind === 'unlock') {
      answer(true)
      return
    }
    // The page asking comes first; then what it asks; then the answer, in the same box. A hub's node and operators are
    // answered as a transaction is: they show the node and the operators what the vault does.
    const parts: (HTMLElement | false)[] = [
      h(
        'section',
        { class: 'review' },
        h('p', { class: 'origin' }, approval.origin),
        ...(hub
          ? hubParts
          : ([
              h('p', { class: 'line' }, approval.title),
              fact('Chain', chainName(state.settings.chainId)),
              // Locked, nothing of the vault is shown until the holder unlocks it here.
              !locked && state.account ? fact('Vault', state.account, state.balance ? ` · ${ether(state.balance)} ETH` : '') : false,
              ...approval.lines.map((l) => h('p', { class: l.warning ? 'line warning' : 'line' }, l.warning ? '⚠ ' : '', l.text)),
              approval.detail ? h('pre', { class: 'detail' }, approval.detail) : false,
              approval.needsVault && state.status && !state.status.deployed
                ? h('p', { class: 'line warning' }, '⚠ The vault does not exist on this chain yet; nothing could check this signature.')
                : false,
            ] as (HTMLElement | false)[])),
        h('p', { class: 'note bad' }, note),
        h('hr', { class: 'divide' }),
        h(
          'div',
          { class: 'stack' },
          h('button', { type: 'button', class: 'primary', id: 'approve', disabled: locked && approval.kind !== 'connect' && approval.kind !== 'hub', onclick: () => answer(true) }, approval.kind === 'connect' ? 'Connect' : approval.kind === 'switch' ? 'Switch' : approval.kind === 'send' ? 'Sign and Send' : approval.kind === 'shielded' ? 'Prove and Hand Over' : approval.kind === 'hub' ? 'Use These' : 'Sign'),
          h('button', { type: 'button', id: 'decline', onclick: () => answer(false) }, 'Decline'),
        ),
      ),
      locked && approval.kind !== 'hub'
        ? h(
            'section',
            {},
            h('p', { class: 'soft' }, 'Unlock to answer.'),
            h('form', { onsubmit: (e) => void unlock(e) }, h('label', { for: 'password' }, 'Password'), password, h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'primary' }, 'Unlock'))),
          )
        : false,
    ]
    app.replaceChildren(...parts.filter((p): p is HTMLElement => p !== false))
    if (locked && approval.kind !== 'hub') password.focus()
  }
  await draw()
}
