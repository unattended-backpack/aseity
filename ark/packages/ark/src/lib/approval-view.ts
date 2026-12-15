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
    // A hub's node and operators: what the page suggests, to choose from; nothing ticked until the holder ticks it.
    const hub = approval.hub
    const nodeInput = hub?.node !== null && hub
      ? h('input', { type: 'text', id: 'hub-node', value: hub.node ?? '', placeholder: 'https://', autocomplete: 'off', spellcheck: 'false' })
      : null
    const ticks = (hub?.operators ?? []).map((url) => ({ url, box: h('input', { type: 'checkbox', value: url }) }))
    const another = hub ? h('input', { type: 'text', id: 'hub-operator', placeholder: 'another operator: wss:// or https://', autocomplete: 'off', spellcheck: 'false' }) : null
    const chosen = () => ({
      ...(nodeInput && nodeInput.value.trim() ? { node: nodeInput.value.trim() } : {}),
      operators: [...ticks.filter((t) => t.box.checked).map((t) => t.url), ...(another?.value.trim() ? [another.value.trim()] : [])],
    })
    const hubParts: (HTMLElement | false)[] = hub
      ? [
          nodeInput
            ? h(
                'section',
                {},
                h('h2', {}, `Node for ${chainName(hub.chainId)}`),
                h('p', { class: 'soft small' }, 'Ark has none for this chain. The node sees every address and machine you ask about: use one you run or trust. The page suggests the one below; change it, or leave it empty for none.'),
                nodeInput,
              )
            : false,
          h(
            'section',
            { class: 'operators' },
            h('h2', {}, 'Operators for this hub'),
            h('p', { class: 'soft small' }, 'An operator sees the payments you hand it and the machines you watch, and posts nothing for you. Tick those you choose; none is ticked until you do, and none is asked anything until then.'),
            ...ticks.map((t) => h('label', { class: 'tick' }, t.box, h('span', { class: 'mono' }, t.url))),
            !ticks.length ? h('p', { class: 'soft small' }, 'The page suggests none.') : false,
            another,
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
