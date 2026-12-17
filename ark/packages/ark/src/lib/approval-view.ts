import { it, signer } from './name'
import { operatorPart, rpcPart } from './endpoints'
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
    // Answered once: the buttons go off at once, and the request stays until the views come back (`done`).
    const answer = (approve: boolean) => {
      for (const button of app.querySelectorAll<HTMLButtonElement>('.review button')) button.disabled = true
      void ask({ type: 'ark:approval', id, approve, ...(approve && approval.hub ? { choice: chosen() } : {}) }).finally(done)
    }
    // A hub's node and operators: the holder types or pastes them in; what the page suggests is listed under, to copy.
    // Both are needed: Use These waits until the node (if the chain has none) and one operator at least are given.
    const hub = approval.hub
    const ready = () => Boolean(hub) && (!rpc || rpc.input.value.trim() !== '') && operators!.values().length > 0
    const changed = () => {
      const approve = app.querySelector<HTMLButtonElement>('#approve')
      if (approve && hub) approve.disabled = !ready()
    }
    const rpc = hub && hub.node !== null ? rpcPart({ id: 'hub-node', suggestions: hub.node ? [hub.node] : [], lead: 'The page suggests:' }) : null
    rpc?.input.addEventListener('input', changed)
    const operators = hub ? operatorPart({ suggestions: hub.operators, lead: 'The page suggests:', changed }) : null
    const chosen = () => ({
      ...(rpc && rpc.input.value.trim() ? { node: rpc.input.value.trim() } : {}),
      operators: operators?.values() ?? [],
    })
    // The hub's request is the node and the operators themselves: the boxes to fill, in the request's own box.
    const hubParts: (HTMLElement | false)[] = hub
      ? [
          h('p', { class: 'soft' }, rpc ? 'This page requires you provide your Ethereum RPC URL and Operator URL.' : 'This page requires you provide your Operator URL.'),
          ...(rpc ? [h('hr', { class: 'divide' }), ...rpc.parts] : []),
          h('hr', { class: 'divide' }),
          ...operators!.parts,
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
          h('button', { type: 'button', class: 'primary', id: 'approve', disabled: hub ? !ready() : locked && approval.kind !== 'connect', onclick: () => answer(true) }, approval.kind === 'connect' ? 'Connect' : approval.kind === 'switch' ? 'Switch' : approval.kind === 'send' ? 'Sign and Send' : approval.kind === 'shielded' ? 'Prove and Hand Over' : approval.kind === 'hub' ? 'Use These' : 'Sign'),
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
