import { it, signer } from './name'
import { operatorPart, rpcPart } from './endpoints'
import { ask } from './ask'
import { fact, h, patch, said } from './dom'
import { gasPart, type GasPart } from './gas'
import { open, openBackup } from './keystore'
import { SENDING, type Approval } from './messages'
import type { State } from './types'
import { ether } from './units'

// One page's request, as the background read it, and the holder's answer: drawn
// in Ark's approval window, or in the side panel when one is open in the page's
// window. The origin shown is the browser's account of the page; the lines are
// the core's reading of the calls, or Ark's own. `done` runs once it is answered,
// with the state the answer made.
//
// It is drawn at once from the state read without the node; the node's answer,
// whether the vault is on the chain, fills it in place (`patch`). A button pressed is at work in the same frame, the request
// inert, until its answer is told.

/** Gives the browser a frame to show a button pressed, before work that holds the page (Argon2id). */
const painted = (): Promise<void> =>
  new Promise((resolve) => {
    requestAnimationFrame(() => setTimeout(resolve, 0))
    setTimeout(resolve, 60)
  })

export async function showApproval(app: HTMLElement, id: string, done: (after?: State) => void): Promise<void> {
  let note = ''
  /** A send's gas price: made once, kept across redraws. */
  let gas: GasPart | null = null
  /** Which of the request's views `app` shows: locked (its password) or open (the request). */
  let drawn = ''
  const press = (event?: Event) => {
    const button = event ? ((event as SubmitEvent).submitter ?? event.currentTarget) : null
    if (button instanceof HTMLButtonElement) {
      button.classList.add('pending')
      button.setAttribute('aria-busy', 'true')
    }
    app.inert = true
  }
  const release = () => {
    app.inert = false
    for (const button of app.querySelectorAll('.pending')) {
      button.classList.remove('pending')
      button.removeAttribute('aria-busy')
    }
  }
  const draw = async (): Promise<void> => {
    let approval: Approval
    let state: State
    try {
      ;[approval, state] = await Promise.all([ask({ type: 'ark:pending-approval', id }), ask({ type: 'ark:state', quick: true })])
    } catch (error) {
      release()
      app.replaceChildren(h('section', {}, h('p', { class: 'note bad', role: 'status' }, error instanceof Error ? error.message : String(error))))
      drawn = 'error'
      return
    }
    release()
    show(approval, state)
    // A hub's request shows nothing the node tells; any other, whether the vault is on the chain.
    if (state.reading && !approval.hub) {
      const shown = drawn
      void ask({ type: 'ark:state' }).then(
        (full) => {
          if (drawn === shown && !app.inert) show(approval, full)
        },
        () => undefined,
      )
    }
  }
  const show = (approval: Approval, state: State): void => {
    // Answered once: the button pressed at work at once, the request inert, until the views come back (`done`). A
    // hub's answer that cannot be kept (its node on another chain, or not answering) leaves the request as it is, with
    // why in its note, for the holder to put right or decline.
    const answer = (approve: boolean, event?: Event) => {
      press(event)
      // A send goes at the gas shown: what was just typed is kept first.
      void (approve && gas ? gas.saved() : Promise.resolve(undefined)).then((price) => ask({ type: 'ark:approval', id, approve, quick: true, ...(approve && approval.hub ? { choice: chosen() } : {}), ...(price ? { price } : {}) }).then(
        (after) => done(after),
        (error: unknown) => {
          if (!(approve && approval.hub)) return done()
          note = error instanceof Error ? error.message : String(error)
          release()
          show(approval, state)
          // Drawn again in place, the boxes keep what was typed: Use These is as they make it, to try again.
          changed()
        },
      ), (error: unknown) => {
        // A gas box that is no number: nothing is answered, and why is said under the buttons.
        note = error instanceof Error ? error.message : String(error)
        release()
        show(approval, state)
      })
    }
    // A hub's node and operators: the holder types or pastes them in; what the page suggests is listed under, to copy.
    // Both are needed: Use These waits until the node (if the chain has none) and one operator at least are given.
    const hub = approval.hub
    const ready = () => Boolean(hub) && (!rpc || rpc.input.value.trim() !== '') && operators!.values().length > 0
    const changed = () => {
      const approve = app.querySelector<HTMLButtonElement>('#approve')
      if (approve && hub) approve.disabled = !ready() || (locked && rpc !== null)
    }
    const rpc = hub && hub.node !== null ? rpcPart({ id: 'hub-node', suggestions: hub.node ? [hub.node] : [], lead: 'The page suggests:' }) : null
    rpc?.input.addEventListener('input', changed)
    const operators = hub ? operatorPart({ urls: hub.chosen, suggestions: hub.operators, lead: 'The page suggests:', changed }) : null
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
      press(event)
      await painted()
      try {
        const { sealed, seeded } = await ask({ type: 'ark:sealed' })
        if (seeded) {
          const { key, header } = await openBackup(sealed, password.value)
          await ask({ type: 'ark:unlock-seed', key, header, quick: true })
        } else {
          const { sealed: _, ...opened } = await open(sealed, password.value)
          await ask({ type: 'ark:unlock', opened, quick: true })
        }
        note = ''
      } catch (error) {
        note = error instanceof Error ? error.message : String(error)
        // Wrong, the same view says so in place: the password as typed, to correct.
        release()
        return show(approval, state)
      }
      void draw()
    }
    // Ark locked: the way back in, and nothing else. The request is shown once Ark is open, to approve or decline.
    if (state.locked) {
      return put('locked', [
        h(
          'section',
          {},
          h('form', { onsubmit: (e) => void unlock(e) }, h('label', { for: 'password' }, 'Password'), password, h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'primary', id: 'unlock' }, 'Unlock'))),
        ),
        h('p', { class: 'note bad', role: 'status' }, note),
      ], password)
    }
    // A page asked only that Ark be unlocked: unlocked, that is the answer.
    if (approval.kind === 'unlock') {
      answer(true)
      return
    }
    // The page asking comes first; then what it asks; then the answer, in the same box. A hub's node and operators are
    // answered as a transaction is: they show the node and the operators what the vault does.
    // What the request does, as Ark reads it, comes first, over a rule; then the page asking, and what it is asked of.
    const description = hub ? [] : [approval.title === SENDING ? false : h('p', { class: 'line' }, approval.title), ...approval.lines.map(said)].filter((p): p is HTMLElement => p !== false)
    const calls = approval.kind === 'send' ? (approval.calls ?? []) : []
    const many = calls.length > 1
    const parts: (HTMLElement | false)[] = [
      h(
        'section',
        { class: 'review' },
        ...(description.length ? [...description, h('hr', { class: 'divide' })] : []),
        h('p', { class: 'origin' }, approval.origin),
        ...(hub
          ? hubParts
          : ([
              // Locked, nothing of the vault is shown until the holder unlocks it here.
              !locked && state.account ? fact('From', state.account) : false,
              // Each call: what it calls, and the Ether it carries.
              calls.length ? fact('To', ...calls.map((c, k) => h('span', { class: 'call-to' }, many ? `${k + 1}. ${c.to}` : c.to))) : false,
              calls.length ? fact('Value', ...calls.map((c, k) => h('span', { class: 'call-value' }, `${many ? `${k + 1}. ` : ''}${ether(c.value || '0', 18)} Ether`))) : false,
              approval.detail ? h('pre', { class: 'detail' }, approval.detail) : false,
              // A send's gas, above its data: the node's estimate, or the holder's own.
              approval.kind === 'send' ? (gas ??= gasPart({ calls, ...(approval.sequence ? { sequence: true } : {}) })).slot() : false,
              // Each call's data as it is sent, whole: what the lines above were read from.
              approval.data?.length
                ? fact('Data', ...approval.data.map((d, k) => h('pre', { class: 'calldata', 'aria-label': approval.data!.length > 1 ? `Call ${k + 1}'s data` : 'Data' }, approval.data!.length > 1 ? `${k + 1}. ${d}` : d)))
                : false,
              // While the node is read, as the last read on this chain found it.
              approval.needsVault && (state.reading ? !(state.shape?.deployed ?? false) : state.status ? !state.status.deployed : false)
                ? h('p', { class: 'line warning' }, '⚠ The vault does not exist on this chain yet; nothing could check this signature.')
                : false,
            ] as (HTMLElement | false)[])),
        h('hr', { class: 'divide' }),
        h(
          'div',
          { class: 'stack' },
          h('button', { type: 'button', class: 'primary', id: 'approve', disabled: hub ? !ready() || (locked && rpc !== null) : locked && approval.kind !== 'connect', onclick: (e) => answer(true, e) }, approval.kind === 'connect' ? 'Connect' : approval.kind === 'switch' ? 'Switch' : approval.kind === 'send' ? 'Sign and Send' : approval.kind === 'shielded' ? 'Prove and Hand Over' : approval.kind === 'hub' ? 'Use These' : 'Sign'),
          h('button', { type: 'button', id: 'decline', onclick: (e) => answer(false, e) }, 'Decline'),
        ),
        // Why an answer could not be kept, under the buttons pressed: empty, it takes no room, and said, it moves
        // nothing above it.
        h('p', { class: 'note bad foot', role: 'status' }, note),
      ),
      locked && (approval.kind !== 'hub' || rpc !== null)
        ? h(
            'section',
            {},
            h('p', { class: 'soft' }, 'Unlock to answer.'),
            h('form', { onsubmit: (e) => void unlock(e) }, h('label', { for: 'password' }, 'Password'), password, h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'primary' }, 'Unlock'))),
          )
        : false,
    ]
    put(locked ? 'open-locked' : 'open', parts.filter((p): p is HTMLElement => p !== false), locked && (approval.kind !== 'hub' || rpc !== null) ? password : null)
  }
  /** The same view as drawn is changed in place, a field as typed; another replaces it, its field focused. */
  const put = (key: string, parts: HTMLElement[], focus: HTMLElement | null): void => {
    if (key === drawn) return patch(app, parts)
    app.replaceChildren(...parts)
    drawn = key
    focus?.focus()
  }
  await draw()
}
