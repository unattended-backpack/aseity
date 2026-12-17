import { it, its, signer } from './name'
import { OPERATOR_HINT, operatorPart, rpcPart } from './endpoints'
import { browser } from '#imports'
import { ask } from './ask'
import { showApproval } from './approval-view'
import { CHAINS, chainName, explorerTx } from './chains'
import { fact, h, patch, short, skeleton } from './dom'
import { create, open } from './keystore'
import { apply, toggle } from './theme'
import type { Call, Entry, Line, State } from './types'
import { ether, gwei, parseEther, parseGwei } from './units'

// Ark's views: onboarding, unlocking, the vault and its accounts, in the popup, the side panel, or a page that runs
// Ark itself. They hold no key: the background does, and is asked for everything (`./ask.ts`). The password is typed
// here and stretched here (./keystore.ts), and never leaves this page.


/** What mounting Ark's views gives its host: a page's request shown in their place, and a fresh look. */
export interface Mounted {
  takeOver: (id: string) => void
  /** The request `id` is answered; `after`, the state its answer made, if known. */
  answered: (id: string, after?: State) => void
  answeringNow: () => boolean
  refresh: () => void
  /** Locks Ark: every account. */
  lock: () => void
  /** Shows Ark's accounts: to rename, remove or add one. */
  showAccounts: () => void
}

export interface MountOptions {
  /** The account in use beside Ark's name, which opens the accounts: off where the host shows its own. */
  accountChip?: boolean
  /** Ark's top bar (its name, the account, the lock, the theme): off where the host has its own. */
  topBar?: boolean
}

const LOCK_SVG = `<svg aria-hidden="true" viewBox="0 0 20 20" fill="none"><path d="M6 9V6.5a4 4 0 1 1 8 0V9" stroke="currentColor" stroke-width="1.6"/><rect x="4" y="9" width="12" height="8.5" stroke="currentColor" stroke-width="1.6"/></svg>`
const THEME_SVG = `<svg class="sun" aria-hidden="true" viewBox="0 0 20 20" fill="none"><path d="m4.7 14.167-.592.591a.833.833 0 0 0 0 1.175.833.833 0 0 0 1.175 0l.592-.591A.833.833 0 0 0 4.7 14.167ZM4.167 10a.833.833 0 0 0-.834-.833H2.5a.833.833 0 0 0 0 1.666h.833A.833.833 0 0 0 4.167 10ZM10 4.167a.833.833 0 0 0 .833-.834V2.5a.833.833 0 1 0-1.666 0v.833a.833.833 0 0 0 .833.834ZM4.7 5.875a.833.833 0 0 0 1.175 0 .833.833 0 0 0 0-1.175l-.592-.592a.833.833 0 0 0-1.175 1.175l.592.592Zm10 .242a.833.833 0 0 0 .583-.242l.592-.592a.835.835 0 0 0-.574-1.465.833.833 0 0 0-.601.29l-.533.592a.833.833 0 0 0 0 1.175.833.833 0 0 0 .55.242H14.7Zm2.8 3.05h-.833a.833.833 0 0 0 0 1.666h.833a.833.833 0 0 0 0-1.666ZM10 15.833a.834.834 0 0 0-.833.834v.833a.833.833 0 0 0 1.666 0v-.833a.833.833 0 0 0-.833-.834Zm5.3-1.666a.834.834 0 0 0-1.133 1.133l.591.592a.833.833 0 0 0 1.175 0 .833.833 0 0 0 0-1.175l-.633-.55ZM10 5.417A4.583 4.583 0 1 0 14.583 10 4.592 4.592 0 0 0 10 5.417Zm0 7.5a2.917 2.917 0 1 1 0-5.834 2.917 2.917 0 0 1 0 5.834Z" fill="currentColor"/></svg><svg class="moon" aria-hidden="true" viewBox="0 0 20 20" fill="none"><path fill-rule="evenodd" clip-rule="evenodd" d="M15.557 9.542a.75.75 0 0 1 .441.729 6.798 6.798 0 1 1-7.214-7.186.75.75 0 0 1 .548 1.307l-.149.133a3.786 3.786 0 0 0 5.364 5.344l.172-.173a.75.75 0 0 1 .838-.154ZM14.063 12a5.297 5.297 0 0 1-2.195.476 5.285 5.285 0 0 1-4.822-7.44A5.297 5.297 0 1 0 14.063 12Z" fill="currentColor"/></svg>`

/**
 * Ark's views, in `host`: its top bar (the account in use, the lock, the theme), the views, and the verse. The popup,
 * the side panel and a page that runs Ark itself (an embedded wallet's drawer) mount the same views; each asks its
 * own background (`lib/ask.ts`).
 */
export function mount(host: HTMLElement, options: MountOptions = {}): Mounted {
const chip = options.accountChip !== false && options.topBar !== false
apply()
const lockButton = h('button', { type: 'button', class: 'icon', id: 'lock', title: 'Lock', 'aria-label': 'Lock', hidden: true })
lockButton.innerHTML = LOCK_SVG
const themeButton = h('button', { type: 'button', class: 'icon theme', id: 'theme', title: 'Switch theme', 'aria-label': 'Switch theme' })
themeButton.innerHTML = THEME_SVG
themeButton.addEventListener('click', toggle)
const accountButton = h('button', { type: 'button', class: 'account-chip', id: 'accounts', title: 'Accounts', hidden: true, onclick: () => go({ name: 'accounts' }) }, 'Accounts')
lockButton.addEventListener('click', (e) => void act(() => ask({ type: 'ark:lock', quick: true }), { name: 'home' }, e))
const app = h('div', { id: 'app' })
host.replaceChildren(
  ...(options.topBar === false ? [] : [h('div', { class: 'top' }, h('h1', {}, signer.name), accountButton, h('span', { class: 'spacer' }), lockButton, themeButton)]),
  app,
  h('p', { class: 'note verse' }, 'By faith Noah, being warned of God of things not seen as yet, moved with fear, prepared an ark to the saving of his house.'),
)

/**
 * RPC URLs to copy into the box, by chain id, from the suggestions.json Ark
 * ships with. They are only shown: Ark asks none of them anything until the
 * holder puts one in the box and presses Use.
 */
let suggested: Record<string, string[]> = {}
/** Read before the first view is drawn, so that the list is there from its first frame. */
const suggestions = fetch(browser.runtime.getURL('/suggestions.json'))
  .then((r) => r.json() as Promise<{ rpc?: Record<string, unknown> }>)
  .then((j) => {
    for (const [id, list] of Object.entries(j.rpc ?? {})) {
      if (Array.isArray(list)) suggested[id] = list.filter((u): u is string => typeof u === 'string')
    }
  })
  .catch(() => undefined)
const MIN_PASSWORD = 12

type View =
  | { name: 'home' }
  | { name: 'send'; draft?: { to: string; amount: string; data: string } }
  | { name: 'review'; calls: Call[]; lines: Line[]; rotation?: boolean }
  | { name: 'receive' }
  | { name: 'history' }
  | { name: 'resign'; entry: Entry; least: string; paid: string }
  | { name: 'settings' }
  | { name: 'import' }
  | { name: 'accounts' }
  | { name: 'rename'; id: string; was: string }
  | { name: 'remove'; id: string; was: string; account?: string }

let state: State | undefined
let view: View = { name: 'home' }
/** The view's note: a notice, an error, or (`node`) what the node said when it was last read. */
let note: { text: string; bad: boolean; node?: boolean } | undefined
/** The backup file chosen in the import view: kept while the view is drawn again, as after a wrong password. */
let chosen: { name: string; text: string } | null = null
/** A button pressed and at work: nothing else is pressed, and nothing is drawn under it, until it is done. */
let pending = false
/** A page's request shown in place of the views: in the side panel, which takes it over from the approval window. */
let answering: string | null = null
/** Which view `app` shows (`keyOf`): drawn again as the same, it is changed in place (`patch`); another, replaced. */
let drawn = ''
/** Counts the states an action gave: a read begun before the last of them is too old to draw. */
let epoch = 0

/** Shows a page's request in place of the views until it is answered, or answered elsewhere. */
function takeOver(id: string): void {
  answering = id
  drawn = 'request'
  void showApproval(app, id, (after) => answered(id, after))
}

/** Whether a page's request is shown in place of the views. */
const answeringNow = (): boolean => answering !== null

/**
 * The request `id` is answered: the views come back at once, drawn from the state the answer made (`after`, or read
 * without the node), with skeletons where the node is still to tell; what it tells fills them in place. The request
 * stays, its button at work, only for that local read.
 */
async function answered(id: string, after?: State): Promise<void> {
  if (answering !== id) return
  const now = after ?? (await ask({ type: 'ark:state', quick: true }).catch(() => undefined))
  if (answering !== id) return
  answering = null
  // The request's button was at work, the views inert: they come back ready.
  release()
  if (now) given(now)
  render()
  void read()
}

/** A state an action, or a read without the node, gave: the newest, which a read begun before it does not undo. */
function given(s: State): void {
  epoch++
  state = s
  if (s.error) note = { text: s.error, bad: true, node: true }
}

/** A full read: the node's part of the state, filled into the view in place. */
async function read(): Promise<void> {
  const at = epoch
  try {
    const full = await ask({ type: 'ark:state' })
    if (at !== epoch) return
    taken(full)
    if (!pending) render()
  } catch {
    // Read again on the next look.
  }
}

/** The state as the node told it: its error is the view's note, and gone once the node answers again. */
function taken(full: State): void {
  state = full
  if (full.error) note = { text: full.error, bad: true, node: true }
  else if (note?.node) note = undefined
}

function go(next: View): void {
  view = next
  chosen = null
  note = undefined
  render()
  // A screen opened shows the state as it is now: drawn at once from the last read, then filled in place from a new one.
  void read()
}

/** Gives the browser a frame to show a button pressed, before work that holds the page (Argon2id, in this page). */
const painted = (): Promise<void> =>
  new Promise((resolve) => {
    requestAnimationFrame(() => setTimeout(resolve, 0))
    setTimeout(resolve, 60)
  })

/** The field typed in when a button was pressed: focused again once the work is done, if it is still there. */
let typing: HTMLElement | null = null

/**
 * A button pressed: at work in the same frame (its box and label kept, a band sweeping across it), `what` said in the
 * view's note line, and the view inert until it is done (`release`). Nothing moves.
 */
function press(event?: Event, what = ''): void {
  pending = true
  const focused = (host.getRootNode() as Document | ShadowRoot).activeElement
  typing = focused instanceof HTMLInputElement || focused instanceof HTMLTextAreaElement ? focused : null
  const button = event ? ((event as SubmitEvent).submitter ?? event.currentTarget) : null
  if (button instanceof HTMLButtonElement) {
    button.classList.add('pending')
    button.setAttribute('aria-busy', 'true')
  }
  app.inert = true
  const line = what ? app.querySelector<HTMLElement>('.note[role=status]') : null
  if (line) {
    line.className = 'note working'
    line.textContent = what
  }
}

function release(): void {
  pending = false
  app.inert = false
  for (const button of host.querySelectorAll('.pending')) {
    button.classList.remove('pending')
    button.removeAttribute('aria-busy')
  }
  if (typing?.isConnected) queueMicrotask(() => typing?.isConnected && typing.focus())
}

/**
 * Runs a request that answers with the state, its button at work meanwhile; then the view it leads to, drawn at once,
 * the node's part filled in after. Its error or notice is the view's note.
 */
async function act(work: () => Promise<State>, then: View = { name: 'home' }, event?: Event, what = ''): Promise<void> {
  press(event, what)
  await painted()
  let done = false
  try {
    const s = await work()
    given(s)
    view = then
    note = s.notice ? { text: s.notice, bad: false } : s.error ? { text: s.error, bad: true, node: true } : undefined
    done = true
  } catch (error) {
    note = { text: error instanceof Error ? error.message : String(error), bad: true }
  }
  release()
  render(done)
  if (done && state?.reading) void read()
}

/** Says `text` in the view's note line, in place. */
function say(text: string, bad = true): void {
  note = { text, bad }
  render()
}

/** The view's note line: kept, empty or not, so that a note coming later moves nothing (ark.css). */
const noteLine = (): HTMLElement => h('p', { class: `note ${note?.bad ? 'bad' : 'good'}`, role: 'status' }, note?.text ?? '')

const back = (to: View = { name: 'home' }): HTMLElement =>
  h('button', { type: 'button', class: 'link', onclick: () => go(to) }, '← Back')

const copy = (text: string, label = text): HTMLElement =>
  h(
    'button',
    {
      type: 'button',
      class: /^0x[0-9a-fA-F]{40}$/.test(label) ? 'copy hex' : 'copy',
      title: 'Copy',
      // Kept in place only for the same text: what it copies is fixed when it is made.
      'data-key': text,
      onclick: (event) => {
        void navigator.clipboard.writeText(text)
        ;(event.currentTarget as HTMLElement).dataset.copied = 'true'
      },
    },
    label,
  )

/** One number for each view object: a review or a resignation is its own view, never another's changed in place. */
const serials = new WeakMap<object, number>()
let serial = 0
const serialOf = (o: object): number => serials.get(o) ?? (serials.set(o, ++serial), serial)

/** Which view the state and `view` draw: the same key is drawn again in place, another replaces it. */
function keyOf(s: State): string {
  if (s.locked) return 'locked'
  const own = ['review', 'resign', 'rename', 'remove'].includes(view.name) ? `:${serialOf(view)}` : ''
  return `${s.stage}:${s.opened === true}:${view.name}${own}`
}

/**
 * Draws the views. Drawn again as the same view, they are changed in place: a skeleton filled, a note said, nothing
 * else touched. `all`: the holder's own boxes too (after what was typed in them was kept).
 */
function render(all = false): void {
  if (answering) return
  lockButton.hidden = state?.stage !== 'unlocked'
  const using = state?.accounts?.find((a) => a.current)
  accountButton.textContent = using ? using.name : 'Accounts'
  accountButton.hidden = !state || !chip || state.locked === true
  const key = state ? keyOf(state) : 'sketch'
  const parts = state ? views(state) : sketch()
  if (key === drawn) patch(app, parts, all)
  else {
    app.replaceChildren(...parts)
    drawn = key
  }
  remember()
}

function views(s: State): HTMLElement[] {
  // Locked, Ark offers one thing: its password. Nothing of its accounts, and nothing else to do.
  if (s.locked) {
    view = { name: 'home' }
    return lockedView()
  }
  if (view.name === 'accounts') return accountsView(s)
  if (view.name === 'rename') return renameView(view)
  if (view.name === 'remove') return removeView(view)
  const screens = {
    new: () => (view.name === 'import' ? importView() : s.opened ? another() : welcome()),
    locked: () => lockedView(),
    unlocked: () => unlockedView(s),
  }
  return screens[s.stage]()
}

// ---------------------------------------------------------------------------
// The first frame
// ---------------------------------------------------------------------------

/**
 * What the views opened next will most likely show first, as last drawn in this browser: Ark locked, or the vault's
 * home (a view opens on it) with its parts that come and go.
 */
interface Last {
  v?: 'home' | 'locked'
  node?: boolean
  notDeployed?: boolean
  keys?: boolean
  /** No backup holds the keystore as it is: its alarm. */
  unsaved?: boolean
  headEmpty?: boolean
}
const LAST = 'ark:last-view'
let lastKept = ''

/** Keeps the shape of the view drawn, never what it shows: no address, no balance, no name. */
function remember(): void {
  const s = state
  if (!s) return
  const last: Last = s.locked || s.stage === 'locked'
    ? { v: 'locked' }
    : s.stage === 'unlocked'
      ? {
          v: 'home',
          node: Boolean(s.settings.rpcUrl),
          notDeployed: notDeployed(s),
          keys: Boolean(s.settings.rpcUrl) && (s.keyCount ?? 0) > 1,
          unsaved: !s.backedUp,
          headEmpty: Boolean(s.settings.rpcUrl) && headEmpty(s),
        }
      : {}
  const text = JSON.stringify(last)
  if (text === lastKept) return
  lastKept = text
  try {
    localStorage.setItem(LAST, text)
  } catch {
    // Not kept: the next first frame is empty until the state comes.
  }
}

/**
 * The first frame, before the state is read: the last view's shape in skeletons (Ark's locked view, or the vault's
 * home with its buttons), so that the real one takes the same boxes. Nothing known of the last, nothing is drawn.
 */
function sketch(): HTMLElement[] {
  let last: Last = {}
  try {
    last = JSON.parse(localStorage.getItem(LAST) ?? '{}') as Last
  } catch {
    // Nothing known.
  }
  const hidden = (element: HTMLElement) => h('div', { class: 'skeleton block', 'aria-hidden': 'true' }, element)
  if (last.v === 'locked') {
    return [
      h(
        'section',
        { 'aria-busy': 'true' },
        h('p', { class: 'soft' }, skeleton(signer.name ? `${signer.name} is locked. Its password opens every account.` : 'Locked. The password opens every account.')),
        h('label', {}, 'Password'),
        hidden(h('input', { type: 'password', tabindex: '-1' })),
        h('div', { class: 'stack' }, hidden(h('button', { type: 'button', class: 'primary', tabindex: '-1' }, 'Unlock'))),
      ),
      noteLine(),
    ]
  }
  if (last.v === 'home') {
    return [
      h(
        'section',
        { 'aria-busy': 'true' },
        fact('Address', skeleton('0x0000000000000000000000000000000000000000', 'hex')),
        last.node ? fact('Balance', skeleton('0.000000 ETH')) : false,
        fact('Chain', skeleton('Sepolia')),
        last.notDeployed ? h('p', { class: 'soft' }, skeleton(NOT_DEPLOYED)) : false,
        last.keys ? h('p', { class: 'soft' }, skeleton('Signs with key 1 of 2 on this chain.')) : false,
        h('div', { class: 'stack' }, ...['Send', 'Receive', 'History', 'Settings'].map((label, i) => hidden(h('button', { type: 'button', class: i === 0 ? 'primary' : undefined, tabindex: '-1' }, label)))),
      ),
      last.unsaved ? h('div', { class: 'alarm' }, 'No backup holds this keystore as it is now. ', h('button', { type: 'button', class: 'link', tabindex: '-1' }, 'Export one.')) : false,
      last.headEmpty
        ? h('div', { class: 'alarm' }, skeleton("The relay chain's head holds nothing. Send it 0.01 ETH once, from any wallet or faucet; the vault funds every head after it."), h('br'), skeleton(ADDRESS_SAMPLE, 'hex'))
        : false,
      last.node
        ? h(
            'section',
            { 'aria-busy': 'true' },
            fact(h('span', {}, 'Relay chain head, address ', skeleton('0')), skeleton(short(ADDRESS_SAMPLE)), ' · ', skeleton('0.000000 ETH')),
            h('p', { class: 'soft' }, 'An ordinary address that submits your next transaction and is never used again. It holds only what the vault paid it.'),
          )
        : false,
      noteLine(),
    ].filter((p): p is HTMLElement => p !== false)
  }
  return [noteLine()]
}

// ---------------------------------------------------------------------------
// The node
// ---------------------------------------------------------------------------

/** Where Ark reads the chain: the RPC URL the holder gave it, and no other. */
function rpcBox(s: State): HTMLElement {
  const here = s.settings.rpcUrl
  const good = Boolean(here) && !s.error
  const rpc = rpcPart({ id: 'rpc', value: here, suggestions: suggested[String(s.settings.chainId)] ?? [], lead: 'Suggested:' })
  const button = h('button', { type: 'submit', class: 'primary', id: 'use' }, 'Use')
  // The node is asked at once, to check it: the button at work, the note saying so.
  const use = (url: string, event: Event) => void act(() => ask({ type: 'ark:node', url, quick: true }), view, event, url ? 'Checking the node' : 'Forgetting the node')
  // As in a hub's request: the description, the label and its box, what is suggested; then how the node answers.
  return h(
    'section',
    { class: 'rpc' },
    h(
      'form',
      { onsubmit: (e) => (e.preventDefault(), use(rpc.input.value, e)) },
      ...rpc.parts,
      h(
        'p',
        { class: 'standing' },
        h('i', { class: `dot ${s.reading ? '' : good ? 'ok' : 'bad'}` }),
        h('span', { id: 'standing' }, s.reading ? skeleton('Connected.') : good ? 'Connected.' : here ? 'Not answering.' : 'Not connected.'),
        here ? h('button', { type: 'button', class: 'link', id: 'forget', onclick: (e) => use('', e) }, 'Forget') : false,
      ),
      h('hr', { class: 'divide' }),
      h('div', { class: 'stack' }, button),
    ),
  )
}

// ---------------------------------------------------------------------------
// Onboarding and unlocking
// ---------------------------------------------------------------------------

/** Another account's vault, Ark unlocked: made here and sealed under Ark's one password, which is not asked again. */
function another(): HTMLElement[] {
  return [
    h(
      'section',
      {},
      h('p', { class: 'soft' }, `A smart account of its own, sealed under ${its()} password, which opens every account: no other password. A backup is opened with its own password, then sealed under ${its()}.`),
      h('div', { class: 'stack' },
        h('button', { type: 'button', class: 'primary', id: 'create', onclick: (e) => void act(() => ask({ type: 'ark:vault-new', quick: true }), { name: 'home' }, e, 'Making a leanSPHINCS key and sealing it') }, 'Create Account'),
        h('button', { type: 'button', id: 'import', onclick: () => go({ name: 'import' }) }, 'Import Backup'),
      ),
    ),
    noteLine(),
  ]
}

function welcome(): HTMLElement[] {
  const password = h('input', { type: 'password', id: 'password', autocomplete: 'new-password', placeholder: `at least ${MIN_PASSWORD} characters` })
  const again = h('input', { type: 'password', id: 'again', autocomplete: 'new-password' })
  const submit = async (event: Event) => {
    event.preventDefault()
    if (password.value.length < MIN_PASSWORD) return say(`A password of at least ${MIN_PASSWORD} characters: it alone guards the keystore.`)
    if (password.value !== again.value) return say('The two passwords differ.')
    await act(async () => ask({ type: 'ark:create', opened: await create(password.value), quick: true }), { name: 'home' }, event, 'Making a leanSPHINCS key and sealing it')
  }
  return [
    h(
      'section',
      {},
      h('p', { class: 'soft' }, 'Create and manage an embedded post-quantum smart contract account signing with keys stored in the browser.'),
      h(
        'form',
        { onsubmit: (e) => void submit(e) },
        h('label', { for: 'password' }, 'Password'),
        password,
        h('label', { for: 'again' }, 'Repeat'),
        again,
        h('div', { class: 'stack' },
          h('button', { type: 'submit', class: 'primary', id: 'create' }, 'Create Account'),
          h('button', { type: 'button', id: 'import', onclick: () => go({ name: 'import' }) }, 'Import Backup'),
        ),
      ),
    ),
    noteLine(),
  ]
}

function importView(): HTMLElement[] {
  // The backup is a file: chosen with the button, read here, and named on the button once chosen.
  const file = h('input', { type: 'file', accept: '.json,application/json', hidden: true })
  const pick = h('button', { type: 'button', id: 'import-file', onclick: () => file.click() }, chosen?.name ?? 'Import File')
  file.addEventListener('change', () => {
    const picked = file.files?.[0]
    if (!picked) return
    void picked.text().then((text) => {
      chosen = { name: picked.name, text }
      pick.textContent = picked.name
    })
  })
  const password = h('input', { type: 'password', id: 'password', autocomplete: 'current-password' })
  const submit = async (event: Event) => {
    event.preventDefault()
    const backup = chosen
    if (!backup) return say('Choose the backup file first.')
    await act(async () => ask({ type: 'ark:create', opened: await open(backup.text.trim(), password.value), imported: true, quick: true }), { name: 'home' }, event, 'Opening the backup')
  }
  return [
    back(),
    h(
      'section',
      {},
      h(
        'form',
        { onsubmit: (e) => void submit(e) },
        file,
        h('div', { class: 'stack first' }, pick),
        h('label', { for: 'password' }, 'Password'),
        password,
        h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'primary', id: 'import' }, 'Import')),
      ),
    ),
    noteLine(),
  ]
}

function lockedView(): HTMLElement[] {
  // Ark unlocked and this account still locked: its keystore is sealed under a password of its own, from before Ark
  // had one. Opened once with it, it is sealed again under Ark's.
  const adopting = state?.opened === true
  const password = h('input', { type: 'password', id: 'password', autocomplete: 'current-password' })
  const submit = async (event: Event) => {
    event.preventDefault()
    await act(
      async () => {
        const { sealed } = await ask({ type: 'ark:sealed' })
        const { sealed: _, ...opened } = await open(sealed, password.value)
        return ask(adopting ? { type: 'ark:account-adopt', opened, quick: true } : { type: 'ark:unlock', opened, quick: true })
      },
      { name: 'home' },
      event,
      adopting ? `Opening it, and sealing it under ${its()} password` : 'Unlocking',
    )
  }
  // Locked, Ark shows nothing of the vault: not its address, its balance or its history. Only the way back in.
  queueMicrotask(() => password.focus())
  return [
    h(
      'section',
      { 'data-key': adopting ? 'adopt' : 'unlock' },
      h(
        'p',
        { class: 'soft' },
        adopting
          ? `This account was sealed under a password of its own, before ${it()} had one. Enter it once: the account is sealed again under ${its()} password, which opens it from then on.`
          : signer.name ? `${signer.name} is locked. Its password opens every account.` : 'Locked. The password opens every account.',
      ),
      h(
        'form',
        { onsubmit: (e) => void submit(e) },
        h('label', { for: 'password' }, 'Password'),
        password,
        h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'primary', id: 'unlock' }, adopting ? 'Open and Adopt' : 'Unlock')),
      ),
    ),
    noteLine(),
  ]
}

// ---------------------------------------------------------------------------
// The vault
// ---------------------------------------------------------------------------

function unlockedView(s: State): HTMLElement[] {
  switch (view.name) {
    case 'send':
      return sendView(s, view.draft)
    case 'review':
      return reviewView(view)
    case 'receive':
      return receiveView(s)
    case 'history':
      return historyView(s)
    case 'resign':
      return resignView(s, view)
    case 'settings':
      return settingsView(s)
    default:
      return home(s)
  }
}

const NOT_DEPLOYED = 'Not yet on this chain: your first send creates it, from what it holds.'

/**
 * What the node tells that changes the views' shape: read, as it is; still being read (`reading`), as the last read
 * on this chain found it (`State.shape`), or for a chain never read, as a new vault is (not on the chain, its head
 * empty). The node not answering, neither is shown.
 */
const notDeployed = (s: State): boolean => (s.reading ? !(s.shape?.deployed ?? false) : s.status ? !s.status.deployed : false)
const headEmpty = (s: State): boolean =>
  s.reading ? (s.shape?.headEmpty ?? true) : s.status ? BigInt(s.status.headBalance) === 0n && BigInt(s.status.priorBalance) === 0n : false

/** A value the node tells: a skeleton of `sample` while it is read, `…` if it did not answer. */
const told = <T>(s: State, value: T | undefined, show: (value: T) => string | HTMLElement, sample: string): string | HTMLElement =>
  s.reading ? skeleton(sample, /^0x[0-9a-f]{40}$/.test(sample) ? 'hex' : undefined) : value === undefined ? '…' : show(value)

const ADDRESS_SAMPLE = '0x0000000000000000000000000000000000000000'

function home(s: State): HTMLElement[] {
  const st = s.status
  const node = Boolean(s.settings.rpcUrl)
  const sections: (HTMLElement | false)[] = [
    h(
      'section',
      {},
      fact('Address', copy(s.account!)),
      node ? fact('Balance', told(s, st, (v) => `${ether(v.balance)} ETH`, '0.000000 ETH')) : false,
      fact('Chain', chainName(s.settings.chainId)),
      notDeployed(s) ? h('p', { class: 'soft' }, NOT_DEPLOYED) : false,
      node && s.keyCount && s.keyCount > 1
        ? h('p', { class: 'soft' }, 'Signs with key ', told(s, s.liveKey, (k) => String(k + 1), '1'), ` of ${s.keyCount} on this chain.`)
        : false,
      h(
        'div',
        { class: 'stack' },
        // While the node is read, Send is offered as it most likely will be; it goes off only if the node does not answer.
        h('button', { type: 'button', class: 'primary', id: 'send', onclick: () => go({ name: 'send' }), disabled: !s.reading && !st }, 'Send'),
        h('button', { type: 'button', onclick: () => go({ name: 'receive' }) }, 'Receive'),
        h('button', { type: 'button', onclick: () => go({ name: 'history' }) }, 'History'),
        h('button', { type: 'button', onclick: () => go({ name: 'settings' }) }, 'Settings'),
      ),
    ),
    !node ? rpcBox(s) : false,
    !s.backedUp ? h('div', { class: 'alarm' }, 'No backup holds this keystore as it is now. ', h('button', { type: 'button', class: 'link', onclick: () => go({ name: 'settings' }) }, 'Export one.')) : false,
    node && headEmpty(s)
      ? h(
          'div',
          { class: 'alarm' },
          `The relay chain's head holds nothing. Send it ${ether(s.fund)} ETH once, from any wallet or faucet; the vault funds every head after it.`,
          h('br'),
          told(s, st, (v) => copy(v.head), ADDRESS_SAMPLE),
        )
      : false,
    pendingSection(s, true),
    // The relay chain's head: shown wherever a node is given, its values filled as the node tells them.
    node
      ? h(
          'section',
          {},
          fact(
            h('span', {}, 'Relay chain head, address ', told(s, st, (v) => String(v.headIndex), '0')),
            told(s, st, (v) => copy(v.head, short(v.head)), short(ADDRESS_SAMPLE)),
            st || s.reading ? ' · ' : '',
            st || s.reading ? told(s, st, (v) => `${ether(v.headBalance)} ETH`, '0.000000 ETH') : '',
          ),
          h('p', { class: 'soft' }, 'An ordinary address that submits your next transaction and is never used again. It holds only what the vault paid it.'),
        )
      : false,
    // At the foot: a note of any length, coming late (the node's error), moves nothing above it.
    noteLine(),
  ]
  return sections.filter(Boolean) as HTMLElement[]
}

/** The transactions not yet landed, newest first: only the last signed at each nonce can be signed again. */
function pendingSection(s: State, canResign: boolean): HTMLElement | false {
  const pending = s.history.filter((e) => e.status === 'pending')
  if (pending.length === 0) return false
  const latest = new Set<string>()
  const seen = new Set<string>()
  for (const e of pending) {
    const key = `${e.from.toLowerCase()}:${e.nonce}`
    if (!seen.has(key)) latest.add(e.hash)
    seen.add(key)
  }
  return h(
    'section',
    { class: 'pending' },
    ...pending.filter((e) => latest.has(e.hash)).map((e) => entryView(s, e, canResign)),
    h('p', { class: 'soft' }, `${it(true)} never raises a fee by itself. Until this lands, nothing else is sent from its relay address: wait, or sign it again at a higher fee.`),
  )
}

function entryView(s: State, e: Entry, canResign: boolean): HTMLElement {
  const link = explorerTx(s.settings.chainId, e.hash)
  const age = Math.max(0, Math.floor(Date.now() / 1000) - e.sent)
  const when = age < 120 ? `${age} s ago` : age < 7200 ? `${Math.floor(age / 60)} min ago` : new Date(e.sent * 1000).toLocaleString()
  return h(
    'div',
    { class: `entry ${e.status}`, 'data-hash': e.hash, 'data-key': e.hash },
    h('div', { class: 'entry-head' }, h('i', { class: `dot ${e.status === 'landed' ? 'ok' : e.status === 'reverted' ? 'bad' : ''}` }), h('b', {}, e.status), h('span', { class: 'soft' }, ` · ${e.kind} · ${when}`)),
    ...e.lines.map((l) => h('p', { class: l.warning ? 'line warning' : 'line' }, l.text)),
    h(
      'p',
      { class: 'soft' },
      link ? h('a', { href: link, target: '_blank', rel: 'noreferrer' }, short(e.hash)) : copy(e.hash, short(e.hash)),
      ` · at most ${gwei(e.fee)} gwei per gas`,
      e.replaces ? ` · replaces ${short(e.replaces)}` : '',
      e.origin ? ` · asked by ${e.origin}` : '',
    ),
    e.status === 'pending' && canResign
      ? h(
          'button',
          {
            type: 'button',
            class: 'resign',
            onclick: (event) => {
              press(event, 'Reading the fees')
              void ask({ type: 'ark:fees', hash: e.hash }).then(
                (fees) => {
                  release()
                  go({ name: 'resign', entry: e, least: fees.least, paid: fees.paid })
                },
                (error: unknown) => {
                  release()
                  say(String(error instanceof Error ? error.message : error))
                },
              )
            },
          },
          'Sign Again at a Higher Fee',
        )
      : false,
  )
}

function sendView(s: State, draft = { to: '', amount: '', data: '' }): HTMLElement[] {
  const to = h('input', { type: 'text', id: 'to', placeholder: '0x…', value: draft.to, autocomplete: 'off', spellcheck: 'false' })
  const amount = h('input', { type: 'text', id: 'amount', placeholder: '0.0', value: draft.amount, inputmode: 'decimal', autocomplete: 'off' })
  const data = h('input', { type: 'text', id: 'data', placeholder: '0x (none)', value: draft.data, autocomplete: 'off', spellcheck: 'false' })
  const submit = async (event: Event) => {
    event.preventDefault()
    let calls: Call[]
    try {
      if (!/^0x[0-9a-fA-F]{40}$/.test(to.value.trim())) throw new Error('The recipient is not an address.')
      const value = amount.value.trim() ? parseEther(amount.value) : 0n
      const bytes = data.value.trim() || '0x'
      if (!/^0x([0-9a-fA-F]{2})*$/.test(bytes)) throw new Error('The data is not hex.')
      calls = [{ to: to.value.trim(), value: value.toString(), data: bytes.toLowerCase() }]
    } catch (error) {
      return say(error instanceof Error ? error.message : String(error))
    }
    // The review's lines are the core's reading of the calls, unknown until it answers: Review stays at work till then.
    press(event, 'Reading what it would do')
    try {
      const { lines } = await ask({ type: 'ark:preview', calls })
      release()
      go({ name: 'review', calls, lines })
    } catch (error) {
      release()
      say(error instanceof Error ? error.message : String(error))
    }
  }
  return [
    back(),
    h(
      'section',
      {},
      h(
        'form',
        { onsubmit: (e) => void submit(e) },
        h('label', { for: 'to' }, 'To'),
        to,
        h('label', { for: 'amount' }, 'Amount, in ETH (the vault holds ', told(s, s.status, (v) => ether(v.balance), '0.000000'), ')'),
        amount,
        h('label', { for: 'data' }, 'Data, for a contract (optional)'),
        data,
        h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'primary', id: 'review' }, 'Review')),
      ),
    ),
    noteLine(),
  ]
}

/** The clear-signing view: what the core read the calls to do. Nothing here comes from the page that asked. */
function reviewView(v: Extract<View, { name: 'review' }>): HTMLElement[] {
  const confirm = (event: Event) =>
    void act(
      () => (v.rotation ? ask({ type: 'ark:rotate', quick: true }) : ask({ type: 'ark:send', calls: v.calls, quick: true })),
      { name: 'home' },
      event,
      v.rotation ? 'Sealing the new key, then signing the rotation' : 'Signing with leanSPHINCS and sending',
    )
  return [
    back(v.rotation ? { name: 'settings' } : { name: 'send' }),
    h(
      'section',
      { class: 'review' },
      ...v.lines.map((l) => h('p', { class: l.warning ? 'line warning' : 'line' }, l.warning ? '⚠ ' : '', l.text)),
      h('p', { class: 'soft' }, `Read by ${it()} from the calls themselves. The relay chain pays the gas; what it does not spend comes back to the vault.`),
      h('div', { class: 'stack' }, h('button', { type: 'button', class: 'primary', id: 'confirm', onclick: confirm }, 'Sign and Send')),
    ),
    noteLine(),
  ]
}

function receiveView(s: State): HTMLElement[] {
  return [
    back(),
    h(
      'section',
      {},
      h('p', { class: 'address' }, s.account!),
      h('div', { class: 'stack' }, copy(s.account!, 'Copy Address')),
      h('p', { class: 'soft' }, `The same address on every chain ${it()} offers. Send only on ${chainName(s.settings.chainId)} while it is chosen here; on another chain, choose it first.`),
    ),
  ]
}

function historyView(s: State): HTMLElement[] {
  return [
    back(),
    h(
      'section',
      {},
      fact('Chain', chainName(s.settings.chainId)),
      ...(s.history.length ? s.history.map((e) => entryView(s, e, false)) : [h('p', { class: 'soft' }, 'Nothing sent yet.')]),
    ),
  ]
}

function resignView(s: State, v: Extract<View, { name: 'resign' }>): HTMLElement[] {
  // The least, rounded up to a thousandth of a gwei, as the field's first value.
  const least = BigInt(v.least)
  const step = 1_000_000n
  const start = ((least + step - 1n) / step) * step
  const fee = h('input', { type: 'text', id: 'fee', value: gwei(start), inputmode: 'decimal', autocomplete: 'off' })
  const submit = async (event: Event) => {
    event.preventDefault()
    let wei: bigint
    try {
      wei = parseGwei(fee.value)
      if (wei < least) throw new Error(`At least ${gwei(start)} gwei: a node takes a replacement only an eighth above the fee it replaces.`)
    } catch (error) {
      return say(error instanceof Error ? error.message : String(error))
    }
    await act(() => ask({ type: 'ark:resign', hash: v.entry.hash, fee: wei.toString(), quick: true }), { name: 'home' }, event, 'Signing it again')
  }
  return [
    back(),
    h(
      'section',
      {},
      ...v.entry.lines.map((l) => h('p', { class: 'line' }, l.text)),
      fact('It pays at most', `${gwei(v.paid)} gwei per gas`),
      fact('A replacement pays at least', `${gwei(start)} gwei per gas`),
      h(
        'form',
        { onsubmit: (e) => void submit(e) },
        h('label', { for: 'fee' }, 'The new fee, in gwei per gas'),
        fee,
        h('p', { class: 'soft' }, 'The same calls and the same leanSPHINCS signature; only the relay address\'s fee changes. Whichever lands first counts, and the other cannot.'),
        h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'primary', id: 'resign' }, 'Sign Again')),
      ),
    ),
    noteLine(),
  ]
}

function settingsView(s: State): HTMLElement[] {
  const chain = h('select', { id: 'chain' }, ...CHAINS.map((c) => h('option', { value: String(c.id), selected: c.id === s.settings.chainId }, `${c.name} (${c.id})`)))
  const lock = h('input', { type: 'text', id: 'lock-minutes', value: String(s.settings.lockMinutes), inputmode: 'numeric' })
  const save = async (event: Event) => {
    event.preventDefault()
    await act(() => ask({ type: 'ark:settings', settings: { chainId: Number(chain.value), lockMinutes: Number(lock.value) }, quick: true }), { name: 'settings' }, event, 'Saving')
  }
  const backup = async (event: Event) => {
    press(event)
    try {
      const { sealed, account } = await ask({ type: 'ark:export' })
      const link = h('a', { href: URL.createObjectURL(new Blob([sealed], { type: 'application/json' })), download: `ark-backup-${account.slice(0, 10)}.json` })
      link.click()
      given(await ask({ type: 'ark:state', quick: true }))
      note = { text: 'Saved. The backup opens with this password; keep it apart from the password.', bad: false }
    } catch (error) {
      note = { text: error instanceof Error ? error.message : String(error), bad: true }
    }
    release()
    render()
    if (state?.reading) void read()
  }
  const rotate = async (event: Event) => {
    press(event, 'Making a new key')
    try {
      const { lines } = await ask({ type: 'ark:rotate-preview' })
      release()
      go({ name: 'review', calls: [], lines, rotation: true })
    } catch (error) {
      release()
      say(error instanceof Error ? error.message : String(error))
    }
  }
  // Whether the vault is on this chain, as the node tells it; while it is read, as the last read found it.
  const onChain = !notDeployed(s) && (s.reading || Boolean(s.status))
  return [
    back(),
    h(
      'section',
      {},
      h(
        'form',
        { onsubmit: (e) => void save(e) },
        h('label', { for: 'chain' }, 'Chain'),
        chain,
        h('label', { for: 'lock-minutes' }, 'Lock after this many idle minutes (0: when the browser closes)'),
        lock,
        h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'primary', id: 'save' }, 'Save')),
      ),
    ),
    rpcBox(s),
    h(
      'section',
      {},
      h('p', { class: 'soft' }, s.sites?.length ? 'Pages connected, each until you disconnect it:' : 'No page is connected. A page connects only when you approve it.'),
      ...(s.sites?.length
        ? s.sites.map((site) =>
            h(
              'p',
              { class: 'site', 'data-key': site },
              h('span', {}, site),
              h('button', { type: 'button', class: 'link', onclick: (e) => void act(() => ask({ type: 'ark:revoke', origin: site, quick: true }), { name: 'settings' }, e) }, 'Disconnect'),
            ),
          )
        : []),
    ),
    ...operatorsSection(s),
    h(
      'section',
      {},
      h('p', { class: 'soft' }, 'A backup is the keystore as it is now, sealed under your password: every key and the relay chain\'s seed. A rotation adds a key; export again after one.'),
      h('div', { class: 'stack' }, h('button', { type: 'button', id: 'export', onclick: (e) => void backup(e) }, 'Export Backup')),
    ),
    h(
      'section',
      {},
      h('p', { class: 'soft' }, 'A rotation moves the vault on this chain to a new leanSPHINCS key. The address stays; the old key stops signing for it here. Both stay in the keystore.'),
      h('div', { class: 'stack' }, h('button', { type: 'button', id: 'rotate', onclick: (e) => void rotate(e), disabled: !onChain }, 'Rotate Key')),
      !onChain ? h('p', { class: 'soft' }, 'The vault must exist on this chain first.') : false,
    ),
    // At the foot: a note of any length, coming late (a backup saved, a node's error), moves nothing above it.
    noteLine(),
  ]
}

/** The operators chosen for each hub: what a pcs page hands payments to and reads machines from, by hub. */
function operatorsSection(s: State): HTMLElement[] {
  const hubs = Object.entries(s.settings.operators ?? {})
  if (hubs.length === 0) return [h('section', {}, h('p', { class: 'soft' }, OPERATOR_HINT), h('p', { class: 'soft' }, 'None yet: a pcs page asks you for its hub\'s.'))]
  // Each hub's, as in its request: the description, the label, the numbered boxes; saved together, one at least.
  return hubs.map(([key, urls]) => {
    const [chainId, hub] = key.split(':')
    const save = h('button', { type: 'submit', class: 'primary' }, 'Save Operators')
    const part = operatorPart({ urls, suggestions: [], lead: '', changed: () => (save.disabled = part.values().length === 0) })
    return h(
      'section',
      { class: 'hub-operators', 'data-key': key },
      fact(`Hub on ${chainName(Number(chainId))}`, copy(hub ?? '', short(hub ?? ''))),
      h('hr', { class: 'divide' }),
      h(
        'form',
        { onsubmit: (e) => (e.preventDefault(), void act(() => ask({ type: 'ark:operators-set', key, urls: part.values(), quick: true }), { name: 'settings' }, e, 'Saving')) },
        ...part.parts,
        h('hr', { class: 'divide' }),
        h('div', { class: 'stack' }, save),
      ),
      h('p', { class: 'forget-hub' }, h('button', { type: 'button', class: 'link', onclick: (e) => void act(() => ask({ type: 'ark:operator-remove', key, quick: true }), { name: 'settings' }, e) }, 'Forget this hub: its page asks again')),
    )
  })
}

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

/** Ark's accounts: each a vault of its own, under its own password. One is in use; a page sees only that one. */
function accountsView(s: State): HTMLElement[] {
  const all = s.accounts ?? []
  return [
    back(),
    h(
      'section',
      { class: 'accounts' },
      ...all.map((a) =>
        h(
          'div',
          { class: `account-row${a.current ? ' current' : ''}`, 'data-key': a.id },
          h(
            'div',
            { class: 'who' },
            h('b', {}, a.name),
            h('span', { class: 'soft' }, a.account ? short(a.account) + (a.ownPassword ? ' · its own password: use it to adopt' : a.open ? '' : ' · locked') : 'no vault yet'),
          ),
          h(
            'div',
            { class: 'row' },
            a.current
              ? h('span', { class: 'soft' }, 'in use')
              : h('button', { type: 'button', class: 'use', onclick: (e) => void act(() => ask({ type: 'ark:account-switch', id: a.id, quick: true }), { name: 'home' }, e, 'Switching') }, 'Use'),
            h('button', { type: 'button', class: 'link', onclick: () => go({ name: 'rename', id: a.id, was: a.name }) }, 'Rename'),
            all.length > 1 ? h('button', { type: 'button', class: 'link', onclick: () => go({ name: 'remove', id: a.id, was: a.name, ...(a.account ? { account: a.account } : {}) }) }, 'Remove') : false,
          ),
        ),
      ),
      h('p', { class: 'soft' }, 'Each account is a vault of its own, sealed under its own password. A connected page sees the one in use, and is told when it changes.'),
      h('div', { class: 'stack' }, h('button', { type: 'button', class: 'primary', id: 'add-account', onclick: (e) => void act(() => ask({ type: 'ark:account-add', quick: true }), { name: 'home' }, e, 'Adding an account') }, 'Add Account')),
    ),
    noteLine(),
  ]
}

function renameView(v: Extract<View, { name: 'rename' }>): HTMLElement[] {
  const name = h('input', { type: 'text', id: 'account-name', value: v.was, maxlength: '40', autocomplete: 'off', spellcheck: 'false' })
  queueMicrotask(() => name.focus())
  return [
    back({ name: 'accounts' }),
    h(
      'section',
      {},
      h(
        'form',
        { onsubmit: (e) => (e.preventDefault(), void act(() => ask({ type: 'ark:account-rename', id: v.id, name: name.value, quick: true }), { name: 'accounts' }, e, 'Saving')) },
        h('label', { for: 'account-name' }, 'Name'),
        name,
        h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'primary' }, 'Save')),
      ),
    ),
    noteLine(),
  ]
}

function removeView(v: Extract<View, { name: 'remove' }>): HTMLElement[] {
  return [
    back({ name: 'accounts' }),
    h(
      'section',
      {},
      fact('Account', v.was),
      v.account
        ? h('p', { class: 'line warning' }, `⚠ ${it()} forgets this account: its sealed keystore, its history and its shielded notes in this browser. What its vault holds stays on the chain, and only its backup opens it again.`)
        : h('p', { class: 'line' }, 'This account has no vault yet: nothing is lost.'),
      v.account ? fact('Vault', copy(v.account)) : false,
      h('div', { class: 'stack' }, h('button', { type: 'button', class: 'primary', id: 'remove-account', onclick: (e) => void act(() => ask({ type: 'ark:account-remove', id: v.id, quick: true }), { name: 'accounts' }, e, 'Removing') }, 'Remove')),
    ),
    noteLine(),
  ]
}

// ---------------------------------------------------------------------------
// Start, and keep up
// ---------------------------------------------------------------------------

async function start(): Promise<void> {
  render()
  try {
    const [s] = await Promise.all([ask({ type: 'ark:state', quick: true }), suggestions])
    given(s)
  } catch (error) {
    note = { text: String(error), bad: true }
  }
  render()
  if (state?.reading) void read()
  void poll()
}

/** Looks at what was sent every few seconds while the home is shown: filled in place, a field typed in left as it is. */
async function poll(): Promise<void> {
  for (;;) {
    await new Promise((r) => setTimeout(r, 5000))
    // Locked, there is nothing to show; at work, the work's own answer is drawn.
    if (pending || answering || !state || state.stage !== 'unlocked' || view.name !== 'home') continue
    const at = epoch
    try {
      const s = await ask({ type: 'ark:refresh' })
      if (at !== epoch || pending) continue
      taken(s)
      render()
    } catch {
      // Shown on the next look.
    }
  }
}

void start()
  return {
    takeOver,
    answered,
    answeringNow,
    refresh: () => void read(),
    showAccounts: () => go({ name: 'accounts' }),
    lock: () => void act(() => ask({ type: 'ark:lock', quick: true })),
  }
}
