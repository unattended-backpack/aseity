import { it, its, signer } from './name'
import { OPERATOR_HINT, operatorBox, operatorRows, rpcPart } from './endpoints'
import { browser } from '#imports'
import { ask } from './ask'
import { showApproval } from './approval-view'
import { chainLabel, chainName, explorerTx } from './chains'
import { addr, fact, fit, h, patch, said, short, skeleton, tip } from './dom'
import { functionOf } from './functions'
import { gasPart, gwei as gweiWhole, type GasPart } from './gas'
import { saveFile } from './file'
import { create, open, openBackup } from './keystore'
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
  /** Draws the views again in place, from what is known. */
  redraw: () => void
  /** Locks Ark: every account. */
  lock: () => void
  /** Shows Ark's accounts: to rename, remove or add one. */
  showAccounts: () => void
}

/** The browser window's websites, where Ark's views stand beside them. */
export interface Pages {
  windowId: Promise<number>
  /** Tells the website open in the active tab, or null for none, now and whenever it changes. */
  follow: (changed: (origin: string | null) => void) => void
}

export interface MountOptions {
  /**
   * The websites Ark connects to: the current one on the home, the connected ones in the settings. Left out where a
   * page runs Ark itself: no other page reaches it there.
   */
  pages?: Pages
  /**
   * Where a page runs Ark itself: its hub (`<chain id>:<hub>`), the only one whose operators are used there, or null
   * until it is known.
   */
  hub?: () => string | null
  /**
   * How the operators of that hub answer the page, which alone talks to them: undefined while it is finding out, or
   * whether one answers and what to say. Told of a change by `redraw`.
   */
  standing?: () => { good: boolean | null; text: string } | undefined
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
lockButton.addEventListener('click', (e) => void act(() => ask({ type: 'ark:lock', quick: true }), { name: 'home' }, e))
// The accounts' dropdown shuts on a press anywhere else (the dimmed view behind it too), and on Escape.
const shut = () => {
  if (!picking) return
  picking = false
  deleting = null
  renaming = null
  render()
}
document.addEventListener('click', (e) => {
  const inside = (n: EventTarget) => n instanceof Element && (n.classList.contains('account-menu') || n.classList.contains('account-pick-button'))
  if (!e.composedPath().some(inside)) shut()
})
// Escape while an account is renamed leaves its name as it was, and the dropdown open.
document.addEventListener('keydown', (e) => e.key === 'Escape' && (renaming ? ((renaming = null), render()) : shut()))
const app = h('div', { id: 'app' })
host.replaceChildren(
  ...(options.topBar === false ? [] : [h('div', { class: 'top' }, h('h1', {}, signer.name), h('span', { class: 'spacer' }), lockButton, themeButton)]),
  app,
  // The verse, on two lines at most however narrow the view: its text made smaller as it must be.
  fit(h('p', { class: 'note verse' }, 'By faith Noah, being warned of God of things not seen as yet, moved with fear, prepared an ark to the saving of his house.'), 2, 7),
)


type View =
  | { name: 'home' }
  | { name: 'send'; draft?: { to: string; amount: string; data: string } }
  | { name: 'review'; calls: Call[]; lines: Line[]; rotation?: boolean }
  | { name: 'resign'; entry: Entry; least: string; paid: string }
  /** Every transaction sent, in full. */
  | { name: 'history' }
  /** One transaction, at length; `from`, the view its row was pressed in. */
  | { name: 'entry'; hash: string; from: 'home' | 'history' }
  /** `at`: the box a link led to, brought to the middle of the view and marked (`reveal`). */
  | { name: 'settings'; at?: 'backup' }
  | { name: 'import' }

let state: State | undefined
/** The website open in the active tab: null for none, undefined until it is known. */
let page: string | null | undefined
/** The connected pages' list, in the settings: shown or not, and what is searched in it. */
let listed = false
let search = ''
/** The hubs whose operators this visit of the settings showed, and their sites: kept while it lasts, so that one whose last was removed may be given another. */
const hubs = new Map<string, string | undefined>()
/** The box (`data-key`) with a note line of its own that what was pressed is in: the note is said there. */
let noteIn: string | null = null
let view: View = { name: 'home' }
/** The accounts' dropdown, on the home: open or not, what is searched in it, and the account asked to be deleted. */
let picking = false
let pickSearch = ''
let deleting: { id: string; name: string; account?: string } | null = null
/** The account whose name is being typed in the dropdown, if one is. */
let renaming: string | null = null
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
  if (full.error) {
    note = { text: full.error, bad: true, node: true }
    noteIn = null
  } else if (note?.node) note = undefined
}

function go(next: View): void {
  listed = false
  search = ''
  hubs.clear()
  noteIn = null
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
  const box = button instanceof Element ? button.closest('section') : null
  const own = box?.querySelector<HTMLElement>('.note[role=status]')
  noteIn = own ? box!.getAttribute('data-key') : null
  // What another box or the view said before is done with. The work is shown by the button alone, no words: `what`
  // is its name for assistive technology.
  for (const old of app.querySelectorAll<HTMLElement>('.note[role=status]')) old.textContent = ''
  if (what && button instanceof HTMLButtonElement) button.setAttribute('aria-description', what)
}

function release(): void {
  pending = false
  app.inert = false
  for (const button of host.querySelectorAll('.pending')) {
    button.classList.remove('pending')
    button.removeAttribute('aria-busy')
    button.removeAttribute('aria-description')
  }
  if (typing?.isConnected) queueMicrotask(() => typing?.isConnected && typing.focus())
}

/**
 * Runs a request that answers with the state, its button at work meanwhile; then the view it leads to, drawn at once,
 * the node's part filled in after. Its error or notice is the view's note.
 */
async function act(work: () => Promise<State>, then: View = { name: 'home' }, event?: Event, what = ''): Promise<boolean> {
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
  return done
}

/** Says `text` in the view's note line, in place. */
function say(text: string, bad = true): void {
  note = { text, bad }
  render()
}

/**
 * The view's note line, or a box's own (`key`): kept, empty or not, so that a note coming later moves nothing (ark.css).
 * What a box with a line did is said in it, where it was pressed.
 */
/** The home view's note, under its history panel: no line kept while empty. */
const foot = (note: HTMLElement): HTMLElement => (note.classList.add('foot-note'), note)

const noteLine = (key: string | null = null): HTMLElement =>
  h('p', { class: `note ${note?.bad ? 'bad' : 'good'}`, role: 'status' }, noteIn === key ? (note?.text ?? '') : '')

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
        // Green for a moment, then fading back (ark.css); pressed again, from the start.
        const copy = event.currentTarget as HTMLElement
        delete copy.dataset.copied
        void copy.offsetWidth
        copy.dataset.copied = 'true'
        copy.onanimationend = () => delete copy.dataset.copied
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
  // Open with no account (its last deleted), Ark can still be locked.
  lockButton.hidden = !(state?.stage === 'unlocked' || (state?.stage === 'new' && state.opened === true))
  const key = state ? keyOf(state) : 'sketch'
  const parts = state ? views(state) : sketch()
  if (key === drawn) patch(app, parts, all)
  else {
    app.replaceChildren(...parts)
    drawn = key
    if (view.name === 'settings' && view.at) reveal(view.at)
  }
  remember()
}

/**
 * Brings the box a link led to as near the middle of the view as its scrolling allows; the box is marked where it is
 * drawn (`linked`). Only Ark's own scroller moves, never the page a drawer of it stands on.
 */
function reveal(at: string): void {
  const box = app.querySelector<HTMLElement>(`[data-box="${at}"]`)
  const above = (e: Element): Element | null => e.parentElement ?? (e.getRootNode() instanceof ShadowRoot ? (e.getRootNode() as ShadowRoot).host : null)
  for (let e = box && above(box); box && e; e = above(e)) {
    const style = getComputedStyle(e)
    if (e === document.scrollingElement || (/auto|scroll/.test(style.overflowY) && e.scrollHeight > e.clientHeight)) {
      const [inner, outer] = [box.getBoundingClientRect(), e.getBoundingClientRect()]
      const top = e === document.scrollingElement ? 0 : outer.top
      e.scrollTop += inner.top + inner.height / 2 - (top + e.clientHeight / 2)
      return
    }
    if (style.position === 'fixed') return
  }
}

function views(s: State): HTMLElement[] {
  // Locked, Ark offers one thing: its password. Nothing of its accounts, and nothing else to do.
  if (s.locked) {
    view = { name: 'home' }
    return lockedView()
  }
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
        fact(h('span', {}, 'Account Address ', tip(ACCOUNT_EXPLAINED)), skeleton(ADDRESS_SAMPLE, 'hex')),
        last.node ? fact('Account Balance', skeleton('0.000000 Ether')) : false,
        last.node ? fact(h('span', {}, 'Relay Address ', skeleton('0'), ' ', tip(RELAY_EXPLAINED)), skeleton(ADDRESS_SAMPLE, 'hex')) : false,
        last.node ? fact('Relay Balance', skeleton('0.000000 Ether')) : false,
        last.keys ? h('p', { class: 'soft' }, skeleton('Signs with key 1 of 2 on this chain.')) : false,
        h('div', { class: 'stack' }, ...['Send', 'History', 'Settings'].map((label, i) => hidden(h('button', { type: 'button', class: i === 0 ? 'primary' : undefined, tabindex: '-1' }, label)))),
      ),
      options.pages ? pageBox([]) : false,
      last.unsaved ? h('div', { class: 'alarm' }, 'You have no backup. ', h('button', { type: 'button', class: 'link', tabindex: '-1' }, 'Export one.')) : false,
      h('section', { class: 'history', 'aria-busy': 'true', 'data-key': 'history' }),
      foot(noteLine()),
    ].filter((p): p is HTMLElement => p !== false)
  }
  return [noteLine()]
}

// ---------------------------------------------------------------------------
// The node
// ---------------------------------------------------------------------------

/** How a service answers: a square and a word, or a skeleton of `sample` while it is not known. */
const standingLine = (is: { good: boolean | null; text: string } | undefined, sample: string, id?: string): HTMLElement =>
  h('p', { class: 'standing' }, h('i', { class: `dot ${is?.good === true ? 'ok' : is?.good === false ? 'bad' : ''}` }), h('span', { id }, is ? is.text : skeleton(sample)))

/**
 * Where Ark reads the chain: the RPC URL the holder gave it, and no other. One button does what the box says: another
 * URL than the node's own is connected to; the node's own, or an empty box, is disconnected from.
 */
function rpcBox(s: State): HTMLElement {
  const here = s.settings.rpcUrl
  const rpc = rpcPart({ id: 'rpc', value: here, suggestions: [], lead: '' })
  // Drawn again in place, the box shown stays the first one, with what was typed in it: the button goes by that.
  const shown = () => app.querySelector<HTMLInputElement>('#rpc') ?? rpc.input
  const kept = keyOf(s) === drawn ? shown() : null
  const typed = (kept ?? rpc.input).value.trim()
  const connects = !here || (typed !== '' && typed !== here)
  rpc.input.addEventListener('input', () => render())
  // The node is asked at once, to check it: the button at work, the note saying so.
  const connect = (event: Event) => {
    const url = shown().value.trim()
    if (url && url !== state?.settings.rpcUrl) void act(() => ask({ type: 'ark:node', url, quick: true }), view, event, 'Checking the node')
  }
  const disconnect = (event: Event) => {
    // The URL stays in the box, to connect to again.
    shown().value ||= state?.settings.rpcUrl ?? ''
    void act(() => ask({ type: 'ark:node', url: '', quick: true }), view, event, 'Disconnecting')
  }
  const name = `Connected to ${chainName(s.settings.chainId)}.`
  return h(
    'section',
    { class: 'rpc', 'data-key': 'rpc' },
    h(
      'form',
      { onsubmit: (e) => (e.preventDefault(), connect(e)) },
      ...rpc.parts,
      standingLine(!here ? { good: null, text: 'Not connected.' } : s.reading ? undefined : { good: !s.error, text: s.error ? 'Not answering.' : name }, name, 'standing'),
      noteLine('rpc'),
      h(
        'div',
        { class: 'stack' },
        connects
          ? h('button', { type: 'submit', class: 'primary', id: 'node-connect', disabled: !typed }, 'Connect')
          : h('button', { type: 'button', id: 'node-disconnect', onclick: disconnect }, 'Disconnect'),
      ),
    ),
  )
}

// ---------------------------------------------------------------------------
// Onboarding and unlocking
// ---------------------------------------------------------------------------

/** Another account's vault, Ark unlocked: made here and sealed under Ark's one password, which is not asked again. */
/** The account whose vault was last asked to be made at once (`another`): asked once, so that a refusal is said, not repeated. */

/**
 * Ark open with no account (its last deleted): its password and seed kept, the top box says so, and Add Account makes
 * the seed's first account again, the same one.
 */
function another(): HTMLElement[] {
  return [
    h(
      'section',
      { class: 'no-accounts', 'data-key': 'no-accounts' },
      h('p', { class: 'line' }, 'No accounts.'),
      h('div', { class: 'stack' }, h('button', { type: 'button', class: 'primary', id: 'add-account', onclick: (e) => void act(() => ask({ type: 'ark:vault-new', quick: true }), { name: 'home' }, e, 'Making the account') }, 'Add Account')),
    ),
    noteLine(),
  ]
}

function welcome(): HTMLElement[] {
  const password = h('input', { type: 'password', id: 'password', autocomplete: 'new-password' })
  const again = h('input', { type: 'password', id: 'again', autocomplete: 'new-password' })
  const submit = async (event: Event) => {
    event.preventDefault()
    if (password.value !== again.value) return say('The two passwords differ.')
    await act(async () => ask({ type: 'ark:create', opened: await create(password.value), quick: true }), { name: 'home' }, event, 'Making a leanSPHINCS key and sealing it')
  }
  return [
    h(
      'section',
      {},
      // A page that runs Ark itself passes its hub: there it is the embedded signer, its keys in that page's storage.
      h('p', { class: 'soft' }, options.hub !== undefined
        ? 'Create and manage an embedded post-quantum smart contract account signing with keys stored in the browser.'
        : 'Create and manage a post-quantum smart contract account.'),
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
    // A backup is Ark's seed: every account it lists made again from it, sealed under its password.
    await act(async () => ask({ type: 'ark:restore', ...(await openBackup(backup.text.trim(), password.value)), quick: true }), { name: 'home' }, event, 'Opening the backup')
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
        const { sealed, seeded } = await ask({ type: 'ark:sealed' })
        // No account (the last deleted): the password opens Ark's seed.
        if (seeded) {
          const { key, header } = await openBackup(sealed, password.value)
          return ask({ type: 'ark:unlock-seed', key, header, quick: true })
        }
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
      // Locked, the password's box says so: no words over it. An account from before Ark's password says what it asks.
      adopting
        ? h('p', { class: 'soft' }, `This account was sealed under a password of its own, before ${it()} had one. Enter it once: the account is sealed again under ${its()} password, which opens it from then on.`)
        : false,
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
      return reviewView(s, view)
    case 'history':
      return historyView(s)
    case 'entry':
      return entryPage(s, view)
    case 'resign':
      return resignView(s, view)
    case 'settings':
      return settingsView(s)
    default:
      return home(s)
  }
}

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

const ACCOUNT_EXPLAINED = 'The address of your smart contract account.'
const RELAY_EXPLAINED = 'An account that broadcasts your next transaction and is never used again.'
const UNFUNDED = 'The relay account must be funded with gas.'
const UNDEPLOYED = 'Your account has not been deployed yet.'

function home(s: State): HTMLElement[] {
  const st = s.status
  const node = Boolean(s.settings.rpcUrl)
  const sections: (HTMLElement | false)[] = [
    chip ? accountPicker(s) : false,
    h(
      'section',
      {},
      fact(h('span', {}, 'Account Address ', tip(ACCOUNT_EXPLAINED)), copy(s.account!)),
      node ? fact('Account Balance', told(s, st, (v) => `${ether(v.balance)} Ether`, '0.000000 Ether')) : false,
      node
        ? fact(
            h('span', {}, 'Relay Address ', told(s, st, (v) => String(v.headIndex), '0'), ' ', tip(RELAY_EXPLAINED)),
            told(s, st, (v) => copy(v.head), ADDRESS_SAMPLE),
          )
        : false,
      node ? fact('Relay Balance', told(s, st, (v) => `${ether(v.headBalance)} Ether`, '0.000000 Ether')) : false,
      node && s.keyCount && s.keyCount > 1
        ? h('p', { class: 'soft' }, 'Signs with key ', told(s, s.liveKey, (k) => String(k + 1), '1'), ` of ${s.keyCount} on this chain.`)
        : false,
      h(
        'div',
        { class: 'stack' },
        // While the node is read, Send is offered as it most likely will be; it goes off only if the node does not answer.
        // With no gas on the relay chain, Send is off, and says why when hovered or pressed.
        node && headEmpty(s)
          ? tip(UNFUNDED, 'bad', h('button', { type: 'button', class: 'primary', id: 'send', disabled: true }, 'Send'))
          : h('button', { type: 'button', class: 'primary', id: 'send', onclick: () => go({ name: 'send' }), disabled: !s.reading && !st }, 'Send'),
        h('button', { type: 'button', id: 'history', onclick: () => go({ name: 'history' }) }, 'History'),
        h('button', { type: 'button', onclick: () => go({ name: 'settings' }) }, 'Settings'),
      ),
    ),
    options.pages ? pageBox(s.sites ?? []) : false,
    !node ? rpcBox(s) : false,
    !s.backedUp ? h('div', { class: 'alarm' }, 'You have no backup. ', h('button', { type: 'button', class: 'link', onclick: () => go({ name: 'settings', at: 'backup' }) }, 'Export one.')) : false,
    // Last, filling the rest of the view and scrolling within itself: everything sent, what is pending first.
    historyPanel(s),
    // Under it, taking no room until it says something (the node's error): it then shortens the panel, moving nothing.
    foot(noteLine()),
  ]
  return sections.filter(Boolean) as HTMLElement[]
}

/** The website in the active tab, and whether it is connected: connected or disconnected here, without its asking. */
function pageBox(sites: string[]): HTMLElement {
  const connected = Boolean(page) && sites.includes(page!)
  const press = (event: Event, origin: string) =>
    void act(
      async () => (connected ? ask({ type: 'ark:revoke', origin, quick: true }) : ask({ type: 'ark:connect', origin, windowId: await options.pages!.windowId, quick: true })),
      view,
      event,
    )
  return h(
    'section',
    { class: 'page', 'data-key': 'page' },
    fact(
      page ? `Current Page, ${connected ? 'Connected' : 'Not Connected'}` : 'Current Page',
      // Its square, as the page's own status: green connected, red not (or no website), grey while it is looked for.
      h('span', { class: `dot${page === undefined ? '' : connected ? ' ok' : ' bad'}`, 'data-key': 'dot' }),
      page === undefined ? skeleton('https://example.com') : (page ?? 'No website is open in this tab.'),
    ),
    h(
      'div',
      { class: 'stack' },
      // Keyed by what it does, and to which page: a button drawn for one is never pressed for another.
      h('button', { type: 'button', id: 'connect', 'data-key': `${connected}:${page ?? ''}`, disabled: !page, onclick: (e) => page && press(e, page) }, connected ? 'Disconnect' : 'Connect'),
    ),
  )
}

/** A site's name, as the list is sorted and read: its host, without `www.`. */
const siteName = (origin: string): string => origin.replace(/^https?:\/\//, '').replace(/^www\./, '')

/** Every page connected, by name, folded away until asked for: searched, and disconnected one by one or all at once. */
function connectedPages(s: State): HTMLElement {
  const sites = [...(s.sites ?? [])].sort((a, b) => siteName(a).localeCompare(siteName(b)) || a.localeCompare(b))
  const found = sites.filter((site) => site.toLowerCase().includes(search.trim().toLowerCase()))
  const typed = h('input', { type: 'text', id: 'find-page', placeholder: 'Search', 'aria-label': 'Search the connected pages', autocomplete: 'off', spellcheck: 'false' })
  typed.addEventListener('input', () => {
    search = typed.value
    render()
  })
  return h(
    'section',
    { class: 'pages', 'data-key': 'pages' },
    h(
      'button',
      { type: 'button', class: 'fold', id: 'pages', 'aria-expanded': String(listed), onclick: () => ((listed = !listed), (search = ''), render()) },
      h('span', {}, `Connected Pages (${sites.length})`),
      h('span', { class: 'caret', 'aria-hidden': 'true' }, listed ? '▾' : '▸'),
    ),
    ...(listed
      ? sites.length
        ? [
            typed,
            // As tall as the whole list, up to its most, whatever is searched: finding a page moves nothing.
            h(
              'div',
              { class: 'page-list', style: `--rows: ${sites.length}` },
              ...found.map((site) =>
                h(
                  'p',
                  { class: 'site', 'data-key': site },
                  h('span', {}, site),
                  h('button', { type: 'button', class: 'link', onclick: (e) => void act(() => ask({ type: 'ark:revoke', origin: site, quick: true }), view, e) }, 'Disconnect'),
                ),
              ),
              found.length ? false : h('p', { class: 'soft' }, 'No connected page matches.'),
            ),
            h('div', { class: 'stack' }, h('button', { type: 'button', id: 'disconnect-all', onclick: (e) => void act(() => ask({ type: 'ark:revoke-all', quick: true }), view, e) }, 'Disconnect All')),
          ]
        : [h('p', { class: 'soft' }, 'No page is connected. A page connects only when you approve it.')]
      : []),
  )
}

/** The transactions not yet landed, newest first: only the last signed at each nonce can be signed again. */
/**
 * Everything sent, in a panel of its own at the foot of the home view, filling it to the bottom and scrolling within
 * itself: what is pending first, to watch until it lands; then the rest, newest first. History shows the same, in full.
 */
function historyPanel(s: State): HTMLElement {
  return h('section', { class: 'history', 'data-key': 'history' }, ...historyRows(s, 'home'))
}

function historyView(s: State): HTMLElement[] {
  return [back(), h('section', { class: 'history-all', 'data-key': 'history-all' }, ...historyRows(s, 'history'))]
}

function historyRows(s: State, from: 'home' | 'history'): HTMLElement[] {
  if (!s.history.length) return [h('p', { class: 'soft' }, 'Nothing sent yet.')]
  const pending = s.history.filter((e) => e.status === 'pending')
  return [...pending, ...s.history.filter((e) => e.status !== 'pending')].map((e) => entryRow(e, from))
}

/** The square of a transaction's standing: grey pending (or replaced), green landed, red failed. */
const square = (e: Entry): HTMLElement => h('i', { class: `dot ${e.status === 'landed' ? 'ok' : e.status === 'reverted' ? 'bad' : ''}`, 'aria-hidden': 'true' })
const standing = (e: Entry): string => (e.status === 'landed' ? 'Success' : e.status === 'reverted' ? 'Failure' : e.status === 'replaced' ? 'Replaced' : 'Pending')

/** How long ago it was sent: 12s ago, 63m ago, 5h ago; a day or more, the date and the time, in the holder's own, with
 * no comma between. */
function ago(sent: number): string {
  const age = Math.max(0, Math.floor(Date.now() / 1000) - sent)
  if (age < 60) return `${age}s ago`
  if (age < 3600) return `${Math.floor(age / 60)}m ago`
  if (age < 86400) return `${Math.floor(age / 3600)}h ago`
  const at = new Date(sent * 1000)
  return `${at.toLocaleDateString()} ${at.toLocaleTimeString()}`
}

/**
 * What a transaction calls, the Ether it sends and the functions it calls: the holder's calls; or, for a relay
 * address's own, its transaction, the Ether it carried as it was signed (or, sent before that was kept, as the node
 * tells it).
 */
function target(e: Entry): { to: string[]; values: string[]; data: string[] } {
  if (e.calls.length) return { to: e.calls.map((c) => c.to), values: e.calls.map((c) => c.value || '0'), data: e.calls.map((c) => c.data || '0x') }
  const planned = e.plan.value
  const value = e.value ?? (typeof planned === 'string' && /^\d+$/.test(planned) ? planned : null)
  return { to: [String(e.plan.to ?? '')], values: value === null ? [] : [value], data: [String(e.plan.data ?? '0x')] }
}

/** The functions called, by name where Ark knows it, else by selector; a plain send of Ether, its empty data, 0x. */
const functions = (data: string[]): string[] => [...new Set(data.map((d) => functionOf(d) ?? '0x'))]

/**
 * One transaction, in brief: its standing and when, its value at the right; what it calls (→); the function it calls
 * (ƒ), or 0x, the empty data of a plain send of Ether, so that every row is the same height.
 * Pressed, it is shown at length.
 */
function entryRow(e: Entry, from: 'home' | 'history'): HTMLElement {
  const { to, values, data } = target(e)
  const total = values.reduce((sum, v) => sum + BigInt(v), 0n)
  const called = functions(data)
  return h(
    'button',
    { type: 'button', class: `entry-row ${e.status}`, 'data-key': e.hash, 'data-hash': e.hash, 'aria-label': `${standing(e)}, ${ago(e.sent)}`, onclick: () => go({ name: 'entry', hash: e.hash, from }) },
    h('span', { class: 'entry-top' }, square(e), h('span', { class: 'entry-when' }, ago(e.sent)), values.length ? fit(h('span', { class: 'entry-value' }, `${ether(total, 18)} Ether`), 1, 10) : false),
    // Each whole on one line, made smaller as it must be, but never past readable: narrower still, it wraps.
    fit(h('span', { class: 'entry-line' }, h('span', { class: 'entry-icon', title: 'To', 'aria-label': 'To' }, '→'), to.length > 1 ? `${to[0]} and ${to.length - 1} more` : to[0] ?? ''), 1, 10),
    fit(h('span', { class: 'entry-line' }, h('span', { class: 'entry-icon', title: 'Function', 'aria-label': 'Function' }, 'ƒ'), called.join(', ')), 1, 10),
  )
}

/** The latest transaction at each relay address's nonce still pending: the one to sign again at a higher fee. */
function latestPending(s: State): Set<string> {
  const latest = new Set<string>()
  const seen = new Set<string>()
  for (const e of s.history.filter((x) => x.status === 'pending')) {
    const key = `${e.from.toLowerCase()}:${e.nonce}`
    if (!seen.has(key)) latest.add(e.hash)
    seen.add(key)
  }
  return latest
}

/** A box to read, as Sign and Send's gas boxes are, its unit inside it. */
const shownBox = (name: string, value: string, unit: string): HTMLElement =>
  h('div', { class: 'gas-field' }, h('span', { class: 'gas-name' }, name), h('span', { class: 'gas-box gas-shown' }, h('span', { class: 'gas-total' }, value), h('span', { class: 'gas-unit' }, unit)))

/**
 * One transaction at length, laid out as its Sign and Send view was: the page that asked, the chain, what it does;
 * then when, its standing, its hash, from, to and value, its gas, and its data whole.
 */
function entryPage(s: State, v: Extract<View, { name: 'entry' }>): HTMLElement[] {
  const leave = v.from === 'history' ? ({ name: 'history' } as View) : ({ name: 'home' } as View)
  const e = s.history.find((x) => x.hash === v.hash)
  if (!e) return [back(leave), h('section', {}, h('p', { class: 'soft' }, 'That transaction is no longer in the history.'))]
  const { to, values, data } = target(e)
  const many = to.length > 1
  const numbered = (k: number, text: string) => (many ? `${k + 1}. ${text}` : text)
  const link = explorerTx(s.settings.chainId, e.hash)
  const planFee = (e.plan.fee ?? {}) as { price?: string; maxFee?: string; tip?: string }
  const tipPaid = e.tip ?? planFee.tip
  const dynamic = tipPaid !== undefined && planFee.price === undefined
  const ceiling = BigInt(e.fee)
  const limit = typeof e.plan.gas === 'number' ? BigInt(e.plan.gas) : null
  // The price in two parts where they are known: as the view showed them, or an EntryPoint transaction's own.
  const parts = e.price ?? (dynamic ? { base: (ceiling - BigInt(tipPaid!)).toString(), priority: tipPaid! } : null)
  // A legacy transaction pays its whole price: landed, its cost is exact; else, the most it can cost.
  const exact = !dynamic && e.gasUsed !== undefined
  const cost = exact ? BigInt(e.gasUsed!) * ceiling : limit !== null ? limit * ceiling : null
  const canResign = e.status === 'pending' && latestPending(s).has(e.hash)
  return [
    back(leave),
    h(
      'section',
      { class: 'review entry-page' },
      h('p', { class: 'origin' }, e.origin ?? `Sent from ${it()}`),
      fact('Chain', chainLabel(s.settings.chainId)),
      ...e.lines.map(said),
      e.lines.length ? h('hr', { class: 'divide' }) : false,
      fact('Date', new Date(e.sent * 1000).toLocaleString(undefined, { dateStyle: 'full', timeStyle: 'long' })),
      fact('Status', h('span', { class: 'entry-standing' }, square(e), standing(e))),
      fact('Hash', link ? h('a', { href: link, target: '_blank', rel: 'noreferrer', class: 'hash' }, e.hash) : copy(e.hash)),
      fact('From', copy(e.calls.length ? (s.account ?? e.from) : e.from)),
      fact('To', ...to.map((t, k) => h('span', { class: 'call-to' }, numbered(k, t)))),
      values.length ? fact('Value', ...values.map((x, k) => h('span', { class: 'call-value' }, numbered(k, `${ether(x, 18)} Ether`)))) : false,
      data.some((d) => functionOf(d) !== null) ? fact('Function', ...data.map((d, k) => h('span', { class: 'call-fn' }, numbered(k, functionOf(d) ?? 'none')))) : false,
      h(
        'div',
        { class: 'gas' },
        h(
          'div',
          { class: 'gas-fields' },
          ...(parts ? [shownBox('Base Gas', gweiWhole(parts.base), 'gwei'), shownBox('Priority Gas', gweiWhole(parts.priority), 'gwei')] : [shownBox('Gas Price', gweiWhole(ceiling), 'gwei')]),
          limit !== null ? shownBox('Gas Limit', limit.toString(), 'gas') : false,
          e.gasUsed !== undefined ? shownBox('Gas Used', String(e.gasUsed), 'gas') : false,
          cost !== null ? shownBox(exact ? 'Total Cost' : 'Total Cost, at Most', ether(cost, 9), 'Ether') : false,
        ),
      ),
      fact(h('span', {}, 'Relay Address ', tip(RELAY_EXPLAINED)), copy(e.from)),
      e.replaces ? fact('Replaces', e.replaces) : false,
      fact('Data', ...data.map((d, k) => h('pre', { class: 'calldata' }, data.length > 1 ? `${k + 1}. ${d}` : d))),
      canResign
        ? h('p', { class: 'soft' }, `${it(true)} never raises a fee by itself. Until this lands, nothing else is sent from its relay address: wait, or sign it again at a higher fee.`)
        : false,
      canResign
        ? h(
            'div',
            { class: 'stack' },
            h(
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
            ),
          )
        : false,
    ),
    noteLine(),
  ]
}

function sendView(s: State, draft = { to: '', amount: '', data: '' }): HTMLElement[] {
  const name = s.accounts?.find((a) => a.current)?.name ?? ''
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
        // The account it is sent from, to read: its name, if it has one, and its address; then what it holds.
        fact('Account From', ...(name ? [h('span', { class: 'from-name' }, name)] : []), h('span', { class: 'from-address' }, s.account ?? '')),
        fact('Account Balance', told(s, s.status, (v) => `${ether(v.balance)} Ether`, '0.000000 Ether')),
        h('label', { for: 'to' }, 'To'),
        to,
        h('label', { for: 'amount' }, 'Value'),
        amount,
        h('label', { for: 'data' }, 'Data'),
        data,
        h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'primary', id: 'review' }, 'Review')),
      ),
    ),
    noteLine(),
  ]
}

/** The clear-signing view: what the core read the calls to do. Nothing here comes from the page that asked. */
/** Each review's gas, made once for it and kept across redraws. */
const reviewGas = new WeakMap<object, GasPart>()

function reviewView(s: State, v: Extract<View, { name: 'review' }>): HTMLElement[] {
  let gas = reviewGas.get(v)
  if (!gas) reviewGas.set(v, (gas = gasPart({ calls: v.calls })))
  const confirm = async (event: Event) => {
    // A send goes at the gas shown: what was just typed is kept first.
    if (!v.rotation) return void act(() => gas.saved().then((price) => ask({ type: 'ark:send', calls: v.calls, quick: true, ...(price ? { price } : {}) })), { name: 'home' }, event, 'Signing with leanSPHINCS and sending')
    // The new key is the seed's next for this account: the backup makes it again, and needs no new one.
    await act(() => gas.saved().then((price) => ask({ type: 'ark:rotate', quick: true, ...(price ? { price } : {}) })), { name: 'settings' }, event, 'Sealing the new key, then signing the rotation')
  }
  const many = v.calls.length > 1
  return [
    back(v.rotation ? { name: 'settings' } : { name: 'send' }),
    h(
      'section',
      { class: 'review' },
      // What the send does, as Ark reads it, first, over a rule; then the transaction it is.
      ...v.lines.map(said),
      v.lines.length ? h('hr', { class: 'divide' }) : false,
      s.account ? fact('From', s.account) : false,
      v.calls.length ? fact('To', ...v.calls.map((c, k) => h('span', { class: 'call-to' }, many ? `${k + 1}. ${c.to}` : c.to))) : false,
      gas.slot(),
      v.calls.some((c) => c.data && c.data !== '0x') ? fact('Data', ...v.calls.map((c, k) => h('pre', { class: 'calldata' }, v.calls.length > 1 ? `${k + 1}. ${c.data || '0x'}` : c.data))) : false,
      h('p', { class: 'soft' }, `Read by ${it()} from the calls themselves. The relay chain pays the gas; what it does not spend comes back to the vault.`),
      h('div', { class: 'stack' }, h('button', { type: 'button', class: 'primary', id: 'confirm', onclick: (e) => void confirm(e) }, 'Sign and Send')),
    ),
    noteLine(),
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

/**
 * Exports the backup into a file the holder chooses. It counts as a backup only once saved: the file not saved, the
 * home goes on warning that there is none.
 */
async function saveBackup(event?: Event): Promise<void> {
  press(event)
  try {
    const { sealed, account } = await ask({ type: 'ark:export' })
    const saved = await saveFile(`ark-backup-${account.slice(0, 10)}.json`, sealed)
    if (saved === true) {
      given(await ask({ type: 'ark:backed-up', sealed, quick: true }))
      if (view.name === 'settings') view = { name: 'settings' }
      note = undefined
    } else note = { text: saved === 'blocked' ? 'Press Export Backup to save your new backup.' : 'No backup was saved.', bad: true }
  } catch (error) {
    note = { text: error instanceof Error ? error.message : String(error), bad: true }
  }
  release()
  render()
  if (state?.reading) void read()
}

function settingsView(s: State): HTMLElement[] {
  const rotate = async (event: Event) => {
    press(event, 'Making a new key')
    try {
      const { lines, calls } = await ask({ type: 'ark:rotate-preview' })
      release()
      go({ name: 'review', calls: calls ?? [], lines, rotation: true })
    } catch (error) {
      release()
      say(error instanceof Error ? error.message : String(error))
    }
  }
  // Why the key cannot be rotated now, if it cannot: while the node is read, as the last read found it.
  const off = !s.settings.rpcUrl
    ? 'Provide an Ethereum RPC URL first.'
    : notDeployed(s)
      ? UNDEPLOYED
      : !s.reading && !s.status
        ? 'Your Ethereum node is not answering.'
        : ''
  return [
    back(),
    rpcBox(s),
    ...operatorsSection(s),
    h(
      'section',
      { 'data-key': 'rotate' },
      h('p', { class: 'soft' }, 'Rotate to a new leanSPHINCS signing key.'),
      h(
        'div',
        { class: 'stack' },
        off
          ? tip(off, 'bad', h('button', { type: 'button', id: 'rotate', disabled: true }, 'Rotate Key'))
          : h('button', { type: 'button', id: 'rotate', onclick: (e) => void rotate(e) }, 'Rotate Key'),
      ),
    ),
    h(
      'section',
      { 'data-key': 'backup', 'data-box': 'backup', class: view.name === 'settings' && view.at === 'backup' ? 'linked' : undefined },
      h('p', { class: 'soft' }, 'Export a password-protected backup of your accounts.'),
      h('div', { class: 'stack' }, h('button', { type: 'button', id: 'export', onclick: (e) => void saveBackup(e) }, 'Export Backup')),
    ),
    ...(options.pages ? [connectedPages(s)] : []),
    // At the foot: a note of any length, coming late (a backup saved, a node's error), moves nothing above it.
    noteLine(),
  ]
}

/** The operators chosen, by the site whose hub they serve: one box each, or the page's own where it runs Ark itself. */
function operatorsSection(s: State): HTMLElement[] {
  const chosen = s.settings.operators ?? {}
  if (options.hub) return [operatorsBox(options.hub(), chosen)]
  for (const [key, urls] of Object.entries(chosen)) if (urls.length) hubs.set(key, s.settings.hubSites?.[key] ?? hubs.get(key))
  if (hubs.size === 0) {
    return [h('section', {}, h('p', { class: 'soft' }, OPERATOR_HINT), h('p', { class: 'soft' }, 'No operators. A page that uses them asks for its own when it connects.'))]
  }
  const title = (key: string) => {
    const site = hubs.get(key)
    return `Operators for ${site ? siteName(site) : `the hub ${short(key.split(':')[1] ?? '')}`}`
  }
  return [...hubs.keys()].sort((a, b) => title(a).localeCompare(title(b))).map((key) => operatorsBox(key, chosen, title(key)))
}

/** A hub's operators: each removed, and another added, at once. Its last removed, the page has none, and asks for one. */
function operatorsBox(key: string | null, chosen: Record<string, string[]>, title?: string): HTMLElement {
  const box = `operators:${key ?? ''}`
  const shown = () => app.querySelector<HTMLInputElement>(`section[data-key="${box}"] input.operator`)
  const input = operatorBox()
  // Drawn again in place, the box shown keeps what was typed in it: Add goes by that.
  const typed = (state && keyOf(state) === drawn ? shown()?.value.trim() : '') ?? ''
  input.addEventListener('input', () => render())
  const add = async (event: Event) => {
    event.preventDefault()
    const url = shown()?.value.trim()
    if (!key || !url) return
    const site = hubs.get(key)
    if (await act(() => ask({ type: 'ark:operator-add', key, url, ...(site ? { site } : {}), quick: true }), view, event)) {
      const field = shown()
      if (field) field.value = ''
      render()
    }
  }
  return h(
    'section',
    { class: 'hub-operators', 'data-key': box },
    title ? h('p', { class: 'line' }, title) : false,
    h('p', { class: 'soft' }, OPERATOR_HINT),
    h('div', { class: 'operator-list' }, ...operatorRows((key && chosen[key]) || [], (url, event) => void (key && act(() => ask({ type: 'ark:operator-remove', key, url, quick: true }), view, event)))),
    options.standing ? standingLine(options.standing(), 'Connected.') : false,
    h(
      'form',
      { onsubmit: (e) => void add(e) },
      h('label', {}, 'Add an Operator'),
      input,
      noteLine(box),
      h('div', { class: 'stack' }, h('button', { type: 'submit', class: 'add-operator', disabled: !key || !typed }, 'Add')),
    ),
  )
}

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

const PENCIL_SVG = `<svg aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M13.5 3.5l3 3L7 16H4v-3zM11.5 5.5l3 3"/></svg>`
const CHECK_SVG = `<svg aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 10.5l4 4 8-9"/></svg>`
const CROSS_SVG = `<svg aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M5 5l10 10M15 5L5 15"/></svg>`


const TRASH_SVG = `<svg aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M3.5 5.5h13M8 5.5V3.75h4V5.5M5.25 5.5l.75 11h8l.75-11M8.5 8.5v5.5M11.5 8.5v5.5"/></svg>`

/** An account as the dropdown names it: its name if it has one, else its vault's address. */
const nameOf = (a: { name: string; account?: string }): string => a.name || a.account || 'New account'

/**
 * The accounts, on the home above the vault's box: the one in use, full width; pressed, a dropdown over the view, to
 * search, to switch to another at once, to add the seed's next, or to delete one, which asks first. Every account can
 * be deleted, the last too: Ark is then as new.
 */
function accountPicker(s: State): HTMLElement {
  const all = s.accounts ?? []
  const using = all.find((a) => a.current)
  const shown = (a: (typeof all)[number]) => (a.name ? a.name : a.account ? addr(a.account) : 'New account')
  const close = () => {
    picking = false
    deleting = null
    renaming = null
    render()
  }
  const trigger = h(
    'button',
    { type: 'button', class: 'account-pick-button', id: 'accounts', 'aria-expanded': String(picking), title: using?.account ?? '', onclick: () => (picking ? close() : ((picking = true), (pickSearch = ''), render())) },
    h('span', { class: 'who' }, using ? shown(using) : 'Accounts'),
    h('span', { class: 'caret', 'aria-hidden': 'true' }, '▾'),
  )
  if (!picking) return h('div', { class: 'account-pick', 'data-key': 'account-pick' }, trigger)
  let menu: HTMLElement
  if (deleting) {
    const d = deleting
    menu = h(
      'div',
      { class: 'account-menu', 'data-key': 'deleting' },
      h('p', { class: 'line' }, 'Are you sure you want to delete', d.name ? h('b', { class: 'name' }, d.name) : '', d.account ? h('span', { class: 'asked' }, addr(d.account), '?') : ' this account?'),
      h(
        'div',
        { class: 'row two' },
        h('button', { type: 'button', id: 'delete-cancel', onclick: () => ((deleting = null), render()) }, 'Cancel'),
        h('button', { type: 'button', class: 'danger', id: 'delete-account', onclick: (e) => void act(() => ask({ type: 'ark:account-remove', id: d.id, quick: true }), { name: 'home' }, e, 'Deleting').then(() => ((deleting = null), render())) }, 'Delete'),
      ),
    )
  } else {
    const term = pickSearch.trim().toLowerCase()
    const found = all.filter((a) => !term || a.name.toLowerCase().includes(term) || (a.account ?? '').toLowerCase().includes(term))
    const search = h('input', { type: 'text', id: 'account-search', placeholder: 'Search', autocomplete: 'off', spellcheck: 'false', value: pickSearch, 'aria-label': 'Search accounts' }) as HTMLInputElement
    search.addEventListener('input', () => {
      pickSearch = (app.querySelector<HTMLInputElement>('#account-search') ?? search).value
      render()
    })
    menu = h(
      'div',
      { class: 'account-menu', 'data-key': 'accounts' },
      search,
      h(
        'div',
        { class: 'account-list' },
        ...(found.length
          ? found.map((a) => {
              const trash = h('button', { type: 'button', class: 'icon trash', title: 'Delete', 'aria-label': `Delete ${nameOf(a)}`, onclick: () => ((deleting = { id: a.id, name: a.name, ...(a.account ? { account: a.account } : {}) }), (renaming = null), render()) })
              trash.innerHTML = TRASH_SVG
              if (renaming === a.id) {
                const save = (event: Event) => {
                  const typed = (app.querySelector<HTMLInputElement>('#account-name')?.value ?? '').trim()
                  void act(() => ask({ type: 'ark:account-rename', id: a.id, name: typed, quick: true }), { name: 'home' }, event).then((done) => done && ((renaming = null), render()))
                }
                const field = h('input', { type: 'text', id: 'account-name', class: 'account-name', value: a.name, placeholder: a.account ?? 'Name', maxlength: '40', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Account name' }) as HTMLInputElement
                field.addEventListener('keydown', (e) => e.key === 'Enter' && (e.preventDefault(), save(e)))
                queueMicrotask(() => app.querySelector<HTMLInputElement>('#account-name')?.focus())
                const ok = h('button', { type: 'button', class: 'icon', id: 'account-name-save', title: 'Save', 'aria-label': 'Save name', onclick: save })
                ok.innerHTML = CHECK_SVG
                const no = h('button', { type: 'button', class: 'icon', title: 'Cancel', 'aria-label': 'Cancel', onclick: () => ((renaming = null), render()) })
                no.innerHTML = CROSS_SVG
                return h('div', { class: `account-row renaming${a.current ? ' current' : ''}`, 'data-key': `${a.id}:name` }, field, ok, no)
              }
              const pencil = h('button', { type: 'button', class: 'icon pencil', title: 'Rename', 'aria-label': `Rename ${nameOf(a)}`, onclick: () => ((renaming = a.id), render()) })
              pencil.innerHTML = PENCIL_SVG
              return h(
                'div',
                { class: `account-row${a.current ? ' current' : ''}`, 'data-key': a.id },
                h(
                  'button',
                  {
                    type: 'button',
                    class: 'account-use',
                    'aria-current': a.current ? 'true' : undefined,
                    onclick: (e) => (a.current ? close() : void act(() => ask({ type: 'ark:account-switch', id: a.id, quick: true }), { name: 'home' }, e, 'Switching').then(() => close())),
                  },
                  a.name ? h('span', { class: 'name' }, a.name) : false,
                  a.account ? addr(a.account) : h('span', { class: 'mono' }, 'no vault yet'),
                ),
                pencil,
                trash,
              )
            })
          : [h('p', { class: 'soft', 'data-key': 'none' }, 'No account matches.')]),
      ),
      h('div', { class: 'stack' }, h('button', { type: 'button', class: 'primary', id: 'add-account', onclick: (e) => void act(() => ask({ type: 'ark:account-new', quick: true }), { name: 'home' }, e, 'Making the next account').then(() => close()) }, 'Add Account')),
    )
  }
  // Open, the rest of Ark dims behind it, so that the dropdown is what stands out.
  return h('div', { class: 'account-pick open', 'data-key': 'account-pick' }, h('div', { class: 'account-dim', 'aria-hidden': 'true' }), trigger, menu)
}

// ---------------------------------------------------------------------------
// Start, and keep up
// ---------------------------------------------------------------------------

async function start(): Promise<void> {
  render()
  try {
    const s = await ask({ type: 'ark:state', quick: true })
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
  options.pages?.follow((origin) => {
    if (origin === page) return
    page = origin
    if (!pending) render()
  })
  return {
    takeOver,
    answered,
    answeringNow,
    refresh: () => void read(),
    redraw: () => {
      if (!pending) render()
    },
    showAccounts: () => ((picking = true), go({ name: 'home' })),
    lock: () => void act(() => ask({ type: 'ark:lock', quick: true })),
  }
}
