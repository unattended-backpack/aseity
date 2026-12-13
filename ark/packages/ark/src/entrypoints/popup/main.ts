import { browser } from '#imports'
import '../../styles/ark.css'
import { ask } from '../../lib/ask'
import { showApproval } from '../../lib/approval-view'
import { CHAINS, chainName, explorerTx } from '../../lib/chains'
import { fact, h, short } from '../../lib/dom'
import { create, open } from '../../lib/keystore'
import { apply, toggle } from '../../lib/theme'
import type { Call, Entry, Line, State } from '../../lib/types'
import { ether, gwei, parseEther, parseGwei } from '../../lib/units'

// The popup: onboarding, unlocking, and the vault. It holds no key: the
// background does, and is asked for everything. The password is typed here and
// stretched here (lib/keystore.ts), and never leaves this page.

apply()
document.getElementById('theme')!.addEventListener('click', toggle)
const lockButton = document.getElementById('lock') as HTMLButtonElement
lockButton.addEventListener('click', () => void act(() => ask({ type: 'ark:lock' })))

const app = document.getElementById('app')!

/**
 * RPC URLs to copy into the box, by chain id, from the suggestions.json Ark
 * ships with. They are only shown: Ark asks none of them anything until the
 * holder puts one in the box and presses Use.
 */
let suggested: Record<string, string[]> = {}
void fetch('/suggestions.json')
  .then((r) => r.json() as Promise<{ rpc?: Record<string, unknown> }>)
  .then((j) => {
    for (const [id, list] of Object.entries(j.rpc ?? {})) {
      if (Array.isArray(list)) suggested[id] = list.filter((u): u is string => typeof u === 'string')
    }
    render()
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

let state: State | undefined
let view: View = { name: 'home' }
let note: { text: string; bad: boolean } | undefined
let busy = ''
/** A page's request shown in place of the views: in the side panel, which takes it over from the approval window. */
let answering: string | null = null

/** Shows a page's request in place of the views until it is answered, or answered elsewhere. */
export function takeOver(id: string): void {
  answering = id
  void showApproval(app, id, () => answered(id))
}

/** Whether a page's request is shown in place of the views. */
export const answeringNow = (): boolean => answering !== null

/** The request `id` is answered: the views come back. */
export function answered(id: string): void {
  if (answering !== id) return
  answering = null
  render()
}

function go(next: View): void {
  view = next
  note = undefined
  render()
}

/** Runs a request that answers with the state, showing its error or notice. */
async function act(work: () => Promise<State>, then: View = { name: 'home' }): Promise<void> {
  try {
    state = await work()
    view = then
    note = state.notice ? { text: state.notice, bad: false } : state.error ? { text: state.error, bad: true } : undefined
  } catch (error) {
    note = { text: error instanceof Error ? error.message : String(error), bad: true }
  }
  busy = ''
  render()
}

function working(what: string): void {
  busy = what
  render()
}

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
      onclick: (event) => {
        void navigator.clipboard.writeText(text)
        ;(event.currentTarget as HTMLElement).dataset.copied = 'true'
      },
    },
    label,
  )

function render(): void {
  if (answering) return
  lockButton.hidden = state?.stage !== 'unlocked'
  if (!state) return app.replaceChildren(h('section', {}, h('p', { class: 'soft' }, 'Loading …')))
  if (busy) return app.replaceChildren(h('section', {}, h('p', { class: 'busy' }, busy)), noteLine())
  const screens = {
    new: () => (view.name === 'import' ? importView() : welcome()),
    locked: () => lockedView(),
    unlocked: () => unlockedView(state!),
  }
  app.replaceChildren(...screens[state.stage]())
}

// ---------------------------------------------------------------------------
// The node
// ---------------------------------------------------------------------------

/** Where Ark reads the chain: the RPC URL the holder gave it, and no other. */
function rpcBox(s: State): HTMLElement {
  const here = s.settings.rpcUrl
  const good = Boolean(here) && !s.error
  const input = h('input', { type: 'text', id: 'rpc', value: here, placeholder: 'https://', 'aria-label': 'An Ethereum RPC URL', autocomplete: 'off', spellcheck: 'false' })
  const button = h('button', { type: 'submit', id: 'use' }, 'Use')
  const use = async (url: string) => {
    button.textContent = url ? 'Checking' : 'Forgetting'
    button.setAttribute('disabled', '')
    await act(() => ask({ type: 'ark:node', url }), view)
  }
  const list = suggested[String(s.settings.chainId)] ?? []
  return h(
    'section',
    { class: 'rpc' },
    h('h2', {}, 'Ethereum RPC'),
    h('p', { class: 'soft small' }, `Ark reads ${chainName(s.settings.chainId)} only through an RPC URL that you give it. The node sees every address the vault asks about; until you give one, Ark asks nothing of any.`),
    h(
      'form',
      { class: 'field', onsubmit: (e) => (e.preventDefault(), void use(input.value)) },
      input,
      button,
    ),
    list.length ? h('div', { class: 'suggested' }, ...list.map((url) => h('div', {}, h('span', {}, url), copy(url, 'Copy')))) : false,
    h(
      'p',
      { class: 'standing small' },
      h('i', { class: `dot ${good ? 'ok' : 'bad'}` }),
      h('span', { id: 'standing' }, good ? 'Connected.' : here ? 'Not answering.' : 'Not connected.'),
      here ? h('button', { type: 'button', class: 'link', id: 'forget', onclick: () => void use('') }, 'Forget') : false,
    ),
  )
}

// ---------------------------------------------------------------------------
// Onboarding and unlocking
// ---------------------------------------------------------------------------

function welcome(): HTMLElement[] {
  const password = h('input', { type: 'password', id: 'password', autocomplete: 'new-password' })
  const again = h('input', { type: 'password', id: 'again', autocomplete: 'new-password' })
  const submit = async (event: Event) => {
    event.preventDefault()
    if (password.value.length < MIN_PASSWORD) {
      note = { text: `A password of at least ${MIN_PASSWORD} characters: it alone guards the keystore.`, bad: true }
      return render()
    }
    if (password.value !== again.value) {
      note = { text: 'The two passwords differ.', bad: true }
      return render()
    }
    working('Making a leanSPHINCS key and sealing it …')
    await act(async () => ask({ type: 'ark:create', opened: await create(password.value) }))
  }
  return [
    h(
      'section',
      {},
      h('h2', {}, 'A new vault'),
      h('p', { class: 'soft' }, 'A smart account that answers only to a post-quantum key. The key and the relay chain\'s seed are sealed under your password, here, in this browser.'),
      h(
        'form',
        { onsubmit: (e) => void submit(e) },
        h('label', { for: 'password' }, `Password (at least ${MIN_PASSWORD} characters)`),
        password,
        h('label', { for: 'again' }, 'Again'),
        again,
        h('div', { class: 'row' }, h('button', { type: 'submit', class: 'primary', id: 'create' }, 'Create the vault')),
      ),
    ),
    noteLine(),
    h('section', {}, h('h2', {}, 'A vault you have'), h('button', { type: 'button', onclick: () => go({ name: 'import' }) }, 'Import a backup')),
  ]
}

function importView(): HTMLElement[] {
  const text = h('textarea', { id: 'backup', rows: '6', placeholder: '{"ark":"keystore", …}' })
  const file = h('input', { type: 'file', accept: '.json,application/json' })
  file.addEventListener('change', () => void file.files?.[0]?.text().then((t) => (text.value = t)))
  const password = h('input', { type: 'password', id: 'password', autocomplete: 'current-password' })
  const submit = async (event: Event) => {
    event.preventDefault()
    working('Opening the backup …')
    await act(async () => ask({ type: 'ark:create', opened: await open(text.value.trim(), password.value), imported: true }))
  }
  return [
    back(),
    h(
      'section',
      {},
      h('h2', {}, 'Import a backup'),
      h(
        'form',
        { onsubmit: (e) => void submit(e) },
        h('label', { for: 'backup' }, 'The backup file, or its text'),
        file,
        text,
        h('label', { for: 'password' }, 'Its password'),
        password,
        h('div', { class: 'row' }, h('button', { type: 'submit', class: 'primary' }, 'Import')),
      ),
    ),
    noteLine(),
  ]
}

function lockedView(): HTMLElement[] {
  const password = h('input', { type: 'password', id: 'password', autocomplete: 'current-password' })
  const submit = async (event: Event) => {
    event.preventDefault()
    working('Unlocking …')
    await act(async () => {
      const kept = (await browser.storage.local.get('vault')).vault as { sealed: string } | undefined
      if (!kept) throw new Error('There is no vault here yet.')
      const sealed = kept.sealed
      const { sealed: _, ...opened } = await open(sealed, password.value)
      return ask({ type: 'ark:unlock', opened })
    })
  }
  // Locked, Ark shows nothing of the vault: not its address, its balance or its history. Only the way back in.
  queueMicrotask(() => password.focus())
  return [
    h(
      'section',
      {},
      h('h2', {}, 'Locked'),
      h('p', { class: 'soft small' }, 'Ark is locked. Unlock it with your password to see and use the vault.'),
      h(
        'form',
        { onsubmit: (e) => void submit(e) },
        h('label', { for: 'password' }, 'Password'),
        password,
        h('div', { class: 'row' }, h('button', { type: 'submit', class: 'primary', id: 'unlock' }, 'Unlock')),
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

function home(s: State): HTMLElement[] {
  const st = s.status
  const sections: (HTMLElement | false)[] = [
    h(
      'section',
      {},
      h('h2', {}, `Vault · ${chainName(s.settings.chainId)}`),
      fact('Address', copy(s.account!)),
      s.settings.rpcUrl ? fact('Balance', st ? `${ether(st.balance)} ETH` : '…') : false,
      st && !st.deployed ? h('p', { class: 'soft small' }, 'Not yet on this chain: your first send creates it, from what it holds.') : false,
      s.keyCount && s.keyCount > 1 && s.liveKey !== undefined
        ? h('p', { class: 'soft small' }, `Signs with key ${s.liveKey + 1} of ${s.keyCount} on this chain.`)
        : false,
      h(
        'div',
        { class: 'row' },
        h('button', { type: 'button', class: 'primary', id: 'send', onclick: () => go({ name: 'send' }), disabled: !st }, 'Send'),
        h('button', { type: 'button', onclick: () => go({ name: 'receive' }) }, 'Receive'),
        h('button', { type: 'button', onclick: () => go({ name: 'history' }) }, 'History'),
        h('button', { type: 'button', onclick: () => go({ name: 'settings' }) }, 'Settings'),
      ),
    ),
    noteLine(),
    !s.settings.rpcUrl ? rpcBox(s) : false,
    !s.backedUp ? h('div', { class: 'alarm' }, 'No backup holds this keystore as it is now. ', h('button', { type: 'button', class: 'link', onclick: () => go({ name: 'settings' }) }, 'Export one.')) : false,
    st && BigInt(st.headBalance) === 0n && BigInt(st.priorBalance) === 0n
      ? h(
          'div',
          { class: 'alarm' },
          `The relay chain's head holds nothing. Send it ${ether(s.fund)} ETH once, from any wallet or faucet; the vault funds every head after it.`,
          h('br'),
          copy(st.head),
        )
      : false,
    pendingSection(s, true),
    st
      ? h(
          'section',
          {},
          h('h2', {}, 'Relay chain'),
          fact(`Head, address ${st.headIndex}`, copy(st.head, short(st.head)), ` · ${ether(st.headBalance)} ETH`),
          h('p', { class: 'soft small' }, 'An ordinary address that submits your next transaction and is never used again. It holds only what the vault paid it.'),
        )
      : false,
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
    h('h2', {}, 'Pending'),
    ...pending.filter((e) => latest.has(e.hash)).map((e) => entryView(s, e, canResign)),
    h('p', { class: 'soft small' }, 'Ark never raises a fee by itself. Until this lands, nothing else is sent from its relay address: wait, or sign it again at a higher fee.'),
  )
}

function entryView(s: State, e: Entry, canResign: boolean): HTMLElement {
  const link = explorerTx(s.settings.chainId, e.hash)
  const age = Math.max(0, Math.floor(Date.now() / 1000) - e.sent)
  const when = age < 120 ? `${age} s ago` : age < 7200 ? `${Math.floor(age / 60)} min ago` : new Date(e.sent * 1000).toLocaleString()
  return h(
    'div',
    { class: `entry ${e.status}`, 'data-hash': e.hash },
    h('div', { class: 'entry-head' }, h('i', { class: `dot ${e.status === 'landed' ? 'ok' : e.status === 'reverted' ? 'bad' : ''}` }), h('b', {}, e.status), h('span', { class: 'soft' }, ` · ${e.kind} · ${when}`)),
    ...e.lines.map((l) => h('p', { class: l.warning ? 'line warning' : 'line' }, l.text)),
    h(
      'p',
      { class: 'soft small' },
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
            onclick: () => {
              working('Reading the fees …')
              void ask({ type: 'ark:fees', hash: e.hash }).then(
                (fees) => {
                  busy = ''
                  go({ name: 'resign', entry: e, least: fees.least, paid: fees.paid })
                },
                (error: unknown) => {
                  busy = ''
                  note = { text: String(error instanceof Error ? error.message : error), bad: true }
                  render()
                },
              )
            },
          },
          'Sign again at a higher fee',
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
      note = { text: error instanceof Error ? error.message : String(error), bad: true }
      return render()
    }
    working('Reading what it would do …')
    try {
      const { lines } = await ask({ type: 'ark:preview', calls })
      busy = ''
      go({ name: 'review', calls, lines })
    } catch (error) {
      busy = ''
      note = { text: error instanceof Error ? error.message : String(error), bad: true }
      render()
    }
  }
  return [
    back(),
    h(
      'section',
      {},
      h('h2', {}, 'Send'),
      h(
        'form',
        { onsubmit: (e) => void submit(e) },
        h('label', { for: 'to' }, 'To'),
        to,
        h('label', { for: 'amount' }, `Amount, in ETH (the vault holds ${ether(s.status?.balance ?? '0')})`),
        amount,
        h('label', { for: 'data' }, 'Data, for a contract (optional)'),
        data,
        h('div', { class: 'row' }, h('button', { type: 'submit', class: 'primary', id: 'review' }, 'Review')),
      ),
    ),
    noteLine(),
  ]
}

/** The clear-signing view: what the core read the calls to do. Nothing here comes from the page that asked. */
function reviewView(v: Extract<View, { name: 'review' }>): HTMLElement[] {
  const confirm = async () => {
    working(v.rotation ? 'Sealing the new key, then signing the rotation …' : 'Signing with leanSPHINCS and sending …')
    await act(() => (v.rotation ? ask({ type: 'ark:rotate' }) : ask({ type: 'ark:send', calls: v.calls })))
  }
  return [
    back(v.rotation ? { name: 'settings' } : { name: 'send' }),
    h(
      'section',
      { class: 'review' },
      h('h2', {}, 'What you sign'),
      ...v.lines.map((l) => h('p', { class: l.warning ? 'line warning' : 'line' }, l.warning ? '⚠ ' : '', l.text)),
      h('p', { class: 'soft small' }, 'Read by Ark from the calls themselves. The relay chain pays the gas; what it does not spend comes back to the vault.'),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'primary', id: 'confirm', onclick: () => void confirm() }, 'Sign and send')),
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
      h('h2', {}, 'Receive'),
      h('p', { class: 'address' }, s.account!),
      h('div', { class: 'row' }, copy(s.account!, 'Copy the address')),
      h('p', { class: 'soft small' }, `The same address on every chain Ark offers. Send only on ${chainName(s.settings.chainId)} while it is chosen here; on another chain, choose it first.`),
    ),
  ]
}

function historyView(s: State): HTMLElement[] {
  return [
    back(),
    h(
      'section',
      {},
      h('h2', {}, `History · ${chainName(s.settings.chainId)}`),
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
      note = { text: error instanceof Error ? error.message : String(error), bad: true }
      return render()
    }
    working('Signing it again …')
    await act(() => ask({ type: 'ark:resign', hash: v.entry.hash, fee: wei.toString() }))
  }
  return [
    back(),
    h(
      'section',
      {},
      h('h2', {}, 'Sign again at a higher fee'),
      ...v.entry.lines.map((l) => h('p', { class: 'line' }, l.text)),
      fact('It pays at most', `${gwei(v.paid)} gwei per gas`),
      fact('A replacement pays at least', `${gwei(start)} gwei per gas`),
      h(
        'form',
        { onsubmit: (e) => void submit(e) },
        h('label', { for: 'fee' }, 'The new fee, in gwei per gas'),
        fee,
        h('p', { class: 'soft small' }, 'The same calls and the same leanSPHINCS signature; only the relay address\'s fee changes. Whichever lands first counts, and the other cannot.'),
        h('div', { class: 'row' }, h('button', { type: 'submit', class: 'primary', id: 'resign' }, 'Sign again')),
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
    working('Saving …')
    await act(() => ask({ type: 'ark:settings', settings: { chainId: Number(chain.value), lockMinutes: Number(lock.value) } }), { name: 'settings' })
  }
  const backup = async () => {
    try {
      const { sealed, account } = await ask({ type: 'ark:export' })
      const link = h('a', { href: URL.createObjectURL(new Blob([sealed], { type: 'application/json' })), download: `ark-backup-${account.slice(0, 10)}.json` })
      link.click()
      state = await ask({ type: 'ark:state' })
      note = { text: 'Saved. The backup opens with this password; keep it apart from the password.', bad: false }
    } catch (error) {
      note = { text: error instanceof Error ? error.message : String(error), bad: true }
    }
    render()
  }
  const rotate = async () => {
    working('Making a new key …')
    try {
      const { lines } = await ask({ type: 'ark:rotate-preview' })
      busy = ''
      go({ name: 'review', calls: [], lines, rotation: true })
    } catch (error) {
      busy = ''
      note = { text: error instanceof Error ? error.message : String(error), bad: true }
      render()
    }
  }
  return [
    back(),
    h(
      'section',
      {},
      h('h2', {}, 'Chain and lock'),
      h(
        'form',
        { onsubmit: (e) => void save(e) },
        h('label', { for: 'chain' }, 'Chain'),
        chain,
        h('label', { for: 'lock-minutes' }, 'Lock after this many idle minutes (0: when the browser closes)'),
        lock,
        h('div', { class: 'row' }, h('button', { type: 'submit', class: 'primary', id: 'save' }, 'Save')),
      ),
    ),
    noteLine(),
    rpcBox(s),
    h(
      'section',
      {},
      h('h2', {}, 'Connected pages'),
      ...(s.sites?.length
        ? s.sites.map((site) =>
            h(
              'p',
              { class: 'site' },
              h('span', {}, site),
              h('button', { type: 'button', class: 'link', onclick: () => void act(() => ask({ type: 'ark:revoke', origin: site }), { name: 'settings' }) }, 'Disconnect'),
            ),
          )
        : [h('p', { class: 'soft small' }, 'None. A page connects only when you approve it.')]),
    ),
    h(
      'section',
      {},
      h('h2', {}, 'Backup'),
      h('p', { class: 'soft small' }, 'The keystore as it is now, sealed under your password: every key and the relay chain\'s seed. A rotation adds a key; export again after one.'),
      h('div', { class: 'row' }, h('button', { type: 'button', id: 'export', onclick: () => void backup() }, 'Export a backup')),
    ),
    h(
      'section',
      {},
      h('h2', {}, 'Rotation'),
      h('p', { class: 'soft small' }, 'Moves the vault on this chain to a new leanSPHINCS key. The address stays; the old key stops signing for it here. Both stay in the keystore.'),
      h('div', { class: 'row' }, h('button', { type: 'button', id: 'rotate', onclick: () => void rotate(), disabled: !s.status?.deployed }, 'Rotate the key')),
      !s.status?.deployed ? h('p', { class: 'soft small' }, 'The vault must exist on this chain first.') : false,
    ),
  ]
}

// ---------------------------------------------------------------------------
// Start, and keep up
// ---------------------------------------------------------------------------

async function start(): Promise<void> {
  try {
    state = await ask({ type: 'ark:state' })
    if (state.error) note = { text: state.error, bad: true }
  } catch (error) {
    note = { text: String(error), bad: true }
  }
  render()
  void poll()
}

/** Looks at what was sent every few seconds while the popup is open, without disturbing a form being filled. */
async function poll(): Promise<void> {
  for (;;) {
    await new Promise((r) => setTimeout(r, 5000))
    // Never under a form being filled: a redraw replaces the field typed in. Locked, there is nothing to show.
    if (busy || !state || state.stage !== 'unlocked' || view.name !== 'home') continue
    if (document.activeElement instanceof HTMLInputElement || document.activeElement instanceof HTMLTextAreaElement) continue
    try {
      state = await ask({ type: 'ark:refresh' })
      if (!note?.bad || state.error) note = state.error ? { text: state.error, bad: true } : note
      render()
    } catch {
      // Shown on the next look.
    }
  }
}

void start()
