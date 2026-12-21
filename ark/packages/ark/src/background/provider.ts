// The provider's requests, from web pages. A page's request is hostile input:
// its origin is the browser's account of the port it came on, never its own
// word; its parameters are parsed, bounded and checked before anything acts on
// them; and nothing is signed until the holder approves it in Ark's own window,
// which shows what the core read the request to do.

import { it, its } from '../lib/name'
import { browser } from '#imports'
import { NO_CHAIN, chainName, txBytes } from '../lib/chains'
import { packOf } from '../lib/pack'
import { core } from '../lib/core'
import { fromHex } from '../lib/hex'
import type { Call, Line, Price } from '../lib/types'
import * as batch from './batch'
import { panelIn } from './panel'
import * as shielded from './shielded'
import * as coins from './coins'
import * as vault from './vault'
import { describeCalls } from './ours'
import { readLocal, writeLocal } from './storage'

type Port = ReturnType<typeof browser.runtime.connect>

/** A provider error, with its EIP-1193 or EIP-5792 code. */
export class RpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message)
  }
}

const rejected = () => new RpcError(4001, 'The holder declined the request.')
const unauthorized = () => new RpcError(4100, `Connect to ${it()} first: eth_requestAccounts.`)

// ---------------------------------------------------------------------------
// Origins, and their leave
// ---------------------------------------------------------------------------

export async function sites(): Promise<string[]> {
  return (await readLocal<string[]>('permissions')) ?? []
}

async function permitted(origin: string): Promise<boolean> {
  return (await sites()).includes(origin)
}

export async function revoke(origin: string): Promise<void> {
  await writeLocal('permissions', (await sites()).filter((s) => s !== origin))
  broadcast('accountsChanged', [], origin)
}

/** Disconnects every page at once. */
export async function revokeAll(): Promise<void> {
  const all = await sites()
  await writeLocal('permissions', [])
  for (const origin of all) broadcast('accountsChanged', [], origin)
}

const ports = new Map<Port, string>()

/**
 * The website open in window `windowId`'s active tab, or null: an extension's page, a browser's own, or a page opened
 * before Ark was installed. As the browser tells it of the page's own port, never the page's word. A page whose port
 * closed (Chrome stops an idle worker, and with it every port) is asked for another first.
 */
export async function pageIn(windowId: number): Promise<string | null> {
  const [tab] = await browser.tabs.query({ active: true, windowId })
  if (tab?.id === undefined) return null
  const here = (): string | null => [...ports].filter(([port]) => port.sender?.tab?.id === tab.id).at(-1)?.[1] ?? null
  if (here()) return here()
  try {
    await browser.tabs.sendMessage(tab.id, { ark: 'connect' })
  } catch {
    return null
  }
  for (let i = 0; i < 20 && !here(); i++) await new Promise((resolve) => setTimeout(resolve, 10))
  return here()
}

/**
 * Connects `origin`, the page the holder was shown and pressed Connect for, without its asking: refused if window
 * `windowId` shows another by now. The page is told the account, as when it asks.
 */
export async function connectPage(origin: string, windowId: number): Promise<void> {
  if ((await pageIn(windowId)) !== origin) throw new Error('This tab shows another page now. Nothing was connected.')
  const address = await account()
  if (!(await permitted(origin))) await writeLocal('permissions', [...(await sites()), origin])
  if ((await vault.state({ node: false })).stage === 'unlocked') broadcast('accountsChanged', [address], origin)
}

/** Tells each connected site the account now in use: its vault, or none while it has none or is locked. */
export async function accountsChanged(account: string | null): Promise<void> {
  for (const origin of await sites()) broadcast('accountsChanged', account ? [account] : [], origin)
}

/** Tells each connected site that operators were added or removed, never which: a pcs page asks for its own again. */
export async function operatorsChanged(): Promise<void> {
  for (const origin of await sites()) broadcast('pcs_operatorsChanged', null, origin)
}

/** Tells pages of a change: every page, or one origin's. */
export function broadcast(event: string, value: unknown, origin?: string): void {
  for (const [port, portOrigin] of ports) {
    if (origin && portOrigin !== origin) continue
    try {
      port.postMessage({ ark: 'event', event, value })
    } catch {
      ports.delete(port)
    }
  }
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

export type { Approval } from '../lib/messages'
import { SENDING, type Approval, type Choice } from '../lib/messages'

/** The holder's answer: whether approved; for a `hub` request, what was chosen; for a send, the price it showed. */
interface Answered {
  approved: boolean
  choice?: Choice
  price?: Price
}

/**
 * `keep`: what the answer changes in Ark, kept before the answer is told (`decide`), so a view drawn after sees it.
 * `keeping`: while it is kept, the request takes no other answer; `closed`: its window or panel closed meanwhile, so
 * what could not be kept declines it.
 */
const approvals = new Map<
  string,
  { approval: Approval; resolve: (answer: Answered) => void; keep?: (answer: Answered) => Promise<void>; keeping?: boolean; closed?: boolean; windowId?: number; panel?: Port; reread?: () => Promise<Line[]> }
>()

/**
 * Reads again the lines of every request waiting that can be: what is known of a hub's contracts changes with the hub
 * the holder chooses, and a send asked while that choice waited is shown as it reads after it.
 */
async function rereadWaiting(): Promise<void> {
  for (const pending of approvals.values()) {
    if (pending.reread) pending.approval.lines = await pending.reread().catch(() => pending.approval.lines)
  }
}

export const pendingApprovals = (): Approval[] => [...approvals.values()].map((a) => a.approval)

export const approvalById = (id: string): Approval | undefined => approvals.get(id)?.approval

/**
 * Settles an approval, from its window or a test, and closes its window. Settled once what the answer changes is kept:
 * the views drawn when it is told read the state it made. What cannot be kept (a hub's node on another chain) leaves
 * the request waiting, and is the error of whoever answered, for the holder to put right or decline.
 */
export async function decide(id: string, approved: boolean, choice?: Choice, price?: Price): Promise<void> {
  const pending = approvals.get(id)
  if (!pending) return
  if (pending.keeping) {
    if (!approved) pending.closed = true
    return
  }
  let answer: Answered = { approved, ...(choice ? { choice } : {}), ...(approved && price ? { price } : {}) }
  pending.keeping = true
  try {
    await pending.keep?.(answer)
  } catch (error) {
    if (!pending.closed) throw error
    answer = { approved: false }
  } finally {
    pending.keeping = false
  }
  approvals.delete(id)
  pending.resolve(answer)
  if (pending.windowId !== undefined) void browser.windows.remove(pending.windowId).catch(() => undefined)
  if (pending.panel) {
    try {
      pending.panel.postMessage({ ark: 'answered', id })
    } catch {
      // The panel closed.
    }
  }
}

browser.windows?.onRemoved.addListener((windowId) => {
  for (const [id, pending] of approvals) if (pending.windowId === windowId) void decide(id, false)
})

/**
 * The side panel showing Ark in a window that holds one of the origin's pages: the request is shown there, in place
 * of an approval window.
 */
function panelFor(origin: string): Port | undefined {
  for (const [port, portOrigin] of ports) {
    const windowId = port.sender?.tab?.windowId
    if (portOrigin === origin && windowId !== undefined) {
      const panel = panelIn(windowId)
      if (panel) return panel
    }
  }
  return undefined
}

/** Where a host that is no extension shows a request (a page that runs Ark itself): given, it shows every one. */
let presenter: ((id: string) => void) | null = null
export function presentWith(show: (id: string) => void): void {
  presenter = show
}

/**
 * Asks the holder: where the host shows requests, if it does; in the side panel, if one shows Ark in the page's
 * window; else in Ark's own window. A window, or a panel, closed without an answer declines.
 */
async function ask(approval: Omit<Approval, 'id'>, reread?: () => Promise<Line[]>): Promise<boolean> {
  return (await asking(approval, undefined, reread)).approved
}

/** Asks the holder, as `ask` does: the whole answer, with what was chosen. */
async function asking(approval: Omit<Approval, 'id'>, keep?: (answer: Answered) => Promise<void>, reread?: () => Promise<Line[]>): Promise<Answered> {
  if ([...approvals.values()].filter((a) => a.approval.origin === approval.origin).length >= 4) {
    throw new RpcError(-32002, 'This page already has requests waiting for the holder.')
  }
  const id = crypto.randomUUID()
  const answer = new Promise<Answered>((resolve) => approvals.set(id, { approval: { ...approval, id }, resolve, ...(keep ? { keep } : {}), ...(reread ? { reread } : {}) }))
  if (presenter) {
    presenter(id)
    return answer
  }
  const panel = panelFor(approval.origin)
  if (panel) {
    try {
      panel.postMessage({ ark: 'approval', id })
      approvals.get(id)!.panel = panel
      panel.onDisconnect.addListener(() => void decide(id, false))
      return answer
    } catch {
      // The panel closed as it was asked: a window, then.
    }
  }
  try {
    const opened = await browser.windows.create({
      url: browser.runtime.getURL(`/approval.html?id=${id}`),
      type: 'popup',
      width: 480,
      height: 640,
    })
    const pending = approvals.get(id)
    if (pending) pending.windowId = opened?.id
  } catch {
    // No window (a test drives the decision): the request waits for `decide`.
  }
  return answer
}

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

const isAddress = (v: unknown): v is string => typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v)
const isHex = (v: unknown): v is string => typeof v === 'string' && /^0x([0-9a-fA-F]{2})*$/.test(v)

function quantity(v: unknown, name: string): bigint {
  if (v === undefined || v === null) return 0n
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(v)) throw new RpcError(-32602, `${name} is not a hex quantity`)
  return BigInt(v)
}

/** A call a page asks the vault to make: to an address, with at most 256 KiB of data. */
function call(raw: unknown, account: string): Call {
  if (typeof raw !== 'object' || raw === null) throw new RpcError(-32602, 'a call is not an object')
  const c = raw as Record<string, unknown>
  if (c.from !== undefined && (!isAddress(c.from) || c.from.toLowerCase() !== account.toLowerCase())) {
    throw new RpcError(4100, `${it(true)} signs only for its own vault.`)
  }
  if (!isAddress(c.to)) throw new RpcError(-32602, `${it(true)} makes calls to an address; it does not create contracts.`)
  const data = c.data ?? c.input ?? '0x'
  if (!isHex(data) || data.length > 2 + 2 * 256 * 1024) throw new RpcError(-32602, 'the data is not hex, or too long')
  return { to: c.to, value: quantity(c.value, 'value').toString(), data: data.toLowerCase() }
}

const list = (params: unknown): unknown[] => (Array.isArray(params) ? params : [])

/** When `wallet_getCallsStatus` last had Ark look at the chain. */
let lastLook = 0

// ---------------------------------------------------------------------------
// Methods
// ---------------------------------------------------------------------------

/** Read methods, passed to the node as they are. */
const READS = new Set([
  'eth_blockNumber', 'eth_call', 'eth_estimateGas', 'eth_feeHistory', 'eth_gasPrice', 'eth_getBalance',
  'eth_getBlockByHash', 'eth_getBlockByNumber', 'eth_getCode', 'eth_getLogs', 'eth_getStorageAt',
  'eth_getTransactionByHash', 'eth_getTransactionCount', 'eth_getTransactionReceipt', 'eth_maxPriorityFeePerGas',
  'eth_syncing', 'web3_clientVersion',
])

/** The chain in use, in hex; with no node given, EIP-1193's "disconnected" (4900). */
async function chainIdHex(): Promise<string> {
  return '0x' + (await vault.chained()).chainId.toString(16)
}

/** Refuses what needs the chain while Ark has none (4900), before the holder is asked anything. */
async function needChain(): Promise<void> {
  await vault.chained()
}

async function account(): Promise<string> {
  const state = await vault.state()
  if (!state.account) throw new RpcError(4100, `${it(true)} has no vault yet: open ${it()} to make one.`)
  return state.account
}

async function connected(origin: string): Promise<string> {
  if (!(await permitted(origin))) throw unauthorized()
  return account()
}

/** Sends calls once the holder approves, with `lead`, Ark's own account of them, before the core's reading. */
export async function sendCalls(origin: string, calls: Call[], lead: Line[] = [], title = SENDING): Promise<string> {
  if (calls.length === 0 || calls.length > 16) throw new RpcError(-32602, `${it(true)} sends one to sixteen calls at a time.`)
  const { account: vaultAddress } = await vault.state()
  const describe = async () => [...lead, ...(await describeCalls(vaultAddress!, calls))]
  const { approved, price } = await asking({ origin, kind: 'send', title, lines: await describe(), data: calls.map((c) => c.data), calls }, undefined, describe)
  if (!approved) throw rejected()
  const sent = await vault.send(calls, origin, price)
  if (!sent.hash) throw new RpcError(-32603, sent.notice ?? 'Nothing was sent.')
  return sent.hash
}

/** The most calls Ark sends one after another on one approval. */
const SEQUENCE_MOST = 64
/**
 * Asks the holder, once, to send calls one after another, each in its own transaction once the one before it lands:
 * what a page asks with `atomicRequired: false`, for calls no single transaction could hold.
 */
async function approveSequence(origin: string, calls: Call[], groups?: number[], lead: Line[] = []): Promise<void> {
  if (calls.length > SEQUENCE_MOST) throw new RpcError(-32602, `${it(true)} sends at most ${SEQUENCE_MOST} calls one after another.`)
  const { account: vaultAddress } = await vault.state()
  const count = groups?.length ?? calls.length
  const head: Line[] = [
    ...lead,
    { text: groups ? `${calls.length} calls in ${count} transactions, sent one after another: each once the one before it has landed.` : `${calls.length} transactions, sent one after another: each once the one before it has landed.`, warning: false },
    { text: `${it(true)} stops at the first that fails, and sends none after it.`, warning: false },
  ]
  const describe = async () => [...head, ...(await describeCalls(vaultAddress!, calls)).map((line, k) => ({ ...line, text: `${k + 1}. ${line.text}` }))]
  const approved = await ask({ origin, kind: 'send', title: SENDING, lines: await describe(), data: calls.map((c) => c.data), calls, sequence: true }, describe)
  if (!approved) throw rejected()
}

/** Asks the holder to approve what Ark will do with the shielded notes it keeps: nothing is sent to the chain. */
export async function approveShielded(origin: string, title: string, lines: Line[]): Promise<void> {
  const approved = await ask({ origin, kind: 'shielded', title, lines })
  if (!approved) throw rejected()
}

/** Signs an application's hash through the vault's ERC-1271 `messageDigest`, once the holder approves. */
async function signFor(origin: string, title: string, detail: string, hash: string, lines: Line[]): Promise<string> {
  const approved = await ask({ origin, kind: 'sign', title, lines, detail, needsVault: true })
  if (!approved) throw rejected()
  return vault.signHash(hash)
}

function text(bytes: Uint8Array): string {
  const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  return /^[\P{C}\n\r\t]*$/u.test(decoded) && !decoded.includes('�') ? decoded : ''
}

/** A URL a page may suggest for a node or an operator: http(s) or ws(s), and short. */
const isService = (v: unknown): v is string => typeof v === 'string' && v.length <= 256 && /^(https?|wss?):\/\/[^\s]+$/.test(v)

/**
 * A pcs page's hub: the operators the holder chose for it (`pcs_operators`, `{ chainId, hub }`: `{ decided,
 * operators, node }`, `node` as below), and the holder's choice of them, and of a node for its chain if Ark has none,
 * from what the page suggests (`pcs_connectHub`, `{ chainId, hub, node?, operators }`: `{ operators, node }`, where `node` says whether
 * Ark now has one). Nothing suggested is chosen until the holder puts it there, and Ark asks none of it anything: the page
 * reads the chain through Ark and talks to the operators chosen. The node's URL, which may hold a key, is never told.
 */
async function hubRequest(origin: string, method: string, raw: unknown): Promise<unknown> {
  await connected(origin)
  const a = (typeof raw === 'object' && raw !== null ? raw : {}) as Record<string, unknown>
  if (!Number.isSafeInteger(a.chainId) || (a.chainId as number) <= 0) throw new RpcError(-32602, 'chainId is a chain\'s number')
  if (!isAddress(a.hub)) throw new RpcError(-32602, 'hub is an address')
  const chainId = a.chainId as number
  const hub = (a.hub as string).toLowerCase()
  const chosen = await vault.operatorsOf(chainId, hub)
  const s = await vault.settings()
  const hasNode = Boolean(s.nodes?.[String(chainId)] || (chainId === s.chainId && s.rpcUrl))
  if (method === 'pcs_operators') return { decided: chosen !== undefined, operators: chosen ?? [], node: hasNode }
  const offered = Array.isArray(a.operators) ? [...new Set(a.operators.filter(isService))].slice(0, 8) : []
  // The node's box, while Ark has none for the chain: with what the page suggests, if anything ('' for nothing).
  const node = hasNode ? null : isService(a.node) ? a.node : ''
  // What the holder chose: the operators, and the node given if Ark had none for the chain, as typed: one that is no
  // URL is refused when it is kept, never dropped.
  const typed = (answer: Answered) => (typeof answer.choice?.node === 'string' ? answer.choice.node.trim() : '')
  const chosenOf = (answer: Answered) => ({
    ticked: (answer.choice?.operators ?? []).map((u) => u.trim()),
    given: !hasNode && typed(answer) ? typed(answer) : null,
  })
  const keep = async (answer: Answered) => {
    if (!answer.approved) return
    const { ticked, given } = chosenOf(answer)
    await vault.connectHub(chainId, hub, given, ticked, origin)
    await rereadWaiting()
  }
  const answer = await asking({
    origin,
    kind: 'hub',
    title: 'A page asks which node and operators to use for its hub',
    lines: [
      { text: `The hub ${hub} on ${chainName(chainId)}.`, warning: false },
      ...(hasNode
        ? [{ text: `${it(true)} reads ${chainName(chainId)} through the node you gave it.`, warning: false }]
        : [{ text: `The node you give must answer ${chainName(chainId)}: ${it()} checks it before it keeps it.`, warning: false }]),
      ...(s.chainId !== NO_CHAIN && s.chainId !== chainId
        ? [{ text: `${it(true)} stays on ${chainName(s.chainId)}: the page asks to switch when it needs ${chainName(chainId)}.`, warning: false }]
        : []),
      { text: 'Nothing is asked of any of these until you choose it here.', warning: false },
    ],
    hub: { chainId, hub, node, operators: offered, chosen: chosen ?? [] },
  }, keep)
  if (!answer.approved) throw rejected()
  const { ticked, given } = chosenOf(answer)
  return { operators: ticked, node: hasNode || given !== null }
}

/** Ark's own window, opened for a page: one at a time, and its closing awaited. */
let shownWindow: { id: number; closed: Promise<void> } | null = null

/**
 * Opens Ark for a connected page that asks (`ark_open`), where the holder can change what Ark holds: its node, its
 * operators. Ark shows what it would anyway: locked, only the way back in. Answers when Ark's window closes; at once
 * where a side panel shows Ark in the page's window, or where a page runs Ark itself.
 */
async function openArk(origin: string): Promise<boolean> {
  if (!(await permitted(origin))) throw unauthorized()
  if (presenter || panelFor(origin)) return true
  const shown = await showArk(origin)
  if (!shown) return false
  await shown.closed
  return true
}

/**
 * Ark's own window, shown for `origin`'s page (focused, if it is already): its closing, or null if no window could be
 * opened. It follows the window of the page that opened it, as a side panel there would, not its own, which has no page.
 */
async function showArk(origin: string): Promise<{ closed: Promise<void> } | null> {
  if (shownWindow) {
    await browser.windows.update(shownWindow.id, { focused: true }).catch(() => undefined)
    return shownWindow
  }
  const from = [...ports].filter(([, o]) => o === origin).at(-1)?.[0].sender?.tab?.windowId
  const page = from ?? (await browser.windows.getLastFocused({ windowTypes: ['normal'] }).catch(() => undefined))?.id
  const url = browser.runtime.getURL(page === undefined ? '/popup.html?window' : `/popup.html?window&for=${page}`)
  const opened = await browser.windows.create({ url, type: 'popup', width: 480, height: 640 })
  if (opened?.id === undefined) return null
  const id = opened.id
  const closed = new Promise<void>((resolve) => {
    const gone = (windowId: number) => {
      if (windowId !== id) return
      browser.windows.onRemoved.removeListener(gone)
      shownWindow = null
      resolve()
    }
    browser.windows.onRemoved.addListener(gone)
  })
  shownWindow = { id, closed }
  return shownWindow
}

/** How long a page asking to connect waits for the holder to make a vault in Ark's window or side panel. */
const MAKING = 15 * 60_000

/**
 * Ark has no vault, and a page asks to connect: Ark's own window opens where one is made (or its side panel, if it
 * shows Ark in the page's window, already does), and the page's request goes on once there is one. The holder closing
 * the window first, or making none in time, declines it.
 */
async function vaultMade(origin: string): Promise<void> {
  const made = async () => Boolean((await vault.state()).account)
  if (await made()) return
  if (presenter) throw new RpcError(4100, `${it(true)} has no vault yet: open ${it()} to make one.`)
  let gone = false
  if (!panelFor(origin)) {
    const shown = await showArk(origin)
    if (!shown) throw new RpcError(4100, `${it(true)} has no vault yet: open ${it()} to make one.`)
    void shown.closed.then(() => (gone = true))
  }
  const until = Date.now() + MAKING
  while (Date.now() < until) {
    await new Promise((resolve) => setTimeout(resolve, 400))
    if (await made()) return
    if (gone) break
  }
  throw rejected()
}

/** A page's eth_requestAccounts, while one is being answered: the same answer for each asked again meanwhile. */
const connecting = new Map<string, Promise<string[]>>()

/** Connects a page: a vault made first if Ark has none, Ark unlocked if the page was connected before, else asked. */
async function requestAccounts(origin: string): Promise<string[]> {
  // A fresh Ark: the holder makes a vault first, in Ark's own window, and is then asked to connect the page.
  await vaultMade(origin)
  const address = await account()
  if (await permitted(origin)) {
    // Connected before, and Ark locked: the holder is asked only to unlock it, and the page told the account then.
    if ((await vault.state()).stage === 'unlocked') return [address]
    const unlocked = await ask({ origin, kind: 'unlock', title: 'A page asks for the vault', lines: [] })
    if (!unlocked || (await vault.state()).stage !== 'unlocked') throw rejected()
    return [address]
  }
  const approved = await ask({
    origin,
    kind: 'connect',
    title: 'A page asks to connect',
    lines: [
      { text: `It would see the vault's address, ${address}, and could ask you to send and to sign.`, warning: false },
      { text: 'It can do neither without your approval, each time.', warning: false },
    ],
  })
  if (!approved) throw rejected()
  await writeLocal('permissions', [...(await sites()), origin])
  broadcast('accountsChanged', [address], origin)
  return [address]
}

/** A page's request, from `origin`: through the extension's port, or from a page that runs Ark itself. */
export async function request(origin: string, method: string, params: unknown): Promise<unknown> {
  return handle(origin, method, params)
}

async function handle(origin: string, method: string, params: unknown): Promise<unknown> {
  const ark = await core()
  switch (method) {
    case 'eth_chainId':
      return chainIdHex()
    case 'net_version':
      return String((await vault.chained()).chainId)
    case 'eth_accounts':
    {
      // Locked, Ark shows a page no account, as it shows its own pages none.
      if (!(await permitted(origin))) return []
      const s = await vault.state()
      return s.account && s.stage === 'unlocked' ? [s.account] : []
    }
    case 'eth_requestAccounts': {
      // One at a time for a page: asked again while the holder is still answering, the page waits for the same answer,
      // and Ark's window, if it is the one open for it, comes forward.
      const waiting = connecting.get(origin)
      if (waiting) {
        if (shownWindow) void browser.windows.update(shownWindow.id, { focused: true }).catch(() => undefined)
        return waiting
      }
      const asked = requestAccounts(origin).finally(() => connecting.delete(origin))
      connecting.set(origin, asked)
      return asked
    }
    case 'wallet_switchEthereumChain': {
      const target = (list(params)[0] as { chainId?: unknown } | undefined)?.chainId
      const id = Number(quantity(target, 'chainId'))
      const s = await vault.settings()
      if (s.chainId !== NO_CHAIN && id === s.chainId) return null
      // Only a chain the holder gave a node for: its node's answer is what makes it that chain.
      if (!s.nodes?.[String(id)]) throw new RpcError(4902, `${it(true)} has no node for ${chainName(id)}: give it one in ${its()} settings first.`)
      await connected(origin)
      const approved = await ask({
        origin,
        kind: 'switch',
        title: 'A page asks to switch chains',
        lines: [{ text: s.chainId === NO_CHAIN ? `To ${chainName(id)}, through the node you gave for it, for every page.` : `From ${chainName(s.chainId)} to ${chainName(id)}, through the node you gave for it, for every page.`, warning: false }],
      })
      if (!approved) throw rejected()
      await vault.useChain(id)
      return null
    }
    case 'eth_sendTransaction': {
      const address = await connected(origin)
      await needChain()
      const tx = list(params)[0] as Record<string, unknown> | undefined
      if (tx?.chainId !== undefined && quantity(tx.chainId, 'chainId') !== BigInt(await chainIdHex())) {
        throw new RpcError(4901, 'That transaction is for another chain.')
      }
      return sendCalls(origin, [call(tx, address)])
    }
    case 'wallet_sendCalls': {
      const address = await connected(origin)
      await needChain()
      const request = list(params)[0] as Record<string, unknown> | undefined
      if (!request || !Array.isArray(request.calls)) throw new RpcError(-32602, 'wallet_sendCalls takes { calls }')
      if (request.chainId !== undefined && quantity(request.chainId, 'chainId') !== BigInt(await chainIdHex())) {
        throw new RpcError(5710, 'Those calls are for another chain.')
      }
      if (request.from !== undefined && (!isAddress(request.from) || request.from.toLowerCase() !== address.toLowerCase())) {
        throw new RpcError(4100, `${it(true)} signs only for its own vault.`)
      }
      const capabilities = (request.capabilities ?? {}) as Record<string, { optional?: boolean }>
      for (const [name, capability] of Object.entries(capabilities)) {
        if (name !== 'ark.pack' && capability?.optional !== true) throw new RpcError(5700, `${it(true)} does not offer the ${name} capability.`)
      }
      const calls = request.calls.map((c) => call(c, address))
      const chainId = (await vault.chained()).chainId
      // Packed, as the page asks with `ark.pack`: calls that need not land as one, in as few transactions as fit.
      let groups = request.atomicRequired === false && capabilities['ark.pack'] !== undefined ? packOf(calls, txBytes(chainId)) : undefined
      // A vault not yet on the chain is created by its first transaction, through the EntryPoint, which has the relay
      // fund it first and prices it by its bytes: a packed batch's first, a proof's part, is too much for that. The
      // vault is created first by a transaction of its own that calls its relay head with nothing, then the batch.
      let sending = calls
      let lead: Line[] = []
      if (groups) {
        const st = await vault.state()
        if (st.status && !st.status.deployed) {
          sending = [{ to: st.status.head, value: '0', data: '0x' }, ...calls]
          groups = [1, ...groups]
          lead = [{ text: 'The vault is not on this chain yet: the first transaction creates it, and calls its relay head with nothing.', warning: false }]
        }
      }
      const id = '0x' + [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, '0')).join('')
      if (request.atomicRequired === false && sending.length > 1) {
        // Calls that need not land as one: each its own transaction, in order, on one approval.
        await approveSequence(origin, sending, groups, lead)
        await writeLocal(`calls:${id}`, { chainId, origin, batch: true })
        await batch.start(id, chainId, origin, sending, groups)
      } else {
        const hash = await sendCalls(origin, calls)
        await writeLocal(`calls:${id}`, { chainId, hash, origin })
      }
      return String(request.version ?? '2.0.0').startsWith('1.') ? id : { id }
    }
    case 'wallet_getCallsStatus': {
      const id = list(params)[0]
      if (typeof id !== 'string' || !/^0x[0-9a-f]{64}$/.test(id)) throw new RpcError(-32602, 'not a calls id')
      const kept = await readLocal<{ chainId: number; hash: string; origin: string; batch?: true }>(`calls:${id}`)
      if (!kept || kept.origin !== origin) throw new RpcError(5730, `${it(true)} knows no such calls.`)
      if (kept.batch) {
        const b = await batch.read(id)
        if (!b) throw new RpcError(5730, `${it(true)} knows no such calls.`)
        return batch.status(id, b)
      }
      const status = (await vault.callsStatus(id, kept.chainId, kept.hash)) as { status: number }
      if (status.status !== 100 || Date.now() - lastLook < 2000) return status
      // Still pending as far as Ark knows: look at the chain, at most once every two seconds.
      lastLook = Date.now()
      await vault.refresh()
      return vault.callsStatus(id, kept.chainId, kept.hash)
    }
    case 'wallet_getCapabilities': {
      await connected(origin)
      const capabilities: Record<string, unknown> = {}
      // `ark.pack`: calls that need not land as one, packed into as few transactions as fit the chain's most bytes. For
      // each chain the holder gave a node for: none other is one Ark can send on.
      const s = await vault.settings()
      const ids = new Set([...Object.keys(s.nodes ?? {}).map(Number), s.chainId])
      for (const id of [...ids].filter((n) => Number.isSafeInteger(n) && n > 0)) {
        capabilities['0x' + id.toString(16)] = { atomic: { status: 'supported' }, 'ark.pack': { supported: true } }
      }
      return capabilities
    }
    case 'personal_sign': {
      const address = await connected(origin)
      await needChain()
      const [message, signer] = list(params)
      if (!isHex(message) || message.length > 2 + 2 * 64 * 1024) throw new RpcError(-32602, 'the message is not hex, or too long')
      if (!isAddress(signer) || signer.toLowerCase() !== address.toLowerCase()) throw new RpcError(4100, `${it(true)} signs only for its own vault.`)
      const bytes = fromHex(message)
      const shown = text(bytes)
      return signFor(origin, 'A page asks for a signature of a message', shown || message, ark.personalHash(bytes), [
        { text: shown ? 'The message, as text:' : 'The message is not text; its bytes:', warning: !shown },
      ])
    }
    case 'eth_signTypedData_v4': {
      const address = await connected(origin)
      await needChain()
      const [signer, document] = list(params)
      if (!isAddress(signer) || signer.toLowerCase() !== address.toLowerCase()) throw new RpcError(4100, `${it(true)} signs only for its own vault.`)
      const json = typeof document === 'string' ? document : JSON.stringify(document)
      if (json.length > 256 * 1024) throw new RpcError(-32602, 'the typed data is too long')
      let hash: string
      try {
        hash = ark.typedHash(json)
      } catch (error) {
        throw new RpcError(-32602, `the typed data is malformed: ${vault.message(error)}`)
      }
      const parsed = JSON.parse(json) as { domain?: { name?: unknown; chainId?: unknown; verifyingContract?: unknown }; primaryType?: unknown }
      const domain = parsed.domain ?? {}
      const lines: Line[] = [
        { text: `A ${String(parsed.primaryType)} for ${String(domain.name ?? 'an unnamed application')}${domain.verifyingContract ? `, at ${String(domain.verifyingContract)}` : ''}`, warning: false },
      ]
      const chainId = (await vault.chained()).chainId
      if (domain.chainId !== undefined && BigInt(domain.chainId as string | number) !== BigInt(chainId)) {
        lines.push({ text: `It names chain ${String(domain.chainId)}, not ${chainName(chainId)}.`, warning: true })
      }
      return signFor(origin, 'A page asks for a signature of typed data', JSON.stringify(parsed, null, 2), hash, lines)
    }
    case 'debug_traceTransaction': {
      // A page reads what a contract staged on the hub from a call trace: a settlement Ark's vault sends calls the
      // hub through the EntryPoint, so its entries are in no transaction's input. Only the call tracer, which reads.
      const [hash, options] = list(params) as [unknown, { tracer?: unknown; tracerConfig?: unknown } | undefined]
      if (typeof hash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(hash)) throw new RpcError(-32602, 'a transaction hash is 32 bytes in hex')
      if (options?.tracer !== 'callTracer') throw new RpcError(4200, `${it(true)} passes only the call tracer to the node.`)
      const config = options.tracerConfig as { onlyTopCall?: unknown } | undefined
      const tracerConfig = typeof config?.onlyTopCall === 'boolean' ? { tracerConfig: { onlyTopCall: config.onlyTopCall } } : {}
      return vault.passthrough(method, [hash, { tracer: 'callTracer', ...tracerConfig }])
    }
    case 'eth_sign':
    case 'eth_signTransaction':
    case 'eth_sendRawTransaction':
      throw new RpcError(4200, `${it(true)} does not offer ${method}: its vault signs with leanSPHINCS, through the vault.`)
    default:
      if (method === 'pcs_operators' || method === 'pcs_connectHub') return hubRequest(origin, method, list(params)[0])
      if (method === 'ark_open') return openArk(origin)
      if (method.startsWith('pcs_shielded')) {
        await connected(origin)
        await needChain()
        return shielded.handle(origin, method, list(params)[0])
      }
      if (method.startsWith('pcs_coins')) {
        await connected(origin)
        await needChain()
        return coins.handle(origin, method, list(params)[0])
      }
      if (READS.has(method)) {
        if (!Array.isArray(params)) throw new RpcError(-32602, 'params is a list')
        return vault.passthrough(method, params)
      }
      throw new RpcError(4200, `${it(true)} does not offer ${method}.`)
  }
}

/** Takes a page's port: its origin is the browser's account of it. */
export function connect(port: Port): void {
  const url = port.sender?.url
  let origin: string
  try {
    origin = new URL(url ?? '').origin
  } catch {
    port.disconnect()
    return
  }
  if (!/^https?:\/\//.test(origin) || port.sender?.id !== browser.runtime.id) {
    port.disconnect()
    return
  }
  ports.set(port, origin)
  port.onDisconnect.addListener(() => ports.delete(port))
  port.onMessage.addListener((message: { ark?: string; id?: unknown; method?: unknown; params?: unknown }) => {
    if (message?.ark !== 'request' || typeof message.id !== 'number' || typeof message.method !== 'string') return
    const id = message.id
    void handle(origin, message.method, message.params).then(
      (result) => port.postMessage({ ark: 'response', id, result: result ?? null }),
      (error: unknown) => {
        const own = (error as { code?: unknown }).code
        const code = error instanceof RpcError ? error.code : typeof own === 'number' ? own : -32603
        port.postMessage({ ark: 'response', id, error: { code, message: vault.message(error) } })
      },
    )
  })
}
