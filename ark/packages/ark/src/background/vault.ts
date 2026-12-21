// The vault, as the background runs it: the keystore, the unlocked secrets, the
// node, and the core's wallet. Every operation that reads or changes the relay
// chain runs under `exclusive`.
//
// Ark never raises a fee by itself. A transaction that has not landed stays
// pending, and nothing else is sent at its nonce, until it lands or the holder
// signs it again at a fee they chose (`resign`). The core refuses the rest.

import { it, its } from '../lib/name'
import { isSocket, socketPost } from '../lib/socket-rpc'

import { browser } from '#imports'
import { core } from '../lib/core'
import { fromHex } from '../lib/hex'
import { readSecrets, readSeeded, reseal, sealSeeded, type Opened } from '../lib/keystore'
import { keyOf, secretsOf } from '../lib/derive'
import { randomBytes } from '../lib/random'
import { FACTORY, NO_CHAIN, chainName } from '../lib/chains'
import { toHex } from '../lib/hex'
import type { Call, Entry, Gas, GasChoice, Line, Plan, Price, Secrets, Seeded, Settings, Shape, State, Status } from '../lib/types'
import { exclusive } from './exclusive'
import { postPaced } from './node-pace'
import { clearSessionOf, inUse, readLocal, readLocalOf, readSession, readSessionOf, use, writeLocal, writeSession, writeSessionOf } from './storage'
import * as accounts from './accounts'
import { describeCalls } from './ours'

/** An Ethereum RPC URL is HTTP or a WebSocket. */
const RPC_SCHEMES = 'An RPC URL starts with wss://, ws://, https:// or http://.'

/** What each relay pays over the base fee, as `pqsa-relay`'s RELAY_TIP: 0.1 gwei. */
const TIP = '100000000'

/** No node, so no chain: the holder gives a node, and its chain is the one it answers. */
export const DEFAULT_SETTINGS: Settings = { chainId: NO_CHAIN, rpcUrl: '' }

/** The sealed keystore and what is public of it. */
interface Kept {
  sealed: string
  account: string
  backedUp: boolean
}

/** The unlocked secrets, in session storage, with the public key of each, computed once. */
interface Unlocked {
  secrets: Secrets
  key: string
  header: string
  publicKeys: string[]
  /** A rotation's new secret, made for its preview and used by its confirmation. */
  rotation?: string
}

/** What the core answers when it settles or refreshes. */
interface Refreshed {
  landed: { record: { hash: string; from: string; nonce: number }; receipt: { success: boolean; gasUsed: number } }[]
  waiting: unknown[]
  sweep: Submitted | null
}

interface Submitted {
  sent: { hash: string; from: string; nonce: number; fee: { price?: string; maxFee?: string; tip?: string }; value?: string }
  plan: Plan
  calls: Call[]
}

/**
 * The first leanSPHINCS secret, unlocked: each shielded machine's spending key is derived from it
 * (background/shielded.ts). A rotation adds keys and never removes the first, so the shielded keys never change.
 */
export async function firstSecret(): Promise<string> {
  const open = await readSession<Unlocked>('unlocked')
  if (!open) throw new Error(`Unlock ${it()} first.`)
  return open.secrets.keys[0]!
}

/**
 * The settings, with their chain the node's: no node means no chain, and a chain without a node is none. Settings kept
 * before the chain was the node's (a chain chosen, and no node given for it) read so.
 */
export async function settings(): Promise<Settings> {
  const s = { ...DEFAULT_SETTINGS, ...(await readLocal<Settings>('settings')) }
  const pinned = Boolean(s.rpcUrl) && Number.isSafeInteger(s.chainId) && s.chainId > 0
  return pinned ? s : { ...s, chainId: NO_CHAIN, rpcUrl: '' }
}

/**
 * EIP-1193's "disconnected": Ark has no node, so no chain. What needs the chain (its id, a read, a send, a signature)
 * is refused so, and Ark asks nothing of any node.
 */
export const noChain = (): Error =>
  Object.assign(new Error(`${it(true)} has no node yet, so no chain: give it an Ethereum RPC URL in ${its()} settings, or in a page's request for its hub.`), { code: 4900 })

/** The settings, refused with `noChain` while there is no chain. */
export async function chained(): Promise<Settings> {
  const s = await settings()
  if (s.chainId === NO_CHAIN) throw noChain()
  return s
}

/** A hub's key among the operators chosen: its chain and its address. */
export const hubKey = (chainId: number, hub: string): string => `${chainId}:${hub.toLowerCase()}`

/** The operators the holder chose for a hub, or undefined while it has none: its page asks for one. */
export async function operatorsOf(chainId: number, hub: string): Promise<string[] | undefined> {
  const chosen = (await settings()).operators?.[hubKey(chainId, hub)]
  return chosen?.length ? chosen : undefined
}

/** An operator's URL as typed, or why it is none. */
function operatorUrl(typed: string): string {
  const url = typed.trim()
  if (!/^(https?|wss?):\/\/[^\s]+$/.test(url) || url.length > 256) throw new Error('An operator URL starts with wss:// or https://.')
  return url
}

/**
 * What the holder chose for a hub: its chain's node, if given (and it had none), and the operators, one at
 * least, listed under the site that asked (`origin`). The node is checked as `useNode` checks one, and must answer the hub's chain; it is kept for that chain, and
 * is the one in use when Ark has no chain or is on the hub's. The operators are asked nothing here: a page asks them,
 * once it reads that they were chosen.
 */
export async function connectHub(chainId: number, hub: string, node: string | null, operators: string[], origin: string): Promise<State> {
  const urls = [...new Set(operators.map(operatorUrl))]
  if (urls.length === 0) throw new Error('Give one operator at least.')
  const given = node?.trim() ?? ''
  if (given) {
    const { host, id } = await checkNode(given)
    if (id !== chainId) throw new Error(`${host} is on ${chainName(id)}, and this hub is on ${chainName(chainId)}. Give a node of ${chainName(chainId)}.`)
  }
  return exclusive(async () => {
    const s = await settings()
    const nodes = { ...s.nodes, ...(given ? { [String(chainId)]: given } : {}) }
    const here = nodes[String(chainId)]
    const current = here && (s.chainId === NO_CHAIN || s.chainId === chainId) ? { chainId, rpcUrl: here } : { chainId: s.chainId, rpcUrl: s.rpcUrl }
    await writeLocal('settings', { ...s, ...current, nodes, operators: { ...s.operators, [hubKey(chainId, hub)]: urls }, hubSites: { ...s.hubSites, [hubKey(chainId, hub)]: origin } })
    if (current.chainId !== s.chainId) events.chainChanged(current.chainId)
    return state({ node: false })
  })
}

/** Adds an operator to a hub's, listed under `site` if it had none left. */
export async function addOperator(key: string, typed: string, site?: string): Promise<State> {
  const url = operatorUrl(typed)
  return exclusive(async () => {
    const s = await settings()
    const now = s.operators?.[key] ?? []
    if (!now.includes(url)) {
      const hubSites = site && !s.hubSites?.[key] ? { ...s.hubSites, [key]: site } : s.hubSites
      await writeLocal('settings', { ...s, operators: { ...s.operators, [key]: [...now, url] }, ...(hubSites ? { hubSites } : {}) })
      events.operatorsChanged()
    }
    return state({ node: false })
  })
}

/** Removes an operator of a hub's; with its last, all that was kept of the hub. */
export async function removeOperator(key: string, url: string): Promise<State> {
  return exclusive(async () => {
    const s = await settings()
    const operators = { ...s.operators, [key]: (s.operators?.[key] ?? []).filter((u) => u !== url) }
    const hubSites = { ...s.hubSites }
    if (!operators[key]!.length) {
      delete operators[key]
      delete hubSites[key]
    }
    await writeLocal('settings', { ...s, operators, hubSites })
    events.operatorsChanged()
    return state({ node: false })
  })
}

const kept = (): Promise<Kept | undefined> => readLocal<Kept>('vault')
const unlocked = (): Promise<Unlocked | undefined> => readSession<Unlocked>('unlocked')
/**
 * The history of one chain: by its id and its first block, since chains share ids (every local development chain is
 * 1337), and a chain started again is another chain. Kept before by id alone: the first time a chain's own history
 * is read, what of that the node knows (each transaction it can find) becomes the chain's, and the rest stays apart,
 * unseen.
 */
const historyKey = (chainId: number, genesis: string | null): string => (genesis ? `history:${chainId}:${genesis}` : `history:${chainId}`)

/**
 * The first block's hash of the chain the node in use answers for: read again once each time the background starts (a
 * local chain started again at the same address is another chain), and kept, for when the node does not answer.
 */
const genesisRead = new Map<string, Promise<string | null>>()
async function genesisOf(chainId: number): Promise<string | null> {
  const s = await settings()
  if (s.chainId !== chainId || !s.rpcUrl) return null
  const key = `${chainId}:${s.rpcUrl}`
  if (!genesisRead.has(key)) {
    const reading = (async () => {
      const block = (await read(s, 'eth_getBlockByNumber', ['0x0', false]).catch(() => null)) as { hash?: string } | null
      const kept = (await readLocal<Record<string, string>>('genesis')) ?? {}
      if (!block?.hash || !/^0x[0-9a-fA-F]{64}$/.test(block.hash)) {
        // Not read: the next asks again; meanwhile, the chain as last read.
        genesisRead.delete(key)
        return kept[key] ?? null
      }
      const hash = block.hash.toLowerCase()
      if (kept[key] !== hash) await writeLocal('genesis', { ...kept, [key]: hash })
      return hash
    })()
    genesisRead.set(key, reading)
  }
  return genesisRead.get(key)!
}

async function history(chainId: number): Promise<Entry[]> {
  if (chainId === NO_CHAIN) return []
  const genesis = await genesisOf(chainId)
  // The node not answering, its chain's history is not known: none is shown rather than another chain's.
  if (!genesis) return []
  const own = await readLocal<Entry[]>(historyKey(chainId, genesis))
  if (own) return own
  const before = (await readLocal<Entry[]>(historyKey(chainId, null))) ?? []
  const s = await settings()
  const found = await Promise.all(before.map((e) => read(s, 'eth_getTransactionByHash', [e.hash]).then((t) => Boolean(t), () => false)))
  const mine = before.filter((_, k) => found[k])
  await writeLocal(historyKey(chainId, genesis), mine)
  if (mine.length) await writeLocal(historyKey(chainId, null), before.filter((_, k) => !found[k]))
  return mine
}

async function saveHistory(chainId: number, entries: Entry[]): Promise<void> {
  if (chainId === NO_CHAIN) throw noChain()
  const genesis = await genesisOf(chainId)
  if (!genesis) throw new Error('The node did not say which chain it is; nothing was recorded.')
  // The newest first, and no more than two hundred. New entries are put first, and the sort is stable, so that
  // two sent in one second keep their order.
  entries.sort((a, b) => b.sent - a.sent)
  // What the history does not tell of a relay address's own transaction, the Ether it carried, the node does.
  const s = await settings()
  await Promise.all(
    entries
      .filter((e) => !e.calls.length && e.value === undefined && e.status !== 'replaced')
      .map((e) =>
        read(s, 'eth_getTransactionByHash', [e.hash]).then(
          (t) => {
            const value = (t as { value?: string } | null)?.value
            if (value && /^0x[0-9a-fA-F]+$/.test(value)) e.value = BigInt(value).toString()
          },
          () => undefined,
        ),
      ),
  )
  await writeLocal(historyKey(chainId, genesis), entries.slice(0, 200))
}

/** How long a node is waited on: for one request, and for each check of a URL given. */
const NODE_TIMEOUT_MS = 20_000
const CHECK_TIMEOUT_MS = 10_000

/**
 * Locked, Ark says nothing to any node: not the background's look at what was sent, not a page's read. Every request
 * to a node passes here or through `probe`, and is refused until the holder unlocks. The code is EIP-1193's
 * "unauthorized", which the provider gives the page.
 */
async function awake(): Promise<void> {
  if (!(await unlocked())) throw Object.assign(new Error(`${it(true)} is locked: it asks nothing of the node until you unlock it.`), { code: 4100 })
}

/** The node at the settings' URL, for the core. Its errors never quote the URL, which may hold a key. */
function host(s: Settings) {
  if (!s.rpcUrl || s.chainId === NO_CHAIN) throw noChain()
  return {
    // Paced to the node's rate, and asked again when it says to slow down (node-pace.ts).
    post: (body: string): Promise<[number, string]> => postPaced(s.rpcUrl, body, NODE_TIMEOUT_MS, awake),
    sleep: (seconds: number) => new Promise<void>((resolve) => setTimeout(resolve, seconds * 1000)),
  }
}

/** Each chain's pending record and index hint, for the core. */
function relayStore(chainId: number) {
  if (chainId === NO_CHAIN) throw noChain()
  return {
    get: async (key: string) => (await readLocal<string>(`relay:${chainId}:${key}`)) ?? null,
    set: (key: string, value: string | null) => writeLocal(`relay:${chainId}:${key}`, value),
  }
}

/**
 * What every wallet call is told: the chain, the vault, and the gas price, the holder's for the chain if they chose
 * one, else the node's estimate (the core's room for the base fee to rise, and the priority fee the node suggests).
 */
async function config(s: Settings, account: string, price?: Price): Promise<string> {
  // A send approved at a price shown goes at it, whole; the chain's other transactions (a funding, a move on) at the
  // holder's choice for the chain, else the node's.
  const chosen = s.gas?.[String(s.chainId)]
  const tip = price?.priority ?? chosen?.priority ?? (await suggestedTip(s))
  return JSON.stringify({
    chainId: s.chainId,
    account,
    tip,
    ...(chosen?.base ? { base: chosen.base } : {}),
    ...(price ? { ownBase: price.base } : {}),
    ...(price?.limit ? { limit: price.limit } : {}),
  })
}

/** The priority fee the node suggests, read once a block or so; Ark's own where it suggests none. */
let suggested: { node: string; at: number; tip: string } | null = null
async function suggestedTip(s: Settings): Promise<string> {
  if (suggested && suggested.node === s.rpcUrl && Date.now() - suggested.at < 6_000) return suggested.tip
  const answer = await read(s, 'eth_maxPriorityFeePerGas', []).catch(() => null)
  const tip = typeof answer === 'string' && /^0x[0-9a-fA-F]+$/.test(answer) ? BigInt(answer).toString() : TIP
  suggested = { node: s.rpcUrl, at: Date.now(), tip }
  return tip
}

/** The gas price as the node estimates it now (the next block's base fee, the suggested priority fee), and the choice. */
export async function gas(): Promise<Gas> {
  const s = await chained()
  const history = (await read(s, 'eth_feeHistory', ['0x1', 'latest', []]).catch(() => null)) as { baseFeePerGas?: string[] } | null
  const next = history?.baseFeePerGas?.at(-1)
  const latest = next ? null : ((await read(s, 'eth_getBlockByNumber', ['latest', false]).catch(() => null)) as { baseFeePerGas?: string } | null)
  const base = next ?? latest?.baseFeePerGas
  const vault = await kept()
  const code = vault ? await read(s, 'eth_getCode', [vault.account, 'latest']).catch(() => null) : null
  return {
    base: base && /^0x[0-9a-fA-F]+$/.test(base) ? BigInt(base).toString() : null,
    priority: await suggestedTip(s),
    chosen: s.gas?.[String(s.chainId)] ?? null,
    created: typeof code === 'string' ? code !== '0x' : null,
  }
}

/** The holder's gas price for the chain in use, kept for every send after; null, the node's estimate again. */
export async function setGas(chosen: GasChoice | null): Promise<Gas> {
  const parts = chosen ? ([chosen.base, chosen.priority].filter((v) => v !== undefined) as string[]) : []
  if (!parts.every((v) => /^\d{1,30}$/.test(v))) throw new Error('A gas price is a whole number of wei.')
  await exclusive(async () => {
    const s = await chained()
    const all = { ...s.gas }
    if (parts.length) all[String(s.chainId)] = { ...(chosen!.base !== undefined ? { base: chosen!.base } : {}), ...(chosen!.priority !== undefined ? { priority: chosen!.priority } : {}) }
    else delete all[String(s.chainId)]
    await writeLocal('settings', { ...s, gas: all })
  })
  return gas()
}

/**
 * The gas a send of these calls would use, as the node estimates it before the vault's key signs: the core signs the
 * same transaction with a stand-in key, and the node is told, for the estimate, that the vault answers to it. Read
 * beside any send, never holding one up.
 */
export async function gasLimit(calls: Call[]): Promise<string> {
  const { vault, open, s } = await need()
  const ark = await core()
  const limit = await ark.walletEstimate(await config(s, vault.account), host(s), relayStore(s.chainId), fromHex(open.secrets.relaySeed), JSON.stringify(calls))
  return JSON.parse(limit) as string
}

/** One JSON-RPC read. */
async function read(s: Settings, method: string, params: unknown[]): Promise<unknown> {
  const [status, text] = await host(s).post(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }))
  const answer = JSON.parse(text) as { result?: unknown; error?: { message?: string } }
  if (status !== 200 || answer.error) throw new Error(`the node refused ${method}`)
  return answer.result
}

async function need(): Promise<{ vault: Kept; open: Unlocked; s: Settings }> {
  const vault = await kept()
  if (!vault) throw new Error('There is no vault here yet.')
  const open = await unlocked()
  if (!open) throw new Error('The vault is locked.')
  return { vault, open, s: await chained() }
}

/** Ark's one password, opened: the key it derives and the keystores' header, while Ark is unlocked. */
interface Keyring {
  key: string
  header: string
}
async function keyring(): Promise<Keyring | undefined> {
  const ring = await readSession<Keyring>('keyring-key')
  if (!ring || (await readLocal<{ header: string }>('keyring'))?.header === ring.header) return ring
  // Opened in a session that outlived its Ark (a page's site data cleared, its tab's session kept): all of it forgotten.
  await browser.storage.session.remove(Object.keys(await browser.storage.session.get(null)))
  return undefined
}
/** Whether Ark is unlocked: its password's key is held. */
export const opened = async (): Promise<boolean> => (await keyring()) !== undefined

/** The secrets of a keystore sealed under `ring`, or none if it is sealed under another password. */
async function openWith(ring: Keyring, sealed: string): Promise<Secrets | null> {
  const ark = await core()
  if (ark.keystoreHeader(sealed) !== ring.header) return null
  try {
    return readSecrets(ark.keystoreOpen(fromHex(ring.key), sealed))
  } catch {
    return null
  }
}

/** The session's opened secrets of a keystore, with each key's public key. */
async function unlockedOf(secrets: Secrets, ring: Keyring): Promise<Unlocked> {
  const ark = await core()
  return { secrets, key: ring.key, header: ring.header, publicKeys: secrets.keys.map((k) => toHex(ark.publicKey(fromHex(k)))) }
}

/** Locks Ark: every account, and the key that opens them. Only the holder locks it, or the browser closing. */
async function lockAll(): Promise<void> {
  for (const a of await accounts.list()) await clearSessionOf(a.id, 'unlocked')
  await writeSession('keyring-key', null)
  await writeSession('seed-open', null)
  events.lockChanged()
}

/** Which key signs for the vault on this chain: the one it answers to, or before it exists, the first. */
function liveKey(open: Unlocked, status: Status, words: (publicKey: string) => string[]): number {
  if (!status.keyWords) return 0
  const [seed, root] = status.keyWords
  const index = open.publicKeys.findIndex((pk) => {
    const [s, r] = words(pk)
    return s === seed && r === root
  })
  if (index < 0) throw new Error('None of this keystore\'s keys signs for the vault on this chain.')
  return index
}

/**
 * The key that signs for the vault on this chain, as `liveKey` finds it; for an account of the seed whose keystore
 * lacks it (restored from a backup older than a rotation), the seed's next keys are made until one is, and kept.
 */
async function liveOf(vault: Kept, open: Unlocked, st: Status): Promise<{ open: Unlocked; live: number }> {
  const ark = await core()
  const words = (pk: string) => ark.keyWords(fromHex(pk))
  try {
    return { open, live: liveKey(open, st, words) }
  } catch (error) {
    const index = await accounts.indexOf(await inUse())
    const seed = await readSession<string>('seed-open')
    if (index === undefined || !seed || !st.keyWords) throw error
    const keys = [...open.secrets.keys]
    const publicKeys = [...open.publicKeys]
    for (let k = keys.length; k < open.secrets.keys.length + 64; k++) {
      const key = await keyOf(seed, index, k)
      const pk = toHex(ark.publicKey(fromHex(key)))
      keys.push(key)
      publicKeys.push(pk)
      const [s, r] = words(pk)
      if (s === st.keyWords[0] && r === st.keyWords[1]) {
        const secrets: Secrets = { ...open.secrets, keys }
        await writeLocal('vault', { ...vault, sealed: await reseal(secrets, open.key, open.header) })
        const found = { ...open, secrets, publicKeys }
        await writeSession('unlocked', found)
        return { open: found, live: k }
      }
    }
    throw error
  }
}

async function status(s: Settings, vault: Kept, open: Unlocked): Promise<Status> {
  const ark = await core()
  const text = await ark.walletStatus(await config(s, vault.account), host(s), relayStore(s.chainId), fromHex(open.secrets.relaySeed))
  return JSON.parse(text) as Status
}

/**
 * Everything a page shows. `node: false` asks the node nothing: what it tells is left out, `reading` set where a full
 * read would ask it, with the shape the last full read found (`shapeOf`), so that a page draws the next view at once.
 */
export async function state(options: { node?: boolean } = {}): Promise<State> {
  const s = await settings()
  const vault = await kept()
  const ark = await core()
  const sites = (await readLocal<string[]>('permissions')) ?? []
  const views = await accounts.views()
  const isOpen = await opened()
  const base = { settings: s, history: await history(s.chainId), fund: ark.relayFund(), sites, accounts: views, opened: isOpen, locked: !isOpen && (views.some((v) => v.account) || (await readLocal('keyring')) !== undefined) }
  const seedSaved = (await readLocal<boolean>('backed-up')) === true
  if (!vault) return { ...base, stage: 'new', backedUp: false }
  // Ark's backup is its seed's: saved once, it makes every account again. An account from before the seed has its own.
  const common = { ...base, account: vault.account, backedUp: (await readLocal<string>('seed')) ? seedSaved : vault.backedUp }
  const open = await unlocked()
  // No node given: nothing is read.
  if (!s.rpcUrl) return open ? { ...common, stage: 'unlocked', keyCount: open.secrets.keys.length } : { ...common, stage: 'locked' }
  // Locked, nothing of the vault is read from the node, and the extension's pages show nothing of it.
  if (!open) return { ...common, stage: 'locked' }
  if (options.node === false) {
    const last = s.chainId === NO_CHAIN ? undefined : (await readLocal<Record<string, Shape>>('shape'))?.[String(s.chainId)]
    return { ...common, stage: 'unlocked', keyCount: open.secrets.keys.length, reading: true, ...(last ? { shape: last } : {}) }
  }
  try {
    const st = await status(s, vault, open)
    const found = await liveOf(vault, open, st)
    await keepShape(s.chainId, st)
    return { ...common, stage: 'unlocked', status: st, balance: st.balance, liveKey: found.live, keyCount: found.open.secrets.keys.length }
  } catch (error) {
    return { ...common, stage: 'unlocked', keyCount: open.secrets.keys.length, error: message(error) }
  }
}

/** Keeps what this read found of the views' shape on this chain, when it changed. */
async function keepShape(chainId: number, st: Status): Promise<void> {
  const shape: Shape = { deployed: st.deployed, headEmpty: BigInt(st.headBalance) === 0n && BigInt(st.priorBalance) === 0n }
  const kept = (await readLocal<Record<string, Shape>>('shape')) ?? {}
  const was = kept[String(chainId)]
  if (was && was.deployed === shape.deployed && was.headEmpty === shape.headEmpty) return
  await writeLocal('shape', { ...kept, [String(chainId)]: shape })
}

export const message = (error: unknown): string => (error instanceof Error ? error.message : String(error))

/** Holds Ark's password's key, and opens every account's keystore sealed under it. */
async function openAll(ring: Keyring): Promise<void> {
  await writeLocal('keyring', { header: ring.header })
  await writeSession('keyring-key', ring)
  const seed = await readLocal<string>('seed')
  if (seed) {
    const ark = await core()
    await writeSession('seed-open', readSeeded(ark.keystoreOpen(fromHex(ring.key), seed)).seed)
  }
  for (const a of await accounts.list()) {
    const vault = await readLocalOf<Kept>(a.id, 'vault')
    const secrets = vault && (await openWith(ring, vault.sealed))
    if (secrets) await writeSessionOf(a.id, 'unlocked', await unlockedOf(secrets, ring))
  }
  events.lockChanged()
}

/**
 * Keeps a vault made, or imported, in a page, for the account in use. Ark has one password: once it has one, a vault
 * made or imported is sealed again under it (an import opened with its backup's password), and Ark must be unlocked;
 * the first vault's password is Ark's.
 */
export async function create(made: Opened, imported: boolean): Promise<State> {
  return exclusive(async () => {
    if (await kept()) throw new Error('This account has a vault already: add another account for another vault.')
    const secrets = readSecrets(new TextEncoder().encode(JSON.stringify(made.secrets)))
    let ring = await keyring()
    if (!ring && (await readLocal<{ header: string }>('keyring'))) throw new Error(`Unlock ${it()} first: a new vault is sealed under its password.`)
    ring ??= { key: made.key, header: made.header }
    const sealed = ring.key === made.key ? made.sealed : await reseal(secrets, ring.key, ring.header)
    await writeLocal('vault', { sealed, account: secrets.account, backedUp: imported && ring.key === made.key })
    // Ark made: its seed kept, sealed under its password, and this its account 0.
    if (made.seed && !(await readLocal<string>('seed'))) {
      await writeLocal('seed', await sealSeeded({ version: 3, seed: made.seed, accounts: [] }, ring.key, ring.header))
      await accounts.setIndex(await inUse(), 0)
    }
    await openAll(ring)
    return state({ node: false })
  })
}

/** A new vault for the account in use, made here and sealed under Ark's password: Ark must be unlocked. */
export async function createHere(): Promise<State> {
  return exclusive(async () => {
    if (await kept()) throw new Error('This account has a vault already: add another account for another vault.')
    const ring = await keyring()
    if (!ring) throw new Error(`Unlock ${it()} first: a new vault is sealed under its password.`)
    const seed = await readSession<string>('seed-open')
    // An Ark made before its accounts came from one seed has none: it is made again, new, to have one.
    if (!seed) throw new Error(`${it(true)} was made before its accounts came from one seed, so it has none to make another from. Delete its accounts, and make ${it()} again.`)
    // The seed's lowest account not here: the same one each time, an account removed made again.
    const index = await accounts.nextIndex()
    const secrets = await secretsOf(seed, index)
    await writeLocal('vault', { sealed: await reseal(secrets, ring.key, ring.header), account: secrets.account, backedUp: false })
    await accounts.setIndex(await inUse(), index)
    await openAll(ring)
    return state({ node: false })
  })
}

/** Unlocks an Ark with no account by its seed, sealed under its password: the key given must open it. */
export async function unlockSeed(key: string, header: string): Promise<State> {
  return exclusive(async () => {
    const seed = await readLocal<string>('seed')
    if (!seed) throw new Error('There is no vault here yet.')
    const known = await readLocal<{ header: string }>('keyring')
    if (known && known.header !== header) throw new Error('That keystore is not this one.')
    readSeeded((await core()).keystoreOpen(fromHex(key), seed))
    await openAll({ key, header })
    return state({ node: false })
  })
}

/**
 * Unlocks Ark with the account in use's keystore, opened by the password typed: its key opens every account sealed
 * under the same password. The first time, its header is Ark's password's.
 */
export async function unlock(opened: Omit<Opened, 'sealed'>): Promise<State> {
  return exclusive(async () => {
    const vault = await kept()
    if (vault && opened.secrets.account.toLowerCase() !== vault.account.toLowerCase()) {
      throw new Error('That keystore is of another vault.')
    }
    const known = await readLocal<{ header: string }>('keyring')
    if (known && known.header !== opened.header) throw new Error(`That password opens a keystore sealed under another: adopt it from the accounts, once ${it()} is unlocked.`)
    await openAll({ key: opened.key, header: opened.header })
    return state({ node: false })
  })
}

/**
 * An account whose keystore is sealed under another password (made before Ark had one), opened with it: sealed again
 * under Ark's, so Ark's one password opens it from now on. Ark must be unlocked.
 */
export async function adopt(opened: Omit<Opened, 'sealed'>): Promise<State> {
  return exclusive(async () => {
    const vault = await kept()
    if (!vault) throw new Error('This account has no vault.')
    if (opened.secrets.account.toLowerCase() !== vault.account.toLowerCase()) throw new Error('That keystore is of another vault.')
    const ring = await keyring()
    if (!ring) throw new Error(`Unlock ${it()} first.`)
    await writeLocal('vault', { ...vault, sealed: await reseal(opened.secrets, ring.key, ring.header) })
    await openAll(ring)
    return state({ node: false })
  })
}

export async function lock(): Promise<State> {
  await lockAll()
  return state()
}

/** Waits for a transaction of the relay chain to land, for at most three minutes. */
async function landed(s: Settings, hash: string): Promise<void> {
  for (let i = 0; i < 90; i++) {
    const receipt = (await read(s, 'eth_getTransactionReceipt', [hash]).catch(() => null)) as { status?: string } | null
    if (receipt) {
      if (receipt.status !== '0x1') throw new Error(`the relay chain's transaction ${hash} failed`)
      return
    }
    await new Promise((done) => setTimeout(done, 2000))
  }
  throw new Error(`the relay chain's transaction ${hash} has not landed after three minutes; send again once it does`)
}

/** Marks what landed, and what it replaced; records a sweep the core sent. */
async function apply(chainId: number, refreshed: Refreshed, account: string): Promise<void> {
  const entries = await history(chainId)
  for (const { record, receipt } of refreshed.landed) {
    for (const entry of entries) {
      if (entry.from.toLowerCase() !== record.from.toLowerCase() || entry.nonce !== record.nonce) continue
      if (entry.hash === record.hash) {
        entry.status = receipt.success ? 'landed' : 'reverted'
        entry.gasUsed = receipt.gasUsed
      } else if (entry.status === 'pending') {
        entry.status = 'replaced'
      }
    }
  }
  if (refreshed.sweep) entries.unshift(entry(refreshed.sweep, sweepLines(refreshed.sweep, account)))
  await saveHistory(chainId, entries)
}

function sweepLines(sweep: Submitted, account: string): Line[] {
  const toVault = String(sweep.plan.to).toLowerCase() === account.toLowerCase()
  return [
    {
      text: toVault
        ? `Return what relay address ${String(sweep.plan.index)} kept of its gas to the vault`
        : `Move relay address ${String(sweep.plan.index)}'s balance to the head of the chain, which it never funded`,
      warning: false,
    },
  ]
}

function entry(submitted: Submitted, lines: Line[], origin?: string, price?: Price): Entry {
  const fee = submitted.sent.fee.price ?? submitted.sent.fee.maxFee ?? '0'
  return {
    hash: submitted.sent.hash,
    kind: submitted.plan.kind,
    from: submitted.sent.from,
    nonce: submitted.sent.nonce,
    sent: Math.floor(Date.now() / 1000),
    fee,
    plan: submitted.plan,
    calls: submitted.calls,
    lines,
    status: 'pending',
    ...(origin ? { origin } : {}),
    ...(submitted.sent.value !== undefined ? { value: submitted.sent.value } : {}),
    ...(submitted.sent.fee.tip !== undefined ? { tip: submitted.sent.fee.tip } : {}),
    ...(price ? { price: { base: price.base, priority: price.priority } } : {}),
  }
}

/** What the holder last asked to send: the calls, as the history shows them, kept before the core signs them. */
interface Intent {
  calls: Call[]
  lines: Line[]
  origin?: string
  at: number
}

/**
 * Gives every transaction the core recorded an entry in the history. One is
 * missing when the node's answer to its send was lost, or the background
 * stopped mid-send: the core kept its plan before sending it, so the holder can
 * still sign it again; its calls are those of the holder's last request, if it
 * was sent then.
 */
async function reconcile(chainId: number, account: string): Promise<void> {
  const records = JSON.parse((await readLocal<string>(`relay:${chainId}:records`)) ?? '[]') as {
    from: string; nonce: number; price: string; hash: string; kind: string; sent: number
  }[]
  const plans = JSON.parse((await readLocal<string>(`relay:${chainId}:plans`)) ?? '{}') as Record<string, Plan>
  const intent = await readLocal<Intent>(`intent:${chainId}`)
  const entries = await history(chainId)
  let changed = false
  for (const record of records) {
    const plan = plans[record.hash]
    if (!plan || entries.some((e) => e.hash === record.hash)) continue
    const earlier = entries.find((e) => e.from === record.from && e.nonce === record.nonce)
    const fromIntent = record.kind !== 'sweep' && intent && record.sent >= intent.at - 5 && record.sent - intent.at < 600
    const submitted: Submitted = { sent: { hash: record.hash, from: record.from, nonce: record.nonce, fee: { price: record.price } }, plan, calls: fromIntent ? intent.calls : earlier?.calls ?? [] }
    const lines: Line[] = record.kind === 'sweep'
      ? sweepLines(submitted, account)
      : fromIntent ? intent.lines : earlier?.lines ?? [{ text: `A ${record.kind} transaction whose calls ${it()} did not keep`, warning: true }]
    entries.unshift({
      ...entry(submitted, lines, fromIntent ? intent.origin : earlier?.origin),
      sent: record.sent,
      ...(earlier ? { replaces: earlier.hash } : {}),
    })
    changed = true
  }
  if (changed) await saveHistory(chainId, entries)
}

/**
 * Settles the core's pending record and marks in the history what landed. A send and a re-signing settle first in
 * the core, which forgets what landed and reports nothing of it: settled here before them, nothing that landed is
 * left pending in the history.
 */
async function settleFirst(s: Settings, account: string): Promise<void> {
  const ark = await core()
  const text = await ark.walletSettle(await config(s, account), host(s), relayStore(s.chainId))
  await apply(s.chainId, JSON.parse(text) as Refreshed, account)
}

/**
 * The history's pending entries the core no longer waits on (settled by a send before `settleFirst`, which reported
 * nothing): each is marked by its receipt, or as replaced when there is none, since the core forgets a sender's
 * records only once one of them has landed.
 */
async function heal(s: Settings, chainId: number): Promise<void> {
  const records = JSON.parse((await readLocal<string>(`relay:${chainId}:records`)) ?? '[]') as { hash: string }[]
  const waiting = new Set(records.map((r) => r.hash.toLowerCase()))
  const entries = await history(chainId)
  let changed = false
  for (const e of entries) {
    if (e.status !== 'pending' || waiting.has(e.hash.toLowerCase())) continue
    const receipt = (await read(s, 'eth_getTransactionReceipt', [e.hash])) as { status?: string; gasUsed?: string } | null
    if (receipt) {
      e.status = receipt.status === '0x1' ? 'landed' : 'reverted'
      if (receipt.gasUsed) e.gasUsed = Number(BigInt(receipt.gasUsed))
    } else {
      e.status = 'replaced'
    }
    changed = true
  }
  if (changed) await saveHistory(chainId, entries)
}

/** Settles what was sent, and moves on what the address before the head holds. Locked, it does nothing. */
export async function refresh(): Promise<State> {
  return exclusive(async () => {
    const s = await settings()
    const vault = await kept()
    const open = await unlocked()
    // Locked, nothing is settled: the node is not asked until the holder unlocks.
    if (!vault || !s.rpcUrl || !open) return state()
    const ark = await core()
    try {
      await reconcile(s.chainId, vault.account)
      const text = await ark.walletRefresh(await config(s, vault.account), host(s), relayStore(s.chainId), fromHex(open.secrets.relaySeed))
      await apply(s.chainId, JSON.parse(text) as Refreshed, vault.account)
      await heal(s, s.chainId)
    } catch (error) {
      return { ...(await state()), error: message(error) }
    }
    return state()
  })
}

/** The clear-signing view of calls: a line for each. */
export async function preview(calls: Call[]): Promise<Line[]> {
  const { vault, open, s } = await need()
  await status(s, vault, open)
  return describeCalls(vault.account, calls)
}

/** Signs the calls with the key the vault answers to, and sends them through the relay chain. */
export async function send(calls: Call[], origin?: string, price?: Price): Promise<{ state: State; hash?: string; notice?: string }> {
  return exclusive(async () => {
    const { vault, open: was, s } = await need()
    const ark = await core()
    const st = await status(s, vault, was)
    const { open, live } = await liveOf(vault, was, st)
    const lines = await describeCalls(vault.account, calls)
    await settleFirst(s, vault.account)
    await writeLocal(`intent:${s.chainId}`, { calls, lines, ...(origin ? { origin } : {}), at: Math.floor(Date.now() / 1000) })
    // A vault not yet created that cannot pay for its creation is funded by the head first, and the head's balance
    // then moves on to the next address: each of those is a transaction of the relay chain, waited for here, and the
    // holder's calls are sent once they have landed, on the holder's one approval.
    for (let step = 0; ; step++) {
      let text: string
      try {
        text = await ark.walletSend(
          await config(s, vault.account, price),
          host(s),
          relayStore(s.chainId),
          fromHex(open.secrets.relaySeed),
          fromHex(open.secrets.keys[live]!),
          JSON.stringify(calls),
        )
      } catch (error) {
        await reconcile(s.chainId, vault.account)
        throw error
      }
      const outcome = JSON.parse(text) as { outcome: 'sent' | 'moving' | 'funding'; call?: Submitted; sweep: Submitted | null }
      const entries = await history(s.chainId)
      if (outcome.sweep) {
        const lines = outcome.outcome === 'funding'
          ? [{ text: `Fund the vault from relay address ${String(outcome.sweep.plan.index)}, so that it can pay for its creation`, warning: false }]
          : sweepLines(outcome.sweep, vault.account)
        entries.unshift(entry(outcome.sweep, lines))
      }
      if (outcome.call) entries.unshift(entry(outcome.call, lines, origin, price))
      await saveHistory(s.chainId, entries)
      if (outcome.outcome === 'sent' || !outcome.sweep) {
        return { state: await state(), ...(outcome.call ? { hash: outcome.call.sent.hash } : {}) }
      }
      if (step === 3) break
      await landed(s, outcome.sweep.sent.hash)
      await settleFirst(s, vault.account)
    }
    const notice = 'The relay chain is still moving its balance to where it can send from. Nothing of yours was sent; send again once that lands.'
    return { state: await state(), notice }
  })
}

async function pendingEntry(chainId: number, hash: string): Promise<Entry> {
  const found = (await history(chainId)).find((e) => e.hash === hash)
  if (!found || found.status !== 'pending') throw new Error('That transaction is not pending.')
  return found
}

/** The least fee that replaces a pending transaction, and what it pays now. */
export async function fees(hash: string): Promise<{ least: string; paid: string }> {
  return exclusive(async () => {
    const { vault, open, s } = await need()
    const ark = await core()
    const found = await pendingEntry(s.chainId, hash)
    const text = await ark.walletLeastFee(
      await config(s, vault.account),
      host(s),
      relayStore(s.chainId),
      fromHex(open.secrets.relaySeed),
      JSON.stringify(found.plan),
    )
    return JSON.parse(text) as { least: string; paid: string }
  })
}

/** Signs a pending transaction again, at the fee per gas the holder chose: the same calls, the same signature. */
export async function resign(hash: string, fee: string): Promise<State> {
  return exclusive(async () => {
    const { vault, open, s } = await need()
    const ark = await core()
    await settleFirst(s, vault.account)
    const found = await pendingEntry(s.chainId, hash)
    let text: string
    try {
      text = await ark.walletResign(
        await config(s, vault.account),
        host(s),
        relayStore(s.chainId),
        fromHex(open.secrets.relaySeed),
        JSON.stringify(found.plan),
        fee,
      )
    } catch (error) {
      await reconcile(s.chainId, vault.account)
      throw error
    }
    const submitted = JSON.parse(text) as Submitted
    const entries = await history(s.chainId)
    entries.unshift({ ...entry({ ...submitted, calls: found.calls }, found.lines, found.origin), replaces: hash })
    await saveHistory(s.chainId, entries)
    return state()
  })
}

/** A rotation's view: a new key is made now, kept unsealed in the session until the holder confirms. */
export async function rotatePreview(): Promise<{ lines: Line[]; calls: Call[] }> {
  const { vault, open, s } = await need()
  const ark = await core()
  // An account of the seed rotates to its next key from it; one from before the seed, to a random one.
  const index = await accounts.indexOf(await inUse())
  const seed = await readSession<string>('seed-open')
  const secret = index !== undefined && seed ? await keyOf(seed, index, open.secrets.keys.length) : toHex(randomBytes(32))
  await writeSession('unlocked', { ...open, rotation: secret })
  const call = ark.rotationCall(BigInt(s.chainId), vault.account, fromHex(secret))
  const st = await status(s, vault, open)
  return { lines: JSON.parse(ark.describeSend(vault.account, `[${call}]`, st.next)) as Line[], calls: [JSON.parse(call) as Call] }
}

/**
 * Rotates the vault to the previewed key. The new key is sealed into the
 * keystore before the rotation is sent, and the old one is kept: whichever the
 * vault answers to signs, so neither a crash nor a rotation that never lands
 * loses the key that controls it.
 */
export async function rotate(price?: Price): Promise<State> {
  const prepared = await exclusive(async () => {
    const { vault, open, s } = await need()
    if (!open.rotation) throw new Error('Preview the rotation first.')
    const ark = await core()
    const secrets: Secrets = { ...open.secrets, keys: [...open.secrets.keys, open.rotation] }
    const sealed = await reseal(secrets, open.key, open.header)
    // The seed's backup makes the new key again: only an account from before the seed needs a new backup.
    await writeLocal('vault', { ...vault, sealed, backedUp: (await readLocal<string>('seed')) ? vault.backedUp : false })
    const publicKeys = [...open.publicKeys, toHex(ark.publicKey(fromHex(open.rotation)))]
    await writeSession('unlocked', { secrets, key: open.key, header: open.header, publicKeys })
    return ark.rotationCall(BigInt(s.chainId), vault.account, fromHex(open.rotation))
  })
  return (await send([JSON.parse(prepared) as Call], undefined, price)).state
}

/**
 * What the pages connected are told of: the chain changed (`NO_CHAIN`: Ark has no node now, so none); Ark locked or
 * unlocked (its account shown, or none); a hub's operators added or removed (not which).
 */
export const events = { chainChanged: (_chainId: number): void => undefined, lockChanged: (): void => undefined, operatorsChanged: (): void => undefined }

/** One request to a node that is not yet the settings' own. */
async function probe<T>(url: string, method: string, params: unknown[]): Promise<T> {
  await awake()
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
  const answer = (isSocket(url)
    ? JSON.parse(await socketPost(url, body, CHECK_TIMEOUT_MS))
    : await (await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body, signal: AbortSignal.timeout(CHECK_TIMEOUT_MS) })).json()) as { result?: T; error?: unknown }
  if (answer.error !== undefined || answer.result === undefined) throw new Error('refused')
  return answer.result
}

/**
 * A node the holder typed, checked: an RPC URL, answering its chain id, and holding Ark's factory there. The chain it
 * answers is the chain it is used for, from now on. Messages name the URL's host only: the rest may hold a key.
 */
async function checkNode(given: string): Promise<{ host: string; id: number }> {
  let url: URL
  try {
    url = new URL(given)
  } catch {
    throw new Error(RPC_SCHEMES)
  }
  if (!/^(https?|wss?):$/.test(url.protocol)) throw new Error(RPC_SCHEMES)
  let id: number, code: string
  try {
    id = Number(BigInt(await probe<string>(given, 'eth_chainId', [])))
    code = await probe<string>(given, 'eth_getCode', [FACTORY, 'latest'])
  } catch (error) {
    if ((error as { code?: unknown }).code === 4100) throw error
    if (error instanceof DOMException && error.name === 'TimeoutError') {
      throw new Error(`No answer from ${url.host} within ${CHECK_TIMEOUT_MS / 1000} seconds.`)
    }
    throw new Error(`No answer from ${url.host}, or it answers no extensions.`)
  }
  if (!Number.isSafeInteger(id) || id <= 0) throw new Error(`${url.host} answers no chain id ${it()} can use.`)
  if (!code || code === '0x') throw new Error(`${its(true)} contracts are not on ${chainName(id)} as ${url.host} sees it.`)
  return { host: url.host, id }
}

/**
 * Uses an RPC URL, once it is checked (`checkNode`): its chain is the one it answers, kept with it and pinned, and
 * now the one in use. An empty one forgets the node in use: then Ark has no chain, and reads nothing.
 */
export async function useNode(typed: string): Promise<State> {
  const given = typed.trim()
  const id = given ? (await checkNode(given)).id : NO_CHAIN
  return exclusive(async () => {
    const s = await settings()
    const nodes = { ...s.nodes }
    if (given) nodes[String(id)] = given
    else if (s.chainId !== NO_CHAIN) delete nodes[String(s.chainId)]
    await writeLocal('settings', { ...s, chainId: id, rpcUrl: given, nodes })
    if (id !== s.chainId) events.chainChanged(id)
    return state()
  })
}

/** Uses the node kept for chain `id`, which was checked when it was given: that chain is now the one in use. */
export async function useChain(id: number): Promise<State> {
  return exclusive(async () => {
    const s = await settings()
    const node = s.nodes?.[String(id)]
    if (!node) throw new Error(`${it(true)} has no node for ${chainName(id)}: give it one.`)
    await writeLocal('settings', { ...s, chainId: id, rpcUrl: node })
    if (id !== s.chainId) events.chainChanged(id)
    return state({ node: false })
  })
}

/**
 * The backup: Ark's seed and the accounts made from it, each with as many keys as it has, sealed under Ark's password,
 * which opens it. Saved once (`backedUp`), it makes every account again; one added later is made again by adding it.
 */
export async function exportBackup(): Promise<{ sealed: string; account: string }> {
  const vault = await kept()
  if (!vault) throw new Error('There is no vault here yet.')
  const ring = await keyring()
  const seed = await readSession<string>('seed-open')
  if (!ring || !seed) throw new Error(`Unlock ${it()} first.`)
  const made: Seeded['accounts'] = []
  for (const a of await accounts.list()) {
    if (a.index === undefined) continue
    const open = await readSessionOf<Unlocked>(a.id, 'unlocked')
    made.push({ index: a.index, keys: open?.secrets.keys.length ?? 1 })
  }
  return { sealed: await sealSeeded({ version: 3, seed, accounts: made }, ring.key, ring.header), account: vault.account }
}

/** The holder saved the backup: Ark has one, for every account of its seed. */
export async function backedUp(_sealed: string): Promise<State> {
  return exclusive(async () => {
    if (await readLocal<string>('seed')) await writeLocal('backed-up', true)
    else {
      const vault = await kept()
      if (!vault) throw new Error('There is no vault here yet.')
      await writeLocal('vault', { ...vault, backedUp: true })
    }
    return state({ node: false })
  })
}

/**
 * Ark made again from a backup, as new: its seed, and each account the backup lists, with its keys, sealed under the
 * backup's password, which is Ark's from now on. The backup is saved: it is the one it came from.
 */
export async function restore(seeded: Seeded, key: string, header: string): Promise<State> {
  return exclusive(async () => {
    if ((await readLocal('keyring')) || (await kept())) throw new Error(`${it(true)} has accounts already: a backup is restored into ${it()} with none.`)
    const ring = { key, header }
    await writeLocal('seed', await sealSeeded({ version: 3, seed: seeded.seed, accounts: [] }, key, header))
    const listed = seeded.accounts.length ? [...seeded.accounts].sort((a, b) => a.index - b.index) : [{ index: 0, keys: 1 }]
    const first = (await accounts.list())[0]!.id
    const all: accounts.Account[] = []
    for (const [i, a] of listed.entries()) {
      const id = i === 0 ? first : crypto.randomUUID()
      all.push({ id, name: '', index: a.index })
      await accounts.setAll(all)
      await use(id)
      const secrets = await secretsOf(seeded.seed, a.index, a.keys)
      await writeLocal('vault', { sealed: await reseal(secrets, key, header), account: secrets.account, backedUp: true })
    }
    await use(first)
    await writeLocal('backed-up', true)
    await openAll(ring)
    return state({ node: false })
  })
}

/** A read a page asked for, passed to the node; the node's error, if it gave one, is the page's. */
export async function passthrough(method: string, params: unknown[]): Promise<unknown> {
  const s = await settings()
  const [status, text] = await host(s).post(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }))
  let answer: { result?: unknown; error?: { code?: number; message?: string } }
  try {
    answer = JSON.parse(text) as typeof answer
  } catch {
    throw new Error(`the node answered ${method} with HTTP ${status} and no JSON`)
  }
  if (answer.error) throw Object.assign(new Error(answer.error.message ?? 'the node refused'), { code: answer.error.code ?? -32603 })
  return answer.result ?? null
}

/**
 * Signs an application's hash for the vault: the key the vault answers to signs
 * `messageDigest(hash)`, which the vault's ERC-1271 `isValidSignature` checks.
 * Refused before the vault exists on this chain: nothing could check it there.
 */
export async function signHash(hash: string): Promise<string> {
  return exclusive(async () => {
    const { vault, open, s } = await need()
    const ark = await core()
    const st = await status(s, vault, open)
    if (!st.deployed) {
      throw new Error(`The vault does not exist on ${chainName(s.chainId)} yet, so nothing there could check its signature. Send from it once first.`)
    }
    const found = await liveOf(vault, open, st)
    const message = ark.messageDigest(BigInt(s.chainId), vault.account, hash)
    return toHex(ark.sign(fromHex(found.open.secrets.keys[found.live]!), message))
  })
}

/**
 * EIP-5792's status of calls sent. Every re-sign of their transaction has its
 * sender and nonce, and only one of them can land: the status is that one's.
 */
export async function callsStatus(id: string, chainId: number, first: string): Promise<unknown> {
  const entries = await history(chainId)
  const base = { version: '2.0.0', id, chainId: '0x' + chainId.toString(16), atomic: true }
  const origin = entries.find((e) => e.hash === first)
  if (!origin) return { ...base, status: 400 }
  const signings = entries.filter((e) => e.from === origin.from && e.nonce === origin.nonce)
  const settled = signings.find((e) => e.status === 'landed' || e.status === 'reverted')
  if (!settled) return { ...base, status: 100 }
  const receipt = (await passthrough('eth_getTransactionReceipt', [settled.hash])) as Record<string, unknown> | null
  return {
    ...base,
    status: settled.status === 'landed' ? 200 : 500,
    receipts: receipt
      ? [{ logs: receipt.logs, status: receipt.status, blockHash: receipt.blockHash, blockNumber: receipt.blockNumber, gasUsed: receipt.gasUsed, transactionHash: receipt.transactionHash }]
      : [],
  }
}

/** Whether the vault is unlocked now. */
export const isUnlocked = async (): Promise<boolean> => (await unlocked()) !== undefined

/**
 * What became of the transaction `hash` sent from the vault, by its history: every re-signing has its sender and
 * nonce, and at most one of them lands. Lost: all were replaced and none waits.
 */
export async function fate(chainId: number, hash: string): Promise<{ status: 'pending' | 'landed' | 'reverted' | 'lost'; hash: string }> {
  const entries = await history(chainId)
  const origin = entries.find((e) => e.hash === hash)
  if (!origin) return { status: 'lost', hash }
  const signings = entries.filter((e) => e.from === origin.from && e.nonce === origin.nonce)
  const settled = signings.find((e) => e.status === 'landed' || e.status === 'reverted')
  if (settled) return { status: settled.status as 'landed' | 'reverted', hash: settled.hash }
  return { status: signings.some((e) => e.status === 'pending') ? 'pending' : 'lost', hash }
}

/** The hash of a transaction the page `origin` had sent for `call` since `since` (Unix seconds), if one went out. */
export async function sentFor(chainId: number, origin: string, calls: Call[], since: number): Promise<string | undefined> {
  const entries = await history(chainId)
  return entries.find(
    (e) =>
      e.origin === origin &&
      e.sent >= since &&
      e.calls.length === calls.length &&
      e.calls.every((c, k) => c.to.toLowerCase() === calls[k]!.to.toLowerCase() && c.data === calls[k]!.data),
  )?.hash
}
