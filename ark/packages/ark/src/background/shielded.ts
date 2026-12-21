// The shielded wallet of a hub's shielded coins machine, as the background runs it
// for a page (the provider's `pcs_shielded*` methods). Its spending key is derived
// from the vault's first leanSPHINCS secret and the machine's domain, so a backup
// restores it and a rotation leaves it alone; it never leaves Ark. Every proof is
// made here, by the client's prover (crates/prover-wasm, copied into
// public/prover): on Chrome in an offscreen document, which the manifest isolates
// so that it proves on every core; on Firefox in this background page, on one.
//
// A page's request is hostile input. The operator's state it brings is checked
// only against itself, so nothing that cannot be recovered hangs on it: a payment
// is approved in Ark's window from Ark's own reading of the amount and the payee;
// a deposit's note is found again from the key alone; and a private payment is
// forgotten only once a settled message reveals it, its wei still found by its
// poster's account for a cancel if it never is. The wallet's state is written
// before anything it made leaves the background.

import { it, its } from '../lib/name'
import { browser } from '#imports'
import { chainName } from '../lib/chains'
import type { Call, Line } from '../lib/types'
import { ether } from '../lib/units'
import { approveShielded, RpcError, sendCalls } from './provider'
import { readLocal, writeLocal } from './storage'
import * as vault from './vault'

// ---------------------------------------------------------------------------
// The prover
// ---------------------------------------------------------------------------

interface Prover {
  call(name: string, input?: Uint8Array): Promise<Uint8Array>
}

const OFFSCREEN = '/offscreen.html'
let firefoxProver: Promise<Prover> | null = null
let offscreen: Promise<void> | null = null

/** Chrome's offscreen document, opened once: a service worker cannot start workers. */
function openOffscreen(): Promise<void> {
  offscreen ??= (async () => {
    const api = (globalThis as { chrome?: typeof chrome }).chrome!.offscreen
    try {
      await api.createDocument({
        url: browser.runtime.getURL(OFFSCREEN),
        reasons: [api.Reason.WORKERS],
        justification: 'Ark proves shielded transactions on workers.',
      })
    } catch (error) {
      // One is open already, from before the worker restarted.
      if (!String(error).includes('single offscreen')) {
        offscreen = null
        throw error
      }
    }
  })()
  return offscreen
}

/** The loader, on this page (Firefox's background page has workers). */
function localProver(): Promise<Prover> {
  firefoxProver ??= (async () => {
    const url = (path: string) => browser.runtime.getURL(`/prover/${path}` as '/')
    const loader = (await import(/* @vite-ignore */ url('prover.js'))) as {
      startProver(options: { threaded: string; plain: string }): Promise<Prover>
    }
    return loader.startProver({ threaded: url('prover-threaded.wasm'), plain: url('prover-plain.wasm') })
  })()
  firefoxProver.catch(() => (firefoxProver = null))
  return firefoxProver
}

/** One call of the prover: JSON in, JSON out. */
export async function prove<T>(name: string, input: unknown): Promise<T> {
  const text = JSON.stringify(input)
  if (import.meta.env.MANIFEST_VERSION === 3) {
    await openOffscreen()
    const answer = (await browser.runtime.sendMessage({ ark: 'prove', name, input: text })) as
      | { ok: true; value: string }
      | { ok: false; error: string }
      | undefined
    if (!answer) throw new Error('The prover did not answer.')
    if (!answer.ok) throw new Error(answer.error)
    return JSON.parse(answer.value) as T
  }
  const prover = await localProver()
  const out = await prover.call(name, new TextEncoder().encode(text))
  return JSON.parse(new TextDecoder().decode(out)) as T
}

// ---------------------------------------------------------------------------
// The wallet
// ---------------------------------------------------------------------------

/** What a page brings: an operator's state, and the machine's number. */
interface Asked {
  chain: { hub?: { machines?: { index?: number; kind?: string; domain?: string; creator?: string }[] } }
  machine: number
  to?: string
  amount?: string
  /** Anchor to a batch end before the hub decides its batch (decision 17: opt-in). */
  optimistic?: boolean
  /** A split of the only note ready, which ties it up until the split enters the run. */
  alone?: boolean
  /** A kept transaction, by its first note's commitment: one to forget. */
  id?: string
}

/** One shielded request at a time: each reads the wallet's state, proves, and writes it. */
let line: Promise<unknown> = Promise.resolve()
function inTurn<T>(work: () => Promise<T>): Promise<T> {
  const next = line.then(work, work)
  line = next.catch(() => undefined)
  return next
}

const keys = new Map<string, string>()

/** The page's request, its parameters bounded and checked. */
function asked(raw: unknown): Asked {
  if (typeof raw !== 'object' || raw === null) throw new RpcError(-32602, 'pcs_shielded methods take { chain, machine }')
  const a = raw as Record<string, unknown>
  if (typeof a.chain !== 'object' || a.chain === null) throw new RpcError(-32602, 'chain is an operator\'s state')
  if (!Number.isSafeInteger(a.machine) || (a.machine as number) < 0) throw new RpcError(-32602, 'machine is a number')
  if (a.to !== undefined && (typeof a.to !== 'string' || a.to.length > 4096)) throw new RpcError(-32602, 'to is an address')
  if (a.amount !== undefined && (typeof a.amount !== 'string' || !/^[1-9][0-9]{0,37}$/.test(a.amount))) {
    throw new RpcError(-32602, 'amount is wei, a decimal string from 1')
  }
  if (a.optimistic !== undefined && typeof a.optimistic !== 'boolean') throw new RpcError(-32602, 'optimistic is true or false')
  if (a.alone !== undefined && typeof a.alone !== 'boolean') throw new RpcError(-32602, 'alone is true or false')
  if (a.id !== undefined && (typeof a.id !== 'string' || !/^(0x)?[0-9a-fA-F]{64}$/.test(a.id))) throw new RpcError(-32602, 'id is a commitment, 32 bytes of hex')
  return a as unknown as Asked
}

/** The machine the page names, as its state describes it. */
function machineOf(a: Asked): { domain: string; vault: string } {
  const m = a.chain.hub?.machines?.find((x) => x.index === a.machine)
  if (!m || m.kind !== 'shielded') throw new RpcError(-32602, `machine ${a.machine} is no shielded machine`)
  if (typeof m.domain !== 'string' || !/^0x[0-9a-f]{64}$/i.test(m.domain)) throw new RpcError(-32602, 'the machine has no domain')
  if (typeof m.creator !== 'string' || !/^0x[0-9a-f]{40}$/i.test(m.creator)) throw new RpcError(-32602, 'the machine has no vault')
  return { domain: m.domain.toLowerCase(), vault: m.creator }
}

interface Wallet {
  key: string
  where: string
  state: unknown
}

/** The wallet for the machine the page names, on Ark's chain. */
async function wallet(a: Asked): Promise<Wallet & { domain: string; vault: string }> {
  const { domain, vault: machineVault } = machineOf(a)
  const chainId = (await vault.chained()).chainId
  const seed = await vault.firstSecret()
  const account = (await vault.state()).account ?? ''
  const cached = `${account}:${domain}`
  let key = keys.get(cached)
  if (!key) {
    key = (await prove<{ key: string }>('shielded.key', { seed, domain })).key
    keys.set(cached, key)
  }
  const where = `shielded:${chainId}:${account.toLowerCase()}:${domain}`
  return { key, where, state: (await readLocal(where)) ?? null, domain, vault: machineVault }
}

/** Calls the prover for `w`, and keeps the state it answers before anything else is done with the answer. */
async function walletCall<T>(w: Wallet, name: string, a: Asked, more: object = {}): Promise<T> {
  const answer = await prove<T & { state?: unknown }>(`shielded.${name}`, { key: w.key, state: w.state, chain: a.chain, machine: a.machine, optimistic: a.optimistic === true, ...more })
  if (answer.state !== undefined) {
    await writeLocal(w.where, answer.state)
    w.state = answer.state
  }
  return answer
}

const wei = (amount: string) => `${amount} wei (${ether(amount)} Ether)`
const shortAddress = (text: string) => (text.length > 24 ? `${text.slice(0, 14)}...${text.slice(-8)}` : text)

/** A page's `pcs_shielded*` request. */
export function handle(origin: string, method: string, raw: unknown): Promise<unknown> {
  const a = asked(raw)
  return inTurn(async () => {
    const w = await wallet(a)
    const chain = chainName((await vault.chained()).chainId)
    switch (method) {
      case 'pcs_shieldedAddress':
        return prove<{ address: string }>('shielded.address', { key: w.key })
      case 'pcs_shieldedBalance': {
        const { state: _, ...balance } = await walletCall<{ state: unknown }>(w, 'balance', a)
        return balance
      }
      case 'pcs_shieldedDeposit': {
        if (!a.amount) throw new RpcError(-32602, 'a deposit names its amount')
        const made = await walletCall<{ calldata: string }>(w, 'deposit', a, { amount: a.amount })
        const call: Call = { to: w.vault, value: a.amount, data: made.calldata }
        const lead: Line[] = [
          { text: `Deposit ${wei(a.amount)} into your shielded notes on machine ${a.machine}, through its vault ${w.vault}, on ${chain}.`, warning: false },
          { text: 'The chain sees the wei go in; the note it makes is yours alone, and no one learns that.', warning: false },
        ]
        return { hash: await sendCalls(origin, [call], lead, 'A page asks for a shielded deposit') }
      }
      case 'pcs_shieldedSend':
      case 'pcs_shieldedWithdraw': {
        if (!a.amount || !a.to) throw new RpcError(-32602, 'a payment names whom it pays, and how much')
        const out = method === 'pcs_shieldedWithdraw'
        if (out && !/^0x[0-9a-fA-F]{40}$/.test(a.to)) throw new RpcError(-32602, 'a withdrawal pays an L1 account')
        if (!out && !/^shld[0-9a-f]+$/.test(a.to.trim())) throw new RpcError(-32602, 'a payment pays a shielded address, shld...')
        const lines: Line[] = out
          ? [
              { text: `Withdraw ${wei(a.amount)} from your shielded notes on machine ${a.machine} to ${a.to}, on ${chain}.`, warning: false },
              ...(a.to.toLowerCase() === ((await vault.state()).account ?? '').toLowerCase()
                ? []
                : [{ text: 'That account is not this vault.', warning: true }]),
            ]
          : [{ text: `Pay ${wei(a.amount)} from your shielded notes on machine ${a.machine} to ${shortAddress(a.to.trim())}, on ${chain}.`, warning: false }]
        lines.push({ text: `${it(true)} proves it here and gives the page the transaction to hand to its operator. Nothing goes to the chain now.`, warning: false })
        await approveShielded(origin, out ? 'A page asks for a shielded withdrawal' : 'A page asks for a shielded payment', lines)
        const made = await walletCall<{ handover: unknown }>(w, out ? 'withdraw' : 'send', a, { to: a.to.trim(), amount: a.amount })
        return made.handover
      }
      case 'pcs_shieldedSplit': {
        // The wallet pays its largest note ready to itself as two, so two payments can go at once. Nothing leaves it,
        // but it is a spend all the same: asked for, as every spend is.
        await approveShielded(origin, 'A page asks to split a shielded note', [
          { text: `Split your largest shielded note on machine ${a.machine} into two halves, paid to yourself, on ${chain}.`, warning: false },
          { text: 'Nothing leaves your notes. Two notes let two payments go in one batch; the note is tied up until the split is posted.', warning: false },
        ])
        const made = await walletCall<{ handover: unknown }>(w, 'split', a, { alone: a.alone === true })
        return made.handover
      }
      case 'pcs_shieldedPrivate': {
        if (!a.amount || !a.to || !/^shld[0-9a-f]+$/.test(a.to.trim())) throw new RpcError(-32602, 'a private payment names a shielded address and an amount')
        const before = w.state
        const made = await walletCall<{ calldata: string; c: string }>(w, 'private', a, { to: a.to.trim(), amount: a.amount })
        const lead: Line[] = [
          { text: `Pay ${wei(a.amount)} of new wei privately to ${shortAddress(a.to.trim())}, through the vault of machine ${a.machine}, ${w.vault}, on ${chain}.`, warning: false },
          { text: 'The chain sees wei go into the vault and no payee. The page reveals the payment once the operators have read it; until then you can cancel it, and the wei comes back to this vault.', warning: false },
        ]
        try {
          const hash = await sendCalls(origin, [{ to: w.vault, value: a.amount, data: made.calldata }], lead, 'A page asks for a private shielded payment')
          return { hash, c: made.c }
        } catch (error) {
          // Declined, or never sent: the payment is forgotten again.
          await writeLocal(w.where, before)
          throw error
        }
      }
      case 'pcs_shieldedReveals': {
        const { reveals } = await walletCall<{ reveals: unknown[] }>(w, 'reveals', a)
        return reveals
      }
      case 'pcs_shieldedCancel': {
        const origin_ = (await vault.state()).account
        const { cancels } = await walletCall<{ cancels: { what: string; index: number; origin: string; value: string; calldata: string }[] }>(w, 'cancels', a, { origin: origin_ })
        const ours = cancels.filter((c) => c.origin.toLowerCase() === (origin_ ?? '').toLowerCase()).slice(0, 16)
        if (!ours.length) return { hash: null, cancelled: 0 }
        const lead: Line[] = ours.map((c) => ({ text: `Cancel ${c.what}: entry ${c.index} of the escrow, ${/^\d+$/.test(c.value) ? wei(c.value) : c.value}, back to this vault.`, warning: false }))
        const calls: Call[] = ours.map((c) => ({ to: w.vault, value: '0', data: c.calldata }))
        return { hash: await sendCalls(origin, calls, lead, 'A page asks to cancel private payments'), cancelled: ours.length }
      }
      case 'pcs_shieldedForget': {
        // Only a transaction that can never apply is forgotten (the wallet refuses any other): it spends nothing, so
        // nothing is asked.
        if (!a.id) throw new RpcError(-32602, 'forget names the transaction')
        const { state: _, ...answer } = await walletCall<{ state: unknown }>(w, 'forget', a, { id: a.id })
        return answer
      }
      case 'pcs_shieldedResubmit': {
        const { state: _, ...answer } = await walletCall<{ state: unknown }>(w, 'resubmit', a)
        return answer
      }
      default:
        throw new RpcError(4200, `${it(true)} does not offer ${method}.`)
    }
  })
}
