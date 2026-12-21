// Clear signing for the hub's own contracts: the hub, its verifier and its uploads, and each machine's vault. A call
// is named for what it does only once its target is known to be that contract, by the hub itself: the hub one the
// holder chose operators for on this chain, its verifier and uploads as the hub reads them, a machine's vault as the
// hub's creator of that machine. A selector alone proves nothing (any contract can have one), so a call of one of these
// functions to a contract that is not known so is named by its function, with a warning.

import { core } from '../lib/core'
import type { Call, Line } from '../lib/types'
import { ether } from '../lib/units'
import * as vault from './vault'

/** The hub's own reads: its verifier, its uploads, and the creator of machine n. */
const VERIFIER = '0x2b7ac3f3'
const UPLOADS = '0xcf055acc'
const CREATORS = '0xcd53d08e'
/** A machine vault's reads: its hub, and its machine. */
const VAULT_HUB = '0x365a86fc'
const VAULT_MACHINE = '0x75c60225'

type Role = 'hub' | 'verifier' | 'uploads' | 'vault'

/** Argument word `i` of a call's data, after its selector. */
const word = (data: string, i: number): string => data.slice(10 + 64 * i, 10 + 64 * (i + 1))
const uint = (data: string, i: number): bigint => BigInt('0x' + (word(data, i) || '0'))
const address = (data: string, i: number): string => '0x' + word(data, i).slice(24)

/** What each of the contracts' functions a page sends does, by selector: its role, its signature, and its words. */
const FUNCTIONS: Record<string, { role: Role; signature: string; say: (c: Call, where: string, machine?: bigint) => string }> = {
  '0x0503b557': { role: 'hub', signature: 'settleTree', say: (_c, w) => `Settle machine steps on the hub ${w}` },
  '0x011ee053': { role: 'hub', signature: 'land', say: (_c, w) => `Land a settlement's tree on the hub ${w}` },
  '0xc391cf23': { role: 'hub', signature: 'applyPart', say: (_c, w) => `Apply part of a landed settlement on the hub ${w}` },
  '0x51ba4828': { role: 'hub', signature: 'postMessages', say: (_c, w) => `Post the messages of your closed upload to their machines on the hub ${w}` },
  '0xb2e8ef1a': { role: 'hub', signature: 'pin', say: (c, w) => `Pin machine ${uint(c.data, 0)}'s configuration on the hub ${w}, so that its exits can be paid` },
  '0x565c9a49': { role: 'hub', signature: 'record', say: (_c, w) => `Record a proven fact for good on the hub ${w}` },
  '0x55509386': { role: 'hub', signature: 'create', say: (_c, w) => `Create a machine on the hub ${w}` },
  '0x7aba3849': { role: 'hub', signature: 'createWithPrograms', say: (_c, w) => `Create a machine on the hub ${w}` },
  '0x91a1e32e': { role: 'verifier', signature: 'open', say: (_c, w) => `Open a settlement's proof at the hub's verifier ${w}` },
  '0xa06e16d5': { role: 'verifier', signature: 'openCommitted', say: (_c, w) => `Open a settlement's proof at the hub's verifier ${w}` },
  '0x7b67a6d7': { role: 'verifier', signature: 'advance', say: (_c, w) => `Check the next stage of a settlement's proof at the hub's verifier ${w}` },
  '0x82fbdc9c': { role: 'verifier', signature: 'register', say: (_c, w) => `Register a proof's data with the hub's verifier ${w}` },
  '0xff8d44dc': { role: 'uploads', signature: 'append', say: (c, w) => `Upload part of your upload ${uint(c.data, 0)} to the hub's uploads ${w}` },
  '0x0aebeb4e': { role: 'uploads', signature: 'close', say: (c, w) => `Close your upload ${uint(c.data, 0)} at the hub's uploads ${w}` },
  '0x372b7f42': { role: 'uploads', signature: 'appendEntry', say: (c, w) => `Add an entry for machine ${uint(c.data, 1)} to your upload ${uint(c.data, 0)} at the hub's uploads ${w}` },
  '0x5c79f4ff': { role: 'uploads', signature: 'appendEntries', say: (c, w) => `Add entries to your upload ${uint(c.data, 0)} at the hub's uploads ${w}` },
  '0x36489243': { role: 'uploads', signature: 'closeBatch', say: (c, w) => `Close upload ${uint(c.data, 1)} of \`${address(c.data, 0)}\` as a batch at the hub's uploads ${w}` },
  '0xbaf9b369': { role: 'vault', signature: 'post', say: (_c, w, m) => `Post a message to machine ${m} through its vault ${w}` },
  '0x40e58ee5': { role: 'vault', signature: 'cancel', say: (c, w, m) => `Cancel entry ${uint(c.data, 0)} of machine ${m}'s escrow through its vault ${w}` },
  '0x7c712db2': { role: 'vault', signature: 'execute', say: (c, w, m) => `Execute machine ${m}'s exit ${uint(c.data, 7)}, ${ether(uint(c.data, 9)).replace(/\.?0+$/, '')} Ether to \`${address(c.data, 8)}\`, through its vault ${w}` },
  '0xf4e7fd48': { role: 'vault', signature: 'abandon', say: (c, w, m) => `Give up machine ${m}'s exit ${uint(c.data, 7)}, its ${ether(uint(c.data, 9)).replace(/\.?0+$/, '')} Ether sent to \`${address(c.data, 45)}\`, through its vault ${w}` },
}

/** The hubs the holder chose operators for on chain `chainId`. */
async function hubsOf(chainId: number): Promise<string[]> {
  const s = await vault.settings()
  const keys = [...Object.keys(s.operators ?? {}), ...Object.keys(s.hubSites ?? {})]
  return [...new Set(keys.filter((k) => k.startsWith(`${chainId}:`)).map((k) => k.slice(k.indexOf(':') + 1).toLowerCase()))]
}

async function read(to: string, data: string): Promise<string> {
  const answer = await vault.passthrough('eth_call', [{ to, data }, 'latest']).catch(() => '0x')
  return typeof answer === 'string' ? answer : '0x'
}
const asAddress = (answer: string): string => (answer.length >= 66 ? '0x' + answer.slice(-40).toLowerCase() : '')

/** What `target` is to the hubs the holder uses, as those hubs say: its role, and a vault's machine. */
async function roleOf(target: string, hubs: string[]): Promise<{ role: Role; machine?: bigint } | null> {
  const t = target.toLowerCase()
  if (hubs.includes(t)) return { role: 'hub' }
  for (const hub of hubs) {
    if (asAddress(await read(hub, VERIFIER)) === t) return { role: 'verifier' }
    if (asAddress(await read(hub, UPLOADS)) === t) return { role: 'uploads' }
  }
  // A vault says its hub and machine; the hub, not the vault, says whether it is that machine's.
  const hub = asAddress(await read(t, VAULT_HUB))
  if (!hubs.includes(hub)) return null
  const said = await read(t, VAULT_MACHINE)
  if (said.length < 66) return null
  const machine = BigInt(said.slice(0, 66))
  const creator = asAddress(await read(hub, CREATORS + machine.toString(16).padStart(64, '0')))
  return creator === t ? { role: 'vault', machine } : null
}

/**
 * The clear-signing view of calls from vault `account`: the core's reading of each, but a call to one of the hub's own
 * contracts, known as such, is named for what it does, and a call of one of their functions to a contract that is not
 * known as one is named by that function, with a warning.
 */
export async function describeCalls(account: string, calls: Call[]): Promise<Line[]> {
  const ark = await core()
  const read = JSON.parse(ark.describeSend(account, JSON.stringify(calls), null)) as Line[]
  if (!calls.some((c) => FUNCTIONS[c.data.slice(0, 10).toLowerCase()])) return read
  const hubs = await hubsOf((await vault.settings()).chainId)
  const known = new Map<string, Promise<{ role: Role; machine?: bigint } | null>>()
  return Promise.all(
    calls.map(async (c, k) => {
      const f = FUNCTIONS[c.data.slice(0, 10).toLowerCase()]
      if (!f) return read[k]!
      const value = BigInt(c.value || '0')
      const sending = value === 0n ? '' : `, sending ${ether(value).replace(/\.?0+$/, '')} Ether with it`
      const target = `\`${c.to}\``
      const to = c.to.toLowerCase()
      if (!known.has(to)) known.set(to, roleOf(to, hubs).catch(() => null))
      const is = await known.get(to)
      if (is?.role === f.role) return { text: `${f.say(c, target, is.machine)}${sending}.`, warning: false }
      return { text: `Calling \`${f.signature}\` on ${target}, which is no contract of a hub you use${sending}.`, warning: true }
    }),
  )
}
