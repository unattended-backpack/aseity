// The coins of a hub's coins machine, held by the account in use, as the background
// runs them for a page (the provider's `pcs_coins*` methods). The account's coin
// secret is SHA-256 of a label and its vault's first leanSPHINCS secret, so a backup
// restores it, and it never leaves Ark; its key on each machine is disclosed from it.
// The page finds the coins the key holds and picks which a payment spends; Ark makes
// the payment itself from what the holder approved (whom it pays, and how much), and
// proves it with the shielded wallet's prover. A page that names other coins makes a
// payment the operator refuses, and nothing else.

import { it } from '../lib/name'
import { chainName } from '../lib/chains'
import type { Line } from '../lib/types'
import { ether } from '../lib/units'
import { approveShielded, RpcError } from './provider'
import { prove } from './shielded'
import * as vault from './vault'

interface Asked {
  hub: string
  machine: number
  coins?: [string, string]
  to?: string
  amount?: string
  withdraw?: boolean
}

const WORD = /^0x[0-9a-fA-F]{64}$/
const ACCOUNT = /^0x[0-9a-fA-F]{40}$/

/** The page's request, its parameters bounded and checked. */
function asked(raw: unknown): Asked {
  if (typeof raw !== 'object' || raw === null) throw new RpcError(-32602, 'pcs_coins methods take { hub, machine }')
  const a = raw as Record<string, unknown>
  if (typeof a.hub !== 'string' || !ACCOUNT.test(a.hub)) throw new RpcError(-32602, 'hub is an address, 0x and 40 hex digits')
  if (!Number.isSafeInteger(a.machine) || (a.machine as number) < 0) throw new RpcError(-32602, 'machine is a number')
  if (a.coins !== undefined && !(Array.isArray(a.coins) && a.coins.length === 2 && a.coins.every((c) => typeof c === 'string' && WORD.test(c)))) {
    throw new RpcError(-32602, 'coins is two coin ids, the same twice for one')
  }
  if (a.to !== undefined && typeof a.to !== 'string') throw new RpcError(-32602, 'to is a key or an account')
  if (a.amount !== undefined && (typeof a.amount !== 'string' || !/^[1-9][0-9]{0,37}$/.test(a.amount))) {
    throw new RpcError(-32602, 'amount is wei, a decimal string from 1')
  }
  if (a.withdraw !== undefined && typeof a.withdraw !== 'boolean') throw new RpcError(-32602, 'withdraw is true or false')
  return a as unknown as Asked
}

/** The account's coin secret, in hex: the same as the page's embedded wallets derive. */
async function secret(): Promise<string> {
  const first = await vault.firstSecret()
  const label = new TextEncoder().encode('pcs/coins/v1')
  const bytes = Uint8Array.from(first.slice(2).match(/../g)!.map((b) => parseInt(b, 16)))
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...label, ...bytes])))
  return '0x' + Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('')
}

const keys = new Map<string, string>()
const wei = (amount: string) => `${amount} wei (${ether(amount)} Ether)`
const shortKey = (text: string) => `${text.slice(0, 10)}...${text.slice(-8)}`

/** A page's `pcs_coins*` request. */
export async function handle(origin: string, method: string, raw: unknown): Promise<unknown> {
  const a = asked(raw)
  const chainId = (await vault.chained()).chainId
  const place = { chain: chainId, hub: a.hub, machine: a.machine }
  switch (method) {
    case 'pcs_coinsKey': {
      const account = (await vault.state()).account ?? ''
      const cached = `${account}:${chainId}:${a.hub.toLowerCase()}:${a.machine}`
      let key = keys.get(cached)
      if (!key) {
        key = (await prove<{ key: string }>('coins.key', { ...place, secret: await secret() })).key
        keys.set(cached, key)
      }
      return { key }
    }
    case 'pcs_coinsSend': {
      if (!a.coins || !a.to || !a.amount) throw new RpcError(-32602, 'a payment names the coins it spends, whom it pays, and how much')
      const out = a.withdraw === true
      if (out && !ACCOUNT.test(a.to)) throw new RpcError(-32602, 'a withdrawal pays an L1 account, 0x and 40 hex digits')
      if (!out && !WORD.test(a.to)) throw new RpcError(-32602, 'a transfer pays a key on the machine, 0x and 64 hex digits')
      const chain = chainName(chainId)
      const lines: Line[] = out
        ? [
            { text: `Withdraw ${wei(a.amount)} from your coins on machine ${a.machine} to ${a.to}, on ${chain}.`, warning: false },
            ...(a.to.toLowerCase() === ((await vault.state()).account ?? '').toLowerCase() ? [] : [{ text: 'That account is not this vault.', warning: true }]),
          ]
        : [{ text: `Pay ${wei(a.amount)} from your coins on machine ${a.machine} to the key ${shortKey(a.to)}, on ${chain}.`, warning: false }]
      lines.push({ text: `${it(true)} proves it here and gives the page the transaction to hand to its operator. Nothing goes to the chain now.`, warning: false })
      await approveShielded(origin, out ? 'A page asks for a coins withdrawal' : 'A page asks for a coins payment', lines)
      return prove<{ entry: unknown; proof: string }>('coins.send', { ...place, secret: await secret(), coins: a.coins, to: a.to, amount: a.amount, withdraw: out })
    }
    default:
      throw new RpcError(4200, `${it(true)} does not offer ${method}.`)
  }
}
