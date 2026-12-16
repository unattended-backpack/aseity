// Ark's accounts: each a vault of its own, kept under its own keys (storage.ts), one in use at a time. The list is
// kept in the clear and holds nothing secret: names, and each vault's address once it has one. An account with no
// vault yet is one being made: Ark shows it the onboarding, as it showed Ark's first.

import { signer } from '../lib/name'
import { browser } from '#imports'
import * as batch from './batch'
import { core } from '../lib/core'
import { inUse, MAIN, readLocal, readLocalOf, readSessionOf, use } from './storage'

export interface Account {
  id: string
  name: string
}

/**
 * An account as the views show it: with its vault's address, if it has one; whether it is the one in use; whether it
 * is open now; and whether its keystore is sealed under a password of its own (made before Ark had one), which Ark's
 * does not open until it is adopted.
 */
export interface AccountView extends Account {
  account?: string
  current: boolean
  open: boolean
  ownPassword: boolean
}

/** The accounts, in the order made. Ark's one vault, before it held several, is the first. */
export async function list(): Promise<Account[]> {
  const kept = (await browser.storage.local.get('accounts')).accounts as Account[] | undefined
  if (kept?.length) return kept
  const first = [{ id: MAIN, name: 'Account 1' }]
  await browser.storage.local.set({ accounts: first })
  return first
}

export async function views(): Promise<AccountView[]> {
  const current = await inUse()
  const ring = (await browser.storage.local.get('keyring')).keyring as { header: string } | undefined
  const ark = await core()
  const out: AccountView[] = []
  for (const a of await list()) {
    const vault = await readLocalOf<{ account?: string; sealed: string }>(a.id, 'vault')
    const open = (await readSessionOf(a.id, 'unlocked')) !== undefined
    const ownPassword = !!vault && !!ring && ark.keystoreHeader(vault.sealed) !== ring.header
    out.push({ ...a, ...(vault?.account ? { account: vault.account } : {}), current: a.id === current, open, ownPassword })
  }
  return out
}

/** Whether work under the account in use would be cut short by a switch: transactions it sends in sequence. */
async function busy(): Promise<string | null> {
  const ids = (await readLocal<string[]>('batches')) ?? []
  for (const id of ids) if ((await batch.read(id))?.outcome === 'running') return 'the account in use is sending transactions one after another: wait until they land'
  return null
}

/** Makes account `id` the one in use. Refused while the one in use sends in sequence, or a request waits (`waiting`). */
export async function switchTo(id: string, waiting: boolean): Promise<void> {
  const all = await list()
  if (!all.some((a) => a.id === id)) throw new Error(`${signer.name} has no such account.`)
  if (id === (await inUse())) return
  if (waiting) throw new Error('A page has a request waiting for an answer: answer it first.')
  const why = await busy()
  if (why) throw new Error(why.charAt(0).toUpperCase() + why.slice(1) + '.')
  await use(id)
}

/** A new account, with no vault yet, made the one in use: Ark shows it the onboarding. */
export async function add(waiting: boolean): Promise<void> {
  const all = await list()
  const id = crypto.randomUUID()
  const taken = new Set(all.map((a) => a.name))
  let n = all.length + 1
  while (taken.has(`Account ${n}`)) n += 1
  await browser.storage.local.set({ accounts: [...all, { id, name: `Account ${n}` }] })
  await switchTo(id, waiting)
}

export async function rename(id: string, name: string): Promise<void> {
  const trimmed = name.trim().slice(0, 40)
  if (!trimmed) throw new Error('An account has a name.')
  const all = await list()
  if (!all.some((a) => a.id === id)) throw new Error(`${signer.name} has no such account.`)
  await browser.storage.local.set({ accounts: all.map((a) => (a.id === id ? { ...a, name: trimmed } : a)) })
}

/**
 * Forgets account `id` and everything kept under it: its sealed keystore, its history, its relay chain's records and
 * its shielded notes. What its vault holds stays on the chain, and only its backup opens it again. The last account
 * is not removed; the one in use moves to another first.
 */
export async function remove(id: string, waiting: boolean): Promise<void> {
  const all = await list()
  if (!all.some((a) => a.id === id)) throw new Error(`${signer.name} has no such account.`)
  if (all.length === 1) throw new Error(`${signer.name} keeps one account at least.`)
  if (id === (await inUse())) await switchTo(all.find((a) => a.id !== id)!.id, waiting)
  const mine = (key: string): boolean =>
    id === MAIN ? !key.startsWith('acct:') && !['accounts', 'current', 'settings', 'permissions', 'keyring', 'keyring-key'].includes(key) : key.startsWith(`acct:${id}:`)
  for (const area of [browser.storage.local, browser.storage.session]) {
    const kept = Object.keys((await area.get(null)) ?? {})
    const gone = kept.filter(mine)
    if (gone.length) await area.remove(gone)
  }
  await browser.storage.local.set({ accounts: all.filter((a) => a.id !== id) })
}
