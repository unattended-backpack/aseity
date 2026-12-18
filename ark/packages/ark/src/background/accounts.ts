// Ark's accounts: each a vault of its own, kept under its own keys (storage.ts), one in use at a time. The list is
// kept in the clear and holds nothing secret: names, and each vault's address once it has one. An account with no
// vault yet is one being made: Ark shows it the onboarding, as it showed Ark's first.

import { it, its } from '../lib/name'
import { browser } from '#imports'
import * as batch from './batch'
import { core } from '../lib/core'
import { inUse, MAIN, readLocal, readLocalOf, readSessionOf, SHARED, use } from './storage'

export interface Account {
  id: string
  /** The holder's name for it; none until given, when it goes by its vault's address. */
  name: string
  /** Its number in Ark's seed (lib/derive.ts): account n is the same account every time it is made from the seed. */
  index?: number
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
  const first = [{ id: MAIN, name: '' }]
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
  if (!all.some((a) => a.id === id)) throw new Error(`${it(true)} has no such account.`)
  if (id === (await inUse())) return
  if (waiting) throw new Error('A page has a request waiting for an answer: answer it first.')
  const why = await busy()
  if (why) throw new Error(why.charAt(0).toUpperCase() + why.slice(1) + '.')
  await use(id)
}

/** A new account, with no vault yet, made the one in use: its vault is made from the seed next (vault.createHere). */
export async function add(waiting: boolean): Promise<void> {
  const all = await list()
  const id = crypto.randomUUID()
  await browser.storage.local.set({ accounts: [...all, { id, name: '' }] })
  await switchTo(id, waiting)
}

/** The lowest number of the seed's no account here has: an account removed is the one made again. */
export async function nextIndex(): Promise<number> {
  const taken = new Set((await list()).map((a) => a.index).filter((n): n is number => n !== undefined))
  let n = 0
  while (taken.has(n)) n += 1
  return n
}

/** The seed's number of account `id`, if it came from the seed. */
export async function indexOf(id: string): Promise<number | undefined> {
  return (await list()).find((a) => a.id === id)?.index
}

/** Account `id` is the seed's account `index`. */
export async function setIndex(id: string, index: number): Promise<void> {
  const all = await list()
  await browser.storage.local.set({ accounts: all.map((a) => (a.id === id ? { ...a, index } : a)) })
}

/** The accounts, as restored from a backup: replacing the list. */
export async function setAll(all: Account[]): Promise<void> {
  await browser.storage.local.set({ accounts: all })
}

export async function rename(id: string, name: string): Promise<void> {
  // Given no name, it goes by its address again.
  const trimmed = name.trim().slice(0, 40)
  const all = await list()
  if (!all.some((a) => a.id === id)) throw new Error(`${it(true)} has no such account.`)
  await browser.storage.local.set({ accounts: all.map((a) => (a.id === id ? { ...a, name: trimmed } : a)) })
}

/**
 * Forgets account `id` and everything kept under it: its sealed keystore, its history, its relay chain's records and
 * its shielded notes. What its vault holds stays on the chain, and Ark's seed, from its backup, makes it again. The one
 * in use moves to another first. The last removed, Ark forgets everything but its settings: its seed, its password,
 * the sites connected. It is as new, and its backup restores it.
 */
export async function remove(id: string, waiting: boolean): Promise<void> {
  const all = await list()
  if (!all.some((a) => a.id === id)) throw new Error(`${it(true)} has no such account.`)
  if (all.length === 1) {
    if (waiting) throw new Error('A page has a request waiting for an answer: answer it first.')
    // The last account gone, Ark keeps its password and its seed, open as it was: Add Account makes the seed's first
    // account again, the same. Only what was the account's, and the pages connected to it, go.
    const kept = new Set(['settings', 'keyring', 'keyring-key', 'seed', 'seed-open', 'backed-up'])
    for (const area of [browser.storage.local, browser.storage.session]) {
      const gone = Object.keys((await area.get(null)) ?? {}).filter((key) => !kept.has(key))
      if (gone.length) await area.remove(gone)
    }
    await use(MAIN)
    return
  }
  if (id === (await inUse())) await switchTo(all.find((a) => a.id !== id)!.id, waiting)
  const mine = (key: string): boolean =>
    id === MAIN ? !key.startsWith('acct:') && !SHARED.has(key) : key.startsWith(`acct:${id}:`)
  for (const area of [browser.storage.local, browser.storage.session]) {
    const kept = Object.keys((await area.get(null)) ?? {})
    const gone = kept.filter(mine)
    if (gone.length) await area.remove(gone)
  }
  await browser.storage.local.set({ accounts: all.filter((a) => a.id !== id) })
}
