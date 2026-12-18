// Where the background keeps things. Local storage holds what survives the
// browser: the sealed keystore, the settings, each chain's pending record and
// history. Session storage holds the unlocked secrets: Chrome keeps it in memory
// only, through a service worker's restarts, and both browsers clear it when
// they close. No content script can read either: Chrome's session storage is
// for trusted contexts by default, and Ark's content script never asks.
//
// Ark holds several accounts, each a vault of its own: every key is kept under
// the account in use when it is read or written, but the few every account
// shares (`GLOBAL`). The first account, `main`, keeps its keys unprefixed, as
// Ark kept its one vault's before it held more; another's are under
// `acct:<id>:`.

import { browser } from '#imports'

/** The account Ark's one vault was before it held several: its keys stay where they were. */
export const MAIN = 'main'
/**
 * What every account shares: the list of accounts, the one in use, the chain and its nodes, the sites connected,
 * and Ark's one password: its keystores' header (`keyring`, Argon2id's cost and salt, not secret) and, unlocked,
 * the key it derives (`keyring-key`, in session storage), which opens every account's keystore; and Ark's seed, which
 * gives every account: sealed under that password (`seed`), opened while Ark is (`seed-open`, in session storage), and
 * whether its backup was saved (`backed-up`).
 */
export const SHARED = new Set(['accounts', 'current', 'settings', 'permissions', 'keyring', 'keyring-key', 'seed', 'seed-open', 'backed-up'])
const GLOBAL = SHARED

/** The account in use, once read. */
let scope: string | undefined

/** The key `key` of account `id`, as kept. */
export const keyOf = (key: string, id: string): string => (GLOBAL.has(key) || id === MAIN ? key : `acct:${id}:${key}`)

/** The account in use. */
export async function inUse(): Promise<string> {
  scope ??= ((await browser.storage.local.get('current')).current as string | undefined) ?? MAIN
  return scope
}

/** Makes account `id` the one in use, for every read and write from here on. */
export async function use(id: string): Promise<void> {
  await browser.storage.local.set({ current: id })
  scope = id
}

/** Forgets which account is in use: the next read asks storage (after another context changed it). */
export function forgetScope(): void {
  scope = undefined
}

export async function readLocal<T>(key: string): Promise<T | undefined> {
  const kept = keyOf(key, await inUse())
  return (await browser.storage.local.get(kept))[kept] as T | undefined
}

export async function writeLocal(key: string, value: unknown): Promise<void> {
  const kept = keyOf(key, await inUse())
  if (value === undefined || value === null) await browser.storage.local.remove(kept)
  else await browser.storage.local.set({ [kept]: value })
}

export async function readSession<T>(key: string): Promise<T | undefined> {
  const kept = keyOf(key, await inUse())
  return (await browser.storage.session.get(kept))[kept] as T | undefined
}

export async function writeSession(key: string, value: unknown): Promise<void> {
  const kept = keyOf(key, await inUse())
  if (value === undefined || value === null) await browser.storage.session.remove(kept)
  else await browser.storage.session.set({ [kept]: value })
}

/** Account `id`'s key `key`, whichever account is in use. */
export async function readLocalOf<T>(id: string, key: string): Promise<T | undefined> {
  const kept = keyOf(key, id)
  return (await browser.storage.local.get(kept))[kept] as T | undefined
}

/** Account `id`'s session key `key`, whichever account is in use. */
export async function readSessionOf<T>(id: string, key: string): Promise<T | undefined> {
  const kept = keyOf(key, id)
  return (await browser.storage.session.get(kept))[kept] as T | undefined
}

/** Writes account `id`'s session key `key`, whichever account is in use. */
export async function writeSessionOf(id: string, key: string, value: unknown): Promise<void> {
  await browser.storage.session.set({ [keyOf(key, id)]: value })
}

/** Clears account `id`'s session key `key`, whichever account is in use. */
export async function clearSessionOf(id: string, key: string): Promise<void> {
  await browser.storage.session.remove(keyOf(key, id))
}
