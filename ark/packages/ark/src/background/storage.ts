// Where the background keeps things. Local storage holds what survives the
// browser: the sealed keystore, the settings, each chain's pending record and
// history. Session storage holds the unlocked secrets: Chrome keeps it in memory
// only, through a service worker's restarts, and both browsers clear it when
// they close. No content script can read either: Chrome's session storage is
// for trusted contexts by default, and Ark's content script never asks.

import { browser } from '#imports'

export async function readLocal<T>(key: string): Promise<T | undefined> {
  return (await browser.storage.local.get(key))[key] as T | undefined
}

export async function writeLocal(key: string, value: unknown): Promise<void> {
  if (value === undefined || value === null) await browser.storage.local.remove(key)
  else await browser.storage.local.set({ [key]: value })
}

export async function readSession<T>(key: string): Promise<T | undefined> {
  return (await browser.storage.session.get(key))[key] as T | undefined
}

export async function writeSession(key: string, value: unknown): Promise<void> {
  if (value === undefined || value === null) await browser.storage.session.remove(key)
  else await browser.storage.session.set({ [key]: value })
}
