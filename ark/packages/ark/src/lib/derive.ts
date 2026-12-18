// Ark's accounts, all from one seed: account n's leanSPHINCS keys (its first, then one for each rotation) and its relay
// seed are derived from Ark's seed with HKDF-SHA256, each under a label of its own. The same seed gives the same
// account n, its same keys and its same relay chain, every time: the seed alone restores every account.

import { core } from './core'
import { fromHex, toHex } from './hex'
import type { Secrets } from './types'

/** HKDF's salt: Ark's, so that these keys are no other program's. */
const SALT = new TextEncoder().encode('ark accounts v1')

async function hkdf(seed: string, label: string): Promise<string> {
  const material = await crypto.subtle.importKey('raw', fromHex(seed) as BufferSource, 'HKDF', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: SALT, info: new TextEncoder().encode(label) }, material, 256)
  return toHex(new Uint8Array(bits))
}

/** Account `index`'s key `k`: its first is key 0, a rotation's the next. */
export const keyOf = (seed: string, index: number, k: number): Promise<string> => hkdf(seed, `account ${index} key ${k}`)

/** Account `index`'s relay seed. */
export const relaySeedOf = (seed: string, index: number): Promise<string> => hkdf(seed, `account ${index} relay`)

/** Account `index`'s secrets, with its first `keys` keys. */
export async function secretsOf(seed: string, index: number, keys = 1): Promise<Secrets> {
  const ark = await core()
  const all = await Promise.all(Array.from({ length: Math.max(1, keys) }, (_, k) => keyOf(seed, index, k)))
  return { version: 2, account: ark.accountAddress(ark.publicKey(fromHex(all[0]!))), keys: all, relaySeed: await relaySeedOf(seed, index) }
}
