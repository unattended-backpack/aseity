// The keystore, as the pages use it: secrets made, sealed under a password, and
// opened. Argon2id runs here, in the page the password is typed into, and never
// in the background: its 256 MiB stay in this page's memory, which the browser
// frees when the page closes. The background keeps only the derived key, to
// seal the keystore again when it changes (a rotation adds a key), and the
// secrets, in session storage.

import { core } from './core'
import { fromHex, toHex } from './hex'
import { randomBytes } from './random'
import type { Secrets, Seeded } from './types'
import { secretsOf } from './derive'
import { it, its, signer } from './name'

/** The secrets opened, and what seals them again without the password. */
export interface Opened {
  secrets: Secrets
  /** The derived 256-bit key, hex. */
  key: string
  /** The keystore's header: Argon2id's cost and salt. */
  header: string
  sealed: string
  /** Ark's seed, when Ark is made with this keystore: its first account is the seed's account 0. */
  seed?: string
}

const encode = (secrets: Secrets): Uint8Array => new TextEncoder().encode(JSON.stringify(secrets))

/** The keystore's version: 2, the keys of leanSPHINCS at 160 bits. */
const KEYSTORE_VERSION = 2

/** Checks what a keystore holds: Ark's secrets, each of the right size. */
export function readSecrets(plaintext: Uint8Array): Secrets {
  const value = JSON.parse(new TextDecoder().decode(plaintext)) as Partial<Secrets>
  const hex32 = (s: unknown): boolean => typeof s === 'string' && /^0x[0-9a-f]{64}$/.test(s)
  // Version 1 is a keystore of the 143-bit leanSPHINCS. Its keys give other public keys under 160 bits, so other
  // vaults: it is refused, never opened as a vault it does not hold.
  if ((value.version as number | undefined) === 1) {
    throw new Error(`this keystore is for the 143-bit leanSPHINCS, which ${it()} no longer signs with: its vault cannot be opened here`)
  }
  if (
    value.version !== KEYSTORE_VERSION ||
    typeof value.account !== 'string' ||
    !/^0x[0-9a-fA-F]{40}$/.test(value.account) ||
    !Array.isArray(value.keys) ||
    value.keys.length === 0 ||
    !value.keys.every(hex32) ||
    !hex32(value.relaySeed)
  ) {
    throw new Error(`the keystore opened, but does not hold ${its()} vault`)
  }
  return value as Secrets
}

/** Ark made: a new seed, and its account 0 (a leanSPHINCS key and a relay seed from it), sealed under the password. */
export async function create(password: string): Promise<Opened> {
  const ark = await core()
  const seed = toHex(randomBytes(32))
  const secrets = await secretsOf(seed, 0)
  const header = ark.keystoreNewHeader(randomBytes(16))
  const key = ark.keystoreDerive(new TextEncoder().encode(password), header)
  const sealed = ark.keystoreSeal(key, header, randomBytes(24), encode(secrets))
  return { secrets, key: toHex(key), header, sealed, seed }
}

/** Checks what a backup holds: a seed, and the accounts made from it. */
export function readSeeded(plaintext: Uint8Array): Seeded {
  const value = JSON.parse(new TextDecoder().decode(plaintext)) as Omit<Partial<Seeded>, 'version'> & { version?: number }
  if (value.version === 1 || value.version === 2) {
    throw new Error(`this backup is of one account, from before ${its()} accounts all came from one seed: it cannot be restored here`)
  }
  const ok =
    value.version === 3 &&
    typeof value.seed === 'string' &&
    /^0x[0-9a-f]{64}$/.test(value.seed) &&
    Array.isArray(value.accounts) &&
    value.accounts.every((a) => Number.isInteger(a?.index) && a.index >= 0 && Number.isInteger(a?.keys) && a.keys >= 1 && a.keys <= 1024)
  if (!ok) throw new Error(`the backup opened, but does not hold ${its()} seed`)
  return value as Seeded
}

/** Opens a backup with its password: the seed and the accounts it holds, and the key that opened it. */
export async function openBackup(sealed: string, password: string): Promise<{ seeded: Seeded; key: string; header: string }> {
  const ark = await core()
  let plaintext: Uint8Array
  let key: Uint8Array
  let header: string
  try {
    header = ark.keystoreHeader(sealed)
    key = ark.keystoreDerive(new TextEncoder().encode(password), header)
    plaintext = ark.keystoreOpen(key, sealed)
  } catch (error) {
    const text = error instanceof Error ? error.message : String(error)
    throw new Error(text.replace('an Ark keystore', !signer.name ? 'a backup' : `${/^[AEIOU]/i.test(signer.name) ? 'an' : 'a'} ${signer.name} backup`))
  }
  return { seeded: readSeeded(plaintext), key: toHex(key), header }
}

/** Seals a backup under the key already derived. */
export async function sealSeeded(seeded: Seeded, key: string, header: string): Promise<string> {
  const ark = await core()
  return ark.keystoreSeal(fromHex(key), header, randomBytes(24), new TextEncoder().encode(JSON.stringify(seeded)))
}

/** Opens a keystore with its password. */
export async function open(sealed: string, password: string): Promise<Opened> {
  const ark = await core()
  try {
    const header = ark.keystoreHeader(sealed)
    const key = ark.keystoreDerive(new TextEncoder().encode(password), header)
    const secrets = readSecrets(ark.keystoreOpen(key, sealed))
    return { secrets, key: toHex(key), header, sealed }
  } catch (error) {
    // The core names the format Ark's; the holder knows it by the signer's name.
    const text = error instanceof Error ? error.message : String(error)
    throw new Error(text.replace('an Ark keystore', !signer.name ? 'a backup' : `${/^[AEIOU]/i.test(signer.name) ? 'an' : 'a'} ${signer.name} backup`))
  }
}

/** Seals changed secrets again, under the key already derived: no password, and no Argon2id. */
export async function reseal(secrets: Secrets, key: string, header: string): Promise<string> {
  const ark = await core()
  return ark.keystoreSeal(fromHex(key), header, randomBytes(24), encode(secrets))
}
