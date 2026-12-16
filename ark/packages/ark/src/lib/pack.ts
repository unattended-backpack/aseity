// How the vault's calls go out as transactions: packed, as many to a transaction as fit the most bytes a
// transaction takes on the chain (Ark's `ark.pack`), each measured as the vault sends it.
import type { Call } from './types'

/** A leanSPHINCS signature's bytes (`wallet/core/src/account.rs`, `SIGNATURE_LENGTH`). */
const SIGNATURE_BYTES = 6772
/** A transaction's envelope (nonce, fees, gas, to, value, chain, signature) at most, and room for the first send's
 *  path, a UserOp that creates the vault. */
const ENVELOPE_BYTES = 256
const FIRST_SEND_BYTES = 2048
/** The most calls one transaction of a packing sends. */
const PACK_CALLS = 16

const padded = (n: number) => Math.ceil(n / 32) * 32
/** The bytes of the vault's transaction that sends `calls`: `executeSigned(calls ++ [the relay's next address funded],
 *  head, signature)`, ABI-encoded, in its envelope, with room for the first send's path. */
export function sendBytes(calls: Call[]): number {
  const tuples = [...calls.map((c) => (c.data.length - 2) / 2), 0].reduce((sum, len) => sum + 32 + 4 * 32 + padded(len), 0)
  return ENVELOPE_BYTES + FIRST_SEND_BYTES + 4 + 3 * 32 + 32 + tuples + 32 + padded(SIGNATURE_BYTES)
}

/**
 * Calls packed into transactions in order (Ark's `ark.pack` capability): as many to a transaction as fit `most`, the most
 * bytes a transaction takes on the chain, as the vault sends them. How many calls each sends. A call too long for one
 * transaction alone goes alone, and the node says so.
 */
export function packOf(calls: Call[], most: number): number[] {
  const groups: number[] = []
  let at = 0
  while (at < calls.length) {
    let n = 1
    while (at + n < calls.length && n < PACK_CALLS && sendBytes(calls.slice(at, at + n + 1)) <= most) n += 1
    groups.push(n)
    at += n
  }
  return groups
}
