import type { Call } from '../lib/types'
import { readLocal, writeLocal } from './storage'
import * as vault from './vault'

// Calls a page asked for under EIP-5792 with `atomicRequired: false`, which no single transaction could hold (a
// settlement's proof alone is more gas than a block): sent one after another, each once the one before it lands,
// on the holder's one approval. A page may ask them packed (Ark's `ark.pack` capability): each group is then one
// transaction of the vault's, its calls in order, as a batch's upload is: its proof's parts, its entries, its post. Ark stops at the first that fails, on the chain or before it, so that what follows
// a failure costs nothing. The batch is kept in local storage as it goes, so that a restarted background goes on
// where it was. Locked, it waits: nothing is sent, and the node is not asked, until the holder unlocks.

export interface Batch {
  chainId: number
  origin: string
  calls: Call[]
  /** How many calls each transaction sends, in order; absent, one each. */
  groups?: number[]
  /** The transaction of each group that is settled, in order: landed, or the one that reverted. */
  hashes: string[]
  /** The transaction of the next call, sent and not yet settled. */
  waiting?: string
  /** When the next call was handed to the vault, in Unix seconds, until its transaction is known. */
  sending?: number
  outcome: 'running' | 'done' | 'failed'
  /** Whether the failure was a transaction that reverted on the chain. */
  reverted?: boolean
  error?: string
}

const key = (id: string): string => `batch:${id}`
const LIST = 'batches'
const LOOK_MS = 2_000

/** The batches being driven in this background now. */
const driving = new Set<string>()

export const read = (id: string): Promise<Batch | undefined> => readLocal<Batch>(key(id))

/** Keeps a batch, as approved, and drives it. */
export async function start(id: string, chainId: number, origin: string, calls: Call[], groups?: number[]): Promise<void> {
  await writeLocal(key(id), { chainId, origin, calls, ...(groups ? { groups } : {}), hashes: [], outcome: 'running' } satisfies Batch)
  await writeLocal(LIST, [...((await readLocal<string[]>(LIST)) ?? []), id])
  void drive(id)
}

/** Drives every batch still running: after the background restarts, or once the holder unlocks. */
export async function resume(): Promise<void> {
  const ids = (await readLocal<string[]>(LIST)) ?? []
  const running: string[] = []
  for (const id of ids) if ((await read(id))?.outcome === 'running') running.push(id)
  if (running.length !== ids.length) await writeLocal(LIST, running)
  for (const id of running) void drive(id)
}

const sleep = (ms: number) => new Promise<void>((done) => setTimeout(done, ms))

/** Each transaction's calls, in order. */
export function transactions(b: Batch): Call[][] {
  const sizes = b.groups ?? b.calls.map(() => 1)
  let at = 0
  return sizes.map((n) => b.calls.slice(at, (at += n)))
}
const message = (error: unknown): string => (error instanceof Error ? error.message : String(error))

/** Sends a batch's calls in turn until each has landed, one has failed, or Ark is locked. */
export async function drive(id: string): Promise<void> {
  if (driving.has(id)) return
  driving.add(id)
  try {
    let b = await read(id)
    const save = (next: Batch) => writeLocal(key(id), (b = next))
    while (b?.outcome === 'running') {
      if (!(await vault.isUnlocked()) || (await vault.settings()).chainId !== b.chainId) return
      const all = transactions(b)
      const calls = all[b.hashes.length]!
      if (b.waiting) {
        await vault.refresh()
        const fate = await vault.fate(b.chainId, b.waiting)
        if (fate.status === 'pending') {
          await sleep(LOOK_MS)
          continue
        }
        if (fate.status === 'landed') {
          const hashes = [...b.hashes, fate.hash]
          await save({ ...b, hashes, waiting: undefined, outcome: hashes.length === all.length ? 'done' : 'running' })
        } else if (fate.status === 'reverted') {
          await save({ ...b, hashes: [...b.hashes, fate.hash], waiting: undefined, outcome: 'failed', reverted: true, error: `transaction ${b.hashes.length + 1} reverted` })
        } else {
          await save({ ...b, waiting: undefined, outcome: 'failed', error: `transaction ${b.hashes.length + 1} was replaced, and none of its signings landed` })
        }
        continue
      }
      if (b.sending !== undefined) {
        // The background stopped while the vault was sending: the history says whether it went out.
        await vault.refresh()
        const hash = await vault.sentFor(b.chainId, b.origin, calls, b.sending)
        await save({ ...b, sending: undefined, ...(hash ? { waiting: hash } : {}) })
        continue
      }
      await save({ ...b, sending: Math.floor(Date.now() / 1000) - 1 })
      let sent: Awaited<ReturnType<typeof vault.send>>
      try {
        sent = await vault.send(calls, b.origin)
      } catch (error) {
        // Locked while sending: the batch waits for the holder. Anything else ends it here.
        if (!(await vault.isUnlocked())) return void (await save({ ...b, sending: undefined }))
        await save({ ...b, sending: undefined, outcome: 'failed', error: `transaction ${b.hashes.length + 1}: ${message(error)}` })
        continue
      }
      if (!sent.hash) {
        // The relay chain's head is being funded first: the call goes once that lands.
        await save({ ...b, sending: undefined })
        await sleep(LOOK_MS)
        continue
      }
      await save({ ...b, sending: undefined, waiting: sent.hash })
    }
  } finally {
    driving.delete(id)
  }
}

/** EIP-5792's status of a batch: 100 while it goes on, 200 once all landed, 400, 500 or 600 once it stopped. */
export async function status(id: string, b: Batch): Promise<unknown> {
  void drive(id)
  const landed = b.hashes.length - (b.reverted ? 1 : 0)
  const code = b.outcome === 'running' ? 100 : b.outcome === 'done' ? 200 : landed > 0 ? 600 : b.reverted ? 500 : 400
  const receipts: unknown[] = []
  try {
    for (const hash of b.hashes) {
      const r = (await vault.passthrough('eth_getTransactionReceipt', [hash])) as Record<string, unknown> | null
      if (r) receipts.push({ logs: r.logs, status: r.status, blockHash: r.blockHash, blockNumber: r.blockNumber, gasUsed: r.gasUsed, transactionHash: r.transactionHash })
    }
  } catch {
    // Locked: the node is not asked, and the receipts wait.
  }
  return { version: '2.0.0', id, chainId: '0x' + b.chainId.toString(16), atomic: false, status: code, receipts, ...(b.error ? { error: b.error } : {}) }
}
