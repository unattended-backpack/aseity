// Requests to a node, paced to its rate and asked again when it says to slow down. Public nodes refuse a burst: the
// relay chain's settling and a send read the node in quick runs, and a refusal there would fail the holder's send.

import { isSocket, socketPost } from '../lib/socket-rpc'

/** Requests a second to one node, as the page asks a node it suggests: public nodes refuse more. */
export const NODE_RATE = 10
/** Waits, in seconds, before asking again a node that refused for the rate: about half a minute in all. */
export const RATE_WAITS = [1, 2, 4, 8, 15]

/** When the next request to each node may go. */
const nextAt = new Map<string, number>()

/** A node on this machine: a development chain, which no rate binds. */
export function local(url: string): boolean {
  try {
    return ['127.0.0.1', 'localhost', '[::1]'].includes(new URL(url).hostname)
  } catch {
    return false
  }
}

/**
 * Holds a request until its node's turn: requests to one node are spaced to its rate, in the order they came. A node
 * on this machine is not paced, unless it has refused for the rate.
 */
async function paced(url: string): Promise<void> {
  const now = Date.now()
  if (local(url) && (nextAt.get(url) ?? 0) <= now) return
  const at = Math.max(now, nextAt.get(url) ?? 0)
  nextAt.set(url, at + 1000 / NODE_RATE)
  if (at > now) await new Promise((done) => setTimeout(done, at - now))
}

/** Whether a node's answer refuses for the rate: HTTP 429, or a JSON-RPC error that says so. */
export function rateRefused(status: number, text: string): boolean {
  if (status === 429) return true
  try {
    const error = (JSON.parse(text) as { error?: { code?: number; message?: string } }).error
    if (!error) return false
    // Only a refusal for the rate: a gas limit exceeded, or a reverted call, is the answer itself.
    return error.code === -32005 || error.code === -32029 || /rate[ -]?limit|too many requests|throttl/i.test(error.message ?? '')
  } catch {
    return false
  }
}

/**
 * Posts a JSON-RPC request to `url`, in the node's turn, and answers its HTTP status and body. A refusal for the
 * rate is waited out and asked again (the node's Retry-After, or the next of `RATE_WAITS`), and every request to
 * that node waits with it; past the last wait, the refusal is the answer. `before` runs ahead of each attempt.
 */
export async function postPaced(url: string, body: string, timeoutMs: number, before: () => Promise<void> = async () => {}, waits: number[] = RATE_WAITS): Promise<[number, string]> {
  for (let attempt = 0; ; attempt++) {
    await before()
    await paced(url)
    // A node that never answers would hold whatever waits on it for good: it is given up on.
    let status: number
    let text: string
    let retryAfter: number
    try {
      if (isSocket(url)) {
        // A socket has no HTTP status: a refusal for the rate is in the JSON-RPC error, which `rateRefused` reads.
        text = await socketPost(url, body, timeoutMs)
        status = 200
        retryAfter = 0
      } else {
        const response = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body, signal: AbortSignal.timeout(timeoutMs) })
        status = response.status
        text = await response.text()
        retryAfter = Number(response.headers.get('retry-after'))
      }
    } catch (error) {
      if (isSocket(url)) throw error instanceof Error ? error : new Error('a failed connection')
      throw new Error(error instanceof DOMException && error.name === 'TimeoutError' ? `no answer within ${timeoutMs / 1000} seconds` : 'a failed connection')
    }
    const wait = waits[attempt]
    if (wait === undefined || !rateRefused(status, text)) return [status, text]
    const seconds = retryAfter > 0 && retryAfter <= 60 ? retryAfter : wait
    nextAt.set(url, Math.max(nextAt.get(url) ?? 0, Date.now() + seconds * 1000))
  }
}
