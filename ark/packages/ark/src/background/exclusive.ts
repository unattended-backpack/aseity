// One wallet operation at a time. The core's pending record is read and written
// across awaits, and two operations at once could each send at the same nonce:
// every operation that reads or changes the relay chain waits its turn here.

let queue: Promise<unknown> = Promise.resolve()

export function exclusive<T>(work: () => Promise<T>): Promise<T> {
  const next = queue.then(work, work)
  queue = next.catch(() => undefined)
  return next
}
