// JSON-RPC to a node over a WebSocket (ws:// or wss://), as handily as over HTTP: one socket per URL, opened on the
// first request and kept while it lives; a request, or a batch, is sent with ids of the socket's own and answered with
// the ids it was asked with. Ark's background and the pcs page both use it for an Ethereum RPC URL that is a socket.

export const isSocket = (url: string): boolean => /^wss?:\/\//i.test(url)

type Waiting = { resolve: (text: string) => void; reject: (error: Error) => void; ids: number[]; was: unknown[]; batch: boolean; got: Map<number, unknown> }

class Line {
  #socket: WebSocket
  #open: Promise<void>
  #next = 1
  #waiting = new Map<number, Waiting>()
  closed = false

  constructor(url: string) {
    this.#socket = new WebSocket(url)
    this.#open = new Promise((resolve, reject) => {
      this.#socket.addEventListener('open', () => resolve(), { once: true })
      this.#socket.addEventListener('error', () => reject(new Error('a failed connection')), { once: true })
    })
    this.#open.catch(() => undefined)
    this.#socket.addEventListener('message', (event) => this.#answer(String(event.data)))
    this.#socket.addEventListener('close', () => {
      this.closed = true
      const all = new Set(this.#waiting.values())
      this.#waiting.clear()
      for (const w of all) w.reject(new Error('a failed connection'))
    })
  }

  async send(body: string, timeoutMs: number): Promise<string> {
    const parsed = JSON.parse(body) as unknown
    const batch = Array.isArray(parsed)
    const requests = (batch ? parsed : [parsed]) as { id?: unknown }[]
    const ids = requests.map(() => this.#next++)
    const was = requests.map((r) => r.id)
    const sent = requests.map((r, i) => ({ ...r, id: ids[i] }))
    await withTimeout(this.#open, timeoutMs)
    return withTimeout(
      new Promise<string>((resolve, reject) => {
        const waiting: Waiting = { resolve, reject, ids, was, batch, got: new Map() }
        for (const id of ids) this.#waiting.set(id, waiting)
        this.#socket.send(JSON.stringify(batch ? sent : sent[0]))
      }),
      timeoutMs,
      () => ids.forEach((id) => this.#waiting.delete(id)),
    )
  }

  close(): void {
    this.#socket.close()
  }

  #answer(text: string): void {
    let parsed: unknown
    try {
      parsed = JSON.parse(text)
    } catch {
      return
    }
    for (const one of (Array.isArray(parsed) ? parsed : [parsed]) as { id?: unknown }[]) {
      const id = typeof one?.id === 'number' ? one.id : NaN
      const waiting = this.#waiting.get(id)
      if (!waiting) continue
      this.#waiting.delete(id)
      waiting.got.set(id, { ...one, id: waiting.was[waiting.ids.indexOf(id)] })
      if (waiting.got.size === waiting.ids.length) {
        const answers = waiting.ids.map((i) => waiting.got.get(i))
        waiting.resolve(JSON.stringify(waiting.batch ? answers : answers[0]))
      }
    }
  }
}

function withTimeout<T>(work: Promise<T>, ms: number, onTimeout: () => void = () => undefined): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      onTimeout()
      reject(new Error(`no answer within ${ms / 1000} seconds`))
    }, ms)
    work.then(
      (value) => (clearTimeout(timer), resolve(value)),
      (error: unknown) => (clearTimeout(timer), reject(error instanceof Error ? error : new Error(String(error)))),
    )
  })
}

const lines = new Map<string, Line>()

/** Sends a JSON-RPC request or batch (`body`, as text) to the socket at `url`, and answers the node's reply as text. */
export async function socketPost(url: string, body: string, timeoutMs = 30_000): Promise<string> {
  let line = lines.get(url)
  if (!line || line.closed) {
    line = new Line(url)
    lines.set(url, line)
  }
  try {
    return await line.send(body, timeoutMs)
  } catch (error) {
    // A socket that failed is dropped: the next request opens another.
    if (line.closed || /failed connection/.test(String(error))) {
      lines.delete(url)
      line.close()
    }
    throw error
  }
}
