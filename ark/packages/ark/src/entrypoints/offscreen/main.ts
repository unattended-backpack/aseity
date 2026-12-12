import { browser } from '#imports'

// Chrome's offscreen document: the client's prover, on workers, for the background
// (background/shielded.ts), which cannot start workers. It answers the background
// alone, and while it proves it keeps the service worker, whose idle limit a long
// proof outlasts.

interface Prover {
  call(name: string, input?: Uint8Array): Promise<Uint8Array>
}

let prover: Promise<Prover> | null = null

function started(): Promise<Prover> {
  prover ??= (async () => {
    const url = (path: string) => browser.runtime.getURL(`/prover/${path}` as '/')
    const loader = (await import(/* @vite-ignore */ url('prover.js'))) as {
      startProver(options: { threaded: string; plain: string }): Promise<Prover>
    }
    return loader.startProver({ threaded: url('prover-threaded.wasm'), plain: url('prover-plain.wasm') })
  })()
  prover.catch(() => (prover = null))
  return prover
}

browser.runtime.onMessage.addListener(
  (message: { ark?: string; name?: unknown; input?: unknown } | undefined, sender, sendResponse: (answer: unknown) => void) => {
    if (message?.ark !== 'prove' || sender.id !== browser.runtime.id || sender.tab) return false
    if (typeof message.name !== 'string' || typeof message.input !== 'string') return false
    const keep = setInterval(() => void browser.runtime.sendMessage({ type: 'ark:ping' }).catch(() => undefined), 20_000)
    const { name, input } = message
    void (async () => {
      try {
        const out = await (await started()).call(name, new TextEncoder().encode(input))
        sendResponse({ ok: true, value: new TextDecoder().decode(out) })
      } catch (error) {
        sendResponse({ ok: false, error: error instanceof Error ? error.message : String(error) })
      } finally {
        clearInterval(keep)
      }
    })()
    return true
  },
)
