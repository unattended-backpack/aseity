import { browser, defineContentScript, injectScript } from '#imports'

// Carries a page's provider requests to the background and the answers back. It
// adds nothing of the page's to a request but the request: the background takes
// the page's origin from the browser's own account of this port, never from the
// message. A request too large is refused here: a shielded request may be larger,
// since it brings an operator's whole state, which the background bounds again.

const LIMIT = 1_000_000
const SHIELDED_LIMIT = 64_000_000
/** Calls sent one after another, such as a settlement's: up to sixty-four of 256 KiB each. */
const CALLS_LIMIT = 40_000_000

export default defineContentScript({
  matches: ['http://*/*', 'https://*/*'],
  runAt: 'document_start',
  async main() {
    if (import.meta.env.FIREFOX) await injectScript('/inpage.js')
    let port: ReturnType<typeof browser.runtime.connect> | undefined
    const reply = (message: object) => window.postMessage(message, location.origin)
    const connect = () => {
      port = browser.runtime.connect({ name: 'ark-provider' })
      port.onMessage.addListener((message: { ark?: string }) => {
        if (message?.ark === 'response' || message?.ark === 'event') reply(message)
      })
      port.onDisconnect.addListener(() => (port = undefined))
      return port
    }
    window.addEventListener('message', (event: MessageEvent) => {
      if (event.source !== window || event.origin !== location.origin) return
      const data = event.data as { ark?: string; id?: unknown; method?: unknown; params?: unknown }
      if (data?.ark !== 'request' || typeof data.id !== 'number' || typeof data.method !== 'string') return
      let size = 0
      try {
        size = JSON.stringify(data.params ?? null).length
      } catch {
        size = Infinity
      }
      if (size > (data.method.startsWith('pcs_shielded') ? SHIELDED_LIMIT : data.method === 'wallet_sendCalls' ? CALLS_LIMIT : LIMIT)) {
        reply({ ark: 'response', id: data.id, error: { code: -32602, message: 'the request is too large' } })
        return
      }
      ;(port ?? connect()).postMessage({ ark: 'request', id: data.id, method: data.method, params: data.params ?? [] })
    })
    // Asked by the background, which lost its ports when the browser stopped it: which page this is, its port says.
    browser.runtime.onMessage.addListener((message: { ark?: string } | undefined, _sender, sendResponse: (answer: unknown) => void) => {
      if (message?.ark !== 'connect') return false
      if (!port) connect()
      sendResponse(true)
      return false
    })
    // Connected at once, so that the page hears of a change of chain or account.
    connect()
  },
})
