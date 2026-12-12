// The provider a web page sees: EIP-1193, announced by EIP-6963, and set as
// `window.ethereum` only where no other wallet set one. It runs in the page's
// own world and holds nothing: every request is posted to Ark's content script
// (bridge.content.ts), which carries it to the background with the page's
// origin, which the browser, not the page, vouches for.

/** Ark's icon for EIP-6963: Bone White ark on Sigil Red. */
const ICON =
  'data:image/svg+xml;base64,' +
  btoa(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" fill="#ed1c24"/>' +
      '<path d="M5 18h22l-3 6H8z" fill="#faebd2"/><path d="M10 12h12v6H10z" fill="#faebd2"/><path d="M14 8h4v4h-4z" fill="#faebd2"/></svg>',
  )

interface RequestArguments {
  method: string
  params?: unknown[] | Record<string, unknown>
}

class ProviderRpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
    readonly data?: unknown,
  ) {
    super(message)
  }
}

export function installProvider(): void {
  const host = window as unknown as { __arkProvider?: unknown; ethereum?: unknown }
  if (host.__arkProvider) return
  let next = 1
  const waiting = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>()
  const listeners = new Map<string, Set<(...args: unknown[]) => void>>()

  const emit = (event: string, value: unknown): void => {
    for (const listener of listeners.get(event) ?? []) {
      try {
        listener(value)
      } catch {
        // A page's listener does not stop the others.
      }
    }
  }

  window.addEventListener('message', (event: MessageEvent) => {
    if (event.source !== window || event.origin !== location.origin) return
    const data = event.data as { ark?: string; id?: number; result?: unknown; error?: { code: number; message: string; data?: unknown }; event?: string; value?: unknown }
    if (data?.ark === 'response' && typeof data.id === 'number') {
      const pending = waiting.get(data.id)
      if (!pending) return
      waiting.delete(data.id)
      if (data.error) pending.reject(new ProviderRpcError(data.error.code, data.error.message, data.error.data))
      else pending.resolve(data.result)
    } else if (data?.ark === 'event' && typeof data.event === 'string') {
      emit(data.event, data.value)
    }
  })

  const provider = Object.freeze({
    isArk: true,
    request({ method, params }: RequestArguments): Promise<unknown> {
      if (typeof method !== 'string' || method.length === 0 || method.length > 64) {
        return Promise.reject(new ProviderRpcError(-32602, 'a request names its method'))
      }
      const id = next++
      return new Promise((resolve, reject) => {
        waiting.set(id, { resolve, reject })
        window.postMessage({ ark: 'request', id, method, params }, location.origin)
      })
    },
    on(event: string, listener: (...args: unknown[]) => void) {
      if (!listeners.has(event)) listeners.set(event, new Set())
      listeners.get(event)!.add(listener)
      return provider
    },
    removeListener(event: string, listener: (...args: unknown[]) => void) {
      listeners.get(event)?.delete(listener)
      return provider
    },
  })

  host.__arkProvider = provider
  if (host.ethereum === undefined) {
    Object.defineProperty(window, 'ethereum', { value: provider, configurable: true, writable: false })
  }
  const info = Object.freeze({ uuid: crypto.randomUUID(), name: 'Ark', icon: ICON, rdns: 'box.sigil.ark' })
  const announce = (): void => {
    window.dispatchEvent(new CustomEvent('eip6963:announceProvider', { detail: Object.freeze({ info, provider }) }))
  }
  window.addEventListener('eip6963:requestProvider', announce)
  announce()
}
