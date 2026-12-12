// Firefox's harness, from Paraclete's. Playwright cannot load or drive a
// Firefox extension's background page (Playwright issue #2874), so the
// extension is installed, and its background page evaluated in, over Firefox's
// remote debugging protocol (RDP).
import { firefox, expect } from '@playwright/test'
import net from 'node:net'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { asJson, type Background } from './background'

const here = dirname(fileURLToPath(import.meta.url))
export const firefoxBuild = resolve(here, '../../../packages/ark/.output/firefox-mv2')
const ADDON_ID = 'ark@sigil.box'

// Minimal Firefox RDP client. Framing is <byteLength>:<json>; every packet has a
// `from` actor. Packets with a `type` are async notifications; the rest are the
// reply to the oldest pending request for that actor.
class Rdp {
  private sock: net.Socket
  private buf = Buffer.alloc(0)
  private pending = new Map<string, ((pkt: any) => void)[]>()
  private events: { predicate: (p: any) => boolean; resolve: (p: any) => void }[] = []
  private listeners: ((p: any) => void)[] = []
  ready: Promise<any>

  constructor(port: number) {
    this.sock = net.connect(port, '127.0.0.1')
    this.sock.on('data', (d) => this.onData(d))
    // Register the initial-packet waiter now, before any data can arrive.
    this.ready = this.waitEvent((p) => p.from === 'root' && p.applicationType)
  }

  waitConnect(): Promise<void> {
    return new Promise((res, rej) => {
      this.sock.once('connect', () => res())
      this.sock.once('error', rej)
    })
  }

  private onData(d: Buffer): void {
    this.buf = Buffer.concat([this.buf, d])
    for (;;) {
      const c = this.buf.indexOf(0x3a)
      if (c < 0) break
      const len = Number(this.buf.slice(0, c).toString())
      if (!Number.isFinite(len) || this.buf.length < c + 1 + len) break
      const pkt = JSON.parse(this.buf.slice(c + 1, c + 1 + len).toString())
      this.buf = this.buf.slice(c + 1 + len)
      this.dispatch(pkt)
    }
  }

  private dispatch(pkt: any): void {
    for (let i = 0; i < this.events.length; i += 1) {
      if (this.events[i].predicate(pkt)) {
        this.events.splice(i, 1)[0].resolve(pkt)
        return
      }
    }
    if (pkt.type) {
      for (const cb of this.listeners) cb(pkt)
      return
    }
    const q = this.pending.get(pkt.from)
    if (q && q.length) q.shift()!(pkt)
  }

  request(actor: string, payload: Record<string, unknown>): Promise<any> {
    return new Promise((resolve) => {
      if (!this.pending.has(actor)) this.pending.set(actor, [])
      this.pending.get(actor)!.push(resolve)
      const msg = JSON.stringify({ to: actor, ...payload })
      this.sock.write(`${Buffer.byteLength(msg)}:${msg}`)
    })
  }

  waitEvent(predicate: (p: any) => boolean): Promise<any> {
    return new Promise((resolve) => this.events.push({ predicate, resolve }))
  }

  onNotify(cb: (p: any) => void): void {
    this.listeners.push(cb)
  }

  // evaluateJSAsync replies with {resultID}, then an evaluationResult notification.
  async evaluate(consoleActor: string, text: string): Promise<any> {
    const result = this.waitEvent((p) => p.from === consoleActor && p.type === 'evaluationResult')
    await this.request(consoleActor, { type: 'evaluateJSAsync', text })
    return result
  }

  close(): void {
    this.sock.destroy()
  }
}

async function connectRdp(port: number): Promise<Rdp> {
  for (let i = 0; i < 60; i += 1) {
    const rdp = new Rdp(port)
    try {
      await rdp.waitConnect()
      await rdp.ready
      return rdp
    } catch {
      rdp.close()
      await new Promise((r) => setTimeout(r, 500))
    }
  }
  throw new Error('Firefox RDP never became available')
}

/** Playwright's Firefox with Ark installed, and its background page. */
export async function launchFirefox(): Promise<Background> {
  // A per-launch RDP port avoids collisions with any lingering Firefox.
  const port = 6100 + Math.floor(Math.random() * 400)
  const profile = mkdtempSync(join(tmpdir(), 'ark-ff-'))
  const context = await firefox.launchPersistentContext(profile, {
    headless: false,
    executablePath: firefox.executablePath(),
    args: [`-start-debugger-server=${port}`],
    firefoxUserPrefs: {
      'devtools.debugger.remote-enabled': true,
      'devtools.debugger.prompt-connection': false,
      'devtools.chrome.enabled': true,
      'xpinstall.signatures.required': false,
    },
  })

  const rdp = await connectRdp(port)
  const root = await rdp.request('root', { type: 'getRoot' })
  await rdp.request(root.addonsActor, {
    type: 'installTemporaryAddon',
    addonPath: firefoxBuild,
  })

  // Find the extension's webExtension descriptor.
  let descriptor: string | undefined
  await expect
    .poll(
      async () => {
        const list = await rdp.request('root', { type: 'listAddons' })
        descriptor = (list.addons ?? []).find((a: any) => a.id === ADDON_ID)?.actor
        return Boolean(descriptor)
      },
      { timeout: 15_000, interval: 500 },
    )
    .toBe(true)

  // Watch the descriptor's frame targets and pick the moz-extension background
  // page (webextension-fallback.html is a devtools placeholder with a different
  // global, so it must be skipped).
  const watcher = (await rdp.request(descriptor!, { type: 'getWatcher' })).actor
  const targets: any[] = []
  rdp.onNotify((p) => {
    if (p.type === 'target-available-form' && p.target) targets.push(p.target)
  })
  await rdp.request(watcher, { type: 'watchTargets', targetType: 'frame' })

  let consoleActor: string | undefined
  await expect
    .poll(
      async () => {
        consoleActor = targets.find((t) =>
          String(t.url ?? '').startsWith('moz-extension'),
        )?.consoleActor
        return Boolean(consoleActor)
      },
      { timeout: 15_000, interval: 500 },
    )
    .toBe(true)

  // A long string comes back as a handle with its first part; the rest is
  // read from the handle's actor.
  const whole = async (result: any): Promise<string> => {
    if (typeof result === 'string') return result
    if (result?.type !== 'longString') return ''
    const rest = await rdp.request(result.actor, {
      type: 'substring',
      start: 0,
      end: result.length,
    })
    return rest.substring as string
  }

  return {
    browser: 'firefox',
    // The debugger hands back a promise unawaited, so the answer is parked in
    // a global under a fresh name, and read back once it is there.
    async run<T>(expression: string) {
      const slot = `__ark${Date.now()}${Math.floor(Math.random() * 1e9)}`
      await rdp.evaluate(
        consoleActor!,
        `${asJson(expression)}.then((v) => { globalThis.${slot} = { v } }, ` +
          `(e) => { globalThis.${slot} = { e: String(e) } }); 0`,
      )
      for (let i = 0; i < 600; i += 1) {
        const r = await rdp.evaluate(
          consoleActor!,
          `globalThis.${slot} === undefined ? '' : JSON.stringify(globalThis.${slot})`,
        )
        const text = await whole(r.result)
        if (text !== '') {
          await rdp.evaluate(consoleActor!, `delete globalThis.${slot}; 0`)
          const answer = JSON.parse(text) as { v?: string; e?: string }
          if (answer.e !== undefined) throw new Error(`the background threw: ${answer.e}`)
          return JSON.parse(answer.v!) as T
        }
        await new Promise((done) => setTimeout(done, 100))
      }
      throw new Error(`the background did not answer: ${expression}`)
    },
    async close() {
      rdp.close()
      await context.close()
    },
  }
}
