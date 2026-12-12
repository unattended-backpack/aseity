/// <reference types="chrome" />
import { browser, defineBackground } from '#imports'
import { core } from '../lib/core'
import { fromHex, toHex } from '../lib/hex'
import { create as createKeystore, open as openKeystore } from '../lib/keystore'
import type { Answer, Answers, CoreStatus, Request } from '../lib/messages'
import * as provider from '../background/provider'
import * as vault from '../background/vault'

// The background: a service worker on Chrome, a persistent page on Firefox. It
// alone holds the unlocked keys and runs the relay chain; the extension's pages
// ask it (lib/messages.ts), and a web page's requests reach it only through the
// provider's own path.

/** Signs a fixed message under a fixed secret, to show the core works and how fast. */
async function coreStatus(): Promise<CoreStatus> {
  try {
    const ark = await core()
    const secret = new Uint8Array(32).fill(5)
    const message = new Uint8Array(36).fill(7)
    const start = performance.now()
    const signature = ark.sign(secret, message)
    const signMs = Math.round(performance.now() - start)
    if (!ark.verify(ark.publicKey(secret), message, signature)) {
      return { ready: false, error: 'a signature of the core does not verify' }
    }
    return { ready: true, signMs }
  } catch (error) {
    return { ready: false, error: String(error) }
  }
}

/** Answers a request of the extension's own pages. */
async function handle(request: Request): Promise<unknown> {
  switch (request.type) {
    case 'ark:status':
      return coreStatus()
    case 'ark:state':
      return vault.state()
    case 'ark:create':
      return vault.create(request.opened, request.imported === true)
    case 'ark:ping':
      return true
    case 'ark:unlock':
      return vault.unlock(request.opened)
    case 'ark:lock':
      return vault.lock()
    case 'ark:refresh':
      return vault.refresh()
    case 'ark:preview':
      return { lines: await vault.preview(request.calls) }
    case 'ark:send': {
      const sent = await vault.send(request.calls)
      return { ...sent.state, ...(sent.notice ? { notice: sent.notice } : {}) }
    }
    case 'ark:fees':
      return vault.fees(request.hash)
    case 'ark:resign':
      return vault.resign(request.hash, request.fee)
    case 'ark:rotate-preview':
      return { lines: await vault.rotatePreview() }
    case 'ark:rotate':
      return vault.rotate()
    case 'ark:settings':
      return vault.saveSettings(request.settings)
    case 'ark:node':
      return vault.useNode(request.url)
    case 'ark:export':
      return vault.exportBackup()
    case 'ark:approval':
      provider.decide(request.id, request.approve)
      return null
    case 'ark:pending-approval': {
      const approval = provider.approvalById(request.id)
      if (!approval) throw new Error('That request was answered, or its page closed.')
      return approval
    }
    case 'ark:revoke':
      await provider.revoke(request.origin)
      return vault.state()
    default:
      throw new Error('an unknown request')
  }
}

async function answer(request: Request): Promise<Answer<unknown>> {
  try {
    return { ok: true, value: await handle(request) }
  } catch (error) {
    return { ok: false, error: vault.message(error) }
  }
}

/** Whether a message comes from one of the extension's own pages: not a content script, which runs in a web page. */
function ownPage(sender: { id?: string; url?: string; tab?: unknown }): boolean {
  return sender.id === browser.runtime.id && !!sender.url?.startsWith(browser.runtime.getURL('/'))
}

/**
 * The end-to-end tests' hooks: the pages' requests, and the pages' keystore
 * work, run here. Reachable only from the background's own scope, as a test
 * harness or the browser's developer tools reach it; no page and no other
 * extension can call them.
 */
const testHooks = {
  async selfTest(secret: string, message: string) {
    const ark = await core()
    const key = fromHex(secret)
    return { publicKey: toHex(ark.publicKey(key)), signature: toHex(ark.sign(key, fromHex(message))) }
  },
  handle: answer,
  async create(password: string) {
    return answer({ type: 'ark:create', opened: await createKeystore(password) })
  },
  async import(sealed: string, password: string) {
    try {
      return { ok: true, value: await vault.create(await openKeystore(sealed, password), true) }
    } catch (error) {
      return { ok: false, error: vault.message(error) }
    }
  },
  async unlock(password: string) {
    try {
      const kept = (await browser.storage.local.get('vault')).vault as { sealed: string } | undefined
      if (!kept) throw new Error('There is no vault here yet.')
      const { sealed: _, ...opened } = await openKeystore(kept.sealed, password)
      return { ok: true, value: await vault.unlock(opened) }
    } catch (error) {
      return { ok: false, error: vault.message(error) }
    }
  },
  /** The requests waiting for the holder, and the holder's answer to one, as the approval window gives it. */
  approvals: () => provider.pendingApprovals(),
  decide(id: string, approve: boolean) {
    provider.decide(id, approve)
    return true
  },
  async reset() {
    await browser.storage.local.clear()
    await browser.storage.session.clear()
    return true
  },
}

// ---------------------------------------------------------------------------
// The side panel: the toolbar button opens and closes it
// ---------------------------------------------------------------------------

/** The windows whose side panel shows Ark, by the panels' own ports. */
const panels = new Set<number>()

function panelOpened(port: ReturnType<typeof browser.runtime.connect>): void {
  let windowId: number | undefined
  port.onMessage.addListener((message: { windowId?: unknown }) => {
    if (typeof message?.windowId === 'number') panels.add((windowId = message.windowId))
  })
  port.onDisconnect.addListener(() => windowId !== undefined && panels.delete(windowId))
}

/**
 * The toolbar button toggles the panel in its window. Each call is made in the
 * click's own turn, as both browsers require of what opens a panel. A Chrome
 * without `sidePanel.close` opens the panel on a click and leaves closing it to
 * the panel's own button.
 */
function togglePanel(): void {
  if (import.meta.env.MANIFEST_VERSION === 3) {
    const side = (globalThis as { chrome?: typeof chrome }).chrome!.sidePanel as typeof chrome.sidePanel & {
      close?: (options: { windowId: number }) => Promise<void>
    }
    if (typeof side.close !== 'function') {
      void side.setPanelBehavior({ openPanelOnActionClick: true })
      return
    }
    browser.action.onClicked.addListener((tab) => {
      const windowId = tab.windowId
      if (panels.has(windowId)) void side.close!({ windowId }).catch(() => panels.delete(windowId))
      else void side.open({ windowId })
    })
  } else {
    const firefox = browser as unknown as {
      browserAction: { onClicked: { addListener(f: () => void): void } }
      sidebarAction: { toggle(): Promise<void> }
    }
    firefox.browserAction.onClicked.addListener(() => void firefox.sidebarAction.toggle())
  }
}

export type TestHooks = typeof testHooks
export type { Answers }

export default defineBackground({
  persistent: true,
  main() {
    ;(globalThis as { arkTest?: TestHooks }).arkTest = testHooks
    ;(globalThis as { arkSelfTest?: TestHooks['selfTest'] }).arkSelfTest = testHooks.selfTest

    // sendResponse and `true`, not a returned promise, which Chrome does not
    // take as the answer.
    browser.runtime.onMessage.addListener(
      (message: Request | undefined, sender, sendResponse: (answer: unknown) => void) => {
        if (!ownPage(sender) || typeof message?.type !== 'string' || !message.type.startsWith('ark:')) return false
        void answer(message).then(sendResponse)
        return true
      },
    )

    // A web page's provider requests, on their own port: never the pages' messages above. The side panel's own
    // port says which window holds it.
    browser.runtime.onConnect.addListener((port) => {
      if (port.name === 'ark-provider') provider.connect(port)
      if (port.name === 'ark-panel' && ownPage(port.sender ?? {})) panelOpened(port)
    })
    togglePanel()
    vault.events.chainChanged = (chainId) => provider.broadcast('chainChanged', '0x' + chainId.toString(16))

    browser.alarms.onAlarm.addListener((alarm) => {
      if (alarm.name === 'ark-lock') void vault.lock()
      if (alarm.name === 'ark-poll') void vault.refresh()
    })
    // A look at what was sent, each minute, so that the history and the badge keep up while no page is open.
    void browser.alarms.create('ark-poll', { periodInMinutes: 1 })
  },
})
