/// <reference types="chrome" />
import { browser, defineBackground } from '#imports'
import { core } from '../lib/core'
import { NO_CHAIN } from '../lib/chains'
import { fromHex, toHex } from '../lib/hex'
import { create as createKeystore, open as openKeystore } from '../lib/keystore'
import type { Answers, Choice, Request } from '../lib/messages'
import { answer } from '../background/handler'
import { readLocal } from '../background/storage'
import { panelOpen, panelOpened } from '../background/panel'
import * as batch from '../background/batch'
import * as provider from '../background/provider'
import * as vault from '../background/vault'

// The background: a service worker on Chrome, a persistent page on Firefox. It
// alone holds the unlocked keys and runs the relay chain; the extension's pages
// ask it (lib/messages.ts), and a web page's requests reach it only through the
// provider's own path.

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
      await vault.create(await openKeystore(sealed, password), true)
      return { ok: true, value: await vault.state() }
    } catch (error) {
      return { ok: false, error: vault.message(error) }
    }
  },
  async unlock(password: string) {
    try {
      const kept = await readLocal<{ sealed: string }>('vault')
      if (!kept) throw new Error('There is no vault here yet.')
      const { sealed: _, ...opened } = await openKeystore(kept.sealed, password)
      await vault.unlock(opened)
      return { ok: true, value: resumed(await vault.state()) }
    } catch (error) {
      return { ok: false, error: vault.message(error) }
    }
  },
  /** The requests waiting for the holder, and the holder's answer to one, as the approval window gives it. */
  approvals: () => provider.pendingApprovals(),
  async decide(id: string, approve: boolean, choice?: Choice) {
    await provider.decide(id, approve, choice)
    return true
  },
  /** A page's request, as from `origin`, answered by the provider: kept, to be awaited while the test answers. */
  request(origin: string, method: string, params: unknown) {
    return provider.request(origin, method, params)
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
      if (panelOpen(windowId)) void side.close!({ windowId }).catch(() => undefined)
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

/** Once unlocked, calls a page asked to be sent one after another go on. */
const resumed = <T>(state: T): T => {
  void batch.resume()
  return state
}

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
    // A node given is its chain; with none, Ark is disconnected from every chain (EIP-1193's 4900).
    vault.events.chainChanged = (chainId) =>
      chainId === NO_CHAIN
        ? provider.broadcast('disconnect', { code: 4900, message: vault.noChain().message })
        : provider.broadcast('chainChanged', '0x' + chainId.toString(16))
    // Locked, Ark shows connected pages no account; unlocked, the account in use again.
    vault.events.lockChanged = () =>
      void vault.state().then((s) => provider.accountsChanged(s.account && s.stage === 'unlocked' ? s.account : null))

    browser.alarms.onAlarm.addListener((alarm) => {
      // Each account's idle lock (`ark-lock:<id>`; `ark-lock` before Ark held several accounts).
      if (alarm.name === 'ark-lock') void vault.lockAccount('main')
      if (alarm.name.startsWith('ark-lock:')) void vault.lockAccount(alarm.name.slice('ark-lock:'.length))
      if (alarm.name === 'ark-poll') void vault.refresh().then(() => batch.resume())
    })
    // A look at what was sent, each minute, so that the history and the badge keep up while no page is open.
    void browser.alarms.create('ark-poll', { periodInMinutes: 1 })
    // Calls a page asked to be sent one after another go on where they were.
    void batch.resume()
  },
})
