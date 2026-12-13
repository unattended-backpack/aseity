import { browser } from '#imports'

// The windows whose side panel shows Ark, by the panels' own ports (entrypoints/
// sidepanel): the toolbar button closes a panel that is open, and a page's
// request is shown in the panel of the page's window, in place of an approval
// window.

type Port = ReturnType<typeof browser.runtime.connect>

const panels = new Map<number, Port>()

export const panelOpen = (windowId: number): boolean => panels.has(windowId)

/** The port of the panel in window `windowId`, if one shows Ark there. */
export const panelIn = (windowId: number): Port | undefined => panels.get(windowId)

/** Takes a panel's port: its first message names its window. */
export function panelOpened(port: Port): void {
  let windowId: number | undefined
  port.onMessage.addListener((message: { windowId?: unknown }) => {
    if (typeof message?.windowId === 'number') panels.set((windowId = message.windowId), port)
  })
  port.onDisconnect.addListener(() => {
    if (windowId !== undefined && panels.get(windowId) === port) panels.delete(windowId)
  })
}
