import { browser } from '#imports'
import { ask } from './ask'
import type { Pages } from './app'

// Which website the holder is looking at, for Ark's views beside it (the side panel, the popup). It needs no
// permission of the browser's: the tabs' events carry no address, and the page's own port says which site it is.

/**
 * Follows the active tab of this window, or, in Ark's own window opened for a page, of that page's window (`for`):
 * `changed` is told its website, or null for none, now and as it changes.
 */
export function pages(): Pages {
  const opener = Number(new URLSearchParams(location.search).get('for') ?? NaN)
  const windowId = Number.isInteger(opener) ? Promise.resolve(opener) : browser.windows.getCurrent().then((w) => w.id!)
  let asked = 0
  return {
    windowId,
    follow(changed) {
      const look = async (loading = false) => {
        const mine = ++asked
        const origin = await ask({ type: 'ark:page', windowId: await windowId }).catch(() => null)
        // A page still loading may not have said who it is: asked again when it has loaded.
        if (mine === asked && (origin || !loading)) changed(origin)
      }
      browser.tabs.onActivated.addListener((info) => void windowId.then((id) => (info.windowId === id ? look() : undefined)))
      browser.tabs.onUpdated.addListener((_id, info, tab) => {
        if (info.status) void windowId.then((id) => (tab.active && tab.windowId === id ? look(info.status === 'loading') : undefined))
      })
      void look()
    },
  }
}
