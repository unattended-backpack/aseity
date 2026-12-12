import { browser } from '#imports'
import '../popup/main'

// Ark in the browser's side panel: the popup's views, in a pane that stays open
// while the holder works in the page, until the toolbar button closes it. On
// Chrome the background toggles the panel, and knows which windows hold one by
// this port, which comes back when the service worker restarts.

if (import.meta.env.MANIFEST_VERSION === 3) {
  const chromeApi = (globalThis as { chrome?: typeof chrome }).chrome!
  const tell = async () => {
    const { id } = await chromeApi.windows.getCurrent()
    const port = browser.runtime.connect({ name: 'ark-panel' })
    port.postMessage({ windowId: id })
    port.onDisconnect.addListener(() => setTimeout(() => void tell(), 200))
  }
  void tell()
}
