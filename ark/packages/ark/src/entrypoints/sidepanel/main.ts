import { browser } from '#imports'
import { ask } from '../../lib/ask'
import { answered, answeringNow, takeOver } from '../popup/main'

// Ark in the browser's side panel: the popup's views, in a pane that stays open
// while the holder works in the page, until the toolbar button closes it. Its
// port tells the background which window holds it, so that the button closes it
// and a page's request in this window is shown here, in place of an approval
// window. The port comes back when Chrome's service worker restarts.

const connect = async (): Promise<void> => {
  const { id } = await browser.windows.getCurrent()
  const port = browser.runtime.connect({ name: 'ark-panel' })
  port.postMessage({ windowId: id })
  port.onMessage.addListener((message: { ark?: string; id?: unknown }) => {
    if (typeof message?.id !== 'string') return
    if (message.ark === 'approval') takeOver(message.id)
    if (message.ark === 'answered') answered(message.id)
  })
  port.onDisconnect.addListener(() => setTimeout(() => void connect(), 200))
}
void connect()

// Chrome stops an idle service worker after thirty seconds, and with it the
// request this panel shows: a word to it every twenty keeps it while the holder
// reads.
setInterval(() => answeringNow() && void ask({ type: 'ark:ping' }).catch(() => undefined), 20_000)
