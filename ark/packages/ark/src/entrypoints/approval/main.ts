import '../../styles/ark.css'
import { ask } from '../../lib/ask'
import { showApproval } from '../../lib/approval-view'
import { apply } from '../../lib/theme'

// The approval window: one page's request and the holder's answer
// (lib/approval-view.ts), when no side panel shows Ark in the page's window.
// Closing the window declines.

apply()
void showApproval(document.getElementById('app')!, new URLSearchParams(location.search).get('id') ?? '', () => window.close())

// Chrome stops an idle service worker after thirty seconds, and with it the
// request this window answers: a word to it every twenty keeps it while the
// holder reads.
setInterval(() => void ask({ type: 'ark:ping' }).catch(() => undefined), 20_000)
