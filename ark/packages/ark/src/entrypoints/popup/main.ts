import '../../styles/ark.css'
import { mount } from '../../lib/app'
import { pages } from '../../lib/pages'

// The popup: Ark's views (lib/app.ts), as the side panel and an embedded wallet's drawer show them.

// Opened as its own window for a page (`ark_open`, or a vault to make), it fills the window as the side panel fills
// its own, rather than keeping the toolbar popup's fixed size.
if (new URLSearchParams(location.search).has('window')) document.body.className = 'panel'

const ui = mount(document.querySelector('main')!, { pages: pages() })
export const { takeOver, answered, answeringNow } = ui
