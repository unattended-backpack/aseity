import '../../styles/ark.css'
import { mount } from '../../lib/app'
import { pages } from '../../lib/pages'

// The popup: Ark's views (lib/app.ts), as the side panel and an embedded wallet's drawer show them.

const ui = mount(document.querySelector('main')!, { pages: pages() })
export const { takeOver, answered, answeringNow } = ui
