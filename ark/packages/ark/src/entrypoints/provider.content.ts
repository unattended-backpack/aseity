import { defineContentScript } from '#imports'
import { installProvider } from '../lib/inpage'

// Chrome: the provider in the page's own world, before the page's first script.
// Firefox's MV2 has no such world; there the bridge injects inpage.js instead.
export default defineContentScript({
  matches: ['http://*/*', 'https://*/*'],
  runAt: 'document_start',
  world: 'MAIN',
  include: ['chrome'],
  main() {
    installProvider()
  },
})
