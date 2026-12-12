import { defineUnlistedScript } from '#imports'
import { installProvider } from '../lib/inpage'

// Firefox: the provider, injected into the page by the bridge.
export default defineUnlistedScript({
  include: ['firefox'],
  main() {
    installProvider()
  },
})
