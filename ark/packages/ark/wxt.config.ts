import { defineConfig } from 'wxt'

// Ark's build, for Chrome (MV3, a service worker) and Firefox (MV2, a persistent
// background page, as Paraclete). The worker loads the Rust core, which
// wasm-pack compiles to WebAssembly; Vite packages the .wasm through its ?url
// asset import, and the extension pages' policy grants 'wasm-unsafe-eval' so
// that it may be compiled. No code is ever fetched from anywhere else.
export default defineConfig({
  srcDir: 'src',
  zip: {
    artifactTemplate: 'ark-{{version}}-{{browser}}.zip',
    sourcesTemplate: 'ark-{{version}}-sources.zip',
  },
  manifest: ({ browser }) => ({
    name: 'Ark',
    description: 'The wallet of a post-quantum smart account, signed with leanSPHINCS.',
    permissions: ['storage', 'alarms'],
    // Firefox's MV2 bridge injects the provider into the page from this file.
    ...(browser === 'firefox' ? { web_accessible_resources: ['inpage.js'] } : {}),
    content_security_policy: {
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
    },
    ...(browser === 'firefox'
      ? {
          browser_specific_settings: {
            gecko: {
              id: 'ark@sigil.box',
              // Ark collects nothing; Firefox requires new add-ons to say so.
              data_collection_permissions: { required: ['none'] },
            },
          },
        }
      : {}),
  }),
})
