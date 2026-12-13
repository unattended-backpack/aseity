import { defineConfig } from 'wxt'

// Ark's build, for Chrome (MV3, a service worker) and Firefox (MV2, a persistent
// background page, as Paraclete). The worker loads the Rust core, which
// wasm-pack compiles to WebAssembly; Vite packages the .wasm through its ?url
// asset import, and the extension pages' policy grants 'wasm-unsafe-eval' so
// that it may be compiled. No code is ever fetched from anywhere else.
//
// The client's prover (public/prover, from `make prover` in pcs) proves shielded
// transactions. On Chrome it runs in an offscreen document, which the manifest's
// cross-origin isolation lets share memory with its workers, so it proves on every
// core; Firefox cannot isolate an extension's pages, and proves on one thread in
// the background page. `unlimitedStorage`: a shielded wallet keeps each payment it
// made, its proof with it, until a settlement takes it in.
export default defineConfig({
  srcDir: 'src',
  zip: {
    artifactTemplate: 'ark-{{version}}-{{browser}}.zip',
    sourcesTemplate: 'ark-{{version}}-sources.zip',
  },
  // The toolbar button opens and closes Ark's side panel (background.ts), which
  // stays open while the holder works in the page; a popup closes whenever it
  // loses focus. The popup page is still built, and still serves the tests.
  hooks: {
    'build:manifestGenerated': (_wxt, manifest) => {
      delete (manifest.action as { default_popup?: string } | undefined)?.default_popup
      delete (manifest.browser_action as { default_popup?: string } | undefined)?.default_popup
    },
  },
  manifest: ({ browser }) => ({
    name: 'Ark',
    description: 'The wallet of a post-quantum smart account, signed with leanSPHINCS.',
    permissions: ['storage', 'alarms', 'unlimitedStorage', ...(browser === 'firefox' ? [] : ['offscreen'])],
    // Firefox's MV2 bridge injects the provider into the page from this file.
    ...(browser === 'firefox' ? { web_accessible_resources: ['inpage.js'] } : {}),
    content_security_policy: {
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
    },
    ...(browser === 'firefox'
      ? {}
      : {
          cross_origin_embedder_policy: { value: 'require-corp' },
          cross_origin_opener_policy: { value: 'same-origin' },
        }),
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
