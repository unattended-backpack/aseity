// The Rust core, in WebAssembly, loaded once per background. The module is a
// file of the extension's own package (public/core_bg.wasm, copied there by
// `pnpm build:wasm`), fetched by its extension URL and from nowhere else. It is
// not inlined into the background's script: Firefox does not load it from a
// data: URL there.
import { browser } from '#imports'
import init, * as wasm from '../wasm/core.js'

let loading: Promise<typeof wasm> | undefined

export function core(): Promise<typeof wasm> {
  loading ??= init({ module_or_path: browser.runtime.getURL('/core_bg.wasm') }).then(() => wasm)
  return loading
}
