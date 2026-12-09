// @ts-check
import { defineConfig } from 'astro/config';
import svelte from '@astrojs/svelte';
import { relative } from './relative.mjs';

// The operator behind `npm run dev`, if HUB_URL names one: the page posts and settles through it as it would if the
// operator served it. Without one the page has no config.json, and says so.
const hub = process.env.HUB_URL;
const proxy = hub ? Object.fromEntries(['/config.json', '/api'].map((path) => [path, { target: hub, changeOrigin: true }])) : {};

export default defineConfig({
  devToolbar: { enabled: false },
  prefetch: false,
  build: { inlineStylesheets: 'always' },
  integrations: [svelte(), relative],
  server: { host: '127.0.0.1', port: 18561 },
  vite: {
    // A preload's path cannot be made relative as the rest are (relative.mjs), and there is nothing to preload.
    build: { modulePreload: false },
    // The WebAssembly module is in ../web/pkg.
    server: { fs: { allow: ['..'] }, proxy, strictPort: true },
  },
});
