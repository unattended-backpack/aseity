// @ts-check
// The build's paths, made relative. Astro writes /_astro/…, which is found only at the root of a domain; this site is
// for anywhere, such as a folder of one (https://gateway/ipfs/<cid>/).
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative as between } from 'node:path';
import { fileURLToPath } from 'node:url';

/** @type {import('astro').AstroIntegration} */
export const relative = {
  name: 'relative-paths',
  hooks: {
    'astro:build:done': ({ dir }) => {
      const root = fileURLToPath(dir);
      for (const name of readdirSync(root, { recursive: true, encoding: 'utf8' })) {
        if (!/\.(html|js|css)$/.test(name)) continue;
        const path = join(root, name);
        const text = readFileSync(path, 'utf8');
        // Each path is found from the file it is in.
        const assets = `./${between(dirname(path), join(root, '_astro'))}/`.replace('.//', './');
        const out = text.replace(/(?<=["'`(])\/_astro\//g, assets);
        if (/(?:src|href|-url)="\/|["'`(]\/_astro/.test(out)) throw new Error(`${name} has a path found only at the root of a domain`);
        if (out !== text) writeFileSync(path, out);
      }
    },
  },
};
