// A machine whose app the page does not run: what the hub itself knows of it, and its messages as bytes.
import { number, plural, text } from '../../lib/format.ts';
import type { RawEntry } from '../../lib/survey';
import type { App } from '../app';

const size = (hex: string) => (hex.length - 2) / 2;

export const other: App<RawEntry> = {
  name: 'Unknown',
  about: 'a type of machine this page does not run',
  unit: (n) => plural(n, 'step'),
  end: () => Infinity,
  asks: (e) => (text(e.first).slice(0, 200) || 'nothing') + (size(e.second) ? ' and ' + plural(size(e.second), 'byte') : ''),
  did: () => 'not run here',
  columns: [
    { head: '#', kind: 'num', chars: 6, text: (e) => number(e.index) },
    { head: 'Status', kind: 'status' },
    { head: 'First part', kind: 'clip', text: (e) => text(e.first.slice(0, 402)), none: 'none' },
    { head: 'Second part', kind: 'clip', text: (e) => text(e.second.slice(0, 402)), none: 'none' },
    { head: 'Bytes', kind: 'num', chars: 8, text: (e) => number(size(e.first) + size(e.second)) },
    { head: 'Block', kind: 'num', chars: 10, text: (e) => number(e.at.block) },
  ],
};
