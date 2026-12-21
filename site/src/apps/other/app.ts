// A machine whose app the page does not run: what the hub itself knows of it, and its messages as bytes.
import { plural, text } from '../../lib/format.ts';
import type { RawEntry } from '../../lib/survey';
import type { App } from '../app';
import { standardReading } from './standard.ts';

export const other: App<RawEntry> = {
  name: 'Unknown',
  about: 'a type of machine this page does not run',
  unit: (n) => plural(n, 'step'),
  end: () => Infinity,
  asks: (e) => standardReading(e.message)?.short ?? (text(e.message).slice(0, 200) || 'nothing'),
  did: () => 'unknown',
};
