// What the standard reads a message as, from its bytes alone: its head, the first sixteen bytes, may carry one of the
// standard's tags ("pcs/priv", "pcs/cncl", as aseity::tagged reads them). Any machine's message can be read so, the
// page running its program or not; what the machine then did is its program's to say.
import { plural } from '../../lib/format.ts';

/** A tag cell: the tag's bytes, zero-padded to sixteen, as hex. */
const cell = (tag: string) => [...new TextEncoder().encode(tag)].map((b) => b.toString(16).padStart(2, '0')).join('').padEnd(32, '0');
const PRIVATE = cell('pcs/priv');
const CANCEL = cell('pcs/cncl');
/** The length of a tagged message the standard acts on: the head, then one word. */
const TAGGED = 48;

export interface Reading {
  /** In a table's message column. */
  short: string;
  /** Opened. */
  long: string;
}

/** The standard's reading of a message given as 0x hex, or null for one it leaves to the machine. */
export function standardReading(message: string): Reading | null {
  const hex = message.slice(2).toLowerCase();
  const size = hex.length / 2;
  if (!size) return null;
  const head = hex.slice(0, 32).padEnd(32, '0');
  const tag = head === PRIVATE ? 'pcs/priv' : head === CANCEL ? 'pcs/cncl' : null;
  if (!tag) return null;
  if (size !== TAGGED) {
    return {
      short: 'tagged ' + tag + ', ' + plural(size, 'byte') + ': paid back',
      long: 'Its head is the standard\'s tag "' + tag + '", but it is ' + plural(size, 'byte') + ', not ' + TAGGED + ': under the standard it does nothing, and the Ether sent with it is paid back to its poster as an exit.',
    };
  }
  const word = '0x' + hex.slice(32);
  if (tag === 'pcs/priv') {
    return {
      short: 'a private commitment',
      long: 'A private commitment to ' + word + ': under the standard, the Ether sent with it waits in the machine\'s escrow until a reveal claims it or its poster cancels it.',
    };
  }
  const entry = BigInt(word);
  return {
    short: 'a cancel of escrow entry ' + entry,
    long: 'A cancel of escrow entry ' + entry + ': under the standard, if that entry is its poster\'s and still waiting, its Ether is paid back to its poster as an exit.',
  };
}
