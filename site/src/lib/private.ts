// Private messages through the vault. A commitment is posted through the vault with wei (a message of the tag cell
// "pcs/priv" and the 32-byte commitment `c`): the standard holds the wei in its escrow, as an entry under `c`. On a machine
// whose kind has a reveal (shielded coins), the reveal is an entry of a later batch: it claims the entry, and the wei
// goes as the kind says. An entry no reveal claims waits until its poster cancels it, through the vault, by its index;
// the cancel pays the wei back as an exit.
import { etherExact, number } from './format.ts';
import type { Entry, Hex } from './types';

/** What part of a private message an entry is, if it is one. Places are the run's, as the table numbers them. */
export type Part =
  /** A commitment whose entry is open: a reveal may still claim it, or its poster cancel it. */
  | { role: 'commitment'; state: 'waiting'; entry: number }
  /** A commitment whose entry a reveal in the batch at `by` claimed. */
  | { role: 'commitment'; state: 'claimed'; entry: number; by: number | null }
  /** A commitment whose entry the cancel at `by` paid back. */
  | { role: 'commitment'; state: 'cancelled'; entry: number; by: number | null }
  /** A batch whose reveals claimed entries: `of` is the place of the commitment of the first it claimed. */
  | { role: 'reveal'; of: number | null }
  /** A cancel: `of` is the place of the commitment it paid back, or null for one that found no entry of its poster's. */
  | { role: 'cancel'; of: number | null };

/** A 32-byte word in hex, or null. */
export const word = (text: string): Hex | null => {
  const t = text.trim();
  return /^0x[0-9a-fA-F]{64}$/.test(t) ? t.toLowerCase() : null;
};

/** The private parts of one machine's run, by place in it: the replica says what each message did to the escrow. */
export function partsOf(run: Entry[]): Map<number, Part> {
  const parts = new Map<number, Part>();
  const put = new Map<number, number>();
  const ended = new Map<number, Entry>();
  for (const e of run) {
    if (e.escrow?.did === 'escrowed') put.set(e.escrow.index, e.index);
    if (e.escrow?.did === 'claimed') for (const index of e.escrow.indices ?? [e.escrow.index]) ended.set(index, e);
    if (e.escrow?.did === 'cancelled') ended.set(e.escrow.index, e);
  }
  for (const e of run) {
    const d = e.escrow;
    if (d?.did === 'claimed') {
      parts.set(e.index, { role: 'reveal', of: put.get(d.index) ?? null });
    } else if (d?.did === 'escrowed') {
      const end = ended.get(d.index);
      if (!end) parts.set(e.index, { role: 'commitment', state: 'waiting', entry: d.index });
      else parts.set(e.index, { role: 'commitment', state: end.escrow?.did === 'claimed' ? 'claimed' : 'cancelled', entry: d.index, by: end.index });
    } else if (d?.did === 'cancelled') {
      parts.set(e.index, { role: 'cancel', of: put.get(d.index) ?? null });
    } else if (d?.did === 'idle') {
      parts.set(e.index, { role: 'cancel', of: null });
    }
  }
  return parts;
}

/** A private part, as the table's message column says it. */
export function asked(part: Part): string {
  if (part.role === 'reveal') return part.of === null ? 'a batch of reveals' : 'a batch with the reveal of #' + part.of;
  if (part.role === 'cancel') return part.of === null ? 'a cancel' : 'the cancel of #' + part.of;
  if (part.state === 'claimed') return 'a private commitment, escrow entry ' + part.entry + ', claimed by #' + part.by;
  if (part.state === 'cancelled') return 'a private commitment, escrow entry ' + part.entry + ', cancelled by #' + part.by;
  return 'a private commitment, escrow entry ' + part.entry + ', waiting for its reveal';
}

/** What came of a commitment or a cancel. Null for a reveal, whose own result is the app's. */
export function came(part: Part, exit: number | null = null, value: string | null = null): string | null {
  if (part.role === 'reveal') return null;
  if (part.role === 'cancel') {
    if (part.of === null) return 'no open entry of its poster\'s at that index: nothing changed';
    return 'the Ether of #' + part.of + ' paid back to its poster' + (exit === null ? '' : ', exit ' + exit);
  }
  const wei = value ? etherExact(value) + ' ' : '';
  if (part.state === 'claimed') return 'its ' + wei + 'Ether went with the reveal #' + part.by;
  if (part.state === 'cancelled') return 'its ' + wei + 'Ether paid back by the cancel #' + part.by;
  return 'its ' + wei + 'Ether held in the escrow until a reveal claims it or its poster cancels';
}

/** The private part a message of the table is, if it is one: survey.ts sets it on every message. */
export const partOf = (e: Entry): Part | null => (e as { part?: Part | null }).part ?? null;
