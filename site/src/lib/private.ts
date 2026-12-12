// Private messages through the vault. One is two entries of a machine's run: a commitment, posted through the vault
// with wei (its first stream empty, its second the 32-byte commitment `c`), and the reveal that opens it, handed to an
// operator and taken straight after it. Settled together, the commitment's wei goes as the kind says; a commitment
// no reveal opened is settled alone, and its wei is paid back to its poster as an exit.
import { number } from './format.ts';
import type { Entry, Hex } from './types';

/** What part of a private message an entry is, if it is one. */
export type Part =
  /** A commitment the reveal after it opens: `reveal` is that reveal's place in the run. */
  | { role: 'commitment'; state: 'opened'; reveal: number }
  /** A commitment with no reveal yet, which one may still open. */
  | { role: 'commitment'; state: 'waiting' }
  /** A commitment settled alone: no reveal opened it, and its wei went back to its poster. */
  | { role: 'commitment'; state: 'unopened' }
  /** A reveal: `opens` is the place in the run of the commitment it opens, and `c` that commitment, if known. */
  | { role: 'reveal'; opens: number | null; c: Hex | null };

/** An entry with the lengths of its streams, under whichever names its app gives them. */
type Sized = Entry & { first_len?: number; second_len?: number; program_len?: number; input_len?: number };

const lengths = (e: Sized): [number | undefined, number | undefined] => [e.first_len ?? e.program_len, e.second_len ?? e.input_len];

/** Whether an entry has the shape of a private commitment: queued, its first stream empty and its second 32 bytes. */
export function committing(e: Sized): boolean {
  const [first, second] = lengths(e);
  return e.source === 'queued' && first === 0 && second === 32;
}

/** A 32-byte word in hex, or null. */
export const word = (text: string): Hex | null => {
  const t = text.trim();
  return /^0x[0-9a-fA-F]{64}$/.test(t) ? t.toLowerCase() : null;
};

/**
 * The private parts of one machine's run, by place in it. The replica says which commitment is opened (`opened`) and
 * which commitment a reveal opens (`reveals`); where it does not, a reveal opens the commitment just before it, which
 * is the one place an operator takes it.
 */
export function partsOf(run: Sized[]): Map<number, Part> {
  const parts = new Map<number, Part>();
  const at = new Map(run.map((e) => [e.index, e]));
  for (const e of run) {
    if (e.source === 'reveal') {
      const before = at.get(e.index - 1);
      const opens = before && (before.opened ?? committing(before)) ? before.index : null;
      parts.set(e.index, { role: 'reveal', opens, c: e.reveals ?? null });
    } else if (e.opened === true || committing(e)) {
      const after = at.get(e.index + 1);
      if (e.opened || after?.source === 'reveal') parts.set(e.index, { role: 'commitment', state: 'opened', reveal: e.index + 1 });
      else parts.set(e.index, { role: 'commitment', state: e.settled ? 'unopened' : 'waiting' });
    }
  }
  return parts;
}

/** A private part, as the table's message column says it: run places are numbered as the table numbers them. */
export function asked(part: Part): string {
  if (part.role === 'reveal') return part.opens === null ? 'a reveal' : 'the reveal of #' + part.opens;
  if (part.state === 'opened') return 'a private commitment, opened by #' + part.reveal;
  if (part.state === 'unopened') return 'a private commitment, unopened';
  return 'a private commitment, waiting for its reveal';
}

/** What came of a commitment: its reveal decides, or its wei was paid back. Null for a reveal, whose own result is the app's. */
export function came(part: Part, exit: number | null = null, value: string | null = null): string | null {
  if (part.role === 'reveal') return null;
  if (part.state === 'opened') return 'its wei goes with the reveal after it';
  if (part.state === 'unopened') {
    if (value === '0') return 'held no wei: nothing to pay back';
    return 'its ' + (value ? number(value) + ' ' : '') + 'wei paid back to its poster' + (exit === null ? '' : ', exit ' + exit);
  }
  return 'nothing yet: a reveal taken before a settlement does opens it';
}

/**
 * The `first` and `node` of what `hubsettle private` prints, pasted whole (its other fields are let be), or the two
 * given bare, first then node, apart by spaces, commas or lines.
 */
export function cliReveal(text: string): { first: Hex; node: Hex } {
  const hex = (v: unknown): v is Hex => typeof v === 'string' && /^0x([0-9a-fA-F]{2})*$/.test(v);
  let given: { first?: unknown; node?: unknown };
  try {
    given = JSON.parse(text) ?? {};
  } catch {
    const [first, node, ...more] = text.trim().split(/[\s,]+/);
    given = more.length ? {} : { first, node };
  }
  const { first, node } = given;
  if (!hex(first) || !hex(node) || node === '0x') throw new Error('the reveal is a first stream and a node, each 0x and hex, as hubsettle private prints them');
  return { first, node };
}

/** The private part a message of the table is, if it is one: survey.ts sets it on every message. */
export const partOf = (e: Entry): Part | null => (e as { part?: Part | null }).part ?? null;
