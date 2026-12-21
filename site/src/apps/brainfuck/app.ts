import { clipped, number, plural } from '../../lib/format.ts';
import type { Entry, Hex, Tip } from '../../lib/types';
import { asked, came, partOf } from '../../lib/private.ts';
import { REJECTED, wholeBatch, type App } from '../app.ts';

/**
 * A message posted to a Brainfuck machine, and what running it did: a program and its input, laid out in the one
 * message the machine reads. Bytes that are none, or a commitment's or a cancel's, run nothing: they have no program.
 */
export interface Program extends Entry {
  program?: Hex;
  program_len: number;
  input?: Hex;
  input_len: number;
  message?: Hex;
  message_len: number;
  output: Hex;
  output_len: number;
  end: string;
  /** The exit that paid back the wei it held, if it held any. */
  refund: number | null;
  start: number;
  steps: number;
}

export interface BrainfuckTip extends Tip {
  dp: number;
  /** The first cells that are not zero, by index, and how many there are in all. */
  cells: [number, number][];
  nonzero: number;
}

// A private commitment and a cancel run nothing, and each is said as what it is. A Brainfuck machine takes no reveal: a
// commitment waits for its cancel.
const code = (e: Program) => (e.program === undefined ? clipped(e.message ?? '0x', e.message_len) : e.program_len ? clipped(e.program, e.program_len) : 'an empty program');
const program = (e: Program) => {
  if (wholeBatch(e)) return REJECTED;
  const part = partOf(e);
  return part && part.role !== 'reveal' ? asked(part) : part ? asked(part) + ': ' + code(e) : code(e);
};
const ended = (e: Program) => {
  if (wholeBatch(e)) return '';
  const part = partOf(e);
  return part && part.role !== 'reveal' ? (came(part, e.refund, e.value ?? null) ?? e.end) : e.end;
};

function ran(e: Program) {
  return (partOf(e) && partOf(e)?.role !== 'reveal' ? ended(e) : [e.output_len ? clipped(e.output, e.output_len) : e.end === 'halted' ? 'no output' : '', e.end === 'halted' ? '' : e.end].filter(Boolean).join('; '));
}

export const brainfuck: App<Program> = {
  name: 'Brainfuck',
  about: 'each message is a program, run on the tape the last one left',
  unit: (n) => plural(n, 'micro-step'),
  end: (e) => e.start + e.steps,
  asks: (e) => (wholeBatch(e) ? REJECTED : partOf(e) ? program(e) : code(e) + (e.input_len && e.input ? ' on ' + clipped(e.input, e.input_len) : '')),
  did: (e) => (wholeBatch(e) ? 'nothing' : (e as { pooled?: boolean }).pooled ? 'once posted: ' + ran(e) : ran(e)),
};
