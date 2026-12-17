import { clipped, number, plural } from '../../lib/format.ts';
import type { Entry, Hex, Tip } from '../../lib/types';
import { asked, came, partOf } from '../../lib/private.ts';
import { REJECTED, wholeBatch, type App, type Column } from '../app.ts';

/** A program posted to a Brainfuck machine, and what running it did. */
export interface Program extends Entry {
  program: Hex;
  program_len: number;
  input: Hex;
  input_len: number;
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

// A private commitment's streams are an empty program and its 32 bytes, and a cancel's are the cancel tag and an
// index: each is said as what it is. A Brainfuck machine takes no reveal: a commitment waits for its cancel.
const program = (e: Program) => {
  if (wholeBatch(e)) return REJECTED;
  const part = partOf(e);
  return part && part.role !== 'reveal' ? asked(part) : part ? asked(part) + ': ' + clipped(e.program, e.program_len) : clipped(e.program, e.program_len);
};
const ended = (e: Program) => {
  if (wholeBatch(e)) return '';
  const part = partOf(e);
  return part && part.role !== 'reveal' ? (came(part, e.refund, e.value ?? null) ?? e.end) : e.end;
};

function ran(e: Program) {
  return (partOf(e) && partOf(e)?.role !== 'reveal' ? ended(e) : [e.output_len ? clipped(e.output, e.output_len) : e.end === 'halted' ? 'no output' : '', e.end === 'halted' ? '' : e.end].filter(Boolean).join('; '));
}

const COLUMNS: Column<Program>[] = [
  { head: '#', kind: 'num', chars: 6, text: (e) => number(e.index) },
  { head: 'Status', kind: 'status' },
  { head: 'Program', kind: 'clip', text: program, none: 'empty' },
  { head: 'Input', kind: 'clip', text: (e) => (partOf(e) || wholeBatch(e) ? '' : clipped(e.input, e.input_len)), none: 'none' },
  { head: 'Output', kind: 'clip', text: (e) => (wholeBatch(e) ? '' : clipped(e.output, e.output_len)), none: 'none' },
  { head: 'Ended', kind: 'nowrap', text: ended },
  { head: 'Micro-steps', kind: 'num', chars: 11, text: (e) => number(e.steps) },
  { head: 'Block', kind: 'num', chars: 10, text: (e) => (e.at.block ? number(e.at.block) : ''), none: 'pooled' },
];

export const brainfuck: App<Program> = {
  name: 'Brainfuck',
  about: 'each message is a program, run on the tape the last one left',
  unit: (n) => plural(n, 'micro-step'),
  end: (e) => e.start + e.steps,
  asks: (e) => (wholeBatch(e) ? REJECTED : partOf(e) ? program(e) : (e.program_len ? clipped(e.program, e.program_len) : 'an empty program') + (e.input_len ? ' on ' + clipped(e.input, e.input_len) : '')),
  did: (e) => (wholeBatch(e) ? 'nothing' : (e as { pooled?: boolean }).pooled ? 'once posted: ' + ran(e) : ran(e)),
  columns: COLUMNS,
};
