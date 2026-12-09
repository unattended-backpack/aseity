import { clipped, number, plural } from '../../lib/format.ts';
import type { Entry, Hex, Tip } from '../../lib/types';
import type { App } from '../app';

/** A program posted to a Brainfuck machine, and what running it did. */
export interface Program extends Entry {
  program: Hex;
  program_len: number;
  input: Hex;
  input_len: number;
  output: Hex;
  output_len: number;
  end: string;
  start: number;
  steps: number;
}

export interface BrainfuckTip extends Tip {
  dp: number;
  /** The first cells that are not zero, by index, and how many there are in all. */
  cells: [number, number][];
  nonzero: number;
}

export const brainfuck: App<Program> = {
  name: 'Brainfuck',
  about: 'each message is a program, run on the tape the last one left',
  unit: (n) => plural(n, 'micro-step'),
  end: (e) => e.start + e.steps,
  asks: (e) => (e.program_len ? clipped(e.program, e.program_len) : 'an empty program') + (e.input_len ? ' on ' + clipped(e.input, e.input_len) : ''),
  did: (e) => [e.output_len ? clipped(e.output, e.output_len) : e.end === 'halted' ? 'no output' : '', e.end === 'halted' ? '' : e.end].filter(Boolean).join('; '),
  columns: [
    { head: '#', kind: 'num', text: (e) => number(e.index) },
    { head: 'Status', kind: 'status' },
    { head: 'Program', kind: 'clip', text: (e) => clipped(e.program, e.program_len), none: 'empty' },
    { head: 'Input', kind: 'clip', text: (e) => clipped(e.input, e.input_len), none: 'none' },
    { head: 'Output', kind: 'clip', text: (e) => clipped(e.output, e.output_len), none: 'none' },
    { head: 'Ended', kind: 'nowrap', text: (e) => e.end },
    { head: 'Micro-steps', kind: 'num', text: (e) => number(e.steps) },
    { head: 'Block', kind: 'num', text: (e) => number(e.at.block) },
  ],
};
