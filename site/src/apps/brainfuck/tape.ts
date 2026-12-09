// The machine's tape is a ring (machine::LEAVES cells): the pointer moves right from the last cell to cell 0 and left
// from cell 0 to the last.
import type { BrainfuckTip } from './app';

export const RING = 32768;
export const ring = (v: number) => ((v % RING) + RING) % RING;

/**
 * The replica lists the first cells that are not zero, a few hundred of them: from this one on, a cell the list leaves
 * out may hold anything.
 */
export const knownCells = (tip: BrainfuckTip) => (tip.cells.length < tip.nonzero ? (tip.cells.length ? tip.cells[tip.cells.length - 1][0] + 1 : 0) : RING);

/** A cell's value, or null if the replica did not say. */
export function reader(tip: BrainfuckTip): (i: number) => number | null {
  const cells = new Map(tip.cells);
  const known = knownCells(tip);
  return (i) => (i < known ? (cells.get(i) ?? 0) : null);
}

/** Each example first clears the cells it counts on: a message runs on the tape the last one left. */
export const EXAMPLES: [name: string, program: string, input: string][] = [
  ['Hello World', '[-]>[-]>[-]>[-]>[-]>[-]>[-]<<<<<<++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.', ''],
  ['Echo the input', ',[.,]', 'lean'],
  ['Reverse the input', '[-]>,[>,]<[.<]', 'Ethereum'],
  ['Add 5 to cell 0', '+++++', ''],
  ['Print cell 0 plus 65', '>[-]++++++++[<++++++++>-]<+.', ''],
  ['Clear cells 0 to 7', '[-]>[-]>[-]>[-]>[-]>[-]>[-]>[-]', ''],
  ['Loop until the budget is spent', '+[]', ''],
];
