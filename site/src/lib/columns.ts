// How wide the tables' columns are. Each table is laid out fixed (site.css, `table.fixed`): its columns are as wide as
// said here, whatever their cells hold, so a skeleton's row and the row that replaces it, or a status that moves up the
// ladder, move no column. A column given no width shares what is left.
import { appOf } from '../apps';
import type { Column } from '../apps/app';
import { number } from './format';

/** The widest badge (settling, with its mark) and the cell's padding. */
export const STATUS_WIDTH = '104px';

/** A column's width: `chars` characters of the table's face, and the cell's padding. */
export const widthOf = (c: { kind?: string; chars?: number }): string | undefined =>
  c.kind === 'status' ? STATUS_WIDTH : c.chars ? `calc(${c.chars}ch + 16px)` : undefined;

/** How many characters a skeleton's cell is, about, in a column of this kind. */
export const skeletonChars = (c: { kind?: string; chars?: number }): number =>
  c.kind === 'status' ? 8 : c.kind === 'line' ? 28 : c.kind === 'num' ? Math.max(2, (c.chars ?? 6) - 2) : c.kind === 'machine' ? 12 : 14;

/** The hub's table of messages, every machine's. */
export const HUB_COLUMNS: Column[] = [
  { head: 'Block', kind: 'num', chars: 10, text: (e) => (e.pooled ? '' : number(e.at.block)), none: 'pooled' },
  { head: 'Machine', kind: 'machine', chars: 18 },
  { head: '#', kind: 'num', chars: 6, text: (e) => number(e.index) },
  { head: 'Status', kind: 'status' },
  { head: 'Message', kind: 'line', text: (e, who) => appOf(e.kind).asks(e, who) },
  { head: 'Result', kind: 'line', text: (e) => appOf(e.kind).did(e) },
];

/** A machine's table of messages: the hub's, its machine column aside. Every machine has the same; what is its own
 *  is the words of Message and Result (its app's `asks` and `did`) and what a row opens to (its `Opened`). */
export const MACHINE_COLUMNS: Column[] = HUB_COLUMNS.filter((c) => c.kind !== 'machine');

/** The settlements' table: what the chain says of each, so every viewer sees the same. */
export const SETTLEMENT_COLUMNS: { head: string; kind?: 'num' | 'status'; chars?: number }[] = [
  { head: 'Block', kind: 'num', chars: 10 },
  { head: 'Status', kind: 'status' },
  { head: 'Machines' },
  { head: 'Transaction', chars: 15 },
];
