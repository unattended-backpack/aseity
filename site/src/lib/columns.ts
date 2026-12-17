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

/** The settlements' table: what each cost, when the operator or this browser says, else its transaction. */
export const settlementColumns = (costs: boolean): { head: string; kind?: 'num' | 'status'; chars?: number }[] => [
  { head: '#', kind: 'num', chars: 5 },
  { head: 'Status', kind: 'status' },
  { head: 'Machines' },
  ...(costs
    ? [
        { head: 'Messages', kind: 'num' as const, chars: 9 },
        { head: 'Leaves', kind: 'num' as const, chars: 8 },
        { head: 'Transactions', kind: 'num' as const, chars: 13 },
        { head: 'Gas', kind: 'num' as const, chars: 13 },
        { head: 'Joins and root', kind: 'num' as const, chars: 15 },
        { head: 'Landing', kind: 'num' as const, chars: 9 },
      ]
    : [{ head: 'Transaction', chars: 14 }]),
  { head: 'Block', kind: 'num', chars: 10 },
];
