import { listed, number, plural } from '../../lib/format.ts';
import type { Entry, Hex, Tip } from '../../lib/types';
import type { App, Column } from '../app';

/** A message to a coins machine: what it asks for, and what it did. */
export interface Payment extends Entry {
  first: Hex;
  first_len: number;
  second_len: number;
  asks:
    | { what: 'mint'; owner: Hex }
    | { what: 'transfer'; slots: (number | null)[]; owner: Hex; to: Hex; amount: number | null }
    | { what: 'neither' };
  outcome:
    | { did: 'minted'; slot: number; value: number }
    | { did: 'sent'; spent: number[]; paid: number | null; change: number | null }
    | { did: 'nothing'; why: string };
}

export interface Coin {
  slot: number;
  owner: Hex;
  value: number;
}

export interface CoinsTip extends Tip {
  /** The slots used so far, the coins in them not spent, and what those are worth. */
  count: number;
  live: number;
  supply: number;
  /** The first of those coins, by slot. */
  coins: Coin[];
}

const asks: App<Payment>['asks'] = ({ asks: a }, who) =>
  a.what === 'mint' ? 'mint to ' + who(a.owner)
  : a.what === 'transfer' ? who(a.owner) + ' sends ' + (a.amount === null ? '?' : number(a.amount)) + ' to ' + (a.to === a.owner ? 'itself' : who(a.to))
  : 'bytes that are neither a mint nor a transfer';

const did: App<Payment>['did'] = ({ outcome: o }) =>
  o.did === 'minted' ? 'a coin of ' + number(o.value) + ' in slot ' + number(o.slot)
  : o.did === 'nothing' ? 'nothing: ' + o.why
  : listed(['spent slot' + (o.spent.length > 1 ? 's ' : ' ') + listed(o.spent.map(number)), o.paid === null ? '' : 'paid into slot ' + number(o.paid), o.change === null ? '' : 'change into slot ' + number(o.change)].filter(Boolean));

const columns: Column<Payment>[] = [
  { head: '#', kind: 'num', text: (e) => number(e.index) },
  { head: 'Status', kind: 'status' },
  { head: 'Message', kind: 'line', text: asks },
  { head: 'Result', kind: 'line', text: did },
  { head: 'Block', kind: 'num', text: (e) => number(e.at.block) },
];

export const coins: App<Payment> = {
  name: 'Coins',
  about: 'coins owned by leanSPHINCS keys, minted and sent by messages',
  unit: (n) => plural(n, 'message'),
  end: (e) => e.index + 1,
  asks,
  did,
  columns,
};
