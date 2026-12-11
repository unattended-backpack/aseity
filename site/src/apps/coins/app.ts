import { listed, number, plural } from '../../lib/format.ts';
import { tag } from './held.ts';
import type { Entry, Hex, Tip } from '../../lib/types';
import type { App, Column } from '../app';

/** A message to a coins machine: what it asks for, and what it did. */
export interface Payment extends Entry {
  first: Hex;
  first_len: number;
  second_len: number;
  asks:
    | { what: 'mint'; owner: Hex; salt: Hex; id: Hex }
    | { what: 'transfer'; coins: Hex[]; owner: Hex; to: Hex; amount: number | null }
    | { what: 'neither' };
  outcome:
    | { did: 'minted'; id: Hex; value: number }
    | { did: 'sent'; spent: Hex[]; paid: Hex | null; change: Hex | null }
    | { did: 'nothing'; why: string };
}

export interface Coin {
  id: Hex;
  owner: Hex;
  value: number;
}

export interface CoinsTip extends Tip {
  /** The coins not spent, and what they are worth. */
  live: number;
  supply: number;
  /** The first of those coins, by id. */
  coins: Coin[];
}

// A message a run carried, not posted, says how: witnessed (its signature never on the chain) or whole.
const via = (e: Payment) => (e.source === 'witnessed' ? ', witnessed' : e.source === 'whole' ? ', carried whole' : '');

const asks: App<Payment>['asks'] = (e, who) => what(e, who) + via(e);

const what: App<Payment>['asks'] = ({ asks: a }, who) =>
  a.what === 'mint' ? 'mint to ' + who(a.owner)
  : a.what === 'transfer' ? who(a.owner) + ' sends ' + (a.amount === null ? '?' : number(a.amount)) + ' to ' + (a.to === a.owner ? 'itself' : who(a.to))
  : 'bytes that are neither a mint nor a transfer';

const did: App<Payment>['did'] = ({ outcome: o }) =>
  o.did === 'minted' ? 'a coin of ' + number(o.value) + ', ' + tag(o.id)
  : o.did === 'nothing' ? 'nothing: ' + o.why
  : listed(['spent ' + listed(o.spent.map(tag)), o.paid === null ? '' : 'paid ' + tag(o.paid), o.change === null ? '' : 'change ' + tag(o.change)].filter(Boolean));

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
