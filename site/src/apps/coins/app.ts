import { listed, number, plural } from '../../lib/format.ts';
import { asked, came, partOf } from '../../lib/private.ts';
import { tag } from './held.ts';
import type { Entry, Hex, Tip } from '../../lib/types';
import type { App, Column } from '../app';

/**
 * A message to a coins machine: what it asks for, and what it did. Wei are decimal strings. An opened private
 * commitment comes with its lengths and outcome alone (no `first`, no `asks`): its reveal is the message.
 */
export interface Payment extends Entry {
  first: Hex;
  first_len: number;
  second_len: number;
  asks:
    | { what: 'deposit'; owner: Hex; salt: Hex; id: Hex }
    | { what: 'transfer' | 'withdrawal'; coins: Hex[]; owner: Hex; to: Hex; amount: string | null }
    | { what: 'neither' };
  outcome:
    | { did: 'deposited'; id: Hex; value: string }
    | { did: 'refunded'; why: string; exit: number }
    | { did: 'withdrew'; spent: Hex[]; change: Hex | null; exit: number }
    | { did: 'sent'; spent: Hex[]; paid: Hex | null; change: Hex | null }
    | { did: 'nothing'; why: string }
    /** A private commitment the reveal after it opens: the reveal's own row says what came of them. */
    | { did: 'opened by the reveal after it' };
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

const asks: App<Payment>['asks'] = (e, who) => {
  const part = partOf(e);
  if (part?.role === 'commitment') return asked(part);
  return what(e, who) + (part ? ', ' + asked(part) : via(e));
};

const what: App<Payment>['asks'] = ({ asks: a }, who) =>
  a.what === 'deposit' ? 'deposit to ' + who(a.owner)
  : a.what === 'transfer' ? who(a.owner) + ' sends ' + (a.amount === null ? '?' : number(a.amount)) + ' to ' + (a.to === a.owner ? 'itself' : who(a.to))
  : a.what === 'withdrawal' ? who(a.owner) + ' withdraws ' + (a.amount === null ? '?' : number(a.amount)) + ' to ' + a.to
  : 'bytes that are neither a deposit, a transfer nor a withdrawal';

const did: App<Payment>['did'] = (e) => {
  const o = e.outcome;
  const part = partOf(e);
  if (part?.role === 'commitment') return came(part, o?.did === 'refunded' ? o.exit : null, e.value ?? null) ?? '';
  return o.did === 'deposited' ? 'a coin of ' + number(o.value) + ', ' + tag(o.id)
    : o.did === 'refunded' ? 'paid back as exit ' + o.exit + ': ' + o.why
    : o.did === 'nothing' ? 'nothing: ' + o.why
    : o.did === 'withdrew' ? listed(['spent ' + listed(o.spent.map(tag)), 'paid out as exit ' + o.exit, o.change === null ? '' : 'change ' + tag(o.change)].filter(Boolean))
    : o.did === 'sent' ? listed(['spent ' + listed(o.spent.map(tag)), o.paid === null ? '' : 'paid ' + tag(o.paid), o.change === null ? '' : 'change ' + tag(o.change)].filter(Boolean))
    : o.did;
};

const columns: Column<Payment>[] = [
  { head: '#', kind: 'num', text: (e) => number(e.index) },
  { head: 'Status', kind: 'status' },
  { head: 'Message', kind: 'line', text: asks },
  { head: 'Result', kind: 'line', text: did },
  { head: 'Block', kind: 'num', text: (e) => number(e.at.block) },
];

export const coins: App<Payment> = {
  name: 'Coins',
  about: 'coins owned by leanSPHINCS keys, deposited and sent by messages',
  unit: (n) => plural(n, 'message'),
  end: (e) => e.index + 1,
  asks,
  did,
  columns,
};
