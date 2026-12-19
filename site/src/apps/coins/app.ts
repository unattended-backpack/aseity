import { etherExact, listed, number, plural } from '../../lib/format.ts';
import { asked, came, partOf } from '../../lib/private.ts';
import { tag } from './held.ts';
import type { Entry, Hex, Tip } from '../../lib/types';
import { REJECTED, wholeBatch, type App, type Column } from '../app.ts';

/**
 * A message to a coins machine: what it asks for, and what it did. Wei are decimal strings. A private commitment or a
 * cancel says what the escrow did with it.
 */
export interface Payment extends Entry {
  first: Hex;
  first_len: number;
  second_len: number;
  asks:
    | { what: 'deposit'; owner: Hex; salt: Hex; id: Hex }
    | { what: 'transfer' | 'withdrawal'; coins: Hex[]; owner: Hex | null; to: Hex; amount: string | null }
    | { what: 'neither' };
  outcome:
    | { did: 'deposited'; id: Hex; value: string }
    | { did: 'refunded'; why: string; exit: number }
    | { did: 'withdrew'; spent: Hex[]; change: Hex | null; exit: number }
    | { did: 'sent'; spent: Hex[]; paid: Hex | null; change: Hex | null }
    | { did: 'nothing'; why?: string; index?: number | null }
    | { did: 'escrowed'; index: number }
    | { did: 'cancelled'; index: number };
}

export interface Coin {
  id: Hex;
  owner: Hex;
  /** Wei, as decimal text. */
  value: string;
}

export interface CoinsTip extends Tip {
  /** The coins not spent, and what they are worth. */
  live: number;
  /** The Ether the vault holds for them, in wei as decimal text. */
  held: string;
  /** The first of those coins, by id. */
  coins: Coin[];
}

const asks: App<Payment>['asks'] = (e, who) => {
  if (wholeBatch(e)) return REJECTED;
  const part = partOf(e);
  if (part && part.role !== 'reveal') return asked(part);
  return what(e, who) + (part ? ', ' + asked(part) : '');
};

const what: App<Payment>['asks'] = ({ asks: a }, who) =>
  !a ? 'nothing it can read'
  : a.what === 'deposit' ? 'deposit to ' + who(a.owner)
  : a.what === 'transfer' ? who(a.owner ?? '') + ' sends ' + (a.amount === null ? '?' : etherExact(String(a.amount)) + ' Ether') + ' to ' + (a.to === a.owner ? 'itself' : who(a.to))
  : a.what === 'withdrawal' ? who(a.owner ?? '') + ' withdraws ' + (a.amount === null ? '?' : etherExact(String(a.amount)) + ' Ether') + ' to ' + a.to
  : 'bytes that are neither a deposit, a transfer nor a withdrawal';

const did: App<Payment>['did'] = (e) => {
  const o = e.outcome;
  if (wholeBatch(e) || !o) return wholeBatch(e) ? 'nothing' : '';
  if ((e as { pooled?: boolean }).pooled) return 'once posted: ' + done(e);
  return done(e);
};

const done: App<Payment>['did'] = (e) => {
  const o = e.outcome;
  const part = partOf(e);
  if (part && part.role !== 'reveal') return came(part, o?.did === 'refunded' ? o.exit : null, e.value ?? null) ?? '';
  return o.did === 'deposited' ? 'a coin of ' + etherExact(o.value) + ' Ether, ' + tag(o.id)
    : o.did === 'refunded' ? 'paid back as exit ' + o.exit + ': ' + o.why
    : o.did === 'nothing' ? 'nothing' + (o.why ? ': ' + o.why : '')
    : o.did === 'withdrew' ? listed(['spent ' + listed(o.spent.map(tag)), 'paid out as exit ' + o.exit, o.change === null ? '' : 'change ' + tag(o.change)].filter(Boolean))
    : o.did === 'sent' ? listed(['spent ' + listed(o.spent.map(tag)), o.paid === null ? '' : 'paid ' + tag(o.paid), o.change === null ? '' : 'change ' + tag(o.change)].filter(Boolean))
    : o.did;
};

const columns: Column<Payment>[] = [
  { head: '#', kind: 'num', chars: 6, text: (e) => number(e.index) },
  { head: 'Status', kind: 'status' },
  { head: 'Message', kind: 'line', text: asks },
  { head: 'Result', kind: 'line', text: did },
  { head: 'Block', kind: 'num', chars: 10, text: (e) => (e.at.block ? number(e.at.block) : ''), none: 'pooled' },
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
