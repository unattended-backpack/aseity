// A shielded coins machine: notes nobody can link, spent by transactions each proven in zero knowledge.
import { number, plural, short } from '../../lib/format.ts';
import type { Entry, Hex, Tip } from '../../lib/types';
import { asked, came, partOf } from '../../lib/private.ts';
import type { App, Column } from '../app';

/** What a transaction published: all the chain, or anyone, learns of it. */
export interface Published {
  anchor: Hex;
  nullifiers: [Hex, Hex];
  commitments: [Hex, Hex];
  mint: boolean;
  /** Each note made, sealed to its owner: the payment with ML-KEM-768, the change by its maker to itself. Only the owner learns its value. */
  ciphertexts: [Hex, Hex];
}

/** A message to a shielded machine: a transaction it applied, or anything else, which it passed. */
export interface Shielding extends Entry {
  first: Hex;
  first_len: number;
  second_len: number;
  transaction: Published | null;
  /** The configuration it left the machine at. */
  after: Hex;
}

export interface ShieldedTip extends Tip {
  anchor: Hex;
  /** Notes made (two a transaction), nullifiers recorded, coins minted. */
  notes: number;
  spent: number;
  supply: number;
  /** The roots a transaction may anchor to: every root the note tree has had. */
  roots: number;
  transactions: number;
  nullifier_root: Hex;
  history_root: Hex;
}

// A private commitment or a cancel is said as what it is; a reveal, as the transaction it carries and the entry it
// claims. The page posts no reveal for a shielded machine: the wallet proves the transaction.
const asks: App<Shielding>['asks'] = (e) => {
  const part = partOf(e);
  return part && part.role !== 'reveal' ? asked(part) : part ? asked(part) + ', ' + plainly(e) : plainly(e);
};

const plainly = (e: Shielding) =>
  !e.transaction ? (e.source === 'queued' ? 'bytes posted to the queue' : 'bytes carried whole')
  : e.transaction.mint ? 'a mint, proven in zero knowledge'
  : 'a shielded transaction, proven in zero knowledge';

const did: App<Shielding>['did'] = (e) => {
  const part = partOf(e);
  return (part && came(part)) ?? applied(e);
};

const applied: App<Shielding>['did'] = (e) =>
  !e.transaction ? 'passed: no transaction is posted to the queue'
  : e.transaction.mint ? 'two notes made, one of them worth the mint'
  : 'two notes spent, two made';

const columns: Column<Shielding>[] = [
  { head: '#', kind: 'num', text: (e) => number(e.index) },
  { head: 'Status', kind: 'status' },
  { head: 'Message', kind: 'line', text: asks },
  { head: 'Nullifiers', kind: 'nowrap', text: (e) => (e.transaction ? e.transaction.nullifiers.map(short).join(' ') : ''), none: 'none' },
  { head: 'Commitments', kind: 'nowrap', text: (e) => (e.transaction ? e.transaction.commitments.map(short).join(' ') : ''), none: 'none' },
  { head: 'Block', kind: 'num', text: (e) => (e.at.block ? number(e.at.block) : '') },
];

export const shielded: App<Shielding> = {
  name: 'Shielded coins',
  about: 'notes nobody can link, each spend proven in zero knowledge',
  unit: (n) => plural(n, 'message'),
  end: (e) => e.index + 1,
  asks,
  did,
  columns,
};
