// A shielded coins machine: notes nobody can link, spent by transactions each proven in zero knowledge.
import { etherExact, number, plural, short } from '../../lib/format.ts';
import type { Entry, Hex, Tip } from '../../lib/types';
import { asked, came, partOf } from '../../lib/private.ts';
import { REJECTED, wholeBatch, type App, type Column } from '../app.ts';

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
  /** For a batch's entry (`rowsOf`): what came of it, the kind of entry it is, and what an applied one did. */
  entry?: number;
  pooled?: boolean;
  did?: 'applied' | 'nothing';
  why?: string;
  entry_kind?: 'spend' | 'reveal';
  claimed?: number | null;
  tags?: [Hex, Hex];
  commitments?: [Hex, Hex];
  to?: Hex;
  paid?: string;
}

export interface ShieldedTip extends Tip {
  anchor: Hex;
  /** Notes made (two a transaction), nullifiers recorded, and the wei the machine holds (a decimal string). */
  notes: number;
  spent: number;
  held: string;
  /** The roots a transaction may anchor to: every root the note tree has had. */
  roots: number;
  transactions: number;
  nullifier_root: Hex;
  history_root: Hex;
}

// A private commitment or a cancel is said as what it is; a batch whose reveal claims one, as the batch it is. The
// wallet proves the reveal, an entry like a spend.
const asks: App<Shielding>['asks'] = (e) => {
  if (e.entry !== undefined) return entryAsks(e);
  if (wholeBatch(e)) return REJECTED;
  const part = partOf(e);
  return part && part.role !== 'reveal' ? asked(part) : part ? asked(part) + ', ' + plainly(e) : plainly(e);
};

const plainly = (e: Shielding) =>
  !e.transaction ? (e.source === 'queued' ? 'bytes posted to the queue' : 'bytes carried whole')
  : e.transaction.mint ? 'a mint, proven in zero knowledge'
  : 'a shielded transaction, proven in zero knowledge';

// A batch's entry: a spend or a reveal, each proven in the wallet that made it.
const entryAsks = (e: Shielding) =>
  e.entry_kind === 'reveal' ? 'a reveal, proven in zero knowledge' + (typeof e.claimed === 'number' ? ', claiming escrow entry ' + number(e.claimed) : '')
  : 'a shielded spend, proven in zero knowledge';
const entryDid = (e: Shielding) =>
  e.did !== 'applied' ? 'nothing' + (e.why ? ': ' + e.why : '')
  : e.paid && e.paid !== '0' ? 'two notes spent, two made, ' + etherExact(e.paid) + ' Ether paid out to ' + (e.to ?? '?')
  : 'two notes spent, two made';

const did: App<Shielding>['did'] = (e) => {
  if (e.entry !== undefined) return (e.pooled ? 'once posted: ' : '') + entryDid(e);
  if (wholeBatch(e)) return 'nothing';
  const part = partOf(e);
  return (part && came(part)) ?? applied(e);
};

const applied: App<Shielding>['did'] = (e) =>
  !e.transaction ? 'passed: no transaction is posted to the queue'
  : e.transaction.mint ? 'two notes made, one of them worth the mint'
  : 'two notes spent, two made';

const columns: Column<Shielding>[] = [
  { head: '#', kind: 'num', chars: 6, text: (e) => number(e.index) },
  { head: 'Status', kind: 'status' },
  { head: 'Message', kind: 'line', text: asks },
  { head: 'Nullifiers', kind: 'nowrap', chars: 24, text: (e) => (e.transaction ? e.transaction.nullifiers : e.tags ?? []).map(short).join(' '), none: 'none' },
  { head: 'Commitments', kind: 'nowrap', chars: 24, text: (e) => (e.transaction ? e.transaction.commitments : e.commitments ?? []).map(short).join(' '), none: 'none' },
  { head: 'Block', kind: 'num', chars: 10, text: (e) => (e.at.block ? number(e.at.block) : ''), none: 'pooled' },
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
