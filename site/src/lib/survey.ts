// Everything the page shows, put together anew at each turn: the machines, each with its app, its messages with the
// rung each is on, its settlements and its prover.
import { appOf } from '../apps/index.ts';
import type { App } from '../apps/app';
import { headsOf, REACHED, rungAt, told, type Badge, type Ethereum, type Head, type Rung } from './ladder.ts';
import { partsOf, type Part } from './private.ts';
import type { At, Config, Entry, Hex, Log, Operator, Prover, ReplicaMachine, ReplicaState, Settlement, Stats } from './types';

/**
 * A message, and how far along it is. `landed` is the settlement that carried its proof; `part`, what part of a private
 * message through the vault it is, if it is one (private.ts).
 */
export type Message<E extends Entry = Entry> = E & {
  landed: Settlement | null;
  rung: Rung;
  badge: Badge;
  part: Part | null;
  /** For a row of a batch's marker: which of the machine's entries of the batch it is, from 0. */
  entry?: number;
  /** An entry the operator holds that no batch has carried: not on the chain, and nothing yet. */
  pooled?: boolean;
};

/** A message as the hub logged it, of a machine whose app the replica does not run. */
export interface RawEntry extends Entry {
  kind: null;
  message: Hex;
}

export interface Machine extends Omit<ReplicaMachine, 'app'> {
  /** The id of its app. */
  id: Hex;
  app: App;
  /** What its creator named it, as the Created log says. */
  name: string;
  /** Its app is none this page runs (and not merely one that starts elsewhere). */
  foreign: boolean;
  messages: Message[];
  /** What a table lists: its messages, a batch's marker as a row for each of its entries, then the entries pooled. */
  rows: Message[];
  settlements: Settlement[];
  prover: Prover | null;
  heads: Head[];
}

/** One root's settlement: it may move many machines, all in one transaction. */
export interface Group {
  number: number;
  block: number;
  tx: Hex;
  rung: Rung;
  moves: Settlement[];
  /** What it cost, if this operator or this browser landed it. */
  stats: Stats | null;
}

export interface Model {
  machines: Machine[];
  /** Every machine's messages, in the chain's order. */
  all: Message[];
  /** Every machine's rows, in the chain's order, then the entries pooled. */
  rows: Message[];
  settlements: Group[];
  /** The same for two surveys that show the same thing. */
  mark: string;
}

export interface Sources {
  cfg: Config;
  state: ReplicaState;
  /** Counts the times `state` has changed. */
  stamp: number;
  op: Operator | null;
  raw: Map<number, RawEntry[]>;
  ethereum: Ethereum;
  proverOf: (machine: number) => Prover | null;
  /** The settlements sent from this browser, and what each cost. */
  landings?: { moves: { machine: number; after: Hex }[]; stats: Stats }[];
}

export function survey({ cfg, state, stamp, op, raw, ethereum, proverOf, landings = [] }: Sources): Model {
  const status = new Map((op?.hub.timeline ?? []).map((e) => [e.machine + '/' + e.id, e.status]));
  const ids = Object.entries(cfg.apps);
  const machines: Machine[] = state.machines.map(({ app: id, ...m }) => {
    const app = appOf(m.kind);
    const known = ids.find(([, other]) => other === id);
    return { ...m, id, app, foreign: !m.kind && !known, messages: [], rows: [], settlements: [], prover: proverOf(m.index), heads: [] };
  });
  for (const x of state.settlements) machines[x.machine]?.settlements.push(x);

  const all: Message[] = [];
  const place = (m: Machine, e: Entry, landed: Settlement | null) => {
    const said = status.get(e.machine + '/' + e.id);
    const rung = e.settled ? (landed ? rungAt(landed.at.block, ethereum) : 'landed') : said ? REACHED[said] : 'posted';
    const message = { ...e, landed, rung, badge: !e.settled && (said === 'proving' || said === 'settling') ? said : rung, part: null };
    m.messages.push(message);
    all.push(message);
  };
  for (const e of state.timeline) {
    const m = machines[e.machine];
    if (!m) continue;
    // The settlement that carried a message's proof is the first to reach past its end.
    const end = m.app.end(e);
    place(m, e, e.settled ? (m.settlements.find((x) => x.position !== null && x.position >= end) ?? null) : null);
  }
  // A commitment and the reveal that opens it are told as a pair.
  for (const m of machines) {
    if (!m.kind) continue;
    const parts = partsOf(m.messages);
    for (const message of m.messages) message.part = parts.get(message.index) ?? null;
  }
  // Of a machine not followed, a settlement says how far into the queue it consumed.
  for (const m of machines) {
    if (m.kind) continue;
    const posts = raw.get(m.index) ?? [];
    for (const e of posts) {
      const landed = m.settlements.find((x) => x.queue > (e.queued ?? 0)) ?? null;
      place(m, { ...e, settled: landed !== null }, landed);
    }
  }
  all.sort((a, b) => a.at.block - b.at.block);
  for (const m of machines) m.heads = headsOf(m.messages, { ethereum: told(ethereum), prover: op !== null && m.kind !== null });
  for (const m of machines) m.rows = rowsOf(m);
  // The hub's rows: each message's, in the chain's order, then every machine's pooled entries.
  const byPlace = new Map<string, Message[]>();
  for (const m of machines) for (const r of m.rows) if (!r.pooled) byPlace.set(m.index + '/' + r.index, [...(byPlace.get(m.index + '/' + r.index) ?? []), r]);
  const rows = [...all.flatMap((e) => byPlace.get(e.machine + '/' + e.index) ?? [e]), ...machines.flatMap((m) => m.rows.filter((r) => r.pooled))];

  const settlements: Group[] = [];
  for (const x of state.settlements) {
    let group = settlements.find((g) => g.tx === x.at.tx);
    if (!group) {
      const is = (l: { moves: { machine: number; after: Hex }[] }) => l.moves.some((v) => v.machine === x.machine && v.after === x.after);
      // (The operator does not know what one sent from elsewhere cost.)
      const landing = landings.find(is) ?? op?.hub.landings.find((l) => is(l) && l.stats.transactions > 0);
      group = { number: settlements.length + 1, block: x.at.block, tx: x.at.tx, rung: rungAt(x.at.block, ethereum), moves: [], stats: landing?.stats ?? null };
      settlements.push(group);
    }
    if (!group.moves.some((v) => v.machine === x.machine)) group.moves.push(x);
  }

  const mark = JSON.stringify([stamp, cfg.hub, told(ethereum), op !== null, all.map((e) => e.badge + e.rung).join(), settlements.map((g) => [g.rung, g.stats !== null]), machines.map((m) => m.prover)]);
  return { machines, all, rows, settlements, mark };
}

/**
 * A machine's rows. A batch's marker is a row for each of the machine's entries of it, each with the app's view of
 * that entry (`entries`, from the replica) beside the marker's place, block and status; a marker with no entry run (a
 * rejected batch) stays one row. Then each entry the operator holds and has not posted, as the replica would run it
 * posted after the rest: pooled, on no rung yet.
 */
export function rowsOf(m: Machine): Message[] {
  const rows: Message[] = [];
  for (const e of m.messages) {
    const views = (e as { entries?: unknown }).entries;
    if (e.source === 'marker' && Array.isArray(views) && views.length) {
      views.forEach((view, k) => rows.push(entryRow(e, view, k)));
    } else rows.push(e);
  }
  const last = m.messages[m.messages.length - 1] as (Message & { start?: number; steps?: number }) | undefined;
  const base: Message = {
    machine: m.index, kind: m.kind, index: m.messages.length, id: 'pooled', queued: null, source: 'marker',
    at: { block: 0, tx: '' }, accumulator: '0x', settled: false, landed: null, rung: 'posted', badge: 'pooled', part: null, pooled: true,
  };
  // A Brainfuck message says where in the run it starts: a pending one, after the last, past the batch's marker.
  const start = last && typeof last.start === 'number' && typeof last.steps === 'number' ? last.start + last.steps : 0;
  (m.pending?.entries ?? []).forEach((view, k) => rows.push(entryRow({ ...base, start } as Message, view, k)));
  return rows;
}

function entryRow(e: Message, view: unknown, k: number): Message {
  // The app's view of an entry may name the entry's own kind (a shielded spend or reveal): it is kept apart from the
  // row's, which is the machine's app.
  const own = (view as { kind?: unknown }).kind;
  const row = { ...e, ...(view as object), kind: e.kind, entry: k } as Message & { entries?: unknown; start?: number; from?: unknown; entry_kind?: unknown };
  if (own !== undefined) row.entry_kind = own;
  delete row.entries;
  const start = (e as { start?: unknown }).start;
  if (typeof row.from === 'number' && typeof start === 'number') row.start = start + row.from;
  return row;
}

/** A message as the hub logged it (the Posted event of contracts/src/hub/Hub.sol). */
export function posted(log: Log): RawEntry {
  // `size` bytes of the data, from byte `at`.
  const take = (at: number, size: number) => log.data.slice(2 + 2 * at, 2 + 2 * (at + size));
  const word = (at: number) => parseInt(take(at, 32), 16);
  const stream = (at: number): Hex => '0x' + take(word(at) + 32, word(word(at)));
  const at: At = { block: Number(log.blockNumber), tx: log.transactionHash };
  const index = word(0);
  // `Posted(machine, index, commitment, origin, value, message)`: the machine in a topic, the rest in the data.
  return {
    machine: Number(BigInt(log.topics[1])), kind: null, index, id: 'q' + index, queued: index, source: 'queued',
    accumulator: '0x' + take(32, 32), origin: '0x' + take(64 + 12, 20), value: BigInt('0x' + take(96, 32)).toString(),
    message: stream(128), at, settled: false,
  };
}
