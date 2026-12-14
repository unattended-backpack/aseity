// What an operator says over its WebSocket, read with care: it may be anyone's. Whatever is not in the shape it should be
// is left out, so nothing past here meets a surprise.
import type { Hex, Landing, Network, Operator, Stats, Status } from './types';

const record = (x: unknown): Record<string, unknown> => (typeof x === 'object' && x !== null ? (x as Record<string, unknown>) : {});
const list = (x: unknown): Record<string, unknown>[] => (Array.isArray(x) ? x.map(record) : []);
const count = (x: unknown): number => (typeof x === 'number' && Number.isFinite(x) && x >= 0 ? x : 0);
const words = (x: unknown): string | null => (typeof x === 'string' && x ? x.slice(0, 400) : null);
const hex = (x: unknown): Hex => (typeof x === 'string' && /^0x[0-9a-fA-F]*$/.test(x) ? x.toLowerCase() : '0x');

export interface Hello {
  protocol: number;
  chain: number;
  hub: Hex;
}

export function readHello(frame: Record<string, unknown>): Hello {
  return { protocol: count(frame.protocol), chain: count(frame.chain), hub: hex(frame.hub) };
}

export interface Reading {
  busy: string | null;
  machines: { index: number; proven: number | null; broken: string | null }[];
  messages: { machine: number; id: string; status: Status }[];
  pool: { machine: number; id: string; source: string }[];
  network: Network | null;
  request: { stage: Landing['stage']; id: string | null; note: string; error: string | null; machines: number[] } | null;
}

const STAGES: Landing['stage'][] = ['leaves', 'closing', 'planning', 'ready', 'sending', 'done', 'failed'];
// (Not `settled`: that a message is settled is the chain's to say.)
const STATUSES: Status[] = ['posted', 'proving', 'proven', 'settling'];

export function readStatus(frame: Record<string, unknown>): Reading {
  const asked = record(frame.request);
  const stage = STAGES.find((s) => s === asked.stage);
  return {
    busy: words(frame.busy),
    machines: list(frame.machines).map((m) => ({ index: count(m.index), proven: typeof m.proven === 'number' ? m.proven : null, broken: words(m.broken) })),
    messages: list(frame.messages)
      .filter((m) => m.status !== 'pending')
      .map((m) => ({ machine: count(m.machine), id: words(m.id) ?? '', status: STATUSES.find((s) => s === m.status) ?? 'posted' })),
    pool: list(frame.messages)
      .filter((m) => m.status === 'pending')
      .map((m) => ({ machine: count(m.machine), id: words(m.id) ?? '', source: words(m.source) ?? 'whole' })),
    network: frame.network && typeof frame.network === 'object'
      ? (({ peers, relayed, refused, fetched, served, spans }) => ({ peers: count(peers), relayed: count(relayed), refused: count(refused), fetched: count(fetched), served: count(served), spans: count(spans) }))(record(frame.network))
      : null,
    request: stage
      ? { stage, id: words(asked.id), note: words(asked.note) ?? '', error: words(asked.error), machines: Array.isArray(asked.machines) ? asked.machines.map(count) : [] }
      : null,
  };
}

const NOTHING: Stats = { machines: 0, messages: 0, leaves: 0, joins: 0, root_cycles: 0, root_bytes: 0, prove_seconds: 0, transactions: 0, gas: 0, land_seconds: 0 };

/** The same in the shape the page's own operator gives it, as far as it goes. */
export function seen(hello: Hello, r: Reading): Operator {
  const req = r.request;
  const unsettled = req ? r.messages.filter((m) => req.machines.includes(m.machine)).length : 0;
  return {
    now: 0,
    alarm: null,
    chain: { hub: hello.hub, error: null },
    prover: { busy: r.busy },
    network: r.network,
    landing: req && {
      stage: req.stage, note: req.note, sent: 0, total: null, started: 0, finished: null, error: req.error, resumed: false, leaves_proven: 0,
      steps: req.machines.map((machine) => ({ machine, target: 0 })), stats: { ...NOTHING, messages: unsettled },
    },
    hub: {
      machines: r.machines.map((m) => ({
        index: m.index,
        prover: m.proven === null && !m.broken ? null : { anchored: true, proven: m.proven ?? 0, held: null, leaves: 0, cycles: 0, seconds: 0, broken: m.broken },
      })),
      timeline: r.messages,
      pool: r.pool,
      landings: [],
    },
  };
}

export interface Transaction {
  to: Hex;
  data: Hex;
}

/** A settlement proven, and what is left to send for the hub to take it. */
export interface Root {
  id: string;
  steps: { machine: number; before: Hex; after: Hex }[];
  /** The facts it states: each its fact program and its fact. */
  facts: { program: Hex; fact: Hex }[];
  transactions: Transaction[];
  stats: Stats;
}

export function readRoot(frame: Record<string, unknown>): Root {
  const said = record(frame.stats);
  const stats = { ...NOTHING };
  for (const name of Object.keys(stats) as (keyof Stats)[]) stats[name] = count(said[name]);
  return {
    id: words(frame.id) ?? '',
    steps: list(frame.steps).map((s) => ({ machine: count(s.machine), before: hex(s.before), after: hex(s.after) })),
    facts: list(frame.facts).map((f) => ({ program: hex(f.program), fact: hex(f.fact) })),
    transactions: list(frame.transactions).map((t) => ({ to: hex(t.to), data: hex(t.data) })),
    stats,
  };
}

/**
 * Hub.settleTree, Hub.land, Hub.applyPart and Hub.stage: the calls to the hub a settlement makes. A tree that fits one
 * transaction settles by the first; a wider one lands by the second and applies in parts by the third; the fourth stages
 * each run it consumes.
 */
const SETTLE_TREE = '0x1f6e1f9c';
const LAND = '0x011ee053';
const APPLY_PART = '0xaae00f08';
const STAGE = '0x85fd63cd';
/** Hub.stageUnder: a staged run keyed again by the inbox word it reaches under a verdict chain (after a walk past a batch). */
const STAGE_UNDER = '0xb200d3c8';

/**
 * Why a settlement's transactions must not be sent, or null if they may. The operator that names them is not trusted with
 * an account: they may go only to the hub, to stage runs and settle, and to the hub's verifier, and none of those minds
 * who calls. What
 * gas each takes is this page's to find (settling.svelte.ts).
 */
export function refusal(root: Root, hub: Hex, verifier: Hex): string | null {
  const bad = (why: string) => 'The operator asked for something that is no settlement, so nothing was sent: ' + why + '.';
  if (!root.id || !(root.steps.length || root.facts.length) || !root.transactions.length) return bad('it named no step, no fact or no transaction');
  // The verification's transactions, the tree's landing, a part each and a staging call each, at most.
  if (root.transactions.length > 64 + 2 * root.steps.length + root.facts.length) return bad(root.transactions.length + ' transactions');
  for (const t of root.transactions) {
    const toHub = t.to === hub.toLowerCase();
    if (!toHub && t.to !== verifier.toLowerCase()) return bad('a transaction to ' + t.to);
    if (toHub && ![SETTLE_TREE, LAND, APPLY_PART, STAGE, STAGE_UNDER].some((call) => t.data.startsWith(call))) return bad('a call to the hub that neither stages nor settles');
    if (t.data.length < 10 || t.data.length % 2) return bad('a call that is none');
  }
  return null;
}
