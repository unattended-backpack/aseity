// What an operator says over its WebSocket, read with care: it may be anyone's. Whatever is not in the shape it should be
// is left out, so nothing past here meets a surprise.
import type { Hex, Landing, Operator, Stats, Status } from './types';

const record = (x: unknown): Record<string, unknown> => (typeof x === 'object' && x !== null ? (x as Record<string, unknown>) : {});
const list = (x: unknown): Record<string, unknown>[] => (Array.isArray(x) ? x.map(record) : []);
const count = (x: unknown): number => (typeof x === 'number' && Number.isFinite(x) && x >= 0 ? x : 0);
const words = (x: unknown): string | null => (typeof x === 'string' && x ? x.slice(0, 400) : null);
const hex = (x: unknown): Hex => (typeof x === 'string' && /^0x[0-9a-fA-F]*$/.test(x) ? x.toLowerCase() : '0x');

export interface Hello {
  protocol: number;
  chain: number;
  hub: Hex;
  machines: number;
}

export function readHello(frame: Record<string, unknown>): Hello {
  return { protocol: count(frame.protocol), chain: count(frame.chain), hub: hex(frame.hub), machines: count(record(frame.limits).machines) || 16 };
}

export interface Reading {
  busy: string | null;
  machines: { index: number; proven: number | null; broken: string | null }[];
  messages: { machine: number; index: number; status: Status }[];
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
    messages: list(frame.messages).map((m) => ({ machine: count(m.machine), index: count(m.index), status: STATUSES.find((s) => s === m.status) ?? 'posted' })),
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
    limits: { machines: hello.machines },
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
    transactions: list(frame.transactions).map((t) => ({ to: hex(t.to), data: hex(t.data) })),
    stats,
  };
}

/** Hub.settle: the one call to the hub that a settlement makes. */
const SETTLE = '0xfb27c8de';

/**
 * Why a settlement's transactions must not be sent, or null if they may. The operator that names them is not trusted with
 * an account: they may go only to the hub, to settle, and to the hub's verifier, and neither of those minds who calls. What
 * gas each takes is this page's to find (settling.svelte.ts).
 */
export function refusal(root: Root, hub: Hex, verifier: Hex): string | null {
  const bad = (why: string) => 'The operator asked for something that is no settlement, so nothing was sent: ' + why + '.';
  if (!root.id || !root.steps.length || !root.transactions.length) return bad('it named no step or no transaction');
  if (root.transactions.length > 64) return bad(root.transactions.length + ' transactions');
  for (const t of root.transactions) {
    const toHub = t.to === hub.toLowerCase();
    if (!toHub && t.to !== verifier.toLowerCase()) return bad('a transaction to ' + t.to);
    if (toHub && !t.data.startsWith(SETTLE)) return bad('a call to the hub that does not settle');
    if (t.data.length < 10 || t.data.length % 2) return bad('a call that is none');
  }
  return null;
}
