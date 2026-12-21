import assert from 'node:assert/strict';
import { test } from 'node:test';
import { posted, survey, type RawEntry, type Sources } from '../src/lib/survey.ts';

const word = (n: number) => n.toString(16).padStart(64, '0');
const machine = (index: number, kind: string | null, app: string, name = 'Machine ' + index) => ({
  index, name, kind, app, skipped: null, creator: '0x', domain: '0x', genesis: '0x', created: { block: 1, tx: '0x' }, posted: 0, unsettled: 0,
  settled: { configuration: '0x', position: 0 }, tip: null, alarm: null, pins: [], exits: [],
});
const message = (machine: number, kind: string | null, index: number, block: number, settled: boolean) => ({
  machine, kind, index, id: 'q' + index, queued: index, source: 'queued' as const, at: { block, tx: '0xp' + block }, accumulator: '0xacc' + index, settled,
});
const settlement = (machine: number, block: number, position: number | null, queue = 0) => ({
  machine, at: { block, tx: '0xs' + block }, before: '0x', after: '0xafter' + machine, inbox: '0x', queue, batched: false, messages: 0, position,
});
const sources = (more: Partial<Sources> = {}): Sources => ({
  cfg: { chain: 1, hub: '0x', rpc: '', from: 0, apps: { brainfuck: '0xbf', coins: '0xc0' }, operator: true },
  state: { limits: { bytes: 1, budget: 1, signature_bytes: 1 }, machines: [], timeline: [], settlements: [] },
  stamp: 1, op: null, raw: new Map(), ethereum: { safe: 50, finalized: 40 }, proverOf: () => null, ...more,
});

test('a message is on the rung of the first settlement to reach past it', () => {
  const s = sources();
  s.state.machines = [machine(0, 'coins', '0xc0')];
  s.state.timeline = [0, 1, 2, 3].map((i) => message(0, 'coins', i, 10 + i, i < 3));
  s.state.settlements = [settlement(0, 30, 2), settlement(0, 45, 3)];
  const { all, settlements } = survey(s);
  assert.deepEqual(all.map((e) => e.rung), ['finalized', 'finalized', 'safe', 'posted']);
  assert.deepEqual(all.map((e) => e.landed?.at.block ?? null), [30, 30, 45, null]);
  assert.deepEqual(settlements.map((g) => [g.number, g.rung]), [[1, 'finalized'], [2, 'safe']]);
});

test("the operator's word moves a message up to proven, and no further", () => {
  const s = sources();
  s.state.machines = [machine(0, 'coins', '0xc0')];
  s.state.timeline = [0, 1, 2, 3].map((i) => message(0, 'coins', i, 10 + i, false));
  const timeline = (['posted', 'proving', 'proven', 'settling'] as const).map((status, index) => ({ machine: 0, id: 'q' + index, status }));
  s.op = { hub: { timeline, landings: [], machines: [] } } as unknown as Sources['op'];
  const { all } = survey(s);
  assert.deepEqual(all.map((e) => e.rung), ['posted', 'posted', 'proven', 'proven']);
  assert.deepEqual(all.map((e) => e.badge), ['posted', 'proving', 'proven', 'settling']);
});

test('one root that settles several machines is one settlement', () => {
  const s = sources();
  s.state.machines = [machine(0, 'brainfuck', '0xbf'), machine(1, 'coins', '0xc0')];
  s.state.settlements = [settlement(0, 30, 5), settlement(1, 30, 2)];
  const { settlements } = survey(s);
  assert.equal(settlements.length, 1);
  assert.deepEqual(settlements[0].moves.map((v) => v.machine), [0, 1]);
});

test('a machine not followed: its messages are the raw ones, settled as far into the queue as a settlement says', () => {
  const raw = [0, 1, 2].map((i) => ({ ...message(0, null, i, 10 + i, false), kind: null, message: '0x' }) as RawEntry);
  const s = sources({ raw: new Map([[0, raw]]) });
  s.state.machines = [machine(0, null, '0xelse', 'Mystery'), machine(1, null, '0xbf', 'Brainfuck')];
  s.state.settlements = [settlement(0, 30, null, 2)];
  const model = survey(s);
  assert.deepEqual(model.all.map((e) => [e.settled, e.rung]), [[true, 'finalized'], [true, 'finalized'], [false, 'posted']]);
  // Each is called what its creator named it in the Created log, followed or not.
  assert.deepEqual(model.machines.map((m) => m.name), ['Mystery', 'Brainfuck']);
});

test('the mark changes when what is shown does, and only then', () => {
  const build = (more: Partial<Sources> = {}) => {
    const s = sources(more);
    s.state.machines = [machine(0, 'coins', '0xc0')];
    s.state.timeline = [message(0, 'coins', 0, 10, true)];
    s.state.settlements = [settlement(0, 45, 1)];
    return survey(s).mark;
  };
  assert.equal(build(), build());
  assert.notEqual(build(), build({ stamp: 2 }));
  assert.notEqual(build(), build({ ethereum: { safe: 60, finalized: 45 } }));
  assert.equal(build(), build({ ethereum: { safe: 51, finalized: 41 } }));
});

test('a Posted log', () => {
  // index, commitment, origin, value, and where the message starts; then its length and its bytes, padded.
  const data = '0x' + word(7) + 'ab'.repeat(32) + '0'.repeat(24) + 'a1'.repeat(20) + word(1000) + word(160) + word(3) + '616263'.padEnd(64, '0');
  const e = posted({ topics: ['0x', '0x' + word(5)], data, blockNumber: '0x10', transactionHash: '0xdead' });
  assert.deepEqual(e, { machine: 5, kind: null, index: 7, id: 'q7', queued: 7, source: 'queued', accumulator: '0x' + 'ab'.repeat(32), origin: '0x' + 'a1'.repeat(20), value: '1000', message: '0x616263', at: { block: 16, tx: '0xdead' }, settled: false });
});

test('a private commitment and the reveal that claims its escrowed wei name each other in the survey', () => {
  const s = sources();
  s.state.machines = [machine(0, 'coins', '0xc0')];
  const c = '0x' + 'cd'.repeat(32);
  s.state.timeline = [
    { ...message(0, 'coins', 0, 10, false), message_len: 48, escrow: { did: 'escrowed', index: 0, c } },
    { ...message(0, 'coins', 1, 11, false), source: 'marker' as const, id: '0xr', queued: null, escrow: { did: 'claimed', index: 0, indices: [0] } },
  ] as never;
  const { all } = survey(s);
  assert.deepEqual(all.map((e) => e.part), [{ role: 'commitment', state: 'claimed', entry: 0, by: 1 }, { role: 'reveal', of: 0 }]);
});

test("a batch's marker is a row for each of its entries, and the operator's pool follows, pooled", () => {
  const s = sources();
  s.state.machines = [{ ...machine(0, 'coins', '0xc0'), pending: { tip: null, entries: [{ asks: { what: 'transfer' }, outcome: { did: 'sent' } }] } }];
  const deposit = message(0, 'coins', 0, 10, true);
  const marker = { ...message(0, 'coins', 1, 12, false), source: 'marker' as const, entries: [{ asks: { what: 'transfer' } }, { asks: { what: 'withdrawal' } }] };
  const rejected = { ...message(0, 'coins', 2, 13, false), source: 'marker' as const, entries: [] };
  s.state.timeline = [deposit, marker, rejected];
  s.state.settlements = [settlement(0, 30, 1)];
  const { all, rows, machines } = survey(s);
  assert.equal(all.length, 3, 'a marker is one message of the run');
  const shown = (list: typeof rows) => list.map((e) => [e.index, e.entry ?? null, e.badge, (e as unknown as { asks?: { what: string } }).asks?.what ?? null]);
  const expected = [[0, null, 'finalized', null], [1, 0, 'posted', 'transfer'], [1, 1, 'posted', 'withdrawal'], [2, null, 'posted', null], [3, 0, 'pooled', 'transfer']];
  assert.deepEqual(shown(machines[0].rows), expected);
  assert.deepEqual(shown(rows), expected);
  assert.deepEqual(machines[0].heads.find((h) => h.name === 'posted')?.head, 2, 'a pooled entry is on no rung');
});

test("a shielded entry's own kind stays its own: the row is still the shielded app's", () => {
  const s = sources();
  s.cfg.apps = { ...s.cfg.apps, shielded: '0x5e' };
  const spend = { did: 'applied', kind: 'spend', tags: ['0x01', '0x02'], commitments: ['0x03', '0x04'], to: '0x', paid: '0' };
  s.state.machines = [{ ...machine(0, 'shielded', '0x5e'), pending: { tip: null, entries: [spend] } }];
  const marker = { ...message(0, 'shielded', 0, 12, false), source: 'marker' as const, entries: [spend, { did: 'nothing', why: 'a tag spent' }] };
  s.state.timeline = [marker];
  const { machines } = survey(s);
  const rows = machines[0].rows as unknown as { kind: string; entry_kind?: string; pooled?: boolean }[];
  assert.deepEqual(rows.map((r) => [r.kind, r.entry_kind ?? null, r.pooled ?? false]), [['shielded', 'spend', false], ['shielded', null, false], ['shielded', 'spend', true]]);
});
