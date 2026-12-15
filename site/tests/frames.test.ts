import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { test } from 'node:test';
import { readHello, readRoot, readStatus, refusal, seen } from '../src/lib/frames.ts';

const HUB = '0x' + 'aB'.repeat(20);
const VERIFIER = '0x' + 'Cd'.repeat(20);
const OTHER = '0x' + '11'.repeat(20);
const advance = { to: VERIFIER, data: '0x7b67a6d7' + '00'.repeat(64), gas: '0x9d8c3f' };
const settle = { to: HUB, data: '0x0d534205' + '00'.repeat(64), gas: '0x17135' };
const root = (transactions: unknown[], more = {}) => readRoot({ id: 'root-1', steps: [{ machine: 0, before: '0x01', after: '0x02' }], transactions, ...more });

test('a real settlement may be sent', () => {
  assert.equal(refusal(root([advance, advance, settle]), HUB, VERIFIER), null);
});

test('nothing else may be', () => {
  const no = (transactions: unknown[], why: RegExp, more = {}) => assert.match(refusal(root(transactions, more), HUB, VERIFIER) ?? 'sent', why);
  // To someone else: a token's transfer, say, hidden among the rest.
  no([advance, { to: OTHER, data: '0xa9059cbb' + '00'.repeat(64), gas: '0x10000' }, settle], /a transaction to 0x1111/);
  // To the hub, to post.
  no([{ ...settle, data: '0x12345678' }], /does not settle/);
  no([{ ...settle, data: '0x' }], /does not settle/);
  // The settle of the hub before runs and queues, and a staging call of the hub before posted batches.
  no([{ ...settle, data: '0xfb27c8de' + '00'.repeat(64) }], /does not settle/);
  no([{ ...settle, data: '0x85fd63cd' + '00'.repeat(64) }], /does not settle/);
  // No address: a contract made.
  no([{ data: '0x6000' }], /a transaction to 0x/);
  no([{ ...advance, data: 'nonsense' }], /no|none/);
  // At most 64, two a step and one a fact: 66 for this root's one step.
  no(Array(67).fill(advance), /67 transactions/);
  no([], /no transaction/);
  no([settle], /no step/, { steps: [] });
  no([settle], /no step/, { id: undefined });
});

test('neither value nor gas is the operator\'s to name', () => {
  const [t] = root([{ ...settle, value: '0xffff', from: OTHER }, { ...settle, gas: null }]).transactions;
  assert.deepEqual(Object.keys(t).sort(), ['data', 'to']);
});

test("the operator's word goes no further than proven", () => {
  const r = readStatus({ machines: [{ index: 0, proven: 3, broken: null }], messages: [{ machine: 0, id: 'q0', status: 'settled' }, { machine: 0, id: 'q1', status: 'proven' }], request: null });
  assert.deepEqual(r.messages.map((m) => m.status), ['posted', 'proven']);
});

test('what is not in shape is left out', () => {
  for (const frame of [{}, { machines: 7, messages: 'x', request: [] }, { machines: [null, 5], messages: [null], request: { stage: 'nonsense' } }]) {
    const op = seen(readHello({ limits: null, hub: {} }), readStatus(frame));
    assert.equal(op.landing, null);
    assert.ok(Array.isArray(op.hub.timeline));
  }
});

test('a settlement asked for, as the page shows one', () => {
  const r = readStatus({ machines: [], messages: [{ machine: 1, id: 'q4', status: 'proven' }, { machine: 2, id: 'q0', status: 'posted' }], request: { stage: 'closing', id: null, note: 'joining', error: null, machines: [1] } });
  const op = seen(readHello({ protocol: 1, chain: 1337, hub: HUB, limits: { machines: 16 } }), r);
  assert.equal(op.landing?.stage, 'closing');
  assert.equal(op.landing?.stats.messages, 1);
  assert.equal(op.chain.hub, HUB.toLowerCase());
});

// The last landing forge recorded on this machine, if there is one: what a real operator asks to be sent.
const recorded = new URL('../../contracts/broadcast/HubLand.s.sol/1337/run-latest.json', import.meta.url);
test('the last landing recorded here may be sent', { skip: !existsSync(recorded) }, () => {
  const sent = JSON.parse(readFileSync(recorded, 'utf8')).transactions.map((t: { transaction: { to: string; input: string; gas: string } }) => ({ to: t.transaction.to, data: t.transaction.input, gas: null }));
  assert.equal(refusal(root(sent), sent.at(-1).to, sent[0].to), null);
});

test("an operator's network is counts, or nothing", () => {
  const on = readStatus({ machines: [], messages: [], request: null, network: { peers: 3, relayed: 5, refused: 1, fetched: 2, served: 4, spans: 1 } });
  assert.deepEqual(on.network, { peers: 3, relayed: 5, refused: 1, fetched: 2, served: 4, spans: 1 });
  assert.equal(seen(readHello({ hub: '0x01', limits: {} }), on).network?.peers, 3);
  assert.equal(readStatus({ machines: [], messages: [], request: null, network: null }).network, null);
  assert.equal(readStatus({ machines: [], messages: [], request: null }).network, null);
  assert.deepEqual(readStatus({ machines: [], messages: [], request: null, network: { peers: 'many' } }).network, { peers: 0, relayed: 0, refused: 0, fetched: 0, served: 0, spans: 0 });
});

test("a batch's calls go out in as few transactions as each fits", async () => {
  const { groupsOf } = await import('../src/lib/groups.ts');
  const call = (bytes: number) => ({ data: ('0x' + '00'.repeat(bytes)) as `0x${string}` });
  // The proof's two parts, the entries in one call, the close, the post: two transactions.
  assert.deepEqual(groupsOf([call(98_404), call(30_000), call(9_000), call(36), call(400)]), [1, 4]);
  assert.deepEqual(groupsOf([call(500)]), [1]);
  assert.deepEqual(groupsOf(Array.from({ length: 20 }, () => call(100))), [16, 4], 'at most sixteen calls to a transaction');
  assert.deepEqual(groupsOf([call(112_000), call(1)]), [1, 1]);
});
