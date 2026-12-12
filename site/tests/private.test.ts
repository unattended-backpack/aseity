import assert from 'node:assert/strict';
import { test } from 'node:test';
import { coins } from '../src/apps/coins/app.ts';
import { shielded } from '../src/apps/shielded/app.ts';
import { asked, came, cliReveal, partsOf, word } from '../src/lib/private.ts';
import type { Entry } from '../src/lib/types';

const at = { block: 1, tx: '0x' };
const entry = (index: number, source: Entry['source'], first_len: number, second_len: number, more: Partial<Entry> = {}) => ({
  machine: 0, kind: 'coins', index, id: source === 'queued' ? 'q' + index : '0x' + index, queued: source === 'queued' ? index : null,
  source, at, accumulator: '0x', settled: false, first_len, second_len, ...more,
});

test('a reveal opens the commitment just before it, and each names the other', () => {
  const parts = partsOf([entry(0, 'queued', 64, 0), entry(1, 'queued', 0, 32), entry(2, 'reveal', 64, 32)]);
  assert.equal(parts.get(0), undefined);
  assert.deepEqual(parts.get(1), { role: 'commitment', state: 'opened', reveal: 2 });
  assert.deepEqual(parts.get(2), { role: 'reveal', opens: 1, c: null });
  assert.equal(asked(parts.get(1)!), 'a private commitment, opened by #2');
  assert.equal(asked(parts.get(2)!), 'the reveal of #1');
});

test('a commitment with no reveal waits, and once settled alone is unopened', () => {
  assert.deepEqual(partsOf([entry(0, 'queued', 0, 32)]).get(0), { role: 'commitment', state: 'waiting' });
  const settled = partsOf([entry(0, 'queued', 0, 32, { settled: true }), entry(1, 'queued', 64, 0)]);
  assert.deepEqual(settled.get(0), { role: 'commitment', state: 'unopened' });
  assert.equal(asked(settled.get(0)!), 'a private commitment, unopened');
});

test("a Brainfuck commitment is told by its program's and input's lengths", () => {
  const program = (index: number, source: Entry['source'], program_len: number, input_len: number) =>
    ({ ...entry(index, source, 0, 0), first_len: undefined, second_len: undefined, kind: 'brainfuck', program_len, input_len });
  const parts = partsOf([program(0, 'queued', 0, 32), program(1, 'reveal', 40, 32), program(2, 'queued', 0, 31)]);
  assert.equal(parts.get(0)?.role, 'commitment');
  assert.equal(parts.get(1)?.role, 'reveal');
  assert.equal(parts.get(2), undefined);
});

test("the replica's own word is taken where it gives one", () => {
  const c = '0x' + 'ab'.repeat(32);
  const parts = partsOf([entry(4, 'queued', 0, 32, { opened: true }), entry(5, 'reveal', 64, 0, { reveals: c })]);
  assert.deepEqual(parts.get(4), { role: 'commitment', state: 'opened', reveal: 5 });
  assert.deepEqual(parts.get(5), { role: 'reveal', opens: 4, c });
});

test('a commitment is 0x and 64 hex digits', () => {
  assert.equal(word(' 0x' + 'AB'.repeat(32) + ' '), '0x' + 'ab'.repeat(32));
  assert.equal(word('0x' + 'ab'.repeat(31)), null);
  assert.equal(word('ab'.repeat(32)), null);
});

test("the CLI's reveal, pasted whole or as its two fields", () => {
  const printed = JSON.stringify({ first: '0x0102', node: '0xaabb', before: '0x00', opens: true });
  assert.deepEqual(cliReveal(printed), { first: '0x0102', node: '0xaabb' });
  assert.deepEqual(cliReveal('0x0102\n0xaabb'), { first: '0x0102', node: '0xaabb' });
  assert.deepEqual(cliReveal('0x, 0xaabb'), { first: '0x', node: '0xaabb' });
  assert.throws(() => cliReveal('{"first":"0x01"}'));
  assert.throws(() => cliReveal('0x0102 0xaabb 0xcc'));
  assert.throws(() => cliReveal('0x012 0xaabb'));
});

test('coins say a private commitment as what it is, and what came of its wei', () => {
  const who = (key: string) => key;
  const refunded = { ...entry(0, 'queued', 0, 32, { settled: true }), first: '0x', asks: { what: 'neither' as const },
    outcome: { did: 'refunded' as const, why: "its streams are of no kind's lengths", exit: 3 } };
  const message = { ...refunded, part: partsOf([refunded]).get(0) };
  assert.equal(coins.asks(message, who), 'a private commitment, unopened');
  assert.equal(coins.did(message), 'its wei paid back to its poster, exit 3');
  const deposit = { ...entry(1, 'queued', 64, 0), first: '0x', asks: { what: 'deposit' as const, owner: '0xa', salt: '0x', id: '0x01' },
    outcome: { did: 'deposited' as const, id: '0x0123456789ab', value: '100' } };
  assert.equal(coins.asks(deposit, who), 'deposit to 0xa');
  assert.equal(coins.did(deposit), 'a coin of 100, 0x01234567');
});

test("an opened commitment's sparse row, as the replica gives it, is said by its part alone", () => {
  // Coins and shielded give an opened commitment its lengths and outcome, and nothing of what it asks.
  const sparse = { ...entry(0, 'queued', 0, 32, { opened: true }), outcome: { did: 'opened by the reveal after it' as const } };
  const part = partsOf([{ ...sparse, first_len: undefined, second_len: undefined }]).get(0);
  assert.deepEqual(part, { role: 'commitment', state: 'opened', reveal: 1 });
  const row = { ...sparse, part } as never;
  assert.equal(coins.asks(row, (k) => k), 'a private commitment, opened by #1');
  assert.equal(coins.did(row), 'its wei goes with the reveal after it');
  assert.equal(shielded.asks(row, (k) => k), 'a private commitment, opened by #1');
  assert.equal(shielded.did(row), 'its wei goes with the reveal after it');
});

test('an unopened commitment that held no wei has nothing paid back', () => {
  assert.equal(came({ role: 'commitment', state: 'unopened' }, null, '0'), 'held no wei: nothing to pay back');
  assert.equal(came({ role: 'commitment', state: 'unopened' }, 2, '1000'), 'its 1,000 wei paid back to its poster, exit 2');
});
