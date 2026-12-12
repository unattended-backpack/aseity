import assert from 'node:assert/strict';
import { test } from 'node:test';
import { coins } from '../src/apps/coins/app.ts';
import { shielded } from '../src/apps/shielded/app.ts';
import { asked, came, cliReveal, entryOf, partsOf, word } from '../src/lib/private.ts';
import type { Entry } from '../src/lib/types';

const at = { block: 1, tx: '0x' };
const entry = (index: number, source: Entry['source'], first_len: number, second_len: number, more: Partial<Entry> = {}): Entry & { first_len: number; second_len: number } => ({
  machine: 0, kind: 'coins', index, id: source === 'queued' ? 'q' + index : '0x' + index, queued: source === 'queued' ? index : null,
  source, at, accumulator: '0x', settled: false, first_len, second_len, ...more,
});

test('a reveal claims the entry its commitment put in the escrow, wherever it comes, and each names the other', () => {
  const c = '0x' + 'ab'.repeat(32);
  const parts = partsOf([
    entry(0, 'queued', 0, 32, { escrow: { did: 'escrowed', index: 0, c } }),
    entry(1, 'queued', 64, 0),
    entry(2, 'queued', 0, 32, { escrow: { did: 'escrowed', index: 1 } }),
    entry(3, 'reveal', 64, 32, { reveals: c, escrow: { did: 'claimed', index: 0 } }),
  ]);
  assert.equal(parts.get(1), undefined);
  assert.deepEqual(parts.get(0), { role: 'commitment', state: 'claimed', entry: 0, by: 3 });
  assert.deepEqual(parts.get(2), { role: 'commitment', state: 'waiting', entry: 1 });
  assert.deepEqual(parts.get(3), { role: 'reveal', of: 0, c });
  assert.equal(asked(parts.get(0)!), 'a private commitment, escrow entry 0, claimed by #3');
  assert.equal(asked(parts.get(2)!), 'a private commitment, escrow entry 1, waiting for its reveal');
  assert.equal(asked(parts.get(3)!), 'the reveal of #0');
  const run = [entry(0, 'queued', 0, 32, { escrow: { did: 'escrowed', index: 0, c } })];
  assert.equal(entryOf(run, c), 0);
  assert.equal(entryOf([...run, entry(1, 'reveal', 64, 32, { escrow: { did: 'claimed', index: 0 } })], c), null);
  // A copy of `c` posted first with 1 wei is passed over by the entry of the poster's 9.
  const copied = [
    entry(0, 'queued', 0, 32, { value: '1', escrow: { did: 'escrowed', index: 0, c } }),
    entry(1, 'queued', 0, 32, { value: '9', escrow: { did: 'escrowed', index: 1, c } }),
  ];
  assert.equal(entryOf(copied, c), 0);
  assert.equal(entryOf(copied, c, '9'), 1);
  assert.equal(entryOf(copied, c, '5'), null);
});

test('a cancel pays its entry back, and one of no open entry of its poster changes nothing', () => {
  const parts = partsOf([
    entry(0, 'queued', 0, 32, { escrow: { did: 'escrowed', index: 0 } }),
    entry(1, 'queued', 8, 32, { escrow: { did: 'cancelled', index: 0 } }),
    entry(2, 'queued', 8, 32, { escrow: { did: 'idle', index: null } }),
  ]);
  assert.deepEqual(parts.get(0), { role: 'commitment', state: 'cancelled', entry: 0, by: 1 });
  assert.deepEqual(parts.get(1), { role: 'cancel', of: 0 });
  assert.deepEqual(parts.get(2), { role: 'cancel', of: null });
  assert.equal(came(parts.get(1)!, 4), 'the wei of #0 paid back to its poster, exit 4');
  assert.equal(came(parts.get(2)!), "no open entry of its poster's at that index: nothing changed");
});

test('a commitment is 0x and 64 hex digits', () => {
  assert.equal(word(' 0x' + 'AB'.repeat(32) + ' '), '0x' + 'ab'.repeat(32));
  assert.equal(word('0x' + 'ab'.repeat(31)), null);
  assert.equal(word('ab'.repeat(32)), null);
});

test("the CLI's reveal, pasted whole or as its three fields", () => {
  const printed = JSON.stringify({ first: '0x0102', node: '0xaabb', before: '0x00', opens: '0x' + 'cc'.repeat(32), entry: 3 });
  assert.deepEqual(cliReveal(printed), { first: '0x0102', node: '0xaabb', entry: 3 });
  assert.deepEqual(cliReveal('0x0102\n0xaabb\n3'), { first: '0x0102', node: '0xaabb', entry: 3 });
  assert.deepEqual(cliReveal('0x, 0xaabb, 0'), { first: '0x', node: '0xaabb', entry: 0 });
  assert.throws(() => cliReveal('{"first":"0x01","node":"0xaabb"}'), 'a reveal names its entry');
  assert.throws(() => cliReveal('0x0102 0xaabb'));
  assert.throws(() => cliReveal('0x0102 0xaabb 0xcc'));
  assert.throws(() => cliReveal('0x0102 0xaabb 3 4'));
  assert.throws(() => cliReveal('0x012 0xaabb 3'));
});

test('coins and shielded say a private commitment as what it is, and what came of its wei', () => {
  const who = (key: string) => key;
  const waiting = { ...entry(0, 'queued', 0, 32, { value: '100', escrow: { did: 'escrowed', index: 0 } }), first: '0x',
    asks: { what: 'neither' as const }, outcome: { did: 'escrowed' as const, index: 0 } };
  const message = { ...waiting, part: partsOf([waiting]).get(0) };
  assert.equal(coins.asks(message, who), 'a private commitment, escrow entry 0, waiting for its reveal');
  assert.equal(coins.did(message), 'its 100 wei held in the escrow until a reveal claims it or its poster cancels');
  assert.equal(shielded.asks(message as never, who), 'a private commitment, escrow entry 0, waiting for its reveal');
  const deposit = { ...entry(1, 'queued', 64, 0), first: '0x', asks: { what: 'deposit' as const, owner: '0xa', salt: '0x', id: '0x01' },
    outcome: { did: 'deposited' as const, id: '0x0123456789ab', value: '100' } };
  assert.equal(coins.asks(deposit, who), 'deposit to 0xa');
  assert.equal(coins.did(deposit), 'a coin of 100, 0x01234567');
});
