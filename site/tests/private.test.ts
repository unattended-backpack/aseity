import assert from 'node:assert/strict';
import { test } from 'node:test';
import { coins } from '../src/apps/coins/app.ts';
import { shielded } from '../src/apps/shielded/app.ts';
import { asked, came, partsOf, word } from '../src/lib/private.ts';
import type { Entry } from '../src/lib/types';

const at = { block: 1, tx: '0x' };
const entry = (index: number, source: Entry['source'], first_len: number, second_len: number, more: Partial<Entry> = {}): Entry & { first_len: number; second_len: number } => ({
  machine: 0, kind: 'coins', index, id: source === 'queued' ? 'q' + index : '0x' + index, queued: source === 'queued' ? index : null,
  source, at, accumulator: '0x', settled: false, first_len, second_len, ...more,
});

test("a batch's reveals claim the entries their commitments put in the escrow, and each names the other", () => {
  const c = '0x' + 'ab'.repeat(32);
  const parts = partsOf([
    entry(0, 'queued', 0, 32, { escrow: { did: 'escrowed', index: 0, c } }),
    entry(1, 'queued', 64, 0),
    entry(2, 'queued', 0, 32, { escrow: { did: 'escrowed', index: 1 } }),
    entry(3, 'queued', 0, 32, { escrow: { did: 'escrowed', index: 2 } }),
    entry(4, 'marker', 0, 0, { escrow: { did: 'claimed', index: 0, indices: [0, 2] } }),
  ]);
  assert.equal(parts.get(1), undefined);
  assert.deepEqual(parts.get(0), { role: 'commitment', state: 'claimed', entry: 0, by: 4 });
  assert.deepEqual(parts.get(2), { role: 'commitment', state: 'waiting', entry: 1 });
  assert.deepEqual(parts.get(3), { role: 'commitment', state: 'claimed', entry: 2, by: 4 });
  assert.deepEqual(parts.get(4), { role: 'reveal', of: 0 });
  assert.equal(asked(parts.get(0)!), 'a private commitment, escrow entry 0, claimed by #4');
  assert.equal(asked(parts.get(2)!), 'a private commitment, escrow entry 1, waiting for its reveal');
  assert.equal(asked(parts.get(4)!), 'a batch with the reveal of #0');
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
  assert.equal(came(parts.get(1)!, 4), 'the Ether of #0 paid back to its poster, exit 4');
  assert.equal(came(parts.get(2)!), "no open entry of its poster's at that index: nothing changed");
});

test('a commitment is 0x and 64 hex digits', () => {
  assert.equal(word(' 0x' + 'AB'.repeat(32) + ' '), '0x' + 'ab'.repeat(32));
  assert.equal(word('0x' + 'ab'.repeat(31)), null);
  assert.equal(word('ab'.repeat(32)), null);
});

test('coins and shielded say a private commitment as what it is, and what came of its wei', () => {
  const who = (key: string) => key;
  const waiting = { ...entry(0, 'queued', 0, 32, { value: '100', escrow: { did: 'escrowed', index: 0 } }), first: '0x',
    asks: { what: 'neither' as const }, outcome: { did: 'escrowed' as const, index: 0 } };
  const message = { ...waiting, part: partsOf([waiting]).get(0) };
  assert.equal(coins.asks(message, who), 'a private commitment, escrow entry 0, waiting for its reveal');
  assert.equal(coins.did(message), 'its 0.0000000000000001 Ether held in the escrow until a reveal claims it or its poster cancels');
  assert.equal(shielded.asks(message as never, who), 'a private commitment, escrow entry 0, waiting for its reveal');
  const deposit = { ...entry(1, 'queued', 64, 0), first: '0x', asks: { what: 'deposit' as const, owner: '0xa', salt: '0x', id: '0x01' },
    outcome: { did: 'deposited' as const, id: '0x0123456789ab', value: '100' } };
  assert.equal(coins.asks(deposit, who), 'deposit to 0xa');
  assert.equal(coins.did(deposit), 'a coin of 0.0000000000000001 Ether, 0x01234567');
});
