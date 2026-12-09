import assert from 'node:assert/strict';
import { test } from 'node:test';
import { knownCells, reader, RING, ring } from '../src/apps/brainfuck/tape.ts';
import { pick, slotsOf } from '../src/apps/coins/slots.ts';

const hashes = { configuration: '0x', inbox: '0x', position: 0 };

test('the tape is a ring', () => {
  assert.deepEqual([-1, 0, RING, RING + 3].map(ring), [RING - 1, 0, 0, 3]);
});

test('a cell past the last one listed is unknown only if some are left out', () => {
  const all = { ...hashes, dp: 0, cells: [[0, 5], [9, 7]] as [number, number][], nonzero: 2 };
  assert.deepEqual([0, 3, 9, 10].map(reader(all)), [5, 0, 7, 0]);
  const some = { ...all, nonzero: 3 };
  assert.equal(knownCells(some), 10);
  assert.deepEqual([3, 9, 10].map(reader(some)), [0, 7, null]);
});

test('the coins a transfer spends: the smallest that covers it, or the two largest', () => {
  const owned: [number, number][] = [[0, 100], [1, 30], [2, 64]];
  assert.deepEqual(pick(owned, 30), [1, 1]);
  assert.deepEqual(pick(owned, 31), [2, 2]);
  assert.deepEqual(pick(owned, 150), [2, 0]);
  assert.equal(pick(owned, 165), null);
  assert.equal(pick([], 1), null);
});

test('the slots: coins, spent ones, the next, and the empty', () => {
  const tip = { ...hashes, count: 3, live: 1, supply: 5, coins: [{ slot: 1, owner: '0xa', value: 5 }] };
  const kinds = (t: typeof tip) => slotsOf(t, 0, 5, () => undefined).map((s) => s.kind);
  assert.deepEqual(kinds(tip), ['spent', 'live', 'spent', 'free next', 'free']);
  assert.deepEqual(kinds({ ...tip, live: 2 }), ['spent', 'live', 'unknown', 'free next', 'free']);
  const mine = slotsOf(tip, 1, 2, (key) => ({ name: 'Alice', secret: '', key }));
  assert.deepEqual([mine[0].kind, mine[0].owner], ['live mine', 'Alice']);
});
