import assert from 'node:assert/strict';
import { test } from 'node:test';
import { knownCells, reader, RING, ring } from '../src/apps/brainfuck/tape.ts';
import { pick, worth } from '../src/apps/coins/held.ts';
import { number } from '../src/lib/format.ts';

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
  const owned: [string, string][] = [['0xa0', '100'], ['0xa1', '30'], ['0xa2', '64']];
  assert.deepEqual(pick(owned, 30n), ['0xa1', '0xa1']);
  assert.deepEqual(pick(owned, 31n), ['0xa2', '0xa2']);
  assert.deepEqual(pick(owned, 150n), ['0xa2', '0xa0']);
  assert.equal(pick(owned, 165n), null);
  assert.equal(pick([], 1n), null);
});

test('coins worth ether: wei past a JavaScript number, exactly', () => {
  const owned: [string, string][] = [['0xb0', '1000000000000000001'], ['0xb1', '1000000000000000000']];
  assert.equal(worth(owned), 2000000000000000001n);
  assert.deepEqual(pick(owned, 100000000000000000n), ['0xb1', '0xb1']);
  assert.deepEqual(pick(owned, 1000000000000000001n), ['0xb0', '0xb0']);
  assert.deepEqual(pick(owned, 2000000000000000001n), ['0xb1', '0xb0']);
  assert.equal(number('1000000000000000001'), '1,000,000,000,000,000,001');
});

