import assert from 'node:assert/strict';
import { test } from 'node:test';
import { bytes, clipped, hexOf, listed, plural, seconds, short, text, typedHex, utf8 } from '../src/lib/format.ts';

test('bytes and hex are each other', () => {
  assert.deepEqual(bytes('0x00ff10'), new Uint8Array([0, 255, 16]));
  assert.equal(hexOf(bytes('0x00ff10')), '0x00ff10');
  assert.equal(bytes('0x').length, 0);
});

test('bytes as text: what does not print is a dot, and a clipped one says so', () => {
  assert.equal(text(hexOf(utf8('a\nb'))), 'a\nb');
  assert.equal(text('0x00417f'), '·A·');
  assert.equal(clipped('0x4142', 2), 'AB');
  assert.equal(clipped('0x4142', 9), 'AB …');
});

test('hex someone typed', () => {
  assert.equal(hexOf(typedHex(' 0xAB cd\n')), '0xabcd');
  assert.equal(typedHex('').length, 0);
  for (const bad of ['abc', '0xzz', 'hello!']) assert.throws(() => typedHex(bad), /not hex/);
});

test('numbers and lists in words', () => {
  assert.equal(plural(1, 'leaf', 'leaves'), '1 leaf');
  assert.equal(plural(4200, 'leaf', 'leaves'), '4,200 leaves');
  assert.equal(plural(0, 'coin'), '0 coins');
  assert.deepEqual([[], ['a'], ['a', 'b'], ['a', 'b', 'c']].map(listed), ['', 'a', 'a and b', 'a, b and c']);
  assert.deepEqual([3.14, 14.2, 66].map(seconds), ['3.1 s', '14 s', '1 min 6 s']);
  assert.equal(short('0x' + 'ab'.repeat(32)), '0xabababab…abababab');
  assert.equal(short(null), '');
});
