import assert from 'node:assert/strict';
import { test } from 'node:test';
import { other } from '../src/apps/other/app.ts';
import { standardReading } from '../src/apps/other/standard.ts';

const tag = (text: string) => Buffer.from(text).toString('hex').padEnd(32, '0');
const word = (n: number) => n.toString(16).padStart(64, '0');

test("a message whose head is the standard's tag is read as the standard reads it, on any machine", () => {
  assert.equal(standardReading('0x' + tag('pcs/priv') + word(7))?.short, 'a private commitment');
  assert.match(standardReading('0x' + tag('pcs/priv') + word(7))!.long, /^A private commitment to 0x0+7: under the standard/);
  assert.equal(standardReading('0x' + tag('pcs/cncl') + word(3))?.short, 'a cancel of escrow entry 3');
  assert.equal(standardReading('0x' + tag('pcs/priv') + 'ab')?.short, 'tagged pcs/priv, 17 bytes: paid back');
  assert.equal(standardReading('0x' + Buffer.from('pcs/cncl').toString('hex'))?.short, 'tagged pcs/cncl, 8 bytes: paid back');
});

test('any other message is left to the machine', () => {
  assert.equal(standardReading('0x'), null);
  assert.equal(standardReading('0x' + Buffer.from('hello, machine 3').toString('hex')), null);
  assert.equal(standardReading('0x' + tag('pcs/privx') + word(1)), null);
  assert.equal(other.asks({ message: '0x' + tag('pcs/cncl') + word(0) } as never, null as never), 'a cancel of escrow entry 0');
});
