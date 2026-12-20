import assert from 'node:assert/strict';
import { test } from 'node:test';
import { slowDown, tooWide } from '../src/lib/refusals.ts';

const refused = (message: string, code?: number) => Object.assign(new Error(message), { code });

test('a node that allows fewer blocks says how many, or is asked for half', () => {
  assert.equal(tooWide(refused('log query range must not exceed 25 blocks', -32000)), 25);
  assert.equal(tooWide(refused('block range is too wide: max 10,000 blocks')), 10000);
  assert.equal(tooWide(refused('query exceeds max block range 100000.', -32602)), 100000);
  assert.equal(tooWide(refused('query returned more than 10000 results', -32005)), 0);
  assert.equal(tooWide(refused('Log response size exceeded. You can make eth_getLogs requests with up to a 2K block range')), 0);
  assert.equal(tooWide(refused('too many requests', 429)), null);
  assert.equal(tooWide(refused('execution reverted')), null);
});

test('a node that wants to be asked less often is waited for, and one that wants less is not', () => {
  assert.equal(slowDown(refused('too many requests', 429)), true);
  assert.equal(slowDown(refused('Request is being rate limited.', -32005)), true);
  assert.equal(slowDown(refused('daily request count exceeded')), true);
  assert.equal(slowDown(refused('query returned more than 10000 results', -32005)), false);
  assert.equal(slowDown(refused('log query range must not exceed 25 blocks', -32000)), false);
  assert.equal(slowDown(refused('header not found')), false);
});
