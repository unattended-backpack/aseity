import assert from 'node:assert/strict';
import { test } from 'node:test';
import { addresses, allowed } from '../src/lib/address.ts';

test("a WebSocket's address is taken as it is", () => {
  assert.deepEqual(addresses(' ws://127.0.0.1:18551 '), ['ws://127.0.0.1:18551']);
  assert.deepEqual(addresses('wss://op.example/hub?x=1'), ['wss://op.example/hub?x=1']);
});

test("the address of an operator's page means the port after it, then that one", () => {
  assert.deepEqual(addresses('http://127.0.0.1:18550/'), ['ws://127.0.0.1:18551', 'ws://127.0.0.1:18550']);
  assert.deepEqual(addresses('https://op.example'), ['wss://op.example']);
  assert.deepEqual(addresses('localhost:18550'), ['ws://localhost:18551', 'ws://localhost:18550']);
  assert.deepEqual(addresses('op.example'), ['wss://op.example']);
});

test('what is no address is refused', () => {
  for (const typed of ['ftp://op.example', 'javascript://x', 'not an address', 'ws://']) assert.throws(() => addresses(typed), Error, typed);
});

test('a page served over https opens a plain address only on its own machine', () => {
  assert.equal(allowed('ws://op.example', 'http:'), true);
  assert.equal(allowed('ws://op.example', 'https:'), false);
  assert.equal(allowed('ws://127.evil.example', 'https:'), false);
  assert.equal(allowed('wss://op.example', 'https:'), true);
  assert.equal(allowed('ws://127.0.0.1:1', 'https:'), true);
});
