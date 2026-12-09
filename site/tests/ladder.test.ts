import assert from 'node:assert/strict';
import { test } from 'node:test';
import { headsOf, rungAt, says, telescope, type Head, type Rung } from '../src/lib/ladder.ts';

const everyone = { ethereum: true, prover: true };
const on = (...rungs: Rung[]) => rungs.map((rung, index) => ({ index, rung }));
const chips = (...rungs: Rung[]) => telescope(headsOf(on(...rungs), everyone)).map(({ name, head }) => `${name} ${head}`);

test('a block is what Ethereum has said it is', () => {
  const said = { safe: 20, finalized: 10 };
  assert.deepEqual([10, 11, 20, 21].map((block) => rungAt(block, said)), ['finalized', 'safe', 'safe', 'landed']);
  assert.equal(rungAt(5, { safe: null, finalized: null }), 'landed');
  assert.equal(rungAt(5, { safe: -1, finalized: -1 }), 'landed');
});

test('everything finalized is one chip', () => {
  assert.deepEqual(chips('finalized', 'finalized'), ['finalized 1']);
});

test('a new message opens every chip down to its own', () => {
  assert.deepEqual(chips('finalized', 'finalized', 'proven'), ['finalized 1', 'safe 1', 'landed 1', 'proven 2']);
  assert.deepEqual(chips('finalized', 'posted'), ['finalized 0', 'safe 0', 'landed 0', 'proven 0', 'posted 1']);
});

test('a chip speaks for every message up to its own, so one behind holds it back', () => {
  assert.deepEqual(chips('landed', 'posted', 'proven'), ['finalized null', 'safe null', 'landed 0', 'proven 0', 'posted 2']);
});

test('no message at all is the strongest chip, at none', () => {
  assert.deepEqual(chips(), ['finalized null']);
});

test('a rung nobody can speak for is left out', () => {
  const names = (speak: typeof everyone) => headsOf(on('posted'), speak).map(({ name }: Head) => name);
  assert.deepEqual(names({ ethereum: false, prover: true }), ['landed', 'proven', 'posted']);
  assert.deepEqual(names({ ethereum: true, prover: false }), ['finalized', 'safe', 'landed', 'posted']);
});

test('what a chip says', () => {
  const said = { safe: 20, finalized: 10 }, unsaid = { safe: null, finalized: null };
  assert.equal(says({ name: 'posted', head: null }, said, null), 'No message yet: in the inbox on Ethereum');
  assert.equal(says({ name: 'posted', head: 0 }, said, null), 'Message 0: in the inbox on Ethereum');
  assert.equal(says({ name: 'landed', head: 7 }, said, null), 'Every message through 7: proof verified by the hub on Ethereum');
  assert.match(says({ name: 'landed', head: 7 }, unsaid, null), /^Every message through 7: .*has not said/);
  // A chain that could not be asked says why; one that has no safe block yet says so.
  assert.match(says({ name: 'landed', head: 7 }, said, 'too many requests'), /did not answer: too many requests$/);
  assert.match(says({ name: 'landed', head: 7 }, { safe: -1, finalized: -1 }, null), /no block is safe yet$/);
  assert.doesNotMatch(says({ name: 'safe', head: 7 }, said, 'too many requests'), /did not answer/);
});
