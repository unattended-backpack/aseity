// The coins of a coins machine, each named by its id: fixed by the message that made it, never used twice.

/** The first eight hex digits of an id: enough to tell coins apart at a glance. */
export const tag = (id: string) => id.slice(0, 10);

/**
 * The coins a transfer of `sum` spends: one coin that covers it, or failing that the two largest, since a transfer
 * spends at most two. Null if none do. `owned` is each coin's id and value in wei, as decimal text (a uint256).
 */
export function pick(owned: [id: string, value: string][], sum: bigint): [string, string] | null {
  const sorted = owned.map(([id, value]) => [id, BigInt(value)] as const).sort((a, b) => (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  const one = sorted.find(([, value]) => value >= sum);
  if (one) return [one[0], one[0]];
  const two = sorted.slice(-2);
  return two.length === 2 && two[0][1] + two[1][1] >= sum ? [two[0][0], two[1][0]] : null;
}

/** What coins are worth together, in wei. */
export const worth = (owned: [id: string, value: string][]) => owned.reduce((sum, [, value]) => sum + BigInt(value), 0n);
