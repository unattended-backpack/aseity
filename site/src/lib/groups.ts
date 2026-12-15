// How a batch's calls go out as transactions: as many to a transaction as fit (Ark's `ark.groups`).
import type { Hex } from './types';

/** The most calldata one transaction of a batch carries, and the most calls: as Ark takes a group. */
const GROUP_BYTES = 112_000;
const GROUP_CALLS = 16;

/** How many of `calls` each transaction sends, in order: as many as fit. */
export function groupsOf(calls: { data: Hex }[]): number[] {
  const groups: number[] = [];
  let [count, bytes] = [0, 0];
  for (const c of calls) {
    const size = (c.data.length - 2) / 2;
    if (count && (bytes + size > GROUP_BYTES || count === GROUP_CALLS)) {
      groups.push(count);
      [count, bytes] = [0, 0];
    }
    count += 1;
    bytes += size;
  }
  if (count) groups.push(count);
  return groups;
}

