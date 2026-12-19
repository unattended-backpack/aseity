// The coins of a coins machine, each named by its id: fixed by the message that made it, never used twice.
import { etherExact, number, short } from '../../lib/format.ts';
/** Whose a key is, by name, where known. */
type Named = { name: string } | undefined;
import type { Coin } from './app';

/** A coin as a cell of the strip. */
export interface Cell {
  id: string;
  kind: string;
  value: string;
  owner: string;
  title: string;
}

/** The first eight hex digits of an id: enough to tell coins apart at a glance. */
export const tag = (id: string) => id.slice(0, 10);

/** The coins as cells: this browser's wallets' first, then the largest, then by id. */
export function cellsOf(coins: Coin[], walletOf: (key: string) => Named): Cell[] {
  const mine = (coin: Coin) => (walletOf(coin.owner) ? 0 : 1);
  return [...coins]
    .sort((a, b) => mine(a) - mine(b) || (BigInt(b.value) > BigInt(a.value) ? 1 : BigInt(b.value) < BigInt(a.value) ? -1 : 0) || (a.id < b.id ? -1 : 1))
    .map((coin) => {
      const wallet = walletOf(coin.owner);
      return {
        id: coin.id, kind: 'live' + (wallet ? ' mine' : ''), value: etherExact(coin.value),
        owner: wallet ? wallet.name : short(coin.owner).slice(0, 10) + '…',
        title: 'Coin ' + coin.id + ': ' + etherExact(coin.value) + ' Ether, owned by ' + (wallet ? wallet.name + ', ' : '') + coin.owner,
      };
    });
}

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
