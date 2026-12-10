// The coins of a coins machine, each named by its id: fixed by the message that made it, never used twice.
import { number, short } from '../../lib/format.ts';
import type { Wallet } from '../../lib/types';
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
export function cellsOf(coins: Coin[], walletOf: (key: string) => Wallet | undefined): Cell[] {
  const mine = (coin: Coin) => (walletOf(coin.owner) ? 0 : 1);
  return [...coins]
    .sort((a, b) => mine(a) - mine(b) || b.value - a.value || (a.id < b.id ? -1 : 1))
    .map((coin) => {
      const wallet = walletOf(coin.owner);
      return {
        id: coin.id, kind: 'live' + (wallet ? ' mine' : ''), value: number(coin.value),
        owner: wallet ? wallet.name : short(coin.owner).slice(0, 10) + '…',
        title: 'Coin ' + coin.id + ': ' + number(coin.value) + ', owned by ' + (wallet ? wallet.name + ', ' : '') + coin.owner,
      };
    });
}

/**
 * The coins a transfer of `sum` spends: one coin that covers it, or failing that the two largest, since a transfer
 * spends at most two. Null if none do. `owned` is each coin's id and value.
 */
export function pick(owned: [id: string, value: number][], sum: number): [string, string] | null {
  const sorted = [...owned].sort((a, b) => a[1] - b[1]);
  const one = sorted.find(([, value]) => value >= sum);
  if (one) return [one[0], one[0]];
  const two = sorted.slice(-2);
  return two.length === 2 && two[0][1] + two[1][1] >= sum ? [two[0][0], two[1][0]] : null;
}

export const worth = (owned: [id: string, value: number][]) => owned.reduce((sum, [, value]) => sum + value, 0);
