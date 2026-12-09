// The slots of a coins machine, filled in order and never used twice.
import { number } from '../../lib/format.ts';
import type { Wallet } from '../../lib/types';
import type { CoinsTip } from './app';

export const SLOTS = 2 ** 32;

export interface Slot {
  slot: number;
  kind: string;
  value: string;
  owner: string;
  title: string;
}

/** The slots from `from` up to `to`, and what is in each. */
export function slotsOf(tip: CoinsTip, from: number, to: number, walletOf: (key: string) => Wallet | undefined): Slot[] {
  const held = new Map(tip.coins.map((coin) => [coin.slot, coin]));
  // The replica lists the first coins: past the last one listed, a used slot may hold a coin or not.
  const known = tip.coins.length < tip.live ? (tip.coins.length ? tip.coins[tip.coins.length - 1].slot + 1 : 0) : tip.count;
  const out: Slot[] = [];
  for (let slot = from; slot < to; slot++) {
    const coin = held.get(slot);
    if (coin) {
      const mine = walletOf(coin.owner);
      out.push({
        slot, kind: 'live' + (mine ? ' mine' : ''), value: number(coin.value), owner: mine ? mine.name : coin.owner.slice(0, 10) + '…',
        title: 'Slot ' + number(slot) + ': ' + number(coin.value) + ', owned by ' + (mine ? mine.name + ', ' : '') + coin.owner,
      });
    } else if (slot === tip.count) out.push({ slot, kind: 'free next', value: '', owner: 'next', title: 'The next coin goes here' });
    else if (slot > tip.count) out.push({ slot, kind: 'free', value: '', owner: '', title: 'Empty' });
    else if (slot < known) out.push({ slot, kind: 'spent', value: 'spent', owner: '', title: 'The coin that was here has been spent: a slot is never used twice' });
    else out.push({ slot, kind: 'unknown', value: '?', owner: '', title: 'Not listed' });
  }
  return out;
}

/**
 * The slots a transfer of `sum` spends: one coin that covers it, or failing that the two largest, since a transfer
 * spends at most two. Null if none do. `owned` is each coin's slot and value.
 */
export function pick(owned: [slot: number, value: number][], sum: number): [number, number] | null {
  const sorted = [...owned].sort((a, b) => a[1] - b[1]);
  const one = sorted.find(([, value]) => value >= sum);
  if (one) return [one[0], one[0]];
  const two = sorted.slice(-2);
  return two.length === 2 && two[0][1] + two[1][1] >= sum ? [two[0][0], two[1][0]] : null;
}

export const worth = (owned: [slot: number, value: number][]) => owned.reduce((sum, [, value]) => sum + value, 0);
