// How far along each message is, strongest first. Posted is the hub's word and proven the prover's; from landed on it
// is Ethereum's: the status of the block in which the hub verified the message's proof. What each rung says of a
// message stays true of it on every stronger rung, as a chip speaks for every message up to its own.
import { number } from './format.ts';
import type { Status } from './types';

export const RUNGS = ['finalized', 'safe', 'landed', 'proven', 'posted'] as const;
export type Rung = (typeof RUNGS)[number];
/** What a message's badge says: its rung, or what is being done to it. */
export type Badge = Rung | 'proving' | 'settling' | 'pooled';

export const HINT: Record<Rung, string> = {
  finalized: 'proof in a finalized Ethereum block, irreversible',
  safe: 'proof in an Ethereum block that is safe, very unlikely to revert',
  landed: 'proof verified by the hub on Ethereum',
  proven: 'proof made',
  posted: 'in the inbox on Ethereum',
};

/** The rung each of the operator's statuses has reached. */
export const REACHED: Record<Status, Rung> = { posted: 'posted', proving: 'posted', proven: 'proven', settling: 'proven', settled: 'landed' };

/** Ethereum's safe and finalized blocks: null while nobody has told us, and -1 when the chain says it has none yet. */
export interface Ethereum {
  safe: number | null;
  finalized: number | null;
}
export const told = (e: Ethereum) => e.safe !== null && e.finalized !== null;
export function rungAt(block: number, e: Ethereum): Rung {
  if (e.safe === null || e.finalized === null) return 'landed';
  return block <= e.finalized ? 'finalized' : block <= e.safe ? 'safe' : 'landed';
}

/** The last message on a rung, with every message before it at least as far: null when there is none. */
export interface Head {
  name: Rung;
  head: number | null;
}

/** A machine's heads, strongest first. A rung nobody here can speak for is left out. */
export function headsOf(messages: { index: number; rung: Rung }[], speak: { ethereum: boolean; prover: boolean }): Head[] {
  return RUNGS.map((name, i) => {
    let head: number | null = null;
    for (const e of messages) {
      if (RUNGS.indexOf(e.rung) > i) break;
      head = e.index;
    }
    return { name, head };
  }).filter(({ name }) => (speak.ethereum || (name !== 'safe' && name !== 'finalized')) && (speak.prover || name !== 'proven'));
}

/**
 * Vigil's telescoping: the strongest always shows, and a weaker one only when it, or one weaker still, is ahead of
 * every stronger. So a machine with everything finalized is one chip, and a new message opens them all.
 */
export function telescope(heads: Head[]): Head[] {
  const at = heads.map(({ head }) => head ?? -1);
  let last = 0;
  for (let i = 1; i < at.length; i++) if (at[i] > Math.max(...at.slice(0, i))) last = i;
  return heads.slice(0, last + 1);
}

/** A chip's words. A landed one says why it goes no further when that is not the chain's own word on its block. */
export function says({ name, head }: Head, e: Ethereum, trouble: string | null): string {
  if (head === null) return 'No message yet: ' + HINT[name];
  const why = name !== 'landed' ? ''
    : trouble ? '; asked whether that block is safe or finalized, the chain did not answer: ' + trouble
    : !told(e) ? '; the chain has not said whether that block is safe or finalized'
    : e.safe! < 0 ? '; the chain says no block is safe yet'
    : '';
  return (head > 0 ? 'Every message through ' : 'Message ') + number(head) + ': ' + HINT[name] + why;
}
