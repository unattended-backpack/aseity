// The exits a machine's vault has paid, read from its logs: `Executed(index, to, value)` and `Abandoned(index, owner,
// payee, value)`. For a machine this page does not run, these are all it can know of its exits: the rest stand in its
// outbox, which the chain carries only inside the hash of its state. Read through the node in use, as the chain moves on.
import { hub } from './hub.svelte';
import { vaultOf } from './posting';
import type { Hex } from './types';

export interface Paid {
  index: number;
  /** Wei, as a decimal string. */
  value: string;
  /** Executed: the account it called. Given up: the owner that gave it up, and the account paid. */
  executed: { to: Hex } | null;
  abandoned: { owner: Hex; payee: Hex } | null;
  tx: Hex;
}

/** `keccak256("Executed(uint256,address,uint256)")` and `keccak256("Abandoned(uint256,address,address,uint256)")`. */
const EXECUTED: Hex = '0x12c8907d32b752d626a36cf18f31719e25f1a3b6f750ee948c22c036373d48aa';
const ABANDONED: Hex = '0xf2bef4c359cd93657bbd4ca77e7ee52d3fc67b0d264168b70705fcc1f6061be0';

/** By machine: the exits its vault paid, by index; none until read. */
export const paidExits = $state<{ of: Record<number, Paid[]> }>({ of: {} });

/** By machine: the last block read, and whether a read is under way. */
const read = new Map<number, number>();
const busy = new Set<number>();

const address = (word: string) => ('0x' + word.slice(-40)) as Hex;

/** Each machine's vault, once checked; null for a machine its vault did not create, which pays no exit. */
const vaults = new Map<number, Promise<Hex | null>>();

/** Read the logs the machine's vault wrote since the last read, from its creation's block up to the latest. */
export async function readPaidExits(machine: number, from: number): Promise<void> {
  if (busy.has(machine) || !hub.head) return;
  busy.add(machine);
  try {
    if (!vaults.has(machine)) vaults.set(machine, vaultOf(machine).catch(() => null));
    const vault = await vaults.get(machine)!;
    if (!vault) {
      paidExits.of[machine] = [];
      return;
    }
    const start = (read.get(machine) ?? from - 1) + 1;
    const to = hub.head;
    if (start > to) return;
    const logs = await hub.logs({ address: vault, topics: [[EXECUTED, ABANDONED]] }, start, to);
    const list = [...(paidExits.of[machine] ?? [])];
    for (const log of logs) {
      const words = log.data.slice(2).match(/.{64}/g) ?? [];
      const index = Number(BigInt(log.topics[1]!));
      if (log.topics[0] === EXECUTED) {
        list.push({ index, value: BigInt('0x' + words[0]).toString(), executed: { to: address(log.topics[2]!) }, abandoned: null, tx: log.transactionHash });
      } else {
        list.push({ index, value: BigInt('0x' + words[1]).toString(), executed: null, abandoned: { owner: address(log.topics[2]!), payee: address(words[0]!) }, tx: log.transactionHash });
      }
    }
    list.sort((a, b) => a.index - b.index);
    paidExits.of[machine] = list;
    read.set(machine, to);
  } finally {
    busy.delete(machine);
  }
}
