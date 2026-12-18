// The Ether each machine holds in escrow: its vault's balance, every wei posted to it and not yet paid out. Read through
// the node in use, again as the chain moves on; a machine its vault did not create holds none.

import { hub } from './hub.svelte';
import { vaultOf } from './posting';
import type { Hex } from './types';

/** By machine: its vault's balance in wei, a decimal string; none until it is read. */
export const escrow = $state<{ of: Record<number, string> }>({ of: {} });

/** Each machine's vault, once checked: the vault, or null for a machine its vault did not create. */
const vaults = new Map<number, Promise<Hex | null>>();

/** Read every machine's escrow again, as of the latest block. */
export async function readEscrows(machines: number[]): Promise<void> {
  await Promise.all(
    machines.map(async (index) => {
      if (!vaults.has(index)) vaults.set(index, vaultOf(index).catch(() => null));
      const vault = await vaults.get(index)!;
      if (!vault) {
        escrow.of[index] = '0';
        return;
      }
      const balance = await hub.rpc<Hex>('eth_getBalance', [vault, 'latest']).catch(() => null);
      if (balance) escrow.of[index] = BigInt(balance).toString();
    }),
  );
}

/** Wei as Ether, exactly: every digit it has, none past them. */
export function etherExact(wei: string): string {
  const v = BigInt(wei);
  const unit = 10n ** 18n;
  const fraction = (v % unit).toString().padStart(18, '0').replace(/0+$/, '');
  return (v / unit).toLocaleString('en-US') + (fraction ? '.' + fraction : '');
}
