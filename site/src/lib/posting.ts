// The one place this page posts: from the wallet connected (account.svelte.ts), through the machine's vault, which
// alone posts to the hub, holding any wei sent with the message. No operator posts or settles for it. Settling is settling.svelte.ts.
import { account } from './account.svelte';
import { short } from './format';
import { hub } from './hub.svelte';
import { link } from './link.svelte';
import type { Hex } from './types';
import { postCalldata } from './wasm';

export interface Receipt {
  hash: string;
  block: number;
  gas: number;
}

/** Whether a message can be posted now, and whether a settlement can be asked for. */
export const canPost = () => account.using !== null;
export const canSettle = () => canPost() && link.phase === 'open';

/** How long a post may take to be mined before the form is let go. */
const PATIENCE = 180_000;

/** `MachineVault.hub()` and `MachineVault.machine()`. */
const VAULT_HUB = '0x365a86fc';
const VAULT_MACHINE = '0x75c60225';

/**
 * Whether the creator of `machine` is its vault on this hub: a contract whose `hub()` is the hub and whose
 * `machine()` is the machine. Any account or contract may create a machine, and a post holding wei sent to anything
 * else would lose it.
 */
export async function vaultOf(machine: number): Promise<Hex> {
  const creator = hub.state?.machines[machine]?.creator;
  if (!creator || !hub.cfg) throw new Error('machine ' + machine + ' has no creator this page has seen');
  const call = (data: string) => hub.rpc<Hex>('eth_call', [{ to: creator, data }, 'latest']).catch(() => '0x' as Hex);
  const [code, there, index] = await Promise.all([hub.rpc<Hex>('eth_getCode', [creator, 'latest']), call(VAULT_HUB), call(VAULT_MACHINE)]);
  const word = (n: string) => n.toLowerCase().replace(/^0x/, '').padStart(64, '0');
  const ours = code.length > 2 && word(there) === word(hub.cfg.hub) && BigInt(index === '0x' ? -1 : index) === BigInt(machine);
  if (!ours) throw new Error('machine ' + machine + ' was created by ' + short(creator) + ', which is no vault of it on this hub: nothing is sent');
  return creator;
}

/** Post a message to a machine: two strings of bytes, whose meaning is the app's. `say` is told how it goes. */
export function post(machine: number, first: Uint8Array, second: Uint8Array, say: (words: string) => void, value: Hex = '0x0'): Promise<Receipt> {
  return call(machine, postCalldata(first, second), say, value);
}

/** `MachineVault.cancel(uint256)`. */
const VAULT_CANCEL = '0x40e58ee5';

/**
 * Cancel entry `index` of a machine's escrow: the vault posts the cancel, and the machine pays the entry's wei back if
 * this account posted its commitment. Anyone else's cancel changes nothing.
 */
export function cancel(machine: number, index: number, say: (words: string) => void): Promise<Receipt> {
  return call(machine, (VAULT_CANCEL + BigInt(index).toString(16).padStart(64, '0')) as Hex, say, '0x0');
}

/** Call a machine's vault with `data` and `value`, and wait for the block. */
async function call(machine: number, data: Hex, say: (words: string) => void, value: Hex): Promise<Receipt> {
  if (!hub.cfg) throw new Error('no hub to post to');
  const vault = await vaultOf(machine);
  if (account.using) say('Waiting for ' + account.using.name);
  const hash = await account.send({ to: vault, data, value });
  // The operator finds it on the chain anyway: told, it looks now, and sends the proof here.
  link.say({ type: 'posted', tx: hash });
  say('Sent, waiting for a block: ' + short(hash));
  const at = Date.now();
  const receipt = await account.mined(hash, () => Date.now() - at > PATIENCE);
  if (!receipt) throw new Error('no block has taken ' + short(hash) + ' in three minutes. If one does, the message shows below');
  // It is on the chain: there is no need to wait for the next turn to show it.
  void hub.tick();
  return receipt;
}
