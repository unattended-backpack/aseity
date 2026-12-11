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

/** Post a message to a machine: two strings of bytes, whose meaning is the app's. `say` is told how it goes. */
export async function post(machine: number, first: Uint8Array, second: Uint8Array, say: (words: string) => void, value: Hex = '0x0'): Promise<Receipt> {
  if (!hub.cfg) throw new Error('no hub to post to');
  const vault = hub.state?.machines[machine]?.creator;
  if (!vault) throw new Error('machine ' + machine + ' has no vault this page has seen');
  if (account.using) say('Waiting for ' + account.using.name);
  const hash = await account.send({ to: vault, data: postCalldata(first, second), value });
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
