// Send a transaction from the account in use, and say how it went in a note: waiting for the wallet, for a block, then
// what was done in which block. True once a block has taken it.
import { account } from './account.svelte';
import { number, short } from './format';
import { hub } from './hub.svelte';
import type { Note } from './note.svelte';
import type { Hex } from './types';

export async function sendNoted(note: Note, what: string, tx: { to: Hex; data: Hex }): Promise<boolean> {
  if (note.busy) return false;
  note.busy = true;
  try {
    note.say('Waiting for ' + (account.using?.name ?? 'the wallet'));
    const hash = await account.send(tx);
    note.say('Sent, waiting for a block: ' + short(hash));
    const at = Date.now();
    const receipt = await account.mined(hash, () => Date.now() - at > 180_000);
    if (!receipt) throw new Error('no block has taken ' + short(hash) + ' in three minutes');
    note.say(what + ' in block ' + number(receipt.block) + '.', 'good');
    note.tx = receipt.hash;
    void hub.tick();
    note.busy = false;
    return true;
  } catch (error) {
    note.say('Not sent: ' + (error instanceof Error ? error.message : String(error)), 'bad');
  }
  note.busy = false;
  return false;
}
