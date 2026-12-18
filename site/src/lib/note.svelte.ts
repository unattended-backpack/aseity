import { messageOf, number } from './format';
import { cancel, post } from './posting';
import { retoast, toastTx } from './toasts.svelte';
import type { Hex } from './types';

/** A message's two strings of bytes, and words to add once it is posted. */
export interface Streams {
  first: Uint8Array;
  second: Uint8Array;
  more?: string;
  /** The wei it holds, sent with it through the vault. */
  value?: Hex;
}

/**
 * How a form's work goes, and whether it is at work: said in one toast (lib/toasts.svelte.ts), in place as the work
 * goes on, ending as a success or an error. The next work's says in a new one.
 */
export class Note {
  text = $state('');
  kind = $state<'' | 'good' | 'bad'>('');
  busy = $state(false);
  #toast: number | null = null;
  #tx = $state('');

  /** The transaction of the last post, once it is mined: shown in its toast. */
  get tx(): string {
    return this.#tx;
  }
  set tx(hash: string) {
    this.#tx = hash;
    if (hash) toastTx(this.#toast, hash);
  }

  say(text: string, kind: '' | 'good' | 'bad' = '') {
    this.text = text;
    this.#tx = '';
    this.kind = kind;
    if (text) this.#toast = retoast(this.#toast, text, kind);
  }

  /** Do `work`, which says how it goes; a failure is said too. */
  async run(work: () => Promise<void>) {
    if (this.busy) return;
    this.busy = true;
    try {
      await work();
    } catch (error) {
      this.say('Not done: ' + messageOf(error), 'bad');
    }
    this.busy = false;
  }

  /** Post a message and say how it went. `make` gives its two strings, and may add words to what is said. */
  async post(machine: number, make: () => Streams | Promise<Streams>) {
    if (this.busy) return;
    this.busy = true;
    try {
      const { first, second, more = '', value } = await make();
      this.say('Sending the post to the chain');
      const receipt = await post(machine, first, second, (words) => this.say(words), value);
      this.say('Posted in block ' + number(receipt.block) + ' for ' + number(receipt.gas) + ' gas' + more + '.', 'good');
      this.tx = receipt.hash;
    } catch (error) {
      this.say('Could not post: ' + messageOf(error), 'bad');
    }
    this.busy = false;
  }

  /** Cancel entry `index` of a machine's escrow, through the vault, and say how it went. */
  async cancel(machine: number, index: number) {
    if (this.busy) return;
    this.busy = true;
    try {
      this.say('Sending the cancel to the chain');
      const receipt = await cancel(machine, index, (words) => this.say(words));
      this.say('Cancel posted in block ' + number(receipt.block) + ': entry ' + index + '\'s Ether comes back as an exit once a settlement takes it.', 'good');
      this.tx = receipt.hash;
    } catch (error) {
      this.say('Could not post: ' + messageOf(error), 'bad');
    }
    this.busy = false;
  }
}
