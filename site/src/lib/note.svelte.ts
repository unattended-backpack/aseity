import { messageOf, number } from './format';
import { cancel, post } from './posting';
import type { Hex } from './types';

/** A message's two strings of bytes, and words to add once it is posted. */
export interface Streams {
  first: Uint8Array;
  second: Uint8Array;
  more?: string;
  /** The wei it holds, sent with it through the vault. */
  value?: Hex;
}

/** What a form says under itself, and whether it is at work. */
export class Note {
  text = $state('');
  kind = $state<'' | 'good' | 'bad'>('');
  busy = $state(false);
  /** The transaction of the last post, once it is mined. */
  tx = $state('');

  say(text: string, kind: '' | 'good' | 'bad' = '') {
    this.text = text;
    this.tx = '';
    this.kind = kind;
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
      this.say('Cancel posted in block ' + number(receipt.block) + ': entry ' + index + '\'s wei comes back as an exit once a settlement takes it.', 'good');
      this.tx = receipt.hash;
    } catch (error) {
      this.say('Could not post: ' + messageOf(error), 'bad');
    }
    this.busy = false;
  }
}
