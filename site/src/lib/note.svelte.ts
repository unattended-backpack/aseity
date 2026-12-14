import { hexOf, messageOf, number } from './format';
import { link } from './link.svelte';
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

/**
 * What makes a handed message a reveal: the commitment `c` whose escrowed entry it claims, that entry's number, and its
 * poster's node of the run, proven at the tip, for a kind that keeps a secret. Coins keep none, and their reveal comes
 * with no node.
 */
export type Opening = () => { reveal: Hex; entry: number; node?: Hex };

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
      this.say('Not posted: ' + messageOf(error), 'bad');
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
      this.say('Not posted: ' + messageOf(error), 'bad');
    }
    this.busy = false;
  }

  /**
   * Hand a message to the operator, off the chain: the operator seals it into its machine's run within seconds, and a
   * settlement carries it to the chain later. A witnessed one's signature never reaches the chain; the proof answers for it. Nothing binds the operator to it:
   * posting is the path no operator can refuse.
   */
  async hand(machine: number, make: () => Streams | Promise<Streams>, witnessed: boolean, opening?: Opening) {
    if (this.busy) return;
    this.busy = true;
    try {
      const { first, second, more = '' } = await make();
      const frame = { type: 'submit', machine, first: hexOf(first), second: hexOf(second), witnessed, ...(opening?.()) };
      const taken = new Promise<string>((done, fail) => {
        const stop = link.hear((f) => {
          if (f.type === 'submitted' && f.machine === machine) (stop(), done(String(f.id)));
          else if (f.type === 'error' && f.about === 'submit') (stop(), fail(new Error(String(f.message))));
        });
        setTimeout(() => (stop(), fail(new Error('the operator did not answer'))), 15_000);
      });
      if (!link.say(frame)) throw new Error('no operator is connected');
      await taken;
      if (frame.reveal) {
        this.say('Reveal handed to the operator' + more + '. It claims its escrowed wei at the tip, and settles at the next settlement asked for.', 'good');
        this.busy = false;
        return;
      }
      this.say('Handed to the operator' + (witnessed ? ', witnessed: its ' + number(second.length) + '-byte signature stays off the chain' : '') + more
        + '. It settles with the next settlement asked for.', 'good');
    } catch (error) {
      this.say('Not handed over: ' + messageOf(error), 'bad');
    }
    this.busy = false;
  }
}
