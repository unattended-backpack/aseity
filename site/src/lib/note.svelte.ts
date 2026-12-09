import { messageOf, number } from './format';
import { post } from './posting';

/** A message's two strings of bytes, and words to add once it is posted. */
export interface Streams {
  first: Uint8Array;
  second: Uint8Array;
  more?: string;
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

  /** Post a message and say how it went. `make` gives its two strings, and may add words to what is said. */
  async post(machine: number, make: () => Streams | Promise<Streams>) {
    if (this.busy) return;
    this.busy = true;
    try {
      const { first, second, more = '' } = await make();
      this.say('Sending the post to the chain');
      const receipt = await post(machine, first, second, (words) => this.say(words));
      this.say('Posted in block ' + number(receipt.block) + ' for ' + number(receipt.gas) + ' gas' + more + '.', 'good');
      this.tx = receipt.hash;
    } catch (error) {
      this.say('Not posted: ' + messageOf(error), 'bad');
    }
    this.busy = false;
  }
}
