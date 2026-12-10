// The operator, over its WebSocket (crates/huboperator/src/ws.rs). An operator proves what the chain's logs hold, says how
// far it is, and makes a settlement ready for this page's account to send. Which one is asked is whoever reads the page's
// to choose, so nothing it says is taken for more than its word: what the page shows of a machine is the chain's, and what
// an account is asked to send is checked first (root.ts).
import { addresses, allowed } from './address';
import { messageOf, short } from './format';
import { readHello, readStatus, seen, type Hello, type Reading } from './frames';
import type { Config, Operator } from './types';

export interface Frame {
  type: string;
  [name: string]: unknown;
}

const KEPT = 'hub-operator';
const SKIPPED = 'hub-operator-skipped';

class Link {
  /** The address chosen in this browser, or nothing. */
  chosen = $state('');
  /** Whoever reads the page goes on without an operator. */
  skipped = $state(false);
  /** The one chosen has answered, or was chosen on an earlier visit. */
  settled = $state(false);
  /** The address in use. */
  at = $state<string | null>(null);
  phase = $state<'none' | 'connecting' | 'open' | 'away'>('none');
  /** Why there is no connection. */
  problem = $state<string | null>(null);
  hello = $state.raw<Hello | null>(null);
  #reading = $state.raw<Reading | null>(null);

  #cfg: Config | null = null;
  #socket: WebSocket | null = null;
  #again: ReturnType<typeof setTimeout> | undefined;
  #tries = 0;
  #heard = new Set<(frame: Frame) => void>();

  constructor() {
    try { this.chosen = localStorage.getItem(KEPT) ?? ''; this.skipped = !this.chosen && localStorage.getItem(SKIPPED) !== null; this.settled = !!this.chosen; } catch { /* none kept */ }
  }

  /** What the operator says, in the shape the page shows it. */
  get operator(): Operator | null {
    return this.hello && this.#reading ? seen(this.hello, this.#reading) : null;
  }

  /** Use another operator, or, given nothing, none. */
  use(typed: string) {
    const given = typed.trim();
    if (given) addresses(given);
    this.chosen = given;
    this.settled = false;
    this.#skip(false);
    try {
      if (given) localStorage.setItem(KEPT, given);
      else localStorage.removeItem(KEPT);
    } catch { /* for this visit only */ }
    this.#start();
  }

  /** Go on without one. */
  skip() {
    this.use('');
    this.#skip(true);
  }
  #skip(yes: boolean) {
    this.skipped = yes;
    try {
      if (yes) localStorage.setItem(SKIPPED, '1');
      else localStorage.removeItem(SKIPPED);
    } catch { /* for this visit only */ }
  }

  /** The hub to find an operator for. */
  follow(cfg: Config) {
    if (cfg === this.#cfg) return;
    this.#cfg = cfg;
    this.#start();
  }

  /** Be told of each frame from now on: the way to stop is given back. */
  hear(heard: (frame: Frame) => void): () => void {
    this.#heard.add(heard);
    return () => this.#heard.delete(heard);
  }

  /** Tell the operator. False if it is not there to be told. */
  say(frame: Frame): boolean {
    if (this.phase !== 'open' || !this.#socket) return false;
    this.#socket.send(JSON.stringify(frame));
    return true;
  }

  #start() {
    clearTimeout(this.#again);
    const before = this.#socket;
    this.#socket = null;
    before?.close();
    this.#tries = 0;
    this.at = this.problem = this.hello = this.#reading = null;
    let list: string[] = [];
    try {
      list = this.chosen ? addresses(this.chosen) : [];
    } catch (error) {
      this.problem = messageOf(error);
    }
    this.phase = this.problem ? 'away' : list.length ? 'connecting' : 'none';
    if (this.#cfg && list.length) this.#open(this.#cfg, list);
  }

  #open(cfg: Config, list: string[]) {
    const at = list[this.#tries % list.length];
    this.at = at;
    if (!allowed(at, location.protocol)) {
      this.phase = 'away';
      this.problem = 'This page is served over https, so its operator needs an address that starts with wss://.';
      return;
    }
    let socket: WebSocket;
    try {
      socket = new WebSocket(at);
    } catch (error) {
      this.phase = 'away';
      this.problem = messageOf(error);
      return;
    }
    this.#socket = socket;
    let refused: string | null = null;
    socket.onmessage = (event) => {
      if (socket !== this.#socket) return;
      try {
        const frame: Frame = JSON.parse(String(event.data));
        if (frame.type === 'hello') {
          const hello = readHello(frame);
          if (hello.protocol !== 2) refused = 'That operator speaks another version of the protocol.';
          else if (hello.chain !== cfg.chain || hello.hub !== cfg.hub.toLowerCase()) refused = 'That operator works for another hub, ' + short(hello.hub) + ' on chain ' + hello.chain + '.';
          if (refused) return socket.close();
          this.hello = hello;
          this.phase = 'open';
          this.settled = true;
          this.problem = null;
          this.#tries = 0;
        } else if (!this.hello) return;
        else if (frame.type === 'status') this.#reading = readStatus(frame);
        for (const heard of this.#heard) heard(frame);
      } catch (error) {
        console.error(error);
      }
    };
    socket.onclose = () => {
      if (socket !== this.#socket) return;
      this.#socket = this.hello = this.#reading = null;
      this.phase = 'away';
      this.#tries += 1;
      // Both meanings of an address are tried before it is said that nobody is there.
      const more = !refused && this.#tries < list.length;
      if (!more) this.problem = refused ?? 'No answer from ' + list[0] + '.';
      else this.phase = 'connecting';
      const wait = more ? 0 : refused ? 30_000 : Math.min(15_000, 1000 * 2 ** Math.min(this.#tries, 4));
      if (wait && this.#tries % list.length) this.#tries += 1;
      this.#again = setTimeout(() => this.#open(cfg, list), wait);
    };
  }
}
export const link = new Link();
