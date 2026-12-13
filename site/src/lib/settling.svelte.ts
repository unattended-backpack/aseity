// A settlement sent from this page's own account. The operator proves everything that waits and works out the transactions;
// whoever reads the page then chooses to send them, one after another, and pays for them. One stopped part way (declined,
// failed, the page closed) goes on from where the chain is.
import { account, Declined, type Receipt } from './account.svelte';
import { readRoot, refusal, type Root } from './frames';
import { messageOf, number, plural } from './format';
import { hub } from './hub.svelte';
import { landings } from './landings.svelte';
import { link, type Frame } from './link.svelte';
import type { Hex, Landing, Stats } from './types';

/** Hub.verifier. */
const VERIFIER = '0x2b7ac3f3';
const PART = 'hub-settling';
/** The most gas Ethereum lets one transaction have (EIP-7825), and the most a settlement may take here: one takes some 107 million. */
const MOST = 2 ** 24;
const MOST_ALL = 200_000_000;

/** What is kept of a settlement part way. */
interface Part {
  hub: Hex;
  id: string;
  sent: number;
  gas: number;
  started: number;
  /** The wallet's id of the calls it sends one after another, while it sends them. */
  calls?: string;
}

function kept<T>(name: string): T | null {
  try { return JSON.parse(localStorage.getItem(name) || 'null'); } catch { return null; }
}
function keep(name: string, value: unknown) {
  try {
    if (value === null) localStorage.removeItem(name);
    else localStorage.setItem(name, JSON.stringify(value));
  } catch { /* for this visit only */ }
}

class Settling {
  /** asked: the operator is at it. ready: it may be sent. stopped: part of it was sent. landed: the hub holds it. */
  phase = $state<'idle' | 'asked' | 'ready' | 'sending' | 'stopped' | 'landed'>('idle');
  root = $state.raw<Root | null>(null);
  /** The transactions still to send. */
  left = $state.raw<Root['transactions']>([]);
  sent = $state(0);
  gas = $state(0);
  /** What the sending waits for. */
  waits = $state<'account' | 'block' | null>(null);
  error = $state<string | null>(null);
  /** What the one that landed cost. */
  cost = $state.raw<Stats | null>(null);
  started = $state(0);
  /** The wallet's id of the calls it sends one after another on one approval: the page only follows them. */
  calls = $state<string | null>(null);

  /** The settlement this page asks for again: what is left is to be worked out anew. */
  #id: string | null = null;
  /** Whether what comes of asking is to be sent at once: it had been chosen before. */
  #onward = false;
  #halt = false;

  constructor() {
    link.hear((frame) => {
      if (frame.type === 'root') void this.#take(frame);
      else if (frame.type === 'error') this.#failed(String(frame.about), String(frame.message).slice(0, 400));
      // A connection made anew knows nothing of what was asked over the last one.
      else if (frame.type === 'hello' && this.phase === 'asked') this.#say();
    });
  }

  /** Transactions in all, as far as is known. */
  get total() {
    return this.sent + this.left.length;
  }

  /** The hub is known: a settlement left part way can go on. */
  restore() {
    const part = kept<Part>(PART);
    if (this.phase !== 'idle' || !part || part.hub !== hub.cfg?.hub) return;
    this.#id = part.id;
    this.sent = part.sent;
    this.gas = part.gas;
    this.started = part.started;
    this.phase = 'stopped';
    // The wallet was sending the rest when the page closed: it goes on, and the page follows it again.
    if (part.calls) {
      this.calls = part.calls;
      this.phase = 'sending';
      void this.#follow(part.calls, this.sent);
    }
  }

  /** Ask the operator to prove what waits. */
  ask() {
    this.#id = null;
    this.#onward = false;
    this.root = this.error = null;
    this.left = [];
    this.sent = this.gas = this.started = 0;
    this.#part();
    this.#begin();
  }
  #begin() {
    this.phase = 'asked';
    this.#say();
  }
  #say() {
    link.say(this.#id ? { type: 'plan', id: this.#id } : { type: 'settle' });
  }

  /** Forget the settlement at hand: the operator keeps what it proved. */
  drop() {
    this.#id = null;
    this.root = this.error = null;
    this.left = [];
    this.sent = this.gas = 0;
    this.calls = null;
    this.phase = 'idle';
    this.#part();
  }

  /** Stop before the next transaction. */
  stop() {
    this.#halt = true;
  }

  /** Send what is ready, or go on with what was stopped. */
  go() {
    this.error = null;
    this.#onward = true;
    if (this.left.length) void this.#send();
    else this.#begin();
  }

  async #take(frame: Frame) {
    if (this.phase !== 'asked' || !hub.cfg) return;
    const root = readRoot(frame);
    if (this.#id && root.id !== this.#id) return;
    try {
      const word = await hub.rpc<Hex>('eth_call', [{ to: hub.cfg.hub, data: VERIFIER }, 'latest']);
      const refused = refusal(root, hub.cfg.hub, '0x' + word.slice(-40));
      if (refused) throw new Error(refused);
    } catch (error) {
      this.phase = 'idle';
      this.error = messageOf(error);
      return;
    }
    this.root = root;
    this.#id = root.id;
    this.left = root.transactions;
    this.phase = 'ready';
    if (this.#onward && account.using) await this.#send();
  }

  #failed(about: string, words: string) {
    if (this.phase !== 'asked' || (about !== 'settle' && about !== 'plan')) return;
    if (about === 'plan' && /^(unknown|stale)/.test(words)) {
      // That one can land no more. Another is proven, and is for whoever reads the page to choose again.
      this.ask();
      this.error = 'The settlement under way can no longer land (' + words + '), so the operator is making another.';
      return;
    }
    const over = about === 'plan' && words.startsWith('settled');
    this.drop();
    if (!over) this.error = words;
  }

  async #send() {
    if (!hub.cfg || this.phase === 'sending') return;
    this.phase = 'sending';
    this.#halt = false;
    this.started ||= Date.now();
    try {
      if (this.left.length > 1 && (await this.#inSequence())) return;
      while (this.left.length && !this.#halt) {
        // Other settlements may have been first: the hub applies the steps that still start where their machines
        // stand, and once none does what is left of this one would only cost its gas. A root that states facts is
        // never spent so: a fact holds whatever the machines did.
        const machines = hub.state?.machines;
        if (machines && this.root && !this.root.facts.length && this.root.steps.every((s) => machines[s.machine]?.settled.configuration !== s.before)) {
          this.left = [];
          throw new Error('other settlements moved every machine first');
        }
        this.waits = 'account';
        // What the operator says of gas is not asked: a transaction that would fail, or take too much, is found out here.
        let need: number;
        try {
          need = await account.gas(this.left[0]);
          if (need > MOST || this.gas + need > MOST_ALL) throw new Error('it would take ' + number(need) + ' gas, which no settlement should');
        } catch (error) {
          if (!(error instanceof Declined)) this.left = [];
          throw error;
        }
        if (this.#halt) break;
        const hash = await account.send({ ...this.left[0], gas: '0x' + Math.min(MOST, Math.ceil(need * 1.2)).toString(16) });
        this.waits = 'block';
        let receipt: Receipt | null;
        try {
          receipt = await account.mined(hash, () => this.#halt);
        } catch (error) {
          // It failed on the chain: perhaps another sender was first. What is left is for the operator to say.
          this.left = [];
          throw error;
        }
        if (!receipt) {
          this.left = [];
          break;
        }
        this.sent += 1;
        this.gas += receipt.gas;
        this.left = this.left.slice(1);
        this.#part();
      }
      if (this.#halt) this.phase = 'stopped';
      else {
        await hub.tick();
        this.look();
      }
    } catch (error) {
      this.phase = this.sent || !(error instanceof Declined) ? 'stopped' : 'ready';
      this.error = 'Transaction ' + (this.sent + 1) + ': ' + messageOf(error) + '.';
      this.#part();
    }
    this.waits = null;
  }

  /**
   * Hand every transaction left to the wallet as EIP-5792 calls that need not land as one: a wallet that sends calls
   * in sequence asks once, and sends each once the one before it lands, stopping at the first that fails. False if
   * the wallet does not take such calls: then the page sends them one by one.
   */
  async #inSequence(): Promise<boolean> {
    this.waits = 'account';
    // The first is tried here, as one by one: a root that can no longer land is found out before anything is asked.
    const need = await account.gas(this.left[0]).catch((error) => {
      this.left = [];
      throw error;
    });
    if (need > MOST) throw new Error('it would take ' + number(need) + ' gas, which no settlement should');
    const id = await account.sendCalls(this.left);
    if (id === null) return false;
    this.calls = id;
    this.#part();
    await this.#follow(id, this.sent);
    return true;
  }

  /** Follow calls the wallet sends one after another until they all land or it stops; `before` were sent earlier. */
  async #follow(id: string, before: number) {
    const all = this.root?.transactions ?? [];
    const gasBefore = this.gas;
    let last = -1;
    try {
      this.waits = 'block';
      for (;;) {
        const status = await account.callsStatus(id).catch(() => null);
        if (status) {
          const landed = status.receipts.filter((r) => Number(r.status) === 1);
          if (landed.length !== last) {
            last = landed.length;
            this.sent = before + landed.length;
            this.gas = gasBefore + landed.reduce((sum, r) => sum + Number(r.gasUsed), 0);
            this.left = all.slice(landed.length);
            this.#part();
          }
          if (status.status === 200) break;
          if (status.status >= 400) {
            // It stopped at a transaction that failed: what is left is for the operator to say.
            this.left = [];
            throw new Error(status.error ?? 'the wallet stopped sending (EIP-5792 status ' + status.status + ')');
          }
        }
        await new Promise((done) => setTimeout(done, 1500));
      }
      this.calls = null;
      this.left = [];
      this.#part();
      // A page opened again knows no root: what the chain holds now is for the operator to say, on going on.
      if (!this.root) this.phase = 'stopped';
      else {
        await hub.tick();
        this.look();
      }
    } catch (error) {
      this.calls = null;
      this.phase = 'stopped';
      this.error = messageOf(error) + '.';
      this.#part();
    }
    this.waits = null;
  }

  /** See whether the hub holds what the settlement proved, whoever sent the last of it. */
  look() {
    const root = this.root;
    const machines = hub.state?.machines;
    if (!root || !machines || !hub.cfg || this.phase === 'idle' || this.phase === 'landed') return;
    // (While one of its transactions is on its way, what that cost is still to be counted.)
    if (this.phase === 'sending' && this.left.length) return;
    // Landed once some step moved its machine: only the last transaction, the settle, moves any, and the hub skips a
    // step whose machine another settlement moved.
    // A root that states facts landed once this page sent the last of it, and the hub took it.
    const stated = root.facts.length > 0 && this.phase === 'sending' && this.sent > 0 && !this.left.length;
    if (!stated && !root.steps.some((s) => machines[s.machine]?.settled.configuration === s.after)) return;
    const stats = this.stats!;
    this.phase = 'landed';
    this.error = null;
    this.cost = stats;
    landings.add({ hub: hub.cfg.hub, moves: root.steps.map((s) => ({ machine: s.machine, after: s.after })), stats });
    this.#id = null;
    this.left = [];
    this.#part();
  }

  #part() {
    const part: Part | null = this.#id && (this.sent || this.calls) && hub.cfg
      ? { hub: hub.cfg.hub, id: this.#id, sent: this.sent, gas: this.gas, started: this.started, ...(this.calls ? { calls: this.calls } : {}) }
      : null;
    keep(PART, part);
  }

  get stats(): Stats | null {
    return this.root && { ...this.root.stats, transactions: this.sent, gas: this.gas, land_seconds: this.started ? (Date.now() - this.started) / 1000 : 0 };
  }

  /** The settlement as the panel shows one, or null if this page has none. */
  get landing(): Landing | null {
    if (this.phase === 'idle') return null;
    const base: Landing = {
      stage: 'leaves', note: 'asking the operator', sent: this.sent, total: null, started: 0, finished: null, error: null, resumed: false, leaves_proven: 0, steps: [],
      stats: { machines: 0, messages: 0, leaves: 0, joins: 0, root_cycles: 0, root_bytes: 0, prove_seconds: 0, transactions: 0, gas: 0, land_seconds: 0 },
    };
    if (this.phase === 'asked') {
      const theirs = hub.op?.landing;
      const busy = theirs && ['leaves', 'closing', 'planning'].includes(theirs.stage);
      return this.#id ? { ...base, stage: 'planning', note: 'working out what is left to send' } : busy ? theirs : base;
    }
    const at: Landing = { ...base, steps: (this.root?.steps ?? []).map((s) => ({ machine: s.machine, target: 0 })), stats: (this.phase === 'landed' ? this.cost : this.stats) ?? base.stats, total: this.left.length ? this.total : null };
    if (this.phase === 'landed') return { ...at, stage: 'done' };
    const note =
      this.phase === 'ready' ? plural(this.total, 'transaction') + ' to send'
      : this.phase === 'stopped' ? plural(this.sent, 'transaction') + ' sent'
      : this.waits === 'account' && account.using ? 'waiting for ' + account.using.name
      : 'waiting for a block';
    return { ...at, stage: this.phase === 'sending' ? 'sending' : this.phase === 'ready' && !this.sent ? 'ready' : 'stopped', note };
  }
}
export const settling = new Settling();
