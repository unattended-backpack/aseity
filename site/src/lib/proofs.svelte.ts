// The proofs of messages, kept in this browser: an operator sends one for each message this page posts, or asks about.
// Each says that a machine went from one configuration to the next. They are too big for localStorage, so IndexedDB has
// them. Once a message's settlement is final its proof is of no more use, and goes.
import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import { hub } from './hub.svelte';
import { link, type Frame } from './link.svelte';
import type { Model } from './survey';

const STORE = 'proofs';
/** A proof is some 300 KB. */
const MOST = 8_000_000;

class Proofs {
  /** The bytes of each proof kept, by hub, machine and message. */
  held = new SvelteMap<string, number>();
  /** Those asked for, and why one cannot be had. */
  asked = new SvelteSet<string>();
  none = new SvelteMap<string, string>();
  #base: Promise<IDBDatabase> | null = null;

  constructor() {
    link.hear((frame) => {
      if (frame.type === 'proof') void this.#take(frame);
      else if (frame.type === 'error' && frame.about === 'proof') {
        const key = this.key(Number(frame.machine), String(frame.id ?? 'q' + frame.index));
        if (this.asked.delete(key)) this.none.set(key, String(frame.message).slice(0, 200));
      } else if (frame.type === 'hello') this.asked.clear();
    });
  }

  key = (machine: number, id: string) => (hub.cfg?.hub ?? '') + '/' + machine + '/' + id;

  /** Ask the operator for a message's proof. */
  ask(machine: number, id: string) {
    const key = this.key(machine, id);
    this.none.delete(key);
    if (link.say({ type: 'proof', machine, id })) this.asked.add(key);
  }

  async #take(frame: Frame) {
    const { machine, id, node } = frame;
    if (typeof machine !== 'number' || typeof id !== 'string' || !/^(q[0-9]+|0x[0-9a-f]{64})$/.test(id)) return;
    if (typeof node !== 'string' || !/^0x[0-9a-f]+$/.test(node) || node.length > MOST) return;
    // Only what is said to be of a message on this hub, and of this machine, is worth keeping. The operator may have read
    // further than this page: the message is waited for.
    const known = () => (hub.state?.timeline ?? []).some((e) => e.machine === machine && e.id === id);
    for (let turns = 0; !known() && turns < 60; turns++) await new Promise((done) => setTimeout(done, 1000));
    if (!known() || frame.domain !== hub.state?.machines[machine].domain) return;
    const key = this.key(machine, id);
    this.asked.delete(key);
    await this.#do('readwrite', (store) => store.put({ frame, bytes: node.length / 2 - 1 }, key));
    this.held.set(key, node.length / 2 - 1);
  }

  /** What is kept, read once. */
  async read() {
    try {
      const base = await this.#open();
      const walk = base.transaction(STORE).objectStore(STORE).openCursor();
      walk.onsuccess = () => {
        const at = walk.result;
        if (!at) return;
        this.held.set(String(at.key), Number(at.value.bytes));
        at.continue();
      };
    } catch { /* no storage here: they are not kept */ }
  }

  /** Drop the proofs that are of no more use. */
  tidy(model: Model) {
    if (!this.held.size) return;
    for (const e of model.all) {
      const key = this.key(e.machine, e.id);
      if (e.rung !== 'finalized' || !this.held.delete(key)) continue;
      void this.#do('readwrite', (store) => store.delete(key));
    }
  }

  /** Give a proof as a file. */
  async save(machine: number, id: string) {
    const found = (await this.#do('readonly', (store) => store.get(this.key(machine, id)))) as { frame: Frame } | undefined;
    if (!found) return;
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([JSON.stringify(found.frame)], { type: 'application/json' }));
    link.download = 'proof-machine-' + machine + '-message-' + id.slice(0, 18) + '.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
  }

  #open() {
    return (this.#base ??= new Promise((done, failed) => {
      const ask = indexedDB.open('hub', 1);
      ask.onupgradeneeded = () => ask.result.createObjectStore(STORE);
      ask.onsuccess = () => done(ask.result);
      ask.onerror = () => failed(ask.error);
    }));
  }
  async #do(mode: IDBTransactionMode, what: (store: IDBObjectStore) => IDBRequest): Promise<unknown> {
    try {
      const base = await this.#open();
      return await new Promise((done, failed) => {
        const ask = what(base.transaction(STORE, mode).objectStore(STORE));
        ask.onsuccess = () => done(ask.result);
        ask.onerror = () => failed(ask.error);
      });
    } catch (error) {
      console.warn('proofs are not kept:', error);
      return undefined;
    }
  }
}
export const proofs = new Proofs();
