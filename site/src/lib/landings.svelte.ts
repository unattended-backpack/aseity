// The settlements sent from this browser: what one cost is known only to whoever sent it.
import type { Hex, Stats } from './types';

interface Landed {
  hub: Hex;
  moves: { machine: number; after: Hex }[];
  stats: Stats;
}
const KEPT = 'hub-landings';

class Landings {
  #list = $state.raw<Landed[]>([]);

  constructor() {
    try { this.#list = JSON.parse(localStorage.getItem(KEPT) || '[]'); } catch { /* none kept */ }
  }
  of = (hub: Hex) => this.#list.filter((l) => l.hub === hub);
  add(landed: Landed) {
    this.#list = [...this.#list, landed].slice(-100);
    try { localStorage.setItem(KEPT, JSON.stringify(this.#list)); } catch { /* for this visit only */ }
  }
}
export const landings = new Landings();
