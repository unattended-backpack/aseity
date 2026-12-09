// Where this page reads the chain: an RPC URL that whoever reads the page gave it, or else the wallet connected. There is no
// other: a node learns who asks it what, so the page asks none that was not chosen.
import { account } from './account.svelte';
import { hub } from './hub.svelte';
import { slowDown } from './refusals';
import { suggestions } from './suggestions.svelte';

const KEPT = 'hub-rpc';

/** The blocks one eth_getLogs spans, unless a suggestion says otherwise or a node refuses as many. */
const LOG_RANGE = 2000;
/** Requests a second: to a URL, unless its suggestion says otherwise; through a wallet, each of which asks its node more. */
const URL_RATE = 10;
const WALLET_RATE = 4;
/** A node that says to slow down is asked again this many times, waiting twice as long each time from half a second. */
const RETRIES = 5;

/** An error with the code a node or wallet gave it. */
class Refused extends Error {
  constructor(message: string, readonly code?: number) {
    super(message);
  }
}

async function ask<T>(url: string, method: string, params: unknown[]): Promise<T> {
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  if (r.status === 429) throw new Refused('too many requests', 429);
  const j = await r.json();
  if (j.error) throw new Refused(j.error.message || 'the chain refused', j.error.code);
  return j.result as T;
}


class Reads {
  /** The URL given, which may hold a key: it is kept in this browser and shown nowhere. */
  url = $state('');

  constructor() {
    try { this.url = localStorage.getItem(KEPT) || ''; } catch { /* none kept */ }
  }

  get from(): 'url' | 'wallet' | null {
    return this.url ? 'url' : account.using ? 'wallet' : null;
  }
  /** The same for two reads of one node. */
  get mark() {
    return this.url || account.using?.id || '';
  }

  /** The blocks one eth_getLogs spans here: as a node refused to go past, else as its suggestion says, else 2,000. */
  range(): number {
    return this.#ranges.get(this.mark) ?? (this.url ? suggestions.of(this.url)?.logRange : undefined) ?? LOG_RANGE;
  }
  /** A node refused a range: ask for no more than this from now on. */
  narrow(to: number) {
    this.#ranges.set(this.mark, Math.max(1, Math.floor(to)));
  }
  #ranges = new Map<string, number>();

  /** When the next request may go. Requests are spaced to the rate, and a node that says to slow down is waited for. */
  #next = 0;
  #rate(): number {
    return this.url ? (suggestions.of(this.url)?.rate ?? URL_RATE) : WALLET_RATE;
  }

  async ask<T>(method: string, params: unknown[]): Promise<T> {
    for (let tries = 0; ; tries++) {
      // A turn is taken before waiting for it, so requests made at once are spaced as well.
      const at = Math.max(Date.now(), this.#next);
      this.#next = at + 1000 / this.#rate();
      if (at > Date.now()) await new Promise((done) => setTimeout(done, at - Date.now()));
      try {
        if (this.url) return await ask<T>(this.url, method, params);
        return (await account.read(method, params)) as T;
      } catch (error) {
        if (!slowDown(error) || tries >= RETRIES) throw error;
        this.#next = Math.max(this.#next, Date.now() + 500 * 2 ** tries);
      }
    }
  }

  /** Use a URL, once it is seen to be of this hub's chain. An empty one is none. */
  async use(typed: string) {
    const given = typed.trim();
    if (given) {
      const cfg = hub.cfg;
      if (!cfg) throw new Error('No hub to follow yet.');
      let url: URL;
      try { url = new URL(given); } catch { throw new Error('An RPC URL starts with https:// or http://.'); }
      if (!/^https?:$/.test(url.protocol)) throw new Error('An RPC URL starts with https:// or http://.');
      let chain: number, code: string;
      try {
        chain = Number(await ask<string>(given, 'eth_chainId', []));
        code = await ask<string>(given, 'eth_getCode', [cfg.hub, 'latest']);
      } catch {
        throw new Error('No answer from ' + url.host + ', or it answers no web pages.');
      }
      if (chain !== cfg.chain) throw new Error(url.host + ' is on chain ' + chain + '. This hub is on chain ' + cfg.chain + '.');
      if (!code || code === '0x') throw new Error('This hub is not on the chain at ' + url.host + '.');
    }
    this.url = given;
    try {
      if (given) localStorage.setItem(KEPT, given);
      else localStorage.removeItem(KEPT);
    } catch { /* for this visit only */ }
    await hub.tick();
  }
}
export const reads = new Reads();
