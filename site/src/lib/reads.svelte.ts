// Where this page reads the chain: through the wallet, at the node chosen in it. With the page's own Ark (the embedded
// wallet) the page asks that node itself; with the Ark extension, the extension asks its node for the page. There is
// no other: a node learns who asks it what, so the page asks none that was not chosen, in the wallet.
import { account } from './account.svelte';
import { wallets } from './embedded/wallets.svelte';
import { session } from './session.svelte';
import { hub } from './hub.svelte';
import { slowDown } from './refusals';
import { suggestions } from './suggestions.svelte';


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
  /** The node chosen in the page's own Ark for this hub's chain, while it is the wallet in use; it may hold a key, and is
   *  shown nowhere. */
  get url(): string {
    return account.chosen === account.embeddedId && hub.cfg ? wallets.node(hub.cfg.chain) : '';
  }

  get from(): 'url' | 'wallet' | null {
    if (!session.connected) return null;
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
}
export const reads = new Reads();
