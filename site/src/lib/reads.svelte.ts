// Where this page reads the chain: through the wallet, at the node chosen in it. With the page's own Ark (the embedded
// wallet) the page asks that node itself; with the Ark extension, the extension asks its node for the page. There is
// no other: a node learns who asks it what, so the page asks none that was not chosen, in the wallet.
import { account } from './account.svelte';
import { wallets } from './embedded/wallets.svelte';
import { session } from './session.svelte';
import { hub } from './hub.svelte';
import { slowDown } from './refusals';
import { isSocket, socketPost } from '../../../ark/packages/ark/src/lib/socket-rpc';
import { suggestions } from './suggestions.svelte';


/** The blocks one eth_getLogs spans, unless a suggestion says otherwise or a node refuses as many. */
const LOG_RANGE = 2000;
/**
 * Requests a second, after a node first says to slow down: half what went before, and half again each time it says so.
 * Until then the page asks as fast as the answers come (one at a time), unless the node's suggestion names a rate.
 */
const FIRST_LIMIT = 10;
/** A node that says to slow down is asked again this many times, waiting twice as long each time from half a second. */
const RETRIES = 5;

/** An error with the code a node or wallet gave it. */
class Refused extends Error {
  constructor(message: string, readonly code?: number) {
    super(message);
  }
}

async function ask<T>(url: string, method: string, params: unknown[]): Promise<T> {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
  let j;
  if (isSocket(url)) {
    j = JSON.parse(await socketPost(url, body));
  } else {
    const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
    if (r.status === 429) throw new Refused('too many requests', 429);
    j = await r.json();
  }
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
    // The page's own Ark reads only through the node chosen in it; with none, the page is not connected.
    if (account.chosen === account.embeddedId) return this.url ? 'url' : null;
    return account.using && !account.nodeless ? 'wallet' : null;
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

  /** When the next request may go. Requests are spaced to the node's rate, if it has one, and a node that says to slow down is waited for. */
  #next = 0;
  /** The rate each node asked for by slowing the page down, by mark. */
  #limits = new Map<string, number>();
  #rate(): number | undefined {
    return this.#limits.get(this.mark) ?? (this.url ? suggestions.of(this.url)?.rate : undefined);
  }

  async ask<T>(method: string, params: unknown[]): Promise<T> {
    for (let tries = 0; ; tries++) {
      // A turn is taken before waiting for it, so requests made at once are spaced as well.
      const rate = this.#rate();
      const at = Math.max(Date.now(), this.#next);
      this.#next = rate ? at + 1000 / rate : at;
      if (at > Date.now()) await new Promise((done) => setTimeout(done, at - Date.now()));
      try {
        if (this.url) return await ask<T>(this.url, method, params);
        return (await account.read(method, params)) as T;
      } catch (error) {
        if (!slowDown(error) || tries >= RETRIES) throw error;
        this.#limits.set(this.mark, Math.max(0.5, (this.#rate() ?? FIRST_LIMIT * 2) / 2));
        this.#next = Math.max(this.#next, Date.now() + 500 * 2 ** tries);
      }
    }
  }
}
export const reads = new Reads();
