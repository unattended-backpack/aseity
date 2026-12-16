// The hub's connection, chosen in the wallet: the node the page reads the chain through, and the operators it hands
// payments to and reads its machines from. The page keeps neither: the wallet (Ark, in this page or in the browser)
// holds both, and asks the holder to choose them from what the page suggests (`pcs_connectHub`), none of them
// ticked, before the page asks any of them anything. A first visitor has no wallet: setting one up, or connecting the
// Ark extension, is how they choose.
import { account } from './account.svelte';
import { embedded } from './embedded/provider';
import { wallets } from './embedded/wallets.svelte';
import { messageOf } from './format';
import { hub } from './hub.svelte';
import { link } from './link.svelte';
import { session } from './session.svelte';

class Connection {
  /** Whether the wallet is being asked, and why it last could not be. */
  asking = $state(false);
  problem = $state<string | null>(null);
  /** Whether the operators for this hub were chosen in the wallet in use (none chosen is a choice). */
  decided = $state(false);
  /** The holder declined, for this wallet and hub: asked again only when they say so. */
  #declined = new Set<string>();

  /** What the page suggests for its hub: its own operator, and any others it names. */
  #suggested(): string[] {
    const cfg = hub.cfg;
    return cfg ? [...new Set([...(cfg.ws ? [cfg.ws] : []), ...(cfg.operators ?? [])])] : [];
  }

  /** Reads the operators chosen in the wallet for this hub, and asks the holder to choose if they have not. */
  async check(ask = false) {
    const cfg = hub.cfg;
    if (!cfg || !session.connected) return;
    const embeddedInUse = account.chosen === account.embeddedId;
    const mark = (embeddedInUse ? 'embedded' : account.chosen) + ' ' + cfg.chain + ' ' + cfg.hub;
    try {
      let chosen: string[] | undefined;
      if (embeddedInUse) {
        // An account of the page's own Ark, with a vault: its settings are read here, not asked for.
        if (!wallets.state?.account) return this.#none();
        chosen = wallets.operators(cfg.chain, cfg.hub);
      } else if (account.using) {
        const got = (await account.call('pcs_operators', [{ chainId: cfg.chain, hub: cfg.hub }])) as { decided: boolean; operators: string[] };
        chosen = got.decided ? got.operators : undefined;
      } else return this.#none();
      if (chosen === undefined) {
        this.decided = false;
        if (this.asking || (this.#declined.has(mark) && !ask)) return;
        this.asking = true;
        this.problem = null;
        try {
          const request = { method: 'pcs_connectHub', params: [{ chainId: cfg.chain, hub: cfg.hub, node: cfg.rpc ?? null, operators: this.#suggested() }] };
          const got = (embeddedInUse ? await embedded.request(request) : await account.call(request.method, request.params)) as { operators: string[] };
          chosen = got.operators;
          this.#declined.delete(mark);
        } catch (error) {
          this.#declined.add(mark);
          this.problem = messageOf(error);
          return;
        } finally {
          this.asking = false;
        }
        if (embeddedInUse) await wallets.look();
      }
      this.decided = true;
      link.useChosen(chosen);
    } catch (error) {
      this.problem = messageOf(error);
    }
  }

  #none() {
    this.decided = false;
    link.useChosen([]);
  }
}
export const connection = new Connection();
