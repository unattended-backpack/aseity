// The hub's connection, chosen in the wallet: the node the page reads the chain through, and the operators it hands
// payments to and reads its machines from. The page keeps neither: the wallet (Ark, in this page or in the browser)
// holds both, and asks the holder to choose them from what the page suggests (`pcs_connectHub`), none of them
// ticked, before the page asks any of them anything. A first visitor has no wallet: setting one up, or connecting the
// Ark extension, is how they choose.
import { account, Declined } from './account.svelte';
import { drawer } from './drawer.svelte';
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
  /** Whether the holder declined, when the wallet was last asked; else what stood in the way was the wallet's own. */
  declined = $state(false);
  /** Whether the operators for this hub were chosen in the wallet in use (none chosen is a choice). */
  decided = $state(false);
  /** The holder declined, for this wallet and hub: asked again only when they say so. */
  #declined = new Set<string>();
  /** The wallet and hub last seen with operators: one it then lacks, the holder removed. */
  #chose: string | null = null;
  /** The wallet and hub last seen with a node: one it then lacks, the holder disconnected. */
  #noded: string | null = null;

  /** What the page suggests for its hub: its own operator, and any others it names. */
  #suggested(): string[] {
    const cfg = hub.cfg;
    return cfg ? [...new Set([...(cfg.ws ? [cfg.ws] : []), ...(cfg.operators ?? [])])] : [];
  }

  /** The wallet in use has been asked once which operators were chosen: until then none is known to be. */
  checked = $state(false);

  /** Reads the operators chosen in the wallet for this hub, and asks the holder for them, or for a node, if it has none. */
  async check(ask = false) {
    try {
      await this.#check(ask);
    } finally {
      if (hub.cfg) this.checked = true;
    }
  }
  async #check(ask: boolean) {
    const cfg = hub.cfg;
    if (!cfg || !session.connected) return;
    const embeddedInUse = account.chosen === account.embeddedId;
    const mark = (embeddedInUse ? 'embedded' : account.chosen) + ' ' + cfg.chain + ' ' + cfg.hub;
    try {
      let chosen: string[] | undefined;
      let node: boolean;
      if (embeddedInUse) {
        // An account of the page's own Ark, with a vault: its settings are read here, not asked for.
        if (!wallets.state?.account) return this.#none();
        chosen = wallets.operators(cfg.chain, cfg.hub);
        node = wallets.node(cfg.chain) !== '';
      } else if (account.using) {
        const got = (await account.call('pcs_operators', [{ chainId: cfg.chain, hub: cfg.hub }])) as { decided: boolean; operators: string[]; node?: boolean };
        chosen = got.decided ? got.operators : undefined;
        node = got.node !== false;
        account.nodeless = !node;
      } else return this.#none();
      if (!node) {
        // With no node the page is as before it connected: it talks to no operator either. A node the holder
        // disconnected is asked for again when they choose to connect, never the moment they disconnect it.
        if (this.#noded === mark) {
          this.#declined.add(mark);
          this.problem = null;
        }
        this.#none();
      }
      if (node && chosen === undefined && this.#chose === mark) {
        // Its last operator removed: the page leaves it at once, and says so; it asks for another when told to.
        this.#declined.add(mark);
        this.declined = true;
        this.problem = 'the last one was removed';
        this.#none();
      }
      this.#noded = node ? mark : null;
      this.#chose = chosen !== undefined ? mark : null;
      if (chosen === undefined || !node) {
        this.decided = false;
        // Asked only after the reader acted on this visit: a reload asks the holder nothing, and opens nothing.
        if (this.asking || ((this.#declined.has(mark) || !session.acted) && !ask)) return;
        this.asking = true;
        this.problem = null;
        try {
          const request = { method: 'pcs_connectHub', params: [{ chainId: cfg.chain, hub: cfg.hub, node: cfg.rpc ?? null, operators: this.#suggested() }] };
          const got = (embeddedInUse ? await embedded.request(request) : await account.call(request.method, request.params)) as { operators: string[] };
          chosen = got.operators;
          this.#declined.delete(mark);
        } catch (error) {
          this.#declined.add(mark);
          // Declined because the reader switched to the other signer: nothing to say of the one they left.
          if ((account.chosen === account.embeddedId) !== embeddedInUse) return;
          this.declined = error instanceof Declined || (error as { code?: unknown })?.code === 4001;
          this.problem = messageOf(error);
          return;
        } finally {
          this.asking = false;
        }
        this.#noded = mark;
        this.#chose = mark;
        if (embeddedInUse) await wallets.look();
        else account.nodeless = false;
      }
      this.decided = true;
      this.problem = null;
      link.useChosen(chosen);
    } catch (error) {
      this.declined = error instanceof Declined;
      this.problem = messageOf(error);
    }
  }

  /** The reader chose the page's own Ark: the drawer opens on it, and the hub's node and operators are asked for. */
  async useEmbedded() {
    session.connected = true;
    drawer.show(true);
    await account.useEmbedded();
    void hub.tick();
    return this.check(true);
  }

  /** The reader chose the browser's extension: it is asked for its account, which opens it, and then for the hub's. */
  async useInjected() {
    session.connected = true;
    // Whatever the page's own signer was asking is declined, and its drawer shut: the extension answers from now on.
    await wallets.declineAll();
    drawer.show(false);
    this.problem = null;
    account.chooseInjected();
    try {
      await account.connect();
    } catch (error) {
      this.problem = messageOf(error);
      return;
    }
    void hub.tick();
    return this.check(true);
  }

  /**
   * Opens the wallet, where what stands in the way is put right: the page's own Ark in its drawer; the Ark extension
   * in its own window (`ark_open`), the page asking again once it closes. A request declined is simply asked again,
   * which opens the wallet to answer it.
   */
  async openWallet() {
    // Pressed: the reader acts to connect through the signer in use.
    session.connected = true;
    if (account.chosen === account.embeddedId) {
      drawer.show(true);
      return this.check(true);
    }
    if (account.chosen === account.arkId && !account.using) {
      // The extension shows the page no account (locked, or not connected): asking for one opens it.
      try {
        await account.connect();
      } catch (error) {
        this.problem = messageOf(error);
        return;
      }
    } else if (!this.declined && this.decided && !account.nodeless && account.chosen === account.arkId && account.using) {
      // Its node and operators chosen: what stands in the way is put right in Ark's own window. Without them, the
      // hub's request asks for them, and opens Ark itself.
      try {
        await account.open();
      } catch (error) {
        this.problem = messageOf(error);
        return;
      }
    }
    return this.check(true);
  }

  /**
   * Shows the wallet in use, for the reader to act in: the page's own Ark in its drawer (shut again, if `toggle` and it
   * is open); the Ark extension in its own window, or its side panel. The extension not connected: asked to connect.
   */
  showWallet(toggle = false) {
    if (account.chosen !== account.arkId) return toggle ? drawer.toggle() : drawer.show(true);
    if (!account.using) return void this.openWallet();
    account.open().catch((error) => (this.problem = messageOf(error)));
  }

  #none() {
    this.decided = false;
    link.useChosen([]);
  }
}
export const connection = new Connection();
