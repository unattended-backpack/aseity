// The embedded wallet: Ark, run by this page itself (ark/packages/ark/src: its vaults, relay chains, batches,
// keystores and shielded wallets, on the page's storage, extension.ts), its views shown in the wallet drawer
// (WalletDrawer.svelte), the same views as Ark's popup. Ark holds several accounts, each a leanSPHINCS smart account
// sealed under its own password; the page sends from the one in use. Each also holds a coin secret, derived from its
// first key, whose key on each coins machine its coins are held by (`../wallets.svelte.ts`).
import * as batch from '../../../../ark/packages/ark/src/background/batch';
import { answer } from '../../../../ark/packages/ark/src/background/handler';
import * as provider from '../../../../ark/packages/ark/src/background/provider';
import { readSessionOf } from '../../../../ark/packages/ark/src/background/storage';
import * as vault from '../../../../ark/packages/ark/src/background/vault';
import { askWith } from '../../../../ark/packages/ark/src/lib/ask';
import type { Request } from '../../../../ark/packages/ark/src/lib/messages';
import type { State } from '../../../../ark/packages/ark/src/lib/types';
import { hub } from '../hub.svelte';
import { browser } from './extension';
import { session } from '../session.svelte';

/** An account of Ark's, as the page names its signers. */
export interface Embedded {
  id: string;
  name: string;
  /** The vault's address, once the account has one: the same on every chain with Ark's contracts. */
  account?: string;
  current: boolean;
}

/** What, done in the drawer, is choosing the page's own Ark to connect through. */
const READS = new Set(['ark:ping', 'ark:status', 'ark:gas', 'ark:gas-limit']);
const CHOOSING = new Set(['ark:create', 'ark:unlock', 'ark:vault-new', 'ark:account-adopt', 'ark:account-switch', 'ark:account-new', 'ark:restore']);

/** The coin secret of an account: SHA-256 of a label and its first leanSPHINCS secret. Its backup holds it, so. */
async function coinSecretOf(first: string): Promise<Uint8Array> {
  const label = new TextEncoder().encode('pcs/coins/v1');
  const secret = Uint8Array.from(first.slice(2).match(/../g)!.map((b) => parseInt(b, 16)));
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...label, ...secret])));
}

class Wallets {
  /** Ark's state of the account in use, as its views see it. */
  state = $state.raw<State | null>(null);
  #started = false;
  #look: Promise<void> | null = null;

  /** Ark's accounts. */
  get list(): Embedded[] {
    return this.state?.accounts ?? [];
  }
  of = (id: string) => this.list.find((w) => w.id === id);
  /** The account in use, if it has an unlocked vault: what the page sends from. */
  get unlocked(): Embedded | null {
    const s = this.state;
    const using = s?.accounts?.find((a) => a.current);
    return s?.stage === 'unlocked' && using?.account ? using : null;
  }

  /**
   * Runs Ark in the page: its views ask its handler here, its requests to the holder are shown in the drawer
   * (`present`), the page itself is a site connected to it, and it reads this page's chain.
   */
  start(present: (id: string) => void) {
    if (this.#started) return;
    this.#started = true;
    askWith(async (request: Request) => {
      const answered = await answer(request);
      // Unlocking Ark, or making or importing a vault, in the drawer is choosing it: the page connects through it.
      if (answered.ok && CHOOSING.has(request.type)) session.connected = true;
      // What only reads (a ping, the status, a send's gas price, read every few seconds while shown) changes nothing to look at again.
      if (answered.ok && !READS.has(request.type)) void this.look();
      return answered;
    });
    provider.presentWith(present);
    void this.#settle().then(() => this.look()).then(() => batch.resume());
  }

  /**
   * Ark set to this page's chain, at the node chosen for it in Ark if one is (none is chosen for the holder: Ark asks
   * which, with the operators, `pcs_connectHub`), and the page connected to it: the page is where it runs. Until the
   * reader connects on this visit, Ark is given no node, so it asks none anything (a balance, a status), whatever was
   * chosen before; the choice is kept, by chain, and given back on connecting.
   */
  async #settle() {
    const cfg = hub.cfg;
    if (cfg) {
      const kept = ((await browser.storage.local.get('settings')).settings ?? {}) as { chainId?: number; rpcUrl?: string; nodes?: Record<string, string> };
      const chosen = kept.nodes?.[String(cfg.chain)] ?? (kept.chainId === cfg.chain ? (kept.rpcUrl ?? '') : '');
      const rpcUrl = session.connected ? chosen : '';
      if (chosen && !kept.nodes?.[String(cfg.chain)]) kept.nodes = { ...kept.nodes, [String(cfg.chain)]: chosen };
      // A node is its chain: with none, Ark has no chain (0).
      const chainId = rpcUrl ? cfg.chain : 0;
      if ((kept.chainId ?? 0) !== chainId || (kept.rpcUrl ?? '') !== rpcUrl) {
        await browser.storage.local.set({ settings: { ...kept, chainId, rpcUrl } });
      }
    }
    const sites = ((await browser.storage.local.get('permissions')).permissions as string[] | undefined) ?? [];
    if (!sites.includes(location.origin)) await browser.storage.local.set({ permissions: [...sites, location.origin] });
  }

  /** Asked again while a read was under way: the read under way may have begun before what changed. */
  #again = false;

  /** Ark's state read again: after anything its views did, a block, or a lock. */
  /** Told of the requests declined by `declineAll`, so that the views showing one come back (WalletDrawer.svelte). */
  onDeclined: (ids: string[]) => void = () => undefined;
  /** Declines every request waiting for the holder in the page's own Ark: the reader left it for the extension. */
  async declineAll(): Promise<void> {
    const ids = provider.pendingApprovals().map((a) => a.id);
    await Promise.all(ids.map((id) => provider.decide(id, false).catch(() => undefined)));
    if (ids.length) this.onDeclined(ids);
  }

  look(): Promise<void> {
    if (this.#look) {
      this.#again = true;
      return this.#look;
    }
    this.#look = (async () => {
      do {
        this.#again = false;
        try {
          await this.#settle();
          this.state = await vault.state();
        } catch {
          // Read on the next look.
        }
      } while (this.#again);
    })().finally(() => (this.#look = null));
    return this.#look;
  }

  /** A request of Ark's own views' kind (switch, add an account), answered here, then a fresh look. */
  async act(request: Request): Promise<void> {
    const answered = await answer(request);
    await this.look();
    if (!answered.ok) throw new Error(answered.error);
  }

  /** A fresh look at the chain for the account in use, as blocks come. */
  async refresh() {
    if (this.state?.stage !== 'unlocked') return this.look();
    try {
      this.state = await vault.refresh();
    } catch {
      await this.look();
    }
  }

  /** The node chosen in Ark for chain `chainId`, or none; none until the reader connects on this visit. */
  node(chainId: number): string {
    const s = this.state?.settings;
    if (!session.connected) return '';
    return s?.nodes?.[String(chainId)] ?? (s?.chainId === chainId ? s.rpcUrl : '') ?? '';
  }
  /** The operators chosen in Ark for a hub, or undefined while it has none. */
  operators(chainId: number, hub: string): string[] | undefined {
    const chosen = this.state?.settings.operators?.[`${chainId}:${hub.toLowerCase()}`];
    return chosen?.length ? chosen : undefined;
  }

  /** An account's coin secret, while it is unlocked: what signs its coins' transfers. */
  async coinSecret(id: string): Promise<Uint8Array> {
    const opened = await readSessionOf<{ secrets: { keys: string[] } }>(id, 'unlocked');
    if (!opened) throw new Error((this.of(id)?.name ?? 'that account') + ' is locked: unlock it in the wallet drawer to sign');
    return coinSecretOf(opened.secrets.keys[0]!);
  }
}
export const wallets = new Wallets();
