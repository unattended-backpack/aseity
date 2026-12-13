// Embedded wallets: Ark vaults the page keeps and runs, each sealed under its holder's password. A wallet is Ark's
// own code (ark/packages/ark/src: the vault, its relay chain, its batches, its keystore, its shielded wallet), run
// on its own storage here (extension.ts). Each one is a leanSPHINCS smart account; it also holds a leanSPHINCS coin
// key, derived from its first key, for the coins machines. The list is kept in the clear, and holds nothing secret:
// names, vault addresses and coin keys.
import * as batch from '../../../../ark/packages/ark/src/background/batch';
import * as vault from '../../../../ark/packages/ark/src/background/vault';
import { create, open } from '../../../../ark/packages/ark/src/lib/keystore';
import type { State } from '../../../../ark/packages/ark/src/lib/types';
import { hexOf } from '../format';
import { hub } from '../hub.svelte';
import { reads } from '../reads.svelte';
import { publicKey } from '../wasm';
import { nameWallet } from './current';
import { browser, close, forget, inUse, isOpen, within } from './extension';

export interface Embedded {
  id: string;
  name: string;
  /** The vault's address: the same on every chain with Ark's contracts. */
  account: string;
  /** The leanSPHINCS public key of its coins. */
  coinKey: string;
}

const LIST = 'embedded-wallets';
export const MIN_PASSWORD = 12;
/** How long an unlocked wallet stays open after its last use, in minutes. */
const LOCK_MINUTES = 30;

/** The coin secret of a wallet: SHA-256 of a label and its first leanSPHINCS secret. Its backup holds it, so. */
async function coinSecretOf(first: string): Promise<Uint8Array> {
  const label = new TextEncoder().encode('pcs/coins/v1');
  const secret = Uint8Array.from(first.slice(2).match(/../g)!.map((b) => parseInt(b, 16)));
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...label, ...secret])));
}

class Wallets {
  list = $state.raw<Embedded[]>([]);
  /** Which ones are unlocked in this tab. */
  open = $state.raw<Record<string, boolean>>({});
  /** The state of the wallet in use, as Ark's vault reads it. */
  state = $state.raw<State | null>(null);
  #turn: Promise<unknown> = Promise.resolve();

  constructor() {
    this.read();
    addEventListener('storage', (event) => {
      if (event.key === LIST) this.read();
    });
    browser.alarms.onAlarm.addListener(({ name, wallet }) => {
      if (name !== 'ark-lock') return;
      close(wallet);
      this.#look();
    });
  }

  read() {
    try { this.list = JSON.parse(localStorage.getItem(LIST) || '[]'); } catch { this.list = []; }
    this.#look();
  }
  #write(list: Embedded[]) {
    localStorage.setItem(LIST, JSON.stringify(list));
    this.list = list;
    this.#look();
  }
  #look() {
    this.open = Object.fromEntries(this.list.map((w) => [w.id, isOpen(w.id)]));
  }

  of = (id: string) => this.list.find((w) => w.id === id);
  ofCoinKey = (key: string) => this.list.find((w) => w.coinKey === key);

  /**
   * Runs Ark's modules on wallet `id`, one piece of work at a time across every wallet: Ark's modules keep their
   * storage under one wallet at once (extension.ts), so the wallet is never changed under work that has begun. The
   * wallet in use is put back after. Its transactions sent in sequence go on by themselves, under it: another wallet
   * is not used meanwhile.
   */
  async on<T>(id: string, work: () => Promise<T>): Promise<T> {
    const run = async () => {
      const before = inUse();
      if (before && before !== id && (await this.#sending())) throw new Error('Wait until the transactions the wallet in use sends one after another have landed.');
      this.#use(id);
      try {
        return await work();
      } finally {
        if (before && before !== id && this.of(before)) this.#use(before);
      }
    };
    const next = this.#turn.then(run, run);
    this.#turn = next.catch(() => undefined);
    return next;
  }
  /** Makes `id` the wallet in use, in turn with all other work. */
  #choose(id: string): Promise<void> {
    const run = async () => {
      if (inUse() && inUse() !== id && (await this.#sending())) throw new Error('Wait until the transactions the wallet in use sends one after another have landed.');
      this.#use(id);
    };
    const next = this.#turn.then(run, run);
    this.#turn = next.catch(() => undefined);
    return next;
  }
  #use(id: string) {
    within(id);
    nameWallet(this.of(id)?.name ?? 'the embedded wallet');
  }
  /** Whether the wallet in use sends transactions in sequence now. */
  async #sending(): Promise<boolean> {
    const ids = ((await browser.storage.local.get('batches')).batches as string[] | undefined) ?? [];
    for (const id of ids) if ((await batch.read(id))?.outcome === 'running') return true;
    return false;
  }

  /** Points the wallet at this page's chain and node. */
  async #settle() {
    const cfg = hub.cfg;
    if (!cfg) throw new Error('the page has no hub yet');
    const rpcUrl = reads.url || cfg.rpc || '';
    if (!rpcUrl) throw new Error('an embedded wallet needs a node: give the page an RPC URL');
    await browser.storage.local.set({ settings: { chainId: cfg.chain, rpcUrl, lockMinutes: LOCK_MINUTES } });
  }

  /** Makes the wallet that the page sends from: Ark's state for it read anew. */
  async use(id: string) {
    await this.#choose(id);
    await this.on(id, async () => {
      await this.#settle();
      this.state = await vault.state();
      if (isOpen(id)) void batch.resume();
    });
    this.#look();
  }
  /** A refresh waiting its turn: blocks that come meanwhile ask for no other. */
  #refreshing = false;
  async refresh(id: string) {
    if (this.#refreshing) return;
    this.#refreshing = true;
    try {
      await this.on(id, async () => {
        await this.#settle();
        this.state = await vault.refresh().catch(() => vault.state());
      });
    } finally {
      this.#refreshing = false;
    }
    this.#look();
  }

  async make(name: string, password: string): Promise<Embedded> {
    if (password.length < MIN_PASSWORD) throw new Error(`a password has ${MIN_PASSWORD} characters at least`);
    return this.#keep(name, await create(password), false);
  }
  async import(name: string, sealed: string, password: string): Promise<Embedded> {
    const opened = await open(sealed.trim(), password);
    if (this.list.some((w) => w.account.toLowerCase() === opened.secrets.account.toLowerCase())) throw new Error('that vault is here already');
    return this.#keep(name, opened, true);
  }
  async #keep(name: string, opened: Awaited<ReturnType<typeof create>>, imported: boolean): Promise<Embedded> {
    const id = crypto.randomUUID();
    const coinKey = hexOf(publicKey(await coinSecretOf(opened.secrets.keys[0]!)));
    await this.on(id, async () => {
      await this.#settle();
      await vault.create(opened, imported);
    });
    const made = { id, name: name.trim() || 'wallet ' + (this.list.length + 1), account: opened.secrets.account.toLowerCase(), coinKey };
    this.read();
    this.#write([...this.list, made]);
    return made;
  }

  async unlock(id: string, password: string) {
    const kept = await this.on(id, async () => (await browser.storage.local.get('vault')).vault as { sealed: string } | undefined);
    if (!kept) throw new Error('that wallet keeps no vault here');
    const { sealed: _, ...opened } = await open(kept.sealed, password);
    await this.on(id, async () => {
      await this.#settle();
      await vault.unlock(opened);
    });
    this.#look();
  }
  async lock(id: string) {
    await this.on(id, () => vault.lock());
    this.#look();
  }

  /** The sealed keystore, as Ark's backup file has it: it opens with the wallet's password, in Ark or here. */
  async backup(id: string): Promise<{ sealed: string; account: string }> {
    return this.on(id, () => vault.exportBackup());
  }

  async remove(id: string) {
    await this.on(id, async () => {
      if (await this.#sending()) throw new Error('it is sending transactions in sequence');
    });
    await forget(id);
    this.#write(this.list.filter((w) => w.id !== id));
  }

  /** A wallet's coin secret, while it is unlocked: what signs its coins' transfers. */
  async coinSecret(id: string): Promise<Uint8Array> {
    const opened = await this.on(id, async () => (await browser.storage.session.get('unlocked')).unlocked as { secrets: { keys: string[] } } | undefined);
    if (!opened) throw new Error((this.of(id)?.name ?? 'that wallet') + ' is locked: unlock it to sign');
    return coinSecretOf(opened.secrets.keys[0]!);
  }
}
export const wallets = new Wallets();
