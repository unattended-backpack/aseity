// The coin wallets the page knows by name: each account of the page's own Ark, the embedded wallet
// (embedded/wallets.svelte.ts). A wallet's coins on a
// coins machine are held by its key there, `H(DISCLOSE, chain, hub, machine, secret)` of its coin secret, which only
// the secret makes: the page learns a wallet's key on a machine when the wallet is unlocked, and keeps it, for keys are
// public. A coin is spent only while its wallet is unlocked.
import { bytes, hexOf, short } from './format';
import { hub } from './hub.svelte';
import { wallets as embedded } from './embedded/wallets.svelte';
import { publicKey } from './wasm';

export interface CoinWallet {
  name: string;
  /** Its key on the machine asked about, once learned; empty until then. */
  key: string;
  /** The embedded wallet it is of. */
  id: string;
}

const KEYS = 'coin-keys';

class Wallets {
  /** Each wallet's key on each machine it has been unlocked for: `id/chain/hub/machine` to the key. */
  #keys = $state<Record<string, string>>(typeof localStorage === 'undefined' ? {} : JSON.parse(localStorage.getItem(KEYS) ?? '{}'));

  #place = (id: string, machine: number) => `${id}/${hub.cfg?.chain}/${hub.cfg?.hub?.toLowerCase()}/${machine}`;

  /** The wallets, by name: no key, which depends on the machine. */
  get list(): CoinWallet[] {
    return this.#accounts().map((w) => ({ name: w.name, key: '', id: w.id }));
  }
  /** The accounts of the page's Ark that have a vault: each holds coins under its own key. */
  #accounts = () => embedded.list.filter((w) => w.account);
  /** The wallets with their keys on `machine`, where learned. */
  on = (machine: number): CoinWallet[] => this.#accounts().map((w) => ({ name: w.name, key: this.#keys[this.#place(w.id, machine)] ?? '', id: w.id }));
  /** The wallet whose key on some machine is `key`, if the page has learned it. */
  of = (key: string): CoinWallet | undefined => {
    const found = Object.entries(this.#keys).find(([, k]) => k.toLowerCase() === key.toLowerCase());
    const w = found && embedded.list.find((e) => found[0].startsWith(e.id + '/'));
    return w ? { name: w.name, key, id: w.id } : undefined;
  };
  who = (key: string) => this.of(key)?.name ?? short(key);
  /** The coin secret of wallet `id`, once it is unlocked. */
  secretOf = (id: string): Promise<Uint8Array> => embedded.coinSecret(id);
  /** Wallet `id`'s key on `machine`: learned from its secret (the wallet must be unlocked) and kept. */
  learn = async (id: string, machine: number): Promise<string> => {
    const known = this.#keys[this.#place(id, machine)];
    if (known) return known;
    if (!hub.cfg) throw new Error('the page has no hub yet');
    const key = hexOf(publicKey(hub.cfg.chain, bytes(hub.cfg.hub), machine, await this.secretOf(id)));
    this.#keys = { ...this.#keys, [this.#place(id, machine)]: key };
    if (typeof localStorage !== 'undefined') localStorage.setItem(KEYS, JSON.stringify(this.#keys));
    return key;
  };
}
export const wallets = new Wallets();
