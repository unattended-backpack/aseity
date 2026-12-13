// The coin keys the page knows by name: each embedded wallet's (embedded/wallets.svelte.ts), a leanSPHINCS key
// derived from its first key. A coin is signed for only while its wallet is unlocked.
import { short } from './format';
import { wallets as embedded } from './embedded/wallets.svelte';

export interface CoinWallet {
  name: string;
  /** The leanSPHINCS public key its coins are held by. */
  key: string;
  /** The embedded wallet it is of. */
  id: string;
}

class Wallets {
  get list(): CoinWallet[] {
    return embedded.list.map((w) => ({ name: w.name, key: w.coinKey, id: w.id }));
  }
  read() {
    embedded.read();
  }
  of = (key: string): CoinWallet | undefined => this.list.find((w) => w.key === key);
  who = (key: string) => this.of(key)?.name ?? short(key);
  /** The secret that signs for `key`'s coins, once its wallet is unlocked. */
  secretOf = async (key: string): Promise<Uint8Array> => {
    const w = this.of(key);
    if (!w) throw new Error('no embedded wallet holds that coin key');
    return embedded.coinSecret(w.id);
  };
}
export const wallets = new Wallets();
