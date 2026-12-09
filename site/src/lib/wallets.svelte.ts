// Wallets: leanSPHINCS keys made in this browser and kept only in it, under `hub-wallets` in its storage.
import { hexOf, short } from './format';
import type { Wallet } from './types';
import { publicKey } from './wasm';

class Wallets {
  list = $state.raw<Wallet[]>([]);

  constructor() {
    addEventListener('storage', (event) => {
      if (event.key === 'hub-wallets') this.read();
    });
  }

  read() {
    this.list = JSON.parse(localStorage.getItem('hub-wallets') || '[]');
  }

  /** The wallet a key belongs to, if it is one of these. */
  of = (key: string) => this.list.find((w) => w.key === key);
  who = (key: string) => this.of(key)?.name ?? short(key);

  make(name: string): Wallet {
    // Another tab may have made one since: what is kept is read again, and only ever added to.
    this.read();
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const at = performance.now();
    const key = hexOf(publicKey(secret));
    console.log(`measure keygen_ms=${(performance.now() - at).toFixed(1)}`);
    const made = { name: name || 'wallet ' + (this.list.length + 1), secret: hexOf(secret), key };
    const list = [...this.list, made];
    localStorage.setItem('hub-wallets', JSON.stringify(list));
    this.list = list;
    return made;
  }
}
export const wallets = new Wallets();
