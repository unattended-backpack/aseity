// The coin keys the page knows by name. A coin on a coins machine is held by a key there, disclosed from a coin secret
// that only the wallet keeps (Ark's, or an embedded account's, which runs Ark: ark/packages/ark/src/background/
// coins.ts). The wallet in use gives the page its account's key on a machine (`pcs_coinsKey`); keys are public, so
// the page keeps each, and the account's name with it, to show whose coins are whose.
import { short } from './format';
import { hub } from './hub.svelte';

export interface CoinWallet {
  name: string;
  key: string;
}

const GIVEN = 'coin-keys-given';
const NAMED = 'coin-keys-named';

const read = (name: string): Record<string, string> => (typeof localStorage === 'undefined' ? {} : JSON.parse(localStorage.getItem(name) ?? '{}'));

class Wallets {
  /** Each key given, by its account, the chain, the hub and the machine. */
  #given = $state(read(GIVEN));
  /** Each key's account's name. */
  #named = $state(read(NAMED));
  #at = (address: string, machine: number) => `${address.toLowerCase()}/${hub.cfg?.chain}/${hub.cfg?.hub?.toLowerCase()}/${machine}`;

  /** The key the account `address` was given on `machine`, if it has been: '' until then. */
  given = (address: string, machine: number): string => this.#given[this.#at(address, machine)] ?? '';
  /** Keeps the key the account `address`, named `name`, was given on `machine`. */
  keep = (address: string, name: string, machine: number, key: string) => {
    this.#given = { ...this.#given, [this.#at(address, machine)]: key };
    this.#named = { ...this.#named, [key.toLowerCase()]: name };
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(GIVEN, JSON.stringify(this.#given));
      localStorage.setItem(NAMED, JSON.stringify(this.#named));
    }
  };
  /** The account whose key is `key`, if this browser was given it. */
  of = (key: string): CoinWallet | undefined => {
    const name = this.#named[key.toLowerCase()];
    return name ? { name, key } : undefined;
  };
  who = (key: string) => this.of(key)?.name ?? short(key);
}
export const wallets = new Wallets();
