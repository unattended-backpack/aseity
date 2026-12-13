// The Ethereum account this page sends from: the browser wallet's. Until it is connected the page sends nothing.
import { messageOf, short } from './format';
import { hub } from './hub.svelte';
import { reads } from './reads.svelte';
import type { Hex } from './types';

interface Provider {
  request(ask: { method: string; params?: unknown[] }): Promise<unknown>;
  on?(event: string, heard: (value: unknown) => void): void;
}

/** A wallet in this browser. */
interface Found {
  id: string;
  name: string;
  provider: Provider;
}

interface Using {
  id: string;
  name: string;
  address: Hex;
  provider: Provider;
}

export interface Receipt {
  hash: Hex;
  block: number;
  gas: number;
}

/** Whoever holds the account declined: nothing was sent. */
export class Declined extends Error {}

const KEPT = 'hub-account';
const codeOf = (error: unknown) => (typeof error === 'object' && error !== null ? ((error as { code?: unknown }).code ?? null) : null);
const isAddress = (x: unknown): x is Hex => typeof x === 'string' && /^0x[0-9a-fA-F]{40}$/.test(x);

class Account {
  #wallets: Found[] = [];
  using = $state.raw<Using | null>(null);
  /** The wallet of the last visit may yet answer. */
  pending = $state(false);
  #heard = new WeakSet<Provider>();
  /** Wallets that have been seen to hold this page's hub, on this page's chain. */
  #sure = new WeakMap<Provider, string>();

  constructor() {
    this.pending = this.#kept() !== null;
    setTimeout(() => (this.pending = false), 1500);
    addEventListener('eip6963:announceProvider', (event) => {
      const { info, provider } = (event as CustomEvent).detail ?? {};
      if (typeof info?.rdns !== 'string' || typeof provider?.request !== 'function') return;
      this.#add({ id: info.rdns, name: String(info.name || info.rdns).slice(0, 40), provider });
    });
    dispatchEvent(new Event('eip6963:requestProvider'));
    // A wallet from before EIP-6963 is only ever here.
    setTimeout(() => {
      const provider = (window as { ethereum?: Provider }).ethereum;
      if (!this.#wallets.length && provider) this.#add({ id: 'ethereum', name: 'the wallet', provider });
    }, 800);
  }

  #add(found: Found) {
    if (this.#wallets.some((w) => w.id === found.id)) return;
    this.#wallets.push(found);
    // The wallet used last time, if it still lets this page see an account. Nobody is asked anything.
    const kept = this.#kept();
    if (!this.using && kept?.id === found.id) {
      found.provider.request({ method: 'eth_accounts' }).then((list) => {
        if (!this.using && Array.isArray(list) && isAddress(list[0])) this.#wallet(found, list[0]);
      }, () => { /* it has none to show */ });
    }
  }

  #kept(): { id: string } | null {
    try { return JSON.parse(localStorage.getItem(KEPT) || 'null'); } catch { return null; }
  }
  #keep() {
    try {
      if (this.using) localStorage.setItem(KEPT, JSON.stringify({ id: this.using.id }));
      else localStorage.removeItem(KEPT);
    } catch { /* for this visit only */ }
  }

  /** Connect the browser's wallet: the one that stands at window.ethereum, or else the first that says it is there. */
  async connect() {
    const { ethereum } = window as { ethereum?: Provider };
    let found = this.#wallets.find((w) => w.provider === ethereum) ?? this.#wallets[0];
    if (!found && ethereum) this.#add((found = { id: 'ethereum', name: 'the wallet', provider: ethereum }));
    if (!found) throw new Error('No wallet was found in this browser.');
    const list = await this.#ask(found.provider, 'eth_requestAccounts', [], found.name);
    if (!Array.isArray(list) || !isAddress(list[0])) throw new Error(found.name + ' gave no account.');
    this.#wallet(found, list[0]);
    this.#keep();
    if (reads.from === 'wallet') await this.arrive();
    void hub.tick();
  }
  /** Take the wallet to this page's chain. */
  async arrive() {
    if (this.using) await this.#here(this.using.provider, this.using.name);
  }
  /** Ask the chain through the wallet. It is never moved to another chain for this: an answer from the wrong one is refused. */
  async read(method: string, params: unknown[]): Promise<unknown> {
    const { using } = this, cfg = hub.cfg;
    if (!using || !cfg) throw new Error('no wallet is connected');
    const mark = cfg.chain + ' ' + cfg.hub;
    const sure = this.#sure.get(using.provider) === mark;
    const code = sure ? '' : await this.#ask(using.provider, 'eth_getCode', [cfg.hub, 'latest']);
    const answer = await this.#ask(using.provider, method, params);
    const on = Number(await this.#ask(using.provider, 'eth_chainId', []));
    if (on !== cfg.chain) throw new Error(using.name + ' is on chain ' + on + ', and this hub is on chain ' + cfg.chain);
    if (!sure) {
      if (typeof code !== 'string' || code.length <= 2) throw new Error(using.name + ' has another chain under the number ' + cfg.chain + ', where this hub is not');
      this.#sure.set(using.provider, mark);
    }
    return answer;
  }
  #wallet(found: Found, address: Hex) {
    this.using = { id: found.id, name: found.name, address: address.toLowerCase(), provider: found.provider };
    if (this.#heard.has(found.provider)) return;
    this.#heard.add(found.provider);
    found.provider.on?.('accountsChanged', (list) => {
      if (this.using?.provider !== found.provider) return;
      if (Array.isArray(list) && isAddress(list[0])) this.using = { ...this.using, address: list[0].toLowerCase() };
      else this.leave();
    });
  }
  leave() {
    this.using = null;
    this.#keep();
  }

  /** Whether the connected wallet holds shielded notes for a page: Ark does, through its `pcs_shielded*` methods. */
  get shielded(): boolean {
    return this.using?.id === 'box.sigil.ark';
  }

  /** One of the connected wallet's own methods (Ark's `pcs_shielded*`), on this page's chain. */
  async call(method: string, params: unknown[]): Promise<unknown> {
    const using = this.using;
    if (!using) throw new Error('no wallet is connected');
    await this.#here(using.provider, using.name);
    return this.#ask(using.provider, method, params);
  }

  /** The gas a transaction would take now. One that would fail throws, and costs nothing. */
  async gas(tx: { to: Hex; data: Hex }): Promise<number> {
    const using = this.using;
    if (!using) throw new Error('no wallet is connected');
    await this.#here(using.provider, using.name);
    const ask = [{ from: await this.#from(using), to: tx.to, data: tx.data }];
    // A wallet's node may be a block behind the one that said the last transaction was mined: it is given time.
    for (let turns = 0; ; turns++) {
      try {
        return Number(await this.#ask(using.provider, 'eth_estimateGas', ask));
      } catch (error) {
        if (turns === 3) throw new Error('it would fail: ' + messageOf(error));
        await new Promise((done) => setTimeout(done, 2000));
      }
    }
  }

  /** Send a transaction, with no value, and give its hash: it is not mined yet. */
  async send(tx: { to: Hex; data: Hex; gas?: Hex; value?: Hex }): Promise<Hex> {
    const using = this.using;
    if (!using) throw new Error('no wallet is connected');
    await this.#here(using.provider, using.name);
    const from = await this.#from(using);
    return (await this.#ask(using.provider, 'eth_sendTransaction', [{ from, value: '0x0', ...tx }])) as Hex;
  }

  /**
   * Send transactions, with no value, under EIP-5792 as calls that need not land as one: a wallet that sends calls in
   * sequence sends each in its own transaction, in order, on one approval. The calls' id; null if the wallet does
   * not take EIP-5792 calls, and the page sends them one by one itself.
   */
  async sendCalls(calls: { to: Hex; data: Hex }[]): Promise<string | null> {
    const using = this.using;
    if (!using) throw new Error('no wallet is connected');
    await this.#here(using.provider, using.name);
    const from = await this.#from(using);
    const chainId = '0x' + hub.cfg!.chain.toString(16);
    try {
      await this.#ask(using.provider, 'wallet_getCapabilities', [from, [chainId]]);
    } catch (error) {
      if (error instanceof Declined) throw error;
      return null;
    }
    let answer: unknown;
    try {
      answer = await this.#ask(using.provider, 'wallet_sendCalls', [
        { version: '2.0.0', chainId, from, atomicRequired: false, calls: calls.map((c) => ({ to: c.to, data: c.data, value: '0x0' })) },
      ]);
    } catch (error) {
      // A wallet that does not know the method, or will not send calls so: the page sends them one by one.
      if (error instanceof Declined || ![4200, -32601, 5700, 5760].includes(Number(codeOf(error)))) throw error;
      return null;
    }
    const id = typeof answer === 'string' ? answer : (answer as { id?: unknown } | null)?.id;
    if (typeof id !== 'string') throw new Error(using.name + ' gave no id for the calls');
    return id;
  }

  /** EIP-5792's status of calls sent: 100 while they go on, 200 once all landed, and 400 to 600 once they stopped. */
  async callsStatus(id: string): Promise<{ status: number; receipts: { gasUsed: Hex; status: Hex }[]; error?: string }> {
    const using = this.using;
    if (!using) throw new Error('no wallet is connected');
    const answer = (await this.#ask(using.provider, 'wallet_getCallsStatus', [id])) as { status: number; receipts?: { gasUsed: Hex; status: Hex }[]; error?: string };
    return { status: answer.status, receipts: answer.receipts ?? [], ...(answer.error ? { error: answer.error } : {}) };
  }

  /**
   * Wait for a transaction to be mined. A transaction that failed throws; one that is never mined is waited for until
   * `until` says to stop, and then there is no receipt.
   */
  async mined(hash: Hex, until: () => boolean): Promise<Receipt | null> {
    for (;;) {
      const found = await hub.rpc<{ status: Hex; blockNumber: Hex; gasUsed: Hex } | null>('eth_getTransactionReceipt', [hash]).catch(() => null);
      if (found) {
        if (Number(found.status) !== 1) throw new Error('the transaction ' + short(hash) + ' failed');
        return { hash, block: Number(found.blockNumber), gas: Number(found.gasUsed) };
      }
      if (until()) return null;
      await new Promise((done) => setTimeout(done, 1000));
    }
  }

  /**
   * The account to send from, as the wallet writes it, once the wallet is seen to let this page use it now. A wallet
   * may have forgotten the page, or be on another account, since it was connected: then it is asked again.
   */
  async #from(using: Using): Promise<Hex> {
    let list = await this.#ask(using.provider, 'eth_accounts', []);
    if (!Array.isArray(list) || !isAddress(list[0])) list = await this.#ask(using.provider, 'eth_requestAccounts', []);
    if (!Array.isArray(list) || !isAddress(list[0])) throw new Error(using.name + ' gave no account');
    const from = list[0] as Hex;
    if (from.toLowerCase() !== this.using?.address) this.using = { ...using, address: from.toLowerCase() };
    return from;
  }

  /** See that a wallet is on this page's chain, with this page's hub, and take it there if it is not. */
  async #here(provider: Provider, name: string) {
    const cfg = hub.cfg;
    if (!cfg) throw new Error('no hub to send to');
    const id = '0x' + cfg.chain.toString(16);
    // A node that the page suggests is the reader's own, or one on this machine.
    const node = reads.url || (/^http:\/\/(localhost|127\.0\.0\.1)[:/]/.test(cfg.rpc ?? '') ? cfg.rpc! : '');
    const add = async () => {
      if (!node) throw new Error(name + ' does not have chain ' + cfg.chain + '. Add it there first.');
      await this.#ask(provider, 'wallet_addEthereumChain', [
      { chainId: id, chainName: chainName(cfg.chain), rpcUrls: [node], nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 } },
      ]);
    };
    const on = async () => Number(await this.#ask(provider, 'eth_chainId', [])) === cfg.chain;
    if (!(await on())) {
      try {
        await this.#ask(provider, 'wallet_switchEthereumChain', [{ chainId: id }]);
      } catch (error) {
        if (error instanceof Declined) throw error;
        // It does not know the chain.
        await add();
      }
      if (!(await on())) throw new Error(name + ' is on another chain: this hub is on chain ' + cfg.chain);
    }
    // Two chains may go by one number (a wallet comes with a 1337 of its own): the hub is only on this one.
    const mark = cfg.chain + ' ' + cfg.hub;
    if (this.#sure.get(provider) === mark) return;
    const there = async () => ((await this.#ask(provider, 'eth_getCode', [cfg.hub, 'latest']).catch(() => '0x')) as string)?.length > 2;
    if (!(await there())) {
      await add().catch((error) => { if (error instanceof Declined) throw error; });
      if (!(await there())) throw new Error(name + ' has another chain under the number ' + cfg.chain + ', where this hub is not.' + (node ? ' Give it this chain’s address: ' + node : ''));
    }
    this.#sure.set(provider, mark);
  }

  async #ask(provider: Provider, method: string, params: unknown[], name = this.using?.name ?? 'the wallet'): Promise<unknown> {
    try {
      return await provider.request({ method, params });
    } catch (error) {
      if (codeOf(error) === 4001) throw new Declined('declined in ' + name);
      const thrown = Object.assign(new Error(messageOf(error)), { code: codeOf(error) });
      throw thrown;
    }
  }
}
export const account = new Account();

/** What a wallet is told to call a chain it is asked to add: the public ones by name. */
function chainName(chain: number): string {
  return ({ 1: 'Ethereum', 11155111: 'Sepolia', 17000: 'Holesky', 560048: 'Hoodi' } as Record<number, string>)[chain] ?? 'Chain ' + chain;
}
