// A shielded wallet for one machine, held by the wallet in use: Ark, or an embedded wallet, which runs Ark's own
// shielded wallet in this page. This page asks, the wallet proves. The wallet keeps the spending key and its state;
// the page brings it the operator's state, which the wallet rebuilds the machine from and checks against the
// configuration it claims, and hands what the wallet proves to the operator. Every payment, deposit and private
// payment is approved in the wallet: in Ark's own window, or in the page's dialog for an embedded wallet.
import { account } from '../../lib/account.svelte';

/** The wallet in use, by name. */
const who = () => account.using?.name ?? 'the wallet';
import { etherExact, messageOf } from '../../lib/format';
import { link } from '../../lib/link.svelte';
import type { Hex } from '../../lib/types';

export interface FoundNote {
  value: string;
  slot: number;
  standing: 'spendable' | 'spent' | 'spending';
  settled: boolean;
}

export interface Balance {
  address: string;
  notes: FoundNote[];
  pending: { id: string; what: string; in_run: boolean; stale: boolean }[];
  private: { what: string; c: string; deposit: string; escrowed: number; revealed: boolean }[];
  spendable: string;
  said: string[];
  /** What the wallet's own transactions not yet in the run give back to it: their change, or a split's notes. */
  incoming?: string;
  /** How many notes can be spent now, and what they hold; the most one payment moves now (the two largest). */
  ready?: number;
  ready_value?: string;
  most?: string;
}

export { KEEP_READY } from './keep';

interface Body {
  /** A spend or a reveal: the posted entry and its credential's proof. */
  entry?: unknown;
  proof?: string;
  [more: string]: unknown;
}


type Reveal = { c: string; what: string; body: Body; proof_bytes: number } | { what: string; why: string };

/** The operator's whole state, over its WebSocket. */
function chainState(): Promise<unknown> {
  return new Promise((done, fail) => {
    const stop = link.hear((f) => {
      if (f.type === 'state') (stop(), done(f.state));
      else if (f.type === 'error' && f.about === 'state') (stop(), fail(new Error(String(f.message))));
    });
    setTimeout(() => (stop(), fail(new Error('the operator did not send its state'))), 20_000);
    if (!link.say({ type: 'state' })) (stop(), fail(new Error('no operator is connected')));
  });
}

/**
 * Hand an entry to the operator: a spend or a reveal, with its credential's proof (`{entry, proof}`), which the
 * operator pools until a batch carries it. It answers with the message's word.
 */
function handOver(body: Body): Promise<string> {
  return new Promise((done, fail) => {
    const stop = link.hear((f) => {
      if (f.type === 'entry') (stop(), done(String(f.word)));
      else if (f.type === 'error' && f.about === 'entry') (stop(), fail(new Error(String(f.message))));
    });
    setTimeout(() => (stop(), fail(new Error('the operator did not answer'))), 120_000);
    if (!link.say({ type: 'entry', entry: body.entry, proof: body.proof })) (stop(), fail(new Error('no operator is connected')));
  });
}

const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));

export class ShieldedWallet {
  readonly machine: number;
  address = $state('');
  balance = $state.raw<Balance | null>(null);
  busy = $state(false);
  /** What is under way, and since when: the wallet proving, or a transaction on its way. */
  doing = $state('');
  /** Whether a spend may anchor to a root before the hub decides the batches it depends on (decision 17: opt-in). */
  optimistic = $state(false);
  /** Whether the page asks the wallet to split a note whenever fewer than `KEEP_READY` are ready (each asked for). */
  keepReady = $state(false);
  since = $state(0);
  text = $state('');
  kind = $state<'' | 'good' | 'bad'>('');
  tx = $state<Hex | null>(null);

  constructor(machine: number) {
    this.machine = machine;
  }

  say(text: string, kind: '' | 'good' | 'bad' = '') {
    this.text = text;
    this.kind = kind;
  }

  async #ask<T>(method: string, more: object = {}): Promise<T> {
    const chain = await chainState();
    return (await account.call(method, [{ chain, machine: this.machine, optimistic: this.optimistic, ...more }])) as T;
  }

  /** Runs `work` as the one thing under way, saying what it does. */
  async #run(doing: string, work: () => Promise<void>) {
    if (this.busy) return;
    this.busy = true;
    this.doing = doing;
    this.since = Date.now();
    this.tx = null;
    this.say('');
    try {
      await work();
    } catch (error) {
      this.say(messageOf(error), 'bad');
    }
    this.busy = false;
    this.doing = '';
  }

  /** The wallet has answered, or failed to, at least once: until then what it holds is not known, and shows as a skeleton. */
  asked = $state(false);

  /** The address and the notes, from the wallet. */
  async refresh(quiet = false) {
    try {
      if (!this.address) this.address = (await this.#ask<{ address: string }>('pcs_shieldedAddress')).address;
      this.balance = await this.#ask<Balance>('pcs_shieldedBalance');
    } catch (error) {
      if (!quiet) this.say(messageOf(error), 'bad');
    }
    this.asked = true;
  }

  async #mined(hash: Hex, what: string) {
    this.tx = hash;
    this.doing = what + ': waiting for the chain';
    await account.mined(hash, () => false);
  }

  /** Waits until the wallet's reading of the run says `done`, for at most a minute. */
  async #until(done: (b: Balance) => boolean) {
    for (let k = 0; k < 30; k++) {
      await this.refresh(true);
      if (this.balance && done(this.balance)) return true;
      await sleep(2000);
    }
    return false;
  }

  deposit(amount: string) {
    return this.#run(`${who()} sends the deposit`, async () => {
      const before = BigInt(this.balance?.spendable ?? '0');
      const { hash } = await this.#ask<{ hash: Hex }>('pcs_shieldedDeposit', { amount });
      await this.#mined(hash, 'Deposit sent');
      this.doing = 'Deposit mined: waiting for the operator to take it into the run';
      const found = await this.#until((b) => BigInt(b.spendable) >= before + BigInt(amount));
      this.say(found ? `Deposited ${etherExact(amount)} Ether as two notes of about half each: both yours, and spendable now, each by a payment of its own.` : 'Deposited: the notes appear once the operator reads the chain.', 'good');
    });
  }

  /** A payment to a shielded address, or out to an L1 account: proven in the wallet, handed to the operator. */
  pay(to: string, amount: string, out: boolean) {
    return this.#run(`${who()} proves the transaction`, async () => {
      const made = await this.#ask<{ body: Body; id: string; what: string; proof_bytes: number }>(out ? 'pcs_shieldedWithdraw' : 'pcs_shieldedSend', { to, amount });
      const seconds = ((Date.now() - this.since) / 1000).toFixed(1);
      this.doing = 'Handing it to the operator';
      await handOver(made.body);
      this.say(`Proven in ${who()} in ${seconds} s and handed to the operator: the ${made.what}. It enters the run once a batch carries it (Post, beside Settle), and settles with the next settlement.`, 'good');
    });
  }

  /**
   * Split the largest note ready into two, paid to the wallet itself, and hand the split to the operator: two notes
   * let two payments go in one batch. `alone` splits even the only note ready, which the split ties up until it is
   * posted. Whether a split was handed over.
   */
  split(alone: boolean) {
    return this.#run(`${who()} proves the split`, async () => {
      const made = await this.#ask<{ body: Body; what: string } | null>('pcs_shieldedSplit', { alone });
      if (!made) return this.say('No note is worth splitting: none worth splitting is ready' + (alone ? '.' : ', or only one is.'), '');
      this.doing = 'Handing it to the operator';
      await handOver(made.body);
      this.say(`The ${made.what}, handed to the operator: its two notes are yours once a batch carries it.`, 'good');
      await this.refresh(true);
    });
  }

  /** Whether a split this wallet made waits to enter the run. */
  get splitting(): boolean {
    return (this.balance?.pending ?? []).some((p) => p.what.startsWith('split') && !p.in_run && !p.stale);
  }

  /** A private payment through the vault: the wallet makes it and posts its commitment; the page reveals it once the run holds the commitment. */
  private(to: string, amount: string) {
    return this.#run(`${who()} makes the private payment`, async () => {
      const { hash, c } = await this.#ask<{ hash: Hex; c: string }>('pcs_shieldedPrivate', { to, amount });
      await this.#mined(hash, 'Commitment sent');
      this.doing = 'Commitment mined: waiting for the operator to read it, to reveal it';
      for (let k = 0; k < 60; k++) {
        const revealed = await this.#reveal(c);
        if (revealed) return;
        await sleep(2000);
      }
      this.say('The commitment is posted; reveal it once the operator has read it.', '');
    });
  }

  /** Reveals the kept payment under `c` (or every one), if the escrow holds its commitment. Whether one was handed over. */
  async #reveal(c?: string): Promise<boolean> {
    const reveals = await this.#ask<Reveal[]>('pcs_shieldedReveals');
    const ready = reveals.filter((r): r is Extract<Reveal, { body: Body }> => 'body' in r && (!c || r.c === c));
    for (const r of ready) {
      this.doing = 'Handing the reveal to the operator';
      await handOver(r.body);
      this.say(`Revealed: the ${r.what}, an entry the wallet proved, in the operator's pool. Post the pool (beside Settle): the batch's reveal claims the escrowed Ether.`, 'good');
    }
    if (!ready.length && !c) {
      const why = reveals.map((r) => ('why' in r ? `${r.what}: ${r.why}` : '')).filter(Boolean);
      this.say(why.join('. ') || 'Nothing to reveal.', '');
    }
    await this.refresh(true);
    return ready.length > 0;
  }

  reveal() {
    return this.#run(`${who()} proves the reveal`, async () => {
      await this.#reveal();
    });
  }

  cancel() {
    return this.#run(`${who()} finds what to cancel`, async () => {
      const { hash, cancelled } = await this.#ask<{ hash: Hex | null; cancelled: number }>('pcs_shieldedCancel');
      if (!hash) return this.say('The escrow holds nothing this vault posted.', '');
      await this.#mined(hash, 'Cancel sent');
      this.say(`Cancelled ${cancelled}: the Ether is an exit of the machine to this vault, paid once a settlement takes it in.`, 'good');
      await this.refresh(true);
    });
  }

  /** Forget a kept transaction that can never apply (its anchor left the run), rather than make it again. */
  forget(id: string) {
    return this.#run(`${who()} forgets the transaction`, async () => {
      const { forgot } = await this.#ask<{ forgot: string }>('pcs_shieldedForget', { id });
      this.say(`Forgotten: the ${forgot}. It could never apply, and its notes are yours to spend.`, 'good');
      await this.refresh(true);
    });
  }

  resubmit() {
    return this.#run(`${who()} makes the kept transactions again where it must`, async () => {
      const { made, again, failed } = await this.#ask<{ made: { body: Body; what: string }[]; again: { body: Body; what: string }[]; failed: string[] }>('pcs_shieldedResubmit');
      const handed: string[] = [];
      for (const m of [...made, ...again]) {
        try {
          await handOver(m.body);
          handed.push(m.what);
        } catch (error) {
          failed.push(m.what + ': ' + messageOf(error));
        }
      }
      this.say([handed.length ? 'Handed over again: ' + handed.join('; ') : 'Nothing to hand over.', ...failed].join(' '), failed.length ? 'bad' : 'good');
      await this.refresh(true);
    });
  }
}
