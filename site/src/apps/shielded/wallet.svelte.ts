// A shielded wallet for one machine, held by the wallet in use: Ark, or an embedded wallet, which runs Ark's own
// shielded wallet in this page. This page asks, the wallet proves. The wallet keeps the spending key and its state;
// the page brings it the operator's state, which the wallet rebuilds the machine from and checks against the
// configuration it claims, and hands what the wallet proves to the operator. Every payment, deposit and private
// payment is approved in the wallet: in Ark's own window, or in the page's dialog for an embedded wallet.
import { account } from '../../lib/account.svelte';

/** The wallet in use, by name. */
const who = () => account.using?.name ?? 'the wallet';
import { messageOf } from '../../lib/format';
import { postPool } from '../../lib/entries';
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
}

interface Body {
  machine?: number;
  first?: string;
  second?: string;
  witnessed?: boolean;
  /** A spend: the posted entry and its credential's proof. */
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
 * Hand a message to the operator: it answers with the message's id. A spend is a posted entry with its credential's
 * proof (`{entry, proof}`), which the operator pools until a batch carries it; a reveal is a message for its pool.
 */
function handOver(body: Body): Promise<string> {
  if (body.entry && typeof body.entry === 'object') {
    return new Promise((done, fail) => {
      const stop = link.hear((f) => {
        if (f.type === 'entry') (stop(), done(String(f.word)));
        else if (f.type === 'error' && f.about === 'entry') (stop(), fail(new Error(String(f.message))));
      });
      setTimeout(() => (stop(), fail(new Error('the operator did not answer'))), 120_000);
      if (!link.say({ type: 'entry', entry: body.entry, proof: body.proof })) (stop(), fail(new Error('no operator is connected')));
    });
  }
  return new Promise((done, fail) => {
    const stop = link.hear((f) => {
      if (f.type === 'submitted' && f.machine === body.machine) (stop(), done(String(f.id)));
      else if (f.type === 'error' && f.about === 'submit') (stop(), fail(new Error(String(f.message))));
    });
    setTimeout(() => (stop(), fail(new Error('the operator did not answer'))), 60_000);
    if (!link.say({ ...body, type: 'submit' })) (stop(), fail(new Error('no operator is connected')));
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
    return (await account.call(method, [{ chain, machine: this.machine, ...more }])) as T;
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

  /** The address and the notes, from the wallet. */
  async refresh(quiet = false) {
    try {
      if (!this.address) this.address = (await this.#ask<{ address: string }>('pcs_shieldedAddress')).address;
      this.balance = await this.#ask<Balance>('pcs_shieldedBalance');
    } catch (error) {
      if (!quiet) this.say(messageOf(error), 'bad');
    }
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
      this.say(found ? `Deposited ${amount} wei: the note is yours, and spendable now.` : 'Deposited: the note appears once the operator reads the chain.', 'good');
    });
  }

  /** A payment to a shielded address, or out to an L1 account: proven in the wallet, handed to the operator. */
  pay(to: string, amount: string, out: boolean) {
    return this.#run(`${who()} proves the transaction`, async () => {
      const made = await this.#ask<{ body: Body; id: string; what: string; proof_bytes: number }>(out ? 'pcs_shieldedWithdraw' : 'pcs_shieldedSend', { to, amount });
      const seconds = ((Date.now() - this.since) / 1000).toFixed(1);
      this.doing = 'Handing it to the operator';
      await handOver(made.body);
      this.say(`Proven in ${who()} in ${seconds} s and handed to the operator: the ${made.what}. It enters the run once a batch carries it (post the pool), and settles with the next settlement.`, 'good');
    });
  }

  /**
   * Post the operator's pooled entries as one batch, from this page's account: the operator proves the aggregate and
   * gives the transactions (the upload in parts, each entry, the close, the post), which the account sends in order.
   * Any account may post; one that posts its own spends needs no operator to (the escape hatch).
   */
  post() {
    return this.#run('the operator proves the batch', async () => {
      const carried = await postPool((text) => (this.doing = text));
      this.say(`Posted a batch of ${carried}: its spends enter the run as the operator reads it.`, 'good');
      await this.#until((b) => b.pending.every((p) => p.in_run));
    });
  }

  /** A private payment through the vault: the wallet proves it and posts its commitment; the page reveals it once the run holds the commitment. */
  private(to: string, amount: string) {
    return this.#run(`${who()} proves the private payment`, async () => {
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
      this.say(`Revealed: the ${r.what}. The operator proves its leaf at the run's tip, beside the proof the wallet made; it claims the escrowed wei, and settles with the next settlement.`, 'good');
    }
    if (!ready.length && !c) {
      const why = reveals.map((r) => ('why' in r ? `${r.what}: ${r.why}` : '')).filter(Boolean);
      this.say(why.join('. ') || 'Nothing to reveal.', '');
    }
    await this.refresh(true);
    return ready.length > 0;
  }

  reveal() {
    return this.#run('Handing the reveal to the operator, which proves it at the tip', async () => {
      await this.#reveal();
    });
  }

  cancel() {
    return this.#run(`${who()} finds what to cancel`, async () => {
      const { hash, cancelled } = await this.#ask<{ hash: Hex | null; cancelled: number }>('pcs_shieldedCancel');
      if (!hash) return this.say('The escrow holds nothing this vault posted.', '');
      await this.#mined(hash, 'Cancel sent');
      this.say(`Cancelled ${cancelled}: the wei is an exit of the machine to this vault, paid once a settlement takes it in.`, 'good');
      await this.refresh(true);
    });
  }

  /** Hands over a primer: a spend of two dummies the machine's next batch refuses, so the batch's close records a
   * batch end that spends anchor to. A fresh machine, or one no batch has reached lately, needs one. */
  prime() {
    return this.#run(`${who()} makes a primer`, async () => {
      const { handover } = await this.#ask<{ handover: { body: Body } }>('pcs_shieldedPrime');
      await handOver(handover.body);
      this.say('Handed over a primer: once a batch carries it and closes, spends here have a batch end to anchor to.', 'good');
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
