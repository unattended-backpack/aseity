// The hub, as this page knows it. The page rebuilds every machine on the hub from the chain's logs, in this browser, so
// a machine appears as soon as its Created log does. An operator, if there is one, adds what the chain cannot say: how far
// proving is, and settling.
import { messageOf, bytes } from './format';
import { forgetKept } from './kept';
import { told, type Ethereum } from './ladder';
import { landings } from './landings.svelte';
import { link } from './link.svelte';
import { reads } from './reads.svelte';
import { tooWide } from './refusals';
import { posted, survey, type Model, type RawEntry } from './survey';
import type { Config, Hex, Log, Operator, Prover, ReplicaState } from './types';
import { appendedCall, load, Replica, selftest } from './wasm';

/** How often the chain is read when nothing asks for it sooner: as often as the operator reads it. */
const POLL = 4000;

class Hub {
  /** What to follow. */
  cfg = $state.raw<Config | null>(null);
  /** The operator's state, while it answers. */
  op = $state.raw<Operator | null>(null);
  /** What the replica holds. */
  state = $state.raw<ReplicaState | null>(null);
  /** What the page shows. */
  model = $state.raw<Model | null>(null);
  ethereum = $state.raw<Ethereum>({ safe: null, finalized: null });
  /** Why the chain did not say which of its blocks are safe and finalized, the last time it was asked. */
  ethereumTrouble = $state<string | null>(null);
  /** The chain's last block, and what that was when the page was opened: a machine made since then is new. */
  head = $state(0);
  opened = $state<number | null>(null);
  /** Why the chain cannot be read; why the page could not start; why what was read could not be shown. */
  trouble = $state<string | null>(null);
  failed = $state<string | null>(null);
  fault = $state<string | null>(null);
  /** Counts the turns. */
  turn = $state(0);

  replica: Replica | null = null;
  /** The messages of machines the replica does not follow, by machine. */
  #raw = new Map<number, RawEntry[]>();
  #stamp = 0;
  #busy = false;
  /** Where what is held was read. */
  #mark = '';
  /** The operator's pending entries the replica was last given, by machine and word. */
  #pending = '';
  #asked = { at: 0, wait: 0 };
  /** When the chain was last read: every few seconds, as the operator polls, and at once when something was sent. */
  #read = 0;

  async start() {
    try {
      await load();
    } catch (error) {
      console.error(error);
      this.failed = messageOf(error);
      return;
    }
    await this.tick();
    setInterval(() => this.tick(Date.now() - this.#read >= POLL), 1000);
    const at = performance.now();
    selftest();
    console.log(`measure selftest=${(performance.now() - at).toFixed(1)}`);
  }

  /** One turn: read the operator and, unless told not to, the chain; and show what they say. */
  async tick(chain = true) {
    if (this.#busy) return;
    this.#busy = true;
    try {
      await this.#operator();
      if (this.replica && this.state && this.#pend(this.replica, false)) this.#refresh(this.replica);
      const cfg = this.cfg;
      if (!cfg) throw new Error('no config.json beside the page names a hub');
      if (this.op && this.op.chain.hub.toLowerCase() !== cfg.hub.toLowerCase()) this.#forget();
      else if (this.#mark !== reads.mark) {
        // Another node is another telling of the chain: it is read from the start.
        this.#mark = reads.mark;
        this.#clear();
        this.trouble = null;
        if (reads.from) setTimeout(() => this.tick());
      } else if (reads.from && chain) {
        this.#read = Date.now();
        if (!this.replica) {
          this.replica = new Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps));
          this.replica.scannedTo(cfg.from);
        }
        // Which blocks are safe and finalized is asked before the turn shows anything, so a settled message is drawn at
        // its rung at once, not first as landed.
        if (await this.#sync(this.replica, cfg)) await this.#askEthereum();
        else this.#forget();
        this.trouble = null;
      }
    } catch (error) {
      this.trouble = messageOf(error);
    }
    this.#busy = false;
    this.#show();
    this.turn += 1;
  }

  #show() {
    try {
      if (!this.cfg || !this.state) this.model = null;
      else {
        const next = survey({ cfg: this.cfg, state: this.state, stamp: this.#stamp, op: this.op, raw: this.#raw, ethereum: this.ethereum, proverOf: this.proverOf, landings: landings.of(this.cfg.hub) });
        if (next.mark !== this.model?.mark) this.model = next;
      }
      this.fault = null;
    } catch (error) {
      console.error(error);
      this.fault = messageOf(error);
    }
  }

  /** How far a machine's proving is: the operator's word. A prover in the page would answer here too. */
  proverOf = (machine: number): Prover | null => this.op?.hub.machines.find((m) => m.index === machine)?.prover ?? null;

  /**
   * The coins a key holds on a machine, each one's id and value in wei, as they will be once the entries the operator
   * holds are posted: what a payment spends, so a second one handed over before a batch spends the first one's change.
   */
  coinsOf(machine: number, key: string): [id: string, value: string][] {
    // (Whoever asks is asked again when the state changes.)
    return this.state && this.replica ? JSON.parse(this.replica.ownedPending(machine, bytes(key))) : [];
  }

  /** A message whole, and its program and input if it is a Brainfuck machine's: the lists hold only the first bytes of a long one. */
  whole(machine: number, id: string): { message: string; program?: string; input?: string; output?: string } | null {
    const found = this.replica?.message(machine, id);
    return found ? JSON.parse(found) : null;
  }

  // What to follow is in the config.json served beside the page. If none can be fetched, the last one seen is used. An
  // operator is asked only once one is chosen here.
  async #operator() {
    if (!this.cfg) {
      let cfg: Config | null = null;
      try {
        const r = await fetch('config.json', { cache: 'no-store' });
        if (r.ok) {
          cfg = await r.json();
          try { localStorage.setItem('hub-config', JSON.stringify(cfg)); } catch { /* not kept */ }
        }
      } catch { /* none */ }
      try { cfg ??= JSON.parse(localStorage.getItem('hub-config') || 'null'); } catch { /* none kept */ }
      this.cfg = cfg;
    }
    if (this.cfg) link.follow(this.cfg);
    this.op = link.operator;
  }

  /** Ask the chain. */
  rpc<T>(method: string, params: unknown[]): Promise<T> {
    return reads.ask<T>(method, params);
  }

  /**
   * Put beside each `Marker` log its batch's entries for the machine (`batchEntries`): the `appendEntry` calls of the
   * upload the `Messages` log of the same transaction names, found by the uploads contract's `Entry` logs: each found
   * in its transaction's input by its message word, whether the transaction called the uploads contract or a smart
   * account (Ark's vault) called it. A batch whose entries are not all found stops its machine's run, with an alarm.
   */
  async #batchEntries(replica: Replica, cfg: Config, logs: Log[]) {
    const [marker, messages] = (JSON.parse(replica.topics()) as Hex[]).slice(6, 8).map((t) => t.toLowerCase());
    const uploadOf = new Map(logs.filter((l) => l.topics[0]?.toLowerCase() === messages).map((l) => [l.transactionHash, ('0x' + l.data.slice(2, 66)) as Hex]));
    if (!logs.some((l) => l.topics[0]?.toLowerCase() === marker)) return;
    // `Hub.uploads()`, and `Uploads.Entry(bytes32,uint256,uint256,uint256,bytes32)`.
    const uploads = ('0x' + (await this.rpc<Hex>('eth_call', [{ to: cfg.hub, data: '0xcf055acc' }, 'latest'])).slice(-40)) as Hex;
    const entryTopic = '0x15691f6e63970eb25327c3321a65fa10d7aafa08e1308eef85b50fd7fb4300f5';
    for (const log of logs) {
      if (log.topics[0]?.toLowerCase() !== marker) continue;
      const upload = uploadOf.get(log.transactionHash);
      if (!upload) continue;
      // Its entries were appended before the batch closed: looked for up to its block, in as few spans as the node takes.
      const found = await this.#logsOver({ address: uploads, topics: [entryTopic, upload, log.topics[1]] }, cfg.from, Number(log.blockNumber));
      const calls: Hex[] = [];
      for (const e of found) {
        // `Entry(id, machine, kind, index, word)`.
        const word = ('0x' + e.data.slice(2 + 128, 2 + 192)) as Hex;
        const tx = await this.rpc<{ to: Hex; input: Hex }>('eth_getTransactionByHash', [e.transactionHash]);
        const call = appendedCall(tx.input, word);
        if (call) calls.push(call as Hex);
      }
      log.batchEntries = calls;
    }
  }

  /** The logs a filter finds from one block to another: `#logsOver`, for a part of the page that reads its own logs. */
  logs(filter: { address: Hex; topics: (Hex | Hex[] | null)[] }, from: number, to: number): Promise<Log[]> {
    return this.#logsOver(filter, from, to);
  }

  /** The blocks one filtered eth_getLogs may span, by node: whole until a node refuses as many. */
  #spans = new Map<string, number>();

  /** The logs a filter finds from one block to another, in spans as wide as the node takes, narrowed when it refuses. */
  async #logsOver(filter: { address: Hex; topics: (Hex | Hex[] | null)[] }, from: number, to: number): Promise<Log[]> {
    const found: Log[] = [];
    while (from <= to) {
      const span = this.#spans.get(reads.mark) ?? Infinity;
      const end = Math.min(from + span - 1, to);
      try {
        found.push(...(await this.rpc<Log[]>('eth_getLogs', [{ ...filter, fromBlock: '0x' + from.toString(16), toBlock: '0x' + end.toString(16) }])));
      } catch (error) {
        const allowed = tooWide(error);
        const asked = end - from + 1;
        if (allowed === null || asked === 1) throw error;
        this.#spans.set(reads.mark, allowed > 0 && allowed < asked ? allowed : Math.ceil(asked / 2));
        continue;
      }
      from = end + 1;
    }
    return found;
  }

  #refresh(replica: Replica) {
    const state: ReplicaState = JSON.parse(replica.state());
    for (const m of state.machines) if (m.kind) this.#raw.delete(m.index);
    this.state = state;
    this.#stamp += 1;
  }

  /**
   * Give the replica the entries the operator holds and has not posted: each machine then shows itself as it would be
   * with them posted after its run, beside what the chain says. Worked out again when they change, or (`again`) when
   * the run does. True if what a machine shows may have changed. Nothing until the machines are known.
   */
  #pend(replica: Replica, again: boolean): boolean {
    if (!this.state) return false;
    const pending = this.op?.pending ?? [];
    const mark = pending.map((e) => e.machine + ':' + e.word).join();
    if (mark === this.#pending && !again) return false;
    const had = this.#pending;
    this.#pending = mark;
    for (const m of this.state?.machines ?? []) {
      if (m.kind) replica.setPending(m.index, JSON.stringify(pending.filter((e) => e.machine === m.index)));
    }
    return mark !== '' || had !== '';
  }

  /** Take the logs there are since the last turn. False if the chain is not the one read before. */
  async #sync(replica: Replica, cfg: Config): Promise<boolean> {
    const last = Number(await this.rpc<string>('eth_blockNumber', []));
    // A chain shorter than what was read of it is another chain, started over.
    if (last + 64 < replica.nextBlock()) return false;
    let taken = !this.state;
    // A node answers for so many blocks at once: as many as reads.range() says, and fewer once it refuses that many.
    for (let from = replica.nextBlock(); from <= last; from = replica.nextBlock()) {
      const range = reads.range();
      const to = Math.min(from + range - 1, last);
      let logs: Log[];
      try {
        logs = await this.rpc<Log[]>('eth_getLogs', [{ address: cfg.hub, fromBlock: '0x' + from.toString(16), toBlock: '0x' + to.toString(16) }]);
      } catch (error) {
        const allowed = tooWide(error);
        if (allowed === null || range === 1) throw error;
        reads.narrow(allowed > 0 && allowed < range ? allowed : range / 2);
        continue;
      }
      await this.#batchEntries(replica, cfg, logs);
      replica.takeLogs(JSON.stringify(logs));
      replica.scannedTo(to + 1);
      this.#keep(replica, logs);
      if (logs.length) taken = true;
    }
    if (taken) {
      // The machines first, so each is given its pending entries; then again if it was given any.
      this.#refresh(replica);
      if (this.#pend(replica, true)) this.#refresh(replica);
    }
    this.head = last;
    this.opened ??= last;
    return true;
  }

  // The messages as the hub logged them. The replica keeps those of the machines it runs; these are for the others.
  #keep(replica: Replica, logs: Log[]) {
    const topic = JSON.parse(replica.topics())[1];
    for (const log of logs) {
      if (log.topics[0] !== topic) continue;
      const entry = posted(log);
      this.#raw.set(entry.machine, [...(this.#raw.get(entry.machine) ?? []), entry]);
    }
  }

  async #askEthereum() {
    // Once every settlement is finalized nothing more can change; until then, every few seconds.
    const newest = Math.max(-1, ...(this.state?.settlements ?? []).map((x) => x.at.block));
    const knows = told(this.ethereum);
    if (knows && newest <= this.ethereum.finalized!) return;
    if (Date.now() - this.#asked.at < this.#asked.wait) return;
    this.#asked = { at: Date.now(), wait: 4000 };
    const block = async (tag: string) => {
      const found = await this.rpc<{ number: string } | null>('eth_getBlockByNumber', [tag, false]);
      return found ? Number(found.number) : -1;
    };
    try {
      const [safe, finalized] = await Promise.all([block('safe'), block('finalized')]);
      this.ethereum = { safe, finalized };
      this.ethereumTrouble = null;
    } catch (error) {
      // What Ethereum has said already still stands; a node that says nothing is asked again in a while, and why is shown.
      this.ethereumTrouble = messageOf(error);
      this.#asked.wait = knows ? 4000 : 30000;
    }
  }

  /** Everything read so far was of another hub, or of a chain that is gone. */
  #forget() {
    this.cfg = null;
    this.#clear();
    forgetKept();
  }
  #clear() {
    this.state = this.opened = this.replica = null;
    this.ethereum = { safe: null, finalized: null };
    this.ethereumTrouble = null;
    this.#raw.clear();
    this.#pending = '';
  }
}
export const hub = new Hub();
