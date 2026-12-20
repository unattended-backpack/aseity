// The shapes of what the page reads: the config.json beside it, the replica's state (crates/replica), and the
// operator's (crates/huboperator).

/** 0x and hex digits. */
export type Hex = string;

export interface Config {
  chain: number;
  hub: Hex;
  /** The chain's node. The page does not read through it: see reads.svelte.ts. */
  rpc?: string | null;
  from: number;
  /** The id of each app the replica runs, by the name it gives the app. */
  apps: Record<string, Hex>;
  /** Whether an operator serves the page, which asks it nothing unless it is chosen. */
  operator: boolean;
  /** Where the operator answers over a WebSocket. */
  ws?: string;
  /** Every operator the page suggests for its hub, beside its own (`ws`): offered in the wallet, none ticked. */
  operators?: string[];
}

export interface At {
  block: number;
  tx: Hex;
}

export interface Settlement {
  machine: number;
  at: At;
  before: Hex;
  after: Hex;
  inbox: Hex;
  /** The first queued message it left unconsumed. */
  queue: number;
  /** The messages its run consumed. */
  messages: number;
  /** How far it took the machine, in the machine's own steps; null if the replica never stood there. */
  position: number | null;
}

/** A message to a machine, whatever its app. */
export interface Entry {
  machine: number;
  /** The app's name in the replica, or null for a machine it does not run. */
  kind: string | null;
  /** Its place in the machine's run. */
  index: number;
  /** What names it: `q<index>`, its index in the machine's queue. */
  id: string;
  /** Its index in the machine's queue. */
  queued: number | null;
  /** Posted through the machine's vault, or a posted batch's marker, which carries the batch's entries. */
  source: 'queued' | 'marker';
  at: At;
  accumulator: Hex;
  settled: boolean;
  /** What the inbox commits to of it. */
  commitment?: Hex;
  /** For a queued message, the account that posted it through the vault and the wei it holds, a decimal string. */
  origin?: Hex | null;
  value?: string | null;
  /** What it did to the standard's escrow, whatever the kind: null for a message that did nothing to it. */
  escrow?: EscrowDid | null;
}

/** What a message did to the escrow: a commitment's wei went in as entry `index` (its `c` given when 32 bytes), a
 *  batch's reveals claimed some, a cancel paid one back, or a cancel found no open entry of its poster's. */
export type EscrowDid =
  | { did: 'escrowed'; index: number; c?: Hex }
  | { did: 'claimed'; index: number; indices?: number[] }
  | { did: 'cancelled'; index: number }
  | { did: 'idle'; index: null };

/** An open entry of a machine's escrow: the digest of its commitment `c`, its poster and its wei. */
export interface EscrowEntry {
  index: number;
  commitment: Hex;
  origin: Hex;
  value: string;
}

export interface ReplicaMachine {
  index: number;
  name: string;
  app: Hex;
  kind: string | null;
  skipped: string | null;
  /** What created it, and alone posts to it: its vault, which anyone posts through. */
  creator: Hex;
  domain: Hex;
  genesis: Hex;
  created: At;
  posted: number;
  unsettled: number;
  /** Where its last settlement took it, opened if this page can: what an execution reads with no pin. */
  /** Where the hub has settled it to: its configuration, and the inbox that configuration states. */
  settled: { configuration: Hex; position: number | null; inbox?: Hex; envelope?: Envelope | null };
  /** The state with every message run: its shape is the app's. Null for a machine not followed. */
  tip: Tip | null;
  alarm: string | null;
  /** The configurations pinned on the hub, each opened if this page can: what an execution reads. */
  pins: Pin[];
  /** Every exit the run has made, in the outbox's order. */
  exits: Exit[];
  /** The escrow's open entries at the tip; null for a machine not followed. */
  escrow?: EscrowEntry[] | null;
  /**
   * The machine as it would be with the entries the operator holds posted after its run, in one batch: its tip, and
   * the app's view of each entry, in the pool's order. Null with none pending. Never the chain's word.
   */
  pending?: { tip: Tip | null; entries: Record<string, unknown>[] | null } | null;
}

/** An entry the operator holds and no batch has carried yet, its bytes in hex, and its message word. */
export interface PooledEntry {
  machine: number;
  kind: number;
  pid: Hex;
  outputs: Hex;
  payload: Hex;
  word: Hex;
  /** Whether the operator has proven its message node: a post waits for every entry's. */
  proven?: boolean;
}

/** A configuration of the standard, opened: what `MachineVault.withdraw` is shown. */
export interface Envelope {
  app: Hex;
  inbox: Hex;
  /** Wei, as a decimal string. */
  held: string;
  outbox: Hex;
  exits: number;
  /** The escrow's word: `H(root, entries)`. */
  escrow: Hex;
  /** The posted part's word: the spent tags and the batch cursor. */
  posted: Hex;
}

export interface Pin {
  configuration: Hex;
  at: At;
  envelope: Envelope | null;
}

export interface Exit {
  index: number;
  /** The account it calls. */
  to: Hex;
  /** Wei, as a decimal string. */
  value: string;
  /** The data it calls with: `0x` for a payment. */
  data: Hex;
  /** The account inside the machine it is from: zero for the machine itself. */
  origin: Hex;
  /** The account that may give it up. */
  owner: Hex;
}

export interface Tip {
  configuration: Hex;
  inbox: Hex;
  /** The outbox's root at the tip. */
  outbox?: Hex;
  position: number;
}

export interface ReplicaState {
  limits: { bytes: number; budget: number; signature_bytes: number };
  machines: ReplicaMachine[];
  timeline: Entry[];
  settlements: Settlement[];
}

/** How far a machine's proving is, `proven` in the machine's own steps. */
export interface Prover {
  anchored: boolean;
  proven: number;
  /** The proofs that wait to settle, if it says. */
  held: number | null;
  leaves: number;
  cycles: number;
  seconds: number;
  broken: string | null;
}

/** What a settlement cost. */
export interface Stats {
  machines: number;
  messages: number;
  leaves: number;
  joins: number;
  root_cycles: number;
  root_bytes: number;
  prove_seconds: number;
  transactions: number;
  gas: number;
  land_seconds: number;
}

/** A settlement under way, or the last one there was. */
export interface Landing {
  /** planning and ready: a page's account is to send it, and the operator works out what. stopped: this page's, part way. */
  stage: 'leaves' | 'closing' | 'planning' | 'ready' | 'sending' | 'stopped' | 'done' | 'failed';
  note: string;
  sent: number;
  total: number | null;
  started: number;
  finished: number | null;
  error: string | null;
  resumed: boolean;
  leaves_proven: number;
  steps: { machine: number; target: number }[];
  stats: Stats;
}

export type Status = 'posted' | 'proving' | 'proven' | 'settling' | 'settled';

/** What an operator says of its gossip network: its peers, the messages it relayed and refused, the proofs it took from peers and gave them. */
export interface Network {
  peers: number;
  relayed: number;
  refused: number;
  fetched: number;
  served: number;
  /** Spans taken from peers: one node each, proving a stretch of a machine's run. */
  spans: number;
}

export interface Operator {
  now: number;
  alarm: string | null;
  chain: { hub: Hex; error: string | null };
  prover: { busy: string | null };
  landing: Landing | null;
  /** The machine of each entry in the operator's pool that no batch carried yet. */
  pool?: number[];
  /** Those entries whole, in the order a post carries them. */
  pending?: PooledEntry[];
  /** The gossip network the operator is on, or null for one on none. */
  network?: Network | null;
  hub: {
    machines: { index: number; kind?: string; prover: Prover | null }[];
    timeline: { machine: number; id: string; status: Status }[];
    landings: { moves: { machine: number; after: Hex }[]; stats: Stats }[];
  };
}

/** A log as eth_getLogs gives it. */
export interface Log {
  topics: Hex[];
  data: Hex;
  blockNumber: Hex;
  transactionHash: Hex;
  /** For a batch's `Marker`, the `appendEntry` calls of the machine's entries, which the log does not hold. */
  batchEntries?: Hex[];
}

