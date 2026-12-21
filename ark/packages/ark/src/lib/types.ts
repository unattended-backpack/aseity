// The shapes the background keeps and the pages show. Amounts of wei are
// decimal strings, as the core gives them: a JavaScript number cannot hold one.

/** The node and chain the vault is used on, and the operators chosen. */
export interface Settings {
  /**
   * The chain in use: the one its node answered when it was given, and pinned to it. 0 (`NO_CHAIN`) while no node is
   * given: with none, there is no chain. Never 0 with an `rpcUrl`, never another with none.
   */
  chainId: number
  /** The node the holder gave, which may hold a key: empty until one is given. */
  rpcUrl: string
  /** The node given for each chain, by the chain id it answered when given: switching back finds it. */
  nodes?: Record<string, string>
  /**
   * The operators the holder chose for each hub, by `<chain id>:<hub>`: the services a page hands its payments to
   * and reads its machines from, outside the protocol. A hub with none is not listed: its page asks for one.
   */
  operators?: Record<string, string[]>
  /** The site that asked for each of those hubs' operators, last: what they are listed under. */
  hubSites?: Record<string, string>
  /**
   * The gas price the holder chose for each chain, by chain id, in wei per gas: the base fee, the priority fee, or
   * both. What is not chosen follows the node's estimate.
   */
  gas?: Record<string, GasChoice>
}

/** A gas price the holder chose, in wei per gas: either part, or both; the other follows the node. */
export interface GasChoice {
  base?: string
  priority?: string
}

/** The gas price as the node estimates it now, in wei per gas, and the holder's choice for the chain, if any. */
export interface Gas {
  /** The next block's base fee; null if the node does not say (a chain without EIP-1559). */
  base: string | null
  /** The priority fee the node suggests, or Ark's own where it suggests none. */
  priority: string
  chosen: GasChoice | null
  /**
   * Whether the vault exists: its first send creates it, through the EntryPoint, and may pay up to twice the base fee
   * for it to rise; once it exists, a send pays an eighth over it. Null where Ark has no vault, or the node did not say.
   */
  created: boolean | null
}

/**
 * The price one send goes at, as its Sign and Send view showed it, in wei per gas: the most it pays toward the base
 * fee, the priority fee, and the most gas it may use (none: the node's estimate, as for each of a sequence's sends).
 */
export interface Price {
  base: string
  priority: string
  limit?: string
}

/** What the password seals: every key the vault has had, and the relay chain's seed. */
export interface Secrets {
  /** 2: keys of leanSPHINCS at 160 bits. A keystore of version 1 (143 bits) is refused (`lib/keystore.ts`). */
  version: 2
  /** The vault's address, fixed by its first key. */
  account: string
  /** The leanSPHINCS secrets, oldest first: on each chain the vault answers to one of them. */
  keys: string[]
  relaySeed: string
}

/**
 * A backup: Ark's seed, which gives every account (lib/derive.ts), and the accounts made from it, each with the keys
 * it had (its first, and one for each rotation). Sealed under Ark's password, as a keystore is.
 */
export interface Seeded {
  version: 3
  seed: string
  accounts: { index: number; keys: number }[]
}

/** One call of the vault. */
export interface Call {
  to: string
  value: string
  data: string
}

/** A line of the clear-signing view. */
export interface Line {
  text: string
  warning: boolean
}

/** A transaction's plan, as the core gave it: kept whole, and given back whole to sign it again. */
export type Plan = Record<string, unknown> & { kind: string }

export type EntryStatus = 'pending' | 'landed' | 'reverted' | 'replaced'

/** One transaction of the history. */
export interface Entry {
  hash: string
  kind: string
  from: string
  nonce: number
  /** When it was sent, in Unix seconds. */
  sent: number
  /** The fee per gas it pays at most, in wei. */
  fee: string
  plan: Plan
  calls: Call[]
  lines: Line[]
  status: EntryStatus
  /** The transaction this one replaced, signed again at a higher fee. */
  replaces?: string
  gasUsed?: number
  /** The page that asked for it, if one did. */
  origin?: string
  /** The Ether the transaction itself carried, in wei: for a relay address's own (a move on), all it held. */
  value?: string
  /** What it pays per gas over the base fee at most, in wei, where the core says (an EntryPoint transaction's). */
  tip?: string
  /** The price its Sign and Send view showed, approved: the base gas and the priority gas, in wei. */
  price?: { base: string; priority: string }
}

/** The vault and its relay chain, as the core read them. */
export interface Status {
  chainId: number
  account: string
  balance: string
  deployed: boolean
  keyWords: [string, string] | null
  headIndex: number
  head: string
  headBalance: string
  next: string
  priorBalance: string
}

/** Everything a page shows. */
export interface State {
  stage: 'new' | 'locked' | 'unlocked'
  settings: Settings
  account?: string
  /** The vault's balance, read even while locked. */
  balance?: string
  status?: Status
  /** Which of the keystore's keys signs for the vault on this chain, oldest first from 0. */
  liveKey?: number
  keyCount?: number
  history: Entry[]
  fund: string
  /** Why the node could not be read, if it could not. */
  error?: string
  /** Whether the backup was exported since the keystore last changed. */
  backedUp: boolean
  /** Something the holder should know of what was just done. */
  notice?: string
  /** The pages the holder connected. */
  sites?: string[]
  /** Ark's accounts, each a vault of its own; the one in use is `current`. */
  accounts?: { id: string; name: string; account?: string; current: boolean; open: boolean; ownPassword: boolean }[]
  /** Whether Ark is unlocked: its one password's key is held, and every account sealed under it is open. */
  opened?: boolean
  /**
   * Ark is locked: it has a vault and its password's key is not held. Its pages are then told nothing of its accounts
   * (not their names, their addresses, their balances or their history) and offer only the way back in.
   */
  locked?: boolean
  /**
   * Read without the node (`ark:state` with `quick`): what the node tells (`status`, `balance`, `liveKey`, `error`) is
   * still coming, and the pages draw it as skeletons until a full read fills them in.
   */
  reading?: boolean
  /** What the last full read on this chain found, for drawing the most likely shape while the node is read again. */
  shape?: Shape
}

/** The parts of the views that come and go with what the node tells, as last read for this account on this chain. */
export interface Shape {
  deployed: boolean
  /** The relay chain's head and the address before it hold nothing: the holder is asked to fund the head. */
  headEmpty: boolean
}
