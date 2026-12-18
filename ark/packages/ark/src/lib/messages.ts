// What the extension's own pages ask the background, and what it answers. Only
// the background holds the unlocked keys, the relay chain and the core's wallet;
// every page asks it. A page's request from the web never arrives here: the
// provider's requests have their own path (provider.ts), and the background
// answers these only from the extension's own pages.

import type { Call, Gas, GasChoice, Line, Price, Seeded, Settings, State } from './types'
import type { Opened } from './keystore'

/** A page's request, waiting for the holder in Ark's approval window. */
/** The title of a page's plain send: its view shows none, its calls saying what it does. */
export const SENDING = 'A page asks the vault to send'

export interface Approval {
  id: string
  origin: string
  kind: 'connect' | 'send' | 'sign' | 'switch' | 'shielded' | 'hub' | 'unlock'
  title: string
  lines: Line[]
  detail?: string
  /** For `send`: each call's data, in hex, as it is sent. */
  data?: string[]
  /** For `send`: each call, whole: what it calls, the Ether it carries, its data. */
  calls?: Call[]
  /** For `send`: one transaction after another (a sequence), each with its own gas, estimated as it is sent. */
  sequence?: boolean
  needsVault?: boolean
  /**
   * For `hub`: what a page suggests for its hub, for the holder to choose from. `node`: null while Ark has a node for
   * the hub's chain; else the node the page suggests, or '' for none, and the holder gives one. `chosen`: the
   * operators the holder chose for it before, already listed.
   */
  hub?: { chainId: number; hub: string; node: string | null; operators: string[]; chosen: string[] }
}

/** What the holder chose, answering a `hub` request: a node for the chain, and the operators listed. */
export interface Choice {
  node?: string
  operators?: string[]
}

/**
 * A request of the extension's own pages. `quick`: a request that answers with the state answers without asking the
 * node (`State.reading`), and the page asks `ark:state` for the rest; Ark's views ask so, to draw the next view at once.
 */
export type Request = Requests & { quick?: boolean }

type Requests =
  | { type: 'ark:status' }
  | { type: 'ark:state' }
  /** A new vault, or one imported from a backup, opened in the page. */
  | { type: 'ark:create'; opened: Opened; imported?: boolean }
  | { type: 'ark:ping' }
  | { type: 'ark:unlock'; opened: Omit<Opened, 'sealed'> }
  /** Ark with no account unlocked by its seed's keystore: the key its password derives, and the header. */
  | { type: 'ark:unlock-seed'; key: string; header: string }
  | { type: 'ark:lock' }
  | { type: 'ark:refresh' }
  | { type: 'ark:preview'; calls: Call[] }
  | { type: 'ark:send'; calls: Call[]; price?: Price }
  | { type: 'ark:fees'; hash: string }
  | { type: 'ark:resign'; hash: string; fee: string }
  /** The gas price as the node estimates it now, and the holder's choice; and that choice set, or (null) dropped. */
  | { type: 'ark:gas' }
  /** The gas a send of these calls would use, as the node estimates it before the vault's key signs. */
  | { type: 'ark:gas-limit'; calls: Call[] }
  | { type: 'ark:gas-set'; chosen: GasChoice | null }
  | { type: 'ark:rotate-preview' }
  | { type: 'ark:rotate'; price?: Price }
  /** A node to use: checked, and its chain, the one it answers, is the one in use; empty forgets it. */
  | { type: 'ark:node'; url: string }
  | { type: 'ark:export' }
  /** The backup `sealed` was saved by the holder: no warning until the keystore changes. */
  | { type: 'ark:backed-up'; sealed: string }
  | { type: 'ark:approval'; id: string; approve: boolean; choice?: Choice; price?: Price }
  | { type: 'ark:pending-approval'; id: string }
  | { type: 'ark:revoke'; origin: string }
  | { type: 'ark:revoke-all' }
  /** The website open in a window's active tab, if any; and to connect it, as the holder was shown it. */
  | { type: 'ark:page'; windowId: number }
  | { type: 'ark:connect'; origin: string; windowId: number }
  /** Ark's accounts: use another, make one (it gets the onboarding), rename one, forget one. */
  | { type: 'ark:account-switch'; id: string }
  | { type: 'ark:account-add' }
  | { type: 'ark:account-new' }
  | { type: 'ark:restore'; seeded: Seeded; key: string; header: string }
  | { type: 'ark:account-rename'; id: string; name: string }
  | { type: 'ark:account-remove'; id: string }
  /** The sealed keystore of the account in use: what a view opens with the password typed in it. */
  | { type: 'ark:sealed' }
  /** A new vault for the account in use, sealed under Ark's password (Ark unlocked): no password asked. */
  | { type: 'ark:vault-new' }
  /** The account in use's keystore, sealed under a password of its own, opened with it: sealed again under Ark's. */
  | { type: 'ark:account-adopt'; opened: Omit<Opened, 'sealed'> }
  /** Remove an operator of a hub's: with none left, its page asks for one. Or add one; `site`, whose hub it is. */
  | { type: 'ark:operator-remove'; key: string; url: string }
  | { type: 'ark:operator-add'; key: string; url: string; site?: string }

/** The core's own check, for the popup's first view and the tests. */
export interface CoreStatus {
  ready: boolean
  signMs?: number
  error?: string
}

/** Every answer: the value, or why there is none. */
export type Answer<T> = { ok: true; value: T } | { ok: false; error: string }

export interface Preview {
  lines: Line[]
  /** For a rotation: the call that makes it, as it would be sent. */
  calls?: Call[]
}

export interface Fees {
  /** The least fee per gas that replaces it, and what it pays now, in wei. */
  least: string
  paid: string
}

export interface Backup {
  sealed: string
  account: string
}

export type Answers = {
  'ark:status': CoreStatus
  'ark:state': State
  'ark:create': State
  'ark:ping': true
  'ark:unlock': State
  'ark:unlock-seed': State
  'ark:lock': State
  'ark:refresh': State
  'ark:preview': Preview
  'ark:send': State
  'ark:fees': Fees
  'ark:resign': State
  'ark:gas': Gas
  'ark:gas-limit': string
  'ark:gas-set': Gas
  'ark:rotate-preview': Preview
  'ark:rotate': State
  'ark:node': State
  'ark:export': Backup
  'ark:backed-up': State
  'ark:approval': State
  'ark:pending-approval': Approval
  'ark:revoke': State
  'ark:revoke-all': State
  'ark:page': string | null
  'ark:connect': State
  'ark:account-switch': State
  'ark:account-add': State
  'ark:account-new': State
  'ark:restore': State
  'ark:account-rename': State
  'ark:account-remove': State
  'ark:sealed': { sealed: string; seeded?: boolean }
  'ark:operator-remove': State
  'ark:operator-add': State
  'ark:vault-new': State
  'ark:account-adopt': State
}
