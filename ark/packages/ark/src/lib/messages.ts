// What the extension's own pages ask the background, and what it answers. Only
// the background holds the unlocked keys, the relay chain and the core's wallet;
// every page asks it. A page's request from the web never arrives here: the
// provider's requests have their own path (provider.ts), and the background
// answers these only from the extension's own pages.

import type { Call, Line, Settings, State } from './types'
import type { Opened } from './keystore'

/** A page's request, waiting for the holder in Ark's approval window. */
export interface Approval {
  id: string
  origin: string
  kind: 'connect' | 'send' | 'sign' | 'switch' | 'shielded'
  title: string
  lines: Line[]
  detail?: string
  needsVault?: boolean
}

export type Request =
  | { type: 'ark:status' }
  | { type: 'ark:state' }
  /** A new vault, or one imported from a backup, opened in the page. */
  | { type: 'ark:create'; opened: Opened; imported?: boolean }
  | { type: 'ark:ping' }
  | { type: 'ark:unlock'; opened: Omit<Opened, 'sealed'> }
  | { type: 'ark:lock' }
  | { type: 'ark:refresh' }
  | { type: 'ark:preview'; calls: Call[] }
  | { type: 'ark:send'; calls: Call[] }
  | { type: 'ark:fees'; hash: string }
  | { type: 'ark:resign'; hash: string; fee: string }
  | { type: 'ark:rotate-preview' }
  | { type: 'ark:rotate' }
  | { type: 'ark:settings'; settings: Omit<Settings, 'rpcUrl'> & { rpcUrl?: string } }
  | { type: 'ark:node'; url: string }
  | { type: 'ark:export' }
  | { type: 'ark:approval'; id: string; approve: boolean }
  | { type: 'ark:pending-approval'; id: string }
  | { type: 'ark:revoke'; origin: string }
  /** Ark's accounts: use another, make one (it gets the onboarding), rename one, forget one. */
  | { type: 'ark:account-switch'; id: string }
  | { type: 'ark:account-add' }
  | { type: 'ark:account-rename'; id: string; name: string }
  | { type: 'ark:account-remove'; id: string }
  /** The sealed keystore of the account in use: what a view opens with the password typed in it. */
  | { type: 'ark:sealed' }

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
  'ark:lock': State
  'ark:refresh': State
  'ark:preview': Preview
  'ark:send': State
  'ark:fees': Fees
  'ark:resign': State
  'ark:rotate-preview': Preview
  'ark:rotate': State
  'ark:settings': State
  'ark:node': State
  'ark:export': Backup
  'ark:approval': null
  'ark:pending-approval': Approval
  'ark:revoke': State
  'ark:account-switch': State
  'ark:account-add': State
  'ark:account-rename': State
  'ark:account-remove': State
  'ark:sealed': { sealed: string }
}
