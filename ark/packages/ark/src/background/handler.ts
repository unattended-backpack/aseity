// What Ark's own pages ask, answered: the same wherever Ark runs, in the extension's background or in a page that
// runs Ark itself (an embedded wallet). The views ask through `lib/ask.ts`; here is what they are told.

import { core } from '../lib/core'
import type { Answer, CoreStatus, Request } from '../lib/messages'
import type { State } from '../lib/types'
import * as accounts from './accounts'
import * as batch from './batch'
import * as provider from './provider'
import { inUse, readLocal, readLocalOf } from './storage'
import * as vault from './vault'

/** After a vault is unlocked: what it was sending in sequence goes on. */
async function resumed<T>(state: T): Promise<T> {
  void batch.resume()
  return state
}

/** After the account in use changed: the pages connected are told its vault, and what it sends in sequence goes on. */
async function switched() {
  const state = await vault.state({ node: false })
  await provider.accountsChanged(state.account && state.stage === 'unlocked' ? state.account : null)
  void batch.resume()
  return state
}

/** Signs a fixed message under a fixed secret, to show the core works and how fast. */
async function coreStatus(): Promise<CoreStatus> {
  try {
    const ark = await core()
    const secret = new Uint8Array(32).fill(5)
    const message = new Uint8Array(40).fill(7)
    const start = performance.now()
    const signature = ark.sign(secret, message)
    const signMs = Math.round(performance.now() - start)
    if (!ark.verify(ark.publicKey(secret), message, signature)) {
      return { ready: false, error: 'a signature of the core does not verify' }
    }
    return { ready: true, signMs }
  } catch (error) {
    return { ready: false, error: String(error) }
  }
}

/** Answers a request of the extension's own pages. */
async function handle(request: Request): Promise<unknown> {
  switch (request.type) {
    case 'ark:status':
      return coreStatus()
    case 'ark:state':
      return vault.state({ node: !request.quick })
    case 'ark:create':
      return vault.create(request.opened, request.imported === true)
    case 'ark:ping':
      return true
    case 'ark:unlock':
      return vault.unlock(request.opened).then(resumed)
    case 'ark:lock':
      return vault.lock()
    case 'ark:refresh':
      return vault.refresh()
    case 'ark:preview':
      return { lines: await vault.preview(request.calls) }
    case 'ark:send': {
      const sent = await vault.send(request.calls, undefined, request.price)
      return { ...sent.state, ...(sent.notice ? { notice: sent.notice } : {}) }
    }
    case 'ark:fees':
      return vault.fees(request.hash)
    case 'ark:resign':
      return vault.resign(request.hash, request.fee)
    case 'ark:gas':
      return vault.gas()
    case 'ark:gas-limit':
      return vault.gasLimit(request.calls)
    case 'ark:gas-set':
      return vault.setGas(request.chosen)
    case 'ark:rotate-preview':
      return vault.rotatePreview()
    case 'ark:rotate':
      return vault.rotate(request.price)
    case 'ark:node':
      return vault.useNode(request.url)
    case 'ark:export':
      return vault.exportBackup()
    case 'ark:backed-up':
      return vault.backedUp(request.sealed)
    case 'ark:approval':
      // Answered once what it chose is kept (a hub's node and operators): the state told after is the one it made.
      await provider.decide(request.id, request.approve, request.choice, request.price)
      return vault.state({ node: false })
    case 'ark:pending-approval': {
      const approval = provider.approvalById(request.id)
      if (!approval) throw new Error('That request was answered, or its page closed.')
      return approval
    }
    case 'ark:revoke':
      await provider.revoke(request.origin)
      return vault.state({ node: false })
    case 'ark:revoke-all':
      await provider.revokeAll()
      return vault.state({ node: false })
    case 'ark:page':
      return provider.pageIn(request.windowId)
    case 'ark:connect':
      await provider.connectPage(request.origin, request.windowId)
      return vault.state({ node: false })
    case 'ark:account-switch':
      await accounts.switchTo(request.id, provider.pendingApprovals().length > 0)
      return switched()
    case 'ark:account-add':
      await accounts.add(provider.pendingApprovals().length > 0)
      return switched()
    case 'ark:account-new':
      // The seed's next account, made at once and put in use.
      const before = await inUse()
      await accounts.add(provider.pendingApprovals().length > 0)
      try {
        await vault.createHere()
      } catch (error) {
        // None made: the account added for it goes again, and the one in use before is in use again.
        await accounts.switchTo(before, false)
        await accounts.remove((await accounts.list()).at(-1)!.id, false)
        await switched()
        throw error
      }
      return switched()
    case 'ark:restore':
      await vault.restore(request.seeded, request.key, request.header)
      return switched()
    case 'ark:account-rename':
      await accounts.rename(request.id, request.name)
      return vault.state({ node: false })
    case 'ark:sealed': {
      // The account in use's keystore; for one with none yet, another's sealed under Ark's password, to unlock Ark.
      const kept = await readLocal<{ sealed: string }>('vault')
      if (kept) return { sealed: kept.sealed }
      for (const a of await accounts.list()) {
        const other = await readLocalOf<{ sealed: string }>(a.id, 'vault')
        if (other) return { sealed: other.sealed }
      }
      // No account at all (the last deleted): Ark's seed, sealed under the same password.
      const seed = await readLocal<string>('seed')
      if (seed) return { sealed: seed, seeded: true }
      throw new Error('There is no vault here yet.')
    }
    case 'ark:unlock-seed':
      return vault.unlockSeed(request.key, request.header).then(resumed)
    case 'ark:vault-new':
      return vault.createHere()
    case 'ark:account-adopt':
      return vault.adopt(request.opened)
    case 'ark:operator-add':
      return vault.addOperator(request.key, request.url, request.site)
    case 'ark:operator-remove':
      return vault.removeOperator(request.key, request.url)
    case 'ark:account-remove':
      await accounts.remove(request.id, provider.pendingApprovals().length > 0)
      return switched()
    default:
      throw new Error('an unknown request')
  }
}

/**
 * What Ark's pages are told of its state: while Ark is locked, nothing of its accounts, only what unlocking needs
 * (the background keeps the whole of it for its own work).
 */
function veiled(value: unknown): unknown {
  const s = value as State | null
  if (!s || typeof s !== 'object' || !('stage' in s) || !s.locked) return value
  return { stage: s.stage, settings: s.settings, fund: s.fund, history: [], backedUp: false, opened: false, locked: true, ...(s.error ? { error: s.error } : {}), ...(s.notice ? { notice: s.notice } : {}) }
}

/**
 * A state answered without the node (`reading`), made whole for a request that did not ask `quick`: the node read
 * after what was done, as every request but Ark's own views' expects. What the request noted is kept.
 */
async function whole(value: unknown, request: Request): Promise<unknown> {
  const s = value as State | null
  if (request.quick || !s || typeof s !== 'object' || !('stage' in s) || !s.reading) return value
  return { ...(await vault.state()), ...(s.notice ? { notice: s.notice } : {}) }
}

export async function answer(request: Request): Promise<Answer<unknown>> {
  try {
    return { ok: true, value: veiled(await whole(await handle(request), request)) }
  } catch (error) {
    return { ok: false, error: vault.message(error) }
  }
}

