import { ask } from './ask'
import { fact, h, skeleton } from './dom'
import type { Call, Gas, GasChoice, Price } from './types'
import { ether } from './units'

// The gas of a send, in its Sign and Send view: the base gas and the priority gas, in gwei; the gas limit; and the
// total they make, in Ether. Each box left alone follows the node's estimate, read again every few seconds, and the send
// goes at what the boxes show. A price typed is the holder's, kept for every send after on this chain; a limit typed is
// this send's own. Use Gas Estimate puts the node's estimate back in every box. A box takes nothing that is not a
// number; Total Cost is shown in a box of its own, to read, not to type in. The section begins with the send's Value,
// Use Gas Estimate on its line.
//
// The base gas is what the send pays at most toward the base fee: the next block's base fee with room for it to rise,
// an eighth once the vault exists (its sends pay their whole price), twice before (its first send creates it, and pays
// at most that). The total is the limit at the whole price: the most the send can cost.

const GWEI = 1_000_000_000n

/** Wei as gwei, to nine places at most, no trailing zeros. */
export function gwei(wei: string | bigint): string {
  const v = BigInt(wei)
  const fraction = (v % GWEI).toString().padStart(9, '0').replace(/0+$/, '')
  return `${v / GWEI}${fraction ? '.' + fraction : ''}`
}

/** Gwei as typed, as wei; null if it is not a number of gwei. */
export function weiOf(typed: string): string | null {
  const m = /^\s*(\d{1,12})(?:\.(\d{0,9}))?\s*$/.exec(typed)
  if (!m) return null
  return (BigInt(m[1]!) * GWEI + BigInt((m[2] ?? '').padEnd(9, '0') || '0')).toString()
}

/** A gas limit as typed: a whole number of gas, above none; null if it is not one. */
export function gasOf(typed: string): string | null {
  const m = /^\s*(\d{1,10})\s*$/.exec(typed)
  return m && BigInt(m[1]!) > 0n ? BigInt(m[1]!).toString() : null
}

/** The base fee as a send pays it at most, following the estimate: with room for it to rise. */
const risen = (base: bigint, created: boolean | null): bigint => (created === false ? 2n * base : (base * 9n) / 8n)

/** How often the estimate is read again while the view is open: about a block. The limit, every third time. */
const EVERY = 4_000

export interface GasPart {
  /**
   * Where the section goes in a view: a fresh slot at each drawing, the holder's to fill (`data-own`). The section is
   * one, made once; it is put in whichever slot the view keeps, so that a redraw neither moves it nor takes its focus.
   */
  slot: () => HTMLElement
  /**
   * The price the send goes at, as the boxes show it, once the fees typed last are kept. None while the node's
   * estimate is not read yet: the send then goes at the node's, as the core reads it.
   */
  saved: () => Promise<Price | undefined>
}

type Part = 'base' | 'priority' | 'limit'

/**
 * `calls`: the send's calls, for the node to estimate their gas. `sequence`: one
 * transaction after another, each with its own gas, estimated as it is sent: no one limit to show.
 */
export function gasPart(options: { calls: Call[]; sequence?: boolean }): GasPart {
  let gas: Gas | null = null
  /** The node's estimate of the send's gas, with the room the send leaves; or why it could not say. */
  let estimate: { limit: string } | { error: string } | null = null
  /** The holder's own limit, for this send only. */
  let limit: string | null = null
  let saving: Promise<void> = Promise.resolve()
  /** The boxes typed into since they were last kept: the estimate no longer fills them. */
  const typing = new Set<Part>()

  /** What each box was last given or typed that could become a number: what it is put back to if anything else is. */
  const last = new Map<HTMLInputElement, string>()
  const put = (input: HTMLInputElement, value: string) => {
    input.value = value
    last.set(input, value)
  }
  const field = (part: Part, id: string, label: string, unit: string, mode: string) => {
    const input = h('input', { type: 'text', id, inputmode: mode, autocomplete: 'off', spellcheck: 'false', 'aria-label': `${label} in ${unit}` }) as HTMLInputElement
    // Only what can become a number takes: gwei to nine places, whole gas. Anything else typed or pasted is not let in,
    // the box as it was and the caret where it was.
    const can = part === 'limit' ? /^\d{0,10}$/ : /^\d{0,12}(\.\d{0,9})?$/
    input.addEventListener('input', () => {
      if (!can.test(input.value)) {
        const before = last.get(input) ?? ''
        const caret = Math.max(0, (input.selectionStart ?? before.length) - (input.value.length - before.length))
        input.value = before
        input.setSelectionRange(caret, caret)
        return
      }
      last.set(input, input.value)
      typing.add(part)
      total()
    })
    input.addEventListener('change', () => void typed())
    input.addEventListener('keydown', (e) => e.key === 'Enter' && (e.preventDefault(), input.blur()))
    return { input, part: h('label', { class: 'gas-field', for: id }, h('span', { class: 'gas-name' }, label), h('span', { class: 'gas-box' }, input, h('span', { class: 'gas-unit' }, unit))) }
  }
  const use = h('button', { type: 'button', class: 'link gas-use', id: 'gas-use-estimate', onclick: () => follow() }, 'Use Gas Estimate')
  const base = field('base', 'gas-base', 'Base Gas', 'gwei', 'decimal')
  const priority = field('priority', 'gas-priority', 'Priority Gas', 'gwei', 'decimal')
  const gasLimit = options.sequence ? null : field('limit', 'gas-limit', 'Gas Limit', 'gas', 'numeric')
  const fields = { base, priority, ...(gasLimit ? { limit: gasLimit } : {}) } as Record<Part, ReturnType<typeof field>>
  const cost = h('span', { class: 'gas-total', id: 'gas-total', 'aria-label': 'Total Cost in Ether' }, skeleton('0.000000000'))
  const warning = h('p', { class: 'gas-warning', role: 'status' })
  // Each call's Ether, on the line Use Gas Estimate shares, over Priority Gas.
  const many = options.calls.length > 1
  const value = fact('Value', ...options.calls.map((c, k) => h('span', { class: 'call-value' }, `${many ? `${k + 1}. ` : ''}${ether(c.value || '0', 18)} Ether`)))
  const element = h(
    'div',
    { class: 'gas' },
    h('div', { class: 'gas-head' }, value, h('div', { class: 'gas-use-cell' }, use)),
    h(
      'div',
      { class: 'gas-fields' },
      base.part,
      priority.part,
      ...(gasLimit
        ? [gasLimit.part, h('div', { class: 'gas-field' }, h('span', { class: 'gas-name' }, 'Total Cost'), h('span', { class: 'gas-box gas-shown' }, cost, h('span', { class: 'gas-unit' }, 'Ether')))]
        : [h('p', { class: 'gas-each' }, 'Gas Limit and Total Cost: each transaction\'s own, estimated as it is sent.')]),
    ),
    warning,
  )

  /** What each box follows, left alone: the node's estimate, as the send would pay it. */
  const following = (part: Part): string | null => {
    if (part === 'limit') return estimate && 'limit' in estimate ? estimate.limit : null
    if (!gas) return null
    if (part === 'base') return gas.base === null ? '0' : risen(BigInt(gas.base), gas.created).toString()
    return gas.priority
  }
  /** What each box stands for now: the holder's own, else the estimate. */
  const shown = (part: Part): string | null => (part === 'limit' ? limit : gas?.chosen?.[part]) ?? following(part)
  /** A box's number as typed; none while it is empty, or half typed (a point, a limit of no gas). */
  const typedIn = (part: Part): string | null => (part === 'limit' ? gasOf : weiOf)(fields[part].input.value)
  /** What each box reads now: as typed, once it is a number, else what it stands for. */
  const reading = (part: Part): string | null => (typing.has(part) ? typedIn(part) : null) ?? shown(part)

  /** The total, from the boxes as they read now; a skeleton until there is a price and a limit. */
  const total = () => {
    if (!gasLimit || !gas) return
    const [b, p, l] = [reading('base'), reading('priority'), reading('limit')]
    if (b === null || p === null) return
    // No limit, the node could not estimate one: the box is empty, and the warning under it says why.
    if (l === null) return void (estimate && 'error' in estimate ? cost.replaceChildren() : undefined)
    cost.replaceChildren(ether(BigInt(l) * (BigInt(b) + BigInt(p)), 9))
  }

  const draw = () => {
    if (!gas) return
    const chosen = gas.chosen ?? {}
    // Each box shows the holder's own, or follows the estimate; one being typed in, or in use, is never changed.
    for (const part of Object.keys(fields) as Part[]) {
      const f = fields[part].input
      if (typing.has(part) || f.matches(':focus')) continue
      const value = shown(part)
      if (value === null) continue
      put(f, part === 'limit' ? value : gwei(value))
    }
    total()
    const warnings: string[] = []
    if (chosen.base !== undefined && gas.base !== null && BigInt(chosen.base) < BigInt(gas.base)) {
      warnings.push(`⚠ The base fee is ${gwei(gas.base)} gwei now, above yours: the transaction waits until it falls to it.`)
    }
    if (estimate && 'error' in estimate) warnings.push(`⚠ No estimate of this send's gas: ${estimate.error}`)
    else if (limit !== null && estimate && BigInt(limit) < BigInt(estimate.limit)) {
      warnings.push(`⚠ The node estimates ${estimate.limit} gas for this send. Below what it needs, the send is refused, and nothing is sent.`)
    }
    warning.replaceChildren(warnings.join(' '))
  }
  const read = async () => {
    try {
      const fresh = await ask({ type: 'ark:gas' })
      // The choice as last kept here stands over one read before it was kept.
      gas = gas ? { ...fresh, chosen: gas.chosen } : fresh
      draw()
    } catch {
      // The node did not answer: the last estimate stands, and the next read tries again.
    }
  }
  let estimating = false
  const readLimit = async () => {
    if (!gasLimit || estimating) return
    estimating = true
    try {
      estimate = { limit: await ask({ type: 'ark:gas-limit', calls: options.calls }) }
    } catch (error) {
      estimate = { error: error instanceof Error ? error.message : String(error) }
    } finally {
      estimating = false
    }
    draw()
  }
  const keep = (chosen: GasChoice | null) => {
    saving = saving.then(async () => {
      try {
        gas = await ask({ type: 'ark:gas-set', chosen })
      } catch {
        // Not kept: the send still goes at the price shown.
      }
      draw()
    })
  }
  /** The boxes as typed: each that is a number is the holder's; one left empty or half typed goes back to what it was. */
  const typed = (): void => {
    if (!typing.size) return
    const chosen: GasChoice = { ...(gas?.chosen ?? {}) }
    let fees = false
    for (const part of typing) {
      const value = typedIn(part)
      if (value === null) continue
      if (part === 'limit') limit = value
      else {
        chosen[part] = value
        fees = true
      }
    }
    typing.clear()
    if (fees) {
      if (gas) gas = { ...gas, chosen }
      keep(chosen)
    }
    draw()
  }
  const follow = () => {
    typing.clear()
    limit = null
    if (gas?.chosen) {
      gas = { ...gas, chosen: null }
      keep(null)
    }
    draw()
    void read()
    void readLimit()
  }

  void read()
  void readLimit()
  // Read again while the section is shown; once it has been shown and is gone, no more.
  let seen = false
  let tick = 0
  const timer = setInterval(() => {
    if (element.isConnected) {
      seen = true
      void read()
      if (++tick % 3 === 0) void readLimit()
    } else if (seen) clearInterval(timer)
  }, EVERY)

  /** The slot the view kept, last: the section's home until a new view keeps another. */
  let home: HTMLElement | null = null
  return {
    slot: () => {
      const fresh = h('div', { class: 'gas-slot', 'data-own': '', 'data-key': 'gas' })
      // Once the view is drawn: the fresh slot if it was put in, else the one it kept, which may have been emptied.
      queueMicrotask(() => {
        if (fresh.isConnected) home = fresh
        if (home && element.parentNode !== home) home.replaceChildren(element)
      })
      return fresh
    },
    saved: async () => {
      // A box still being typed in is kept first: its change comes as it loses focus, which a press may not wait for.
      typed()
      await saving
      const [b, p, l] = [shown('base'), shown('priority'), gasLimit ? shown('limit') : null]
      if (b === null || p === null) return undefined
      return { base: b, priority: p, ...(l !== null ? { limit: l } : {}) }
    },
  }
}
