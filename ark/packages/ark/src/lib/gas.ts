import { ask } from './ask'
import { h, skeleton, tip } from './dom'
import type { Gas, GasChoice } from './types'

// The gas price of a send, in its Sign and Send view: the base fee and the priority fee, in gwei, each a field the
// holder may change. A field left alone follows the node's estimate, read again every few seconds, and the send uses
// it. A field changed is the holder's, kept for every send after on this chain, the estimate still shown under it; Use
// Estimate goes back to following the node in both.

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

/** How often the estimate is read again while the view is open: about a block. */
const EVERY = 4_000

export interface GasPart {
  /**
   * Where the section goes in a view: a fresh slot at each drawing, the holder's to fill (`data-own`). The section is
   * one, made once; it is put in whichever slot the view keeps, so that a redraw neither moves it nor takes its focus.
   */
  slot: () => HTMLElement
  /**
   * Once the price typed last is kept: a send waits for it, so that it goes at that price. Refused while a field is
   * not a number of gwei: the send does not go at a price other than the one shown.
   */
  saved: () => Promise<void>
}

type Part = 'base' | 'priority'

export function gasPart(): GasPart {
  let gas: Gas | null = null
  let saving: Promise<void> = Promise.resolve()
  /** The fields typed into since the price was last kept: the estimate no longer fills them. */
  const typing = new Set<Part>()

  const field = (part: Part, id: string, label: string) => {
    const input = h('input', { type: 'text', id, inputmode: 'decimal', autocomplete: 'off', spellcheck: 'false', 'aria-label': `${label} in gwei` }) as HTMLInputElement
    input.addEventListener('input', () => {
      typing.add(part)
      use.disabled = false
    })
    input.addEventListener('change', () => void typed())
    input.addEventListener('keydown', (e) => e.key === 'Enter' && (e.preventDefault(), input.blur()))
    return { input, part: h('label', { class: 'gas-field', for: id }, h('span', { class: 'gas-name' }, label), h('span', { class: 'gas-box' }, input, h('span', { class: 'gas-unit' }, 'gwei'))) }
  }
  const use = h('button', { type: 'button', class: 'link', id: 'gas-use-estimate', disabled: true, onclick: () => follow() }, 'Use Estimate')
  const base = field('base', 'gas-base', 'Base Fee')
  const priority = field('priority', 'gas-priority', 'Priority Fee')
  const fields = { base, priority }
  const estimate = h('span', { class: 'gas-estimate' }, skeleton('Estimate: 0.000000000 gwei base, 0.1 gwei priority'))
  const warning = h('p', { class: 'gas-warning', role: 'status' })
  const element = h(
    'div',
    { class: 'fact gas-fact' },
    h(
      'b',
      {},
      'Gas Price ',
      tip('What the transaction pays per gas, at most: the base fee and the priority fee together. A field you leave alone follows the node\'s estimate, and Ark adds room over the estimated base fee for it to rise before the transaction lands. A field you change is kept for every send after, on this chain, until you use the estimate again.'),
    ),
    h('div', { class: 'gas' }, h('div', { class: 'gas-fields' }, base.part, priority.part), h('div', { class: 'gas-foot' }, estimate, use), warning),
  )

  const draw = () => {
    if (!gas) return
    const chosen = gas.chosen ?? {}
    estimate.replaceChildren(`Estimate: ${gas.base === null ? 'no base fee' : `${gwei(gas.base)} gwei base`}, ${gwei(gas.priority)} gwei priority`)
    use.disabled = chosen.base === undefined && chosen.priority === undefined && typing.size === 0
    // Each field shows the holder's choice, or follows the estimate; one being typed in, or in use, is never changed.
    for (const part of ['base', 'priority'] as const) {
      const f = fields[part].input
      if (typing.has(part) || f.matches(':focus')) continue
      f.value = gwei(chosen[part] ?? (part === 'base' ? (gas.base ?? '0') : gas.priority))
      f.removeAttribute('aria-invalid')
    }
    const under = chosen.base !== undefined && gas.base !== null && BigInt(chosen.base) < BigInt(gas.base)
    warning.replaceChildren(under ? `⚠ The base fee is ${gwei(gas.base!)} gwei now, above yours: the transaction waits until it falls to it.` : '')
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
  const keep = (chosen: GasChoice | null) => {
    saving = saving.then(async () => {
      try {
        gas = await ask({ type: 'ark:gas-set', chosen })
      } catch {
        // Not kept: the send uses what was kept before.
      }
      draw()
    })
  }
  /** The fields as typed: each one changed is the holder's; one not a number of gwei is marked, and nothing kept. */
  const typed = (): boolean => {
    let ok = true
    const chosen: GasChoice = { ...(gas?.chosen ?? {}) }
    for (const part of typing) {
      const wei = weiOf(fields[part].input.value)
      fields[part].input.toggleAttribute('aria-invalid', wei === null)
      if (wei === null) ok = false
      else chosen[part] = wei
    }
    if (ok && typing.size) {
      typing.clear()
      if (gas) gas = { ...gas, chosen }
      keep(chosen)
    }
    return ok
  }
  const follow = () => {
    typing.clear()
    if (gas) gas = { ...gas, chosen: null }
    for (const f of [base.input, priority.input]) f.removeAttribute('aria-invalid')
    keep(null)
    draw()
  }

  void read()
  // Read again while the section is shown; once it has been shown and is gone, no more.
  let shown = false
  const timer = setInterval(() => {
    if (element.isConnected) {
      shown = true
      void read()
    } else if (shown) clearInterval(timer)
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
      // A field still being typed in is kept first: its change comes as it loses focus, which a press may not wait for.
      if (!typed()) throw new Error('A gas price is a number of gwei, to nine places at most.')
      await saving
    },
  }
}
