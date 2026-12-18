import { ask } from './ask'
import { h, skeleton, tip } from './dom'
import type { Gas, GasChoice } from './types'

// The gas price of a send, in its Sign and Send view: the base fee and the priority fee, in gwei, each a field the
// holder may change. Unchanged, they follow the node's estimate, read again every few seconds, and the send uses it.
// Changed, the holder's price is kept for every send after on this chain, the estimate still shown beside it, and Use
// Estimate goes back to following the node.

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
  /** The section: a fact of its own, its inside the part's to change (`data-own`), so that a redraw keeps it. */
  element: HTMLElement
  /** Answered once the price typed last is kept: a send waits for it, so that it goes at that price. */
  saved: () => Promise<void>
}

export function gasPart(): GasPart {
  let gas: Gas | null = null
  let saving: Promise<void> = Promise.resolve()
  /** Typed into since the price was last kept or followed: the estimate no longer fills it. */
  let typing = false

  const field = (id: string, label: string) => {
    const input = h('input', { type: 'text', id, inputmode: 'decimal', autocomplete: 'off', spellcheck: 'false', 'aria-label': `${label} in gwei` }) as HTMLInputElement
    return { input, part: h('label', { class: 'gas-field', for: id }, h('span', { class: 'gas-name' }, label), h('span', { class: 'gas-box' }, input, h('span', { class: 'gas-unit' }, 'gwei'))) }
  }
  const base = field('gas-base', 'Base Fee')
  const priority = field('gas-priority', 'Priority Fee')
  const estimate = h('span', { class: 'gas-estimate' }, skeleton('Estimate: 0.000000000 gwei base, 0.1 gwei priority'))
  const use = h('button', { type: 'button', class: 'link', id: 'gas-use-estimate', disabled: true, onclick: () => void follow() }, 'Use Estimate')
  const warning = h('p', { class: 'gas-warning', role: 'status' })
  const inside = h(
    'div',
    { class: 'gas', 'data-own': '', 'data-key': 'gas' },
    h('div', { class: 'gas-fields' }, base.part, priority.part),
    h('div', { class: 'gas-foot' }, estimate, use),
    warning,
  )
  const element = h(
    'div',
    { class: 'fact gas-fact' },
    h('b', {}, 'Gas Price ', tip('The most the transaction pays per gas toward the base fee, and the priority fee paid to the block\'s proposer on top of it. Following the estimate, Ark leaves room over the base fee for it to rise; your own price is kept for every send after, on this chain, until you use the estimate again.')),
    inside,
  )

  const draw = () => {
    if (!gas) return
    const chosen = gas.chosen
    estimate.replaceChildren(`Estimate: ${gas.base === null ? 'no base fee' : `${gwei(gas.base)} gwei base`}, ${gwei(gas.priority)} gwei priority`)
    use.disabled = chosen === null && !typing
    // The fields follow the estimate while the holder has not chosen, nor is typing; a field in use is never changed.
    if (!chosen && !typing) {
      for (const [f, v] of [[base, gas.base ?? '0'], [priority, gas.priority]] as const) {
        if (document.activeElement !== f.input || f.input.value === '') f.input.value = gwei(v)
      }
    } else if (chosen && !typing) {
      for (const [f, v] of [[base, chosen.base], [priority, chosen.priority]] as const) if (document.activeElement !== f.input) f.input.value = gwei(v)
    }
    const under = chosen && gas.base !== null && BigInt(chosen.base) < BigInt(gas.base)
    warning.replaceChildren(under ? `⚠ The base fee is ${gwei(gas.base!)} gwei now, above yours: the transaction waits until it falls to it.` : '')
  }
  const read = async () => {
    try {
      const fresh = await ask({ type: 'ark:gas' })
      // A price being kept is the one shown: the answer read before it was kept is not.
      if (!typing) gas = fresh
      else if (gas) gas = { ...fresh, chosen: gas.chosen }
      else gas = fresh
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
        // Not kept: the fields stay as typed, and the send uses what was kept before.
      }
      typing = false
      draw()
    })
  }
  const typed = () => {
    const b = weiOf(base.input.value)
    const p = weiOf(priority.input.value)
    base.input.toggleAttribute('aria-invalid', b === null)
    priority.input.toggleAttribute('aria-invalid', p === null)
    if (b === null || p === null) return
    keep({ base: b, priority: p })
  }
  const follow = () => {
    typing = false
    base.input.removeAttribute('aria-invalid')
    priority.input.removeAttribute('aria-invalid')
    if (gas) gas = { ...gas, chosen: null }
    keep(null)
  }
  for (const f of [base, priority]) {
    f.input.addEventListener('input', () => {
      typing = true
      use.disabled = false
    })
    f.input.addEventListener('change', typed)
    f.input.addEventListener('keydown', (e) => e.key === 'Enter' && (e.preventDefault(), f.input.blur()))
  }

  void read()
  // Read again while the section is shown; once it is gone, no more.
  let shown = false
  const timer = setInterval(() => {
    if (element.isConnected) {
      shown = true
      void read()
    } else if (shown) clearInterval(timer)
  }, EVERY)
  return {
    element,
    saved: async () => {
      // A field still being typed in is kept first: its change comes as it loses focus, which a press may not wait for.
      if (typing) typed()
      await saving
    },
  }
}
