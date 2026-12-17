import { h } from './dom'

// The Ethereum RPC URL and the operators' URLs, drawn the same wherever they are asked: a hub's request, the settings,
// and the home while no node is chosen. Each part is its description, then its label with its box or boxes, then
// what is suggested, to copy.

export const RPC_HINT = 'Provide an Ethereum node that you run and trust. Your security and privacy depend on it.'
export const OPERATOR_HINT = 'Operators form an offchain mempool of provers and relayers. Provide one you run and trust. Your privacy depends on it.'
const PLACEHOLDER = 'wss:// or https://'

const TRASH_SVG =
  '<svg aria-hidden="true" viewBox="0 0 20 20" fill="none"><path d="M3.5 5.5h13M8 5.5V3.5h4v2M5.5 5.5l.8 11h7.4l.8-11M8.5 8.5v5.5M11.5 8.5v5.5" stroke="currentColor" stroke-width="1.6"/></svg>'

const copyButton = (text: string): HTMLElement =>
  h('button', { type: 'button', class: 'link copy-url', onclick: (e) => (void navigator.clipboard.writeText(text), ((e.currentTarget as HTMLElement).textContent = 'Copied')) }, 'Copy')

/** URLs to copy into a box, under `lead` ("The page suggests:"); nothing when there are none. */
export const suggested = (urls: string[], lead: string): HTMLElement | false =>
  urls.length ? h('div', { class: 'suggested' }, h('p', { class: 'soft' }, lead), ...urls.map((u) => h('div', { 'data-key': u }, h('span', { class: 'mono' }, u), copyButton(u)))) : false

/** The Ethereum RPC URL's part: its description, its label and box, and what is suggested. */
export function rpcPart(options: { id: string; value?: string; suggestions: string[]; lead: string }): { parts: (HTMLElement | false)[]; input: HTMLInputElement } {
  const input = h('input', { type: 'text', id: options.id, value: options.value ?? '', placeholder: PLACEHOLDER, autocomplete: 'off', spellcheck: 'false' }) as HTMLInputElement
  return {
    input,
    parts: [h('p', { class: 'soft' }, RPC_HINT), h('label', { for: options.id }, 'Ethereum RPC URL'), input, suggested(options.suggestions, options.lead)],
  }
}

/**
 * The operators' part: its description, its label, a numbered box for each operator (one, empty, if none is given)
 * with its delete, "Add Another Operator", and what is suggested. `values` reads the boxes filled; `changed` runs as
 * any box is typed in, added or deleted.
 */
export function operatorPart(options: { urls?: string[]; suggestions: string[]; lead: string; changed?: () => void }): { parts: (HTMLElement | false)[]; values: () => string[] } {
  const changed = options.changed ?? (() => undefined)
  // The holder's own boxes: a view drawn again in place leaves them as typed, added and deleted (`patch`).
  const list = h('div', { class: 'operator-list', 'data-own': true })
  const renumber = () => list.querySelectorAll('.number').forEach((n, i) => (n.textContent = String(i + 1)))
  const addRow = (value = '', focus = true) => {
    const input = h('input', { type: 'text', class: 'operator', value, placeholder: PLACEHOLDER, autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Operator URL' })
    input.addEventListener('input', changed)
    const remove = h('button', { type: 'button', class: 'icon delete', title: 'Delete', 'aria-label': 'Delete this operator', onclick: () => (row.remove(), renumber(), changed()) })
    remove.innerHTML = TRASH_SVG
    const row = h('div', { class: 'operator-row numbered' }, h('span', { class: 'number', 'aria-hidden': 'true' }), input, remove)
    list.append(row)
    renumber()
    if (focus) input.focus()
  }
  const start = options.urls?.length ? options.urls : ['']
  for (const url of start) addRow(url, false)
  return {
    values: () => [...list.querySelectorAll('input.operator')].map((i) => (i as HTMLInputElement).value.trim()).filter(Boolean),
    parts: [
      h('p', { class: 'soft' }, OPERATOR_HINT),
      h('label', {}, 'Operator URLs'),
      list,
      h('div', { class: 'stack' }, h('button', { type: 'button', class: 'add-operator', onclick: () => (addRow(), changed()) }, 'Add Another Operator')),
      suggested(options.suggestions, options.lead),
    ],
  }
}
