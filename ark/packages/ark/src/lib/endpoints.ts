import { h } from './dom'

// The Ethereum RPC URL and the operators' URLs, drawn the same wherever they are asked: a hub's request, the settings,
// and the home while no node is chosen. Each part is its description, then its label with its box, then
// what is suggested, to copy.

export const RPC_HINT = 'Provide an Ethereum node that you run and trust. Your security and privacy depend on it.'
export const OPERATOR_HINT = 'Operators form an offchain mempool of provers and relayers. Provide one you run and trust. Your privacy depends on it.'
const PLACEHOLDER = 'wss:// or https://'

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

/** An operator saved or added: its URL, and its Remove. */
const operatorRow = (url: string, remove: (event: Event) => void): HTMLElement =>
  h('p', { class: 'site', 'data-key': url }, h('span', {}, url), h('button', { type: 'button', class: 'link', 'aria-label': `Remove ${url}`, onclick: remove }, 'Remove'))

/** The operators given, one under another; a line of the same height while there are none. */
export const operatorRows = (urls: string[], remove: (url: string, event: Event) => void): HTMLElement[] =>
  urls.length ? urls.map((url) => operatorRow(url, (event) => remove(url, event))) : [h('p', { class: 'site soft', 'data-key': 'none' }, 'No operators.')]

/** The box an operator is added from. */
export const operatorBox = (): HTMLInputElement =>
  h('input', { type: 'text', class: 'operator', placeholder: PLACEHOLDER, autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Add an Operator' })

/**
 * The operators' part of a hub's request: its description, the operators given, the box to add another from, and what
 * is suggested. Nothing is kept until the request is answered: `values` reads the list, and what is typed and not yet
 * added; `changed` runs as either changes.
 */
export function operatorPart(options: { urls: string[]; suggestions: string[]; lead: string; changed: () => void }): { parts: (HTMLElement | false)[]; values: () => string[] } {
  let urls = [...options.urls]
  const input = operatorBox()
  const add = h('button', { type: 'button', class: 'add-operator', disabled: true, onclick: () => take() }, 'Add')
  const rows = h('div', { class: 'operator-list' })
  const typed = () => input.value.trim()
  const draw = () => {
    rows.replaceChildren(...operatorRows(urls, (url) => ((urls = urls.filter((u) => u !== url)), draw())))
    add.disabled = !typed()
    options.changed()
  }
  const take = () => {
    if (typed() && !urls.includes(typed())) urls.push(typed())
    input.value = ''
    draw()
    input.focus()
  }
  input.addEventListener('input', () => {
    add.disabled = !typed()
    options.changed()
  })
  input.addEventListener('keydown', (event) => event.key === 'Enter' && take())
  rows.replaceChildren(...operatorRows(urls, (url) => ((urls = urls.filter((u) => u !== url)), draw())))
  return {
    values: () => [...new Set([...urls, typed()])].filter(Boolean),
    parts: [
      h('p', { class: 'soft' }, OPERATOR_HINT),
      // The holder's own: a view drawn again in place leaves it as it is (`patch`).
      h('div', { 'data-own': true }, rows, h('label', {}, 'Add an Operator'), input, h('div', { class: 'stack' }, add)),
      suggested(options.suggestions, options.lead),
    ],
  }
}
