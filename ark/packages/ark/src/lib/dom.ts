// A small way to build the pages' markup, with text always set as text: nothing
// a node or a web page supplies is ever parsed as HTML.

export type Child = Node | string | false | null | undefined
type Props = Record<string, string | boolean | ((event: Event) => void) | undefined>

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Props = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag)
  for (const [name, value] of Object.entries(props)) {
    if (value === undefined || value === false) continue
    if (typeof value === 'function') element.addEventListener(name.replace(/^on/, ''), value)
    else if (value === true) element.setAttribute(name, '')
    else if (name === 'class') element.className = value
    else element.setAttribute(name, value)
  }
  for (const child of children) if (child !== false && child !== null && child !== undefined) element.append(child)
  return element
}

/**
 * An address on one line, however narrow: as much of it as fits, its last six characters always shown, the rest cut
 * in the middle with an ellipsis. All of it is still there, to select and copy, and in its title.
 */
export const addr = (address: string): HTMLElement =>
  h('span', { class: 'addr mono', title: address }, h('span', { class: 'head' }, address.slice(0, -6)), h('span', { class: 'tail' }, address.slice(-6)))

/**
 * A line of the clear-signing view: a warning marked, each address in it on one line however narrow (`addr`), and what
 * is in backticks set as code.
 */
export function said(l: { text: string; warning: boolean }): HTMLElement {
  const parts: Child[] = []
  let at = 0
  for (const m of l.text.matchAll(/`([^`]+)`|0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/g)) {
    parts.push(l.text.slice(at, m.index))
    const inner = m[1] ?? m[0]
    parts.push(/^0x[0-9a-fA-F]{40}$/.test(inner) ? addr(inner) : h('code', {}, inner))
    at = m.index! + m[0].length
  }
  parts.push(l.text.slice(at))
  return h('p', { class: l.warning ? 'line warning' : 'line' }, l.warning ? '⚠ ' : '', ...parts)
}

/** A fact: its name small and soft, its value below. */
export const fact = (name: Child, ...value: Child[]): HTMLElement =>
  h('p', { class: 'fact' }, h('b', {}, name), h('span', {}, ...value))

/** An address shortened for a line, whole in its title. */
export const short = (address: string): string => `${address.slice(0, 8)}…${address.slice(-6)}`

/**
 * A skeleton: `sample` laid out in its own box, as the content to come will be (the same face, size and line), with
 * the text hidden and a band sweeping across it. Vigil's; drawn by `.skeleton` in ark.css.
 */
export const skeleton = (sample: string, kind?: 'block' | 'hex'): HTMLElement =>
  h('span', { class: kind ? `skeleton ${kind}` : 'skeleton', 'aria-hidden': 'true' }, sample)

/**
 * A note shown while hovered, or once pressed until pressed again: a small "i" of its own, or around `host` (a
 * disabled button, which then says why it is off), red for `bad`. The box floats over what is below: it moves nothing.
 */
export function tip(text: string, kind?: 'bad', host?: HTMLElement): HTMLElement {
  const anchor = host ?? h('button', { type: 'button', class: 'tip-i', 'aria-label': text }, 'i')
  const wrap = h('span', { class: host ? 'tip host' : 'tip' }, anchor, h('span', { class: kind ? `tip-box ${kind}` : 'tip-box', role: 'tooltip' }, text))
  const box = wrap.lastElementChild as HTMLElement
  // Placed as it is shown: as wide as fits, its left edge moved in so that it stays inside the view's box (the
  // window's, or the drawer's), and above its "i" where there is no room below. It never widens what scrolls.
  const place = () => {
    const view = (wrap.closest('main') ?? document.documentElement).getBoundingClientRect()
    const bounds = { left: Math.max(view.left, 0), right: Math.min(view.right, document.documentElement.clientWidth), top: Math.max(view.top, 0), bottom: Math.min(view.bottom, innerHeight), width: 0 }
    bounds.width = bounds.right - bounds.left
    box.style.maxWidth = `${Math.max(120, Math.min(260, bounds.width - 16))}px`
    box.style.left = '0px'
    box.style.top = ''
    box.style.bottom = ''
    box.style.display = 'block'
    const at = wrap.getBoundingClientRect()
    const left = Math.max(bounds.left + 8, Math.min(at.left, bounds.right - 8 - box.offsetWidth))
    box.style.left = `${left - at.left}px`
    const room = at.bottom + 4 + box.offsetHeight <= bounds.bottom || at.top - 4 - box.offsetHeight < bounds.top
    if (!room) {
      box.style.top = 'auto'
      box.style.bottom = 'calc(100% + 4px)'
    }
    box.style.display = ''
  }
  wrap.addEventListener('mouseenter', place)
  wrap.addEventListener('click', (event) => {
    event.stopPropagation()
    place()
    wrap.classList.toggle('open')
  })
  wrap.addEventListener('mouseleave', () => wrap.classList.remove('open'))
  return wrap
}

/** `value` shown by `show` once known; until then a skeleton of `sample`. */
export const known = <T>(value: T | undefined, show: (value: T) => Child, sample: string): Child =>
  value === undefined ? skeleton(sample) : show(value)

/** Whether `old` can be changed into `next` in place: the same kind of node, tag, id and key (`data-key`). */
function same(old: Node, next: Node): boolean {
  if (old.nodeType !== next.nodeType) return false
  if (!(old instanceof Element) || !(next instanceof Element)) return true
  return old.tagName === next.tagName && old.id === next.id && old.getAttribute('data-key') === next.getAttribute('data-key')
}

/**
 * Makes `into`'s children what `children` are, changing in place only what differs: a skeleton filled, a word
 * changed, a part added. What stays is not drawn again: a field keeps what was typed in it (its `value` attribute
 * follows the state; what the holder typed wins) and its focus, a copy keeps its mark. An element listed `data-own`
 * is the holder's to change (the operators' boxes) and keeps its children unless `all`. An element's listeners stay
 * those it was made with: whatever they act on is keyed (`data-key`), so that an element is reused only for the same
 * thing.
 */
export function patch(into: Element, children: Node[], all = false): void {
  const olds = [...into.childNodes]
  children.forEach((next, i) => {
    const old = olds[i]
    if (!old) into.append(next)
    else if (same(old, next)) patchNode(old, next, all)
    else into.replaceChild(next, old)
  })
  for (const old of olds.slice(children.length)) old.remove()
}

function patchNode(old: Node, next: Node, all: boolean): void {
  if (!(old instanceof Element) || !(next instanceof Element)) {
    if (old.nodeValue !== next.nodeValue) old.nodeValue = next.nodeValue
    return
  }
  // A fitted element keeps the size it was fitted to (`fit`): its style is its own.
  for (const { name } of [...old.attributes]) if (!next.hasAttribute(name) && name !== 'data-copied' && !((name === 'style' || name === 'data-fit-wrap') && old.hasAttribute('data-fit'))) old.removeAttribute(name)
  for (const { name, value } of [...next.attributes]) if (old.getAttribute(name) !== value) old.setAttribute(name, value)
  if (old.hasAttribute('data-own') && !all) return
  patch(old, [...next.childNodes], all)
}

/**
 * Fits `element`'s text to at most `lines` lines of its width, its font made smaller as it must be (down to `least`
 * pixels; past that it wraps), and fitted again whenever its width changes. Its line height is set in `em` in the
 * stylesheet, so that it shrinks with the font.
 */
export function fit<E extends HTMLElement>(element: E, lines: number, least = 8): E {
  element.dataset.fit = String(lines)
  element.dataset.fitLeast = String(least)
  fitting.observe(element)
  return element
}

const fitting = new ResizeObserver((entries) => {
  for (const { target } of entries) {
    const element = target as HTMLElement
    if (!element.isConnected) {
      fitting.unobserve(element)
      continue
    }
    fitNow(element)
  }
})

function fitNow(element: HTMLElement): void {
  const lines = Number(element.dataset.fit)
  const least = Number(element.dataset.fitLeast)
  element.style.fontSize = ''
  delete element.dataset.fitWrap
  let size = parseFloat(getComputedStyle(element).fontSize)
  const over = () => {
    const style = getComputedStyle(element)
    const line = parseFloat(style.lineHeight) || size * 1.4
    return lines === 1 ? element.scrollWidth > element.clientWidth + 0.5 : element.clientHeight - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom) > line * lines + 1
  }
  while (over() && size > least) {
    size = Math.max(least, size - 0.5)
    element.style.fontSize = `${size}px`
  }
  // One line even at the least size is too narrow: it wraps, whole, rather than lose any of itself.
  if (lines === 1 && over()) element.dataset.fitWrap = ''
}
