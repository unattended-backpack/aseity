// A small way to build the pages' markup, with text always set as text: nothing
// a node or a web page supplies is ever parsed as HTML.

type Child = Node | string | false | null | undefined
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

/** A fact: its name small and soft, its value below. */
export const fact = (name: string, ...value: Child[]): HTMLElement =>
  h('p', { class: 'fact' }, h('b', {}, name), h('span', {}, ...value))

/** An address shortened for a line, whole in its title. */
export const short = (address: string): string => `${address.slice(0, 8)}…${address.slice(-6)}`
