// A table of messages: which rows are open, and how many of the newest are listed.
import { tick } from 'svelte';
import { SvelteSet } from 'svelte/reactivity';
import { kept } from './kept';
import type { Entry } from './types';

export const rowId = (e: { machine: number; index: number; entry?: number; pooled?: boolean }) =>
  'message-' + e.machine + '-' + (e.pooled ? 'pooled-' : '') + e.index + (e.entry === undefined ? '' : '-' + e.entry);

export class Rows {
  open = new SvelteSet<string>();
  most = $state(50);

  toggle(id: string) {
    if (!this.open.delete(id)) this.open.add(id);
  }

  /** Open a message where it stands in `list`, and bring it into view. */
  async reveal(list: (Entry & { pooled?: boolean })[], index: number) {
    const at = list.findIndex((e) => e.index === index && !e.pooled);
    if (at < 0) return;
    this.open.add(rowId(list[at]));
    if (list.length - at > this.most) this.most = Infinity;
    await tick();
    document.getElementById(rowId(list[at]))?.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }
}
/** The table of a view, by the view's name. */
export const rowsOf = (view: string) => kept(view + ' rows', () => new Rows());
