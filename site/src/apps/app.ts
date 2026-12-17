// What an app is to the page. Each has a folder here: app.ts says what its machines and messages are, in words, and
// its Svelte files show them (listed in views.ts).
import type { Entry } from '../lib/types';

/**
 * A batch's marker that stands for none of its entries: a batch rejected, whose entries did nothing. A marker otherwise
 * is a row for each of its entries (`rowsOf`), which says what that entry asked for.
 */
export const wholeBatch = (e: Entry & { entry?: number }) => e.source === 'marker' && e.entry === undefined;
export const REJECTED = 'a batch the judge rejected: its entries did nothing';

/** Who a key belongs to: the name of a wallet kept in this browser, or the key, shortened. */
export type Who = (key: string) => string;

/** A column of a table of messages. `status` and `machine` are the table's own to fill. */
export interface Column<E extends Entry = any> {
  head: string;
  kind?: 'num' | 'clip' | 'line' | 'nowrap' | 'status' | 'machine';
  text?: (e: E, who: Who) => string;
  /** What stands in for no text. */
  none?: string;
  /** How many characters wide the column is (lib/columns.ts); none, and it shares what the others leave. */
  chars?: number;
}

export interface App<E extends Entry = any> {
  /** What it is called, and one line on what it does. */
  name: string;
  about: string;
  /** A place in a machine's run, in words. */
  unit(n: number): string;
  /** Where in its machine's run a message ends. */
  end(e: E): number;
  /** A message, and what came of it, a line each. */
  asks(e: E, who: Who): string;
  did(e: E): string;
  /** Its table of messages. */
  columns: Column<E>[];
}
