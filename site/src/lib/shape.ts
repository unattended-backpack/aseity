// The shape the page had when it was last drawn here: how many cards, rows and chips. A reload's skeleton takes it, so
// that the page, once read, fills the boxes it already stands in. Kept in this browser; a first visit takes DEFAULT.
// The page as it loads (index.astro) reads the same key, before anything is drawn.
import { telescope } from './ladder';
import type { Model } from './survey';

export const SHAPE = 'page-shape';

/** A machine's view, as it was drawn. */
export interface MachineShape {
  /** The app it runs: the name the replica gives it, or null for one the page does not run. */
  kind: string | null;
  /** Whether the page runs it (it has a tip): then its exits and facts are shown. */
  tip: boolean;
  chips: number;
  exits: number;
  rows: number;
  settlements: number;
  /** Whether its settlements' table shows what each cost (lib/columns.ts). */
  costs: boolean;
  /** Of a coins machine: who holds its coins. */
  holders: number;
}

export interface Shape {
  /** The directory's first page: a card a machine, each true if it is small (no glance). */
  cards: boolean[];
  /** Whether there are more machines than the first page shows. */
  more: boolean;
  /** The hub's tables. */
  rows: number;
  settlements: number;
  costs: boolean;
  /** The wallet's accounts with a coin key: a row each under Coin keys. */
  keys: number;
  machines: Record<string, MachineShape>;
}

/**
 * The most of each a skeleton has. Past these the page is long already, and what grows is below what is first seen; the
 * page as it loads holds a skeleton of each this long, cut to what was kept (index.astro), so they stay few.
 */
export const CAP = { cards: 12, rows: 12, settlements: 6, exits: 10, holders: 10, keys: 6, chips: 5 };
const cap = (n: number, most: number) => Math.max(0, Math.min(most, n));

export const DEFAULT: Shape = { cards: [false, false], more: false, rows: 3, settlements: 1, costs: false, keys: 1, machines: {} };
export const DEFAULT_MACHINE: MachineShape = { kind: 'brainfuck', tip: true, chips: 1, exits: 0, rows: 3, settlements: 1, costs: false, holders: 1 };

export function lastShape(): Shape {
  try {
    const kept = JSON.parse(localStorage.getItem(SHAPE) || 'null');
    if (kept && Array.isArray(kept.cards) && typeof kept.machines === 'object') return { ...DEFAULT, ...kept };
  } catch { /* none kept */ }
  return DEFAULT;
}

let written = '';
export function keepShape(shape: Shape) {
  const text = JSON.stringify(shape);
  if (text === written) return;
  written = text;
  try { localStorage.setItem(SHAPE, text); } catch { /* for this visit only */ }
}

export const machineShape = (shape: Shape, machine: number): MachineShape => shape.machines[machine] ?? DEFAULT_MACHINE;

/**
 * The shape of the page as `model` draws it: the directory's first page of `cards` (each true if small), and every
 * machine's view. `keys` is how many of the wallet's accounts hold a coin key.
 */
export function shapeOf(model: Model, cards: boolean[], more: boolean, keys: number): Shape {
  const machines: Record<string, MachineShape> = {};
  for (const m of model.machines) {
    const tip = (m.pending?.tip ?? m.tip) as { coins?: { owner: string }[] } | null;
    const settled = model.settlements.filter((g) => g.moves.some((v) => v.machine === m.index));
    machines[m.index] = {
      kind: m.kind ?? null,
      tip: !!m.tip,
      chips: cap(telescope(m.heads).length, CAP.chips),
      exits: cap(m.exits.length, CAP.exits),
      rows: cap(m.rows.length, CAP.rows),
      settlements: cap(settled.length, CAP.settlements),
      costs: settled.some((g) => g.stats),
      holders: cap(new Set((tip?.coins ?? []).map((c) => c.owner)).size, CAP.holders),
    };
  }
  return {
    cards: cards.slice(0, CAP.cards),
    more,
    rows: cap(model.rows.length, CAP.rows),
    settlements: cap(model.settlements.length, CAP.settlements),
    costs: model.settlements.some((g) => g.stats),
    keys: cap(keys, CAP.keys),
    machines,
  };
}
