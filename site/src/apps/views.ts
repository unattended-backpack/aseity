// How each app's machines are shown, under the names the replica gives the apps (as in index.ts).
import type { Component } from 'svelte';
import type { Machine, Message, Model } from '../lib/survey';
import BrainfuckOpened from './brainfuck/Opened.svelte';
import BrainfuckView from './brainfuck/View.svelte';
import CoinsOpened from './coins/Opened.svelte';
import CoinsView from './coins/View.svelte';
import OtherOpened from './other/Opened.svelte';
import OtherView from './other/View.svelte';
import ShieldedOpened from './shielded/Opened.svelte';
import ShieldedView from './shielded/View.svelte';

export interface Views {
  /** A machine's own sections, above its messages. */
  View: Component<{ model: Model; machine: Machine }>;
  /** A message of its, opened. */
  Opened: Component<{ message: Message<any> }>;
}

const VIEWS: Record<string, Views> = {
  brainfuck: { View: BrainfuckView, Opened: BrainfuckOpened },
  coins: { View: CoinsView, Opened: CoinsOpened },
  shielded: { View: ShieldedView, Opened: ShieldedOpened },
};
const other: Views = { View: OtherView, Opened: OtherOpened };
export const viewsOf = (kind: string | null): Views => (kind && VIEWS[kind]) || other;
