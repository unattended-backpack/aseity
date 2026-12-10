// The apps the page knows, under the names the replica gives them. A new app is a folder beside these, a line here,
// and a line in views.ts.
import type { App } from './app';
import { brainfuck } from './brainfuck/app.ts';
import { coins } from './coins/app.ts';
import { other } from './other/app.ts';
import { shielded } from './shielded/app.ts';

export const APPS: Record<string, App> = { brainfuck, coins, shielded };
export const appOf = (kind: string | null): App => (kind && APPS[kind]) || other;
