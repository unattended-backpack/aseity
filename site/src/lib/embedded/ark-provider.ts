// What Ark's shielded wallet (ark/packages/ark/src/background/shielded.ts) asks of Ark's provider, for an embedded
// wallet: the holder's approval, in the page's dialog, and a send from the vault. The page's build resolves that
// module's `./provider` here (astro.config.mjs).
import type { Call, Line } from '../../../../ark/packages/ark/src/lib/types';
import * as vault from '../../../../ark/packages/ark/src/background/vault';
import { core } from '../../../../ark/packages/ark/src/lib/core';
import { confirm } from './confirm.svelte';
import { walletName } from './current';

export class RpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
  }
}

export const rejected = () => new RpcError(4001, 'The holder declined the request.');

/** The core's reading of calls the vault would send, for the dialog. */
export async function describe(calls: Call[]): Promise<Line[]> {
  const ark = await core();
  const { account, status } = await vault.state();
  return JSON.parse(ark.describeSend(account!, JSON.stringify(calls), status?.next ?? null)) as Line[];
}

/** Asks the holder, then sends `calls` from the vault in one transaction: its hash. */
export async function sendCalls(_origin: string, calls: Call[], lead: Line[] = [], title = 'Send from the vault'): Promise<string> {
  if (calls.length === 0 || calls.length > 16) throw new RpcError(-32602, 'one to sixteen calls at a time');
  const lines = [...lead, ...(await describe(calls))];
  if (!(await confirm.ask({ title, wallet: walletName(), lines, button: 'Sign and send' }))) throw rejected();
  const sent = await vault.send(calls, location.origin);
  if (!sent.hash) throw new RpcError(-32603, sent.notice ?? 'Nothing was sent.');
  return sent.hash;
}

/** Asks the holder to approve what the wallet will do with its shielded notes: nothing goes to the chain. */
export async function approveShielded(_origin: string, title: string, lines: Line[]): Promise<void> {
  if (!(await confirm.ask({ title, wallet: walletName(), lines, button: 'Prove and hand over' }))) throw rejected();
}
