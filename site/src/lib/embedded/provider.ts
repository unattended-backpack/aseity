// The embedded wallet in use, as an EIP-1193 provider: it answers the page as Ark does (eth_sendTransaction,
// EIP-5792 calls, sent in sequence on one approval, and the pcs_shielded methods), so the page's posting, settling
// and shielded wallet are the same for either. What it sends, Ark's own vault sends, after the page's dialog.
import * as batch from '../../../../ark/packages/ark/src/background/batch';
import * as shielded from '../../../../ark/packages/ark/src/background/shielded';
import * as vault from '../../../../ark/packages/ark/src/background/vault';
import { core } from '../../../../ark/packages/ark/src/lib/core';
import type { Call, Line } from '../../../../ark/packages/ark/src/lib/types';
import { hub } from '../hub.svelte';
import { reads } from '../reads.svelte';
import { describe, rejected, RpcError, sendCalls } from './ark-provider';
import { confirm } from './confirm.svelte';
import { walletName } from './current';
import { inUse, isOpen } from './extension';
import { wallets } from './wallets.svelte';

const isAddress = (v: unknown): v is string => typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v);
const isHex = (v: unknown): v is string => typeof v === 'string' && /^0x([0-9a-fA-F]{2})*$/.test(v);
const list = (params: unknown): unknown[] => (Array.isArray(params) ? params : []);

function quantity(value: unknown): bigint {
  if (value === undefined || value === null) return 0n;
  if (typeof value !== 'string' || !/^0x[0-9a-fA-F]+$/.test(value)) throw new RpcError(-32602, 'value is a hex quantity');
  return BigInt(value);
}

function call(raw: unknown, account: string): Call {
  if (typeof raw !== 'object' || raw === null) throw new RpcError(-32602, 'a call is not an object');
  const c = raw as Record<string, unknown>;
  if (c.from !== undefined && (!isAddress(c.from) || c.from.toLowerCase() !== account.toLowerCase())) throw new RpcError(4100, 'the wallet signs only for its own vault');
  if (!isAddress(c.to)) throw new RpcError(-32602, 'a call is to an address');
  const data = c.data ?? c.input ?? '0x';
  if (!isHex(data)) throw new RpcError(-32602, 'the data is not hex');
  return { to: c.to, value: quantity(c.value).toString(), data: data.toLowerCase() };
}

/** Reads passed to the page's node as they are. */
const READS = new Set([
  'eth_blockNumber', 'eth_call', 'eth_estimateGas', 'eth_feeHistory', 'eth_gasPrice', 'eth_getBalance', 'eth_getBlockByHash',
  'eth_getBlockByNumber', 'eth_getCode', 'eth_getLogs', 'eth_getStorageAt', 'eth_getTransactionByHash', 'eth_getTransactionCount',
  'eth_getTransactionReceipt', 'eth_maxPriorityFeePerGas', 'net_version', 'debug_traceTransaction',
]);

/** A read, passed to the page's node as it is. */
async function passthrough(method: string, params: unknown[]): Promise<unknown> {
  const url = reads.url || hub.cfg?.rpc;
  if (!url) throw new RpcError(-32603, 'the page has no node');
  const response = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const answer = (await response.json()) as { result?: unknown; error?: { code?: number; message?: string } };
  if (answer.error) throw new RpcError(answer.error.code ?? -32603, answer.error.message ?? 'the node refused');
  return answer.result ?? null;
}

/** Asks once for calls sent one after another, each in its own transaction once the one before it lands. */
async function approveSequence(calls: Call[]): Promise<void> {
  const ark = await core();
  const lines: Line[] = [
    { text: `${calls.length} transactions, sent one after another: each once the one before it has landed.`, warning: false },
    { text: 'The wallet stops at the first that fails, and sends none after it.', warning: false },
    { text: `Each funds the relay chain's next address with ${Number(ark.relayFund()) / 1e18} ETH, or all the vault has left if less, and pays its own gas.`, warning: false },
  ];
  for (const [k, c] of calls.entries()) for (const line of await describe([c])) lines.push({ ...line, text: `${k + 1}. ${line.text}` });
  if (!(await confirm.ask({ title: `Send ${calls.length} transactions`, wallet: walletName(), lines, button: 'Sign and send all' }))) throw rejected();
}

const id32 = () => '0x' + [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, '0')).join('');

async function handle(method: string, params: unknown): Promise<unknown> {
  const chainHex = '0x' + (hub.cfg?.chain ?? 0).toString(16);
  switch (method) {
    case 'eth_chainId':
      return chainHex;
    case 'wallet_switchEthereumChain': {
      const [asked] = list(params) as [{ chainId?: string }];
      if (asked?.chainId?.toLowerCase() !== chainHex) throw new RpcError(4902, 'an embedded wallet is on the page\'s chain only');
      return null;
    }
    case 'wallet_addEthereumChain':
      return null;
  }
  const id = inUse();
  if (!id || !isOpen(id)) {
    if (method === 'eth_accounts') return [];
    throw new RpcError(4100, (walletName() || 'the embedded wallet') + ' is locked: unlock it in Embedded wallets');
  }
  const account = wallets.of(id)!.account;
  switch (method) {
    case 'eth_accounts':
    case 'eth_requestAccounts':
      return [account];
    case 'eth_sendTransaction':
      return sendCalls(location.origin, [call(list(params)[0], account)], [], 'Send a transaction');
    case 'wallet_getCapabilities':
      return { [chainHex]: { atomic: { status: 'supported' } } };
    case 'wallet_sendCalls': {
      const request = list(params)[0] as { calls?: unknown[]; atomicRequired?: boolean; version?: string } | undefined;
      if (!request || !Array.isArray(request.calls)) throw new RpcError(-32602, 'wallet_sendCalls takes { calls }');
      const calls = request.calls.map((c) => call(c, account));
      const callsId = id32();
      const chainId = hub.cfg!.chain;
      if (request.atomicRequired === false && calls.length > 1) {
        if (calls.length > 64) throw new RpcError(-32602, 'at most 64 calls one after another');
        await approveSequence(calls);
        await vault.settings();
        await batch.start(callsId, chainId, location.origin, calls);
        sessionStorage.setItem('embedded-calls:' + callsId, JSON.stringify({ wallet: id, batch: true }));
      } else {
        const hash = await sendCalls(location.origin, calls, [], 'Send ' + calls.length + ' calls in one transaction');
        sessionStorage.setItem('embedded-calls:' + callsId, JSON.stringify({ wallet: id, hash, chainId }));
      }
      return String(request.version ?? '2.0.0').startsWith('1.') ? callsId : { id: callsId };
    }
    case 'wallet_getCallsStatus': {
      const callsId = list(params)[0];
      const kept = JSON.parse(sessionStorage.getItem('embedded-calls:' + String(callsId)) || 'null') as { wallet: string; batch?: true; hash?: string; chainId?: number } | null;
      if (!kept || kept.wallet !== id) throw new RpcError(5730, 'no such calls');
      if (kept.batch) {
        const b = await batch.read(String(callsId));
        if (!b) throw new RpcError(5730, 'no such calls');
        return batch.status(String(callsId), b);
      }
      await vault.refresh();
      return vault.callsStatus(String(callsId), kept.chainId!, kept.hash!);
    }
  }
  if (method.startsWith('pcs_shielded')) return shielded.handle(location.origin, method, list(params)[0]);
  throw new RpcError(4200, 'an embedded wallet does not offer ' + method);
}

/** The provider of the embedded wallet in use. */
export const embedded = {
  async request({ method, params }: { method: string; params?: unknown[] }): Promise<unknown> {
    // A read of the chain touches no wallet's storage, and waits on nothing.
    if (READS.has(method)) return passthrough(method, list(params));
    const id = inUse();
    if (!id) throw new RpcError(4100, 'no embedded wallet is chosen');
    return wallets.on(id, () => handle(method, params));
  },
};
