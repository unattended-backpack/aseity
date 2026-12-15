// The embedded wallet as an EIP-1193 provider: Ark's own provider (ark/packages/ark/src/background/provider.ts),
// run in this page, answers the page as Ark in the browser answers it: eth_sendTransaction, EIP-5792 calls (one
// transaction, in sequence, or packed under `ark.pack`), and the pcs_shielded methods. Each request to the holder is
// shown in the wallet drawer, in Ark's own words. Reads go to the page's node.
import * as provider from '../../../../ark/packages/ark/src/background/provider';
import { hub } from '../hub.svelte';
import { reads } from '../reads.svelte';
import { wallets } from './wallets.svelte';

const list = (params: unknown): unknown[] => (Array.isArray(params) ? params : []);

/** Reads passed to the page's node as they are. */
const READS = new Set([
  'eth_blockNumber', 'eth_call', 'eth_estimateGas', 'eth_feeHistory', 'eth_gasPrice', 'eth_getBalance', 'eth_getBlockByHash',
  'eth_getBlockByNumber', 'eth_getCode', 'eth_getLogs', 'eth_getStorageAt', 'eth_getTransactionByHash', 'eth_getTransactionCount',
  'eth_getTransactionReceipt', 'eth_maxPriorityFeePerGas', 'net_version', 'debug_traceTransaction',
]);

class RpcError extends Error {
  constructor(readonly code: number, message: string) {
    super(message);
  }
}

/** A read, passed to the page's node as it is. */
async function passthrough(method: string, params: unknown[]): Promise<unknown> {
  const url = reads.url;
  if (!url) throw new RpcError(-32603, 'no node is chosen in the wallet for this chain');
  const response = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const answer = (await response.json()) as { result?: unknown; error?: { code?: number; message?: string } };
  if (answer.error) throw new RpcError(answer.error.code ?? -32603, answer.error.message ?? 'the node refused');
  return answer.result ?? null;
}

/** The provider of the embedded wallet: the account in use. */
export const embedded = {
  async request({ method, params }: { method: string; params?: unknown[] }): Promise<unknown> {
    if (READS.has(method)) return passthrough(method, list(params));
    try {
      return await provider.request(location.origin, method, params ?? []);
    } finally {
      void wallets.look();
    }
  },
};
