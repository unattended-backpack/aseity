// The local chain the tests run against: `make up` starts it and deploys the
// contracts. Its development balances are set here, never sent.

export const local = process.env.ARK_LOCAL_RPC ?? 'http://127.0.0.1:18545'

export async function rpc(method: string, params: unknown[]): Promise<unknown> {
  const response = await fetch(local, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  })
  const answer = (await response.json()) as { result?: unknown; error?: { message: string } }
  if (answer.error) throw new Error(`${method}: ${answer.error.message}`)
  return answer.result
}

export const balance = async (address: string): Promise<bigint> =>
  BigInt((await rpc('eth_getBalance', [address, 'latest'])) as string)

export const setBalance = (address: string, wei: bigint): Promise<unknown> =>
  rpc('anvil_setBalance', [address, '0x' + wei.toString(16)])
