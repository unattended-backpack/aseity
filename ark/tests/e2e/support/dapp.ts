import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'

// A test page, served from 127.0.0.1, that uses Ark as any application would:
// it finds Ark by EIP-6963 and asks it through EIP-1193. It reports each step
// to this server, and its results when it is done.

export interface Dapp {
  url: string
  done: Promise<Record<string, unknown>>
  steps: string[]
  close(): Promise<void>
}

const page = (scenario: object) => `<!doctype html>
<html><head><meta charset="utf-8"><title>A test page</title></head><body>
<p id="status">starting</p>
<script type="module">
const scenario = ${JSON.stringify(scenario)}
const report = (path, body) => fetch(path, { method: 'POST', body: JSON.stringify(body) })
const step = (name) => { document.getElementById('status').textContent = name; return report('/step', { name }) }
const found = new Promise((resolve) => {
  window.addEventListener('eip6963:announceProvider', (e) => { if (e.detail.info.rdns === 'box.sigil.ark') resolve(e.detail) })
  window.dispatchEvent(new Event('eip6963:requestProvider'))
})
const results = {}
const attempt = async (promise) => { try { return { result: await promise } } catch (e) { return { code: e.code, message: e.message } } }
try {
  const { info, provider } = await found
  results.name = info.name
  const ask = (method, params = []) => provider.request({ method, params })
  const wait = async (fn) => { for (let i = 0; i < 120; i++) { const v = await fn(); if (v) return v; await new Promise((r) => setTimeout(r, 500)) } throw new Error('timed out') }
  await step('before connecting')
  results.accountsBefore = await ask('eth_accounts')
  results.signBefore = await attempt(ask('personal_sign', ['0x00', scenario.to]))
  await step('connect')
  const [account] = await ask('eth_requestAccounts')
  results.account = account
  results.chainId = await ask('eth_chainId')
  await step('send')
  const hash = await ask('eth_sendTransaction', [{ from: account, to: scenario.to, value: '0x38d7ea4c68000' }])
  results.receipt = await wait(() => ask('eth_getTransactionReceipt', [hash]))
  await step('batch')
  const { id } = await ask('wallet_sendCalls', [{ version: '2.0.0', chainId: results.chainId, from: account, atomicRequired: true,
    calls: [{ to: scenario.to, value: '0x38d7ea4c68000' }, { to: scenario.other, value: '0x71afd498d0000' }] }])
  results.calls = await wait(async () => { const s = await ask('wallet_getCallsStatus', [id]); return s.status >= 200 ? s : null })
  await step('sequence')
  // Calls that need not land as one: each its own transaction, in order, on one approval.
  const sequence = await ask('wallet_sendCalls', [{ version: '2.0.0', chainId: results.chainId, from: account, atomicRequired: false,
    calls: [{ to: scenario.to, value: '0x38d7ea4c68000' }, { to: scenario.other, value: '0x38d7ea4c68000' }, { to: scenario.to, value: '0x38d7ea4c68000' }] }])
  results.sequence = await wait(async () => { const s = await ask('wallet_getCallsStatus', [sequence.id]); return s.status >= 200 ? s : null })
  await step('sequence that fails')
  // The second asks for more than the vault holds: Ark stops there, and never sends the third.
  const failing = await ask('wallet_sendCalls', [{ version: '2.0.0', chainId: results.chainId, from: account, atomicRequired: false,
    calls: [{ to: scenario.to, value: '0x38d7ea4c68000' }, { to: scenario.other, value: '0x56bc75e2d63100000' }, { to: scenario.other, value: '0x11c37937e08000' }] }])
  results.failing = await wait(async () => { const s = await ask('wallet_getCallsStatus', [failing.id]); return s.status >= 200 ? s : null })
  await step('sign')
  results.personal = await ask('personal_sign', ['0x' + [...new TextEncoder().encode('hello ark')].map((b) => b.toString(16).padStart(2, '0')).join(''), account])
  results.typed = await ask('eth_signTypedData_v4', [account, JSON.stringify(scenario.typed)])
  await step('decline')
  results.declined = await attempt(ask('eth_sendTransaction', [{ from: account, to: scenario.to, value: '0x6fde2b4eb000' }]))
} catch (e) {
  results.error = String(e && e.stack || e)
}
await report('/done', results)
document.getElementById('status').textContent = 'done'
</script></body></html>`

export async function serveDapp(scenario: object): Promise<Dapp> {
  let finish: (value: Record<string, unknown>) => void = () => undefined
  const done = new Promise<Record<string, unknown>>((resolve) => (finish = resolve))
  const steps: string[] = []
  const server: Server = createServer((request, response) => {
    if (request.method === 'GET') {
      response.writeHead(200, { 'content-type': 'text/html' }).end(page(scenario))
      return
    }
    let body = ''
    request.on('data', (chunk: Buffer) => (body += chunk.toString()))
    request.on('end', () => {
      if (request.url === '/step') steps.push((JSON.parse(body) as { name: string }).name)
      if (request.url === '/done') finish(JSON.parse(body) as Record<string, unknown>)
      response.writeHead(204).end()
    })
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return { url: `http://127.0.0.1:${port}/`, done, steps, close: () => new Promise((r) => server.close(() => r())) }
}
