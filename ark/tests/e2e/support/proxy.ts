import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { local } from './chain'

// A node in front of the local chain that can lose its answer: while
// `dropSends` is set, every `eth_sendRawTransaction` is never forwarded, and its
// connection is cut, as a link that fails mid-request cuts it. Every one, not
// the next: a browser sends a POST again, once, when a reused connection closes
// before answering.

export interface Proxy {
  url: string
  dropSends: boolean
  close(): Promise<void>
}

export async function proxy(): Promise<Proxy> {
  const state: Proxy = { url: '', dropSends: false, close: async () => undefined }
  const server: Server = createServer((request, response) => {
    if (request.method === 'OPTIONS') {
      response.writeHead(204, {
        'access-control-allow-origin': '*',
        'access-control-allow-headers': 'content-type',
        'access-control-allow-methods': 'POST',
      })
      response.end()
      return
    }
    let body = ''
    request.on('data', (chunk: Buffer) => (body += chunk.toString()))
    request.on('end', () => {
      if (state.dropSends && body.includes('"eth_sendRawTransaction"')) {
        request.socket.destroy()
        return
      }
      void fetch(local, { method: 'POST', headers: { 'content-type': 'application/json' }, body }).then(async (answer) => {
        response.writeHead(answer.status, { 'content-type': 'application/json', 'access-control-allow-origin': '*' })
        response.end(await answer.text())
      })
    })
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  state.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  state.close = () => new Promise((resolve) => server.close(() => resolve()))
  return state
}
