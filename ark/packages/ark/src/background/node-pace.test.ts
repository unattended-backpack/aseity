import { afterEach, describe, expect, it, vi } from 'vitest'
import { NODE_RATE, postPaced, rateRefused } from './node-pace'

const answer = (status: number, body: object, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers })

afterEach(() => vi.unstubAllGlobals())

describe('node pacing', () => {
  it('knows a refusal for the rate', () => {
    expect(rateRefused(429, '')).toBe(true)
    expect(rateRefused(200, JSON.stringify({ error: { code: -32005, message: 'limit' } }))).toBe(true)
    expect(rateRefused(200, JSON.stringify({ error: { code: -32000, message: 'rate-limit exceeded' } }))).toBe(true)
    expect(rateRefused(200, JSON.stringify({ error: { code: -32000, message: 'nonce too low' } }))).toBe(false)
    expect(rateRefused(200, JSON.stringify({ error: { code: -32000, message: 'gas limit exceeded' } }))).toBe(false)
    expect(rateRefused(200, JSON.stringify({ error: { code: -32000, message: 'execution reverted: separate' } }))).toBe(false)
    expect(rateRefused(200, JSON.stringify({ result: '0x1' }))).toBe(false)
  })

  it('waits out a refusal for the rate and asks again', async () => {
    const replies = [
      answer(200, { jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'rate-limit exceeded' } }),
      answer(429, {}, { 'retry-after': '0' }),
      answer(200, { jsonrpc: '2.0', id: 1, result: '0x7' }),
    ]
    const fetch = vi.fn(async () => replies.shift()!)
    vi.stubGlobal('fetch', fetch)
    const [status, text] = await postPaced('http://one.invalid', '{}', 1000, undefined, [0.01, 0.01, 0.01])
    expect(status).toBe(200)
    expect(JSON.parse(text).result).toBe('0x7')
    expect(fetch).toHaveBeenCalledTimes(3)
  })

  it('answers the refusal past the last wait', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => answer(429, {})))
    const [status] = await postPaced('http://two.invalid', '{}', 1000, undefined, [0.01])
    expect(status).toBe(429)
  })

  it('does not pace a node on this machine', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => answer(200, { result: '0x1' })))
    const began = Date.now()
    await Promise.all(Array.from({ length: 20 }, () => postPaced('http://127.0.0.1:18571', '{}', 1000)))
    expect(Date.now() - began).toBeLessThan(500)
  })

  it('spaces requests to one node to its rate', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => answer(200, { result: '0x1' })))
    const began = Date.now()
    await Promise.all(Array.from({ length: 6 }, () => postPaced('http://three.invalid', '{}', 1000)))
    expect(Date.now() - began).toBeGreaterThanOrEqual((5 * 1000) / NODE_RATE - 20)
  })
})
