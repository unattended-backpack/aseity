import { describe, expect, it } from 'vitest'
import { fromHex, toHex } from './hex'

describe('hex', () => {
  it('round trips', () => {
    const bytes = new Uint8Array([0, 1, 15, 16, 255])
    expect(toHex(bytes)).toBe('0x00010f10ff')
    expect(fromHex('0x00010f10ff')).toEqual(bytes)
    expect(fromHex('00010F10FF')).toEqual(bytes)
    expect(toHex(new Uint8Array())).toBe('0x')
  })

  it('refuses what is not hex', () => {
    expect(() => fromHex('0x123')).toThrow('not hex')
    expect(() => fromHex('0xzz')).toThrow('not hex')
  })
})
