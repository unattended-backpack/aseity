import { describe, expect, it } from 'vitest'
import { packOf, sendBytes } from './pack'
import { TX_BYTES } from './chains'

const call = (bytes: number) => ({ to: '0x' + '11'.repeat(20), value: '0', data: '0x' + '00'.repeat(bytes) }) as never

describe('packing', () => {
  it("fits a batch's proof part, 29 blocks of 4,096 and its append call, in one transaction alone", () => {
    expect(sendBytes([call(29 * 4096 + 100)])).toBeLessThanOrEqual(TX_BYTES)
  })
  it('puts a proof part alone, and the rest of a batch beside the second part', () => {
    const batch = [call(29 * 4096 + 100), call(9_000 + 100), call(9_000), call(36), call(400)]
    expect(packOf(batch, TX_BYTES)).toEqual([1, 4])
  })
  it('packs at most sixteen calls to a transaction, and never splits a call', () => {
    expect(packOf(Array.from({ length: 20 }, () => call(100)), TX_BYTES)).toEqual([16, 4])
    expect(packOf([call(200_000), call(10)], TX_BYTES)).toEqual([1, 1])
  })
  it('follows the limit it is given', () => {
    expect(packOf([call(45_000), call(45_000), call(45_000)], TX_BYTES)).toEqual([2, 1])
    expect(packOf([call(45_000), call(45_000), call(45_000)], 2 * TX_BYTES)).toEqual([3])
  })
})
