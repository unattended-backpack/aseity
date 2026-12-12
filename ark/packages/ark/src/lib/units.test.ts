import { describe, expect, it } from 'vitest'
import { ether, gwei, parseEther, parseGwei } from './units'

describe('units', () => {
  it('shows ether exactly, rounded down', () => {
    expect(ether('1000000000000000000')).toBe('1')
    expect(ether('10000000000000000')).toBe('0.01')
    expect(ether('1234567890123456789')).toBe('1.234567')
    expect(ether('1')).toBe('<0.000001')
    expect(ether('0')).toBe('0')
    expect(ether(2n ** 128n - 1n, 0)).toBe('340282366920938463463')
  })

  it('reads amounts, refusing what is not one', () => {
    expect(parseEther('0.01')).toBe(10n ** 16n)
    expect(parseEther('1')).toBe(10n ** 18n)
    expect(parseEther('1.')).toBe(10n ** 18n)
    expect(parseGwei('1.5')).toBe(1_500_000_000n)
    for (const bad of ['', '-1', '1e18', '0x10', '1.2.3', ' . ']) expect(() => parseEther(bad)).toThrow()
    expect(() => parseEther('0.0000000000000000001')).toThrow(/decimal places/)
  })

  it('shows gwei', () => {
    expect(gwei('112502780')).toBe('0.112')
    expect(gwei('2000000000')).toBe('2')
  })
})
