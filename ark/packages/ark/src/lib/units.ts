// Ether and gwei, to and from wei, exactly: with BigInt, never a float.

const WEI = 10n ** 18n

/** Wei as ether, with at most `places` decimals, trailing zeros dropped; rounded down. */
export function ether(wei: string | bigint, places = 6): string {
  const value = BigInt(wei)
  const whole = value / WEI
  const scale = 10n ** BigInt(18 - places)
  const fraction = ((value % WEI) / scale).toString().padStart(places, '0').replace(/0+$/, '')
  const shown = fraction ? `${whole}.${fraction}` : `${whole}`
  return shown === '0' && value > 0n ? `<${places === 0 ? '1' : '0.' + '0'.repeat(places - 1) + '1'}` : shown
}

/** Wei as gwei, to three places. */
export function gwei(wei: string | bigint): string {
  const value = BigInt(wei)
  const whole = value / 10n ** 9n
  const fraction = ((value % 10n ** 9n) / 10n ** 6n).toString().padStart(3, '0').replace(/0+$/, '')
  return fraction ? `${whole}.${fraction}` : `${whole}`
}

/** A decimal amount of a unit with `decimals` places, as its smallest units; an error if it is not one. */
export function parseUnits(text: string, decimals: number): bigint {
  const trimmed = text.trim()
  const match = /^(\d+)(?:\.(\d*))?$/.exec(trimmed)
  if (!match) throw new Error(`not an amount: ${trimmed || 'nothing'}`)
  const fraction = match[2] ?? ''
  if (fraction.length > decimals) throw new Error(`at most ${decimals} decimal places`)
  return BigInt(match[1]!) * 10n ** BigInt(decimals) + BigInt(fraction.padEnd(decimals, '0') || '0')
}

export const parseEther = (text: string): bigint => parseUnits(text, 18)
export const parseGwei = (text: string): bigint => parseUnits(text, 9)
