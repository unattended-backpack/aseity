// Numbers, bytes and lists, in words.
import type { Hex } from './types';

// Whole numbers given as text (wei, a uint256) are read exactly, past what a JavaScript number holds.
export const number = (n: number | string | bigint) =>
  (typeof n === 'string' && /^[0-9]+$/.test(n) ? BigInt(n) : typeof n === 'bigint' ? n : Number(n)).toLocaleString('en-US');
export const plural = (n: number, one: string, many = one + 's') => number(n) + ' ' + (n === 1 ? one : many);
export const listed = (items: (string | number)[]) =>
  items.length < 2 ? items.join('') : items.slice(0, -1).join(', ') + ' and ' + items[items.length - 1];
/** A hash as the wallet shows it in brief: 0x and its first six digits, and its last six. */
export const brief = (hex: string) => (hex.length > 18 ? hex.slice(0, 8) + '…' + hex.slice(-6) : hex);
export const short = (hex: Hex | null | undefined) => (hex && hex.length > 22 ? hex.slice(0, 10) + '…' + hex.slice(-8) : hex || '');
export const seconds = (s: number) =>
  s >= 60 ? Math.floor(s / 60) + ' min ' + Math.round(s % 60) + ' s' : (s < 10 ? s.toFixed(1) : Math.round(s)) + ' s';

export const utf8 = (string: string) => new TextEncoder().encode(string);
export const hexOf = (data: Uint8Array): Hex => '0x' + Array.from(data, (byte) => byte.toString(16).padStart(2, '0')).join('');
export function bytes(hex: Hex): Uint8Array {
  const out = new Uint8Array((hex.length - 2) / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 + 2 * i, 4 + 2 * i), 16);
  return out;
}

/** Bytes as text: printable ASCII and line breaks as they are, anything else as a middle dot. */
export function text(hex: Hex): string {
  let out = '';
  for (const byte of bytes(hex)) out += (byte >= 32 && byte < 127) || byte === 10 ? String.fromCharCode(byte) : '·';
  return out;
}
/** The same, of bytes that may be only the first of `length`. */
export const clipped = (hex: Hex, length: number) => text(hex) + (length > (hex.length - 2) / 2 ? ' …' : '');

/** What someone typed as hex, two digits to a byte, with or without 0x. */
export function typedHex(typed: string): Uint8Array {
  const digits = typed.trim().replace(/^0x/i, '').replace(/\s/g, '');
  if (digits.length % 2 || !/^[0-9a-f]*$/i.test(digits)) throw new Error('that is not hex, two digits to a byte.');
  return bytes('0x' + digits);
}

/** An error's words. (A wallet throws plain objects.) */
export const messageOf = (error: unknown): string => {
  const said = typeof error === 'object' && error !== null ? (error as { message?: unknown }).message : null;
  return typeof said === 'string' && said ? said : String(error);
};

/** An amount of wei in ether, to three figures. */
export const ether = (wei: bigint) => {
  const n = Number(wei) / 1e18;
  return (n === 0 ? '0' : n >= 1000 ? number(Math.round(n)) : n < 1e-6 ? 'under 0.000001' : String(Number(n.toPrecision(3)))) + ' Ether';
};

/** Wei as Ether, exactly: every digit it has, none past them, the whole part grouped by thousands. */
export function etherExact(wei: string | bigint): string {
  const v = BigInt(wei);
  const unit = 10n ** 18n;
  const fraction = (v % unit).toString().padStart(18, '0').replace(/0+$/, '');
  return number(v / unit) + (fraction ? '.' + fraction : '');
}

/** Ether as typed (0.1, 2, .5), as wei, a decimal string; null if it is no amount of Ether above none. */
export function weiOfEther(typed: string): string | null {
  const m = /^\s*(\d{0,12})(?:\.(\d{0,18}))?\s*$/.exec(typed);
  if (!m || (!m[1] && !m[2])) return null;
  const wei = BigInt(m[1] || '0') * 10n ** 18n + BigInt((m[2] ?? '').padEnd(18, '0') || '0');
  return wei > 0n ? wei.toString() : null;
}
