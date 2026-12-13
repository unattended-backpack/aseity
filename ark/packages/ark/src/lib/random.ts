// The browser's cryptographic randomness: every secret, salt and nonce Ark makes.

export function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length)
  crypto.getRandomValues(bytes)
  return bytes
}
