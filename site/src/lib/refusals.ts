// What a node means by refusing a request: to be asked less often, or for less at once.
import { messageOf } from './format.ts';

const codeOf = (error: unknown) => (typeof (error as { code?: unknown })?.code === 'number' ? (error as { code: number }).code : undefined);

/** A refusal that asks for fewer blocks or results at once. */
const asksForLess = (words: string) => /block|range|results|response size/i.test(words);

/** A refusal that asks to be asked less often, rather than for less. */
export function slowDown(error: unknown): boolean {
  const words = messageOf(error);
  if (asksForLess(words)) return false;
  const code = codeOf(error);
  return code === 429 || code === -32005 || /rate.?limit|too many|throttl|capacity|slow down|exceeded/i.test(words);
}

/** A refusal of eth_getLogs over too many blocks: the blocks it allows if it says, 0 if not, and null for another refusal. */
export function tooWide(error: unknown): number | null {
  const words = messageOf(error);
  if (!asksForLess(words)) return null;
  // "10000 blocks", or as reth says it, "max block range 100000".
  const said = words.match(/(\d[\d,]*)\s*blocks?\b/i) ?? words.match(/block range\D{0,4}(\d[\d,]*)/i);
  return said ? Number(said[1].replace(/,/g, '')) : 0;
}
