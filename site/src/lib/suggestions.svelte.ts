// Addresses the page suggests, from the suggestions.json beside it. They are only shown, to be copied: the page asks none of
// them anything until someone puts one in a box. A node may come with how it likes to be asked: `{ url, logRange, rate }`,
// the blocks one eth_getLogs may span and the requests a second it takes, which the page keeps to once it reads through it.

/** How a suggested node likes to be asked. */
export interface Limits {
  logRange?: number;
  rate?: number;
}

class Suggestions {
  rpc = $state.raw<string[]>([]);
  operator = $state.raw<string[]>([]);
  #limits = new Map<string, Limits>();

  /** What the suggestion of this URL says of asking it, if it is one. */
  of(url: string): Limits | undefined {
    return this.#limits.get(url.trim());
  }

  async read() {
    try {
      const r = await fetch('suggestions.json', { cache: 'no-store' });
      if (!r.ok) return;
      const j = await r.json();
      const positive = (x: unknown) => (typeof x === 'number' && Number.isFinite(x) && x > 0 ? x : undefined);
      const urls = (x: unknown) => {
        if (!Array.isArray(x)) return [];
        const found: string[] = [];
        for (const item of x) {
          const url = typeof item === 'string' ? item : typeof item?.url === 'string' ? item.url : '';
          if (!url) continue;
          if (typeof item === 'object') this.#limits.set(url, { logRange: positive(item.logRange), rate: positive(item.rate) });
          found.push(url);
        }
        return [...new Set(found)];
      };
      this.rpc = urls(j?.rpc);
      this.operator = urls(j?.operator);
    } catch { /* none */ }
  }
}
export const suggestions = new Suggestions();
void suggestions.read();
