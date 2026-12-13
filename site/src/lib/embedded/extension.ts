// What Ark's background modules ask of the browser extension (`#imports`), for this page: an embedded wallet runs
// Ark's own vault, relay chain, batches, keystore and shielded wallet (ark/packages/ark/src) in the page, unchanged.
// Each wallet's storage is its own: every key is kept under the wallet that is in use when it is read or written
// (`within`). Local storage is IndexedDB, which holds a history's settlements, megabytes the page's localStorage
// cannot; session storage is the tab's sessionStorage, which holds a wallet's opened secrets until the tab closes,
// as Chrome's session storage holds Ark's until the browser does.

let current = '';

/** Runs Ark's modules on the wallet `id`'s storage from here on. */
export function within(id: string): void {
  current = id;
}
export const inUse = (): string => current;

const scoped = (key: string, id = current): string => {
  if (!id) throw new Error('no embedded wallet is in use');
  return `embedded:${id}:${key}`;
};

let opening: Promise<IDBDatabase> | null = null;
function db(): Promise<IDBDatabase> {
  opening ??= new Promise((resolve, reject) => {
    const asked = indexedDB.open('embedded-wallets', 1);
    asked.onupgradeneeded = () => asked.result.createObjectStore('kv');
    asked.onsuccess = () => resolve(asked.result);
    asked.onerror = () => reject(asked.error);
  });
  return opening;
}
async function idb<T>(mode: IDBTransactionMode, work: (store: IDBObjectStore) => IDBRequest): Promise<T> {
  const store = (await db()).transaction('kv', mode).objectStore('kv');
  return new Promise((resolve, reject) => {
    const request = work(store);
    request.onsuccess = () => resolve(request.result as T);
    request.onerror = () => reject(request.error);
  });
}

type Items = Record<string, unknown>;
const keysOf = (keys: string | string[]): string[] => (Array.isArray(keys) ? keys : [keys]);

const local = {
  async get(keys: string | string[]): Promise<Items> {
    const out: Items = {};
    for (const key of keysOf(keys)) {
      const value = await idb<unknown>('readonly', (s) => s.get(scoped(key)));
      if (value !== undefined) out[key] = value;
    }
    return out;
  },
  async set(items: Items): Promise<void> {
    for (const [key, value] of Object.entries(items)) await idb('readwrite', (s) => s.put(structuredClone(value), scoped(key)));
  },
  async remove(keys: string | string[]): Promise<void> {
    for (const key of keysOf(keys)) await idb('readwrite', (s) => s.delete(scoped(key)));
  },
};

const session = {
  async get(keys: string | string[]): Promise<Items> {
    const out: Items = {};
    for (const key of keysOf(keys)) {
      const text = sessionStorage.getItem(scoped(key));
      if (text !== null) out[key] = JSON.parse(text);
    }
    return out;
  },
  async set(items: Items): Promise<void> {
    for (const [key, value] of Object.entries(items)) sessionStorage.setItem(scoped(key), JSON.stringify(value));
  },
  async remove(keys: string | string[]): Promise<void> {
    for (const key of keysOf(keys)) sessionStorage.removeItem(scoped(key));
  },
};

/** Forgets everything a wallet kept: its sealed keystore, history, relay records and shielded notes. */
export async function forget(id: string): Promise<void> {
  const prefix = `embedded:${id}:`;
  const all = await idb<IDBValidKey[]>('readonly', (s) => s.getAllKeys());
  for (const key of all) if (String(key).startsWith(prefix)) await idb('readwrite', (s) => s.delete(key));
  for (let i = sessionStorage.length - 1; i >= 0; i--) {
    const key = sessionStorage.key(i);
    if (key?.startsWith(prefix)) sessionStorage.removeItem(key);
  }
}

/** Whether wallet `id` is unlocked in this tab: its opened secrets are in session storage. */
export const isOpen = (id: string): boolean => sessionStorage.getItem(scoped('unlocked', id)) !== null;

/** Locks wallet `id`: its opened secrets leave session storage. */
export const close = (id: string): void => sessionStorage.removeItem(scoped('unlocked', id));

// The vault's idle lock is an alarm: a timer here, for the wallet that set it.
type Alarm = { name: string; wallet: string };
const timers = new Map<string, ReturnType<typeof setTimeout>>();
const heard: ((alarm: Alarm) => void)[] = [];
const alarms = {
  async create(name: string, info: { delayInMinutes?: number; periodInMinutes?: number }): Promise<void> {
    const wallet = current;
    const id = `${wallet}:${name}`;
    clearTimeout(timers.get(id));
    const ms = (info.delayInMinutes ?? info.periodInMinutes ?? 1) * 60_000;
    timers.set(id, setTimeout(() => {
      timers.delete(id);
      for (const listen of heard) listen({ name, wallet });
    }, ms));
  },
  async clear(name: string): Promise<boolean> {
    const id = `${current}:${name}`;
    const had = timers.has(id);
    clearTimeout(timers.get(id));
    timers.delete(id);
    return had;
  },
  onAlarm: { addListener: (listen: (alarm: Alarm) => void) => void heard.push(listen) },
};

/** The page's copies of Ark's files: its core's WebAssembly and the prover, under /ark (Makefile: site-ark). */
const runtime = {
  getURL: (path: string): string => new URL('ark' + (path.startsWith('/') ? path : '/' + path), document.baseURI).href,
};

export const browser = { storage: { local, session }, alarms, runtime };
