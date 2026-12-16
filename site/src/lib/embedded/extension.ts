// What Ark's background modules ask of the browser extension (`#imports`), for this page: the page runs Ark itself,
// its vaults, relay chains, batches, keystores and shielded wallets (ark/packages/ark/src), unchanged, and shows its
// views in the wallet drawer. Ark keeps its accounts apart itself (its `storage.ts`); here is one store for all of
// them. Local storage is IndexedDB, which holds a history's settlements, megabytes the page's localStorage cannot;
// session storage is the tab's sessionStorage, which holds an account's opened secrets until the tab closes, as
// Chrome's session storage holds Ark's until the browser does.

/** Every key Ark keeps here is under this prefix. */
const PREFIX = 'ark:';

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
  async get(keys: string | string[] | null): Promise<Items> {
    await migrated;
    const out: Items = {};
    if (keys === null) {
      for (const key of await idb<IDBValidKey[]>('readonly', (s) => s.getAllKeys())) {
        const name = String(key);
        if (name.startsWith(PREFIX)) out[name.slice(PREFIX.length)] = await idb<unknown>('readonly', (s) => s.get(key));
      }
      return out;
    }
    for (const key of keysOf(keys)) {
      const value = await idb<unknown>('readonly', (s) => s.get(PREFIX + key));
      if (value !== undefined) out[key] = value;
    }
    return out;
  },
  async set(items: Items): Promise<void> {
    await migrated;
    for (const [key, value] of Object.entries(items)) await idb('readwrite', (s) => s.put(structuredClone(value), PREFIX + key));
  },
  async remove(keys: string | string[]): Promise<void> {
    await migrated;
    for (const key of keysOf(keys)) await idb('readwrite', (s) => s.delete(PREFIX + key));
  },
};

const session = {
  async get(keys: string | string[] | null): Promise<Items> {
    const out: Items = {};
    if (keys === null) {
      for (let i = 0; i < sessionStorage.length; i++) {
        const key = sessionStorage.key(i);
        if (key?.startsWith(PREFIX)) out[key.slice(PREFIX.length)] = JSON.parse(sessionStorage.getItem(key)!);
      }
      return out;
    }
    for (const key of keysOf(keys)) {
      const text = sessionStorage.getItem(PREFIX + key);
      if (text !== null) out[key] = JSON.parse(text);
    }
    return out;
  },
  async set(items: Items): Promise<void> {
    for (const [key, value] of Object.entries(items)) sessionStorage.setItem(PREFIX + key, JSON.stringify(value));
  },
  async remove(keys: string | string[]): Promise<void> {
    for (const key of keysOf(keys)) sessionStorage.removeItem(PREFIX + key);
  },
};

// Ark's idle locks are alarms: timers here, by name, while the page is open.
type Alarm = { name: string };
const timers = new Map<string, ReturnType<typeof setTimeout>>();
const heard: ((alarm: Alarm) => void)[] = [];
const alarms = {
  async create(name: string, info: { delayInMinutes?: number; periodInMinutes?: number }): Promise<void> {
    clearTimeout(timers.get(name));
    const ms = (info.delayInMinutes ?? info.periodInMinutes ?? 1) * 60_000;
    timers.set(name, setTimeout(() => {
      timers.delete(name);
      for (const listen of heard) listen({ name });
    }, ms));
  },
  async clear(name: string): Promise<boolean> {
    const had = timers.has(name);
    clearTimeout(timers.get(name));
    timers.delete(name);
    return had;
  },
  onAlarm: { addListener: (listen: (alarm: Alarm) => void) => void heard.push(listen) },
};

type Port = {
  name: string;
  sender?: { id?: string; url?: string; tab?: { windowId?: number } };
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(listen: (message: never) => void): void };
  onDisconnect: { addListener(listen: () => void): void };
};

/** The page's copies of Ark's files: its core's WebAssembly, the prover and its suggestions, under /ark (Makefile: site-ark).
 *  A page has no extension's messages, ports or windows: Ark's views ask its handler directly, and every request to the
 *  holder is shown in the drawer (`provider.presentWith`), never in a window of its own. */
const runtime = {
  id: 'page',
  getURL: (path: string): string => new URL('ark' + (path.startsWith('/') ? path : '/' + path), document.baseURI).href,
  connect: (_info?: { name?: string }): Port => {
    throw new Error('a page has no extension to connect to');
  },
  sendMessage: async (_message: unknown): Promise<unknown> => {
    throw new Error('a page has no extension to message');
  },
};
const windows = {
  onRemoved: {
    addListener: (_listen: (windowId: number) => void): void => undefined,
    removeListener: (_listen: (windowId: number) => void): void => undefined,
  },
  update: async (_id: number, _info: { focused?: boolean }): Promise<void> => undefined,
  create: async (_info: { url: string; type: string; width: number; height: number }): Promise<{ id?: number } | undefined> => undefined,
  remove: async (_id: number): Promise<void> => undefined,
};

export const browser = { storage: { local, session }, alarms, runtime, windows };

/**
 * The page's embedded wallets as they were kept before Ark held several accounts, each its own store
 * (`embedded:<id>:<key>`, listed under `embedded-wallets`): moved, once, to be Ark's accounts, each under its id
 * (`acct:<id>:<key>`), the wallet chosen last the one in use. The chain's settings and the sites connected are kept
 * once, for all.
 */
const migrated: Promise<void> = (async () => {
  if (typeof localStorage === 'undefined' || typeof indexedDB === 'undefined') return;
  let old: { id: string; name: string }[] = [];
  try { old = JSON.parse(localStorage.getItem('embedded-wallets') || '[]'); } catch { /* none */ }
  if (!old.length) return;
  const shared = new Set(['settings', 'permissions']);
  const all = await idb<IDBValidKey[]>('readonly', (s) => s.getAllKeys());
  for (const w of old) {
    const prefix = `embedded:${w.id}:`;
    for (const key of all.map(String).filter((k) => k.startsWith(prefix))) {
      const name = key.slice(prefix.length);
      const value = await idb<unknown>('readonly', (s) => s.get(key));
      const to = shared.has(name) ? PREFIX + name : `${PREFIX}acct:${w.id}:${name}`;
      if (!shared.has(name) || (await idb<unknown>('readonly', (s) => s.get(to))) === undefined) await idb('readwrite', (s) => s.put(value, to));
      await idb('readwrite', (s) => s.delete(key));
    }
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const key = sessionStorage.key(i);
      if (key?.startsWith(prefix)) {
        sessionStorage.setItem(`${PREFIX}acct:${w.id}:${key.slice(prefix.length)}`, sessionStorage.getItem(key)!);
        sessionStorage.removeItem(key);
      }
    }
  }
  let chosen = '';
  try { chosen = (JSON.parse(localStorage.getItem('hub-account') || 'null')?.id ?? '').replace(/^embedded:/, ''); } catch { /* none */ }
  const accounts = old.map((w) => ({ id: w.id, name: w.name }));
  await idb('readwrite', (s) => s.put(accounts, PREFIX + 'accounts'));
  await idb('readwrite', (s) => s.put(old.some((w) => w.id === chosen) ? chosen : old[0]!.id, PREFIX + 'current'));
  localStorage.removeItem('embedded-wallets');
})();
