// The prover's dispatcher, on a worker of its own: the proof blocks it, and a page's main thread may not block.
//
// The module is built for wasm32-wasip1-threads: one shared memory, and a thread is a `wasi.thread-spawn` call. A
// worker created while this one blocks would never start, so the pool is spawned first and each pool thread waits
// on a slot of `control` for the id and start argument its spawn call hands over.
import { wasi, Exit } from './wasi.js';

// The memory import's limits, from the module's import section: an imported shared memory must match them.
function memoryLimits(bytes) {
  let p = 8;
  const leb = () => { let r = 0, s = 0, b; do { b = bytes[p++]; r |= (b & 0x7f) << s; s += 7; } while (b & 0x80); return r >>> 0; };
  while (p < bytes.length) {
    const id = bytes[p++], size = leb(), end = p + size;
    if (id === 2) {
      for (let i = 0, n = leb(); i < n; i++) {
        const module = leb(); p += module;
        const field = leb(); p += field;
        const kind = bytes[p++];
        if (kind === 0) leb();
        else if (kind === 1) { p++; const f = bytes[p++]; leb(); if (f & 1) leb(); }
        else if (kind === 2) { const f = bytes[p++]; const initial = leb(); return { initial, maximum: f & 1 ? leb() : 65536 }; }
        else if (kind === 3) p += 2;
      }
    }
    p = end;
  }
  throw new Error('the module imports no memory');
}

onmessage = async (m) => { try { await run(m.data); } catch (e) { postMessage({ log: `error: ${e}` }); } };

async function run({ threads, proofs }) {
  const log = (l) => postMessage({ log: l });
  const t0 = performance.now();
  const bytes = new Uint8Array(await (await fetch('spendbench.wasm')).arrayBuffer());
  const module = await WebAssembly.compile(bytes);
  const memory = new WebAssembly.Memory({ ...memoryLimits(bytes), shared: true });
  log(`compiled in ${((performance.now() - t0) / 1000).toFixed(2)} s; crossOriginIsolated ${self.crossOriginIsolated}`);
  const env = { LEANVM_THREADS: String(threads) };
  const control = new SharedArrayBuffer(8 * threads);
  const c = new Int32Array(control);

  // The first instance initializes the shared memory, and the main thread's thread-local storage with it: this
  // one comes before any pool thread's.
  let next = 0;
  const instance = await WebAssembly.instantiate(module, {
    env: { memory },
    wasi: {
      'thread-spawn': (arg) => {
        const slot = next++;
        if (slot >= threads - 1) return -1;
        Atomics.store(c, 2 * slot + 1, arg);
        Atomics.store(c, 2 * slot, slot + 1);
        Atomics.notify(c, 2 * slot);
        return slot + 1;
      },
    },
    wasi_snapshot_preview1: wasi(memory, ['spendbench', String(proofs)], env, log),
  });
  await Promise.all(Array.from({ length: threads - 1 }, (_, slot) => new Promise((ready) => {
    const w = new Worker('thread.js', { type: 'module' });
    w.onmessage = ({ data }) => (data.ready ? ready() : postMessage(data));
    w.postMessage({ module, memory, control, slot, env });
  })));

  try { instance.exports._start(); } catch (e) { if (!(e instanceof Exit)) log(`error: ${e}`); }
  log(`memory ${(memory.buffer.byteLength / 2 ** 20).toFixed(0)} MiB`);
  log(`DONE in ${((performance.now() - t0) / 1000).toFixed(2)} s`);
}
