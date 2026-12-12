// The worker that owns the prover's instance and answers calls, one at a time: a call blocks it, and a page's main
// thread may not block.
//
// With shared memory (a cross-origin-isolated host) and more than one thread it runs the threaded module: the
// prover's pool takes its threads through `wasi.thread-spawn`, and a worker started while this one blocks would
// never run, so the pool's workers are spawned before the first call and each waits on its slot of `control`.
// Otherwise it runs the one-thread module, which owns its memory.
import { wasi, Exit } from './wasi.js';

// The memory import's limits, from the module's import section: an imported shared memory must match them.
function memoryLimits(bytes) {
  let p = 8;
  const leb = () => {
    let value = 0, shift = 0, byte;
    do {
      byte = bytes[p++];
      value |= (byte & 0x7f) << shift;
      shift += 7;
    } while (byte & 0x80);
    return value >>> 0;
  };
  while (p < bytes.length) {
    const id = bytes[p++], size = leb(), end = p + size;
    if (id === 2) {
      for (let i = 0, n = leb(); i < n; i++) {
        const moduleName = leb(); p += moduleName;
        const fieldName = leb(); p += fieldName;
        const kind = bytes[p++];
        if (kind === 0) leb();
        else if (kind === 1) { p++; const flags = bytes[p++]; leb(); if (flags & 1) leb(); }
        else if (kind === 2) { const flags = bytes[p++]; const initial = leb(); return { initial, maximum: flags & 1 ? leb() : 65536 }; }
        else if (kind === 3) p += 2;
      }
    }
    p = end;
  }
  throw new Error('the threaded module imports no memory');
}

async function fetchBytes(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: ${response.status}`);
  return new Uint8Array(await response.arrayBuffer());
}

let instance;

async function start({ threaded, plain, threads }) {
  const out = (line, fd) => postMessage({ log: line, fd });
  const shared = self.crossOriginIsolated && typeof SharedArrayBuffer === 'function';
  if (shared && threaded && threads > 1) {
    const bytes = await fetchBytes(threaded);
    const module = await WebAssembly.compile(bytes);
    const memory = new WebAssembly.Memory({ ...memoryLimits(bytes), shared: true });
    const env = { LEANVM_THREADS: String(threads) };
    const control = new SharedArrayBuffer(8 * threads);
    const slots = new Int32Array(control);
    let next = 0;
    // The first instance initializes the shared memory, the main thread's thread-local storage with it: this one
    // is made and initialized before any pool thread's.
    instance = await WebAssembly.instantiate(module, {
      env: { memory },
      wasi: {
        'thread-spawn': (arg) => {
          const slot = next++;
          if (slot >= threads - 1) return -1;
          Atomics.store(slots, 2 * slot + 1, arg);
          Atomics.store(slots, 2 * slot, slot + 1);
          Atomics.notify(slots, 2 * slot);
          return slot + 1;
        },
      },
      wasi_snapshot_preview1: wasi(() => memory, { env, out }),
    });
    instance.exports._initialize();
    await Promise.all(
      Array.from({ length: threads - 1 }, (_, slot) => new Promise((ready, refuse) => {
        const worker = new Worker(new URL('./thread.js', import.meta.url), { type: 'module' });
        worker.onmessage = ({ data }) => (data.ready ? ready() : data.failed ? refuse(new Error(data.failed)) : postMessage(data));
        worker.onerror = (e) => refuse(new Error(`a pool thread failed to start: ${e.message}`));
        worker.postMessage({ module, memory, control, slot, env });
      })),
    );
    return { module: 'threaded', threads, isolated: true };
  }
  if (!plain) throw new Error('no shared memory here, and no one-thread module was given');
  const module = await WebAssembly.compile(await fetchBytes(plain));
  let own;
  instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: wasi(() => own, { out }) });
  own = instance.exports.memory;
  instance.exports._initialize();
  return { module: 'plain', threads: 1, isolated: shared };
}

function call(name, input) {
  const e = instance.exports;
  const memory = () => new Uint8Array(e.memory.buffer);
  const nameBytes = new TextEncoder().encode(name);
  const namePtr = e.pcs_alloc(nameBytes.length);
  const inputPtr = e.pcs_alloc(input.length);
  memory().set(nameBytes, namePtr);
  memory().set(input, inputPtr);
  const status = e.pcs_call(namePtr, nameBytes.length, inputPtr, input.length);
  e.pcs_free(namePtr, nameBytes.length);
  e.pcs_free(inputPtr, input.length);
  const at = e.pcs_result_ptr();
  const result = memory().slice(at, at + e.pcs_result_len());
  return { status, result };
}

onmessage = async ({ data }) => {
  if (data.start) {
    try {
      postMessage({ started: await start(data.start) });
    } catch (e) {
      postMessage({ startFailed: String(e) });
    }
    return;
  }
  const { id, name, input } = data;
  try {
    const { status, result } = call(name, input);
    if (status === 0) postMessage({ id, ok: result }, [result.buffer]);
    else postMessage({ id, refused: new TextDecoder().decode(result) });
  } catch (e) {
    // A trap (a panic, or the module exiting) leaves the instance unusable: the host discards this worker.
    postMessage({ id, fatal: e instanceof Exit ? e.message : String(e) });
  }
};
