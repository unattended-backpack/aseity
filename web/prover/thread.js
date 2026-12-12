// One thread of the prover's pool, spawned by the dispatcher before any call: it instantiates the module on the
// shared memory, says it is ready, then waits on its slot of `control` for the thread id and the start argument
// that a `wasi.thread-spawn` call hands it, and runs that thread until the instance is discarded.
import { wasi } from './wasi.js';

onmessage = async ({ data: { module, memory, control, slot, env } }) => {
  const slots = new Int32Array(control);
  const out = (line, fd) => postMessage({ log: line, fd });
  try {
    const instance = await WebAssembly.instantiate(module, {
      env: { memory },
      // A pool thread starts no threads of its own: the pool is spawned from the dispatcher alone.
      wasi: { 'thread-spawn': () => -1 },
      wasi_snapshot_preview1: wasi(() => memory, { env, out }),
    });
    postMessage({ ready: true });
    Atomics.wait(slots, 2 * slot, 0);
    instance.exports.wasi_thread_start(Atomics.load(slots, 2 * slot), Atomics.load(slots, 2 * slot + 1));
  } catch (e) {
    postMessage({ failed: String(e) });
  }
};
