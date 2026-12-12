// A pre-spawned pool thread: instantiate on the shared memory, then wait for the tid and start argument.
import { wasi } from './wasi.js';
onmessage = async ({ data: { module, memory, control, slot, env } }) => {
  const c = new Int32Array(control);
  const instance = await WebAssembly.instantiate(module, {
    env: { memory }, wasi: { 'thread-spawn': () => -1 },
    wasi_snapshot_preview1: wasi(memory, ['spendbench'], env, (l) => postMessage({ log: l })),
  });
  postMessage({ ready: true });
  Atomics.wait(c, 2 * slot, 0);
  instance.exports.wasi_thread_start(Atomics.load(c, 2 * slot), Atomics.load(c, 2 * slot + 1));
};
