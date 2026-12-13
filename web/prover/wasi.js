// The part of wasi_snapshot_preview1 the prover reaches: arguments, environment, clocks, randomness, and lines
// written to stdout and stderr. It has no files: a call that opens one is refused, as with no directory granted.
//
// `memory()` returns the module's memory, read on every call: a module that owns its memory has none to give
// until it is instantiated, and a shared one can grow.

export class Exit extends Error {
  constructor(code) {
    super(`the module exited with ${code}`);
    this.code = code;
  }
}

const EBADF = 8;
const ENOENT = 44;

export function wasi(memory, { args = [], env = {}, out = () => {} } = {}) {
  const u8 = () => new Uint8Array(memory().buffer);
  const dv = () => new DataView(memory().buffer);
  const encoded = (items) => items.map((s) => new TextEncoder().encode(s + '\0'));
  const sizes = (items) => (count, size) => {
    const all = encoded(items);
    dv().setUint32(count, all.length, true);
    dv().setUint32(size, all.reduce((n, b) => n + b.length, 0), true);
    return 0;
  };
  const get = (items) => (pointers, buffer) => {
    let at = buffer;
    encoded(items).forEach((b, i) => {
      dv().setUint32(pointers + 4 * i, at, true);
      u8().set(b, at);
      at += b.length;
    });
    return 0;
  };
  const environment = Object.entries(env).map(([k, v]) => `${k}=${v}`);
  const pending = { 1: '', 2: '' };
  return {
    args_sizes_get: sizes(args),
    args_get: get(args),
    environ_sizes_get: sizes(environment),
    environ_get: get(environment),
    clock_time_get: (id, _precision, at) => {
      const ms = id === 0 ? performance.timeOrigin + performance.now() : performance.now();
      dv().setBigUint64(at, BigInt(Math.round(ms * 1e6)), true);
      return 0;
    },
    random_get: (buffer, len) => {
      // getRandomValues refuses a view of shared memory, and takes at most 65,536 bytes: fill a plain buffer, copy.
      for (let at = 0; at < len; at += 65536) {
        const chunk = new Uint8Array(Math.min(65536, len - at));
        crypto.getRandomValues(chunk);
        u8().set(chunk, buffer + at);
      }
      return 0;
    },
    fd_write: (fd, iovs, count, written) => {
      let total = 0;
      for (let i = 0; i < count; i++) {
        const at = dv().getUint32(iovs + 8 * i, true);
        const len = dv().getUint32(iovs + 8 * i + 4, true);
        // TextDecoder refuses a view of shared memory: decode a copy.
        pending[fd] = (pending[fd] ?? '') + new TextDecoder().decode(u8().slice(at, at + len));
        total += len;
      }
      let end;
      while ((end = pending[fd].indexOf('\n')) >= 0) {
        out(pending[fd].slice(0, end), fd);
        pending[fd] = pending[fd].slice(end + 1);
      }
      dv().setUint32(written, total, true);
      return 0;
    },
    fd_fdstat_get: (fd, at) => {
      if (fd > 2) return EBADF;
      u8().fill(0, at, at + 24);
      u8()[at] = 2; // a character device
      return 0;
    },
    fd_close: () => 0,
    fd_prestat_get: () => EBADF,
    fd_prestat_dir_name: () => EBADF,
    path_open: () => ENOENT,
    path_filestat_get: () => ENOENT,
    sched_yield: () => 0,
    proc_exit: (code) => {
      throw new Exit(code);
    },
  };
}
