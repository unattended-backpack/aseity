// A minimal wasi_snapshot_preview1 for the spend benchmark: args, env, clocks, randomness, stdout. No files.
export class Exit extends Error { constructor(code) { super(`exit ${code}`); this.code = code; } }
export function wasi(memory, args, env, out) {
  const u8 = () => new Uint8Array(memory.buffer), dv = () => new DataView(memory.buffer);
  const enc = (s) => new TextEncoder().encode(s);
  const list = (items) => items.map((s) => enc(s + '\0'));
  const sizes = (items) => (cnt, len) => { const l = list(items); dv().setUint32(cnt, l.length, true); dv().setUint32(len, l.reduce((a, b) => a + b.length, 0), true); return 0; };
  const get = (items) => (ptrs, buf) => { let p = buf; list(items).forEach((b, i) => { dv().setUint32(ptrs + 4 * i, p, true); u8().set(b, p); p += b.length; }); return 0; };
  const envs = Object.entries(env).map(([k, v]) => `${k}=${v}`);
  const lines = { 1: '', 2: '' };
  return {
    args_sizes_get: sizes(args), args_get: get(args), environ_sizes_get: sizes(envs), environ_get: get(envs),
    clock_time_get: (id, _precision, at) => {
      const ns = id === 0 ? BigInt(Math.round((performance.timeOrigin + performance.now()) * 1e6)) : BigInt(Math.round(performance.now() * 1e6));
      dv().setBigUint64(at, ns, true); return 0;
    },
    random_get: (buf, len) => {
      // getRandomValues refuses a view of shared memory: fill a plain buffer and copy.
      for (let o = 0; o < len; o += 65536) { const n = Math.min(65536, len - o); const t = new Uint8Array(n); crypto.getRandomValues(t); u8().set(t, buf + o); }
      return 0;
    },
    fd_write: (fd, iovs, n, written) => {
      let total = 0;
      for (let i = 0; i < n; i++) {
        const p = dv().getUint32(iovs + 8 * i, true), l = dv().getUint32(iovs + 8 * i + 4, true);
        lines[fd] = (lines[fd] ?? '') + new TextDecoder().decode(u8().slice(p, p + l)); total += l;
      }
      if (fd === 2) { out(lines[2]); lines[2] = ''; }
      let k; while ((k = lines[fd].indexOf('\n')) >= 0) { out(lines[fd].slice(0, k)); lines[fd] = lines[fd].slice(k + 1); }
      dv().setUint32(written, total, true); return 0;
    },
    fd_fdstat_get: (fd, at) => { if (fd > 2) return 8; u8().fill(0, at, at + 24); u8()[at] = 2; return 0; },
    fd_close: () => 0, fd_prestat_get: () => 8, fd_prestat_dir_name: () => 8,
    path_open: () => 44, path_filestat_get: () => 44, sched_yield: () => 0,
    proc_exit: (code) => { throw new Exit(code); },
  };
}
