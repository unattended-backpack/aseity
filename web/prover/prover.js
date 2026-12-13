// The client's prover for a page, a worker or an extension's offscreen document: bytes in, bytes out.
//
//     import { startProver } from './prover.js';
//     const prover = await startProver({ threaded: threadedUrl, plain: plainUrl });
//     await prover.check({ shielded: '0x..' });         // the app ids the machines are for
//     const proof = await prover.call('selftest');      // a Uint8Array
//
// `threaded` and `plain` are the URLs of the two builds of `crates/prover-wasm` (`make prover`). Where the host is
// cross-origin isolated it runs the threaded one, its pool on `threads` workers (default the machine's count, at most
// 16); elsewhere the one-thread one. A Chrome extension's offscreen document is isolated by the manifest's
// `cross_origin_embedder_policy` and `cross_origin_opener_policy`; a Firefox extension cannot be, and proves on one
// thread. The service worker of a Manifest V3 extension cannot host it: it has no `Worker`.
//
// Calls run one at a time, in order. A refusal rejects with a `ProverRefusal`. A trap rejects that call and every
// call queued behind it with a `ProverCrash`, and the next call starts a fresh instance.

export class ProverRefusal extends Error {}
export class ProverCrash extends Error {}
/** The module proves for other app ids than the machines': proofs it made would be refused. */
export class ProverOutdated extends Error {}

const MAX_DEFAULT_THREADS = 16;

class Prover {
  #options;
  #worker = null;
  #starting = null;
  #pending = new Map();
  #next = 0;
  #identity = null;
  info = null;

  constructor(options) {
    this.#options = options;
  }

  /** Starts the dispatcher if none runs, and resolves with what it runs: `{module, threads, isolated}`. */
  start() {
    if (this.#starting) return this.#starting;
    this.#starting = new Promise((resolve, reject) => {
      const worker = new Worker(new URL('./dispatcher.js', import.meta.url), { type: 'module' });
      this.#worker = worker;
      worker.onmessage = ({ data }) => {
        if (data.log !== undefined) return this.#options.onLog?.(data.log, data.fd);
        if (data.started) {
          this.info = data.started;
          return resolve(data.started);
        }
        if (data.startFailed) {
          this.#discard();
          return reject(new Error(`the prover did not start: ${data.startFailed}`));
        }
        const call = this.#pending.get(data.id);
        if (!call) return;
        this.#pending.delete(data.id);
        if (data.ok) call.resolve(data.ok);
        else if (data.refused !== undefined) call.reject(new ProverRefusal(data.refused));
        else this.#crash(call, data.fatal);
      };
      worker.onerror = (e) => {
        e.preventDefault?.();
        const error = `the prover's worker failed: ${e.message ?? e}`;
        if (!this.info) {
          this.#discard();
          reject(new Error(error));
        } else this.#crash(null, error);
      };
      const { threaded, plain, threads } = this.#options;
      worker.postMessage({ start: { threaded: threaded && String(threaded), plain: plain && String(plain), threads } });
    });
    return this.#starting;
  }

  /** Runs the call `name` on `input` (a Uint8Array) and resolves with its answer's bytes. */
  async call(name, input = new Uint8Array()) {
    await this.start();
    const id = this.#next++;
    const bytes = input.slice();
    return new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve, reject });
      this.#worker.postMessage({ id, name, input: bytes }, [bytes.buffer]);
    });
  }

  /** The module's identity: `{interface, apps: {kind: "0x.."}}`, asked once. */
  async identity() {
    this.#identity ??= JSON.parse(new TextDecoder().decode(await this.call('identity')));
    return this.#identity;
  }

  /**
   * Rejects with a `ProverOutdated` unless the module proves for every app id in `apps` (`{kind: "0x.."}`, as the
   * chain or an operator names the machines): a host asks before proving, and tells the user to update rather than
   * hand an operator proofs it will refuse.
   */
  async check(apps) {
    const own = (await this.identity()).apps;
    const stale = Object.entries(apps).filter(([kind, id]) => own[kind]?.toLowerCase() !== String(id).toLowerCase());
    if (stale.length) {
      const which = stale.map(([kind, id]) => `${kind}: the machine's ${id}, this prover's ${own[kind] ?? 'none'}`);
      throw new ProverOutdated(`this prover is for other apps (${which.join('; ')}): update it`);
    }
  }

  /** Stops the prover. A later call starts it again. */
  close() {
    this.#crash(null, 'the prover was closed', ProverCrash);
  }

  #crash(call, reason, Kind = ProverCrash) {
    const error = new Kind(reason);
    call?.reject(error);
    for (const queued of this.#pending.values()) queued.reject(error);
    this.#pending.clear();
    this.#discard();
  }

  #discard() {
    // Terminating the dispatcher ends the pool's workers with it: they are its own.
    this.#worker?.terminate();
    this.#worker = null;
    this.#starting = null;
    this.#identity = null;
    this.info = null;
  }
}

/** Makes a prover and starts it. `options`: `{threaded, plain, threads?, onLog?(line, fd)}`. */
export async function startProver(options) {
  const threads = options.threads ?? Math.max(1, Math.min(navigator.hardwareConcurrency || 1, MAX_DEFAULT_THREADS));
  const prover = new Prover({ ...options, threads });
  await prover.start();
  return prover;
}
