// The client's prover, its one-thread module (`make prover`), under Node's WASI: the calls a page or Ark makes of it,
// for the checks that drive a wallet as Ark would. `call(name, value)` takes and answers JSON; a refusal throws.
const fs = require("node:fs");
const path = require("node:path");
const { WASI } = require("node:wasi");

function start(file = path.join(__dirname, "..", "web/prover/pkg/prover-plain.wasm")) {
  const wasi = new WASI({ version: "preview1", args: [], env: {}, returnOnExit: true });
  const module = new WebAssembly.Module(fs.readFileSync(file));
  const instance = new WebAssembly.Instance(module, { wasi_snapshot_preview1: wasi.wasiImport });
  wasi.initialize(instance);
  const e = instance.exports;
  const bytes = (name, input) => {
    const memory = () => new Uint8Array(e.memory.buffer);
    const [n, i] = [Buffer.from(name), Buffer.from(input)];
    const [np, ip] = [e.pcs_alloc(n.length), e.pcs_alloc(i.length)];
    memory().set(n, np);
    memory().set(i, ip);
    const status = e.pcs_call(np, n.length, ip, i.length);
    e.pcs_free(np, n.length);
    e.pcs_free(ip, i.length);
    const at = e.pcs_result_ptr();
    const result = Buffer.from(memory().slice(at, at + e.pcs_result_len())).toString("utf8");
    if (status !== 0) throw new Error(`${name}: ${result}`);
    return result;
  };
  return { call: (name, value) => JSON.parse(bytes(name, JSON.stringify(value))) };
}

module.exports = { start };
