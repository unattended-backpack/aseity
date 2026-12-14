// Session 1 of the L1 judge (`contracts/src/hub/Judge.sol`) over a posted batch, driven by real transactions, as any
// account may drive it: the batch's record read from its `Messages` log, its upload's bytes from the `append` calls
// its `Appended` logs point at, and each advance planned by asking the deployed stage itself what one unit reads
// (`trial`, in an `eth_call`). A unit whose trial reverts is a proof's content error: its advance is sent over windows
// of a few blocks, and the judge records the verdict. Returns the verdict the hub records (2, REJECTED), or "claimed"
// if session 1 reaches the node's claims (a valid proof: session 2 then decides).
//
//   const { judgeBatch } = require("./judge_driver.cjs");
//   await judgeBatch({ rpc, sendTx, hub, batch, from });
const { execFileSync } = require("node:child_process");

const B = 4096;
const cast = (...args) => execFileSync("cast", args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], maxBuffer: 1 << 28 }).trim();
const hex = (buf) => "0x" + Buffer.from(buf).toString("hex");
const bytes = (text) => Buffer.from(text.replace(/^0x/, ""), "hex");
const word = (data, k) => "0x" + data.replace(/^0x/, "").slice(64 * k, 64 * k + 64);

// ABI encoding for the calls too large for a command line (an argument is at most 128 KB): each argument
// `{ uint }`, `{ word }`, `{ bytes }` (hex), `{ words }` (hex list) or `{ tuple }` (numbers, static).
const selectors = new Map();
const selector = (signature) => {
  if (!selectors.has(signature)) selectors.set(signature, cast("sig", signature).replace(/^0x/, ""));
  return selectors.get(signature);
};
const pad = (n) => BigInt(n).toString(16).padStart(64, "0");
function encode(signature, args) {
  const heads = [];
  const tails = [];
  const headSize = args.reduce((n, a) => n + 32 * (a.tuple ? a.tuple.length : 1), 0);
  let offset = headSize;
  for (const a of args) {
    if (a.uint !== undefined) heads.push(pad(a.uint));
    else if (a.word !== undefined) heads.push(a.word.replace(/^0x/, "").padStart(64, "0"));
    else if (a.tuple !== undefined) for (const x of a.tuple) heads.push(pad(x));
    else {
      let tail;
      if (a.bytes !== undefined) {
        const b = a.bytes.replace(/^0x/, "");
        tail = pad(b.length / 2) + b + "0".repeat((64 - (b.length % 64)) % 64);
      } else {
        tail = pad(a.words.length) + a.words.map((w) => w.replace(/^0x/, "")).join("");
      }
      heads.push(pad(offset));
      tails.push(tail);
      offset += tail.length / 2;
    }
  }
  return "0x" + selector(signature) + heads.join("") + tails.join("");
}

async function judgeBatch({ rpc, sendTx, hub, batch, from = "0x" + "0".repeat(40), log = console.log }) {
  const call = async (to, data) => rpc("eth_call", [{ to, data, from }, "latest"]);
  const address = (w) => "0x" + w.slice(-40);
  const judge = address(await call(hub, cast("calldata", "judge()")));
  const uploads = address(await call(hub, cast("calldata", "uploads()")));
  const verifier = address(await call(hub, cast("calldata", "verifier()")));
  const verdict = async () => Number(BigInt(await call(hub, cast("calldata", "verdicts(bytes32)", batch))));

  // The batch's record, from its `Messages` log.
  const messages = cast("keccak", "Messages(bytes32,address,bytes32,bytes32,uint256,bytes32,bytes32,bytes32,uint256,bytes)");
  const [logged] = await rpc("eth_getLogs", [{ address: hub, fromBlock: "0x0", toBlock: "latest", topics: [messages, batch] }]);
  if (!logged) throw new Error(`no Messages log for batch ${batch}`);
  const [upload, , , , w, entries, , header] = cast(
    "abi-decode", "f()(bytes32,bytes32,uint256,bytes32,bytes32,bytes32,uint256,bytes)", logged.data,
  ).split("\n");

  // The upload's bytes, in the order its appends logged them.
  const appended = cast("keccak", "Appended(bytes32,address,uint256)");
  const appends = await rpc("eth_getLogs", [{ address: uploads, fromBlock: "0x0", toBlock: "latest", topics: [appended, upload] }]);
  const parts = [];
  for (const a of appends) {
    const tx = await rpc("eth_getTransactionByHash", [a.transactionHash]);
    // append(uint256 nonce, bytes chunk): the chunk's length at its offset, then the chunk.
    const input = tx.input.replace(/^0x/, "").slice(8);
    const at = 2 * Number(BigInt("0x" + input.slice(64, 128)));
    const length = Number(BigInt("0x" + input.slice(at, at + 64)));
    parts.push(bytes(input.slice(at + 64, at + 64 + 2 * length)));
  }
  const proof = Buffer.concat(parts);
  const hashes = [];
  for (let k = 0; k < proof.length; k += B) hashes.push(cast("keccak", hex(proof.subarray(k, Math.min(k + B, proof.length)))));
  // (a block is 4,096 bytes: its hex fits a command line)
  log(`    the judge: batch ${batch.slice(0, 12)}.., an upload of ${proof.length} bytes in ${hashes.length} blocks`);

  await sendTx({ to: judge, data: cast("calldata", "open(bytes32,bytes32,bytes,bytes32,bytes32)", batch, upload, header, w, entries) });
  const initial = (await call(judge, cast("calldata", "initialState(bytes,bytes32)", header, w))).replace(/^0x/, "");
  let state = "0x" + initial.slice(128, 128 + 2 * Number(BigInt("0x" + initial.slice(64, 128))));
  let [fpos, bpos] = [0, proof.length];
  let gas = 0;
  for (let calls = 0; calls < 3000; calls++) {
    if ((await verdict()) !== 0) break;
    const phase = Number(BigInt(word(state, 1)));
    const stage = address(await call(verifier, cast("calldata", "stageOf(uint256)", String(phase))));
    // What one unit reads, from the stage itself; a trial that reverts is a content error the judge will record.
    const rest = hex(proof.subarray(fpos, bpos));
    let planned = null;
    try {
      const out = await call(stage, encode("trial(bytes,bytes,bytes,bytes,uint256)", [{ bytes: state }, { bytes: rest }, { bytes: rest }, { bytes: "0x" }, { uint: 1 }]));
      const o = out.replace(/^0x/, "");
      const at = 2 * Number(BigInt("0x" + o.slice(0, 64)));
      const length = 2 * Number(BigInt("0x" + o.slice(at, at + 64)));
      const next = "0x" + o.slice(at + 64, at + 64 + length);
      planned = { next, fr: Number(BigInt("0x" + o.slice(64, 128))), br: Number(BigInt("0x" + o.slice(128, 192))) };
    } catch { /* content */ }
    const blocks = hashes.length;
    let wide = 4;
    for (;;) {
      const fa = Math.floor(fpos / B);
      const bEnd = bpos === 0 ? 0 : Math.ceil(bpos / B);
      let fEnd = planned ? Math.max(Math.ceil((fpos + planned.fr) / B), fa + 1) : fa + wide;
      let ba = planned ? Math.min(Math.floor((bpos - planned.br) / B), Math.max(bEnd - 1, 0)) : bEnd - wide;
      fEnd = Math.min(fEnd, blocks);
      ba = Math.max(ba, 0);
      const front = hex(proof.subarray(fa * B, Math.min(fEnd * B, proof.length)));
      const back = hex(proof.subarray(ba * B, Math.min(bEnd * B, proof.length)));
      const data = encode(
        "advance(bytes32,bytes,(uint256,uint256,uint256,uint256),bytes32[],bytes,bytes,uint256)",
        [{ word: batch }, { bytes: state }, { tuple: [fpos, bpos, fa, ba] }, { words: hashes }, { bytes: front }, { bytes: back }, { uint: 1 }],
      );
      try {
        gas += Number((await sendTx({ to: judge, data })).gasUsed);
        break;
      } catch (e) {
        if (wide >= blocks) throw e;
        // A window short of what the unit reads (`SliceShort`): wider, and try again.
        planned = null;
        wide *= 2;
      }
    }
    if (!planned) continue;
    [state, fpos, bpos] = [planned.next, fpos + planned.fr, bpos - planned.br];
    const sealed = await call(judge, cast("calldata", "sessions(bytes32)", batch));
    if (BigInt(sealed) === 1n) return { verdict: "claimed", gas };
  }
  return { verdict: await verdict(), gas };
}

module.exports = { judgeBatch, encode };
