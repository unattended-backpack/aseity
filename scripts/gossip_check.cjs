// Operators of one hub over the gossip network, as pages with a wallet would drive them (`make test-gossip`).
//
// Every operator reads every machine's queue off the chain: messages posted through the vaults, and the markers of
// posted batches, whose entries are the uploads' calldata. So operators pass each other no message: a Brainfuck
// program handed to one, whole, is made an entry of that operator's next batch, and every operator reads it once
// the batch is posted. What the network carries is work: which proofs an operator holds, the run it settles next,
// proofs, and spans.
//
// `node scripts/gossip_check.cjs net <state file> <page A> <page B> <page C>`: three operators find each other
// through A alone. A deposit is posted; C, asked at once, proves a root over it. A program handed to A is made an
// entry, which A posts as a batch; a deposit handed over off the chain is refused. A and B, asked at once, prove the
// same root; C's lands first, and A's lands the rest. A root that lands while another operator proves leaves that
// operator's landing in place. Then two more messages are posted and proven by all three, and the proof of one is
// spoiled in every operator's files (PROOF_DIRS) for the late operator to be sent.
//
// `node scripts/gossip_check.cjs late <state file> <page A> <page B> <page C> <page D>`: D, started late, finds
// all three, takes the good proof from a peer instead of proving it, refuses the spoiled one and proves that message
// itself, and settles both; every operator follows.
// `fold1`, `restart` and `fold2 <state file> <pages A to E, or A to F>`: E, told of no one, is a network of its own.
// Each side is handed work on a Brainfuck machine of its own (E on the first, A on the second, East), and each posts
// it as a batch, which both sides read off the chain. E, restarted, proves a root over its side's machine and keeps
// its span. Then F, told of A and E, joins the two: A takes E's span in the place of proving that machine's run, and
// lands one root over both sides' work; every operator follows.
// Run it on an instance of your own: it posts and settles.
const path = require("path");
const fs = require("fs");
const W = require(path.join(__dirname, "../target/wasm-node/replica.js"));
const [phase, statePath, ...bases] = process.argv.slice(2);
// A machine's move in a root: a run cut at a checkpoint is two steps, the second from where the first ends.
// Each machine's first and last step of a root (one each unless its run was cut at a checkpoint).
const firstSteps = (root) => root.steps.filter((s, k) => !root.steps.slice(0, k).some((t) => t.machine === s.machine));
const lastSteps = (root) => root.steps.filter((s, k) => !root.steps.slice(k + 1).some((t) => t.machine === s.machine));
const spanOf = (root, machine) => {
  const steps = root.steps.filter((s) => s.machine === machine);
  return steps.length ? { ...steps.at(-1), before: steps[0].before } : undefined;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (ok, what) => { console.log(`${ok ? "ok  " : "FAIL"} ${what}`); if (!ok) failed += 1; };
const text = (s) => new TextEncoder().encode(s);
const NAMES = ["A", "B", "C", "D", "E", "F"];

// Poll until `test` gives something, or fail after `seconds`.
const until = async (what, test, seconds) => {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const got = await test().catch(() => null);
    if (got) return got;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(500);
  }
};

class Operator {
  constructor(base, name) { Object.assign(this, { base, name, frames: [], waiters: [] }); }
  async open() {
    this.cfg = await (await fetch(this.base + "/config.json")).json();
    if (process.env.EXPECT_HUB && process.env.EXPECT_HUB.toLowerCase() !== String(this.cfg.hub).toLowerCase()) throw new Error(`the page at ${this.base} is of another hub`);
    this.ws = new WebSocket(this.cfg.ws);
    this.ws.addEventListener("message", (event) => {
      const frame = JSON.parse(event.data);
      this.frames.push(frame);
      for (const w of [...this.waiters]) if (w.test(frame)) { this.waiters.splice(this.waiters.indexOf(w), 1); w.resolve(frame); }
    });
    await new Promise((resolve, reject) => { this.ws.addEventListener("open", resolve); this.ws.addEventListener("error", () => reject(new Error(`no WebSocket at ${this.cfg.ws}`))); });
  }
  next(what, test, seconds = 300) {
    return new Promise((resolve, reject) => {
      const already = this.frames.find(test);
      if (already) return resolve(already);
      this.waiters.push({ test, resolve });
      setTimeout(() => reject(new Error(`${this.name}: timed out waiting for ${what}`)), seconds * 1000);
    });
  }
  say(frame) { this.ws.send(JSON.stringify(frame)); }
  async state() { return (await fetch(this.base + "/api/state")).json(); }
  // A Brainfuck program handed over whole: the operator makes it an entry of its next batch.
  async hand(machine, first, second) {
    const mark = this.frames.length;
    this.say({ type: "submit", machine, first: W.toHex(first), second: W.toHex(second) });
    return this.next("an answer to submit", (f) => this.frames.indexOf(f) >= mark && (f.type === "entry" || (f.type === "error" && f.about === "submit")), 120);
  }
  async settle() {
    const t0 = Date.now();
    const mark = this.frames.length;
    this.say({ type: "settle" });
    const found = await this.next("the root", (f) => this.frames.indexOf(f) >= mark && (f.type === "root" || (f.type === "error" && f.about === "settle")), 600);
    if (found.type !== "root") throw new Error(`${this.name} settle: ${found.message}`);
    console.log(`${this.name} asked: root ${found.id} ${((Date.now() - t0) / 1000).toFixed(1)} s after asking: ${found.steps.length} machines, ${found.transactions.length} transactions`);
    return found;
  }
}

(async () => {
  const ops = bases.map((base, k) => new Operator(base, NAMES[k]));
  for (const op of ops) await op.open();
  const [A] = ops;
  const cfg = A.cfg;
  const rpc = async (method, params) => {
    const r = await fetch(cfg.rpc, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const j = await r.json();
    if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
    return j.result;
  };
  // A reader of the chain alone: the hub's logs, each Marker log with its batch's entries for the machine
  // (`batchEntries`): the appendEntry calls of the upload the Messages log of the same transaction names.
  const uploads = "0x" + (await rpc("eth_call", [{ to: cfg.hub, data: (await rpc("web3_sha3", ["0x" + Buffer.from("uploads()").toString("hex")])).slice(0, 10) }, "latest"])).slice(26, 66);
  const entryTopic = await rpc("web3_sha3", ["0x" + Buffer.from("Entry(bytes32,uint256,uint256,uint256,bytes32)").toString("hex")]);
  const chainLogs = async (replica) => {
    const logs = await rpc("eth_getLogs", [{ address: cfg.hub, fromBlock: "0x" + cfg.from.toString(16), toBlock: "latest" }]);
    const [marker, messages] = JSON.parse(replica.topics()).slice(6, 8).map((t) => t.toLowerCase());
    const uploadOf = new Map(logs.filter((l) => (l.topics[0] || "").toLowerCase() === messages).map((l) => [l.transactionHash, "0x" + l.data.slice(2, 66)]));
    for (const log of logs) {
      if ((log.topics[0] || "").toLowerCase() !== marker) continue;
      const upload = uploadOf.get(log.transactionHash);
      if (!upload) continue;
      const found = await rpc("eth_getLogs", [{ address: uploads, fromBlock: "0x" + cfg.from.toString(16), toBlock: "latest", topics: [entryTopic, upload, log.topics[1]] }]);
      log.batchEntries = [];
      for (const e of found) log.batchEntries.push((await rpc("eth_getTransactionByHash", [e.transactionHash])).input);
    }
    return logs;
  };
  const account = (await rpc("eth_accounts", []))[5];
  const sendTx = async (tx) => {
    const value = tx.value ?? "0x0";
    const gas = tx.gas ?? "0x" + Math.ceil(Number(await rpc("eth_estimateGas", [{ from: account, to: tx.to, data: tx.data, value }])) * 1.2).toString(16);
    const fee = "0x" + (2n * BigInt(await rpc("eth_gasPrice", [])) + 1n).toString(16);
    const hash = await rpc("eth_sendTransaction", [{ from: account, to: tx.to, data: tx.data, value, gas, maxFeePerGas: fee, maxPriorityFeePerGas: "0x1" }]);
    for (;;) {
      const receipt = await rpc("eth_getTransactionReceipt", [hash]);
      if (receipt) {
        if (receipt.status !== "0x1") throw new Error(`transaction ${hash} reverted`);
        return { hash, gas: Number(receipt.gasUsed) };
      }
      await sleep(250);
    }
  };
  const selector = (await rpc("web3_sha3", [W.toHex(Buffer.from("machines(uint256)"))])).slice(0, 10);
  const held = async (machine) => "0x" + (await rpc("eth_call", [{ to: cfg.hub, data: selector + machine.toString(16).padStart(64, "0") }, "latest"])).slice(66, 130);
  // A post goes through the machine's vault (its creator), holding the wei sent: a deposit's 100.
  const post = async (machine, a, b, value = "0x0") => {
    const vault = (await ops[0].state()).hub.machines[machine].creator;
    const sent = await sendTx({ to: vault, data: W.postCalldata(a, b), value });
    for (const op of ops) op.say({ type: "posted", tx: sent.hash });
    return sent;
  };
  // The entries an operator pools, posted as one batch: the operator proves the aggregate, this account sends the
  // upload, the entries, the close and the post, and every operator is told.
  const postEntries = async (op, label) => {
    const mark = op.frames.length;
    op.say({ type: "post-entries" });
    const batch = await op.next("the batch", (f) => op.frames.indexOf(f) >= mark && (f.type === "batch" || (f.type === "error" && f.about === "post-entries")), 900);
    if (batch.type !== "batch") throw new Error(`${op.name} post-entries: ${batch.message}`);
    let last;
    for (const tx of batch.transactions) last = await sendTx(tx);
    for (const o of ops) o.say({ type: "posted", tx: last.hash });
    console.log(`${op.name} posted ${label}: a batch of ${batch.entries}, an aggregate proven in ${batch.seconds.toFixed(1)} s`);
    return batch;
  };
  const reader = async () => {
    const r = new W.Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps));
    r.takeLogs(JSON.stringify(await chainLogs(r)));
    return r;
  };
  const both = (f) => f.machines.filter((m) => m.kind === "brainfuck").length >= 2 && f.machines.some((m) => m.kind === "coins");
  for (const op of ops) await op.next("a status with both machines", (f) => f.type === "status" && f.synced && both(f), 120);
  const kinds = (await A.state()).hub.machines.map((m) => m.kind);
  const [bf, cs, east] = [kinds.indexOf("brainfuck"), kinds.indexOf("coins"), kinds.lastIndexOf("brainfuck")];
  const ALICE = new Uint8Array(32).fill(0xa1);
  const alice = W.publicKey(cfg.chain, Buffer.from(String(cfg.hub).slice(2), "hex"), cs, ALICE);
  const output = (r, machine) => Buffer.from((JSON.parse(r.state()).machines[machine].tip.output_tail ?? "0x").slice(2), "hex").toString();
  const peerOf = {};
  for (const op of ops) peerOf[op.name] = (await op.state()).gossip?.peer;
  check(ops.every((op) => peerOf[op.name]), `every operator is on the network: ${ops.map((op) => `${op.name} ${String(peerOf[op.name]).slice(-8)}`).join(", ")}`);

  // Every operator, once it settles: nothing unsettled, no alarm.
  const settledAll = (what, seconds = 120) => Promise.all(ops.map((op) => until(`${op.name} to follow ${what}`, async () => {
    const s = await op.state();
    return s.hub.unsettled === 0 && s.alarm === null && s;
  }, seconds)));
  const values = (r, key) => JSON.parse(r.owned(cs, key)).map(([, v]) => Number(v)).sort((a, b) => a - b);
  const DEPOSIT = "0x64";

  if (phase === "net") {
    const [, B, C] = ops;
    // C was told of A alone: it finds B through A.
    const peers = await Promise.all(ops.map((op) => until(`${op.name} to have two peers`, async () => {
      const s = await op.state();
      return s.gossip.peers.length >= 2 && s.gossip.peers;
    }, 120)));
    check(peers[2].includes(peerOf.B), "C, told of A alone, found B through it");

    // On the chain: Alice mints. C is asked at once, and its root carries the mint alone.
    await post(cs, W.mintMessage(alice, crypto.getRandomValues(new Uint8Array(16))), new Uint8Array(0), DEPOSIT);
    for (const op of ops) await until(`${op.name} to see the mint`, async () => (await op.state()).hub.timeline.some((e) => e.machine === cs), 60);
    const rootC = C.settle();
    await until("C to take up its settlement", async () => (await C.state()).landing, 30);

    // Off the chain: a Brainfuck program, whole, handed to A, which makes it an entry and posts it in a batch: every
    // operator reads it off the chain. A deposit off the chain is refused: it holds no wei. The first batch a machine
    // sees refuses every entry, so A's first batch primes the machine and the program goes in the next.
    const primer = await A.hand(bf, text(",[.,]"), text("primer"));
    check(primer.type === "entry", `A makes a Brainfuck program handed over whole an entry: ${primer.message ?? primer.word}`);
    await postEntries(A, "a priming batch");
    const handed = await A.hand(bf, text(",[.,]"), text("alice"));
    check(handed.type === "entry" && handed.timely, "A takes a second program, inside the machine's window now");
    const offChain = await C.hand(cs, W.mintMessage(alice, crypto.getRandomValues(new Uint8Array(16))), new Uint8Array(0));
    check(offChain.type === "error" && /vault/.test(offChain.message), `C refuses a deposit off the chain: ${offChain.message}`);
    await postEntries(A, "the program");
    await Promise.all(ops.map((op) => until(`${op.name} to read both batches`, async () => (await op.state()).hub.timeline.filter((e) => e.machine === bf && e.source === "marker").length === 2, 60)));
    check(true, "B and C read A's two batches off the chain");

    // A and B are asked at once: their runs are the chain's queues, and they prove one root.
    const [rootA, rootB] = await Promise.all([A.settle(), B.settle()]);
    check(rootA.id === rootB.id, `A and B, asked at once, prove the same root: ${rootB.id}`);
    const told = await until("A to hear B's run", async () => (await A.state()).gossip.runs.find((r) => r.peer === peerOf.B && r.machine === bf), 30);
    check(told.count === 2, `A heard B announce its run: ${told.count} messages from ${told.settled.slice(0, 10)}`);

    // C's root lands first: the mint alone. A's root, over the mint and the Brainfuck machine's batches, lands next:
    // its step for the coins machine is skipped, the hub having moved it, and the rest applies.
    const first = await rootC;
    for (const tx of first.transactions) await sendTx(tx);
    const stepC = spanOf(first, cs);
    check(stepC && (await held(cs)) === stepC.after, "C's root, the queued mint alone, lands first");
    for (const tx of rootA.transactions) await sendTx(tx);
    const stepA = spanOf(rootA, bf);
    check(stepA && (await held(bf)) === stepA.after && (await held(cs)) === stepC.after, "A's root lands its Brainfuck step after it, the coins step skipped");
    const states = await settledAll("the settlements");
    check(true, "A, B and C each show everything settled, no alarm");
    const timeline = (s) => JSON.stringify(s.hub.timeline.map((e) => [e.machine, e.id, e.status]));
    check(states.every((s) => timeline(s) === timeline(states[0])), "the three agree on every message");
    const r = await reader();
    check(JSON.stringify(values(r, alice)) === "[100]" && output(r, bf).endsWith("alice"),
      `a reader of the chain alone: Alice ${values(r, alice)}, the program echoed ${output(r, bf)}`);

    // A race that lands while the other is still proving: C's next root is made ready and all of it sent but its
    // settle; A is asked, with a message posted meanwhile; C's settle lands. A's landing stays in place, and lands
    // the rest from where C left the machine.
    await post(bf, text(",[.,]"), text("posted"));
    for (const op of ops) await until(`${op.name} to see the new post`, async () => (await op.state()).hub.unsettled === 1, 60);
    const rootC3 = await C.settle();
    for (const tx of rootC3.transactions.slice(0, -1)) await sendTx(tx);
    await post(bf, text(",[.,]"), text("meanwhile"));
    for (const op of ops) await until(`${op.name} to see the second post`, async () => (await op.state()).hub.unsettled === 2, 60);
    const rootA3 = A.settle();
    await sendTx(rootC3.transactions[rootC3.transactions.length - 1]);
    const stepC3 = spanOf(rootC3, bf);
    const rest = await rootA3;
    const stepA3 = spanOf(rest, bf);
    // A Brainfuck leaf proves in a second or two, so A's root may start where C's ended (C landed before A proved)
    // or where C's started (A proved first, and its root then starts where the hub no longer stands).
    if (stepA3.before === stepC3.after) {
      for (const tx of rest.transactions) await sendTx(tx);
      check((await held(bf)) === stepA3.after, "a settlement that lands while A is proving leaves A's landing in place: A's root starts where C's ended, and lands");
    } else {
      check(stepA3.before === stepC3.before, "A's root starts where C's started: A proved before C landed");
      const again = await A.settle();
      for (const tx of again.transactions) await sendTx(tx);
      check((await held(bf)) === spanOf(again, bf).after, "asked again, A's root starts where C's ended, and lands");
    }
    await settledAll("the settlement after the race");
    check(true, "every operator follows it, no alarm");

    // Two more, posted; all three prove both. The coins one's proof is then spoiled in every operator's files.
    await post(bf, text(",[.,]"), text("late"));
    await post(cs, W.mintMessage(alice, crypto.getRandomValues(new Uint8Array(16))), new Uint8Array(0), DEPOSIT);
    const proven = await Promise.all(ops.map((op) => until(`${op.name} to prove the two`, async () => {
      const s = await op.state();
      const open = s.hub.timeline.filter((e) => e.status !== "settled");
      return open.length === 2 && open.every((e) => e.status === "proven") && open;
    }, 400)));
    const bfId = proven[0].find((e) => e.machine === bf).id;
    const csId = proven[0].find((e) => e.machine === cs).id;
    check(true, `all three proved machine ${bf} message ${bfId} and machine ${cs} message ${csId}`);
    let spoiled = 0;
    for (const dir of (process.env.PROOF_DIRS || "").split(",").filter(Boolean)) {
      const file = path.join(dir, "proofs", `${cs}-${csId}.json`);
      if (!fs.existsSync(file)) continue;
      const frame = JSON.parse(fs.readFileSync(file, "utf8"));
      const at = Math.floor(frame.node.length * 0.6);
      frame.node = frame.node.slice(0, at) + (frame.node[at] === "0" ? "1" : "0") + frame.node.slice(at + 1);
      fs.writeFileSync(file, JSON.stringify(frame));
      spoiled += 1;
    }
    check(spoiled === 3, `the proof of ${csId} is spoiled in all ${spoiled} operators' files`);
    fs.writeFileSync(statePath, JSON.stringify({ bf, cs, bfId, csId }));
  } else if (phase === "late") {
    const D = ops[3];
    const saved = JSON.parse(fs.readFileSync(statePath, "utf8"));
    const peers = await until("D to find all three", async () => {
      const s = await D.state();
      return s.gossip.peers.length >= 3 && s.gossip.peers;
    }, 120);
    check(["A", "B", "C"].every((n) => peers.includes(peerOf[n])), "D, told of A alone, found A, B and C");
    await until("D to prove the two", async () => {
      const s = await D.state();
      const open = s.hub.timeline.filter((e) => e.status !== "settled");
      return open.length === 2 && open.every((e) => e.status === "proven");
    }, 600);
    const log = fs.readFileSync(process.env.LATE_LOG, "utf8");
    check(new RegExp(`machine ${saved.bf}: message ${saved.bfId} was proven by peer`).test(log), `D took the proof of ${saved.bfId} from a peer instead of proving it`);
    check(!new RegExp(`machine ${saved.cs}: message ${saved.csId} was proven by peer`).test(log) && /sent a proof that failed the checks/.test(log),
      `D refused the spoiled proof of ${saved.csId}, set the peer aside, and proved the message itself`);
    check((await D.state()).gossip.fetched >= 1, "D's status counts the proof fetched");
    const root = await D.settle();
    check(root.steps.some((s) => s.machine === saved.cs) && root.steps.some((s) => s.machine === saved.bf), "D's root carries the two posted");
    for (const tx of root.transactions) await sendTx(tx);
    for (const s of lastSteps(root)) check((await held(s.machine)) === s.after, `machine ${s.machine}: the hub holds what D's root proved`);
    await settledAll("D's settlement");
    check(true, "A, B, C and D each show everything settled, no alarm");
    const r = await reader();
    check(JSON.stringify(values(r, alice)) === "[100,100]", `Alice holds her two deposits: ${values(r, alice)}`);
    for (const op of ops) {
      const s = await op.state();
      check(s.hub.machines.every((m) => !m.prover?.broken), `${op.name}: no prover broken`);
    }
  } else if (phase === "fold1") {
    // E was started told of no one: a network of its own. Each side is handed work on a machine of its own, and
    // posts it as a batch, which both sides read off the chain: the chain is not partitioned, the work is.
    const E = ops[4];
    await sleep(5000);
    check((await E.state()).gossip.peers.length === 0, "E, told of no one, hears no operator: the network is partitioned");
    const west = await E.hand(bf, text(",[.,]"), text("west"));
    const wind = await E.hand(bf, text(",[.,]"), text("wind"));
    check(west.type === "entry" && wind.type === "entry", "E takes two Brainfuck programs, as entries");
    await postEntries(E, "its two programs");
    // On the other side, a program on the second Brainfuck machine, East, handed to A: East's first batch primes it.
    await A.hand(east, text(",[.,]"), text("primer"));
    await postEntries(A, "East's priming batch");
    const mint = await A.hand(east, text(",[.,]"), text("east"));
    check(mint.type === "entry", "A takes a program for East");
    await postEntries(A, "East's program");
    for (const op of [A, E]) await until(`${op.name} to read every batch`, async () => (await op.state()).hub.timeline.filter((e) => e.source === "marker" && (e.machine === bf || e.machine === east)).length >= 5, 60);
    check(true, "both sides read every batch off the chain");
    fs.writeFileSync(statePath, JSON.stringify({ bf, cs: east }));
  } else if (phase === "restart") {
    // E was stopped and started again, alone: it reads its machines' queues off the chain again.
    const E = ops[4];
    const saved = JSON.parse(fs.readFileSync(statePath, "utf8"));
    const { bf } = saved;
    await until("E to read the chain", async () => (await E.state()).hub.machines.length > 0 && (await E.state()).hub.unsettled > 0, 60);
    check((await E.state()).gossip.peers.length === 0, "E, restarted and still alone, reads its side's batch off the chain again");
    // E settles its side's work as far as a root, and keeps the span it joined. It is not landed.
    const rootE = await E.settle();
    check(rootE.steps.some((st) => st.machine === bf), `E's root covers its side's machine: ${rootE.id}`);
    // SPOIL_SPAN: E's span is spoiled in its files, for A to refuse once the networks are joined.
    if (process.env.SPOIL_SPAN) {
      const dir = path.join(process.env.SPAN_DIR, "spans");
      const files = fs.readdirSync(dir).filter((f) => f.startsWith(`${bf}-`) && f.endsWith(".json"));
      for (const f of files) {
        const frame = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
        const at = Math.floor(frame.node.length * 0.6);
        frame.node = frame.node.slice(0, at) + (frame.node[at] === "0" ? "1" : "0") + frame.node.slice(at + 1);
        fs.writeFileSync(path.join(dir, f), JSON.stringify(frame));
      }
      check(files.length >= 1, `E's span is spoiled in its files (${files.length})`);
    }
    fs.writeFileSync(statePath, JSON.stringify({ ...saved, rootE: rootE.id }));
  } else if (phase === "fold2") {
    // F was started told of A and E: the two networks are one.
    const [, , , , E, F] = ops;
    const saved = JSON.parse(fs.readFileSync(statePath, "utf8"));
    await until("A to find E", async () => (await A.state()).gossip.peers.includes(peerOf.E), 120);
    check(true, `A found E through F (${String(peerOf.F).slice(-8)}), told of both`);
    // A is asked: one root over both sides' work. E's side's machine is E's span, not proven again.
    const leavesOf = async () => (await A.state()).hub.machines[saved.bf].prover?.leaves ?? 0;
    const leavesBefore = await leavesOf();
    const root = await A.settle();
    check(root.steps.some((s) => s.machine === saved.bf) && root.steps.some((s) => s.machine === saved.cs),
      `A's root covers both machines, both sides' work: ${root.id}`);
    const log = fs.readFileSync(process.env.FOLD_LOG, "utf8");
    const leavesAfter = await leavesOf();
    if (process.env.SPOIL_SPAN) {
      check(new RegExp(`machine ${saved.bf}: the span peer ${peerOf.E} sent does not verify`).test(log) && /sent a proof that failed the checks|its offers are ignored/.test(log),
        "A refused E's spoiled span and set E aside");
      check(leavesAfter > leavesBefore, `A proved that machine's run itself (${leavesBefore} leaves of that machine before, ${leavesAfter} after)`);
    } else {
      check(new RegExp(`machine ${saved.bf}: \\d+ messages were proven by peer ${peerOf.E} as one span`).test(log),
        "A took E's span of that machine's run in the place of its leaves and the join over them");
      const [netA, netE] = [(await A.state()).network, (await E.state()).network];
      check(netA.spans >= 1 && netE.spans_served >= 1, `the status counts it: A has taken ${netA.spans} spans from peers, E has served ${netE.spans_served}`);
    }
    for (const tx of root.transactions) await sendTx(tx);
    for (const s of lastSteps(root)) check((await held(s.machine)) === s.after, `machine ${s.machine}: the hub holds what A's root proved`);
    await settledAll("A's root over both sides");
    check(true, "all six operators show everything settled, no alarm: one landing settled both sides");
    const r = await reader();
    check(output(r, saved.bf).endsWith("westwind") && output(r, saved.cs).endsWith("east"),
      `a reader of the chain alone runs every program: ${output(r, saved.bf)}, ${output(r, saved.cs)}`);
    for (const op of ops) {
      const s = await op.state();
      check(s.hub.machines.every((m) => !m.prover?.broken), `${op.name}: no prover broken`);
    }
    // E's span starts where the hub no longer stands: no one can use it again, and E deletes it.
    const spans = path.join(process.env.SPAN_DIR, "spans");
    await until("E to delete its spent span", async () => !fs.readdirSync(spans).some((f) => f.startsWith(`${saved.bf}-`)), 60);
    check(/spans of runs the hub has moved past were deleted/.test(fs.readFileSync(process.env.E_LOG, "utf8")), "E deleted its span once the hub moved past where it starts");
    void F;
  } else {
    throw new Error(`no phase ${phase}`);
  }
  for (const op of ops) op.ws.close();
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error("FAIL " + e.message); process.exit(1); });
