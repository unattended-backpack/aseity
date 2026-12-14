// Operators of one hub over the gossip network, as pages with a wallet would drive them (`make test-gossip`).
//
// `node scripts/gossip_check.cjs net <state file> <page A> <page B> <page C>`: three operators find each other
// through A alone; a message handed to one reaches the pools of the others; one the machine takes only posted, or
// only as a batch's entry, is refused. A and
// B, asked at once, prove the same root; C's root, asked first and carrying less, lands first, and A and B keep
// after it what their runs carried; A and C, asked at once, prove one root again, and every operator
// follows it. A root that lands while another operator
// proves leaves that operator's run in place, and its root lands the rest. A settled program handed over again is
// taken. Every message handed over is a Brainfuck program, whole: since step 6c a coins transfer is an entry of a
// posted batch, which operators pool each for itself and never gossip. Then two more messages are posted and proven by all
// three, and the proof of one is spoiled in every operator's files (PROOF_DIRS) for the late operator to be sent.
//
// `node scripts/gossip_check.cjs late <state file> <page A> <page B> <page C> <page D>`: D, started late, finds
// all three, pulls the repost from their pools, takes the good proof from a peer instead of proving it, refuses
// the spoiled one and proves that message itself, and settles all three; every operator follows.
// `fold1` and `fold2 <state file> <pages A to E, or A to F>`: E, told of no one, is a network of its own. Each side
// is handed work on a Brainfuck machine of its own (E on the first, A on the second, East), and E proves a root over its side's. Then F, told of A and E, joins the
// two: A pulls E's programs (which E had taken into its run), takes E's span of them in the place of proving
// them, and lands one root over both sides' work; every operator follows.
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
  async hand(machine, first, second, witnessed) {
    const mark = this.frames.length;
    this.say({ type: "submit", machine, first: W.toHex(first), second: W.toHex(second), witnessed });
    return this.next("an answer to submit", (f) => this.frames.indexOf(f) >= mark && (f.type === "submitted" || (f.type === "error" && f.about === "submit")), 30);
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
  // A reader of the chain alone: the hub's logs, each Staged log with the Hub.stage calls of its transaction, which
  // hold the entries the log does not (the transaction's input, or a trace when a contract made the call).
  const chainLogs = async (replica) => {
    const logs = await rpc("eth_getLogs", [{ address: cfg.hub, fromBlock: "0x" + cfg.from.toString(16), toBlock: "latest" }]);
    const staged = JSON.parse(replica.topics())[3].toLowerCase();
    const seen = new Map();
    for (const log of logs) {
      if ((log.topics[0] || "").toLowerCase() !== staged) continue;
      if (!seen.has(log.transactionHash)) {
        const tx = JSON.stringify(await rpc("eth_getTransactionByHash", [log.transactionHash]));
        const trace = replica.stagesDirectly(tx) ? undefined : JSON.stringify(await rpc("debug_traceTransaction", [log.transactionHash, { tracer: "callTracer" }]));
        seen.set(log.transactionHash, JSON.parse(replica.stageCalls(tx, trace)));
      }
      log.stageCalls = seen.get(log.transactionHash);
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
  const echo = (r, machine, id) => Buffer.from((JSON.parse(r.message(machine, id) ?? "null")?.output ?? "0x").slice(2), "hex").toString();
  const peerOf = {};
  for (const op of ops) peerOf[op.name] = (await op.state()).gossip?.peer;
  check(ops.every((op) => peerOf[op.name]), `every operator is on the network: ${ops.map((op) => `${op.name} ${String(peerOf[op.name]).slice(-8)}`).join(", ")}`);

  // Every operator, once it settles: nothing unsettled, nothing pooled, no alarm.
  const settledAll = (what, seconds = 120) => Promise.all(ops.map((op) => until(`${op.name} to follow ${what}`, async () => {
    const s = await op.state();
    return s.hub.unsettled === 0 && s.hub.pool.length === 0 && s.alarm === null && s;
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
    const coin = await until("Alice's coin", async () => {
      const mine = JSON.parse((await reader()).owned(cs, alice));
      return mine.length && mine[mine.length - 1][0];
    }, 30);
    for (const op of ops) await until(`${op.name} to see the mint`, async () => (await op.state()).hub.timeline.some((e) => e.machine === cs), 60);
    const rootC = C.settle();
    await until("C to take up its settlement", async () => (await C.state()).landing, 30);

    // Off the chain: a Brainfuck program, whole, handed to A, and another handed to B. (A deposit is posted through
    // the vault, holding its wei; a coins transfer is a batch's entry: neither goes off the chain.)
    void coin;
    const pay = { first: text(",[.,]"), second: text("alice") };
    const t0 = Date.now();
    const handed = await A.hand(bf, pay.first, pay.second, false);
    check(handed.type === "submitted", `A takes a Brainfuck program whole: ${handed.id}`);
    const pooled = (op, id) => until(`${op.name}'s pool to hold ${id}`, async () => (await op.state()).hub.pool.some((p) => p.id === id), 30);
    await Promise.all([pooled(B, handed.id), pooled(C, handed.id)]);
    check(true, `B and C hold it in their pools ${((Date.now() - t0) / 1000).toFixed(1)} s later`);
    const minted = await B.hand(bf, text(",[.,]"), text("bob"), false);
    check(minted.type === "submitted", "B takes a Brainfuck program whole");
    await Promise.all([pooled(A, minted.id), pooled(C, minted.id)]);
    check(true, "A and C hold the program");
    const refused = await C.hand(bf, pay.first, text("witnessed"), true);
    check(refused.type === "error" && /posted whole/.test(refused.message), `C refuses a Brainfuck message witnessed: ${refused.message}`);
    const offChain = await C.hand(cs, W.mintMessage(alice, crypto.getRandomValues(new Uint8Array(16))), new Uint8Array(0), false);
    check(offChain.type === "error" && /vault/.test(offChain.message), `C refuses a deposit off the chain: ${offChain.message}`);
    for (const op of ops) check((await op.state()).hub.pool.length === 2, `${op.name}'s pool holds the two, and nothing else`);

    // A and B are asked at once. Each sorts the same pool after the same queue, by hash(S, commitment) for the
    // same S: they build one history, and prove one root.
    const [rootA, rootB] = await Promise.all([A.settle(), B.settle()]);
    check(rootA.id === rootB.id, `A and B, asked at once, prove the same root: ${rootB.id}`);
    const told = await until("A to hear B's run", async () => (await A.state()).gossip.runs.find((r) => r.peer === peerOf.B && r.machine === bf), 30);
    check(told.count === 2, `A heard B announce its run: ${told.count} messages from ${told.settled.slice(0, 10)}`);

    // C's root lands first: it carried the mint alone, which is where A's and B's runs began: they keep the two
    // they carried after it, sorted by hash(T, commitment) for T the configuration after the mint, as C sorts its
    // own when it next seals. Each operator holds the two, in its pool or its run, and nothing else.
    const first = await rootC;
    for (const tx of first.transactions) await sendTx(tx);
    const stepC = spanOf(first, cs);
    check(stepC && !stepC.batched && (await held(cs)) === stepC.after, "C's root, the queued mint alone, lands first");
    await Promise.all(ops.map((op) => until(`${op.name} to hold the two, and nothing else`, async () => {
      const s = await op.state();
      return s.hub.pool.length + s.hub.unsettled === 2;
    }, 60)));
    check(true, "A, B and C each hold the two, in a pool or a run, with nothing else unsettled");

    // A and C are asked at once: A's two stayed in its run, C's never left its pool. One root still.
    const [again, root] = await Promise.all([A.settle(), C.settle()]);
    check(again.id === root.id, `A and C, asked at once after the race, prove the same root: ${root.id}`);
    const step = spanOf(root, bf);
    check(step && step.batched && root.transactions.some((t) => t.data.startsWith("0x85fd63cd")), "it stages a run carrying the two messages no one posted");
    for (const tx of root.transactions) await sendTx(tx);
    check((await held(bf)) === step.after, "the hub holds what it proved");
    const states = await settledAll("the settlement");
    check(true, "A, B and C each show everything settled, their pools empty, no alarm");
    const timeline = (s) => JSON.stringify(s.hub.timeline.map((e) => [e.machine, e.id, e.status]));
    check(states.every((s) => timeline(s) === timeline(states[0])), "the three agree on every message");
    const r = await reader();
    check(JSON.stringify(values(r, alice)) === "[100]" && echo(r, bf, handed.id) === "alice" && echo(r, bf, minted.id) === "bob",
      `a reader of the chain alone: Alice ${values(r, alice)}, the programs echoed ${echo(r, bf, handed.id)} and ${echo(r, bf, minted.id)}`);

    // A race that lands while the other is still proving: C's next root is made ready and all of it sent but its
    // settle; A is asked, with a message handed over meanwhile; C's settle lands at once. C consumed the start of
    // A's run, so A keeps its run and its landing: the leaf C settled is dropped, and A's root lands the rest from
    // where C left the machine.
    const salt = () => crypto.getRandomValues(new Uint8Array(16));
    void salt;
    await post(bf, text(",[.,]"), text("posted"));
    for (const op of ops) await until(`${op.name} to see the new post`, async () => (await op.state()).hub.unsettled === 1, 60);
    const rootC3 = await C.settle();
    for (const tx of rootC3.transactions.slice(0, -1)) await sendTx(tx);
    // Meanwhile a program, whole, handed to B.
    const meanwhile = await B.hand(bf, text(",[.,]"), text("meanwhile"), false);
    await Promise.all([pooled(A, meanwhile.id), pooled(C, meanwhile.id)]);
    const rootA3 = A.settle();
    await until("A to take the message into its run", async () => (await A.state()).hub.pool.length === 0, 30);
    await sendTx(rootC3.transactions[rootC3.transactions.length - 1]);
    const stepC3 = spanOf(rootC3, bf);
    const rest = await rootA3;
    const stepA3 = spanOf(rest, bf);
    // A Brainfuck leaf proves in a second or two, so A's root may start where C's ended (C landed before A proved)
    // or where C's started (A proved first): either way A's landing takes in what C's did not.
    check(stepA3 && (stepA3.before === stepC3.after || stepA3.before === stepC3.before),
      `a settlement that lands while A is proving leaves A's run and landing in place: A's root starts ${stepA3?.before === stepC3.after ? "where C's ended" : "where C's started"}`);
    for (const tx of rest.transactions) await sendTx(tx);
    check((await held(bf)) === stepA3.after, "A's landing takes in the rest: the hub holds what A's root proved");
    await settledAll("the settlement after the second race");
    check(true, "every operator follows it, its pool empty, no alarm");

    // The settled program, handed over again: a repost is taken, and the app decides what it does.
    const repost = await B.hand(bf, pay.first, pay.second, false);
    check(repost.type === "submitted" && repost.id === handed.id, "the settled program handed over again is taken: a repost is the app's to judge");
    await Promise.all([pooled(A, handed.id), pooled(C, handed.id)]);
    check(true, "and it reaches every pool");
    // A program handed over whole: a Brainfuck message through the pool. It waits, with the repost, for D.
    const program = await A.hand(bf, text(",[.,]"), text("gossiped"), false);
    check(program.type === "submitted", "A takes a Brainfuck message whole");
    await Promise.all([pooled(B, program.id), pooled(C, program.id)]);

    // Two more, posted; all three prove both. The coins one's proof is then spoiled in every operator's files.
    await post(bf, text(",[.,]"), text("late"));
    await post(cs, W.mintMessage(alice, crypto.getRandomValues(new Uint8Array(16))), new Uint8Array(0), DEPOSIT);
    const proven = await Promise.all(ops.map((op) => until(`${op.name} to prove the two`, async () => {
      const s = await op.state();
      const open = s.hub.timeline.filter((e) => e.status !== "settled");
      return open.length === 2 && open.every((e) => e.status === "proven") && open;
    }, 400)));
    void minted;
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
    fs.writeFileSync(statePath, JSON.stringify({ bf, cs, bfId, csId, repost: handed.id, program: program.id }));
  } else if (phase === "late") {
    const D = ops[3];
    const saved = JSON.parse(fs.readFileSync(statePath, "utf8"));
    const peers = await until("D to find all three", async () => {
      const s = await D.state();
      return s.gossip.peers.length >= 3 && s.gossip.peers;
    }, 120);
    check(["A", "B", "C"].every((n) => peers.includes(peerOf[n])), "D, told of A alone, found A, B and C");
    // The repost was handed over before D was started: D has it only by asking its peers for their pools.
    await until("D's pool to hold the repost and the program", async () => {
      const pool = (await D.state()).hub.pool;
      return pool.some((p) => p.id === saved.repost) && pool.some((p) => p.id === saved.program);
    }, 60);
    check(true, "D asked its peers for their pools and holds the repost and the program handed over before it started");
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
    check(root.steps.some((s) => s.machine === saved.cs) && root.steps.some((s) => s.machine === saved.bf && s.batched),
      "D's root carries the repost and the program beside the two posted");
    for (const tx of root.transactions) await sendTx(tx);
    for (const s of lastSteps(root)) check((await held(s.machine)) === s.after, `machine ${s.machine}: the hub holds what D's root proved`);
    await settledAll("D's settlement");
    check(true, "A, B, C and D each show everything settled, their pools empty, no alarm");
    const r = await reader();
    check(JSON.stringify(values(r, alice)) === "[100,100]", `Alice holds her two deposits: ${values(r, alice)}`);
    const run = JSON.parse(r.message(saved.bf, saved.program) ?? "null");
    check(run && run.output === W.toHex(text("gossiped")), `a reader of the chain alone runs the program carried off the chain: it echoed ${Buffer.from((run?.output ?? "0x").slice(2), "hex")}`);
    for (const op of ops) {
      const s = await op.state();
      check(s.hub.machines.every((m) => !m.prover?.broken), `${op.name}: no prover broken`);
    }
  } else if (phase === "fold1") {
    // E was started told of no one: a network of its own. Each side is handed work on a machine of its own.
    const E = ops[4];
    await sleep(5000);
    check((await E.state()).gossip.peers.length === 0, "E, told of no one, hears no operator: the network is partitioned");
    const west = await E.hand(bf, text(",[.,]"), text("west"), false);
    const wind = await E.hand(bf, text(",[.,]"), text("wind"), false);
    check(west.type === "submitted" && wind.type === "submitted", "E takes two Brainfuck programs");
    // On the other side, a program on the second Brainfuck machine, East, handed to A.
    const mint = await A.hand(east, text(",[.,]"), text("east"), false);
    check(mint.type === "submitted", "A takes a program for East");
    await until("B to hold East's program", async () => (await ops[1].state()).hub.pool.some((p) => p.id === mint.id), 30);
    await sleep(2000);
    check(!(await A.state()).hub.pool.some((p) => p.id === west.id) && !(await E.state()).hub.pool.some((p) => p.id === mint.id),
      "neither side has the other's messages");
    fs.writeFileSync(statePath, JSON.stringify({ bf, cs: east, west: west.id, wind: wind.id, mint: mint.id }));
  } else if (phase === "restart") {
    // E was stopped and started again, alone: its pool comes back from its disk, or nowhere.
    const E = ops[4];
    const saved = JSON.parse(fs.readFileSync(statePath, "utf8"));
    const { bf } = saved;
    await until("E to read the chain", async () => (await E.state()).hub.synced !== false && (await E.state()).hub.machines.length > 0, 60);
    await until("E's pool to come back", async () => {
      const pool = (await E.state()).hub.pool;
      return pool.some((p) => p.id === saved.west) && pool.some((p) => p.id === saved.wind);
    }, 60);
    check((await E.state()).gossip.peers.length === 0, "E, restarted and still alone, holds its two programs again: they came back from its disk");
    check(/2 messages a previous run kept are back in the pool/.test(fs.readFileSync(process.env.E_LOG, "utf8")), "E's log says the pool was taken back");
    // E settles its side's work as far as a root, and keeps the span it joined. It is not landed.
    const rootE = await E.settle();
    check(rootE.steps.length >= 1 && rootE.steps.every((st) => st.machine === bf), `E's root covers its side's machine alone: ${rootE.id}`);
    check((await E.state()).hub.pool.length === 0, "E's two programs are in its run, not its pool");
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
    // The programs left E's pool for its run; its file still keeps them, as a run's unsettled messages, which a
    // restart now would put back in the pool.
    await until("E's file to keep its run's programs", async () => {
      const kept = JSON.parse(fs.readFileSync(path.join(process.env.SPAN_DIR, "pool.json"), "utf8")).messages;
      return (await E.state()).hub.pool.length === 0 && kept.length === 2 && kept.every((m) => m.came === null);
    }, 30);
    check(true, "E's pool file keeps the two programs its unsettled run carries");
    fs.writeFileSync(statePath, JSON.stringify({ ...saved, rootE: rootE.id }));
  } else if (phase === "fold2") {
    // F was started told of A and E: the two networks are one.
    const [, , , , E, F] = ops;
    const saved = JSON.parse(fs.readFileSync(statePath, "utf8"));
    await until("A to find E", async () => (await A.state()).gossip.peers.includes(peerOf.E), 120);
    check(true, `A found E through F (${String(peerOf.F).slice(-8)}), told of both`);
    // E's programs were in its run, never its pool: a pool's answer carries what a run carries unsettled.
    await until("A's pool to hold E's programs", async () => {
      const pool = (await A.state()).hub.pool;
      return pool.some((p) => p.id === saved.west) && pool.some((p) => p.id === saved.wind) && pool.some((p) => p.id === saved.mint);
    }, 60);
    check(true, "A holds E's two programs, which E had taken into its unsettled run, beside its own for East");
    await until("E's pool to hold A's program", async () => (await E.state()).hub.pool.some((p) => p.id === saved.mint), 60);
    check(true, "E holds A's program for East");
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
      check(leavesAfter > leavesBefore, `A proved the two programs itself (${leavesBefore} leaves of that machine before, ${leavesAfter} after)`);
    } else {
      check(new RegExp(`machine ${saved.bf}: 2 messages were proven by peer ${peerOf.E} as one span`).test(log),
        "A took E's span of the two programs in the place of their leaves and the join over them");
      check(leavesAfter === leavesBefore, `A proved no leaf of them (${leavesBefore} leaves of that machine before, ${leavesAfter} after)`);
      const [netA, netE] = [(await A.state()).network, (await E.state()).network];
      check(netA.spans >= 1 && netE.spans_served >= 1, `the status counts it: A has taken ${netA.spans} spans from peers, E has served ${netE.spans_served}`);
    }
    for (const tx of root.transactions) await sendTx(tx);
    for (const s of lastSteps(root)) check((await held(s.machine)) === s.after, `machine ${s.machine}: the hub holds what A's root proved`);
    await settledAll("A's root over both sides");
    check(true, "all six operators show everything settled, their pools empty, no alarm: one landing settled both sides");
    const r = await reader();
    const ran = (id) => echo(r, saved.bf, id);
    check(ran(saved.west) === "west" && ran(saved.wind) === "wind" && echo(r, saved.cs, saved.mint) === "east",
      `a reader of the chain alone runs every program: ${ran(saved.west)}, ${ran(saved.wind)}, ${echo(r, saved.cs, saved.mint)}`);
    for (const op of ops) {
      const s = await op.state();
      check(s.hub.machines.every((m) => !m.prover?.broken), `${op.name}: no prover broken`);
    }
    // E's span starts where the hub no longer stands: no one can use it again, and E deletes it.
    const spans = path.join(process.env.SPAN_DIR, "spans");
    await until("E to delete its spent span", async () => !fs.readdirSync(spans).some((f) => f.startsWith(`${saved.bf}-`)), 60);
    check(/spans of runs the hub has moved past were deleted/.test(fs.readFileSync(process.env.E_LOG, "utf8")), "E deleted its span once the hub moved past where it starts");
    void F;
  } else if (phase === "reveal") {
    // A reveal handed to one operator reaches every one. A coins reveal travels alone; a Brainfuck reveal travels
    // with no node, and each peer fetches its poster's node by the reveal's id and checks it before pooling it.
    const os = require("os");
    const { execFileSync } = require("child_process");
    const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "pcs-gossip-reveal-"));
    const hubsettle = path.join(__dirname, "../target/release/hubsettle");
    const handReveal = async (op, frame) => {
      for (let tries = 0; tries < 60; tries++) {
        const mark = op.frames.length;
        op.say({ type: "submit", second: "0x", witnessed: false, ...frame });
        const got = await op.next("an answer to submit", (f) => op.frames.indexOf(f) >= mark && (f.type === "submitted" || (f.type === "error" && f.about === "submit")), 60);
        if (got.type === "submitted" || !/commitment/.test(got.message)) return got;
        await sleep(1000);
      }
      return { type: "error", message: "the commitment was never read" };
    };
    const pooledEverywhere = (id, seconds) => Promise.all(ops.map((op) => until(`${op.name}'s pool to hold reveal ${id}`, async () => {
      const s = await op.state();
      return s.hub.pool.some((p) => p.id === id) || s.hub.timeline.some((e) => e.id === id);
    }, seconds)));

    const body = W.mintMessage(alice, crypto.getRandomValues(new Uint8Array(16)));
    const bodyHex = "0x" + Buffer.from(body).toString("hex");
    const hollow = execFileSync(hubsettle, ["hollow-commit", bodyHex]).toString().trim();
    await post(cs, new Uint8Array(0), Buffer.from(hollow.slice(2), "hex"), "0x6");
    // The reveal names the escrow's entry its commitment went into: the open one holding its 6 wei, once A reads it.
    const coinsEntry = await until("A to read the coins commitment", async () =>
      ((await A.state()).hub.machines[cs].escrow || []).find((e) => e.value === "6"), 90);
    const coinsReveal = await handReveal(A, { machine: cs, first: bodyHex, reveal: hollow, entry: coinsEntry.index });
    check(coinsReveal.type === "submitted", `A takes a coins reveal with no node: ${coinsReveal.message ?? coinsReveal.id}`);
    await pooledEverywhere(coinsReveal.id, 90);
    check(true, `the coins reveal reaches all ${ops.length} operators`);

    fs.writeFileSync(path.join(scratch, "program"), ",[.,]");
    fs.writeFileSync(path.join(scratch, "input"), "gossip");
    const commit = JSON.parse(execFileSync(hubsettle, ["private-commit", path.join(scratch, "program"), path.join(scratch, "input")]).toString());
    await post(bf, new Uint8Array(0), Buffer.from(commit.c.slice(2), "hex"), "0x9");
    for (const op of ops) await until(`${op.name} to read the commitment`, async () => (await op.state()).hub.timeline.filter((e) => e.machine === bf && e.status !== "settled").length > 0, 60);
    fs.writeFileSync(path.join(scratch, "config.json"), JSON.stringify(cfg));
    fs.writeFileSync(path.join(scratch, "logs.json"), JSON.stringify(await chainLogs(new W.Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps)))));
    const opened = JSON.parse(execFileSync(hubsettle, ["private", ...["config.json", "logs.json"].map((f) => path.join(scratch, f)), String(bf), ...["program", "input"].map((f) => path.join(scratch, f)), commit.blind], { stdio: ["ignore", "pipe", "inherit"] }).toString());
    check(opened.opens === commit.c, `the poster proves the run that claims its commitment at the tip (a node of ${(opened.node.length - 2) / 2} bytes)`);
    const bfReveal = await handReveal(A, { machine: bf, first: opened.first, node: opened.node, reveal: commit.c, entry: opened.entry });
    check(bfReveal.type === "submitted", `A takes the Brainfuck reveal, brought proven: ${bfReveal.message ?? bfReveal.id}`);
    await pooledEverywhere(bfReveal.id, 180);
    check(true, `the Brainfuck reveal reaches all ${ops.length} operators, each with the node it fetched`);
    const fetchedLog = (process.env.REVEAL_LOGS || "").split(",").filter(Boolean).map((f) => fs.readFileSync(f, "utf8")).join("\n");
    check(new RegExp(`reveal ${bfReveal.id} from a peer taken`).test(fetchedLog), "a peer's log says it took the reveal from a peer");

    // Any operator settles both commitments and their reveals: here B, which was handed neither reveal.
    const B = ops[1];
    const root = await B.settle();
    for (const tx of root.transactions) await sendTx(tx);
    for (const s of lastSteps(root)) check((await held(s.machine)) === s.after, `machine ${s.machine}: the hub holds what B's root proved`);
    check(root.steps.some((s) => s.machine === bf) && root.steps.some((s) => s.machine === cs), "B's root settles both reveals");
    await settledAll("B's root over both reveals", 180);
    check(true, "every operator shows both reveals settled, their pools empty, no alarm");
    const r = await reader();
    const aliceCoins = JSON.parse(r.owned(cs, alice)).map(([, v]) => Number(v));
    check(aliceCoins.includes(6), `a reader of the chain alone finds the reveal's deposit: Alice holds ${aliceCoins}`);
  } else {
    throw new Error(`no phase ${phase}`);
  }
  for (const op of ops) op.ws.close();
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error("FAIL " + e.message); process.exit(1); });
