// Payments as facts, end to end (docs/contention.md): a shielded machine created to take routed payments, two
// operators of it joined over the gossip network, and a third told of no one, which knows the machine from the
// chain alone.
//
// Alice deposits and a settlement lands it. She pays Bob as a fact (`shieldedwallet send-fact`), handed to A alone:
// A checks the proof, proves the fact node once and pools it with its route, B takes it from the facts topic, and
// both project it into the machine's run. A is asked for a root; Bob deposits; B is asked, and its root folds the
// payment and the deposit. B's lands first; A's lands after it: its fold step skips, and its facts and route land all the same. The machine
// stands where B left it, with A's copy of the payment in its queue. C, which never saw the payment's proof or node,
// folds that copy from the chain alone. At the end every operator,
// both wallets and the hub agree.
//
//   node scripts/contention_check.cjs http://127.0.0.1:<A> http://127.0.0.1:<B> http://127.0.0.1:<C>   (make test-contention)
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const [A, B, C] = process.argv.slice(2, 5);
const root = process.env.SHIELDED_WALLETS || fs.mkdtempSync("/tmp/contention-wallets-");
const dirs = { alice: path.join(root, "alice-computer"), bob: path.join(root, "bob-computer") };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (ok, what) => { console.log(`${ok ? "ok  " : "FAIL"} ${what}`); if (!ok) failed += 1; };

const wallet = (who, operators, ...args) => {
  try {
    const out = execFileSync("target/release/shieldedwallet", args, {
      env: { ...process.env, SHIELDED_OPERATOR: operators, SHIELDED_WALLETS: dirs[who] }, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
    });
    process.stdout.write(out.replace(/^/gm, "    "));
    return { ok: true, out };
  } catch (e) {
    const out = (e.stdout || "") + (e.stderr || "");
    process.stdout.write(out.replace(/^/gm, "    "));
    return { ok: false, out };
  }
};
const spendable = (out) => Number((/spendable (\d+)$/m.exec(out) || [])[1] ?? NaN);

(async () => {
  const cfg = await (await fetch(A + "/config.json")).json();
  if (process.env.EXPECT_HUB && process.env.EXPECT_HUB.toLowerCase() !== String(cfg.hub).toLowerCase()) throw new Error(`the page at ${A} is of another hub`);
  const rpc = async (method, params) => {
    const r = await fetch(cfg.rpc, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const j = await r.json();
    if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
    return j.result;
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
        return receipt;
      }
      await sleep(250);
    }
  };
  const sha3 = async (text) => rpc("web3_sha3", ["0x" + Buffer.from(text).toString("hex")]);
  const machinesSel = (await sha3("machines(uint256)")).slice(0, 10);
  const held = async (machine) => "0x" + (await rpc("eth_call", [{ to: cfg.hub, data: machinesSel + machine.toString(16).padStart(64, "0") }, "latest"])).slice(66, 130);
  const routedTopic = await sha3("Routed(uint256,uint256,bytes32,bytes32,bytes32,bytes)");
  const state = async (base) => (await (await fetch(base + "/api/state")).json());
  const until = async (test, seconds) => {
    for (let k = 0; k < seconds * 2; k++) {
      try { if (await test()) return true; } catch { /* restarting */ }
      await sleep(500);
    }
    return false;
  };

  // A root asked of the operator at `base` over its WebSocket: the root, not yet sent.
  const ask = async (label, base) => {
    const ws = new WebSocket((await (await fetch(base + "/config.json")).json()).ws);
    const frames = [];
    const waiters = [];
    ws.addEventListener("message", (event) => {
      const frame = JSON.parse(event.data);
      frames.push(frame);
      for (const w of [...waiters]) if (w.test(frame)) { waiters.splice(waiters.indexOf(w), 1); w.resolve(frame); }
    });
    await new Promise((resolve, reject) => { ws.addEventListener("open", resolve); ws.addEventListener("error", () => reject(new Error(`no WebSocket at ${base}`))); });
    const next = (what, test, seconds) => new Promise((resolve, reject) => {
      const already = frames.find(test);
      if (already) return resolve(already);
      waiters.push({ test, resolve });
      setTimeout(() => reject(new Error(`${label}: timed out waiting for ${what}`)), seconds * 1000);
    });
    await next("a synced status", (f) => f.type === "status" && f.synced, 60);
    ws.send(JSON.stringify({ type: "settle" }));
    const root = await next("the root", (f) => f.type === "root" || (f.type === "error" && f.about === "settle"), 900);
    if (root.type !== "root") throw new Error(`settle (${label}): ${root.message}`);
    return { root, ws, next };
  };
  const send = async (label, asked) => {
    const receipts = [];
    for (const tx of asked.root.transactions) receipts.push(await sendTx(tx));
    const gas = receipts.reduce((sum, r) => sum + Number(r.gasUsed), 0);
    console.log(`    ${label}: ${asked.root.transactions.length} transactions, ${gas} gas`);
    asked.ws.close();
    return receipts;
  };
  const routedLogs = async () => (await rpc("eth_getLogs", [{ address: cfg.hub, fromBlock: "0x0", toBlock: "latest", topics: [routedTopic] }]));

  let m = null;
  for (const base of [A, B, C]) {
    await until(async () => (await state(base)).hub.machines.some((x) => x.kind === "shielded"), 60);
    m = (await state(base)).hub.machines.find((x) => x.kind === "shielded")?.index ?? null;
  }
  if (m === null) throw new Error("the hub has no shielded machine");
  const tip = async (base) => (await state(base)).hub.machines[m].tip;
  console.log(`shielded machine ${m}; A ${A}, B ${B}, C ${C} (told of no one); wallets under ${root}`);

  check(wallet("alice", A, "key", "alice").ok && wallet("bob", B, "key", "bob").ok, "two wallets made, on two computers");
  const bobAddress = path.join(dirs.bob, "bob.address");

  // Alice's deposit, landed and settled: a root every operator has, to anchor to.
  const made = wallet("alice", A, "deposit", "alice", "100");
  const calldata = (/^(0x[0-9a-f]+)$/m.exec(made.out) || [])[1];
  await sendTx({ to: (await state(A)).hub.machines[m].creator, data: calldata, value: "0x64" });
  check(await until(async () => (await tip(A)).notes === 2 && (await tip(B)).notes === 2 && (await tip(C)).notes === 2, 60), "Alice's deposit is in every operator's run");
  const first = await ask("the deposit, settled by A", A);
  await send("the deposit, settled by A", first);
  // A run's tip matches the hub before an operator reads the settlement: wait on what each has settled.
  const settledAt = async (base) => (await state(base)).hub.machines[m].settled.configuration;
  const seen = async () => { const now = await held(m); for (const b of [A, B, C]) if ((await settledAt(b)) !== now) return false; return true; };
  check(await until(seen, 60), "the hub holds the deposit, and every operator has read the settlement");

  // Alice pays Bob as a fact, handed to A alone. B takes it from the facts topic.
  const paid = wallet("alice", A, "send-fact", "alice", bobAddress, "30");
  check(paid.ok && /as a fact/.test(paid.out), "Alice pays Bob 30 as a fact, proven once on her computer, handed to A");
  check(await until(async () => (await tip(A)).transactions === 1, 60), "A projects the payment into its run as the route its next root makes");
  check(await until(async () => (await tip(B)).transactions === 1, 90), "B takes the payment's node from the facts topic, and projects it too");
  check((await tip(C)).transactions === 0, "C, told of no one, knows nothing of it");
  check(spendable(wallet("bob", B, "balance", "bob").out) === 30, "Bob finds his 30 in B's run before anything lands");

  // A asks first. Bob then deposits, so B's root folds the payment and the deposit: two roots of one payment that
  // differ. (Two operators asked of the same run build the same root, byte for byte: the second to send it finds its
  // verification already open, and has nothing to land.)
  const fromA = await ask("A's root", A);
  const notesBefore = (await tip(B)).notes;
  const bobMade = wallet("bob", B, "deposit", "bob", "5");
  await sendTx({ to: (await state(B)).hub.machines[m].creator, data: (/^(0x[0-9a-f]+)$/m.exec(bobMade.out) || [])[1], value: "0x5" });
  check(await until(async () => (await tip(B)).notes > notesBefore, 60), "Bob deposits 5 after A has asked, and B's run takes it");
  const fromB = await ask("B's root", B);
  await send("B's root, first", fromB);
  const afterB = await held(m);
  check(await until(async () => (await settledAt(B)) === afterB, 60), "B's root routes and folds the payment in one landing");
  const receipts = await send("A's root, second", fromA);
  const skipped = await sha3("Skipped(uint256,bytes32,uint256)");
  check(receipts.some((r) => r.logs.some((l) => l.topics[0] === skipped)), "A's fold step skips: the machine has moved");
  check((await held(m)) === afterB, "the machine stands where B left it");
  const routes = await routedLogs();
  console.log(`    ${routes.length} routes logged`);
  check(routes.length >= 1, "the payment's route is on the chain");

  // C folds what is left in the queue from the chain alone.
  const left = routes.length - 1;
  if (left > 0) {
    const waiting = async () => { const x = (await state(C)).hub.machines[m]; return x.posted > x.settled.queue; };
    const sees = await until(waiting, 60);
    check(sees, "C sees A's copy waiting in the queue, read from the chain");
    if (!sees) {
      const x = (await state(C)).hub.machines[m];
      console.log(JSON.stringify({ posted: x.posted, taken: x.taken, unsettled: x.unsettled, settled: x.settled, tip: x.tip }));
      console.log(JSON.stringify(routes.map((l) => ({ block: l.blockNumber, topics: l.topics.slice(1) }))));
      console.log(JSON.stringify((await state(C)).hub.timeline.map((e) => ({ id: e.id, source: e.source, queued: e.queued, fact: e.fact, settled: e.settled }))));
    }
    const fromC = await ask("C's fold", C);
    await send("C's fold, from the chain alone", fromC);
    check(await until(async () => (await settledAt(C)) === (await held(m)), 60), "C's fold lands, and the machine does not move past the copy (its refusal reason is tested in the replica and the guest, not here)");
  } else {
    check(false, "A's root routed the payment again, leaving a copy in the queue for C to fold");
  }

  // Everyone agrees.
  const now = await held(m);
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) {
    check(await until(async () => (await settledAt(base)) === now && (await tip(base)).configuration === now, 60), `${name}'s run ends where the hub stands`);
  }
  check(spendable(wallet("alice", A, "balance", "alice").out) === 70, "Alice holds 70");
  check(spendable(wallet("bob", C, "balance", "bob").out) === 35, "Bob holds 35, read from C, which never saw his payment's proof");

  console.log(failed ? `${failed} checks failed` : "all checks passed");
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
