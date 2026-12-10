// A shielded coins machine driven end to end, as its users would: the wallet (crates/shieldedwallet) makes keys,
// proves each transaction on this computer and hands it to the operator; this script, standing in for a page and
// its account, asks for each settlement and sends it. Alice mints and settles; she pays Bob; a copy of her wallet
// that does not know of that payment spends the same note again, and the settlement drops it and still lands; the
// operator restarts with a mint in its pool; at the end the hub holds what the wallet rebuilds.
//
//   node scripts/shielded_check.cjs http://127.0.0.1:<port>      (make test-shielded-operator)
//
// RESTART is a command that restarts the operator, run with the pool holding a shielded mint.
const { execFileSync, execSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const base = process.argv[2] || "http://127.0.0.1:18582";
const wallets = process.env.SHIELDED_WALLETS || fs.mkdtempSync("/tmp/shielded-wallets-");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (ok, what) => { console.log(`${ok ? "ok  " : "FAIL"} ${what}`); if (!ok) failed += 1; };

const wallet = (...args) => {
  try {
    const out = execFileSync("target/release/shieldedwallet", args, {
      env: { ...process.env, SHIELDED_OPERATOR: base, SHIELDED_WALLETS: wallets }, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
    });
    process.stdout.write(out.replace(/^/gm, "    "));
    return { ok: true, out };
  } catch (e) {
    const out = (e.stdout || "") + (e.stderr || "");
    process.stdout.write(out.replace(/^/gm, "    "));
    return { ok: false, out };
  }
};

(async () => {
  const cfg = await (await fetch(base + "/config.json")).json();
  if (process.env.EXPECT_HUB && process.env.EXPECT_HUB.toLowerCase() !== String(cfg.hub).toLowerCase()) throw new Error(`the page at ${base} is of the hub ${cfg.hub}, not the one expected`);
  check(/^0x[0-9a-f]{64}$/.test(cfg.apps.shielded ?? ""), `the page is told the shielded app's id, ${cfg.apps.shielded}`);
  const rpc = async (method, params) => {
    const r = await fetch(cfg.rpc, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const j = await r.json();
    if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
    return j.result;
  };
  const account = (await rpc("eth_accounts", []))[5];
  const sendTx = async (tx) => {
    const gas = tx.gas ?? "0x" + Math.ceil(Number(await rpc("eth_estimateGas", [{ from: account, to: tx.to, data: tx.data }])) * 1.2).toString(16);
    const fee = "0x" + (2n * BigInt(await rpc("eth_gasPrice", [])) + 1n).toString(16);
    const hash = await rpc("eth_sendTransaction", [{ from: account, to: tx.to, data: tx.data, gas, maxFeePerGas: fee, maxPriorityFeePerGas: "0x1" }]);
    for (;;) {
      const receipt = await rpc("eth_getTransactionReceipt", [hash]);
      if (receipt) {
        if (receipt.status !== "0x1") throw new Error(`transaction ${hash} reverted`);
        return Number(receipt.gasUsed);
      }
      await sleep(250);
    }
  };
  const selector = (await rpc("web3_sha3", ["0x" + Buffer.from("machines(uint256)").toString("hex")])).slice(0, 10);
  const held = async (machine) => "0x" + (await rpc("eth_call", [{ to: cfg.hub, data: selector + machine.toString(16).padStart(64, "0") }, "latest"])).slice(66, 130);
  const state = async () => (await (await fetch(base + "/api/state")).json());

  // The operator, over its WebSocket: opened afresh for each settlement, since it may restart between them.
  const settle = async (label) => {
    const ws = new WebSocket(cfg.ws);
    const frames = [];
    const waiters = [];
    ws.addEventListener("message", (event) => {
      const frame = JSON.parse(event.data);
      frames.push(frame);
      for (const w of [...waiters]) if (w.test(frame)) { waiters.splice(waiters.indexOf(w), 1); w.resolve(frame); }
    });
    await new Promise((resolve, reject) => { ws.addEventListener("open", resolve); ws.addEventListener("error", () => reject(new Error(`no WebSocket at ${cfg.ws}`))); });
    const next = (what, test, seconds) => new Promise((resolve, reject) => {
      const already = frames.find(test);
      if (already) return resolve(already);
      waiters.push({ test, resolve });
      setTimeout(() => reject(new Error(`timed out waiting for ${what}`)), seconds * 1000);
    });
    await next("a synced status", (f) => f.type === "status" && f.synced, 60);
    const t0 = Date.now();
    ws.send(JSON.stringify({ type: "settle" }));
    const root = await next("the root", (f) => f.type === "root" || (f.type === "error" && f.about === "settle"), 900);
    if (root.type !== "root") throw new Error(`settle (${label}): ${root.message}`);
    let gas = 0;
    for (const tx of root.transactions) gas += await sendTx(tx);
    for (const s of root.steps) check((await held(s.machine)) === s.after, `${label}: machine ${s.machine} holds what the root proved`);
    await next("the operator to see it", (f) => f.type === "status" && f.request?.stage === "done", 60);
    console.log(`    ${label}: ${root.transactions.length} transactions, ${gas} gas, ${((Date.now() - t0) / 1000).toFixed(0)} s`);
    ws.close();
    return root;
  };

  // The operator stays a few blocks behind the chain: wait until it has seen the machine just created.
  let st = await state();
  for (let k = 0; k < 120 && !st.hub.machines.some((m) => m.kind === "shielded"); k++) {
    await sleep(500);
    st = await state();
  }
  const machine = st.hub.machines.find((m) => m.kind === "shielded");
  if (!machine) throw new Error("the hub has no shielded machine: make machine KIND=shielded NAME=Shielded");
  const m = machine.index;
  console.log(`shielded machine ${m}; wallets in ${wallets}`);

  check(wallet("key", "alice").ok && wallet("key", "bob").ok, "two wallets made");
  check(wallet("mint", "alice").ok, "alice's mint proven and handed over");
  st = await state();
  check(st.hub.pool.filter((p) => p.machine === m).length === 1, "the operator's pool holds it");
  check(!wallet("send", "alice", "bob", "30").ok, "a note not yet in the run cannot be spent");
  await settle("the mint");
  check(/spendable 100/.test(wallet("balance", "alice").out), "alice holds 100 once it settles");

  // A copy of alice's wallet that will not know of the payment.
  const kept = path.join(wallets, "alice.json");
  const before = fs.readFileSync(kept);
  check(wallet("send", "alice", "bob", "30").ok, "alice pays bob 30");
  check(!wallet("send", "alice", "bob", "10").ok, "the wallet refuses to spend the note again while its transaction waits");
  const after = JSON.parse(fs.readFileSync(kept));
  fs.writeFileSync(kept, before);
  check(wallet("send", "alice", "bob", "40").ok, "a copy of alice's wallet spends the same note again, and the operator takes it into its pool");
  // The two copies' notes, merged: whichever payment lands, alice keeps its change.
  const copy = JSON.parse(fs.readFileSync(kept));
  for (const key of ["notes", "made", "spending"]) {
    const seen = new Set(after[key].map((x) => JSON.stringify(x)));
    after[key].push(...copy[key].filter((x) => !seen.has(JSON.stringify(x))));
  }
  fs.writeFileSync(kept, JSON.stringify(after, null, 2));
  st = await state();
  check(st.hub.pool.filter((p) => p.machine === m).length === 2, "both payments wait in the pool");
  await settle("the payment");
  st = await state();
  const tip = st.hub.machines[m].tip;
  check(tip.transactions === 2 && tip.spent === 4 && tip.notes === 4, `one payment applied, the other dropped: ${tip.transactions} transactions, ${tip.spent} nullifiers`);
  check(st.hub.pool.filter((p) => p.machine === m).length === 0, "the pool is empty");
  // Which of the two lands is the operator's order of its pool, by commitment: either may.
  const bob = wallet("balance", "bob").out;
  const paid = /spendable 30\b/.test(bob) ? 30 : 40;
  const lost = 70 - paid;
  check(new RegExp(`spendable ${paid}\\b`).test(bob) && new RegExp(`${lost}  never made`).test(bob),
    `bob holds the ${paid} that landed, and his wallet knows the ${lost} never will`);
  const alice = wallet("balance", "alice").out;
  check(new RegExp(`spendable ${100 - paid}\\b`).test(alice) && new RegExp(`${100 - lost}  never made`).test(alice),
    `alice holds the change of the payment that landed, ${100 - paid}, and knows the other change never will`);

  // A restart with a shielded transaction in the pool.
  check(wallet("mint", "bob").ok, "bob mints");
  if (process.env.RESTART) {
    execSync(process.env.RESTART, { stdio: "inherit" });
    st = await state();
    check(st.hub.pool.filter((p) => p.machine === m).length === 1, "after a restart the pool still holds bob's mint, its proof with it");
  }
  await settle("bob's mint");
  check(new RegExp(`spendable ${100 + paid}\\b`).test(wallet("balance", "bob").out), `bob holds ${100 + paid}`);
  check(wallet("send", "bob", "alice", "125").ok, "bob pays alice 125, from two notes");
  await settle("bob's payment");
  check(new RegExp(`spendable ${225 - paid}\\b`).test(wallet("balance", "alice").out), `alice holds ${225 - paid}`);
  const status = wallet("status");
  check(status.ok, "the wallet's rebuilt machine is the operator's");
  st = await state();
  check((await held(m)) === st.hub.machines[m].tip.configuration, "the hub holds the machine's tip");
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
