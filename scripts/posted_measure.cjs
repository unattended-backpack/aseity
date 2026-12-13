// Posted batches, measured (docs/posted-batches.md, step 2): what a payment costs on L1 when it is posted in a batch
// of 1, 10 and 50, how long a payment takes from the wallet to its place on L1, and what a lone exit costs: one
// landing that folds the backlog of LONE batches of one payment each, which is what a user who wants out pays when
// nobody else lands.
//
// One operator posting in batches, a shielded machine, one wallet per payment (each its own deposit, so no payment
// waits on another's change).
//
//   SIZES=1,10,50 LONE=100 node scripts/posted_measure.cjs http://127.0.0.1:<A>   (make measure-posted)
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const [A] = process.argv.slice(2, 3);
const sizes = (process.env.SIZES || "1,10,50").split(",").map(Number).filter((n) => n > 0);
const lone = Number(process.env.LONE ?? 100);
const root = process.env.SHIELDED_WALLETS || fs.mkdtempSync("/tmp/posted-measure-");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = { sizes: [], lone: null };

const wallet = (who, ...args) => {
  const out = execFileSync("target/release/shieldedwallet", args, {
    env: { ...process.env, SHIELDED_OPERATOR: A, SHIELDED_WALLETS: path.join(root, who) }, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  });
  return out;
};

(async () => {
  const cfg = await (await fetch(A + "/config.json")).json();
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
  const sendAll = async (transactions) => {
    let gas = 0;
    for (const tx of transactions) gas += Number((await sendTx(tx)).gasUsed);
    return gas;
  };
  const state = async () => (await (await fetch(A + "/api/state")).json());
  const until = async (test, seconds) => {
    for (let k = 0; k < seconds * 2; k++) {
      try { if (await test()) return true; } catch { /* restarting */ }
      await sleep(500);
    }
    return false;
  };
  const frame = async (send, test, seconds) => {
    const ws = new WebSocket(cfg.ws);
    const frames = [];
    let wake = () => {};
    ws.addEventListener("message", (event) => { frames.push(JSON.parse(event.data)); wake(); });
    await new Promise((resolve, reject) => { ws.addEventListener("open", resolve); ws.addEventListener("error", () => reject(new Error("no WebSocket"))); });
    const deadline = Date.now() + seconds * 1000;
    const find = (t) => frames.find(t);
    while (!find((f) => f.type === "status" && f.synced)) { if (Date.now() > deadline) throw new Error("not synced"); await new Promise((r) => { wake = r; setTimeout(r, 500); }); }
    ws.send(JSON.stringify(send));
    for (;;) {
      const got = find(test);
      if (got) { ws.close(); return got; }
      if (Date.now() > deadline) { ws.close(); throw new Error(`timed out after ${JSON.stringify(send)}`); }
      await new Promise((r) => { wake = r; setTimeout(r, 1000); });
    }
  };
  const land = async () => {
    const began = Date.now();
    const got = await frame({ type: "settle" }, (f) => f.type === "root" || (f.type === "error" && f.about === "settle"), 7200);
    if (got.type !== "root") throw new Error(`settle: ${got.message}`);
    const proving = (Date.now() - began) / 1000;
    const gas = await sendAll(got.root.transactions);
    await until(async () => { const s = await state(); return s.hub.machines[m].settled.configuration === s.hub.machines[m].tip.configuration; }, 120);
    return { proving, gas, transactions: got.root.transactions.length };
  };
  const post = async (only) => {
    const got = await frame({ type: "post", only }, (f) => f.type === "batch" || (f.type === "error" && f.about === "post"), 3600);
    if (got.type !== "batch") throw new Error(`post: ${got.message}`);
    return got;
  };

  await until(async () => (await state()).hub.machines.some((x) => x.kind === "shielded"), 60);
  const m = (await state()).hub.machines.find((x) => x.kind === "shielded").index;
  const vault = (await state()).hub.machines[m].creator;
  const payees = path.join(root, "payee", "payee.address");
  wallet("payee", "key", "payee");

  // One wallet per payment, each with a deposit of its own, settled in one landing.
  const count = sizes.reduce((a, b) => a + b, 0) + lone;
  console.log(`${count} wallets, one deposit each ...`);
  const names = [];
  for (let k = 0; k < count; k++) {
    const name = `w${k}`;
    names.push(name);
    wallet(name, "key", name);
    const out = wallet(name, "deposit", name, "100");
    await sendTx({ to: vault, data: (/^(0x[0-9a-f]+)$/m.exec(out) || [])[1], value: "0x64" });
  }
  await until(async () => (await state()).hub.machines[m].posted === count, 120);
  const deposits = await land();
  console.log(`  ${count} deposits landed: proven in ${deposits.proving.toFixed(1)} s, ${deposits.gas} gas`);

  // Each payment is one wallet's: proven on its computer, handed over, pooled.
  const pay = async (name) => {
    const before = new Set((await state()).facts.map((f) => f.word));
    const began = Date.now();
    wallet(name, "send-fact", name, payees, "10");
    await until(async () => (await state()).facts.some((f) => !before.has(f.word)), 120);
    const word = (await state()).facts.map((f) => f.word).find((w) => !before.has(w));
    return { word, began };
  };

  let next = 0;
  for (const n of sizes) {
    const paid = [];
    for (let k = 0; k < n; k++) paid.push(await pay(names[next++]));
    const batch = await post(paid.map((p) => p.word));
    const postGas = await sendAll(batch.transactions);
    const onL1 = Date.now();
    const landing = await land();
    const row = {
      payments: n, aggregate_bytes: batch.bytes, aggregate_seconds: batch.seconds, post_gas: postGas,
      post_gas_per_payment: Math.round(postGas / n), landing_gas: landing.gas, landing_proving_seconds: landing.proving,
      gas_per_payment: Math.round((postGas + landing.gas) / n),
      wallet_to_l1_seconds_first: (onL1 - paid[0].began) / 1000, wallet_to_l1_seconds_last: (onL1 - paid[n - 1].began) / 1000,
    };
    results.sizes.push(row);
    console.log(JSON.stringify(row));
  }

  if (lone > 0) {
    console.log(`${lone} batches of one payment each, then one landing past all of them ...`);
    let postGas = 0;
    for (let k = 0; k < lone; k++) {
      const p = await pay(names[next++]);
      postGas += await sendAll((await post([p.word])).transactions);
    }
    const landing = await land();
    results.lone = { batches: lone, post_gas: postGas, landing_gas: landing.gas, landing_proving_seconds: landing.proving, transactions: landing.transactions };
    console.log(JSON.stringify(results.lone));
  }
  const s = await state();
  results.reproofs = s.reproofs;
  results.leaves_proven = s.leaves_proven;
  console.log(JSON.stringify(results, null, 2));
  if (process.env.MEASURE_OUT) fs.writeFileSync(process.env.MEASURE_OUT, JSON.stringify(results, null, 2));
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
