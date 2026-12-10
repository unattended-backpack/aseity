// A shielded coins machine driven end to end, as its users would, across two operators of one hub joined over the
// gossip network. The wallet (crates/shieldedwallet) proves each transaction on this computer and hands it over;
// this script, standing in for a page and its account, asks for each settlement and sends it.
//
// Alice and Bob keep their wallets apart, as two computers would: Alice reads operator A and Bob operator B, and
// each knows the other by an address alone. Alice's mint, handed to A, reaches B as an offer B asks for (a
// transaction's proof is more than a gossip message carries), and B settles it. Alice pays Bob's address and hands
// the payment to both operators; a copy of her wallet that does not know of it spends the same note again, and the
// settlement drops one and still lands. Bob finds his note by opening the ciphertexts in the run. A restarts with a
// mint in its pool. At the end both operators' machines are what the wallets rebuild, and the hub holds it.
//
//   node scripts/shielded_check.cjs http://127.0.0.1:<A> http://127.0.0.1:<B>      (make test-shielded-operator)
//
// RESTART is a command that restarts operator A.
const { execFileSync, execSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const [A, B] = [process.argv[2] || "http://127.0.0.1:18582", process.argv[3] || "http://127.0.0.1:18588"];
const root = process.env.SHIELDED_WALLETS || fs.mkdtempSync("/tmp/shielded-wallets-");
const dirs = { alice: path.join(root, "alice-computer"), bob: path.join(root, "bob-computer") };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (ok, what) => { console.log(`${ok ? "ok  " : "FAIL"} ${what}`); if (!ok) failed += 1; };

// The wallet of `who`, on its own computer, reading `operators`.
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
  if (process.env.EXPECT_HUB && process.env.EXPECT_HUB.toLowerCase() !== String(cfg.hub).toLowerCase()) throw new Error(`the page at ${A} is of the hub ${cfg.hub}, not the one expected`);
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
  const state = async (base) => (await (await fetch(base + "/api/state")).json());
  const pool = async (base, m) => (await state(base)).hub.pool.filter((p) => p.machine === m);
  const until = async (test, seconds) => {
    for (let k = 0; k < seconds * 2; k++) {
      try { if (await test()) return true; } catch { /* an operator restarting */ }
      await sleep(500);
    }
    return false;
  };

  let m = null;
  // A settlement asked of the operator at `base`, over its WebSocket, and sent by this script's account.
  const settle = async (label, base) => {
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
    // Both operators read the settlement before either is asked anything more.
    const now = await held(m);
    for (const other of [A, B]) {
      await until(async () => (await state(other)).hub.machines[m].settled.configuration === now, 60);
    }
    return root;
  };

  // The operators stay a few blocks behind the chain: wait until each has seen the machine just created.
  for (const base of [A, B]) {
    await until(async () => (await state(base)).hub.machines.some((x) => x.kind === "shielded"), 60);
    m = (await state(base)).hub.machines.find((x) => x.kind === "shielded")?.index ?? null;
  }
  if (m === null) throw new Error("the hub has no shielded machine: make machine KIND=shielded NAME=Shielded");
  console.log(`shielded machine ${m}; Alice's computer reads ${A}, Bob's ${B}; wallets under ${root}`);

  check(wallet("alice", A, "key", "alice").ok && wallet("bob", B, "key", "bob").ok, "two wallets made, on two computers");
  const addresses = { alice: path.join(dirs.alice, "alice.address"), bob: path.join(dirs.bob, "bob.address") };
  check(fs.readFileSync(addresses.bob, "utf8").trim().length === 4 + 2 * (32 + 1184), "an address is the owner and an ML-KEM-768 key");

  // Alice's mint, handed to A alone, reaches B as an offer B asks for; B settles it.
  check(wallet("alice", A, "mint", "alice").ok, "Alice's mint proven and handed to A");
  check(await until(async () => (await pool(B, m)).length === 1, 60), "B takes it from A by asking for what A offered: its proof is more than gossip carries");
  check((await state(B)).gossip.offers_taken >= 1, "B counts an offer taken");
  await settle("the mint, settled by B", B);
  check(spendable(wallet("alice", A, "balance", "alice").out) === 100, "Alice holds 100 once it settles");

  // Alice pays Bob's address, handing the payment to both operators; a copy of her wallet spends the note again.
  const kept = path.join(dirs.alice, "alice.json");
  const before = fs.readFileSync(kept);
  const pay = wallet("alice", `${A},${B}`, "send", "alice", addresses.bob, "30");
  check(pay.ok && pay.out.includes(`handed to ${A}, ${B}`), "Alice pays Bob's address 30, handed to both operators");
  check(!wallet("alice", A, "send", "alice", addresses.bob, "10").ok, "her wallet refuses to spend the note again while its payment waits");
  fs.writeFileSync(kept, before);
  check(wallet("alice", A, "send", "alice", addresses.bob, "40").ok, "a copy of her wallet that knows nothing of it spends the same note again");
  check(await until(async () => (await pool(A, m)).length === 2, 30), "both payments wait in A's pool");
  await settle("the payment, settled by A", A);
  const tip = (await state(A)).hub.machines[m].tip;
  check(tip.transactions === 2 && tip.spent === 4 && tip.notes === 4, `one payment applied, the other dropped: ${tip.transactions} transactions, ${tip.spent} nullifiers`);
  check(await until(async () => (await pool(A, m)).length === 0 && (await pool(B, m)).length === 0, 30), "both pools are empty");
  // Which lands is the operators' order of their pools: either may. Bob finds his note by opening it.
  const paid = spendable(wallet("bob", B, "balance", "bob").out);
  check(paid === 30 || paid === 40, `Bob finds the ${paid} that landed in the run, sealed to his key, on his own computer`);
  const alice = wallet("alice", A, "balance", "alice").out;
  check(spendable(alice) === 100 - paid, `Alice holds her change, ${100 - paid}`);
  check(paid === 40 || /was dropped/.test(alice), "her wallet tells her of the payment that never will land");

  // A restarts with Bob's mint in its pool.
  check(wallet("bob", A, "mint", "bob").ok, "Bob mints, handed to A");
  if (process.env.RESTART) {
    execSync(process.env.RESTART, { stdio: "inherit" });
    check(await until(async () => (await pool(A, m)).length === 1, 30), "after a restart A's pool still holds Bob's mint, its proof with it");
  }
  // B holds it too, by A's offer or by A's pool answer when they meet again; resubmitting to B finds it held.
  check(await until(async () => (await pool(B, m)).length === 1, 60), "B holds Bob's mint as well");
  const again = wallet("bob", B, "resubmit", "bob");
  check(again.ok && again.out.includes(`held by ${B}`), "a resubmission to B finds it held");
  await settle("Bob's mint, settled by A", A);
  check(spendable(wallet("bob", B, "balance", "bob").out) === 100 + paid, `Bob holds ${100 + paid}`);
  check(wallet("bob", B, "send", "bob", addresses.alice, "125").ok, "Bob pays Alice's address 125, from two notes");
  await settle("Bob's payment, settled by B", B);
  check(spendable(wallet("alice", A, "balance", "alice").out) === 225 - paid, `Alice holds ${225 - paid}`);
  check(wallet("alice", A, "status").ok && wallet("bob", B, "status").ok, "each wallet's rebuilt machine is its operator's");
  check((await held(m)) === (await state(A)).hub.machines[m].tip.configuration, "the hub holds the machine's tip");
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
