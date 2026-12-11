// A shielded coins machine driven end to end, as its users would, across two operators of one hub joined over the
// gossip network. The wallet (crates/shieldedwallet) proves each transaction on this computer and hands it over;
// this script, standing in for a page and its account, asks for each settlement and sends it.
//
// Alice and Bob keep their wallets apart, as two computers would: Alice reads operator A and Bob operator B, and
// each knows the other by an address alone. The operators seal what they are handed into the machine's run every
// few seconds, so no one waits for a settlement to spend: Alice mints (handed to A, reaching B as an offer B asks
// for, a proof being more than gossip carries), pays Bob's address, and Bob pays her back out of that unsettled
// note, all before anything reaches the chain. One settlement then lands the three, the other operator keeps its
// run, and her payment handed over again is refused at the door: its note is spent. A restarts with a sealed
// transaction no settlement has taken in, and its run comes back as it was. At the end both operators' machines are
// what the wallets rebuild, and the hub holds it.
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
  const tip = async (base) => (await state(base)).hub.machines[m].tip;
  const runs = async (count) => {
    const [a, b] = [await tip(A), await tip(B)];
    return a.transactions === count && b.transactions === count && a.configuration === b.configuration;
  };

  // Alice's mint, handed to A alone, is in both operators' runs within seconds: B asks A for what A offered.
  check(wallet("alice", A, "mint", "alice").ok, "Alice's mint proven and handed to A");
  check(await until(() => runs(1), 60), "within seconds the mint is in A's run and in B's, which are one run: B took it from A's offer");
  check((await state(B)).gossip.offers_taken >= 1, "B counts an offer taken");
  check((await pool(A, m)).length === 0 && (await pool(B, m)).length === 0, "no pool holds it: it is sealed");
  check(spendable(wallet("alice", A, "balance", "alice").out) === 100, "Alice can spend her 100 at once, with nothing settled");

  // Alice pays Bob's address, handed to both; Bob pays her back out of that note; nothing is settled yet.
  const kept = path.join(dirs.alice, "alice.json");
  const pay = wallet("alice", `${A},${B}`, "send", "alice", addresses.bob, "30");
  const payment = JSON.parse(fs.readFileSync(kept, "utf8")).pending.find((p) => /payment of 30/.test(p.what));
  check(pay.ok && pay.out.includes(`handed to ${A}, ${B}`), "Alice pays Bob's address 30, handed to both operators");
  check(await until(() => runs(2), 30), "the payment is in both runs");
  check(spendable(wallet("bob", B, "balance", "bob").out) === 30, "Bob finds his 30 in the run, sealed to his key, on his own computer, before any settlement");
  check(wallet("bob", `${B},${A}`, "send", "bob", addresses.alice, "10").ok, "Bob pays Alice 10 out of that unsettled note");
  check(await until(() => runs(3), 30), "his payment is in both runs");
  const alice = wallet("alice", A, "balance", "alice").out;
  check(spendable(alice) === 80 && /not yet settled/.test(alice), "Alice holds 80 (her change and Bob's 10), in the run and not yet settled");
  check((await held(m)) !== (await tip(A)).configuration, "the hub holds none of it yet");

  // One settlement lands the three; A, which did not ask for it, keeps its run.
  await settle("three transactions, settled by B", B);
  const landed = await tip(B);
  check(landed.transactions === 3 && landed.spent === 6 && (await held(m)) === landed.configuration, "the hub holds the three transactions, landed at once");
  check(await until(async () => (await tip(A)).configuration === landed.configuration, 30), "A's run is the one B settled");
  check(spendable(wallet("alice", A, "balance", "alice").out) === 80 && spendable(wallet("bob", B, "balance", "bob").out) === 20, "Alice holds 80, Bob 20, settled");
  const replay = await fetch(A + "/api/submit", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ machine: m, first: payment.first, second: payment.second, witnessed: true }),
  });
  const refusal = await replay.json();
  check(replay.status === 400 && /does not apply/.test(refusal.error ?? ""), `her settled payment handed over again is refused at the door: ${refusal.error}`);

  // A restarts with Bob's mint sealed into its run and not settled: the run comes back as it was.
  check(wallet("bob", A, "mint", "bob").ok, "Bob mints, handed to A");
  check(await until(() => runs(4), 60), "his mint is in both runs");
  const sealed = (await tip(A)).configuration;
  if (process.env.RESTART) {
    execSync(process.env.RESTART, { stdio: "inherit" });
    const back = await until(async () => (await tip(A)).configuration === sealed, 60);
    check(back, "after a restart A's run holds his mint again, in its place: the roots past the settlement are as they were");
    if (!back) {
      console.log(JSON.stringify({ tip: await tip(A), pool: await pool(A, m) }));
      if (process.env.A_LOG) console.log(execSync(`tail -40 ${process.env.A_LOG}`, { encoding: "utf8" }));
    }
  }
  const resent = wallet("bob", B, "resubmit", "bob");
  check(resent.ok && /held by/.test(resent.out), "Bob's wallet still keeps his sealed mint, and a resubmission finds it held");
  check(/kept here until a settlement/.test(wallet("bob", B, "balance", "bob").out), "his wallet says it keeps the mint until a settlement takes it in");
  check(spendable(wallet("bob", B, "balance", "bob").out) === 120, "Bob can spend 120 at once");
  check(wallet("bob", B, "send", "bob", addresses.alice, "110").ok, "Bob pays Alice's address 110, from two notes, one of them not settled");
  check(await until(() => runs(5), 30), "his payment is in both runs");
  await settle("Bob's mint and payment, settled by A", A);
  const bobKept = JSON.parse(fs.readFileSync(path.join(dirs.bob, "bob.json"), "utf8")).pending;
  wallet("bob", B, "balance", "bob");
  const bobAfter = JSON.parse(fs.readFileSync(path.join(dirs.bob, "bob.json"), "utf8")).pending;
  check(bobKept.length === 2 && bobAfter.length === 0, `his wallet kept both transactions until the settlement (${bobKept.length}), and lets them go once it lands (${bobAfter.length})`);
  check(spendable(wallet("alice", A, "balance", "alice").out) === 190 && spendable(wallet("bob", B, "balance", "bob").out) === 10, "Alice holds 190, Bob 10");
  check(wallet("alice", A, "status").ok && wallet("bob", B, "status").ok, "each wallet's rebuilt machine is its operator's");
  check((await held(m)) === (await tip(A)).configuration && (await held(m)) === (await tip(B)).configuration, "the hub holds both operators' tip");
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
