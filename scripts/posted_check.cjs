// Posted batches, the smallest slice (docs/posted-batches.md, step 2): a shielded machine whose payments reach its
// queue in L1's order through posted batches, each carrying an aggregate proof of its payments' facts, uploaded in
// parts; two operators of it joined over the gossip network, and a third told of no one, which knows the machine
// from the chain alone.
//
// Alice deposits and a settlement lands it. Her wallet is copied to a second computer, so two wallets hold the same
// note. She pays Bob from one, handed to A; her twin pays Carol from the other, handed to B: a double spend. A posts
// a batch of Alice's payment, B a batch of the twin's, so the double spend straddles two batches, in L1's order. C,
// which never saw either payment's proof or node, reads both batches' aggregates back from the chain, checks them,
// and lands the fold of both: the first payment applies, the second is refused. At the end every operator, every
// wallet and the hub agree, and no operator proved any message's leaf twice.
//
//   node scripts/posted_check.cjs http://127.0.0.1:<A> http://127.0.0.1:<B> http://127.0.0.1:<C>   (make test-posted)
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const [A, B, C] = process.argv.slice(2, 5);
const root = process.env.SHIELDED_WALLETS || fs.mkdtempSync("/tmp/posted-wallets-");
const dirs = {
  alice: path.join(root, "alice-computer"), twin: path.join(root, "alice-second-computer"),
  bob: path.join(root, "bob-computer"), carol: path.join(root, "carol-computer"),
};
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
  const state = async (base) => (await (await fetch(base + "/api/state")).json());
  const until = async (test, seconds) => {
    for (let k = 0; k < seconds * 2; k++) {
      try { if (await test()) return true; } catch { /* restarting */ }
      await sleep(500);
    }
    return false;
  };

  // A frame asked of the operator at `base` over its WebSocket, and the answer it waits for.
  const open = async (label, base) => {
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
    return { ws, next };
  };
  const ask = async (label, base) => {
    const { ws, next } = await open(label, base);
    ws.send(JSON.stringify({ type: "settle" }));
    const root = await next("the root", (f) => f.type === "root" || (f.type === "error" && f.about === "settle"), 1800);
    if (root.type !== "root") throw new Error(`settle (${label}): ${root.message}`);
    return { root, ws };
  };
  const post = async (label, base, only) => {
    const { ws, next } = await open(label, base);
    ws.send(JSON.stringify({ type: "post", only }));
    const batch = await next("the batch", (f) => f.type === "batch" || (f.type === "error" && f.about === "post"), 1800);
    ws.close();
    if (batch.type !== "batch") throw new Error(`post (${label}): ${batch.message}`);
    console.log(`    ${label}: ${batch.entries} payments, aggregate ${batch.bytes} bytes proven in ${batch.seconds.toFixed(1)} s`);
    return batch;
  };
  const sendAll = async (label, transactions) => {
    const receipts = [];
    for (const tx of transactions) receipts.push(await sendTx(tx));
    const gas = receipts.reduce((sum, r) => sum + Number(r.gasUsed), 0);
    console.log(`    ${label}: ${transactions.length} transactions, ${gas} gas`);
    return { receipts, gas };
  };

  let m = null;
  for (const base of [A, B, C]) {
    await until(async () => (await state(base)).hub.machines.some((x) => x.kind === "shielded"), 60);
    m = (await state(base)).hub.machines.find((x) => x.kind === "shielded")?.index ?? null;
  }
  if (m === null) throw new Error("the hub has no shielded machine");
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) check((await state(base)).posted === true, `${name} posts payments in batches`);
  const tip = async (base) => (await state(base)).hub.machines[m].tip;
  console.log(`shielded machine ${m}; A ${A}, B ${B}, C ${C} (told of no one); wallets under ${root}`);

  check(wallet("alice", A, "key", "alice").ok && wallet("bob", B, "key", "bob").ok && wallet("carol", C, "key", "carol").ok, "three wallets made, on three computers");
  const bobAddress = path.join(dirs.bob, "bob.address");
  const carolAddress = path.join(dirs.carol, "carol.address");

  // Alice's deposit, landed and settled: a root every operator has, to anchor to.
  const made = wallet("alice", A, "deposit", "alice", "100");
  const calldata = (/^(0x[0-9a-f]+)$/m.exec(made.out) || [])[1];
  await sendTx({ to: (await state(A)).hub.machines[m].creator, data: calldata, value: "0x64" });
  check(await until(async () => (await tip(A)).notes === 2 && (await tip(B)).notes === 2 && (await tip(C)).notes === 2, 60), "Alice's deposit is in every operator's run");
  const first = await ask("the deposit, settled by A", A);
  await sendAll("the deposit, settled by A", first.root.transactions);
  first.ws.close();
  const settledAt = async (base) => (await state(base)).hub.machines[m].settled.configuration;
  const seen = async () => { const now = await held(m); for (const b of [A, B, C]) if ((await settledAt(b)) !== now) return false; return true; };
  check(await until(seen, 60), "the hub holds the deposit, and every operator has read the settlement");

  // The same wallet on a second computer: two wallets that hold one note.
  fs.cpSync(dirs.alice, dirs.twin, { recursive: true });
  const words = async (base) => (await state(base)).facts.map((f) => f.word);
  const paid = wallet("alice", A, "send-fact", "alice", bobAddress, "30");
  check(paid.ok && /as a fact/.test(paid.out), "Alice pays Bob 30 as a fact, handed to A");
  check(await until(async () => (await words(A)).length === 1, 60), "A pools Alice's payment");
  const p1 = (await words(A))[0];
  check((await tip(A)).transactions === 0, "posting in batches, A projects nothing into its run before the batch lands");
  const twin = wallet("twin", B, "send-fact", "alice", carolAddress, "40");
  check(twin.ok && /as a fact/.test(twin.out), "the twin pays Carol 40 from the same note, handed to B: a double spend");
  check(await until(async () => (await words(B)).some((w) => w !== p1), 90), "B pools the twin's payment");
  const p2 = (await words(B)).find((w) => w !== p1);

  // A posts Alice's payment, B the twin's: the double spend straddles two batches.
  const began = Date.now();
  const batchA = await post("A's batch", A, [p1]);
  const postedA = await sendAll("A's batch, posted", batchA.transactions);
  const batchB = await post("B's batch", B, [p2]);
  const postedB = await sendAll("B's batch, posted", batchB.transactions);
  console.log(`    gas a payment to post, one a batch: ${postedA.gas} and ${postedB.gas}`);
  const checked = async (base) => { const s = await state(base); return s.batches.length === 2 && s.batches.every((b) => b.verdict === "valid"); };
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) {
    check(await until(async () => checked(base), 120), `${name} reads both batches and finds both aggregates valid`);
  }
  check(await until(async () => (await state(C)).hub.machines[m].posted === 3, 60), "C, told of no one, has both payments in the machine's queue, read from the chain");
  check(await until(async () => (await tip(C)).transactions === 1, 60), "C's run applies the first payment and refuses the second, whose note is spent");
  console.log(`    both payments in every run ${((Date.now() - began) / 1000).toFixed(1)} s after A was asked to post`);

  // C folds both batches from the chain alone, taking both aggregates as children of its root.
  const fromC = await ask("C's fold", C);
  const landed = await sendAll("C's fold, from the chain alone", fromC.root.transactions);
  fromC.ws.close();
  const skipped = await sha3("Skipped(uint256,bytes32,uint256)");
  check(!landed.receipts.some((r) => r.logs.some((l) => l.topics[0] === skipped)), "C's fold applies: its root states both batches' facts");
  const now = await held(m);
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) {
    check(await until(async () => (await settledAt(base)) === now && (await tip(base)).configuration === now, 60), `${name}'s run ends where the hub stands`);
  }
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) {
    const s = await state(base);
    check(s.reproofs === 0, `${name} proved no message's leaf twice (${s.leaves_proven} leaves proven)`);
  }
  check(spendable(wallet("alice", A, "balance", "alice").out) === 70, "Alice holds 70: her payment applied");
  check(spendable(wallet("bob", C, "balance", "bob").out) === 30, "Bob holds 30, read from C, which never saw his payment's proof");
  check(spendable(wallet("carol", B, "balance", "carol").out) === 0, "Carol holds nothing: the twin's payment, second in L1's order, was refused");

  console.log(failed ? `${failed} checks failed` : "all checks passed");
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
