// Posted batches, the race (docs/posted-batches.md, step 8): a shielded machine whose spends reach its queue in L1's
// order through posted batches of entries, each carrying an aggregate proof of its entries' credentials, uploaded in
// parts; two operators of it joined over the gossip network, and a third told of no one, which knows the machine
// from the chain alone.
//
// Alice deposits and a settlement lands it; a primer's batch gives the machine a batch end to anchor to. Her wallet
// is copied to a second computer, so two wallets hold the same note. She pays Bob from one, handed to A; her twin
// pays Carol from the other, handed to B: a double spend. A posts a batch of Alice's spend, B a batch of the twin's,
// so the double spend straddles two batches, in L1's order. C, which never saw either spend's proof, rebuilds every
// aggregate from the chain, and lands the fold of them all: the first spend applies, the second is refused. At the end
// every operator, every wallet and the hub agree, and no operator proved any message's leaf twice. Then a junk
// batch, which the L1 judge rejects (a payment Bob anchored to its end before the verdict goes stale, and is made
// again), and the escape hatch: Bob pays Carol in a batch no operator made, posted by an
// account no operator knows (`hubsettle batch`), and a settlement applies it.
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

// The race spends before any landing decides a batch: its wallets opt in to optimistic anchoring (decision 17),
// but where a check says otherwise.
const walletWith = (optimistic, who, operators, ...args) => {
  try {
    const out = execFileSync("target/release/shieldedwallet", args, {
      env: { ...process.env, SHIELDED_OPERATOR: operators, SHIELDED_WALLETS: dirs[who], SHIELDED_OPTIMISTIC: optimistic ? "1" : "0" },
      encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
    });
    process.stdout.write(out.replace(/^/gm, "    "));
    return { ok: true, out };
  } catch (e) {
    const out = (e.stdout || "") + (e.stderr || "");
    process.stdout.write(out.replace(/^/gm, "    "));
    return { ok: false, out };
  }
};
const wallet = (who, operators, ...args) => walletWith(true, who, operators, ...args);
// The notes a wallet's balance lists, summed, whether free or held by a payment it keeps.
const notes = (out) => [...out.matchAll(/^ +(\d+)  /gm)].reduce((sum, m) => sum + Number(m[1]), 0);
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
    const from = tx.from ?? account;
    const gas = tx.gas ?? "0x" + Math.ceil(Number(await rpc("eth_estimateGas", [{ from, to: tx.to, data: tx.data, value }])) * 1.2).toString(16);
    const fee = "0x" + (2n * BigInt(await rpc("eth_gasPrice", [])) + 1n).toString(16);
    const hash = await rpc("eth_sendTransaction", [{ from, to: tx.to, data: tx.data, value, gas, maxFeePerGas: fee, maxPriorityFeePerGas: "0x1" }]);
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
  const post = async (label, base) => {
    const r = await fetch(base + "/api/post-entries", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    const batch = await r.json();
    if (!r.ok) throw new Error(`post (${label}): ${batch.error}`);
    console.log(`    ${label}: ${batch.entries} entries, aggregate ${batch.bytes} bytes proven in ${batch.seconds.toFixed(1)} s`);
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

  // A primer's batch gives the machine its first batch end, which spends anchor to.
  check(wallet("alice", A, "prime", "alice").ok, "a primer is handed to A");
  const primer = await post("the primer's batch", A);
  await sendAll("the primer's batch, posted", primer.transactions);
  check(await until(async () => (await tip(A)).anchor && (await tip(B)).anchor && (await tip(C)).anchor, 120), "its batch refuses it, and every run records the batch end it closes");

  // The same wallet on a second computer: two wallets that hold one note.
  fs.cpSync(dirs.alice, dirs.twin, { recursive: true });
  const paid = wallet("alice", A, "send", "alice", bobAddress, "30");
  check(paid.ok && paid.out.includes(`handed to ${A}`), "Alice pays Bob 30, a posted entry handed to A");
  check((await tip(A)).transactions === 0, "nothing is in any run before a batch carries it");
  const twin = wallet("twin", B, "send", "alice", carolAddress, "40");
  check(twin.ok && twin.out.includes(`handed to ${B}`), "the twin pays Carol 40 from the same note, handed to B: a double spend");

  // A posts Alice's spend, B the twin's: the double spend straddles two batches.
  const began = Date.now();
  const batchA = await post("A's batch", A);
  const postedA = await sendAll("A's batch, posted", batchA.transactions);
  const batchB = await post("B's batch", B);
  const postedB = await sendAll("B's batch, posted", batchB.transactions);
  console.log(`    gas to post one spend, one a batch: ${postedA.gas} and ${postedB.gas}`);
  const checked = async (base) => { const s = await state(base); return s.batches.length === 3 && s.batches.every((b) => b.verdict === "valid"); };
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) {
    check(await until(async () => checked(base), 180), `${name} reads all three batches and finds every aggregate valid, rebuilt from the chain`);
  }
  check(await until(async () => (await state(C)).hub.machines[m].posted === 4, 60), "C, told of no one, has the deposit and the three batches' markers in the machine's queue");
  check(await until(async () => (await tip(C)).transactions === 1, 60), "C's run applies the first spend and refuses the second, whose tag is spent");
  console.log(`    both payments in every run ${((Date.now() - began) / 1000).toFixed(1)} s after A was asked to post`);

  // C folds both batches from the chain alone, taking both aggregates as children of its root.
  const fromC = await ask("C's fold", C);
  const landed = await sendAll("C's fold, from the chain alone", fromC.root.transactions);
  fromC.ws.close();
  const skipped = await sha3("Skipped(uint256,bytes32,uint256)");
  check(!landed.receipts.some((r) => r.logs.some((l) => l.topics[0] === skipped)), "C's fold applies: its root states the batches' facts, made over aggregates it rebuilt");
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
  check(spendable(wallet("carol", B, "balance", "carol").out) === 0, "Carol holds nothing: the twin's spend, second in L1's order, was refused");

  // A junk batch: a real spend of Alice's (5 to Bob, handed to A) over an aggregate that proves nothing (a real
  // aggregate's shape, then noise). Every operator's watcher refuses the aggregate, so no landing can cross its
  // marker; the L1 judge, driven by real transactions from this account, rejects it; every run takes it again,
  // rejected, its entry never read. A then posts its pool: the spend the rejected batch refused is reposted verbatim
  // and applies, and C's next settlement crosses both markers.
  const cast = (...args) => require("node:child_process").execFileSync("cast", args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], maxBuffer: 1 << 28 }).trim();
  check(wallet("alice", A, "send", "alice", bobAddress, "5").ok, "Alice pays Bob 5 more, handed to A");
  const body = JSON.parse(fs.readFileSync(path.join(dirs.alice, "alice.json"), "utf8")).pending.find((p) => /payment of 5 /.test(p.what)).body;
  const real = fs.readFileSync(path.join(__dirname, "../artifacts/posted/aggregates/aggregate-1.proof"));
  const junk = Buffer.concat([real.subarray(0, 128), require("node:crypto").randomBytes(real.length - 128)]);
  const uploadsAt = "0x" + (await rpc("eth_call", [{ to: cfg.hub, data: cast("calldata", "uploads()") }, "latest"])).slice(-40);
  const logBytecode = Number(BigInt(await rpc("eth_call", [{ to: cfg.hub, data: cast("calldata", "logBytecode()") }, "latest"])));
  const nonce = String(Date.now());
  let junkGas = 0;
  for (let at = 0; at < junk.length; at += 24 * 4096) {
    const chunk = "0x" + junk.subarray(at, Math.min(at + 24 * 4096, junk.length)).toString("hex");
    const data = require("./judge_driver.cjs").encode("append(uint256,bytes)", [{ uint: nonce }, { bytes: chunk }]);
    junkGas += Number((await sendTx({ to: uploadsAt, data })).gasUsed);
  }
  const e = body.entry;
  const appended = await sendTx({ to: uploadsAt, data: cast("calldata", "appendEntry(uint256,uint256,uint256,bytes32,bytes,bytes)", nonce, String(e.machine), String(e.kind), e.pid, e.outputs, e.payload) });
  const entryTopic = cast("keccak", "Entry(bytes32,uint256,uint256,uint256,bytes32)");
  const entryWord = "0x" + appended.logs.find((l) => l.topics[0] === entryTopic).data.slice(2 + 128, 2 + 192);
  junkGas += Number(appended.gasUsed);
  junkGas += Number((await sendTx({ to: uploadsAt, data: cast("calldata", "close(uint256)", nonce) })).gasUsed);
  const header = "0x" + require("node:crypto").randomBytes(16 * (logBytecode + 5)).toString("hex");
  const postedJunk = await sendTx({ to: cfg.hub, data: cast("calldata", "postMessages(uint256,bytes,bytes32[])", nonce, header, `[${entryWord}]`) });
  junkGas += Number(postedJunk.gasUsed);
  const messagesTopic = cast("keccak", "Messages(bytes32,address,bytes32,bytes32,uint256,bytes32,bytes32,bytes32,uint256,bytes)");
  const junkBatch = postedJunk.logs.find((l) => l.topics[0] === messagesTopic).topics[1];
  console.log(`    a junk batch posted for ${junkGas} gas: ${junkBatch.slice(0, 12)}..`);
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) {
    check(await until(async () => (await state(base)).hub.machines[m].posted === 5, 60), `${name} has the junk batch's marker in the queue`);
  }
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) {
    check(await until(async () => (await state(base)).batches.some((b) => b.id.replace(/^0x/, "") === junkBatch.replace(/^0x/, "") && b.verdict === null), 60), `${name} has not found the junk aggregate valid`);
  }
  // Optimistic anchoring: a marker is taken as accepted until a verdict comes, so every run applies the junk batch's
  // spend and records its end. Bob, reading A, holds 35; a payment of 33 to Carol needs both his notes, the junk
  // batch's among them, and anchors to the junk batch's end. It is kept, handed to no one.
  check(await until(async () => spendable(wallet("bob", A, "balance", "bob").out) === 35, 60), "before any verdict A's run takes the junk batch as accepted: Bob holds 35, read from A");
  const cautious = walletWith(false, "bob", A, "send-entry", "bob", carolAddress, "33");
  check(!cautious.ok && /wait for a landing/.test(cautious.out), "by default Bob's wallet will not spend the junk batch's note: no landing has decided its batch");
  const optimistic = wallet("bob", A, "send-entry", "bob", carolAddress, "33");
  check(optimistic.ok, "opted in, Bob pays Carol 33 from both his notes, anchored to the junk batch's end before its verdict: kept, handed to no one");
  const t1 = Date.now();
  const judged = await require("./judge_driver.cjs").judgeBatch({ rpc, sendTx, hub: cfg.hub, batch: junkBatch, from: account, log: console.log });
  check(judged.verdict === 2, `the L1 judge, driven by this account's transactions, rejects it (${judged.gas} gas, ${((Date.now() - t1) / 1000).toFixed(0)} s): amplification ${(judged.gas / junkGas).toFixed(1)} times its posting`);
  const verdictOf = async (base) => (await state(base)).hub.timeline.find((x) => x.marker && x.marker.batch.replace(/^0x/, "") === junkBatch.replace(/^0x/, ""))?.marker?.verdict;
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) {
    check(await until(async () => (await verdictOf(base)) === 2, 60), `${name} takes the junk batch again, rejected`);
  }
  // The rejection took the junk batch's end out of every run: Bob's payment to Carol, anchored there, is stale.
  check(await until(async () => /can no longer apply/.test(wallet("bob", A, "balance", "bob").out), 60), "the rejection leaves Bob's payment to Carol anchored to a root no run has: stale");
  const reposted = await post("A's batch, reposting the refused spend", A);
  check(reposted.entries === 1, "A's pool still holds the spend the rejected batch carried, and posts it again verbatim");
  await sendAll("A's batch, reposted", reposted.transactions);
  check(await until(async () => notes(wallet("bob", C, "balance", "bob").out) === 35, 120), "the reposted spend applies: Bob's notes hold 35 again, read from C");
  // The repost is verbatim, the first entry after the same root: the batch end it closes is the junk batch's, the same
  // root at the same slot. Bob's payment applies as made; resubmit hands it to A, which posts it.
  check(await until(async () => { const out = wallet("bob", A, "balance", "bob").out; return notes(out) === 35 && !/can no longer apply/.test(out); }, 120),
    "the verbatim repost puts the junk batch's end back, the same root at the same slot: Bob's payment is no longer stale");
  const remade = wallet("bob", A, "resubmit", "bob");
  check(remade.ok && /held by http/.test(remade.out), "resubmit hands Bob's payment, as made before the verdict, to A");
  const remadeBatch = await post("A's batch of Bob's remade payment", A);
  check(remadeBatch.entries === 1, "A posts the remade payment");
  await sendAll("A's batch of Bob's remade payment", remadeBatch.transactions);
  check(await until(async () => spendable(wallet("carol", C, "balance", "carol").out) === 33, 180), "the remade payment applies: Carol holds 33, read from C");
  const afterJunk = await ask("C's settlement across the rejected batch", C);
  const crossed = await sendAll("C's settlement across the rejected batch", afterJunk.root.transactions);
  afterJunk.ws.close();
  check(!crossed.receipts.some((r) => r.logs.some((l) => l.topics[0] === skipped)), "C's settlement crosses the rejected batch's marker, its entry never read, and the reposted one");
  const finalHeld = await held(m);
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) {
    check(await until(async () => (await settledAt(base)) === finalHeld, 60), `${name}'s run ends where the hub stands`);
  }

  // The escape hatch: a batch with no operator. Bob's wallet makes a payment of 2 to Carol and hands it to no one;
  // `hubsettle batch` proves its message node and the aggregate, and an account no operator knows sends the upload
  // and the post. Every operator rebuilds the aggregate from the chain, and C's settlement applies the payment.
  const batchesBefore = (await state(A)).batches.length;
  const handedNone = wallet("bob", C, "send-entry", "bob", carolAddress, "2");
  check(handedNone.ok, "Bob's wallet makes a payment of 2 to Carol, handed to no operator");
  const bodyFile = path.join(root, "escape-body.json");
  fs.writeFileSync(bodyFile, handedNone.out.trim().split("\n").at(-1));
  const t2 = Date.now();
  const built = JSON.parse(execFileSync("target/release/hubsettle", ["batch", cfg.hub, uploadsAt, bodyFile], { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], maxBuffer: 1 << 28 }));
  check(built.entries === 1, `hubsettle batch proves the aggregate of one entry on this computer (${built.bytes} bytes, ${((Date.now() - t2) / 1000).toFixed(0)} s)`);
  const stranger = (await rpc("eth_accounts", []))[7];
  for (const tx of built.transactions) await sendTx({ ...tx, from: stranger });
  console.log(`    the batch posted by ${stranger}, in ${built.transactions.length} transactions`);
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) {
    check(await until(async () => { const b = (await state(base)).batches; return b.length === batchesBefore + 1 && b.at(-1).verdict === "valid"; }, 120),
      `${name} reads the stranger's batch and finds its aggregate valid, rebuilt from the chain`);
  }
  check(await until(async () => spendable(wallet("carol", C, "balance", "carol").out) === 35, 180), "the stranger's batch is found valid, its payment in C's run: Carol holds 35");
  // Decision 17's default: C's landing decided every batch before the stranger's, whose end is the newest and has no
  // verdict yet. Carol's wallet, not opted in, pays Bob 30 from her note of 33 alone, anchored to the decided end; the
  // stranger's note of 2 waits. The payment applies.
  const bobBefore = notes(wallet("bob", C, "balance", "bob").out);
  const carolDefault = walletWith(false, "carol", C, "send", "carol", bobAddress, "30");
  check(carolDefault.ok, "by default Carol pays Bob 30 from her note the landing decided, anchored to its batch end, not the stranger's newer one");
  const defaultBatch = await post("C's batch of Carol's payment", C);
  await sendAll("C's batch of Carol's payment", defaultBatch.transactions);
  check(await until(async () => notes(wallet("bob", C, "balance", "bob").out) === bobBefore + 30, 180), "Carol's payment, anchored to the decided end, applies: Bob holds 30 more");
  const escaped = await ask("C's settlement of the stranger's batch", C);
  const escapedLanded = await sendAll("C's settlement of the stranger's batch", escaped.root.transactions);
  escaped.ws.close();
  check(!escapedLanded.receipts.some((r) => r.logs.some((l) => l.topics[0] === skipped)), "C's settlement states the batch's fact and applies the payment: no operator was handed it");
  const escapeHeld = await held(m);
  for (const [name, base] of [["A", A], ["B", B], ["C", C]]) {
    check(await until(async () => (await settledAt(base)) === escapeHeld, 60), `${name}'s run ends where the hub stands`);
  }

  console.log(failed ? `${failed} checks failed` : "all checks passed");
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
