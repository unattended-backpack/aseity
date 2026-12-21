// A shielded coins machine driven end to end, as its users would, across two operators of one hub joined over the
// gossip network. The wallet (crates/shieldedwallet) proves each spend on this computer, as a posted entry with its
// credential's proof, and hands it to both operators; this script, standing in for a page and its account, asks an
// operator to post the pooled entries as a batch (`docs/posted-batches.md`), sends the batch's transactions, asks
// for each settlement and sends it.
//
// Alice and Bob keep their wallets apart, as two computers would: Alice reads operator A and Bob operator B, and
// each knows the other by an address alone. A deposit is posted through the machine's vault, holding its wei, and
// both runs take it from the chain; its root is an anchor at once, so it can be spent with no batch ended before.
// Alice pays Bob's address, posted in a batch; Bob pays her
// back out of that unsettled note, in the next batch, before any settlement. One settlement then lands them all,
// crossing both batches' markers, and her payment handed over again is refused at the door: its tags are spent. Bob
// deposits and pays Alice out of two notes; A restarts before posting, losing its pool of entries, and his wallet's
// resubmission hands the spend over again. A deposit is two notes, so Alice deposits and pays two people at once,
// both payments handed over before any batch and carried by one; then her wallet splits a note into two. At the end
// both operators' machines are what the wallets rebuild, and the hub holds it.
//
//   node scripts/shielded_check.cjs http://127.0.0.1:<A> http://127.0.0.1:<B>      (make test-shielded-operator)
//
// RESTART is a command that restarts operator A. REVEALS_ONLY=1 runs the two private payments alone, Alice's from
// the command-line wallet and Carol's from the WebAssembly module, each revealed by an entry its wallet proves and
// both operators take, posted in a batch: no deposit, payment, restart, settlement or cancel.
const { execFileSync, execSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const [A, B] = [process.argv[2] || "http://127.0.0.1:18582", process.argv[3] || "http://127.0.0.1:18588"];
const root = process.env.SHIELDED_WALLETS || fs.mkdtempSync("/tmp/shielded-wallets-");
const dirs = { alice: path.join(root, "alice-computer"), bob: path.join(root, "bob-computer"), dave: path.join(root, "bob-computer") };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (ok, what) => { console.log(`${ok ? "ok  " : "FAIL"} ${what}`); if (!ok) failed += 1; };

// The wallet of `who`, on its own computer, reading `operators`.
const wallet = (who, operators, ...args) => {
  try {
    const out = execFileSync("target/release/shieldedwallet", args, {
      // The check spends before any landing decides a batch: its wallets opt in to optimistic anchoring (decision 17).
      env: { ...process.env, SHIELDED_OPERATOR: operators, SHIELDED_WALLETS: dirs[who], SHIELDED_OPTIMISTIC: "1" }, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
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
    const value = tx.value ?? "0x0";
    const gas = tx.gas ?? "0x" + Math.ceil(Number(await rpc("eth_estimateGas", [{ from: account, to: tx.to, data: tx.data, value }])) * 1.2).toString(16);
    const fee = "0x" + (2n * BigInt(await rpc("eth_gasPrice", [])) + 1n).toString(16);
    const hash = await rpc("eth_sendTransaction", [{ from: account, to: tx.to, data: tx.data, value, gas, maxFeePerGas: fee, maxPriorityFeePerGas: "0x1" }]);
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
    // Each machine holds what the root's last step of it proved (a root moves each machine once).
    const lasts = root.steps.filter((s, k) => !root.steps.slice(k + 1).some((t) => t.machine === s.machine));
    for (const s of lasts) check((await held(s.machine)) === s.after, `${label}: machine ${s.machine} holds what the root proved`);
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
  const runs = async (count, notes) => {
    const [a, b] = [await tip(A), await tip(B)];
    return a.transactions === count && b.transactions === count && a.notes === notes && b.notes === notes && a.configuration === b.configuration;
  };
  // A deposit: the wallet keeps its secret and gives the calldata, which the account sends to the machine's vault
  // with the wei.
  const deposit = async (who, base, wei) => {
    const made = wallet(who, base, "deposit", who, String(wei));
    const calldata = (/^(0x[0-9a-f]+)$/m.exec(made.out) || [])[1];
    const vault = (await state(base)).hub.machines[m].creator;
    await sendTx({ to: vault, data: calldata, value: "0x" + wei.toString(16) });
    return made.ok && calldata;
  };

  // The pooled entries posted as one batch, asked of the operator at `base`; its transactions sent by this account.
  const postBatch = async (label, base) => {
    const r = await fetch(base + "/api/post-entries", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    const batch = await r.json();
    if (!r.ok) throw new Error(`post-entries (${label}): ${batch.error}`);
    let gas = 0;
    for (const tx of batch.transactions) gas += await sendTx(tx);
    console.log(`    ${label}: a batch of ${batch.entries}, an aggregate of ${batch.bytes} bytes proven in ${batch.seconds.toFixed(1)} s; ${batch.transactions.length} transactions, ${gas} gas`);
    return batch;
  };

  const only = process.env.REVEALS_ONLY === "1";
  if (!only) {
  // Alice's deposit, posted through the vault, is in both operators' runs: each reads it from the chain.
  check(await deposit("alice", A, 100), "Alice deposits 100 through the machine's vault");
  check(await until(() => runs(0, 2), 60), "her deposit's note is in A's run and in B's, which are one run, read from the chain");
  check(spendable(wallet("alice", A, "balance", "alice").out) === 100, "Alice can count her 100 at once, with nothing settled");
  // No batch has ended on the fresh machine, and none need: the deposit recorded the root a spend anchors to.
  check(await until(async () => (await tip(A)).anchor && (await tip(B)).anchor, 60), "both runs record the deposit's root as an anchor");

  // Alice pays Bob's address, handed to both and posted in a batch; Bob pays her back out of that note, in the
  // next batch; nothing is settled yet.
  const kept = path.join(dirs.alice, "alice.json");
  const pay = wallet("alice", `${A},${B}`, "send", "alice", addresses.bob, "30");
  const payment = JSON.parse(fs.readFileSync(kept, "utf8")).pending.find((p) => /payment of 30/.test(p.what));
  check(pay.ok && pay.out.includes(`handed to ${A}, ${B}`), "Alice pays Bob's address 30, handed to both operators");
  await postBatch("Alice's payment", A);
  check(await until(() => runs(1, 4), 60), "the payment is in both runs, from the chain");
  check(spendable(wallet("bob", B, "balance", "bob").out) === 30, "Bob finds his 30 in the run, sealed to his key, on his own computer, before any settlement");
  check(wallet("bob", `${B},${A}`, "send", "bob", addresses.alice, "10").ok, "Bob pays Alice 10 out of that unsettled note");
  await postBatch("Bob's payment", B);
  check(await until(() => runs(2, 6), 60), "his payment is in both runs");
  const alice = wallet("alice", A, "balance", "alice").out;
  check(spendable(alice) === 80 && /not yet settled/.test(alice), "Alice holds 80 (her change and Bob's 10), in the run and not yet settled");
  check((await held(m)) !== (await tip(A)).configuration, "the hub holds none of it yet");

  // One settlement lands the three; A, which did not ask for it, keeps its run.
  await settle("a deposit and two transactions, settled by B", B);
  const landed = await tip(B);
  check(landed.transactions === 2 && landed.spent === 4 && (await held(m)) === landed.configuration, "the hub holds the deposit and the two transactions, landed at once");
  check(await until(async () => (await tip(A)).configuration === landed.configuration, 30), "A's run is the one B settled");
  check(spendable(wallet("alice", A, "balance", "alice").out) === 80 && spendable(wallet("bob", B, "balance", "bob").out) === 20, "Alice holds 80, Bob 20, settled");
  const replay = await fetch(A + "/api/entry", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payment.body),
  });
  const refusal = await replay.json();
  check(replay.status === 400 && /spent/.test(refusal.error ?? ""), `her settled payment handed over again is refused at the door: ${refusal.error}`);

  // Bob deposits 100, two notes of 50, spendable at once, its root an anchor; he pays Alice 90 out
  // of those two notes. A restarts before it posts, losing its pool of entries; his wallet's resubmission hands the spend
  // over again, and A posts it.
  check(await deposit("bob", B, 100), "Bob deposits 100 through the machine's vault");
  check(await until(() => runs(2, 8), 60), "his deposit is in both runs");
  check(await until(async () => spendable(wallet("bob", B, "balance", "bob").out) === 120, 60), "Bob can spend 120");
  check(wallet("bob", `${B},${A}`, "send", "bob", addresses.alice, "90").ok, "Bob pays Alice's address 90, from his deposit's two notes, not settled");
  if (process.env.RESTART) {
    execSync(process.env.RESTART, { stdio: "inherit" });
    check(await until(async () => (await state(A)).hub.machines[m].tip.configuration === (await tip(B)).configuration, 60), "A restarts, its run read from the chain again");
  }
  const resent = wallet("bob", `${A},${B}`, "resubmit", "bob");
  check(resent.ok, "Bob's wallet still keeps his payment, and hands it over again");
  check(/waiting to enter the run/.test(wallet("bob", B, "balance", "bob").out), "until a batch carries it, his wallet says the payment waits to enter the run");
  await postBatch("Bob's payment of 90", A);
  check(await until(() => runs(3, 10), 60), "his payment is in both runs");
  check(/kept here until a settlement/.test(wallet("bob", B, "balance", "bob").out), "his wallet says it keeps the payment until a settlement takes it in");
  await settle("Bob's deposit and payment, settled by A", A);
  const bobKept = JSON.parse(fs.readFileSync(path.join(dirs.bob, "bob.json"), "utf8")).pending;
  wallet("bob", B, "balance", "bob");
  const bobAfter = JSON.parse(fs.readFileSync(path.join(dirs.bob, "bob.json"), "utf8")).pending;
  check(bobKept.length === 1 && bobAfter.length === 0, `his wallet kept the payment until the settlement (${bobKept.length}), and lets it go once it lands (${bobAfter.length})`);
  check(spendable(wallet("alice", A, "balance", "alice").out) === 170 && spendable(wallet("bob", B, "balance", "bob").out) === 30, "Alice holds 170, Bob 30");
  check(wallet("alice", A, "status").ok && wallet("bob", B, "status").ok, "each wallet's rebuilt machine is its operator's");
  check((await held(m)) === (await tip(A)).configuration && (await held(m)) === (await tip(B)).configuration, "the hub holds both operators' tip");
  }

  // Through the vault: Alice pays Bob 25 new wei privately. Her wallet makes the transaction and gives the calldata
  // of its commitment, which her account posts with the wei: the chain sees wei go into the vault, and no payee.
  // The escrow holds the wei; once the operators have read the commitment her wallet proves the reveal, an entry
  // naming the escrow's entry, and hands it to both, which post it in a batch. The reveal claims the escrowed wei,
  // and Bob finds 25 more, sealed to his key.
  const made = wallet("alice", `${A},${B}`, "private", "alice", addresses.bob, "25");
  const calldata = (/^(0x[0-9a-f]+)$/m.exec(made.out) || [])[1];
  check(made.ok && calldata, "Alice's wallet makes a private payment to Bob and gives its commitment's calldata");
  await sendTx({ to: (await state(A)).hub.machines[m].creator, data: calldata, value: "0x19" });
  let revealed = null;
  for (let tries = 0; tries < 60 && !revealed; tries++) {
    const out = wallet("alice", `${A},${B}`, "reveal", "alice");
    if (/revealed to/.test(out.out)) revealed = out.out;
    else await sleep(1000);
  }
  check(revealed && revealed.includes(`revealed to ${A}, ${B}`), `once the commitment is in the run, her wallet proves the reveal and both operators take it: ${(revealed || "").trim().split("\n").pop()}`);
  await postBatch("Alice's reveal", A);
  check(await until(() => (only ? runs(1, 2) : runs(4, 12)), 60), "the reveal is one transaction in both runs, two notes made");
  check(spendable(wallet("bob", B, "balance", "bob").out) === (only ? 25 : 55), "Bob finds 25 more in the run, before any settlement");
  if (!only) {
  await settle("Alice's private payment, settled by B", B);
  check(spendable(wallet("bob", B, "balance", "bob").out) === 55 && (await held(m)) === (await tip(A)).configuration, "settled, Bob holds 55 and the hub holds the revealed payment");

  // A private payment never revealed: its 7 wei wait in the escrow until Alice's wallet gives the calldata of its
  // cancel, which her account sends to the vault; the cancel pays the 7 wei back as an exit.
  const unrevealed = wallet("alice", `${A},${B}`, "private", "alice", addresses.bob, "7");
  const keptCalldata = (/^(0x[0-9a-f]+)$/m.exec(unrevealed.out) || [])[1];
  await sendTx({ to: (await state(A)).hub.machines[m].creator, data: keptCalldata, value: "0x7" });
  let cancel = null;
  for (let tries = 0; tries < 60 && !cancel; tries++) {
    const out = wallet("alice", A, "cancel", "alice");
    const found = /entry (\d+) of the escrow[^\n]*\n(0x40e58ee5[0-9a-f]{64})/.exec(out.out);
    if (found) cancel = found;
    else await sleep(1000);
  }
  check(!!cancel, `her wallet finds the payment's entry in the escrow and gives its cancel: entry ${cancel && cancel[1]}`);
  await sendTx({ to: (await state(A)).hub.machines[m].creator, data: cancel[2] });
  check(await until(async () => (await state(A)).hub.machines[m].escrow.length === 0, 60), "the cancel empties the escrow in the operator's run");
  await settle("Alice's cancel, settled by A", A);
  const exits = (await state(A)).hub.machines[m].exits.map((e) => e.value);
  check(exits.includes("7") && spendable(wallet("bob", B, "balance", "bob").out) === 55, `settled, the 7 wei are an exit to withdraw, and Bob holds 55 still: exits ${exits.join(", ")}`);
  }

  // Carol's wallet is the client's prover itself, its one-thread WebAssembly module, driven through the calls Ark
  // makes of it: her spending key derived as Ark derives it, her state kept by this script as Ark keeps it, the
  // machine rebuilt from an operator's state each call, and every transaction's proof made in the module on one
  // thread, as Firefox makes it. Her private payment's reveal is proven in the module too, an entry like a spend.
  const prover = require("./prover_node.cjs").start();
  const domain = (await state(A)).hub.machines[m].domain.replace(/^0x/, "");
  const { key } = prover.call("shielded.key", { seed: "c0".repeat(32), domain });
  check(key === await rpc("web3_sha3", ["0x" + Buffer.from("ark/shielded/v1").toString("hex") + "c0".repeat(32) + domain]), "Carol's spending key is keccak256(\"ark/shielded/v1\", her first secret, the machine's domain)");
  let carol = null;
  const as = async (name, extra = {}, base = A) => {
    const answer = prover.call(`shielded.${name}`, { key, state: carol, chain: await state(base), machine: m, optimistic: true, ...extra });
    if (answer.state !== undefined) carol = answer.state;
    return answer;
  };
  const handOver = async (body) => {
    const took = [];
    // A spend and a reveal are posted entries.
    for (const base of [A, B]) {
      const r = await fetch(base + "/api/entry", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      if (r.ok) took.push(base);
      else console.log(`    ${base} refused it: ${(await r.json()).error}`);
    }
    return took;
  };
  const carolHolds = async () => Number((await as("balance")).spendable);
  const timedAs = async (name, extra) => {
    const t0 = Date.now();
    const answer = await as(name, extra);
    return [answer, ((Date.now() - t0) / 1000).toFixed(1)];
  };

  const { address: carolAddress } = prover.call("shielded.address", { key });
  if (!only) {
  check(carolAddress.startsWith("shld") && carolAddress.length === 4 + 2 * (32 + 1184), "Carol's wallet, in the WebAssembly module, gives her address");
  const posted = await as("deposit", { amount: "50" });
  await sendTx({ to: (await state(A)).hub.machines[m].creator, data: posted.calldata, value: "0x32" });
  check(await until(async () => (await carolHolds()) === 50, 60), "Carol deposits 50 through the vault, and her wallet finds the note");
  // Her deposit's root is an anchor at once: her note can be spent with no batch ended after it.

  const bobBefore = spendable(wallet("bob", B, "balance", "bob").out);
  const [sent, sendS] = await timedAs("send", { to: fs.readFileSync(addresses.bob, "utf8").trim(), amount: "20" });
  const sentTook = await handOver(sent.handover.body);
  check(sentTook.length === 2, `her wallet proves a payment of 20 to Bob's address in the module (${sendS} s), and both operators take it`);
  await postBatch("Carol's payment", A);
  check(await until(() => spendable(wallet("bob", B, "balance", "bob").out) === bobBefore + 20, 60), "Bob finds the 20");
  check(await until(async () => (await carolHolds()) === 30, 60), "her change, 30, is spendable once the payment is in the run");

  const [paid, payS] = await timedAs("withdraw", { to: account, amount: "10" });
  check((await handOver(paid.handover.body)).length === 2, `she withdraws 10 to an L1 account, proven in the module (${payS} s)`);
  await postBatch("Carol's withdrawal", A);
  check(await until(async () => (await carolHolds()) === 20, 60), "her change, 20, is spendable once the withdrawal is in the run");
  }

  const aliceBefore = spendable(wallet("alice", A, "balance", "alice").out);
  const privately = await as("private", { to: fs.readFileSync(addresses.alice, "utf8").trim(), amount: "5" });
  await sendTx({ to: (await state(A)).hub.machines[m].creator, data: privately.calldata, value: "0x5" });
  let ready = null;
  for (let tries = 0; tries < 60 && !ready; tries++) {
    try {
      ready = (await as("reveals")).reveals.find((r) => r.body) ?? null;
    } catch (e) {
      console.log(`    the reveal failed in the module: ${e.message}`);
      break;
    }
    if (!ready) await sleep(2000);
  }
  check(!!ready, `once the commitment is in the run, her wallet proves the reveal in the module: an entry and its credential's proof (${ready ? Math.round(ready.proof_bytes / 1000) : "?"} KB)`);
  const revealTook = ready ? await handOver(ready.body) : [];
  check(revealTook.length === 2, "both operators take it");
  await postBatch("Carol's reveal", A);
  check(await until(() => spendable(wallet("alice", A, "balance", "alice").out) === aliceBefore + 5, 60), "Alice finds the 5");

  if (only) process.exit(failed ? 1 : 0);
  // Two payments at once: a deposit is two notes, so Alice deposits 1000 (500 and 500) and pays Bob 100 and Dave 200,
  // both handed over before any batch, each spending a note of its own under the same anchor. One batch carries
  // both, and both apply. Then her wallet splits a note into two, paid to herself, posted in the next batch.
  check(wallet("dave", B, "key", "dave").ok, "Dave's wallet, on Bob's computer");
  const daveAddress = path.join(dirs.dave, "dave.address");
  const tx0 = (await tip(A)).transactions;
  const [bobHeld, aliceHeld] = [spendable(wallet("bob", B, "balance", "bob").out), spendable(wallet("alice", A, "balance", "alice").out)];
  check(await deposit("alice", A, 1000), "Alice deposits 1000: two notes of 500");
  check(await until(async () => spendable(wallet("alice", A, "balance", "alice").out) === aliceHeld + 1000, 60), "her two notes are spendable at once");
  const toBob = wallet("alice", `${A},${B}`, "send", "alice", addresses.bob, "100");
  const toDave = wallet("alice", `${A},${B}`, "send", "alice", daveAddress, "200");
  check(toBob.ok && toDave.ok, "Alice pays Bob 100 and Dave 200, both handed over before any batch: the second needs no change from the first");
  const both = await postBatch("Alice's two payments", A);
  check(both.entries === 2, `one batch carries both (${both.entries} entries)`);
  check(await until(async () => (await tip(A)).transactions === tx0 + 2 && (await tip(B)).transactions === tx0 + 2, 60), "both apply, in both runs");
  check(await until(() => spendable(wallet("bob", B, "balance", "bob").out) === bobHeld + 100 && spendable(wallet("dave", B, "balance", "dave").out) === 200, 60), "Bob finds 100 and Dave 200");
  check(await until(() => spendable(wallet("alice", A, "balance", "alice").out) === aliceHeld + 700, 60), "Alice holds her change of both: 700 more than before");
  const split = wallet("alice", `${A},${B}`, "split", "alice");
  check(split.ok && /split of/.test(split.out), "her wallet splits her largest note into two, paid to herself");
  await postBatch("Alice's split", A);
  check(await until(async () => (await tip(A)).transactions === tx0 + 3, 60), "the split is a transaction in the run, like any payment");
  check(await until(() => spendable(wallet("alice", A, "balance", "alice").out) === aliceHeld + 700, 60), "the split moves nothing out: she holds the same");

  // Restored from her key alone, as a backup restores Ark: every note is found again, the deposit's too.
  const carolState = carol;
  carol = null;
  check((await carolHolds()) === 20, "her wallet restored from its key alone finds the same 20");
  carol = carolState;
  await settle("Carol's transactions, settled by A", A);
  check((await held(m)) === (await tip(A)).configuration && (await carolHolds()) === 20, "settled, the hub holds the machine her wallet rebuilds");
  check(carol.private.length === 0, "the reveal settled, her wallet forgets the payment");

  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
