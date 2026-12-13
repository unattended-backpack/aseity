// The operator end to end, as a page with a wallet would drive it: `node scripts/operator_check.cjs <page url>`.
//
// It posts with an account of the node's own (a dev chain's unlocked account stands in for a wallet), tells the
// operator over its WebSocket, receives each message's proof, asks for a settlement, sends the root's
// transactions itself in order, asks for the plan again part way (and expects only what is left), and checks
// that the hub then holds what the root proved. Each machine is posted to through its vault, the coins deposit
// holding the wei it mints. Then it hands the operator messages off the chain (a witnessed transfer, whose
// signature never reaches the chain; a mint, which it refuses, since a deposit off the chain holds no wei), asks
// for a second settlement, and checks that the run it staged carries the transfer and that a reader of the chain
// alone rebuilds the same coins. The operator sends nothing in any of this.
// Run it on an instance of your own: it posts and settles.
//
// `node scripts/operator_check.cjs <page url> post <file>` stops once the three proofs are received and writes
// them to <file>; `... kept <file>` is then a page that comes later, after the operator was restarted: it must
// find the same three messages proven, be given the same proofs, and settle them.
const path = require("path");
const W = require(path.join(__dirname, "../target/wasm-node/replica.js"));
const base = process.argv[2] || "http://127.0.0.1:18552";
const [phase = "all", kept] = process.argv.slice(3);
const fs = require("fs");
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

(async () => {
  const cfg = await (await fetch(base + "/config.json")).json();
  // It posts and settles on whatever hub the page names: EXPECT_HUB says which one it may.
  if (process.env.EXPECT_HUB && process.env.EXPECT_HUB.toLowerCase() !== String(cfg.hub).toLowerCase()) throw new Error(`the page at ${base} is of the hub ${cfg.hub}, not the one expected`);
  if (!cfg.ws) throw new Error(`the page at ${base} names no operator to ask`);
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
  // The wallet: an account the dev node holds. Account 5, which the operator's own keys are not.
  const account = (await rpc("eth_accounts", []))[5];
  // A wallet fills in the gas and the fee itself; the dev node's own sending wants them given.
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

  // The operator, over its WebSocket.
  const frames = [];
  const waiters = [];
  let ws;
  const connect = async () => {
    ws = new WebSocket(cfg.ws);
    ws.addEventListener("message", (event) => {
      const frame = JSON.parse(event.data);
      frames.push(frame);
      for (const w of [...waiters]) if (w.test(frame)) { waiters.splice(waiters.indexOf(w), 1); w.resolve(frame); }
    });
    await new Promise((resolve, reject) => { ws.addEventListener("open", resolve); ws.addEventListener("error", () => reject(new Error(`no WebSocket at ${cfg.ws}`))); });
  };
  await connect();
  const next = (what, test, seconds = 300) => new Promise((resolve, reject) => {
    const already = frames.find(test);
    if (already) return resolve(already);
    waiters.push({ test, resolve });
    setTimeout(() => reject(new Error(`timed out waiting for ${what}`)), seconds * 1000);
  });
  const say = (frame) => ws.send(JSON.stringify(frame));
  const suggested = await (await fetch(base + "/suggestions.json")).json();
  // A node is suggested by its address, or as { url, logRange, rate } with how it likes to be asked.
  const nodes = suggested.rpc.map((node) => (typeof node === "string" ? node : node.url));
  check(JSON.stringify(suggested.operator) === JSON.stringify([cfg.ws]) && nodes.every((url) => url === cfg.rpc),
    `the page suggests this operator, ${suggested.operator.join(", ")}, and its node, ${nodes.join(", ") || "none"}`);
  const hello = await next("hello", (f) => f.type === "hello", 10);
  check(hello.protocol === 2 && hello.hub === cfg.hub, `hello: protocol ${hello.protocol}, hub ${hello.hub}`);
  // The operator stays a few blocks behind the chain: wait until it has seen both machines just created.
  const both = (f) => ["brainfuck", "coins"].every((k) => f.machines.some((m) => m.kind === k));
  const first = await next("a status with both machines", (f) => f.type === "status" && f.synced && both(f), 60);
  const kinds = first.machines.map((m) => m.kind);
  const [bf, cs] = [kinds.indexOf("brainfuck"), kinds.indexOf("coins")];
  console.log(`machines: ${kinds.join(", ")}; posting from ${account}`);

  let root;
  const settle = async (label) => {
    const t0 = Date.now();
    const mark = frames.length;
    say({ type: "settle" });
    const found = await next("the root", (f) => frames.indexOf(f) >= mark && (f.type === "root" || (f.type === "error" && f.about === "settle")), 300);
    if (found.type !== "root") throw new Error(`settle: ${found.message}`);
    console.log(`${label}: root ${found.id} ${((Date.now() - t0) / 1000).toFixed(1)} s after asking: ${found.steps.length} machines, ${found.transactions.length} transactions; ${found.stats.leaves} proofs joined, ${found.stats.prove_seconds.toFixed(1)} s proving`);
    return found;
  };
  // A settlement of a message just posted: asked again while the operator has not read the post off the chain yet.
  const settleOnce = async (label) => {
    for (let tries = 0; ; tries++) {
      try {
        return await settle(label);
      } catch (e) {
        if (tries >= 60 || !/nothing to settle/.test(String(e.message))) throw e;
        await sleep(1000);
      }
    }
  };
  if (phase === "kept") {
    // A page that comes later: it posted nothing here, and the operator has been restarted since the proofs were made.
    const saved = JSON.parse(fs.readFileSync(kept, "utf8"));
    const st = await next("the messages proven", (f) => f.type === "status" && f.synced && f.messages.length >= saved.length && f.messages.every((m) => m.status === "proven"), 60);
    check(st.messages.length === saved.length, `a page that comes later is shown ${st.messages.length} messages proven and not settled`);
    for (const was of saved) {
      const mark = frames.length;
      say({ type: "proof", machine: was.machine, id: was.id });
      const now = await next("a kept proof", (f) => frames.indexOf(f) >= mark && (f.type === "proof" || f.type === "error") && f.machine === was.machine && f.id === was.id, 30);
      // KEPT_MAY_DIFFER: a run that spoils kept proofs on purpose expects some to be made again.
      if (process.env.KEPT_MAY_DIFFER) console.log(`machine ${was.machine} message ${was.id}: ${now.type !== "proof" ? "no proof" : now.node === was.node ? "the proof made before the restart" : "a proof made again"}`);
      else check(now.type === "proof" && now.node === was.node, `machine ${was.machine} message ${was.id}: the proof given is the one made before the restart`);
    }
    root = await settle("asked by the later page");
    let spent = 0;
    for (const tx of root.transactions) spent += (await sendTx(tx)).gas;
    console.log(`the later page's wallet sent ${root.transactions.length} transactions, ${spent} gas`);
    for (const s of lastSteps(root)) check((await held(s.machine)) === s.after, `machine ${s.machine}: the hub holds what the root proved`);
    await next("the operator to see it", (f) => f.type === "status" && f.messages.length === 0 && f.request?.stage === "done", 120);
    check(true, "the operator shows everything settled");
    ws.close();
    process.exit(failed ? 1 : 0);
  }

  // Posts, from the wallet, through the machine's vault (its creator, as the chain logged it), with the wei the
  // message holds; the operator is only told, and answers with each message's proof.
  const replica = new W.Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps));
  replica.takeLogs(JSON.stringify(await chainLogs(replica)));
  const vaults = JSON.parse(replica.state()).machines.map((m) => m.creator);
  const post = async (machine, a, b, value = "0x0") => {
    const sent = await sendTx({ to: vaults[machine], data: W.postCalldata(a, b), value });
    say({ type: "posted", tx: sent.hash });
    return sent;
  };
  const [ALICE, BOB] = [new Uint8Array(32).fill(0xa1), new Uint8Array(32).fill(0xb0)];
  const [alice, bob] = [W.publicKey(ALICE), W.publicKey(BOB)];
  const before = frames.filter((f) => f.type === "proof").length;
  const at = Date.now();
  const gas = [];
  // The program holds 7 wei, which a Brainfuck machine pays back: an exit, withdrawn once the machine is pinned.
  gas.push((await post(bf, text(",[.,]"), text("keyless"), "0x7")).gas);
  gas.push((await post(cs, W.mintMessage(alice, crypto.getRandomValues(new Uint8Array(16))), new Uint8Array(0), "0x64")).gas);
  // The transfer is signed for this machine's domain, which the page's replica computes from the chain.
  const logs = await chainLogs(replica);
  replica.takeLogs(JSON.stringify(logs));
  const mine = JSON.parse(replica.owned(cs, alice));
  const coin = mine[mine.length - 1][0];
  const pay = W.transferMessage(replica.domain(cs), ALICE, coin, coin, bob, "30");
  gas.push((await post(cs, pay.first, pay.second)).gas);
  console.log(`three posts from the wallet: ${gas.join(", ")} gas`);
  await next("three proofs", () => frames.filter((f) => f.type === "proof").length >= before + 3, 180);
  const proofs = frames.filter((f) => f.type === "proof").slice(-3);
  console.log(`three proofs received ${((Date.now() - at) / 1000).toFixed(1)} s after the first post: ${proofs.map((p) => `machine ${p.machine} message ${p.id}, ${(p.node.length - 2) / 2} bytes`).join("; ")}`);
  check(proofs.every((p) => p.node.startsWith("0x" + Buffer.from("hubnode1").toString("hex")) && p.before !== p.after), "each is a node with the machine's configuration before and after its message");
  check(proofs[1].app === cfg.apps.coins && proofs[2].before === proofs[1].after, "the two coins proofs chain: one ends where the next begins");
  const asked = frames.length;
  say({ type: "proof", machine: cs, id: proofs[1].id });
  const again = await next("the proof asked for", (f) => frames.indexOf(f) >= asked && f.type === "proof" && f.machine === cs && f.id === proofs[1].id, 30);
  check(again.node === proofs[1].node, "a proof asked for by machine and id is the same proof");
  if (phase === "post") {
    fs.writeFileSync(kept, JSON.stringify(proofs.map((p) => ({ machine: p.machine, id: p.id, node: p.node }))));
    console.log(`three proofs written to ${kept}`);
    ws.close();
    process.exit(failed ? 1 : 0);
  }

  // The settlement: asked of the operator, sent by the wallet.
  root = await settle("asked");
  const total = root.transactions.length;
  console.log(`proof ${(root.proof.length - 2) / 2} bytes, ${root.transactions.reduce((n, t) => n + (t.data.length - 2) / 2, 0)} bytes of calldata`);
  check(root.steps.every((s) => s.before !== s.after) && total >= 3, "the root names each machine's step and the transactions that land it");
  const planned = root.transactions.reduce((n, t) => n + Number(t.gas ?? NaN), 0);
  check(root.transactions.every((t) => /^0x[0-9a-f]+$/.test(t.gas ?? "")) && planned > 100e6 && planned < 200e6, `every transaction carries its gas: ${planned} in all, the cost a page shows before sending`);
  for (const s of firstSteps(root)) check((await held(s.machine)) === s.before, `machine ${s.machine}: the hub stands where the root starts`);
  let spent = 0;
  for (const tx of root.transactions.slice(0, 5)) spent += (await sendTx(tx)).gas;
  // Part way: the plan again is what is left, and nothing already mined.
  const marker = frames.length;
  const t1 = Date.now();
  say({ type: "plan", id: root.id });
  const rest = await next("the plan again", (f) => frames.indexOf(f) >= marker && (f.type === "root" || (f.type === "error" && f.about === "plan")), 120);
  if (rest.type !== "root") throw new Error(`plan: ${rest.message}`);
  check(rest.transactions.length === total - 5, `after five are mined the plan is the ${rest.transactions.length} left (${((Date.now() - t1) / 1000).toFixed(1)} s to work out)`);
  for (const tx of rest.transactions) spent += (await sendTx(tx)).gas;
  console.log(`the wallet sent ${total} transactions, ${spent} gas`);
  for (const s of lastSteps(root)) check((await held(s.machine)) === s.after, `machine ${s.machine}: the hub holds what the root proved`);
  const done = await next("the operator to see it", (f) => f.type === "status" && f.messages.length === 0 && f.request?.stage === "done", 30);
  check(done.machines.every((m) => m.settled === m.tip), "the operator shows every machine settled at its tip");

  // The exit: the hub pins the Brainfuck machine where it stands, and its vault pays the 7 wei under the pin, to the
  // payee the exit's own account names; never twice.
  const pinned = await held(bf);
  await sendTx({ to: cfg.hub, data: W.pinCalldata(bf) });
  const exiting = new W.Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps));
  exiting.takeLogs(JSON.stringify(await chainLogs(exiting)));
  const shown = JSON.parse(exiting.state()).machines[bf];
  check(shown.pins.length === 1 && shown.pins[0].configuration === pinned && shown.pins[0].envelope?.exits === 1,
    "a reader of the chain finds the pin, and opens the pinned configuration: one exit");
  const payee = "0x" + "be".repeat(20);
  const withdraw = JSON.parse(exiting.withdrawal(bf, pinned, 0, payee));
  check(withdraw.exit.value === "7" && withdraw.exit.to === account.toLowerCase(), `the exit pays 7 wei to the account that posted: ${withdraw.exit.to}`);
  await sendTx({ to: withdraw.to, data: withdraw.data });
  const paid = BigInt(await rpc("eth_getBalance", [payee, "latest"]));
  check(paid === 7n, `the vault paid it to the payee the account named: ${paid} wei`);
  let refusedAgain = null;
  try { await sendTx({ to: withdraw.to, data: withdraw.data }); } catch (e) { refusedAgain = e.message; }
  check(refusedAgain !== null, "and not twice");

  // Off the chain: Bob pays Alice 10 of his 30, witnessed, and Alice mints, whole; both handed to the operator.
  const hand = async (machine, first, second, witnessed) => {
    const mark = frames.length;
    say({ type: "submit", machine, first: W.toHex(first), second: W.toHex(second), witnessed });
    return next("an answer to submit", (f) => frames.indexOf(f) >= mark && (f.type === "submitted" || (f.type === "error" && f.about === "submit")), 30);
  };
  const reader = new W.Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps));
  const logs2 = await chainLogs(reader);
  reader.takeLogs(JSON.stringify(logs2));
  const bobs = JSON.parse(reader.owned(cs, bob));
  check(bobs.length === 1 && bobs[0][1] === "30", "Bob holds the 30 the posted transfer paid him");
  const gift = W.transferMessage(reader.domain(cs), BOB, bobs[0][0], bobs[0][0], alice, "10");
  const forged = Uint8Array.from(gift.second);
  forged[100] ^= 1;
  const refused = await hand(cs, gift.first, forged, true);
  check(refused.type === "error" && /not signed/.test(refused.message), `a witnessed transfer badly signed is refused at the door: ${refused.message}`);
  const handed = await hand(cs, gift.first, gift.second, true);
  check(handed.type === "submitted" && /^0x[0-9a-f]{64}$/.test(handed.id), `a witnessed transfer is taken into the pool: ${handed.id}`);
  const twice = await hand(cs, gift.first, gift.second, true);
  check(twice.type === "submitted" && twice.id === handed.id, "handed again, it is the same message");
  const offMint = await hand(cs, W.mintMessage(alice, crypto.getRandomValues(new Uint8Array(16))), new Uint8Array(0), false);
  check(offMint.type === "error" && /vault/.test(offMint.message), `a mint off the chain is refused, holding no wei: ${offMint.message}`);
  const pooled = await next("the pool in a status", (f) => f.type === "status" && f.messages.filter((m) => m.status === "pending").length === 1, 30);
  check(pooled.messages.every((m) => m.status === "pending"), "the status shows the transfer waiting in the pool");
  const second = await settle("asked again, for the pool");
  const stages = second.transactions.filter((t) => t.data.startsWith("0x85fd63cd"));
  check(stages.length >= 1 && second.steps.some((s) => s.batched), `the second root's run is staged (${stages.length} call) and carries messages nobody posted`);
  const stagedBytes = stages.reduce((n, t) => n + (t.data.length - 2) / 2, 0);
  check(stagedBytes < 2000, `the run's calldata holds no signature: ${stagedBytes} bytes for a transfer`);
  let spent2 = 0;
  const stageGas = [];
  for (const tx of second.transactions) {
    const sent = await sendTx(tx);
    spent2 += sent.gas;
    if (tx.data.startsWith("0x85fd63cd")) stageGas.push(sent.gas);
  }
  console.log(`the wallet sent ${second.transactions.length} transactions, ${spent2} gas; staging the run took ${stageGas.join(", ")} gas, against ${gas[2]} for the posted transfer`);
  for (const s of lastSteps(second)) check((await held(s.machine)) === s.after, `machine ${s.machine}: the hub holds what the second root proved`);

  const later = new W.Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps));
  const logs3 = await chainLogs(later);
  later.takeLogs(JSON.stringify(logs3));
  const state = JSON.parse(later.state());
  const carried = state.timeline.filter((e) => e.machine === cs && e.source !== "queued");
  check(carried.length === 1 && carried.every((e) => e.settled && e.source === "witnessed" && e.second_len === 0),
    "a reader of the chain alone finds it settled, the witnessed transfer without its signature");
  const values = (key) => JSON.parse(later.owned(cs, key)).map(([, v]) => Number(v)).sort((a, b) => a - b);
  check(JSON.stringify(values(bob)) === "[20]" && values(alice).includes(10), `and rebuilds the coins: Bob ${values(bob)}, Alice ${values(alice)}`);
  check(state.machines[cs].alarm === null, "with no alarm");
  const seenAt = frames.length;
  await next("the operator to see it", (f) => frames.indexOf(f) >= seenAt && f.type === "status" && f.messages.length === 0 && f.request?.stage === "done" && f.request?.id === second.id, 60);
  const marker2 = frames.length;
  say({ type: "plan", id: root.id });
  const late = await next("a late plan", (f) => frames.indexOf(f) >= marker2 && (f.type === "root" || f.type === "error"), 60);
  check(late.type === "error" && /^(settled|unknown)/.test(late.message), `a plan asked for after it landed is refused: ${late.message}`);
  say({ type: "settle" });
  const none = await next("a settle with nothing to do", (f) => frames.indexOf(f) > frames.indexOf(late) && f.type === "error" && f.about === "settle", 30);
  check(/nothing to settle/.test(none.message), `with nothing unsettled a settle is refused: ${none.message}`);

  // A private message, brought proven: its poster runs a program and an input no one else sees on the Brainfuck
  // machine where its run stands, proves it in segments, lifts and chains them to one node (`hubsettle private`),
  // and hands the operator the residue and the node. The operator checks the node and settles it in the place of a
  // leaf; a copy proven from where the machine stood before is refused, and so is a node of another message.
  const scratch = fs.mkdtempSync(path.join(require("os").tmpdir(), "private-"));
  const proveHere = (program, input, blind) => {
    fs.writeFileSync(path.join(scratch, "config.json"), JSON.stringify(cfg));
    fs.writeFileSync(path.join(scratch, "program"), program);
    fs.writeFileSync(path.join(scratch, "input"), input);
    return chainLogs(new W.Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps))).then((logs) => {
      fs.writeFileSync(path.join(scratch, "logs.json"), JSON.stringify(logs));
      const out = require("child_process").execFileSync(path.join(__dirname, "../target/release/hubsettle"),
        ["private", ...["config.json", "logs.json"].map((f) => path.join(scratch, f)), String(bf), ...["program", "input"].map((f) => path.join(scratch, f)), ...(blind ? [blind] : [])],
        { stdio: ["ignore", "pipe", "inherit"] });
      return JSON.parse(out.toString());
    });
  };
  const bfAt = await held(bf);
  const t0p = Date.now();
  const secret = await proveHere(",>++++++++++[<+>-]<.", "A");
  check(secret.before === bfAt, `the poster proves from where the hub holds the machine (${((Date.now() - t0p) / 1000).toFixed(1)} s, a node of ${(secret.node.length - 2) / 2} bytes)`);
  const bring = async (first, node) => {
    const mark = frames.length;
    say({ type: "submit", machine: bf, first, second: "0x", witnessed: true, node });
    return next("an answer to submit", (f) => frames.indexOf(f) >= mark && (f.type === "submitted" || (f.type === "error" && f.about === "submit")), 60);
  };
  const wrong = await bring("0x" + "07".repeat(3), secret.node);
  check(wrong.type === "error" && /consume this message/.test(wrong.message), `a node of another message is refused: ${wrong.message}`);
  const brought = await bring(secret.first, secret.node);
  check(brought.type === "submitted", `the private message is taken, brought proven: ${brought.message ?? brought.id}`);
  if (process.env.RESTART) {
    // Restarted before it settles: the message comes back from what the operator kept, still brought proven.
    ws.close();
    const restartMark = frames.length;
    require("child_process").execFileSync("bash", ["-c", process.env.RESTART], { stdio: "inherit" });
    for (let tries = 0; ; tries++) {
      try { await connect(); break; } catch (e) { if (tries > 120) throw e; await sleep(1000); }
    }
    const back = await next("the private message back in the pool", (f) => frames.indexOf(f) >= restartMark && f.type === "status" && f.synced && f.messages.some((m) => m.id === brought.id), 120);
    check(!!back, "restarted, the operator holds the private message from its disk");
  }
  const third = await settle("asked for the private message");
  for (const tx of third.transactions) await sendTx(tx);
  const bfStep = spanOf(third, bf);
  check(bfStep && (await held(bf)) === bfStep.after && bfStep.before === bfAt, "the hub holds the Brainfuck machine where the private message left it");
  const stale = await bring(secret.first, secret.node);
  check(stale.type === "error" && /proven from/.test(stale.message), `the same node, once the machine has moved on, is refused: prove it again (${stale.message})`);


  const afterPrivate = new W.Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps));
  afterPrivate.takeLogs(JSON.stringify(await chainLogs(afterPrivate)));
  const bfState = JSON.parse(afterPrivate.state()).machines[bf];
  check(bfState.settled.configuration === bfStep.after && bfState.alarm === null, "a reader of the chain follows the machine past the private message, from its residue alone");

  // Through the vault: the poster commits to a program and an input and posts the commitment holding 9 wei, which the
  // standard's escrow holds. Another message is posted after it; then the poster proves the run at the tip and brings
  // the reveal, which claims the entry, and Brainfuck pays the 9 wei back, as it pays back every deposit. A second
  // commitment, holding 5 wei, is never revealed: it waits in the escrow until its poster cancels it through the vault.
  const hubsettle = path.join(__dirname, "../target/release/hubsettle");
  fs.writeFileSync(path.join(scratch, "program"), ",[.,]");
  fs.writeFileSync(path.join(scratch, "input"), "vault");
  const commit = JSON.parse(require("child_process").execFileSync(hubsettle, ["private-commit", path.join(scratch, "program"), path.join(scratch, "input")]).toString());
  await post(bf, new Uint8Array(0), Buffer.from(commit.c.slice(2), "hex"), "0x9");
  await post(bf, new TextEncoder().encode(",[.,]"), new TextEncoder().encode("between"));
  for (let tries = 0; tries < 120; tries++) {
    const open = (await (await fetch(base + "/api/state")).json()).hub.timeline.filter((e) => e.machine === bf && e.status !== "settled");
    if (open.length >= 2) break;
    await sleep(500);
  }
  const opened = await proveHere(",[.,]", "vault", commit.blind);
  check(opened.opens === commit.c, `the poster proves the run that claims its commitment at the tip (a node of ${(opened.node.length - 2) / 2} bytes)`);
  let revealed;
  for (let tries = 0; tries < 60; tries++) {
    const mark = frames.length;
    say({ type: "submit", machine: bf, first: opened.first, second: "0x", witnessed: false, node: opened.node, reveal: commit.c, entry: opened.entry });
    revealed = await next("an answer to submit", (f) => frames.indexOf(f) >= mark && (f.type === "submitted" || (f.type === "error" && f.about === "submit")), 60);
    if (revealed.type === "submitted" || !/commitment/.test(revealed.message)) break;
    await sleep(1000);
  }
  check(revealed.type === "submitted", `the reveal is taken at the tip, brought proven: ${revealed.message ?? revealed.id}`);
  const fourth = await settle("asked for the reveal");
  for (const tx of fourth.transactions) await sendTx(tx);
  const bfOpened = spanOf(fourth, bf);
  check(bfOpened && (await held(bf)) === bfOpened.after, "the hub holds the Brainfuck machine where the reveal left it, after the message posted between");
  const readBf = async () => {
    const reader = new W.Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps));
    reader.takeLogs(JSON.stringify(await chainLogs(reader)));
    return JSON.parse(reader.state()).machines[bf];
  };
  {
    const msgs = await readBf();
    check(msgs.alarm === null && msgs.settled.configuration === bfOpened.after, "a reader of the chain alone follows the reveal taken after a later message");
    check(msgs.escrow.length === 0 && msgs.exits.some((e) => e.value === "9"), `the reveal claimed the escrow's entry, and its 9 wei are owed back: escrow ${JSON.stringify(msgs.escrow)}`);
  }
  await post(bf, new Uint8Array(0), Buffer.from(commit.c.slice(2), "hex").map((b) => b ^ 1), "0x5");
  const fifth = await settleOnce("asked for the commitment no one reveals");
  for (const tx of fifth.transactions) await sendTx(tx);
  const waiting = await readBf();
  const entry = waiting.escrow.find((e) => e.value === "5");
  check(entry && !waiting.exits.some((e) => e.value === "5"), `the unrevealed commitment waits in the escrow, settled, its wei not paid back: escrow ${JSON.stringify(waiting.escrow)}`);
  const index = BigInt(entry ? entry.index : 0).toString(16).padStart(64, "0");
  const cancelled = await sendTx({ to: vaults[bf], data: "0x40e58ee5" + index });
  say({ type: "posted", tx: cancelled.hash });
  const sixthBf = await settleOnce("asked for the cancel");
  for (const tx of sixthBf.transactions) await sendTx(tx);
  const afterVault = await readBf();
  check(afterVault.escrow.length === 0 && afterVault.exits.some((e) => e.value === "5"), `the poster's cancel pays the 5 wei back: exits ${afterVault.exits.map((e) => e.value).join(", ")}`);
  check(afterVault.alarm === null, "and a reader of the chain alone agrees, with no alarm");

  const r = await fetch(base + "/api/settle", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  check(r.status === 404, "the operator offers no settle of its own");
  // Coins' demonstration: a coins machine hides nothing, so its commitment is the reveal's digest under the zero
  // blind, which the leaf checks; the reveal goes to the operator with no node. The commitment's 6 wei wait in the
  // escrow, and the reveal claims them as Alice's deposit.
  const body = W.mintMessage(alice, crypto.getRandomValues(new Uint8Array(16)));
  const bodyHex = "0x" + Buffer.from(body).toString("hex");
  const hollow = require("child_process").execFileSync(hubsettle, ["hollow-commit", bodyHex]).toString().trim();
  await post(cs, new Uint8Array(0), Buffer.from(hollow.slice(2), "hex"), "0x6");
  // The reveal names the escrow's entry its commitment went into: the open one holding its 6 wei, once read.
  let coinsShown;
  for (let tries = 0; tries < 60; tries++) {
    const mine = ((await (await fetch(base + "/api/state")).json()).hub.machines[cs].escrow || []).find((e) => e.value === "6");
    if (!mine) { await sleep(1000); continue; }
    const mark = frames.length;
    say({ type: "submit", machine: cs, first: bodyHex, second: "0x", witnessed: false, reveal: hollow, entry: mine.index });
    coinsShown = await next("an answer to submit", (f) => frames.indexOf(f) >= mark && (f.type === "submitted" || (f.type === "error" && f.about === "submit")), 60);
    if (coinsShown.type === "submitted" || !/commitment/.test(coinsShown.message)) break;
    await sleep(1000);
  }
  check(coinsShown.type === "submitted", `the coins reveal is taken with no node: ${coinsShown.message ?? coinsShown.id}`);
  const sixth = await settleOnce("asked for the coins reveal");
  for (const tx of sixth.transactions) await sendTx(tx);
  const afterCoins = new W.Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps));
  afterCoins.takeLogs(JSON.stringify(await chainLogs(afterCoins)));
  const csState = JSON.parse(afterCoins.state()).machines[cs];
  check(csState.alarm === null && (await held(cs)) === csState.settled.configuration, "the hub holds the coins machine past the commitment and its reveal, and a reader agrees");
  const aliceCoins = JSON.parse(afterCoins.owned(cs, alice)).map(([, v]) => Number(v));
  check(aliceCoins.includes(6), `the reveal's deposit is made of the escrowed 6 wei: Alice holds ${aliceCoins}`);
  ws.close();
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error("FAIL " + e.message); process.exit(1); });
