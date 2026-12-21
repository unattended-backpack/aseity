// Facts through two operators of one hub, as pages with a wallet would drive them (`make test-facts`).
//
// `node scripts/facts_check.cjs <page A> <page B>`, with VAULT (a FactVault of the hub for the lock of SECRET),
// SECRET, HUBSETTLE (the hubsettle binary) and RESTART (a command that restarts A) in the environment:
// a lock fact is handed to A, which takes it once, refuses a spoiled copy, and passes it to B over the gossip
// network; A, restarted, still holds it. B settles the fact alone, through settleTree; the hub states it, both
// pools let it go, and the vault pays on it once. Then a message to every machine (more than sixteen) and a second
// fact, in zero knowledge, handed to B: A settles all of them in one root, by one call or, wider than one
// transaction takes, landed and applied in parts; every machine moves, the fact is recorded for good, and the vault
// pays on the record and, by the path an operator reads off the chain, on a second fact of the same set.
// Run it on an instance of your own: it posts and settles.
const path = require("path");
const { execFileSync } = require("child_process");
const W = require(path.join(__dirname, "../target/wasm-node/replica.js"));
const [baseA, baseB] = process.argv.slice(2);
const { VAULT, SECRET, HUBSETTLE, RESTART } = process.env;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (ok, what) => { console.log(`${ok ? "ok  " : "FAIL"} ${what}`); if (!ok) failed += 1; };
const SETTLE_TREE = "0x0d534205";
const LAND = "0x011ee053";
const APPLY_PART = "0x9c550cc4";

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
    this.frames = [];
    this.waiters = [];
    this.cfg = await until(`${this.name}'s page`, async () => (await fetch(this.base + "/config.json")).json(), 120);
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
  async plan(id) {
    const mark = this.frames.length;
    this.say({ type: "plan", id });
    return this.next("the root again", (f) => this.frames.indexOf(f) >= mark && ((f.type === "root" && f.id === id) || (f.type === "error" && f.about === "plan")), 600);
  }
  async path(program, fact) {
    const mark = this.frames.length;
    this.say({ type: "path", program, fact });
    return this.next("an answer to path", (f) => this.frames.indexOf(f) >= mark && (f.type === "path" || (f.type === "error" && f.about === "path")), 120);
  }
  async fact(node) {
    const mark = this.frames.length;
    this.say({ type: "fact", node });
    return this.next("an answer to fact", (f) => this.frames.indexOf(f) >= mark && (f.type === "fact" || (f.type === "error" && f.about === "fact")), 60);
  }
  async settle() {
    const t0 = Date.now();
    const mark = this.frames.length;
    this.say({ type: "settle" });
    const found = await this.next("the root", (f) => this.frames.indexOf(f) >= mark && (f.type === "root" || (f.type === "error" && f.about === "settle")), 900);
    if (found.type !== "root") throw new Error(`${this.name} settle: ${found.message}`);
    console.log(`${this.name} asked: root ${found.id} ${((Date.now() - t0) / 1000).toFixed(1)} s after asking: ${found.steps.length} machines, ${found.facts.length} facts, ${found.transactions.length} transactions`);
    return found;
  }
}

(async () => {
  const A = new Operator(baseA, "A");
  const B = new Operator(baseB, "B");
  await A.open();
  await B.open();
  const cfg = A.cfg;
  const rpc = async (method, params) => {
    const r = await fetch(cfg.rpc, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const j = await r.json();
    if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
    return j.result;
  };
  const cast = (...args) => execFileSync("cast", args, { encoding: "utf8" }).trim();
  const call = (to, signature, ...args) => cast("call", to, signature, ...args, "--rpc-url", cfg.rpc);
  const account = (await rpc("eth_accounts", []))[5];
  const sendTx = async (tx) => {
    const gas = tx.gas ?? "0x" + Math.ceil(Number(await rpc("eth_estimateGas", [{ from: account, to: tx.to, data: tx.data }])) * 1.2).toString(16);
    const fee = "0x" + (2n * BigInt(await rpc("eth_gasPrice", [])) + 1n).toString(16);
    const hash = await rpc("eth_sendTransaction", [{ from: account, to: tx.to, data: tx.data, gas, maxFeePerGas: fee, maxPriorityFeePerGas: "0x1" }]);
    for (;;) {
      const receipt = await rpc("eth_getTransactionReceipt", [hash]);
      if (receipt) {
        if (receipt.status !== "0x1") throw new Error(`transaction ${hash} reverted`);
        return { hash, gas: Number(receipt.gasUsed), data: tx.data };
      }
      await sleep(250);
    }
  };
  const reverts = async (tx) => rpc("eth_estimateGas", [{ from: account, to: tx.to, data: tx.data }]).then(() => false, () => true);
  const machinesSelector = (await rpc("web3_sha3", [W.toHex(Buffer.from("machines(uint256)"))])).slice(0, 10);
  const held = async (machine) => "0x" + (await rpc("eth_call", [{ to: cfg.hub, data: machinesSelector + machine.toString(16).padStart(64, "0") }, "latest"])).slice(66, 130);
  const balance = async (who) => BigInt(await rpc("eth_getBalance", [who, "latest"]));

  const TO = "0x00000000000000000000000000000000000fac75";
  const AMOUNT = 10n ** 17n;
  const chainId = Number(await rpc("eth_chainId", []));
  const lockFact = (nonce, zk) => {
    const [fact, node] = execFileSync(HUBSETTLE, ["lock-fact", String(chainId), VAULT, TO, String(AMOUNT), String(nonce), SECRET, zk ? "1" : "0"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim().split("\n");
    return { fact, node };
  };
  const program = call(VAULT, "program()(bytes32)");
  const wordOf = (fact) => call(cfg.hub, "factWord(bytes32,bytes32)(bytes32)", program, fact);
  const factSet = (root) => Number(call(cfg.hub, "factSets(bytes32)(uint256)", root).split(" ")[0]);
  const pooled = async (op) => (await op.state()).facts.map((f) => f.word);

  const brainfuck = (s) => s.hub.machines.filter((m) => m.kind === "brainfuck").length;
  for (const op of [A, B]) await op.next("a status with the machines", (f) => f.type === "status" && f.synced && f.machines.length >= 17, 180);
  const machines = (await A.state()).hub.machines.map((m, k) => [k, m.kind]).filter(([, kind]) => kind === "brainfuck").map(([k]) => k);
  check(machines.length > 16, `${machines.length} Brainfuck machines on the hub`);
  for (const op of [A, B]) await until(`${op.name} to be on the network`, async () => (await op.state()).gossip.peers.length >= 1, 60);

  // A fact, handed to A: taken once, refused spoiled, passed to B.
  let t0 = Date.now();
  const first = lockFact(0, false);
  console.log(`a plain lock fact proven in ${((Date.now() - t0) / 1000).toFixed(1)} s: ${(first.node.length / 2 - 1)} bytes`);
  const word = wordOf(first.fact);
  // Spoiled before it is held: once A holds a fact, another copy of it is taken as held and never verified.
  const spoiled = first.node.slice(0, -4) + (first.node.slice(-4) === "0000" ? "0001" : "0000");
  const refused = await A.fact(spoiled);
  check(refused.type === "error", `A refuses a spoiled copy: ${refused.message}`);
  const taken = await A.fact(first.node);
  check(taken.type === "fact" && taken.new && taken.word === word, `A takes the fact: ${taken.word ?? taken.message}`);
  const again = await A.fact(first.node);
  check(again.type === "fact" && !again.new, "A takes it again as one it holds");
  const fake = await A.fact("0x" + Buffer.from("hubnode2").toString("hex") + "07");
  check(fake.type === "error", `A refuses bytes that are no fact node: ${fake.message}`);
  t0 = Date.now();
  await until("B to hold the fact", async () => (await pooled(B)).includes(word), 60);
  check(true, `B holds the fact ${((Date.now() - t0) / 1000).toFixed(1)} s later, over the gossip network`);

  // A, restarted, keeps it.
  execFileSync("bash", ["-c", RESTART], { stdio: "inherit" });
  await A.open();
  await until("A to hold the fact again", async () => (await pooled(A)).includes(word), 120);
  check(true, "A, restarted, holds the fact from its disk");

  // B settles the fact alone.
  const alone = await B.settle();
  check(alone.steps.length === 0 && alone.facts.length === 1 && alone.facts[0].fact === first.fact, "B's root states the fact and moves no machine");
  check(alone.transactions.at(-1).data.startsWith(SETTLE_TREE), "it settles through settleTree");
  let gas = 0;
  for (const tx of alone.transactions) gas += (await sendTx(tx)).gas;
  const lastAlone = alone.transactions.length;
  check(factSet(word) === 1, `the hub states it: factSets(${word.slice(0, 10)}) is 1 (${lastAlone} transactions, ${gas} gas in all)`);
  for (const op of [A, B]) await until(`${op.name} to let the fact go`, async () => (await pooled(op)).length === 0, 60);
  check(true, "A and B let the stated fact go");
  const pay = (nonce, root, index = 0, path = []) => ({ to: VAULT, data: cast("calldata", "pay(address,uint256,uint256,bytes32,uint256,bytes32[])", TO, String(AMOUNT), String(nonce), root, String(index), `[${path.join(",")}]`) });
  const before = await balance(TO);
  await sendTx(pay(0, word));
  check((await balance(TO)) - before === AMOUNT, "the vault pays on the stated fact, by its path");
  check(await reverts(pay(0, word)), "and not twice");
  check(await reverts(pay(1, word)), "and not on a fact never stated");

  // A message to every machine, and a fact in zero knowledge handed to B: A settles all of them in one root.
  // Each through the machine's vault, which alone posts to the hub.
  const vaults = (await A.state()).hub.machines.map((m) => m.creator);
  for (const machine of machines) {
    const sent = await sendTx({ to: vaults[machine], data: W.postCalldata(W.brainfuckMessage(Buffer.from(",[.,]"), Buffer.from([0x61 + (machine % 26)]))) });
    A.say({ type: "posted", tx: sent.hash });
  }
  t0 = Date.now();
  const second = lockFact(1, true);
  console.log(`a zero-knowledge lock fact proven in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
  const secondWord = wordOf(second.fact);
  const handed = await B.fact(second.node);
  check(handed.type === "fact" && handed.new, "B takes a fact proven in zero knowledge");
  const third = lockFact(3, false);
  const thirdWord = wordOf(third.fact);
  check((await A.fact(third.node)).new === true, "A takes a third fact, a plain one");
  await until("A to hold both", async () => { const held = await pooled(A); return held.includes(secondWord) && held.includes(thirdWord); }, 60);
  await until("A to see every message", async () => (await A.state()).hub.unsettled === machines.length, 120);
  const wide = await A.settle();
  check(wide.steps.length === machines.length && wide.facts.length === 2, `A's root moves ${wide.steps.length} machines and states ${wide.facts.length} facts`);
  const receipts = [];
  // A sender that stops after the first part: the operator keeps the root and its facts, and names what is left.
  const firstPart = wide.transactions.findIndex((tx) => tx.data.startsWith(APPLY_PART));
  const stop = firstPart >= 0 && wide.transactions.slice(firstPart + 1).some((tx) => tx.data.startsWith(APPLY_PART)) ? firstPart + 1 : wide.transactions.length;
  for (const tx of wide.transactions.slice(0, stop)) receipts.push(await sendTx(tx));
  if (stop < wide.transactions.length) {
    await sleep(15000);
    const kept = await pooled(A);
    check(kept.includes(secondWord) && kept.includes(thirdWord), "after the first part alone, A still pools the root's facts");
    const again = await A.plan(wide.id);
    const left = again.type === "root" ? again.transactions : [];
    check(left.length > 0 && left.every((tx) => tx.data.startsWith(APPLY_PART)), `and names what is left of the root: ${again.message ?? left.length + " parts"}`);
    for (const tx of left) receipts.push(await sendTx(tx));
  }
  const settled = await Promise.all(wide.steps.map(async (s) => (await held(s.machine)) === s.after));
  check(settled.every(Boolean), `the hub holds where every one of the ${settled.length} machines ends`);
  // The operator reads each fact's place off the chain: the two are one set of two, a path of one sibling each.
  const pathTo = await A.path(program, second.fact);
  check(pathTo.type === "path" && pathTo.path.length === 1 && factSet(pathTo.root) === 2, `A names the set the hub states the fact in, and its path: ${pathTo.message ?? "a set of " + factSet(pathTo.root)}`);
  check(call(cfg.hub, "isFact(bytes32,bytes32,bytes32,uint256,bytes32[])(bool)", program, second.fact, pathTo.root, String(pathTo.index), `[${pathTo.path.join(",")}]`) === "true", "the hub finds the fact by that path");
  // A page's replica reads the same place off the chain's logs alone, and the hub finds the fact by it.
  const reader = new W.Replica(cfg.chain, cfg.hub, JSON.stringify(cfg.apps));
  reader.takeLogs(JSON.stringify(await rpc("eth_getLogs", [{ address: cfg.hub, fromBlock: "0x" + Number(cfg.from ?? 0).toString(16), toBlock: "latest" }])));
  const place = JSON.parse(reader.factPlace(program, second.fact));
  check(place?.root === pathTo.root && place.index === pathTo.index && call(cfg.hub, "isFact(bytes32,bytes32,bytes32,uint256,bytes32[])(bool)", program, second.fact, place.root, String(place.index), `[${place.path.join(",")}]`) === "true",
    "a replica reads the fact's place off the logs, and the hub finds the fact by it");
  const unknown = await A.path(program, "0x" + "ab".repeat(32));
  check(unknown.type === "error", `and names none for a fact never stated: ${unknown.message}`);
  const calls = (selector) => receipts.filter((r) => r.data.startsWith(selector)).map((r) => [r, r]);
  const [lands, parts, whole] = [calls(LAND), calls(APPLY_PART), calls(SETTLE_TREE)];
  if (parts.length) {
    check(lands.length === 1 && parts.length > 1 && !whole.length, `a root too wide for one transaction lands once and applies in ${parts.length} parts`);
    console.log(`  land: ${lands[0][1].gas} gas; parts: ${parts.map(([tx, r]) => r.gas).join(", ")} gas`);
  } else {
    check(whole.length === 1 && !lands.length, "a root that fits one transaction settles by settleTree");
    console.log(`  settleTree over ${wide.steps.length} machines and a fact: ${whole[0][1].gas} gas`);
  }
  console.log(`  ${receipts.length} transactions, ${receipts.reduce((a, r) => a + r.gas, 0)} gas in all`);
  await sendTx({ to: cfg.hub, data: cast("calldata", "record(bytes32,bytes32,bytes32,uint256,bytes32[])", program, second.fact, pathTo.root, String(pathTo.index), `[${pathTo.path.join(",")}]`) });
  check(call(cfg.hub, "holds(bytes32,bytes32)(bool)", program, second.fact) === "true", "the fact is recorded for good");
  const mid = await balance(TO);
  await sendTx(pay(1, "0x" + "00".repeat(32)));
  check((await balance(TO)) - mid === AMOUNT, "the vault pays on the record");
  const thirdPath = await B.path(program, third.fact);
  check(thirdPath.type === "path" && thirdPath.root === pathTo.root && thirdPath.index !== pathTo.index, "B names the same set for the third fact, at the other place");
  const late = await balance(TO);
  await sendTx(pay(3, thirdPath.root, thirdPath.index, thirdPath.path));
  check((await balance(TO)) - late === AMOUNT, "the vault pays on the third fact by the path B named");
  for (const op of [A, B]) await until(`${op.name} to follow`, async () => {
    const s = await op.state();
    return s.hub.unsettled === 0 && s.facts.length === 0 && s.alarm === null;
  }, 120);
  check(true, "A and B each show everything settled, no fact pooled, no alarm");

  console.log(failed ? `${failed} checks failed` : "every check passed");
  process.exit(failed ? 1 : 0);
})().catch((error) => {
  console.log(`FAIL ${error.message}`);
  process.exit(1);
});
