// The page's WebAssembly module against the native build: `node scripts/wasm_check.cjs` after `make wasm` and
// `cargo test --release -p replica` (which writes what the native build computed, beside the hub's session).
const fs = require("fs");
const path = require("path");
const root = path.join(__dirname, "..");
const wasm = require(path.join(root, "target/wasm-node/replica.js"));
const hub = path.join(root, "artifacts/hub");
const read = (name) => fs.readFileSync(path.join(hub, name), "utf8");
const session = JSON.parse(read("session.json"));
let failed = 0;
const check = (ok, what) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failed += 1;
};
const timed = (f) => {
  const at = process.hrtime.bigint();
  const out = f();
  return [out, Number(process.hrtime.bigint() - at) / 1e6];
};

// Numbers at 2^32, a signature, a Brainfuck run: the same words as the native build's.
const [said, selfMs] = timed(() => wasm.selftest());
check(said === read("selftest.txt"), `the build's own checks say what the native build says (${selfMs.toFixed(0)} ms)`);

// The session's logs rebuild the state the native replica rebuilt, to the byte.
const replica = new wasm.Replica(session.chain_id, session.contract, JSON.stringify({ brainfuck: session.apps[0], coins: session.apps[1], shielded: session.apps[4] }));
const logs = JSON.parse(read("logs.json"));
const [, replayMs] = timed(() => {
  // In two pieces, as a page that polls takes them.
  replica.takeLogs(JSON.stringify(logs.slice(0, 9)));
  replica.takeLogs(JSON.stringify(logs.slice(9)));
});
check(replica.state() === read("replica.json"), `the session's ${logs.length} logs rebuild the native replica's state (${replayMs.toFixed(0)} ms)`);
check(JSON.parse(replica.topics()).length === 11, "eleven topics of the hub's events, Opened and Owed among them");
const fact = JSON.parse(replica.machineFact(session.holding_program, session.holding_configuration, session.holding_statement));
check(fact?.fact === session.holding_fact && fact.index === 1 && fact.machines[0]?.machine === 1 && fact.machines[0].pinned, "a fact about machine 1, read back with its path");
// Machine 0's exit, under the configuration the session pinned it at: the tip Brainfuck paid back to Alice.
const finals = session.final_configurations;
const out = JSON.parse(replica.execution(0, finals[0], 0));
check(out.exit.to === "0x" + "a1".repeat(20) && out.exit.data === "0x" && out.exit.value === BigInt(session.exit_value[0]).toString() && out.data.length === 2 + 2 * (4 + 32 * 46), "an exit, executed under its pin");
const gave = JSON.parse(replica.abandonment(0, finals[0], 0, "0x" + "ee".repeat(20)));
check(gave.data.length === 2 + 2 * (4 + 32 * 46) && gave.data.slice(0, 10) === "0xf4e7fd48", "an exit, given up by its owner");
check(wasm.pinCalldata(3) === "0xb2e8ef1a" + (3).toString(16).padStart(64, "0"), "a pin's calldata: Hub.pin(3)");
for (let k = 0; k < 4; k++) check(replica.domain(k) === session.domains[k], `machine ${k}'s domain`);

// A key made here is the one made natively: a secret's key on machine 1.
const secret = new Uint8Array(32).fill(0xa1);
const hubBytes = wasm.fromHex(session.contract);
const [alice, keyMs] = timed(() => wasm.publicKey(session.chain_id, hubBytes, 1, secret));
check(wasm.toHex(alice) === session.keys[0], `a secret's key on its machine (${keyMs.toFixed(0)} ms)`);
const bob = wasm.fromHex(session.keys[1]);
// The session's mints: salts 1 and 2 to Alice on machine 1 (hubsettle), and its transfer's payload through the vault.
const salt = (n) => new Uint8Array(16).fill(n);
const [one, two] = [wasm.mintId(alice, salt(1)), wasm.mintId(alice, salt(2))];
check(wasm.toHex(wasm.mintMessage(alice, salt(1))) === session.post_message[1], "a mint");
check(wasm.toHex(wasm.transferPayload(one, two, bob, "130")) === session.post_message[6], "a transfer's payload");
// A transfer's payload through the vault is a message of no kind: Bob's one coin is the mint posted after the third
// settlement.
const bobs = JSON.parse(replica.owned(1, bob));
check(bobs.length === 1 && bobs[0][1] === "100", "the coins a key holds, by id");
const message = JSON.parse(replica.message(1, "q2"));
check(message.message === session.post_message[6] && message.queued === 2, "a message through the vault, whole");
fs.writeFileSync(path.join(root, "target/wasm-node/calldata.txt"), wasm.postCalldata(wasm.fromHex(session.post_message[6])));
let threw = false;
try { wasm.publicKey(session.chain_id, hubBytes, 1, new Uint8Array(31)); } catch { threw = true; }
check(threw, "a secret of another length is refused");
const size = fs.statSync(path.join(root, "web/pkg/replica_bg.wasm")).size;
console.log(`module ${size} bytes`);
process.exit(failed ? 1 : 0);
