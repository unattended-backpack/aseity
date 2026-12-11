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
check(JSON.parse(replica.topics()).length === 5, "five topics of the hub's events");
for (let k = 0; k < 4; k++) check(replica.domain(k) === session.domains[k], `machine ${k}'s domain`);

// A key and a signature made here are the ones made natively.
const secret = new Uint8Array(32).fill(0xa1);
const [alice, keyMs] = timed(() => wasm.publicKey(secret));
check(wasm.toHex(alice) === session.keys[0], `a secret's public key (${keyMs.toFixed(0)} ms)`);
const bob = wasm.fromHex(session.keys[1]);
// The session's mints: salts 1 and 2 to Alice on machine 1 (hubsettle).
const salt = (n) => new Uint8Array(16).fill(n);
const [one, two] = [wasm.mintId(alice, salt(1)), wasm.mintId(alice, salt(2))];
const [signed, signMs] = timed(() => wasm.transferMessage(session.domains[1], secret, one, two, bob, "130"));
check(wasm.toHex(signed.first) === session.post_first[6], "a transfer's body");
check(wasm.toHex(signed.second) === session.post_second[6], `its signature, ${signed.second.length} bytes (${signMs.toFixed(0)} ms)`);
check(wasm.toHex(wasm.mintMessage(alice, salt(1))) === session.post_first[1], "a mint");
const [paid] = JSON.parse(wasm.transferOutputs(session.domains[1], signed.first));
// Bob's 130 went 30 to Alice in the fourth settlement, witnessed; a mint posted after the third is his too.
const bobs = JSON.parse(replica.owned(1, bob));
check(bobs.length === 2 && bobs.every(([id, value]) => value === "100" && id !== paid), "the coins a key holds, by id, after a witnessed transfer");
const whole = JSON.parse(replica.message(1, "q2"));
check(whole.second === session.post_second[6], "a message whole");
fs.writeFileSync(path.join(root, "target/wasm-node/calldata.txt"), wasm.postCalldata(signed.first, signed.second));
let threw = false;
try { wasm.publicKey(new Uint8Array(31)); } catch { threw = true; }
check(threw, "a secret of another length is refused");
const size = fs.statSync(path.join(root, "web/pkg/replica_bg.wasm")).size;
console.log(`module ${size} bytes`);
process.exit(failed ? 1 : 0);
