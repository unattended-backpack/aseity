# Integration decisions

The judgement calls made on 2026-12-12 while bringing Ark, the post-quantum smart account, the client's WebAssembly prover and the escrow work together, under Tim's standing order to merge it all and make a test of the page with Ark possible. Each says what was decided, why, and what would undo it.

## Where the work is

All of it is on the branch `integration`, in the worktree `/home/tim/ef/pcs-integrate`. It is `dev` (34028bb, the prover) with `escrow` merged in (and with it `parity` and the private messages), Ark under `ark/`, and the goals that put Ark and the hub on one chain. The tags `pre-integration-dev`, `pre-integration-parity` and `pre-integration-escrow` mark where each branch stood before.

### `dev` is not moved

`dev` stays at 34028bb. It is checked out in `/home/tim/ef/pcs`, where the preview's operator (on `pcs-chain`, port 18546) runs. That operator runs `forge script script/HubLand.s.sol` from `contracts/` each time it plans a settlement (`crates/huboperator/src/ws.rs`), against the hub it deployed from `dev`'s contracts. The merge rewrites `Hub.sol` and `HubLander.sol`; moving `dev` would put the new lander under the old hub, and the preview's next settlement would likely fail. Stopping or redeploying the preview is Tim's to decide. No untracked file in `/home/tim/ef/pcs/docs` collides with the merge, and `artifacts/site-live` is untracked, so once the preview may be stopped or redeployed:

```
git -C /home/tim/ef/pcs merge --ff-only integration
```

then rebuild there (`make build`) and redeploy the preview (`make clean CONFIRM=1 && make up`), since its hub predates parity.

## Ark

### A snapshot, in `ark/`

`~/ef/pq-smart-account` has no git history, and its session asked that it not be made a repository. It is copied into `ark/` as its own `.gitignore` keeps it, without `node_modules`, `target`, `.output`, `.wxt`, test results, `/artifacts` or `.env`; `.env.example` and `.env.maintainer` (committed defaults, no secrets) come with it. Its two Cargo workspaces stay its own (its PLAN's decision 14), and the root workspace excludes `ark/`. Its verifier's bytecode and compiler settings are untouched, so the CreateX addresses (verifier `0x00000000504c1EB267e761dE9af42eAA3a1ba949`, factory `0x0000000063a9c5AE0D5f1F24a389D17143b82007`) and `wallet/core/tests/vectors.json` hold. `make test` in `ark/` passes here. Its copy of leanVM's leanSPHINCS and Keccak-256 (`ark/vendor/leanVM`) was later replaced by pcs's shared crates (see leanSPHINCS at 143 bits).

Two changes to `ark/Makefile`, both needed to build inside pcs:

- `export RUSTFLAGS ?=`. The root's `.cargo/config.toml` builds for the CPU at hand, and Cargo applies it to every workspace below the root. wasm-bindgen then refuses Ark's core (`__wbindgen_externref_table_dealloc` is missing), and the signer, whose output is compared byte for byte, would be built differently. An empty `RUSTFLAGS` takes precedence over the config file.
- `ark-deps` builds the core's bindings before `pnpm install` when they are missing: the extension's postinstall (`wxt prepare`) imports them, and a fresh checkout has none.

### One chain for both

Ark's own chain is anvil, with the EntryPoint put in place by `anvil_setCode`. The hub's is reth's development chain, Osaka at genesis. reth has no `anvil_setCode`, so the EntryPoint v0.9 and its SenderCreator go into the genesis instead (`scripts/ark-genesis.sh`, from `ark/contracts/test/vectors/entrypoint-v09.json`): reth's development accounts, chain 1337, every fork through Osaka at block 0. The `chain` goal takes `HUB_GENESIS` to start from such a specification; without it nothing changes. Ark's `make up` skips a chain container that is already running, so `make -C ark up LOCAL_CHAIN=pcs-ark LOCAL_PORT=18571` deploys Ark's contracts onto the hub's chain, at their canonical addresses.

### `make ark-up`

On ports 18571 (node), 18572 (page) and 18573 (operator): the chain from that genesis, a hub, its operator serving `site/dist`, a Brainfuck, a coins and a shielded machine (each with its vault), Ark's verifier and factory, and Ark built for Chrome and Firefox. `make ark-fund TO=...` sends ETH from the development mnemonic's third account. `make ark-down` stops it; `make ark-clean` deletes it. Ark's `suggestions.json` now lists `http://127.0.0.1:18571` first.

### `make test-ark-hub`

Two tests in Chromium (`ark/tests/e2e/tests/hub.spec.ts`):

1. A page on the operator's origin finds Ark by EIP-6963, connects, and has the vault post `+++.` to the Brainfuck machine's vault. Ark's relay sends it, and the operator runs it as the vault's message, in that transaction.
2. The operator's page itself: its own Connect, the operator box, the program box and Post to Machine Inbox. The page shows the transaction, and the operator runs `++.` from the vault in it.

Both pass. Limits a manual test will meet that these do not:

- The tests answer Ark's approvals through its `arkTest` hooks. By hand, each approval is Ark's own window.
- Firefox is not driven: Playwright evaluates only Firefox's background page (its issue 2874), and Ark's Firefox harness can reach no tab. Ark's own suite covers its Firefox provider against a page.
- Ark answers `wallet_switchEthereumChain` but not `wallet_addEthereumChain`. The page asks for the latter only when the wallet's chain 1337 does not hold its hub. So set Ark's node to `http://127.0.0.1:18571` before connecting.
- The page uses only an operator the reader names: paste `ws://127.0.0.1:18573` into its operator box (the page shows it).

### Testing it by hand

```
cd /home/tim/ef/pcs-integrate
make ark-up
```

In Chrome, load `ark/packages/ark/.output/chrome-mv3` unpacked. In Ark, create the vault and set the node for chain 1337 to `http://127.0.0.1:18571`. Fund the vault and its relay head: `make ark-fund TO=<vault>` and `make ark-fund TO=<head>`. Open `http://127.0.0.1:18572/`, paste the operator, Connect (Ark), open a machine and post.

## The client's prover

`crates/prover-wasm` and `web/prover/` came in with `dev`. After the merge its selftest proves parity's transaction: the shielded machine mints nothing since parity, so `MINT` and the mint flag went, and the test spends two zero-valued outputs. `make prover` builds both modules, `cargo test -p prover-wasm` passes, and `make spend-bench` proves a spend in headless Chromium in 3.7 s on four threads. The merged join is 430,982 instructions (parity's), within `JOIN_LOG = 19`.

The extension harness the prover session left in its scratch is kept as `scripts/prover-ext/`: an MV3 offscreen document, since a service worker cannot host the threaded prover; `run.sh` copies the loader and modules in. Firefox extensions get no `SharedArrayBuffer`, so they run the plain module. The prover is not yet inside Ark: no part of the Ark test needs a proof made in the browser, and the shielded spending key's derivation from Ark's seed (Tim's note to the prover session) is a design not yet made.

## The escrow (D28)

The reveal race is accepted; a reveal names its escrow entry; a cancel's second stream is read whole, and a cancel of any other length refunds. The four choices D28 lists as pending are still Tim's. On `escrow`: the workspace's tests, forge's, the site's, the WebAssembly check, `test-operator`, `test-gossip` (`SEAL_MS=0`), `test-shielded-operator` and `test-facts` all pass. On `integration`: the workspace's tests (58 suites) and the end-to-end suites listed under Checks below.

## Checks on `integration`

All pass, on 2026-12-12:

| Check | Result |
|---|---|
| `cargo test --workspace --release` | 58 suites ok |
| `make -C ark test` (after the Makefile changes) | ok (forge 57 passed, signer, wallet core) |
| `make -C ark test-ark` (its own chain, 18545) | 10 passed in Chrome and Firefox; the 2 hub tests skip without `ark-up` |
| `make ark-fund` | sends to an address on `pcs-ark` |
| `cargo test -p coinsapp --test spike143` | 205 cycles a 143-bit step, 1 aligned |
| `cargo test -p coins --test sphincs143` | Ark's 34 vectors, as expected |
| After the shared crates: workspace, `make wasm`, `make prover`, `wasm_check`, Ark `make test`, `make test-ark-hub`, the signer image | 60 suites ok; ok; ok; ok; ok; 2 passed; verifies |
| After the shared crates: `make -C ark test-ark` | 10 passed in Chrome and Firefox (the extension's WebAssembly signs as the native signer) |
| After the shared crates: `test-operator`, `test-shielded-operator`, `test-facts`, `test-gossip` | 50, 20, 28, 85 ok; all exit 0 |
| After the shared crates: the operator and wallet images, throwaway tags | build (`pcs-operator:latest` untouched) |
| `make test-ark-hub` (through make, Ark rebuilt) | 2 passed (Chromium) |
| `make test-operator HUB_WEB=site/dist` | exit 0, 50 ok |
| `make test-shielded-operator HUB_WEB=site/dist` | exit 0, 20 ok |
| `make test-facts HUB_WEB=site/dist` | exit 0, 28 ok |
| `make test-gossip SEAL_MS=0 HUB_WEB=site/dist` | exit 0, 85 ok |
| `make prover`, `cargo test -p prover-wasm` | ok, 3 passed |
| `make spend-bench` | a spend proved in 3.67 s, 4 threads |

The instance `pcs-ark` is left running (node 18571, page 18572, operator 18573) for Tim's hand test; `make ark-down` stops it. A fresh worktree has no `artifacts/site-live` (the page the preview publishes), so the end-to-end goals there take `HUB_WEB=site/dist`.

## leanSPHINCS at 143 bits

Half done. The implementation is unified; the coins machine's in-guest verifier is not.

**Done: one 143-bit leanSPHINCS in the repository.** Upstream's `lean_sphincs` at leanVM `144b-signatures` (`57c8f9814`) is vendored once, at `vendor/lean_sphincs_143`, over pcs's own `keccak256`, to which patch 0010 adds what 144b's crate needs (`shake256`, `adrs`, `th`, `frame`, `pad`) and from which nothing is taken. Ark's signer, core, relay and WebAssembly build on these two crates; Ark's own copy of the subset is gone, and its signer image builds from pcs's root (`ark/Dockerfile.dockerignore`). It is its own package, `lean_sphincs_143`, beside the older `lean_sphincs` of `vendor/leanVM`, because leanVM's `aggregation`, `claims` and `lean_vm`, which pcs builds, are built on the older one. The two local changes to upstream's crate (a standalone manifest, and `|_| {}` for the visitor that pcs's `path_fold` keeps) are in `vendor/UPSTREAM.md`. Checked:

- the crate's own tests, upstream's known answer and its rejects, pass on pcs's `keccak256`;
- `cargo test -p coins --test sphincs143`: all 34 cases of Ark's `verify.json` (7 signatures, 27 tampers and wrong messages) are accepted or refused as expected, in pcs;
- Ark's `make vectors` writes `verify.json` byte for byte as before; Ark's `make test` and `make test-ark-hub` (Ark rebuilt) pass; the signer image builds and its signature verifies;
- the join's root is unchanged (`0x445e…df61`), and pcs's workspace passes, 60 suites.

**Not done: the coins machine still signs with the older scheme.** Its signatures are verified inside the guest, and that verifier was not ported. What stands in the way:

**The coins machine verifies its signatures inside the guest, and the 143-bit scheme's layout is expensive in pcs's VM.** The coins guest is built from the vendored `lean_ethereum.py`'s `sp_*` functions, text-patched (`crates/coinsapp/src/lib.rs`), over the VM's `keccak(a, b, out, tail=, len=)`, which reads whole 16-byte cells. The old scheme was laid out for that: `N = 16` and a 32-byte address keep every value on a cell, and a tweakable hash is one KECCAK instruction. The 143-bit scheme's tweakable hash is `Truncate_18(Keccak-256(P ‖ ADRSc ‖ x))` with an 18-byte `P`, a 22-byte compressed address and 18-byte values, so every value starts 8 bytes into a cell and ends 2 bytes into the next. Upstream's own 144b guest handles this with a new instruction form, `keccak_row(..., x0=, x1=, out_two=1, place=)`, "a bytecode word the verifier accepts": a change to the VM and its verifier, 295 commits past the leanVM pcs vendors.

Measured (`crates/coinsapp/tests/spike143.rs`, checked against the native hash over one and nine steps): one 143-bit chain step in pcs's VM costs **205 cycles**. Both digest cells are split into their lanes (`hint_f128_limbs`, `assert_in_k`, three cycles each), the third lane is cut to its low two bytes by a 64-bit decomposition (most of the cost), and 58 bytes are hashed. The same chain cell-aligned, as the old scheme lays it out, costs **1 cycle** a step.

Estimated from that, not measured: a signature is about 830 tweakable hashes (36 chains of 16 at a target sum of 340: 200 steps a layer over three layers; three layers' keys of 36 values each; paths of 5, 5 and 18; 16 FORS trees of height 10), against about 500 for the old scheme. At 205 cycles each that is about 170,000 to 200,000 cycles of alignment alone per signature. Today a transfer and a withdrawal, two signatures and their ledger work, prove in 87,037 cycles (`cargo test -p coinsapp --test standard`), so at most about 40,000 a signature. A 143-bit signature in this VM would cost roughly five times that, and every byte cut is a soundness obligation in a hand-written verifier. These are cycle counts of one construction, so an upper bound, and a cycle is not a unit of proving time. The cost lands on the operator, which proves the coins leaf; the browser's spend proof is the shielded machine's and does not verify leanSPHINCS. We did not look for every limit it might meet: a grep of the hub and coins found no cycle cap on a leaf, and the coins guest's bytecode size, which unrolled hashes grow, was not checked against the join's log.

**The two routes, for Tim to choose between:**

1. Move pcs to the leanVM that carries the 143-bit scheme (`144b-signatures` or its successor on `main`), and take upstream's guest verifier with it. This is the clean one, and the larger: the VM, the compiler, the patches 0001 to 0009, the join and its root, the Solidity port of the verifier and its addresses all move together.
2. Port the 143-bit verifier into pcs's current VM by hand, at the cost above.

Route 1 sized: on a `git archive` of `57c8f9814`, applied in order with a three-way merge, pcs's patches 0006, 0008 and 0009 apply, and 0001 to 0005 and 0007, the zero-knowledge stack, do not (none is already upstream). Moving means porting those six again.

**Route 2 begun, on branch `guest143`** (worktree `/home/tim/ef/pcs-guest143`, off `integration`, not merged). Gate 2 of the port is done and checked against native: a general gadget makes an 18-byte value nine 16-bit limbs bound by their bits (a digest as KECCAK writes it becomes one by splitting three lanes), so any `P | ADRSc | values` message is a run of limbs, eight to a cell, wherever its values start. Measured (`crates/coinsapp/tests/guest143.rs` on that branch): `th` over two values (a tree node) costs **1,280 cycles**, over a one-time key's 36 values **21,749**, about 600 cycles a placed value, nearly all of it bit decomposition. Projected from these and the chain step, not measured: 600 chain steps at 205 (123,000), three key compressions (65,000), 28 hypertree nodes (36,000), 16 FORS trees of a leaf and ten nodes (about 216,000), the roots' compression, the message digest, the encodings and the addresses (about 30,000): **about 450,000 cycles a signature**, ten times the old scheme's upper bound. That replaces the five times above as our best figure. Still to write, gate by gate against native and then against all 34 of Ark's vectors: the addresses from runtime indices (big-endian fields), one WOTS+C layer (the encoding, its counter and the target sum), FORS with the digest's fields, the surrogates above the kept height, the whole verify, then coins switched over, its artifacts regenerated and every suite rerun.

**What either route needs, beyond what is done:**

- The 143-bit key is 36 bytes and its message 36 bytes. Ark signs a 32-byte digest followed by four zero bytes (`crates/pqsa`); coins would do the same. A coin's owner is two cells today (`pk0, pk1`); we would make it the digest of the 36-byte key and carry the key with the signature, which leaves the ledger's leaf, the first stream and the page as they are.
- The guest verifier, either route, is gated on the same 34 vectors the native test runs: each accepted or refused in the guest as natively.

The order Tim gave was to unify behind the 143-bit scheme. We judged that a hand port of a novel signature verifier at about five times the cost, rushed and unreviewed, would serve that order worse than an exact account of what it takes. The rest of the integration does not wait on it, and the native half was done without any decision of Tim's.
