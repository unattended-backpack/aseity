# Integration decisions

The judgement calls made on 2026-12-12 while bringing Ark, the post-quantum smart account, the client's WebAssembly prover and the escrow work together, under Tim's standing order to merge it all and make a test of the page with Ark possible. Each says what was decided, why, and what would undo it.

## Where the work is

All of it is on the branch `integration`, in the worktree `/home/tim/ef/pcs-integrate`. It is `dev` (34028bb, the prover) with `escrow` merged in (and with it `parity` and the private messages), Ark under `ark/`, and the goals that put Ark and the hub on one chain. The tags `pre-integration-dev`, `pre-integration-parity` and `pre-integration-escrow` mark where each branch stood before.

The move to leanVM 144b (below) was made on `leanvm144`, in `/home/tim/ef/pcs-144`, and `integration` was fast-forwarded to it: one branch carries the hub, Ark, the client's prover and the one leanSPHINCS. The tag `pre-144b-integration` marks where `integration` stood before.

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

The reveal race is accepted; a reveal names its escrow entry; a cancel's second stream is read whole, and a cancel of any other length refunds. Tim confirmed three of the four choices D28 listed as pending (2026-12-12); the fourth, an empty first stream as the mark of a commitment, is still his. On `escrow`: the workspace's tests, forge's, the site's, the WebAssembly check, `test-operator`, `test-gossip` (`SEAL_MS=0`), `test-shielded-operator` and `test-facts` all pass. On `integration`: the workspace's tests (58 suites) and the end-to-end suites listed under Checks below.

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

## Checks on leanVM 144b

All pass on `leanvm144`, 2026-12-12:

| Check | Result |
|---|---|
| leanVM's suite on `hub-144b` (zk, aggregation, verifier, the core, the transcript, the compiler, keccak256, lean_sphincs, primitives, isa), and the verifier with `factored` | 33 suites ok; ok |
| The patches applied to a `git archive` of `ae93adc71` | `diff -r` against `vendor/leanVM` is empty |
| `cargo test --workspace --release` | 60 suites ok |
| `cargo test -p coins --test sphincs143` | Ark's 34 vectors, as expected |
| `cargo test -p coinsapp --test vectors` | the same 34 through the coins leaf's verifier in the VM, as upstream judges them |
| `forge test`, on fixtures proved again on 144b | 78 of 78 |
| `make hub-session` (a throwaway chain on 18577) | 5 machines settled |
| `test-operator`, `test-shielded-operator`, `test-facts`, `test-gossip SEAL_MS=0` (`HUB_WEB=site/dist`) | all exit 0 |
| `make prover`, `cargo test -p prover-wasm`, `make spend-bench` | ok; 3 passed; a spend proved in 2.3 s on 4 threads, every check passes |
| `make -C ark test`, `make -C ark test-ark` | 57 forge passed; 10 passed in Chrome and Firefox |
| `make test-ark-hub` | 2 passed |

`pcs-ark` was rebuilt from this branch (node 18571, page 18572, operator 18573) and is left running for Tim's hand test. Not regenerated: `artifacts/shapes` and `artifacts/capacity`, which only opt-in measurements read. All 34 of Ark's vectors also run through the coins leaf's verifier in the VM (`cargo test -p coinsapp --test vectors`): `cs_verify` takes the message's last four bytes as a third cell, as upstream's verifier does, and coins passes zero, which leaves the app's bytecode as it was. Each case runs when the guest is told upstream's answer and does not run when told the other, at about 32,000 cycles.

## One leanSPHINCS: leanVM 144b

Tim chose the move to upstream's `144b-signatures` (route A) over a hand port. It is on branch `leanvm144` (worktree
`/home/tim/ef/pcs-144`, off `integration`). `vendor/leanVM` is leanVM `ae93adc71` with pcs's nine patches, and its
`crates/lean_sphincs` is the one leanSPHINCS in the repository: ark/ signs with it, the coins machine verifies it.
`vendor/lean_sphincs_143` and patch 0010 are gone. `vendor/UPSTREAM.md` lists the patches and how to check them.

**The patches on 144b.** They are leanVM branch `hub-144b`, one commit a patch; the old set on `b813e679` is
`hub-patches-b813`, identical to the tree pcs vendored before.

- 0001 to 0003, 0006, 0008 and 0009 carried over with small merges: 144b splits `prove` from `prove_execution`, and the
  program opening threads through both.
- 0004 (the chain transcript) rewrites the 144b guest's sponge, which now travels as one pointer, to the hash chain.
  The aggregation guest's IV is therefore pcs's own; its pin test says so. Upstream's new test of the guest's duplex
  step is rewritten for the chain. The aggregation suite passes, recursion over real child proofs included.
- 0005 (factored Keccak weights) was extended to 144b's first claim, over output words and their windows.
- 0007 (zero knowledge): `crates/zk`'s walk and `guests/zk.py` follow 144b's Keccak reduction, one batched
  sumcheck over the table's rows and slots, then 64 slices opened (`zk_keccak`, `zk_keccak_weigh`). The in-guest
  verifier matches the native one stage by stage and verifies zero-knowledge proofs; `walk_guest` passes all 20. One
  test was widened: 144b's KECCAK table commits a column (`fill1`) that no constraint reads and the opening binds, so
  the recorder's check accepts a hidden key that moves an opened claim as well as one that breaks a row.

**The hub and the tree.** Their copies of upstream's aggregation host files took 144b's changes by a three-way
merge. They no longer compute the signature schemes' guest constants: every name they leave unset comes from
upstream's own `aggregation::placeholder_map`.

**The coins machine on the 143-bit scheme.**

- *A coin is owned by a key's id* (Tim confirmed): `keccak256` of the key's two 18-byte values, each followed by 14
  zero bytes. The key travels with its signature. Deposits, transfers, the ledger's leaf and every 32-byte key in the
  wallet, the replica and the page are unchanged.
- *The key signs the transfer's digest followed by four zero bytes*, as Ark's account signs a hash.
- *The second stream* (`coins::pad`) is 5,696 bytes: the first 16 bytes of each of its 315 values (the key's two,
  then the signature's in upstream's order) as a cell, then the tail bytes: the three counters as upstream
  serializes them, each value's last two bytes, and zeros to a cell's end. No byte moves within a cell, and every value
  is read into a slot from its cell and two range-checked bytes.
- *The leaf verifies the stream with upstream's 144b gadgets* (`cs_verify`, built in `crates/coinsapp/src/lib.rs`
  from `verify_lean_sphincs` by edits that fail loudly if upstream changes). The key, the randomizer, the openings,
  the counters, the chain values and the paths are the stream's; what follows from them (the index's pieces and
  windows, the FORS roots' grid, the digits) is hinted and pinned as upstream pins it. Every check upstream asserts of
  a signature is a factor of the answer, so a bad signature posted through the vault does nothing and stops no proof:
  the digit sums, the top node against the key's root, the key's id, and the zero bytes at the end. A value slot whose
  bytes past the value are not zero would stop the KECCAK row, so no posted byte reaches a row except through a
  range check. The one-time keys' grids, which upstream hints, are built from their chains' ends byte by byte.
- *The app is 173 pages*, against a cap of 64: upstream's verifier dispatches on index windows, cheap in cycles and
  large in code. Tim raised `APP_PAGES_MAX` to 256, the next power of two. A lift reads only the pages an app has.
- *Cost*: a signed transfer of two coins proves in 75,077 cycles, against 53,872 on the old scheme.

## Solidity verifier on leanVM 144b

**Done: the Solidity verifier verifies plain execution proofs of leanVM 144b.** Written on branch `sol144` and merged into `leanvm144`, whose `vendor/leanVM` (above) carries the same patch 0005, ported onto 144b's new Keccak reduction.

What 144b changed under the port, and what we did about each:

- **The KECCAK table.** Sixteen head columns (`pc` to `fill0`, the flag word `F` and `fill1` among them), 25 input lanes, 35 output words (the 25 lanes, the piece, nine value windows) and 21 input words (thirteen flags, five value words, three low parts of `fill1`): width 128, 194 global columns. Neither the output words nor the input words are committed. `crates/portgen` had both ranges hard-coded at 25 lanes, in the column map and in the padding row; it now reads `KECCAK_OUT..KECCAK_CNT` and pads all 35 output words, and `StageBus` pads them all. `Tables.sol` gains `KECCAK_INW`, `OUTPUT_WORDS`, `INPUT_WORDS`, the word-challenge constants, and the windows of every word past the lanes as generated blobs (`OUTPUT_WINDOWS`, `INPUT_WINDOWS`), so no window is transcribed by hand.
- **The Keccak reduction (`StageKeccak`).** The table's claims on its output and input words are batched by an eq table over seven word challenges (`keccak_claims`); the segment's grind and challenge follow, then the committed outputs' sum. The layers are unchanged, but for the first claim, whose weights are now word weights with windows. The two openings are gone: one gamma-batched opening of q_keccak takes the inputs' claim, the committed outputs' and the input words', in one sumcheck over the step and the slot and one read of the 64 slices. `K_OPEN` reads, `K_ROW` builds the last claim's row, `K_SLICES` builds the committed and words rows and checks; the error is `KeccakOpening`, which replaces `KeccakOutputOpening` and `KeccakInputOpening`.
- **The batch.** The committed outputs no longer make a stack claim of their own, so `Vl.KECCAK`, `State.kslot` and the terminal's tenth shared point are gone. `Vl.PUBLIC` is now derived from `Tables.N_COLUMNS`, not written as a number.
- **The bytecode.** A KECCAK's operands are ten offsets and one flag word at slot 14, checked by `keccak_flags_are_valid`; `Verifier.register` ports that rule.
- **Unchanged, checked.** The transcript (patch 0004's chain), the bus's forms (regenerated, same shape), the ring switch, and WHIR on the non-hiding path, which both openings take. The program opening (stage 8, `openCommitted`) is unchanged in source but for that `false`. No passing test exercises it on 144b: every test of it reads an aggregation proof (below).

**Judgement calls.**

- **0005 generalised, not dropped.** The first claim's weights are 144b's word windows, so 0005's `lanes * x^z` form no longer covers them. Its `Words` arm now holds the output word weights and adds each window's term in the three forms a layer reads (`constant_sum`, `at`, `row`). Its tests hold those forms to the table forms, as before. `verify_keccak` takes word weights in place of 1,600 bit weights, so that the factored path never builds the table; both callers pass word weights. Checked: the verifier's tests pass with and without `factored`, as do `stable_lean_vm_core`'s with `verifier/factored`.
- **Phase 0 and phase 1 regenerated.** `measure` proves the three phase 0 guests again on 144b, and `portgen` rewrites the phase 1 fixtures from those proofs. `vectors.json` is byte for byte the same; the proofs, `counts.json`, `run.log` and `hashchain4096.bytecode` are new.
- **The aggregation fixtures are left as they were.** `artifacts/tree`, `hub`, `parity` and `settle` are proofs of the join and its leaves, which the `tree`, `hub` and `coins` crates write. Those crates do not build on 144b's `lean_sphincs` and aggregation guest, which the guest port is moving, so we cannot regenerate them here. We did not weaken any test to pass on them. `artifacts/shapes` and `artifacts/capacity` are stale for the same reason; their tests are opt-in.
- **Cargo.lock.** It is unchanged; the vendored crates' dependencies resolve as before.

**What passes.** With `forge test`: 53 of 78 pass. Every suite that reads phase 0 or phase 1 passes, including the stage traces, every mutation fixture against its named error, the held-weights test (now over the 35 output word weights, the 21 input word weights and the last claim's row), the session tests and the bytecode check. The 25 failures all read the old aggregation proofs: Hub 7, EndToEnd 5, Parity 6, and Staged's 7 settle and join tests. Each fails in `TableSumcheckTerminal`, or in the mutation test's count of mutations that were not refused: a 144b verifier reading a pre-144b proof. They should pass once the join is proven on 144b and `make hub-session PROVE=1` and the `portgen committed` runs are redone; until then the forge suite does not pass whole.

**Crates that do not build on the new vendor:** `hub` and `tree`, which use `lean_sphincs` and `lx` names that 144b removed or renamed (`sp::DIGEST_BYTES`, `sp::TREE`, `lx::address`, `lx::TWEAK_CHAIN` and others), and `coins`, whose 32-byte key and message no longer fit 144b's `lean_sphincs` (36 bytes each). With them go their dependents: `coinsapp`, `huboperator`, `hubsettle`, `prover-wasm`, `replica`, `replica-wasm`, `settle`, `shielded`, `shieldedapp` and `shieldedwallet`. `portgen` and `measure` build.

**Gas, before and after** (the same tests on `integration` at `2b5c938` and on `sol144`; the proofs are new as well as the verifier):

| run | units, before | gas, before | units, after | gas, after | change |
|---|---|---|---|---|---|
| `preimage.rate4` trace | 193 | 80,924,327 | 194 | 85,293,559 | +5.4% |
| `hashchain4096.rate4` trace | 210 | 93,357,560 | 211 | 97,666,896 | +4.6% |
| `preimage.rate1` trace | 400 | 182,982,558 | 398 | 185,359,924 | +1.3% |
| largest unit (bus tail, `preimage.rate4`) | | 5,795,040 | | 6,822,402 | +17.7% |
| `preimage.rate4` session, largest transaction | 10 transactions | 9,785,515 | 10 transactions | 9,909,675 | +1.3% |
| bytecode unit, `hashchain4096` | | 580,071 | | 581,174 | +0.2% |

The largest unit grows because the bus tail evaluates the wider KECCAK table's forms. The planner still fits each run in as many transactions as before or fewer: 10, 11, and 18 where there were 19. We did not measure the Keccak stage's units apart from the rest.
