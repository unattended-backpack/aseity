# Integration decisions

The judgement calls made on 2026-12-12 while bringing Ark, the post-quantum smart account, the client's WebAssembly prover and the escrow work together, under Tim's standing order to merge it all and make a test of the page with Ark possible. Each says what was decided, why, and what would undo it.

## Where the work is

All of it is on the branch `integration`, checked out in `/home/tim/ef/pcs`: `dev` (34028bb, the prover) with `escrow` merged in (and with it `parity` and the private messages), Ark under `ark/`, the goals that put Ark and the hub on one chain, the Solidity verifier on leanVM 144b (`sol144`) and the move to 144b (`leanvm144`). The tags `pre-integration-dev`, `pre-integration-parity`, `pre-integration-escrow` and `pre-144b-integration` mark where each line stood before.

### One branch (2026-12-12)

At Tim's word every other local branch was deleted and every other worktree removed: `dev`, `escrow`, `parity`, `portable-mul`, `private-page`, `reveal`, `shielded-private`, `sol144` and `leanvm144` are all inside `integration`, and `guest143`, the shelved hand port of the 143-bit verifier, was dropped. `master` stays where GitHub has it (PR #1), one empty merge commit whose content `integration` holds. The previews were deleted with their chains: `pcs-chain` (whose hub predated parity), `pcs-ark` and Ark's `pqsa-chain`. Nothing was pushed; GitHub's `dev` lacks the prover's last seven commits, which `integration` carries.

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
cd /home/tim/ef/pcs
make ark-up
```

In Chrome, load `ark/packages/ark/.output/chrome-mv3` unpacked. In Ark, create the vault and set the node for chain 1337 to `http://127.0.0.1:18571`. Fund the vault and its relay head: `make ark-fund TO=<vault>` and `make ark-fund TO=<head>`. Open `http://127.0.0.1:18572/`, paste the operator, Connect (Ark), open a machine and post.

## The client's prover

`crates/prover-wasm` and `web/prover/` came in with `dev`. After the merge its selftest proves parity's transaction: the shielded machine mints nothing since parity, so `MINT` and the mint flag went, and the test spends two zero-valued outputs. `make prover` builds both modules, `cargo test -p prover-wasm` passes, and `make spend-bench` proves a spend in headless Chromium in 3.7 s on four threads. The merged join is 430,982 instructions (parity's), within `JOIN_LOG = 19`.

The extension harness the prover session left in its scratch is kept as `scripts/prover-ext/`: an MV3 offscreen document, since a service worker cannot host the threaded prover; `run.sh` copies the loader and modules in. Firefox extensions get no `SharedArrayBuffer`, so they run the plain module. Since then the prover is inside Ark: see the next section.

## The shielded wallet in Ark

Tim's choices (2026-12-12): the key and the prover live in Ark; the scope is the core flow (an address, a deposit through the vault sent by Ark, the notes, a payment, a withdrawal) and the private payment through the escrow (its commitment sent by Ark, its reveal proven at the tip, its cancel); the spending key is `keccak256("ark/shielded/v1" | keys[0] | the machine's domain)`, so no keystore changes, a backup restores it, a rotation leaves it, and each machine has its own.

- `crates/shieldedwallet` is a library now (`src/lib.rs`): the machine rebuilt from an operator's state, the wallet's state as JSON, and each kind of transaction proven and returned as the body `/api/submit` takes, or as a post's calldata. It touches no file and no network; `main.rs`, the command-line wallet, keeps the files, the operators and the printing, behind the default feature `cli` (ureq). The client's prover (`crates/prover-wasm`) answers the wallet's calls by name, `shielded.key`, `.address`, `.balance`, `.deposit`, `.send`, `.withdraw`, `.private`, `.cancels`, `.reveals`, `.revealed` and `.resubmit`, JSON in and out, with the spending key given by its host.
- A deposit's `rcm` is derived from the key and the deposit's number, where it was drawn at random. A wallet that lost its state, a restored Ark's, finds its deposits again: it tries every number up to the last it kept, and 32 more. A wallet keeps the random `rcm`s of deposits made before this change, and finds those notes too. A private payment not yet revealed is the one thing a restore loses: its proof cannot be made again without its payee. Its wei is not lost: `shielded.cancels` with `origin` lists every entry of the escrow that account posted, and Ark cancels those of its own vault.
- A kept private payment is forgotten once a settled message of the run reveals it, never at the word of a page. A page could otherwise bring a state that says it was revealed.
- `node_bytes` and `node_of` moved from `hubsettle` into `hub` (`proof.rs`), which the wallet library already depends on; `hubsettle` re-exports them.
- The operator's WebSocket takes `state {}` and answers `state {state}`, what `/api/state` answers. The page reaches the operator its reader named over that socket, where `/api/state` may be on another origin with no CORS headers.
- In Ark (`background/shielded.ts`): the prover runs in an offscreen document on Chrome, which the manifest isolates (COOP and COEP) so that it proves on every core, and in the background page on Firefox, on one thread. The offscreen document keeps the service worker alive while it proves. A request's state is the page's, checked only against itself, so Ark builds its approval lines from its own reading of the amount and the payee. It writes the wallet's state before anything it made leaves the background, and runs one shielded request at a time. A payment and a withdrawal are approved in Ark's window ("Prove and hand over"); a deposit, a private payment's commitment and a cancel are sent by the vault through the provider's own send, their approval led by Ark's account of what they do. A private payment that is declined is forgotten again. The wallet's state is kept per chain, vault and machine domain, in `storage.local`, with `unlimitedStorage`. The provider's methods are `pcs_shieldedAddress`, `Balance`, `Deposit`, `Send`, `Withdraw`, `Private`, `Reveals`, `Cancel` and `Resubmit`, each taking `{chain, machine, to?, amount?}`, for a connected page only. The bridge takes a shielded request up to 64 MB, since it brings an operator's whole state.
- A private payment's reveal is proven by the operator (Tim, 2026-12-12; D28's amendment in `parity-decisions.md`). Proven in the browser, the reveal's leaf and lift peaked past WebAssembly's 4 GB: the module trapped with "memory allocation of 729809024 bytes failed", and the same test natively peaks at 5.9 GB on one thread. The wallet hands over the transaction and its opened proof with the reveal; the operator verifies the proof, proves the leaf at its tip, lifts it and takes it through `bring`. The command-line wallet reveals the same way. Payments and withdrawals still prove in the browser, about 10 s each on one thread.
- Ark's toolbar button opens and closes Ark in the browser's side panel (Chrome's `side_panel`, Firefox's `sidebar_action`), which stays open while the holder works in the page: a popup closes whenever it loses focus. The panel shows the popup's views. On Chrome the background toggles the panel per window and knows which windows hold one by the panel's port; a Chrome without `sidePanel.close` opens it on a click and leaves closing it to the panel's own button. The popup page is still built, and Ark's tests use it. A page's request is shown in the side panel when one shows Ark in the page's window, in place of the approval window: the panel's port names its window, the provider finds the window of the asking page's tab, and the panel shows the request (`lib/approval-view.ts`, shared with the window) until it is answered. A panel closed with a request waiting declines it, as a closed window does. The popup is 480 px wide, and the approval window too. An address is never wrapped: in the side panel, whose width the holder drags, its type shrinks to fit.
- Locked, Ark shows only that it is locked and the password form: no address, balance, history or pending transaction, in the popup, the side panel or an approval window. It says nothing to any node: every request passes through one gate (`awake` in `background/vault.ts`) and is refused with EIP-1193's 4100 until the holder unlocks, the background's minute look at what was sent included, and a page's reads with it. The popup's poll redrew the view every five seconds, the locked view too, which replaced the password field under the holder's typing: it now never redraws while locked or while a field has focus.
- A history entry could stay "pending" after its transaction landed: the core's send settles earlier records first, forgets what landed and reports nothing of it. Ark now settles and records what landed before a send and a re-signing, and each refresh marks a pending entry the core no longer waits on by its receipt, or as replaced.
- Ark passes `debug_traceTransaction` to the node, with the call tracer only. A page with no RPC URL of its own reads the chain through the wallet, and recovers a `Hub.stage` call made by a contract from its trace. A settlement Ark's vault sends calls the hub through the EntryPoint, so without the trace the page's replica could not read what it staged, and raised "a settlement consumed a run this replica never saw staged" and "the hub settled a configuration the reference never stood at" while the operator agreed with the hub. The preview's chain, replayed through the page's replica, raises both without traces and neither with them.
- A settlement goes to the wallet as one EIP-5792 `wallet_sendCalls` with `atomicRequired: false`, when the wallet takes EIP-5792 calls; else the page sends its transactions one by one, as before. One transaction cannot hold a settlement: it takes some 119 million gas, more than a block, and EIP-7825 caps a transaction at 2^24. Ark asks the holder once, then sends each call in its own transaction once the one before it lands (`background/batch.ts`), and stops at the first that fails, on the chain or before it, so that nothing after a failure is spent. `wallet_getCallsStatus` answers 100 while it goes on, 200 once all landed, and 400, 500 or 600 once it stopped, with the receipts so far. The batch is kept as it goes: a restarted background, or one unlocked again, goes on where it was, and locked it waits without asking the node. The page follows the calls, and keeps their id, so that a page opened again follows them too; it offers no Stop while the wallet sends them.
- `make ark-up` builds the prover and copies it into Ark's `public/prover` (ignored by git). Ark built on its own has no prover, and its shielded methods fail.
- The page's shielded machine shows "Your shielded wallet" where the command-line how-to was: the address, the notes, and a form for each kind of transaction, each calling Ark and handing what Ark proves to the operator over the socket. A private payment is revealed by the page as soon as the operator has read its commitment.
- Checked: `scripts/shielded_check.cjs` (`make test-shielded-operator`) drives a third wallet, Carol's, through the one-thread WebAssembly module under Node's WASI, by the same calls Ark makes, with her key derived as Ark derives it. Her key, address, deposit, payment (7.8 s on one thread), withdrawal (7.9 s), reveal (her transaction and its 285 KB opened proof, proven by both operators in 5.3 s), a restore from her key alone that finds the same notes, and the settlement that takes it in all pass, with Alice's and Bob's whole run beside them (55 checks; the last full run failed only the two reveal checks, from the gossip race an operator now answers with the reveal's id, and `REVEALS_ONLY=1` passed after the fix). `make test-shielded-operator REVEALS_ONLY=1` runs the two private payments alone, in about a minute and a half. Ark's `make test-ark` passes (10 passed, 2 skipped). Ark's typecheck and unit tests pass, and `npm run check` passes for the page. Ark in a browser is Tim's to test: no browser test drives it.

## Embedded wallets (Tim, 2026-12-12)

The page sends from an embedded wallet or from Ark, and from nothing else. Tim's four decisions:

1. An embedded wallet is an Ark vault: a leanSPHINCS smart account with its relay chain, run in the page by Ark's own core WebAssembly. It works where Ark's contracts are, and its backup is Ark's.
2. Its secrets are sealed under a password with Ark's keystore (Argon2id), and opened once per tab.
3. The signers are the embedded wallets and Ark. Other browser wallets are not offered; they fund a vault by sending to its address.
4. An embedded wallet asks in the page before each operation, and once for a settlement sent in sequence. The page draws the dialog, so it guards against a slip, never against the page.

The page imports Ark's background modules unchanged: `vault.ts`, `batch.ts`, `keystore.ts` and `shielded.ts` from `ark/packages/ark/src`. What they ask of the extension (`#imports`) is a stand-in, `site/src/lib/embedded/extension.ts`: local storage is IndexedDB, kept apart for each wallet (a history keeps every call's data, and a settlement's is megabytes); session storage is the tab's; an alarm is a timer; a file URL is under `/ark`, where `make site` copies Ark's core and the client's prover. The shielded wallet's `./provider` resolves to the page's (`ark-provider.ts`): its approvals are the page's dialog. `embedded/provider.ts` answers the page as Ark does (`eth_sendTransaction`, EIP-5792 calls in sequence, `pcs_shielded*`), so posting, settling and the shielded wallet are the same for either. One wallet runs at a time in those modules: another is used only while the one in use does nothing.

Each embedded wallet also holds a coin key for the coins machines, the leanSPHINCS key of SHA-256("pcs/coins/v1" | its first secret): its backup holds it. The coins machines' Wallets box is gone; their payer and payee lists are the embedded wallets. The coin keys kept unsealed under `hub-wallets` before are no longer read.

Relays make a best effort (Tim, 2026-12-12), so that a vault can be tried with less than 0.01 ETH. A vault that holds less than the relay fund beyond its calls funds the next relay address with all it has left. A relay address that cannot pay its transaction's gas at the usual bid bids what it holds, above the base fee, and may wait longer for a block; a replacement never bids lower. The change is in Ark's core (`wallet.rs`, `relay.rs`), so Ark and the embedded wallets both have it; `pqsa-relay`'s local test `a_vault_with_less_than_the_fund` sees both on a chain. A vault not yet created that cannot pay for its creation up front is funded by the head (Tim, 2026-12-12): the head sends it what it lacks, its balance moves on to the next address, and that address creates the vault; Ark's `vault.send` waits through those steps on one approval. `a_vault_created_with_nothing_in_it` sees it on a chain. The Embedded wallets box shows the next signer, the relay address that signs the vault's next transaction, with its balance; the coin keys are on the coins machines' page.

The operator's page is cross-origin isolated (`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: credentialless`), so an embedded wallet proves on threads. A page served without them proves on one thread, some fifty times slower. The page funds nothing itself: a vault is funded by sending to its address or to its next signer from any wallet (Tim, 2026-12-12).

## The escrow (D28)

The reveal race is accepted; a reveal names its escrow entry; a cancel's second stream is read whole, and a cancel of any other length refunds. Tim confirmed all four choices D28 listed as pending (2026-12-12). On `escrow`: the workspace's tests, forge's, the site's, the WebAssembly check, `test-operator`, `test-gossip` (`SEAL_MS=0`), `test-shielded-operator` and `test-facts` all pass. On `integration`: the workspace's tests (58 suites) and the end-to-end suites listed under Checks below.

## Toward Sepolia (Tim, 2026-12-12)

`make deploy-all` readies a fresh chain: Ark's verifier and vault factory (`deploy-ark`, by Ark's own `make -C ark deploy` on this Makefile's node and key), the verifier and the hub (`deploy-hub`), and Brainfuck, Coins and Shielded (`deploy-machines`, while the hub has none). Each is verified on Etherscan when `ETHERSCAN_API_KEY` is set, and `verify-ark`, `verify-hub` and `verify-machines` verify again; the machines' vaults are recorded in `artifacts/public/<chain>/machines` with their constructor arguments.

Public Sepolia nodes mostly refuse `debug_traceTransaction`, and every settlement a vault sends stages from inside a contract. So the replica reads stage calls carried in a transaction's own input as ABI `bytes` (`run::carried_stage_calls`): an `executeSigned`, an EntryPoint operation, a Safe's packed calls all carry the stage call whole after its length. A candidate is taken only when its entries reach where the hub's `Staged` log says, so no bytes but the staged ones pass. The page and the operator both read vault settlements so with no trace; the operator is asked for nothing. A trace is still asked for a stage call no input carries.

`site/public/isolate.js` isolates the page across origins where its host sends no headers for it (a static host, an IPFS gateway): a service worker of the page's origin adds them, `credentialless` in Chromium and `require-corp` elsewhere, and the page loads once more under it. Checked in Chromium and Firefox on a plain static server. The page funds no wallet itself: the development-account button is gone.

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

The instance `pcs-ark` ran on node 18571, page 18572, operator 18573; `make ark-down` stops it. A fresh worktree has no `artifacts/site-live` (the page the preview publishes), so the end-to-end goals there take `HUB_WEB=site/dist`.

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

`pcs-ark` was rebuilt from this branch (node 18571, page 18572, operator 18573), passed `test-ark-hub`, and was then deleted with the other previews. Not regenerated: `artifacts/shapes` and `artifacts/capacity`, which only opt-in measurements read. All 34 of Ark's vectors also run through the coins leaf's verifier in the VM (`cargo test -p coinsapp --test vectors`): `cs_verify` takes the message's last four bytes as a third cell, as upstream's verifier does, and coins passes zero, which leaves the app's bytecode as it was. Each case runs when the guest is told upstream's answer and does not run when told the other, at about 32,000 cycles.

## One leanSPHINCS: leanVM 144b

Tim chose the move to upstream's `144b-signatures` (route A) over a hand port. It was made on branch `leanvm144`, off `integration`, which now carries it. `vendor/leanVM` is leanVM `ae93adc71` with pcs's nine patches, and its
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
