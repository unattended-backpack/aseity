# Posted batches: the build log

What each step of `docs/posted-batches.md` measured and decided while it was built. Newest last.

## The state of the build (for review, 2026-12-14)

**Where it stands.** Steps 0 to 9 are built on `posted`, committed locally, never pushed, and the plan's private
lane is now built as the plan says (item 46): reveals are batch entries, and `Hub.stage`, staged runs, the deadline,
`LateFact`, skip reasons 3 to 5, checkpoint cuts and the join's claim lift are deleted. Neither gate fired: step 5's
(the rebuild fits the bytecode) and step 7's (no disagreement over the corpus, no unit over the gas cap).

**What runs.**
- Every machine (Brainfuck, Coins, Shielded) takes posted entries through markers; every step is a queue walk.
- Shielded's private payment: a commitment with wei through the vault, then a reveal, a posted entry of kind 2
  proven by the payer, which claims the escrow entry or is refused with a proven reason. Brainfuck and Coins keep
  commit and cancel through the vault, with no reveal. A Brainfuck program handed over whole becomes an entry under
  the operator's credential.
- Operators pool entries with their credentials' proofs, post batches (an aggregate uploaded in parts, then
  `postMessages`), rebuild other posters' aggregates from the chain, and land settlements whose batch nodes accept
  the batches their runs cross.
- The L1 judge (`Judge.sol`) decides a batch no landing accepts: session 1 over the uploaded bytes, session 2 over
  an opening of the program commitment.
- The escape hatch: a user posts a batch with no operator (`hubsettle batch`), and any operator lands it.
- Checks after items 46 to 48: see "Closing the plan" at the end of this log; none failed.

**Calls for Tim.** Item 46 (the shape of the cut, Brainfuck and Coins included), item 47 (decision 17 as built,
and the page's checkbox), item 49 (Shielded's anchors at genesis and at each deposit, which removing expiry
needed), item 50 (a deposit is two notes; the wallet's note policy) and item 52 (the wallet drawer and Ark's
accounts, built while Tim was away: every call listed there).

**Decisions for Tim's review:** items 1 to 54 below. Items 26, 29 to 31, 38, 39 and 42 are superseded by 46; their
text stays as the record.

**Not done yet.** The page is built, not published. Nothing is deployed. The colleague doc's and the deviations
doc's updates are local files (`docs/posted-colleagues.md`, `docs/zk-deviations.md`).

## Step 0: baseline (2026-12-14)

- `make test-gossip SEAL_MS=0` on `contention`, run alone: 85 checks, none failed, not stopped for memory (the
  system stopped it after 76 before). The gate did not fire.
- `make test-facts`, run alone: every check passed.
- The capacity fixtures regenerated (`measure capacity`, then `portgen fixture` for each `.json`), one proof at a
  time; the largest, `hashchain262144` at rate 4, peaked at 36 GB. `test_trace_capacity` passes on all nine. The
  largest unit is phase 3 at 6.51M to 6.64M gas on every fixture, rising slowly with the run: 1,048,576 links at
  rate 1 cost 263M gas over 462 units.

## Step 1: the real aggregate (2026-12-14)

`cargo test --release -p shieldedapp --test aggregate -- --ignored --nocapture --test-threads 1`: 64 payment fact
nodes (2.00 s each, 320,256 bytes each at rate 2^-1), aggregated in the canonical 16-ary list tree, inner bundles at
rate 2^-1 and the top at the posted rate 2^-4, each held to the caps (`hub::check_node`, `crates/hub/src/shape.rs`).

| payments | aggregate | top bundle | peak memory | front scalars | stack log | bus depths |
|---|---|---|---|---|---|---|
| 1 | 136,584 B | 0.80 s | 1.8 GB | 2,359 | 23 | 22, 22, 21 |
| 16 | 169,112 B | 10.6 s | 20.8 GB | 2,712 | 27 | 26, 26, 25 |
| 64 | 159,392 B | 2.5 s after four inner bundles of 3.3 to 3.8 s (16.5 s in all) | 6.3 GB | 2,544 | 25 | 24, 24, 23 |

All three are inside the caps; the gate did not fire. The caps are rate 2^-4 exactly, stack log at most 28, every
bus side's depth at most 26, log memory and every table's log rows at most 26, front at most 8,192 scalars, proof at
most 512 KB.

**Risk recorded.** A sixteen-child top bundle sits exactly on the PUSH depth cap (26) and one under the stack cap. Its
children are fact nodes at rate 2^-1; the message nodes of step 4 are fact nodes with a ZK assertion and a domain tag
and should be the same size, but any growth in a child, or in the join, pushes a full sixteen-entry batch past the
cap. A batch of 17 to 256 entries does not have the problem: its top bundles at most 16 inner bundles, which are
smaller children (the 64 case's top is depth 24). Step 4 measures it again on message nodes.

## Step 2: the smallest slice, beside the old lane (2026-12-14)

Built beside today's lane, which still works unchanged:

- `contracts/src/hub/Uploads.sol`, deployed by the hub: an upload of up to 512 KB owned by `H(sender, nonce)`, taken
  in 4,096-byte blocks at absolute positions; fingerprint `H("pcs/upload", chain, length)`, the same whatever the cut.
- `Hub.postBatch(nonce, entries)`: the caller's closed upload, one batch per upload, 1 to 256 entries for machines that
  take the program's facts. Each entry is appended as a routed fact is (`Routed`, time zero) and records the fact it
  needs (`Hub.pending`); `Batch` logs the upload's fingerprint and the aggregate's word (`Hub.batchWord`, the canonical
  16-ary list tree). Nothing on L1 judges the aggregate yet: the poster is honest in this slice.
- A queue walk past a posted entry needs its fact stated in the same call or recorded (skip reason 5), as does a staged
  run that consumes one (`Hub.stage` chains it into `needs`).
- Every operator reads each batch's upload back from its `append` transactions, holds it to the fingerprint, and
  verifies the aggregate natively against the batch's word (`crates/huboperator/src/batches.rs`). A landing that folds
  a batch's entries takes its aggregate as a pre-proven child of its root (`hubsettle::posted_tree`), which states the
  facts the fold needs.
- `huboperator --posted 1` (`POSTED=1`): a pooled payment waits for a batch; nothing is projected or routed. A
  WebSocket `post` frame proves the aggregate and returns the upload and post transactions. `/api/state` counts leaves
  proven and reproofs (a message's leaf proven more than once).

`make test-posted`: Alice's wallet copied to a second computer; one copy pays Bob through A, the other pays Carol
through B from the same note. A and B each post a batch of one payment, so the double spend straddles two batches.
C, told of no one, reads both aggregates back from the chain, finds both valid, and lands the fold: the first payment
applies, the second is refused. Every operator ends where the hub stands; each proved 3 leaves and no reproof. All
checks pass.

Measured there: posting a batch of one payment, 5.66M to 5.68M gas in four transactions (two appends, close, post);
the fold that states both batches' facts, 112.74M gas, the same as a deposit-only landing (112.72M): verification is
almost all of it.

`make measure-posted` (`artifacts/measure-posted.json`), one operator, a deposit per payer landed first (161 deposits in
one landing: 142.9 s of proving, 113.4M gas):

| payments a batch | aggregate | post gas | post gas a payment | landing gas | gas a payment, all in | wallet to L1, first and last |
|---|---|---|---|---|---|---|
| 1 | 137,848 B in 0.6 s | 5.70M | 5.70M | 112.6M | 118.3M | 6.3 s |
| 10 | 170,128 B in 5.3 s | 7.76M | 776k | 112.8M | 12.06M | 31.0 s, 12.7 s |
| 50 | 155,872 B in 16.7 s | 10.77M | 215k | 113.2M | 2.48M | 146.6 s, 24.9 s |

Wallet to L1 is from a payment's submission to its batch's `postBatch` receipt; the first payment of a batch waits for
every later one's fact node (about 2 s each, one at a time) and the aggregate. A lone exit: 100 batches of one payment
each (565.5M gas to post in all, 5.66M each), then one landing that folds all 100 from chain data: 114.1M gas, 120.6
s of proving, 18 transactions. 322 leaves proven, no reproof.

Posting's cost is the calldata of the aggregate's bytes (137 to 170 KB, at the EIP-7623 floor about 5.5M gas) and does
not grow with the payments in it; the landing is nearly flat in the number of batches it folds.

## Step 3: the specification and frozen formats (2026-12-14)

`docs/posted-standard.md`. Each format implemented in Rust (`hub::posted`), Solidity (`Posted.sol`, `Uploads.sol`,
the hub) and, where the guest computes it, the guest; all held to `artifacts/posted/vectors.json`
(`cargo test --release -p hub --test posted_vectors`, `forge test --match-contract PostedVectors`). The guest proves
the message word, the marker, the batch fact and a verdict step equal to Rust's (`the_guest_hashes_as_rust_does`).

- One change from the plan's wording: the upload fingerprint is `H("pcs/upld" | c | L | 0)` with `L` little-endian
  in its cell, not `abi.encode(UPLOAD, c, L)`. The batch node computes `L` from its own cursors as a field
  element's bits; a big-endian word would need a 64-bit byte swap in the guest, which costs the hub a few gas
  (`F.swap64`). Step 2's `Uploads` and operator follow.
- The totality harness: `hub::posted::conformance`. From one well-formed entry it derives every class the standard
  delivers and holds a machine's reference implementation to "every entry consumed, a refusal moves only the inbox".
  `conformance::Standard` is the standard's checks alone; the harness catches a machine that does not consume a
  refusal and one whose refusal moves its state.
- The fake prover: `FAKE_PROOFS=1` (`crates/hub/src/fake.rs`, `contracts/test/fakes/FakeVerifier.sol`). Every node,
  leaf, fact proof and root is its claim with no proof; the verifier at the canonical address vouches for what the
  lander tells it. Credential and spend proofs a wallet makes stay real.

## Step 4: message node, uploads and posting (2026-12-14)

- **The message node is the fact node told it holds a credential** (no new kind): a hint `fact_message`, 0 for a fact
  and 1 for a message, with the machine and kind. A message's proof must be zero-knowledge, publishes the credential
  tag `hub/cred` in place of `hub/fact`, and the node's word is the message word. A credential program is a fact
  program under the credential tag (`App::credential`), so it is another program, of another id, than the same
  source as a fact program. The join grew by 24 instructions (440,517).
- Stand-in measurements (`crates/hub/tests/message.rs`): a message node 2.25M cycles, 304 KB, 1.5 to 3.0 s; batches
  of 1 and 17 bundle to exactly `posted::aggregate_word`. Refused: a fact program's proof as a credential, a fact
  proof claimed of a credential program, a credential's proof taken as a fact.
- **Uploads, both streams.** `Uploads.appendEntry` takes an entry beside the proof's bytes and makes the hub's checks
  at append: the machine exists and fixed the entry's program for its kind at creation (`Hub.createWithPrograms`,
  `programOf`), the outputs are for this chain, hub and machine and sign the payload. It moves the machine's running
  hash and the chain of message words.
- **`Hub.postMessages`**: the caller resupplies the words, which must chain to the upload's; the hub computes the
  aggregate word (`batchWord`), the entries hash, the batch id and the batch fact it records (`batchFacts`), and puts
  one marker per machine in its queue. Named beside step 2's `postBatch`, which it replaces when the old lane goes
  (step 6).
- `forge test --match-contract PostedMessages`: the hub's word equals the canonical tree's for 1, 16 and 64 entries;
  one marker per machine over exactly its entries; every append refusal; a close once, over the upload's own words.
  Gas: a first entry 136k (cold slots), each later one about 11k above its calldata; closing 64 entries over two
  machines 224k. Hub runtime 14,847 bytes.
- `FAKE_PROOFS=1 make test-posted FAKE_PROOFS=1`: every check passes with no proof made but a wallet's. Two fixes on
  the way: `HubAddresses` imports the fake so the script's compilation holds it, and the lander reads the hub before
  it broadcasts the vouch.
- Step 5's groundwork rides along: `verify_sub` takes a record `bind` (0 everywhere but the batch node) where it
  leaves its front's end and each opening's runs, shape and cap, and a path's run keeps its tie. The join compiled
  with it: 449,055 instructions, so 75,233 spare for the rebuild (the record alone costs 8,538, `level_queries`
  being specialized at every opening shape).

## Step 5: the batch node and the byte binding (2026-12-14)

- **The batch node** is kind 5 of the join (`hub_batch_node`): one child, the aggregate, verified by `verify_sub`
  with a record; then `bind_check` (`crates/hub/guests/binding.py`) holds a hinted copy of the proof's back to the
  verified paths token by token, chains the front's cells and the back's lanes into U over 4,096-byte blocks, and
  checks `L = 16 n + 8 T`; the node states `H(batchId | U | H(header) | word | "hub/bfct" | 0)` over the hinted batch
  id. Rust: `prove_batch`, `batch_claim`, `Claim::Batch` (node bytes kind 5), `binding::layout`.
- **The cap's flags are pinned.** Upstream hints every cap node a path reaches as active and leaves an unreached
  flag free; the binding asserts each flag boolean, each internal node but the root flagged exactly when a child is,
  and as many cap leaves flagged as paths that reach a new one. Upstream never flags the root.
- **Size:** the join is 453,011 instructions (440,517 before step 5), 71,277 spare of 2^19. The gate did not fire.
- **Measured** (`cargo test --release -p hub --test batch`): over a two-message aggregate of 152,536 bytes, the batch
  node runs 692,564 cycles and proves in 0.6 s to 290,064 bytes, and the claim's U equals
  `posted::fingerprint` of the aggregate's bytes. Refused, each inside the binding: a sibling's lane changed, a row's
  lane changed, a length 8 bytes longer, a level's count one more.
- **On L1** (`Hub.sol`): a settlement states a batch fact as a fact leaf under `BATCH_FACT = "hub/batch"` naming the
  batch id; the hub reads the leaf's word from `batchFacts` (an unknown batch reverts) and records ACCEPTED before
  any step. `verdicts` are exclusive (`Contrary`). `postMessages` records each marker's batch (`batchAt`); the
  queue walk chains the verdicts of the batches a step crosses into `H(acc | vacc)`, skips a step over a batch
  with no verdict (reason 6) or past `MAX_STEP_BATCHES = 32` (reason 7), and keeps `acc` alone as the machine's
  inbox. Until step 6 a range that crosses no batch keeps the bare accumulator as its inbox word, so today's
  machines settle unchanged. The stand-in for the L1 verdict record is `test/fakes/HubHarness.sol`, never deployed:
  the hub itself records only ACCEPTED until step 7. Hub runtime 15,557 bytes.
- `forge test --match-contract PostedVerdicts`, 7 of 7: accepted by a settlement and through a landed part, the step waiting for it;
  rejected through the stand-in, folded as rejected, never accepted; the first verdict stands; a fact of no posted
  batch refused; a reused aggregate is another batch with another fact; verdicts swapped in the chain do not
  match; a step past the cap waits, and a step crossing 32 batches costs 189,406 gas. All 110 forge tests pass
  (capacity left out: its fixtures are stale until step 9).
- In Rust, a batch node stands in a settlement as `Tree::Fact`, its fact `(posted::BATCH_FACT, batch id)`.
- `FAKE_PROOFS=1 make test-posted` passes on the new hub (the same regression check).
- `make test-posted` with real proofs passes on the new hub and join: a regression check of the step 2 lane, which
  never posts messages, proves a batch node or records a verdict.
- **Deviation from the plan, for Tim's review:** the plan chains `vacc` over the batches of a step's range. That
  cannot compose: a step is a chain of leaves, each leaf's inbox word comes from its own ledger, and no leaf knows
  where the hub's step began. So `vacc` runs from the machine's creation, the ledger carries it, the configuration
  commits to `H(acc | vacc)`, and the hub keeps `vaccs[machine]` beside the accumulator and continues both. The
  inbox word and the step statement are unchanged. `test_the_verdict_chain_runs_on_across_steps`: a chain
  restarted at the step does not match; the running one settles.

### Step 5, closing the review's gaps

- **The hooks moved out of the vendored file.** Upstream's own aggregation guest compiles from
  `lean_ethereum.py`, so patching it moved that guest's IV and failed `protocol_version_pins_the_guest`. The file
  and `zk.py` are back as vendored; `crates/hub/src/bind_patch.rs` applies the same ten edits to the plain verifier
  as the join is assembled, each asserted to stand exactly once, after the zero-knowledge side took its copies.
  The pin passes again. The join is 449,080 instructions, 75,208 spare.
- **Wider aggregates bind.** Sixteen messages (a 168,568-byte aggregate, stack log 27): 752,928 cycles, 1.1 s.
  Seventeen in two levels (140,432 bytes, stack log 23): 636,949 cycles, 0.85 s. The single-message node is 692,564.
  The plan estimated 260k to 290k cycles for the binding alone; the node also verifies the aggregate, about 230k,
  and the rest is the binding as built.
- **A batch node stands in a root:** a bundle over it verifies, its list word the batch fact the hub reads.
- **Swapped entries** make another batch with another word and another fact (`PostedVerdicts`, 9 of 9).
- `bind_check` bounds every hinted shape value's log.

## Step 6a: the standard takes batches (design, 2026-12-14)

- **Ledger** (`as_*`, `aseity::Ledger`), 21 cells: the ten of today (acc, held, outbox, exits, escrow, entries),
  then `vacc` (10, 11), the spent-tag tree's root and slot count `g^n` (12 to 14; slot 0 is the sorted list's
  head, as shielded's nullifier list), and the batch cursor (15 to 20): the marker's entries hash `e_m`, the
  running hash over the entries taken so far, the verdict and the marker's epoch, all zero when no batch is open.
- **Configuration:** `H(H(app, inboxWord), H(H(held, H(escrow, entries)), H(H(outbox, exits), H(H(tags, n),
  cursor))))`, `inboxWord = vacc == 0 ? acc : H(acc | vacc)` (the hub's `inboxWord`, kept as the rule), `cursor`
  the hash of the six cursor cells.
- **Taking a marker** (`as_take`, entry `g^3`): the prover names the batch id, `e_m`, the block and the verdict;
  the leaf folds `H(batchId | e_m | block | "hub/bat")` into `acc` and `(batchId, verdict)` into `vacc`, and opens
  the cursor. Each entry after is hinted whole, hashed into the running `e`, and applied or refused; when the
  running `e` reaches `e_m` the cursor closes. A leaf that ends with a cursor open states an inbox no run consumes
  (`as_unsettled`), so a step cuts only at a batch boundary (P4) and the hub never sees a cursor.
- **An entry applies** only if the verdict is ACCEPTED, its expiry is the one the standard derives (the anchor's
  epoch plus E; on a machine without anchors, the epoch of its latest batch end plus E) and has not passed, its tags
  are distinct and none is in the spent-tag tree, and the kind accepts its payload. Its tags then enter the tree.
  Anything else refuses it: nothing changes but the cursor. A rejected batch is consumed as one step (plan v4,
  "Entry leaves"). Tim decided (2026-12-14): on a machine without anchors expiry is an upper bound, `now <= expiry
  <= epoch(latest batch end) + E`; epochs are per machine, a length in seconds `S` fixed in the program beside `E`,
  counted from `block.timestamp` so they survive a slot-time change; the marker carries the posting block's
  timestamp in place of its number, and "now" is the epoch of the batch's marker. The running verdict chain stays.
  The ledger therefore keeps the epoch of the machine's latest batch end, beside the cursor.
- Step 5 follow-ups: the binding reaches 128 blocks of 4,096 bytes, exactly the caps' and `Uploads.MAX_BYTES`
  (asserted in `binding.rs`); `check_node` is the cap for node-form proofs L1 verifies, so it applies to the
  aggregate and not to the interior batch node; `posted_vectors`, `skeleton` and hubsettle pass on the new join.

### Step 6a, layer A: the ledger's shape (no behaviour)

- The standard's ledger is 22 cells (`aseity::CELLS`, `AS_CELLS`): the ten of before, then `vacc`, the spent-tag
  tree's root and slots (`g^s`, the head at slot 0), the cursor's `e_m`, `e`, verdict and marker time, and the latest
  batch end's time. `aseity::Tags` is shielded's sorted nullifier list under its own leaf tag, "pcs/tagl".
- Configuration: `H(H(app, inbox), H(H(held, escrow), H(H(outbox, exits), posted)))`, `inbox` the inbox word
  (`as_inbox`, `aseity::inbox_word`, `Hub.inboxWord`), `posted = H(tags | s | e_m | e | verdict | time | end |
  "pcs/post")` over cells. The vault's `Envelope` carries `posted` opaquely; `genesis` uses `POSTED_EMPTY`, one vector
  in `aseity` and `Vault.t.sol`. Both wrappers state the inbox word.
- The hub session is proved again (`make hub-session PROVE=1`). That surfaced older drift: since the contention
  branch the session queues every message and stages none, so the shielded replay and the replica's session test now
  take queued-only steps. The replica's withdraw selector names the seven-field tuple, pinned against
  `forge inspect` (`0x6a97af7d`); it would otherwise have reverted every withdrawal.
- Checks: aseity, coinsapp, shieldedapp, machine, coins, shielded, replica, huboperator, shieldedwallet, hubsettle,
  hub (standard, claim, skeleton, fact, wide, size, posted_vectors), and the forge suite. Rust sites that pass a
  ledger's accumulator as a statement's inbox are still right only while `vacc` is zero; layer B moves them to
  `inbox_word()`.

### Step 6a, layer B: decisions made while Tim was away (for review)

1. **The entry hash reads as streams.** `H(entry) = H(machine | kind | pid | flat(outputs) | flat(payload))` in
   place of keccak over the raw concatenation, so a leaf hashes an entry a 272-byte chunk at a time with the
   standard's stream reader; payloads are capped at `Codec.MAX_BYTES` (32,767), where `Uploads` allowed 512 KiB.
   A frozen format changed: vectors, `Uploads.appendEntry`, `Posted.entryHash` and `posted.rs` move together.
2. **A fresh machine's first batch.** The anchorless window `now <= expiry <= epoch(latest end) + E` is empty while
   no batch has ended, so a machine's first batch, and the first after an idle gap longer than `E`, refuses every
   entry. Every batch close moves the latest end, accepted or rejected, so one such batch primes the window and no
   machine freezes. Tim's rule is kept as stated; the cost is one wasted batch.
3. **An epoch is `2^k` seconds,** `k` fixed in the machine's program, so the guest's epoch is a shift of the
   timestamp; Tim asked for per-machine epochs on `block.timestamp`, and a power of two serves that without an
   integer multiplier in a binary field.
4. **Every batch close moves the latest end,** a rejected batch's included (its marker closes it at once).
5. **The zero tag is refused** (it is the spent list's head); the harness's own `Standard` now says so, and the
   harness has two more classes, an expiry past the window and a zero tag.

### Step 6a, layer B: markers and entries (done)

- Guest (`aseity.py`): `as_marker`, `as_entry_read` (entry hash, outputs reading, expiry, the tag walk against a
  scratch list), `as_entry_take` (asserts an applied entry is one the standard takes), the spent-tag tree
  (`as_tag_spent`, `as_tag_insert`, `as_tag_climb`), and 64-bit helpers. Vault takes assert the cursor is closed;
  both wrappers state `unsettled(inbox)` while it is open. Rust mirrors it (`Ledger::take_marker`, `refusal`,
  `take_entry`, `stated_inbox`); the formats a machine reads moved to `aseity::posted`.
- `crates/hub/tests/batches.rs` (5 tests): every refusal reached and proven (11 messages, 133,478 cycles); a leaf
  inside a batch proves with an unsettled inbox; applying a refused entry is refused in `as_entry_take`, calling a
  fresh tag spent is refused in `as_tag_spent`; a vault message inside a batch is refused; a fresh machine primes
  its window with one batch; the largest entry the hub takes proves in one leaf (2,143,822 cycles, 1.7 s); the
  ledger passes the totality harness.
- Unchanged and green: hub standard, claim, skeleton, posted_vectors; coinsapp, shieldedapp, machine, hubsettle,
  replica, aseity.
- Lifts: the stand-in kind is 40 pages of the 256 a lift reads; the largest entry's leaf lifts in 2,922,372 cycles
  (2.8 s, a 291,648-byte node). Two leaves across a batch interior lift and chain, the chain stating the inbox
  word. A marker taken while a batch is open is refused; a tampered entry leaves the cursor open (unsettled inbox).
- Open: the claim wrapper's `inside` branch is first exercised by Shielded in 6b. The window cost recurs: any
  batch more than E epochs after the machine's previous end refuses every entry, not only a fresh machine's first.

### The inbox audit (done)

Each kind's `inbox()` is now the stated inbox (`Ledger::stated_inbox`), and `accumulator()` the raw `acc`: deposit
rhos, tests that rebuild the hash chain, and replica `Point`s read the accumulator; statements, leaves and the
replica's "inbox" read the stated inbox. Open for 6e: queue walks that match a `Point`'s accumulator against a
span's inbox (hubsettle's `at.accumulator != ends.inbox`, the operator's) agree only while `vacc` is zero, and must
compare inbox words once a machine takes batches.

### Step 6b design: Shielded on posted entries

- **Lanes after 6b.** Deposits and the private lane's commit, cancel and reveal stay on the vault. Payments are
  posted entries of kind 1 (a spend), whose credential is the transaction. The witnessed vault payment and the
  FACTED payment fact retire here (their suites move to the entry lane). Until 6d and 6e port them, the operator's
  shielded flows, the replica's shielded kind, hubsettle's five-machine session and the page's prover are dark.
- **Tags (P1).** A spend's nullifier is `tag = H("hub/tag" | chain | hub | machine | key | rho)`. Every proof that
  makes one hints the three words and derives the machine's domain `H(H(chain, hub), machine)` from the same cells,
  so the outputs (spend) or the claim (reveal) bind them. One spent set: the standard's tags (ledger cells 12 to 14);
  the kind's nullifier tree leaves its word, which is now the commitment root, the count, the history's root and
  the history's count (six cells).
- **Message.** One layout for a spend's payload and a reveal's message: anchor, the anchor's history slot (a word),
  the two tags, the two commitments, the account paid and the value paid, then the two ciphertexts (1,456 bytes).
  A spend's leaf reads the tags from the outputs, never from the payload; the credential writes both from one set
  of cells.
- **Anchors.** The history records a leaf `H(root | now + E | "shld/his")` at every accepted batch close, whatever
  the batch applied, and nothing at a rejected batch, a deposit or a reveal (review item). A spend applies only if
  the leaf at its named slot is `H(anchor | expiry | "shld/his")`, so `expiry = epoch(anchor) + E` is one hash
  equality; a reveal hints its expiry, since the vault lane has no clock. A fresh machine, or one idle longer
  than E, refuses its first batch's spends and records the anchor the next batch spends from.
- **Rules.** Epochs of 2^10 seconds and E = 8 (about 2.3 hours) for the demo machine.
- **The opened transaction** asserts its second input's value is zero (decision 15).
- **Reserve facts** put the machine's domain in their statement, so a reader checks the fact names the machine whose
  spent tags it was proven against.

### Step 6b: decisions made while Tim was away (for review)

6. **A rejected batch records no anchor.** Only an accepted batch's close adds a history leaf; a rejected batch, a
   deposit and a reveal add none. A rejected batch still moves the latest end (item 4), so the anchorless window
   advances while the anchor list does not.
7. **The witnessed vault payment is retired, not kept beside the entry lane.** A shielded machine consumes neither a
   witnessed message nor a fact entry: no leaf takes one, and the reference, the replica and the operator refuse
   both. The payment fact program is gone.
8. **A reveal still asserts.** As in the old lane, a reveal that does not apply is consumed by no leaf (the
   operator proves reveals itself, D28 amended); only a posted spend has a proven refusal.
9. **The change keystream is keyed by the change note's commitment,** not its `rho`. A spend its batch refused is
   made again from the same inputs, so the same tags and the same change `rho`; the commitment is new each time
   because every output takes a fresh random `rcm`, and the chain publishes it beside the ciphertext.
10. **The first spend on a fresh or idle machine needs a refused batch.** The demo (`make shielded-tour`) posts one
    real spend of two dummies under an anchor the machine never recorded; the batch refuses it and its close
    records the first anchor. An operator does the same with any refused entry.

### Step 6b: Shielded spends by P1 tag, as posted entries (done)

- Spec (`crates/shielded`): `Place`, P1 tags, the message layout, the history of batch ends, `take_marker` and
  `take_entry` with the kind's refusals (`Unapplied`: kind, length, slot, history, full, exit), the opened
  transaction's zero second input. 8 tests.
- Guests: `shielded_spend.py` (the credential: a transaction's checks, its tags, the outputs hash over machine,
  place, expiry, kind and tags), `shielded_leaf.py` (markers, entries applied or refused with the refusal proven,
  the batch-end record, deposits, refunds, reveals, the claim wrapper), `reserve.py` (P1 tags against the
  standard's spent list, the domain in the statement). The app is 53 pages; the credential 21,013 instructions;
  reserve 27,880.
- `crates/shieldedapp` tests, all green:
  - `spend.rs`: the credential publishes the reference's outputs, and its message node proves (3,589,221 cycles);
    a batch applies one spend and refuses a double spend (standard), a wrong kind, a wrong expiry and an
    overdrawn payout (kind), each leaf proven; forged outcomes refused (a good spend called refused, in
    `sh_differ`; a stale spend called applied, in `sh_recorded`); a marker's leaf and an entry's leaf chain under
    the claim wrapper, the marker's stating the unsettled inbox.
  - `vault.rs`: deposits, refunds and passes; the prover cannot swap a deposit and a refund; 272 cells of a
    deposit's, a refund's and a paying spend's leaves changed one at a time, each refused by a check.
  - `private.rs`: the reveal claims its escrowed wei (claim lift 7,046,736 cycles); a second input worth
    something is refused in proof; an opened proof lifts beside its own reveal only, and the join's verifier
    refuses another past the host's check; a note spent by one lane is spent for the other.
  - `standard.rs`: deposit, refund, pass and a paying spend, each leaf lifted; the longest message; a rejected
    batch records nothing.
  - `aggregate.rs` (ignored, minutes): message nodes over spend credentials; at size 1 the top bundle is inside
    the caps (139,832 bytes).
- `hubsettle/tests/machine_fact.rs`: the reserve fact ported (held, another place's statement refused, a floor
  above the note, another key, spent by a posted spend with the stale low leaf refused).
- Change keystream salted by the commitment (`shieldedwallet/src/seal.rs`), with its test; run alone in a scratch
  crate while the wallet is dark.
- Restored after review (the port had dropped the old suite's negatives):
  - `spend.rs`: a spend that lies has no credential (a note under no anchor, another key's note, more made than
    spent, more paid out, a payout, an expiry or a place told otherwise in the hints, other outputs, a `rho` of the
    maker's choosing); each of the six refusal reasons claimed of a spend that applies is refused by a check, and a
    spend refused for its kind, length, slot or payout claimed applied is refused (the payout case given its own
    paths, so the exit check is what refuses it); honest Length and Slot refusals; a spend from an older batch end
    inside its window applies, and is refused once that end's expiry has passed; the shielded ledger passes the
    standard's conformance harness (a consumed batch's history record counts as its inbox, as the cursor and the
    latest end do).
  - A payload its outputs do not sign is the hub's to refuse, at append (`Uploads.appendEntry`, tested in
    `PostedMessages.t.sol`); the machine trusts that binding, as the standard does. A same-length payload with its
    payout redirected is refused by the standard's own check in the harness.
  - `vault.rs`: what a message is (`sh_what`) is bound: each of a deposit's, a reveal's, a marker's and an entry's
    leaves, told any of the other three, is refused by a check (12 runs).
  - A witnessed message on the vault lane was taken by the leaf as a pass while the reference, the replica and the
    operator refused it, a disagreement a settler could use; `sh_message` now refuses one
    (`a_witnessed_message_is_no_shielded_machines`).
  - Not tested in proof: the `Full` refusal (the commitment tree has 2^32 slots); the cross-lane spend
    (`private.rs`) is checked on the reference only, the tag insertion it rests on being cell-bound in `vault.rs`.
- Dark until step 8 (wallets and clients): `shieldedwallet` and `prover-wasm`, which build on the old operator
  routes. Until 6d: the operator's and the replica's shielded kinds refuse witnessed messages and payment facts; hubsettle's session carries a passed
  message where Carol's payment was (its interim asserts unrun, as the session binary is not run until 6d), and
  `shielded_replay` and `replica/tests/session.rs` are ignored until the fixtures are regenerated;
  `replica/tests/facts.rs` is compiled out until 6e deletes it with the facts lane.

### Step 6c design: Coins on posted entries

- **Lanes after 6c.** Deposits, the private lane's commit, cancel and hollow reveal, and refunds stay on the vault.
  Transfers and withdrawals are posted entries of kind 1. Signed transfers staged whole and witnessed transfers
  retire: a 176-byte message through the vault is now a message of no kind, and a witnessed one is refused by the
  leaf, the reference and every client. Until 6d and 6e port them, the operator's coins flows, the replica's coins
  kind, replica-wasm and hubsettle's session compile against stubs and are dark; the coins wallet (Ark) is dark until
  step 8.
- **Owner = disclosed key.** A coin's owner is a disclosed key `H("hub/dkey" | chain | hub | machine | secret)`, of
  one machine. The entry's credential outputs it beside one tag `H("hub/tag" | place | secret | x)`, `x` a random
  nonce: the tag is the entry's replay guard. A replay is refused by the standard as spent; a transfer the kind
  refuses (its coins absent, say) spends no tag, so the same entry applies when posted again. leanSPHINCS leaves the
  machine and the leaf: the credential is the owner's proof of the secret.
- **Payload.** 144 bytes: the cell 1 (transfer) or 2 (withdrawal), two coin ids, the recipient's key or L1 account,
  the amount. What a transfer's ids hang on is the old body with the owner's key in its place,
  `H(domain | kind | a | b | key | to | amount | "coins/tx")`, so ids still depend on nothing but the message.
- **Credential** (`guests/coins_spend.py`): hints the place, the secret, the nonce, the expiry and the message hash,
  and outputs `msgHash, place, expiry, n = 1, tag, key`, sixteen cells. It never reads the payload: the hub checks
  `msgHash = H(payload)` at append.
- **Rules.** Anchorless: epochs of 2^10 seconds, E = 8.
- **Leaf.** Rows gain a marker and an entry (`cs_what`, as Shielded's `sh_what`). An entry's outcome is computed,
  as every coins outcome is; the one hint is `cs_outcome`, held to `good` and to whether a withdrawal's exit was made,
  which is how a full outbox refuses. The key is read only once the standard takes the entry, its kind is 1, its
  payload is 144 bytes and its outputs are keyed with one tag (`as_entry_read` now records the outputs' length,
  record cell 14).
- `Place` moved down to `aseity::posted` (Coins needs it, and Shielded depends on Coins); Shielded re-exports it.

### Step 6c: the old Coins suite, test by test

| Test | Fate |
|---|---|
| `coins` `a_signature_pads_and_unpads` | retired: no signature in the machine |
| `coins` `the_tree_proves_its_leaves` | kept |
| `coins` `coins_are_deposited_sent_withdrawn_and_spent_once` | ported: transfers and withdrawals as entries; theft is another key's credential |
| `coins` `witnessed_transfers_are_signed_or_nothing` | replaced: a witnessed message is refused by the reference |
| `coins` `a_transfer_ahead_of_its_coins_waits_for_them` | ported: refused as absent, its tag unspent, it applies when posted again |
| `leaf` `deposits_and_a_transfer_prove` | ported |
| `leaf` `a_transfer_ahead_of_its_coins_proves_and_waits` | ported, in proof |
| `leaf` `used_ids_make_no_coins` | ported |
| `leaf` `streams_of_no_kind_do_nothing` | ported: vault messages of no kind, and a 176-byte old transfer through the vault, pass |
| `leaf` `transfers_that_fail_one_check_do_nothing` | ported: kind, shape, absent, owner, amount, keyless outputs, two tags |
| `leaf` `transfers_at_the_edges_pass` | ported |
| `leaf` `withdrawals_pay_exits_or_do_nothing` | ported, the full outbox in proof |
| `leaf` `a_signature_is_upstreams_to_judge` | replaced: credential negatives (outputs the hints do not give have no proof) and a wrong key refused in proof |
| `leaf` `the_prover_has_no_say` | ported: `cs_outcome` flips, every cell, row kinds |
| `leaf` `spent_ids_stay_spent` | ported |
| `leaf` `witnessed_transfers_prove` | replaced: a replay refused as spent |
| `leaf` `witnessing_is_not_the_provers_to_choose` | replaced: the leaf refuses a witnessed vault message |
| `standard` `wei_comes_in_moves_and_leaves` | ported, with the standard's conformance harness |
| `standard` `a_private_message_through_the_vault_is_a_hollow_demonstration` | kept |
| `vectors.rs` (Ark's leanSPHINCS vectors through `cs_verify`) | retired with `cs_verify` |
| `spike143.rs` (a measurement of a leanSPHINCS chain step) | kept: it uses only the VM |

### Step 6c: decisions made while Tim was away (for review)

11. **One entry kind for both moves.** A transfer and a withdrawal are both entries of kind 1; the payload's first
    cell (1 or 2) says which, as the old body's did. One credential program per machine, and the ids hang on the
    same bytes as before with the owner's key where the body held it.
12. **The credential hints the payload's hash** rather than hashing the payload: the hub checks `msgHash =
    H(payload)` at append, and the proof binds the hash to the tag and the key, which is all the owner's consent
    needs. The credential is the same program for any payload length.
13. **A withdrawal the purse cannot pay is refused as a full outbox** (`Why::Full`), the one case where the leaf's
    outcome hint is held to whether the exit was made.
14. **`crates/coins/tests/sphincs143.rs` stays,** with leanSPHINCS as a dev-dependency only: it holds the vendored
    scheme to Ark's vectors, and Ark still signs with it. `coinsapp/tests/vectors.rs` (the vectors through the
    in-guest verifier) is gone with that verifier.
15. **The page's coins API changed** (replica-wasm): `publicKey` takes the machine's place, `transferPayload` and
    `withdrawPayload` replace the signed messages, and `transferOutputs` takes the owner's key. The coins page is
    dark until step 8 makes the credential in the browser.
16. **Dark until 6d:** the operator admits no coins transfer and skips witnessed coins messages; the replica's coins
    kind follows the vault lane only and refuses a witnessed message; hubsettle's session carries the coins
    transfers' payloads through the vault, where they pass, with its asserts set to that and still unrun.
17. **`cs_what` is bound for a deposit, a marker and an entry, not yet for a reveal:** `forged.rs` flips the first
    three; a reveal's flip waits for 6d, where the operator proves coins reveals through batches again.

### Step 6c: Coins on posted entries (done)

- Spec (`crates/coins`): owners are disclosed keys of one machine, transfers and withdrawals are entries of kind 1
  with a 144-byte payload, the kind's refusals (`Why`: kind, shape, credential, absent, owner, amount, used, full),
  anchorless rules (2^10-second epochs, E = 8), `Transfer::credential` and `Transfer::entry`, a witnessed message
  refused. leanSPHINCS is gone from the machine. 6 tests.
- `Place` lives in `aseity::posted` with `Place::key`; the guest has `as_cred_key`; `as_entry_read` records the
  outputs' length (cell 14).
- Guests: `coins.py` (markers, entries applied or refused with the outcome computed, deposits, refunds, the hollow
  reveal; no signature verifier) is 51 pages, from 173; `coins_spend.py` (the credential) is 34 pages.
- `crates/coinsapp` tests, all green:
  - `leaf.rs` (9): deposits and a transfer, its replay refused as spent; a transfer ahead of its coins refused as
    absent with its tag unspent, applied when posted again (two batches, 138,629 cycles); used ids; vault messages
    of no kind, an old transfer's bytes among them; thirteen transfers that fail one check each in one batch,
    including another secret's credential and another machine's key (462,357 cycles); the edges (no change, no
    payment, values past 2^128, a sum that wraps); six withdrawals, the unpayable one refused as full; a leaf that
    ends inside an open batch states the unsettled inbox; a rejected batch moves no coins.
  - `forged.rs` (4): forged outcomes refused (a passing transfer or withdrawal proven as nothing, another key's
    coins proven as spent, an entry of another kind or a replay proven as applied, an unpayable withdrawal proven
    as paid, the deposit branches); 150 cells changed one at a time, each refused by a check; what a message is
    (`cs_what`) bound for a deposit, a marker and an entry (6 runs); a witnessed message refused by `cs_message`;
    spent ids stay spent.
  - `credential.rs` (2): the credential publishes the reference's outputs and its message node proves (3,055,593
    cycles, 291,008 bytes); seven lying outputs (another secret, place, nonce, expiry or payload, no key, another
    key) have no proof.
  - `standard.rs` (3): wei in, moved by a batch of a transfer and a withdrawal (92,425 cycles), out; the coins
    ledger passes the standard's conformance harness; the hollow private message unchanged.
- Unchanged and green after the change: aseity, shielded, shieldedapp (lib, spend, vault, standard), hub
  `batches.rs`, replica (lib with its selftest ported to entries), replica-wasm, hubsettle `machine_fact.rs` (the
  holding fact), huboperator's unit tests. The workspace builds, `shieldedwallet` and `prover-wasm` aside.
- Not yet: the coins wallet and Ark (step 8); the operator's and the replica's coins batches (6d).

### The colleague doc and the deviations doc (2026-12-14)

Neither Claude Doc can be reached from this account. Their updates are local files instead (Tim, 2026-12-14):
`docs/posted-colleagues.md` (where the build differs from the shared doc) and `docs/zk-deviations.md` (session 2's
program opening and the in-guest rebuild; new deviations go there).

### Step 6d: decisions made while Tim was away (for review)

18. **Repeatable is a rule of the machine's program:** `Rules.repeatable`, and a fourth constant of `as_entry_read`.
    A repeatable machine reads its entries' tags for their shape and never looks them up or records them, so the
    spent list stays empty, a full list refuses nothing and two equal tags within an entry are not refused. Expiry
    and the lifetime still hold. Brainfuck is the one repeatable machine.
19. **Brainfuck's payload:** a 16-byte head holding the program's length and the input's (eight bytes each, the
    low one first), the program zero-padded to a multiple of 16 bytes, then the input, the payload exactly as long
    as the head says. The padding is not read. A payload that does not parse is refused by the kind. The two streams
    of a vault message become one payload because an entry carries one; program and input together fit the hub's
    cap of 32,767 bytes, so a maximal program leaves no room for input (each was 32,767 before).
20. **No outcome hint for Brainfuck:** the guest reads the head cell's bits, so whether an entry applies follows
    from the entry alone (`bf_entry`). The kind's message number is 1, the credential is any credential with one tag
    or more, and Brainfuck reads its expiry only.
21. **`postMessages` takes the header's cells, not their hash,** and logs them in `Messages` (`headerCells`). The
    aggregate's proof commits to its deferred claim through its public input, so the upload alone does not rebuild
    the aggregate, and without the cells only its poster could land the batch. The hub hashes them as before; the
    batch id and the batch fact are unchanged. Cost: a header is some 400 bytes of calldata and log per batch.
22. **The verdict is taken as Accepted until step 7.** The replica's marker decoder and the operator's walk assume
    the batch is accepted (the only verdict that exists yet); the replica alarms if the logged marker commits
    otherwise.
23. **A run that crosses a marker is a walk of the queue, never staged.** `hubsettle::step_crossing` asserts it. A
    machine's run that mixes vault messages, reveals or facts with markers in one step is not supported; each step
    either walks the queue or stages.
24. **Entries are read from `FROM_BLOCK` on,** for every marker the sync meets (`Rpc::with_batch_entries`), the
    `Entry` logs by upload and machine, then the transaction inputs. Only direct calls to `appendEntry` are read;
    an entry appended through another contract leaves the replica alarmed.
25. **6d's operator suite passed in part.** `test-operator` passes (Brainfuck and coins, entries made by
    `hubsettle entry`). `test-shielded-operator` and `test-posted` drive `shieldedwallet`, dark since 6b, and wait
    for step 8. The operator's shielded batch path (`take_shielded`, and `prove_leaf` over markers and entries) has
    compiled but never run; it runs first in step 8's checks.
26. **A run staged past a batch settles under its inbox word.** `Hub.stage` keys runs by the raw accumulator; a
    step past a batch names `H(acc | vacc)`, as the node claims. `stage` now also records, when the machine's
    verdict chain runs, the accumulator reached under the key of its inbox word (`stagedAt`), and `_hindrance`
    looks it up, keeping the raw accumulator as the machine's inbox. The vacc is the one at staging: a root that
    walks markers and stages in one machine's two pieces would stage under the old chain and be skipped (safe,
    not supported; see 23). Past a batch, a step naming the raw accumulator names no staged run (reason 2). The
    replica matches staged pieces the same way; it needs no mirror of that refusal, since the hub logs no such
    step.
    **Superseded (item 46):** staged runs, `stagedAt` and the deadline are gone.
27. **Batch facts in a landing's record** are checked against the hub's leaf word (`batchFacts`), not
    `factWord`, when the operator decides a root landed (`facts::stated_on_chain`).
28. **The session and its fixtures move to step 9.** hubsettle's five-machine session writes the fixtures that forge
    (`Hub.t.sol`, `EndToEnd.t.sol`), the replica (`session.rs`) and `shielded_replay` replay. 6e changes the
    settlement interface (routes go), and the plan regenerates fixtures in step 9, so the session is ported to
    batches once, after 6e; until then the two fixture tests stay ignored and the old fixtures still replay in
    forge.
29. **6e retires routes, not staging.** The plan's settlement section removes `Hub.stage`, staged runs, rule F,
    `LateFact`, skip reasons 2 to 5, the deadline and checkpoint cuts. The private lane (witnessed private
    messages, reveals) is still staged until step 8 moves it to batch entries, so 6e takes out routes and what
    served them only (`route`, `accepts`, FACT entries, `needs`, `pending`, reasons 4 and 5, step 2's `postBatch`
    and `Batch`), and leaves staging, reasons 2 and 3, the deadline, checkpoint cuts and `LateFact` for step 8.
    `LateFact` now guards markers alone: a staged run crosses no marker.
    **Superseded (item 46):** the rest of the list went with the private lane's move to entries.
30. **A marker goes ahead of the unsettled tail's first message that was not queued,** in the replica's run, as a
    routed fact did; the operator then settles the walk past it and the staged rest as two steps (its checkpoint
    cut), and fails the landing plainly when no held node ends at the cut.
    **Superseded (item 46):** with nothing staged, every run is the queue in order, and no checkpoint cut remains.
31. **Skip reason 3 meets markers too.** A marker is queued at time zero, so a batched step that stops in front
    of an unconsumed marker is skipped for the deadline at once. With item 30 the operator never makes such a
    step; a sender that did would be skipped, not harmed.
    **Superseded (item 46):** reason 3 is retired.
32. **`test-gossip` is dark since 6c.** `gossip_check.cjs` gossips witnessed coins transfers, which 6c retired;
    its phases are rewritten around Brainfuck messages and posted entries in step 9 (scripts). 6e's change to the
    gossip code is the removal of the fact flag.
    **Ported in step 9:** operators gossip pools, runs, proofs and spans, never entries (each operator pools entries
    for itself and posts them as batches), so every message handed over in the check is now a Brainfuck program,
    whole; deposits stay posted through the coins vault. The partition phases need A's side on a machine other
    than E's: the check makes a second Brainfuck machine, East. The landing race runs on Brainfuck. The refusals
    checked are a witnessed Brainfuck message and a deposit off the chain, in place of a badly signed transfer.
    `make test-gossip SEAL_MS=0`, run alone: 86 checks, none failed.
33. **The corpus's guest leg runs the guest on 68 of 332 cases.** The batch node's witness builder walks the proof
    natively (`replay_unchecked`, which checks no content but does enforce the announced sizes and the streams'
    lengths) before the guest runs. A changed scalar moves the Fiat-Shamir challenges and with them the number of
    Merkle siblings, so most content mutations end the walk short or long, and the builder makes no witness: no
    batch node exists, and the batch is never accepted. Only the back-half Merkle mutations (68) reach the guest,
    and it refuses each. For lengths and bytes, the guest's own refusal rests on step 5's forged-hint binding tests
    (other bytes, lengths and counts). A builder lenient enough to hand the guest every case would change the
    vendored verifier's walk, a leanVM deviation, and is left for Tim's review.
34. **Session 1 of a node ends at DONE after `glue` (`Hd.NODE`).** The first build stopped it at `Ph.PROGRAM`,
    and four units a call ran on into the program-opening unit, which reads a root's opening an aggregate does not
    carry: `ProofExhausted`, and a valid batch recorded REJECTED by whoever chose the units. With the node's bytes
    ending at DONE, a unit past them is `WrongStage`, retried, never a verdict
    (`test_extra_units_never_reject_a_valid_batch`). This is S0's "third exit".
35. **Windows, not a `left` count in the transcript.** S1 proposed `left` inside `T.sol`. Built there, the branch
    in every read grew StageBus past EIP-170 (27,246 bytes, then 33,849), since the reads are inlined at every
    site. The judge does it outside the stages instead: each window is cut to the bytes between the cursors
    and run through the existing `trial`; reads that cross the cursors, or an exhaustion while the windows reach
    the other cursor, are `ProofExhausted`, else `SliceShort`. Overlapping reads may raise another content error
    first than native's, but the verdict (reject) is the same and depends only on the proof's bytes. The landing
    path and `T.sol` are unchanged.
36. **Session 2's REJECTED branch has run on no real false claim.** A proof whose deferred claim is false needs a
    prover that lies inside the guest, which no tool here makes; natively, `judge_claims` judges a lying value false
    (`crates/hub/tests/opening.rs`), and the Solidity comparison is three lines. A header that lies changes the
    public input, so session 1 rejects it first.
37. **The judge is driven by tests only.** No planner, page or operator drives its sessions yet, so the junk batch
    rejected on a local chain end to end, and the operator planning the judge's transactions for a refused
    aggregate, wait for step 9 (scripts and planners). Amplification is computed from the forge figures below.
38. **Reveals stay staged; their move to batch entries waits for Tim.** The plan says "reveal as a batch entry" and
    names, for Shielded, a second message kind (the opened transaction, a zero-value second input). It does not say
    how a Brainfuck private message in segments, proven by its poster in place of the machine's leaf, or a Coins
    hollow reveal, becomes an entry, and removing `Hub.stage` needs all three. The private lane's present shape is
    Tim's own (D27, D28). So step 8 keeps the private lane as it runs (commit and cancel through the vault, reveal
    staged), and builds the rest: wallets on entries, the clients, the race with a judged batch.
    **Against the plan, these remain:** `Hub.stage` and staged runs, skip reasons 2 and 3, the deadline, and
    checkpoint cuts. **Questions for Tim:**
    - *Brainfuck.* A private message is proven by its poster in segments, in place of the machine's leaf, and only
      its residue is public. As an entry, what is its credential, and who proves the leaf that consumes it: the
      poster's node still, carried beside the batch, or a new kind of node the aggregate holds?
    - *Coins.* The hollow reveal is the digest of a mint under the zero blind, proven by the operator. As an entry,
      is its credential the coins spend credential with a disclosed key, or a credential of its own?
    - *Shielded first?* The plan names Shielded's form (the opened transaction, a second message kind with a
      zero-value second input). Should Shielded move alone first, keeping staging for the other two, or should
      staging go only when all three can?
    **Reversed (item 46).** Tim: move all three together, Brainfuck and Coins as the build sees fit. Reveals are
    entries; the private lanes of Brainfuck and Coins are gone.
39. **A staged step after a walk in the same settlement is keyed again (`Hub.stageUnder`).** Item 26's edge came up
    in practice: the landing's stage calls run before `settleTree`, under the verdict chain before the walk, so a
    reveal staged after a walk that crossed batches was skipped. `hubsettle` now appends, to a staged step past a
    batch, a `stageUnder` call that keys the staged run again by its inbox word under the chain the step is settled
    under. Anyone calls it; a chain no step is settled under keys a word no step names.
    **Superseded (item 46):** `stageUnder` is deleted with `stage`.
40. **A fresh or idle shielded machine is primed by the wallet (`shieldedwallet prime`):** a spend of two dummies
    under an anchor never recorded, which its batch refuses; the batch's close records the batch end later spends
    anchor to. A deposit becomes spendable once a batch ends after it.
41. **A coin wallet's key on each machine is learned when the wallet is unlocked, and kept by the page.** Since 6c a
    coins owner is a key disclosed per machine, `H(DISCLOSE, chain, hub, machine, secret)`, which only the coin
    secret makes; the page had one leanSPHINCS coin key per wallet, shown without unlocking. Now the coin keys table
    shows a wallet's key on a machine once it has been unlocked there (a button learns it), deposits and private
    commitments learn the key as they are made, and a transfer is proven in the page's own prover (`coins.entry`,
    from the coin secret) and handed to the operator as an entry. The posting of the operator's pool is a button
    any connected account presses. The page is built, not published; Tim's live QA decides the look.
42. **A staged run takes no marker (a soundness fix to item 39).** `stage` took a batch's marker as a queued entry
    when nothing batched came before it; a leaf's verdict for a marker is a hint, tied to L1's only by the hub's inbox
    word. Before `stageUnder` such a run could never settle (its key was the hub's own chain); with it, anyone could
    key a staged [marker, message] under the chain an ACCEPTED claim gives, and a batch no one judged would apply its
    entries with no credential checked. The advisor's review found it; `stage` now refuses every marker
    (`LateFact`, whatever stands before it), so `stageUnder` relabels only marker-free runs, whose inbox word the
    configuration's committed chain fixes. `test_a_staged_run_takes_no_marker` failed before the fix and passes after.
    **Superseded (item 46):** the hole closed with the code it lived in; no staged run exists to take a marker.
43. **The session posts no batch; its fixtures are regenerated as it stands.** Porting hubsettle's five-machine
    session to batches needs every replay (forge, the chain script, the replica) to pin the posting block's timestamp,
    the poster and the nonce, so that markers and batch ids match the proofs made offline; batches are covered by
    forge (`PostedVerdicts`, `Judge`), the corpus and three chain checks instead. The session's transfers,
    withdrawal and Carol's payment are carried whole and passed, so machine 1 owes no exit; the fixtures were proven
    again (`make hub-session PROVE=1`), landed on a chain, and `replica/tests/session.rs` and `shielded_replay` run
    again, their expectations brought to that story.
    **Since item 46:** the session is first, second, third, forged, otherhub and holding, every step a walk, proven
    again and landed on a chain (five machines settled). It still posts no batch, and Tim settled that it stays so
    (2026-12-14): batches are covered elsewhere, and the item leaves `TODO.md`.
44. **The escape hatch is a command, and the race checks it.** Step 8 names a user posting a batch with no operator;
    no tool made one. `hubsettle batch <hub> <uploads> <body.json>...` checks each entry's credential, proves its
    message node and the aggregate (the default plan), and prints the upload, append, close and `postMessages`
    transactions for anyone to send; `shieldedwallet send-entry` makes a payment and prints its body, handed to no
    one. The batch's calldata moved from the operator into `hubsettle::posting`, which both use. In `test-posted`,
    an account no operator knows posts Bob's payment to Carol; A, B and C rebuild its aggregate from the chain and
    find it valid, and C's settlement applies it (38 checks, none failed).
45. **Optimistic anchoring is always on, not opt-in (decision 17).** The replica takes every marker as accepted until
    a `Verdict` log says otherwise, so every run (and every wallet replaying a timeline) applies a batch's entries and
    records its end before any landing or judge decides it, junk included. A wallet may therefore anchor a spend to a
    batch end that a rejection later removes. The race checks it: before the junk batch's verdict, Bob reads 35 from
    A (the junk batch's spend of 5 applied) and makes a payment of 33 to Carol from both notes, anchored to the junk
    batch's end; the judge rejects the batch, and Bob's wallet shows the payment can no longer apply. The repost of
    the refused spend is verbatim and the first entry after the same root, so the batch end it closes is the junk
    batch's own root at the same slot: the payment applies again as made, `resubmit` hands it to A, and Carol holds
    33. Had anything else come between, the wallet would have made it again under a new anchor (`resubmit`'s stale
    branch). **For Tim:** should a wallet anchor by default only to the end of a batch with a verdict (a landing's
    batch fact or the judge's), with optimistic anchoring the opt-in the plan names? It costs a spend the time to the
    next landing after the batch that made its note.
    **Built as decision 17 says (item 47).** The replica still takes a batch as accepted until its verdict; the
    wallet anchors only to decided batch ends unless it opts in.
46. **The staged lane is gone; reveals are entries (Tim, 2026-12-14).** Tim's call on item 38: move all three
    together; Brainfuck and Coins are toy machines, theirs to shape. What was built:
    - *Shielded.* A reveal is a posted entry of kind 2 (`REVEAL`), proven by the payer's wallet with the reveal
      credential (`shielded_reveal.py`, 21,063 instructions; the spend's is 20,836). Its payload is the
      transaction's message, `c`, the escrow index and the deposit (1552 bytes). The leaf applies it and claims
      the escrow entry, or refuses it with a proven reason: out of range, closed, or a leaf that differs (its
      preimage, the differing cell and an inverse; `as_escrow_absent`). Spends and reveals share one tag list.
    - *Brainfuck and Coins.* Their private lanes are gone: a commitment through the vault waits for its cancel.
      Brainfuck's segments, `private.py` and the poster-proven leaf are deleted; Coins' hollow reveal too. A
      Brainfuck program handed to an operator whole (`submit`) becomes an entry under the operator's credential.
    - *The hub.* `stage`, `stageUnder`, `staged`, `stagedAt`, the deadline, `LateFact`, `EmptyQueue`, `BadEntry`,
      the `Staged` event and the `batched` flag are deleted; every step is a queue walk; skip reasons 3 to 5 are
      retired. The plan's list says "skip reasons 2 to 5"; reason 2 keeps its number for the refusal a walk still
      needs: a step whose run is not the queue's own (a position out of range, or another inbox word). Old reason 2
      also covered a step naming no staged run, which is gone with staging. The join loses the claim lift (node kind 3), its programs and `prove_claim_leaf`.
    - *The operator.* No pool of whole messages, no seal (`SEAL_MS`, `--seal-ms`), no `/api/submit`; gossip
      carries announcements and proofs, never messages; one span per machine per settlement.
    - *The session.* `fourth`, `fourth3` and `midrun` (staged runs, the deadline) are gone; the session is first,
      second, third, forged, otherhub and holding, proven again and landed on a chain.
47. **Optimistic anchoring is opt-in (decision 17, closing item 45).** The replica's timeline marks each marker
    `decided` once the hub has recorded its batch's verdict (a landing's batch fact, or the judge's). A wallet
    anchors a spend or a reveal to the newest batch end that holds its notes and is decided; with the opt-in it
    anchors to the newest batch end at once. The opt-in is `SHIELDED_OPTIMISTIC=1` for the command-line wallet,
    `optimistic: true` in the prover module's calls, which Ark forwards, and a checkbox on the page, off by default.
    The chain checks spend before any landing, so they opt in; `test-posted` checks that the default refuses the
    payment it then makes opted in. The cost is the plan's: without the opt-in, a new note waits for the next
    landing after its batch.
48. **`test-gossip`'s span fold moves to the operator that comes late.** With every side's work posted on the
    chain, every operator proves it as it reads it, so A no longer takes E's span: F, started after both sides'
    work, takes a peer's span of each machine's run. The `SPOIL_SPAN` variant, which aimed a spoiled span at A, is
    gone; a spoiled proof from a peer is still refused in the `late` phase.
49. **No expiry, no epochs, no priming (Tim, 2026-12-15).** Tim removed expiry and timing entirely, after comparing
    Zcash (`nExpiryHeight`, ZIP 203) and Ethereum (nonces, no protocol expiry). Built:
    - The credential's outputs lose the expiry word: `n` at 128, the tags from 160, `OUTPUT_HEAD` 160 in Rust and
      Solidity. The marker is `H(batchId | e_m | "hub/bat")`, 80 bytes; `Hub.Marker` drops its time field. The
      standard's ledger loses its two epoch cells (`AS_CELLS` 20; the posted word is `H(tags | s | e_m | e |
      verdict | "pcs/post")`), so `MachineVault.POSTED_EMPTY` and every genesis configuration change. `Rules` keeps
      `repeatable` alone; the refusals `Expired` and `Beyond` and the harness's two classes are gone.
    - Coins and Brainfuck lose their window: an entry applies on a fresh or idle machine's first batch. Brainfuck
      replays now never end, which Tim accepts for a toy machine with no tags.
    - **Shielded's anchors (the call for Tim).** Removing expiry did not remove Shielded's need for a batch end: a
      spend anchors to a recorded root, and before this the history recorded batch ends alone, so a fresh machine,
      or a deposit made since the last batch end, had nothing to anchor to until a batch (a primer's, if no one
      else's) ended. The simplest rule that removes priming: the history records the empty tree's root at genesis
      (`shielded::Ledger::default`), and the root after each deposit, beside each accepted batch end; a history
      leaf is `H(root | "shld/his")`. A deposited note is spendable at once. This replaces the plan's canonical
      anchor rule ("never a later vault post's root"), whose stated purpose was a canonical expiry; with no expiry,
      a wallet still anchors to the newest root, so spends still look alike. The wallet's snapshot of a deposit's
      root counts as decided only if every batch before it is (decision 17). Cost: a deposit's leaf climbs the
      history twice more, as a batch end's does.
    - Gone: the operator's `prime` frame and `/api/prime`, each machine's `window` in its state, the `timely` field
      of the `entry` frame, `shieldedwallet prime` and `primer-entry`, the wasm `shielded.prime`, Ark's
      `pcs_shieldedPrime`, and the page's Prime button, window list and the Coins form's expiry. `hubsettle entry`
      takes no expiry argument.
    - The end-to-end scripts post no priming batches: `operator_check`, `posted_check`, `shielded_check` lose them;
      `gossip_check` keeps its two batches per machine, the first now a real program.
50. **A deposit is two notes; the wallet keeps notes ready (Tim, 2026-12-15).** A shielded payment spends whole
    notes and makes change that is spendable only once its batch is in, so one note is one payment at a time: a
    second payment waits for the first's change. Tim wants payments that do not contend to go together, and chose
    (over chained anchors, which link a spend to the one before it) notes the wallet keeps several of. Built:
    - **The standard (the call for Tim).** Every deposit makes two notes in its slot pair, which before held one
      note and an empty slot: worth `v - floor(v/2)` and `floor(v/2)` (`shielded::deposit_values`), of the
      deposit's one inner commitment, the first with the deposit's `rho` as before and the second with
      `H(domain | accumulator | 1 | "shld/dep")` (`deposit_rhos`), so each has its own tag. The deposit's bytes,
      the vault's calldata and a wallet's deposit numbering are unchanged; the tree is still appended in pairs. In
      the leaf guest the halving is a shift of the value's bits and the larger half adds the low bit back
      (`sh_deposit`, `sh_cell`), checked against the reference for 1, 7, 1,000,000,007 and 2^128 - 1 wei. Two
      notes, not four: four would take two pairs of slots and two climbs of the tree; two keep the tree's shape and
      a split makes more. Changes every shielded configuration after a deposit; the session's fixtures are proven
      again.
    - **The wallet's policy.** A payment spends the smallest note that covers it, or the pair that covers it least
      over, so it ties up one note where one will do and leaves the larger for larger payments (`gather`). A split
      (`Wallet::split`, `shieldedwallet split`, the module's `shielded.split`, Ark's `pcs_shieldedSplit`) pays the
      largest ready note to the wallet itself as two halves; on the chain it is a payment like any other. It is
      approved in Ark as every spend is, so the page's "Keep 4 notes ready" (split while fewer than four are ready
      and another stays ready meanwhile) is opt-in: each split is a prompt.
    - **The balance.** Beside what is spendable: what is ready now and in how many notes (as many payments can go
      at once), the most one payment moves (the two largest ready), what the wallet's transactions not yet in the
      run are spending, and what they give back (`incoming`: change, or a split's notes), which a pending record
      now keeps.
    - `shielded_check` pays Bob 90 where it paid 110 (no two of his notes cover 110 now), and adds Alice depositing
      1000 and paying Bob 100 and Dave 200, both handed over before one batch carries them, and a split.
51. **A batch in two transactions, on one approval, under one limit (Tim, 2026-12-15).** Posting five entries took
    nine transactions: the proof's two parts, one per entry, the close and the post. Tim ruled out blobs: they are
    not post-quantum secure, so a batch's bytes stay calldata. And one limit, tunable, as near 128 KB as can be.
    Built:
    - **One limit: `TX_BYTES`, 131,072 bytes**, the most a transaction takes whole in the public pool (a node's
      `txMaxSize`). The operator's `--tx-bytes` (`TX_BYTES` in `.env.example`, the Makefile, the image's
      entrypoint), `TX_BYTES` for `hubsettle batch`, and each chain's `txBytes` in Ark (`lib/chains.ts`). Everything
      else derives from it: a proof part is as many whole 4,096-byte blocks (`Uploads.BLOCK`) as fit one transaction
      beside its call and its sender's wrapping (`posting::part_bytes`: 29 blocks, 118,784 bytes); the entries go
      in as few `appendEntries` calls as fit. The room left beside a part, `SENDER_BYTES` (8 KiB), is a
      post-quantum smart account's wrapping, as Ark measures it: `executeSigned`, its 5,646-byte leanSPHINCS
      signature, its funding call, and room for the first send's path.
    - `Uploads.appendEntries(nonce, (machine, kind, pid, outputs, payload)[])`: `appendEntry`'s checks and `Entry`
      log for each entry, in one call (`PostedMessages.t.sol`: the same batch either way). Readers
      (`replica::appended_entry`, the operator's and the page's) find an entry by its word in either call, sent
      straight or through a smart account.
    - **Post on one approval, as Settle:** the page sends a batch's calls under EIP-5792 with `atomicRequired:
      false` and Ark's `ark.pack` capability; Ark, which alone knows how it wraps and signs a transaction, packs
      them in order into as few transactions as fit its chain's `txBytes` (`lib/pack.ts`, measured as the vault
      sends them), asks once, and sends each in turn. Five entries: two transactions. A wallet without `ark.pack`
      sends each call in its own transaction on one approval; one without EIP-5792, one by one.

52. **The wallet drawer, and Ark's accounts (Tim, 2026-12-15; built on branch `drawer` while he was away).** Tim asked
    for the embedded wallets to be Ark's own interface, in a drawer at the page's right edge that the top-right
    button opens and shuts and its edge resizes, and for Ark to hold several accounts. The calls made, for review:
    - **Accounts in Ark.** Each account is a vault of its own, under its own password. Ark's `storage.ts` keeps every
      key under the account in use (`acct:<id>:<key>`), but four every account shares: the list (`accounts`), the
      one in use (`current`), the chain and its nodes (`settings`) and the sites connected (`permissions`). The first
      account, `main`, keeps Ark's unprefixed keys: a vault made before is the first account, untouched (Ark's e2e
      checks the keys). Each account locks on its own idle alarm (`ark-lock:<id>`). A connected site sees the account
      in use, and is told on a switch (`accountsChanged`, to connected sites only). A switch is refused while the
      account in use sends in sequence or a request waits for an answer: sends and approvals are its, never another's.
      Adding an account makes one with no vault and switches to it: Ark shows it the onboarding, create or import.
      Removing forgets its keystore, history, relay records and shielded notes in this browser; the last account
      stays.
    - **One interface.** The popup's views are `lib/app.ts`'s `mount(host)`, which the popup, the side panel and the
      page mount; the extension's handler is `background/handler.ts`; `lib/ask.ts` takes a host's transport; the
      locked view and the approval ask the handler for the sealed keystore (`ark:sealed`) where they read storage.
      The top bar has the account in use beside Ark's name, which opens the accounts (use, rename, remove, add).
    - **The drawer.** The page runs Ark's handler, provider and views itself; the views sit in a shadow root, Ark's
      stylesheet rewritten for it (`:root` the drawer, `body` its inside), so neither restyles the other. The page's
      theme and Ark's are one (the same key and attribute): Ark's button switches both. Open, the page is padded by
      the drawer's width and scrolls beside it; the width and whether it is open are kept. Under 720 pixels wide it
      covers the page. Every request to the holder opens the drawer and is shown in it (`provider.presentWith`), as
      the side panel shows one; the page's own confirm dialog and its copy of Ark's provider are gone, so an embedded
      wallet now packs a batch (`ark.pack`) and creates its vault as Ark does. The page is a connected site of its own
      Ark from the start: the wallet lives in it.
    - **Which wallet sends.** The page sends from the account in use in its own Ark, unless the Ark extension is
      chosen, in a strip at the drawer's top that shows only when the extension is in the browser.
    - **The page's old embedded wallets** move, once, to be Ark's accounts under their ids, the one chosen last in
      use; the settings and sites are kept once.
    - **Found and fixed on the way.** A packed batch from a vault not yet on the chain stalled: the EntryPoint's first
      send, which creates the vault and is priced by its bytes, cannot carry a proof's part, and the batch waited on a
      funding step forever. Ark now creates such a vault first, by a transaction of its own calling its relay head with
      nothing, and says so in the request. The operator refused an upload appended from inside a contract (as a
      smart account's batch always is); it now finds each `append` in its transaction by the id its nonce and the
      log's sender make. The machine cards read a batch's marker as rejected; the Shielded card showed `NaN` for a
      field the machine never had (now the wei it holds).
    - Checked: Ark's e2e suite (Chrome and Firefox) and a new test of two accounts in the extension; the page driven
      in Chromium through making a vault in the drawer, a Post approved there from a vault not yet on the chain
      (three transactions: the creation, the proof's two parts with the entries), a Settle of 18 transactions
      approved there and landed, a second account and back, a resize and the button.

53. **The wallet holds the hub's node and operators (Tim, 2026-12-15).** Tim's rules: the page never sends a request
    off the page that the user has not chosen; a first visitor with no wallet chooses while setting one up (in the
    page, or by connecting the Ark extension); operator choice lives in Ark, a tool for the alt-mempool outside the
    protocol; operators never post or settle by themselves; nothing is hidden from the user. Built:
    - Ark keeps operators per hub (`settings.operators`, by `<chain>:<hub>`) beside its node per chain. A connected page
      asks `pcs_operators` (`{ decided, operators }`), and if none were decided, `pcs_connectHub`: a request in Ark
      (kind `hub`) offering the node the page suggests (only while Ark has none for the chain) and every operator it
      suggests (its own `ws` and any `operators` in its config.json), none ticked, with a field for another. The page
      is told what was ticked; it is never told the node's URL. Declined, nothing changes. Ark's settings list each
      hub's operators, to remove one or forget the hub (its page then asks again).
    - The page keeps no node and no operator, and the gear and its two setup screens are gone. Before a wallet gives it
      a node, the page asks nothing of any node or operator (checked in Chromium: no request to either until the
      holder chooses) and says how to connect; with the page's own Ark it reads through the node chosen in Ark, with
      the extension through the extension. It talks to every operator ticked, in turn.
    - The drawer's header is one account picker: the page's Ark accounts (add, rename or remove), and the Ark
      extension's account, which shows a card in place of Ark's views. Ark's account chip is off in the drawer.
    - Checked: Ark's e2e (12, Chrome and Firefox, a new test of the hub request), and Ark's pcs page test, which now
      connects the extension through the drawer and ticks the hub's operator.

54. **Every visit starts at the choice; one password for Ark (Tim, 2026-12-15).** Tim's corrections to item 53:
    - Every visit starts at "Choose how to connect", with its explanation, even with a wallet set up: the page reads
      nothing and asks the wallet nothing until the reader presses it, or acts in the wallet (picks an account,
      unlocks, makes or imports a vault). The drawer starts shut. The page's own Ark is given no node until then
      (its choice is kept by chain and given back), so it reads no balance on load (checked: a reload asks nothing of
      the node or the operator until the reader connects; then no request to answer, the choice being made).
    - The drawer shows none of Ark's top bar (its name, the theme, which is the page's); its lock is in the drawer's
      header beside the account picker, and locks every account.
    - Suggestions are copied, not filled in: the hub request's node box starts empty, its operators are a list of
      boxes the holder adds and removes, and what the page suggests is listed beside each with a Copy button. Ark's
      settings add an operator to a hub's the same way.
    - **One password for Ark.** Every account's keystore is sealed under the key Ark's one password derives (one
      Argon2id header, `keyring`, kept once; the key in session storage while unlocked). The first vault's password
      is Ark's; a vault made later is sealed under it with no password asked (`ark:vault-new`), and a backup imported
      is opened with its own password and sealed again under Ark's. Unlocking derives the key once and opens every
      account; locking (one idle alarm) locks them all. An account sealed under a password of its own, from before,
      stays locked until it is opened once with that password, which seals it again under Ark's (`ark:account-adopt`);
      the accounts list says which. Checked in Ark's e2e (two accounts, one lock and one unlock for both) and in the
      page (a second account with no password, locked and unlocked once).
55. **Locked, Ark offers only its password; the page's button opens Ark (Tim, 2026-12-15).**
    - Ark locked (it has a vault and its password's key is not held: `State.locked`) shows its password and nothing
      else: no accounts, no account chip, no address, no import or new account. Its pages are told nothing of its
      accounts while locked: the background keeps the whole state for its own work, and what it answers its views
      (in the extension and in a page) is cut to the stage, the settings and the error (`handler.ts`, `veiled`).
    - A page's request while Ark is locked shows, in its window or in the drawer, the password and a Decline: not
      the request, not the vault. Unlocked, the request is shown as before. Decline stays, so a request never waits
      with no way to refuse it.
    - The drawer's picker, while the page's Ark is locked, names no account: "Ark, locked", and its menu offers no
      new account and no renaming (the Ark extension, the page's own choice, stays).
    - The alarm "No operator is chosen for this hub" has "Open Ark" for Ark: the drawer for the page's own, and for
      the extension a new request, `ark_open`, which opens Ark's own window for a connected page (one at a time;
      refused to a page not connected; at once where Ark's side panel shows in the page's window) and answers when
      the holder closes it; the page then asks again. A request the holder declined is asked again instead, which
      opens the wallet to answer it. Other wallets keep "Choose in the wallet".
    - Checked: Ark's e2e (the suite 12 passed, 2 skipped as before, with the accounts test now checking that locked
      shows and tells no account; then the accounts file with a new test, which opens Ark from a page, locked, and
      answers a locked request's window: 2 passed), the pcs page test
      against the preview (2 passed), and headless on the preview (the declined alarm's "Open Ark" opens the drawer
      at the hub request; locked, the drawer shows neither address nor name, and its only button is Unlock).
56. **Reads as fast as the node answers (2026-12-15).** Tim: after connecting, the page stayed blank a long while.
    The page spaced its reads to a fixed rate (4 a second through a wallet, 10 to the page's own Ark's node), and a
    first view takes some 40 reads: about 9 s on a local node whose answers take 5 ms. Reads now go one at a time as
    fast as they are answered; a node that says to slow down sets a rate (10 a second, halved each time it says so
    again), and a suggestion that names a rate keeps it. Pressing "Choose how to connect" reads at once, not at the
    next one-second tick. Measured with the Ark extension on the preview: hub content 9 s after connecting before,
    0.5 s after.
57. **A reload reconnects; the prompt is for a first visit (Tim, 2026-12-15).** Item 54's "every visit starts at the
    choice" misread Tim: the prompt is for a reader who has given no wallet. The page now keeps, in this browser, that
    the reader connected (`session.connected`, in localStorage), and a reload connects to the wallet chosen then with
    no prompt; "Disconnect this page", in the drawer's picker, forgets it and brings the prompt back. Before the first
    connection nothing is asked of any node or operator, as before.
    - Connected, but the wallet gives the page nothing to read through (the extension locked; the page's Ark with no
      node for the chain), the page says so, "Waiting on the wallet", with "Open Ark".
    - Ark locked now shows connected pages no account: `eth_accounts` answers none, and lock and unlock are told as
      `accountsChanged` (`vault.events.lockChanged`). A connected page's `eth_requestAccounts` while locked asks the
      holder only to unlock (approval kind `unlock`, answered by unlocking). Before, a locked Ark gave the page its
      account and then refused its reads, which the page took for "another chain under the number 1337": the error
      Tim saw.
    - Checked: Ark's e2e (13 passed, the 3 pcs page tests skipped without the preview), the pcs page tests against
      the preview (3 passed; the new one reloads to the hub with no prompt, reloads locked to "Waiting on the
      wallet", unlocks through "Open Ark", and disconnects to the prompt), and headless with the page's own Ark (a
      reload shows the hub in 1.4 s with no prompt and the drawer shut; locked, it still reads through its node;
      disconnected, the prompt, and nothing asked).
58. **One state for not connected (Tim, 2026-12-15).** Tim disabled the extension and met "Waiting on the wallet":
    a state that waits on a wallet that may never return. It is gone. The page is connected and reading, or it shows
    the one choice a first visit shows, "Choose how to connect", whatever the cause: the wallet chosen last is gone,
    locked, or gives no node. The choice remembered is a preference only: when its wallet answers on a later visit,
    the page connects to it with no prompt; only Disconnect forgets it. While the wallet chosen last has yet to
    answer (at most 1.5 s for the extension; the page's own Ark until its state is read) the view is empty, not the
    choice, so a reload that will connect does not flash it.
    - Checked: the pcs page tests against the preview (3 passed; locked, the reload shows the choice, and choosing the
      extension asks only for Ark's password), headless with the extension absent but remembered (the choice after
      2 s, nothing asked of any node or operator), and with the page's own Ark (a reload to the hub in 1.5 s with no
      flash of the choice; disconnected, the choice and nothing asked).
59. **Two buttons; nothing asked on a reload (Tim, 2026-12-15).**
    - The "Connect to this hub" box, its heading and its text, is gone: not connected, the page shows two buttons,
      "Use Embedded Signer" (the page's own Ark: the drawer opens on it, and it is asked for the hub's node and
      operators) and "Use Injected Signer" (the browser's extension: asked for its account, which opens it; disabled
      where there is none). The top right button says "Connect" until an account is in use.
    - A reload opened the drawer when the hub's node and operators had not been chosen (a request declined): the page
      asked again on every load, and a request to the page's own Ark opens the drawer. The page now asks the wallet
      nothing of its own accord until the reader acts on the visit (`session.acted`: a button, a choice in the
      drawer's picker, or an act in Ark).
    - Ark locked showed a request's Decline below its password: gone. Locked, Ark shows its password and nothing else;
      the request, with Approve and Decline, once it is unlocked (closing Ark's window still declines).
    - The page's own Ark reads only through the node chosen in it: unlocked with none, the page counted itself
      connected through the wallet and showed nothing. It now shows the two buttons.
    - Checked: Ark's pcs page tests against the preview (3 passed, through "Use Injected Signer") and its accounts
      tests (2 passed); headless with the page's own Ark: after a declined request, reloads, unlocked and locked, show
      the two buttons with the drawer shut; "Use Embedded Signer" opens it; with a node chosen, reloads show the hub
      with the drawer shut; with no extension, "Use Injected Signer" is disabled.
60. **The embedded signer is not Ark, and has no picker (Tim, 2026-12-15).**
    - The drawer's account picker is gone, and with it "In this page", "Ark locked" and "Disconnect this page". Its
      bar names the signer, "Embedded Signer" or "Injected Signer", with the account in use and its balance while
      unlocked; for the embedded signer, "Accounts" (Ark's own accounts view: add, switch, rename, remove) and the
      lock while unlocked. Locked, the bar is the name and the close.
    - The embedded signer cannot disconnect; the injected signer's Disconnect is in its card in the drawer. With
      the picker gone, the drawer offers no way to move from one signer to the other: the two buttons do, while the
      page is not connected.
    - Ark calls itself by a name the host sets (`lib/name.ts`, `signer.name`, "Ark" in the extension): its views,
      its requests and its errors. The page sets "Embedded Signer", so the drawer never says Ark (checked headless on
      a new vault, the hub request, unlocked, a second account and locked). The extension still says Ark. The alarm's
      button says "Open the Embedded Signer" or "Open the Injected Signer".
    - Checked: Ark's e2e (13 passed, 3 skipped as before), its unit tests (15), its pcs page tests against the
      preview (3 passed), the page's tests (42 of 43, as before).
61. **The welcome box, the verse and the drawer's width (Tim, 2026-12-15).**
    - The new vault box has no eyebrow; its text reads "Create and manage an embedded post-quantum smart contract
      account signing with keys stored in the browser."; its fields are "Password" (the twelve-character floor is
      its placeholder and its error) and "Repeat". "Create Account" and, under it, "Import Backup" are full-width
      buttons in the one box; the separate "A vault you have" box is gone. Adding an account while unlocked has
      the same two buttons.
    - The verse has no citation: italic, centred, under a rule that runs across the view.
    - The drawer's top rule is the weight of its left edge and meets it. The drawer is never narrower than 360px,
      Chrome's floor for the side panel, by dragging or by a narrow window.
    - Checked: Ark's e2e (13 passed, 3 skipped as before), its pcs page tests against the preview (3 passed), the
      page's tests (42 of 43, as before); the drawer seen headless at its narrowest.
62. **No drawer bar; the drawer meets the window's edge (Tim, 2026-12-16).**
    - The drawer's top bar (the signer's name, its account, Accounts, the lock, the close) is gone: the drawer opens
      straight onto Ark's views, and the top right button shuts it. Item 61's heavier top rule goes with it. With it
      went the embedded signer's only Lock and only way to its accounts view in the page; to be placed again as the
      embedded signer's UI is worked on.
    - The drawer and its rules stopped 8px short of the window's right edge: the window kept a gutter for its
      scrollbar, and a fixed drawer sits inside it. The body is now the page's scroller (`html` does not scroll),
      with its gutter and scrollbar beside the drawer; the body is focused on load, so the keys scroll it as they did
      the window, and the page's two `scrollTo` calls scroll the body.
    - Checked: headless, the drawer's right edge is the window's (1400 of 1400), wheel and PageDown scroll the page
      before any click; Ark's pcs page tests against the preview (3 passed); the page's tests (42 of 43, as before).
63. **The import view, as plain as the welcome (Tim, 2026-12-16).**
    - No heading and no text box: an "Import File" button opens the file picker and then names the file chosen; a
      "Password" field; a full-width "Import". Labels, fields and buttons are the welcome's sizes (12px labels, 13px
      fields, 14px buttons). The chosen file is kept when the view is drawn again, as after a wrong password; Import
      with no file chosen says so.
    - The keystore's errors name the backup by the signer's name ("this is not an Embedded Signer backup" in the
      page, "an Ark backup" in the extension), renamed where the TypeScript passes on the core's message.
    - Checked: headless, the view's text is "← Back, Import File, Password, Import", a wrong file keeps its name on
      the button and shows the error; Ark's e2e (13 passed, 3 skipped as before), its unit tests (15), its pcs page
      tests against the preview (3 passed).
64. **Every screen as plain as the welcome; the page's signer has no name (Tim, 2026-12-16).**
    - No screen has a heading. What a heading told is kept in the screen: the chain is a fact on the home and the
      history, the account a fact on Remove, the request's title the first line of an approval, the node's chain in
      its text, and the settings' parts say what they are in their first sentence.
    - Every form's and every screen's own actions are full-width buttons, one under another, named in title case
      (Send, Receive, History, Settings, Review, Sign and Send, Copy Address, Save, Use, Export Backup, Rotate Key,
      Add Account, Add Operator, Unlock, Use These, Decline). Rows in a list keep their links (an account's Use,
      Rename and Remove; a page's Disconnect; an operator's Remove and Add).
    - One size of text: labels 12px, fields 13px, all else 14px (the old 12px notes, the 15px address and the 16px
      origin are 14px). Every password field is labelled "Password".
    - A section's padding is 16px on every side, and nothing inside adds a margin at its top or bottom: the welcome's
      text no longer sits lower than the box's sides.
    - In the page the signer has no name (`signer.name` empty): its sentences say "the wallet" ("Locked. The password
      opens every account."); the extension still says Ark (`it()` and `its()` in `lib/name.ts`).
    - Checked: headless, nine screens of the drawer seen (welcome, import, the hub request, home, receive, history,
      send, settings), none says Ark or Embedded Signer; Ark's e2e (13 passed, 3 skipped as before), its unit tests
      (15), its pcs page tests against the preview (3 passed); the page's tests (42 of 43, as before).
65. **A page's request: the page first, the answer in its box; an RPC URL may be a WebSocket (Tim, 2026-12-16).**
    - Every request a page makes shows the page's URL first, then what it asks, then Approve and Decline, all in the
      one outlined box, as a transaction is signed.
    - The hub's request is only the page, "This page requires you provide your Ethereum RPC URL and Operator URL.",
      and the boxes: "Ethereum RPC URL" ("Provide an Ethereum node that you run and trust. Your security and privacy
      depend on it.") and "Operator URLs" ("Operators form an offchain mempool of provers and relayers. Provide one
      you run and trust. Your privacy depends on it."), each with what the page suggests. No chain, vault or hub
      address. The operators' boxes are numbered at their left edge, one to start, each with a delete icon, and
      "Add Another Operator" adds one.
    - An Ethereum RPC URL may be wss:// or ws:// as well as https:// or http://, in Ark (its settings and a hub's
      request) and in the page's reads through the embedded signer: `lib/socket-rpc.ts`, one socket per URL, a
      request or a batch under ids of the socket's own. The preview's reth serves JSON-RPC over a WebSocket
      (`HUB_CHAIN_WS_PORT`, 18574 for `make ark-up`); its container was made again on the same volume.
    - The drawer is never narrower than 430px: a whole address on one line (353px at 14px) and the padding around it.
    - Checked: headless, with ws://127.0.0.1:18574 chosen in the hub's request the wallet reads its balance and the
      page its machines, with no HTTP request to the node; the numbers renumber after a delete; at 430px the home's
      and Receive's addresses are on one line. Ark's e2e (13 passed, 3 skipped as before; once, a Firefox backup
      test timed out and passed alone), its unit tests (15), its pcs page tests against the preview (3 passed); the
      page's tests (42 of 43, as before).
66. **The hub's request, divided (Tim, 2026-12-16).** A light rule, inside the box's padding with room either side,
    before the RPC part, before the operators' part, and before the answer (on every page's request). In each part the
    description comes first, then the label with its box. Checked: headless (the ws:// run of item 65 again, as before),
    Ark's chrome e2e for the provider, the operators and the accounts (4 passed), its pcs page tests (3 passed).
67. **Use These needs both; the RPC and operator parts are the same everywhere (Tim, 2026-12-16).**
    - A hub's request keeps Use These disabled until the Ethereum RPC URL (when the chain has no node yet) and one
      operator at least are given; it follows every keystroke, add and delete.
    - `lib/endpoints.ts` draws the Ethereum RPC URL's part and the operators' part (description, label, boxes,
      suggestions); the hub's request, the settings and the home's node box all use it. The settings show each hub's
      operators as the request does, numbered with their deletes, saved together by "Save Operators" (one at least:
      `ark:operators-set`, new); "Forget this hub" stays.
    - Fixed: after a hub's request was answered the views drew the state from before it (the node and operators are
      kept just after the answer), until the next poll. A screen opened, and an answer, read the state again.
    - Checked: headless, Use These is disabled empty, with only the RPC URL, with only an operator, and after the
      last operator is deleted, and enabled with both; the settings show the hub's node and operators at once, save
      two, and disable Save with none. Ark's e2e (13 passed, 3 skipped as before), its unit tests (15), its pcs page
      tests (3 passed); the page's tests (42 of 43, as before).

### Step 6d, part 1: Brainfuck on posted batches (done)

- `machine`: `RULES` (repeatable, 2^10-second epochs, E = 8), `KIND_MESSAGE`, `payload` and `parse`, an inbox of
  `Item`s (messages through the vault, markers, entries), `post_marker` and `post_entry`; the witness tells
  `bf_what` for each idle micro-step.
- Guest: `bf_std_step` dispatches on `bf_what`; `bf_entry` loads program and input from the payload's own cells.
- `hubsettle/tests/brainfuck_posted.rs` (5): the payload's parse; messages run from accepted batches, the same entry
  twice in a batch and again in a later one, five refused (another kind, an unparsed payload, expired, past the
  lifetime) and a rejected batch running nothing, all in leaves of three micro-steps that end inside open batches
  (10 leaves, 137,511 cycles); `bf_what` bound (8 flips); 117 cells of a marker and an entry each refused by a
  check; weights (a marker 3,933 cycles against 13,500; the longest entry 1,328,163 against 1,428,000).
- Green after the change: machine, `brainfuck_standard.rs`, `private_brainfuck.rs`, hub `batches.rs`, coinsapp
  `leaf.rs`, shieldedapp `spend.rs`.

### Step 6d, operator, and 6e (done)

- 6d: the operator pools entries with their credentials' proofs (WS `entry`), proves each message node, posts a
  batch (`post-entries`: the aggregate, the upload, `appendEntry` per entry, `close`, `postMessages`), lands a batch
  node for every marker a run crosses, and rebuilds other posters' aggregates from the chain. `hubsettle entry`
  makes Brainfuck and coins entries. `test-operator` 52 of 52.
- 6e: the routed lane is retired (items 29 to 32). forge 103, `test-operator` 52, `test-facts` 28, replica 8,
  operator 6.
- **6e's named check ran on two of the three machines.** The shielded machine's end to end waits for the wallet
  (step 8); its operator path on batches has compiled and never run (item 25).

## Step 7: verdicts (design, 2026-12-14, written before any result)

**Agreement.** For every corpus case the three verifiers (native Rust `NodeProof::verify`; the batch node's guest,
executed on the case's bytes; the Solidity session over the uploaded bytes) must reach the same verdict:
**accept**, **reject**, or **no verdict reachable** for all three. A panic, an empty revert, an out-of-gas revert at
the caps, or a retry that never ends counts as a disagreement. The guest leg runs the batch node's witness and the
VM's `execute` on the bad bytes directly, never behind a native check, so it is not Rust compared with Rust.

**Gate.** The run stops, with everything committed and written up, if a disagreement survives a fix of new code, or
if a unit exceeds the gas cap (16,777,216, with the transaction's overhead) at the frozen shape caps. No case is
dropped and no cap moved to pass.

**Order of work, gate first.**

1. A narrow fixture writer (`hubsettle`) for real aggregates at the current join: 1, 16 and 17 entries, with header
   cells, message words and batch ids. Not the session.
2. S1c on today's stages: port the scan tests from `spike-s1` (`SpikeS1.t.sol`), and measure what S1 estimated:
   T_RING and W_CLIMB at the caps, BUS_TAIL at the hub's own log bytecode, and the per-transaction overhead (state
   calldata, block list, window checks).
3. The corpus's Rust and guest legs: deletions and insertions at the cursors' meeting point and at the streams'
   bounds, deep truncations (half, 128 bytes and below, zero), header values at and past each cap, a case per
   content selector, fabricated well-formed fronts at the caps. Rust must return `Err` and never panic.
4. Only then: `T.sol`'s `left` rule (`ProofExhausted` against `SliceShort`, `ProofNotConsumed` at DONE); session 1
   bound to the upload (seal `(stateHash, fpos, bpos)`, block-authenticated windows, the allowlist, try and catch);
   session 2 (keyed by batch, opener and opening fingerprint; only its final comparison records); the hub records
   REJECTED and ACCEPTED exclusively, replacing step 5's stub; S1's hardening (StageKeccak's bare `require` and
   checked subtraction, StageWhir's iterative sort). Landings keep the link-chain sessions beside the new kind; the
   mutation suites and `test-operator` run again after `T.sol` changes.
5. The corpus's Solidity leg, through real sessions at random cuts.
6. The replica and the operator read verdicts from the chain (retiring item 22); a junk batch is rejected on a local
   chain for the amplification figure; both landing figures are taken.

**Statement pinning.** Session 1's program, word and deferred claim come from the hub's record of the batch (the
header cells `postMessages` logged and hashed), never from the opener.

**Every batch reaches a verdict.** `postMessages` refuses a header whose length is not the join's point length plus
one value (in 16-byte cells), so no batch is posted that a session cannot judge; any other header value ends
REJECTED by session 2's comparison. A batch must never sit at reason 6 for good.

### Step 7.1 and 7.2: aggregate fixtures and S1c (done)

- `crates/hub/tests/aggregates.rs` (ignored; `--ignored` writes them): real aggregates of 1, 16 and 17 messages at
  the current join (iv `17cf68fc...`, log bytecode 19, root `ea466fe9...`, program rate 4), in
  `artifacts/posted/aggregates/`: the uploaded proof bytes, the node's bytes, and the hub's record (message words,
  header cells, header hash, word, fingerprint, length, public input). 139,416, 172,072 and 152,440 bytes; the
  largest proved in 61 s.
- A session's claim is the header cells as they stand: each 16-byte cell, read little-endian, is one claim word of
  `Init.committed`. So the hub can pin session 1's statement from the header it logged.
- **Session 1 of an aggregate ends at `Ph.PROGRAM`**, the program opening at the deferred claim, where the cursors
  meet (38,160, 43,808 and 38,928 bytes in). A settlement root carries that opening; an aggregate leaves it to
  session 2.
- `contracts/test/SpikeS1.t.sol` is the spike's prototype, ported unchanged (the verifier is unchanged since the
  spike's base) with S1c's tests beside it; the spike's six tests pass here as there.
- Honest units on the aggregates: BUS_TAIL 6.68M to 6.95M, K_ROW 4.68M to 4.75M, T_RING 3.66M to 4.31M, T_CLAIMS
  3.63M to 3.80M, T_GLUE up to 3.38M, W_CLIMB up to 1.09M; largest state 21,632 bytes, widest back read 32,096 bytes.
- Fabricated worst cases from the 16-message aggregate's state, at the join's log bytecode of 19: **BUS_TAIL 11.18M
  at PUSH depth 29**, the deepest admitted (10.31M at depth 26), as S1 found at log bytecode 4; **T_CLAIMS 7.50M**;
  **T_RING 4.29M** (98 admitted shapes left a fabricated state the unit refused, so T_RING's figure is a lower
  bound over the shapes it ran). W_CLIMB stays bounded by the rate: at rate 4, at most 1,327 hashes and 42,464
  sibling bytes at stack 2^30.
- **Gas, gate condition A: no unit is over the cap.** The worst unit (11.18M) plus a transaction's overhead (about
  0.35M of state calldata, under 0.9M of block and window authentication, up to 42 KB of window) comes to about
  13M, against 16,777,216. The margin is about 3.7M; the shape header (rate pinned to 4, PUSH depth at most 26)
  widens it to about 4.5M.

### Step 7.3: the corpus's native and guest legs (done)

- `crates/hub/tests/corpus.rs` (ignored; `--ignored` runs it, about 5 s): 332 cases over the aggregates of 1 and 17
  messages, each a named mutation (flip, delete, insert, truncate, append, header cell, announced scalar) so the
  Solidity leg makes the same bytes; written with both legs' outcomes to `artifacts/posted/corpus.json`.
- Cases: deletions and insertions of 1, 16 and 32 bytes at the cursors' meeting point (38,160 and 38,928, the same
  as the Solidity walk finds), a scalar before it and a hash past it; the front's first bytes and the back's last;
  appends; truncations to half, to the meeting point and one short, to 4,096, 128, 127, 64, 16, 1 and 0 bytes; the
  header's first, middle and last cells; each of the eight announced scalars at 0, 1, 31, 32, 2^30, 2^31, 2^63,
  2^64 - 1, 2^64 and 2^128 - 1; 96 flips and masks spread over the proof.
- **Agreement: every case is rejected natively and refused by the guest side; the honest aggregates are accepted by
  both** (the honest batch node proves in 0.4 s). Native never panics.
- Native verdicts reached: MerkleRootMismatch 98, GrindingNonce 61, AnnouncedTableSizes 51, AnnouncedHighLimb 34,
  ProofExhausted 24, PcsInverseRate 16, CommittedSize 12, KeccakLayer 8, GkrLayer 6, KeccakProduct 6,
  ProofNotConsumed 6, WhirTerminal 6, KeccakOpening 2, TableSumcheckTerminal 2. Not reached: BusCountZero,
  BytecodeShare, WhirFinalQuery, BytecodeValue, ProgramRoot, ProgramClaim (the last three belong to session 2's
  opening), and fabricated well-formed fronts at the caps.
- The guest leg: 68 cases run the guest's own checks (it refuses each with a failed assertion); 264 stop in the
  witness builder's walk (item 33).

### Step 7.4 to 7.6: sessions, the judge, verdicts (done)

- **Session 2** (`Init.opening`, `StageEnd.fresh`, `Hd.FRESH`): the opening runs as a root's does, in a transcript
  seeded with the node's public input; the bus's claim and the deferred one travel with their values. Native path
  from spike S0 (`hub::open_program`, `verify_program_opening`, `judge_claims`); openings of 107,696 to 108,080
  bytes, made in about 0.55 s. Session 1's state at the claim holds exactly the bus point and value the native
  opening was made at.
- **The judge** (`contracts/src/hub/Judge.sol`, made by the hub; items 34 and 35): session 1 over windows of the
  upload, block-authenticated, the statement pinned from the hub's record; session 2 over an opening pinned by its
  link chain; the hub takes verdicts from its judge alone (`record`) and refuses a header of the wrong length at
  `postMessages`, so every batch can be judged.
- **Agreement, gate condition B: no disagreement.** Native, guest (68 cases run the guest; item 33) and Solidity
  reject all 332 corpus cases; the Solidity leg rejects all 330 that can be posted (the two empty truncations make
  no upload) through session 1, at random window sizes and units a call; the honest aggregates are accepted by all
  three, on L1 through both sessions.
- **Gas, gate condition A: no unit over the cap.** Honest session 1 units at most 6.95M; session 2 units at most
  2.74M; the fabricated worst unit 11.18M (S1c), about 13M with a transaction's overhead.
- **L1 resolution:** session 1 87.0M, 115.7M and 90.5M gas on the aggregates of 1, 16 and 17 messages (four units
  a call, two-block windows, the block list authenticated in every call), session 2 44.0M (one unit a chunk):
  131M to 160M a batch, against S0's estimate of about 148M.
- **Amplification:** uploading these aggregates costs 5.6M to 6.9M gas at the calldata floor (139 to 172 KB at 40
  gas a byte), so the costliest junk (valid to its claim, false there) costs its judge 20 to 29 times its poster's
  upload; junk that fails early costs less. The plan's range was 13 to 27.
- **Verdicts on chain:** the replica follows `Verdict` logs (a rejected batch is taken again, rejected, its entries
  never read; a marker logged after its verdict takes it at once), retiring item 22; a landing makes no batch node
  for a batch already judged.
- **Hardening from S1:** StageKeccak's bare `require` deleted and its subtraction guarded by a content error;
  StageWhir sorts by a heapsort, with no recursion.
- **The landing figure:** on a local chain, the root that crosses two batches' markers on two machines, two batch
  nodes in it, lands in 18 transactions and 113.5M gas (136.5M planned), against the 112.7M a root cost on the
  contention chain; L1 resolution of one batch, 131M to 160M, is the other figure.
- forge 117 (Judge 4, SpikeS1 with S1c 11), replica 9, operator 6, `test-operator` 52 of 52 after the contract
  changes.
- **Checks after the advisor's review (gate evidence):**
  - *Valid proofs off the frozen shape.* The 1-message aggregate proven at rates 1, 2 and 3 is valid natively and in
    the batch node's guest, and outside the caps (rate pinned to 4). The plan has the hub check the caps from the
    proof's first 128 bytes when its first block arrives; that check was not built. It is now (`Caps.sol`, at an
    upload's first append, the same predicate as `hub::check_shape`): an off-cap proof is never uploaded, so no
    batch exists for any verifier to judge differently. The corpus's announced-scalar cases (123) are refused at
    upload, the rest (207) through session 1, the two empty truncations make no upload. The operator's watcher
    checks `check_node` again, as the old one did.
  - *The per-transaction bound, measured.* Session 1 at one unit a call, windows sized from a replay as a planner
    sizes them: the largest advance is 59,492 bytes and 6.79M gas as a transaction, calldata and intrinsic gas
    included. Overhead beyond a unit is at most about 1M of calldata and 0.15M of block and window checks, so the
    fabricated worst unit (11.18M) comes to about 12.3M, under 16,777,216, and every call is well under 131,072
    bytes. (Doubling both windows at once, as a careless planner would, reached 149,604 bytes: windows must be
    sized per side.)
- **Step 7's gate did not fire.**

### Step 8, part 1: the shielded wallet on entries (done)

- `shieldedwallet`: spends are posted entries with their credential's proof, handed to every operator
  (`/api/entry`); the machine is rebuilt from markers and their entries (the replica's timeline carries each
  marker's batch, entries hash, time, verdict and entries); notes are spent by tags; a spend anchors to the newest
  batch end whose tree holds its notes (the wallet keeps the tree at each batch end); a pending spend is stale once
  its batch end leaves the run or its expiry is behind the latest end; `prime` (item 40); `send-fact` is gone.
- The operator: `/api/entry` and `/api/post-entries` over HTTP, beside the WebSocket frames; an entry whose tags the
  run has spent is refused at the door; an entry a batch already carried is not posted again.
- `prover-wasm` builds against the wallet again (its selftest proves a spend's credential).
- `test-shielded-operator` 65 of 65: deposits, primers, spends from the command-line wallet and from the
  WebAssembly module posted by either operator, five settlements across batches' markers (113.3M to 113.4M gas
  each), a private payment revealed and one cancelled, an operator restart. The operator's shielded batch path has
  now run.

### Step 8, part 2: the race, and a batch rejected by the judge on a chain (done)

- `make test-posted` (`scripts/posted_check.cjs`) is back, on posted entries: three operators, A and B over gossip
  and C told of no one; Alice's wallet copied to a second computer double-spends one note, each spend posted in a
  batch by another operator, so the double spend straddles two batches; C rebuilds every aggregate from the chain
  and lands the fold, the first spend applied and the second refused; no leaf proven twice.
- **A junk batch rejected by the L1 judge with real transactions** (item 37's local chain run): a real entry over
  an aggregate of noise behind a real shape, posted for 5.98M gas; every operator refuses its aggregate; a driver
  (`scripts/judge_driver.cjs`) plans each advance by asking the deployed stage what a unit reads (`trial`, by
  `eth_call`) and runs session 1; the judge records REJECTED for 1.26M gas (this junk fails early: the costliest
  junk is the 131M to 160M of step 7); every operator takes the batch again, rejected, and C's next settlement
  crosses its marker.
- **A spend refused because its batch was rejected is reposted verbatim:** the junk batch carries a real pending
  spend of Alice's; after the rejection, A's pool still holds it (an operator prunes only entries an accepted batch
  carried) and posts it again; it applies, and C's settlement crosses both markers. 30 checks.

### Step 8, part 3: the page (built, not published)

- The page's chain reader fetches each marker's entries (`batchEntries`), as the operator and the scripts do.
- The shielded wallet hands spends over as entries (`entry` frame) and posts the operator's pool from the page's
  account (`post-entries`); the shared helpers are `site/src/lib/entries.ts`.
- Coins (item 41): keys per machine, transfers proven in the page's prover (`prover-wasm` gains `coins.entry`, over
  `coinsapp::entry_of`, which `hubsettle entry coins` uses too), handed over as entries, the pool posted by a button.
- The page's settlement check allows `stageUnder` among a landing's hub calls.
- `npm run build` succeeds (the page had not built since 6c removed `transferMessage`); `npm test` 40 of 41: the
  one failure reads a landing recorded on this machine on December 8 (`contracts/broadcast`, ignored by git), which
  calls an older hub; it is Tim's local file and is left alone. Type-check errors that remain are older than this
  step (Ark's modules in the page, `EmbeddedWallets.svelte`, `held.ts`, a line of `shielded/Wallet.svelte`).
- Ark needs no change: it hands the prover's bodies to the page as they come.

### Step 9: the end of the build

- The session's fixtures proven again as the session stands (item 43); `replica/tests/session.rs` and
  `shielded_replay` run again.
- `gossip_check` ported to Brainfuck messages (item 32). Its landing race now allows A's root to start where C's
  started: a Brainfuck leaf proves in a second or two, so A may prove before it reads C's landing. One run of the
  pass took that path under the old check, which failed it; A's log shows its root landed (one machine settled) and
  every operator followed. The rerun with the new check took the other path, so the new branch's own assertion (the
  hub ends where A's root proved) has not yet run on the fast path.
- The escape hatch (item 44); optimistic anchoring as built and checked (item 45); the browser wallet primes a machine.
- `docs/posted-standard.md` brought to what was built; `TODO.md` gains the corpus's guest leg.
- The final pass, run one at a time: workspace 183, forge 123, `test-operator` 52, `test-facts` 28,
  `test-shielded-operator` 65, `test-posted` 57 (rerun after item 45's check), `test-gossip` 87. None failed.

### Closing the plan (2026-12-14)

Items 46 to 48, checked one suite at a time after the cut and decision 17: the Rust workspace 167 in one run (11
ignored: fixture writers that prove for minutes); forge 120; the page's tests 39 of 40 (the one that reads Tim's
local landing of December 8 fails as before); `scripts/wasm_check.cjs` 16 against the new session; `test-operator`
40; `test-facts` 28; `test-shielded-operator` 64; `test-posted` 60, with decision 17's default both refusing a note
no landing has decided and paying from one a landing has, past a newer undecided batch end; `test-gossip` 55. The
counts fell where the cut took checks with it: the pool, the seal, the staged reveal, the Brainfuck and Coins
private lanes. The prover and page modules were rebuilt; the session, the aggregates, the corpus and the program
openings were proven again. The page is built, not published.

A review before closing found two gaps, both fixed. `every_cell_the_standard_tells_is_bound` had dropped its case
of no wei; it is back, the outbox path lent from the paying case and every stream padded, and a raised value is
refused by `as_take` (no exit is minted). And a wallet that had not opted in took its two largest notes even when
one was only in an undecided batch; it now spends only notes a decided batch end holds, and says which notes wait.

### Posting apart from settling (2026-12-14)

The page's "Post the operator's pool as a batch" buttons stood inside Shielded's wallet and Coins' transfer form,
and Brainfuck had none, though the pool and the batch are the operator's across machines. One Post panel now stands
beside Settle on the hub view and on every machine's view (`components/PostPool.svelte`), its count read from the
operator's state, which gains `pool`: the machine of each pooled entry no accepted batch carried yet, the same
filter `entries::post` applies (`entries::carried`). Checked: huboperator's unit tests, the page's build and tests
(39 of 40, the known local-landing case). Not run on a chain since.

### Priming is the hub's (2026-12-14)

Every machine needs a batch to have ended on it within its lifetime before a posted entry applies: Shielded's spends
anchor to a batch end, and Coins' and Brainfuck's expiries are bounded by the latest one's epoch plus the lifetime
(`docs/posted-standard.md`, "Expiry"). Only Shielded's wallet could prime, and a Coins transfer on a fresh machine was
refused without a word. Now:

- The operator's state gives each machine's `window` (its latest batch end's epoch, the last epoch an entry may
  expire in, the epoch now, the epoch's length, and `stale`, from `entries::stale`).
- `prime` (a WebSocket frame, and `POST /api/prime`) makes a primer for every stale machine under a fresh credential
  of the operator's own (Brainfuck and Coins: an entry with expiry 0; Shielded: the wallet's spend of two dummies,
  now `shieldedwallet::primer`, made with a fresh key) and answers with one batch of them alone, as `post-entries`
  does. The pool's other entries wait for the next post.
- The Post panel lists each machine's window, offers Prime when one is shut, and warns when pooled entries are for a
  shut machine. Shielded's own Prime button is gone. A Coins transfer takes the furthest expiry the window allows
  and is refused at the form while the window is shut.

Checked on a throwaway chain with all three machines: all stale; `prime` posted three primers in one batch (seven
transactions), the operator found it valid, every window opened for eight epochs, and a second `prime` answered that
no machine needs it. Page build and tests as before (39 of 40). Not checked: a settlement crossing a primer batch
(refused entries in a landing are covered by `test-posted` and the corpus).

### No expiry, no priming (2026-12-15)

Item 49. "Priming is the hub's" above is superseded: there is no window to open. The standard, the contracts, the
three machines, the operator, the wallets, the page and Ark carry no expiry and no time.

Checked, one at a time: the workspace (166 passed, none failed), forge (120), the format vectors written again, the
session's fixtures proven again and landed (`make hub-session PROVE=1`), `test-operator` (38), `test-shielded-operator`
(31), `test-posted` (all passed, through the junk batch and the escape hatch), `test-gossip` (55). The page builds,
its tests are 39 of 40 (the known local-landing case), and svelte-check shows the page's known errors and Ark's
`chrome` typings, none in what changed. The preview (pcs-ark) was made again on it.
