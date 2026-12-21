# Posted batches: a private-by-default machine standard (plan v4)

Status: awaiting Tim's adoption, not built; once adopted the build runs autonomously from step 0 (see `docs/posted-batches-handover.md`). Builds on branch `contention`. v4 folds in three review rounds (the
third with a holistic reviewer), three spikes (S0, S1, S2 on local branches `spike-s0`, `spike-s1`, `spike-s2`), and
Tim's decisions through 2026-12-14. Every item Tim has decided or confirmed is binding. Specifications written to
close round 3's findings are marked **Spec**; those that change something Tim confirmed, or that no reviewer has
seen, are listed under "Changed since v3" for his confirmation.

Out of scope, recorded in `TODO.md`: in-guest rejection; a no-credential option; network and wallet-timing privacy;
freeze fallbacks (frozen-mode exit, auto-refusal); junk mitigations (bond, machine cap); a scheme byte; replicas
that run L1's own judges. No migration: every deployment, mainnet included, is a prototype whose state is discarded.

## Goal

Proofs race only on genuine conflicts. Nobody reproves because of ordering. Order is fixed on L1 cheaply and early;
STARK landings settle later. Every machine gets this from the standard, and privacy is the default. No freeze is
reachable by construction, with two residuals outside our control: an L1 gas repricing that pushes a verification
unit past the per-transaction cap (we keep a margin), and calldata expiring under EIP-4444 before a batch is
resolved (replicas and operators archive uploads).

## The model

Order comes only from L1, by two routes into a machine's queue:

- **Vault post:** one message through the machine's vault; the only way to bring wei (deposits, private-lane
  commitments with escrow, cancels).
- **Batch post:** through the hub, by anyone: messages for any number of machines and one aggregated validity proof
  covering all of them, both uploaded in parts.

Every machine is total: each entry applies or is provably refused. Once a batch is posted, every replica judges its
aggregate with the native verifier and computes the same state. Landings later fold a posted prefix of each
machine's queue; L1 and the vault trust only landings; payouts happen only at landings. Any batch can also be
resolved on L1 by the Solidity verifier. Liveness is patronage: anyone may land, and a user who wants out lands for
themselves and settles everyone else's backlog.

## Decided by Tim

1. Post first, prove later; order only from L1.
2. Calldata only, no blobs.
3. One aggregated validity proof per batch, uploaded to L1.
4. The Solidity verifier records REJECTED, and ACCEPTED as a fallback.
5. Node-form proofs; L1 checks them in two sessions (session 1 to the deferred claim, session 2 the program opening).
6. Byte binding: a landing proves its batch node verified exactly the uploaded bytes.
7. The upload fixes the bytes, never the cut.
8. Chunked uploads; entry data also arrives in parts; `postBatch` on the hub, across machines, open to anyone.
9. Anything carrying wei goes through the vault; creators control machines through the programs they fix at creation.
10. The old lane is retired once the new path carries every machine.
11. One zero-knowledge credential on every message; private is the only path.
12. Unique nonces; spent tags in the standard ledger part; one mode per machine.
13. Totality.
14. The private lane stays; wallets use it when it buys something; it hides contents, not the sender.
15. Shielded's opened transaction requires a zero-value second input, enforced in the guest.
16. Shielded ciphertexts on chain.
17. Cadence is an operator setting; optimistic anchoring is opt-in.
18. Escape hatch: a self-posted batch from an unlinked account; censorship-resistant, not private.
19. Brainfuck carries the credential and ignores it; Coins drops leanSPHINCS, discloses keys, keeps public state.
20. No fees, deposits or prover pay.
21. Junk amplification accepted for now.
22. Operators trusted with network metadata.
23. Freezes must be impossible by construction; no fallback is built.
24. Replicas use the native Rust verifier and its wasm build.
25. The build follows the sequence below; Tim will run it autonomously to completion once v4 is adopted.

Confirmed proposals: P1 tags, P2 indexed spent-tag tree, P3 expiry, P4 cuts at batch boundaries, P5 landing
convention, P6 data availability per machine, P7 block fingerprint with no declared front length, P8 session 2 in
its own transcript, P9 shape caps, P10 upload ownership. Round 3 sharpens P1, P3, P5, P9 below.

## Changed since v3 (all confirmed by Tim)

- **Verdict chain in the inbox word** (`inbox = H(acc, vacc)`), so the step statement and join bytecode shape stay.
- **A per-step cap on batches crossed,** with a missing verdict skipping the step instead of reverting it.
- **A separate uploads contract,** keeping the Hub under EIP-170.
- **Repeatable machines must tolerate replay.**
- **Message kinds and program ids are public;** each machine fixes one program per kind at creation, forever.
- **Restricted sets dropped from the standard;** fixed memberships live inside a machine's own program.
- **Statement pinning, narrowly reviewed:** a canonical 16-ary list tree and a domain-separated message word.

Sharpened confirmed proposals:

- **P1:** on shielded, the tag's `x` is the note's `rho`, a private witness (was "a random nonce or a scope").
- **P3:** expiry is the anchor epoch plus a constant per machine, enforced by the guest (was chosen by the wallet).
- **P5:** landing targets are per machine and any subset of machines may land.
- **P9:** the caps are the intersection of the Solidity bounds and the guest's own limits, and the shape is read
  from the proof's own first bytes, never declared.

## Upload

An upload belongs to its uploader (`id = H(sender, nonce)`) and has two streams, appended in parts:

- **Proof stream:** the node-form proof, in whole 4,096-byte blocks (the last may be short; nothing appends after a
  short block). The hub keeps `c`, a keccak chain over block hashes, and `L`, the byte length. The fingerprint is
  `U = H(UPLOAD, c, L)`; it covers proof bytes only.
- **Entry stream:** the batch's entries, each with its machine. The hub hashes each entry's full bytes into a
  running hash per machine (`entriesHash_m`) and a running aggregate word (see Statement), and counts entries. The
  bytes are in calldata; the hub stores only hashes.

**Header** (Spec): the aggregate's deferred claim, hashed separately as `H(header)`. The shape is never declared: the
hub reads it from the proof's own first 128 bytes when the first block arrives and checks the caps there.

**Caps** (Spec, sharpens P9): the allowed shape is the intersection of the Solidity bounds and the guest's own
limits (`STREAM_CAP` 8,192 scalars, `MU_CAP` 40, `MAX_LOG_MEM`, `MAX_STACK_LOG`, the pinned inverse rate). The guest
generator asserts the caps match. A proof inside the caps is always verifiable by every judge.

**Close.** `postBatch(upload)` by the uploader only, once. It snapshots `(c, L)`, the entry hashes and the aggregate
word, closes the upload, computes `batchId` (see Statement; a duplicate is refused), and appends one marker per
machine: `H(acc, H(BATCH, batchId, entriesHash_m, block.number))`.

Uploads live in their own contract, keeping the Hub under EIP-170.

## Statement (Spec, fixes round 3's statement binding; narrowly reviewed 2026-12-14)

The hub computes the aggregate's expected word itself, from the entries:

- **Message word** (domain-separated, so no fact node can stand in for a credential):
  `w_i = H("hub/msg", machine, kind, pid, H(outputs))`, with a fixed preimage length no other node kind uses.
  The message node verifies the credential under public input `H(pid, H(outputs), "hub/cred")`; the hub has already
  checked `pid` against the machine's fixed program for `kind`. Every field is aligned to 16-byte cells so EVM
  keccak matches the guest.
- **At append** the hub checks: the machine exists; `outputs.machine`, chain and hub match; `H(payload)` equals
  `outputs.msgHash` at its fixed offset; the entry's `pid` is the machine's program for the entry's kind. A machine's
  programs are fixed at creation (as `accepts` is today: "its creator's to say, once, at creation"), so nothing can
  change mid-upload; a bad program means a new machine.
- **Aggregate word:** a canonical left-packed 16-ary list tree over the message words in posted order:
  `T(ws) = list(ws)` when there are at most 16, otherwise `T([list(c) for c in chunks16(ws)])`. The top is always a
  bundle. This is what today's bundles already produce (`hub_bundle`, `Hub.list`); no new join kind. 64 entries are
  5 bundles, depth 2.
- **Hub storage:** during appends one slot `wacc = H(wacc, w_i)`; at `postBatch` the uploader resupplies the n words,
  the hub checks them against `wacc` and computes `T` in memory. Zero entries, unknown machines, and more entries than
  the close computation fits under the gas cap are refused.
- `batchId = H(id, U, H(header), word, H(entriesHash_1, ..., entriesHash_k))`, computed before the markers.
- Session 1's public input `hub_digest(iv, word, defer)`, the batch fact and the entry leaves all use the hub's
  stored word. The deferred claim is the uploader's, inside `batchId`: a wrong one only gets the poster's own batch
  rejected.
- A leaf needs only the verdict and the entry bytes. A batch accepted on L1 alone reaches its steps the same way as
  one accepted by a landing.
- Cost: about 1k gas per entry at append (under 2% of its calldata); a close at 64 entries about 33k to 82k gas.

## Verdicts

- **Accepted, by landing:** a batch node verifies the aggregate under the header's claim, binds the bytes, and states
  `H(BATCHFACT, batchId, U, H(header), word)`; the hub compares all four with its record and stores the verdict.
- **Session 1** (hub-opened, one per batch, anyone advances): runs the verifier over the authenticated bytes to the
  deferred claim. Each `advance` sends the block-hash list (checked against `c`) and whole-block windows, each
  checked before any unit runs; the seal is `(stateHash, fpos, bpos)`; the caller picks units. Out-of-bytes rule:
  a read needing more than `left = bpos - fpos` is `ProofExhausted` (content); within `left` but past the window is
  `SliceShort` (retry); exit requires `left == 0`, else `ProofNotConsumed`. Only allowlisted content selectors
  record REJECTED; call-order, schedule and empty-data reverts are retried.
- **Session 2** (Spec): keyed by `(batchId, opener, opening fingerprint)`; any number at once. Every stage error
  reverts. Only the final comparison records: a verified opening whose values differ from the claims records
  REJECTED; matching values record ACCEPTED. The REJECTED allowlist never applies in session 2.
- **Exclusive** (Spec): the first verdict recorded wins; a later contrary one reverts; a landing naming a REJECTED
  batch reverts. No halt.
- Batch facts apply before any step in the same landing or part.
- Hardening from S1: delete the bare `require` at StageKeccak.sol:260; make StageKeccak's subtraction, StageTables'
  PUSH-block assumption and StageWhir's recursive sort safe by construction.
- Landings keep today's root-form sessions; S1's changes add a session kind beside them.

## Settlement

- A step folds a machine's queue from one batch or vault-post boundary to another (P4). A cursor for part of a batch
  exists only inside a landing's tree, never at the hub.
- The verdict chain folds into the inbox word: `inbox = H(acc, vacc)`, with `vacc` a chain over the (batchId,
  verdict) pairs of the batches in the step's range, computed by the hub from its per-machine batch list. The step
  statement, `Codec.statement`, `Ends` and `HUB_END` are unchanged.
- One step crosses at most a fixed number of batches (Spec: sized so the walk fits well under the gas cap). A step
  whose range holds a batch with no verdict yet is skipped, never reverted.
- Boundary slots are deleted once a landing folds past them.
- Removed: `Hub.stage` and staged runs, routes, rule F, `LateFact`, skip reasons 2 to 5, the deadline, checkpoint
  cuts, per-entry queue walks.

## Guest

- **Message node:** verifies one credential proof under the entry's public program id (the hub has checked it is
  the machine's program for the entry's kind), asserts the proof is zero-knowledge, and outputs the message word. With the program id public, this is today's fact
  node with a ZK assertion and the message word's domain tag; step 3 confirms whether it needs a kind of its own.
- **Batch node:** verifies the aggregate; `verify_sub` returns its end cursor; hashes the consumed front in place;
  rebuilds the Merkle back in its native byte encoding and hashes it; asserts front plus back equals `L`; states the
  batch fact. The rebuild runs behind a flag; S2b counts every specialization of the inlined Merkle walk against the
  83,795 spare instructions.
- **Entry leaves:** apply or refuse each entry from its bytes and the verdict; a rejected batch is consumed as one
  step.
- New node kinds mean a new join bytecode, Hub `programId` and fixtures.

## Credential and tags

- Outputs: message hash, chain, hub, machine, tags, expiry, and on transparent machines a disclosed key
  `H(DISCLOSE, chain, hub, machine, secret)`. A machine's fixed program decides the credential's exact shape (how many
  tags, whether a key is disclosed), so every entry of one kind looks alike and no wallet can disclose a key on a
  machine whose program does not.
- **Tag formula (P1):** `tag = H(TAG, chain, hub, machine, secret, x)`. The machine is in the domain and each machine
  has one mode, so no mode field is needed. On shielded, `x` is the note's `rho`, a private witness constrained in
  the proof and never output; the secret is the spending key; a dummy input uses a fresh random `x`. Elsewhere `x` is
  a random 256-bit nonce. (Scope tags, one action per identity per scope, are left out: no machine uses them.)
- **Message kinds** (Spec): every entry names its kind (for shielded: a spend, and the opened transaction that
  reveals a private-lane commitment) and its program id. Each machine fixes, at creation and forever, exactly one program per kind; the hub checks the entry's program
  against it. Kind and program are public; with one program per kind the program reveals nothing the kind does not.
  A generic credential can never pass as a spend.
- Tags within an entry are distinct, recorded only when the entry applies. Modes: once-only, repeatable, transparent.
- **Repeatable machines** (Spec): anyone can replay a message until it expires; the standard says so, and such
  machines must tolerate replays.
- No restricted sets in the standard. A machine with a fixed membership checks it inside its own program (the members'
  root as a constant in the program fixed at creation); the anonymity set is then the members.

## Refusals and anchors

- Change keystream salted with the output commitment (it derives both keystream and MAC); random `rcm` per output;
  `seal.rs` comment fixed. Payee wallets ignore refused entries' ciphertexts.
- **Canonical anchor rule** (Spec): k is a constant per machine; a batch end is the root after the batch's last entry
  on that machine, never a later vault post's root.
- **Expiry** (Spec, sharpens P3): the anchor's epoch plus a constant E per machine; on a machine without anchors
  (Coins, Brainfuck), any epoch from now to the latest batch end's plus E (Tim, 2026-12-14: an upper bound). Epochs
  are per machine, counted from the marker's `block.timestamp`, so they survive a slot-time change. Superseded
  (Tim, 2026-12-15): nothing expires, and Shielded anchors at genesis, each deposit and each batch end; this and the
  canonical anchor rule above stand as the record (`docs/posted-build.md` item 49).
- **Linkability, stated generally:** any two entries that share a tag or spend the same note are linkable, and anyone
  can force a reproof by getting batches rejected until a message expires. A message refused because its batch was
  rejected is reposted verbatim.
- A reveal after its cancel, or against a stale start, is refused.

## Private lane

Commit through the vault with escrowed wei; reveal as a batch entry; cancel through the vault. The reveal exposes
the sender, the escrowed value, the payout, one nullifier that may be real, and two outputs. Shielded's opened
transaction carries a zero-value second input.

## Machines

| Machine | Mode | Demonstrates |
|---|---|---|
| Shielded | once-only; nullifiers become standard tags | the default path |
| Coins | transparent; leanSPHINCS removed | deliberate transparency |
| Brainfuck | repeatable | pure contention, replay tolerance (private segments dropped; build log item 46) |

## Data availability (P6)

A machine that withholds its data harms only itself and machines that chose to consume its facts: the verdict needs
only the uploaded bytes and the entry hashes, and settlement is per machine. Entry bytes always reach calldata
through the entry stream, so no stranger can post an entry by hash and withhold it. The P5 convention names targets
per machine and allows any subset of machines; operators never put a machine whose data they lack in a shared tree;
the aggregate prover needs only message proofs. Replicas and operators archive uploads, since calldata expires under
EIP-4444.

## Privacy claim

For a shielded transaction posted through a batch, L1 shows the machine, the canonical anchor epoch and expiry, the
program id, two nullifiers unlinkable to the notes they spend, two output commitments,
fixed-size ciphertexts, and the payout account and amount if any. Sender, payee, transferred amount and spent notes
stay hidden; the anonymity set is every note committed before the anchor. Not hidden: deposit
values and depositors; payouts and their correlation with deposits by amount; links between entries sharing a tag
or note, including forced retries; the sender of a private-lane reveal.

## Costs

| Item | Figure | Source |
|---|---|---|
| Node-form aggregate | 137 KB to 281 KB on two fixtures | measured; the real aggregate is step 1 |
| Upload at the calldata floor | about 5.5M to 11.2M gas | computed |
| Proof fingerprint (block chain) | 238k to 252k gas, plus about 21k per extra transaction | measured (S2) |
| Entry calldata | about 56k gas per 1.4 KB shielded entry | computed |
| Landing | about 112.7M gas per root on the `contention` local chain; a lone exit pays it | measured (contention.md:157) |
| L1 resolution | about 148M gas execution on the `artifacts/hub/first` root fixture (session 1 about 106M, session 2 about 42M); expect more with windows and calldata | S0, S1 |
| Heaviest unit at the caps | 10.3M gas measured at GKR depth 26; T_RING and W_CLIMB estimated | S1 |
| Batch node binding | 260k to 290k cycles | partly measured (S2) |
| Junk amplification | 13 to 27 times on these fixtures; likely higher for a fabricated front; to be measured | S0, S1 |

The two figures come from different roots: the `artifacts/hub/first` fixture itself costs about 148M as a landing,
against 112.7M for `contention`'s roots. Steps 1 and 7 measure both on the real aggregate and the new join
bytecode.

## Build sequence

Each step ends with its check passing before the next begins. **Gates:** where a step names a gate, a failure there
stops the build and goes to Tim; architecture is his call even mid-run. Everything else is fixed and retried in
place.

0. **Baseline.** `make test-gossip SEAL_MS=0` past check 76 and `make test-facts` on `contention`, each run alone.
   Regenerate the capacity fixtures; `test_trace_capacity` passes with `CAPACITY` set. *Gate:* the system stops
   `test-gossip` for memory again.
1. **Real aggregate.** Bundle 1, 16 and 64 payment fact nodes; measure bytes, proving time, memory and shape against
   the caps. *Gate:* the aggregate falls outside the caps.
2. **Smallest slice, beside the old lane.** Shielded only, honest poster, no rejection path: the aggregate is a bundle
   of today's payment fact nodes under a plain upload hash; `postBatch` appends `FACTED` entries before any fact is
   stated; the queue walk folds them under today's `needs` check; replicas check the node natively; the landing takes
   the posted bundle as a pre-proven child. Check: the `test-contention` race (two operators post, a double spend
   straddles their batches, a third lands from chain data alone) ends with identical configurations and zero
   reproofs; gas per payment at 1, 10 and 50 per batch, wallet-to-L1 time, and a lone exit over 100 batches recorded.
   *Gate:* reproofs remain, or configurations differ.
3. **The specification and frozen formats.** The standard as a document: entry, header, marker, batch fact, message
   node word, aggregate word, credential outputs, tag formula; test vectors; a totality conformance harness; a fake
   prover so operator and replica tests run without proving. Check: vectors pass in Rust and in the guest.
4. **Message node, uploads and posting.** The uploads contract with both streams, `postBatch`, the hub's running
   aggregate word, the message node with each machine's fixed program per kind, and the canonical tree shape
   (S3's first half). Check: forge and guest tests; the hub's word equals the aggregate's for 1, 16 and 64 entries.
5. **Batch node and binding** (S3's second half with S2b). The batch node with the back rebuild, the verdict chain in
   the inbox, the batch fact through settlement and parts, the per-step cap. A stub stands in for the L1 verdict
   record until step 7. Check: guest and forge tests for accepted, rejected through the stub, swapped entries, reused
   aggregate, lengths; instruction count and table sizes recorded. *Gate:* the rebuild overflows the spare bytecode.
6. **Machines on the standard,** each with its own check:
   - 6a. Credential outputs, spent-tag tree, refusal reasons, expiry, every app id regenerated. Check: aseity tests.
   - 6b. Shielded: P1 nullifiers through `reserve.py` and wallets, salted change stream, zero-value rule. Check:
     shielded suite, ported fact tests, keystream test.
   - 6c. Coins. Check: coins suite.
   - 6d. Brainfuck, replay-tolerant. Check: operator suite.
   - 6e. Retire the old lane. Check: end to end on a local chain with all three machines.
7. **Verdicts.** S1c (gas scan at the hub program's size from real state), S1b (windows, `left` rule, recording),
   S0b (session 2, the native path for P8), replacing step 5's stub; the three-verifier corpus (insertions and
   deletions at the cursors' meeting point, deep truncations, header values at and past each cap, fabricated proofs
   at the caps, Rust never panics, the guest's outcome per case, guest rebuild equals uploaded bytes whenever native
   accepts). Measure junk amplification and both landing figures. *Gate:* the corpus disagrees, or a unit exceeds the
   gas cap.
8. **Private lane, wallets, clients.** Reveals as batch entries; shieldedwallet, coins wallet, page, Ark,
   prover-wasm, replica-wasm. Check: e2e race, optimistic anchoring, escape hatch, private lane with wei,
   refused-then-reposted payment.
9. **Scripts, fixtures, Makefile, docs,** the ZK deviations doc (P8 and the in-guest rebuild), `TODO.md`.

## Known risks

- Three-verifier agreement rests on a corpus, not a proof.
- Junk amplification, accepted; one junk batch may name every machine.
- An L1 repricing could push a unit past the gas cap; the margin is about 6M at the caps.
- Calldata expiry: archives are a dependence, not a mechanism.
- The back rebuild may not fit the hub bytecode's spare room; if not, the bytecode doubles and every node pays.
- Session 2's cost is estimated until S0b.
- A rejected batch refuses its entries on every machine it touched.
