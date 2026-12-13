# Spike S2: binding a batch node to the uploaded bytes

Status: spike, on branch `spike-s2` from `contention`. Answers S2 of the posted batches plan (v2): what it costs the
guest to bind the aggregate it verifies to a fingerprint the hub computes cheaply over the uploaded bytes, and
whether a cheaper binding exists.

## Verdict

**Affordable with changes.** Hashing the bytes is cheap on both sides: about 86,000 cycles and 1,910 KECCAK rows in
the guest for 244,312 bytes (0.09 to 0.10 s proven alone), and about 240,000 gas on L1 above the calldata. The
expensive part is the tie: the guest must show that the bytes it hashes are the bytes it verified. The front of a
proof (the absorbed scalars) is already one buffer in the guest and ties for free. The back (the Merkle openings,
86% of a node proof) reaches the guest re-encoded, and the guest must rebuild its canonical byte encoding. That
rebuild is not built here. Its packing and hashing are measured (175,502 cycles for a 241 KB back); the placement of
rows and siblings is estimated. The total is about 260,000 to 290,000 cycles (15 to 17% of a fact node) and about
2,150 KECCAK rows, which pushes the node's KECCAK table from 2^14 to 2^15 rows. It needs a patch to the vendored
Merkle walk, a hub upload format different from the plan's wording, and two rules on the Solidity side that S1 must
confirm. Every cheaper binding found fails on soundness or liveness.

## How the guest reads a proof

A leanVM proof is one byte string read by two cursors until they meet (`vendor/leanVM/crates/verifier/src/
transcript.rs`, ported in `contracts/src/verifier/T.sol`):

- the **front**, read forward from offset 0: every absorbed scalar in transcript order, 16 bytes each, low limb
  first, grind nonces included;
- the **back**, read from the end, a token at a time: per opening, the rows at the distinct query positions in
  ascending order (8-byte words), then each sibling no path gives (32 bytes), bottom level first, left to right.

The transcript is a chain of Keccak-256 hashes: a step hashes the state, up to four waiting scalars and their tag
bytes, `36 + 16k` bytes, at most 100, in one KECCAK. In Solidity each step is one `keccak256` opcode (`T.step`);
`KeccakF.sol` is not on the transcript's path (only `Bench.sol` uses it). So the sponge is cheap to reproduce in
Solidity step for step; what stops the hub reproducing it at upload is its schedule, under (B).

The guest (`verify_sub` in `vendor/leanVM/guests/lean_ethereum.py`) reads the front from one hint, `stream`, padded
with zeros to `STREAM_CAP` (8,192 scalars). `fs_next` makes reading and absorbing one act, so every front word the
guest consumes is absorbed exactly once, in the native order. Grind nonces and the Keccak reduction's product
coefficients (`keccak_layer`) are read straight off the cursor and packed into the same steps; they are absorbed
too.

So the final transcript state is a binding commitment to the **consumed prefix of the front**, given the IV and the
public input. It is not a commitment to the proof:

- **The back is never absorbed.** The guest takes the Merkle openings from other hints (`merkle_slots`,
  `merkle_leaf_rows`, `merkle_children`, `merkle_repeats`, `merkle_caps`, `merkle_cap_active`), built by
  `aggregation::child::merkle_hints` in an expanded, reordered form: per distinct position its row and every sibling
  below the cap, then the cap. Level 0 rows arrive one 8-byte word per cell. The back is bound only through the
  Merkle roots, which are front words.
- **The true length is not bound.** The comment after `open_stacked` says it: the unused suffix of `stream` is
  outside the verified proof and unconstrained. `verify_sub` does not return its end cursor. Natively and in
  Solidity the length is bound by the cursors meeting (`ChunksMismatch` in `Verifier.advance`).

A real fact node on this branch, split by `crates/hub/tests/s2_binding.rs`:

| | bytes | |
|---|---|---|
| node proof | 280,992 | |
| front | 40,080 | 2,505 scalars |
| back | 240,912 | 5 openings, 346 paths, all distinct |
| back rows | 100,784 | 12,598 words; level 0 rows are 39 words, an odd count |
| back siblings | 140,128 | 4,379 siblings |

The odd row length matters: after a level 0 row the back's byte offsets are 8 modulo 16, so the back is lane
aligned, not cell aligned.

## Candidate bindings

**(A) keccak256 over the uploaded bytes.** The hub hashes the bytes with the opcode as they arrive; the guest
rebuilds the same bytes from what it verified and hashes them with its KECCAK precompile. Sound when the rebuild is
exact. Recommended, in the piece form below.

**(B) The transcript as the fingerprint.** Near free in the guest, but unsound. Upload a valid front with a
corrupted back, or with bytes past the end: the transcript is the same, the guest accepts with honest Merkle hints,
and the Solidity verifier rejects the upload. Both verdicts become reachable for one batch. Every front-only
variant fails this way. It is also not cheap on L1: the steps and squeezes follow the stages' control flow
(`StageBus` to `StageEnd` call `sample`, `next` and `grind` throughout), so the hub cannot reproduce the chain at
upload without running a verification. Not measured; rejected on soundness.

**(C) The Verifier's own link chain or session id.** `link_k = keccak256(keccak256(front_k), keccak256(back_k),
units_k, link_(k+1))` runs backward, so an append-only upload cannot build it in order (uploading the last chunk
first would). Worse, it pins the uploader's cut of the bytes into slices and its unit counts. A mis-cut upload has
no session that can finish, so the batch is neither accepted nor rejected, and since anyone may post a batch, anyone
can stall every machine a batch names. The guest would also have to reproduce arbitrary cuts with runtime lengths.
Rejected unless S1 makes sessions independent of the cut.

**(D) Front bound, back free.** Bind the front (by transcript or hash), let anyone supply a back, and make Merkle
failures revert in place of recording REJECTED. A front whose roots open to nothing can then never be rejected or
accepted: the same stall as (C). Requiring the back on L1 for data availability brings back the need to bind it.
Rejected.

**(E) Back fingerprinted by leaf digests.** The guest already hashes every row to its leaf digest. Fingerprinting
the back as its leaf digests and siblings would spare the guest about 100 KB of rehashing and most of the packing,
but the hub would have to parse the back's shape and hash each row itself. A later optimization, not the first
build.

## Measurements

All on this machine, `cargo test --release -p hub --test s2_binding -- --ignored --nocapture --test-threads 1` and
`forge test --match-path test/spikes/S2Upload.t.sol -vv`. Guest programs are fact programs (`App::fact`) whose fact
is the digest; each test holds the digest to the host's `keccak256`, and a mutated byte is refused.

| guest | cycles | KECCAK rows | proof | time |
|---|---|---|---|---|
| keccak256 of 244,312 bytes, one hash | 81,796 | 1,798 | 227,008 B | 0.09 to 0.12 s |
| piece chain of 244,312 bytes (4,096-byte pieces) | 86,315 | 1,910 | 227,840 B | 0.09 to 0.10 s |
| 30,124 lanes packed two a cell, then hashed (240,992 bytes) | 175,502 | 1,774 | 226,400 B | 0.14 s |
| fact node, for scale | 1,679,467 | 14,969 | 280,992 B | 1.89 to 1.92 s |
| fact node of `docs/contention.md` (38-page app) | 2,719,248 | | | 2.27 s |

The packing row is the back's rebuild in its worst case: every lane arrives one word a cell and is packed with an
`assert_in_k`, about 3.2 cycles a lane beyond the hash. The times include a whole small proof's fixed cost; they do
not bound the marginal time inside a node (risk 5).

| hub (execution gas inside `upload`, no calldata) | gas |
|---|---|
| running hash `keccak256(head, chunk)`, 244,312 bytes in 2 chunks | 194,272 |
| same, in 4 chunks | 167,492 |
| piece chain, 244,312 bytes in 2 transactions | 238,253 |
| piece chain, 280,992 bytes in 3 transactions | 251,765 |

Forge runs every chunk in one transaction, so only the first chunk pays cold slots (about 44,000 gas for two). Real
uploads are separate transactions: each later one adds the 21,000 base and about 10,000 of cold access. Against about
9.8M gas of calldata for 244 KB at the EIP-7623 floor, the fingerprint adds about 2.5 to 3%.

## Recommended binding

**Fingerprint.** The uploaded bytes are the node-form proof bytes, exactly as `verify_sub` reads them: front, then
back. The hub keeps one piece chain over them, forward from offset 0, in pieces of P = 4,096 bytes, the last piece
short: `c = keccak256(c || keccak256(piece))` from zero. The upload hash is

`U = keccak256(UPLOAD_TAG, c, L, lenF)`

with `L` the length and `lenF` the front's length, both declared by the uploader at finalize. Pieces make `U`
independent of how the bytes are cut into transactions, which lets a verification session that cuts them otherwise
recompute it. `lenF` is in `U` because the hub cannot find the split itself (only a verifier's cursors do), and the
Solidity session needs it (below). A wrong declaration is harmless: the guest computes `lenF` from its own walk, so
no landing can ever state a `U` with a wrong split, and the session rejects it.

**Hub upload.** `upload(id, pieces)` appends whole pieces to the chain (the short piece last), storing the head and
the length; `finalize(id, lenF)` stores `U` and checks the plan's shape header and maximum length. This replaces
the plan's "running hash (the link chain `Verifier.open` and `advance` already use)": the link chain cannot serve,
for the reasons under (C). `postBatch` stores `U` in the batch record as `uploadHash`.

**Batch node.** Verifies the aggregate with `verify_sub` and publishes `U` in the batch fact
`H(BATCHFACT, batchId, uploadHash, statement)`. It computes `U` from what it verified:

1. The front is `stream[0:n]`, the cells themselves, no second copy. A scalar's transport bytes are the cell's two
   lanes in order, as the hashing test confirms. `n` comes from the end cursor, which `verify_sub` must return;
   `lenF = 16n`.
2. The back is rebuilt into a lane buffer, one word a cell: each opening's rows at their distinct positions, then
   each sibling no path gives, at per height offsets whose bases are prefix sums of counts computed in the guest.
   With positions ascending, a path's sibling at height h is given exactly when h is the height it parts from a
   neighbouring path, and was already emitted when h is above the height it joins the path before it, so the walk
   decides emission from the tie it already computes. Write-once memory and contiguous counters make the buffer
   exactly the canonical token sequence; tokens are placed from the end, since the back is read from the end. The
   lanes are packed two a cell.
3. The piece chain runs over the front cells and then the packed back cells. The front ends on a cell boundary, so
   the piece holding the split takes its first cells from `stream` and the rest from the back; the last piece and
   its last partial block are a `match` over the remainder (17 arms a block, lane granular at the very end).
4. Hash the header to `U`.

The rebuild runs only in a batch node: a runtime flag into the shared opening, not a second copy of it. The hub
bytecode is 440,493 instructions padded to 2^19 (`examples/join_size.rs`), 83,795 spare; a copy of the opening on
the model of the zero-knowledge `zh_` functions may not fit.

**Cost of the full tie** for a 281 KB node proof (front 40,080 bytes, back 240,912):

| part | cycles | KECCAK rows | |
|---|---|---|---|
| back: pack 30,114 lanes and hash | about 175,000 | about 1,770 | measured, worst case |
| front: hash 2,505 cells in place | about 14,000 | about 295 | scaled from the hash measurement |
| piece chain links (69 pieces) | about 3,000 | 69 | scaled |
| rows into the lane buffer (12,598 words) | about 25,000 | | estimated |
| sibling emission and offsets (4,379 siblings, 346 paths) | about 45,000 | | estimated |
| end cursor, lengths, tail matches | a few thousand | | estimated |
| **total** | **about 260,000 to 290,000** | **about 2,150** | |

That is 15 to 17% of a fact node's cycles, once per batch node. Packing is the largest part and the easiest to cut:
level 1 to 4 rows and every sibling already arrive as whole cells, so only lanes shifted by an odd level 0 row need
repacking, and the shift could be taken in the KECCAK row's odd layout instead. On L1 the fingerprint costs about
240,000 gas per batch above the calldata.

**The bytes a Solidity session needs.** The Solidity verifier cannot judge node-form bytes alone. A node proof
defers a claim on the hub's bytecode, and a contract cannot make a pass over 2^19 instructions, so every proof the
contract verifies is in root form (`RootProof`, `Verifier.openCommitted`): the node-form transcript continued by one
more stacked opening of the program commitment, at the bus's point and at the deferred claim's
(`verify_execution_committed`). Its scalars follow the node's front and its openings are read last off the back, so
in the file this completion sits between the node's front and the node's back.

The completion must stay **outside** `U`, as session input. If it rode in the upload, `U` would cover bytes the
batch node never reads, which is the hole in (B): a corrupted completion would make Solidity reject a batch the
guest accepts. Outside `U` it is safe because it is a proof about public data: the bytecode and its commitment are
fixed and known, and the points come from the node's transcript, so anyone can produce the honest completion for
any upload, as the operator already does for roots (`prove_root_bundle`). Two rules on the Solidity side follow,
which S1 must confirm or build:

- a failure inside the completion's own checks (its Merkle paths, its WHIR terminal, its root) reverts and never
  records REJECTED, and no REJECTED is recorded before the completion's checks have passed;
- the session checks that the completion begins exactly where the node's part ends: its front cursor has read
  `lenF` bytes, and its back cursor `L - lenF` bytes; a mismatch records REJECTED (safe, since no landing can match
  a wrong `lenF`).

**Rejection.** The hub mediates the batch's rejection session. It forwards each `advance` to the Verifier and, from
the slices it forwards, takes the digests of the node-form pieces it sees whole: front bytes up to `lenF` going
forward, back bytes from `L` going down, skipping the completion. When the session ends, at the last unit or at a
proof-content failure midway, the rejector supplies the digests of the pieces the session did not see and the
missing bytes of the at most two pieces it saw in part; the hub rebuilds the chain from the full digest list,
checks the digests it saw itself, and holds the result to `U`. A mismatch reverts (the rejector's error, and an
honest rejector always matches); a match records REJECTED. The extra cost is a keccak per piece plus at most 8 KB of
resent bytes, small against the about 112.7M gas a rejection already costs.

## Open risks

1. **The back rebuild is costed, not built.** Packing and hashing are measured; placing rows and siblings is
   estimated from operation counts on a real node proof. The real cost depends on how cleanly the emission folds
   into the existing walk (`opening_queries` and the path functions in `lean_ethereum.py`), which is vendored
   upstream code. A patch there must be carried against upstream.
2. **Canonical equivalence.** The rebuilt back must equal the native pruned encoding byte for byte, including the
   cap region, repeated queries and level 0's zero lanes (stripped in the proof, present in the leaf). A
   differential test, the guest's rebuilt bytes against the proof's own back over many shapes, is the check, beside
   S1's corpus.
3. **Bytecode headroom.** 83,795 instructions spare. The flag-gated rebuild should fit; if it does not, the hub
   bytecode doubles to 2^20 and every node pays for it.
4. **The rejection bridge depends on S1.** The two rules above (completion failures revert, the split is checked at
   `lenF`) and the hub mediated session are new. Which failures record REJECTED and which revert decides whether the
   design is sound; a session that reverts on a cut error must leave the batch rejectable by another cut. The
   alternative, uploading the root form and verifying the completion in the guest, removes the rules but adds a
   second stacked opening to the batch node, not measured here.
5. **Marginal time inside a node is not measured, and the KECCAK table crosses a power of two.** The fact node has
   14,969 KECCAK rows; about 2,150 more makes about 17,100, past 2^14 = 16,384, so the table's padded height doubles
   to 2^15. The marginal proving time can therefore exceed what the standalone programs suggest (0.09 to 0.14 s);
   the 0.2 to 0.4 s it adds to a 1.9 s node is an extrapolation. A batch node with fewer KECCAK rows of its own, or a
   cheaper back encoding (E), would stay under the line.
6. **Proof size varies.** The plan's aggregate is 244 KB; this branch's fact node is 281 KB. The piece format takes
   any length, and the cost scales with it.

## Files

- `crates/hub/tests/s2_binding.rs`: the guest measurements (one hash, piece chain, packed lanes) and the front and
  back split of a real node proof.
- `contracts/test/spikes/S2Upload.t.sol`: the hub fingerprint gas.
