# Spike S1: the Solidity verifier records verdicts

Branch `spike-s1`, from `contention`. The prototype is `contracts/test/SpikeS1.t.sol`; nothing in `contracts/src`
changes. Run it with `forge test --match-contract SpikeS1Test -vv`.

## Verdict

**Feasible with changes.** The stages already fail on every proof-content error with a named custom error and have no
proof-reachable panic. The work is in three places:

1. The coordinator. `Verifier.open` and `advance` pin the caller's cut through the link chain. They must instead bind
   to the upload's bytes in a way that does not depend on the cut, and they must catch stage errors and sort them.
2. The transcript. Its exhaustion rule must match Rust's, so that `ProofExhausted` means one thing.
3. A shape header, checked at upload. It bounds the heaviest unit's gas and, more tightly, the size of the
   transaction that carries it.

The hub must also pin all of a rejection session's statement: program, public input and deferred claim. If any of
these comes from the caller, a valid batch can be recorded REJECTED.

## 1. Inventory of failure paths

The inventory covers every `revert` and `require` in `contracts/src/verifier`, plus helpers reached through `T`
and `Lay`. Line numbers are on `contention` at 7abe930. There are 49 explicit revert sites.

### Call order and call arguments (always revert, never a verdict): 15 sites

| Site | Error | Trigger |
|---|---|---|
| Verifier.sol:204, 243 | `BytecodeShape` | `register` argument |
| Verifier.sol:328 | `UnknownProgram` | `open` argument |
| Verifier.sol:350, 578 | `SessionExists` | call order |
| Verifier.sol:430 | `WrongSession` | state or chunk not the sealed one |
| Verifier.sol:529 | `ProgramRoot` | `openCommitted` argument (zero root) |
| Verifier.sol:532 | `BytecodeShape` | `openCommitted` argument |
| Verifier.sol:540, 544 | `ProgramClaim` | `openCommitted` argument (claim length or range) |
| StageEnd.sol:345 | `ProgramClaim` | claim length; unreachable after Verifier.sol:540 |
| StageEnd.sol:493, 499 | `WrongBytecode` (declared at StageEnd.sol:17, not in Errors.sol) | the caller's `aux` |
| T.sol:235 | `GrindWithoutChallenge` | an internal sequencing invariant; no proof reaches it |
| StageKeccak.sol:260 | bare `require`, empty data | a constant expression, always true |

### Chunk and schedule (revert, retryable): 9 sites

| Site | Error | Trigger |
|---|---|---|
| StageBus:60, StageTables:77, StageKeccak:141, StageRing:56, StageWhir:130, StageEnd:77 | `WrongStage` | more units than the stage holds, or the wrong stage |
| Stage.sol:178 | `SliceNotConsumed` | slices longer than the units read |
| Verifier.sol:442, 448 | `ChunksMismatch` | link chain ended early or late (see ambiguous) |

### Proof content (record REJECTED): 21 sites

| Site | Error |
|---|---|
| StageBus:81 | `AnnouncedHighLimb` |
| StageBus:87 | `PcsInverseRate` |
| StageBus:115, S.sol:386 | `AnnouncedTableSizes` (StageBus:115 cannot fire under Lay.check's caps) |
| StageBus:164 | `GkrLayer(layer)` |
| StageBus:212 | `BusCountZero` |
| StageBus:244 | `BytecodeShare` |
| S.sol:529 | `CommittedSize` |
| S.sol:746 | `WhirShape` (content when reached from StageRing:193; see ambiguous) |
| S.sol:764, 782 | `QueryCountLadder` (static table invariant; cannot fire with today's tables) |
| StageTables:200 | `TableSumcheckTerminal` |
| StageKeccak:364, 520, 958 | `KeccakProduct`, `KeccakLayer`, `KeccakOpening` |
| StageRing:178 | `StackedClaims` (static count; cannot fire) |
| StageWhir:614, 622 | `MerkleRootMismatch`, `WhirFinalQuery` |
| StageEnd:305 | `WhirTerminal` |
| StageEnd:524 | `BytecodeValue` (aux is pinned by the IV, so a failure is the proof's) |
| T.sol:423 | `GrindingNonce` |

### Ambiguous: 4 sites, plus 3 counted above

| Site | Error | Why |
|---|---|---|
| T.sol:314, 556 | `ProofExhausted` | Fires both for a truncated proof (content, as Rust's `ProofExhausted`) and for a slice the caller cut short. The fix is in section 2. |
| Verifier.sol:442, 448 | `ChunksMismatch` | Stands in for Rust's `ProofNotConsumed`, which no contract raises. Today a proof longer than the stages read cannot be detected at all: the caller pins only the bytes it sends. |
| StageEnd:351, 356 | `ProgramClaim`, `ProgramRoot` | Content only if the hub fixes the claim and the program root. The root is the hub's immutable `programId`. The claim is caller-supplied in `settleTree`, bound into the public input. For rejection it must come from the uploaded bytes or the pinned statement (open risk 2). |
| S.sol:746 via StageEnd:393 | `WhirShape` | The same selector from the program opening's pinned rate and size. For the hub's own pinned program it never fires, so treating the selector as content is safe. |

### Panics and empty reverts

A read of all thirteen files (with two parallel audits of the stages) found **no panic and no empty revert that proof
bytes can reach**. Every stage body is in `unchecked`, and memory indices are bounded by constants, static tables or
state invariants. The latent sites:

- StageKeccak.sol:155, `heights[OP_KECCAK] - PACK_BITS`, is checked arithmetic. It is safe only because KECCAK's
  floor (9) exceeds 4. Wrap it in `unchecked` or assert the floor at generation.
- StageTables.sol:121 reads `zeta[variable]` for up to `max h` variables. This is in bounds only because every table
  owns a PUSH block, a property of `generated/Tables.sol`. portgen should assert it.
- StageWhir.sol:223 to 253, the recursive quicksort over at most 230 query positions, could in theory overflow the
  1024-slot stack: an empty revert no retry fixes. The positions are Fiat-Shamir challenges, so this is not
  practical, but an iterative sort removes the question.
- StageKeccak.sol:260, the constant bare `require`: delete it.
- Stage.sol:231, `abi.decode` of the state, and the ABI decoding of `bytes calldata` arguments both revert empty on
  malformed input. State is authenticated by its seal before any decode, so only call arguments reach this.
- The BYTECODE unit (StageEnd:485 onward) evaluates the whole stacked bytecode in one unit: 2^(L+4) words, with
  memory and calldata to match. Past L of about 13 it runs out of gas. L is the program's size, fixed by
  registration or the hub's commitment, never by the proof. Posted aggregates use committed programs, so they never
  reach it.

Errors declared in Errors.sol but never raised in Solidity: `MultilinearSize`, `NotPowerOfTwo`,
`InducedBasisDimensions`, `WhirNoTerminalLevel` and `ProofNotConsumed`. In Rust the first four guard sizes the tables
derive (bytecode.rs:94, multilinear.rs:48 and 66, whir.rs:257 and 431), not proof bytes. `ProofNotConsumed`
(transcript.rs:336) is a content failure and must be raised (section 2).

Native panic sites matter for agreement too, since a replica that panics has no verdict. In the verifier crate:
`transcript.rs:89` (a sequencing assert), `transcript.rs:292` (`binary_search(...).unwrap()` over nodes the opening
itself built) and `transcript.rs:276` (`try_into().unwrap()` on a 32-byte read). None looks proof-reachable. The
corpus must check that Rust returns `Err` and never panics.

### Classification rule

The verifier records REJECTED only for an allowlisted selector. Everything else reverts with its data, so the call can
be retried: empty data (out of gas), `Panic(uint256)`, `Error(string)`, `WrongStage`, `SliceShort` (new),
`WrongSession` and window errors. The allowlist is the 19 distinct content selectors above; `ProgramClaim` and `ProgramRoot` once the hub pins
the claim and root; `ProofExhausted` once section 2's rule is in; and `ProofNotConsumed`.

The stages make no external call and read no gas, so their execution is deterministic up to running out of gas.
Running out aborts the frame with empty data. Starving a stage call can therefore never produce a named error. The
prototype's `test_s1_classify` shows the three cases:

- all 173 fixture mutations of `preimage.rate4` (bit flips, `0xff` masks and a change to the announced log memory)
  are REJECTED by selector;
- a valid proof given a front slice one scalar short raises `ProofExhausted`, which today must be judged RETRY: the
  ambiguity;
- a call starved at 30,000 gas returns empty data, judged RETRY.

## 2. A cut-independent byte binding

### What the stages read

`transcript.rs` reads one buffer with two cursors until they meet. The front cursor reads scalars forward; the back
cursor reads Merkle openings from the end. The split point is not written anywhere in the proof; it is where the
cursors meet (30,112 of 168,048 bytes for `preimage.rate1`, 41,744 of 251,480 for `stubsettle`). Rust raises
`ProofExhausted` when a read needs more bytes than are left between the cursors, and `ProofNotConsumed` when bytes
are left at the end.

So the upload must not declare the front stream's length. A declared split is a caller-chosen parameter: a wrong one
turns a valid proof into `ProofExhausted` on chain while the native verifier accepts it.

### Why a fingerprint checked at DONE is not enough

A session over an invalid proof never reaches DONE; it stops at a content error. If the bytes are only compared at
DONE, a caller can feed foreign bytes, trigger `GrindingNonce` and record REJECTED for a valid batch. The rule must
be: **REJECTED only over bytes already authenticated against the upload.** Every `advance` therefore authenticates
the bytes it reads before any unit runs.

### The fingerprint

Fix a block size `B` (the prototype uses 2048). For a proof `P` of `N` bytes, with `n = ceil(N / B)` blocks:

```
h_k = keccak256(P[k*B : min((k+1)*B, N)])          for k in 0..n
c_0 = 0
c_(k+1) = keccak256(abi.encode(c_k, h_k))
fingerprint = (N, c_n)
```

**Upload.** Each chunk is a whole number of blocks, except the last. The hub keeps `(c, N)` in storage and extends
the chain as chunks arrive: one keccak per block plus one per chain step, about 500 gas per 2 KB. The upload's cut
drops out, because the blocks are fixed by absolute position. The hub reads the shape header from `P[0:128]` at the
first chunk (section 3).

**Session.** The session is opened from the upload record. Its seal is `keccak256(stateHash, fpos, bpos)`, where
`fpos` is the front cursor and `bpos` the back cursor, both absolute byte offsets. It starts at `(0, N)`.
`advance(id, state, hashes, frontWindow, fa, backWindow, ba, units)` runs as follows:

1. It checks the seal, then `hashes.length == n` and `chain(hashes) == c_n`.
2. It checks each block of each window against `hashes`: block `fa` onward for the front window, block `ba` onward
   for the back. The last block of the proof may be short.
3. It requires that the front window covers `fpos` and the back window covers `bpos`; otherwise it reverts with a
   window error.
4. It runs the stage on `front = frontWindow[fpos - fa*B :]` and `back = backWindow[: bpos - ba*B]`, with
   `left = bpos - fpos`.
5. The stage returns the new state and the bytes it read from each side, and the seal moves.

The caller chooses `units` and the windows in every transaction. Units are deterministic in the state, so the state
after `k` units does not depend on how they were grouped. The pinned units of today's link chain are no longer
needed: a unit that reads no bytes cannot be skipped, because the state's phase names the next unit.

**Exhaustion, as in Rust.** The transcript gains `left`, the bytes between the cursors, which both `T.next` and
`T.back` decrement:

- a read of `k` bytes with `left < k` raises `ProofExhausted`, a content failure identical to Rust's;
- a read that fits in `left` but runs past the supplied window raises `SliceShort`, a new retryable error;
- at DONE, `left > 0` records REJECTED with `ProofNotConsumed`.

`Stage.run` stops requiring that slices be consumed and returns the bytes read; `SliceNotConsumed` goes away.

Why this is cut-independent: a unit's behaviour depends only on the state, the bytes at the cursors and `left`. A
window can withhold bytes, which raises `SliceShort` (a revert), but cannot change what is read. Any content verdict
is therefore the one the whole proof gives, which is Rust's verdict over `P`.

**Costs.** At 2 KB blocks a 251 KB proof has 123 block hashes: 3.9 KB of calldata per advance. In
`test_s1_fingerprint` the costliest authentication of a pair of windows was under 0.86M gas, measured through
external calls that decode the list twice. One pass inside `advance` would cost less. 4 KB blocks halve the list.
Alternatively the hub stores the block hashes at upload (about 63 cold stores for a 251 KB proof at 4 KB blocks),
and each advance loads only the few it needs. The prototype ran `stubsettle` in 112 advances at random cuts, every
window authenticated, and a flipped byte reverted with `WindowNotUploaded` before any unit ran.

## 3. Gas bound

### What drives the heaviest unit

All figures are measured, per unit, in a fresh call frame, including the decoding and encoding of the state.

**Honest proofs** (`test_s1_profile`):

| Proof | Shape | Heaviest units |
|---|---|---|
| `preimage.rate1` | stack 2^16, rate 1 | BUS_TAIL 7.08M; K_ROW 4.75M; T_CLAIMS 4.14M; T_RING 2.92M |
| `stubsettle` (a hub root, committed program) | stack 2^24, rate 4, log memory 19 | BUS_TAIL 7.26M; K_ROW 5.03M; T_CLAIMS 3.96M; T_RING 3.82M |

The largest state is 34,944 bytes (rate 1) or 19,968 bytes (`stubsettle`). The widest single read is W_CLIMB's back
slice: 17,440 bytes and 27,200 bytes.

**Fabricated worst cases.** The stages are pure, so the honest state can be taken at a phase, admitted announced
sizes swapped in (with points of the lengths they give), and the unit run on the honest bytes.

- **BUS_TAIL** (`test_s1_bus_tail_worst`). Its proof reads (224 bytes) do not depend on the sizes, so
  `BytecodeShare` still holds and `totals` runs in full. The scan covers log memory 4 to 30 against either every
  table at 2^r or one table at 2^r with the rest at their floors, on `preimage` state (log bytecode 4). Cost tracks
  the PUSH side's GKR depth (`Lay.busSide`), about 290k gas a level: 7.12M at depth 15, 8.56M at 20, 9.72M at 24,
  10.30M at 26, 10.88M at 28 and **11.17M at 29**, the deepest admitted. One large table reaches depth 29 at any log
  memory, so a log memory cap alone does not bound it. A larger log bytecode (the program's, up to the committed
  program's size) could add depth through the framework block; not scanned. An attacker reaches this unit with no valid proof, because GKR layers and the bytecode share are
  satisfied by choosing the values sent after each challenge.
- **T_CLAIMS** (`test_s1_claims_worst`): **7.63M** at stack 2^30, log memory 28 (uniform tables only).
- **T_RING**: 64 times the q_keccak variables, at most 30. That is about twice `preimage`'s 15 variables, an
  estimated 6M. Not measured.
- **W_CLIMB** (`test_s1_whir_climb_bound`) reads every Merkle path of a level in one unit. From the WHIR configs, it
  needs at most 4,178 hashes and 133,696 bytes of siblings, at rate 1 and stack 2^30. Scaling from `stubsettle`
  (1.22M for 850 siblings), that is roughly 6M gas. Not measured; the byte bound is computed from the configs. Bounds per rate at stack 2^30: rate 1, 134 KB; rate 2, 74 KB;
  rate 3, 53 KB; rate 4, 42 KB. At rate 4 and stack 2^28 it is 39 KB.
- **K_ROW** is static (a 64 by 64 weight table): 4.75M to 5.03M on both proofs, whatever the shape.
- **T_GLUE** is capped at 32 queries a unit: 3.06M on `stubsettle`, 1.73M on `preimage`.
- **W_HEAD, W_ROW, GKR, TABLE_ROW and the other Keccak units** are bounded by static tables or by at most 36 rounds,
  all under 3M on both proofs.
- **BYTECODE** is unbounded in the program's size but never reached by committed programs (section 1).

### Can a shaped proof force a unit over the cap?

Not on gas under today's `Lay.check` caps, as far as the scans reach. The worst unit found is about 11.2M. An advance adds intrinsic gas, state
calldata (at most about 1.3M for 80 KB at 16 gas a byte), the block-hash list and window authentication (under
0.9M), and the seal. That is about 13.5M, under 16,777,216. The margin, about 3M, is thin enough that the shape
header should tighten it.

**Transaction size is the binding limit.** A W_CLIMB at rate 1 and stack 2^28 or more needs 120 to 134 KB of back
slice in one transaction. With the state, that exceeds the 131,072-byte transaction limit the public pool enforces
(`POOL_TX_BYTES` in Staged.t.sol). Such a batch could never be rejected through the mempool. At rate 1 the state also
grows, since glue records scale with the query count (230 queries).

### Proposed shape header

The hub checks these limits at the first chunk, from `P[0:128]` (the eight announced scalars, read as ANNOUNCE reads
them). It reuses `Lay.check` and `Lay.stackShape`, then applies tighter caps:

- `log_inv_rate` equals the aggregate program's rate, which is 4 for today's tree. If a range is wanted, keep it at
  3 or more.
- Stack log at most 28. Today's root is 2^24; at rate 4 this keeps W_CLIMB to 39 KB of siblings.
- PUSH depth (`Lay.busSide(Tables.PUSH, true, head)`) at most 26, which keeps BUS_TAIL to about 10.3M. The hub
  computes it from the announced sizes and the pinned log bytecode. Today's roots measure 7.1M to 7.3M there.
- Log memory and each row count at most 2^26. These mostly follow from the stack and depth caps.
- The upload's total length is at most a fixed cap (for example 512 KB). This bounds the block list.

Under these caps every unit measured or bounded is at most about 10.3M of execution, and every transaction stays under about 70 KB at
rate 4, for any cut that runs one unit per transaction.

## 4. Prototype

`contracts/test/SpikeS1.t.sol` holds three things:

- `Judge`: a try/catch around `IStage.run` with a gas allowance and the selector allowlist.
- `Fp`: the block fingerprint. It covers upload chaining over chunks, list authentication and window
  authentication.
- Six tests:
  - `test_s1_classify`: the three outcomes above;
  - `test_s1_fingerprint`: two upload cuts give one fingerprint, a random-cut session over `stubsettle` is
    authenticated end to end, and a tampered window reverts;
  - `test_s1_profile`: the honest per-phase gas and bytes;
  - `test_s1_bus_tail_worst` and `test_s1_claims_worst`: the fabricated worst units;
  - `test_s1_whir_climb_bound`: the W_CLIMB bounds per shape.

The prototype sessions pass exact sub-slices of authenticated windows to today's stages. The `left` rule is designed
here but not built, since it changes `T`.

Baseline: `test_mutations_preimage_rate4` (176 cases) and `test_mutations_settle_join` (260 cases) pass, with every
case rejected for Rust's reason.

`test_trace_capacity` fails on `hashchain16384.rate1` with `TableSumcheckTerminal`. The capacity fixtures are stale:
`artifacts/capacity` was last written in the initial commit (b450653, December 9), while `generated/Tables.sol` and
the `phase1` fixtures were regenerated for the 144b verifier in e085d0f (December 12), the change that widened the
KECCAK table (integration-decisions.md, near line 234). No large honest proof was measured; the fabricated worst
cases stand in for one. The capacity proofs should be regenerated, and they must verify before S1's conclusions are
relied on at scale.

## 5. Work estimate

**Contracts:**

- **T.sol**: `left` in `Tr`; `next` and `back` split exhaustion into `ProofExhausted` and `SliceShort`. About 30
  lines.
- **Stage.sol, IStage**: `run` returns the state and the bytes read; `SliceNotConsumed` is dropped; `trial` folds
  into `run`.
- **StageKeccak**: delete the require at :260 and guard :155.
- **StageWhir**: an iterative sort.
- **Errors.sol**: add `SliceShort` and a window error; move `WrongBytecode` in.
- **Verifier.sol**: an upload-bound session kind: open from a hub record, seal `(stateHash, fpos, bpos)`, `advance`
  with block authentication, try/catch with the allowlist, `rejected[id]` (selector and unit) and `verified`,
  exclusive of each other, and `ProofNotConsumed` at DONE. About 200 lines. The link-chain sessions can stay for
  landings or be replaced.
- **Hub** (with S3): `upload` with the block rule, the shape header check and the fingerprint record. The rejection
  session is opened only by the hub, with the program, public input and claim it pins.

Roughly 12 sites in `src`, about 400 changed lines.

**Tests:**

- Rewrite the session tests in Staged.t.sol (`test_session_*`, `test_session_attacks`) for windows.
- Add tests for:
  - random-cut equivalence;
  - `SliceShort` reverting while `ProofExhausted` at the meeting point records REJECTED;
  - starved gas reverting;
  - a foreign window reverting;
  - verdict exclusivity;
  - recording REJECTED for every corpus case;
  - a gas test at every shape cap.
- Planners must build windows in place of links: `contracts/script/Planner.sol`, `Lander.sol`, `HubLander.sol`,
  `scripts/settle_*.py`, `crates/huboperator`.

The estimate is 3 to 5 days for the contracts and tests, plus the planners.

**The corpus for three-way agreement** (native Rust, in-guest, Solidity). Today portgen writes bit flips and `0xff`
masks at spread offsets, one change to the announced log memory, one byte cut and one byte added. Byte flips never
produce `ProofExhausted` or `ProofNotConsumed`; both length cases report `MerkleRootMismatch`. The corpus needs:

- bytes deleted and inserted at the meeting point, and at the boundaries of the front and back streams;
- deep truncations (to half, to 128 bytes and below, to zero);
- each shape-header field at its cap and one past it;
- for each content selector, at least one case that reaches it. `BusCountZero`, `WhirFinalQuery`, `BytecodeValue`,
  `ProgramRoot` and `ProgramClaim` are not hit by today's flips;
- fabricated well-formed proofs that pass GKR and bytecode-share checks at the size caps (the attacker's cheap path);
- for every case: Rust returns `Err` with no panic; the guest verifier's outcome; Solidity's selector and its
  REJECTED record through a real session at random cuts. The fixture should carry the expected outcome for all three.

## Open risks

1. **Agreement rests on a corpus, not a proof.** A content failure that surfaces as a panic or empty data in some path
   no corpus reaches leaves a batch neither acceptable nor rejectable: stuck, not wrong.
2. **The deferred claim.** Rejection needs the claim fixed by the uploaded bytes or the statement the hub pins. Today
   `settleTree` takes it from the caller and binds it into the public input. For an aggregate, where it comes from
   must be settled in S3.
3. **The thin gas margin.** About 3M under the cap at today's caps. A future change to the verifier (wider tables)
   moves the bus tail up, as the 17.7% growth recorded in integration-decisions.md shows. The shape header should be
   regenerated with the tables, and a test should run every unit at the caps.
4. **Transaction size.** At rate 1 a single W_CLIMB exceeds the pool limit. The cap on rate (or splitting W_CLIMB into
   per-query-range units) is required, not optional.
5. **Stale capacity fixtures.** No honest large proof was measured. The worst cases are fabricated states over
   restricted scans, and T_RING and W_CLIMB at the caps are estimates. They assume the fabricated fields are the only size-dependent inputs to those units.
