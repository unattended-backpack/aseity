# Spike S0: node-form proofs on L1

Branch `spike-s0`, based on `contention` at 7abe930. The question: can a batch upload its aggregate in node form (the
form a hub node has when another node verifies it: it leaves a deferred bytecode claim), and can the Solidity verifier
still judge it, by running a session over the node's bytes that stops at its bytecode claims (session 1) and a second
session that checks an opening of the hub's program commitment at those claims, an opening anyone makes from the
public bytecode (session 2)?

## Verdict

**Feasible with changes.** The proof structure is exactly as option (b) needs; the program commitment is
deterministic and public; an opening at arbitrary points is made in 0.4 s from the bytecode alone and verified against
the commitment the hub registers, prototyped and tested below. Session 2 costs about 42M gas, the same as the opening
a root carries today. The changes are Solidity work of moderate size (a session mode that ends at the claim, and an
opening session with its own transcript) plus two binding rules without which rejection is unsound: the deferred
claim must be fixed by the poster, not by whoever opens the session, and session 2 must take the values from the
opener and compare them, never require them.

## 1. Node form against root form

A root is a node's proof with an opening spliced into its middle. Both are made by one prover call:
`lean_vm_core::cpu::prove` is `prove_then` with an empty continuation
(vendor/leanVM/crates/stable_prover/lean_vm_core/src/cpu/mod.rs:123 to 142). `prove_root`
(crates/hub/src/program.rs:99 to 154) passes a continuation that, on the same transcript after the execution proof:

1. reads the proof so far back with `replay_unchecked` to learn the bus's own bytecode point (program.rs:121 to 126);
2. sends the deferred claim, its point then its value (program.rs:127 to 130);
3. runs `pcs::commit` on the stacked bytecode (root, OOD grind, OOD point and value) and `pcs::open` at the bus's point
   and the deferred point, no claim ring-switched (program.rs:131 to 139).

The verifier side is the same walk until its last stage (`walk`, vendor/leanVM/crates/verifier/src/lib.rs:600 to 790). Stages
1 to 7b (announce, commitment and OOD, bus GKR, table sumcheck, public input, Keccak GKR, ring switch, the witness's
stacked opening) are identical. Then `verify_execution` evaluates the bytecode at the bus's point itself (stage 8,
lib.rs:770 to 778), while `verify_execution_committed` reads stage 8a and 8b off the proof instead (lib.rs:729 to 769):
the caller's claim, which must equal the one handed in (lib.rs:737 to 744), the program root, which must be the one
held (lib.rs:745 to 747), the OOD sample, the batch grind, the ring switch's map challenges that weigh nothing, and the
stacked opening of the bytecode at the bus's claim, the caller's claim and the OOD claim (lib.rs:753 to 769).

A proof is two cursors (vendor/leanVM/crates/verifier/src/transcript.rs:3 to 7): scalars from the front, Merkle
openings from the back, the last opening first (`into_proof`, vendor/leanVM/crates/fiat_shamir_prover/src/transcript.rs:130).
So a root's bytes are

    node front | opening front | opening back | node back

Measured on one bundle proved both ways at rate 1/16 (test below): node 137,224 bytes, root 244,312 bytes, common prefix
37,744 bytes, common suffix 99,480 bytes, prefix plus suffix exactly the node's length; 107,088 bytes inserted. Both
forms have one public input (`statement_digest(word, defer)`, asserted in the test).

Where the claims sit. A node form leaves **two** claims on the hub's stacked bytecode:

1. the bus's own claim: a point drawn by the node's transcript (`Summary::bytecode_point`, lib.rs:459 to 460) and a
   value the verifier derives in the bus GKR. It is in no byte of the proof; it is a function of the bytes and the
   public input. In Solidity it is the state's `zeta` (low coordinates), `bslot` and `Hd.BYTECODE_VALUE` when `glue`
   finishes the witness opening (contracts/src/verifier/StageEnd.sol:310 to 318).
2. the deferred claim: in no byte of the proof either; it is in the preimage of the public input
   (crates/hub/guests/hub.py:27 to 35, `NodeProof::public_input`, crates/hub/src/proof.rs:68). `node_bytes`
   (proof.rs:89) carries it beside the proof.

Natively a node is checked by evaluating the bytecode at both points (`NodeProof::verify`, proof.rs:75 to 82). A root
answers both inside the node's own transcript. That needs no witness either: `prove_root`'s continuation reads only
the transcript, the public bytecode and the deferred claim, and the transcript's Fiat-Shamir state is a public function
of the IV, the public input and the proof's bytes (the verifier's `Transcript` rebuilds it). So anyone could turn a node
into its root, given a way to start a prover at a walked state; today none exists (`ProverState::from_fs` is private,
fiat_shamir_prover/src/transcript.rs:65, and `FiatShamirState` has no constructor from a state). A small vendor
addition would give one.

## 2. Ending session 1 at the claim

Yes. The stage machine already reaches the claim with everything in state: at the end of `glue`, for a program with no
root it goes to `BYTECODE`, for a committed program to `PROGRAM` (StageEnd.sol:310 to 318). A node-form session needs
a third exit:

1. a session mode (a head flag beside `Hd.PROGRAM_ROOT`, Stage.sol `Init.committed` at 62) that a session over a node's
   bytes is opened in; `register`/`open` cannot serve the hub, whose bytecode (2^19 instructions) no contract can take;
2. at the end of `glue`, in that mode, phase `DONE` with the bus claim as output: `zeta[0..logBytecode]`, `bslot`,
   `BYTECODE_VALUE`;
3. in `Verifier.advance` (contracts/src/verifier/Verifier.sol:416 to 451), on `DONE` in that mode, store the claim's
   hash (or the claim) under the session instead of `VERIFIED`, and for the plan's rejection, catch a stage's
   proof-content revert and record the rejection (section 5).

The cursors meet at the end of stage 7b for a node form exactly as they do for a plain proof, so the existing
`ChunksMismatch` check holds unchanged.

Session 2 has two shapes:

1. **Fresh seed** (prototyped): a transcript of its own, seeded with the hub's IV and the node's public input, both
   claims' points and the opener's values sent first. Session 1 hands on only the bus claim. It needs a new initial
   state (phase `PROGRAM` over a fresh `T`) and `program` reading two claims.
2. **Continued sponge**: session 1 ends with the sponge in state (it is there when `glue` exits), and session 2 picks
   it up and runs the existing `PROGRAM`, `PROGRAM_BATCH`, WHIR and `T_CLAIMS` phases over a second link that pins the
   opener's chunks. Its bytes are exactly the root's inserted middle (section 1). `program` must keep the sent deferred
   value instead of requiring it, and `programBatch` must take the bus claim's value from the proof too (today it uses
   `Hd.BYTECODE_VALUE`, StageEnd.sol:385 to 388), so the bus value must also travel in the opening, which the root
   format does not do today. Natively it needs the resume constructor above.

We recommend the fresh seed. It changes the opening's format in one place (one more claim travels) instead of two, it
keeps session 2 free of session 1's internal state (only a claim crosses, which a contract can log and anyone can
check), and it needs no vendor change. The continued sponge reuses more of today's Solidity verbatim; the difference
is small either way.

## 3. Anyone can open the commitment

The commitment is deterministic. `pcs::commit` on the plain path is `whir::commit` then `bind`, no randomness
(vendor/leanVM/crates/stable_prover/pcs/src/stack_open.rs:74 to 99); only `commit_zk` takes an rng (stack_open.rs:105 to
130). `hub::commitment` recomputes it from the bytecode under a label transcript (program.rs:38 to 55); `prove_root`
commits again under the node's transcript and `open_program` under a third, and both pass the `ProgramRoot` check
against it: the root is a function of the stack alone. `pcs::open` takes
the committed data, the stack and the points (stack_open.rs:353 to 409): nothing private; its grinds are public work.

Prototype (no vendor change):

1. `hub::open_program(rate, seed, points)` (crates/hub/src/program.rs, after `prove_root_bundle`): a transcript of its
   own seeded with the hub's IV and `seed` (the node's public input), each point with its true value (from the public
   bytecode), then `pcs::commit` and `pcs::open` as `prove_root` runs them.
2. `hub::verify_program_opening(program, seed, opening, points)`: stage 8a and 8b of `walk`, the bus's claim being
   one more caller claim, on `verifier::Transcript`, `read_ood` and `verify_stacked_opening`. Returns the values the
   opening proves.
3. `hub::judge_claims`: session 2's verdict. Values equal to the claimed ones: the claims hold. A verified opening
   with another value: the claim is false and the node invalid, a rejection anyone may record. An opening that does
   not verify: its sender's fault, nothing recorded.

Test `crates/hub/tests/node_opening.rs` (`cargo test --release -p hub --test node_opening`, 5 s): a stand-in leaf,
lifted, then bundled at rate 1/16 (node form); session 1 natively (`verify_execution` for the bus point); an opening
at the bus point and the deferred point made from the bytecode alone; it verifies against `hub::commitment(4)`, whose
32-byte root is asserted equal to the `root` of artifacts/hub/first.json (`66588f0a...2a3d7c`, the hub fixture the
contracts test against; `huboperator` checks the same function against the deployed `programRoot()`,
crates/huboperator/src/main.rs:2340); the proved deferred value equals the
node's; `judge_claims` says true for the node's claims and false for either claim off by one; an opening that lies
about a value does not verify; it fails under another commitment (`ProgramRoot`), another seed, another point, or one
flipped byte; the node's own bytes fail `verify_execution_committed`; the same bundle as a root verifies and has the
splice structure of section 1.

Opening: 107,184 bytes, made in 0.4 s; program stack 2^23 words (2^19 instructions times 16 slots).

What the prototype does not show: `verify_execution_committed`, the native committed path, never accepts an opening made
by anyone but the node's prover. The test verifies the anyone-made opening with `verify_program_opening`, which runs the
committed path's stage 8a and 8b checks over the same library calls in a transcript of its own. Closing that gap means
the continued-sponge variant: a constructor that starts a `ProverState` at the state a walk of the node's bytes leaves,
then `prove_root`'s continuation, and the spliced bytes through `verify_execution_committed` unchanged. We did not
build it; the splice measurement of section 1 shows the bytes such a prover would insert.

## 4. Gas

`StagedTest.test_trace_settle_hub` (added, contracts/test/Staged.t.sol) traces the hub root fixture artifacts/hub/first
(program 2^19, rates 1/16 and 1/16) unit by unit, the sponge held to the Rust verifier's:

| | units | gas (execution) |
|---|---|---|
| whole root session | 359 | 148,096,167 |
| program opening (from phase `PROGRAM`) | 148 | 41,978,288 |
| so the node part (session 1) | 211 | about 106.1M |

Largest unit 6.73M gas (phase 3). At the test's 12M budget a transaction, session 2 is about four transactions,
session 1 about twelve. The tree fixtures (program 2^18) give 40.0M and 40.1M for the opening, so the cost grows slowly
with the program. Session 2 in (b) reads one more claim (24 scalars) than today's opening; its weights are the same
three eq terms `programClaims` already computes (StageEnd.sol:410 to 437). Calldata for the opening's 107 KB comes on
top: about 1.7M gas at 16 a byte, up to about 4.3M at the EIP-7623 floor.

A side effect for the plan: the node form uploads 137 KB where the root form uploads 244 KB, 44 percent less on every
batch; the opening's bytes are paid only when someone disputes.

## 5. Obstacles, and what (a) would need

Soundness of the split. The two claims are fixed before session 2 begins (the bus point by session 1's transcript, the
deferred claim by the public input), and session 2's transcript binds the points and values before any challenge. The
commitment is of public data and registered once. A verified opening at a point therefore proves the bytecode's true
value there, and a value other than the claimed one proves the node invalid. The split is sound under these rules:

1. **Session 2 takes the values, it does not require them.** Today's stage 8a requires the sent claim to equal the
   one opened for (lib.rs:737 to 744, StageEnd.sol `program` at 333). For rejection that is the wrong shape: a node
   with a false claim (a proof of one program under another's IV passes everything but the bytecode claim, see
   `prove_zk_under_iv`, cpu/mod.rs:199 to 203) has no opening at its claimed values, and a failed opening proves nothing,
   since anyone can send a bad one. Session 2 must read the opener's values, verify, then compare: equal leaves the
   batch unrejectable on L1, different records the rejection. A session 2 that fails reverts.
2. **The deferred claim is the poster's.** It is not in the proof; it is in the public input's preimage. If whoever
   opens the rejection session supplied it, a griefer could pair a valid proof with a wrong claim, fail session 1 on
   the public input, and reject a good batch. The upload must carry it (as `node_bytes` does) under the upload's hash,
   so the public input L1 judges is the one the poster committed to, and the landing's guest must hold the batch fact
   to the same upload (P6).
3. **Session 1's rejection needs revert attribution.** Stages are external calls (Verifier.sol:433), so a
   `try`/`catch` can record a proof-content error. Only the proof's own errors (the `Errors.sol` selectors a walk of the
   bytes raises) may record; empty revert data (out of gas, including a caller who starves the call under the 63/64
   rule) must revert, and the session should check `gasleft()` against the pinned units' need before the call. The
   units plan is pinned in the link the poster uploaded, so a plan that cannot run is the poster's fault, but a plan
   whose transaction exceeds any block's gas would leave the batch with no verdict: the upload's shape check should
   bound units a chunk.
4. **Who pins the units.** The poster's upload fixes the link and with it each chunk's unit count. If a chunk's units
   end mid-unit or overrun the chunk's bytes, today's stages revert with call-order errors (`ChunksMismatch`,
   `WrongStage`, a cursor overrun) that are not proof content. An invalid batch with such a plan could then be neither
   rejected nor accepted. Either those errors, once the session is at the pinned state, also record rejection (the
   plan is the poster's), or the units plan is derived on chain from the proof's announced shape.
5. **Link order.** `link_k` hashes `link_(k+1)`, so a running hash over appended chunks matches the session's link only
   if chunks are uploaded last first. A detail for S2 and the upload format, not an obstacle.

Nothing found makes (b) unsound or infeasible.

What (a) would need instead (uploading root form): the upload carries the opening, so `openCommitted` verifies it
unchanged for acceptance, but the plan accepts through the guest, which verifies node form. The guest would have to
take root-form bytes (skip the spliced middle, which the two-cursor layout allows, but then the bytes hashed under P6
include an opening the guest never checks). A root whose node part is valid and whose opening is bad would be accepted
by a landing and rejected by L1: both verdicts, decided by who records first. (a) avoids that only if L1's rejection
attributes a bad opening to the poster and the guest also checks the opening, which costs a 2^23-word stacked opening
inside the guest; or if rejection judges only the node part, which is (b) again. (a) also uploads 107 KB more per batch.

## Open risks

1. Session 1 natively. The prototype takes the bus claim's value as the bytecode's (valid because `verify_execution`
   passed); `Summary` does not expose the walk's `bus.bytecode_value`, so a native "walk to the claim" for the
   differential corpus needs one vendor line (a field in `Summary`). Solidity has the value in state.
2. Solidity session 2 is not written. Its transcript is a fresh `T` seeded with (IV, public input); the phases
   `PROGRAM`, `PROGRAM_BATCH`, WHIR and `T_CLAIMS` are reused, `program` reads two claims and keeps the sent values,
   and the verdict compares them. Unmeasured beyond the 42M estimate.
3. The splice's byte identity relies on the prover's grinds finding the same nonces in both runs; it did here. Nothing
   depends on it: session 2 never resumes the node's transcript.
4. The standalone opening is our protocol, not upstream's: same parts (`stack_open::commit`, `open`) at the protocol's
   parameters, a different Fiat-Shamir seed. It belongs in the deviations doc if adopted.
5. Revert attribution (rule 3) is the riskiest part and applies to (a) as much as (b); it needs its own review and a
   differential corpus of mutated proofs through both verifiers.
