# Contention: decisions made without Tim

Branch `contention` (`docs/contention.md`). Tim asked for every recommended part of the three options, overnight, and
was asleep for every choice below. Each is reversible; none is pushed. Where a choice changes something deployed, it
says so.

## The hub

**C1. Routing is gated at creation.** `Hub.create` takes a fourth argument, the fact program a machine's queue takes
routed facts of (`accepts`, logged as `Accepts`); zero takes none. It never changes after. Without the gate anyone
could route entries no leaf of the machine consumes, and freeze it. `MachineVault`'s constructor takes it and passes
it on; `HubCreate.s.sol` reads `FACTS`. **Breaking:** the deployed hub and vaults on Sepolia take three arguments.

**C2. A routed entry's time is zero.** It is due at once, so no deadline question arises, and the time slot is never
written. The hub does not deduplicate routes: a payment routed twice folds the second time as a refusal (its
nullifiers are spent). The operator avoids it instead (C13).

**C3. `Routed` carries the entry's first stream.** The queue holds only the commitment; the log is where a reader gets
the bytes, as `Posted` is for a posted message.

**C4. Rule F: routed before batched.** `Hub.stage` reverts with `LateFact` on a queued entry of time zero after a
batched one, and `_hindrance` skips a batched step while a routed fact waits in the queue ahead of it (reason 4).
This is what fixes the slots of landed payments (C12).

**C5. An unstaged run of queued entries settles by a queue walk.** The hub walks the queue from the machine's
position and checks the accumulator. Before, such a run had to be staged and an unstaged one was `NothingSettled`;
`Hub.t.sol` `test_machines_of_three_kinds_settle_under_one_root` now expects the first root to settle unstaged.
The walk is bounded by the queue's length in gas only.

**C6. Staged fact entries are kind 4, `FACT`.** Their second stream is the fact's word; a run's needs are the
chain of those words (`Hub.needs`), met by a fact stated in the same transaction (transient storage) or recorded.
`settleTree` and `applyPart` take the routes and the needs; `hindrance` takes the needs. **Breaking:** both selectors
changed (`site/src/lib/frames.ts`, `scripts/facts_check.cjs` updated).

## The shielded machine

**C7. The slot is in the entry, and bound in the fact.** The first stream is the 1,424-byte message and the slot as a
word (1,456 bytes). A hinted slot would let a prover pick a slot that refuses; a slot in the fact lets the leaf
prove what stands there, since absence from a positional history cannot be proven.

**C8. Three guest files.** `shielded.py` keeps the transaction code, `shielded_leaf.py` the leaf, `shielded_fact.py`
the fact program. The fact program is compiled from the first and third; the app from the first and second with the
fact program's id injected as `SH_FACT_P0`/`SH_FACT_P1`. **Breaking:** the shielded app's id changed; a shielded
machine on Sepolia runs the old one.

**C9. Eight refusals, in a fixed order.** `Length, Word, AnchorZero, History, FirstSpent, SecondSpent, Full, Exit`,
numbered 0 to 7 as the guest's powers of the generator. A payment refused for its payout asks for the exit and is
refused it, as the standard requires of any exit it cannot make.

**C10. `aseity::Entry::Fact { word }`.** The guest takes a fact entry under the whole entry's number (1) with the
fact tag in place of a second digest; Rust names it apart so that every reader can tell it from a whole message.
Kinds that read no facts refuse one; only the shielded kind consumes it.

## The operator and the wallet

**C11. One checkpoint, after the leading queued entries.** Every operator cuts at the same place, the first piece
needs no staging, and a route the same root makes can only be folded in a queue walk. More checkpoints would cost a
step each (about 65,000 gas) for runs that agree less often.

**C12. The wallet anchors through the last landed routed fact.** Settled messages, then queued messages through the
last routed fact whose `Routed` log the operator has read. Not through a posted deposit alone: a batched step may
go first for half an hour. A wallet that cannot anchor there (its note has not landed) is told to wait or to pay as
a transaction.

**C13. Routes the chain already holds are dropped at plan.** Routes are not in the proof, so the operator rewrites a
root's landing before forge plans it. A pooled payment whose entry a queue holds leaves the pool at the next ask.

**C14. A routed payment is projected when it is pooled.** Handed over or gossiped, it joins its machine's run as the
route the next root makes, before anything batched; a wallet sees it at once. The replica reconciles a projection
with its `Routed` log, and moves every projection out when another message takes its queue place first.

**C15. Facts first in the tree.** Applied in parts, a part states its facts and makes their routes before a later
part's step folds them. Staged fact needs do not survive into a later part (C6): the operator routes by default.

**C16. A payment's route travels with its fact node.** The pool keeps `pcs/route\0`, the machine, the first stream,
then the node's bytes; peers are sent the same bytes and check the route against the machine's domain and accepted
program. A staged fact entry travels on the machine's topic under gossip flag 3, its second stream the word.

**C17. `hubsettle kind` prints a fourth field**, the fact program a machine accepts (zero for Brainfuck and coins),
and `make machine` and `deploy-machines` pass it as `FACTS`.

**C18. The tracked fixtures are not regenerated.** `artifacts/hub/*.land.json` predate the branch and still land;
regenerating rewrites them under fresh randomness, which is Tim's call.

**C19. A displaced route is projected again as soon as the logs are read.** A deposit posted while a payment waits in
the pool takes the queue slot its route was projected into, and the replica drops the projection. The operator
projects it again behind what is queued after every batch of logs it reads, so the payee's note never leaves the
run. Before this it waited for the next root.

**C20. A second root over the same run is left to fail.** Observed once: two operators asked of one run, and the
second sender's first call reverted with `SessionExists`. Deterministic plain proofs make the roots identical, by
inference; the ids were not compared. The operator does not detect it before sending, and its recovery once it
reads the rival's settlement is untested.
