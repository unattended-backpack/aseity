# Contention: proofs race only where state truly conflicts

Branch `contention`, from `dev` at `145f2a6`, opened 2026-12-13 at Tim's word before bed: prototype every
recommended part of the three options for reducing needless contention between operators and the reproving it
forces. Decisions made without Tim are in `docs/contention-decisions.md`, numbered C1 onward.

## The problem

A machine is one configuration hash. A step states `before → after`, and the hub applies it only while the machine
stands at `before` (`Hub._hindrance`, reason 1). Two operators that each prove a run from the same configuration
collide however little their messages have to do with each other; the second's step for that machine is skipped,
its messages go back to the pools, and every leaf over them is proven again.

For shielded coins the waste is larger than it looks. The user's transaction proof binds only an anchor, so it
never needs remaking. But the operator's claim lift (2.32M cycles, about 1.2 s a transaction) verifies that proof
again inside a node whose word names `before`, so a transaction moved onto a new state pays its whole verification
again. And two payments that spend different notes still change the state hash in an order-dependent way: nullifier
slots, commitment slots and history leaves all follow from the count.

## What this branch builds

No option changes the join. The join verifies leaves, facts and lifts; what a machine consumes is bound by the
inbox accumulator, whose entries the hub computes on L1 and the guest recomputes. A new kind of entry therefore
touches the hub and the machine's guest, and nothing in between.

### Option 1: checkpointed steps

A root may state several steps of one machine, each starting where the one before it ends; the hub applies them in
order and logs one `Settled` each. The join always allowed it (a bundle lists words, and two words of one machine
are two words), and the hub always took it. The operator never built one.

Now it does. A machine's run in a root is cut at checkpoints (the boundaries of the spans the prover already holds,
one per seal at most), and each piece is a step of its own, staged as a run of its own. A rival that lands the
first piece first makes the first step skip; the rest still apply, since each starts where the rival left the
machine. A queued-only piece needs no staging at all now (below).

### Option 2: a payment is verified once, as a fact

A shielded payment's zero-knowledge proof becomes a fact program's proof. The fact program
(`crates/shieldedapp/guests/shielded_fact.py`) runs the same transaction code and states

    fact = H(claim | anchor slot | "shld/anc")

where `claim` is what the claim mode claims today (the machine's domain and the digest of the whole message). The
hub's existing zero-knowledge fact node verifies it once; any operator pools the node and puts it in any root. The
leaf that applies the payment names no claim and lifts plainly, so moving a payment onto a new state costs the leaf
(about 0.06 s) and a plain lift, against 1.2 s and more.

The payment reaches the machine as an entry whose commitment is

    H(H(flat(message), word), FACTED)        word = factWord(program, fact),  FACTED = "pcs/fact", 0

The hub computes it; the shielded leaf recomputes it and applies the payment only if `word` is the word of the
shielded fact program (whose id the leaf holds as a constant) over the claim of this message on this machine. The
hub does not judge which program a fact is of: the machine does. A fact routed to the wrong machine, or of another
program, is consumed as a no-op.

The entry comes in two lanes:

- **Staged** (`Hub.stage`, kind `FACT`): the operator orders it, as it orders witnessed messages today. The run
  records the words it needs; the step applies only if each is stated in the same call or recorded (`Hub.record`).
- **Queued** (option 3, next).

### Option 3: facts land in L1 order, and a deterministic fold applies them

A settlement routes facts to machines: `Route { machine, fact, first }` beside the steps, outside the public input.
The hub keeps the facts first, then appends each routed fact to its machine's queue (with time zero), then applies
the steps. The queue's order is L1's. A shielded machine whose payments arrive this way has one possible next state
for any prefix of its queue: every operator that folds it proves the same transition.

- **Same-root fold.** The operator that routes facts also proves the fold over them in the same root, at the queue
  positions they will take. Uncontended, the payment settles in one landing, as today.
- **Contended.** A rival's facts land first and take those positions. Our fold step skips; our facts still land,
  behind the rival's. Nothing about them is uncertain any more: the next fold, by anyone, is fixed by the chain.
- **Landed, unfolded.** A payee can anchor to a root that exists only in the pending fold and be sure it will
  exist. The replica computes the fold's roots from the chain alone.
- **Order rule.** A run takes a routed fact only before any batched entry (`Hub.stage` refuses one after), and a
  batched step does not apply while a routed fact waits after it. So nothing an operator chooses can come between
  facts that have landed.
- **Queued-only runs need no staging.** The hub walks the queue from where the machine stands to the step's
  position and checks the accumulator itself. This is what lets a fold apply in the same call that routed its
  facts, and it saves option 1's pieces a staging call each.

Only a genuine conflict races. A double spend lands two valid facts; the first in L1 order applies, the second
folds to a no-op, provably.

### Totality

Queued entries are mandatory, so the shielded leaf now consumes a fact entry whatever it holds. It applies the
payment, or proves why not, from one of these:

1. the word is not the fact of this message on this machine (wrong program, wrong machine, wrong slot);
2. the anchor's first cell is zero;
3. the history holds another root at the anchor's slot (the anchor never existed, or not yet);
4. the first nullifier is in the list;
5. the second nullifier is in the list once the first is written (which covers the two being one);
6. the trees have no room;
7. the outbox cannot pay what the payment pays out.

Each contradicts one condition of applying, so no prover can refuse a payment that applies, and every refusal
leaves the state as it was. The anchor's slot is bound in the fact for exactly this: a root's absence from a
positional history cannot be proven, but what stands at one slot can.

## What it costs

Measured figures are in the sections below as they come in; this list is the shape.

- A routed fact costs its queue slot (about 22,000 gas: the time is left zero, which writes no slot), its message
  as calldata (as a staged message today) and a `Routed` log.
- A staged fact costs what a witnessed message does, plus 32 bytes of word.
- The fact node is proven once a payment; the leaf lifts plainly.
- Option 1 costs one step's application (about 65,000 gas with calldata) a checkpoint.

## How to check it

Filled in as each part lands.
