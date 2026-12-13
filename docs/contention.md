# Contention: proofs race only where state truly conflicts

Branch `contention`, from `dev` at `145f2a6`, opened 2026-12-13 at Tim's word before bed: prototype every
recommended part of the three options for reducing needless contention between operators and the reproving it
forces. Decisions made without Tim are in `docs/contention-decisions.md`, numbered C1 onward. Nothing here is pushed.

## The problem

A machine is one configuration hash. A step states `before → after`, and the hub applies it only while the machine
stands at `before` (`Hub._hindrance`, reason 1). Two operators that each prove a run from the same configuration
collide however little their messages have to do with each other; the second's step for that machine is skipped,
its messages go back to the pools, and every leaf over them is proven again.

For shielded coins the waste is larger than it looks. The user's transaction proof binds only an anchor, so it
never needs remaking. But the operator's claim lift verifies that proof again inside a node whose word names
`before`, so a transaction moved onto a new state pays its whole verification again. And two payments that spend
different notes still change the state hash in an order-dependent way: nullifier slots, commitment slots and
history leaves all follow from the count.

## What this branch builds

No option changes the join. The join verifies leaves, facts and lifts; what a machine consumes is bound by the
inbox accumulator, whose entries the hub computes on L1 and the guest recomputes. A new kind of entry therefore
touches the hub and the machine's guest, and nothing in between. The witnessed lane, reveals, the wallet's
transactions and the browser prover are untouched: everything here is a second lane beside them.

### Option 1: checkpointed steps

A root may state several steps of one machine, each starting where the one before it ends; the hub applies them in
order and logs one `Settled` each. The join always allowed it (a bundle lists words, and two words of one machine
are two words), and the hub always took it. The operator never built one.

Now it does, at one place: after the leading queued entries of a machine's run. Every operator sees the same queue,
so every operator cuts at the same configuration, and the cut is where runs most often agree. The first piece is a
queue walk and needs no staging (below); the second is staged from the checkpoint. A rival that lands the queued
prefix alone leaves our second step to apply, since it starts where the rival left the machine
(`Contention.t.sol`, `test_a_checkpoint_survives_a_rival_landing_the_prefix`). A run whose prefix holds a route the
same root makes must be cut there, because that queue entry does not exist until the root applies and so cannot be
in a staged run.

### Option 2: a payment is verified once, as a fact

A shielded payment's zero-knowledge proof becomes a fact program's proof. The payment fact program
(`guests/shielded.py` with `guests/shielded_fact.py`) runs the same transaction code and states

    fact = H(claim | slot | "shld/anc")

where `claim` is what the claim mode claims today (the machine's domain and the digest of the whole message) and
`slot` is the history slot the payment's anchor stands at, named by the wallet and range-checked by the program. The
hub's existing zero-knowledge fact node verifies it once; any operator pools the node and puts it in any root. The
leaf that applies the payment names no claim and lifts plainly, so moving a payment onto a new state costs its leaf
and a plain lift, not a claim lift.

The payment reaches the machine as an entry whose first stream is the transaction's message and the slot (1,456
bytes) and whose commitment is

    H(H(flat(first), word), FACTED)        word = factWord(program, fact),  FACTED = "pcs/fact", 0

The hub computes it; the shielded leaf (`guests/shielded.py` with `guests/shielded_leaf.py`) recomputes it and
applies the payment only if `word` is the word of the payment fact program over the claim of this message on this
machine at this slot. The leaf holds that program's id as two constants, injected when the app is compiled; the fact
program is compiled without the leaf, so the two ids do not depend on each other.

The entry comes in two lanes:

- **Staged** (`Hub.stage`, kind `FACT`): the operator orders it, as it orders witnessed messages today. The run
  records the words it needs (`Hub.needs`); the step applies only if each is stated in the same call or recorded
  (`Hub.record`), or the hub skips it with reason 5.
- **Routed** (option 3, next).

### Option 3: facts land in L1 order, and a deterministic fold applies them

A settlement routes facts to machines: `Route { machine, fact, first }` beside the steps, outside the public input.
The hub states the facts first, then appends each routed fact to its machine's queue (with time zero), then applies
the steps. The queue's order is L1's. A shielded machine whose payments arrive this way has one possible next state
for any prefix of its queue: every operator that folds it proves the same transition.

- **Who may be routed to.** A machine takes routed facts only of the fact program its creator named at `create`
  (`Hub.accepts`, logged as `Accepts`). Routing is otherwise anyone's: without the gate, anyone could fill any
  machine's queue with entries its leaf cannot consume, and freeze it.
- **Same-root fold.** The operator projects each payment it pools into its machine's run as the route its next root
  makes, at the queue place that route will take, and proves the fold over it in the same root. Uncontended, the
  payment settles in one landing, as a witnessed transaction does today.
- **Contended.** A rival's messages land first and take those places. Our fold step skips; our facts still land and
  our routes still append, behind the rival's. Nothing about them is uncertain any more: the next fold, by anyone,
  is fixed by the chain. An operator about to send a root drops each route whose entry a queue already holds
  (routes are no part of the proof), so a payment two operators both pooled is routed once whenever the chain lets
  the second see the first.
- **Order rule.** A run takes a routed fact only before any batched entry (`Hub.stage` reverts with `LateFact`
  otherwise), and a batched step does not apply while a routed fact waits in the queue ahead of it (reason 4). So
  nothing an operator chooses can come between facts that have landed.
- **Queued-only runs need no staging.** The hub walks the queue from where the machine stands to the step's
  position and checks the accumulator itself. This is what lets a fold apply in the same call that routed its
  facts, and it saves option 1's first piece a staging call.

Only a genuine conflict races. A double spend lands two valid facts; the first in L1 order applies, the second
folds to a refusal, provably.

### Landed, unfolded: what a wallet may anchor to

The wallet anchors a fact payment to the root after the settled messages and then every queued message through the
last routed fact that has landed (`shieldedwallet`, `Machine::landed_ledger`). Those messages come before anything
batched whoever settles next, so the roots they make are at fixed slots, and the slot the payment names holds. A
posted deposit alone fixes nothing: a batched step may go before it for half an hour (reason 3 takes over only after
the deadline), so a payment anchored past an unrouted deposit could find its slot taken by another root, and be
refused with its nullifiers already public. The wallet does not anchor there.

The cost of this is the latency question. A payee can spend what a routed payment brings after one landing, without
waiting for the fold: the fold is fixed. Spending speculatively before the route lands is possible and safe for
funds, but a payment refused for its anchor publishes its nullifiers in the `Routed` log, which links it to its
retry. The wallet never does it.

### Totality

Queued entries are mandatory, so the shielded leaf consumes a fact entry whatever it holds. It applies the payment,
or proves why not, from one of these (`shielded::Unapplied`, numbered as the guest numbers them):

0. the first stream is not 1,456 bytes;
1. the word is not the fact of this message on this machine at this slot (another program, machine or slot);
2. the anchor's first cell is zero;
3. the history holds another root at the anchor's slot (the anchor never stood there, or not yet);
4. the first nullifier is in the list;
5. the second nullifier is in the list once the first is written (which covers the two being one);
6. the trees have no room;
7. the outbox cannot pay what the payment pays out.

Each contradicts one condition of applying, so no prover can refuse a payment that applies, and every refusal
leaves the kind as it was and moves only the inbox. The anchor's slot is bound in the fact for exactly this: a
root's absence from a positional history cannot be proven, but what stands at one slot can.

## What it costs

Measured on this branch at log inverse rate 1 (`crates/shieldedapp/tests/fact.rs`), one transaction:

| | cycles | time |
|---|---|---|
| payment fact proof (wallet, zero knowledge) | | 0.12 s, 286 KB |
| fact node (once a payment, any operator) | 2,719,248 | 2.27 s |
| fact leaf | 33,695 | 0.05 s |
| plain lift of the fact leaf | 2,753,147 | 1.29 s |
| witnessed leaf | 32,861 | |
| claim lift of the witnessed leaf | 5,332,854 | 2.44 s |

So the fact lane costs 2.27 s once and 1.29 s for each history the payment is proven in; the witnessed lane costs
2.44 s for each. The first proof is about as dear as today's; each reproof after a lost race costs about half. The
fact lane breaks even at the second history and wins from there. The 2.32M cycles quoted for the claim lift in
`docs/zk-join.md` are of the earlier stack, whose app was 12 of 64 pages; the app is 38 pages here, 37 on `dev`
(the fact lane adds one).

A refusal is cheap to prove: 1,862 to 6,337 cycles, and 17,929 for a second nullifier found spent.

On L1 (`contracts/test/Contention.t.sol`, a mock verifier): a root of one fact routed, 118,045 gas; two facts
routed and folded in the same root, 219,798. A routed entry's queue slot leaves its time zero, which writes no slot.
A staged fact entry costs what a whole message does, and its step 32 bytes of need. A checkpoint costs one step's
application, about 65,000 gas with calldata.

The real verifier changes the picture (`make test-contention`, local chain). Every root costs about 112.7M gas to
land, almost all of it verification: B's winning root 112,738,608, A's losing root 112,678,986, C's fold of the
copy 112,609,411. So the branch removes the reproof after a lost race, and the loser still pays a full landing to
state its fact and route a copy that a third root then pays as much again to fold into a refusal. On L1 a lost race
costs about two landings, not one proof. An operator that drops a route the chain already holds (`drop_routed`,
at plan time) avoids the copy; that path is not exercised end to end (below).

## How to check it

    cd contracts && forge test --match-contract Contention   # the hub: routes, rule F, needs, queue walks, checkpoints
    cargo test --release -p shieldedapp --test fact          # the guest: apply, each refusal, forged outcomes, costs
    cargo test --release -p replica --test facts             # the replica: routes, projections, staged facts, walks
    make prover                                              # the app id changed: rebuild the wallet's module
    make test-contention                                     # a payment as a fact, raced, folded from the chain
    make test-operator; make test-shielded-operator          # the lanes that were there, end to end
    make test-gossip SEAL_MS=0

`shieldedwallet send-fact <from> <to> <wei>` makes a payment as a fact against a running operator
(`/api/payment`; a page's `payment` frame).

`make test-contention` runs the whole on a chain. Alice's wallet hands a payment as a fact to operator A; B takes
its node from the facts topic. A builds a root; Bob deposits; B builds a root over the payment and the deposit. B's
lands first. A's lands after it: its fold step skips (the machine has moved), and its fact and its route land all
the same, so the queue holds a second copy of the payment. C, an operator told of no one, folds that copy from
chain data alone, and the machine does not move past it. Every operator, both wallets and the hub agree. The
check compares configurations; why the copy is refused (its nullifiers are spent) is tested in the replica and the
guest, not here.

When both operators were asked to settle the same run, the second root's first transaction reverted with
`SessionExists`: its verification session was already open. The cause is inferred, not shown: the plain proofs are
deterministic, so the two roots were probably identical. The root ids were not compared, and whether the losing
operator's landing state recovers once it reads the rival's settlement is untested.

Test state at the end of the night: `test-contention`, `test-operator` and `test-shielded-operator` pass.
`make test-gossip SEAL_MS=0` was stopped by the system for low memory after 76 checks, none failed; the checks
past that point, edited for checkpoints, have not run. `make test-facts` has not run.

## What is not done

- `test-gossip` past its 76th check and `test-facts` have not run on this branch (above).
- `test-contention` sends each root as built. An operator whose rival landed first drops the routes the chain
  holds when it plans its landing (`drop_routed`); the check never asks for a plan after the rival lands, so that
  path is tested in no end-to-end run.
- The page served from `artifacts/site-live` carries a replica module built 2026-12-10, before this branch: it
  does not follow `Routed` or `Accepts` logs.
- A staged fact entry's need is met by a fact stated in the same transaction. A root applied in parts states its
  facts in its first part, so a step in a later part finds the fact neither in transient storage nor recorded, and
  skips. Routing does not have this problem; the operator routes by default.
- The page (`site/`) knows the new selectors and nothing else of fact entries. Ark's wallet does not make fact
  payments.
- The tracked fixtures under `artifacts/hub` predate the branch. They still land (every forge test passes); they
  are not regenerated.
