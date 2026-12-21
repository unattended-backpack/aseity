# Parity with dependencies: decisions made overnight

Branch `parity`, opened 2026-12-11 from `dev` at `44476b0`. Tim asked for the
work before going to bed and asked that every decision needing his input be made on best judgment and written here for
his review. Each entry says what was decided, why, and what it would take to reverse.

Tim reviewed D5 to D10 with me on the afternoon of 2026-12-11. What he decided is marked **Tim** in each entry, and the
work it led to is in D16 to D19. Entries D7, D8 and D10 are revised to the branch as it now stands.

The gaps are numbered as in the conversation of 2026-12-11: 1, facts versus transitions (order-free aggregation); 2, who
can take part (a program with no machine); 3, width per settlement (`MAX_STEPS = 16`); 4, cost floor and synchrony;
5, changing the aggregator.

## D1. What "gap 4" means here

My answer of 2026-12-11 used "gap 4" twice. Section 4 was the cost floor and synchrony; the facts-lane bullet then said
the lane lets contracts consume results "without becoming hub members" and labelled that gap 4, while the next sentence
said the lane does nothing for the cost floor or synchrony. Tim asked for gaps 2, 1 and 4 closed, following that list.

Decided: gap 4 is read as the consumption path, that any L1 contract can act on a settled result without being a hub
member. The cost floor and synchrony are not closed on this branch: on Fusaka they need the protocol (leanPCS and
`MULFIELD`), or a protocol change of ours that Tim has held back for his word (folding the program opening into the
execution opening, a prime-field last proof). Nothing on this branch touches them.

## D2. Commits

The branch holds local commits, with no attribution trailer (Tim's global rule overrides the session's), and nothing is
pushed. A branch is what Tim asked for, and commits let him review the work step by step. To reverse: squash or drop
them.

## D3. The untracked `docs/`

`docs/` is untracked on `dev`. The worktree has a copy of it so I could read the design notes. Only this branch's own
documents (`docs/parity-*.md`) are committed; the rest stay untracked here as they are on `dev`.

## D4. Facts get a tag of their own, `hub/fact`

A fact's word is `hash(program id | fact | "hub/fact")`. I considered reusing the claim proof's word (`hub/prf`), since
a claim's proof already publishes `hash(id | c | hub/prf)` and needs no new wrapper. I did not: reuse would make every
shielded spend proof an L1 fact, and a consumer could read "this spend proof verified" as "this spend settled", which
it is not (nothing in the proof says the nullifier was unspent). A fact program is its own kind of program, under its
own wrapper (`crates/hub/guests/app_fact_main.py`), and no machine's proof states a fact. To reverse: one constant.

## D5. One fact node for plain and zero-knowledge proofs

The fact node takes a hinted flag and runs either upstream's plain in-guest verifier or our zero-knowledge one, then
evaluates the program's rows at the claim it leaves. One node kind (`g^4`), not two, to keep the join's bytecode small:
it grew by 135 instructions, from 430,847 to 430,982, inside its 2^19 padding, so a settlement's cost is unchanged.

Exposure that comes with it: a zero-knowledge fact has no plain leaf beside it, as a claim lift has. A flaw in our
zero-knowledge verifier (our own argument, under review by Tim's colleagues) would become a false fact that any L1
contract may act on, where today it could only corrupt a shielded machine. Tim may prefer zero-knowledge facts off
until that review is done: setting the flag to plain-only is a one-line guest change and a new program commitment.

**Tim:** no problem here. A zero-knowledge fact rests on our verifier as a shielded spend already does; the claim
lift's plain leaf is no safeguard against a flaw in it, as the paragraph above implies. There is one kind of fact, and
the prover chooses how to prove it: the word is the same either way, so no consumer can tell or should. Nothing
changes, and the entry needs no further thought once the branch is merged.

## D6. A fact names no machine, no domain and no chain

A fact holds of its program wherever it is read, so two hubs, or two roots, may state the same fact and both are right.
What a fact authorizes, and that it is used once, is for the fact program and its consumer to bind into the 32 bytes
(the leanPCS draft's "a proof is not tied to its transaction" applies word for word). The example consumer shows how.

**Tim:** reviewed with a worked example (one fact pooled by two operators, stated by two settlements, paid once by
the vault); no change.

## D7. A settlement is a tree (revised)

`Hub.settleTree(steps, facts, shape, claim, link)` reads a shape, one byte a node: 0 a step, 1 a fact, `b ≥ 2` a list of
`b - 1` children, each list at most 16 (`FANOUT`, the join's bundle width). The hub rebuilds the root's word from it
and must consume every step and fact. `StepCount` means a settlement with no step and no fact. I chose a free shape
over a canonical tree alone so that roots proven apart (gap 1) can be joined without re-proving them: their shape is
whatever they were. The operator builds the canonical tree (groups of 16, nested; `hubsettle::canonical_tree`).

`FANOUT` mirrors `MAX_RECURSIONS = 16` in the recursive verifier we took from upstream (`crates/tree`), to which the
join's bytecode and grinding are sized. It bounds no width: bundles nest, two levels take 256 machines and three take
4,096, and each level costs one more round of bundle proving and nothing on L1. The verification of a root is flat in
the width: about 144M gas in 16 transactions for 20 machines and two facts, as for 4.

First version, overnight: `Hub.settle(steps, claim, link)` kept its signature over the canonical tree, and the
operator capped a settlement at 128 machines (`MAX_STEPS`), because applying it was one transaction of about 65,000
gas a step under the 2^24 cap. **Tim:** keeping the prototype's signature does not matter; drop `settle` (D16), and
remove the cap by applying a wide settlement in parts (D17).

## D8. The hub keeps a settlement's facts as a Merkle root

A settlement stores one word for all its facts: `factSets[root] = count`, where `root` is the Merkle root of the facts'
words, padded with zeros to a power of two, pairs hashed as `keccak256(l ‖ r)`. One `Stated(program, fact, root, index)`
event a fact. A consumer proves membership with a path (`isFact`), or anyone records a fact for good once
(`record`, about 25k gas) and then every consumer reads it with no path (`holds`). Storing every fact's word would cost
20k gas a fact on every settlement, paid by the sender for consumers that may never come; the root costs 20k a
settlement. To reverse: store the words in `_settle` and make `isFact` a lookup.

The facts are in the settlement's calldata and in its `Stated` logs, so anyone can rebuild a set and every path from
L1 alone, and the scheme adds no reliance on operators for data. Both are history, not state: once history expiry
(EIP-4444) drops a settlement's blocks from ordinary nodes, a path needs an archive, an indexer or the Portal network.
`record` is the remedy: it moves a fact into state for about 25k gas, and `holds` answers forever after. A consumer
that uses a fact once and soon, as the vault does, needs no record.

Revised: a settlement applied in parts (D17) states each part's facts as a set of its own, so one root may make several
sets. Paths are served by the operator (D18). **Tim:** reviewed; paths to be built (done, D18).

## D9. Operators take fact nodes, not fact programs

A page (or any client) proves its fact program, then proves the fact node itself with `hub::prove_fact` (about 0.2 s
plain, 0.65 s in zero knowledge), and hands the operator the node. The operator checks it under the join and needs
neither the program nor its proof. Taking fact programs would have the operator compile and run arbitrary guests
for anyone; taking nodes costs it one verification. The `fact {node}` frame is the intake, in the same bytes as a
message's proof (`hubsettle::node_bytes`, moved out of the operator so clients make the same bytes).

## D10. Every pooled fact goes into the next settlement (revised)

Facts depend on nothing, so an operator states all it holds whenever it is asked to settle, beside whatever machines
move, and a root with facts and no machines is a settlement of its own. There is no fee and no selection: the pool is
capped at 256 facts (`MAX_FACTS`), and a node is at most 2 MiB. The pool holds facts already proven, by their clients
(D9), waiting for a root; the operator only bundles them. The cap bounds the pool's disk and memory (about 77 MB at
300 KB a node) and what one peer may make us fetch; it was my pick, not a measurement. Since D17 it bounds no
settlement: a root states every pooled fact and applies in as many parts as they take (D19). A root that states facts is never stale: the operator,
the landing script and the page all treat it as worth sending while its facts are not stated, even when every machine
in it moved elsewhere. A fact the hub states, by whichever operator, leaves every pool: the watcher reads `Stated`
logs. A root with machines counts as landed by its machines alone: since every operator holds every fact, another
may state a root's facts alone while its machines still wait, and that root must stay ready to send.

What this leaves open: who pays for a fact's settlement, and what keeps junk out of a pool that is free to fill.
Today the sender of the settlement pays, as for messages; a fact adds 3k to 4k gas to a root's fixed 110M. The real
exposure is the pool: anyone can fill every operator's pool with valid, worthless facts, and gossip spreads one
submission to every operator. **Tim:** set fees and rate limits aside for now.

## D11. Facts gossip on one topic per hub

`pcs/<chain>/<genesis>/<hub>/facts`. An operator that takes a fact announces its word; a peer that lacks it asks for
the node by request (the node is more than a topic carries) and checks it; a peer that joins asks for every word its
peer holds. A peer that sends a node that proves no fact is distrusted, as for a bad proof. So every operator ends up
holding every fact, and any of them states it: two operators holding different facts converge without either having
to wait on the other. Two operators may then settle the same fact in different roots; both are true, and the second
costs its sender a fact set the hub already has (D6).

## D12. What gap 1 closes, and what it does not

Closed: the hub settles any tree, so bundles proven by different provers at different times are joined under one root
without either being proven again (the `wide` fixture: two halves of ten machines and a fact each, proven apart, one
settlement). Facts are order-free end to end: proven by anyone, pooled by any operator, settled in any order beside
anything.

Not closed: machines stay ordered. A machine's step still starts where the hub holds it, so two operators cannot both
settle steps of one machine from the same start; that is the nature of a state machine, and 8288 has the same rule for
an account's nonce. Operators do not yet trade proven bundles with each other (the prover can wrap a peer's bundle,
`Tree::List(.., Some(proof))`; the operator asks only for leaves and spans today). That is the next step if Tim wants
operators to split one settlement's proving between them.

## D13. The page treats a root of facts as landed when its own last transaction lands

The page detects a landing by the machines it moves. A root of facts alone moves none, so the page counts it landed
once it sent the last transaction and the transaction succeeded. The operator's own detection reads the hub
(`factSets`) and does not rely on the page. Tim does live QA of the page; it is checked with `npm run check` only.

## D14. Fixtures

`artifacts/parity` holds three roots made by `hubsettle parity artifacts/parity 1337 <hub> <vault>`: `wide` (20
machines and two facts, two bundles proven apart), `canonical` (17 machines in the canonical tree) and `facts` (one fact
alone). They were not proven again for D16 to D18: the proofs are the same, and the tests build the parts they apply
from the steps and shapes (`contracts/test/Parity.t.sol`). A `land.json` written now also carries `top` and `parts`. The hub is at `0xa513e6e4b8f2a923d98304ec87f64353c4d5c853` and the vault at
`0x2279B7A0a67DB372996a5FaB50D91eAA73d2eBe6`, both placed by `deployCodeTo` in `contracts/test/Parity.t.sol`. The
join's program commitment changed (the fact node), so `artifacts/hub` was proven again and its `portgen` outputs
regenerated.

## D15. `make test-gossip` fails on `dev` as on this branch

At the second race ("a settlement that lands while A is proving"), A's root is refused as stale: `FAIL A settle: stale:
other settlements moved every machine first`. On 2026-12-11 it failed 2 of 2 runs on `dev` (`44476b0`) and 3 of 5 on
`parity`, always there; every other check passed. The fault is older than this branch and I left it alone. My guess,
not confirmed: A closes its root over the leaf C settled before it sees C's settlement, so the root starts where the
hub no longer holds the machine. `make test-operator`, `make test-shielded-operator` and `make test-facts` pass on `parity`.

## D16. `settle` is gone

**Tim** decided it. `Hub.settle(steps, claim, link)` and the `publicInput(steps, claim)` and `canonical(n)` views it
needed are removed; `settleTree` is the one call that settles a tree whole. The hub builds no shape: the operator and
the tests do (`hubsettle::canonical_tree`, `contracts/test/Shapes.sol`). `contracts/test/Hub.t.sol` settles its
fixtures by `settleTree` in the canonical shape, and the page no longer accepts `settle`'s selector.

## D17. A wide settlement lands, then applies in parts

**Tim** approved the design; the details below are mine.

What limited width was never data: it was the one transaction that writes every machine's state. Staging the data
across transactions first would not help, since the landing transaction would still loop over every machine; holding
it in storage would cost more than the calldata it saves. A root's public input depends on its tree's top word and its
claim alone (`Codec.publicInput(iv, [top], claim)`), so the hub can check a verification before it sees a step.

- `Hub.land(top, claim, link)` checks the verification of the root over the tree of top word `top` and keeps
  `landed[top]`, logging `Landed(top)`. It moves nothing. About 43k gas.
- `Hub.applyPart(top, steps, facts, shape, levels)` applies a part. A part is any run of neighbouring subtrees under one
  list: its shape may leave several words side by side (`_forest`), which go at `levels[0].place` onward in the lowest
  list; each list's word goes at the next level's place, up to `top`. Each level is a `Level { bytes32[] words; uint256
  place; }`, with the part's own places left zero (the hub overwrites them). It reverts with `NotLanded` unless the
  levels lead to a landed top, with `BadShape` on a list of more than 16 or a place the part's words do not fit at, and
  with `NothingSettled` if no step applies and there is no fact. The name is not `apply`, which Solidity reserves.
- `settleTree` stays for a tree that fits one transaction: one call checks the verification and applies all of it,
  with no `landed` write.

Why a part needs no new safety rule: each step already applies or is skipped on its own (`hindrance`), so a tree
applied in part is a tree some of whose steps were skipped. A part applied twice skips every step the second time; a
part never sent leaves its machines for a later root, which settles them from where they stand. The one order that
matters is a machine with two steps in one root: its parts must apply in the tree's order, which the lander keeps. The
operator never lists a machine twice.

Splitting is the prover's (`Tree::parts`): the whole tree if it weighs at most `PART_GAS = 8,000,000` by
`STEP_GAS = 65,000` a step and `FACT_GAS = 4,000` a fact; otherwise greedy runs of neighbouring children, and a child
too heavy for one part is split the same way. Half the 2^24 cap leaves room for the estimate's error and the levels.
So a canonical tree takes parts of up to 112 machines (seven bundles of 16). `land.json` lists the parts (`top`,
`part_count`, `parts[]`), and the landing script (`HubLander.sol`) sends `settleTree` for one part, or `land` (unless
the tree landed) and then each part the hub would still take. Each part states its facts as a set of its own, which the
operator tracks (`Record.fact_sets`).

The operator no longer caps a settlement (`MAX_STEPS` is gone), nor does the page (`limits.machines` is gone from the
`hello` frame). The page allows a root up to `64 + 2 × steps + facts` transactions, where it allowed 64. The width of a
settlement is now bounded by proving time alone, which grows by one bundle level per factor of 16.

When the operator counts a root landed: once any of its machines moves (as before), and, if it states facts, once the
hub states them. The tree lists facts last, so they come in the last part; a sender that stops after the first part
leaves the root held, its facts pooled, and `plan {id}` names what is left (the end-to-end test stops after the first
part to check it; the first version of this branch dropped the facts there, which a review caught before the report). A root of
machines alone counts as landed once any machine moves, so if its sender stops part way, the machines of the parts not
sent settle in the next root, from where they stand. Requiring every part applied instead would leave a root with a
skipped step "not landed" for good and block the next settlement.

Measured: forge, the `wide` fixture applied in two halves: `land` 42,723 gas, `applyPart` of ten machines and a fact
599,627 gas. On reth (`make test-facts FACT_MACHINES=130`): a root of 130 machines and two facts was
ready 83.4 s after asking and landed in two parts, as split: `land` 74,533 gas, then 112 machines in 6,984,512 gas
(about 62k a machine) and 18 machines and the two facts in 1,189,980; 150 transactions and 124.5M gas in all, of which
130 stage the machines' runs. Every machine moved, and the vault paid on both facts, one by a path an operator served.

## D18. Fact paths, served by the operator

`hubsettle::fact_root(words)` and `hubsettle::fact_path(words, index)` build a set's root and the path `Hub.isFact`
climbs. An operator answers `path {program, fact}` with `path {program, fact, root, index, path}`, which is what
`isFact`, `record` and `FactVault.pay` take. It reads the chain on each request and keeps no index: it scans the
program's `Stated` logs from the newest block back, a `log_range` at a time, takes the newest statement of the fact,
and reads the rest of that set from the same block by its root (an indexed topic). It checks that the set's logs add up
to the root before it answers. An index built while watching would miss settlements from before a restart, since the
watcher reads on from where it stopped; the scan costs a few `eth_getLogs` calls per request. Any operator answers for
any fact, whoever settled it.

## D19. The pool cap and the settlement's limit

Before D17 I proposed giving the pool and the settlement separate limits, so that a full settlement would leave the rest
of the pool waiting rather than refuse new facts. D17 made that moot: a settlement has no limit, so it takes every
pooled fact and splits into parts as they require, and a full pool drains at each landing. `MAX_FACTS = 256` stays as
the pool's own bound (D10). Raising it costs only disk, memory and bundling time; nothing on L1 bounds it.


## D20. One standard for every machine (Tim)

Tim asked on 2026-12-11 for value to flow into machines and out of them, and for the way it does to be general: a
standard any future kind adopts by supplying leanVM code, private or public, so that every machine keeps a trustless
inbox and outbox and shares the hub's post-quantum proving. Brainfuck, coins and shielded coins all move onto it, and
all three take the same entries: posted on chain or aggregated off it, public or private. Facts, transparent or
zero-knowledge, can be stated about any machine. He decided:

- **One vault per machine.** A shared escrow adds no privacy: deposits and exits are labelled by machine on L1, and a
  machine's solvency must not rest on another's. Privacy lives inside a shielded machine.
- **Posting goes through the vault alone.** The machine's creator is its only poster, and the standard creator is a
  vault that anyone may call, with or without ether. Every queued message commits to the L1 account that sent it
  (its origin) and the value it carried; a message with no value is an ordinary message. There is no second path.
- **Any contract may create a machine.** The hub believes the origin and value its creator gives, and a creator that
  lies does so only to its own machine about money it alone holds. A user, or the page, trusts a machine whose creator
  is the standard vault's code.
- **Exits are an append-only outbox inside the configuration**, and a permissionless `pin(machine)` keeps a
  configuration on chain for the vault, and for facts, to read.
- **Values are wei, as `uint256`.** Exact Ethereum values in commitments, exit leaves and the machine's `held`. Each
  kind chooses how wide its own arithmetic is.
- **Brainfuck refunds every deposit.** It takes no value, which makes it the plainest example of the standard.
- **Availability is not part of the standard.** What a kind publishes so that others can keep driving it is the
  kind's own business, enforced by its own proof. Nothing checks it generally, and a prividium is an acceptable kind.
- **A private message may span several zero-knowledge proofs**, joined by commitments to hidden intermediate states,
  so that a private Brainfuck message keeps the public budget. This is general for every kind and is built last.
- **The operator and the page follow later.** Until then their end-to-end tests fail on this branch, by Tim's leave.

## D21. The standard, byte by byte

A word is 32 bytes, and in a guest two cells of sixteen bytes, each little-endian. A number on L1 is a `uint256`
written big-endian (`bytes32(n)`), an address is `bytes32(uint256(uint160(a)))`, and `H(a, b)` is `Codec.hash`, the
Keccak-256 of two words. A guest that does arithmetic on a number reads its bits from the two cells in that byte order.

**Queued messages.** `Hub.create` records the caller as the machine's creator. `Hub.post(machine, origin, value,
first, second)` reverts with `NotCreator` unless the creator calls it, and commits to

    H(H(flat(first), flat(second)), H(origin, value))

`Posted` logs the origin and the value beside the streams. The hub holds no ether: the value is what the creator says
it holds for the message. A message staged whole is still `H(flat(first), flat(second))` and a witnessed one
`H(flat(first), WITNESSED)`. Neither can pass for a queued one: the queued commitment's left half is the hash of 64
bytes where a whole entry's is `flat` of at least 304, and its right half would have to equal the tag. So a staged copy
of a deposit's bytes is an ordinary message of no origin and no value, and no kind needs a rule for it.

**The envelope.** Every kind's configuration hash is

    H(H(app, inbox), H(held, H(outbox, exits)))

where `app` is the kind's own word, `inbox` the accumulator the hub already checks, `held` the wei deposited and not
paid out, `outbox` the root of the outbox and `exits` how many exits it holds. A kind decides what `app` is; the rest
is the library's.

**The outbox.** A Merkle tree of depth 32. Exit `i` is the leaf at index `i`, `H(to, value)`, where `to` is the address
paid. An empty leaf is the zero word, and an empty node at height `k + 1` is `H(z_k, z_k)`. A machine starts with
`outbox = z_32` and `exits = 0`.

**The library.** A kind computes the digests of a message's two streams, as each does now, and hands them to the
library, which:

- reads from the prover whether the entry is queued, whole or witnessed, and for a queued entry its origin and value;
- computes the commitment above and folds it into `inbox`, so that the hub's check of the accumulator binds what the
  prover said;
- adds a queued entry's value to `held`, and gives the kind the entry's kind, origin and value;
- on a kind's request for an exit of `value` to `to`, appends `H(to, value)` at index `exits` if `value` is at most
  `held`, and subtracts it; otherwise it makes no exit and tells the kind so.

The library asserts nothing a poster controls, so no message halts a machine. It promises two things to every vault:
the exits of a machine never add up to more than was deposited into it, and each exit is at a fresh index. What a kind
does with a deposit is the kind's.

**The hub's other new call.** `Hub.pin(machine)` sets `pinned[machine][configuration]` for the machine's current
configuration and logs `Pinned`. Anyone calls it, and a vault or a fact reads only pinned configurations, since the
current one moves with every settlement.

**The vault.** `MachineVault`'s constructor creates its machine of the kind given, from the envelope of the kind's
genesis word with an empty inbox, outbox and `held`, so the machine's creator is the vault. `post(first, second)` is
payable and posts with `msg.sender` as the origin and `msg.value` as the value. `withdraw` takes a pinned
configuration's preimage, an exit's index, `to`, `value` and path; it checks the path to the outbox root and that the
index is below `exits`, marks the exit spent and pays it. It pays `to`, or whoever `to` names when `to` itself calls,
so a contract that cannot take ether is not stranded. A payment that fails reverts and leaves the exit unspent.

## D22. The shielded machine on the standard

The shielded machine keeps its circuit and changes what a note is and how value enters and leaves it. Mint and
supply are gone: every wei in the machine came through its vault, and `held` is the whole supply.

**A note.** `cm = H(inner | value | rho | "shld/note")`, where `inner = H(owner | rcm | "shld/inr")` and `value` is a
16-byte big-endian cell below 2^128. The inner commitment is what a depositor posts: it names the note's owner and
hides them, so a deposit shows its value and its L1 sender and nothing of who holds the note.

**A deposit.** A queued message whose first stream is 32 bytes (an inner commitment), that brings wei below 2^128,
while the tree has room for two slots. The machine makes the note `(inner, value, rho)` with
`rho = H(domain | accumulator before the message | "shld/dep")`, so no two deposits share a `rho` and no depositor
picks one. A deposit takes two slots, the note and an empty one, so the history root stays at `count / 2` as a
transaction's does. Any other message that brings wei is paid back to its origin through the outbox; one that brings
nothing moves only the inbox. A deposit's note travels in no ciphertext: its owner keeps the `rcm` and finds the note
by its commitment.

**A payout.** A transaction publishes `to` (an L1 account, or zero) and `value`. Its proof shows that the spent notes
hold the outputs plus `value`; the leaf asks the outbox for the exit and asserts it was made. A transaction whose
payout exceeds `held` does not apply (`Refusal::Exit`), and no leaf consumes it.

**What a kind computes.** D21 says each kind computes the digests of both streams. The shielded kind loads its first
stream and is told the second's digest, since a whole or queued message's second stream means nothing to it. The
library therefore refuses the witnessed tag as a whole message's second digest: told the tag, a prover could take a
transaction's message as a whole one under the same commitment and apply nothing. The first digest a kind always
computes; with both told, a whole message could stand for a queued one.

**Value end to end.** `Hub.t.sol` creates the session's five machines through vaults and posts every message
through them with real ether. After four proven roots settle, it pins each configuration and pays every exit by a path
it builds itself, apart from the prover's tree: Brainfuck's refund of the ether sent with a message, Alice's withdrawal
of 50 from machine 1 and Carol's payout of 10 from the shielded machine. Each vault ends holding exactly its machine's
`held`. `HubSession.s.sol` holds no key for the session's origins, so it stays the machines' creator and states each
origin and value to `Hub.post` itself.

**What still breaks.** The operator's and the page's end-to-end tests read shapes the standard changed. They come next.

## D23. Facts about a machine

A fact about a machine is `H(configuration, statement)`. Its program opens the configuration with the standard's
`as_hash`, from the kind's word and a ledger it is told, and proves the statement of the kind's word. It is any fact
program under the existing wrapper, so it is proven plainly or in zero knowledge and the join states it as any fact.
Fact programs are compiled with the standard ahead of them, so no machine program changed and no fixture's program id
moved.

**What the reader checks.** The proof knows nothing of L1. `contracts/src/hub/MachineFact.sol` checks the rest:

- the hub stated the fact (`isFact`);
- the configuration is the machine's;
- the machine is of the kind the program reads. A program that reads one kind's word misreads another's.

**The machine is the reader's.** Any contract creates a machine of any kind from any genesis, and a coins machine's
creator can write any coin into its genesis. So the reader fixes the machine it trusts, by index, and never takes it
from its caller. `Hub.t.sol` shows such a forged machine reading true.

**Two readings.** `heldAt` asks that the hub pinned the configuration: the statement held there, at some point of the
machine's history, and a pin is forever. That suits what only grows, as an outbox does. `holdsNow` asks that the
machine stands at the configuration now, which suits what may be undone, as a coin that may be spent. `Hub.t.sol`
reads one fact both ways before and after the coin is spent.

**The first program.** `crates/coinsapp/guests/holding.py` states that a coins machine's configuration holds the coin
of id `id` for key `key` with `value` wei: the statement is `H(id, H(key, value))`, and the coin's leaf climbs the
256-deep tree of coins to the kind's word. It is a reading of public state, so anyone proves it of any coin. Proven in
zero knowledge it costs 2,351,486 cycles as a fact node. `hubsettle::fact_proof` proves any fact program from its own
witness; the lock uses it too. The hub session states one such fact in a root of its own, `holding`, about machine 1
as the second root leaves it.

**The shielded fact.** `crates/shieldedapp/guests/reserve.py` states that a shielded machine's configuration holds
a note worth at least `floor` wei, unspent, and says nothing of which note or whose. It is compiled after the shielded
guest and uses its functions, so the note, the commitment path and the nullifier's low leaf are checked as a
transaction checks them. Its statement is `H(payload | floor | tag | "shld/rsv")` with `tag = H(key | rho | payload |
"shld/rsv")`:

- the nullifier is derived from the spending key, so "unspent" is the owner's alone to prove;
- the note is proven under the commitment root of the configuration itself, and its nullifier absent from that
  configuration's nullifier tree;
- the payload is the reader's to build, as the lock's is, so the fact is used where it was meant to be;
- the tag is the same for one note under one payload and differs across payloads: a reader that keeps tags refuses
  one note behind two facts of its payload, and no two readers link a note between them;
- the tag is of the key and `rho`, which no one else knows. A first version took it of the nullifier, which the
  transaction that spends the note publishes: once spent, anyone could have named the note behind every fact it
  backed. A review caught it before it was used;
- the note is under the commitment root whatever its value. A spend lets a note of value zero skip the tree, which here
  would let anyone state the fact at floor zero holding nothing;
- the trace's shape is the same for every note, which the test checks by cycles.

Proven in zero knowledge it costs 3,010,585 cycles as a fact node. `crates/hubsettle/tests/machine_fact.rs` refuses it
for a floor above the note, under a key that is not the note's, and once the note is spent, the last with every other
hint honest at the configuration after.

## D24. Private messages in segments

A message whose private part is too long for one zero-knowledge proof runs in segments. A segment is a leaf that names
a claim and a zero-knowledge proof of the kind's program that makes it: the hub's claim lift verifies the two together,
and the segments of one message are leaves of one machine, which the hub's chain links as it links any. The hub did not
change. What the standard adds (`as_running`, `as_segment`, and `aseity::running`, `aseity::segment`):

- **The running word.** Between two segments the kind's word is `H(public | hidden | "pcs/runs")`: the word the
  machine stood at when it took the message, and a commitment to the run so far, blinded by whoever runs it. No proof
  but the next segment's opens it.
- **The claim.** `H(domain | before | after | first | carries | role | "pcs/segm")`, the role 1 if the segment takes
  the message plus 2 if it ends it. The plain leaf checks nothing of the run: it acts on the role (a first segment takes
  the message from the inbox as a witnessed entry, of a first digest it computes from the stream it loads), and the
  proof holds each word to the form the role says.
- **No settlement leaves a machine partway through a message (Tim).** A machine at a running word can be moved by no
  one but the run's maker, who alone opens its commitment; staging and settling are anyone's, so a settled running word
  would let anyone freeze a machine, and every message queued to it after would wait in its vault for good. So a leaf
  that ends at a running word says so (the claim wrapper's eighth cell), and its statement's inbox is then
  `H(inbox, "pcs/runs")` (`aseity::unsettled`). The chain carries the last child's inbox up, so any span that ends
  partway through a run states it. The contract applies a step only if a run staged from where the machine stands
  consumed exactly the inbox the step states, and no run consumes that one: the run settles whole or not at all. The
  join and `Hub.sol` did not change. The guarantee rests on two things a later path must keep: every write of a
  machine's configuration goes through `_apply`, which checks the staged run (`_hindrance`); and every word folded into
  a run's accumulator is a commitment the contract hashes from bytes, so none is the tag word `"pcs/runs"`. A step
  that ends partway is skipped while the rest of its root settles; a new tag carried by the join would have made the
  whole root fail to verify instead.
- **An abort, first built and then dropped.** A leaf that took a running word back to its public word needed the
  hidden commitment, which only the run's maker knows, so it guarded nothing. A review caught it before Tim chose; it
  is gone. The other repair, publishing every commitment on chain so anyone could abort, was not taken.

**Brainfuck is the first kind to use it** (`crates/machine/guests/private.py`, `crates/machine/src/private.rs`).
Brainfuck now compiles under the claim wrapper, so its program id moved and every fixture was proven again.

- **What is private.** The program and the input. What the program prints stays private too: the machine's output is
  left as it was.
- **What is public.** The message's first stream is its residue: the tape the run leaves, from cell zero to the last
  cell that is not zero. The configuration after is that tape, with the output, the inbox word and the counters of the
  configuration before, and the program's and the input's roots zero. So anyone who follows the chain drives the
  machine after a private message. Availability is no rule of the standard (D21); it is Brainfuck's own.
- **How the residue is held to the run.** The first segment's leaf loads the residue as an input's tree padded with the
  zero cell's leaf, which is the tape's tree, and carries its root in the claim. Each segment's hidden state holds the
  first digest and the root, so no segment of another message continues the run, and the last segment's proof asserts
  the tape it ends on is that root.
- **The chain's view.** On the standard a witnessed message to the reference machine is taken in one micro-step: the
  residue's tape, at once (`Machine::take_residue`). The replica follows it so, and `run_private` checks that the run
  it proves ends where that one micro-step does. Since a run settles whole, a settled witnessed message is always one
  that finished. A staged run does not enter the replica's run: its entries wait
  apart until a `Settled` log consumes them, so a private message no one proves never shows as run.
- **A limit.** A stream holds 32,767 bytes, so a run that leaves the tape's last cell not zero has no residue and is
  refused before it is proven.

**The budget is unchanged (Tim).** A private message runs under the same 65,536 micro-steps as any; it declares no
budget of its own.

**Segments are cut by weight.** `run_private` cuts as a public leaf is cut, by the witness's estimates of each
micro-step and each load (`STEP_WEIGHT`, `LOAD_WEIGHT`, `CHUNK_WEIGHT`), at `SEGMENT_WEIGHT`, 6,000,000 cycles. A
segment's zero-knowledge proof held 7,238,068 cycles of a tight loop and refused 8,444,340. The estimate is the
dearest micro-step's, so the cut is safe for any program: a segment of nothing but input reads, the dearest, runs
5,682,025 cycles, and a first segment that also loads a 12,000-byte program 5,657,661. A cheaper program uses less of
its proof (a tight loop, 2.5M cycles a segment), so a whole budget takes 16 segments. The test is ignored by default
for its time (`segments_cut_by_weight_fit_one_proof`).

**The run's length is public (Tim).** A proof's size follows the micro-steps it runs, and a finished run takes no more,
so the count of segments and their proofs' sizes tell roughly how long a private message ran. Hiding it would mean
proving the whole budget for every private message. What is private is the program, the input and the output; how
long the run took is not.

**Measured.** A segment's claim lift costs the operator 3.9M cycles, against 1.9M for a plain lift. A plain micro-step
costs about 1,400 cycles in a leaf, so a lift per segment saves the operator little over proving the run itself:
lifting is where the work goes. Only when the poster also proves the lifts and the chain over them, which anyone can,
does the operator's cost stop following the run's length: it then verifies one node.

**Tests.** `crates/hubsettle/tests/private_brainfuck.rs` proves a run of three segments, chains it to the machine's
own span, and goes on from its residue with a public message; a run of one segment; and residues empty and past one
chunk. It refuses, each beside a
control that proves: a state that is not the one sealed, a middle segment taken first, a run ended before it is over
(the idle check alone stops it), a residue that is not the tape, a segment twice, and a leaf that ends partway yet
states the inbox itself. Removing the idle check or the tape check makes its test fail. The session's fourth root
carries a private message to machine 2, in segments, and `Hub.t.sol` settles it; the session's `midrun` root ends
after the first segment, and `Hub.t.sol` shows the contract skips it with its run staged, then settles the whole run.


## D25. A kind is a trait; the operator and the page are general

**Decision (Tim).** A kind of machine is compiled into the operator behind a trait and registered by its app id. A
kind will later run as a process of its own, so the host never reaches into a kind's own types: the follower half
passes bytes, words, JSON and string errors. The prover half does not yet: `prove_leaf` takes the `Plan` and a
`Report` and returns a `NodeProof` (each has a byte form, which a process boundary will carry), and a kind's name is
a `&'static str`. The standard's own types cross both halves (`aseity::Posting`, `aseity::Entry`, the commitments),
which every kind shares.

**Two halves.** The follower half lives in `replica` and builds for wasm32: what a page and an operator need to
follow a machine. The prover half lives in `huboperator`: what an operator needs to prove one. The follower half
pulls in no prover.

```rust
// replica::kind
trait Kind {                       // one a kind, in a registry by app id
    fn name(&self) -> &'static str;
    fn app(&self) -> Word;          // the program's id
    fn genesis(&self) -> Word;
    fn counts(&self) -> Counts;     // Messages, or Steps (Brainfuck's micro-steps)
    fn start(&self, domain: &Word) -> Box<dyn Follow>;
}
trait Follow {                     // one a machine
    fn push(&mut self, taken: &Taken) -> Pushed;   // Consumed { end, after, accumulator, view, alarm } or Refused
    fn consumes(&self, taken: &Taken) -> bool;      // whether a projection may take it in
    fn configuration(&self) -> Word;
    fn tip(&self) -> Value;                         // the machine's view, for a page
    fn locate(&self, run: &[Taken], after: &Word) -> Option<u64>; // inside a message, for Steps
    fn query(&self, what: &str, argument: &Value) -> Value;      // a kind's own questions (coins: what a key owns)
}
// huboperator::kinds
trait Prove {                      // one a machine, standing where the hub is settled
    fn feed(&mut self, posting: Posting);           // the run's next message
    fn at(&self) -> u64;
    fn configuration(&self) -> Word;
    fn run_to(&mut self, end: u64) -> bool;          // unproven: to check a kept proof or a peer's span
    fn prove_leaf(&mut self, domain: &Word, limit: u64, plan: &Plan, report: &mut Report)
        -> Option<Result<NodeProof, String>>;        // one leaf, never past the end of a message
}
fn admit(domain, first, second, witnessed) -> Result<(), String>;  // a message off the chain, before the pool
fn witness_cap(witnessed) -> usize;
```

**One record a message.** The replica keeps every kind's run as one list: the message taken, the accumulator after
it, where it starts and ends, the configuration after it, and the kind's view of it. A kind that counts messages
starts message `k` at `k` and ends it at `k + 1`; Brainfuck counts micro-steps. The boundaries, the unsettled count
and the count consumed by a position are then one computation for every kind, where today each is three.

**The standard is shared.** Creating a machine through its vault, posting through it with ether, exits, pins and
withdrawals, private messages brought proven, and facts about a machine are the host's, once, for every kind.

**The hub's `Created` log names the creator (Tim agreed).** A reader of the logs alone then knows where to post. A hub
deployed before logs the old topic, and a replica built after does not follow it: breaking changes are allowed while
this is a prototype.

**No deposit off the chain (Tim agreed).** A post straight to the inbox is L1's force-inclusion; a deposit is posted
through the vault, holding its wei, and the operator refuses one handed to it off the chain.

**What a fourth kind still touches.** Its two `kinds.rs` impls and its page plugin, and besides them: the registry's
constructors (`Settings::of_apps` in the replica, `kinds::KINDS` and `settings()`'s app ids in the operator,
`hubsettle kind`); the Brainfuck name in the operator's `span_of`; the coins helpers of the wasm module
(`Replica::owned`, keys, transfers), which are a page plugin's and live in the shared module; the state's `limits`,
which name Brainfuck's budget and the coins signature's length; and `machine::MAX_BYTES`, the standard's longest
stream, which lives in the Brainfuck crate. Not a kind's but still kept thrice: a set of facts' path, in
`hubsettle::fact_path`, the operator's `facts.rs` (which reads `Stated` back itself) and the replica. Each is a step to take when a fourth kind comes, not before.

**Built.** The replica follows every kind behind `Kind` and `Follow`, its state for the session unchanged byte for
byte. The operator proves every kind behind `ProverKind` and `Prove`, admits off the chain through the kind, and
refuses a deposit handed over off the chain: a deposit holds the wei it mints, which only a post through the vault
brings. The page posts through the machine's vault, once it has checked the creator is a vault of this hub and
machine (`hub()`, `machine()`), so no wei goes to a creator that is not. The four end-to-end tests run on machines
their vaults created: operator, shielded, gossip and facts. `HubSession.s.sol` lands all four roots on a chain.

**Order.** The operator's end-to-end test first, on machines its vaults create; then the replica behind the trait,
with its state for the session unchanged byte for byte (`artifacts/hub/replica.json`); then the operator, the wasm
module and the page; then the standard's parts.

## D26. Exits, pins and facts read back

**The replica opens every configuration.** `MachineVault.withdraw` is shown the configuration opened: the kind's word,
the inbox, the purse, the outbox's root and its count. A kind tells the host its word and its standard ledger
(`Follow::app`, `Follow::standard`), and the host keeps the opened configuration beside each message's record, and the
genesis's. A configuration inside a message, which only a kind that counts micro-steps settles at, is opened by running
the kind again to that position (`Follow::envelope_at`); Brainfuck does. The replica raises an alarm if a kind's
configuration does not hash to what the standard opens.

**The outbox keeps what it owes.** `aseity::Outbox` keeps each exit's account and wei beside its leaf, since a
withdrawal shows both and a leaf hides them. Every kind exits through `aseity::Ledger::exit`, so this is the standard's
once. No guest reads it.

**Pins are followed.** The hub's `Pinned` log is one of the replica's topics, and a pin is kept on its machine. An
exit is shown under a pinned configuration when the configuration holds it: its path is built over the first `exits`
of the outbox, which is the outbox as it stood there, since an outbox only grows. A pin's configuration is opened
once, when its log is taken: it hashes to the configuration, so it stays right whatever the run becomes. The page
pins where a machine settled, lists its exits with whether the vault paid each (`paid(i)`), and withdraws one under the last pin holding it,
to the connected account. The operator test posts 7 wei to Brainfuck, pins after the settlement, withdraws the refund
to a payee the exit's account names, and is refused a second time.

**Facts read back.** The replica follows `Stated` and keeps each set of facts whole by its root. Given a program, a
configuration and a statement, it finds the fact `H(configuration, statement)`, its set, its place and its path
(`Hub.isFact`'s), and the machines a settlement took to the configuration (never one a machine is only projected to reach), each
pinned there or not and standing there now or
not: what `MachineFact.heldAt` and `holdsNow` read. The page has the reader under each machine. The session test states
its holding fact about machine 1 in a set of two and reads it back before and after the configuration is pinned; the
forge test reads the same fact on the chain.

## D27. Private messages through the vault, for every kind (Tim)

*Superseded in part by D28 on branch `escrow`: the unopened refund and the reveal that reorders the run give way to
an escrow that a reveal claims at the tip.*

*Superseded on branch `posted` (2026-12-14, `docs/posted-build.md` item 46): Brainfuck and Coins have no private
lane past commit and cancel, and a shielded reveal is a posted batch entry.*

**Decided (Tim).**

- A private message may be posted through the machine's vault, holding wei, as any message: censorship resistance
  and value for private messages, on every kind of machine. Its streams on L1 are a hiding commitment to what it
  hides; the run's first proof opens the commitment and takes the queued entry; what the run makes public is published
  when it is staged.
- The poster brings one node: the segments' proofs lifted and chained. The operator verifies one proof, whatever the
  run's length. Measured on one full segment: its proof is 387 KB and proves natively in 13 to 15 s; lifted it is a
  node of 313 KB (4.0M cycles, 2.25 s); a node verifies in 27 ms. Sixteen raw segments would be 6.2 MB and 36 s of
  lifting at the operator.
- A run proven from a configuration the machine has left is refused, and the poster proves it again. No reservation:
  sequencing is already anarchic, and contention wastes work either way.
- Built in general: the standard's part (the entry, the commitment, the running word, admission of a proven node) is
  the host's and every kind's; a kind supplies only its own program's private run.

**No priority (Tim).** A queued private message must never freeze its machine, so anyone takes it unopened, and the
standard refunds its wei to its origin. Whoever settles first decides: a poster whose run is beaten to the queue gets
the wei back and posts again. No lapse period: nothing stalls the queue behind a private message.

**Every kind (Tim).** The standard's: the private entry (a queued commitment and a witnessed reveal of what the run
makes public), the unopened refund, admission of a proven node, the follower and the page. Each kind's: its private
run, the program and its public residue. Coins and shielded each get one.

**Design (built in this order).**

- **The commitment.** Posted through the vault: an empty first stream and a second of 32 bytes, `c = H(payload |
  blind | "pcs/priv")`, the payload a word the kind's private run computes of what it hides (Brainfuck: the program's
  and the input's roots). Every kind takes it as an ordinary queued message when no run opens it: Brainfuck runs an
  empty program and refunds, coins and shielded find no deposit and refund. So the unopened refund is each kind's
  own rule already; the tests hold each kind to it, in the reference and in a proven leaf.
- **The reveal is an entry of its own.** `Hub.stage` takes a fourth kind, `REVEAL`: its first stream public (the
  kind's residue), its second `c`, committed as `H(flat(first), H(c, "pcs/rvel"))`, which no other entry's
  commitment can be. So a reader of the chain alone tells a run that opened a commitment from one that did not: an
  opened commitment is a queued entry followed at once by a reveal of its `c`. A reveal staged anywhere else is one
  no leaf takes, and its run never settles (D24): it costs its stager alone.
- **Who opens.** The run's first segment takes the queued entry and the reveal in one leaf. The leaf computes the
  queued entry's digests itself (the empty stream's, and the 32-byte stream of `c`), never told them; the claim
  carries `c`, and the proof derives `c` from the payload it runs and a blind it knows. No one else opens it.
- **The wei.** The leaf takes the queued entry as a public take does, so its wei goes into the purse, and hands the
  origin and the value to the kind's leaf code, which uses them by its own public rule. Brainfuck refunds.
- **Off the chain.** A private message handed to an operator is a reveal with no commitment before it: unchanged, a
  witnessed entry.
- **The follower and the operator.** One record per inbox entry. The replica projects a queued commitment unopened;
  a reveal brought for it replaces the projection from that record. `bring` checks a node whose run starts before
  the commitment and folds both entries.

**Coins gets a private run, hollow by design (Tim).** A coins ledger is public, so whatever a private coins run does,
the state it leaves shows which coin was spent and who was paid: it hides nothing a witnessed transfer does not. It is
built anyway, as the smallest private run of the standard: coins is the demonstration a learner reads to make a kind
for this infrastructure. What a kind writes is its private step and its residue; the rest is the standard's.

**Built (branches `reveal`, `shielded-private`).**

- **Brainfuck.** The first segment opens the commitment: `as_open` takes the queued entry, `as_exit` refunds it,
  `as_take_reveal` takes the reveal, in one micro-step; the claim's first word is `H(f, c)` and the role number gains
  4. The poster runs `hubsettle private-commit` for `c` and its blind, posts, then `hubsettle private ... <blind>`
  for the node. A leaf told another `c` than its proof derives does not prove.
- **Shielded: the wei enters the balance.** A shielded machine already turns a deposit into a note, so a transaction
  posted through the vault brings its commitment's wei into its own balance: spent plus deposit equals made plus paid.
  The note it makes hides its owner, which a public deposit does not. Three bindings make this safe. The amount: the
  leaf names the queued entry's value cell in the claim, and the proof counts the same cell. The claim: an opened
  proof claims `H(domain, digest, c, deposit, "shld/opn")`, a tag no plain transaction's leaf names, so it cannot be
  replayed as a plain transaction to mint the deposit from nothing; told a deposit without an opening, the program
  refuses. The payload: `c = H(digest | blind | "pcs/priv")`, so the reveal's message is the one committed to. Wei
  too large for a note is never opened, and the commitment is refunded. The wallet's `private` and `reveal` do it.
- **Coins: hollow.** A coins machine hides nothing, so its commitment is the reveal's digest under the zero blind,
  which the leaf computes and compares. No poster's proof is wanted: an operator takes a coins reveal with no node and
  proves the pair itself (`reveals_alone`). Kinds that keep a secret refuse a reveal without its node. The
  commitment's wei makes the reveal's deposit, or goes back.
- **The prover.** An opened commitment leaves the inbox where the same commitment unopened does: the operator's
  prover knows the last message it was fed by its accumulator, its end and whether it is opened, and stands afresh
  when a reveal opens a commitment it had proven unopened.
- **A reveal anywhere in the unsettled run.** A reveal opens any commitment no settlement has consumed, wherever it
  stands; `Hub.stage` interleaves staged entries between queued ones, and the leaf asks only that the reveal follow
  its commitment. The replica puts the reveal straight after its commitment and runs the machine again from there.
  Every later message runs from where the opened pair leaves the machine: the prover proves them again, and a message
  brought proven from elsewhere drops out, for its poster to prove again (option (a)). A shielded transaction made
  against a later root the opening changed no longer applies, and is made again. The cost of a late reveal is bounded:
  once a settlement takes the commitment unopened, it is refunded.
- **Reveals on the gossip network.** A reveal has a flag byte of its own on a topic and in pool answers. A peer takes a
  coins reveal alone; for any other kind it fetches the poster's node by the reveal's id, as it fetches a kept leaf
  proof, checks it as `bring` does, and pools the reveal, trying again until it has read the commitment.

## D28. The escrow: a reveal claims at the tip (Tim)

*Superseded on branch `posted` (2026-12-14, `docs/posted-build.md` item 46): the escrow stays, but a reveal is a
posted entry of kind 2 that the payer proves and a batch carries; no run is staged, and no operator proves a
reveal.*

**Decided (Tim).** Forced re-proving is the cost D27's pairing pays: a late reveal reorders the run, and every message
after it is proven again. We take the alternative. The commitment's wei is held in an escrow under `c`; the reveal
lands at the tip of the run whenever it arrives and claims the escrow; the poster takes the wei back by a cancel
through the vault. No lapse and no deadline: an entry waits as long as its poster lets it.

**The standard.**

- **The ledger grows from 7 cells to 10.** Cells 7 and 8 are the escrow's root, a Merkle tree of the outbox's depth,
  and cell 9 its count as `g^m`. The configuration hashes the escrow beside the held wei:
  `H(H(app, inbox), H(H(held, H(escrow_root, entries)), H(outbox, exits)))`. The vault's envelope gains `escrow`, the
  word `H(escrow_root, entries)`, as its last field.
- **A commitment** is a queued message whose first stream is empty. The standard appends the leaf
  `H(H(s, origin), value)`, `s` the digest of its second stream, and the wei stays in `held`. The kind does nothing
  with it. A full escrow pays the wei back as an exit.
- **A reveal names its entry.** Its second stream is `c` then the entry's number `n` as a uint256, 64 bytes, and it
  commits to `H(flat(first), H(H(c, "pcs/rvel"), n))`; `Hub.stage` computes the same. `as_reveal` reads `n`, turns it
  into the slot with `as_slot` (it must be below `2^32`), folds the commitment into the inbox, and claims that slot:
  the leaf `H(H(flat(c), origin), value)` must climb to the root, and is cleared. The prover names nothing the inbox
  does not bind. The kind applies the wei by its own rule: Brainfuck pays it back, coins makes the reveal's deposit,
  shielded brings it into the transaction's balance. A reveal of an entry that is claimed, cancelled, or under another
  `c` is one no leaf consumes; the operator refuses it at the door.
- **A cancel** is a queued message whose first stream is `"pcs/cncl"` and whose second is `abi.encode(uint256
  index)`. If the entry at `index` is open and its account is the cancel's, the leaf is cleared and its wei, with the
  cancel's own, exits to the poster. Otherwise only the cancel's own wei goes back. A prover cannot hide a cancel: the
  root binds the leaf, and keccak binds its preimage.
- **A cancel's second stream is read whole** (`as_stream_word`). The prover gives its chunks, length and bytes, and
  their digest must be the inbox's, whose last word is the length. A 32-byte stream cancels as above; any other
  length pays back the cancel's own wei and leaves the escrow. The followers do the same. A stream is at most 32,767
  bytes, 122 chunks, so a garbled cancel costs the prover at most 122 sponge blocks, and its poster paid calldata for
  every byte; a vault's 32-byte cancel is one block, as before.
- **The vault enforces the shapes.** `post()` refuses a first stream of exactly `"pcs/cncl"` (`Reserved`), and
  `cancel(index)` posts the tag with the index.

**What went away.** The pairing: `opened` on postings and messages, the rebuild that put a reveal after its commitment,
the prover's key of whether a message was opened, the wait before close, and a coins leaf of two messages. A reveal is
an ordinary message of the run, consumed where it stands.

**The race (decided, Tim): accepted.** A kind that keeps a secret proves its reveal at the tip, so a message that
lands first makes the poster prove again. Any reservation of the tip is a lock: an expiry bounds each hold, but holds
chain unless priced, and a priced hold is a stall for whoever pays. Coins proves its own reveals, and shielded proves
the transaction once and the leaf at the tip in a second, so the race costs a Brainfuck poster most.

**Two holes found in review, closed.**

- *Which entry a reveal claims.* The first build let the prover name any open slot under `c` while the followers
  claimed the lowest: a settlement no follower follows could land. Anyone who saw `c` could also post it first with 1
  wei, and the true reveal would claim the copy. The reveal now names its entry and the inbox binds the number (above).
  The copy waits until its poster cancels it. The number adds nothing to what a reveal discloses: `c` was already
  public in the reveal, and the escrow's leaf already ties `c` to its commitment's account and wei. Two costs: a
  reveal is written once its commitment has landed, and a reorg that reorders commitments makes a signed reveal name
  the wrong slot, which then fails at the leaf and is revealed again.
- *A cancel-tagged post that is not 32 bytes.* Any account may create a machine of a known app and post to it, and
  every follower runs every machine of an app it knows. One such post stopped that machine (no proof could hold) and
  crashed every follower on it (an `expect`), on every restart, taking every other machine down with it. The cancel's
  second stream is now read whole (above), and the followers decide as the guest does.

**Choices confirmed (Tim, 2026-12-12).** The envelope's new field; cancel by entry index; the vault enforcing the
cancel's shape; every queued message of an empty first stream being an escrow entry, whatever its second stream. No
kind gives an empty first stream a meaning of its own, and a mistaken one is held in escrow until its poster cancels.

**Built (branch `escrow`).** The guest's `as_wei` rules on a queued message's wei for every kind: commitment, cancel,
or the kind's own. The replica records what each message did to the escrow, read off the ledger before and after it,
and lists the open entries; the page shows them and offers the poster a cancel. The shielded wallet reveals at the tip
and gives a cancel's calldata (`shieldedwallet cancel`). A client finds its own entry among those under `c`
(`Escrow::under`): the wallet by the wei its payment brings in, the coins page by the wei it kept, and `hubsettle
private` by an eighth argument when the escrow holds several, printing the entry it proved for the page to send.

**Amended (Tim, 2026-12-12): the operator proves a shielded reveal.** D27 put the shielded kind among the kinds that
keep a secret, so a shielded reveal came with its poster's node. A browser cannot make that node: the reveal's leaf
and its lift beside the opened proof peak near 6 GB natively (5.9 GB on one thread), and WebAssembly addresses 4. A
shielded reveal keeps no secret the operator needs: its leaf takes public data, and its lift takes the transaction's
opened proof, which is zero-knowledge, as every shielded payment's proof the operators are handed is. So a shielded
reveal now comes with that proof as its second stream and no node. The operator verifies the proof against the
escrow entry's wei, proves the leaf at its tip and lifts it, and takes the node it made as brought proven (`bring`):
the node is kept by the reveal's id, and peers fetch it as before. The operator learns nothing a payment's proof does
not tell it; the reveal publishes the transaction in any case. A reveal brought with a node still takes the old path,
and `reveals_alone` is unchanged: a shielded reveal with neither a proof nor a node is refused.
