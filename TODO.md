# Deferred work

Optimizations and features we have chosen to leave for much later. Each entry says what it is, why it waits, and
what it would buy.

## A verifier that proves rejection in the guest

**What.** The in-guest verifier (`vendor/leanVM/guests/lean_ethereum.py` and the hub node in
`crates/hub/guests/hub.py`) proves only acceptance: a bad proof leaves the guest unable to finish. A posted batch
whose aggregate does not verify must still be folded as refused, so for now that rejection is recorded by the
Solidity verifier (`contracts/src/verifier/Verifier.sol`), which runs over the posted aggregate and records REJECTED
in place of reverting. Clearing a garbage batch therefore costs about one landing's gas on L1, paid by whoever needs
to get past it.

**Why it waits.** Making the guest verifier total is very large work with a soundness risk of its own:

- Every prover-supplied hint (inverses, Merkle paths, bit splits) must be such that a wrong hint yields no proof,
  never a false "rejected"; otherwise a dishonest lander could refuse an honest batch. There are 85 hint sites in
  5,616 lines, and the guest's write-once memory makes many stores equality checks.
- Verifying a proof of the hub's own program defers a bytecode claim upward to L1, so "accepted" in the guest is
  not final; the batch node would have to resolve that claim itself.
- Replicas judge batches natively; the native and in-guest verdicts must agree on every byte string, which needs a
  shared definition and differential testing.

**What it buys.** A garbage batch would cost proving time to refuse, not about 148M gas of L1 verification.

**The gap we accept until then.** A valid hub-program proof with a false deferred claim passes the first L1
session and fails only in the second (the program opening), so rejecting it costs both: about 148M gas (spike S0:
about 106M plus about 42M), against about 5.5M to 11.2M to post a node-form aggregate of 137 to 281 KB. That is
roughly 13 to 27 times as much to clear as to make. One garbage batch stalls every machine it names until someone
pays to reject it, and the attack repeats; a garbage batch every two blocks would outrun the chain's capacity to
reject them, for as long as the attacker pays. In-guest rejection moves that cost from L1 gas to proving time,
which is the motivation for this item.

## A "no credential" option for machines

**What.** Every message carries the standard's zero-knowledge credential, and a repeatable machine such as Brainfuck
carries it and ignores it. A machine could instead declare that it takes no credential, so its messages skip the
user's proof and the operator's per-message node (about 2.3 s of proving each today).

**Why it waits.** We keep the waste for now so the standard has one path and Brainfuck shows clearly what a
repeatable machine ignores.

**What it buys.** Cheaper messages for machines that never need authority or once-only, at the cost of a second
path in the standard.

## Network and wallet-timing privacy

**What.** The protocol's privacy covers what lands on L1. Two things outside it are open:

- Operators see the network side of every message handed to them: IP addresses and timing. They are trusted with
  that metadata for now.
- Wallet behaviour can link a user's actions by timing: when a received note is spent, how quickly retries follow,
  which anchors a wallet picks.

**Why it waits.** Both are out of the protocol's scope for now. The protocol's own properties come first.

**What it buys.** Mitigations such as Tor or a mixnet for submission, and wallet policies that decorrelate timing,
would close the gap between protocol privacy and what a user actually gets.

## Freeze safety measures

**What.** Two fallbacks for a machine that stops being able to settle, neither built:

- *A frozen-mode exit.* If nothing lands for a long emergency period, users exit against the last settled state
  (machine facts are the primitive), and the unlanded queue is voided. Rollups use this shape.
- *Auto-refusal of undecided batches.* A batch still without a verdict after a deadline is refused as a whole; its
  entries can simply be reposted.

**Why it waits.** The design aims to make freezes impossible by construction: every batch can always be resolved,
every verification unit fits a transaction at every allowed shape, every machine is total. Both measures bring back a
deadline, which the design removed.

**What it buys.** A way out if a freeze happens anyway: an L1 repricing that pushes a verification unit past the
gas cap, a totality bug in a machine, a batch whose calldata expires (EIP-4444) before anyone resolves it. Needed
before anything holds real funds.

## Junk mitigation

**What.** Ways to make junk batches cost their poster more, none built:

- a refundable poster bond, returned when the batch is accepted;
- a cap on the number of machines one batch may name;
- in-guest rejection (above), which moves the cost of junk from L1 gas to proving time.

**Why it waits.** No fees or deposits by decision; junk amplification is accepted for now.

**What it buys.** A junk batch today can name every machine and costs far less to post than to reject; each of
these narrows that.

## A scheme byte on every entry

**What.** One byte at the front of every message entry naming how it is authorized; today only the zero-knowledge
credential would be valid. Machines would declare the values they accept.

**Why it waits.** Out of scope for the first version; every message takes the single credential path.

**What it buys.** A later scheme (a new credential version, a hardware-signer path, a cheap transparent class for
machines that hide nothing) becomes a new value instead of a break in the entry format, the envelope, every app id
and the hub's encoding.

## Replicas that run L1's own judges

**What.** Replicas judge a batch by executing the batch-node guest program in leanVM's executor (no proof), and
optionally `Verifier.sol` in an embedded EVM, instead of relying on the native Rust verifier alone. A batch on which
the two L1 judges disagree would show as contested until L1 records a verdict.

**Why it waits.** Out of scope for the first version. The Rust verifier and its wasm build are simpler, and no
security, soundness, liveness or privacy property depends on this: the three-verifier agreement corpus is the guard.

**What it buys.** Replicas agree with L1 by construction rather than by testing, and a double-verdict bug becomes
visible to every replica.

## Membership sets in the standard credential

**What.** A credential field proving membership of a group under a published root, so a machine admits only members
without learning which one. Dropped from the first version.

**Why it waits.** No machine needs it, and memberships are never to be mutable. A machine with a fixed membership
already gets it without the standard: its program, fixed at creation, checks membership against a root built into
the program.

**What it buys.** A shared, audited membership check future machine authors could reuse instead of writing their own.

## Scope tags

**What.** A tag derived from a secret and a public scope (an election, an epoch), so one identity can act once per
scope without revealing which identity it is. Left out of the first version's tag formula.

**Why it waits.** No machine uses it: shielded's tags come from each note's `rho`, and other machines use random
nonces.

**What it buys.** One-per-person actions (voting, claims) for future machines, with the identity hidden.

## The corpus's guest leg on every case

**What.** The batch node's witness builder walks a proof natively before the guest runs, and makes no witness for
most content mutations, so the guest runs on 68 of the corpus's 332 cases. A builder lenient enough to hand the
guest every case would change the vendored verifier's walk, a leanVM deviation.

**What it buys.** The guest's own refusal checked on every mutation, not only on the back half's Merkle paths.

**Why it waits.** A batch with no witness is never accepted, so the gap is in evidence, not in soundness; the change
is to upstream code (`docs/posted-build.md`, item 33).

## Saved uploads

**What.** Operators and replicas keep every batch's upload (the aggregate's bytes and its message words) on disk, by
its fingerprint, and read it from there before the chain. Today the operator keeps each aggregate only in memory and
reads the upload back from calldata after a restart; the page's replica keeps nothing. The operator's side is a
folder in its data directory beside its landings; the page's would store uploads in the browser (IndexedDB).

**What it buys.** The plan's data availability rule (P6 in `docs/posted-batches.md`): calldata expires under
EIP-4444, and a batch no landing has crossed yet still needs its upload for a batch node or the L1 judge. A restart
also stops costing a full read of every upload in the scanned range.

**Why it waits.** Calldata is served for months, far past any batch's resolution on a live chain, so nothing fails
for want of it today.
