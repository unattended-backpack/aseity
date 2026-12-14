# The posted-batch standard: formats

Status: frozen at step 3 of `docs/posted-batches.md`. Each format here is implemented once in Rust
(`crates/hub/src/posted.rs`), once in Solidity (`contracts/src/hub/Posted.sol` and the hub), and where the guest computes
it, once in the guest. All three are held to the vectors in `artifacts/posted/vectors.json`
(`cargo test --release -p hub --test posted_vectors`, `forge test --match-contract PostedVectors`). A change to any byte
here is a change of the standard: new vectors, a new join bytecode, a new hub.

## Conventions

- `H` is Keccak-256. `|` is concatenation.
- A **word** is 32 bytes. A number in a word is big-endian, as the EVM's `bytes32(uint256)`; an address is its 20 bytes
  right-aligned.
- A **tag** is a 16-byte cell: up to eight ASCII bytes, then zeros, as the guest's `HUB_TAG_*` (the cell's low limb).
  Every preimage below is a whole number of 16-byte cells, so the guest's `keccak_cells` and the EVM's `keccak256` hash
  the same bytes.
- A **node word** is any word a node of the join claims. Each kind of node word has a preimage length no other kind
  has, and ends with its own tag, so no node can stand in for another kind:

| node word | preimage | bytes |
|---|---|---|
| one machine's span (`hub/one`) | `program | statement | TAG` | 80 |
| a fact (`hub/fact`) | `program | fact | TAG` | 80 |
| a proof's claim (`hub/prf`), a claimed word (`hub/clm`) | two words, then `TAG` | 80 |
| a list (`hub/list`) | sixteen words, zero-filled, then the count cell | 528 |
| **a message** (`hub/msg`) | `machine | kind | pid | H(outputs) | TAG` | 144 |
| **a batch fact** (`hub/bfct`) | `batchId | U | H(header) | word | TAG | zero cell` | 160 |

  The 80-byte kinds are told apart by their tags, as they are today.

## Message

An entry of a batch is one message for one machine:

    entry = (machine, kind, pid, outputs, payload)
    H(entry) = H(machine | kind | pid | flat(outputs) | flat(payload))                (160 bytes)

`machine` and `kind` are words; `pid` is the id of the program that made the credential. `outputs` and `payload` are
byte strings of at most `Codec.MAX_BYTES` (32,767) each, and `flat` is the standard's stream hash (`Codec.flat`: the
bytes zero-padded to whole 272-byte chunks, then a word starting with the length), so a leaf reads both as it reads
any stream, a chunk at a time, with no byte-ragged tail. The hub hashes the entry into its machine's running hash and
refuses it at append unless:

- the machine exists, and `pid` is the program the machine fixed for `kind` at its creation (one program per kind,
  forever: a bad program means a new machine);
- the outputs are at least 192 bytes, and their chain, hub and machine words are this chain's, this hub's and the
  entry's machine;
- the outputs' message hash is `H(payload)`.

### Credential outputs

What every credential program outputs, in this order:

| offset | field |
|---|---|
| 0 | `msgHash`, `H(payload)` |
| 32 | `chain`, the chain id |
| 64 | `hub`, the hub's address |
| 96 | `machine`, the machine's index |
| 128 | `expiry`, an epoch |
| 160 | `n`, the number of tags |
| 192 | `n` tags, a word each |
| 192 + 32n | on a transparent machine only, the disclosed key |

A machine's program fixes the shape for its kind (how many tags, whether a key is disclosed), so every entry of one
kind looks alike. The credential proof is a zero-knowledge proof of the program `pid` under the public input

    cred = H(pid | H(outputs) | "hub/cred")                                           (80 bytes)

### Message word

    w = H(machine | kind | pid | H(outputs) | "hub/msg")                            (144 bytes)

The message node verifies one credential proof under `cred`, asserts it is zero knowledge, and claims `w`. The payload
is not in `w`: the outputs bind it through `msgHash`, and the hub has checked that at append.

### Tags and keys

    tag = H("hub/tag" | chain | hub | machine | secret | x)                          (176 bytes)
    key = H("hub/dkey" | chain | hub | machine | secret)                             (144 bytes)

On shielded, `secret` is the spending key and `x` the spent note's `rho`, a private witness; a dummy input uses a
fresh random `x`. Elsewhere `x` is a random word. Tags within an entry are distinct.

### Expiry

A machine fixes two constants at creation, in its program: the epoch's length, `2^k` seconds, and the lifetime `E`, in
epochs. `epoch(t) = t >> k` for a block timestamp `t`; a batch's epoch is that of its marker's timestamp, and it is
"now" for every entry of the batch. (A power of two keeps the guest's epoch a shift; a general length would need an
integer multiplier in a binary field.)

- On a machine with anchors, `expiry = epoch(anchor) + E`, the anchor's epoch being its batch end's; the kind refuses
  any other value, and the standard refuses an expiry before `now`.
- On a machine without anchors, the entry applies only if `now <= expiry <= epoch(latest batch end) + E`, the latest
  batch end being the machine's before this batch: the wallet picks any expiry within that window, and a message
  survives later batches until it expires.

A batch end is the root after the batch's last entry on that machine. Every batch a machine consumes ends, accepted
or rejected, and its epoch becomes the latest end's: a fresh machine's window is empty until one batch has ended, so
its first batch, and the first after an idle gap longer than `E`, refuses every entry, and the next does not.

### Consuming a batch

The standard's ledger (`aseity`, `as_*`) carries a cursor. Taking a marker folds it into the accumulator and
`(batchId, verdict)` into the verdict chain, the verdict being the prover's and the hub's record holding it there
through the inbox word. A REJECTED batch is consumed whole by its marker. An ACCEPTED one opens the cursor: each entry
after it is read whole (its machine, kind and program, its outputs and its payload as streams), hashed into the
running `e`, and applied or refused; when `e` reaches the marker's `e_m` the cursor closes. No other message is taken
while it is open, and a span that ends with it open states `unsettled(inbox)`, which no settlement takes, so a step
cuts only at a batch boundary.

An entry of an accepted batch applies only if all of these hold, and is refused otherwise:

- its outputs read: `n` below 2^9, and `192 + 32n` bytes, or 32 more for a key;
- its expiry is a number below 2^64, not before `now`, and on a machine without anchors not past the window;
- no tag is zero (the spent list's head), spent, or a repeat of one before it in the entry, and the list has room;
- the kind takes it.

Each tag is shown fresh by the list's leaf it goes after, or spent by the leaf that holds it, against the list as the
entry's earlier tags would leave it; the tags enter the list only if the entry applies. A refusal moves the cursor and
nothing else. The largest entry the hub takes (257 tags, a 32,767-byte payload) proves in one leaf, about 2.1 million
cycles.

## Batch

### Upload

The aggregate's bytes, in 4,096-byte blocks at absolute positions, the last of which may be short:

    c_0 = 0,  c_(k+1) = H(c_k | H(block_k)),  U = H("pcs/upld" | c_n | L | zero cell)            (80 bytes)

where `L` is the byte length, little-endian in its 16-byte cell: the batch node computes it from its own cursors as
a field element's bits, and the hub swaps the bytes (`Uploads.fingerprint`).

**Caps.** The first block holds the shape: the eight scalars the proof announces first (the memory's log size, each
table's row count, the code rate), each 16 bytes with its high half zero. At an upload's first append the hub refuses
(`OutOfCaps`, or the layout's own `AnnouncedTableSizes` or `CommittedSize`) any shape outside the caps
(`Caps.sol`, the same predicate as `crates/hub` `shape::check_shape`): rate `2^-4`, stacked log at most 28, each bus
side's depth at most 26, memory and each table at most `2^26` rows; and any upload past 512 KiB. A proof inside the
caps is one every judge decides within a transaction's gas and size; one outside is never uploaded, so no batch
exists over it.

### Header

The aggregate's deferred claim on the join's bytecode, the poster's: each coordinate of its point, then its value,
each a 16-byte cell (`c0` then `c1`, little-endian). `H(header)` is the hash of those cells. `postMessages` takes
the cells, refuses any but one cell for each of the program stack's coordinates and one for the value
(`16 * (logBytecode + 5)` bytes), hashes them, and logs them in `Messages`: the aggregate's proof commits to its
deferred claim through its public input, so a lander, or the judge, needs the cells beside the uploaded bytes. Read
as numbers, the cells are the claim words a verification of the aggregate opens with.

### Aggregate word

The canonical left-packed list tree over the message words in posted order:

    T(ws) = list(ws)                                  if |ws| <= 16
    T(ws) = list([list(c) for c in chunks16(ws)])     if 16 < |ws| <= 256

The top is always a list. At most 256 entries a batch.

### Entries hash

Per machine, over its entries in posted order: `e_0 = 0`, `e_(k+1) = H(e_k | H(entry_k))`. And over the batch:

    E = H(machine_1 | e_1 | count_1 | ... | machine_k | e_k | count_k)

machines in ascending order, each a word, as are the counts.

### Batch id

    batchId = H(upload id | U | H(header) | word | E)

`upload id = H(sender | nonce)` as a word each (`abi.encode`). A duplicate batch id is refused.

### Marker

At `postMessages` each machine the batch names gets one queue entry whose commitment is

    marker = H(batchId | e_m | timestamp | "hub/bat")                                (112 bytes)

`timestamp` is the posting block's (`block.timestamp`), and the machine's accumulator moves as for any entry,
`acc' = H(acc | marker)`. A machine counts its epochs from it (see Expiry), so expiry keeps its meaning if the slot
time changes.

### Batch fact

What a batch node states once it has verified the aggregate under the header's claim over exactly the uploaded bytes:

    bfact = H(batchId | U | H(header) | word | "hub/bfct" | zero cell)               (160 bytes)

A settlement states it as a fact leaf under the program `BATCH_FACT = "hub/batch"` (the string left-aligned in
its word) whose fact is the batch id: the hub takes the leaf's word from its own record for that batch, and the
settlement gives the batch the verdict ACCEPTED before any step applies.

### Verdicts

A batch has at most one verdict: ACCEPTED (1) or REJECTED (2). The first recorded stands, and a contrary one reverts;
a settlement stating the batch fact of a REJECTED batch reverts. A landing records ACCEPTED by stating the batch fact;
the L1 judge (`Judge.sol`, made by the hub, the only other recorder) records either:

- **Session 1**, one per batch, anyone advancing it: the verifier over the uploaded bytes, the statement pinned from
  the hub's record (the hub's program, the word, the header's cells). Each advance sends every block's hash (held
  to the upload's fingerprint) and two windows of whole blocks around the cursors, authenticated before any unit
  runs; each window is cut to the bytes between the cursors. A stage's content error (an allowlisted selector), a
  crossing of the cursors, or a read past the bytes left while the windows reach the other cursor records
  REJECTED; any other failure reverts, to be retried. A node's bytes end at its claims (`Hd.NODE`): after `glue` the
  session is DONE, and the cursors must meet there (else REJECTED, `ProofNotConsumed`).
- **Session 2**, any number at once: an opening of the hub's program commitment at the bus's point and the deferred
  claim's, in a transcript of its own seeded with the node's public input, both claims' values sent first
  (`Init.opening`). Every failure reverts; at the end, values equal to the node's claims record ACCEPTED, other
  values (which a verified opening proves false) REJECTED.

### Verdict chain

A machine's running chain over the batches whose markers it has consumed, in order, from zero at its creation,
`verdict` 1 for accepted and 2 for rejected:

    vacc_0 = 0,  vacc_(k+1) = H(vacc_k | batchId_k | verdict_k)
    inbox = H(acc | vacc)

`acc` is the queue's accumulator. The ledger carries both, and the configuration commits to the inbox word; the
hub keeps both per machine (`Machine.inbox`, `vaccs`) and continues them over a step's range. The chain runs on
across steps, never restarting at one: a step is a chain of leaves, each leaf's inbox word comes from its own
ledger, and no leaf knows where the hub's step began. Until the machines move to the standard (step 6 of the
build), an empty chain leaves the accumulator alone as the inbox word (`Hub.inboxWord`).

A step's range crosses at most `MAX_STEP_BATCHES = 32` batches. A step whose range holds a batch with no verdict
yet is skipped (reason 6), as is one past the cap (reason 7); neither reverts.

**Every step is a walk.** A step that crosses a marker is a walk of the queue, which folds the verdict the hub holds:
a leaf's verdict for a marker is a hint, tied to L1's only by the inbox word. The hub keeps no staged runs: a step
that is not the queue's next range is skipped (reason 1 for a configuration that does not match, 2 for a range that
is not the queue's), and so are reasons 6 and 7 above. Reasons 3 to 5 are retired with the staged lane.

## The private lane

A private message through the vault is a commitment `c`, posted with wei and an empty first stream; the standard
holds the wei in its escrow, as an entry whose leaf is `H(H(flat(c), origin), value)`. Its poster may cancel it, by
its index, through the vault, and the cancel pays the wei back as an exit.

On a shielded machine the reveal is a posted entry of kind 2 (`REVEAL`), proven by the payer with the reveal
credential (`shielded_reveal.py`). Its payload is the transaction's message, `c`, the escrow index and the
deposit (1552 bytes, 97 cells); its outputs are a spend's. The leaf claims the escrow entry when the transaction is
valid, the index holds `c` from that payer with that deposit, and the entry is open; otherwise it refuses the reveal
with a proven reason (an index out of range, an entry already closed, or a leaf that differs, shown by its preimage,
the differing cell and an inverse). A spend and a reveal draw on one tag list, so a note is spent once by either.

Brainfuck and Coins have no reveal: their commitments wait for their cancels. A Brainfuck program handed to an
operator whole (the WebSocket `submit` frame) becomes an entry under the operator's own credential, with an expiry
of the latest batch end plus the machine's life.

## Totality

Every machine on the standard consumes every entry in its queue: it applies it, or proves a reason it does not, and a
refusal moves only the inbox. `hub::posted::conformance` is the harness. Given a machine's reference implementation
and one well-formed entry, it derives each class of entry the standard can deliver (outputs for another machine, chain
or hub, an expired message, an expiry past the window, two equal tags, a zero tag, a payload that does not hash to
`msgHash`, outputs that do not read, an entry of a rejected batch, a tag already spent) and checks that the well-formed entry applies, that every other is
refused, that each is consumed, and that a refusal leaves the configuration but its inbox as it was.
`conformance::Standard` is the standard's own checks alone, against which the harness is itself tested.

## Fake prover

`FAKE_PROOFS=1` in the environment of an operator, a wallet and the deployment makes every node, leaf, fact proof and
root its claim with no proof (`crates/hub/src/fake.rs`), and deploys `contracts/test/fakes/FakeVerifier.sol` at the
verifier's address, which settles a root once the lander vouches for it. For operator and replica tests of what a run
decides; never where anything is at stake.
