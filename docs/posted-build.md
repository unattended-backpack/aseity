# Posted batches: the build log

What each step of `docs/posted-batches.md` measured and decided while it was built. Newest last.

## Step 0: baseline (2026-12-14)

- `make test-gossip SEAL_MS=0` on `contention`, run alone: 85 checks, none failed, not stopped for memory (the
  system stopped it after 76 before). The gate did not fire.
- `make test-facts`, run alone: every check passed.
- The capacity fixtures regenerated (`measure capacity`, then `portgen fixture` for each `.json`), one proof at a
  time; the largest, `hashchain262144` at rate 4, peaked at 36 GB. `test_trace_capacity` passes on all nine. The
  largest unit is phase 3 at 6.51M to 6.64M gas on every fixture, rising slowly with the run: 1,048,576 links at
  rate 1 cost 263M gas over 462 units.

## Step 1: the real aggregate (2026-12-14)

`cargo test --release -p shieldedapp --test aggregate -- --ignored --nocapture --test-threads 1`: 64 payment fact
nodes (2.00 s each, 320,256 bytes each at rate 2^-1), aggregated in the canonical 16-ary list tree, inner bundles at
rate 2^-1 and the top at the posted rate 2^-4, each held to the caps (`hub::check_node`, `crates/hub/src/shape.rs`).

| payments | aggregate | top bundle | peak memory | front scalars | stack log | bus depths |
|---|---|---|---|---|---|---|
| 1 | 136,584 B | 0.80 s | 1.8 GB | 2,359 | 23 | 22, 22, 21 |
| 16 | 169,112 B | 10.6 s | 20.8 GB | 2,712 | 27 | 26, 26, 25 |
| 64 | 159,392 B | 2.5 s after four inner bundles of 3.3 to 3.8 s (16.5 s in all) | 6.3 GB | 2,544 | 25 | 24, 24, 23 |

All three are inside the caps; the gate did not fire. The caps are rate 2^-4 exactly, stack log at most 28, every
bus side's depth at most 26, log memory and every table's log rows at most 26, front at most 8,192 scalars, proof at
most 512 KB.

**Risk recorded.** A sixteen-child top bundle sits exactly on the PUSH depth cap (26) and one under the stack cap. Its
children are fact nodes at rate 2^-1; the message nodes of step 4 are fact nodes with a ZK assertion and a domain tag
and should be the same size, but any growth in a child, or in the join, pushes a full sixteen-entry batch past the
cap. A batch of 17 to 256 entries does not have the problem: its top bundles at most 16 inner bundles, which are
smaller children (the 64 case's top is depth 24). Step 4 measures it again on message nodes.

## Step 2: the smallest slice, beside the old lane (2026-12-14)

Built beside today's lane, which still works unchanged:

- `contracts/src/hub/Uploads.sol`, deployed by the hub: an upload of up to 512 KB owned by `H(sender, nonce)`, taken
  in 4,096-byte blocks at absolute positions; fingerprint `H("pcs/upload", chain, length)`, the same whatever the cut.
- `Hub.postBatch(nonce, entries)`: the caller's closed upload, one batch per upload, 1 to 256 entries for machines that
  take the program's facts. Each entry is appended as a routed fact is (`Routed`, time zero) and records the fact it
  needs (`Hub.pending`); `Batch` logs the upload's fingerprint and the aggregate's word (`Hub.batchWord`, the canonical
  16-ary list tree). Nothing on L1 judges the aggregate yet: the poster is honest in this slice.
- A queue walk past a posted entry needs its fact stated in the same call or recorded (skip reason 5), as does a staged
  run that consumes one (`Hub.stage` chains it into `needs`).
- Every operator reads each batch's upload back from its `append` transactions, holds it to the fingerprint, and
  verifies the aggregate natively against the batch's word (`crates/huboperator/src/batches.rs`). A landing that folds
  a batch's entries takes its aggregate as a pre-proven child of its root (`hubsettle::posted_tree`), which states the
  facts the fold needs.
- `huboperator --posted 1` (`POSTED=1`): a pooled payment waits for a batch; nothing is projected or routed. A
  WebSocket `post` frame proves the aggregate and returns the upload and post transactions. `/api/state` counts leaves
  proven and reproofs (a message's leaf proven more than once).

`make test-posted`: Alice's wallet copied to a second computer; one copy pays Bob through A, the other pays Carol
through B from the same note. A and B each post a batch of one payment, so the double spend straddles two batches.
C, told of no one, reads both aggregates back from the chain, finds both valid, and lands the fold: the first payment
applies, the second is refused. Every operator ends where the hub stands; each proved 3 leaves and no reproof. All
checks pass.

Measured there: posting a batch of one payment, 5.66M to 5.68M gas in four transactions (two appends, close, post);
the fold that states both batches' facts, 112.74M gas, the same as a deposit-only landing (112.72M): verification is
almost all of it.
