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
