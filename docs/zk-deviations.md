# ZK deviations from upstream

Our departures from the riscv-exploration ZK stack and leanVM main, and the assumptions they rest on. The entries
from 2026-12-09 to 2026-12-13 are in the Claude Doc "leanVM ZK: deviations from upstream"
(https://claude.ai/artifact/MJ5EbukK7g39yEX167nAGx), which this account can no longer reach. New entries go here.

## The standalone program opening (session 2), 2026-12-14

`hub::open_program` and `verify_program_opening` open the hub's program commitment at the bus's point and at the
deferred claim's, in a transcript of their own, seeded with the IV and the node's public input, both claims' values
sent first. Upstream answers both claims inside the proof's own transcript (`prove_root`). The commitment and the
opening are upstream's own (`pcs::commit`, `pcs::open`); no vendored code changes. In Solidity, `Init.opening` and
`StageEnd.fresh` run it, and a node's session 1 ends at DONE after `glue` (`Hd.NODE`).

**Why.** An L1 judge checks a batch's aggregate in two sessions that fit the per-transaction gas cap: session 1
reads the uploaded bytes to the deferred claim, session 2 checks the program opening (decision 5 and P8 of
`docs/posted-batches.md`). A root proof keeps upstream's single transcript.

**Assumption.** The opening's own transcript binds the same statement: it is seeded with the node's public input,
which carries the claims, and both values are absorbed before any challenge is drawn.

## The aggregate rebuilt in the guest, 2026-12-14

A batch node rebuilds the posted aggregate from the uploaded bytes inside the guest and checks that the bytes the
landing names are exactly the ones its verifier walked (decision 6 of `docs/posted-batches.md`). The rebuild uses
the vendored verifier's own walk; the witness builder walks the proof natively first and makes no witness for most
content mutations, so the guest runs on 68 of the corpus's 332 cases (`TODO.md`, the corpus's guest leg).
