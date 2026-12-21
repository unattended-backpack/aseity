# Posted batches: handover for the build

This is for the session that builds plan v4 (`docs/posted-batches.md`). It records where everything is, the rules
Tim set for the build, and the state at handover (2026-12-14, branch `posted`, from `contention` at 7abe930).

## Start here

1. Wait for Tim to say the plan is adopted. Until he does, build nothing.
2. Once adopted, Tim has authorized a fully autonomous run to completion: work through the build sequence in
   `docs/posted-batches.md` step by step without stopping to report, except at a named gate.
3. Read, in order:
   - `docs/posted-batches.md`, the plan (binding);
   - `TODO.md`, what is deliberately out of scope (do not build any of it);
   - `docs/spikes/S0-proof-form.md`, `docs/spikes/S1-solidity-verdicts.md`, `docs/spikes/S2-byte-binding.md`, the
     evidence behind the verdict design;
   - `docs/contention.md` and `docs/contention-decisions.md`, the branch this builds on;
   - `docs/parity-decisions.md`, earlier decisions D1 to D28 still in force where v4 does not replace them.

## Gates

A failure at one of these stops the build and goes to Tim. Architecture is his call even mid-run; never decide it on
his behalf, and if he does not answer, wait.

- Step 0: the system stops `test-gossip` for low memory again.
- Step 1: the real aggregate falls outside the caps.
- Step 2: the smallest slice still reproves, or two operators' configurations differ.
- Step 5: the batch node's rebuild overflows the hub bytecode's spare instructions (83,795).
- Step 7: the three-verifier corpus disagrees on any case, or a verification unit exceeds the gas cap.

Anything else that fails is fixed and retried in place.

## Rules for the build

- Commit locally on `posted` (or branches from it); never push. Branches say `master`, not `main`.
- No attribution lines in commits or docs: no `Co-Authored-By`, no "Generated with" lines.
- Prose in docs and commit messages: no em-dashes or en-dashes as punctuation.
- After a fix, rerun only the failing checks in a focused mode, not the whole suite.
- Run heavy builds and proofs one at a time; the machine has run out of memory before.
- `make test-gossip`: run it alone. (The operator no longer seals, so `SEAL_MS` is gone.)
- Append every deviation from upstream leanVM (P8's separate-transcript opening, the batch node's in-guest rebuild,
  any patch to `vendor/leanVM/guests/lean_ethereum.py`) to the ZK deviations doc (Claude Doc MJ5EbukK7g39yEX167nAGx).
- Leave Tim's untracked files alone: `docs/ZK-IOPPs.pdf`, `docs/mempool-design.md`, `docs/zk-coins-morning.md`,
  `docs/zk-join.md`, `docs/zk-port-map.md`, `artifacts/test-*.log`. Never `git add` a whole directory that holds them.
- The git stash is shared across worktrees; `stash@{0}` ("contention replica.json") is Tim's. Never pop it.
- No Sepolia or mainnet redeploy until Tim says so. Every deployment is a prototype whose state can be discarded; no
  migration work.

## Where things are

- **Plan:** `docs/posted-batches.md` (v4). Earlier versions and review reports are not kept; v4's "Changed since v3"
  and the spike docs carry what mattered.
- **Spike code** (local branches, not merged; reuse in steps 5 and 7):
  - `spike-s0` at dd3d0bd: `crates/hub/src/program.rs` (`open_program`, `verify_program_opening`, `judge_claims`),
    `crates/hub/tests/node_opening.rs`, `test_trace_settle_hub` in `contracts/test/Staged.t.sol`.
  - `spike-s1` at 4f55c4b: `contracts/test/SpikeS1.t.sol` (revert classification, block-window fingerprint, unit gas
    scans).
  - `spike-s2` at fc8ada5: `crates/hub/tests/s2_binding.rs` (ignored tests; run with `--ignored`),
    `contracts/test/spikes/S2Upload.t.sol`.
  - Their worktrees are under `.claude/worktrees/agent-*`; each has a gitignored `contracts/dependencies/forge-std`
    symlink to the main checkout's.
- **Shared doc for colleagues:** https://claude.ai/artifact/3jHrFHjGezt98FFdW4i4ky (describes v4; no longer
  reachable from this account). Where the build differs: `docs/posted-colleagues.md`.
- **Memory:** `posted-batches-design.md` in the project memory holds the decision history.

## State at handover

- `contention` tests: `test-contention`, `test-operator`, `test-shielded-operator` and the operator unit tests pass.
  `test-gossip` was stopped by the system for low memory after 76 checks (none failed); `test-facts` has not run.
  Both are step 0.
- `test_trace_capacity` runs only with `CAPACITY` set, and fails with `TableSumcheckTerminal` on the stale fixtures in
  `artifacts/capacity` (they predate the table regeneration of December 12). Regenerating them is step 0.
- Spike tests rerun at handover: S0's `node_opening` passes; S1's six forge tests pass; S2's five guest tests (with
  `--ignored`) and five upload gas tests pass.
