# Vendored trees

## leanVM

- Source: https://github.com/leanEthereum/leanVM
- Commit: `8b49ee6b722003675d0eaeeb6ff005c05075c0e9` (`main`, the release `bindings-v0.24.0`, 2026-12-15): the
  192-bit field with plain WHIR at 128 bits (`c2ca69cba`), and leanSPHINCS and leanXMSS at 160 bits (`f8e8dad18`):
  20-byte hash values, 40-byte keys and messages, layers 5, 5 and 20, FORS 17 trees of height 10, WOTS+C with chains
  of 16 and target sum 375, 6,772-byte signatures. It is the one leanSPHINCS in this repository: ark/ signs with it
  and the coins machine verifies it. Before it: `ae93adc71` (branch `144b-signatures`), the 143-bit scheme; the move
  is written up in `docs/leanvm160.md`.
- Copied with `git archive`: the tracked files, licenses included (`LICENSE-APACHE`, `LICENSE-MIT`), except
  `formal/`, upstream's Lean formalization, which nothing here builds or runs.
- Built with Rust 1.100.1 (`rust-toolchain.toml` at the project root).

### Local changes

Every difference from upstream is in `patches/`, as a diff against the commit above, applied in order. They are the
commits of branch `hub-160` of a clone of leanVM, one a patch, then 0010 to 0013 from its branch `hub-160-spartan`. The
numbers below 0010 are the patches' old ones: 0007 (zero knowledge on the old WHIR) is replaced by 0010 and 0012, and
0008 (portable multiply) is upstream's own now (`docs/leanvm160.md`).

| Patch | Touches | Effect with default features |
|---|---|---|
| `0001-verifier-count-feature.patch` | `crates/verifier` | None. A `count` feature that tallies field products, permutations, hashes and proof bytes by stage. |
| `0002-verifier-port-accessors.patch` | `crates/verifier` | None on what the verifier accepts. Under `count`, a trace of the transcript's permutations, which `crates/portgen` reads for the Solidity port's fixtures. |
| `0003-program-opening.patch` | `crates/verifier`, `crates/fiat_shamir_prover`, `crates/stable_prover` | None on a plain proof. `prove_then` and `verify_execution_committed`: a proof that opens a commitment to its program, which a settling root sends on chain. No grinds, as upstream's openings have none. |
| `0004-chain-transcript.patch` | `crates/verifier`, `crates/fiat_shamir_prover`, `crates/zkdsl_compiler` tests, `crates/aggregation` test, `guests/lean_ethereum.py` | The transcript is a Keccak-256 hash chain: a step hashes the state's digest, up to four scalars of 32 bytes (three limbs and a tag) and a 4-byte count, one block for up to three and two for four (`verifier::chain_hash`), which the EVM verifies in one hash a step. The guest's sponge is rewritten to it, so the aggregation guest's IV is pcs's own (its pin test says so). |
| `0005-keccak-factored-weights.patch` | `crates/verifier` | None by default. A `factored` feature computes the Keccak opening's weights from the output and input words and their windows, never a 1,600-bit table: the form the Solidity port uses. |
| `0006-compiler-min-size.patch` | `crates/zkdsl_compiler` | None on upstream's guests. A floor on a program's padded size. |
| `0009-wasm-thread-count.patch` | `crates/stable_prover/parallel` | None off WebAssembly. On wasm the pool's size comes from `LEANVM_THREADS`. |
| `0010-lean-pcs.patch` | `crates/lean_pcs` (new), `crates/stable_prover/pcs`, `crates/verifier` | None on a plain proof. Upstream's leanPCS, unmodified: `crates/lean_pcs` from `origin/lean-pcs` at `72bc6402f` (ZOOK Construction 11.1, its zero knowledge proved in Lean on `origin/lean-pcs-security`), with that branch's visibility changes. Not in a release yet. |
| `0011-lean-pcs-chain-pins.patch` | `crates/lean_pcs/prover` test | None. leanPCS's pinned proof hashes re-pinned for the chain transcript (0004); its claim and out-of-domain pins are upstream's. |
| `0012-zero-knowledge.patch` | `crates/zk`, `crates/zk_pcs` (new), `guests/zk.py`, `guests/lean_pcs.py` (new), `crates/stable_prover/lean_vm_core`, `crates/fiat_shamir_prover`, `crates/verifier`, `crates/aggregation`, `crates/stable_prover/pcs` | None on a plain proof. Zero-knowledge execution proofs (`cpu::prove_zk`, `zk::execution::verify_execution`): the hidden section under one-time-pad keys, the outer Spartan, and one leanPCS commitment and opening (`zk::opening`); the guest's verifier of them. The design and its departures: `docs/zk-deviations.md`, "Zero knowledge on leanPCS". |
| `0013-no-formal-pins.patch` | `crates/verifier` test | None. The two `whir_table` tests that compare the Rust verifier with the Lean one's files under `formal/`, which is not vendored, are dropped. |

To check: `git archive` the commit into an empty directory, delete its `formal/`, apply the patches in order with
`patch -p1`, and `diff -r` the result against `vendor/leanVM`. It is empty.
