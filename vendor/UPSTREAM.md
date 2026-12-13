# Vendored trees

## leanVM

- Source: https://github.com/leanEthereum/leanVM
- Commit: `ae93adc7102f1266781c8eb3edf8e36790e8a647` (branch `144b-signatures`, 2026-12-11): the 143-bit leanSPHINCS
  (layers 5, 5 and 18, FORS k = 16, WOTS+C w = 16, 143 bits SUF, 36-byte keys and messages, 5,646-byte signatures),
  self-contained KECCAK rows, and the word-challenge Keccak reduction. It is the one leanSPHINCS in this repository:
  ark/ signs with it and the coins machine verifies it.
- Copied with `git archive`: the tracked files, licenses included (`LICENSE-APACHE`, `LICENSE-MIT`), except
  `formal/`, upstream's Lean formalization, which nothing here builds or runs.
- Built with Rust 1.100.1 (`rust-toolchain.toml` at the project root).

### Local changes

Every difference from upstream is in `patches/`, as a diff against the commit above, applied in order. They are the
commits of leanVM branch `hub-144b`, one a patch; the same patches on `b813e679` are branch `hub-patches-b813`.

| Patch | Touches | Effect with default features |
|---|---|---|
| `0001-verifier-count-feature.patch` | `crates/verifier` | None. A `count` feature that tallies field products, permutations, hashes and proof bytes by stage. |
| `0002-verifier-port-accessors.patch` | `crates/verifier` | None on what the verifier accepts. Under `count`, a trace of the transcript's permutations, which `crates/portgen` reads for the Solidity port's fixtures. |
| `0003-program-opening.patch` | `crates/verifier`, `crates/fiat_shamir_prover`, `crates/stable_prover` | None on a plain proof. `prove_then` and `verify_execution_committed`: a proof that opens a commitment to its program, which a settling root sends on chain. |
| `0004-chain-transcript.patch` | `crates/verifier`, `crates/fiat_shamir_prover`, `crates/zkdsl_compiler` tests, `crates/aggregation` test, `guests/lean_ethereum.py` | The transcript is a Keccak-256 hash chain (a step hashes the state's digest, up to four scalars and their tag bytes), which the EVM verifies in one hash a step. The guest's sponge is rewritten to it, so the aggregation guest's IV is pcs's own (its pin test says so), and upstream's duplex test of the guest's step is rewritten for the chain. |
| `0005-keccak-factored-weights.patch` | `crates/verifier` | None by default. A `factored` feature computes the Keccak opening's weights from the output and input words and their windows, never a 1,600-bit table: the form the Solidity port uses. |
| `0006-compiler-min-size.patch` | `crates/zkdsl_compiler` | None on upstream's guests. A floor on a program's padded size. |
| `0007-zero-knowledge.patch` | `crates/zk` (new), `crates/verifier`, `crates/fiat_shamir_prover`, `crates/stable_prover`, `crates/aggregation`, `guests/zk.py` (new) | None on a plain proof. Zero-knowledge execution proofs (`prove_zk`, `zk::execution::verify_execution`) and their in-guest verifier `zk_verify_execution` in `guests/zk.py`, ported to 144b's Keccak reduction. The recorder's test accepts a hidden key that moves an opened claim as well as one that breaks a row: 144b's KECCAK `fill1` column is committed and bound by the opening, and in no constraint. |
| `0008-portable-multiply.patch` | `crates/stable_prover/primitives` | None on a proof. On a target without carry-less multiply instructions, WebAssembly among them, the branch-free integer form of the product. |
| `0009-wasm-thread-count.patch` | `crates/stable_prover/parallel` | None off WebAssembly. On wasm the pool's size comes from `LEANVM_THREADS`. |

To check: `git archive` the commit into an empty directory, delete its `formal/`, apply the patches in order with
`patch -p1`, and `diff -r` the result against `vendor/leanVM`. It is empty.
