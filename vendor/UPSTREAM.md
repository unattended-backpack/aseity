# Vendored trees

## leanVM

- Source: https://github.com/leanEthereum/leanVM
- Commit: `b813e6792f81be77b6b6bef8baae539a0426fe48` (`main`, 2026-12-06)
- Copied with `git archive`: the tracked files, licenses included (`LICENSE-APACHE`, `LICENSE-MIT`), except
  `formal/`, upstream's Lean formalization, which nothing here builds or runs. One upstream test reads it,
  `crates/verifier/tests/whir_table`, and fails here for want of it; `make test` runs only this project's crates.
- Built with Rust 1.100.1 (`rust-toolchain.toml` at the project root). Upstream names no toolchain and builds on
  the current stable.

### Local changes

Every difference from upstream is in `patches/`, as a diff against the commit above.

| Patch | Touches | Effect with default features |
|---|---|---|
| `0001-verifier-count-feature.patch` | `crates/verifier` | None. Adds a `count` cargo feature (`src/count.rs`) that tallies field products, sponge permutations, hashes and proof bytes by stage. Off by default; 126 lines added, none removed. |
| `0002-verifier-port-accessors.patch` | `crates/verifier` | None on what the verifier accepts. Adds `Form::terms`, read access to a bus form's terms, and under the `count` feature a trace of the sponge: every permutation's output with both cursors. Both feed `crates/portgen`, which generates the Solidity port's tables and test fixtures. 41 lines added, none removed. Applies on top of `0001`. |
| `0007-zero-knowledge.patch` | `crates/zk` (new), `crates/verifier`, `crates/fiat_shamir_prover`, `crates/stable_prover`, `crates/aggregation`, `guests` | None on any plain proof, and none on the aggregation guest's bytecode or the hub join's commitment (both measured equal). Adds zero-knowledge execution proofs: `prove_zk`, `zk::execution::verify_execution`, and the in-guest verifier `zk_verify_execution(fsiv, pib, claim)` in `guests/zk.py`, one text for every bytecode log; `aggregation::zk_guest` builds a program over it and the hints it reads from a proof (what `crates/zklift` uses). It is leanVM branch `zk/hub` (zero knowledge on `zk/master`, these patches cherry-picked under it) against `hub-vendor` (`b813e679` and `0001` to `0006`), for those paths, plus `crates/zk` in the workspace. Applies on top of `0006`. |
| `0008-portable-multiply.patch` | `crates/stable_prover/primitives` | None on any proof: the portable carry-less product returns what the schoolbook did (tested against it). On a target without PMULL or PCLMULQDQ, WebAssembly among them, the product is the verifier's branch-free integer-multiply form in place of a 64-step shift loop: a zero-knowledge spend proof falls from 54 s to 6.4 s in WebAssembly, 22 s to 4.8 s in portable native code (`artifacts/shapes/measure.log`). Builds with either instruction never run it. Applies on top of `0007`. |
| `0009-wasm-thread-count.patch` | `crates/stable_prover/parallel` | None off WebAssembly. On a wasm target, which reports no parallelism, the pool's size comes from `LEANVM_THREADS` (one if unset): a page sets it from `navigator.hardwareConcurrency`. The pool's threads, locks and condition variables otherwise build unchanged for `wasm32-wasip1-threads`. Applies on top of `0008`. |

To check: `git archive` the commit into an empty directory, delete its `formal/`, and `diff -r` it against
`vendor/leanVM`.
