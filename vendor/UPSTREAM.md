# Vendored trees

## leanVM

- Source: https://github.com/leanEthereum/leanVM
- On branch `sol144`: a `git archive` of our leanVM branch `hub-144b-factored` (`9f95a6620`), which is upstream's
  144b tip `ae93adc71` with our patches 0001 to 0009 as commits, 0005 ported onto 144b's Keccak reduction. Those
  commits, not the files in `patches/`, are the local changes on this branch: `patches/` and the commit below
  describe the tree `integration` vendors, and are rewritten when this branch merges. 144b's `keccak256` carries
  what patch 0010 added, so 0010 is not applied here.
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
| `0010-keccak256-144b-additions.patch` | `crates/keccak256` | None on anything pcs builds: it adds leanVM 144b's `shake256`, `shake256_many`, `adrs`, `th`, `th_digests`, `frame` and `pad` (and their tests) for `vendor/lean_sphincs_143`, and gives the private `final_block` its first padding byte as an argument (Keccak-256 passes `0x01` as before). Nothing is removed. Applies on top of `0009`. |

To check: `git archive` the commit into an empty directory, delete its `formal/`, and `diff -r` it against
`vendor/leanVM`.

`crates/keccak256` also carries leanVM 144b's additions (patch `0010-keccak256-144b-additions.patch`, below), so that
`vendor/lean_sphincs_143` builds on it. `diff -r` therefore differs in that file by exactly that patch.

## leanSPHINCS at 143 bits (`vendor/lean_sphincs_143`)

The scheme ark/ signs with (`crates/pqsa`, the wallet's core, relay and WebAssembly), vendored once for both projects.

- Source: https://github.com/leanEthereum/leanVM, branch `144b-signatures`, commit
  `57c8f9814ef47df33c42d703c9f8a70f8dc854f2` (2026-12-10): layers 5, 5 and 18, FORS k = 16, WOTS+C w = 16, one key
  shape (the first 2^10 leaves of the top tree kept), 143 bits SUF, signatures of 5,646 bytes.
- Copied: `crates/lean_sphincs` (with its tests and upstream's known-answer vectors) and the licenses.
- It is its own package, `lean_sphincs_143`, with its library still named `lean_sphincs`, because leanVM's own
  `aggregation`, `claims` and `lean_vm`, which pcs builds, depend on the older `lean_sphincs` of `vendor/leanVM`, and
  Cargo holds one package of a name and version. Dependents rename it: `lean_sphincs = { package = "lean_sphincs_143",
  path = ... }`.

### Local changes

| Change | Effect |
|---|---|
| `Cargo.toml` written standalone (its own `[workspace]`, no inherited settings, `keccak256` by path to `vendor/leanVM`) | None on the code. |
| `path_fold` calls (`src/scheme.rs`, `src/fors.rs`) pass `|_| {}` for the visitor | None: 144b dropped the visitor argument that pcs's `keccak256` keeps for `lean_xmss` and the older `lean_sphincs`. |

`keccak256` from 144b is not copied: 144b removes `prefixed_hasher` and `digest_halves_from` (used by `lean_xmss`),
drops `path_fold`'s visitor, and changes `first_nonce` from writing the nonce into a lane to XORing it in, which the
provers grind with. Patch 0010 adds to pcs's crate only what 144b's `lean_sphincs` needs: `shake256`,
`shake256_many`, the compressed address `adrs` and its types, `th`, `th_digests`, `frame` and `pad`, with 144b's tests
of them. Nothing pcs builds calls them, and the join's root is unchanged.

Checked: the crate's own tests (upstream's known answer and its rejects) pass on pcs's `keccak256`; every case of
Ark's `contracts/test/vectors/verify.json` is accepted or refused as expected (`cargo test -p coins --test
sphincs143`); Ark's `make vectors` writes that file byte for byte again, and Ark's `make test` passes.
