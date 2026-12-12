# Vendored trees

The project follows the canonical leanSPHINCS: the scheme of `ethereum/lean-sphincs`, whose Lean specification is
normative. Its verifier is vendored from there, and its signer from leanVM, whose `lean_sphincs` crate implements the
same scheme. Both are pre-audit: `ethereum/lean-sphincs` is under audit and may still change.

## leanVM (the signer)

- Source: https://github.com/leanEthereum/leanVM
- Commit: `57c8f9814ef47df33c42d703c9f8a70f8dc854f2` (branch `144b-signatures`, 2026-12-10), the scheme with layers
  5, 5 and 18, FORS k = 16, WOTS+C w = 16 and one key shape (the first 2^10 leaves of the top tree kept).
- Copied with `git archive`, these paths only: `Cargo.toml`, `Cargo.lock`, `LICENSE-APACHE`, `LICENSE-MIT`,
  `rustfmt.toml`, `crates/keccak256`, `crates/lean_sphincs`. The signer needs nothing else: leanSPHINCS and the
  Keccak-256 it hashes with.
- Built with Rust 1.100.1 (`rust-toolchain.toml` at the project root); upstream pins no toolchain at this commit.

### Local changes

None. The subset is upstream's bytes exactly. Its workspace manifest names members that are not copied; Cargo
reads it only for the settings the two crates inherit, since the project's own workspace reaches them by path and
excludes `vendor`.

To check: `git archive` the commit's paths above into an empty directory and `diff -r` it against `vendor/leanVM`.

### Test vectors

`crates/lean_sphincs/tests/lean_sphincs` holds upstream's known answer (`known_answer.hex`) and its rejected cases
(`known_answer_rejects.hex`): the known answer with one field changed, and with one layer's counter replaced by the
first whose digits sum to one off the target, every chain opened at its digit, so that the target-sum check alone
rejects it. `make vectors` reads both, with fresh signatures, into `contracts/test/vectors/verify.json`, which the
verifier's tests check case by case.

## lean-sphincs (the verifier)

- Source: https://github.com/ethereum/lean-sphincs
- Commit: `28e21de` (`main`, 2026-12-10, "evm: reject a WOTS+C digit sum other than T before the chains").
- Copied: `evm/src/LeanSphincs.sol`, `LICENSE-MIT`, `LICENSE-APACHE`, into `contracts/src/vendor/lean-sphincs/`.
- Built as upstream builds it (`evm/foundry.toml`): solc 0.8.39, via IR, 1,000,000 optimizer runs, Cancun. The
  project's `foundry.toml` restricts the file to those settings; nothing imports it, and scripts and tests load its
  artifact by name, so no file of the project compiles it under other settings.

### Local changes

None. `contracts/test/LeanSphincs.t.sol` pins the hash of the runtime code upstream's own `forge build` makes at this
commit, without its trailing metadata (which hashes the source's path): every instruction of this project's build is
upstream's.

The Sepolia deployment `ethereum/lean-sphincs`'s former prototype repository mentions (`0x04FA…363d`, upstream
`43aca8f`) is an older build than this one.
