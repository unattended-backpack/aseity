# Vendored trees

The project follows the canonical leanSPHINCS: the scheme of `ethereum/lean-sphincs`, whose Lean specification is
normative. Its verifier is vendored from there, and its signer from leanVM, whose `lean_sphincs` crate implements the
same scheme. Both are pre-audit: `ethereum/lean-sphincs` is under audit and may still change.

## leanVM (the signer)

Inside pcs, the signer's leanSPHINCS and Keccak-256 are pcs's own vendored crates, shared by both projects:
`../vendor/lean_sphincs_143` (leanVM `144b-signatures`, `57c8f9814`, the scheme with layers 5, 5 and 18, FORS k = 16,
WOTS+C w = 16 and one key shape) and `../vendor/leanVM/crates/keccak256` (pcs's, with 144b's additions). Their
provenance, their local changes and the checks that they are this scheme are in `../vendor/UPSTREAM.md`. The
crates' Cargo manifests name the package `lean_sphincs_143` and keep calling it `lean_sphincs`.

### Test vectors

`../vendor/lean_sphincs_143/tests/lean_sphincs` holds upstream's known answer (`known_answer.hex`) and its rejected
cases (`known_answer_rejects.hex`): the known answer with one field changed, and with one layer's counter replaced by
the first whose digits sum to one off the target, every chain opened at its digit, so that the target-sum check alone
rejects it. `make vectors` reads both, with fresh signatures, into `contracts/test/vectors/verify.json`, which the
verifier's tests check case by case. From the shared crates it writes that file byte for byte as before.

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
