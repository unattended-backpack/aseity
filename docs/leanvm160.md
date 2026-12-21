# leanVM at 160 bits: the move, and what to review

Tim's decision (2026-12-16): take leanVM's `main` whole, at the release `bindings-v0.24.0` (`8b49ee6b7`), in place
of `ae93adc71` (branch `144b-signatures`). It brings leanSPHINCS and leanXMSS at 160 bits (`f8e8dad18`, #1182) and,
before them, a 192-bit field with plain WHIR at 128 bits of security (`c2ca69cba`, #1160). Every machine keeps
working as it does now: Brainfuck, Coins and Shielded. Any pcs patch that no longer applies, or is no longer needed,
is written up here for review rather than dropped.

The work is on branch `leanvm160`, in the worktree `~/ef/pcs-leanvm160`, so that the `drawer` checkout and its
preview (`pcs-ark`, 18571 to 18574) stay as they were. leanVM's side is branch `hub-160` of a clone of upstream, one
commit a patch, as `hub-144b` was; its patches so far are in `vendor/patches-160/`, until `vendor/leanVM` is replaced.

## Measured: 144b, upstream's 160, and pcs's 160

leanVM's own bench (`leanvm-bench`, stable prover, 4 threads, `log_inv_rate` 4, the settlement root's rate): an
aggregation of 8 leanSPHINCS signatures, and a 2-to-1 recursion over children of 4.

| | 144b with pcs's patches | upstream 160 (`8b49ee6b7`) | pcs's 160 (0001 to 0006, 0009) |
|---|---|---|---|
| Aggregation: proof | 120.8 KiB | 149.4 KiB | 148.2 KiB |
| Aggregation: prove, verify | 0.57 s, 9 ms | 0.69 s, 10 ms | 0.72 s, 23 ms |
| Recursion: proof | 134.2 KiB | 164.7 KiB | 167.0 KiB |
| Recursion: cycles | 251,672 | 269,861 | 279,080 |
| Recursion: KECCAK rows | 2^12.53 | 2^12.54 | 2^12.70 |
| Recursion: XOR, SET | 2^15.70, 2^15.10 | 2^15.99, 2^14.81 | 2^16.07, 2^15.05 |
| Recursion: committed | 2^22.73 | 2^22.91 | 2^23.12 |
| Recursion: prove, peak memory | 1.7 s, 1.6 GiB | 1.4 to 1.9 s, 1.9 GiB | 2.9 to 3.3 s, 2.6 GiB |

- **Proofs grow about 24% with upstream's protocol** (the 192-bit field, plain WHIR), at the same rate. pcs's patches
  add 1.4% to the recursion's. A settlement root of 167 KiB is more than one `TX_BYTES` (128 KiB) transaction; the
  posting already splits proofs into parts, so it costs calldata, not a rule. To check against the hub's real root.
- **The chain transcript costs the recursion guest** 11% more KECCAK rows than upstream's duplex, and its XORs cross
  2^16, which doubles that table: a step of four scalars is two `KECCAK`s and XORs its second block's cells, and every
  step of three or four writes its constant lane-16 run. That threshold, not the hashing, is most of the doubled prove
  time here; the hub's guests sit at other sizes. Ways to cut it, if it matters there: scalars packed at 24 bytes (four
  in one block, at the price of splitting limbs in the guest), or one constant run per function.
- A grind whose nonce is a step's fourth scalar now takes upstream's batched search (the first block permuted once):
  the transcript's own test went from 32 s to 0.25 s.

## The 160-bit leanSPHINCS

| | 143 bits (`ae93adc71`) | 160 bits (`8b49ee6b7`) |
|---|---|---|
| Hash value | 18 bytes | 20 bytes |
| Public key, message | 36 bytes each | 40 bytes each |
| Layers (bottom first) | 5, 5, 18 | 5, 5, 20 |
| FORS | 16 trees of height 10 | 17 trees of height 10 |
| WOTS+C | w = 16, 36 chains, target sum 340 | w = 4 (chains of 16), 40 chains, target sum 375 |
| Context | | `leanSPHINCS:160-v1` |

## The patches

Each of pcs's nine patches, as it fared on the new base.

| Patch | Fate | Notes |
|---|---|---|
| 0001 verifier count feature | Carried | Upstream rewrote the field (three limbs) and WHIR; the 30 tallies and stage marks sit where they did. |
| 0002 verifier port accessors | Carried | Applied cleanly. |
| 0003 program opening | Carried, changed | Upstream dropped grinding from the ring switch and the OOD sample: the committed program's opening drops its batch grind and its OOD grind with them, and reads its root as one digest. Its prover half, in pcs's crates, must drop the same grind. |
| 0004 chain transcript | Carried, re-derived | See below: the step's layout is re-derived for 192-bit scalars. Upstream's map from a permutation's output to a challenge, and its proof-of-work lane, are kept. |
| 0005 Keccak factored weights | Carried | Upstream moved the expansion of output word weights to bit weights out of `verify_keccak` into its callers; the patch's form (`verify_keccak` takes the word weights and expands them inside, factored or not) is kept, which is the same arithmetic. The windows follow upstream's 20-byte values (a tenth output window, the placed write's fill split into `part_a` and `part_b`) through the tables `factored` reads. Real proofs verify under `factored`: the prover core's suite and the aggregation suite's 60. |
| 0006 compiler minimum size | Carried | Applied cleanly. |
| 0007 zero knowledge | **Blocked: Tim's decision** | Upstream has no zero knowledge of its own, and the hiding commitment cannot be carried onto plain WHIR as it stands: see "Zero knowledge on plain WHIR". |
| 0008 portable multiply | **Dropped, to review** | Upstream's `bdd604575` does what it did: the provers' portable carry-less product is now `verifier::clmul`, the integer-product method this patch had taken from the verifier. WebAssembly gets it without a patch. |
| 0009 wasm thread count | Carried | Applied cleanly; upstream's pool still reads no thread count on WebAssembly (it has `set_num_threads`, which the page could call instead). |

## The chain transcript at 192 bits (0004)

Upstream's sponge writes a waiting scalar as four lanes, its three limbs and then its tag, and a guest carries it as
two 128-bit KECCAK cells, `[c0, c1]` and `[c2, tag]` (a KECCAK cell is a word whose top limb is zero). The chain
keeps that layout and upstream's four scalars a step, so that every call site of the guest stays as upstream wrote it
(they fill and permute in fours, with `% 4` counts throughout).

- A step hashes the state (32 bytes), each waiting scalar as its 32 bytes, and a 4-byte suffix, the count of
  scalars: `36 + 32k` bytes, one block for `k <= 3`. Four scalars are two blocks: the first is the state, three
  scalars and the count as an 8-byte word (136 bytes), the second the fourth scalar and the 4-byte count, 172 bytes
  in all (`verifier::chain_hash`). Every length is 4 more than a multiple of 8: never a Merkle node's (64 bytes) nor
  a leaf's (a multiple of 8). The seed is `iv || public input || ff 00 00 00`, whose suffix no step's is.
- A challenge is the digest's four lanes as upstream reads a permutation's first four, `lane_0 + lane_3`,
  `lane_1 + lane_3`, `lane_2`, and a grind's proof of work is the fourth lane, as upstream's.
- Why the count word in a four-scalar step: a guest names a state that may lie behind a heap pointer only as a
  `keccak` operand slice, never word by word. So three scalars are one bare permutation (`keccak(..., state=)`)
  whose lane 16, the suffix and padding, is a constant run; four are the same permutation with the count as lane
  16, continued by `keccak_cells(..., state=)` over the fourth scalar's cells and the suffix. No cell is split.
- Cost: a step of at most three scalars is one hash, as before; a step of four is two, where the duplex took one.
  The EVM pays it in one `KECCAK256` of 172 bytes.
- The aggregation guest's IV is pcs's own: `41aba596...e955`.

To review: the four-scalar layout (the count word mid-message) is the one choice of shape here that upstream did not
make for us.

## Zero knowledge on plain WHIR (0007)

**Decided 2026-12-16: option 1, for maintenance with upstream.** Upstream already has the hiding commitment on plain
WHIR: leanPCS (`origin/lean-pcs`, ZOOK Construction 11.1, its zero knowledge proved in Lean on
`origin/lean-pcs-security`). It is vendored unmodified as patch 0010, and our proofs are fitted to its one-point
opening with two commitments (`docs/zk-deviations.md`, "Zero knowledge on leanPCS"). The analysis below is kept as
it was written.

0007's hiding commitment (`stable_prover/pcs/src/hiding.rs`, its rank model `hiding_model.rs`, and level 0 of
`whir.rs`) is built on the WHIR of `ae93adc71`. That WHIR folds two lanes `F`, `G` into `G + (alpha + beta X) F`, so
every round lengthens a lane by one coefficient, and a round sends four values (`v_G`, `v_F`, `t_0`, `t_1`). The
hiding layer puts each lane's padding in the coefficients past `2^mu`, as `What_mu(X + s) (X + s)^6 S_u(X)`, encodes at
one rate bit less onto the same domain, and its rank model shows that the openings reveal nothing past what the
padding covers.

Upstream's plain WHIR (`c2ca69cba`) folds lanes linearly, `(1 + alpha) v_2m + alpha v_2m+1`, with degree-2 round
polynomials and no `X` term: no lane grows and there is no high part. The padding has nowhere to live, and the rank
model's argument does not apply. Carrying 0007 over is therefore a new construction, not a port. The other layers
(`crates/zk`'s record, Spartan outer proof and walk; `guests/zk.py`) sit on top of the hiding commitment and follow it.

Options:

1. **A new hiding commitment for plain WHIR.** The usual route masks the committed polynomial with a random one of
   the same degree (WHIR's zero-knowledge variant, or a sum-check mask) and opens a random combination. It needs its
   own security argument, a new rank model and tests, then `crates/zk` and `guests/zk.py` rebuilt on it.
2. **Keep the old WHIR for zero-knowledge proofs only.** A ZK proof would commit with the X-shifted fold (carried to
   the 192-bit field) while plain proofs use upstream's WHIR. The hiding argument then still holds, re-checked at
   the new field, but pcs carries a second PCS that upstream does not have, and the in-guest verifier carries both.
3. **Plain proofs for now.** Every app proof the hub takes is zero knowledge today: `hubsettle` proves each machine's
   app with `prove_zk` (facts, Coins' and Shielded's spends), and the hub's guest embeds `guests/zk.py` to verify
   them. Plain proofs in their place would let every machine settle at once, but would reveal each proof's witness
   (a spend's notes and keys) to anyone who reads it. Not acceptable past a demo.

What every option shares: `crates/zk`'s walk, record and Spartan outer proof, and `guests/zk.py`'s hidden walk
(about 4,000 lines between them), mirror the plain verifier's walk with hidden values. They move to the 192-bit field,
the new layout and Keccak table, and the chain transcript whichever option is taken, as the plain verifier did. Only
the single opening of the hiding stack differs:

- Option 1 replaces it with a new hiding commitment on plain WHIR: a new construction, a new rank model and its
  argument, before any of it is trusted.
- Option 2 keeps the opening that exists, the X-shifted fold with its padding, carried to the 192-bit field (its base
  field, GF(2^64), and its rank model do not change), and only zero-knowledge proofs commit with it. pcs then
  carries that second opening in the prover, the Rust verifier and the guest, as it already does in `zk.py`.

Recommendation: option 2 now, which keeps a hiding argument already checked, and option 1 as later work, if carrying
the second opening proves a burden. Option 3 only for a demo that shows no real notes.

Every machine waits on this: with no `zk` crate, `shieldedapp`, `coinsapp`, `hub` and `hubsettle` do not build. What
does not wait, and goes on meanwhile: Ark (its 160-bit signer, its on-chain leanSPHINCS verifier, the wallet core,
the page's signer), the Solidity proof verifier's port to the 192-bit field and plain WHIR (which plain root proofs
need whatever is chosen), and the coins leaf's verification of 160-bit signatures.

## Ark at 160 bits

- **Sizes:** a key is 40 bytes, stored as two words of 20 bytes each, left-aligned (was 18). The key signs a 32-byte
  digest followed by 8 zero bytes (was 4). A signature is 6,772 bytes (was 5,646). These are the 160-bit analogues
  of the choices made for 143 bits; to review.
- **The on-chain verifier** (`ark/contracts/src/vendor/lean-sphincs/LeanSphincs.sol`) is generated by
  `ark/contracts/script/lean-sphincs/gen.py`. The 143-bit one's generator was lost, so this one is new. It keeps the old
  design (pure assembly, `P` and the address packed so each hash is one `keccak256`). It agrees with the Rust reference
  on 29 valid signatures (upstream's known answer and accepted cases, and fresh ones), 50 known rejects (upstream's
  and the reference's, the target-sum forgeries among them), and 860 single-bit mutations; it refuses wrong lengths
  and nonzero padding. Gas for one verification in a vault's transaction: about 96,900, against about 88,100 for the
  143-bit verifier (10% more, as the hashes: 900 against 812).
- **What it accepts, as the reference does:** a top leaf outside the subtree a key keeps; any counter that meets the
  target sum, not only the smallest a signer finds; and digest bits it never reads (6 past the FORS leaves, the
  top 7 of the tree bytes, the top 3 of the leaf byte).
- **New addresses** (CreateX salts mined anew with `createxcrunch`): verifier
  `0x0000000037C0099ec03Cb4C16968170062c90ad2`, factory `0x000000000679e95F81F4a492806BE8A5877D2878`, the account
  implementation `0x48dB71c55909947ad3d337699fe1C3E95d7F1821`. Nothing is deployed to Sepolia; the Sepolia deployment
  stays the 143-bit one until Tim says otherwise.
- **A 143-bit keystore** (version 1) is refused with that reason, never opened: its keys would give other public keys,
  so other vaults. New keystores are version 2.
- **Checked:** the contracts' 59 tests (the account's 49 end to end through the Rust signer); the wallet core's 44,
  the relay's 8 and 2; on a chain of the port's own (`pqsa160`, port 18645): `make demo` (a vault created through the
  EntryPoint, a send, the direct path, the relay's three refusals), the golden vectors read from the deployed
  contracts, and `make test-ark` (type check, unit tests, the wallet on chain, 13 browser tests in Chrome and
  Firefox; the 3 hub tests skip without a preview). The popup's test expects the chain's own node among the built-in
  suggestions, which list 18545 and 18571: it was run once with 18645 added for the run, and passed.

## The Solidity verifier at 192 bits

`contracts/src/verifier` verifies the new protocol: E in one word as three limbs (`F.sol`, an E product is three packed
integer products), the chain transcript (`T.sol`), plain WHIR, the memory's third limb, the new Keccak table through
regenerated `Tables.sol`, no grind but WHIR's query grind. The phase-0 proofs, regenerated by `measure`, verify a unit
at a time on the Rust verifier's sponge trace, and every mutated proof `portgen` writes is rejected with the Rust
error. The tests that read proofs from `tree`, `hubsettle` and the posted batches wait on the `zk` crate.

Gas of a whole verification, summed over its units (`StagedTest`), against the 128-bit verifier's:

| Proof | Units | Gas | Before | Largest unit | Before | Transactions | Before |
| --- | --- | --- | --- | --- | --- | --- | --- |
| preimage, rate 1/16 | 187 | 109.5M | 85.7M | 9.58M | 6.82M | 13 | 10 |
| preimage, rate 1/2 | 381 | 206.3M | 186.7M | 9.60M | 6.84M | 21 | 18 |
| hashchain4096, rate 1/16 | 212 | 123.6M | 98.1M | 9.01M | 6.44M | 13 | 11 |

No verification fits a 30M block: they take 3.7, 6.9 and 4.1 blocks of gas, spread over sessions whose largest
transaction is 11.8M (was 9.9M), under the 16.8M transaction cap. The rise is the field: an E product costs 3,680 gas
(was 1,610), E times K 2,382 (was 962), an E square 863 (was 584). The largest unit is still the bus's tail.

## Checks so far

- `hub-160` with 0001 to 0003: the whole leanVM workspace builds, tests included (Rust 1.100.1, pcs's pin).
- `hub-160` with 0001 to 0004: `cargo test --release --workspace`, 62 suites ok; the aggregation suite's 60 (recursion
  over real child proofs) among them; the step test (`fiat_shamir_prover`, a step at every count and a grind of one
  and two blocks is Keccak-256 of its stated bytes); the guest's steps against the prover's, from a stack state and
  from a heap pointer (`zkdsl_compiler` `transcript_helpers`, 4).

## Status, 2026-12-16 evening

- **leanVM** (`vendor/leanVM`, patches 0001 to 0006, 0009 to 0012): upstream's leanPCS vendored unmodified (0010,
  0011), zero knowledge on one leanPCS commitment and opening (0012, `docs/zk-deviations.md`). The workspace's 586
  tests pass; the guest's zero-knowledge verifier agrees with the native one on honest and tampered proofs (21 tests),
  and is built only for the shapes its host accepts.
- **pcs**: every crate on the 192-bit field; the hub accepts one zero-knowledge shape, `(20, 1)`, the one every app
  proof reaches, and refuses to prove any other; the hub's program is back to `2^19` instructions. 171 pcs tests and
  124 of 124 `forge` tests pass on regenerated fixtures.
- **L1**, against the 143-bit branch: a batch's resolution about 158M to 167M gas (session 1 113.6M to 123.4M, session
  2 44.2M) against about 148M; the posted header 576 bytes; `settle` 145,047 gas, `land` 50,647. Zero-knowledge proofs
  never reach L1: message nodes verify them in the guest.
- **Ark**: done at 160 bits (above).
- **Left**: the WebAssembly prover and replica, the page and Ark builds against the new tree, the end-to-end suites,
  then the preview on separate ports.
