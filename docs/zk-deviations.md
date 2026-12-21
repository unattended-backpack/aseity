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

## Zero knowledge on leanPCS, 2026-12-16

Tim chose upstream's own hiding commitment (option 1 of `docs/leanvm160.md`) for maintenance with upstream. The X-shifted
fold, its padding and its rank model (0007's `hiding.rs`, `hiding_model.rs`) are gone. The hiding opening is now
upstream's leanPCS (`crates/lean_pcs`, ZOOK Construction 11.1), vendored unmodified as patch 0010 from `origin/lean-pcs`
at `72bc6402f`. That commit is a draft on a branch, not a release: it states that it gives the same proof bytes as
`008c688d3`, the code the Lean theorem `zeroKnowledge_holds` (`origin/lean-pcs-security`) speaks about.

leanPCS commits `2^n` words of `K` (`16 <= n <= 32`), opens once per commitment at one point of `E^n`, and hides the
words from an honest verifier except the claimed value and the commitment's two out-of-domain values. Our proofs used
one opening of a general weight over the data, the keys and the outer proof. We fit our side to leanPCS's interface
rather than patching it:

1. **Two commitments.** `A` holds the execution stack; `B` holds the key slots (dummies, the outer Spartan's mask,
   the keys). Both are committed before the hidden section, as layout K1 committed its one stack. Each has a block of
   uniform pad words at its end that no claim of ours weighs.
2. **The data's claims reduced in the hidden section.** The ring-switched claim and every column's point claim (a
   point claim on a placed column is a point claim on `A`: the placement's bits are coordinates) are batched by a
   random combination into `sum_x W(x) A(x) = c`, then a sumcheck of `n` degree-2 rounds reduces it to `A(r)`. Its
   messages and `c` are hidden scalars, so the outer proof checks them as it checks the rest of the walk. leanPCS
   then opens `A` at `r`, and the revealed `A(r)` enters the outer system as a public constant.
3. **The outer claim as one point.** A slot is an element of `E`, three words `c_0, c_1, c_2` and a zero word, at word
   index `4s + l`. At `t = (y / (1 + y), y^2 / (1 + y^2))` the weights `eq(t, l)` are `lambda (1, y, y^2, y^3)` with
   `lambda = 1 / ((1 + y)(1 + y^2))`, so `B(t, p) = lambda z(p)`: the outer Spartan's claim on the slots at `p` is one
   point claim on `B`. (A nonzero fourth word only changes which element of `E` a slot is, `c_0 + c_1 y + c_2 y^2 +
   c_3 y^3`, consistently in every claim, so soundness does not lean on it.)

**What is revealed, and why it is hidden.** Per commitment, three elements of `E`, nine `K`-linear functionals of the
words.

- `B(t, p)` is the outer claim's value, which 0007 already made public; the outer proof's uniform dummy slots mask it,
  as before.
- `A(r)`, and both commitments' out-of-domain values, are each a `K`-linear map of the words. Their restriction to the
  commitment's pad must have full rank (nine on `A`, six on `B`, whose claim does not weigh the pad). The words are
  then uniform and independent of the data whatever the data. A test computes that rank at real points.

**The cost.** Two leanPCS openings where 0007 had one, and the hub's guest verifies both. If that is too much, letting
leanPCS open several point claims at once would merge `A` and `B`; that is a change to upstream's construction and
Tim's call.

**Assumptions.** The Lean theorem covers one opening of one commitment; we use two independent commitments, each
opened once, with fresh randomness. The values we reveal are covered by our pad argument above, not by upstream's
theorem, which leaves them public by statement.

**Amended the same day: the outer claim is a weighted sum, so `B` carries a mask.** The outer Spartan ends in a
linear claim `sum_s w_s z_s = v` with dense weights (0007 opened it directly, skipping Spartan's second sumcheck).
`B` now holds the slots `z` and as many uniform slots `H` (`zk::slots`). The prover sends `S = sum_s w_s H_s`, the
verifier draws `alpha`, and a sumcheck of `log2(n_slots)` degree-2 rounds proves `sum_s w_s (z_s + alpha H_s) = v +
alpha S`; it ends at one point of `B`, the limb point, then `rho`, then the half bit `alpha / (1 + alpha)`, where `B`
is `limb_scale (z + alpha H)(rho) / (1 + alpha)`. Every message is a function of `z + alpha H`, a one-time pad on the
slots. The top four slots of `z` stay unused and uniform; given `z + alpha H`, the two out-of-domain values reveal a
map of `z` that has rank six on them (`zk::slots::tests`). `B` doubles to `8 n_slots` words; leanPCS needs at least
`2^16`, so at least `2^13` slots.

**Superseded the same day: one commitment, one opening (Tim chose the merged layout, to stay close to upstream's one
commitment, one opening).** The two commitments above, the hidden data reduction and the slot mask are gone
(`zk::opening`). One leanPCS commitment holds four regions of `2^x_log` words: `x` (the stack in the lower half; the
key slots, four words each, and a 16-word uniform pad in the upper half) and three uniform masks `H_0, H_1, H_2`.
After the outer Spartan every claim is one linear claim `<W, x> = T`: the Spartan's on the slots, and the data's (the
ring-switched claim and each column's), batched by powers of `beta`, their hidden values moved onto the keys as 0007
did (`Record::weigh_with`), so `T` is public. The prover sends `S_j = <W, H_j>`, draws `alpha`, and a sumcheck on
`<W, x + alpha H_0 + alpha^2 H_1 + alpha^3 H_2>` ends at one point of the commitment, the region coordinates
`alpha / (1 + alpha)` and `alpha^2 / (1 + alpha^2)`.

- Why three masks: the stack's words are in `K`, and `x_w + alpha H_w` with one `K`-valued mask reveals `x_w`. With
  three, `H_0 + alpha H_1 + alpha^2 H_2` is uniform in `E` whenever `alpha` is not in `K` (probability `1 - 2^-128`).
- What is revealed: every round message and the opened value are functions of the masked table, uniform whatever
  `x`. Given `x` and the masked table the masks are fixed, so `S_j = <W, B_j(f)> + B_j(1) T` is public. The two
  out-of-domain values reveal a map of `x` of rank six on the pad (`zk::opening::tests`).
- Soundness: `x`, the masks and every `S_j` are fixed before `alpha`; the identity has degree 3 in `alpha`.
- Cost at the fixture (stack `2^24`, rate 1/2): one opening of 322 KB against 299 KB and 125 KB; the commitment is
  `2^(x_log + 2)` words, eight times the plain stack.
