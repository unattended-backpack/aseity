# Parity with dependencies: decisions made overnight

Branch `parity` (worktree `/home/tim/ef/pcs-parity`), opened 2026-12-11 from `dev` at `44476b0`. Tim asked for the
work before going to bed and asked that every decision needing his input be made on best judgment and written here for
his review. Each entry says what was decided, why, and what it would take to reverse.

The gaps are numbered as in the conversation of 2026-12-11: 1, facts versus transitions (order-free aggregation); 2, who
can take part (a program with no machine); 3, width per settlement (`MAX_STEPS = 16`); 4, cost floor and synchrony;
5, changing the aggregator.

## D1. What "gap 4" means here

My answer of 2026-12-11 used "gap 4" twice. Section 4 was the cost floor and synchrony; the facts-lane bullet then said
the lane lets contracts consume results "without becoming hub members" and labelled that gap 4, while the next sentence
said the lane does nothing for the cost floor or synchrony. Tim asked for gaps 2, 1 and 4 closed, following that list.

Decided: gap 4 is read as the consumption path, that any L1 contract can act on a settled result without being a hub
member. The cost floor and synchrony are not closed on this branch: on Fusaka they need the protocol (leanPCS and
`MULFIELD`), or a protocol change of ours that Tim has held back for his word (folding the program opening into the
execution opening, a prime-field last proof). Nothing on this branch touches them.

## D2. Commits

The branch holds local commits, with no attribution trailer (Tim's global rule overrides the session's), and nothing is
pushed. A branch is what Tim asked for, and commits let him review the work step by step. To reverse: squash or drop
them.

## D3. The untracked `docs/`

`docs/` is untracked on `dev`. The worktree has a copy of it so I could read the design notes. Only this branch's own
documents (`docs/parity-*.md`) are committed; the rest stay untracked here as they are on `dev`.

## D4. Facts get a tag of their own, `hub/fact`

A fact's word is `hash(program id | fact | "hub/fact")`. I considered reusing the claim proof's word (`hub/prf`), since
a claim's proof already publishes `hash(id | c | hub/prf)` and needs no new wrapper. I did not: reuse would make every
shielded spend proof an L1 fact, and a consumer could read "this spend proof verified" as "this spend settled", which
it is not (nothing in the proof says the nullifier was unspent). A fact program is its own kind of program, under its
own wrapper (`crates/hub/guests/app_fact_main.py`), and no machine's proof states a fact. To reverse: one constant.

## D5. One fact node for plain and zero-knowledge proofs

The fact node takes a hinted flag and runs either upstream's plain in-guest verifier or our zero-knowledge one, then
evaluates the program's rows at the claim it leaves. One node kind (`g^4`), not two, to keep the join's bytecode small:
it grew by 135 instructions, from 430,847 to 430,982, inside its 2^19 padding, so a settlement's cost is unchanged.

Exposure that comes with it: a zero-knowledge fact has no plain leaf beside it, as a claim lift has. A flaw in our
zero-knowledge verifier (our own argument, under review by Tim's colleagues) would become a false fact that any L1
contract may act on, where today it could only corrupt a shielded machine. Tim may prefer zero-knowledge facts off
until that review is done: setting the flag to plain-only is a one-line guest change and a new program commitment.

## D6. A fact names no machine, no domain and no chain

A fact holds of its program wherever it is read, so two hubs, or two roots, may state the same fact and both are right.
What a fact authorizes, and that it is used once, is for the fact program and its consumer to bind into the 32 bytes
(the leanPCS draft's "a proof is not tied to its transaction" applies word for word). The example consumer shows how.
