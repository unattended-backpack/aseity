

# Brainfuck on the machine standard (crates/aseity): what the hub's app runs, appended to the step function above
# and compiled under the hub's wrapper. The step function is unchanged; the standard's ledger rides beside each
# configuration, seven cells after its sixteen, and only consuming a message touches it.
#
# The kind's word is the root of the configuration's eight words (`bf_hash`), whose inbox word stays zero here: the
# inbox is the standard's. A message is taken as the standard takes it (`as_take`), queued or staged whole, and
# whatever wei it holds goes straight back to its account (`as_exit`): Brainfuck keeps no value. A witnessed entry
# is a private message, run in segments (guests/private.py), which a micro-step never takes.


# An idle machine takes the next message: `bf_consume`, with the inbox the standard's, the ledger going from `led`
# to `nled`.
def bf_take(cfg, nxt, led, nled):
    tab = bf_tables()
    pd0, pd1, pr0, pr1 = bf_load(tab, tab * GEN ** BF_BYTES, GEN ** 9)
    id0, id1, ir0, ir1 = bf_load(tab, tab * GEN ** (2 * BF_BYTES), 0)
    mid = HeapBuf(AS_CELLS)
    e, o0, o1, v0, v1, paid = as_take(led, mid, pd0, pd1, id0, id1)
    assert e != GEN ** 2
    # A commitment's wei goes into the escrow and a cancel cancels (their programs do nothing); any other message's
    # goes back to its account.
    special = as_wei(mid, nled, pd0, pd1, id0, id1, e, o0, o1, v0, v1, paid, paid)
    for k in unroll(BF_TAPE, BF_PROGRAM):
        nxt[GEN ** k] = cfg[GEN ** k]
    nxt[GEN ** BF_PROGRAM] = pr0
    nxt[GEN ** (BF_PROGRAM + 1)] = pr1
    nxt[GEN ** BF_INPUT] = ir0
    nxt[GEN ** (BF_INPUT + 1)] = ir1
    nxt[GEN ** BF_INBOX] = cfg[GEN ** BF_INBOX]
    nxt[GEN ** (BF_INBOX + 1)] = cfg[GEN ** (BF_INBOX + 1)]
    nxt[GEN ** BF_DP] = 1
    nxt[GEN ** BF_IP] = 1
    nxt[GEN ** BF_MODE] = 1
    nxt[GEN ** BF_NEST] = 1
    nxt[GEN ** BF_CURSOR] = 1
    nxt[GEN ** BF_STEPS] = GEN ** BF_BUDGET
    return


# `a + b` for number cells below 2^64, asserted below 2^64.
def bf_add64(a, b):
    ab = as_bits64(a)
    bb = as_bits64(b)
    carry = 0
    out = 0
    for k in unroll(0, 64):
        x = ab[k]
        y = bb[k]
        out = out + (x + y + carry) * const(2 ** k)
        carry = x * y + carry * (x + y)
    assert carry == 0
    return out


# The root of a stream's tree over its bytes at `raw`, a cell each, as `bf_load` builds it: `counts` and `odd` from
# `bf_length`, `(pad, 0)` the padding leaf.
def bf_tree(raw, counts, odd, pad):
    pads = StackBuf(2 * BF_DEPTH + 2)
    pads[0] = pad
    pads[1] = 0
    for k in unroll(0, BF_DEPTH):
        keccak(pads[2 * k:2 * k + 2], pads[2 * k:2 * k + 2], pads[2 * k + 2:2 * k + 4])
    level = bf_leaves(raw, counts, odd, pad, pads[2], pads[3])
    for k in unroll(2, BF_DEPTH + 1):
        level = bf_level(level, counts[GEN ** k], pads[2 * k], pads[2 * k + 1])
    return level[1], level[GEN]


# An idle machine takes the open batch's next entry (plan v4, step 6d): the standard reads it (`as_entry_read`,
# repeatable, so no tag is looked up), and it applies if the standard takes it, it is of the message kind and its
# payload parses (`payload` of `lib.rs`): a head cell of the program's length (its low eight bytes) and the input's
# (its high eight), each below 2^15, then the program in whole cells and the input, the payload exactly as long as
# they say. Everything is read off the payload: the prover has no say in whether it applies. Applied, its program and
# its input are loaded from the payload's own cells, which the standard hashed, and it runs as a message through the
# vault would; refused, the configuration stays and only the cursor moves.
def bf_entry(cfg, nxt, led, nled):
    cp_counts = HeapBuf(BF_DEPTH + 1)
    ci_counts = HeapBuf(BF_DEPTH + 1)
    cc_counts = HeapBuf(BF_DEPTH + 1)
    rec = as_entry_read(led, BF_LIFE, 0, 1)
    pay = rec[GEN ** 7]
    hb = as_cell_bits(pay[1])
    small = 1
    for k in unroll(15, 64):
        small = small * (1 + hb[k]) * (1 + hb[k + 64])
    # g to each length, from its fifteen low bits, the top one first.
    gp = 1
    gi = 1
    for j in unroll(0, BF_DEPTH):
        gp = gp * gp * (1 + hb[BF_DEPTH - 1 - j] * (GEN + 1))
        gi = gi * gi * (1 + hb[64 + BF_DEPTH - 1 - j] * (GEN + 1))
    wp, oddp = bf_length(gp, cp_counts)
    wi, oddi = bf_length(gi, ci_counts)
    cp = cp_counts[GEN ** 4]
    ci = ci_counts[GEN ** 4]
    wc, oddc = bf_length(cp, cc_counts)
    total = bf_add64(as_add64(wc * const(16), 16), wi)
    fits = as_zero(total + rec[GEN ** 8])
    kind = as_zero(rec[GEN ** 13] + BF_KIND_MESSAGE)
    applied = rec[GEN ** 0] * kind * small * fits
    as_entry_take(led, nled, rec, applied)
    if applied == 1:
        bf_entry_load(nxt, pay, cp, ci, cp_counts, ci_counts, oddp, oddi)
        for k in unroll(BF_TAPE, BF_PROGRAM):
            nxt[GEN ** k] = cfg[GEN ** k]
        nxt[GEN ** BF_INBOX] = cfg[GEN ** BF_INBOX]
        nxt[GEN ** (BF_INBOX + 1)] = cfg[GEN ** (BF_INBOX + 1)]
        nxt[GEN ** BF_DP] = 1
        nxt[GEN ** BF_IP] = 1
        nxt[GEN ** BF_MODE] = 1
        nxt[GEN ** BF_NEST] = 1
        nxt[GEN ** BF_CURSOR] = 1
        nxt[GEN ** BF_STEPS] = GEN ** BF_BUDGET
    else:
        bf_stay(cfg, nxt)
    return


# An applied entry's program and input, from the payload's cells at `pay` (`cp` and `ci` cells of each, as powers of
# GEN, after the head cell): their trees' roots into the configuration at `nxt`.
def bf_entry_load(nxt, pay, cp, ci, cp_counts, ci_counts, oddp, oddi):
    raw_p = HeapBuf(cp ** 16)
    raw_i = HeapBuf(ci ** 16)
    tab = bf_tables()
    bf_decode(pay * GEN, cp, tab, tab * GEN ** BF_BYTES, raw_p)
    bf_decode(pay * GEN * cp, ci, tab, tab * GEN ** (2 * BF_BYTES), raw_i)
    pr0, pr1 = bf_tree(raw_p, cp_counts, oddp, GEN ** 9)
    ir0, ir1 = bf_tree(raw_i, ci_counts, oddi, 0)
    nxt[GEN ** BF_PROGRAM] = pr0
    nxt[GEN ** (BF_PROGRAM + 1)] = pr1
    nxt[GEN ** BF_INPUT] = ir0
    nxt[GEN ** (BF_INPUT + 1)] = ir1
    return


# The configuration as it was: an idle micro-step that takes a marker, or a refused entry.
def bf_stay(cfg, nxt):
    for k in unroll(0, BF_CELLS):
        nxt[GEN ** k] = cfg[GEN ** k]
    return


# One micro-step on the standard: from the row at `cfg` to the one at `nxt`, each a configuration and its ledger. An
# idle machine takes what its inbox holds next (`bf_what`): 0 a message through the vault, 2 a batch's marker, 3 an
# entry of the open batch. The standard binds which: a marker only when no batch is open, an entry only inside an
# accepted one, a message through the vault only between batches.
def bf_std_step(cfg, nxt):
    led = cfg * GEN ** BF_CELLS
    nled = nxt * GEN ** BF_CELLS
    mode = cfg[GEN ** BF_MODE]
    if mode == GEN ** 3:
        what = hint_witness("bf_what")
        assert what * (what + 2) * (what + 3) == 0
        if what == 2:
            v = as_marker(led, nled, BF_EPOCH_LOG)
            bf_stay(cfg, nxt)
        elif what == 3:
            bf_entry(cfg, nxt, led, nled)
        else:
            bf_take(cfg, nxt, led, nled)
    else:
        done = match(log(mode), range(0, 1), lambda m: bf_run(cfg, nxt), range(1, 2), lambda m: bf_forward(cfg, nxt), range(2, 3), lambda m: bf_backward(cfg, nxt))
        as_keep(led, nled)
    return


# The machine goes, in the number of micro-steps the prover gives, from the configuration the prover gives, and
# the ledger the wrapper reads, to another. Into `out` the kind's word before and after, and no claim; the ledger after
# into `nled`.
def bf_steps_leaf(out, led, nled):
    count = hint_witness("bf_steps")
    assert log(count) < BF_MAX_STEPS
    run = HeapBuf(count ** (BF_CELLS + AS_CELLS) * GEN ** (BF_CELLS + AS_CELLS))
    hint_witness(run[0:BF_CELLS], "bf_config")
    bf_check(run)
    as_keep(led, run * GEN ** BF_CELLS)
    bf_hash(run, out)
    for i in mul_range(1, count):
        cfg = run * i ** (BF_CELLS + AS_CELLS)
        bf_std_step(cfg, cfg * GEN ** (BF_CELLS + AS_CELLS))
    last = run * count ** (BF_CELLS + AS_CELLS)
    bf_hash(last, out * GEN ** 2)
    out[GEN ** 4] = 0
    out[GEN ** 5] = 0
    out[GEN ** 6] = 0
    out[GEN ** 7] = 0
    as_keep(last * GEN ** BF_CELLS, nled)
    return 1


# A leaf of the claim wrapper (crates/hub/guests/app_claim_main.py): micro-steps (`bf_leaf` 1) or a segment of a
# private message (`GEN`, guests/private.py). Returns the ledger after.
def app_leaf(out, led, dom_0, dom_1):
    kind = hint_witness("bf_leaf")
    assert log(kind) < 2
    nled = HeapBuf(AS_CELLS)
    done = match(log(kind), range(0, 1), lambda k: bf_steps_leaf(out, led, nled), range(1, 2), lambda k: bf_segment(out, led, nled, dom_0, dom_1))
    return nled
