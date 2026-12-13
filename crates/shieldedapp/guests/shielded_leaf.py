# The shielded coins app's leaf, compiled after `shielded.py` into the app under the hub's claim wrapper. What it
# does with each kind of message is in `shielded.py`'s header; a fact entry is below (`sh_fact`).

# The kind's word: the commitment root, the count, the nullifier root, the history's root.
def sh_hash(cfg, out):
    keccak_cells([cfg[GEN ** 0], cfg[GEN ** 1], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** 4], cfg[GEN ** 5], cfg[GEN ** 6], SH_TAG_CONFIG], out[0:2])
    return


# Whether the number of 256 bits (a's two cells, bits at `a0` and `a1`) is below b's, a cell's 128 bits counted
# from the most significant and the first cell before the second: one if it is, zero if not.
def sh_lt(a0, a1, b0, b1):
    lt = 0
    eq = 1
    for k in unroll(0, 128):
        x = a0[GEN ** (127 - k)]
        y = b0[GEN ** (127 - k)]
        lt = lt + eq * y * (1 + x)
        eq = eq * (1 + x + y)
    for k in unroll(0, 128):
        x = a1[GEN ** (127 - k)]
        y = b1[GEN ** (127 - k)]
        lt = lt + eq * y * (1 + x)
        eq = eq * (1 + x + y)
    return lt


# One if the two cells whose bits are at `b0` and `b1` are both zero, zero if not.
def sh_zero(b0, b1):
    z = 1
    for k in unroll(0, 128):
        z = z * (1 + b0[GEN ** k])
    for k in unroll(0, 128):
        z = z * (1 + b1[GEN ** k])
    return z


# Write a nullifier (n0, n1) into the nullifier tree of root (f0, f1), in the empty slot whose bits are at `sbits`:
# the root after. The low leaf is hinted with its slot and siblings; it is in the tree, its value is below the
# nullifier and its next above it (or zero, the list's end), so the nullifier is not in the list. The low leaf
# then points at the nullifier, and the nullifier's leaf takes the low leaf's old next.
def sh_nullify(f0, f1, n0, n1, sbits):
    low = StackBuf(4)
    hint_witness(low, "sh_low")
    lslot = StackBuf(1)
    hint_witness(lslot, "sh_low_slot")
    lbits, lw = sh_small(lslot[0])
    lsib = HeapBuf(2 * SH_DEPTH)
    hint_witness(lsib[0:2 * SH_DEPTH], "sh_low_path")
    lh = StackBuf(2)
    keccak_cells([low[0], low[1], low[2], low[3], SH_TAG_NF_LEAF], lh)
    path1 = HeapBuf(66)
    e0, e1 = sh_climb(lh[0], lh[1], lbits, lsib, path1, SH_DEPTH)
    assert e0 == f0
    assert e1 == f1
    vb0, va, vb, vc = sh_bits(n0)
    vb1, vd, ve, vf = sh_bits(n1)
    lb0, la, lb, lc = sh_bits(low[0])
    lb1, ld, le, lf = sh_bits(low[1])
    xb0, xa, xb, xc = sh_bits(low[2])
    xb1, xd, xe, xf = sh_bits(low[3])
    assert sh_lt(lb0, lb1, vb0, vb1) == 1
    assert sh_lt(vb0, vb1, xb0, xb1) + sh_zero(xb0, xb1) == 1
    uh = StackBuf(2)
    keccak_cells([low[0], low[1], n0, n1, SH_TAG_NF_LEAF], uh)
    path2 = HeapBuf(66)
    g0, g1 = sh_climb(uh[0], uh[1], lbits, lsib, path2, SH_DEPTH)
    nsib = HeapBuf(2 * SH_DEPTH)
    hint_witness(nsib[0:2 * SH_DEPTH], "sh_nf_path")
    path3 = HeapBuf(66)
    z0, z1 = sh_climb(0, 0, sbits, nsib, path3, SH_DEPTH)
    assert z0 == g0
    assert z1 == g1
    nh = StackBuf(2)
    keccak_cells([n0, n1, low[2], low[3], SH_TAG_NF_LEAF], nh)
    path4 = HeapBuf(66)
    r0, r1 = sh_climb(nh[0], nh[1], sbits, nsib, path4, SH_DEPTH)
    return r0, r1


# Write a commitment (m0, m1) into the empty slot whose bits are at `sbits` of the tree of root (c0, c1): the root
# after.
def sh_append(c0, c1, sbits, m0, m1):
    sib = HeapBuf(2 * SH_DEPTH)
    hint_witness(sib[0:2 * SH_DEPTH], "sh_cm_path")
    path3 = HeapBuf(66)
    e0, e1 = sh_climb(0, 0, sbits, sib, path3, SH_DEPTH)
    assert e0 == c0
    assert e1 == c1
    path4 = HeapBuf(66)
    r0, r1 = sh_climb(m0, m1, sbits, sib, path4, SH_DEPTH)
    return r0, r1


# The count's bits, and the bits of the count two above it with whether it is below 2^32: the trees have room.
def sh_counts(count):
    cb, cw = sh_small(count)
    two = HeapBuf(SH_COUNT_BITS)
    for k in unroll(0, SH_COUNT_BITS):
        two[GEN ** k] = const((2 // 2 ** k) % 2)
    next2 = HeapBuf(SH_COUNT_BITS)
    sh_add(cw, two, next2, SH_COUNT_BITS)
    room = 1
    for k in unroll(32, SH_COUNT_BITS):
        room = room * (1 + next2[GEN ** k])
    return cb, cw, next2, room


# The history takes the root (w0, w1) at slot count / 2 + 1, whose bits are those of count + 2 but the lowest: the
# history's root after.
def sh_record(h0, h1, next2, w0, w1):
    asib = HeapBuf(2 * SH_DEPTH)
    hint_witness(asib[0:2 * SH_DEPTH], "sh_hist_append")
    path6 = HeapBuf(66)
    y0, y1 = sh_climb(0, 0, next2 * GEN, asib, path6, SH_DEPTH)
    assert y0 == h0
    assert y1 == h1
    path7 = HeapBuf(66)
    q0, q1 = sh_climb(w0, w1, next2 * GEN, asib, path7, SH_DEPTH)
    return q0, q1


# Apply a transaction's witnessed message, whose head is at `msg`, to the configuration `cfg`: into `res` the
# configuration after, and from the ledger at `mid` into the one at `nxt`, what it pays out. The anchor stands in the
# history at slot `aslot`, a cell: hinted for a witnessed message, and the entry's own for a fact.
def sh_apply(cfg, res, msg, mid, nxt, aslot):
    # The anchor is not zero in its first cell, and is a root in the history, at its slot.
    ainv = StackBuf(1)
    hint_witness(ainv, "sh_anchor_inv")
    assert msg[GEN ** 0] * ainv[0] == 1
    abits, aw = sh_small(aslot)
    hsib = HeapBuf(2 * SH_DEPTH)
    hint_witness(hsib[0:2 * SH_DEPTH], "sh_hist_path")
    path5 = HeapBuf(66)
    t0, t1 = sh_climb(msg[GEN ** 0], msg[GEN ** 1], abits, hsib, path5, SH_DEPTH)
    assert t0 == cfg[GEN ** 5]
    assert t1 == cfg[GEN ** 6]
    # The counts: count, count + 1 and count + 2, the last below 2^32 too.
    cb, cw, next2, room = sh_counts(cfg[GEN ** 2])
    assert room == 1
    one = HeapBuf(SH_COUNT_BITS)
    one[GEN ** 0] = 1
    for k in unroll(1, SH_COUNT_BITS):
        one[GEN ** k] = 0
    next1 = HeapBuf(SH_COUNT_BITS)
    sh_add(cw, one, next1, SH_COUNT_BITS)
    db, dw = sh_small(sh_number(next1))
    # The nullifiers, into the list at slots count + 1 and count + 2.
    g0, g1 = sh_nullify(cfg[GEN ** 3], cfg[GEN ** 4], msg[GEN ** 2], msg[GEN ** 3], db)
    h0, h1 = sh_nullify(g0, g1, msg[GEN ** 4], msg[GEN ** 5], next2)
    # The commitments, in slots count and count + 1.
    u0, u1 = sh_append(cfg[GEN ** 0], cfg[GEN ** 1], cb, msg[GEN ** 6], msg[GEN ** 7])
    w0, w1 = sh_append(u0, u1, db, msg[GEN ** 8], msg[GEN ** 9])
    q0, q1 = sh_record(cfg[GEN ** 5], cfg[GEN ** 6], next2, w0, w1)
    # What it pays out, if anything, goes into the outbox.
    want = 1 + as_zero(msg[GEN ** 12])
    made = as_exit(mid, nxt, want, msg[GEN ** 10], msg[GEN ** 11], 0, msg[GEN ** 12])
    assert made == want
    res[GEN ** 0] = w0
    res[GEN ** 1] = w1
    res[GEN ** 2] = sh_number(next2)
    res[GEN ** 3] = h0
    res[GEN ** 4] = h1
    res[GEN ** 5] = q0
    res[GEN ** 6] = q1
    return


# A deposit of the value v1 (a cell: the deposit's uint256 word is below 2^128) to the inner commitment at `inner`:
# its note, with the rho of the domain and the accumulator (acc0, acc1) before it, takes slot `count` of `cfg`, whose
# count's bits are `cb` and those of the count two above it `next2`. Into `res`, the configuration after.
def sh_deposit(cfg, res, inner, v1, dom_0, dom_1, acc0, acc1, cb, next2):
    rho = StackBuf(2)
    keccak_cells([dom_0, dom_1, acc0, acc1, SH_TAG_DEPOSIT], rho)
    cm = StackBuf(2)
    keccak_cells([inner[1], inner[GEN], v1, rho[0], rho[1], SH_TAG_NOTE], cm)
    w0, w1 = sh_append(cfg[GEN ** 0], cfg[GEN ** 1], cb, cm[0], cm[1])
    q0, q1 = sh_record(cfg[GEN ** 5], cfg[GEN ** 6], next2, w0, w1)
    res[GEN ** 0] = w0
    res[GEN ** 1] = w1
    res[GEN ** 2] = sh_number(next2)
    res[GEN ** 3] = cfg[GEN ** 3]
    res[GEN ** 4] = cfg[GEN ** 4]
    res[GEN ** 5] = q0
    res[GEN ** 6] = q1
    return


# Leaf mode: one message, from the kind's configuration the prover gives and the ledger the wrapper reads. Into
# `out`, seven cells the caller owns: the kind's word before, the kind's word after, whether the leaf names a claim,
# and the claim. Returns the ledger after.
def app_leaf(out, led, dom_0, dom_1):
    cfg = HeapBuf(SH_CFG)
    hint_witness(cfg[0:SH_CFG], "sh_config")
    sh_hash(cfg, out)
    data = HeapBuf(SH_CHUNKS * SH_CHUNK)
    f0, f1, chunks, word = sh_stream(data)
    mid = HeapBuf(AS_CELLS)
    nxt = HeapBuf(AS_CELLS)
    held = HeapBuf(AS_CELLS)
    res = HeapBuf(SH_CFG)
    opens = hint_witness("sh_opens")
    assert opens * opens == opens
    if opens == 1:
        # The reveal of a private commitment posted through the vault, a transaction's message: it claims the
        # escrow's entry, whose wei the purse holds already, and that wei goes into the transaction's balance.
        c = StackBuf(2)
        hint_witness(c, "sh_open_c")
        o0, o1, v0, v1 = as_reveal(led, held, f0, f1, c[0], c[1])
        assert v0 == 0
        assert chunks == GEN ** SH_MESSAGE_CHUNKS
        assert word == const(SH_MESSAGE_BYTES)
        aslot = StackBuf(1)
        hint_witness(aslot, "sh_anchor_at")
        sh_apply(cfg, res, data, held, nxt, aslot[0])
        out[GEN ** 4] = 1
        sh_opened_claim(dom_0, dom_1, f0, f1, c[0], c[1], v1, out * GEN ** 5)
    else:
        fact = hint_witness("sh_fact")
        assert fact * fact == fact
        if fact == 1:
            sh_fact(cfg, res, data, f0, f1, chunks, word, led, mid, nxt, dom_0, dom_1)
            out[GEN ** 4] = 0
            out[GEN ** 5] = 0
            out[GEN ** 6] = 0
        else:
            sh_message(cfg, res, data, f0, f1, chunks, word, led, mid, nxt, dom_0, dom_1, out)
    sh_hash(res, out * GEN ** 2)
    # A message is one proof: no leaf ends partway through one.
    out[GEN ** 7] = 0
    return nxt


# Any message that is neither a reveal nor a fact: taken as the standard takes it, and then as its entry says.
def sh_message(cfg, res, data, f0, f1, chunks, word, led, mid, nxt, dom_0, dom_1, out):
    second = StackBuf(2)
    hint_witness(second, "sh_second")
    e, o0, o1, v0, v1, paid = as_take(led, mid, f0, f1, second[0], second[1])
    if e == GEN ** 2:
        # A transaction's message: applied, and its claim named.
        assert chunks == GEN ** SH_MESSAGE_CHUNKS
        assert word == const(SH_MESSAGE_BYTES)
        aslot = StackBuf(1)
        hint_witness(aslot, "sh_anchor_at")
        sh_apply(cfg, res, data, mid, nxt, aslot[0])
        out[GEN ** 4] = 1
        sh_claim(dom_0, dom_1, f0, f1, out * GEN ** 5)
    else:
        out[GEN ** 4] = 0
        out[GEN ** 5] = 0
        out[GEN ** 6] = 0
        cb, cw, next2, room = sh_counts(cfg[GEN ** 2])
        deposit = paid * as_zero(word + const(SH_DEPOSIT_BYTES)) * as_zero(v0) * room
        if deposit == 1:
            sh_deposit(cfg, res, data, v1, dom_0, dom_1, led[1], led[GEN], cb, next2)
            as_keep(mid, nxt)
        else:
            for k in unroll(0, SH_CFG):
                res[GEN ** k] = cfg[GEN ** k]
            # A commitment's wei goes into the escrow, and a cancel cancels; any other wei that makes no note goes
            # back to its account, and with none, nothing is paid.
            special = as_wei(mid, nxt, f0, f1, second[0], second[1], e, o0, o1, v0, v1, paid, paid)
    return


# Two words differ: (a0, a1) is not (b0, b1). The prover says which cell differs, and the inverse of the difference
# there.
def sh_differ(a0, a1, b0, b1):
    which = StackBuf(2)
    hint_witness(which, "sh_differ")
    w = which[0]
    assert w * w == w
    d = (1 + w) * (a0 + b0) + w * (a1 + b1)
    assert d * which[1] == 1
    return


# The word of the payment fact a fact entry at `data` says it is, on the machine of (dom_0, dom_1): the fact program's
# id beside `H(claim | slot | "shld/anc")`, of the claim of the message in its first SH_MESSAGE_CELLS cells and the
# slot in the two after (`shielded_fact.py`).
def sh_fact_word(data, dom_0, dom_1):
    blk = HeapBuf(SH_MESSAGE_CHUNKS * SH_CHUNK)
    for k in unroll(0, SH_MESSAGE_CELLS):
        blk[GEN ** k] = data[GEN ** k]
    for k in unroll(SH_MESSAGE_CELLS, SH_MESSAGE_CHUNKS * SH_CHUNK):
        blk[GEN ** k] = 0
    d0, d1 = sh_digest(blk, GEN ** SH_MESSAGE_CHUNKS, const(SH_MESSAGE_BYTES))
    cl = StackBuf(2)
    keccak_cells([dom_0, dom_1, d0, d1, SH_TAG_CLAIM], cl)
    fact = StackBuf(2)
    keccak_cells([cl[0], cl[1], data[GEN ** SH_MESSAGE_CELLS], data[GEN ** (SH_MESSAGE_CELLS + 1)], SH_TAG_ANCHORED], fact)
    p0 = SH_FACT_P0
    p1 = SH_FACT_P1
    w = StackBuf(2)
    keccak([p0, p1], [fact[0], fact[1]], w, tail=[SH_TAG_HUB_FACT, 0, 0, 0], len=80)
    return w[0], w[1]


# The nullifier (n0, n1) is in the nullifier tree of root (f0, f1): a leaf holds it, at a hinted slot, with a hinted
# next.
def sh_member(f0, f1, n0, n1):
    msib = HeapBuf(2 * SH_DEPTH)
    path = HeapBuf(66)
    after = StackBuf(2)
    hint_witness(after, "sh_member_next")
    mslot = StackBuf(1)
    hint_witness(mslot, "sh_member_slot")
    hint_witness(msib[0:2 * SH_DEPTH], "sh_member_path")
    mbits, mw = sh_small(mslot[0])
    lh = StackBuf(2)
    keccak_cells([n0, n1, after[0], after[1], SH_TAG_NF_LEAF], lh)
    e0, e1 = sh_climb(lh[0], lh[1], mbits, msib, path, SH_DEPTH)
    assert e0 == f0
    assert e1 == f1
    return


# The history holds a root other than the anchor of the entry at `data` at the anchor's slot: the other root, by its
# path to the history's root in `cfg`.
def sh_refuse_history(cfg, data):
    hsib = HeapBuf(2 * SH_DEPTH)
    path = HeapBuf(66)
    other = StackBuf(2)
    hint_witness(other, "sh_hist_other")
    hint_witness(hsib[0:2 * SH_DEPTH], "sh_hist_path")
    abits, aw = sh_small(data[GEN ** SH_MESSAGE_CELLS])
    t0, t1 = sh_climb(other[0], other[1], abits, hsib, path, SH_DEPTH)
    assert t0 == cfg[GEN ** 5]
    assert t1 == cfg[GEN ** 6]
    sh_differ(other[0], other[1], data[GEN ** 0], data[GEN ** 1])
    return


# The second nullifier of the entry at `data` is in the list once the first is written at slot count + 1.
def sh_refuse_second(cfg, data):
    one = HeapBuf(SH_COUNT_BITS)
    next1 = HeapBuf(SH_COUNT_BITS)
    one[GEN ** 0] = 1
    for k in unroll(1, SH_COUNT_BITS):
        one[GEN ** k] = 0
    cb, cw, next2, room = sh_counts(cfg[GEN ** 2])
    sh_add(cw, one, next1, SH_COUNT_BITS)
    db, dw = sh_small(sh_number(next1))
    g0, g1 = sh_nullify(cfg[GEN ** 3], cfg[GEN ** 4], data[GEN ** 2], data[GEN ** 3], db)
    sh_member(g0, g1, data[GEN ** 4], data[GEN ** 5])
    return


# Why a fact entry at `data`, of word (w0, w1), does not apply to `cfg`, proven: the prover names the reason, and the
# leaf holds it to the state. Each reason contradicts one thing applying needs, so no prover refuses a payment that
# applies; from the ledger at `mid`, the one at `nxt` is the same.
#
#   1      the entry is not of a transaction's length
#   g      it is, and the word is not the fact of this message on this machine
#   g^2    the anchor's first cell is zero
#   g^3    the history holds another root at the anchor's slot
#   g^4    the first nullifier is in the list
#   g^5    the second is, once the first is written (which holds if the two are one)
#   g^6    the trees have no room
#   g^7    the outbox cannot pay what the transaction pays out
def sh_refuse(cfg, data, chunks, word, w0, w1, mid, nxt, dom_0, dom_1):
    r = hint_witness("sh_reason")
    assert log(r) < 8
    if r == 1:
        sh_differ(chunks, word, GEN ** SH_MESSAGE_CHUNKS, const(SH_FACT_BYTES))
        as_keep(mid, nxt)
    if r == GEN:
        assert chunks == GEN ** SH_MESSAGE_CHUNKS
        assert word == const(SH_FACT_BYTES)
        e0, e1 = sh_fact_word(data, dom_0, dom_1)
        sh_differ(w0, w1, e0, e1)
        as_keep(mid, nxt)
    if r == GEN ** 2:
        assert data[GEN ** 0] == 0
        as_keep(mid, nxt)
    if r == GEN ** 3:
        sh_refuse_history(cfg, data)
        as_keep(mid, nxt)
    if r == GEN ** 4:
        sh_member(cfg[GEN ** 3], cfg[GEN ** 4], data[GEN ** 2], data[GEN ** 3])
        as_keep(mid, nxt)
    if r == GEN ** 5:
        sh_refuse_second(cfg, data)
        as_keep(mid, nxt)
    if r == GEN ** 6:
        cb, cw, next2, room = sh_counts(cfg[GEN ** 2])
        assert room == 0
        as_keep(mid, nxt)
    if r == GEN ** 7:
        want = 1 + as_zero(data[GEN ** 12])
        made = as_exit(mid, nxt, want, data[GEN ** 10], data[GEN ** 11], 0, data[GEN ** 12])
        assert made + want == 1
    return


# A fact entry (the hub's `route` or `stage`, `FACT`): its first stream, at `data`, is a transaction's message and its
# anchor's slot, and the prover tells the word of the fact it carries, which the commitment binds:
# `H(H(flat(first), word), FACTED)`. A routed fact waits in the queue, which no run may pass over, so the leaf takes
# the entry whatever it holds: it applies the payment if the word is the fact of this message on this machine and the
# payment applies, and otherwise proves why not (`sh_refuse`) and leaves the configuration as it was. It names no
# claim: the hub's fact node verified the transaction's proof once, and this leaf lifts plainly.
def sh_fact(cfg, res, data, f0, f1, chunks, word, led, mid, nxt, dom_0, dom_1):
    w = StackBuf(2)
    hint_witness(w, "sh_word")
    x = StackBuf(2)
    keccak([f0, f1], [w[0], w[1]], x)
    e, o0, o1, v0, v1, paid = as_take(led, mid, x[0], x[1], SH_TAG_FACTED, 0)
    assert e == GEN
    ok = hint_witness("sh_outcome")
    assert ok * ok == ok
    if ok == 1:
        assert chunks == GEN ** SH_MESSAGE_CHUNKS
        assert word == const(SH_FACT_BYTES)
        e0, e1 = sh_fact_word(data, dom_0, dom_1)
        assert w[0] == e0
        assert w[1] == e1
        sh_apply(cfg, res, data, mid, nxt, data[GEN ** SH_MESSAGE_CELLS])
    else:
        sh_refuse(cfg, data, chunks, word, w[0], w[1], mid, nxt, dom_0, dom_1)
        for k in unroll(0, SH_CFG):
            res[GEN ** k] = cfg[GEN ** k]
    return
