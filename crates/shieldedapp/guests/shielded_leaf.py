# The shielded coins app's leaf, compiled after `shielded.py` into the app under the hub's wrapper. It consumes one
# message of the machine's inbox:
#
# - A batch's marker: the standard opens the batch, or consumes a rejected one whole (`as_marker`).
# - An entry of the open batch: the standard reads it and decides what it takes (`as_entry_read`); a spend or a reveal
#   it takes applies unless the kind refuses it, and the leaf proves which (`sh_entry`). A reveal that applies claims
#   the escrow's entry of the commitment it opens. Nothing in an entry is asserted: L1 fixed the order, so an entry
#   no leaf could consume would stop the machine. At the batch's last entry the history records its end, whatever
#   the batch applied.
# - A message through the vault: a deposit, a commitment, a cancel, wei paid back, or nothing.


# The kind's word: the commitment root, the count, the history's root, its count.
def sh_hash(cfg, out):
    keccak_cells([cfg[GEN ** 0], cfg[GEN ** 1], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** 4], cfg[GEN ** 5], SH_TAG_CONFIG], out[0:2])
    return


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


# The count's bits, and the bits of the count two above it with whether it is below 2^32: the tree has room.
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


# Two commitments (a0, a1) and (b0, b1) into the next two slots of `cfg`: into `res` the commitment root and the count
# after, the history as it stands. Asserts the tree has room.
def sh_make_two(cfg, res, a0, a1, b0, b1):
    cb, cw, next2, room = sh_counts(cfg[GEN ** 2])
    assert room == 1
    one = HeapBuf(SH_COUNT_BITS)
    one[GEN ** 0] = 1
    for k in unroll(1, SH_COUNT_BITS):
        one[GEN ** k] = 0
    next1 = HeapBuf(SH_COUNT_BITS)
    sh_add(cw, one, next1, SH_COUNT_BITS)
    db, dw = sh_small(sh_number(next1))
    u0, u1 = sh_append(cfg[GEN ** 0], cfg[GEN ** 1], cb, a0, a1)
    w0, w1 = sh_append(u0, u1, db, b0, b1)
    res[GEN ** 0] = w0
    res[GEN ** 1] = w1
    res[GEN ** 2] = sh_number(next2)
    res[GEN ** 3] = cfg[GEN ** 3]
    res[GEN ** 4] = cfg[GEN ** 4]
    res[GEN ** 5] = cfg[GEN ** 5]
    return


# The history of `cfg` holds the leaf (l0, l1) at the slot whose bits are at `abits`.
def sh_recorded(cfg, abits, l0, l1):
    hsib = HeapBuf(2 * SH_DEPTH)
    hint_witness(hsib[0:2 * SH_DEPTH], "sh_hist_path")
    path = HeapBuf(66)
    t0, t1 = sh_climb(l0, l1, abits, hsib, path, SH_DEPTH)
    assert t0 == cfg[GEN ** 3]
    assert t1 == cfg[GEN ** 4]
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


# The root of `cfg` recorded as an anchor (after a deposit, or as a batch closes): into `fin`, the configuration with
# the history's leaf at its count set to `H(root | "shld/his")`, and the count one more.
def sh_record(cfg, fin):
    leaf = StackBuf(2)
    keccak_cells([cfg[GEN ** 0], cfg[GEN ** 1], SH_TAG_HIST], leaf)
    hb, hw = sh_small(cfg[GEN ** 5])
    asib = HeapBuf(2 * SH_DEPTH)
    hint_witness(asib[0:2 * SH_DEPTH], "sh_hist_append")
    path6 = HeapBuf(66)
    y0, y1 = sh_climb(0, 0, hb, asib, path6, SH_DEPTH)
    assert y0 == cfg[GEN ** 3]
    assert y1 == cfg[GEN ** 4]
    path7 = HeapBuf(66)
    q0, q1 = sh_climb(leaf[0], leaf[1], hb, asib, path7, SH_DEPTH)
    fin[GEN ** 0] = cfg[GEN ** 0]
    fin[GEN ** 1] = cfg[GEN ** 1]
    fin[GEN ** 2] = cfg[GEN ** 2]
    fin[GEN ** 3] = q0
    fin[GEN ** 4] = q1
    fin[GEN ** 5] = as_add64(cfg[GEN ** 5], 1)
    return


# Whether a record `rec` the standard read is a spend (1, 0), a reveal (0, 1), or of neither kind (0, 0), and the
# payload's length its kind has.
def sh_kind(rec):
    spend = as_zero(rec[GEN ** 13] + SH_KIND_SPEND)
    reveal = as_zero(rec[GEN ** 13] + SH_KIND_REVEAL)
    length = spend * const(SH_MESSAGE_BYTES) + reveal * const(SH_REVEAL_BYTES)
    return spend, reveal, length


# A spend or a reveal the standard took (its record `rec`), applied to `cfg`: into `res` the configuration after, and
# from the ledger at `mid` into the one at `nxt`, the escrow's entry a reveal claims and what it pays out. Every
# condition is asserted: the prover said it applies.
def sh_apply(cfg, res, rec, mid, nxt):
    data = rec[GEN ** 7]
    spend, reveal, length = sh_kind(rec)
    assert spend + reveal == 1
    assert rec[GEN ** 8] == length
    ok, slot, gslot = as_word_small(data[GEN ** 2], data[GEN ** 3], 32)
    assert ok == 1
    abits, aw = sh_small(slot)
    leaf = StackBuf(2)
    keccak_cells([data[GEN ** 0], data[GEN ** 1], SH_TAG_HIST], leaf)
    sh_recorded(cfg, abits, leaf[0], leaf[1])
    sh_make_two(cfg, res, data[GEN ** 8], data[GEN ** 9], data[GEN ** 10], data[GEN ** 11])
    paid = HeapBuf(AS_CELLS)
    if reveal == 1:
        iok, gi = as_slot(data[GEN ** (SH_MESSAGE_CELLS + 2)], data[GEN ** (SH_MESSAGE_CELLS + 3)])
        assert iok == 1
        o0, o1, v0, v1 = as_claim(mid, paid, data[GEN ** SH_MESSAGE_CELLS], data[GEN ** (SH_MESSAGE_CELLS + 1)], gi)
        assert v0 == data[GEN ** (SH_MESSAGE_CELLS + 4)]
        assert v1 == data[GEN ** (SH_MESSAGE_CELLS + 5)]
    else:
        as_keep(mid, paid)
    want = 1 + as_zero(data[GEN ** 14])
    made = as_exit(paid, nxt, want, data[GEN ** 12], data[GEN ** 13], 0, data[GEN ** 14])
    assert made == want
    return


# Why a spend or a reveal the standard took (its record `rec`) does not apply to `cfg`, proven: the prover names the
# reason and the leaf holds it to the state. From the ledger at `mid`, the one at `nxt` is the same. Each reason
# contradicts one thing applying needs, so no prover refuses an entry that applies (`shielded::Unapplied`):
#
#   1      the entry is of neither kind
#   g      it is of one, and its payload is not of its kind's length
#   g^2    it is, and its slot word is not a number below 2^32
#   g^3    it is, and the history's leaf there is not its anchor's record
#   g^4    the commitment tree has no room
#   g^5    the outbox cannot pay what it pays out
#   g^6    it is a reveal of its length, and its entry's word is not a number below 2^32
#   g^7    it is, and the escrow's entry it names is not open under its commitment holding its wei
def sh_refuse(cfg, rec, mid, nxt):
    data = rec[GEN ** 7]
    spend, reveal, length = sh_kind(rec)
    r = hint_witness("sh_reason")
    assert log(r) < 8
    if r == 1:
        assert spend + reveal == 0
        as_keep(mid, nxt)
    else:
        assert spend + reveal == 1
        if r == GEN:
            assert as_zero(rec[GEN ** 8] + length) == 0
            as_keep(mid, nxt)
        else:
            assert rec[GEN ** 8] == length
            ok, slot, gslot = as_word_small(data[GEN ** 2], data[GEN ** 3], 32)
            if r == GEN ** 2:
                assert ok == 0
                as_keep(mid, nxt)
            if r == GEN ** 3:
                assert ok == 1
                abits, aw = sh_small(slot)
                leaf = StackBuf(2)
                keccak_cells([data[GEN ** 0], data[GEN ** 1], SH_TAG_HIST], leaf)
                other = StackBuf(2)
                hint_witness(other, "sh_hist_other")
                sh_recorded(cfg, abits, other[0], other[1])
                sh_differ(other[0], other[1], leaf[0], leaf[1])
                as_keep(mid, nxt)
            if r == GEN ** 4:
                cb, cw, next2, room = sh_counts(cfg[GEN ** 2])
                assert room == 0
                as_keep(mid, nxt)
            if r == GEN ** 5:
                pay = 1 + as_zero(data[GEN ** 14])
                made = as_exit(mid, nxt, pay, data[GEN ** 12], data[GEN ** 13], 0, data[GEN ** 14])
                assert made + pay == 1
            if r == GEN ** 6:
                assert reveal == 1
                iok, gi = as_slot(data[GEN ** (SH_MESSAGE_CELLS + 2)], data[GEN ** (SH_MESSAGE_CELLS + 3)])
                assert iok == 0
                as_keep(mid, nxt)
            if r == GEN ** 7:
                assert reveal == 1
                iok, gi = as_slot(data[GEN ** (SH_MESSAGE_CELLS + 2)], data[GEN ** (SH_MESSAGE_CELLS + 3)])
                assert iok == 1
                as_escrow_absent(mid, gi, data[GEN ** SH_MESSAGE_CELLS], data[GEN ** (SH_MESSAGE_CELLS + 1)], data[GEN ** (SH_MESSAGE_CELLS + 4)], data[GEN ** (SH_MESSAGE_CELLS + 5)])
                as_keep(mid, nxt)
    return


# An entry of the open batch, from the ledger at `cur`: the standard reads it, the prover says whether it applies, and
# the leaf holds that to the standard and the kind. Into `fin` the configuration after (the batch's end recorded if
# it is its last entry), into `nxt` the ledger after.
def sh_entry(cfg, fin, cur, mid, nxt):
    rec = as_entry_read(cur, 0)
    res = HeapBuf(SH_CFG)
    ok = hint_witness("sh_outcome")
    assert ok * ok == ok
    as_entry_take(cur, mid, rec, ok)
    if ok == 1:
        sh_apply(cfg, res, rec, mid, nxt)
    else:
        for k in unroll(0, SH_CFG):
            res[GEN ** k] = cfg[GEN ** k]
        if rec[GEN ** 0] == 1:
            sh_refuse(cfg, rec, mid, nxt)
        else:
            as_keep(mid, nxt)
    if rec[GEN ** 3] == 1:
        sh_record(res, fin)
    else:
        for k in unroll(0, SH_CFG):
            fin[GEN ** k] = res[GEN ** k]
    return


# A deposit of the value v1 (a cell: the deposit's uint256 word is below 2^128) to the inner commitment at `inner`:
# its note, with the rho of the domain and the accumulator (acc0, acc1) before it, takes slot `count` of `cfg` (the
# next left empty). Into `res`, the configuration after.
# The cell of a value below 2^128 whose bits, lowest first as a number's, are at `wide`: `sh_value` read back. A
# value's cell holds its sixteen bytes big-endian, so a number's bits 0..64 are the cell's bits 64..128 and its bits
# 64..128 the cell's bits 0..64.
def sh_cell(wide):
    hi = 0
    for i in unroll(0, 64):
        hi = hi + wide[GEN ** i] * const(2 ** (8 * (7 - i // 8) + i % 8))
    lo = 0
    for i in unroll(64, 128):
        lo = lo + wide[GEN ** i] * const(2 ** (8 * (15 - i // 8) + i % 8))
    return lo + AS_Y * hi


# A deposit of the value whose cell is `v1`: two notes of the inner commitment, the larger half first (the value
# shifted down a bit, and its low bit added back) and the smaller second, each with its own rho (`deposit_rhos`).
def sh_deposit(cfg, res, inner, v1, dom_0, dom_1, acc0, acc1):
    half = HeapBuf(SH_VALUE_BITS)
    low = HeapBuf(SH_VALUE_BITS)
    big = HeapBuf(SH_VALUE_BITS)
    v = sh_value(v1)
    for k in unroll(0, SH_VALUE_BITS - 1):
        half[GEN ** k] = v[GEN ** (k + 1)]
    half[GEN ** (SH_VALUE_BITS - 1)] = 0
    low[GEN ** 0] = v[GEN ** 0]
    for k in unroll(1, SH_VALUE_BITS):
        low[GEN ** k] = 0
    sh_add(half, low, big, SH_VALUE_BITS)
    r0 = StackBuf(2)
    keccak_cells([dom_0, dom_1, acc0, acc1, SH_TAG_DEPOSIT], r0)
    r1 = StackBuf(2)
    keccak_cells([dom_0, dom_1, acc0, acc1, 1, SH_TAG_DEPOSIT], r1)
    c0 = StackBuf(2)
    keccak_cells([inner[1], inner[GEN], sh_cell(big), r0[0], r0[1], SH_TAG_NOTE], c0)
    c1 = StackBuf(2)
    keccak_cells([inner[1], inner[GEN], sh_cell(half), r1[0], r1[1], SH_TAG_NOTE], c1)
    sh_make_two(cfg, res, c0[0], c0[1], c1[0], c1[1])
    return


# A message through the vault: taken as the standard takes it, and then as its bytes say. A commitment or a cancel
# is the standard's whatever its length, and makes no note.
def sh_message(cfg, res, data, led, mid, nxt, dom_0, dom_1):
    made = HeapBuf(SH_CFG)
    f0, f1, chunks, word = sh_stream(data)
    o0, o1, v0, v1, paid = as_take(led, mid, f0, f1)
    cb, cw, next2, room = sh_counts(cfg[GEN ** 2])
    special = as_special(data, word)
    deposit = paid * as_zero(word + const(SH_DEPOSIT_BYTES)) * as_zero(v0) * room * (1 + special)
    if deposit == 1:
        # The deposit's note, then the root after it recorded as an anchor.
        sh_deposit(cfg, made, data, v1, dom_0, dom_1, led[1], led[GEN])
        sh_record(made, res)
        as_keep(mid, nxt)
    else:
        for k in unroll(0, SH_CFG):
            res[GEN ** k] = cfg[GEN ** k]
        # A commitment's wei goes into the escrow, and a cancel cancels; any other wei that makes no note goes back to
        # its account, and with none, nothing is paid.
        ruled = as_wei(mid, nxt, data, word, o0, o1, v0, v1, paid, paid)
    return


# One message, from the kind's configuration the prover gives and the ledger the wrapper reads. Into `out` the kind's
# word before and after, four cells the caller owns. Returns the ledger after.
def app_leaf(out, led, dom_0, dom_1):
    cfg = HeapBuf(SH_CFG)
    mid = HeapBuf(AS_CELLS)
    nxt = HeapBuf(AS_CELLS)
    res = HeapBuf(SH_CFG)
    data = HeapBuf(SH_CHUNKS * SH_CHUNK)
    hint_witness(cfg[0:SH_CFG], "sh_config")
    sh_hash(cfg, out)
    # What the message is: 0 a message through the vault, 1 a batch's marker, 2 an entry.
    what = hint_witness("sh_what")
    assert what * (what + 1) * (what + 2) == 0
    if what == 1:
        v = as_marker(led, mid)
        as_keep(mid, nxt)
        for k in unroll(0, SH_CFG):
            res[GEN ** k] = cfg[GEN ** k]
    elif what == 2:
        sh_entry(cfg, res, led, mid, nxt)
    else:
        sh_message(cfg, res, data, led, mid, nxt, dom_0, dom_1)
    sh_hash(res, out * GEN ** 2)
    return nxt
