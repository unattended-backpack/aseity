# The shielded coins app's leaf, compiled after `shielded.py` into the app under the hub's claim wrapper. It consumes
# one message of the machine's inbox:
#
# - A batch's marker: the standard opens the batch, or consumes a rejected one whole (`as_marker`).
# - An entry of the open batch: the standard reads it and decides what it takes (`as_entry_read`); a spend it takes
#   applies unless the kind refuses it, and the leaf proves which (`sh_entry`). Nothing in an entry is asserted:
#   L1 fixed the order, so an entry no leaf could consume would stop the machine. At the batch's last entry the
#   history records its end, whatever the batch applied.
# - The reveal of a private commitment through the vault: an opened transaction's message, which applies as its
#   proof claims, its tags spent in the standard's list; the leaf names its claim.
# - Any other message through the vault: a deposit, a commitment, a cancel, wei paid back, or nothing.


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


# The batch that closed with `cfg` as it ends, at the epoch `now`, recorded: into `fin`, the configuration with the
# history's leaf at its count set to `H(root | now + E | "shld/his")`, and the count one more.
def sh_record(cfg, fin, now):
    v = as_add64(now, SH_LIFE)
    leaf = StackBuf(2)
    keccak_cells([cfg[GEN ** 0], cfg[GEN ** 1], v, SH_TAG_HIST], leaf)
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


# A spend the standard took (its record `rec`), applied to `cfg`: into `res` the configuration after, and from the
# ledger at `mid` into the one at `nxt`, what it pays out. Every condition is asserted: the prover said it applies.
def sh_spend_apply(cfg, res, rec, mid, nxt):
    data = rec[GEN ** 7]
    assert rec[GEN ** 13] == SH_KIND_SPEND
    assert rec[GEN ** 8] == const(SH_MESSAGE_BYTES)
    ok, slot, gslot = as_word_small(data[GEN ** 2], data[GEN ** 3], 32)
    assert ok == 1
    abits, aw = sh_small(slot)
    leaf = StackBuf(2)
    keccak_cells([data[GEN ** 0], data[GEN ** 1], rec[GEN ** 11], SH_TAG_HIST], leaf)
    sh_recorded(cfg, abits, leaf[0], leaf[1])
    sh_make_two(cfg, res, data[GEN ** 8], data[GEN ** 9], data[GEN ** 10], data[GEN ** 11])
    want = 1 + as_zero(data[GEN ** 14])
    made = as_exit(mid, nxt, want, data[GEN ** 12], data[GEN ** 13], 0, data[GEN ** 14])
    assert made == want
    return


# Why a spend the standard took (its record `rec`) does not apply to `cfg`, proven: the prover names the reason and
# the leaf holds it to the state. From the ledger at `mid`, the one at `nxt` is the same. Each reason contradicts
# one thing applying needs, so no prover refuses a spend that applies (`shielded::Unapplied`):
#
#   1      the entry is of another kind
#   g      it is a spend, and its payload is not of a transaction's length
#   g^2    it is, and its slot word is not a number below 2^32
#   g^3    it is, and the history's leaf there is not its anchor's record with its expiry
#   g^4    the commitment tree has no room
#   g^5    the outbox cannot pay what it pays out
def sh_spend_refuse(cfg, rec, mid, nxt):
    data = rec[GEN ** 7]
    r = hint_witness("sh_reason")
    assert log(r) < 6
    if r == 1:
        assert as_zero(rec[GEN ** 13] + SH_KIND_SPEND) == 0
        as_keep(mid, nxt)
    else:
        assert rec[GEN ** 13] == SH_KIND_SPEND
        if r == GEN:
            assert as_zero(rec[GEN ** 8] + const(SH_MESSAGE_BYTES)) == 0
            as_keep(mid, nxt)
        else:
            assert rec[GEN ** 8] == const(SH_MESSAGE_BYTES)
            ok, slot, gslot = as_word_small(data[GEN ** 2], data[GEN ** 3], 32)
            if r == GEN ** 2:
                assert ok == 0
                as_keep(mid, nxt)
            if r == GEN ** 3:
                assert ok == 1
                abits, aw = sh_small(slot)
                leaf = StackBuf(2)
                keccak_cells([data[GEN ** 0], data[GEN ** 1], rec[GEN ** 11], SH_TAG_HIST], leaf)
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
                want = 1 + as_zero(data[GEN ** 14])
                made = as_exit(mid, nxt, want, data[GEN ** 12], data[GEN ** 13], 0, data[GEN ** 14])
                assert made + want == 1
    return


# An entry of the open batch, from the ledger at `cur`: the standard reads it, the prover says whether it applies, and
# the leaf holds that to the standard and the kind. Into `fin` the configuration after (the batch's end recorded if
# it is its last entry), into `nxt` the ledger after.
def sh_entry(cfg, fin, cur, mid, nxt):
    rec = as_entry_read(cur, SH_LIFE, 1, 0)
    res = HeapBuf(SH_CFG)
    ok = hint_witness("sh_outcome")
    assert ok * ok == ok
    as_entry_take(cur, mid, rec, ok)
    if ok == 1:
        sh_spend_apply(cfg, res, rec, mid, nxt)
    else:
        for k in unroll(0, SH_CFG):
            res[GEN ** k] = cfg[GEN ** k]
        if rec[GEN ** 0] == 1:
            sh_spend_refuse(cfg, rec, mid, nxt)
        else:
            as_keep(mid, nxt)
    if rec[GEN ** 3] == 1:
        sh_record(res, fin, cur[GEN ** 20])
    else:
        for k in unroll(0, SH_CFG):
            fin[GEN ** k] = res[GEN ** k]
    return


# An opened transaction's message at `data` applied to `cfg`, from the ledger at `held` (the reveal taken) into the
# one at `nxt`: its anchor is recorded at its slot, under the expiry the prover gives (the vault's lane has no
# clock); its tags go into the standard's list, which refuses one spent, zero or the other again; its commitments
# take the next two slots; what it pays out goes into the outbox. Every one is an assertion: a reveal that fails one
# is consumed by no leaf, and its escrow's entry waits for another or a cancel.
def sh_reveal_apply(cfg, res, data, held, nxt):
    ok, slot, gslot = as_word_small(data[GEN ** 2], data[GEN ** 3], 32)
    assert ok == 1
    abits, aw = sh_small(slot)
    x = hint_witness("sh_hist_expiry")
    leaf = StackBuf(2)
    keccak_cells([data[GEN ** 0], data[GEN ** 1], x, SH_TAG_HIST], leaf)
    sh_recorded(cfg, abits, leaf[0], leaf[1])
    gs = held[GEN ** 14]
    d0, d1 = as_tag_insert(held[GEN ** 12], held[GEN ** 13], gs, data[GEN ** 4], data[GEN ** 5])
    e0, e1 = as_tag_insert(d0, d1, gs * GEN, data[GEN ** 6], data[GEN ** 7])
    spent = HeapBuf(AS_CELLS)
    as_tags_set(held, spent, e0, e1, gs * GEN * GEN)
    sh_make_two(cfg, res, data[GEN ** 8], data[GEN ** 9], data[GEN ** 10], data[GEN ** 11])
    want = 1 + as_zero(data[GEN ** 14])
    made = as_exit(spent, nxt, want, data[GEN ** 12], data[GEN ** 13], 0, data[GEN ** 14])
    assert made == want
    return


# A deposit of the value v1 (a cell: the deposit's uint256 word is below 2^128) to the inner commitment at `inner`:
# its note, with the rho of the domain and the accumulator (acc0, acc1) before it, takes slot `count` of `cfg` (the
# next left empty). Into `res`, the configuration after.
def sh_deposit(cfg, res, inner, v1, dom_0, dom_1, acc0, acc1):
    rho = StackBuf(2)
    keccak_cells([dom_0, dom_1, acc0, acc1, SH_TAG_DEPOSIT], rho)
    cm = StackBuf(2)
    keccak_cells([inner[1], inner[GEN], v1, rho[0], rho[1], SH_TAG_NOTE], cm)
    sh_make_two(cfg, res, cm[0], cm[1], 0, 0)
    return


# Any message through the vault that is not a reveal: taken as the standard takes it, and then as its entry says. A
# witnessed message is refused.
def sh_message(cfg, res, data, led, mid, nxt, dom_0, dom_1):
    f0, f1, chunks, word = sh_stream(data)
    second = StackBuf(2)
    hint_witness(second, "sh_second")
    e, o0, o1, v0, v1, paid = as_take(led, mid, f0, f1, second[0], second[1])
    # No witnessed message is the machine's: a spend is a posted entry, and no leaf consumes one witnessed.
    assert as_zero(e + GEN ** 2) == 0
    cb, cw, next2, room = sh_counts(cfg[GEN ** 2])
    deposit = paid * as_zero(word + const(SH_DEPOSIT_BYTES)) * as_zero(v0) * room
    if deposit == 1:
        sh_deposit(cfg, res, data, v1, dom_0, dom_1, led[1], led[GEN])
        as_keep(mid, nxt)
    else:
        for k in unroll(0, SH_CFG):
            res[GEN ** k] = cfg[GEN ** k]
        # A commitment's wei goes into the escrow, and a cancel cancels; any other wei that makes no note goes back to
        # its account, and with none, nothing is paid.
        special = as_wei(mid, nxt, f0, f1, second[0], second[1], e, o0, o1, v0, v1, paid, paid)
    return


# Leaf mode: one message, from the kind's configuration the prover gives and the ledger the wrapper reads. Into
# `out`, eight cells the caller owns: the kind's word before, the kind's word after, whether the leaf names a claim,
# the claim, and whether it ends partway through a run. Returns the ledger after.
def app_leaf(out, led, dom_0, dom_1):
    cfg = HeapBuf(SH_CFG)
    hint_witness(cfg[0:SH_CFG], "sh_config")
    sh_hash(cfg, out)
    mid = HeapBuf(AS_CELLS)
    nxt = HeapBuf(AS_CELLS)
    res = HeapBuf(SH_CFG)
    data = HeapBuf(SH_CHUNKS * SH_CHUNK)
    # What the message is: 0 a message through the vault, 1 a reveal, 2 a batch's marker, 3 an entry.
    what = hint_witness("sh_what")
    assert what * (what + 1) * (what + 2) * (what + 3) == 0
    if what == 1:
        # The reveal of a private commitment posted through the vault, an opened transaction's message: it claims the
        # escrow's entry, whose wei the purse holds already, and that wei goes into the transaction's balance.
        f0, f1, chunks, word = sh_stream(data)
        c = StackBuf(2)
        hint_witness(c, "sh_open_c")
        o0, o1, v0, v1 = as_reveal(led, mid, f0, f1, c[0], c[1])
        assert v0 == 0
        assert chunks == GEN ** SH_MESSAGE_CHUNKS
        assert word == const(SH_MESSAGE_BYTES)
        sh_reveal_apply(cfg, res, data, mid, nxt)
        out[GEN ** 4] = 1
        sh_opened_claim(dom_0, dom_1, f0, f1, c[0], c[1], v1, out * GEN ** 5)
    else:
        out[GEN ** 4] = 0
        out[GEN ** 5] = 0
        out[GEN ** 6] = 0
        if what == 2:
            v = as_marker(led, mid, SH_EPOCH_LOG)
            as_keep(mid, nxt)
            for k in unroll(0, SH_CFG):
                res[GEN ** k] = cfg[GEN ** k]
        else:
            if what == 3:
                sh_entry(cfg, res, led, mid, nxt)
            else:
                sh_message(cfg, res, data, led, mid, nxt, dom_0, dom_1)
    sh_hash(res, out * GEN ** 2)
    # A message is one proof: no leaf ends partway through one.
    out[GEN ** 7] = 0
    return nxt
