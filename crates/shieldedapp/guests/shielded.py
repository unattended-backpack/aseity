# The shielded coins app (`crates/shielded` is its spec), in the two modes of the hub's claim wrapper, on the machine
# standard (crates/aseity).
#
# PROOF MODE (`app_proof`) is a transaction, proven in zero knowledge by its maker, who alone holds its secrets: the
# spending keys, the notes, their slots and paths. It shows that each spent note is under the anchor it names (or
# has value zero, a dummy), is its key's, and has the nullifier published; that the notes made have the commitments
# published, each with the rho derived from the two nullifiers and its index, never one the maker picks; and that
# the values balance, the two spent against the two made and what the transaction pays out, over the integers. It
# claims the hash of the machine's domain and the digest of the whole message, the account paid, the value paid and
# the note ciphertexts (hinted, and otherwise unconstrained) among it. It reads no state but the anchor, so it is made
# once, whatever the machine does meanwhile.
#
# A transaction branches on nothing: every check is an assertion or a product that vanishes, every loop has a fixed
# count, so every transaction runs the same instructions and announces the same sizes. A spend of a dummy climbs the
# tree like any other and is excused from matching the anchor by the product value * (root climbed + anchor), which
# only a value of zero lets vanish.
#
# LEAF MODE (`app_leaf`) is anyone's to prove: it consumes one message of the machine's inbox, and holds no secret.
# It loads the message's first stream as posted, takes the message as the standard does (`as_take`), and then:
#
# - A witnessed message is a transaction's published data, SH_MESSAGE_BYTES bytes (`Published::message`): thirteen
#   cells, then the note's ciphertext and the change's, whose witness is the transaction's proof. The leaf applies
#   it: the anchor is a root in the history and its first cell is not zero; each nullifier goes into the sorted list
#   after a leaf below it whose next is above it (or none), so it was not in the list; the two commitments take the
#   next two slots; the history takes the new root; what it pays out goes into the outbox. Every one of these is an
#   assertion: a message that fails one is no message any leaf consumes, and the operator leaves it out. The leaf
#   names the claim, so the hub settles it only beside the transaction's proof.
# - A queued message that brings wei, whose first stream is 32 bytes, whose value is below 2^128 and for which the
#   trees have room, is a deposit: the note of that inner commitment, of that value, with the rho of the domain and
#   the inbox's accumulator before it, takes the next two slots (the second left empty), and the history the new
#   root. A commitment (its first stream empty) puts its wei in the standard's escrow, and a cancel cancels
#   (`as_wei`). Any other message that brings wei is paid back to its account. Nothing here is asserted of what the
#   poster chose, so no message posted on L1 stops the machine.
# - A reveal is a transaction's published data too: it claims the escrow's entry of its commitment, whose wei goes
#   into the transaction's balance, and applies as a witnessed message does.
# - Any other message changes nothing but the inbox.
#
# The commitment tree, the nullifier tree and the history are each of depth SH_DEPTH. Every transaction and every
# deposit takes two commitment slots and adds a root, so the slots each takes follow from the count alone:
# commitments at count and count + 1, nullifier leaves at count + 1 and count + 2 (leaf 0 is the list's head; a
# deposit writes none), the root at count / 2 + 1.
#
# A count is a cell holding a number below 2^32, little-endian. A value is a cell as the standard hands it over: the
# low sixteen bytes of a uint256 word, big-endian, so its bit i is the cell's bit 8 * (15 - i // 8) + i % 8.

SH_DEPTH = 32
# The bits a count's sums are carried in, and a value's: three values below 2^128 sum below 2^130.
SH_COUNT_BITS = 36
SH_VALUE_BITS = 130
# The tags an address, an inner commitment, a note, a nullifier, a nullifier leaf, a configuration, a claim, a
# transaction's derived rho and a deposit's rho end with: "shld/key", "shld/inr", "shld/not", "shld/nul",
# "shld/nfl", "shld/cfg", "shld/clm", "shld/rho", "shld/dep".
SH_TAG_KEY = 8747515702529517683
SH_TAG_INNER = 8245643620031162483
SH_TAG_NOTE = 8390045780641867891
SH_TAG_NULLIFIER = 7815273878198708339
SH_TAG_NF_LEAF = 7811051753548048499
SH_TAG_CONFIG = 7450751688730503283
SH_TAG_CLAIM = 7884786102818334835
SH_TAG_RHO = 8027791883661764723
SH_TAG_DEPOSIT = 8098989659606771827
SH_TAG_OPENED = 7957982790902638707
# A stream is hashed in chunks of SH_CHUNK cells into a Keccak state of SH_STATE cells; a posted stream takes fewer
# than SH_CHUNKS chunks (`Codec.MAX_BYTES`).
SH_CHUNK = 17
SH_STATE = 13
SH_CHUNKS = 122
# A transaction's message: the anchor, two nullifiers, two commitments, the account paid and the value paid
# (thirteen cells), then the note's ciphertext (72 cells) and the change's (4 cells). SH_MESSAGE_CHUNKS chunks hold
# it, zeros after.
SH_MESSAGE_BYTES = 1424
SH_MESSAGE_CELLS = 89
SH_MESSAGE_CHUNKS = 6
SH_HEAD = 13
# A deposit's first stream: an inner commitment.
SH_DEPOSIT_BYTES = 32
# The cells of the kind's configuration: the commitment root, the count, the nullifier root, the history's root.
SH_CFG = 7


# The 128 bits of a cell, any cell, each asserted a bit, and the cell's bits 0..32, 32..64 and 64..128 each as a
# number (the coins leaf's `cs_bits`).
def sh_bits(cell):
    bits = HeapBuf(128)
    hint_decompose_bits(bits, cell, 128)
    lo = 0
    for k in unroll(0, 32):
        b = bits[GEN ** k]
        bits[GEN ** k] = b * b
        lo = lo + b * const(2 ** k)
    mid = 0
    for k in unroll(32, 64):
        b = bits[GEN ** k]
        bits[GEN ** k] = b * b
        mid = mid + b * const(2 ** (k - 32))
    hi = 0
    for k in unroll(64, 128):
        b = bits[GEN ** k]
        bits[GEN ** k] = b * b
        hi = hi + b * const(2 ** (k - 64))
    assert cell == lo + mid * const(2 ** 32) + Y_TOWER * hi
    return bits, lo, mid, hi


# The bits of a cell asserted to be a count, a number below 2^32, widened with zeros to SH_COUNT_BITS.
def sh_small(cell):
    bits, lo, mid, hi = sh_bits(cell)
    assert mid == 0
    assert hi == 0
    wide = HeapBuf(SH_COUNT_BITS)
    for k in unroll(0, 32):
        wide[GEN ** k] = bits[GEN ** k]
    for k in unroll(32, SH_COUNT_BITS):
        wide[GEN ** k] = 0
    return bits, wide


# The bits of a value, any cell, lowest first as a number's, widened with zeros to SH_VALUE_BITS.
def sh_value(cell):
    bits, lo, mid, hi = sh_bits(cell)
    wide = HeapBuf(SH_VALUE_BITS)
    for i in unroll(0, 128):
        wide[GEN ** i] = bits[GEN ** (8 * (15 - i // 8) + i % 8)]
    for k in unroll(128, SH_VALUE_BITS):
        wide[GEN ** k] = 0
    return wide


# The sum of two numbers of `width` bits, bit by bit with its carry (the field's addition is XOR), into `out`; the
# last carry is asserted zero.
def sh_add(a, b, out, width: Const):
    carry = 0
    for k in unroll(0, width):
        x = a[GEN ** k]
        y = b[GEN ** k]
        out[GEN ** k] = x + y + carry
        carry = x * y + carry * (x + y)
    assert carry == 0
    return


# The count whose bits are at `bits`.
def sh_number(bits):
    total = 0
    for k in unroll(0, SH_COUNT_BITS):
        total = total + bits[GEN ** k] * const(2 ** k)
    return total


# The root a leaf climbs to through `depth` levels from the index whose bits are at `bits`, by the siblings at
# `sib`, the lowest first, two cells each; `node` is the caller's, 2 * depth + 2 cells.
def sh_climb(l0, l1, bits, sib, node, depth: Const):
    node[GEN ** 0] = l0
    node[GEN ** 1] = l1
    for k in unroll(0, depth):
        b = bits[GEN ** k]
        n0 = node[GEN ** (2 * k)]
        n1 = node[GEN ** (2 * k + 1)]
        s0 = sib[GEN ** (2 * k)]
        s1 = sib[GEN ** (2 * k + 1)]
        # With the bit set the node is the right child: the two change places.
        d0 = b * (n0 + s0)
        d1 = b * (n1 + s1)
        keccak([n0 + d0, n1 + d1], [s0 + d0, s1 + d1], node[2 * k + 2:2 * k + 4])
    return node[GEN ** (2 * depth)], node[GEN ** (2 * depth + 1)]


# The digest of a stream whose `chunks` chunks (a power of GEN) are at `data` and whose length is `word`: `flat` of
# `crates/coins`, as the hub's inbox hashes a stream.
def sh_digest(data, chunks, word):
    chain = HeapBuf((chunks * GEN) ** SH_STATE)
    for k in unroll(0, SH_STATE):
        chain[GEN ** k] = 0
    for i in mul_range(1, chunks):
        st = chain * i ** SH_STATE
        nxt = st * GEN ** SH_STATE
        blk = data * i ** SH_CHUNK
        keccak_cells(blk[0:SH_CHUNK], nxt[0:SH_STATE], state=st[0:SH_STATE], final=0)
    last = chain * chunks ** SH_STATE
    digest = StackBuf(2)
    keccak_cells([word, 0], digest, state=last[0:SH_STATE])
    return digest[0], digest[1]


# A stream as posted, loaded: its chunks (a power of GEN, fewer than SH_CHUNKS) and its length (a number) are
# hinted, then its chunks, which `data` (the caller's, SH_CHUNKS * SH_CHUNK cells) takes. Returns its digest, its
# chunks and its length. They are the prover's word until the digest is one the inbox held.
def sh_stream(data):
    chunks = hint_witness("sh_chunks")
    assert log(chunks) < SH_CHUNKS
    word = hint_witness("sh_length")
    chain = HeapBuf((chunks * GEN) ** SH_STATE)
    for k in unroll(0, SH_STATE):
        chain[GEN ** k] = 0
    for i in mul_range(1, chunks):
        st = chain * i ** SH_STATE
        nxt = st * GEN ** SH_STATE
        blk = data * i ** SH_CHUNK
        hint_witness(blk[0:SH_CHUNK], "sh_block")
        keccak_cells(blk[0:SH_CHUNK], nxt[0:SH_STATE], state=st[0:SH_STATE], final=0)
    last = chain * chunks ** SH_STATE
    digest = StackBuf(2)
    keccak_cells([word, 0], digest, state=last[0:SH_STATE])
    return digest[0], digest[1], chunks, word


# A spent note, under the anchor (a0, a1). Its key, note and slot are hinted. Returns its value's bits and the
# nullifier.
def sh_spend(a0, a1):
    key = StackBuf(2)
    hint_witness(key, "sh_key")
    note = StackBuf(5)
    hint_witness(note, "sh_note")
    slot = StackBuf(1)
    hint_witness(slot, "sh_slot")
    value = note[0]
    owner = StackBuf(2)
    keccak_cells([key[0], key[1], SH_TAG_KEY], owner)
    inner = StackBuf(2)
    keccak_cells([owner[0], owner[1], note[3], note[4], SH_TAG_INNER], inner)
    cm = StackBuf(2)
    keccak_cells([inner[0], inner[1], value, note[1], note[2], SH_TAG_NOTE], cm)
    # Under the anchor, unless its value is zero.
    sbits, swide = sh_small(slot[0])
    sib = HeapBuf(2 * SH_DEPTH)
    hint_witness(sib[0:2 * SH_DEPTH], "sh_cm_path")
    path0 = HeapBuf(66)
    r0, r1 = sh_climb(cm[0], cm[1], sbits, sib, path0, SH_DEPTH)
    assert value * (r0 + a0) == 0
    assert value * (r1 + a1) == 0
    vbits = sh_value(value)
    nf = StackBuf(2)
    keccak_cells([key[0], key[1], note[1], note[2], SH_TAG_NULLIFIER], nf)
    return vbits, nf[0], nf[1]


# A note made, with the rho (r0, r1) the transaction derives; its owner, value and rcm hinted. Returns its value's
# bits and its commitment.
def sh_make(r0, r1):
    note = StackBuf(5)
    hint_witness(note, "sh_out")
    inner = StackBuf(2)
    keccak_cells([note[0], note[1], note[3], note[4], SH_TAG_INNER], inner)
    cm = StackBuf(2)
    keccak_cells([inner[0], inner[1], note[2], r0, r1, SH_TAG_NOTE], cm)
    vbits = sh_value(note[2])
    return vbits, cm[0], cm[1]


# The claim on the machine of (dom_0, dom_1): its domain, the digest (d0, d1) of the transaction's whole message, a
# tag. `crates/shielded`'s `Published::claim`.
def sh_claim(dom_0, dom_1, d0, d1, out):
    keccak_cells([dom_0, dom_1, d0, d1, SH_TAG_CLAIM], out[0:2])
    return


# The claim of a transaction that opens the private commitment (c0, c1), bringing in the wei of the value cell `v`.
def sh_opened_claim(dom_0, dom_1, d0, d1, c0, c1, v, out):
    keccak_cells([dom_0, dom_1, d0, d1, c0, c1, v, SH_TAG_OPENED], out[0:2])
    return


# The digest of a transaction's message whose head (SH_HEAD cells) is at `msg`: the note ciphertexts are hinted
# after it.
def sh_message_digest(msg):
    blk = HeapBuf(SH_MESSAGE_CHUNKS * SH_CHUNK)
    for k in unroll(0, SH_HEAD):
        blk[GEN ** k] = msg[GEN ** k]
    hint_witness(blk[SH_HEAD:SH_MESSAGE_CELLS], "sh_ct")
    for k in unroll(SH_MESSAGE_CELLS, SH_MESSAGE_CHUNKS * SH_CHUNK):
        blk[GEN ** k] = 0
    d0, d1 = sh_digest(blk, GEN ** SH_MESSAGE_CHUNKS, const(SH_MESSAGE_BYTES))
    return d0, d1


# Proof mode: one transaction, its claim into `out`.
def app_proof(out, dom_0, dom_1):
    anchor = StackBuf(2)
    hint_witness(anchor, "sh_anchor")
    # The account paid and the value paid, both public.
    pay = StackBuf(3)
    hint_witness(pay, "sh_pay")
    va, na0, na1 = sh_spend(anchor[0], anchor[1])
    vb, nb0, nb1 = sh_spend(anchor[0], anchor[1])
    # Through the vault: whether the transaction opens a private commitment, the wei that brings in, and the blind
    # the commitment hides the message's digest under. A transaction that opens none brings nothing in.
    op = StackBuf(4)
    hint_witness(op, "sh_open")
    assert op[0] * op[0] == op[0]
    assert (1 + op[0]) * op[1] == 0
    # Each note made takes the rho the nullifiers and its index derive.
    ra = StackBuf(2)
    keccak_cells([na0, na1, nb0, nb1, 0, SH_TAG_RHO], ra)
    rb = StackBuf(2)
    keccak_cells([na0, na1, nb0, nb1, 1, SH_TAG_RHO], rb)
    oa, ma0, ma1 = sh_make(ra[0], ra[1])
    ob, mb0, mb1 = sh_make(rb[0], rb[1])
    # The values balance over the integers: spent against made and paid.
    vp = sh_value(pay[2])
    spent = HeapBuf(SH_VALUE_BITS)
    both = HeapBuf(SH_VALUE_BITS)
    sh_add(va, vb, both, SH_VALUE_BITS)
    vd = sh_value(op[1])
    sh_add(both, vd, spent, SH_VALUE_BITS)
    made = HeapBuf(SH_VALUE_BITS)
    sh_add(oa, ob, made, SH_VALUE_BITS)
    total = HeapBuf(SH_VALUE_BITS)
    sh_add(made, vp, total, SH_VALUE_BITS)
    for k in unroll(0, SH_VALUE_BITS):
        assert spent[GEN ** k] == total[GEN ** k]
    msg = HeapBuf(SH_HEAD)
    msg[GEN ** 0] = anchor[0]
    msg[GEN ** 1] = anchor[1]
    msg[GEN ** 2] = na0
    msg[GEN ** 3] = na1
    msg[GEN ** 4] = nb0
    msg[GEN ** 5] = nb1
    msg[GEN ** 6] = ma0
    msg[GEN ** 7] = ma1
    msg[GEN ** 8] = mb0
    msg[GEN ** 9] = mb1
    msg[GEN ** 10] = pay[0]
    msg[GEN ** 11] = pay[1]
    msg[GEN ** 12] = pay[2]
    d0, d1 = sh_message_digest(msg)
    if op[0] == 1:
        c0, c1 = as_commit(d0, d1, op[2], op[3])
        sh_opened_claim(dom_0, dom_1, d0, d1, c0, c1, op[1], out)
    else:
        sh_claim(dom_0, dom_1, d0, d1, out)
    return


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
# configuration after, and from the ledger at `mid` into the one at `nxt`, what it pays out.
def sh_apply(cfg, res, msg, mid, nxt):
    # The anchor is not zero in its first cell, and is a root in the history, at a hinted slot.
    ainv = StackBuf(1)
    hint_witness(ainv, "sh_anchor_inv")
    assert msg[GEN ** 0] * ainv[0] == 1
    aslot = StackBuf(1)
    hint_witness(aslot, "sh_anchor_at")
    abits, aw = sh_small(aslot[0])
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
        sh_apply(cfg, res, data, held, nxt)
        out[GEN ** 4] = 1
        sh_opened_claim(dom_0, dom_1, f0, f1, c[0], c[1], v1, out * GEN ** 5)
    else:
        second = StackBuf(2)
        hint_witness(second, "sh_second")
        e, o0, o1, v0, v1, paid = as_take(led, mid, f0, f1, second[0], second[1])
        if e == GEN ** 2:
            # A transaction's message: applied, and its claim named.
            assert chunks == GEN ** SH_MESSAGE_CHUNKS
            assert word == const(SH_MESSAGE_BYTES)
            sh_apply(cfg, res, data, mid, nxt)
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
    sh_hash(res, out * GEN ** 2)
    # A message is one proof: no leaf ends partway through one.
    out[GEN ** 7] = 0
    return nxt
