# The shielded coins app (`crates/shielded` is its spec), in the two modes of the hub's claim wrapper.
#
# PROOF MODE (`app_proof`) is a transaction, proven in zero knowledge by its maker, who alone holds its secrets: the
# spending keys, the notes, their slots and paths. It shows that each spent note is under the anchor it names (or
# has value zero, a dummy), is its key's, and has the nullifier published; that the notes made have the commitments
# published, each with the rho derived from the two nullifiers and its index, never one the maker picks; and that
# the values balance. It claims the hash of the machine's domain and the digest of the whole message, the note
# ciphertexts (hinted, and otherwise unconstrained) among it. It reads no state but the anchor, so it is made once,
# whatever the machine does meanwhile.
#
# A transaction branches on nothing: every check is an assertion or a product that vanishes, every loop has a fixed
# count, so every transaction runs the same instructions and announces the same sizes. A spend of a dummy climbs the
# tree like any other and is excused from matching the anchor by the product value * (root climbed + anchor), which
# only a value of zero lets vanish.
#
# LEAF MODE (`app_leaf`) is anyone's to prove: it consumes one message of the machine's inbox, and holds no secret.
#
# - A witnessed message is a transaction's published data, SH_MESSAGE_BYTES bytes (`Published::message`): eleven
#   cells, then the note's ciphertext and the change's, whose witness is the transaction's proof. The leaf applies it: the anchor is a root in the history and its first cell is not zero;
#   each nullifier goes into the sorted list after a leaf below it whose next is above it (or none), so it was not
#   in the list; the two commitments take the next two slots; the supply rises by a mint and stays below 2^32; the
#   history takes the new root. Every one of these is an assertion: a message that fails one is no message any leaf
#   consumes. The leaf names the claim, so the hub settles it only beside the transaction's proof.
# - A whole message is passed: the accumulator moves past it and nothing else changes. The leaf is told the two
#   halves of its commitment and shows the second is not a witnessed message's (the tag, then a zero cell), by the
#   inverse of one cell's difference from it, so no transaction's message can be passed in place of applied.
#
# The commitment tree, the nullifier tree and the history are each of depth SH_DEPTH. Every transaction adds two
# commitments, two nullifiers and a root, so the slots each takes follow from the count alone: commitments at count
# and count + 1, nullifier leaves at count + 1 and count + 2 (leaf 0 is the list's head), the root at count / 2 + 1.

SH_DEPTH = 32
# The bits a value's sums are carried in: two values below 2^32 and a mint stay below 2^34.
SH_SUM_BITS = 36
# What a mint makes.
SH_MINT = 100
# The tags an address, a note, a nullifier, a configuration and a claim end with: "shld/key", "shld/not",
# "shld/nul", "shld/cfg", "shld/clm".
SH_TAG_KEY = 8747515702529517683
SH_TAG_NOTE = 8390045780641867891
SH_TAG_NULLIFIER = 7815273878198708339
SH_TAG_NF_LEAF = 7811051753548048499
SH_TAG_CONFIG = 7450751688730503283
SH_TAG_CLAIM = 7884786102818334835
# "shld/rho": what a note's derived rho ends with.
SH_TAG_RHO = 8027791883661764723
# What stands for a witnessed message's second stream in its commitment: "pcs/witn", then a zero cell.
SH_TAG_WITNESS = 7959102402088625008
# A stream is hashed in chunks of SH_CHUNK cells into a Keccak state of SH_STATE cells.
SH_CHUNK = 17
SH_STATE = 13
# A transaction's message: the anchor, two nullifiers, two commitments and the mint's cell (eleven cells), then the
# note's ciphertext (72 cells) and the change's (4 cells). SH_MESSAGE_CHUNKS chunks hold it, zeros after.
SH_MESSAGE_BYTES = 1392
SH_MESSAGE_CELLS = 87
SH_MESSAGE_CHUNKS = 6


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


# The bits of a cell asserted to be a number below 2^32, widened with zeros to SH_SUM_BITS.
def sh_small(cell):
    bits, lo, mid, hi = sh_bits(cell)
    assert mid == 0
    assert hi == 0
    wide = HeapBuf(SH_SUM_BITS)
    for k in unroll(0, 32):
        wide[GEN ** k] = bits[GEN ** k]
    for k in unroll(32, SH_SUM_BITS):
        wide[GEN ** k] = 0
    return bits, wide


# The sum of two numbers of SH_SUM_BITS bits, bit by bit with its carry (the field's addition is XOR), into
# `out`; the last carry is asserted zero.
def sh_add(a, b, out):
    carry = 0
    for k in unroll(0, SH_SUM_BITS):
        x = a[GEN ** k]
        y = b[GEN ** k]
        out[GEN ** k] = x + y + carry
        carry = x * y + carry * (x + y)
    assert carry == 0
    return


# The number whose bits are at `bits`.
def sh_number(bits):
    total = 0
    for k in unroll(0, SH_SUM_BITS):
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


# A spent note, under the anchor (a0, a1). Its key, note and slot are hinted. Writes the value's bits to `vbits`;
# returns the nullifier.
def sh_spend(a0, a1, vbits):
    key = StackBuf(2)
    hint_witness(key, "sh_key")
    note = StackBuf(5)
    hint_witness(note, "sh_note")
    slot = StackBuf(1)
    hint_witness(slot, "sh_slot")
    value = note[0]
    owner = StackBuf(2)
    keccak_cells([key[0], key[1], SH_TAG_KEY], owner)
    cm = StackBuf(2)
    keccak_cells([owner[0], owner[1], value, note[1], note[2], note[3], note[4], SH_TAG_NOTE], cm)
    # Under the anchor, unless its value is zero.
    sbits, swide = sh_small(slot[0])
    sib = HeapBuf(2 * SH_DEPTH)
    hint_witness(sib[0:2 * SH_DEPTH], "sh_cm_path")
    path0 = HeapBuf(66)
    r0, r1 = sh_climb(cm[0], cm[1], sbits, sib, path0, SH_DEPTH)
    assert value * (r0 + a0) == 0
    assert value * (r1 + a1) == 0
    vb, vw = sh_small(value)
    for k in unroll(0, SH_SUM_BITS):
        vbits[GEN ** k] = vw[GEN ** k]
    nf = StackBuf(2)
    keccak_cells([key[0], key[1], note[1], note[2], SH_TAG_NULLIFIER], nf)
    return nf[0], nf[1]


# A note made, with the rho (r0, r1) the transaction derives; its owner, value and rcm hinted. Writes its value's
# bits to `vbits`; returns its commitment.
def sh_make(vbits, r0, r1):
    note = StackBuf(5)
    hint_witness(note, "sh_out")
    cm = StackBuf(2)
    keccak_cells([note[0], note[1], note[2], r0, r1, note[3], note[4], SH_TAG_NOTE], cm)
    vb, vw = sh_small(note[2])
    for k in unroll(0, SH_SUM_BITS):
        vbits[GEN ** k] = vw[GEN ** k]
    return cm[0], cm[1]


# The claim on the machine of (dom_0, dom_1): its domain, the digest (d0, d1) of the transaction's whole message, a
# tag. `crates/shielded`'s `Published::claim`.
def sh_claim(dom_0, dom_1, d0, d1, out):
    keccak_cells([dom_0, dom_1, d0, d1, SH_TAG_CLAIM], out[0:2])
    return


# The digest of a transaction's message whose eleven cells are at `msg`: the note ciphertexts are hinted after them.
def sh_message_digest(msg):
    blk = HeapBuf(SH_MESSAGE_CHUNKS * SH_CHUNK)
    for k in unroll(0, 11):
        blk[GEN ** k] = msg[GEN ** k]
    hint_witness(blk[11:SH_MESSAGE_CELLS], "sh_ct")
    for k in unroll(SH_MESSAGE_CELLS, SH_MESSAGE_CHUNKS * SH_CHUNK):
        blk[GEN ** k] = 0
    d0, d1 = sh_digest(blk, GEN ** SH_MESSAGE_CHUNKS, const(SH_MESSAGE_BYTES))
    return d0, d1


# Proof mode: one transaction, its claim into `out`.
def app_proof(out, dom_0, dom_1):
    anchor = StackBuf(2)
    hint_witness(anchor, "sh_anchor")
    mint = StackBuf(1)
    hint_witness(mint, "sh_mint")
    m = mint[0]
    assert m * m == m
    va = HeapBuf(SH_SUM_BITS)
    vb = HeapBuf(SH_SUM_BITS)
    na0, na1 = sh_spend(anchor[0], anchor[1], va)
    nb0, nb1 = sh_spend(anchor[0], anchor[1], vb)
    # Each note made takes the rho the nullifiers and its index derive.
    ra = StackBuf(2)
    keccak_cells([na0, na1, nb0, nb1, 0, SH_TAG_RHO], ra)
    rb = StackBuf(2)
    keccak_cells([na0, na1, nb0, nb1, 1, SH_TAG_RHO], rb)
    oa = HeapBuf(SH_SUM_BITS)
    ob = HeapBuf(SH_SUM_BITS)
    ma0, ma1 = sh_make(oa, ra[0], ra[1])
    mb0, mb1 = sh_make(ob, rb[0], rb[1])
    # The values balance: spent plus the mint against made.
    mbits = HeapBuf(SH_SUM_BITS)
    for k in unroll(0, SH_SUM_BITS):
        mbits[GEN ** k] = m * const((SH_MINT // 2 ** k) % 2)
    spent = HeapBuf(SH_SUM_BITS)
    sh_add(va, vb, spent)
    total = HeapBuf(SH_SUM_BITS)
    sh_add(spent, mbits, total)
    made = HeapBuf(SH_SUM_BITS)
    sh_add(oa, ob, made)
    for k in unroll(0, SH_SUM_BITS):
        assert total[GEN ** k] == made[GEN ** k]
    msg = HeapBuf(11)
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
    msg[GEN ** 10] = m
    d0, d1 = sh_message_digest(msg)
    sh_claim(dom_0, dom_1, d0, d1, out)
    return


# The configuration's hash: the commitment root, the count, the nullifier root, the supply, the inbox's accumulator,
# the history's root.
def sh_hash(cfg, i0, i1, out):
    keccak_cells([cfg[GEN ** 0], cfg[GEN ** 1], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** 4], cfg[GEN ** 5], i0, i1, cfg[GEN ** 8], cfg[GEN ** 9], SH_TAG_CONFIG], out[0:2])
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


# Apply a transaction's witnessed message to the configuration `cfg`: into `res`, the configuration after (its
# cells 0 to 5, 8 and 9; the inbox's are the caller's), into `cm` the message's commitment and into `dig` its
# digest; the published data into `msg`.
def sh_apply(cfg, res, cm, dig, msg):
    hint_witness(msg[0:11], "sh_message")
    m = msg[GEN ** 10]
    assert m * m == m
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
    assert t0 == cfg[GEN ** 8]
    assert t1 == cfg[GEN ** 9]
    # The counts: count, count + 1 and count + 2, the last below 2^32 too.
    cb, cw = sh_small(cfg[GEN ** 2])
    one = HeapBuf(SH_SUM_BITS)
    one[GEN ** 0] = 1
    for k in unroll(1, SH_SUM_BITS):
        one[GEN ** k] = 0
    next1 = HeapBuf(SH_SUM_BITS)
    sh_add(cw, one, next1)
    count1 = sh_number(next1)
    db, dw = sh_small(count1)
    next2 = HeapBuf(SH_SUM_BITS)
    sh_add(dw, one, next2)
    for k in unroll(32, SH_SUM_BITS):
        assert next2[GEN ** k] == 0
    count2 = sh_number(next2)
    # The nullifiers, into the list at slots count + 1 and count + 2.
    g0, g1 = sh_nullify(cfg[GEN ** 3], cfg[GEN ** 4], msg[GEN ** 2], msg[GEN ** 3], db)
    h0, h1 = sh_nullify(g0, g1, msg[GEN ** 4], msg[GEN ** 5], next2)
    # The commitments, in slots count and count + 1.
    u0, u1 = sh_append(cfg[GEN ** 0], cfg[GEN ** 1], cb, msg[GEN ** 6], msg[GEN ** 7])
    w0, w1 = sh_append(u0, u1, db, msg[GEN ** 8], msg[GEN ** 9])
    # The supply: raised by the mint, still below 2^32.
    mbits = HeapBuf(SH_SUM_BITS)
    for k in unroll(0, SH_SUM_BITS):
        mbits[GEN ** k] = m * const((SH_MINT // 2 ** k) % 2)
    sb, sw = sh_small(cfg[GEN ** 5])
    raised = HeapBuf(SH_SUM_BITS)
    sh_add(sw, mbits, raised)
    for k in unroll(32, SH_SUM_BITS):
        assert raised[GEN ** k] == 0
    supply1 = sh_number(raised)
    # The history takes the new root at slot count / 2 + 1, whose bits are count + 2's but the lowest.
    asib = HeapBuf(2 * SH_DEPTH)
    hint_witness(asib[0:2 * SH_DEPTH], "sh_hist_append")
    path6 = HeapBuf(66)
    y0, y1 = sh_climb(0, 0, next2 * GEN, asib, path6, SH_DEPTH)
    assert y0 == cfg[GEN ** 8]
    assert y1 == cfg[GEN ** 9]
    path7 = HeapBuf(66)
    q0, q1 = sh_climb(w0, w1, next2 * GEN, asib, path7, SH_DEPTH)
    # The message: the published data and the note ciphertexts, its witnessed commitment.
    a0, a1 = sh_message_digest(msg)
    dig[GEN ** 0] = a0
    dig[GEN ** 1] = a1
    keccak([a0, a1], [SH_TAG_WITNESS, 0], cm[0:2])
    res[GEN ** 0] = w0
    res[GEN ** 1] = w1
    res[GEN ** 2] = count2
    res[GEN ** 3] = h0
    res[GEN ** 4] = h1
    res[GEN ** 5] = supply1
    res[GEN ** 8] = q0
    res[GEN ** 9] = q1
    return


# Pass a whole message: into `cm` its commitment, from the digests of its two streams, the second shown to differ
# from a witnessed message's (the tag, then a zero cell): a hinted bit picks the cell that differs, and the inverse
# of its difference is hinted.
def sh_pass(cm):
    halves = StackBuf(6)
    hint_witness(halves, "sh_whole")
    s = halves[4]
    assert s * s == s
    assert (s * (halves[2] + SH_TAG_WITNESS) + (1 + s) * halves[3]) * halves[5] == 1
    keccak([halves[0], halves[1]], [halves[2], halves[3]], cm[0:2])
    return


# Leaf mode: one message, from the configuration the prover gives (its ten cells: the commitment root, the count,
# the nullifier root, the supply, the inbox's accumulator, the history's root). Into `out`, nine cells the
# caller owns: the hash of the configuration before, the hash after, the inbox's accumulator after, then whether
# the leaf names a claim, and the claim.
def app_leaf(out, dom_0, dom_1):
    cfg = HeapBuf(10)
    cm = HeapBuf(2)
    res = HeapBuf(10)
    msg = HeapBuf(11)
    dig = HeapBuf(2)
    hint_witness(cfg[0:10], "sh_config")
    sh_hash(cfg, cfg[GEN ** 6], cfg[GEN ** 7], out)
    kind = StackBuf(1)
    hint_witness(kind, "sh_kind")
    k = kind[0]
    assert k * k == k
    if k == 1:
        sh_apply(cfg, res, cm, dig, msg)
        sh_claim(dom_0, dom_1, dig[GEN ** 0], dig[GEN ** 1], out * GEN ** 7)
    else:
        sh_pass(cm)
        for j in unroll(0, 6):
            res[GEN ** j] = cfg[GEN ** j]
        res[GEN ** 8] = cfg[GEN ** 8]
        res[GEN ** 9] = cfg[GEN ** 9]
        out[GEN ** 7] = 0
        out[GEN ** 8] = 0
    out[GEN ** 6] = k
    acc = StackBuf(2)
    keccak([cfg[GEN ** 6], cfg[GEN ** 7]], [cm[1], cm[GEN]], acc)
    sh_hash(res, acc[0], acc[1], out * GEN ** 2)
    out[GEN ** 4] = acc[0]
    out[GEN ** 5] = acc[1]
    return
