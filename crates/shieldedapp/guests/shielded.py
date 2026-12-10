# The shielded coins app (`crates/shielded` is its spec), in the two modes of the hub's claim wrapper.
#
# PROOF MODE (`app_proof`) is a transaction, proven in zero knowledge by its maker, who alone holds its secrets: the
# spending keys, the notes, their slots and paths. It shows that each spent note is under the anchor it names (or
# has value zero, a dummy), is its key's, and has the nullifier published; that the notes made have the commitments
# published; and that the values balance. It claims the hash of the machine's domain and the published data. It
# reads no state but the anchor, so it is made once, whatever the machine does meanwhile.
#
# A transaction branches on nothing: every check is an assertion or a product that vanishes, every loop has a fixed
# count, so every transaction runs the same instructions and announces the same sizes. A spend of a dummy climbs the
# tree like any other and is excused from matching the anchor by the product value * (root climbed + anchor), which
# only a value of zero lets vanish.
#
# LEAF MODE (`app_leaf`) is anyone's to prove: it consumes one message of the machine's inbox, and holds no secret.
#
# - A witnessed message is a transaction's published data, 161 bytes (`Published::message`), whose witness is the
#   transaction's proof. The leaf applies it: the anchor is one of the window's roots, each nullifier's place in the
#   tree is empty and is written, the two commitments take the next two slots, the supply rises by a mint and stays
#   below 2^32, and the window takes the new root. Every one of these is an assertion: a message that fails one is
#   no message any leaf consumes. The leaf names the claim, so the hub settles it only beside the transaction's
#   proof.
# - A whole message is passed: the accumulator moves past it and nothing else changes. The leaf is told the two
#   halves of its commitment and shows the second is no witnessed message's tag, so no transaction's message can be
#   passed in place of applied.

# The depths of the commitment tree and of the nullifier tree, and the window's roots.
SH_DEPTH = 32
SH_NF_DEPTH = 64
SH_WINDOW = 16
SH_WINDOW_CELLS = 32
# The bits a value's sums are carried in: two values below 2^32 and a mint stay below 2^34.
SH_SUM_BITS = 36
# What a mint makes.
SH_MINT = 100
# The tags an address, a note, a nullifier, a configuration and a claim end with: "shld/key", "shld/not",
# "shld/nul", "shld/cfg", "shld/clm".
SH_TAG_KEY = 8747515702529517683
SH_TAG_NOTE = 8390045780641867891
SH_TAG_NULLIFIER = 7815273878198708339
SH_TAG_CONFIG = 7450751688730503283
SH_TAG_CLAIM = 7884786102818334835
# What stands for a witnessed message's second stream in its commitment: "pcs/witn", then a zero cell.
SH_TAG_WITNESS = 7959102402088625008
# A stream is hashed in chunks of SH_CHUNK cells into a Keccak state of SH_STATE cells.
SH_CHUNK = 17
SH_STATE = 13
# The bytes of a transaction's message: the anchor, two nullifiers, two commitments, the mint's byte.
SH_MESSAGE_BYTES = 161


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
    note = StackBuf(3)
    hint_witness(note, "sh_note")
    slot = StackBuf(1)
    hint_witness(slot, "sh_slot")
    value = note[0]
    owner = StackBuf(2)
    keccak_cells([key[0], key[1], SH_TAG_KEY], owner)
    cm = StackBuf(2)
    keccak_cells([owner[0], owner[1], value, note[1], note[2], SH_TAG_NOTE], cm)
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


# A note made, hinted: writes its value's bits to `vbits`; returns its commitment.
def sh_make(vbits):
    note = StackBuf(5)
    hint_witness(note, "sh_out")
    cm = StackBuf(2)
    keccak_cells([note[0], note[1], note[2], note[3], note[4], SH_TAG_NOTE], cm)
    vb, vw = sh_small(note[2])
    for k in unroll(0, SH_SUM_BITS):
        vbits[GEN ** k] = vw[GEN ** k]
    return cm[0], cm[1]


# The claim on the machine of (dom_0, dom_1): its domain, the published data (the anchor, the nullifiers, the
# commitments, the mint), a tag. `crates/shielded`'s `Published::claim`.
def sh_claim(dom_0, dom_1, msg, out):
    keccak_cells([dom_0, dom_1, msg[GEN ** 0], msg[GEN ** 1], msg[GEN ** 2], msg[GEN ** 3], msg[GEN ** 4], msg[GEN ** 5], msg[GEN ** 6], msg[GEN ** 7], msg[GEN ** 8], msg[GEN ** 9], msg[GEN ** 10], SH_TAG_CLAIM], out[0:2])
    return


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
    oa = HeapBuf(SH_SUM_BITS)
    ob = HeapBuf(SH_SUM_BITS)
    ma0, ma1 = sh_make(oa)
    mb0, mb1 = sh_make(ob)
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
    sh_claim(dom_0, dom_1, msg, out)
    return


# The configuration's hash: the commitment root, the count, the nullifier root, the supply, the inbox's accumulator,
# the window's digest.
def sh_hash(cfg, i0, i1, out):
    keccak_cells([cfg[GEN ** 0], cfg[GEN ** 1], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** 4], cfg[GEN ** 5], i0, i1, cfg[GEN ** 8], cfg[GEN ** 9], SH_TAG_CONFIG], out[0:2])
    return


# Write a nullifier (n0, n1) into the tree of root (f0, f1), at its key, which must be empty: the root after.
def sh_nullify(f0, f1, n0, n1):
    nbits, nlo, nmid, nhi = sh_bits(n0)
    nsib = HeapBuf(2 * SH_NF_DEPTH)
    hint_witness(nsib[0:2 * SH_NF_DEPTH], "sh_nf_path")
    path1 = HeapBuf(130)
    e0, e1 = sh_climb(0, 0, nbits, nsib, path1, SH_NF_DEPTH)
    assert e0 == f0
    assert e1 == f1
    path2 = HeapBuf(130)
    r0, r1 = sh_climb(n0, n1, nbits, nsib, path2, SH_NF_DEPTH)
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
# cells 0 to 5, 8 and 9; the inbox's are the caller's), and into `cm` the message's commitment; the published data
# into `msg`.
def sh_apply(cfg, res, cm, msg):
    hint_witness(msg[0:11], "sh_message")
    m = msg[GEN ** 10]
    assert m * m == m
    # The anchor is one of the window's roots: the window is hinted and bound by its digest, and the root at the
    # hinted place is the anchor.
    window = HeapBuf(SH_WINDOW_CELLS)
    hint_witness(window[0:SH_WINDOW_CELLS], "sh_window")
    wd = StackBuf(2)
    keccak_cells(window[0:SH_WINDOW_CELLS], wd)
    assert wd[0] == cfg[GEN ** 8]
    assert wd[1] == cfg[GEN ** 9]
    at = hint_witness("sh_anchor_at")
    assert log(at) < SH_WINDOW
    root = window * at ** 2
    assert root[GEN ** 0] == msg[GEN ** 0]
    assert root[GEN ** 1] == msg[GEN ** 1]
    # The nullifiers, each written where the tree was empty.
    g0, g1 = sh_nullify(cfg[GEN ** 3], cfg[GEN ** 4], msg[GEN ** 2], msg[GEN ** 3])
    h0, h1 = sh_nullify(g0, g1, msg[GEN ** 4], msg[GEN ** 5])
    # The commitments, in slots count and count + 1, both below 2^32.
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
    count2 = sh_number(next2)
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
    # The window lets go of its oldest root and takes the new one.
    moved = HeapBuf(SH_WINDOW_CELLS)
    for k in unroll(0, SH_WINDOW_CELLS - 2):
        moved[GEN ** k] = window[GEN ** (k + 2)]
    moved[GEN ** (SH_WINDOW_CELLS - 2)] = w0
    moved[GEN ** (SH_WINDOW_CELLS - 1)] = w1
    md = StackBuf(2)
    keccak_cells(moved[0:SH_WINDOW_CELLS], md)
    # The message: the published data in one chunk, its witnessed commitment.
    blk = HeapBuf(SH_CHUNK)
    for k in unroll(0, 11):
        blk[GEN ** k] = msg[GEN ** k]
    for k in unroll(11, SH_CHUNK):
        blk[GEN ** k] = 0
    a0, a1 = sh_digest(blk, GEN, const(SH_MESSAGE_BYTES))
    keccak([a0, a1], [SH_TAG_WITNESS, 0], cm[0:2])
    res[GEN ** 0] = w0
    res[GEN ** 1] = w1
    res[GEN ** 2] = count2
    res[GEN ** 3] = h0
    res[GEN ** 4] = h1
    res[GEN ** 5] = supply1
    res[GEN ** 8] = md[0]
    res[GEN ** 9] = md[1]
    return


# Pass a whole message: into `cm` its commitment, from the digests of its two streams, the second shown to be no
# witnessed message's tag by the inverse of its first cell's difference from the tag's.
def sh_pass(cm):
    halves = StackBuf(5)
    hint_witness(halves, "sh_whole")
    assert (halves[2] + SH_TAG_WITNESS) * halves[4] == 1
    keccak([halves[0], halves[1]], [halves[2], halves[3]], cm[0:2])
    return


# Leaf mode: one message, from the configuration the prover gives (its ten cells: the commitment root, the count,
# the nullifier root, the supply, the inbox's accumulator, the window's digest). Into `out`, nine cells the
# caller owns: the hash of the configuration before, the hash after, the inbox's accumulator after, then whether
# the leaf names a claim, and the claim.
def app_leaf(out, dom_0, dom_1):
    cfg = HeapBuf(10)
    cm = HeapBuf(2)
    res = HeapBuf(10)
    msg = HeapBuf(11)
    hint_witness(cfg[0:10], "sh_config")
    sh_hash(cfg, cfg[GEN ** 6], cfg[GEN ** 7], out)
    kind = StackBuf(1)
    hint_witness(kind, "sh_kind")
    k = kind[0]
    assert k * k == k
    if k == 1:
        sh_apply(cfg, res, cm, msg)
        sh_claim(dom_0, dom_1, msg, out * GEN ** 7)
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
