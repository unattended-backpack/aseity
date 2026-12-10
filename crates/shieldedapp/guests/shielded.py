# The shielded coins app's leaf: one transaction, proven in zero knowledge (`crates/shielded` is its spec).
#
# A transaction spends two notes and makes two. The leaf is told the configuration before and every secret of the
# transaction as hints: the spending keys, the notes, their slots, the paths. It publishes, through the app's
# wrapper, only the configuration's hash before and after. Everything else is hidden by the proof.
#
# The leaf branches on nothing: every check is an assertion or a product that vanishes, every loop has a fixed
# count, so every transaction runs the same instructions and announces the same sizes. A spend of a dummy (value
# zero) climbs the commitment tree like any other and is excused from matching its root by the product
# value * (root climbed + root), which only a value of zero lets vanish.
#
# Unlike the coins leaf, a failed check here is an assertion: a transaction is no message anyone else must be able
# to prove past. Its maker proves it or it never reaches the machine.

# The depths of the commitment tree and of the nullifier tree.
SH_DEPTH = 32
SH_NF_DEPTH = 64
# The bits a value's sums are carried in: two values below 2^32 and a mint stay below 2^34.
SH_SUM_BITS = 36
# What a mint makes.
SH_MINT = 100
# The tags an address, a note, a nullifier and a configuration end with: "shld/key", "shld/not", "shld/nul",
# "shld/cfg".
SH_TAG_KEY = 8747515702529517683
SH_TAG_NOTE = 8390045780641867891
SH_TAG_NULLIFIER = 7815273878198708339
SH_TAG_CONFIG = 7450751688730503283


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


# Spend a note against the commitment root (c0, c1) and the nullifier root (f0, f1). Its key, note and slot are
# hinted. Writes the value's bits to `vbits`; returns the nullifier root after its nullifier is written.
def sh_spend(c0, c1, f0, f1, vbits):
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
    # In the tree, unless its value is zero.
    sbits, swide = sh_small(slot[0])
    sib = HeapBuf(2 * SH_DEPTH)
    hint_witness(sib[0:2 * SH_DEPTH], "sh_cm_path")
    path0 = HeapBuf(66)
    r0, r1 = sh_climb(cm[0], cm[1], sbits, sib, path0, SH_DEPTH)
    assert value * (r0 + c0) == 0
    assert value * (r1 + c1) == 0
    vb, vw = sh_small(value)
    for k in unroll(0, SH_SUM_BITS):
        vbits[GEN ** k] = vw[GEN ** k]
    # Its nullifier: absent, then written.
    nf = StackBuf(2)
    keccak_cells([key[0], key[1], note[1], note[2], SH_TAG_NULLIFIER], nf)
    nbits, nlo, nmid, nhi = sh_bits(nf[0])
    nsib = HeapBuf(2 * SH_NF_DEPTH)
    hint_witness(nsib[0:2 * SH_NF_DEPTH], "sh_nf_path")
    path1 = HeapBuf(130)
    e0, e1 = sh_climb(0, 0, nbits, nsib, path1, SH_NF_DEPTH)
    assert e0 == f0
    assert e1 == f1
    path2 = HeapBuf(130)
    n0, n1 = sh_climb(nf[0], nf[1], nbits, nsib, path2, SH_NF_DEPTH)
    return n0, n1


# Make a note in the slot whose bits are at `sbits`, which is empty under the root (c0, c1). The note is hinted.
# Writes its value's bits to `vbits`; returns the root after.
def sh_make(c0, c1, sbits, vbits):
    note = StackBuf(5)
    hint_witness(note, "sh_out")
    cm = StackBuf(2)
    keccak_cells([note[0], note[1], note[2], note[3], note[4], SH_TAG_NOTE], cm)
    sib = HeapBuf(2 * SH_DEPTH)
    hint_witness(sib[0:2 * SH_DEPTH], "sh_cm_path")
    path3 = HeapBuf(66)
    e0, e1 = sh_climb(0, 0, sbits, sib, path3, SH_DEPTH)
    assert e0 == c0
    assert e1 == c1
    vb, vw = sh_small(note[2])
    for k in unroll(0, SH_SUM_BITS):
        vbits[GEN ** k] = vw[GEN ** k]
    path4 = HeapBuf(66)
    n0, n1 = sh_climb(cm[0], cm[1], sbits, sib, path4, SH_DEPTH)
    return n0, n1


# The configuration's hash: the commitment root, the count, the nullifier root, the supply.
def sh_hash(c0, c1, count, f0, f1, supply, out):
    keccak_cells([c0, c1, count, f0, f1, supply, SH_TAG_CONFIG], out[0:2])
    return


# One transaction, from the configuration the prover gives. Into `out`, six cells the caller owns: the hash of the
# configuration before, the hash after, and the inbox word, which a transaction leaves at zero (it reads no inbox).
def app_leaf(out, dom_0, dom_1):
    cfg = StackBuf(6)
    hint_witness(cfg, "sh_config")
    c0 = cfg[0]
    c1 = cfg[1]
    count = cfg[2]
    f0 = cfg[3]
    f1 = cfg[4]
    supply = cfg[5]
    sh_hash(c0, c1, count, f0, f1, supply, out)
    mint = StackBuf(1)
    hint_witness(mint, "sh_mint")
    m = mint[0]
    assert m * m == m
    # The two spends.
    va = HeapBuf(SH_SUM_BITS)
    vb = HeapBuf(SH_SUM_BITS)
    g0, g1 = sh_spend(c0, c1, f0, f1, va)
    h0, h1 = sh_spend(c0, c1, g0, g1, vb)
    # The two slots the notes are made in: count and count + 1, both below 2^32.
    cb, cw = sh_small(count)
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
    # The two notes made.
    oa = HeapBuf(SH_SUM_BITS)
    ob = HeapBuf(SH_SUM_BITS)
    u0, u1 = sh_make(c0, c1, cb, oa)
    w0, w1 = sh_make(u0, u1, db, ob)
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
    # The supply: raised by the mint, still below 2^32.
    sb, sw = sh_small(supply)
    raised = HeapBuf(SH_SUM_BITS)
    sh_add(sw, mbits, raised)
    for k in unroll(32, SH_SUM_BITS):
        assert raised[GEN ** k] == 0
    supply1 = sh_number(raised)
    sh_hash(w0, w1, count2, h0, h1, supply1, out * GEN ** 2)
    out[GEN ** 4] = 0
    out[GEN ** 5] = 0
    return
