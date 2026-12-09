# The coins app's leaf: zkDSL appended to upstream's constants and to the functions of upstream's guest it uses
# (`src/guest.rs`), and compiled under the hub's app wrapper.
#
# It proves what `crates/coins` computes: the machine consumes the messages the prover gives, in order, each a
# pair of streams as posted. Everything a poster controls is read from the streams, which the inbox's hash
# binds, and every outcome is computed: a message that is not a mint or a transfer, or a transfer that fails
# any check, moves the accumulator and nothing else. No check a poster can fail is an assertion, since a failed
# assertion is a message no proof can pass, and the machine would stop there for good.
#
# What IS asserted is what holds of every state the machine can reach: a slot from `count` up is empty, a leaf
# that is not zero is the hash of a coin, a value and `count` are below 2^32 and 2^32 + 1.

# The depth of the tree of coins.
CS_DEPTH = 32
# What a mint makes.
CS_MINT = 100
# A stream's chunk in cells, and the cells of a sponge's state.
CS_CHUNK = 17
CS_STATE = 13
# One more than the chunks of the longest stream the inbox takes (32,767 bytes).
CS_CHUNKS = 122
# One more than the messages of a leaf.
CS_MESSAGES = 1025
# The lengths of the streams of the two kinds, and the chunks of a signature.
CS_MINT_BYTES = 48
CS_BODY_BYTES = 128
CS_SIG_BYTES = 7776
CS_SIG_CHUNKS = 29
# The last cell of a transfer's digest and of a configuration's preimage: "coins/tx" and "coins/cf".
CS_TAG_SPEND = 8679614554669936483
CS_TAG_CONFIG = 7377792787383152483
# A configuration's cells: the root, the count, the inbox's accumulator.
CS_CELLS = 5
# Where a signature's parts are, in cells: the randomizer first, then each FORS tree's secret and path, then
# each layer's counter, chain values and path.
CS_SIG_FORS = 1
CS_SIG_LAYER_0 = 1 + SP_FORS_TREES * (SP_FORS_HEIGHT + 1)
CS_SIG_LAYER_1 = CS_SIG_LAYER_0 + 1 + SP_V + SP_HEIGHT_0
CS_SIG_LAYER_2 = CS_SIG_LAYER_1 + 1 + SP_V + SP_HEIGHT_1


# 1 if a word of the base field is zero, else 0.
def cs_zk(x):
    z = StackBuf(1)
    if x == 0:
        z[0] = 1
    else:
        z[0] = 0
    return z[0]


# The bits of a cell, any cell: every cell has exactly one such run, so this stops no proof and leaves the
# prover no choice. Returns the run, and the cell's bits 0..32, 32..64 and 64..128 each as a number: a cell
# is a number below 2^32 if the last two are zero, and then it is the first.
def cs_bits(cell):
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


# The root a leaf climbs to from the slot whose bits are at `bits`, by the siblings at `sib`, the lowest first,
# two cells each.
def cs_climb(l0, l1, bits, sib):
    node = StackBuf(2 * CS_DEPTH + 2)
    node[0] = l0
    node[1] = l1
    for k in unroll(0, CS_DEPTH):
        b = bits[GEN ** k]
        n0 = node[2 * k]
        n1 = node[2 * k + 1]
        s0 = sib[GEN ** (2 * k)]
        s1 = sib[GEN ** (2 * k + 1)]
        # With the bit set the node is the right child: the two change places.
        d0 = b * (n0 + s0)
        d1 = b * (n1 + s1)
        x0 = n0 + d0
        x1 = n1 + d1
        y0 = s0 + d0
        y1 = s1 + d1
        keccak([x0, x1], [y0, y1], node[2 * k + 2:2 * k + 4])
    return node[2 * CS_DEPTH], node[2 * CS_DEPTH + 1]


# A slot read: by the siblings the prover gives, the leaf climbs to the root. Every slot has a leaf and a path,
# so this stops no proof. Returns the siblings, for a write to climb again.
def cs_open(l0, l1, bits, r0, r1):
    sib = HeapBuf(2 * CS_DEPTH)
    hint_witness(sib[0:2 * CS_DEPTH], "cs_path")
    t0, t1 = cs_climb(l0, l1, bits, sib)
    assert t0 == r0
    assert t1 == r1
    return sib


# Spend the coin in a slot, if one is there and it is the key's. Returns the root after, the coin's value, and
# 1; or the root as it was, zero, and 0.
#
# The leaf is the prover's until it climbs to the root. An empty slot's is zero, and that is the test: a leaf
# that is not zero is a coin's, so its coin can be given and must hash to it, and whose it is is compared.
def cs_spend(r0, r1, bits, pk0, pk1):
    leaf = StackBuf(2)
    hint_witness(leaf, "cs_leaf")
    sib = cs_open(leaf[0], leaf[1], bits, r0, r1)
    out = StackBuf(4)
    empty = is_zero(leaf[0]) * is_zero(leaf[1])
    if empty == 1:
        out[0] = r0
        out[1] = r1
        out[2] = 0
        out[3] = 0
    else:
        # The owner's two cells and the value: they hash to the leaf, which is written.
        coin = StackBuf(3)
        hint_witness(coin, "cs_coin")
        keccak_cells(coin, leaf)
        own = is_zero(coin[0] + pk0) * is_zero(coin[1] + pk1)
        if own == 1:
            n0, n1 = cs_climb(0, 0, bits, sib)
            out[0] = n0
            out[1] = n1
            out[2] = coin[2]
            out[3] = 1
        else:
            out[0] = r0
            out[1] = r1
            out[2] = 0
            out[3] = 0
    return out[0], out[1], out[2], out[3]


# The second slot of a transfer: nothing to spend if it is the first again (`same` is 1).
def cs_second(r0, r1, bits, pk0, pk1, same):
    out = StackBuf(4)
    if same == 1:
        out[0] = r0
        out[1] = r1
        out[2] = 0
        out[3] = 1
    else:
        n0, n1, value, had = cs_spend(r0, r1, bits, pk0, pk1)
        out[0] = n0
        out[1] = n1
        out[2] = value
        out[3] = had
    return out[0], out[1], out[2], out[3]


# One more than the number whose bits are at `bits`, which is at most 2^32 - 1.
def cs_next(bits):
    carry = 1
    total = 0
    for k in unroll(0, 33):
        b = bits[GEN ** k]
        total = total + (b + carry) * const(2 ** k)
        carry = b * carry
    return total


# Make a coin of `value` for the key in the next slot, unless the value is zero. Returns the root and the count
# after. The caller has seen that the count is below 2^32; the slot it names is empty, as every slot from the
# count up is.
def cs_append(r0, r1, count, k0, k1, value):
    out = StackBuf(3)
    if value == 0:
        out[0] = r0
        out[1] = r1
        out[2] = count
    else:
        bits, lo, mid, hi = cs_bits(count)
        sib = cs_open(0, 0, bits, r0, r1)
        leaf = StackBuf(2)
        keccak_cells([k0, k1, value], leaf)
        n0, n1 = cs_climb(leaf[0], leaf[1], bits, sib)
        out[0] = n0
        out[1] = n1
        out[2] = cs_next(bits)
    return out[0], out[1], out[2]


# What is left of two coins' values after an amount, each number given as its 32 bits. Returns the rest as a
# cell, and 1 if the values sum to less than 2^32 and to no less than the amount, else 0. Addition here is of
# integers, bit by bit with its carry: the field's own is XOR.
def cs_rest(abits, bbits, mbits):
    carry = 0
    borrow = 0
    rest = 0
    for k in unroll(0, 32):
        a = abits[GEN ** k]
        b = bbits[GEN ** k]
        m = mbits[GEN ** k]
        s = a + b + carry
        carry = a * b + carry * (a + b)
        rest = rest + (s + m + borrow) * const(2 ** k)
        borrow = (1 + s) * m + borrow * (1 + s + m)
    return rest, (1 + carry) * (1 + borrow)


# The two children of a node's parent in order, into kids[0] and kids[1]: the node on the left at bit 0, on the
# right at bit 1. Upstream is handed the pair and checks the node is the one the bit names (`is_child`); here
# the sibling is the posted signature's, and the pair follows from it.
@inline
def cs_kids(node, sibling, kids, bit):
    d = bit * (node + sibling)
    kids[0] = node + d
    kids[1] = sibling + d
    return


# One layer of the hypertree, as upstream's `sp_layer`, its values the posted signature's at `lay`: the
# counter's cell, the chain values, the path. Returns 1 if the counter's cell is a number below 2^32 and the
# codeword's digits sum to the target, else 0: upstream asserts the second and is hinted a counter of four
# bytes.
@inline
def cs_layer(pp, a0, key, signed, lay, bits1, bits2, lvals, out, off: Const, height: Const):
    cbits, counter, mid, hi = cs_bits(lay[1])
    enc = StackBuf(1)
    enc_at = key + const(SP_WOTS_ENC)
    keccak([pp, a0], [enc_at, signed], enc, tail=[counter, 0, 0, 0], len=SP_ENCODING_BYTES)
    leaf, product = cs_wots(pp, a0, key, enc[0], lay * GEN)
    cs_path(leaf, pp, a0, bits1, bits2, lvals, out, lay * GEN ** (1 + SP_V), off, height)
    return cs_zk(mid) * cs_zk(hi) * cs_zk(product + GEN ** SP_TARGET_SUM)


# A mint: the first stream is a zero cell and a key. Returns the root and the count after.
def cs_mint(r0, r1, count, body):
    out = StackBuf(3)
    ok = is_zero(body[1]) * (1 + cs_zk(count + const(2 ** 32)))
    if ok == 1:
        n0, n1, c = cs_append(r0, r1, count, body[GEN], body[GEN ** 2], const(CS_MINT))
        out[0] = n0
        out[1] = n1
        out[2] = c
    else:
        out[0] = r0
        out[1] = r1
        out[2] = count
    return out[0], out[1], out[2]


# A transfer: the first stream is the cell 1, two slots, the owner's key, the recipient's key and an amount;
# the second is the owner's signature. Returns the root and the count after: those before, unless every check
# passes. Each check is computed whatever the others say, on values every message has, and the coins are spent
# on roots that are kept only if all of them pass.
def cs_transfer(r0, r1, count, body, sig, dom_0, dom_1, byte_bits):
    pk0 = body[GEN ** 3]
    pk1 = body[GEN ** 4]
    # The slots and the amount: numbers below 2^32.
    abits, alo, amid, ahi = cs_bits(body[GEN])
    bbits, blo, bmid, bhi = cs_bits(body[GEN ** 2])
    mbits, mlo, mmid, mhi = cs_bits(body[GEN ** 7])
    numbers = cs_zk(amid) * cs_zk(ahi) * cs_zk(bmid) * cs_zk(bhi) * cs_zk(mmid) * cs_zk(mhi)
    kind = is_zero(body[1] + 1)
    # The coins: the owner's, in the first slot and, if it is another, in the second.
    s0, s1, va, had_a = cs_spend(r0, r1, abits, pk0, pk1)
    same = is_zero(body[GEN] + body[GEN ** 2])
    t0, t1, vb, had_b = cs_second(s0, s1, bbits, pk0, pk1, same)
    vabits, va_lo, va_mid, va_hi = cs_bits(va)
    vbbits, vb_lo, vb_mid, vb_hi = cs_bits(vb)
    rest, fair = cs_rest(vabits, vbbits, mbits)
    # Room for two coins, whether or not both are made.
    room = (1 + cs_zk(count + const(2 ** 32 - 1))) * (1 + cs_zk(count + const(2 ** 32)))
    # What is signed: the first stream in this machine. The domain's cells are the ones the statement is hashed
    # over (`app_main.py`), so a transfer signed for another machine, hub or chain is signed for nothing here.
    m = StackBuf(2)
    keccak_cells([dom_0, dom_1, body[1], body[GEN], body[GEN ** 2], pk0, pk1, body[GEN ** 5], body[GEN ** 6], body[GEN ** 7], CS_TAG_SPEND], m)
    signed = cs_verify(pk0, pk1, m[0], m[1], sig, byte_bits)
    ok = kind * numbers * had_a * had_b * fair * room * signed
    out = StackBuf(3)
    if ok == 1:
        u0, u1, c1 = cs_append(t0, t1, count, body[GEN ** 5], body[GEN ** 6], mlo)
        w0, w1, c2 = cs_append(u0, u1, c1, pk0, pk1, rest)
        out[0] = w0
        out[1] = w1
        out[2] = c2
    else:
        out[0] = r0
        out[1] = r1
        out[2] = count
    return out[0], out[1], out[2]


# The digest of a stream of `chunks` chunks at `data` whose length is `word`: `flat` of `crates/coins`. The
# chunks and the length are the prover's word until the digest is one the inbox held.
def cs_digest(data, chunks, word):
    chain = HeapBuf((chunks * GEN) ** CS_STATE)
    for k in unroll(0, CS_STATE):
        chain[GEN ** k] = 0
    for i in mul_range(1, chunks):
        st = chain * i ** CS_STATE
        nxt = st * GEN ** CS_STATE
        blk = data * i ** CS_CHUNK
        hint_witness(blk[0:CS_CHUNK], "cs_block")
        keccak_cells(blk[0:CS_CHUNK], nxt[0:CS_STATE], state=st[0:CS_STATE], final=0)
    last = chain * chunks ** CS_STATE
    digest = StackBuf(2)
    keccak_cells([word, 0], digest, state=last[0:CS_STATE])
    return digest[0], digest[1]


# A stream as posted: its digest, its cells, its chunks (a power of GEN) and its length (a number).
def cs_stream():
    chunks = hint_witness("cs_chunks")
    assert log(chunks) < CS_CHUNKS
    word = hint_witness("cs_length")
    data = HeapBuf(chunks ** CS_CHUNK)
    d0, d1 = cs_digest(data, chunks, word)
    return d0, d1, data, chunks, word


# One message: from the configuration at `cfg` to the one at `nxt`, five cells each.
def cs_message(cfg, nxt, dom_0, dom_1, byte_bits):
    f0, f1, body, chunks1, len1 = cs_stream()
    g0, g1, sig, chunks2, len2 = cs_stream()
    commitment = StackBuf(2)
    keccak([f0, f1], [g0, g1], commitment)
    keccak(cfg[3:5], commitment, nxt[3:5])
    r0 = cfg[1]
    r1 = cfg[GEN]
    count = cfg[GEN ** 2]
    # The kind the lengths say: a stream of either length is one chunk, a signature's is its own number.
    one = cs_zk(chunks1 + GEN)
    short = cs_zk(len1 + const(CS_MINT_BYTES)) * one
    full = cs_zk(len1 + const(CS_BODY_BYTES)) * one * cs_zk(len2 + const(CS_SIG_BYTES)) * cs_zk(chunks2 + GEN ** CS_SIG_CHUNKS)
    out = StackBuf(3)
    if short == 1:
        n0, n1, c = cs_mint(r0, r1, count, body)
        out[0] = n0
        out[1] = n1
        out[2] = c
    elif full == 1:
        n0, n1, c = cs_transfer(r0, r1, count, body, sig, dom_0, dom_1, byte_bits)
        out[0] = n0
        out[1] = n1
        out[2] = c
    else:
        out[0] = r0
        out[1] = r1
        out[2] = count
    nxt[1] = out[0]
    nxt[GEN] = out[1]
    nxt[GEN ** 2] = out[2]
    return


# The hash of the configuration at `cfg`, into the two cells at `out`.
def cs_hash(cfg, out):
    keccak_cells([cfg[1], cfg[GEN], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** 4], CS_TAG_CONFIG], out[0:2])
    return


# The machine consumes the messages the prover gives, from the configuration the prover gives. Into `out`, six
# cells the caller owns: the hash of the configuration before, the hash of the one after, and the inbox's
# accumulator in the one after.
def app_leaf(out, dom_0, dom_1):
    count = hint_witness("cs_messages")
    assert log(count) < CS_MESSAGES
    # byte_bits[g^v] = v, read at a hinted byte's exponent (upstream's `sp_from_bytes`).
    byte_bits = HeapBuf(SP_BYTE_VALUES)
    for v in unroll(0, SP_BYTE_VALUES):
        byte_bits[GEN ** v] = v
    run = HeapBuf(count ** CS_CELLS * GEN ** CS_CELLS)
    hint_witness(run[0:CS_CELLS], "cs_config")
    cs_hash(run, out)
    for i in mul_range(1, count):
        cfg = run * i ** CS_CELLS
        cs_message(cfg, cfg * GEN ** CS_CELLS, dom_0, dom_1, byte_bits)
    last = run * count ** CS_CELLS
    cs_hash(last, out * GEN ** 2)
    out[GEN ** 4] = last[GEN ** 3]
    out[GEN ** 5] = last[GEN ** 4]
    return
