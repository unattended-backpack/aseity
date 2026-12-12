# The coins app's leaf: zkDSL appended to upstream's constants and to the functions of upstream's guest it uses
# (`src/guest.rs`), and compiled under the hub's app wrapper, on the machine standard (`as_*`, crates/aseity).
#
# It proves what `crates/coins` computes: the machine consumes the messages the prover gives, in order, each a
# pair of streams as posted. Everything a poster controls is read from the streams and from the entry, which the
# inbox's hash binds, and every outcome is computed: a message that is not a deposit, a transfer or a withdrawal,
# or one that fails any check, moves the ledger's inbox and nothing else, and one that holds wei and makes no coin
# of it pays the wei back to its account. No check a poster can fail is an assertion, since a failed assertion is
# a message no proof can pass, and the machine would stop there for good.
#
# A witnessed message is the exception: its signature is not posted, the prover gives it, and the leaf asserts it
# verifies. Such a message is consumed only if it may be, by whoever chose to include it.
#
# What IS asserted is what holds of every state the machine can reach: a leaf that is neither zero nor the spent
# marker is the hash of a coin. A coin's value is a uint256 of wei, as the standard's numbers are.
#
# The tree of coins is keyed by coin id, 256 bits: the leaf at an id is zero if the id was never used, the coin's
# hash while it is unspent, the spent marker (the cell 1, then a zero cell) once spent.

# The depth of the tree of coins: an id's bits.
CS_DEPTH = 256
# A stream's chunk in cells, and the cells of a sponge's state.
CS_CHUNK = 17
CS_STATE = 13
# One more than the chunks of the longest stream the inbox takes (32,767 bytes).
CS_CHUNKS = 122
# One more than the messages of a leaf.
CS_MESSAGES = 1025
# The lengths of the streams of a deposit and of a transfer or a withdrawal, and the chunks of a signature.
CS_MINT_BYTES = 64
CS_BODY_BYTES = 176
CS_SIG_BYTES = 7776
CS_SIG_CHUNKS = 29
# The last cell of a transfer's digest, of a deposit's id and of the id of a coin a transfer makes: "coins/tx",
# "coins/mi" and "coins/ou".
CS_TAG_SPEND = 8679614554669936483
CS_TAG_MINT = 7596780319264042851
CS_TAG_OUT = 8462034397672599395
# The kind's word: the root of the tree of coins. A message's row holds it, the ledger before the message and the
# ledger once it is taken; the next row starts with the word and the ledger after.
CS_CELLS = 2
CS_ROW = CS_CELLS + 2 * AS_CELLS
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


# The bits of a cell into the 128 at `bits`, lowest first: every cell has exactly one such run, so this stops no
# proof and leaves the prover no choice.
def cs_half(bits, cell):
    hint_decompose_bits(bits, cell, 128)
    lo = 0
    for k in unroll(0, 64):
        b = bits[GEN ** k]
        bits[GEN ** k] = b * b
        lo = lo + b * const(2 ** k)
    hi = 0
    for k in unroll(64, 128):
        b = bits[GEN ** k]
        bits[GEN ** k] = b * b
        hi = hi + b * const(2 ** (k - 64))
    assert cell == lo + Y_TOWER * hi
    return


# An id's 256 bits, its first cell's then its second's: the way from its leaf to the root.
def cs_key(i0, i1):
    bits = HeapBuf(2 * 128)
    cs_half(bits, i0)
    cs_half(bits * GEN ** 128, i1)
    return bits


# The root a leaf climbs to from the id whose bits are at `bits`, by the siblings at `sib`, the lowest first,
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


# A leaf read: by the siblings the prover gives, the leaf climbs to the root. Every id has a leaf and a path,
# so this stops no proof. Returns the siblings, for a write to climb again.
def cs_open(l0, l1, bits, r0, r1):
    sib = HeapBuf(2 * CS_DEPTH)
    hint_witness(sib[0:2 * CS_DEPTH], "cs_path")
    t0, t1 = cs_climb(l0, l1, bits, sib)
    assert t0 == r0
    assert t1 == r1
    return sib


# Spend the coin with the id whose bits are at `bits`, if it is unspent and the key's. Returns the root after,
# the coin's value (two cells), and 1; or the root as it was, zero, and 0.
#
# The leaf is the prover's until it climbs to the root. A leaf that is zero or the spent marker holds no coin,
# and every other is a coin's, so its coin can be given and must hash to it, and whose it is is compared.
def cs_spend(r0, r1, bits, pk0, pk1):
    leaf = StackBuf(2)
    hint_witness(leaf, "cs_leaf")
    sib = cs_open(leaf[0], leaf[1], bits, r0, r1)
    out = StackBuf(5)
    gone = is_zero(leaf[1]) * (is_zero(leaf[0]) + is_zero(leaf[0] + 1))
    if gone == 1:
        out[0] = r0
        out[1] = r1
        out[2] = 0
        out[3] = 0
        out[4] = 0
    else:
        # The owner's two cells and the value's two: they hash to the leaf, which is marked spent.
        coin = StackBuf(4)
        hint_witness(coin, "cs_coin")
        keccak([coin[0], coin[1]], [coin[2], coin[3]], leaf)
        own = is_zero(coin[0] + pk0) * is_zero(coin[1] + pk1)
        if own == 1:
            n0, n1 = cs_climb(1, 0, bits, sib)
            out[0] = n0
            out[1] = n1
            out[2] = coin[2]
            out[3] = coin[3]
            out[4] = 1
        else:
            out[0] = r0
            out[1] = r1
            out[2] = 0
            out[3] = 0
            out[4] = 0
    return out[0], out[1], out[2], out[3], out[4]


# The second coin of a transfer: nothing to spend if it is the first again (`same` is 1).
def cs_second(r0, r1, i0, i1, pk0, pk1, same):
    out = StackBuf(5)
    if same == 1:
        out[0] = r0
        out[1] = r1
        out[2] = 0
        out[3] = 0
        out[4] = 1
    else:
        bits = cs_key(i0, i1)
        n0, n1, v0, v1, had = cs_spend(r0, r1, bits, pk0, pk1)
        out[0] = n0
        out[1] = n1
        out[2] = v0
        out[3] = v1
        out[4] = had
    return out[0], out[1], out[2], out[3], out[4]


# Make a coin of the value `v0, v1` for the key with the id `i0, i1`, unless the value is zero. Returns the root
# after and 1, or the root as it was and 0 if the id has been used: its leaf is not zero.
def cs_make(r0, r1, i0, i1, k0, k1, v0, v1):
    out = StackBuf(3)
    none = is_zero(v0) * is_zero(v1)
    if none == 1:
        out[0] = r0
        out[1] = r1
        out[2] = 1
    else:
        bits = cs_key(i0, i1)
        cur = StackBuf(2)
        hint_witness(cur, "cs_leaf")
        sib = cs_open(cur[0], cur[1], bits, r0, r1)
        free = is_zero(cur[0]) * is_zero(cur[1])
        if free == 1:
            leaf = StackBuf(2)
            keccak([k0, k1], [v0, v1], leaf)
            n0, n1 = cs_climb(leaf[0], leaf[1], bits, sib)
            out[0] = n0
            out[1] = n1
            out[2] = 1
        else:
            out[0] = r0
            out[1] = r1
            out[2] = 0
    return out[0], out[1], out[2]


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


# A deposit of the wei `v0, v1`: the first stream is a zero cell, a key and a salt. Returns the root after and 1,
# or the root as it was and 0 if no coin is made.
def cs_deposit(r0, r1, body, v0, v1):
    k0 = body[GEN]
    k1 = body[GEN ** 2]
    id = StackBuf(2)
    keccak_cells([k0, k1, body[GEN ** 3], CS_TAG_MINT], id)
    n0, n1, free = cs_make(r0, r1, id[0], id[1], k0, k1, v0, v1)
    ok = is_zero(body[1]) * free
    out = StackBuf(3)
    if ok == 1:
        out[0] = n0
        out[1] = n1
        out[2] = 1
    else:
        out[0] = r0
        out[1] = r1
        out[2] = 0
    return out[0], out[1], out[2]


# A transfer or a withdrawal: the first stream is the cell 1 or 2, two coin ids, the owner's key, the recipient's
# key or L1 account, and an amount; the second is the owner's signature. The ledger goes from `mid` to `nxt`: a
# withdrawal's amount leaves as an exit, and only a withdrawal asks for one. Returns the root after: the one before,
# unless every check passes. Each check is computed whatever the others say, on values every message has, and the
# coins are spent and made on roots that are kept only if all of them pass, the exit with them.
def cs_transfer(r0, r1, body, sig, dom_0, dom_1, byte_bits, witnessed, mid, nxt):
    pk0 = body[GEN ** 5]
    pk1 = body[GEN ** 6]
    send = is_zero(body[1] + 1)
    draw = is_zero(body[1] + 2)
    # The coins: unspent and the owner's, the first and, if it is another, the second.
    abits = cs_key(body[GEN], body[GEN ** 2])
    s0, s1, a0, a1, had_a = cs_spend(r0, r1, abits, pk0, pk1)
    same = is_zero(body[GEN] + body[GEN ** 3]) * is_zero(body[GEN ** 2] + body[GEN ** 4])
    t0, t1, b0, b1, had_b = cs_second(s0, s1, body[GEN ** 3], body[GEN ** 4], pk0, pk1, same)
    # What the coins hold, and what is left of it after the amount: wei, as uint256 words.
    h0, h1 = as_add(a0, a1, b0, b1)
    e0, e1, borrow = as_sub(h0, h1, body[GEN ** 9], body[GEN ** 10])
    fair = 1 + borrow
    # What is signed: the first stream in this machine. The domain's cells are the ones the statement is hashed
    # over (`app_main.py`), so a message signed for another machine, hub or chain is signed for nothing here.
    m = StackBuf(2)
    keccak_cells([dom_0, dom_1, body[1], body[GEN], body[GEN ** 2], body[GEN ** 3], body[GEN ** 4], pk0, pk1, body[GEN ** 7], body[GEN ** 8], body[GEN ** 9], body[GEN ** 10], CS_TAG_SPEND], m)
    signed = cs_verify(pk0, pk1, m[0], m[1], sig, byte_bits)
    # A witnessed message is signed, or no proof includes it.
    assert witnessed * signed == witnessed
    # The coins it makes, named by what was signed: the recipient's, which a withdrawal does not make, then the
    # change.
    p = StackBuf(2)
    keccak_cells([m[0], m[1], 0, CS_TAG_OUT], p)
    c = StackBuf(2)
    keccak_cells([m[0], m[1], 1, CS_TAG_OUT], c)
    u0, u1, free_p = cs_make(t0, t1, p[0], p[1], body[GEN ** 7], body[GEN ** 8], send * body[GEN ** 9], send * body[GEN ** 10])
    w0, w1, free_c = cs_make(u0, u1, c[0], c[1], pk0, pk1, e0, e1)
    good = (send + draw) * had_a * had_b * fair * signed * free_p * free_c
    made = as_exit(mid, nxt, draw * good, body[GEN ** 7], body[GEN ** 8], body[GEN ** 9], body[GEN ** 10])
    ok = good * (1 + draw + draw * made)
    out = StackBuf(2)
    if ok == 1:
        out[0] = w0
        out[1] = w1
    else:
        out[0] = r0
        out[1] = r1
    return out[0], out[1]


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


# One message: from the row at `cfg` to the one at `nxt`.
def cs_message(cfg, nxt, dom_0, dom_1, byte_bits):
    f0, f1, body, chunks1, len1 = cs_stream()
    g0, g1, sig, chunks2, len2 = cs_stream()
    led = cfg * GEN ** CS_CELLS
    mid = led * GEN ** AS_CELLS
    after = nxt * GEN ** CS_CELLS
    r0 = cfg[1]
    r1 = cfg[GEN]
    # The kind the lengths say: a stream of either length is one chunk, a signature's is its own number.
    one = cs_zk(chunks1 + GEN)
    short = cs_zk(len1 + const(CS_MINT_BYTES)) * one
    full = cs_zk(len1 + const(CS_BODY_BYTES)) * one * cs_zk(len2 + const(CS_SIG_BYTES)) * cs_zk(chunks2 + GEN ** CS_SIG_CHUNKS)
    out = StackBuf(3)
    opens = hint_witness("cs_opens")
    assert opens * opens == opens
    if opens == 1:
        # The reveal of a private commitment posted through the vault, the first stream: a coins machine hides
        # nothing in it, and the commitment is the reveal's digest under the zero blind, checked here. It claims the
        # escrow's entry.
        c = StackBuf(2)
        hint_witness(c, "cs_open_c")
        k0, k1 = as_commit(f0, f1, 0, 0)
        assert k0 == c[0]
        assert k1 == c[1]
        o0, o1, v0, v1 = as_reveal(led, mid, f0, f1, c[0], c[1])
        paid = 1 + as_zero(v0) * as_zero(v1)
        # The entry's wei makes the reveal's deposit, or goes back to its account.
        if paid == 1:
            if short == 1:
                d0, d1, made = cs_deposit(r0, r1, body, v0, v1)
                out[0] = d0
                out[1] = d1
                out[2] = made
            else:
                out[0] = r0
                out[1] = r1
                out[2] = 0
            if out[2] == 1:
                as_keep(mid, after)
            else:
                as_exit(mid, after, 1, o0, o1, v0, v1)
        else:
            out[0] = r0
            out[1] = r1
            as_keep(mid, after)
    else:
        e, o0, o1, v0, v1, paid = as_take(led, mid, f0, f1, g0, g1)
        witnessed = cs_zk(e + GEN ** 2)
        # Only a transfer or a withdrawal is witnessed.
        assert witnessed * full == witnessed
        special = as_special(f0, f1, e)
        if special == 1:
            # A commitment, or a cancel: the standard's escrow rules on its wei, and the coins are as they were.
            out[0] = r0
            out[1] = r1
            ruled = as_wei(mid, after, f0, f1, g0, g1, e, o0, o1, v0, v1, paid, 0)
        elif paid == 1:
            # Wei makes a deposit's coin, or goes back to its account.
            if short == 1:
                d0, d1, made = cs_deposit(r0, r1, body, v0, v1)
                out[0] = d0
                out[1] = d1
                out[2] = made
            else:
                out[0] = r0
                out[1] = r1
                out[2] = 0
            if out[2] == 1:
                as_keep(mid, after)
            else:
                as_exit(mid, after, 1, o0, o1, v0, v1)
        elif full == 1:
            n0, n1 = cs_transfer(r0, r1, body, sig, dom_0, dom_1, byte_bits, witnessed, mid, after)
            out[0] = n0
            out[1] = n1
        else:
            out[0] = r0
            out[1] = r1
            as_keep(mid, after)
    nxt[1] = out[0]
    nxt[GEN] = out[1]
    return


# The machine consumes the messages the prover gives, from the root the prover gives and the ledger the wrapper
# reads. Into `out` the root before and after, two cells each; returns the ledger after.
def app_leaf(out, led, dom_0, dom_1):
    count = hint_witness("cs_messages")
    assert log(count) < CS_MESSAGES
    # byte_bits[g^v] = v, read at a hinted byte's exponent (upstream's `sp_from_bytes`).
    byte_bits = HeapBuf(SP_BYTE_VALUES)
    for v in unroll(0, SP_BYTE_VALUES):
        byte_bits[GEN ** v] = v
    run = HeapBuf(count ** CS_ROW * GEN ** (CS_CELLS + AS_CELLS))
    hint_witness(run[0:CS_CELLS], "cs_config")
    as_keep(led, run * GEN ** CS_CELLS)
    out[1] = run[1]
    out[GEN] = run[GEN]
    for i in mul_range(1, count):
        cfg = run * i ** CS_ROW
        cs_message(cfg, cfg * GEN ** CS_ROW, dom_0, dom_1, byte_bits)
    last = run * count ** CS_ROW
    out[GEN ** 2] = last[1]
    out[GEN ** 3] = last[GEN]
    return last * GEN ** CS_CELLS
