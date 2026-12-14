# The coins app's leaf, compiled under the hub's app wrapper, on the machine standard (`as_*`, crates/aseity).
#
# It proves what `crates/coins` computes: the machine consumes the messages the prover gives, in order. Each is a
# batch's marker, an entry of the open batch, the reveal of a private commitment through the vault, or another
# message through the vault, as its two streams were posted. Everything a poster controls is read from the streams
# and the entries, which the inbox binds, and every outcome is computed: a message that is not a deposit, a transfer
# or a withdrawal, or one that fails any check, moves the ledger's inbox and nothing else, and one that holds wei and
# makes no coin of it pays the wei back to its account. No check a poster can fail is an assertion, since a failed
# assertion is a message no proof can pass, and the machine would stop there for good. A witnessed message is no
# coins machine's: no leaf consumes one.
#
# A transfer or a withdrawal is an entry of kind 1, its payload the cell 1 or 2, two coin ids, the recipient's key or
# L1 account and an amount; its credential's outputs carry one tag and the key whose coins it spends, which only the
# key's secret could disclose. The standard decides whether it takes the entry; the kind computes whether it
# applies, and the prover's one word, `cs_outcome`, is held to both.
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
# The length of a deposit's first stream, of a transfer's payload, and of keyed outputs with one tag.
CS_MINT_BYTES = 64
CS_PAYLOAD_BYTES = 144
CS_KEYED_BYTES = 256
# The kind of entry a transfer travels as, as the entry's kind word's second cell holds it (the number 1).
CS_KIND_SPEND = 1329227995784915872903807060280344576
# The machine's epoch, 2^10 seconds, and an entry's lifetime past the latest batch end, in epochs.
CS_EPOCH_LOG = 10
CS_LIFE = 8
# The last cell of a transfer's digest, of a deposit's id and of the id of a coin a transfer makes: "coins/tx",
# "coins/mi" and "coins/ou".
CS_TAG_SPEND = 8679614554669936483
CS_TAG_MINT = 7596780319264042851
CS_TAG_OUT = 8462034397672599395
# The kind's word: the root of the tree of coins. A message's row holds it, the ledger before the message and the
# ledger once it is taken; the next row starts with the word and the ledger after.
CS_CELLS = 2
CS_ROW = CS_CELLS + 2 * AS_CELLS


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
    assert cell == lo + mid * const(2 ** 32) + AS_Y * hi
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
    assert cell == lo + AS_Y * hi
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
    gone = as_zero(leaf[1]) * (as_zero(leaf[0]) + as_zero(leaf[0] + 1))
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
        own = as_zero(coin[0] + pk0) * as_zero(coin[1] + pk1)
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
    none = as_zero(v0) * as_zero(v1)
    if none == 1:
        out[0] = r0
        out[1] = r1
        out[2] = 1
    else:
        bits = cs_key(i0, i1)
        cur = StackBuf(2)
        hint_witness(cur, "cs_leaf")
        sib = cs_open(cur[0], cur[1], bits, r0, r1)
        free = as_zero(cur[0]) * as_zero(cur[1])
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


# A deposit of the wei `v0, v1`: the first stream is a zero cell, a key and a salt. Returns the root after and 1,
# or the root as it was and 0 if no coin is made.
def cs_deposit(r0, r1, body, v0, v1):
    k0 = body[GEN]
    k1 = body[GEN ** 2]
    id = StackBuf(2)
    keccak_cells([k0, k1, body[GEN ** 3], CS_TAG_MINT], id)
    n0, n1, free = cs_make(r0, r1, id[0], id[1], k0, k1, v0, v1)
    ok = as_zero(body[1]) * free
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


# A transfer or a withdrawal of the key (pk0, pk1)'s coins, its payload at `body`: the cell 1 or 2, two coin ids, the
# recipient's key or L1 account, and an amount. Returns the root after the coins are spent and made, whether every
# check passes, and whether it is a withdrawal; the root is the caller's to keep only if they pass. Each check is
# computed whatever the others say, on values every payload of this length has.
def cs_transfer(r0, r1, body, pk0, pk1, dom_0, dom_1):
    send = as_zero(body[1] + 1)
    draw = as_zero(body[1] + 2)
    # The coins: unspent and the owner's, the first and, if it is another, the second.
    abits = cs_key(body[GEN], body[GEN ** 2])
    s0, s1, a0, a1, had_a = cs_spend(r0, r1, abits, pk0, pk1)
    same = as_zero(body[GEN] + body[GEN ** 3]) * as_zero(body[GEN ** 2] + body[GEN ** 4])
    t0, t1, b0, b1, had_b = cs_second(s0, s1, body[GEN ** 3], body[GEN ** 4], pk0, pk1, same)
    # What the coins hold, and what is left of it after the amount: wei, as uint256 words.
    h0, h1 = as_add(a0, a1, b0, b1)
    e0, e1, borrow = as_sub(h0, h1, body[GEN ** 7], body[GEN ** 8])
    fair = 1 + borrow
    # What its ids hang on: the payload with the key after its coins, in this machine. The domain's cells are the ones
    # the statement is hashed over (`app_main.py`).
    m = StackBuf(2)
    keccak_cells([dom_0, dom_1, body[1], body[GEN], body[GEN ** 2], body[GEN ** 3], body[GEN ** 4], pk0, pk1, body[GEN ** 5], body[GEN ** 6], body[GEN ** 7], body[GEN ** 8], CS_TAG_SPEND], m)
    # The coins it makes: the recipient's, which a withdrawal does not make, then the change.
    p = StackBuf(2)
    keccak_cells([m[0], m[1], 0, CS_TAG_OUT], p)
    c = StackBuf(2)
    keccak_cells([m[0], m[1], 1, CS_TAG_OUT], c)
    u0, u1, free_p = cs_make(t0, t1, p[0], p[1], body[GEN ** 5], body[GEN ** 6], send * body[GEN ** 7], send * body[GEN ** 8])
    w0, w1, free_c = cs_make(u0, u1, c[0], c[1], pk0, pk1, e0, e1)
    good = (send + draw) * had_a * had_b * fair * free_p * free_c
    return w0, w1, good, draw


# An entry of the open batch, from the ledger at `cur` through `mid` (the standard's take) to `nxt`, on the root
# (r0, r1): the root after. The standard reads it; the prover says whether it applies, which the standard holds to
# what it takes and the leaf to the kind. The key is read only from an entry of the transfer's kind and length whose
# outputs carry one tag and a key; a withdrawal's exit is asked for when every check passes, and a full outbox
# refuses it.
def cs_entry(r0, r1, cur, mid, nxt, dom_0, dom_1):
    rec = as_entry_read(cur, CS_LIFE, 0, 0)
    ok = hint_witness("cs_outcome")
    assert ok * ok == ok
    as_entry_take(cur, mid, rec, ok)
    shape = rec[GEN ** 0] * as_zero(rec[GEN ** 13] + CS_KIND_SPEND) * as_zero(rec[GEN ** 8] + const(CS_PAYLOAD_BYTES))
    keyed = as_zero(rec[GEN ** 10] + GEN) * as_zero(rec[GEN ** 14] + const(CS_KEYED_BYTES))
    out = StackBuf(2)
    if shape * keyed == 1:
        body = rec[GEN ** 7]
        outs = rec[GEN ** 9]
        w0, w1, good, draw = cs_transfer(r0, r1, body, outs[GEN ** 14], outs[GEN ** 15], dom_0, dom_1)
        made = as_exit(mid, nxt, draw * good, body[GEN ** 5], body[GEN ** 6], body[GEN ** 7], body[GEN ** 8])
        assert ok == good * (1 + draw + draw * made)
        if ok == 1:
            out[0] = w0
            out[1] = w1
        else:
            out[0] = r0
            out[1] = r1
    else:
        assert ok == 0
        as_keep(mid, nxt)
        out[0] = r0
        out[1] = r1
    return out[0], out[1]


# Wei a message through the vault holds, (v0, v1) from (o0, o1): a deposit's coin if its first stream at `body`, of
# length `short` says so, else paid back. From the ledger at `mid` into the one at `nxt`; returns the root after.
def cs_paid(r0, r1, body, short, mid, nxt, o0, o1, v0, v1):
    out = StackBuf(3)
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
        as_keep(mid, nxt)
    else:
        as_exit(mid, nxt, 1, o0, o1, v0, v1)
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
def cs_message(cfg, nxt, dom_0, dom_1):
    led = cfg * GEN ** CS_CELLS
    mid = led * GEN ** AS_CELLS
    after = nxt * GEN ** CS_CELLS
    r0 = cfg[1]
    r1 = cfg[GEN]
    out = StackBuf(2)
    # What the message is: 0 a message through the vault, 1 a reveal, 2 a batch's marker, 3 an entry.
    what = hint_witness("cs_what")
    assert what * (what + 1) * (what + 2) * (what + 3) == 0
    if what == 2:
        v = as_marker(led, mid, CS_EPOCH_LOG)
        as_keep(mid, after)
        out[0] = r0
        out[1] = r1
    elif what == 3:
        n0, n1 = cs_entry(r0, r1, led, mid, after, dom_0, dom_1)
        out[0] = n0
        out[1] = n1
    else:
        f0, f1, body, chunks1, len1 = cs_stream()
        g0, g1, sig, chunks2, len2 = cs_stream()
        # A deposit's length: one chunk.
        short = cs_zk(len1 + const(CS_MINT_BYTES)) * cs_zk(chunks1 + GEN)
        if what == 1:
            # The reveal of a private commitment posted through the vault, the first stream: a coins machine hides
            # nothing in it, and the commitment is the reveal's digest under the zero blind, checked here. It claims
            # the escrow's entry, whose wei makes the reveal's deposit or goes back to its account.
            c = StackBuf(2)
            hint_witness(c, "cs_open_c")
            k0, k1 = as_commit(f0, f1, 0, 0)
            assert k0 == c[0]
            assert k1 == c[1]
            o0, o1, v0, v1 = as_reveal(led, mid, f0, f1, c[0], c[1])
            paid = 1 + as_zero(v0) * as_zero(v1)
            if paid == 1:
                d0, d1 = cs_paid(r0, r1, body, short, mid, after, o0, o1, v0, v1)
                out[0] = d0
                out[1] = d1
            else:
                out[0] = r0
                out[1] = r1
                as_keep(mid, after)
        else:
            e, o0, o1, v0, v1, paid = as_take(led, mid, f0, f1, g0, g1)
            # No witnessed message is the machine's: a transfer is a posted entry.
            assert cs_zk(e + GEN ** 2) == 0
            special = as_special(f0, f1, e)
            if special == 1:
                # A commitment, or a cancel: the standard's escrow rules on its wei, and the coins are as they were.
                out[0] = r0
                out[1] = r1
                ruled = as_wei(mid, after, f0, f1, g0, g1, e, o0, o1, v0, v1, paid, 0)
            elif paid == 1:
                d0, d1 = cs_paid(r0, r1, body, short, mid, after, o0, o1, v0, v1)
                out[0] = d0
                out[1] = d1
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
    run = HeapBuf(count ** CS_ROW * GEN ** (CS_CELLS + AS_CELLS))
    hint_witness(run[0:CS_CELLS], "cs_config")
    as_keep(led, run * GEN ** CS_CELLS)
    out[1] = run[1]
    out[GEN] = run[GEN]
    for i in mul_range(1, count):
        cfg = run * i ** CS_ROW
        cs_message(cfg, cfg * GEN ** CS_ROW, dom_0, dom_1)
    last = run * count ** CS_ROW
    out[GEN ** 2] = last[1]
    out[GEN ** 3] = last[GEN]
    return last * GEN ** CS_CELLS
