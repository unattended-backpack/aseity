# The machine standard in zkDSL (crates/aseity): what every kind's leaf runs under. The hub's wrappers compile it
# ahead of a kind's own code, so a kind calls it and never restates it. Its names begin `as_` and `AS_`.
#
# A ledger is seven heap cells: the inbox's accumulator, the wei the machine holds (`held`, a uint256 word) and the
# root of its outbox, two cells each, then how many exits the outbox holds, as `g^n`. A configuration's hash is
#
#   H(H(app, inbox), H(held, H(outbox, exits)))
#
# with `exits` the uint256 word of the count. A kind threads ledgers through its messages: `as_take` takes a
# message into one ledger from the one before, `as_exit` appends an exit, or copies the ledger when none is made.
#
# Nothing a poster controls is asserted here, so no message stops a machine: a queued message's origin and value
# are what the prover says, which the inbox's accumulator binds once the hub checks it. What IS asserted holds of
# every ledger: the count of exits is `g^n` for an `n` below 2^32, and an exit is appended at index `n` of a tree
# whose leaf there was empty.
#
# Numbers are uint256 words, big-endian as Ethereum writes them: the word's bytes 0..15 are its first cell and
# 16..31 its second, each cell little-endian. So bit `i` of a number is bit `8 * (15 - (i // 8) % 16) + i % 8` of
# the second cell for `i` below 128, and of the first cell above.

# The cells of a ledger.
AS_CELLS = 7
# The outbox's depth, and the most exits it takes: one short of its leaves.
AS_DEPTH = 32
AS_MAX_EXITS = 4294967295
# What stands for a witnessed message's second stream in its commitment: "pcs/witn", then a zero cell.
AS_TAG_WITNESS = 7959102402088625008
# A running word's tag, "pcs/runs", and a segment claim's, "pcs/segm" (`as_running`, `as_segment`).
AS_TAG_RUNS = 8317714695082697584
AS_TAG_SEGMENT = 7883381218127078256
# A private message's commitment's tag, "pcs/priv", and a reveal's, "pcs/rvel" (`as_commit`, `as_take_reveal`).
AS_TAG_PRIV = 8532476795188110192
AS_TAG_REVEALED = 7810779361538433904
# The tower element `y`: a cell is `c0 + y * c1` for its limbs.
AS_Y = 18446744073709551616


# The 128 bits of a cell, lowest first: every cell has exactly one such run, so this stops no proof.
@inline
def as_cell_bits(cell):
    bits = StackBuf(128)
    hint_decompose_bits(bits, cell, 128)
    acc = 0
    for k in unroll(0, 128):
        b = bits[k]
        bits[k] = b * b
        acc = acc + b * const(2 ** k)
    assert cell == acc
    return bits


# `a + b` modulo 2^256, on uint256 words of two cells each.
def as_add(a0, a1, b0, b1):
    al = as_cell_bits(a0)
    ah = as_cell_bits(a1)
    bl = as_cell_bits(b0)
    bh = as_cell_bits(b1)
    carry = 0
    r0 = 0
    r1 = 0
    for i in unroll(0, 256):
        if const(i // 128 == 0):
            x = ah[const(8 * (15 - (i // 8) % 16) + i % 8)]
            y = bh[const(8 * (15 - (i // 8) % 16) + i % 8)]
        else:
            x = al[const(8 * (15 - (i // 8) % 16) + i % 8)]
            y = bl[const(8 * (15 - (i // 8) % 16) + i % 8)]
        xy = x + y
        s = xy + carry
        carry = x * y + carry * xy
        if const(i // 128 == 0):
            r1 = r1 + s * const(2 ** (8 * (15 - (i // 8) % 16) + i % 8))
        else:
            r0 = r0 + s * const(2 ** (8 * (15 - (i // 8) % 16) + i % 8))
    return r0, r1


# `a - b` modulo 2^256, and whether it borrowed (1 if `b` is the greater), on uint256 words of two cells each.
def as_sub(a0, a1, b0, b1):
    al = as_cell_bits(a0)
    ah = as_cell_bits(a1)
    bl = as_cell_bits(b0)
    bh = as_cell_bits(b1)
    borrow = 0
    r0 = 0
    r1 = 0
    for i in unroll(0, 256):
        if const(i // 128 == 0):
            x = ah[const(8 * (15 - (i // 8) % 16) + i % 8)]
            y = bh[const(8 * (15 - (i // 8) % 16) + i % 8)]
        else:
            x = al[const(8 * (15 - (i // 8) % 16) + i % 8)]
            y = bl[const(8 * (15 - (i // 8) % 16) + i % 8)]
        xy = x + y
        s = xy + borrow
        borrow = (1 + x) * y + borrow * (1 + xy)
        if const(i // 128 == 0):
            r1 = r1 + s * const(2 ** (8 * (15 - (i // 8) % 16) + i % 8))
        else:
            r0 = r0 + s * const(2 ** (8 * (15 - (i // 8) % 16) + i % 8))
    return r0, r1, borrow


# 1 if the cell is zero, else 0: by its two limbs, which lie in the 64-bit subfield where a test may branch.
def as_zero(cell):
    limbs = StackBuf(2)
    hint_f128_limbs(limbs, cell)
    assert_in_k(limbs[0], limbs[1])
    assert cell == limbs[0] + AS_Y * limbs[1]
    z = StackBuf(1)
    if limbs[0] == 0:
        if limbs[1] == 0:
            z[0] = 1
        else:
            z[0] = 0
    else:
        z[0] = 0
    return z[0]


# The bits of the count `n = g^e`, lowest first, which puts `e` below 2^32.
def as_count(n):
    bits = StackBuf(32)
    hint_decompose_bits_exponent(bits, n, 32)
    acc = 1
    for k in unroll(0, 32):
        b = bits[k]
        bits[k] = b * b
        acc = acc * (1 + b * (GEN ** (2 ** k) + 1))
    assert acc == n
    return bits


# A message whose private part is too long for one zero-knowledge proof is run in segments. A segment is a leaf that
# names a claim and a zero-knowledge proof of the kind's program that makes it, which the hub's claim lift verifies
# together; the segments of one message are leaves of one machine, and the hub's chain links them as it links any.
# Between two segments the kind's word is a running word,
#
#   H(public | hidden | "pcs/runs")
#
# of the word the machine stood at when it took the message and a commitment to the run's state so far, blinded by
# whoever runs it. No proof but the next segment's opens it, so a machine left at a running word could be moved by no
# one else. A leaf that ends at one says so, and the claim wrapper then states an inbox no run consumes: no settlement
# leaves a machine partway through a message.
def as_running(p0, p1, h0, h1):
    w = StackBuf(2)
    keccak_cells([p0, p1, h0, h1, AS_TAG_RUNS], w)
    return w[0], w[1]


# The claim a segment names, into `out` (two cells): of the machine's domain, the kind's words before and after it,
# the message's first digest `f`, a word `x` the kind carries through the run, and the segment's role, 1 if it takes
# the message plus 2 if it ends it. The leaf acts on the role; the proof holds each word to the form the role says.
def as_segment(dom_0, dom_1, b0, b1, a0, a1, f0, f1, x0, x1, role, out):
    keccak_cells([dom_0, dom_1, b0, b1, a0, a1, f0, f1, x0, x1, role, AS_TAG_SEGMENT], out[0:2])
    return


# The hash of the configuration whose kind's word is `(a0, a1)` and whose ledger is at `led`.
def as_hash(a0, a1, led):
    bits = as_count(led[GEN ** 6])
    count = 0
    for k in unroll(0, 32):
        count = count + bits[k] * const(2 ** (8 * (15 - (k // 8) % 16) + k % 8))
    out = StackBuf(2)
    left = StackBuf(2)
    keccak([a0, a1], led[0:2], left)
    ox = StackBuf(2)
    keccak(led[4:6], [0, count], ox)
    right = StackBuf(2)
    keccak(led[2:4], ox, right)
    keccak(left, right, out)
    return out[0], out[1]


# The ledger at `cur`, copied to `nxt`.
def as_keep(cur, nxt):
    for k in unroll(0, AS_CELLS):
        nxt[GEN ** k] = cur[GEN ** k]
    return


# Take a message whose streams' digests are `(f0, f1)` and `(s0, s1)`, from the ledger at `cur` into the one at
# `mid`. The prover says which entry it is (0 queued, 1 whole, 2 witnessed, as `g^e`), and for a queued one the
# origin and the value; the commitment is built from what it says and folded into the inbox, which binds it.
# A queued message's value goes into the purse. Returns the entry, the origin and the value (zero but for a
# queued message), and whether the message held any wei. The machine computes `(f0, f1)` from the first stream it
# loads: with both digests told, a whole message could stand for a queued one under the same commitment.
def as_take(cur, mid, f0, f1, s0, s1):
    e = hint_witness("as_entry")
    assert log(e) < 3
    got = StackBuf(5)
    c = StackBuf(2)
    if e == 1:
        fr = StackBuf(4)
        hint_witness(fr, "as_from")
        inner = StackBuf(2)
        keccak([f0, f1], [s0, s1], inner)
        ov = StackBuf(2)
        keccak([fr[0], fr[1]], [fr[2], fr[3]], ov)
        keccak(inner, ov, c)
        paid = 1 + as_zero(fr[2]) * as_zero(fr[3])
        got[0] = fr[0]
        got[1] = fr[1]
        got[2] = fr[2]
        got[3] = fr[3]
        got[4] = paid
        if paid == 1:
            n0, n1 = as_add(cur[GEN ** 2], cur[GEN ** 3], fr[2], fr[3])
            mid[GEN ** 2] = n0
            mid[GEN ** 3] = n1
        else:
            mid[GEN ** 2] = cur[GEN ** 2]
            mid[GEN ** 3] = cur[GEN ** 3]
    else:
        if e == GEN:
            # A whole message's second digest is a stream's keccak, never the witnessed tag: told the tag, a prover
            # could take a witnessed message as a whole one, under the same commitment, and skip what it does.
            assert s0 != AS_TAG_WITNESS
            keccak([f0, f1], [s0, s1], c)
        else:
            keccak([f0, f1], [AS_TAG_WITNESS, 0], c)
        got[0] = 0
        got[1] = 0
        got[2] = 0
        got[3] = 0
        got[4] = 0
        mid[GEN ** 2] = cur[GEN ** 2]
        mid[GEN ** 3] = cur[GEN ** 3]
    keccak(cur[0:2], c, mid[0:2])
    mid[GEN ** 4] = cur[GEN ** 4]
    mid[GEN ** 5] = cur[GEN ** 5]
    mid[GEN ** 6] = cur[GEN ** 6]
    return e, got[0], got[1], got[2], got[3], got[4]


# A private message's commitment: `H(payload | blind | "pcs/priv")`, the payload a word the kind's private run
# computes of what it hides, the blind the poster's. Posted through the vault as a queued message's second stream,
# its first empty: a kind that takes it unopened finds no message of its own, and refunds its wei.
def as_commit(p0, p1, b0, b1):
    c = StackBuf(2)
    keccak_cells([p0, p1, b0, b1, AS_TAG_PRIV], c)
    return c[0], c[1]


# `flat` of the 32-byte stream of the word `(c0, c1)`: one chunk of seventeen cells, the word and zeros, then the
# length's two cells.
def as_flat_word(c0, c1):
    d = StackBuf(2)
    keccak_cells([c0, c1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0], d)
    return d[0], d[1]


# Open a private message's commitment `c`: take the queued message that holds it (an empty first stream, `c` its
# second), from the ledger at `cur` into the one at `mid`, its digests computed here, never told. Returns its origin
# and value, and whether it held wei, as `as_take` does; the kind uses them by its own rule.
def as_open(cur, mid, c0, c1):
    empty = StackBuf(2)
    keccak_cells([0, 0], empty)
    s0, s1 = as_flat_word(c0, c1)
    e, o0, o1, v0, v1, paid = as_take(cur, mid, empty[0], empty[1], s0, s1)
    assert e == 1
    return o0, o1, v0, v1, paid


# Take the reveal of `c`, a private run's public stream of digest `(f0, f1)`, from the ledger at `cur` into the one
# at `nxt`: its commitment `H(f, H(c, "pcs/rvel"))` is folded into the inbox. Only a run that opened `c` takes one.
def as_take_reveal(cur, nxt, f0, f1, c0, c1):
    e = hint_witness("as_entry")
    assert e == GEN ** 3
    t = StackBuf(2)
    keccak([c0, c1], [AS_TAG_REVEALED, 0], t)
    c = StackBuf(2)
    keccak([f0, f1], t, c)
    keccak(cur[0:2], c, nxt[0:2])
    for k in unroll(2, AS_CELLS):
        nxt[GEN ** k] = cur[GEN ** k]
    return


# Append the exit `H(to, value)` at the outbox's next index, from the ledger at `cur` into the one at `nxt`, whose
# purse is `(d0, d1)`. The prover gives the leaf's siblings: the empty leaf climbs by them to the root before, which
# binds them, and the exit's leaf to the root after.
def as_append(cur, nxt, t0, t1, v0, v1, d0, d1):
    bits = as_count(cur[GEN ** 6])
    path = StackBuf(2 * AS_DEPTH)
    hint_witness(path, "as_path")
    old = StackBuf(2 * AS_DEPTH + 2)
    new = StackBuf(2 * AS_DEPTH + 2)
    old[0] = 0
    old[1] = 0
    keccak([t0, t1], [v0, v1], new[0:2])
    for k in unroll(0, AS_DEPTH):
        b = bits[k]
        s0 = path[2 * k]
        s1 = path[2 * k + 1]
        n0 = old[2 * k]
        n1 = old[2 * k + 1]
        e0 = b * (n0 + s0)
        e1 = b * (n1 + s1)
        x0 = n0 + e0
        x1 = n1 + e1
        y0 = s0 + e0
        y1 = s1 + e1
        keccak([x0, x1], [y0, y1], old[2 * k + 2:2 * k + 4])
        m0 = new[2 * k]
        m1 = new[2 * k + 1]
        f0 = b * (m0 + s0)
        f1 = b * (m1 + s1)
        p0 = m0 + f0
        p1 = m1 + f1
        q0 = s0 + f0
        q1 = s1 + f1
        keccak([p0, p1], [q0, q1], new[2 * k + 2:2 * k + 4])
    assert old[2 * AS_DEPTH] == cur[GEN ** 4]
    assert old[2 * AS_DEPTH + 1] == cur[GEN ** 5]
    nxt[1] = cur[1]
    nxt[GEN] = cur[GEN]
    nxt[GEN ** 2] = d0
    nxt[GEN ** 3] = d1
    nxt[GEN ** 4] = new[2 * AS_DEPTH]
    nxt[GEN ** 5] = new[2 * AS_DEPTH + 1]
    nxt[GEN ** 6] = cur[GEN ** 6] * GEN
    return


# Ask for an exit of `(v0, v1)` wei to `(t0, t1)`, if `want` (0 or 1, the kind's to compute), from the ledger at
# `cur` into the one at `nxt`. It is made if the purse holds the value and the outbox has room; otherwise the
# ledger is copied. Returns whether it was made.
def as_exit(cur, nxt, want, t0, t1, v0, v1):
    assert want * want == want
    made = StackBuf(1)
    if want == 1:
        d0, d1, borrow = as_sub(cur[GEN ** 2], cur[GEN ** 3], v0, v1)
        full = StackBuf(1)
        if cur[GEN ** 6] == GEN ** AS_MAX_EXITS:
            full[0] = 1
        else:
            full[0] = 0
        ok = (1 + borrow) * (1 + full[0])
        if ok == 1:
            as_append(cur, nxt, t0, t1, v0, v1, d0, d1)
            made[0] = 1
        else:
            as_keep(cur, nxt)
            made[0] = 0
    else:
        as_keep(cur, nxt)
        made[0] = 0
    return made[0]
