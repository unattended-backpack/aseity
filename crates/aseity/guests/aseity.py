# The machine standard in zkDSL (crates/aseity): what every kind's leaf runs under. The hub's wrappers compile it
# ahead of a kind's own code, so a kind calls it and never restates it. Its names begin `as_` and `AS_`.
#
# A ledger is AS_CELLS heap cells: the inbox's accumulator, the wei the machine holds (`held`, a uint256 word) and
# the root of its outbox, two cells each, then how many exits the outbox holds, as `g^n`; then the root of its
# escrow, two cells, and how many entries the escrow has had, as `g^m`. Then the posted part (cells 10 to 21): the
# verdict chain `vacc` and the spent-tag tree's root, two cells each, the tree's slots written as `g^s`, the batch
# cursor's marker entries hash `e_m` and running entries hash `e`, two cells each, its verdict (0 when no batch is
# open) and the marker's timestamp, and the latest batch end's timestamp, a number cell each. A configuration's hash
# is
#
#   H(H(app, inbox), H(H(held, H(escrow, entries)), H(H(outbox, exits), posted)))
#   posted = H(tags | s | e_m | e | verdict | time | end | "pcs/post")             (over cells, 176 bytes)
#
# with `exits` and `entries` the uint256 words of the counts, `s` a number cell, and `inbox` the inbox word
# (`as_inbox`): the accumulator alone while `vacc` is zero, `H(acc | vacc)` once it is not (`Hub.inboxWord`).
#
# The escrow holds the wei of private messages through the vault. A queued message whose first stream is empty is a
# commitment: its wei goes into the escrow under its second stream's digest, and its kind does nothing. A reveal,
# staged later wherever the run stands, claims it: the prover names the entry, the leaf is cleared, and the kind
# uses the wei by its own rule. A queued message whose first stream is the tag "pcs/cncl" is a cancel, its second
# stream the 32-byte number of an entry (the vault posts no other with that tag): an entry its poster made is
# cleared, and its wei paid back with the cancel's. Nothing else touches the escrow, and an entry waits as long as
# its poster lets it. A kind threads ledgers through its messages: `as_take` takes a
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
AS_CELLS = 22
# The posted part's tag, "pcs/post".
AS_TAG_POSTED = 8391173058344477552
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
# A cancel's first stream, "pcs/cncl" (`as_wei`).
AS_TAG_CANCEL = 7810207551067480944
# A stream's chunk in cells, the cells of a sponge's state, and one more than the chunks of the longest stream the
# inbox takes (32,767 bytes): a cancel's second stream is read whole (`as_stream_word`).
AS_CHUNK = 17
AS_STATE = 13
AS_CHUNKS = 122
# The tower element `y`: a cell is `c0 + y * c1` for its limbs.
AS_Y = 18446744073709551616
# A marker's tag, "hub/bat", and a spent-tag leaf's, "pcs/tagl".
AS_TAG_BAT = 32758171628107112
AS_TAG_TAG_LEAF = 7811319230337606512
# The verdicts.
AS_ACCEPTED = 1
AS_REJECTED = 2
# The bits of a tag count: 257 tags at most.
AS_TAG_BITS = 9
# The slots of the spent-tag tree: one short of its leaves, as the outbox's.
AS_MAX_SLOTS = 4294967295
# The tag "hub/tag" as a cell: what a credential's tag is hashed under (`aseity::posted::credential_tag`).
AS_TAG_HUB_TAG = 29099074240279912
# The tag "hub/dkey" as a cell: what a disclosed key is hashed under (`aseity::posted::disclosed_key`).
AS_TAG_HUB_DKEY = 8747515929272939880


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
    ebits = as_count(led[GEN ** 9])
    entries = 0
    for k in unroll(0, 32):
        entries = entries + ebits[k] * const(2 ** (8 * (15 - (k // 8) % 16) + k % 8))
    sbits = as_count(led[GEN ** 14])
    slots = 0
    for k in unroll(0, 32):
        slots = slots + sbits[k] * const(2 ** k)
    i0, i1 = as_inbox(led)
    out = StackBuf(2)
    left = StackBuf(2)
    keccak([a0, a1], [i0, i1], left)
    ox = StackBuf(2)
    keccak(led[4:6], [0, count], ox)
    posted = StackBuf(2)
    keccak_cells([led[GEN ** 12], led[GEN ** 13], slots, led[GEN ** 15], led[GEN ** 16], led[GEN ** 17], led[GEN ** 18], led[GEN ** 19], led[GEN ** 20], led[GEN ** 21], AS_TAG_POSTED], posted)
    oxp = StackBuf(2)
    keccak(ox, posted, oxp)
    ew = StackBuf(2)
    keccak(led[7:9], [0, entries], ew)
    hw = StackBuf(2)
    keccak(led[2:4], ew, hw)
    right = StackBuf(2)
    keccak(hw, oxp, right)
    keccak(left, right, out)
    return out[0], out[1]


# The inbox word of the ledger at `led`: its accumulator while the verdict chain is zero, `H(acc | vacc)` once it is
# not (`Hub.inboxWord`).
def as_inbox(led):
    w = StackBuf(2)
    if as_zero(led[GEN ** 10]) * as_zero(led[GEN ** 11]) == 1:
        w[0] = led[GEN ** 0]
        w[1] = led[GEN ** 1]
    else:
        keccak(led[0:2], led[10:12], w)
    return w[0], w[1]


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
    assert cur[GEN ** 19] == 0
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
    for k in unroll(4, AS_CELLS):
        mid[GEN ** k] = cur[GEN ** k]
    return e, got[0], got[1], got[2], got[3], got[4]


# A private message's commitment: `H(payload | blind | "pcs/priv")`, the payload a word the kind's private run
# computes of what it hides, the blind the poster's. Posted through the vault as a queued message's second stream,
# its first empty: the standard puts its wei in the escrow (`as_wei`), and the reveal claims it (`as_reveal`).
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


# Take the reveal of `c` naming the escrow's entry numbered by the word `(w0, w1)`, a private run's public stream
# of digest `(f0, f1)`, from the ledger at `cur` into the one at `nxt`: its commitment
# `H(f, H(H(c, "pcs/rvel"), w))` is folded into the inbox.
def as_take_reveal(cur, nxt, f0, f1, c0, c1, w0, w1):
    assert cur[GEN ** 19] == 0
    e = hint_witness("as_entry")
    assert e == GEN ** 3
    t = StackBuf(2)
    keccak([c0, c1], [AS_TAG_REVEALED, 0], t)
    u = StackBuf(2)
    keccak(t, [w0, w1], u)
    c = StackBuf(2)
    keccak([f0, f1], u, c)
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
    for k in unroll(7, AS_CELLS):
        nxt[GEN ** k] = cur[GEN ** k]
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


# The escrow's leaf of an entry: the commitment's second digest `(s0, s1)`, its account, its wei.
# `H(H(s, origin), value)`, never zero, so a cleared leaf matches no entry.
def as_escrow_leaf(s0, s1, o0, o1, v0, v1):
    a = StackBuf(2)
    keccak([s0, s1], [o0, o1], a)
    leaf = StackBuf(2)
    keccak(a, [v0, v1], leaf)
    return leaf[0], leaf[1]


# The escrow's roots with the leaf at index `i` (as `g^i`) set to `(o0, o1)` and to `(n0, n1)`: the prover gives the
# leaf's siblings, which the old root binds.
def as_escrow_climb(gi, o0, o1, n0, n1):
    bits = as_count(gi)
    path = StackBuf(2 * AS_DEPTH)
    hint_witness(path, "as_epath")
    old = StackBuf(2 * AS_DEPTH + 2)
    new = StackBuf(2 * AS_DEPTH + 2)
    old[0] = o0
    old[1] = o1
    new[0] = n0
    new[1] = n1
    for k in unroll(0, AS_DEPTH):
        b = bits[k]
        s0 = path[2 * k]
        s1 = path[2 * k + 1]
        a0 = old[2 * k]
        a1 = old[2 * k + 1]
        e0 = b * (a0 + s0)
        e1 = b * (a1 + s1)
        x0 = a0 + e0
        x1 = a1 + e1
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
    return old[2 * AS_DEPTH], old[2 * AS_DEPTH + 1], new[2 * AS_DEPTH], new[2 * AS_DEPTH + 1]


# The ledger at `cur`, copied to `nxt` but for the escrow's root, `(r0, r1)`, and its count, `n`.
def as_escrow_set(cur, nxt, r0, r1, n):
    for k in unroll(0, 7):
        nxt[GEN ** k] = cur[GEN ** k]
    nxt[GEN ** 7] = r0
    nxt[GEN ** 8] = r1
    nxt[GEN ** 9] = n
    for k in unroll(10, AS_CELLS):
        nxt[GEN ** k] = cur[GEN ** k]
    return


# A commitment: put its wei in the escrow at the next index, from the ledger at `cur` into the one at `nxt`. An
# escrow that has had its most entries takes no more, and the wei is paid back.
def as_escrow_put(cur, nxt, s0, s1, o0, o1, v0, v1, paid):
    if cur[GEN ** 9] == GEN ** AS_MAX_EXITS:
        as_exit(cur, nxt, paid, o0, o1, v0, v1)
    else:
        l0, l1 = as_escrow_leaf(s0, s1, o0, o1, v0, v1)
        r0, r1, n0, n1 = as_escrow_climb(cur[GEN ** 9], 0, 0, l0, l1)
        assert r0 == cur[GEN ** 7]
        assert r1 == cur[GEN ** 8]
        as_escrow_set(cur, nxt, n0, n1, cur[GEN ** 9] * GEN)
    return


# The number in the uint256 word `(w0, w1)` as `g^n`, and 1 if it is below 2^32 (else 0, and `g^n` means nothing).
def as_slot(w0, w1):
    hb = as_cell_bits(w1)
    rest = w1
    g = 1
    for i in unroll(0, 32):
        b = hb[const(8 * (15 - i // 8) + i % 8)]
        rest = rest + b * const(2 ** (8 * (15 - i // 8) + i % 8))
        g = g * (1 + b * (GEN ** (2 ** i) + 1))
    ok = as_zero(w0) * as_zero(rest)
    return ok, g


# Claim the escrow's entry at `gi` (its index `i` as `g^i`) under the private commitment `c`, from the ledger at
# `cur` into the one at `nxt`: the prover gives its account and wei, whose leaf must be there; the leaf is cleared.
# Returns the account and the wei, which the purse already holds.
def as_claim(cur, nxt, c0, c1, gi):
    fr = StackBuf(4)
    hint_witness(fr, "as_efrom")
    s0, s1 = as_flat_word(c0, c1)
    l0, l1 = as_escrow_leaf(s0, s1, fr[0], fr[1], fr[2], fr[3])
    r0, r1, n0, n1 = as_escrow_climb(gi, l0, l1, 0, 0)
    assert r0 == cur[GEN ** 7]
    assert r1 == cur[GEN ** 8]
    as_escrow_set(cur, nxt, n0, n1, cur[GEN ** 9])
    return fr[0], fr[1], fr[2], fr[3]


# Take the reveal of `c`, a private run's public stream of digest `(f0, f1)`, and claim the escrow's entry it names,
# which must be under `c`, from the ledger at `cur` into the one at `nxt`. The entry's number is the prover's word
# until the inbox holds the reveal's commitment, which hashes it; no reveal claims an entry it does not name.
# Returns the entry's account and wei, for the kind's rule.
def as_reveal(cur, nxt, f0, f1, c0, c1):
    mid = HeapBuf(AS_CELLS)
    w = StackBuf(2)
    hint_witness(w, "as_eindex")
    ok, gi = as_slot(w[0], w[1])
    assert ok == 1
    as_take_reveal(cur, mid, f0, f1, c0, c1, w[0], w[1])
    o0, o1, v0, v1 = as_claim(mid, nxt, c0, c1, gi)
    return o0, o1, v0, v1


# A cancel of the escrow's entry numbered by the word `(w0, w1)`, from `(o0, o1)`, which holds `(v0, v1)` wei
# itself: from the ledger at `cur` into the one at `nxt`. The prover gives the entry's leaf, which the root binds,
# and, when it is not cleared, what it hashes, which the leaf binds: no prover can say a cancel misses. An entry of
# that account is cleared and its wei paid back with the cancel's; any other cancel pays back the cancel's wei.
def as_cancel(cur, nxt, w0, w1, o0, o1, v0, v1, paid):
    mid = HeapBuf(AS_CELLS)
    root = StackBuf(2)
    amount = StackBuf(2)
    want = StackBuf(1)
    ok, g = as_slot(w0, w1)
    if ok == 1:
        lf = StackBuf(2)
        hint_witness(lf, "as_eleaf")
        r0, r1, n0, n1 = as_escrow_climb(g, lf[0], lf[1], 0, 0)
        assert r0 == cur[GEN ** 7]
        assert r1 == cur[GEN ** 8]
        empty = as_zero(lf[0]) * as_zero(lf[1])
        if empty == 1:
            root[0] = cur[GEN ** 7]
            root[1] = cur[GEN ** 8]
            amount[0] = v0
            amount[1] = v1
            want[0] = paid
        else:
            pre = StackBuf(6)
            hint_witness(pre, "as_epre")
            k0, k1 = as_escrow_leaf(pre[0], pre[1], pre[2], pre[3], pre[4], pre[5])
            assert k0 == lf[0]
            assert k1 == lf[1]
            mine = as_zero(pre[2] + o0) * as_zero(pre[3] + o1)
            if mine == 1:
                t0, t1 = as_add(pre[4], pre[5], v0, v1)
                root[0] = n0
                root[1] = n1
                amount[0] = t0
                amount[1] = t1
                want[0] = 1
            else:
                root[0] = cur[GEN ** 7]
                root[1] = cur[GEN ** 8]
                amount[0] = v0
                amount[1] = v1
                want[0] = paid
    else:
        root[0] = cur[GEN ** 7]
        root[1] = cur[GEN ** 8]
        amount[0] = v0
        amount[1] = v1
        want[0] = paid
    as_escrow_set(cur, mid, root[0], root[1], cur[GEN ** 9])
    as_exit(mid, nxt, want[0], o0, o1, amount[0], amount[1])
    return


# 1 if the message the kind took (`as_take` gave `e`) is a commitment or a cancel, whose wei the standard alone
# rules on (`as_wei`), else 0.
def as_special(f0, f1, e):
    special = StackBuf(1)
    empty = StackBuf(2)
    keccak_cells([0, 0], empty)
    tag = StackBuf(2)
    keccak_cells([AS_TAG_CANCEL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0], tag)
    either = 1 + (1 + as_zero(f0 + empty[0]) * as_zero(f1 + empty[1])) * (1 + as_zero(f0 + tag[0]) * as_zero(f1 + tag[1]))
    if e == 1:
        special[0] = either
    else:
        special[0] = 0
    return special[0]


# A stream of digest `(s0, s1)` read whole: the prover gives its chunks (a power of GEN), its length and its bytes,
# and their digest must be the one the inbox holds, which ends in the length. Returns 1 and the stream's word if it
# is 32 bytes long, else 0 (and the word means nothing): no prover makes a stream of another length read as a word,
# or a word as another length.
def as_stream_word(s0, s1):
    out = StackBuf(3)
    chunks = hint_witness("as_chunks")
    assert log(chunks) < AS_CHUNKS
    word = hint_witness("as_length")
    data = HeapBuf((chunks * GEN) ** AS_CHUNK)
    chain = HeapBuf((chunks * GEN) ** AS_STATE)
    for k in unroll(0, AS_STATE):
        chain[GEN ** k] = 0
    for i in mul_range(1, chunks):
        st = chain * i ** AS_STATE
        nx = st * GEN ** AS_STATE
        blk = data * i ** AS_CHUNK
        hint_witness(blk[0:AS_CHUNK], "as_block")
        keccak_cells(blk[0:AS_CHUNK], nx[0:AS_STATE], state=st[0:AS_STATE], final=0)
    last = chain * chunks ** AS_STATE
    d = StackBuf(2)
    keccak_cells([word, 0], d, state=last[0:AS_STATE])
    assert d[0] == s0
    assert d[1] == s1
    out[0] = as_zero(word + 32)
    out[1] = data[1]
    out[2] = data[GEN]
    return out[0], out[1], out[2]


# The wei of a message the kind took (`as_take` gave `e`, the account, the wei and `paid`), from the ledger at `mid`
# into the one at `nxt`. A queued commitment goes into the escrow, and a queued cancel cancels if its second stream
# is a 32-byte number; a cancel of any other second stream pays back its wei. For any other message the kind's rule
# holds, an exit of the wei back to its account if `want`. Returns 1 for a commitment or a cancel, which the kind
# does nothing with, else 0. The first digest is the kind's own, of the stream it loaded, so the inbox binds which a
# message is.
def as_wei(mid, nxt, f0, f1, s0, s1, e, o0, o1, v0, v1, paid, want):
    special = StackBuf(1)
    empty = StackBuf(2)
    keccak_cells([0, 0], empty)
    tag = StackBuf(2)
    keccak_cells([AS_TAG_CANCEL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0], tag)
    is_commit = as_zero(f0 + empty[0]) * as_zero(f1 + empty[1])
    is_cancel = as_zero(f0 + tag[0]) * as_zero(f1 + tag[1])
    if e == 1:
        if is_commit == 1:
            as_escrow_put(mid, nxt, s0, s1, o0, o1, v0, v1, paid)
            special[0] = 1
        else:
            if is_cancel == 1:
                is_word, w0, w1 = as_stream_word(s0, s1)
                if is_word == 1:
                    as_cancel(mid, nxt, w0, w1, o0, o1, v0, v1, paid)
                else:
                    as_exit(mid, nxt, paid, o0, o1, v0, v1)
                special[0] = 1
            else:
                as_exit(mid, nxt, want, o0, o1, v0, v1)
                special[0] = 0
    else:
        as_exit(mid, nxt, want, o0, o1, v0, v1)
        special[0] = 0
    return special[0]


# ---- Posted batches (docs/posted-standard.md): markers, entries, the spent-tag tree, expiry ----
#
# A batch reaches a machine as one queued marker, `H(batchId | e_m | timestamp | "hub/bat")`, and its entries, which
# the marker binds through their running hash `e_m`. Taking the marker folds it into the accumulator and
# `(batchId, verdict)` into the verdict chain; the verdict is the prover's, and the hub holds it to its own record
# through the inbox word. A REJECTED batch is consumed whole by its marker. An ACCEPTED one opens the cursor (cells
# 15 to 20): each entry after is read whole, hashed into the running `e`, and applied or refused; when `e` reaches
# `e_m` the cursor closes, and the batch's epoch becomes the latest batch end's (cell 21). No other message is taken
# while the cursor is open, and a leaf that ends with it open states an inbox no settlement takes.
#
# A machine's epoch is `2^k` seconds, `k` fixed in its program: a batch's epoch is its marker's timestamp shifted
# right by `k`, and "now" for each of its entries. An entry applies only if its outputs read (`n` tags and nothing
# or one key after them), it has not expired (`now <= expiry`), on a machine without anchors its expiry is at most
# the latest batch end's epoch plus the lifetime `E` (on one with anchors the kind holds the expiry to its
# anchor's), every tag is unspent and none repeats, and the kind takes it. Its tags then go into the spent list.
# Every outcome is proven: a tag is shown spent by the leaf that holds it, or fresh by the leaf it goes after.

# A number cell below 2^64, from its bits, asserted: it is the cell.
@inline
def as_bits64(cell):
    bits = StackBuf(64)
    hint_decompose_bits(bits, cell, 64)
    acc = 0
    for k in unroll(0, 64):
        b = bits[k]
        bits[k] = b * b
        acc = acc + b * const(2 ** k)
    assert cell == acc
    return bits


# 1 if the number cell `a` is below `b`, both below 2^64, else 0.
def as_lt64(a, b):
    ab = as_bits64(a)
    bb = as_bits64(b)
    lt = 0
    eq = 1
    for k in unroll(0, 64):
        x = ab[63 - k]
        y = bb[63 - k]
        lt = lt + eq * y * (1 + x)
        eq = eq * (1 + x + y)
    return lt


# `a + c` for a number cell `a` below 2^64 and a constant `c`, asserted below 2^64.
def as_add64(a, c: Const):
    ab = as_bits64(a)
    carry = 0
    out = 0
    for k in unroll(0, 64):
        x = ab[k]
        y = const((c // 2 ** k) % 2)
        out = out + (x + y + carry) * const(2 ** k)
        carry = x * y + carry * (x + y)
    assert carry == 0
    return out


# The number in the uint256 word `(w0, w1)`: 1 if it is below 2^width, width at most 32 (else 0, and the rest means
# nothing), the number as a cell, and `g` to it.
def as_word_small(w0, w1, width: Const):
    hb = as_cell_bits(w1)
    rest = w1
    value = 0
    g = 1
    for i in unroll(0, width):
        b = hb[const(8 * (15 - i // 8) + i % 8)]
        rest = rest + b * const(2 ** (8 * (15 - i // 8) + i % 8))
        value = value + b * const(2 ** i)
        g = g * (1 + b * (GEN ** (2 ** i) + 1))
    ok = as_zero(w0) * as_zero(rest)
    return ok, value, g


# The number in the uint256 word `(w0, w1)`: 1 if it is below 2^64 (else 0, and the rest means nothing), and the
# number as a cell.
def as_word_u64(w0, w1):
    hb = as_cell_bits(w1)
    rest = w1
    value = 0
    for i in unroll(0, 64):
        b = hb[const(8 * (15 - i // 8) + i % 8)]
        rest = rest + b * const(2 ** (8 * (15 - i // 8) + i % 8))
        value = value + b * const(2 ** i)
    ok = as_zero(w0) * as_zero(rest)
    return ok, value


# A spent-tag leaf, `H(value | next | "pcs/tagl")` over cells.
def as_tag_leaf(v0, v1, n0, n1):
    out = StackBuf(2)
    keccak_cells([v0, v1, n0, n1, AS_TAG_TAG_LEAF], out)
    return out[0], out[1]


# The spent-tag tree's roots with the leaf at slot `i` (as `g^i`) set to `(o0, o1)` and to `(n0, n1)`: the prover
# gives the slot's siblings, which the old root binds.
def as_tag_climb(gi, o0, o1, n0, n1):
    bits = as_count(gi)
    path = StackBuf(2 * AS_DEPTH)
    hint_witness(path, "as_tpath")
    old = StackBuf(2 * AS_DEPTH + 2)
    new = StackBuf(2 * AS_DEPTH + 2)
    old[0] = o0
    old[1] = o1
    new[0] = n0
    new[1] = n1
    for k in unroll(0, AS_DEPTH):
        b = bits[k]
        s0 = path[2 * k]
        s1 = path[2 * k + 1]
        a0 = old[2 * k]
        a1 = old[2 * k + 1]
        e0 = b * (a0 + s0)
        e1 = b * (a1 + s1)
        keccak([a0 + e0, a1 + e1], [s0 + e0, s1 + e1], old[2 * k + 2:2 * k + 4])
        m0 = new[2 * k]
        m1 = new[2 * k + 1]
        f0 = b * (m0 + s0)
        f1 = b * (m1 + s1)
        keccak([m0 + f0, m1 + f1], [s0 + f0, s1 + f1], new[2 * k + 2:2 * k + 4])
    return old[2 * AS_DEPTH], old[2 * AS_DEPTH + 1], new[2 * AS_DEPTH], new[2 * AS_DEPTH + 1]


# Whether the 256-bit number of word `a` is below word `b`'s, a word ordered by its first cell's 128 bits, then its
# second's, each from the most significant (the list's order, `aseity::tag_order`).
def as_tag_lt(a0, a1, b0, b1):
    x0 = as_cell_bits(a0)
    x1 = as_cell_bits(a1)
    y0 = as_cell_bits(b0)
    y1 = as_cell_bits(b1)
    lt = 0
    eq = 1
    for k in unroll(0, 128):
        x = x0[127 - k]
        y = y0[127 - k]
        lt = lt + eq * y * (1 + x)
        eq = eq * (1 + x + y)
    for k in unroll(0, 128):
        x = x1[127 - k]
        y = y1[127 - k]
        lt = lt + eq * y * (1 + x)
        eq = eq * (1 + x + y)
    return lt


# The tag `(t0, t1)` is in the spent list of root `(r0, r1)`: a leaf holds it, at a hinted slot, beside a hinted
# next.
def as_tag_spent(r0, r1, t0, t1):
    nx = StackBuf(2)
    hint_witness(nx, "as_tnext")
    gl = hint_witness("as_tslot")
    l0, l1 = as_tag_leaf(t0, t1, nx[0], nx[1])
    o0, o1, z0, z1 = as_tag_climb(gl, l0, l1, l0, l1)
    assert o0 == r0
    assert o1 == r1
    return


# Write the tag `(t0, t1)`, not in the list of root `(r0, r1)`, at slot `gs` (as `g^s`): the root after. The low
# leaf is hinted with its slot; it is in the tree, its value is below the tag and its next above it (or zero, the
# list's end), so the tag is not in the list. The low leaf then points at the tag, and the tag's leaf takes the low
# leaf's old next.
def as_tag_insert(r0, r1, gs, t0, t1):
    low = StackBuf(4)
    hint_witness(low, "as_tlow")
    gl = hint_witness("as_tlow_slot")
    lh0, lh1 = as_tag_leaf(low[0], low[1], low[2], low[3])
    uh0, uh1 = as_tag_leaf(low[0], low[1], t0, t1)
    a0, a1, m0, m1 = as_tag_climb(gl, lh0, lh1, uh0, uh1)
    assert a0 == r0
    assert a1 == r1
    assert as_tag_lt(low[0], low[1], t0, t1) == 1
    assert as_tag_lt(t0, t1, low[2], low[3]) + as_zero(low[2]) * as_zero(low[3]) == 1
    nh0, nh1 = as_tag_leaf(t0, t1, low[2], low[3])
    z0, z1, d0, d1 = as_tag_climb(gs, 0, 0, nh0, nh1)
    assert z0 == m0
    assert z1 == m1
    return d0, d1


# The domain of the machine at the place `pl` (six cells: the chain's word, the hub's, the machine's), as the hub
# derives it: `H(H(chain, hub), machine)`.
def as_place_domain(pl):
    ch = StackBuf(2)
    keccak([pl[GEN ** 0], pl[GEN ** 1]], [pl[GEN ** 2], pl[GEN ** 3]], ch)
    d = StackBuf(2)
    keccak(ch, [pl[GEN ** 4], pl[GEN ** 5]], d)
    return d[0], d[1]


# The tag of the secret `(s0, s1)` and `x`, `(x0, x1)`, on the machine at the place `pl`:
# `H("hub/tag" | chain | hub | machine | secret | x)`.
def as_cred_tag(pl, s0, s1, x0, x1):
    t = StackBuf(2)
    keccak_cells([AS_TAG_HUB_TAG, pl[GEN ** 0], pl[GEN ** 1], pl[GEN ** 2], pl[GEN ** 3], pl[GEN ** 4], pl[GEN ** 5], s0, s1, x0, x1], t)
    return t[0], t[1]


# The key the secret `(s0, s1)` discloses on the machine at the place `pl`: `H("hub/dkey" | chain | hub | machine |
# secret)`.
def as_cred_key(pl, s0, s1):
    k = StackBuf(2)
    keccak_cells([AS_TAG_HUB_DKEY, pl[GEN ** 0], pl[GEN ** 1], pl[GEN ** 2], pl[GEN ** 3], pl[GEN ** 4], pl[GEN ** 5], s0, s1], k)
    return k[0], k[1]


# The tag `(t0, t1)` is not in the list of root `(r0, r1)`: the low leaf is hinted with its slot and path; it is in
# the tree, its value is below the tag and its next above it (or zero, the list's end).
def as_tag_fresh(r0, r1, t0, t1):
    low = StackBuf(4)
    hint_witness(low, "as_tlow")
    gl = hint_witness("as_tlow_slot")
    lh0, lh1 = as_tag_leaf(low[0], low[1], low[2], low[3])
    a0, a1, m0, m1 = as_tag_climb(gl, lh0, lh1, lh0, lh1)
    assert a0 == r0
    assert a1 == r1
    assert as_tag_lt(low[0], low[1], t0, t1) == 1
    assert as_tag_lt(t0, t1, low[2], low[3]) + as_zero(low[2]) * as_zero(low[3]) == 1
    return


# The ledger at `cur` with the spent list's root `(r0, r1)` and its slots `gs` (as `g^s`), into `nxt`.
def as_tags_set(cur, nxt, r0, r1, gs):
    for k in unroll(0, 12):
        nxt[GEN ** k] = cur[GEN ** k]
    nxt[GEN ** 12] = r0
    nxt[GEN ** 13] = r1
    nxt[GEN ** 14] = gs
    for k in unroll(15, AS_CELLS):
        nxt[GEN ** k] = cur[GEN ** k]
    return


# A stream read whole: the prover gives its chunks, its
# length and its bytes, and they hash to the digest returned, as the inbox hashes a stream (`as_stream_word`). The
# bytes, in cells, the chunks as `g^c`, and the length.
def as_stream():
    chunks = hint_witness("as_chunks")
    assert log(chunks) < AS_CHUNKS
    word = hint_witness("as_length")
    data = HeapBuf((chunks * GEN) ** AS_CHUNK)
    chain = HeapBuf((chunks * GEN) ** AS_STATE)
    for k in unroll(0, AS_STATE):
        chain[GEN ** k] = 0
    for i in mul_range(1, chunks):
        st = chain * i ** AS_STATE
        nx = st * GEN ** AS_STATE
        blk = data * i ** AS_CHUNK
        hint_witness(blk[0:AS_CHUNK], "as_block")
        keccak_cells(blk[0:AS_CHUNK], nx[0:AS_STATE], state=st[0:AS_STATE], final=0)
    last = chain * chunks ** AS_STATE
    d = StackBuf(2)
    keccak_cells([word, 0], d, state=last[0:AS_STATE])
    return data, word, d[0], d[1]


# Take a batch's marker from the ledger at `cur` into the one at `nxt`, the machine's epoch `2^k` seconds. The
# prover gives the batch id, `e_m`, the timestamp's word and the verdict; the marker built from them is folded into
# the accumulator, and the verdict into the chain. Returns the verdict.
def as_marker(cur, nxt, k: Const):
    assert cur[GEN ** 19] == 0
    m = StackBuf(7)
    hint_witness(m, "as_marker")
    v = m[6]
    assert (v + AS_ACCEPTED) * (v + AS_REJECTED) == 0
    mk = StackBuf(2)
    keccak_cells([m[0], m[1], m[2], m[3], m[4], m[5], AS_TAG_BAT], mk)
    keccak(cur[0:2], mk, nxt[0:2])
    keccak_cells([cur[GEN ** 10], cur[GEN ** 11], m[0], m[1], 0, v * const(2 ** 120)], nxt[10:12])
    # The timestamp: a number below 2^64 (the hub's `block.timestamp`), shifted right by k.
    ok, t = as_word_u64(m[4], m[5])
    assert ok == 1
    tb = as_bits64(t)
    epoch = 0
    for j in unroll(k, 64):
        epoch = epoch + tb[j] * const(2 ** (j - k))
    for c in unroll(2, 10):
        nxt[GEN ** c] = cur[GEN ** c]
    for c in unroll(12, 15):
        nxt[GEN ** c] = cur[GEN ** c]
    if v == AS_ACCEPTED:
        nxt[GEN ** 15] = m[2]
        nxt[GEN ** 16] = m[3]
        nxt[GEN ** 17] = 0
        nxt[GEN ** 18] = 0
        nxt[GEN ** 19] = AS_ACCEPTED
        nxt[GEN ** 20] = epoch
        nxt[GEN ** 21] = cur[GEN ** 21]
    else:
        for c in unroll(15, 21):
            nxt[GEN ** c] = 0
        nxt[GEN ** 21] = epoch
    return v


# Read the open batch's next entry against the ledger at `cur`, for a machine whose lifetime is `E` epochs, with
# anchors if `anchored` (its kind then holds the expiry to the anchor's). A `repeatable` machine keeps no spent tags:
# its entries' tags are read for their shape and never looked up, and a replay is taken until it expires. The prover gives the entry's machine, kind
# and program, then its outputs and its payload as streams, and for each tag whether it is spent. Returns a record:
#
#   0 whether the standard takes it          1, 2 the running `e` after it        3 whether it ends the batch
#   4, 5 the spent list's root were it taken 6 its slots then (`g^s`)            7 the payload's cells
#   8 the payload's length                   9 the outputs' cells                10 `g^n`, n its tags (if it reads)
#   11 its expiry                            12 whether it reads                  13 its kind
#   14 the outputs' length (a number)
#
# Nothing is written: `as_entry_take` moves the ledger once the kind has decided.
def as_entry_read(cur, life: Const, anchored: Const, repeatable: Const):
    rec = HeapBuf(GEN ** 15)
    state = HeapBuf(GEN ** (4 * 258))
    assert cur[GEN ** 19] == AS_ACCEPTED
    head = StackBuf(6)
    hint_witness(head, "as_ehead")
    out_data, out_len, o0, o1 = as_stream()
    pay_data, pay_len, p0, p1 = as_stream()
    eh = StackBuf(2)
    keccak_cells([head[0], head[1], head[2], head[3], head[4], head[5], o0, o1, p0, p1], eh)
    keccak(cur[17:19], eh, rec[1:3])
    rec[GEN ** 3] = as_zero(rec[GEN ** 1] + cur[GEN ** 15]) * as_zero(rec[GEN ** 2] + cur[GEN ** 16])
    rec[GEN ** 7] = pay_data
    rec[GEN ** 8] = pay_len
    rec[GEN ** 9] = out_data
    rec[GEN ** 13] = head[3]
    rec[GEN ** 14] = out_len
    # It reads: n below 2^9, and the outputs 192 + 32 n bytes, or 32 more for a key.
    nok, n, gn = as_word_small(out_data[GEN ** 10], out_data[GEN ** 11], AS_TAG_BITS)
    plain = as_add64(n * 32, 192)
    keyed = as_add64(n * 32, 224)
    reads = nok * (as_zero(out_len + plain) + as_zero(out_len + keyed))
    rec[GEN ** 12] = reads
    # Its expiry, and now: the batch's epoch.
    eok, expiry = as_word_u64(out_data[GEN ** 8], out_data[GEN ** 9])
    rec[GEN ** 11] = expiry
    now = cur[GEN ** 20]
    timely = StackBuf(1)
    if eok == 1:
        late = as_lt64(expiry, now)
        if const(anchored == 1):
            timely[0] = 1 + late
        else:
            beyond = as_lt64(as_add64(cur[GEN ** 21], life), expiry)
            timely[0] = (1 + late) * (1 + beyond)
    else:
        timely[0] = 0
    # Its tags, one by one against the list as the ones before it would leave it.
    state[GEN ** 0] = cur[GEN ** 12]
    state[GEN ** 1] = cur[GEN ** 13]
    state[GEN ** 2] = cur[GEN ** 14]
    state[GEN ** 3] = reads
    if const(repeatable == 1):
        rec[GEN ** 10] = gn * reads + (1 + reads)
        rec[GEN ** 4] = cur[GEN ** 12]
        rec[GEN ** 5] = cur[GEN ** 13]
        rec[GEN ** 6] = cur[GEN ** 14]
        rec[GEN ** 0] = reads * timely[0]
    else:
        if reads == 1:
            rec[GEN ** 10] = gn
            for xi in mul_range(1, gn):
                at = state * xi ** 4
                nx = at * GEN ** 4
                t0 = out_data[xi ** 2 * GEN ** 12]
                t1 = out_data[xi ** 2 * GEN ** 13]
                gs = at[GEN ** 2]
                if at[GEN ** 3] == 1:
                    if gs == GEN ** AS_MAX_SLOTS:
                        nx[GEN ** 0] = at[GEN ** 0]
                        nx[GEN ** 1] = at[GEN ** 1]
                        nx[GEN ** 2] = gs
                        nx[GEN ** 3] = 0
                    else:
                        spent = hint_witness("as_tspent")
                        assert spent * spent == spent
                        if spent == 1:
                            as_tag_spent(at[GEN ** 0], at[GEN ** 1], t0, t1)
                            nx[GEN ** 0] = at[GEN ** 0]
                            nx[GEN ** 1] = at[GEN ** 1]
                            nx[GEN ** 2] = gs
                            nx[GEN ** 3] = 0
                        else:
                            d0, d1 = as_tag_insert(at[GEN ** 0], at[GEN ** 1], gs, t0, t1)
                            nx[GEN ** 0] = d0
                            nx[GEN ** 1] = d1
                            nx[GEN ** 2] = gs * GEN
                            nx[GEN ** 3] = 1
                else:
                    nx[GEN ** 0] = at[GEN ** 0]
                    nx[GEN ** 1] = at[GEN ** 1]
                    nx[GEN ** 2] = gs
                    nx[GEN ** 3] = 0
            last = state * gn ** 4
            rec[GEN ** 4] = last[GEN ** 0]
            rec[GEN ** 5] = last[GEN ** 1]
            rec[GEN ** 6] = last[GEN ** 2]
            rec[GEN ** 0] = last[GEN ** 3] * timely[0]
        else:
            rec[GEN ** 10] = 1
            rec[GEN ** 4] = cur[GEN ** 12]
            rec[GEN ** 5] = cur[GEN ** 13]
            rec[GEN ** 6] = cur[GEN ** 14]
            rec[GEN ** 0] = 0
    return rec


# Take the entry `as_entry_read` read into `rec`, from the ledger at `cur` into the one at `mid`: applied if
# `applied` (which the standard must take), its tags then spent; refused otherwise, nothing moving but the cursor.
def as_entry_take(cur, mid, rec, applied):
    assert applied * applied == applied
    assert applied * (1 + rec[GEN ** 0]) == 0
    for c in unroll(0, 12):
        mid[GEN ** c] = cur[GEN ** c]
    if applied == 1:
        mid[GEN ** 12] = rec[GEN ** 4]
        mid[GEN ** 13] = rec[GEN ** 5]
        mid[GEN ** 14] = rec[GEN ** 6]
    else:
        mid[GEN ** 12] = cur[GEN ** 12]
        mid[GEN ** 13] = cur[GEN ** 13]
        mid[GEN ** 14] = cur[GEN ** 14]
    if rec[GEN ** 3] == 1:
        for c in unroll(15, 21):
            mid[GEN ** c] = 0
        mid[GEN ** 21] = cur[GEN ** 20]
    else:
        mid[GEN ** 15] = cur[GEN ** 15]
        mid[GEN ** 16] = cur[GEN ** 16]
        mid[GEN ** 17] = rec[GEN ** 1]
        mid[GEN ** 18] = rec[GEN ** 2]
        mid[GEN ** 19] = cur[GEN ** 19]
        mid[GEN ** 20] = cur[GEN ** 20]
        mid[GEN ** 21] = cur[GEN ** 21]
    return
