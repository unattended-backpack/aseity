# A batch node's byte binding (docs/posted-batches.md, "Guest"; docs/spikes/S2-byte-binding.md): the bytes the hub
# fingerprinted are the bytes of the proof this node verified. `verify_sub`, told a record `bind` (a pcs deviation in
# upstream's guest), leaves there where its front ends and, for each opening, where its paths' runs are, their shape
# and its cap. This pass reads that back and holds a hinted copy of the proof's back to it, token by token, in the
# native encoding (crates/hub/src/binding.rs is the same rule run natively):
#
#   - the back is read from the end: an opening's rows at its distinct positions, ascending, then level by level each
#     sibling no path gives, left to right; the first opening's tokens are the last bytes;
#   - a row is its leaf's words past the zeros the commitment leaves out, a sibling 32 bytes;
#   - the front is the stream's values in order, a scalar its three limbs (24 bytes) and a Merkle root its two halves'
#     low limbs (32 bytes): the roots are the commitment's, at a fixed place, and each later level's, where the walk
#     read it (`REC_ROOT`);
#   - a path's sibling at level l is given when l is below the level it parts from the path before it, unless the
#     next path to part at l or above parts exactly at l; it is placed when that next path is walked (a pending
#     table, a cell a level);
#   - above the paths, in the cap, a node's digest is given when its sibling is reached and it is not: the cap's
#     flags, which this pass pins to exactly the reached nodes (upstream leaves an unreached flag free).
#
# Every lane of the back is written by exactly one token at a place that follows from the walk, and every token's
# lanes are held to what the walk verified (a row hashed to its leaf digest, a sibling equal to the one hashed), so
# the hinted back is the proof's. Then the front's cells and the back's lanes, packed two a cell, are chained in
# blocks of 4,096 bytes into the upload's fingerprint U (docs/posted-standard.md, "Upload"). Every value here is a lane
# of 8 bytes: the front's and the back's lanes are one run, two lanes a hashed cell.
# What `verify_sub` records, at `bind`, of the proof it verified when `bind` is not 0 (the edits in
# crates/hub/src/bind_patch.rs, applied to upstream's verifier as the join is assembled). Cell BIND_END holds g^n, n
# the front's stream values; BIND_LEVELS g^ the openings; BIND_STREAM the front's values; each opening's record of
# BIND_REC cells from BIND_HEAD, its fields at the REC_* offsets, REC_ROOT (past level 0) where its root was read.
BIND_END = 0
BIND_LEVELS = 1
BIND_STREAM = 2
BIND_HEAD = 3
BIND_REC = 12
REC_LINKS = 0
REC_DISTINCT = 1
REC_PATH = 2
REC_TIE = 3
REC_CAP = 4
REC_FLAGS = 5
REC_CAP_DEPTH = 6
REC_BASE = 7
REC_FOLDS = 8
REC_LEAF = 9
REC_ZEROS = 10
REC_ROOT = 11
BIND_BLOCK_LANES = 512
BIND_BLOCK_CELLS = 256
BIND_MAX_BLOCKS = 128
BIND_PEND_STRIDE = 32
BIND_L_BITS = 20
# A deeper level's folds are below this, and its leaf's cells at most this.
BIND_FOLDS_CAP = 7
BIND_DEEP_CELLS = 96
# "pcs/upld" as a cell's low limb.
BIND_TAG_UPLD = 7236282349887120240


@inline
def bind_cell(B, gf):
    # The cell of lanes gf and gf + 1 of the back, each proved in K.
    return pack64x2(B[gf], B[gf * GEN])


def bind_emit(B, g_T, r, sib):
    # The 32-byte token read at offset r (lanes from the back's end): two cells, the digest at sib.
    gf = g_T / (r * GEN ** 4)
    assert bind_cell(B, gf) == sib[GEN ** 0]
    assert bind_cell(B, gf * GEN ** 2) == sib[GEN ** 1]
    return


def bind_level0_leaf(B, gf, zeros, run):
    # A level-0 row: 64 lanes, the first z the commitment's zeros, the rest the token at lane gf. Its leaf digest is
    # the one the walk hashed up its path, in run[0:2].
    leaf = HeapBuf(GEN ** 64)
    for xj in mul_range(1, zeros):
        leaf[xj] = 0
    tail = leaf * zeros
    for xj in mul_range(1, GEN ** 64 / zeros):
        tail[xj] = B[gf * xj]
    packed = StackBuf(32)
    for k in unroll(0, 32):
        packed[k] = pack64x2(leaf[GEN ** (2 * k)], leaf[GEN ** (2 * k + 1)])
    digest = StackBuf(2)
    keccak_cells(packed[0:32], digest[0:2])
    assert digest[0] == run[GEN ** 0]
    assert digest[1] == run[GEN ** 1]
    return


def bind_deep_leaf(B, gf, run, f: Const):
    # A deeper row: 2^f E words, its leaf whole, three lanes a word, two lanes a hashed cell.
    cells = const(3 * 2 ** f // 2)
    packed = StackBuf(BIND_DEEP_CELLS)
    for k in unroll(0, cells):
        packed[k] = bind_cell(B, gf * GEN ** (2 * k))
    digest = StackBuf(2)
    keccak_cells(packed[0:cells], digest[0:2])
    assert digest[0] == run[GEN ** 0]
    assert digest[1] == run[GEN ** 1]
    return


def bind_deep_rows(B, g_T, rows, links, after, f: Const):
    # Every deeper row of an opening of 2^f-word rows, at the distinct positions in order. Returns 0, for the `match`.
    for xp in mul_range(GEN, after):
        r0 = rows[xp / GEN]
        bind_deep_leaf(B, g_T / (r0 * GEN ** const(3 * 2 ** f)), links[xp], f)
        rows[xp] = r0 * GEN ** const(3 * 2 ** f)
    return 0


def bind_opening(rec, B, g_T, gs, g_squares):
    # One opening's tokens, from read offset g^s: returns the offset past them.
    links = rec[GEN ** REC_LINKS]
    n_paths = rec[GEN ** REC_DISTINCT]
    pd = rec[GEN ** REC_PATH]
    tie_at = rec[GEN ** REC_TIE]
    cap = rec[GEN ** REC_CAP]
    flags = rec[GEN ** REC_FLAGS]
    cd = rec[GEN ** REC_CAP_DEPTH]
    zeros = rec[GEN ** REC_ZEROS]
    height = pd * cd
    after = n_paths * GEN
    grid = after ** BIND_PEND_STRIDE
    n_leaves = g_squares[cd]
    rows = HeapBuf(after)
    counts = HeapBuf(height)
    bases = HeapBuf(height * GEN)
    pend = HeapBuf(grid)
    kept = HeapBuf(grid)
    reach = HeapBuf(after)
    leaf_count = HeapBuf(n_leaves * GEN)
    assert log(pd) < BIND_PEND_STRIDE

    # ---- rows, at the distinct positions in order ----
    rows[GEN ** 0] = gs
    if rec[GEN ** REC_BASE] == 1:
        assert rec[GEN ** REC_FOLDS] == GEN ** 6
        width = GEN ** 64 / zeros
        for xp in mul_range(GEN, after):
            r0 = rows[xp / GEN]
            bind_level0_leaf(B, g_T / (r0 * width), zeros, links[xp])
            rows[xp] = r0 * width
    else:
        g_f = rec[GEN ** REC_FOLDS]
        assert log(g_f) < BIND_FOLDS_CAP
        assert g_f != 1
        done = match(log(g_f), range(0, BIND_FOLDS_CAP), lambda f: bind_deep_rows(B, g_T, rows, links, after, f))

    # ---- each level's siblings: their count hinted, their bases the counts' prefix sums ----
    bases[GEN ** 0] = rows[n_paths]
    for xh in mul_range(1, height):
        at = counts * xh
        hint_witness(at[0:1], "bind_count")
        c = counts[xh]
        assert log(c) < LIG_POS_CAP + 1
        bases[xh * GEN] = bases[xh] * c ** 4

    # ---- the paths' levels: a pending sibling a level, placed when the next path parts at or above it ----
    # pend row p, level l: the pending sibling's cells (0 for none) after path p; kept the same for its count so far.
    for xl in mul_range(1, pd):
        pend[xl] = 0
        kept[xl] = 1
    # The paths that reach a cap leaf no earlier path reached: the first, and those that part in the cap.
    reach[GEN ** 0] = 1
    for xp in mul_range(GEN, after):
        below = HeapBuf(pd * GEN)
        run = links[xp]
        code = run[tie_at]
        prev = xp / GEN
        p_pend = pend * prev ** BIND_PEND_STRIDE
        p_kept = kept * prev ** BIND_PEND_STRIDE
        n_pend = pend * xp ** BIND_PEND_STRIDE
        n_kept = kept * xp ** BIND_PEND_STRIDE
        tie = StackBuf(1)
        if code == 1:
            tie[0] = pd
            reach[xp] = reach[prev] * GEN
        elif code == GEN:
            tie[0] = pd
            reach[xp] = reach[prev] * GEN
        else:
            tie[0] = code / GEN ** 2
            reach[xp] = reach[prev]
        g_t = tie[0]
        # below[l] = 1 while l < t.
        if g_t == 1:
            below[GEN ** 0] = 0
        else:
            below[GEN ** 0] = 1
        for xl in mul_range(1, pd):
            if xl == g_t:
                n_pend[xl] = 0
                n_kept[xl] = p_kept[xl]
                below[xl * GEN] = 0
            else:
                below[xl * GEN] = below[xl]
                if below[xl] == 1:
                    sib = p_pend[xl]
                    k = p_kept[xl]
                    if sib != 0:
                        bind_emit(B, g_T, bases[xl] * k ** 4, sib)
                        n_kept[xl] = k * GEN
                    else:
                        n_kept[xl] = k
                    n_pend[xl] = run * xl ** 4 * GEN ** 2
                else:
                    n_pend[xl] = p_pend[xl]
                    n_kept[xl] = p_kept[xl]
    last_pend = pend * n_paths ** BIND_PEND_STRIDE
    last_kept = kept * n_paths ** BIND_PEND_STRIDE
    for xl in mul_range(1, pd):
        sib = last_pend[xl]
        k = last_kept[xl]
        done = StackBuf(1)
        if sib != 0:
            bind_emit(B, g_T, bases[xl] * k ** 4, sib)
            done[0] = k * GEN
        else:
            done[0] = k
        assert done[0] == counts[xl]

    # ---- the cap: its flags exactly the reached nodes, then each level's given digests ----
    # Heap node n at flags[g^n], its digest at cap[g^(2n)], cap[g^(2n + 1)]; leaves from 2^cd.
    leaf_count[GEN ** 0] = 1
    leaf_flags = flags * n_leaves
    for xi in mul_range(1, n_leaves):
        f = leaf_flags[xi]
        assert f * f == f
        leaf_count[xi * GEN] = leaf_count[xi] * (1 + f * (1 + GEN))
    assert leaf_count[n_leaves] == reach[n_paths]
    # Every internal node but the root, which upstream always hashes and never flags: flagged when a child is.
    assert cd != 1
    for xi in mul_range(GEN, n_leaves / GEN):
        xn = xi * GEN
        a = flags[xn * xn]
        b = flags[xn * xn * GEN]
        assert flags[xn] == a + b + a * b
    for xj in mul_range(1, cd):
        level = pd * xj
        half = g_squares[cd / (xj * GEN)]
        given = HeapBuf(half * GEN)
        given[GEN ** 0] = 1
        for at in mul_range(1, half):
            xm = half * at
            k = given[at]
            a = flags[xm * xm]
            b = flags[xm * xm * GEN]
            if a == b:
                given[at * GEN] = k
            else:
                if a == 1:
                    bind_emit(B, g_T, bases[level] * k ** 4, cap * xm ** 4 * GEN ** 2)
                else:
                    bind_emit(B, g_T, bases[level] * k ** 4, cap * xm ** 4)
                given[at * GEN] = k * GEN
        assert given[half] == counts[level]
    return bases[height]


def bind_word_power(value):
    # g^value for value < 2^BIND_L_BITS, from its hinted bits.
    bits = StackBuf(BIND_L_BITS)
    hint_decompose_bits(bits, value, BIND_L_BITS)
    word = 0
    g_value = GEN ** 0
    for j in unroll(0, BIND_L_BITS):
        bit = bits[j]
        bits[j] = bit * bit
        word += bit * (2 ** j)
        g_value *= 1 + bit * (1 + GEN ** (2 ** j))
    assert word == value
    return g_value


def bind_tail(blk, state, r: Const, half: Const):
    # The last block's last chunk: r whole cells and, with half, the low lane of one more. Returns its digest.
    out = StackBuf(2)
    if const(r + half == 0):
        keccak_cells([0], out, state=state, len=0)
    else:
        keccak_cells([blk[GEN ** k] for k in unroll(0, r + half)], out, state=state, len=16 * r + 8 * half)
    return out[0], out[1]


def bind_last_block(blk, q_g, r_g, half):
    # keccak256 of a block of 17 q + r cells and half a lane more: q chunks of 17 cells, two KECCAKs each, then the
    # rest with the padding.
    chain = HeapBuf(q_g ** 13 * GEN ** 13)
    for k in unroll(0, 13):
        chain[GEN ** k] = 0
    for xi in mul_range(1, q_g):
        st = chain * xi ** 13
        chunk = blk * xi ** 17
        nxt = st * GEN ** 13
        keccak_cells([chunk[GEN ** k] for k in unroll(0, 17)], nxt[0:13], state=st, final=0)
    last = chain * q_g ** 13
    tail = blk * q_g ** 17
    out = StackBuf(2)
    if half == 0:
        h0, h1 = match(log(r_g), range(0, 17), lambda r: bind_tail(tail, last, r, 0))
        out[0] = h0
        out[1] = h1
    else:
        h0, h1 = match(log(r_g), range(0, 17), lambda r: bind_tail(tail, last, r, 1))
        out[0] = h0
        out[1] = h1
    return out[0], out[1]


def bind_front(bind, A, g_n, stream, n_levels):
    # The front's lanes into A from A[g^0]: each stream value its three limbs, but a Merkle root's two halves their two
    # low limbs each, a root at the place the walk read it. Returns g^(the front's lanes).
    roots = HeapBuf(n_levels * GEN)
    at = HeapBuf(g_n * GEN)
    lane = HeapBuf(g_n * GEN)
    roots[GEN ** 0] = GEN ** (N_TABLES + 2)
    for xl in mul_range(GEN, n_levels):
        rec = bind * GEN ** BIND_HEAD * xl ** BIND_REC
        roots[xl] = rec[GEN ** REC_ROOT] / stream
    roots[n_levels] = g_n * GEN
    at[GEN ** 0] = 1
    lane[GEN ** 0] = 1
    for xi in mul_range(1, g_n):
        j = at[xi]
        o = lane[xi]
        p = roots[j]
        x = stream[xi]
        if xi == p:
            lo, hi = split_limbs(x)
            A[o] = lo
            A[o * GEN] = hi
            lane[xi * GEN] = o * GEN ** 2
            at[xi * GEN] = j
        elif xi == p * GEN:
            lo, hi = split_limbs(x)
            A[o] = lo
            A[o * GEN] = hi
            lane[xi * GEN] = o * GEN ** 2
            at[xi * GEN] = j * GEN
        else:
            limbs = StackBuf(3)
            hint_limbs(limbs, x)
            assert_in_k(limbs[0], limbs[1])
            assert_in_k(limbs[2], limbs[2])
            assert x == limbs[0] + Y_TOWER * limbs[1] + Y_SQ * limbs[2]
            A[o] = limbs[0]
            A[o * GEN] = limbs[1]
            A[o * GEN ** 2] = limbs[2]
            lane[xi * GEN] = o * GEN ** 3
            at[xi * GEN] = j
    # Every root was passed, each whole.
    assert at[g_n] == n_levels
    return lane[g_n]


def bind_check(bind, g_squares):
    # The whole binding: the back hinted and held to every opening, then U over the front and the back, returned.
    g_n = bind[GEN ** BIND_END]
    stream = bind[GEN ** BIND_STREAM]
    # g^T (the back's lanes), its blocks of 512 lanes, g^(N // 2) and N's parity for the file's N lanes, the length L
    # as an integer word; then the hash's shape: the 4,096-byte blocks, and the last one's cells as 17 q + r, and its
    # half lane.
    shape = StackBuf(9)
    hint_witness(shape, "bind_shape")
    g_T = shape[0]
    g_nb = shape[1]
    g_half = shape[2]
    odd = shape[3]
    length = shape[4]
    g_blocks = shape[5]
    g_q = shape[6]
    g_r = shape[7]
    tail_half = shape[8]
    n_levels = bind[GEN ** BIND_LEVELS]
    B = HeapBuf(g_nb ** BIND_BLOCK_LANES * GEN)
    offsets = HeapBuf(n_levels * GEN)
    # The file's lanes: at most three a stream value, then the back's.
    A = HeapBuf(g_n ** 3 * g_T * GEN)
    cells = HeapBuf(g_half * GEN ** (BIND_BLOCK_CELLS + 1))
    chain = HeapBuf(g_blocks ** 2 * GEN ** 2)
    assert log(g_nb) < BIND_MAX_BLOCKS + 1
    assert log(g_half) < BIND_MAX_BLOCKS * BIND_BLOCK_CELLS + 1
    assert log(g_blocks) < 2 * BIND_MAX_BLOCKS + 1
    assert log(g_q) < 16
    assert g_nb != 1
    room = g_T * GEN ** BIND_BLOCK_LANES / g_nb ** BIND_BLOCK_LANES
    assert log(room) < BIND_BLOCK_LANES + 1
    assert room != 1
    assert odd * odd == odd
    for xb in mul_range(1, g_nb):
        blk = B * xb ** BIND_BLOCK_LANES
        hint_witness(blk[0:BIND_BLOCK_LANES], "bind_back")

    # ---- every opening, from the back's end ----
    offsets[GEN ** 0] = 1
    for xl in mul_range(1, n_levels):
        rec = bind * GEN ** BIND_HEAD * xl ** BIND_REC
        offsets[xl * GEN] = bind_opening(rec, B, g_T, offsets[xl], g_squares)
    assert offsets[n_levels] == g_T

    # ---- the file's lanes: the front's, then the back's ----
    g_F = bind_front(bind, A, g_n, stream, n_levels)
    back = A * g_F
    for xi in mul_range(1, g_T):
        back[xi] = B[xi]
    g_N = g_F * g_T
    assert g_half * g_half * (1 + odd * (1 + GEN)) == g_N

    # ---- L = 8 N ----
    assert bind_word_power(length) == g_N ** 8

    # ---- the file's cells, two lanes a cell (the last half, if N is odd) ----
    for xi in mul_range(1, g_half):
        cells[xi] = pack64x2(A[xi * xi], A[xi * xi * GEN])
    # An odd lane last: its cell's high lane is zero, as the hash takes only its low 8 bytes.
    if odd == 1:
        cells[g_half] = pack64x2(A[g_half * g_half], 0)

    # ---- the chain over 4,096-byte blocks: every one whole but the last ----
    # N lanes in all: 512 (blocks - 1) + 2 (17 q + r) + half.
    assert tail_half * tail_half == tail_half
    tail_lanes = (g_q ** 17 * g_r) ** 2 * (1 + tail_half * (1 + GEN))
    assert g_N == g_blocks ** BIND_BLOCK_LANES / GEN ** BIND_BLOCK_LANES * tail_lanes
    assert log(g_r) < 17
    assert log(g_q) < 16
    assert tail_lanes != 1
    assert log(tail_lanes) < BIND_BLOCK_LANES + 1
    whole = g_blocks / GEN
    chain[GEN ** 0] = 0
    chain[GEN ** 1] = 0
    for xb in mul_range(1, whole):
        h = StackBuf(2)
        keccak_cells((cells * xb ** BIND_BLOCK_CELLS)[0:BIND_BLOCK_CELLS], h[0:2])
        c = chain * xb ** 2
        keccak([c[GEN ** 0], c[GEN ** 1]], [h[0], h[1]], (c * GEN ** 2)[0:2])
    t0, t1 = bind_last_block(cells * whole ** BIND_BLOCK_CELLS, g_q, g_r, tail_half)
    c = chain * whole ** 2
    last = StackBuf(2)
    keccak([c[GEN ** 0], c[GEN ** 1]], [t0, t1], last[0:2])
    u = StackBuf(2)
    keccak_cells([BIND_TAG_UPLD, last[0], last[1], length, 0], u)
    return u[0], u[1]
