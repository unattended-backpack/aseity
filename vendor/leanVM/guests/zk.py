# The zero-knowledge layer's own guest pieces: zkDSL, spliced into the aggregation guest's
# helpers (lean_ethereum.py) by the host, its constants after theirs and its functions
# after theirs. It mirrors crates/zk:
#
# - the tape is the record (zk::record), read forward as Record::forward reads it;
# - zk_spartan is zk::spartan::verify;
# - the slot claim's value and image are zk::outer::SlotClaim::image.
#
# A hidden value is a pair: its part with every key zero, which is the arithmetic on the
# padded scalars as sent, and a reference to its image, a cell of `img` filled once the
# key opening's point is known. A reference is a g-power offset into `img`:
#
#   [0, 2^ZK_SLOT_LOG)          slot s: its image psi(s), eq(p, s) at the opening's point p
#                               (zk::outer::slot_images), which an opening scales as it lays a
#                               slot out in words
#   ZK_ZERO                     zero, the image of every constant
#   ZK_AUX0 + j                 auxiliary value j: the slot after the hidden scalars' keys
#   ZK_NODE0 + n                node n of the tape: c1 [r1] + c2 [r2]
#
# The node structure is the guest's own: only the auxiliary values' order, the rows' order
# and each row operand's linear form must match the record's.
#
#   ZK_DEFER0                   a deferred image: a linear map of slots' images, computed before the nodes'
#
# The hidden walk (zk::walk transliterated) follows; its execution, zk_hidden_walk, is written by
# crates/zk/tests/walk_guest.rs and held to it. The key opening is a seam (zk::outer::KeyOpening),
# not here.
from snark_lib import *

ZK_KEY_SLOT = ZK_KEY_SLOT_PLACEHOLDER
ZK_MASK_SLOT = ZK_MASK_SLOT_PLACEHOLDER
ZK_SLOT_LOG = ZK_SLOT_LOG_PLACEHOLDER
ZK_SLOT_LO = ZK_SLOT_LO_PLACEHOLDER  # the slot images' low table, in variables; the high one at least one
ZK_SLOT_HI = ZK_SLOT_LOG - ZK_SLOT_LO
ZK_AUX_CAP = ZK_AUX_CAP_PLACEHOLDER
ZK_ZERO = 2 ** ZK_SLOT_LOG
ZK_AUX0 = ZK_ZERO + 1
ZK_NODE0 = ZK_AUX0 + ZK_AUX_CAP
ZK_DEFER0 = ZK_NODE0 - 8  # images computed from the slots' before the forward pass; the auxiliary values stay below
ZK_NODE_CELLS = 4
ZK_ROW_CELLS = 6
ZK_TAG_0 = ZK_TAG_0_PLACEHOLDER  # zk::execution::TRANSCRIPT_TAG, its two cells
ZK_TAG_1 = ZK_TAG_1_PLACEHOLDER
# zk_gkr, the bus GKR at a runtime depth. A layer record holds, at stride ZK_LREC: a pointer to the sponge (cell 0; 1 to
# 4 unused), the cursor, nn, nr, na, nk, the three trees' values' parts and references, and the root layer's combiner.
# A round record holds, at stride ZK_RREC: the sponge's pointer as a layer record's, the cursor, nn, nk, the claim's
# part and reference. Point row l, at stride COUNT_BITS, is the point after layer l - 1.
ZK_LREC = 17
ZK_RREC = 10
# The walk's buffers, fixed so that one guest serves every execution: the proof stream's words, the tape's nodes (twice
# the record's: the walk's own scratch nodes), the record's rows.
ZK_STREAM_CAP = 2 ** 13
ZK_NODES_CAP = 2 ** 16
ZK_ROWS_CAP = 2 ** 12
# The outer system's row logs zk_outer_dispatch takes, ZK_LR_MIN to ZK_LR_MIN + ZK_LR_ARMS - 1: every record of at
# most ZK_ROWS_CAP rows, its two dummy rows included.
ZK_LR_MIN = 1
ZK_LR_ARMS = 13
ZK_OUTER_ARMS = 8 * ZK_LR_ARMS  # zk_outer_dispatch's arms: a row log, whether q is zero, r
# C's shapes zk_verify_execution accepts, the host's choice (aggregation's zk_guest): shape i is a stack of
# 2^ZK_PCS_STACK[i] words, C of ZK_PCS_STACK[i] + 3 variables (zk::opening::committed_log), opened at the rate exponent
# ZK_PCS_RATE[i]. leanPCS's verifier is instantiated for these alone; a proof of any other shape is refused.
ZK_PCS_SHAPES = ZK_PCS_SHAPES_PLACEHOLDER
ZK_PCS_STACK = ZK_PCS_STACK_PLACEHOLDER
ZK_PCS_RATE = ZK_PCS_RATE_PLACEHOLDER
# Every stack log zk::opening admits, 16 to 29, and C's point at the largest: x's stack_log + 1 coordinates, then two.
ZK_STACK_MIN = 16
ZK_STACK_LOGS = 14
ZK_PCS_POINT_CAP = ZK_STACK_MIN + ZK_STACK_LOGS + 3
ZK_SLOT_BITS = 13  # zk::execution::N_KEY_SLOTS's log
ZK_STATE_CELLS = 18  # what zk_hidden_walk leaves in `state`
# The execution layout's fixed counts: the tables' xi powers (constraints and trees) and the columns, from crates/verifier.
ZK_POWERS = ZK_POWERS_PLACEHOLDER
ZK_COLS = ZK_COLS_PLACEHOLDER
# The context of the Keccak opening's row (zk_keccak_weigh): its cells, at g-power offsets.
ZK_KX_LAST_LANES = 0
ZK_KX_LAST_LOCAL = 1
ZK_KX_IN_LANES = 2
ZK_KX_ON_INPUTS = 3
ZK_KX_ON_INSTANCE = 4
ZK_KX_GAMMA = 5
ZK_KX_WORDS = 6
ZK_KX_OUT_LANES = 7
ZK_KX_LANE_WORDS = 8
ZK_KX_FLAGS = 9
ZK_KX_IWIN = 10
ZK_KX_SIZE = 11


# ================================== the record, pass one ================================


@inline
def zk_node(tape, nn, c1, r1, c2, r2):
    # Node nn of the tape, c1 [r1] + c2 [r2]: its reference, and the next node's count.
    rec = tape * nn ** ZK_NODE_CELLS
    rec[GEN ** 0] = c1
    rec[GEN ** 1] = r1
    rec[GEN ** 2] = c2
    rec[GEN ** 3] = r2
    return GEN ** ZK_NODE0 * nn, nn * GEN


@inline
def zk_row(rows, nr, ca, ra, cb, rb, cc, rc):
    # Row nr, A B = C, each side its part with every key zero and its image's reference.
    rec = rows * nr ** ZK_ROW_CELLS
    rec[GEN ** 0] = ca
    rec[GEN ** 1] = ra
    rec[GEN ** 2] = cb
    rec[GEN ** 3] = rb
    rec[GEN ** 4] = cc
    rec[GEN ** 5] = rc
    return nr * GEN


# ===================================== the outer proof ===================================


@inline
def zk_spartan(sp, rate, k: Const, cursor, tau, pt, n: Const):
    # The outer Spartan over 2^n rows (zk::spartan::verify), k scalars waiting in `rate`.
    # No challenge grinds: over GF(2^192) every message's error is below 2^-128. tau takes
    # its zerocheck point and pt its sumcheck's, n cells each. Returns the sponge, the
    # cursor, the row claim's value a + gamma b + gamma^2 c, gamma, and the mask's value at
    # the point.
    sp, t0 = squeeze(sp, rate, k)
    f0 = squeeze_point_from(fs_ptr(sp), t0, tau, n)
    # The system's sum is zero, so the first claim is the mask's sum alone, times alpha.
    r1 = StackBuf(8)
    s_g, cursor = fs_next(r1, 0, cursor)
    sq, alpha = squeeze(f0, r1, 1)
    s = alpha * s_g
    # Each round sends c1 and c2; (1 + tau_i) q(0) + tau_i q(1) = s fixes c0.
    for i in unroll(0, n):
        rr = StackBuf(8)
        c1, cursor = fs_next(rr, 0, cursor)
        c2, cursor = fs_next(rr, 1, cursor)
        sq, ri = squeeze(sq, rr, 2)
        pt[GEN ** i] = ri
        c0 = s + tau[GEN ** i] * (c1 + c2)
        s = c0 + ri * (c1 + ri * c2)
    ra = StackBuf(8)
    a, cursor = fs_next(ra, 0, cursor)
    b, cursor = fs_next(ra, 1, cursor)
    c, cursor = fs_next(ra, 2, cursor)
    sq, gamma = squeeze(sq, ra, 3)
    # s = F(r) + alpha g(r), F(r) = a b + c in characteristic two.
    mask = (s + a * b + c) / alpha
    return sq, cursor, a + gamma * (b + gamma * c), gamma, mask


def zk_rows_constant(rows, eqr, gamma, n_rows_g):
    # sum_x eq(r, x) (A_x + gamma B_x + gamma^2 C_x), every key zero: the claim's constant.
    chain = HeapBuf(n_rows_g * GEN)
    chain[GEN ** 0] = 0
    for xr in mul_range(1, n_rows_g):
        rec = rows * xr ** ZK_ROW_CELLS
        side = rec[GEN ** 0] + gamma * (rec[GEN ** 2] + gamma * rec[GEN ** 4])
        chain[xr * GEN] = chain[xr] + eqr[xr] * side
    return chain[n_rows_g]


def zk_outer(fs0, pend, cursor, auxc, q_g, otau, opt, k0: Const, r: Const, z: Const, n: Const):
    # The outer proof's first part (zk::outer::read_claims, then spartan::verify): the auxiliary values, each bound to
    # the hint the walk took, then the Spartan over 2^n rows. k0 scalars wait before them, their cells in `pend`, so
    # the words k0 + n_aux = 4q + r (1 <= r <= 4) fall in q full steps and a last r waiting: z = 1 when q = 0, the
    # waiting k0 then the last r's first; else they fill the first step, the full steps after it run in a loop, and the
    # last r are auxiliary values alone. Returns a pointer to the sponge, the cursor, the row claim's value
    # a + gamma b + gamma^2 c, gamma, and the mask's value at the point, which takes opt's first n cells.
    rate = StackBuf(8)
    for i in unroll(0, 2 * k0):
        rate[i] = pend[GEN ** i]
    if const(z == 1):
        if const(k0 // r == 0):
            for j in unroll(k0, r):
                word, cursor = fs_next(rate, j, cursor)
                assert word == auxc[GEN ** (j - k0)]  # an auxiliary value's word
        else:
            # No record reaches this arm, at least one auxiliary value past the k0 waiting: q_g is a g-power.
            assert q_g == 0
        sq, cursor, rows_value, gamma, mask = zk_spartan(fs0, rate, r, cursor, otau, opt, n)
    else:
        for j in unroll(k0, 4):
            word, cursor = fs_next(rate, j, cursor)
            assert word == auxc[GEN ** (j - k0)]  # an auxiliary value's word
        first = fs_perm(fs0, rate, 4)
        recs = HeapBuf((q_g * GEN) ** 6)
        recs[GEN ** 6] = fs_ptr(first)
        recs[GEN ** 11] = cursor
        for xb in mul_range(GEN, q_g):
            rin = recs * xb ** 6
            sp = rin[GEN ** 0]
            brate = StackBuf(8)
            b_cur = rin[GEN ** 5]
            at = auxc * xb ** 4 * INV_GEN ** k0
            for j in unroll(0, 4):
                word, b_cur = fs_next(brate, j, b_cur)
                assert word == at[GEN ** j]  # an auxiliary value's word
            sp = fs_perm(sp, brate, 4)
            rout = rin * GEN ** 6
            rout[GEN ** 0] = fs_ptr(sp)
            rout[GEN ** 5] = b_cur
        rl = recs * q_g ** 6
        lrate = StackBuf(8)
        cursor = rl[GEN ** 5]
        at = auxc * q_g ** 4 * INV_GEN ** k0
        for j in unroll(0, r):
            word, cursor = fs_next(lrate, j, cursor)
            assert word == at[GEN ** j]  # an auxiliary value's word
        sq, cursor, rows_value, gamma, mask = zk_spartan(rl[GEN ** 0], lrate, r, cursor, otau, opt, n)
    return fs_ptr(sq), cursor, rows_value, gamma, mask


def zk_outer_dispatch(fs0, pend, cursor, auxc, na, nr, g_squares, k0: Const):
    # zk_outer at the record's sizes, both certified from the walk's own counters, k0 scalars waiting before it (their
    # cells in `pend`): the auxiliary values' count from na (at least one), the system's row log,
    # max(log2_ceil(rows + 2), 1), from nr; then lambda, which batches the Spartan's two claims into the claim on the
    # slots (zk::outer). Returns zk_outer's results, then lambda, the point buffer and g^(row log). The slots' opening
    # is not here.
    lr_g = log2_ceil_in_the_exponent(nr * GEN ** 2, g_squares, 1, SIZE_BITS)
    assert log(lr_g * INV_GEN ** ZK_LR_MIN) < ZK_LR_ARMS
    # k0 + n_aux - 1 = 4 q + (r - 1), as bits.
    bits = StackBuf(16)
    hint_decompose_bits_exponent(bits, na * GEN ** k0 * INV_GEN, 16)
    for k in unroll(0, 16):
        b = bits[k]
        bits[k] = b * b
    r_g = (1 + bits[0] * (1 + GEN)) * (1 + bits[1] * (1 + GEN ** 2))
    q_g = GEN ** 0
    for k in unroll(2, 16):
        q_g *= 1 + bits[k] * (1 + GEN ** (2 ** (k - 2)))
    assert q_g ** 4 * r_g == na * GEN ** k0 * INV_GEN
    # z: whether q is zero, as g^z.
    z_g = 1 + is_zero(q_g + 1) * (1 + GEN)
    otau = HeapBuf(GEN ** (ZK_LR_MIN + ZK_LR_ARMS))
    opt = HeapBuf(GEN ** (ZK_LR_MIN + ZK_LR_ARMS))
    sel = (lr_g * INV_GEN ** ZK_LR_MIN) ** 8 * z_g ** 4 * r_g
    f0, cursor, rows_value, gamma, mask = match(log(sel), range(0, ZK_OUTER_ARMS), lambda c: zk_outer(fs0, pend, cursor, auxc, q_g, otau, opt, k0, c % 4 + 1, (c // 4) % 2, ZK_LR_MIN + c // 8))
    no_rate = StackBuf(8)
    sp, lam = squeeze(f0, no_rate, 0)
    return fs_ptr(sp), cursor, rows_value, gamma, mask, lam, opt, lr_g


# ================================== the record, pass two ================================


def zk_slot_images(img, p):
    # img[s] = eq(p, s) for every slot s below 2^ZK_SLOT_LOG, p[0] the lowest bit of s, as the
    # product of a low table over ZK_SLOT_LO coordinates and a high one over the rest; and the
    # zero.
    lo = HeapBuf(const(2 ** (ZK_SLOT_LO + 1)))
    eqtree(p, lo, ZK_SLOT_LO)
    hi = HeapBuf(const(2 ** (ZK_SLOT_HI + 1)))
    eqtree(p * GEN ** ZK_SLOT_LO, hi, ZK_SLOT_HI)
    low = lo * GEN ** (2 ** ZK_SLOT_LO - 2)
    highs = hi * GEN ** (2 ** ZK_SLOT_HI - 2)
    for xh in mul_range(1, GEN ** (2 ** ZK_SLOT_HI)):
        h = highs[xh]
        block = img * xh ** (2 ** ZK_SLOT_LO)
        for i in unroll(0, 2 ** ZK_SLOT_LO):
            block[GEN ** i] = h * low[GEN ** i]
    img[GEN ** ZK_ZERO] = 0
    return


def zk_aux_images(img, n_keys_g, n_aux_g):
    # Auxiliary value j pads with the key after the hidden scalars': slot KEY_SLOT + n_keys + j.
    src = img * GEN ** ZK_KEY_SLOT * n_keys_g
    dst = img * GEN ** ZK_AUX0
    for xa in mul_range(1, n_aux_g):
        dst[xa] = src[xa]
    return


def zk_forward(img, tape, n_nodes_g):
    # Every node's image, from its terms', which come earlier.
    nodes = img * GEN ** ZK_NODE0
    for xn in mul_range(1, n_nodes_g):
        rec = tape * xn ** ZK_NODE_CELLS
        nodes[xn] = rec[GEN ** 0] * img[rec[GEN ** 1]] + rec[GEN ** 2] * img[rec[GEN ** 3]]
    return


def zk_rows_image(rows, img, eqr, gamma, n_rows_g):
    # sum_x eq(r, x) (A_x + gamma B_x + gamma^2 C_x), under key i -> its slot's image.
    chain = HeapBuf(n_rows_g * GEN)
    chain[GEN ** 0] = 0
    for xr in mul_range(1, n_rows_g):
        rec = rows * xr ** ZK_ROW_CELLS
        side = img[rec[GEN ** 1]] + gamma * (img[rec[GEN ** 3]] + gamma * img[rec[GEN ** 5]])
        chain[xr * GEN] = chain[xr] + eqr[xr] * side
    return chain[n_rows_g]


@inline
def zk_outer_image(img, eqr, gamma, lam, pt, rows_image, n_rows_g, n: Const):
    # The slot claim's image: the rows', the two dummy rows' (slots 0, 1, 2 and 3, 4, 5, rows
    # n_rows and n_rows + 1), and lambda times the mask's, [1, r_0, r_0^2, ...] on its slots.
    dummies = eqr * n_rows_g
    gamma2 = gamma * gamma
    image = rows_image
    for d in unroll(0, 2):
        e = dummies[GEN ** d]
        image += e * (img[GEN ** (3 * d)] + gamma * img[GEN ** (3 * d + 1)] + gamma2 * img[GEN ** (3 * d + 2)])
    mask = img[GEN ** ZK_MASK_SLOT]
    for i in unroll(0, n):
        ri = pt[GEN ** i]
        mask += ri * (img[GEN ** (ZK_MASK_SLOT + 1 + 2 * i)] + ri * img[GEN ** (ZK_MASK_SLOT + 2 + 2 * i)])
    return image + lam * mask


# ==================================== the hidden walk ===================================
# zk::walk, transliterated: the same reads, challenges, auxiliary values and rows, in the same order. A hidden value is
# a pair of variables, its part with every key zero and its image's reference; the c-part arithmetic is written inline
# and a reference comes from zk_node. The walk's state travels as a pointer to the sponge, the cursor and four counters,
# each a g-power: nodes (nn), rows (nr), auxiliary values (na) and hidden scalars read (nk). Hidden scalar i's
# reference is its key's slot, ZK_KEY_SLOT + i; auxiliary value j's is ZK_AUX0 + j, its part auxc[j], hinted, which the
# outer proof binds when it sends it.


def zk_msg(fs0, cursor, out, n: Const):
    # n stream words into out, then the permutation that draws the next challenge (no message grinds: over
    # GF(2^192) every one's error is below 2^-128). Returns the challenge, a pointer to the sponge and the cursor.
    ch, pw, f0, cur = opening_message(fs0, cursor, out, n, 0)
    return ch, f0, cur


@inline
def zk_mle_pair(tape, nn, cs, rs, eqs, m: Const):
    # sum_i eqs[i] (cs[i], rs[i]) over m terms: its part, its reference and the node count.
    c = eqs[0] * cs[0]
    r, nn = zk_node(tape, nn, eqs[0], rs[0], 0, GEN ** ZK_ZERO)
    for i in unroll(1, m):
        c = c + eqs[i] * cs[i]
        r, nn = zk_node(tape, nn, 1, r, eqs[i], rs[i])
    return c, r, nn


def zk_padw(point, rows: Const, n: Const):
    # verifier::multilinear::padding_weight(point[..n], rows) for a compile-time row count: the weight of the rows
    # from `rows` on.
    pad = 1
    for k in unroll(0, n):
        r = point[GEN ** k]
        if const((rows // 2 ** k) % 2 == 1):
            pad = r * pad
        else:
            pad = r + (1 + r) * pad
    if const((rows // 2 ** n) % 2 == 1):
        out = 0
    else:
        out = pad
    return out


def zk_index_mle(point, n: Const):
    # [1, g, g^2, ...] at the point's first n coordinates (verifier::multilinear::index_mle).
    v = 1
    gp = GEN
    for t in unroll(0, n):
        v = v * (1 + point[GEN ** t] * (1 + gp))
        gp = gp * gp
    return v


def zk_sumcheck(fs0, cursor, tape, nn, nk, claim_c, claim_r, chs, tabs, count: Const, n_g):
    # log(n_g) rounds of a sumcheck whose round polynomial has `count` coefficients, q(0) + q(1) = claim: c0, c2, ...
    # sent hidden, c1 derived, so q(x) = claim x + c0 + sum_j c_(j+2) (x + x^(j+2)). chs takes the challenges in
    # order. Returns the walk's state and the claim left. The rounds' state is carried in round records (ZK_RREC).
    recs = HeapBuf((n_g * GEN) ** ZK_RREC)
    recs[GEN ** 0] = fs0
    recs[GEN ** 5] = cursor
    recs[GEN ** 6] = nn
    recs[GEN ** 7] = nk
    recs[GEN ** 8] = claim_c
    recs[GEN ** 9] = claim_r
    for xi in mul_range(1, n_g):
        rin = recs * xi ** ZK_RREC
        rout = rin * GEN ** ZK_RREC
        r_nn = rin[GEN ** 6]
        r_nk = rin[GEN ** 7]
        t = HeapBuf(4)
        x, g0, g_cur = zk_msg(rin[GEN ** 0], rin[GEN ** 5], t, count - 1)
        k = GEN ** ZK_KEY_SLOT * r_nk
        r_cc = rin[GEN ** 8] * x + t[GEN ** 0]
        r_cr, r_nn = zk_node(tape, r_nn, x, rin[GEN ** 9], 1, k)
        xp = x * x
        for j in unroll(0, count - 2):
            wj = x + xp
            r_cc = r_cc + wj * t[GEN ** (j + 1)]
            r_cr, r_nn = zk_node(tape, r_nn, 1, r_cr, wj, k * GEN ** (j + 1))
            xp = xp * x
        chs[xi] = x
        rout[GEN ** 0] = g0
        rout[GEN ** 5] = g_cur
        rout[GEN ** 6] = r_nn
        rout[GEN ** 7] = r_nk * GEN ** const(count - 1)
        rout[GEN ** 8] = r_cc
        rout[GEN ** 9] = r_cr
    rl = recs * n_g ** ZK_RREC
    return rl[GEN ** 0], rl[GEN ** 5], rl[GEN ** 6], rl[GEN ** 7], rl[GEN ** 8], rl[GEN ** 9]


def zk_keccak_layer(fs0, p0, p1, cursor, tape, nn, rows, nr, auxc, na, nk, claim, out, iota, val_r, tabs, y_g, first: Const):
    # keccak_layer over hidden scalars (zk::walk's keccak_layer): its row on the projected product, the product
    # (kappa + t1) t2 an auxiliary value, the local row, and the next claim. The claim's public parts are the plain
    # layer's (lean_ethereum.py), its value's part at KC_VALUE and its reference val_r. log(y_g) rounds bind the point.
    zero = GEN ** ZK_ZERO
    sp = fs0
    rate = StackBuf(8)
    if first == 1:
        rate[0] = p0
        rate[1] = p1
    readers = StackBuf(KECCAK_PROJ_CELLS)
    for i in unroll(0, KECCAK_PACK):
        readers[i] = claim[GEN ** (KC_MU + i)]
    for t in unroll(0, len(KECCAK_PROJ_A)):
        readers[KECCAK_PACK + t] = readers[KECCAK_PROJ_A[t]] + readers[KECCAK_PROJ_B[t]]
    kp = GEN ** ZK_KEY_SLOT * nk
    nk = nk * GEN ** KECCAK_PROD_BITS
    product = StackBuf(KECCAK_PROD_BITS)
    projected = 0
    proj_r = zero
    for pos in unroll(first, first + KECCAK_PROD_BITS):
        product[pos - first] = cursor[GEN ** (pos - first)]
        coefficient = product[pos - first]
        if pos % 4 == 0:
            if pos != 0:
                sp = fs_perm(sp, rate, 4)
                rate = StackBuf(8)
        fs_pack(rate, pos % 4, coefficient, DS_OBSERVE)
        reader = readers[KECCAK_PROJ_OUT[pos - first]]
        projected += reader * coefficient
        proj_r, nn = zk_node(tape, nn, 1, proj_r, reader, kp * GEN ** (pos - first))
    cursor = cursor * GEN ** KECCAK_PROD_BITS
    # projected + iota kappa = value: a row.
    d, nn = zk_node(tape, nn, 1, proj_r, 1, val_r)
    nr = zk_row(rows, nr, projected + iota * claim[GEN ** KC_KAPPA] + claim[GEN ** KC_VALUE], d, 1, zero, 0, zero)
    sp, s_t = squeeze(sp, rate, (first + KECCAK_PROD_BITS + 3) % 4 + 1)
    # The point generates E (verifier::keccak::layer_point).
    s = (s_t * s_t + s_t + KECCAK_POINT_OFFSET) * Y_INV
    s_powers = StackBuf(KECCAK_FAC_DEG)
    s_powers[0] = 1
    s_powers[1] = s
    for b in unroll(2, KECCAK_FAC_DEG):
        s_powers[b] = s_powers[b - 1] * s
    factors = StackBuf(KECCAK_EMB_CELLS)
    for f in unroll(0, KECCAK_FAC_N):
        acc = 0
        for t in unroll(KECCAK_FAC_START[f], KECCAK_FAC_START[f + 1]):
            acc += s_powers[KECCAK_FAC_IDX[t]]
        factors[f] = acc
    for t in unroll(0, len(KECCAK_EMB_A)):
        factors[KECCAK_FAC_N + t] = factors[KECCAK_EMB_A[t]] * factors[KECCAK_EMB_B[t]]
    kappa = 0
    for i in unroll(0, KECCAK_PACK):
        out[GEN ** (KC_MU + i)] = factors[KECCAK_EMB_OUT[i]]
        kappa += factors[KECCAK_EMB_OUT[i]]
    out[GEN ** KC_KAPPA] = kappa
    # The product polynomial at s.
    value = product[KECCAK_PROD_BITS - 1]
    sk = 1
    value_r, nn = zk_node(tape, nn, 1, kp, 0, zero)
    for k in unroll(1, KECCAK_PROD_BITS):
        value = value * s + product[KECCAK_PROD_BITS - 1 - k]
        sk = sk * s
        value_r, nn = zk_node(tape, nn, 1, value_r, sk, kp * GEN ** k)
    # The point's rounds, eq-weighed: q(c) = claim + (r + c) g1 + (r + c^2) g2.
    prev_point = claim[GEN ** KC_POINT]
    point = HeapBuf(y_g)
    recs = HeapBuf((y_g * GEN) ** ZK_RREC)
    zk_store_round(recs, fs_ptr(sp), cursor, nn, nk, value, value_r)
    done = zk_eq_rounds(recs, prev_point, point, y_g, tape, tabs, 2)
    rl = recs * y_g ** ZK_RREC
    fs0 = rl[GEN ** 0]
    cursor = rl[GEN ** 5]
    nn = rl[GEN ** 6]
    nk = rl[GEN ** 7]
    value = rl[GEN ** 8]
    value_r = rl[GEN ** 9]
    # The bit position's rounds, then t, then beta.
    local = HeapBuf(KECCAK_LOCAL_BITS)
    fs0, cursor, nn, nk, value, value_r = zk_sumcheck(fs0, cursor, tape, nn, nk, value, value_r, local, tabs, 4, GEN ** KECCAK_LOCAL_BITS)
    tt = HeapBuf(3)
    beta, fs0, cursor = zk_msg(fs0, cursor, tt, 3)
    kt = GEN ** ZK_KEY_SLOT * nk
    nk = nk * GEN ** 3
    t0 = tt[GEN ** 0]
    t1 = tt[GEN ** 1]
    t2 = tt[GEN ** 2]
    f_lanes = StackBuf(2 ** (KECCAK_LANE_BITS + 1) - 2)
    eqtree_frame(local * GEN ** KECCAK_Z_BITS, f_lanes, KECCAK_LANE_BITS, KECCAK_LANES)
    prev_lanes = claim[GEN ** KC_LANES]
    weight_at_local = StackBuf(1)
    if first == 1:
        # The first claim weighs the output words, as the plain layer's (lean_ethereum.py's keccak_layer).
        low = 1
        for t in unroll(0, 4):
            low *= 1 + local[GEN ** t] * (1 + GEN ** (2 ** t))
        z4 = local[GEN ** 4]
        z5 = local[GEN ** 5]
        z41 = 1 + z4
        z51 = 1 + z5
        blocks = StackBuf(5)
        blocks[0] = 0
        blocks[1] = z41 * z51
        blocks[2] = blocks[1] + GEN ** 16 * (z4 * z51)
        blocks[3] = blocks[2] + GEN ** 32 * (z41 * z5)
        blocks[4] = blocks[3] + GEN ** 48 * (z4 * z5)
        lanes_eq = 0
        for lane in unroll(0, KECCAK_LANES):
            lanes_eq += f_lanes[LANE_OFF + lane] * prev_lanes[GEN ** lane]
        weight_at_local[0] = low * owin_total(lanes_eq * blocks[4], prev_lanes, f_lanes, LANE_OFF, blocks, 16)
    else:
        shifts = StackBuf(64)
        keccak_shifts_eq(claim[GEN ** KC_LOCAL], local, shifts)
        weight_at_local[0] = keccak_form(prev_lanes, shifts, f_lanes, LANE_OFF)
    wal = weight_at_local[0]
    # (kappa + t1) t2, an auxiliary value; then wal (kappa t0 + it) = value, a row.
    a_c = auxc[na]
    a_r = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, kappa + t1, kt * GEN, t2, kt * GEN ** 2, a_c, a_r)
    na = na * GEN
    inner_r, nn = zk_node(tape, nn, kappa, kt, 1, a_r)
    d, nn = zk_node(tape, nn, wal, inner_r, 1, value_r)
    nr = zk_row(rows, nr, wal * (kappa * t0 + a_c) + value, d, 1, zero, 0, zero)
    out[GEN ** KC_VALUE] = t0 + beta * (t1 + beta * t2)
    nv1, nn = zk_node(tape, nn, beta, kt * GEN, beta * beta, kt * GEN ** 2)
    nv_r, nn = zk_node(tape, nn, 1, kt, 1, nv1)
    out[GEN ** KC_POINT] = point
    out[GEN ** KC_LOCAL] = local
    lanes = HeapBuf(KECCAK_LANES)
    for yy in unroll(0, 5):
        for x in unroll(0, 5):
            lanes[GEN ** (x + 5 * yy)] = f_lanes[LANE_OFF + x + 5 * yy] + beta * (f_lanes[LANE_OFF + (x + 4) % 5 + 5 * yy] + beta * f_lanes[LANE_OFF + (x + 3) % 5 + 5 * yy])
    out[GEN ** KC_LANES] = lanes
    slices = StackBuf(2 ** KECCAK_Z_BITS - 2)
    eqtree_frame(local, slices, KECCAK_Z_BITS - 1, 2 ** (KECCAK_Z_BITS - 1))
    top = local[GEN ** (KECCAK_Z_BITS - 1)]
    top1 = 1 + top
    flips = HeapBuf(KECCAK_IOTA_BITS)
    for i in unroll(0, KECCAK_IOTA_BITS):
        flipped = lanes[GEN ** KECCAK_PI[0]] * slice_weight(slices, top, top1, (2 ** i - 1 + KECCAK_RHO[0]) % 64)
        for yy in unroll(0, 5):
            flipped += lanes[GEN ** KECCAK_PI[1 + 5 * yy]] * slice_weight(slices, top, top1, (2 ** i - 1 + KECCAK_RHO[1 + 5 * yy]) % 64)
            flipped += lanes[GEN ** KECCAK_PI[4 + 5 * yy]] * slice_weight(slices, top, top1, (2 ** i + KECCAK_RHO[4 + 5 * yy]) % 64)
        flips[GEN ** i] = flipped
    out[GEN ** KC_FLIPS] = flips
    return fs0, cursor, nn, nr, na, nk, nv_r


def zk_keccak_weigh(v, kx):
    # What the Keccak opening's row weighs the 64 slices `v` (64 heap cells) by (verifier::keccak::verify_keccak's
    # last check, as lean_ethereum.py's verify_keccak computes it): the inputs the layers leave through the linear
    # layer's transpose, and gamma times the committed outputs' plus gamma times the input words'. Linear in `v`, so
    # one function serves the slices' parts and their keys' images.
    in_lanes = StackBuf(KECCAK_LANES)
    inl = kx[GEN ** ZK_KX_IN_LANES]
    for lane in unroll(0, KECCAK_LANES):
        in_lanes[lane] = inl[GEN ** lane]
    last_local = kx[GEN ** ZK_KX_LAST_LOCAL]
    level = StackBuf(64)
    for z in unroll(0, BASE_FIELD_BITS):
        level[z] = v[GEN ** z]
    for t in unroll(0, KECCAK_Z_BITS):
        folded = StackBuf(64)
        fold_shifts(level, folded, last_local[GEN ** t], t)
        level = folded
    on_inputs = kx[GEN ** ZK_KX_ON_INPUTS] * keccak_form(kx[GEN ** ZK_KX_LAST_LANES], level, in_lanes, 0)
    prefix = StackBuf(9)
    prefix[0] = 0
    for j in unroll(0, 8):
        byte = v[GEN ** (8 * j + 7)]
        for u in unroll(1, 8):
            byte = byte * GEN + v[GEN ** (8 * j + 7 - u)]
        if j == 0:
            prefix[1] = byte
        else:
            prefix[j + 1] = prefix[j] + GEN ** (8 * j) * byte
    out_lanes = StackBuf(KECCAK_LANES)
    outl = kx[GEN ** ZK_KX_OUT_LANES]
    for lane in unroll(0, KECCAK_LANES):
        out_lanes[lane] = outl[GEN ** lane]
    total = owin_total(kx[GEN ** ZK_KX_LANE_WORDS] * prefix[8], kx[GEN ** ZK_KX_WORDS], out_lanes, 0, prefix, 8)
    flag_weights = kx[GEN ** ZK_KX_FLAGS]
    inputs = 0
    for f in unroll(0, KECCAK_N_FLAGS):
        inputs += flag_weights[GEN ** f] * v[GEN ** f]
    iwin = kx[GEN ** ZK_KX_IWIN]
    for g in unroll(0, len(KECCAK_IWIN_FROM)):
        inputs += iwin[GEN ** g] * (prefix[KECCAK_IWIN_END[g] // 8] + prefix[KECCAK_IWIN_FROM[g] // 8])
    gamma = kx[GEN ** ZK_KX_GAMMA]
    return on_inputs + kx[GEN ** ZK_KX_ON_INSTANCE] * gamma * (total + gamma * inputs)


def zk_keccak(fs0, cursor, tape, nn, rows, nr, auxc, na, nk, chi, words_c, words_r, z_vals, slices, kdef, tabs, tau_g):
    # verify_keccak over hidden scalars (zk::walk's keccak_claims and keccak) for a Keccak table of 2^tau rows, tau_g =
    # g^tau: the table's output and input words at its point chi (words_c, their references from words_r, output words
    # then input words) batched by fresh challenges, the first claim from the output words' and the committed outputs'
    # value, KECCAK_DEPTH layers, then the one opening of q_keccak: a sumcheck over the step and the slot, whose point
    # goes to z_vals from QKECCAK_VARS_CAP on, and the 64 slices, whose parts go to `slices`. The row on the slices
    # weighs them by zk_keccak_weigh; its image is deferred to zk_keccak_defer, which kdef feeds. The slices' message
    # ends in the ring switch's first challenge, which is returned.
    zero = GEN ** ZK_ZERO
    pack_g = tau_g * INV_GEN ** KECCAK_PACK_LOG
    y_g = pack_g * GEN ** KECCAK_SEG_LOG
    # Sized at runtime, so allocated before the first call: the claim's point, and the opening's eq products.
    point = HeapBuf(y_g)
    eqs = HeapBuf((pack_g * GEN) ** 2)
    iwin = HeapBuf(GEN ** len(KECCAK_IWIN_FROM))
    sp = fs0
    no_rate = StackBuf(8)

    # The word claims (keccak_claims): e = eq(r_w, word index), the output words weighed from 0 and the input words
    # from KECCAK_INPUT_BASE.
    r_w = HeapBuf(KECCAK_WORD_BITS)
    for i in unroll(0, KECCAK_WORD_BITS):
        sp, r = squeeze(sp, no_rate, 0)
        r_w[GEN ** i] = r
    lows = StackBuf(2 ** (WORD_LOW_BITS + 1) - 2)
    eqtree_frame(r_w, lows, WORD_LOW_BITS, 2 ** WORD_LOW_BITS)
    r_a = r_w[GEN ** WORD_LOW_BITS]
    r_b = r_w[GEN ** (WORD_LOW_BITS + 1)]
    quarters = StackBuf(4)
    quarters[0] = (1 + r_a) * (1 + r_b)
    quarters[1] = r_a * (1 + r_b)
    quarters[2] = (1 + r_a) * r_b
    quarters[3] = r_a * r_b
    weights = HeapBuf(const(KECCAK_OUT_WORDS + KECCAK_IN_WORDS))
    out_c = 0
    out_r = zero
    for w in unroll(0, KECCAK_OUT_WORDS):
        e = quarters[w // WORD_QUARTER] * lows[WORD_LOW_OFF + w % WORD_QUARTER]
        weights[GEN ** w] = e
        out_c += e * words_c[GEN ** w]
        out_r, nn = zk_node(tape, nn, 1, out_r, e, words_r * GEN ** w)
    in_c = 0
    in_r = zero
    for v in unroll(0, KECCAK_IN_WORDS):
        e = quarters[(KECCAK_INPUT_BASE + v) // WORD_QUARTER] * lows[WORD_LOW_OFF + (KECCAK_INPUT_BASE + v) % WORD_QUARTER]
        weights[GEN ** (KECCAK_OUT_WORDS + v)] = e
        in_c += e * words_c[GEN ** (KECCAK_OUT_WORDS + v)]
        in_r, nn = zk_node(tape, nn, 1, in_r, e, words_r * GEN ** (KECCAK_OUT_WORDS + v))

    # The claim's point: chi's pack coordinates, then a fresh segment.
    chi_pack = chi * GEN ** KECCAK_PACK_LOG
    for xi in mul_range(1, pack_g):
        point[xi] = chi_pack[xi]
    segment = point * pack_g
    sp, r = squeeze(sp, no_rate, 0)
    segment[GEN ** 0] = r
    for i in unroll(1, KECCAK_SEG_LOG):
        sp, r = squeeze(sp, no_rate, 0)
        segment[GEN ** i] = r
    value_rate = StackBuf(8)
    committed, cursor = fs_next(value_rate, 0, cursor)
    kv = GEN ** ZK_KEY_SLOT * nk
    nk = nk * GEN
    fs0 = fs_ptr(sp)
    claims = HeapBuf((KECCAK_DEPTH + 1) * KC_SIZE)
    claims[GEN ** KC_KAPPA] = 1
    claims[GEN ** KC_POINT] = point
    mu_tree = HeapBuf(2 ** (KECCAK_PACK_LOG + 1) - 2)
    eqtree(chi, mu_tree, KECCAK_PACK_LOG)
    for i in unroll(0, KECCAK_PACK):
        claims[GEN ** (KC_MU + i)] = mu_tree[GEN ** (2 ** KECCAK_PACK_LOG - 2 + i)]
    claims[GEN ** KC_LANES] = weights
    seg_tree = StackBuf(2 ** (KECCAK_SEG_LOG + 1) - 2)
    eqtree_frame(segment, seg_tree, KECCAK_SEG_LOG, 2 ** KECCAK_SEG_LOG)
    segw = seg_tree[2 ** KECCAK_SEG_LOG - 2 + KECCAK_SEGMENTS - 1]
    claims[GEN ** KC_VALUE] = committed + segw * out_c
    val_r, nn = zk_node(tape, nn, 1, kv, segw, out_r)
    for step in unroll(0, KECCAK_DEPTH):
        claim = claims * GEN ** (step * KC_SIZE)
        if step == 0:
            segment_tree = seg_tree
        else:
            claim_point = claim[GEN ** KC_POINT]
            segment_tree = StackBuf(2 ** (KECCAK_SEG_LOG + 1) - 2)
            eqtree_frame(claim_point * pack_g, segment_tree, KECCAK_SEG_LOG, 2 ** KECCAK_SEG_LOG)
        flips = StackBuf(KECCAK_IOTA_BITS)
        for i in unroll(0, KECCAK_IOTA_BITS):
            used = 0
            for t in unroll(KECCAK_IOTA_START[KECCAK_SEGMENTS * step], KECCAK_IOTA_START[KECCAK_SEGMENTS * step + KECCAK_SEGMENTS]):
                if const(KECCAK_IOTA_IDX[t] == i):
                    used = 1
            if const(used == 1):
                if step == 0:
                    bit_weight = weights[GEN ** 0]
                    for k in unroll(0, len(KECCAK_OWIN_WORD)):
                        if const(KECCAK_OWIN_LANE[k] == 0):
                            if const(KECCAK_OWIN_FROM[k] // 2 ** i == 0):
                                if const((2 ** i - 1) // KECCAK_OWIN_END[k] == 0):
                                    bit_weight += weights[GEN ** KECCAK_OWIN_WORD[k]] * KECCAK_OWIN_SCALE[k]
                    flips[i] = bit_weight * GEN ** (2 ** i - 1)
                else:
                    claim_flips = claim[GEN ** KC_FLIPS]
                    flips[i] = claim_flips[GEN ** i]
        iota = 0
        for m in unroll(0, KECCAK_SEGMENTS):
            flipped = 0
            for t in unroll(KECCAK_IOTA_START[KECCAK_SEGMENTS * step + m], KECCAK_IOTA_START[KECCAK_SEGMENTS * step + m + 1]):
                flipped += flips[KECCAK_IOTA_IDX[t]]
            iota += segment_tree[2 ** KECCAK_SEG_LOG - 2 + m] * flipped
        if step == 0:
            fs0, cursor, nn, nr, na, nk, val_r = zk_keccak_layer(fs0, value_rate[0], value_rate[1], cursor, tape, nn, rows, nr, auxc, na, nk, claim, claim * GEN ** KC_SIZE, iota, val_r, tabs, y_g, 1)
        else:
            fs0, cursor, nn, nr, na, nk, val_r = zk_keccak_layer(fs0, 0, 0, cursor, tape, nn, rows, nr, auxc, na, nk, claim, claim * GEN ** KC_SIZE, iota, val_r, tabs, y_g, 0)

    # The opening: the inputs the layers leave, and at chi the committed outputs and the input words, batched by the
    # powers of gamma, one sumcheck over the step then the slot, then the 64 slices there.
    last = claims * GEN ** (KECCAK_DEPTH * KC_SIZE)
    nothing = HeapBuf(1)
    gamma, fs0, cursor = zk_msg(fs0, cursor, nothing, 0)
    value = last[GEN ** KC_VALUE] + gamma * (committed + gamma * in_c)
    batched_r, nn = zk_node(tape, nn, 1, kv, gamma, in_r)
    value_r, nn = zk_node(tape, nn, 1, val_r, gamma, batched_r)
    at = z_vals * GEN ** QKECCAK_VARS_CAP
    fs0, cursor, nn, nk, value, value_r = zk_sumcheck(fs0, cursor, tape, nn, nk, value, value_r, at, tabs, 3, tau_g * GEN ** QKECCAK_SLOT_LOG)
    m0, fs0, cursor = zk_msg(fs0, cursor, slices, BASE_FIELD_BITS)
    ks = GEN ** ZK_KEY_SLOT * nk
    nk = nk * GEN ** BASE_FIELD_BITS

    # The row's weights (zk_keccak_weigh's context): eq(P, step's pack part) mu~(step's low part) on the inputs, eq(chi,
    # step) gamma on the rest, and the slot point's weights on each slot.
    last_point = last[GEN ** KC_POINT]
    at_pack = at * GEN ** KECCAK_PACK_LOG
    eq_low = 1 + chi[GEN ** 0] + at[GEN ** 0]
    for i in unroll(1, KECCAK_PACK_LOG):
        eq_low *= 1 + chi[GEN ** i] + at[GEN ** i]
    eqs[GEN ** 0] = 1
    eqs[GEN ** 1] = eq_low
    for xt in mul_range(1, pack_g):
        rd = eqs * xt ** 2
        rd_next = rd * GEN ** 2
        rd_next[GEN ** 0] = rd[GEN ** 0] * (1 + at_pack[xt] + last_point[xt])
        rd_next[GEN ** 1] = rd[GEN ** 1] * (1 + at_pack[xt] + point[xt])
    eq_end = eqs * pack_g ** 2
    low_tree = StackBuf(2 ** (KECCAK_PACK_LOG + 1) - 2)
    eqtree_frame(at, low_tree, KECCAK_PACK_LOG, KECCAK_PACK)
    mu_at_low = 0
    for i in unroll(0, KECCAK_PACK):
        mu_at_low += low_tree[2 ** KECCAK_PACK_LOG - 2 + i] * last[GEN ** (KC_MU + i)]
    slot = at * tau_g
    slot_tree = StackBuf(2 ** (QKECCAK_SLOT_LOG + 1) - 2)
    eqtree_frame(slot, slot_tree, QKECCAK_SLOT_LOG, KECCAK_SLOTS_USED)
    last_seg = StackBuf(2 ** (KECCAK_SEG_LOG + 1) - 2)
    eqtree_frame(last_point * pack_g, last_seg, KECCAK_SEG_LOG, 2 ** KECCAK_SEG_LOG)
    in_lanes = HeapBuf(KECCAK_LANES)
    out_lanes = HeapBuf(KECCAK_LANES)
    lane_words = 0
    for lane in unroll(0, KECCAK_LANES):
        lane_acc = 0
        for m in unroll(0, KECCAK_SEGMENTS):
            lane_acc += last_seg[2 ** KECCAK_SEG_LOG - 2 + m] * slot_tree[SLOT_OFF + KECCAK_LANES * m + lane]
        in_lanes[GEN ** lane] = lane_acc
        out_acc = 0
        for m in unroll(0, KECCAK_SEGMENTS - 1):
            out_acc += seg_tree[2 ** KECCAK_SEG_LOG - 2 + m] * slot_tree[SLOT_OFF + KECCAK_LANES * (1 + m) + lane]
        out_lanes[GEN ** lane] = out_acc
        lane_words += out_acc * weights[GEN ** lane]
    in_weights = weights * GEN ** KECCAK_OUT_WORDS
    flag_weights = HeapBuf(KECCAK_N_FLAGS)
    for f in unroll(0, KECCAK_N_FLAGS):
        flag_weights[GEN ** f] = slot_tree[SLOT_OFF + KECCAK_FLAG_SLOT] * in_weights[GEN ** f]
    for g in unroll(0, len(KECCAK_IWIN_FROM)):
        coef = 0
        for e in unroll(KECCAK_IWIN_START[g], KECCAK_IWIN_START[g + 1]):
            coef += in_weights[GEN ** KECCAK_IWIN_WORD[e]] * slot_tree[SLOT_OFF + KECCAK_IWIN_SLOT[e]]
        iwin[GEN ** g] = coef * KECCAK_IWIN_SCALE[g]
    kx = HeapBuf(ZK_KX_SIZE)
    kx[GEN ** ZK_KX_LAST_LANES] = last[GEN ** KC_LANES]
    kx[GEN ** ZK_KX_LAST_LOCAL] = last[GEN ** KC_LOCAL]
    kx[GEN ** ZK_KX_IN_LANES] = in_lanes
    kx[GEN ** ZK_KX_ON_INPUTS] = mu_at_low * eq_end[GEN ** 0]
    kx[GEN ** ZK_KX_ON_INSTANCE] = eq_end[GEN ** 1]
    kx[GEN ** ZK_KX_GAMMA] = gamma
    kx[GEN ** ZK_KX_WORDS] = weights
    kx[GEN ** ZK_KX_OUT_LANES] = out_lanes
    kx[GEN ** ZK_KX_LANE_WORDS] = lane_words
    kx[GEN ** ZK_KX_FLAGS] = flag_weights
    kx[GEN ** ZK_KX_IWIN] = iwin
    lhs = zk_keccak_weigh(slices, kx)
    kdef[GEN ** 0] = kx
    kdef[GEN ** 3] = ks
    d, nn = zk_node(tape, nn, 1, GEN ** ZK_DEFER0, 1, value_r)
    nr = zk_row(rows, nr, lhs + value, d, 1, zero, 0, zero)
    return fs0, cursor, nn, nr, na, nk, m0


def zk_keccak_defer(img, kdef):
    # The Keccak opening's row's deferred image: the slices' keys' images weighed as zk_keccak weighed their parts.
    kx = kdef[GEN ** 0]
    ks = kdef[GEN ** 3]
    keys = HeapBuf(64)
    for z in unroll(0, BASE_FIELD_BITS):
        keys[GEN ** z] = img[ks * GEN ** z]
    img[GEN ** ZK_DEFER0] = zk_keccak_weigh(keys, kx)
    return


@inline
def zk_square(rows, nr, auxc, na, c, r):
    # A hidden value's square: an auxiliary value and its row. Returns the square's part and reference, and the counts.
    a_c = auxc[na]
    a_r = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, c, r, c, r, a_c, a_r)
    return a_c, a_r, nr, na * GEN


def zk_ring_switch(fs0, m0, tape, nn, rows, nr, auxc, na, slices, ks, mapc, zpows):
    # The ring switch over hidden slices (zk::walk's ring_switch): the map's 16 challenges, m0 the first, drawn by
    # the permutation that ended the slices' message; each slice's Psi(v) = sum_b g_b v^(2^b), its squares auxiliary values;
    # then T = sum_p f_p (sum_i z_p^i Psi(s_i))^(2^(8p)), each lift's squares auxiliary values too, p from 7 down.
    # zpows holds z_p^i for p, i: 64 cells a p. Returns a pointer to the sponge, the counts and the target's pair.
    zero = GEN ** ZK_ZERO
    fs0 = squeeze_point_from(fs0, m0, mapc, 2 * RING_MAP_WIDTH)
    psi_c = HeapBuf(BASE_FIELD_BITS)
    psi_r = HeapBuf(BASE_FIELD_BITS)
    for i in unroll(0, BASE_FIELD_BITS):
        pc = slices[GEN ** i]
        pr = ks * GEN ** i
        g0 = mapc[GEN ** RING_MAP_WIDTH]
        acc_c = g0 * pc
        acc_r, nn = zk_node(tape, nn, g0, pr, 0, zero)
        for b in unroll(1, RING_MAP_WIDTH):
            pc, pr, nr, na = zk_square(rows, nr, auxc, na, pc, pr)
            gb = mapc[GEN ** (RING_MAP_WIDTH + b)]
            acc_c = acc_c + gb * pc
            acc_r, nn = zk_node(tape, nn, 1, acc_r, gb, pr)
        psi_c[GEN ** i] = acc_c
        psi_r[GEN ** i] = acc_r
    target_c = 0
    target_r = zero
    for q in unroll(0, RING_MAP_WIDTH):
        p = RING_MAP_WIDTH - 1 - q
        zp = zpows * GEN ** (BASE_FIELD_BITS * p)
        at_c = 0
        at_r = zero
        for i in unroll(0, BASE_FIELD_BITS):
            zi = zp[GEN ** i]
            at_c = at_c + zi * psi_c[GEN ** i]
            at_r, nn = zk_node(tape, nn, 1, at_r, zi, psi_r[GEN ** i])
        for t in unroll(0, RING_MAP_WIDTH * p):
            at_c, at_r, nr, na = zk_square(rows, nr, auxc, na, at_c, at_r)
        fp = mapc[GEN ** p]
        target_c = target_c + fp * at_c
        target_r, nn = zk_node(tape, nn, 1, target_r, fp, at_r)
    return fs0, nn, nr, na, target_c, target_r


@inline
def zk_words(fs0, cursor, out, n: Const):
    # n stream words into out, absorbed, the last ((n - 1) % 4) + 1 left waiting in the returned rate (n > 0).
    sp = fs0
    rate = StackBuf(8)
    for pos in unroll(0, n):
        if pos % 4 == 0:
            if pos != 0:
                sp = fs_perm(sp, rate, 4)
                rate = StackBuf(8)
        value, cursor = fs_next(rate, pos % 4, cursor)
        out[GEN ** pos] = value
    return sp, rate, cursor


def zk_transcript_iv(iv_0, iv_1):
    # zk::execution::transcript_iv: the Keccak-256 of the 32-byte tag, then the program's IV, four whole cells.
    st = StackBuf(2)
    keccak_cells([ZK_TAG_0, ZK_TAG_1, iv_0, iv_1], st)
    return st[0], st[1]




@inline
def zk_store_layer(rec, fs0, cursor, nn, nr, na, nk, vc, vr):
    rec[GEN ** 0] = fs0
    rec[GEN ** 5] = cursor
    rec[GEN ** 6] = nn
    rec[GEN ** 7] = nr
    rec[GEN ** 8] = na
    rec[GEN ** 9] = nk
    for tr in unroll(0, 3):
        rec[GEN ** (10 + tr)] = vc[tr]
        rec[GEN ** (13 + tr)] = vr[tr]
    return


@inline
def zk_store_round(rec, fs0, cursor, nn, nk, claim_c, claim_r):
    rec[GEN ** 0] = fs0
    rec[GEN ** 5] = cursor
    rec[GEN ** 6] = nn
    rec[GEN ** 7] = nk
    rec[GEN ** 8] = claim_c
    rec[GEN ** 9] = claim_r
    return


def zk_eq_rounds(recs, prev, nxt, n_g, tape, tabs, m: Const):
    # log(n_g) eq-weighed rounds from the round record at recs (ZK_RREC): round i sends m hidden scalars t_j and
    # draws x, the claim becoming claim + sum_j t_j (prev_i + x^(j+1)); nxt[i] = x. The last round's
    # record ends at recs * n_g ** ZK_RREC.
    for xi in mul_range(1, n_g):
        rin = recs * xi ** ZK_RREC
        r_nn = rin[GEN ** 6]
        r_nk = rin[GEN ** 7]
        r_cc = rin[GEN ** 8]
        r_cr = rin[GEN ** 9]
        r = prev[xi]
        t = HeapBuf(4)
        x, g0, g_cur = zk_msg(rin[GEN ** 0], rin[GEN ** 5], t, m)
        xp = x
        for j in unroll(0, m):
            w = r + xp
            r_cc = r_cc + w * t[GEN ** j]
            r_cr, r_nn = zk_node(tape, r_nn, 1, r_cr, w, GEN ** ZK_KEY_SLOT * r_nk * GEN ** j)
            xp = xp * x
        nxt[xi] = x
        zk_store_round(rin * GEN ** ZK_RREC, g0, g_cur, r_nn, r_nk * GEN ** m, r_cc, r_cr)
    return 0


def zk_gkr_layer(lin, lout, rreg, prev, nxt, plen_g, tape, rows, auxc, tabs, step: Const, last: Const, root: Const):
    # One layer of zk_gkr, its state read from `lin` and written to `lout`: plen_g = g^(rounds), the eq-weighed
    # rounds over `prev` (the point so far), then the children, 2^step a tree, and y. The root layer takes its combiner
    # from the record; every other draws it.
    m = 2 ** step
    zero = GEN ** ZK_ZERO
    fs0 = lin[GEN ** 0]
    cursor = lin[GEN ** 5]
    nn = lin[GEN ** 6]
    nr = lin[GEN ** 7]
    na = lin[GEN ** 8]
    nk = lin[GEN ** 9]
    if const(root == 1):
        lam = lin[GEN ** 16]
    else:
        first = HeapBuf(2)
        lam, fs0, cursor = zk_msg(fs0, cursor, first, 0)
    lam2 = lam * lam
    claim_c = lin[GEN ** 10] + lam * lin[GEN ** 11] + lam2 * lin[GEN ** 12]
    r1, nn = zk_node(tape, nn, 1, lin[GEN ** 13], lam, lin[GEN ** 14])
    claim_r, nn = zk_node(tape, nn, 1, r1, lam2, lin[GEN ** 15])
    zk_store_round(rreg, fs0, cursor, nn, nk, claim_c, claim_r)
    done = zk_eq_rounds(rreg, prev, nxt * GEN ** step, plen_g, tape, tabs, 2 ** step)
    rl = rreg * plen_g ** ZK_RREC
    fs0 = rl[GEN ** 0]
    cursor = rl[GEN ** 5]
    nn = rl[GEN ** 6]
    nk = rl[GEN ** 7]
    claim_c = rl[GEN ** 8]
    claim_r = rl[GEN ** 9]
    # The children, three trees' m each; their products, auxiliary values; the layer's row.
    kids = HeapBuf(12)
    y0, fs0, cursor = zk_msg(fs0, cursor, kids, 3 * m)
    kr = GEN ** ZK_KEY_SLOT * nk
    nk = nk * GEN ** (3 * m)
    pc = StackBuf(3)
    pr = StackBuf(3)
    for tr in unroll(0, 3):
        p_c = kids[GEN ** (tr * m)]
        p_r = kr * GEN ** (tr * m)
        for k in unroll(1, m):
            a_c = auxc[na]
            a_r = GEN ** ZK_AUX0 * na
            nr = zk_row(rows, nr, p_c, p_r, kids[GEN ** (tr * m + k)], kr * GEN ** (tr * m + k), a_c, a_r)
            na = na * GEN
            p_c = a_c
            p_r = a_r
        pc[tr] = p_c
        pr[tr] = p_r
    e1, nn = zk_node(tape, nn, 1, pr[0], lam, pr[1])
    e2, nn = zk_node(tape, nn, 1, e1, lam2, pr[2])
    d, nn = zk_node(tape, nn, 1, claim_r, 1, e2)
    nr = zk_row(rows, nr, claim_c + pc[0] + lam * pc[1] + lam2 * pc[2], d, 1, zero, 0, zero)
    # y, then each tree's children at it.
    eqs = StackBuf(4)
    if const(step == 1):
        nxt[GEN ** 0] = y0
        eqs[0] = 1 + y0
        eqs[1] = y0
    else:
        fs0 = squeeze_point_from(fs0, y0, nxt, 2)
        y1 = nxt[GEN]
        eqs[0] = (1 + y0) * (1 + y1)
        eqs[1] = y0 * (1 + y1)
        eqs[2] = (1 + y0) * y1
        eqs[3] = y0 * y1
    vc = StackBuf(3)
    vr = StackBuf(3)
    for tr in unroll(0, 3):
        cs = StackBuf(4)
        rs = StackBuf(4)
        for k in unroll(0, m):
            cs[k] = kids[GEN ** (tr * m + k)]
            rs[k] = kr * GEN ** (tr * m + k)
        c, r, nn = zk_mle_pair(tape, nn, cs, rs, eqs, m)
        vc[tr] = c
        vr[tr] = r
    zk_store_layer(lout, fs0, cursor, nn, nr, na, nk, vc, vr)
    return 0


def zk_gkr_root(lrec, rregs, pts, tape, rows, auxc, tabs, odd: Const):
    done = zk_gkr_layer(lrec, lrec * GEN ** ZK_LREC, rregs, pts, pts * GEN ** COUNT_BITS, GEN ** 0, tape, rows, auxc, tabs, 2 - odd, 0, 1)
    return done


def zk_gkr(fs0, cursor, tape, nn, rows, nr, auxc, na, nk, leaves, tabs, depth_g):
    # zk::walk's gkr at depth log(depth_g), 3 <= depth < COUNT_BITS: the root layer (binary for an odd depth), then the radix-
    # four layers in a loop, the last apart. Returns zk_gkr's results and the final point's row.
    assert log(depth_g / GEN ** 3) < COUNT_BITS - 3
    odd_t = HeapBuf(COUNT_BITS)
    nl_t = HeapBuf(COUNT_BITS)
    for d in unroll(0, COUNT_BITS):
        odd_t[GEN ** d] = GEN ** (d % 2)
        nl_t[GEN ** d] = GEN ** ((d + 1) // 2)
    odd_g = odd_t[depth_g]
    nl_g = nl_t[depth_g]
    lrec = HeapBuf((nl_g * GEN) ** ZK_LREC)
    rregs = HeapBuf((nl_g * GEN) ** (ZK_RREC * COUNT_BITS))
    pts = HeapBuf((nl_g * GEN) ** COUNT_BITS)
    first = HeapBuf(2)
    ch, fs0, cursor = zk_msg(fs0, cursor, first, 2)
    k0 = GEN ** ZK_KEY_SLOT * nk
    count_c = first[GEN]
    count_r = k0 * GEN
    nk = nk * GEN ** 2
    vc = StackBuf(3)
    vr = StackBuf(3)
    vc[0] = first[GEN ** 0]
    vc[1] = first[GEN ** 0]
    vc[2] = count_c
    vr[0] = k0
    vr[1] = k0
    vr[2] = count_r
    zk_store_layer(lrec, fs0, cursor, nn, nr, na, nk, vc, vr)
    lrec[GEN ** 16] = ch
    done = match(log(odd_g), range(0, 2), lambda odd: zk_gkr_root(lrec, rregs, pts, tape, rows, auxc, tabs, odd))
    last_g = nl_g / GEN
    for xl in mul_range(GEN, last_g):
        done_l = zk_gkr_layer(lrec * xl ** ZK_LREC, lrec * (xl * GEN) ** ZK_LREC, rregs * xl ** (ZK_RREC * COUNT_BITS), pts * xl ** COUNT_BITS, pts * (xl * GEN) ** COUNT_BITS, xl * xl / odd_g, tape, rows, auxc, tabs, 2, 0, 0)
    done_last = zk_gkr_layer(lrec * last_g ** ZK_LREC, lrec * nl_g ** ZK_LREC, rregs * last_g ** (ZK_RREC * COUNT_BITS), pts * last_g ** COUNT_BITS, pts * nl_g ** COUNT_BITS, last_g * last_g / odd_g, tape, rows, auxc, tabs, 2, 1, 0)
    out = lrec * nl_g ** ZK_LREC
    for tr in unroll(0, 3):
        leaves[GEN ** tr] = out[GEN ** (10 + tr)]
        leaves[GEN ** (3 + tr)] = out[GEN ** (13 + tr)]
    return out[GEN ** 0], out[GEN ** 5], out[GEN ** 6], out[GEN ** 7], out[GEN ** 8], out[GEN ** 9], count_c, count_r, pts * nl_g ** COUNT_BITS




def zk_eq_table(point, out, n_g, g_squares):
    # eqtree at a runtime count n (n_g = g^n >= g): the same layout, level t at offset 2^t - 2, so the eq table of
    # point[0..n) starts at out * g^(2^n - 2). Level t + 1 is level t times 1 + r_t, then level t times r_t.
    r0 = point[GEN ** 0]
    out[GEN ** 0] = 1 + r0
    out[GEN ** 1] = r0
    for xt in mul_range(GEN, n_g):
        half = g_squares[xt]
        prev = out * half * INV_GEN ** 2
        nxt = out * half * half * INV_GEN ** 2
        rt = point[xt]
        one_plus_rt = 1 + rt
        for xi in mul_range(1, half):
            pw = prev[xi]
            nxt[xi] = pw * one_plus_rt
            nxt[xi * half] = pw * rt
    return out * g_squares[n_g] * INV_GEN ** 2

def zk_bus_selectors(zeta, zeta1, g_bus_mu, dims_g, table_rows, g_squares, block_eq_hi, pad_weight, sums):
    # verify_tables' bus placement over the walk's bus point zeta: each block's eq_hi (block_eq_hi, by block), each
    # table's padding weight (pad_weight) with its log certified, and 1 + zeta (zeta1, g_bus_mu cells); each side's
    # eq_hi summed (sums[s]) and over its blocks with public slots (sums[N_GKR_SIDES + s]). The aggregation guest's
    # bytecode is pinned (PROTOCOL_VERSION), so this is a copy, which a test holds line for line to verify_tables.
    #
    # Bus-leaf packing offsets, for the selector certification. Each side's blocks
    # tile its leaf cube, block b at offset_b, and offsets accumulate as
    # g^offset = Π_{earlier} g^(2^κ). The hinted order is certified to be the
    # native one, as certify_placement does for the columns: descending κ, then
    # ascending block index, the guest's per-side block order being the native
    # verifier's (framework blocks, then each table's in table order). The
    # selector loop below pins each block's selector bits against this offset, forcing
    # κ-alignment. Pull's blocks mirror push's and share zeta, so only push and
    # count need offsets (pull's slots go unread).
    kb = StackBuf(N_TABLES + 2)  # kappa_base, in the frame
    kb[0] = 1
    for t in unroll(0, N_TABLES + 1):
        kb[1 + t] = dims_g[GEN ** t]
    # A block group, a run of a side's blocks sharing one kappa source, is consecutive
    # in its side's order, so a hinted order of the groups, certified strictly
    # descending in its rank key (descending κ, then ascending first index: a side's
    # blocks share one base, so the native ascending index), places every block.
    group_side_tab = g_squares * GEN ** SIDE_TAB_AT  # group -> its side (exponent_tables)
    rank_keys = g_squares * GEN ** RANK_KEYS_AT
    group_key = HeapBuf(N_BLOCK_GROUPS)
    group_size = HeapBuf(N_BLOCK_GROUPS)
    group_base = HeapBuf(N_BLOCK_GROUPS)
    group_order = HeapBuf(N_BLOCK_GROUPS)
    hint_witness(group_order[0:N_BLOCK_GROUPS], "block_group_order")
    block_off = StackBuf(N_BLOCKS)  # g^offset per push and count block
    for cert in unroll(0, 2):
        s = COUNT_SIDE * cert  # PUSH_SIDE (0), then COUNT_SIDE (2)
        for gi in unroll(SIDE_GROUP_START[s], SIDE_GROUP_START[s + 1]):
            b0 = BLOCK_GROUP_START[gi]
            kappa_g = kb[BLOCK_KAPPA_SRC[b0]] * GEN ** BLOCK_KAPPA_ADJ[b0]
            group_key[GEN ** gi] = rank_keys[kappa_g] * INV_GEN ** b0
            group_size[GEN ** gi] = g_squares[kappa_g] ** (BLOCK_GROUP_START[gi + 1] - b0)
        g_off = GEN ** 0
        for r in unroll(SIDE_GROUP_START[s], SIDE_GROUP_START[s + 1]):
            gi = group_order[GEN ** r]
            assert log(gi) < N_BLOCK_GROUPS  # a valid group...
            group_side_tab[gi] = s           # ...of THIS side
            key = group_key[gi]
            if r != SIDE_GROUP_START[s]:
                assert log(prev_key / key * INV_GEN) < RANK_KEY_BOUND
            # write-once: a repeat collides (g_off has grown since), so the side's
            # ranks name as many distinct groups of the side as it has, omitting none
            group_base[gi] = g_off
            g_off *= group_size[gi]
            prev_key = key
        for gi in unroll(SIDE_GROUP_START[s], SIDE_GROUP_START[s + 1]):
            b0 = BLOCK_GROUP_START[gi]
            step = g_squares[kb[BLOCK_KAPPA_SRC[b0]] * GEN ** BLOCK_KAPPA_ADJ[b0]]
            block_off[b0] = group_base[GEN ** gi]
            for b in unroll(b0 + 1, BLOCK_GROUP_START[gi + 1]):
                block_off[b] = block_off[b - 1] * step

    # Each table's padding rows: their weight on a claim at zeta[..tau], dispatched on
    # its hinted log height tau, which this certifies: the least holding its rows, or
    # its floor. A table is at most the stack, so tau has an arm.
    # Table t's selector run and its shared tables (below), sized before this function's first call.
    shared_len = StackBuf(N_TABLES)
    shared_eq = StackBuf(N_TABLES)
    shared_g = StackBuf(N_TABLES)
    for t in unroll(0, N_TABLES):
        shared_len[t] = g_bus_mu / kb[2 + t]
        assert log(shared_len[t]) < SIZE_BITS
        len1 = shared_len[t] * GEN
        shared_eq[t] = HeapBuf(len1 ** 8)
        shared_g[t] = HeapBuf(len1 ** 4)
    for t in unroll(0, N_TABLES):
        tau_g = kb[2 + t]
        assert log(tau_g) < N_COLUMN_LOGS
        rows = table_rows[GEN ** t]
        pad_t, lead, rest = match(log(tau_g), range(0, N_COLUMN_LOGS), lambda tau: padding_weight(rows, zeta, tau))
        pad_weight[GEN ** t] = pad_t
        if FLOORS[t] == 0:
            assert lead == 1
            assert rest != 0
        else:
            assert log(tau_g / GEN ** FLOORS[t]) < N_COLUMN_LOGS
            if tau_g != GEN ** FLOORS[t]:
                assert lead == 1
                assert rest != 0
    idxc_tab = HeapBuf(SIZE_BITS)  # INDEX_MLE_FACTORS[t] = 1 + g^(2^t)
    for t in unroll(0, SIZE_BITS):
        idxc_tab[GEN ** t] = INDEX_MLE_FACTORS[t]
    zeta1_done = match(log(g_bus_mu), range(0, SIZE_BITS), lambda n: plus_one_run(zeta1, zeta, n))  # a match needs a target
    # A block sized by table t's tau (kappa source 2 + t, unadjusted) has
    # block_kappa = kappa_base[2 + t] = dims_g[t + 1] (verify_sub), so all of one
    # table's blocks walk the same selector run and read the same tables.
    # A run of n = 4q + r coordinates fills 32q eq cells and 16q g cells, then at
    # most 2^(r+1) - 2 and 2^r: 8(n + 1) and 4(n + 1) bound them.
    for t in unroll(0, N_TABLES):
        tau_g = kb[2 + t]
        shared_selector_tables(shared_eq[t], shared_g[t], zeta * tau_g, zeta1 * tau_g, g_squares * tau_g, shared_len[t])
    for s in unroll(0, N_GKR_SIDES):
        selector_sum = 0
        public_eq = 0
        for b in unroll(SIDE_BLOCK_START[s], SIDE_BLOCK_START[s + 1]):
            block_has_public = 0
            kappa_g = kb[BLOCK_KAPPA_SRC[b]] * GEN ** BLOCK_KAPPA_ADJ[b]
            # Every certified log is under SIZE_BITS (log_mem below COUNT_BITS, a tau
            # below N_COLUMN_LOGS), so only an adjusted one needs bounding.
            if const(BLOCK_KAPPA_SRC[b] != 0):
                if const(BLOCK_KAPPA_ADJ[b] != 0):
                    assert log(kappa_g) < SIZE_BITS
            if s == PULL_SIDE:
                eq_hi = block_eq_hi[GEN ** (b - SIDE_BLOCK_START[PULL_SIDE])]
            else:
                # eq_hi over the ζ coords above κ against the selector bits, whose
                # run is mu_s − κ = g^mu_s / g^κ long. Selector bits = offset >> κ:
                # advice-decompose the offset and read it shifted by κ. Rebuilding
                # g^offset from those high bits alone (weights g^(2^(κ+k))) and
                # asserting it equals block_off_g pins the bits AND the κ-alignment
                # in one shot; the low κ bit cells are written but never read.
                shared = 0
                if const(BLOCK_KAPPA_SRC[b] // 2 != 0):
                    if const(BLOCK_KAPPA_ADJ[b] == 0):
                        shared = 1
                if const(shared == 1):
                    t = BLOCK_KAPPA_SRC[b] - 2
                    digits = HeapBuf(SEL_TAB_NIBBLES)
                    hint_decompose_digits_exponent(digits, block_off[b], SIZE_BITS, SEL_TAB_NIBBLES, 4, kb[2 + t])
                    len_g = shared_len[t]
                    tab_eq = shared_eq[t]
                    tab_g = shared_g[t]
                    eq_hi, goff = match(log(len_g), range(0, SIZE_BITS), lambda n: block_selector_tab(digits, tab_eq, tab_g, n))
                else:
                    sel_len_g = g_bus_mu / kappa_g  # g^(mu - κ)
                    assert log(sel_len_g) < SIZE_BITS
                    offset_bits = HeapBuf(GEN ** SIZE_BITS)
                    hint_decompose_bits_exponent(offset_bits, block_off[b], SIZE_BITS)
                    sel_bits = offset_bits * kappa_g
                    zeta1_hi = zeta1 * kappa_g
                    idxc_hi = idxc_tab * kappa_g
                    eq_hi, goff = match(log(sel_len_g), range(0, SIZE_BITS), lambda n: block_selector(sel_bits, zeta1_hi, idxc_hi, n))
                assert goff == block_off[b]  # bits == offset >> κ, κ-aligned
            selector_sum += eq_hi
            block_eq_hi[GEN ** b] = eq_hi
            if BLOCK_TABLE[b] == NO_TABLE:
                for i in unroll(0, BLOCK_COORD_COUNT[b]):
                    if COORD_TYPE[BLOCK_COORD_OFF[b] + i] == COORD_KIND_PUBLIC:
                        block_has_public = 1
            if const(block_has_public == 1):
                public_eq += eq_hi
        sums[GEN ** s] = selector_sum
        sums[GEN ** (N_GKR_SIDES + s)] = public_eq
    return




def zk_data_weight(g_squares, zeta, chi, rm, g_bus_mu, g_zc_n, g_log_mem, tau_keccak_g, kappa_base, lam_cl, col_offsets, z_vals, c_table, point, point1, inner_total):
    # check_opening_terminal's weight of the data's claims, copied (the aggregation guest's bytecode is pinned, and a
    # test holds this to it line for line), without its OOD claim and its check: the ring-switched claim at lam_cl^0,
    # pool claim j at lam_cl^(j + 1), at `point`, zero past the stack's coordinates but for x's upper half. Returns the
    # weighted sum, inner_total added. zk::opening's data weight is lam_cl = beta times it.
    # Evaluate each transparent weight at the complete point in witness order.
    # A claim is its low point followed by the certified column's selector bits;
    # a q_keccak lane puts its slot's bits between the two.
    # point1 = 1 + point holds each coordinate's eq factor against a zero bit.
    zeta_eq_chain = HeapBuf(SIZE_BITS + 1)
    eq_prefix_chain(zeta_eq_chain, 1, zeta, point1, g_bus_mu)
    chi_eq_chain = HeapBuf(SIZE_BITS + 1)
    eq_prefix_chain(chi_eq_chain, 1, chi, point1, g_zc_n)
    slot_point = point * tau_keccak_g
    slot_point1 = point1 * tau_keccak_g
    pi_chain = HeapBuf(SIZE_BITS + 1)
    pi_chain[GEN ** 0] = 1
    pi_chain[GEN ** 1] = rm + point1[GEN ** 0]
    for xk in mul_range(GEN, g_log_mem):
        pi_chain[xk * GEN] = pi_chain[xk] * point1[xk]
    pi_eq = pi_chain[g_log_mem]

    # Every low dimension here is a certified log at a baked kappa source, as
    # certify_placement derives the columns'.
    kb = StackBuf(N_TABLES + 2)
    for i in unroll(0, N_TABLES + 2):
        kb[i] = kappa_base[GEN ** i]
    sel_eq = selector_tables(point, point1)
    sel_g = g_squares * GEN ** SIZE_BITS  # exponent_tables' constant nibble shares
    selectors = StackBuf(N_COMMITTED_COLS)
    for c in unroll(0, N_COMMITTED_COLS):
        offset = col_offsets[GEN ** c]
        kappa_g = kb[COL_KAPPA_SRC[c]] * GEN ** COL_KAPPA_ADJ[c]
        selectors[c] = match(log(kappa_g), range(0, N_COLUMN_LOGS), lambda kappa: column_selector(offset, sel_eq, sel_g, kappa))

    inner_sum = inner_total
    lam_pow = lam_cl  # the pool's powers, as verify_sub batched it
    for j in unroll(0, N_CLAIMS):
        if CLAIM_POINT_BUF[j] != POINT_BUF_KECCAK_OUT:
            col = CLAIM_COMMITTED_COL[j]
            cplen_g = kb[CLAIM_KAPPA_SRC[j]] * GEN ** CLAIM_KAPPA_ADJ[j]
            nlow_adj = CLAIM_KAPPA_ADJ[j]
            if CLAIM_POINT_BUF[j] == POINT_BUF_PI:
                low_eq = pi_eq
            if CLAIM_POINT_BUF[j] == POINT_BUF_ZETA:
                low_eq = zeta_eq_chain[cplen_g]
            if CLAIM_POINT_BUF[j] == POINT_BUF_RHO:
                low_eq = chi_eq_chain[cplen_g]
            if CLAIM_POINT_BUF[j] == POINT_BUF_QKECCAK_RHO:
                # Top bit first, so claims sharing high slot bits share partial products.
                slot_eq = GEN ** 0
                for kk in unroll(0, QKECCAK_SLOT_LOG):
                    k = QKECCAK_SLOT_LOG - 1 - kk
                    if CLAIM_QKECCAK_SLOT_BITS[QKECCAK_SLOT_LOG * j + k] == 1:
                        slot_factor = slot_point[GEN ** k]
                    else:
                        slot_factor = slot_point1[GEN ** k]
                    if kk == 0:
                        slot_eq = slot_factor
                    else:
                        slot_eq *= slot_factor
                low_eq = slot_eq * chi_eq_chain[cplen_g]
                nlow_adj = CLAIM_KAPPA_ADJ[j] + QKECCAK_SLOT_LOG
            # The claim's low dimension is its column's kappa: by construction when
            # the two share a kappa source, else checked.
            if const(CLAIM_KAPPA_SRC[j] != COL_KAPPA_SRC[col]):
                assert kb[CLAIM_KAPPA_SRC[j]] * GEN ** nlow_adj == kb[COL_KAPPA_SRC[col]] * GEN ** COL_KAPPA_ADJ[col]
            else:
                if const(nlow_adj != COL_KAPPA_ADJ[col]):
                    assert kb[CLAIM_KAPPA_SRC[j]] * GEN ** nlow_adj == kb[COL_KAPPA_SRC[col]] * GEN ** COL_KAPPA_ADJ[col]
            inner_sum += lam_pow * low_eq * selectors[col]
            lam_pow *= lam_cl
    lam_out = lam_pow

    # The Keccak reduction's claim on q_keccak, over the whole column and
    # ring-switched: it leads the batch at lam_cl^0.
    # A lane claim's low point is tau_keccak long, the kappa check above holding it
    # to this column.
    qkeccakv_g = tau_keccak_g * GEN ** QKECCAK_SLOT_LOG
    if const(COL_KAPPA_SRC[QKECCAK_COMMITTED_COL] != TABLE_KECCAK + 2):
        assert qkeccakv_g == kb[COL_KAPPA_SRC[QKECCAK_COMMITTED_COL]] * GEN ** COL_KAPPA_ADJ[QKECCAK_COMMITTED_COL]
    else:
        if const(COL_KAPPA_ADJ[QKECCAK_COMMITTED_COL] != QKECCAK_SLOT_LOG):
            assert qkeccakv_g == kb[COL_KAPPA_SRC[QKECCAK_COMMITTED_COL]] * GEN ** COL_KAPPA_ADJ[QKECCAK_COMMITTED_COL]
    inner_sum += ring_switch_weight(z_vals, point1, c_table, qkeccakv_g) * selectors[QKECCAK_COMMITTED_COL]
    return inner_sum


# ================================== the merged opening ==================================
# zk::opening::Opening::verify after the outer proof: beta, the masks' sums and alpha, the sumcheck over x, u, the
# terminal check, then leanPCS's opening of C (guests/lean_pcs.py, spliced before this file's functions).


def zk_c_table(mapc, c_table):
    # The ring map as a Frobenius sum (verify_sub's c_table): c_(8p+b) = f_p g_b^(2^(8p)), f the map's first
    # RING_MAP_WIDTH challenges and g its last.
    for b in unroll(0, RING_MAP_WIDTH):
        power = mapc[GEN ** (RING_MAP_WIDTH + b)]
        for p in unroll(0, RING_MAP_WIDTH):
            c_table[GEN ** (RING_MAP_WIDTH * p + b)] = mapc[GEN ** p] * power
            if const(p + 1 != RING_MAP_WIDTH):
                for t in unroll(0, RING_MAP_WIDTH):
                    power = power * power
    return


def zk_outer_image_rt(img, eqr, gamma, lam, pt, rows_image, n_rows_g, lr_g):
    # zk_outer_image at a runtime row log, lr_g = g^lr: the rows', the dummy rows' and lambda times the mask's images.
    dummies = eqr * n_rows_g
    gamma2 = gamma * gamma
    image = rows_image
    for d in unroll(0, 2):
        e = dummies[GEN ** d]
        image += e * (img[GEN ** (3 * d)] + gamma * img[GEN ** (3 * d + 1)] + gamma2 * img[GEN ** (3 * d + 2)])
    chain = HeapBuf(lr_g * GEN)
    chain[GEN ** 0] = img[GEN ** ZK_MASK_SLOT]
    mask1 = img * GEN ** (ZK_MASK_SLOT + 1)
    for xi in mul_range(1, lr_g):
        ri = pt[xi]
        coef = mask1 * xi * xi
        chain[xi * GEN] = chain[xi] + ri * (coef[GEN ** 0] + ri * coef[GEN])
    return image + lam * chain[lr_g]


def zk_rounds(sp, cursor, claim, rho, n_g):
    # log(n_g) plain degree-2 rounds (zk::opening's sumcheck over x): the challenges to rho. Returns the sponge's
    # pointer, the cursor and the claim left.
    recs = HeapBuf((n_g * GEN) ** 3)
    recs[GEN ** 0] = sp
    recs[GEN ** 1] = cursor
    recs[GEN ** 2] = claim
    for xr in mul_range(1, n_g):
        rin = recs * xr ** 3
        f0, cur, nxt, r = plain_round(rin[GEN ** 0], rin[GEN ** 1], rin[GEN ** 2])
        rho[xr] = r
        rout = rin * GEN ** 3
        rout[GEN ** 0] = f0
        rout[GEN ** 1] = cur
        rout[GEN ** 2] = nxt
    rl = recs * n_g ** 3
    return rl[GEN ** 0], rl[GEN ** 1], rl[GEN ** 2]


def zk_pcs_at(root_0, root_1, ood_0, ood_1, point, value, tabs, gmv, rate_sel, stack: Const, rate: Const):
    # pcs_verify of C's claim at one accepted shape, which must be the proof's: its stack log (gmv = g^stack_log) and
    # its rate exponent (rate_sel = g^(rate - 1)); C has stack + 3 variables.
    assert gmv == GEN ** stack
    assert rate_sel == GEN ** (rate - 1)
    iv_0, iv_1 = pcs_verify(root_0, root_1, ood_0, ood_1, point, value, tabs, stack + 3, rate)
    return 0


# ---- zk_hidden_walk: written by crates/zk/tests/walk_guest.rs (ZW_BLESS=1), held to it ----
# The hidden section's walk, the bus through the ring switch, after the commitments' read (the seam): it leaves
# the sponge, the cursor and the counts nn, nr, na, nk, then the ring switch's target's part and reference, in
# `state`, and the fresh bytecode claim, its point then its value, in `claim`.
def zk_hidden_walk(f0, cursor, w0, g_bus_mu, g_log_mem, dims, trows, kbase, g_squares, tabs, auxc, tape, rows, kdef, state, claim):
    slot = HeapBuf(4)
    leaves = HeapBuf(6)
    wts = HeapBuf(17)
    mm = HeapBuf(8)
    bcr = HeapBuf(2)
    xp = HeapBuf(ZK_POWERS)
    chs = HeapBuf(SIZE_BITS)
    cols = HeapBuf(ZK_COLS)
    chi = HeapBuf(SIZE_BITS)
    zcp = HeapBuf(const(SIZE_BITS + 1))
    zpe = HeapBuf(const(SIZE_BITS + 1))
    z_vals = HeapBuf(const(2 * QKECCAK_VARS_CAP))
    slices = HeapBuf(64)
    mapc = HeapBuf(16)
    zpows = HeapBuf(512)
    f0 = squeeze_point_from(f0, w0, wts, 17)
    beta = wts[GEN ** 16]
    nn = GEN ** 0
    nr = GEN ** 0
    na = GEN ** 0
    nk = GEN ** 0
    zero = GEN ** ZK_ZERO
    f0, cursor, nn, nr, na, nk, cnt_c, cnt_r, bp = zk_gkr(f0, cursor, tape, nn, rows, nr, auxc, na, nk, leaves, tabs, g_bus_mu)
    nr = zk_row(rows, nr, cnt_c, cnt_r, auxc[na], GEN ** ZK_AUX0 * na, 1, zero)
    na = na * GEN
    km = GEN ** ZK_KEY_SLOT * nk
    nk = nk * GEN ** 5
    x, f0, cursor = zk_msg(f0, cursor, mm, 8)
    share = mm[GEN ** 5]
    slot[GEN ** 0] = x
    bc = mm[GEN ** 6] + x * (share + mm[GEN ** 7] + x * mm[GEN ** 7])
    x, f0, cursor = zk_msg(f0, cursor, bcr, 2)
    slot[GEN ** 1] = x
    bc = bcr[GEN ** 0] + x * (bc + bcr[GEN] + x * bcr[GEN])
    bcr = HeapBuf(2)
    x, f0, cursor = zk_msg(f0, cursor, bcr, 2)
    slot[GEN ** 2] = x
    bc = bcr[GEN ** 0] + x * (bc + bcr[GEN] + x * bcr[GEN])
    bcr = HeapBuf(2)
    x, f0, cursor = zk_msg(f0, cursor, bcr, 2)
    slot[GEN ** 3] = x
    bc = bcr[GEN ** 0] + x * (bc + bcr[GEN] + x * bcr[GEN])
    bcr = HeapBuf(2)
    bcvb = HeapBuf(1)
    xi, f0, cursor = zk_msg(f0, cursor, bcvb, 1)
    bcv = bcvb[GEN ** 0]
    sw = 0
    sw = sw + wts[GEN ** 0] * (1 + slot[GEN ** 0]) * (1 + slot[GEN ** 1]) * (1 + slot[GEN ** 2]) * (1 + slot[GEN ** 3])
    sw = sw + wts[GEN ** 1] * slot[GEN ** 0] * (1 + slot[GEN ** 1]) * (1 + slot[GEN ** 2]) * (1 + slot[GEN ** 3])
    sw = sw + wts[GEN ** 2] * (1 + slot[GEN ** 0]) * slot[GEN ** 1] * (1 + slot[GEN ** 2]) * (1 + slot[GEN ** 3])
    sw = sw + wts[GEN ** 3] * slot[GEN ** 0] * slot[GEN ** 1] * (1 + slot[GEN ** 2]) * (1 + slot[GEN ** 3])
    sw = sw + wts[GEN ** 4] * (1 + slot[GEN ** 0]) * (1 + slot[GEN ** 1]) * slot[GEN ** 2] * (1 + slot[GEN ** 3])
    sw = sw + wts[GEN ** 5] * slot[GEN ** 0] * (1 + slot[GEN ** 1]) * slot[GEN ** 2] * (1 + slot[GEN ** 3])
    sw = sw + wts[GEN ** 6] * (1 + slot[GEN ** 0]) * slot[GEN ** 1] * slot[GEN ** 2] * (1 + slot[GEN ** 3])
    sw = sw + wts[GEN ** 7] * slot[GEN ** 0] * slot[GEN ** 1] * slot[GEN ** 2] * (1 + slot[GEN ** 3])
    sw = sw + wts[GEN ** 8] * (1 + slot[GEN ** 0]) * (1 + slot[GEN ** 1]) * (1 + slot[GEN ** 2]) * slot[GEN ** 3]
    sw = sw + wts[GEN ** 9] * slot[GEN ** 0] * (1 + slot[GEN ** 1]) * (1 + slot[GEN ** 2]) * slot[GEN ** 3]
    sw = sw + wts[GEN ** 10] * (1 + slot[GEN ** 0]) * slot[GEN ** 1] * (1 + slot[GEN ** 2]) * slot[GEN ** 3]
    sw = sw + wts[GEN ** 11] * slot[GEN ** 0] * slot[GEN ** 1] * (1 + slot[GEN ** 2]) * slot[GEN ** 3]
    sw = sw + wts[GEN ** 12] * (1 + slot[GEN ** 0]) * (1 + slot[GEN ** 1]) * slot[GEN ** 2] * slot[GEN ** 3]
    sw = sw + wts[GEN ** 13] * slot[GEN ** 0] * (1 + slot[GEN ** 1]) * slot[GEN ** 2] * slot[GEN ** 3]
    sw = sw + wts[GEN ** 14] * (1 + slot[GEN ** 0]) * slot[GEN ** 1] * slot[GEN ** 2] * slot[GEN ** 3]
    sw = sw + wts[GEN ** 15] * slot[GEN ** 0] * slot[GEN ** 1] * slot[GEN ** 2] * slot[GEN ** 3]
    assert bc == bcv * sw
    midx = match(log(g_log_mem), range(0, SIZE_BITS), lambda k: zk_index_mle(bp, k))
    bidx = zk_index_mle(bp, BYTECODE_LOG)
    m0 = mm[GEN ** 0]
    m1 = mm[GEN ** 1]
    m2 = mm[GEN ** 2]
    mf = mm[GEN ** 3]
    bf = mm[GEN ** 4]
    w0 = wts[GEN ** 0]
    w1 = wts[GEN ** 1]
    w2 = wts[GEN ** 2]
    w3 = wts[GEN ** 3]
    w4 = wts[GEN ** 4]
    w5 = wts[GEN ** 5]
    fc0 = w0 * 1 + w1 + w2
    fc1 = w0 * 2 + w1 * midx + w2 + w3 * m0 + w4 * m1 + w5 * m2
    fr1a, nn = zk_node(tape, nn, w3, km, w4, km * GEN)
    fr1, nn = zk_node(tape, nn, 1, fr1a, w5, km * GEN ** 2)
    fc2 = w0 * 4 + w1 * bidx + w2 + share
    gc0 = w0 * 1 + w1 * GEN ** const(2 ** BYTECODE_LOG - 1) + w2
    gc1 = w0 * 2 + w1 * midx + w2 * mf + w3 * m0 + w4 * m1 + w5 * m2
    gr1a, nn = zk_node(tape, nn, w2, km * GEN ** 3, w3, km)
    gr1b, nn = zk_node(tape, nn, 1, gr1a, w4, km * GEN)
    gr1, nn = zk_node(tape, nn, 1, gr1b, w5, km * GEN ** 2)
    gc2 = w0 * 4 + w1 * bidx + w2 * bf + share
    gr2, nn = zk_node(tape, nn, w2, km * GEN ** 4, 0, zero)
    zeta1 = HeapBuf(SIZE_BITS)
    beh = HeapBuf(N_BLOCKS)
    pwt = HeapBuf(N_TABLES)
    bsums = HeapBuf(const(2 * N_GKR_SIDES))
    zk_bus_selectors(bp, zeta1, g_bus_mu, dims, trows, g_squares, beh, pwt, bsums)
    totals = HeapBuf(6)
    tc = leaves[GEN ** 0] + 1
    tr = leaves[GEN ** 3]
    sel_0_0 = beh[GEN ** 0]
    tc = tc + sel_0_0 * (beta + fc0 + 1)
    sel_0_1 = beh[GEN ** 1]
    tc = tc + sel_0_1 * (beta + fc1 + 1)
    tr, nn = zk_node(tape, nn, 1, tr, sel_0_1, fr1)
    sel_0_2 = beh[GEN ** 2]
    tc = tc + sel_0_2 * (beta + fc2 + 1)
    tsel_0_0 = beh[GEN ** 3]
    tc = tc + tsel_0_0 * (1 + pwt[GEN ** 0] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_0_1 = beh[GEN ** 4]
    tc = tc + tsel_0_1 * (1 + pwt[GEN ** 0] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 1 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0))
    tsel_0_2 = beh[GEN ** 5]
    tc = tc + tsel_0_2 * (1 + pwt[GEN ** 0] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_3 = beh[GEN ** 6]
    tc = tc + tsel_0_3 * (1 + pwt[GEN ** 0] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_4 = beh[GEN ** 7]
    tc = tc + tsel_0_4 * (1 + pwt[GEN ** 0] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_5 = beh[GEN ** 8]
    tc = tc + tsel_0_5 * (1 + pwt[GEN ** 1] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_0_6 = beh[GEN ** 9]
    tc = tc + tsel_0_6 * (1 + pwt[GEN ** 1] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 2 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0))
    tsel_0_7 = beh[GEN ** 10]
    tc = tc + tsel_0_7 * (1 + pwt[GEN ** 1] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_8 = beh[GEN ** 11]
    tc = tc + tsel_0_8 * (1 + pwt[GEN ** 1] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_9 = beh[GEN ** 12]
    tc = tc + tsel_0_9 * (1 + pwt[GEN ** 1] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_10 = beh[GEN ** 13]
    tc = tc + tsel_0_10 * (1 + pwt[GEN ** 2] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_0_11 = beh[GEN ** 14]
    tc = tc + tsel_0_11 * (1 + pwt[GEN ** 2] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 4 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0))
    tsel_0_12 = beh[GEN ** 15]
    tc = tc + tsel_0_12 * (1 + pwt[GEN ** 2] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_13 = beh[GEN ** 16]
    tc = tc + tsel_0_13 * (1 + pwt[GEN ** 3] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_0_14 = beh[GEN ** 17]
    tc = tc + tsel_0_14 * (1 + pwt[GEN ** 3] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 8 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0))
    tsel_0_15 = beh[GEN ** 18]
    tc = tc + tsel_0_15 * (1 + pwt[GEN ** 3] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_16 = beh[GEN ** 19]
    tc = tc + tsel_0_16 * (1 + pwt[GEN ** 3] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_17 = beh[GEN ** 20]
    tc = tc + tsel_0_17 * (1 + pwt[GEN ** 3] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_18 = beh[GEN ** 21]
    tc = tc + tsel_0_18 * (1 + pwt[GEN ** 4] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_0_19 = beh[GEN ** 22]
    tc = tc + tsel_0_19 * (1 + pwt[GEN ** 4] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 16 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0))
    tsel_0_20 = beh[GEN ** 23]
    tc = tc + tsel_0_20 * (1 + pwt[GEN ** 4] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_21 = beh[GEN ** 24]
    tc = tc + tsel_0_21 * (1 + pwt[GEN ** 4] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_22 = beh[GEN ** 25]
    tc = tc + tsel_0_22 * (1 + pwt[GEN ** 4] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_23 = beh[GEN ** 26]
    tc = tc + tsel_0_23 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_0_24 = beh[GEN ** 27]
    tc = tc + tsel_0_24 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 32 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0 + wts[GEN ** 9] * 0 + wts[GEN ** 10] * 0 + wts[GEN ** 11] * 0 + wts[GEN ** 12] * 0 + wts[GEN ** 13] * 0 + wts[GEN ** 14] * 0))
    tsel_0_25 = beh[GEN ** 28]
    tc = tc + tsel_0_25 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_26 = beh[GEN ** 29]
    tc = tc + tsel_0_26 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_27 = beh[GEN ** 30]
    tc = tc + tsel_0_27 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_28 = beh[GEN ** 31]
    tc = tc + tsel_0_28 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_29 = beh[GEN ** 32]
    tc = tc + tsel_0_29 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_30 = beh[GEN ** 33]
    tc = tc + tsel_0_30 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_31 = beh[GEN ** 34]
    tc = tc + tsel_0_31 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_32 = beh[GEN ** 35]
    tc = tc + tsel_0_32 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_33 = beh[GEN ** 36]
    tc = tc + tsel_0_33 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_34 = beh[GEN ** 37]
    tc = tc + tsel_0_34 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_35 = beh[GEN ** 38]
    tc = tc + tsel_0_35 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_36 = beh[GEN ** 39]
    tc = tc + tsel_0_36 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_37 = beh[GEN ** 40]
    tc = tc + tsel_0_37 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_38 = beh[GEN ** 41]
    tc = tc + tsel_0_38 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_39 = beh[GEN ** 42]
    tc = tc + tsel_0_39 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_40 = beh[GEN ** 43]
    tc = tc + tsel_0_40 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_41 = beh[GEN ** 44]
    tc = tc + tsel_0_41 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_42 = beh[GEN ** 45]
    tc = tc + tsel_0_42 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 17376452488221285863 + wts[GEN ** 4] * 9571781953733019530 + wts[GEN ** 5] * 0))
    tsel_0_43 = beh[GEN ** 46]
    tc = tc + tsel_0_43 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 15391093639620504046 + wts[GEN ** 4] * 13624874521033984333 + wts[GEN ** 5] * 0))
    tsel_0_44 = beh[GEN ** 47]
    tc = tc + tsel_0_44 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 10027350355371872343 + wts[GEN ** 4] * 18417369716475457492 + wts[GEN ** 5] * 0))
    tsel_0_45 = beh[GEN ** 48]
    tc = tc + tsel_0_45 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 10448040663659726788 + wts[GEN ** 4] * 10113917136857017974 + wts[GEN ** 5] * 0))
    tsel_0_46 = beh[GEN ** 49]
    tc = tc + tsel_0_46 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 12479658147685402012 + wts[GEN ** 4] * 3500241080921619556 + wts[GEN ** 5] * 0))
    tsel_0_47 = beh[GEN ** 50]
    tc = tc + tsel_0_47 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 16959053435453822517 + wts[GEN ** 4] * 12224711289652453635 + wts[GEN ** 5] * 0))
    tsel_0_48 = beh[GEN ** 51]
    tc = tc + tsel_0_48 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 9342009439668884831 + wts[GEN ** 4] * 4879704952849025062 + wts[GEN ** 5] * 0))
    tsel_0_49 = beh[GEN ** 52]
    tc = tc + tsel_0_49 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 140226327413610143 + wts[GEN ** 4] * 424854978622500449 + wts[GEN ** 5] * 0))
    tsel_0_50 = beh[GEN ** 53]
    tc = tc + tsel_0_50 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 7259519967065370866 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_0_51 = beh[GEN ** 54]
    tc = tc + tsel_0_51 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 7004910057750291985 + wts[GEN ** 4] * 13293599522548616907 + wts[GEN ** 5] * 0))
    tsel_0_52 = beh[GEN ** 55]
    tc = tc + tsel_0_52 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 10105770293752443592 + wts[GEN ** 4] * 10668034807192757780 + wts[GEN ** 5] * 0))
    tsel_0_53 = beh[GEN ** 56]
    tc = tc + tsel_0_53 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 1747952066141424100 + wts[GEN ** 4] * 1654286879329379778 + wts[GEN ** 5] * 0))
    tsel_0_54 = beh[GEN ** 57]
    tc = tc + tsel_0_54 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 8500057116360352059 + wts[GEN ** 4] * 16929593379567477321 + wts[GEN ** 5] * 0))
    totals[GEN ** 0] = tc
    totals[GEN ** 3] = tr
    tc = leaves[GEN ** 1] + 1
    tr = leaves[GEN ** 4]
    sel_1_0 = beh[GEN ** 58]
    tc = tc + sel_1_0 * (beta + gc0 + 1)
    sel_1_1 = beh[GEN ** 59]
    tc = tc + sel_1_1 * (beta + gc1 + 1)
    tr, nn = zk_node(tape, nn, 1, tr, sel_1_1, gr1)
    sel_1_2 = beh[GEN ** 60]
    tc = tc + sel_1_2 * (beta + gc2 + 1)
    tr, nn = zk_node(tape, nn, 1, tr, sel_1_2, gr2)
    tsel_1_0 = beh[GEN ** 61]
    tc = tc + tsel_1_0 * (1 + pwt[GEN ** 0] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_1_1 = beh[GEN ** 62]
    tc = tc + tsel_1_1 * (1 + pwt[GEN ** 0] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 1 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0))
    tsel_1_2 = beh[GEN ** 63]
    tc = tc + tsel_1_2 * (1 + pwt[GEN ** 0] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_3 = beh[GEN ** 64]
    tc = tc + tsel_1_3 * (1 + pwt[GEN ** 0] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_4 = beh[GEN ** 65]
    tc = tc + tsel_1_4 * (1 + pwt[GEN ** 0] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_5 = beh[GEN ** 66]
    tc = tc + tsel_1_5 * (1 + pwt[GEN ** 1] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_1_6 = beh[GEN ** 67]
    tc = tc + tsel_1_6 * (1 + pwt[GEN ** 1] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 2 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0))
    tsel_1_7 = beh[GEN ** 68]
    tc = tc + tsel_1_7 * (1 + pwt[GEN ** 1] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_8 = beh[GEN ** 69]
    tc = tc + tsel_1_8 * (1 + pwt[GEN ** 1] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_9 = beh[GEN ** 70]
    tc = tc + tsel_1_9 * (1 + pwt[GEN ** 1] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_10 = beh[GEN ** 71]
    tc = tc + tsel_1_10 * (1 + pwt[GEN ** 2] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_1_11 = beh[GEN ** 72]
    tc = tc + tsel_1_11 * (1 + pwt[GEN ** 2] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 4 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0))
    tsel_1_12 = beh[GEN ** 73]
    tc = tc + tsel_1_12 * (1 + pwt[GEN ** 2] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_13 = beh[GEN ** 74]
    tc = tc + tsel_1_13 * (1 + pwt[GEN ** 3] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_1_14 = beh[GEN ** 75]
    tc = tc + tsel_1_14 * (1 + pwt[GEN ** 3] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 8 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0))
    tsel_1_15 = beh[GEN ** 76]
    tc = tc + tsel_1_15 * (1 + pwt[GEN ** 3] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_16 = beh[GEN ** 77]
    tc = tc + tsel_1_16 * (1 + pwt[GEN ** 3] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_17 = beh[GEN ** 78]
    tc = tc + tsel_1_17 * (1 + pwt[GEN ** 3] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_18 = beh[GEN ** 79]
    tc = tc + tsel_1_18 * (1 + pwt[GEN ** 4] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_1_19 = beh[GEN ** 80]
    tc = tc + tsel_1_19 * (1 + pwt[GEN ** 4] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 16 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0))
    tsel_1_20 = beh[GEN ** 81]
    tc = tc + tsel_1_20 * (1 + pwt[GEN ** 4] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_21 = beh[GEN ** 82]
    tc = tc + tsel_1_21 * (1 + pwt[GEN ** 4] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_22 = beh[GEN ** 83]
    tc = tc + tsel_1_22 * (1 + pwt[GEN ** 4] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_23 = beh[GEN ** 84]
    tc = tc + tsel_1_23 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 1 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0))
    tsel_1_24 = beh[GEN ** 85]
    tc = tc + tsel_1_24 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 4 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 32 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0 + wts[GEN ** 6] * 0 + wts[GEN ** 7] * 0 + wts[GEN ** 8] * 0 + wts[GEN ** 9] * 0 + wts[GEN ** 10] * 0 + wts[GEN ** 11] * 0 + wts[GEN ** 12] * 0 + wts[GEN ** 13] * 0 + wts[GEN ** 14] * 0))
    tsel_1_25 = beh[GEN ** 86]
    tc = tc + tsel_1_25 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_26 = beh[GEN ** 87]
    tc = tc + tsel_1_26 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_27 = beh[GEN ** 88]
    tc = tc + tsel_1_27 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_28 = beh[GEN ** 89]
    tc = tc + tsel_1_28 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_29 = beh[GEN ** 90]
    tc = tc + tsel_1_29 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_30 = beh[GEN ** 91]
    tc = tc + tsel_1_30 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_31 = beh[GEN ** 92]
    tc = tc + tsel_1_31 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_32 = beh[GEN ** 93]
    tc = tc + tsel_1_32 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_33 = beh[GEN ** 94]
    tc = tc + tsel_1_33 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_34 = beh[GEN ** 95]
    tc = tc + tsel_1_34 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_35 = beh[GEN ** 96]
    tc = tc + tsel_1_35 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_36 = beh[GEN ** 97]
    tc = tc + tsel_1_36 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_37 = beh[GEN ** 98]
    tc = tc + tsel_1_37 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_38 = beh[GEN ** 99]
    tc = tc + tsel_1_38 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_39 = beh[GEN ** 100]
    tc = tc + tsel_1_39 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_40 = beh[GEN ** 101]
    tc = tc + tsel_1_40 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_41 = beh[GEN ** 102]
    tc = tc + tsel_1_41 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 0 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_42 = beh[GEN ** 103]
    tc = tc + tsel_1_42 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 17376452488221285863 + wts[GEN ** 4] * 9571781953733019530 + wts[GEN ** 5] * 0))
    tsel_1_43 = beh[GEN ** 104]
    tc = tc + tsel_1_43 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 15391093639620504046 + wts[GEN ** 4] * 13624874521033984333 + wts[GEN ** 5] * 0))
    tsel_1_44 = beh[GEN ** 105]
    tc = tc + tsel_1_44 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 10027350355371872343 + wts[GEN ** 4] * 18417369716475457492 + wts[GEN ** 5] * 0))
    tsel_1_45 = beh[GEN ** 106]
    tc = tc + tsel_1_45 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 10448040663659726788 + wts[GEN ** 4] * 10113917136857017974 + wts[GEN ** 5] * 0))
    tsel_1_46 = beh[GEN ** 107]
    tc = tc + tsel_1_46 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 12479658147685402012 + wts[GEN ** 4] * 3500241080921619556 + wts[GEN ** 5] * 0))
    tsel_1_47 = beh[GEN ** 108]
    tc = tc + tsel_1_47 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 16959053435453822517 + wts[GEN ** 4] * 12224711289652453635 + wts[GEN ** 5] * 0))
    tsel_1_48 = beh[GEN ** 109]
    tc = tc + tsel_1_48 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 9342009439668884831 + wts[GEN ** 4] * 4879704952849025062 + wts[GEN ** 5] * 0))
    tsel_1_49 = beh[GEN ** 110]
    tc = tc + tsel_1_49 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 140226327413610143 + wts[GEN ** 4] * 424854978622500449 + wts[GEN ** 5] * 0))
    tsel_1_50 = beh[GEN ** 111]
    tc = tc + tsel_1_50 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 7259519967065370866 + wts[GEN ** 4] * 0 + wts[GEN ** 5] * 0))
    tsel_1_51 = beh[GEN ** 112]
    tc = tc + tsel_1_51 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 7004910057750291985 + wts[GEN ** 4] * 13293599522548616907 + wts[GEN ** 5] * 0))
    tsel_1_52 = beh[GEN ** 113]
    tc = tc + tsel_1_52 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 10105770293752443592 + wts[GEN ** 4] * 10668034807192757780 + wts[GEN ** 5] * 0))
    tsel_1_53 = beh[GEN ** 114]
    tc = tc + tsel_1_53 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 1747952066141424100 + wts[GEN ** 4] * 1654286879329379778 + wts[GEN ** 5] * 0))
    tsel_1_54 = beh[GEN ** 115]
    tc = tc + tsel_1_54 * (1 + pwt[GEN ** 5] * (beta + 1 + wts[GEN ** 0] * 2 + wts[GEN ** 1] * 0 + wts[GEN ** 2] * 0 + wts[GEN ** 3] * 8500057116360352059 + wts[GEN ** 4] * 16929593379567477321 + wts[GEN ** 5] * 0))
    totals[GEN ** 1] = tc
    totals[GEN ** 4] = tr
    tc = leaves[GEN ** 2] + 1
    tr = leaves[GEN ** 5]
    tsel_2_0 = beh[GEN ** 116]
    tc = tc + tsel_2_0 * (1 + pwt[GEN ** 0] * (0 + 1 + 1 * 0))
    tsel_2_1 = beh[GEN ** 117]
    tc = tc + tsel_2_1 * (1 + pwt[GEN ** 0] * (0 + 1 + 1 * 0))
    tsel_2_2 = beh[GEN ** 118]
    tc = tc + tsel_2_2 * (1 + pwt[GEN ** 0] * (0 + 1 + 1 * 0))
    tsel_2_3 = beh[GEN ** 119]
    tc = tc + tsel_2_3 * (1 + pwt[GEN ** 0] * (0 + 1 + 1 * 0))
    tsel_2_4 = beh[GEN ** 120]
    tc = tc + tsel_2_4 * (1 + pwt[GEN ** 1] * (0 + 1 + 1 * 0))
    tsel_2_5 = beh[GEN ** 121]
    tc = tc + tsel_2_5 * (1 + pwt[GEN ** 1] * (0 + 1 + 1 * 0))
    tsel_2_6 = beh[GEN ** 122]
    tc = tc + tsel_2_6 * (1 + pwt[GEN ** 1] * (0 + 1 + 1 * 0))
    tsel_2_7 = beh[GEN ** 123]
    tc = tc + tsel_2_7 * (1 + pwt[GEN ** 1] * (0 + 1 + 1 * 0))
    tsel_2_8 = beh[GEN ** 124]
    tc = tc + tsel_2_8 * (1 + pwt[GEN ** 2] * (0 + 1 + 1 * 0))
    tsel_2_9 = beh[GEN ** 125]
    tc = tc + tsel_2_9 * (1 + pwt[GEN ** 2] * (0 + 1 + 1 * 0))
    tsel_2_10 = beh[GEN ** 126]
    tc = tc + tsel_2_10 * (1 + pwt[GEN ** 3] * (0 + 1 + 1 * 0))
    tsel_2_11 = beh[GEN ** 127]
    tc = tc + tsel_2_11 * (1 + pwt[GEN ** 3] * (0 + 1 + 1 * 0))
    tsel_2_12 = beh[GEN ** 128]
    tc = tc + tsel_2_12 * (1 + pwt[GEN ** 3] * (0 + 1 + 1 * 0))
    tsel_2_13 = beh[GEN ** 129]
    tc = tc + tsel_2_13 * (1 + pwt[GEN ** 3] * (0 + 1 + 1 * 0))
    tsel_2_14 = beh[GEN ** 130]
    tc = tc + tsel_2_14 * (1 + pwt[GEN ** 4] * (0 + 1 + 1 * 0))
    tsel_2_15 = beh[GEN ** 131]
    tc = tc + tsel_2_15 * (1 + pwt[GEN ** 4] * (0 + 1 + 1 * 0))
    tsel_2_16 = beh[GEN ** 132]
    tc = tc + tsel_2_16 * (1 + pwt[GEN ** 4] * (0 + 1 + 1 * 0))
    tsel_2_17 = beh[GEN ** 133]
    tc = tc + tsel_2_17 * (1 + pwt[GEN ** 4] * (0 + 1 + 1 * 0))
    tsel_2_18 = beh[GEN ** 134]
    tc = tc + tsel_2_18 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_19 = beh[GEN ** 135]
    tc = tc + tsel_2_19 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_20 = beh[GEN ** 136]
    tc = tc + tsel_2_20 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_21 = beh[GEN ** 137]
    tc = tc + tsel_2_21 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_22 = beh[GEN ** 138]
    tc = tc + tsel_2_22 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_23 = beh[GEN ** 139]
    tc = tc + tsel_2_23 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_24 = beh[GEN ** 140]
    tc = tc + tsel_2_24 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_25 = beh[GEN ** 141]
    tc = tc + tsel_2_25 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_26 = beh[GEN ** 142]
    tc = tc + tsel_2_26 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_27 = beh[GEN ** 143]
    tc = tc + tsel_2_27 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_28 = beh[GEN ** 144]
    tc = tc + tsel_2_28 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_29 = beh[GEN ** 145]
    tc = tc + tsel_2_29 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_30 = beh[GEN ** 146]
    tc = tc + tsel_2_30 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_31 = beh[GEN ** 147]
    tc = tc + tsel_2_31 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_32 = beh[GEN ** 148]
    tc = tc + tsel_2_32 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_33 = beh[GEN ** 149]
    tc = tc + tsel_2_33 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_34 = beh[GEN ** 150]
    tc = tc + tsel_2_34 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_35 = beh[GEN ** 151]
    tc = tc + tsel_2_35 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_36 = beh[GEN ** 152]
    tc = tc + tsel_2_36 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_37 = beh[GEN ** 153]
    tc = tc + tsel_2_37 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_38 = beh[GEN ** 154]
    tc = tc + tsel_2_38 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_39 = beh[GEN ** 155]
    tc = tc + tsel_2_39 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_40 = beh[GEN ** 156]
    tc = tc + tsel_2_40 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_41 = beh[GEN ** 157]
    tc = tc + tsel_2_41 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_42 = beh[GEN ** 158]
    tc = tc + tsel_2_42 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_43 = beh[GEN ** 159]
    tc = tc + tsel_2_43 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_44 = beh[GEN ** 160]
    tc = tc + tsel_2_44 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_45 = beh[GEN ** 161]
    tc = tc + tsel_2_45 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_46 = beh[GEN ** 162]
    tc = tc + tsel_2_46 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_47 = beh[GEN ** 163]
    tc = tc + tsel_2_47 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    tsel_2_48 = beh[GEN ** 164]
    tc = tc + tsel_2_48 * (1 + pwt[GEN ** 5] * (0 + 1 + 1 * 0))
    totals[GEN ** 2] = tc
    totals[GEN ** 5] = tr
    xp[GEN ** 0] = 1
    xp[GEN ** 1] = xp[GEN ** 0] * xi
    xp[GEN ** 2] = xp[GEN ** 1] * xi
    xp[GEN ** 3] = xp[GEN ** 2] * xi
    xp[GEN ** 4] = xp[GEN ** 3] * xi
    tgc = xp[GEN ** 2] * totals[GEN ** 0] + xp[GEN ** 3] * totals[GEN ** 1] + xp[GEN ** 4] * totals[GEN ** 2]
    tgr, nn = zk_node(tape, nn, xp[GEN ** 2], totals[GEN ** 3], xp[GEN ** 3], totals[GEN ** 4])
    tgr, nn = zk_node(tape, nn, 1, tgr, xp[GEN ** 4], totals[GEN ** 5])
    g_zc_n = hint_witness("zc_tau_max")
    zc_is_a_tau = 1
    for t in unroll(0, N_TABLES):
        tau_g = kbase[GEN ** (2 + t)]
        assert log(g_zc_n / tau_g) < COUNT_BITS
        zc_is_a_tau *= g_zc_n + tau_g
    assert zc_is_a_tau == 0
    assert log(g_bus_mu / g_zc_n) < COUNT_BITS
    f0, cursor, nn, nk, clc, clr = zk_sumcheck(f0, cursor, tape, nn, nk, tgc, tgr, chs, tabs, 4, g_zc_n)
    zcp[GEN ** 0] = 1
    for xk in mul_range(1, g_zc_n):
        zcp[xk * GEN] = zcp[xk] * chs[xk]
    eq_prefix_chain_rev(zpe, chi, chs, zeta1, g_zc_n)
    pubc, f0, cursor = zk_msg(f0, cursor, cols, 204)
    kc = GEN ** ZK_KEY_SLOT * nk
    nk = nk * GEN ** 204
    tmc = 0
    tmr = zero
    tau_g = kbase[GEN ** 2]
    wt = zcp[g_zc_n / tau_g] * zpe[tau_g]
    pc_0_0 = auxc[na]
    pr_0_0 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 1], kc * GEN ** 1, cols[GEN ** 2], kc * GEN ** 2, pc_0_0, pr_0_0)
    na = na * GEN
    pc_0_1 = auxc[na]
    pr_0_1 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 1], kc * GEN ** 1, cols[GEN ** 3], kc * GEN ** 3, pc_0_1, pr_0_1)
    na = na * GEN
    pc_0_2 = auxc[na]
    pr_0_2 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 1], kc * GEN ** 1, cols[GEN ** 4], kc * GEN ** 4, pc_0_2, pr_0_2)
    na = na * GEN
    ic = 0
    ir = zero
    kmo = tsel_0_0 * xp[GEN ** 2] * beta + tsel_0_0 * xp[GEN ** 2] * wts[GEN ** 0] * 1 + tsel_0_1 * xp[GEN ** 2] * beta + tsel_0_1 * xp[GEN ** 2] * wts[GEN ** 0] * 4 + tsel_0_1 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_1 * xp[GEN ** 2] * wts[GEN ** 7] * 0 + tsel_0_1 * xp[GEN ** 2] * wts[GEN ** 8] * 0 + tsel_0_2 * xp[GEN ** 2] * beta + tsel_0_2 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_3 * xp[GEN ** 2] * beta + tsel_0_3 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_4 * xp[GEN ** 2] * beta + tsel_0_4 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_1_0 * xp[GEN ** 3] * beta + tsel_1_0 * xp[GEN ** 3] * wts[GEN ** 0] * 1 + tsel_1_1 * xp[GEN ** 3] * beta + tsel_1_1 * xp[GEN ** 3] * wts[GEN ** 0] * 4 + tsel_1_1 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_1 * xp[GEN ** 3] * wts[GEN ** 7] * 0 + tsel_1_1 * xp[GEN ** 3] * wts[GEN ** 8] * 0 + tsel_1_2 * xp[GEN ** 3] * beta + tsel_1_2 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_3 * xp[GEN ** 3] * beta + tsel_1_3 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_4 * xp[GEN ** 3] * beta + tsel_1_4 * xp[GEN ** 3] * wts[GEN ** 0] * 2
    ic = ic + kmo * 1
    kmo = tsel_0_0 * xp[GEN ** 2] * wts[GEN ** 1] * 2 + tsel_0_1 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_0 * xp[GEN ** 3] * wts[GEN ** 1] * 1 + tsel_1_1 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * cols[GEN ** 0]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 0)
    kmo = tsel_0_0 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_0 * xp[GEN ** 3] * wts[GEN ** 2] * 1
    ic = ic + kmo * cols[GEN ** 1]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 1)
    kmo = tsel_0_2 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_2 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_0_0
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_0_0)
    kmo = tsel_0_3 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_3 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_0_1
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_0_1)
    kmo = tsel_0_4 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_4 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_0_2
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_0_2)
    kmo = tsel_0_1 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_1 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 2]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 2)
    kmo = tsel_0_1 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_1 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * cols[GEN ** 3]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 3)
    kmo = tsel_0_1 * xp[GEN ** 2] * wts[GEN ** 6] * 1 + tsel_1_1 * xp[GEN ** 3] * wts[GEN ** 6] * 1
    ic = ic + kmo * cols[GEN ** 4]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 4)
    kmo = tsel_0_2 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_4 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_2 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_4 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 5]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 5)
    kmo = tsel_0_2 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_4 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_2 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_4 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 6]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 6)
    kmo = tsel_0_2 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_0_4 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_2 * xp[GEN ** 3] * wts[GEN ** 5] * 1 + tsel_1_4 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * cols[GEN ** 7]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 7)
    kmo = tsel_0_3 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_4 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_3 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_4 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 8]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 8)
    kmo = tsel_0_3 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_4 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_3 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_4 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 9]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 9)
    kmo = tsel_0_3 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_0_4 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_3 * xp[GEN ** 3] * wts[GEN ** 5] * 1 + tsel_1_4 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * cols[GEN ** 10]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 10)
    kmo = tsel_0_2 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_2 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_0 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 11]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 11)
    kmo = tsel_0_3 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_3 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_1 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 12]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 12)
    kmo = tsel_0_4 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_4 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_2 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 13]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 13)
    kmo = tsel_0_1 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_1 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_3 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 14]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 14)
    tmc = tmc + wt * ic
    tmr, nn = zk_node(tape, nn, 1, tmr, wt, ir)
    tau_g = kbase[GEN ** 3]
    wt = zcp[g_zc_n / tau_g] * zpe[tau_g]
    pc_1_0 = auxc[na]
    pr_1_0 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 16], kc * GEN ** 16, cols[GEN ** 17], kc * GEN ** 17, pc_1_0, pr_1_0)
    na = na * GEN
    pc_1_1 = auxc[na]
    pr_1_1 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 16], kc * GEN ** 16, cols[GEN ** 18], kc * GEN ** 18, pc_1_1, pr_1_1)
    na = na * GEN
    pc_1_2 = auxc[na]
    pr_1_2 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 16], kc * GEN ** 16, cols[GEN ** 19], kc * GEN ** 19, pc_1_2, pr_1_2)
    na = na * GEN
    pc_1_3 = auxc[na]
    pr_1_3 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 20], kc * GEN ** 20, cols[GEN ** 23], kc * GEN ** 23, pc_1_3, pr_1_3)
    na = na * GEN
    pc_1_4 = auxc[na]
    pr_1_4 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 20], kc * GEN ** 20, cols[GEN ** 24], kc * GEN ** 24, pc_1_4, pr_1_4)
    na = na * GEN
    pc_1_5 = auxc[na]
    pr_1_5 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 20], kc * GEN ** 20, cols[GEN ** 25], kc * GEN ** 25, pc_1_5, pr_1_5)
    na = na * GEN
    pc_1_6 = auxc[na]
    pr_1_6 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 21], kc * GEN ** 21, cols[GEN ** 23], kc * GEN ** 23, pc_1_6, pr_1_6)
    na = na * GEN
    pc_1_7 = auxc[na]
    pr_1_7 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 21], kc * GEN ** 21, cols[GEN ** 24], kc * GEN ** 24, pc_1_7, pr_1_7)
    na = na * GEN
    pc_1_8 = auxc[na]
    pr_1_8 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 21], kc * GEN ** 21, cols[GEN ** 25], kc * GEN ** 25, pc_1_8, pr_1_8)
    na = na * GEN
    pc_1_9 = auxc[na]
    pr_1_9 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 22], kc * GEN ** 22, cols[GEN ** 23], kc * GEN ** 23, pc_1_9, pr_1_9)
    na = na * GEN
    pc_1_10 = auxc[na]
    pr_1_10 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 22], kc * GEN ** 22, cols[GEN ** 24], kc * GEN ** 24, pc_1_10, pr_1_10)
    na = na * GEN
    pc_1_11 = auxc[na]
    pr_1_11 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 22], kc * GEN ** 22, cols[GEN ** 25], kc * GEN ** 25, pc_1_11, pr_1_11)
    na = na * GEN
    ic = 0
    ir = zero
    kmo = tsel_0_5 * xp[GEN ** 2] * beta + tsel_0_5 * xp[GEN ** 2] * wts[GEN ** 0] * 1 + tsel_0_6 * xp[GEN ** 2] * beta + tsel_0_6 * xp[GEN ** 2] * wts[GEN ** 0] * 4 + tsel_0_6 * xp[GEN ** 2] * wts[GEN ** 3] * 2 + tsel_0_6 * xp[GEN ** 2] * wts[GEN ** 7] * 0 + tsel_0_6 * xp[GEN ** 2] * wts[GEN ** 8] * 0 + tsel_0_7 * xp[GEN ** 2] * beta + tsel_0_7 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_8 * xp[GEN ** 2] * beta + tsel_0_8 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_9 * xp[GEN ** 2] * beta + tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_1_5 * xp[GEN ** 3] * beta + tsel_1_5 * xp[GEN ** 3] * wts[GEN ** 0] * 1 + tsel_1_6 * xp[GEN ** 3] * beta + tsel_1_6 * xp[GEN ** 3] * wts[GEN ** 0] * 4 + tsel_1_6 * xp[GEN ** 3] * wts[GEN ** 3] * 2 + tsel_1_6 * xp[GEN ** 3] * wts[GEN ** 7] * 0 + tsel_1_6 * xp[GEN ** 3] * wts[GEN ** 8] * 0 + tsel_1_7 * xp[GEN ** 3] * beta + tsel_1_7 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_8 * xp[GEN ** 3] * beta + tsel_1_8 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_9 * xp[GEN ** 3] * beta + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 0] * 2
    ic = ic + kmo * 1
    kmo = tsel_0_5 * xp[GEN ** 2] * wts[GEN ** 1] * 2 + tsel_0_6 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_5 * xp[GEN ** 3] * wts[GEN ** 1] * 1 + tsel_1_6 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * cols[GEN ** 15]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 15)
    kmo = tsel_0_5 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_5 * xp[GEN ** 3] * wts[GEN ** 2] * 1
    ic = ic + kmo * cols[GEN ** 16]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 16)
    kmo = tsel_0_7 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_7 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_1_0
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_0)
    kmo = tsel_0_8 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_8 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_1_1
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_1)
    kmo = tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_1_2
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_2)
    kmo = tsel_0_6 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_6 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 17]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 17)
    kmo = tsel_0_6 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_6 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * cols[GEN ** 18]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 18)
    kmo = tsel_0_6 * xp[GEN ** 2] * wts[GEN ** 6] * 1 + tsel_1_6 * xp[GEN ** 3] * wts[GEN ** 6] * 1
    ic = ic + kmo * cols[GEN ** 19]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 19)
    kmo = tsel_0_7 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_7 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 20]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 20)
    kmo = tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_1_3
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_3)
    kmo = tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_1_4
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_4)
    kmo = tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * pc_1_5
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_5)
    kmo = tsel_0_7 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_7 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 21]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 21)
    kmo = tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_1_6
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_6)
    kmo = tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * pc_1_7
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_7)
    kmo = tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_1_8
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_8)
    kmo = tsel_0_7 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_7 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * cols[GEN ** 22]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 22)
    kmo = tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * pc_1_9
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_9)
    kmo = tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_1_10
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_10)
    kmo = tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * pc_1_11
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_1_11)
    kmo = tsel_0_8 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_8 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 23]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 23)
    kmo = tsel_0_8 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_8 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 24]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 24)
    kmo = tsel_0_8 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_8 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * cols[GEN ** 25]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 25)
    kmo = tsel_0_7 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_7 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_4 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 26]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 26)
    kmo = tsel_0_8 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_8 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_5 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 27]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 27)
    kmo = tsel_0_9 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_9 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_6 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 28]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 28)
    kmo = tsel_0_6 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_6 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_7 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 29]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 29)
    tmc = tmc + wt * ic
    tmr, nn = zk_node(tape, nn, 1, tmr, wt, ir)
    tau_g = kbase[GEN ** 4]
    wt = zcp[g_zc_n / tau_g] * zpe[tau_g]
    pc_2_0 = auxc[na]
    pr_2_0 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 31], kc * GEN ** 31, cols[GEN ** 32], kc * GEN ** 32, pc_2_0, pr_2_0)
    na = na * GEN
    ic = 0
    ir = zero
    kmo = tsel_0_10 * xp[GEN ** 2] * beta + tsel_0_10 * xp[GEN ** 2] * wts[GEN ** 0] * 1 + tsel_0_11 * xp[GEN ** 2] * beta + tsel_0_11 * xp[GEN ** 2] * wts[GEN ** 0] * 4 + tsel_0_11 * xp[GEN ** 2] * wts[GEN ** 3] * 4 + tsel_0_11 * xp[GEN ** 2] * wts[GEN ** 8] * 0 + tsel_0_12 * xp[GEN ** 2] * beta + tsel_0_12 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_1_10 * xp[GEN ** 3] * beta + tsel_1_10 * xp[GEN ** 3] * wts[GEN ** 0] * 1 + tsel_1_11 * xp[GEN ** 3] * beta + tsel_1_11 * xp[GEN ** 3] * wts[GEN ** 0] * 4 + tsel_1_11 * xp[GEN ** 3] * wts[GEN ** 3] * 4 + tsel_1_11 * xp[GEN ** 3] * wts[GEN ** 8] * 0 + tsel_1_12 * xp[GEN ** 3] * beta + tsel_1_12 * xp[GEN ** 3] * wts[GEN ** 0] * 2
    ic = ic + kmo * 1
    kmo = tsel_0_10 * xp[GEN ** 2] * wts[GEN ** 1] * 2 + tsel_0_11 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_10 * xp[GEN ** 3] * wts[GEN ** 1] * 1 + tsel_1_11 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * cols[GEN ** 30]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 30)
    kmo = tsel_0_10 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_10 * xp[GEN ** 3] * wts[GEN ** 2] * 1
    ic = ic + kmo * cols[GEN ** 31]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 31)
    kmo = tsel_0_12 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_12 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_2_0
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_2_0)
    kmo = tsel_0_11 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_11 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 32]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 32)
    kmo = tsel_0_11 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_0_12 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_11 * xp[GEN ** 3] * wts[GEN ** 5] * 1 + tsel_1_12 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 33]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 33)
    kmo = tsel_0_11 * xp[GEN ** 2] * wts[GEN ** 6] * 1 + tsel_0_12 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_11 * xp[GEN ** 3] * wts[GEN ** 6] * 1 + tsel_1_12 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 34]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 34)
    kmo = tsel_0_11 * xp[GEN ** 2] * wts[GEN ** 7] * 1 + tsel_0_12 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_11 * xp[GEN ** 3] * wts[GEN ** 7] * 1 + tsel_1_12 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * cols[GEN ** 35]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 35)
    kmo = tsel_0_12 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_12 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_8 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 36]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 36)
    kmo = tsel_0_11 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_11 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_9 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 37]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 37)
    tmc = tmc + wt * ic
    tmr, nn = zk_node(tape, nn, 1, tmr, wt, ir)
    tau_g = kbase[GEN ** 5]
    wt = zcp[g_zc_n / tau_g] * zpe[tau_g]
    pc_3_0 = auxc[na]
    pr_3_0 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 38], kc * GEN ** 38, cols[GEN ** 43], kc * GEN ** 43, pc_3_0, pr_3_0)
    na = na * GEN
    pc_3_1 = auxc[na]
    pr_3_1 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 39], kc * GEN ** 39, cols[GEN ** 40], kc * GEN ** 40, pc_3_1, pr_3_1)
    na = na * GEN
    pc_3_2 = auxc[na]
    pr_3_2 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 39], kc * GEN ** 39, cols[GEN ** 42], kc * GEN ** 42, pc_3_2, pr_3_2)
    na = na * GEN
    pc_3_3 = auxc[na]
    pr_3_3 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 39], kc * GEN ** 39, cols[GEN ** 44], kc * GEN ** 44, pc_3_3, pr_3_3)
    na = na * GEN
    pc_3_4 = auxc[na]
    pr_3_4 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 41], kc * GEN ** 41, cols[GEN ** 45], kc * GEN ** 45, pc_3_4, pr_3_4)
    na = na * GEN
    pc_3_5 = auxc[na]
    pr_3_5 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 43], kc * GEN ** 43, cols[GEN ** 46], kc * GEN ** 46, pc_3_5, pr_3_5)
    na = na * GEN
    pc_3_6 = auxc[na]
    pr_3_6 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 43], kc * GEN ** 43, cols[GEN ** 47], kc * GEN ** 47, pc_3_6, pr_3_6)
    na = na * GEN
    pc_3_7 = auxc[na]
    pr_3_7 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 43], kc * GEN ** 43, cols[GEN ** 48], kc * GEN ** 48, pc_3_7, pr_3_7)
    na = na * GEN
    pc_3_8 = auxc[na]
    pr_3_8 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 44], kc * GEN ** 44, cols[GEN ** 46], kc * GEN ** 46, pc_3_8, pr_3_8)
    na = na * GEN
    pc_3_9 = auxc[na]
    pr_3_9 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 44], kc * GEN ** 44, cols[GEN ** 47], kc * GEN ** 47, pc_3_9, pr_3_9)
    na = na * GEN
    pc_3_10 = auxc[na]
    pr_3_10 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 44], kc * GEN ** 44, cols[GEN ** 48], kc * GEN ** 48, pc_3_10, pr_3_10)
    na = na * GEN
    ic = 0
    ir = zero
    kmo = tsel_0_13 * xp[GEN ** 2] * beta + tsel_0_13 * xp[GEN ** 2] * wts[GEN ** 0] * 1 + tsel_0_14 * xp[GEN ** 2] * beta + tsel_0_14 * xp[GEN ** 2] * wts[GEN ** 0] * 4 + tsel_0_14 * xp[GEN ** 2] * wts[GEN ** 3] * 8 + tsel_0_15 * xp[GEN ** 2] * beta + tsel_0_15 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_15 * xp[GEN ** 2] * wts[GEN ** 4] * 0 + tsel_0_15 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_16 * xp[GEN ** 2] * beta + tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_17 * xp[GEN ** 2] * beta + tsel_0_17 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_1_13 * xp[GEN ** 3] * beta + tsel_1_13 * xp[GEN ** 3] * wts[GEN ** 0] * 1 + tsel_1_14 * xp[GEN ** 3] * beta + tsel_1_14 * xp[GEN ** 3] * wts[GEN ** 0] * 4 + tsel_1_14 * xp[GEN ** 3] * wts[GEN ** 3] * 8 + tsel_1_15 * xp[GEN ** 3] * beta + tsel_1_15 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_15 * xp[GEN ** 3] * wts[GEN ** 4] * 0 + tsel_1_15 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_16 * xp[GEN ** 3] * beta + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_17 * xp[GEN ** 3] * beta + tsel_1_17 * xp[GEN ** 3] * wts[GEN ** 0] * 2
    ic = ic + kmo * 1
    kmo = tsel_0_13 * xp[GEN ** 2] * wts[GEN ** 1] * 2 + tsel_0_14 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_13 * xp[GEN ** 3] * wts[GEN ** 1] * 1 + tsel_1_14 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * cols[GEN ** 38]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 38)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 3] * 4 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 3] * 4
    ic = ic + kmo * pc_3_0
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_3_0)
    kmo = tsel_0_13 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_13 * xp[GEN ** 3] * wts[GEN ** 2] * 1
    ic = ic + kmo * cols[GEN ** 39]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 39)
    kmo = tsel_0_15 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_15 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_3_1
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_3_1)
    kmo = tsel_0_17 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_17 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_3_2
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_3_2)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_3_3
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_3_3)
    kmo = tsel_0_14 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_14 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 40]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 40)
    kmo = tsel_0_14 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_14 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * cols[GEN ** 41]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 41)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_3_4
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_3_4)
    kmo = tsel_0_14 * xp[GEN ** 2] * wts[GEN ** 6] * 1 + tsel_1_14 * xp[GEN ** 3] * wts[GEN ** 6] * 1
    ic = ic + kmo * cols[GEN ** 42]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 42)
    kmo = tsel_0_14 * xp[GEN ** 2] * wts[GEN ** 7] * 1 + tsel_1_14 * xp[GEN ** 3] * wts[GEN ** 7] * 1
    ic = ic + kmo * cols[GEN ** 43]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 43)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_3_5
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_3_5)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_3_6
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_3_6)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * pc_3_7
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_3_7)
    kmo = tsel_0_14 * xp[GEN ** 2] * wts[GEN ** 8] * 1 + tsel_1_14 * xp[GEN ** 3] * wts[GEN ** 8] * 1
    ic = ic + kmo * cols[GEN ** 44]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 44)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_3_8
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_3_8)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_3_9
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_3_9)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * pc_3_10
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_3_10)
    kmo = tsel_0_15 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_15 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 45]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 45)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_17 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_17 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 46]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 46)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_17 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_17 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 47]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 47)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_0_17 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 5] * 1 + tsel_1_17 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * cols[GEN ** 48]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 48)
    kmo = tsel_0_15 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_15 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_10 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 49]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 49)
    kmo = tsel_0_16 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_16 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_11 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 50]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 50)
    kmo = tsel_0_17 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_17 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_12 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 51]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 51)
    kmo = tsel_0_14 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_14 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_13 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 52]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 52)
    tmc = tmc + wt * ic
    tmr, nn = zk_node(tape, nn, 1, tmr, wt, ir)
    tau_g = kbase[GEN ** 6]
    wt = zcp[g_zc_n / tau_g] * zpe[tau_g]
    pc_4_0 = auxc[na]
    pr_4_0 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 58], kc * GEN ** 58, cols[GEN ** 65], kc * GEN ** 65, pc_4_0, pr_4_0)
    na = na * GEN
    pc_4_1 = auxc[na]
    pr_4_1 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 58], kc * GEN ** 58, cols[GEN ** 66], kc * GEN ** 66, pc_4_1, pr_4_1)
    na = na * GEN
    pc_4_2 = auxc[na]
    pr_4_2 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 53], kc * GEN ** 53, cols[GEN ** 66], kc * GEN ** 66, pc_4_2, pr_4_2)
    na = na * GEN
    pc_4_3 = auxc[na]
    pr_4_3 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 54], kc * GEN ** 54, cols[GEN ** 55], kc * GEN ** 55, pc_4_3, pr_4_3)
    na = na * GEN
    pc_4_4 = auxc[na]
    pr_4_4 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 54], kc * GEN ** 54, cols[GEN ** 56], kc * GEN ** 56, pc_4_4, pr_4_4)
    na = na * GEN
    pc_4_5 = auxc[na]
    pr_4_5 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 54], kc * GEN ** 54, cols[GEN ** 57], kc * GEN ** 57, pc_4_5, pr_4_5)
    na = na * GEN
    pc_4_6 = auxc[na]
    pr_4_6 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 54], kc * GEN ** 54, cols[GEN ** 66], kc * GEN ** 66, pc_4_6, pr_4_6)
    na = na * GEN
    pc_4_7 = auxc[na]
    pr_4_7 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 59], kc * GEN ** 59, cols[GEN ** 66], kc * GEN ** 66, pc_4_7, pr_4_7)
    na = na * GEN
    pc_4_8 = auxc[na]
    pr_4_8 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 60], kc * GEN ** 60, cols[GEN ** 66], kc * GEN ** 66, pc_4_8, pr_4_8)
    na = na * GEN
    ic = 0
    ir = zero
    kmo = tsel_0_18 * xp[GEN ** 2] * beta + tsel_0_18 * xp[GEN ** 2] * wts[GEN ** 0] * 1 + tsel_0_19 * xp[GEN ** 2] * beta + tsel_0_19 * xp[GEN ** 2] * wts[GEN ** 0] * 4 + tsel_0_19 * xp[GEN ** 2] * wts[GEN ** 3] * 16 + tsel_0_19 * xp[GEN ** 2] * wts[GEN ** 7] * 0 + tsel_0_19 * xp[GEN ** 2] * wts[GEN ** 8] * 0 + tsel_0_20 * xp[GEN ** 2] * beta + tsel_0_20 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_20 * xp[GEN ** 2] * wts[GEN ** 4] * 0 + tsel_0_20 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_21 * xp[GEN ** 2] * beta + tsel_0_21 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_21 * xp[GEN ** 2] * wts[GEN ** 4] * 0 + tsel_0_21 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_22 * xp[GEN ** 2] * beta + tsel_0_22 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_22 * xp[GEN ** 2] * wts[GEN ** 4] * 0 + tsel_0_22 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_1_18 * xp[GEN ** 3] * beta + tsel_1_18 * xp[GEN ** 3] * wts[GEN ** 0] * 1 + tsel_1_19 * xp[GEN ** 3] * beta + tsel_1_19 * xp[GEN ** 3] * wts[GEN ** 0] * 4 + tsel_1_19 * xp[GEN ** 3] * wts[GEN ** 3] * 16 + tsel_1_19 * xp[GEN ** 3] * wts[GEN ** 7] * 0 + tsel_1_19 * xp[GEN ** 3] * wts[GEN ** 8] * 0 + tsel_1_20 * xp[GEN ** 3] * beta + tsel_1_20 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_20 * xp[GEN ** 3] * wts[GEN ** 4] * 0 + tsel_1_20 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_21 * xp[GEN ** 3] * beta + tsel_1_21 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_21 * xp[GEN ** 3] * wts[GEN ** 4] * 0 + tsel_1_21 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_22 * xp[GEN ** 3] * beta + tsel_1_22 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_22 * xp[GEN ** 3] * wts[GEN ** 4] * 0 + tsel_1_22 * xp[GEN ** 3] * wts[GEN ** 5] * 0
    ic = ic + kmo * 1
    kmo = tsel_0_18 * xp[GEN ** 2] * wts[GEN ** 1] * 2 + tsel_0_19 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_18 * xp[GEN ** 3] * wts[GEN ** 1] * 1 + tsel_1_19 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * cols[GEN ** 53]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 53)
    kmo = tsel_0_18 * xp[GEN ** 2] * wts[GEN ** 1] * 2
    ic = ic + kmo * pc_4_2
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_4_2)
    kmo = tsel_0_18 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_18 * xp[GEN ** 3] * wts[GEN ** 2] * 1
    ic = ic + kmo * cols[GEN ** 54]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 54)
    kmo = tsel_0_20 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_20 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_4_3
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_4_3)
    kmo = tsel_0_21 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_21 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_4_4
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_4_4)
    kmo = tsel_0_22 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_22 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_4_5
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_4_5)
    kmo = tsel_0_18 * xp[GEN ** 2] * wts[GEN ** 2] * 1
    ic = ic + kmo * pc_4_6
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_4_6)
    kmo = tsel_0_19 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_19 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 55]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 55)
    kmo = tsel_0_19 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_19 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * cols[GEN ** 56]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 56)
    kmo = tsel_0_19 * xp[GEN ** 2] * wts[GEN ** 6] * 1 + tsel_1_19 * xp[GEN ** 3] * wts[GEN ** 6] * 1
    ic = ic + kmo * cols[GEN ** 57]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 57)
    kmo = xp[GEN ** 1] * 1 + tsel_0_20 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_20 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 58]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 58)
    kmo = xp[GEN ** 0] * 1
    ic = ic + kmo * pc_4_0
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_4_0)
    kmo = xp[GEN ** 1] * 1
    ic = ic + kmo * pc_4_1
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_4_1)
    kmo = tsel_0_21 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_21 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 59]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 59)
    kmo = tsel_0_18 * xp[GEN ** 2] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_4_7
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_4_7)
    kmo = tsel_0_22 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_22 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 60]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 60)
    kmo = tsel_0_18 * xp[GEN ** 2] * wts[GEN ** 2] * 1
    ic = ic + kmo * pc_4_8
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_4_8)
    kmo = tsel_0_20 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_20 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_14 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 61]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 61)
    kmo = tsel_0_21 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_21 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_15 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 62]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 62)
    kmo = tsel_0_22 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_22 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_16 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 63]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 63)
    kmo = tsel_0_19 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_19 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_17 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 64]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 64)
    kmo = xp[GEN ** 0] * 1
    ic = ic + kmo * cols[GEN ** 66]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 66)
    tmc = tmc + wt * ic
    tmr, nn = zk_node(tape, nn, 1, tmr, wt, ir)
    tau_g = kbase[GEN ** 7]
    wt = zcp[g_zc_n / tau_g] * zpe[tau_g]
    pc_5_0 = auxc[na]
    pr_5_0 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 68], kc * GEN ** 68, cols[GEN ** 72], kc * GEN ** 72, pc_5_0, pr_5_0)
    na = na * GEN
    pc_5_1 = auxc[na]
    pr_5_1 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 68], kc * GEN ** 68, cols[GEN ** 73], kc * GEN ** 73, pc_5_1, pr_5_1)
    na = na * GEN
    pc_5_2 = auxc[na]
    pr_5_2 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 68], kc * GEN ** 68, cols[GEN ** 74], kc * GEN ** 74, pc_5_2, pr_5_2)
    na = na * GEN
    pc_5_3 = auxc[na]
    pr_5_3 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 68], kc * GEN ** 68, cols[GEN ** 75], kc * GEN ** 75, pc_5_3, pr_5_3)
    na = na * GEN
    pc_5_4 = auxc[na]
    pr_5_4 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 68], kc * GEN ** 68, cols[GEN ** 76], kc * GEN ** 76, pc_5_4, pr_5_4)
    na = na * GEN
    pc_5_5 = auxc[na]
    pr_5_5 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 68], kc * GEN ** 68, cols[GEN ** 77], kc * GEN ** 77, pc_5_5, pr_5_5)
    na = na * GEN
    pc_5_6 = auxc[na]
    pr_5_6 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 68], kc * GEN ** 68, cols[GEN ** 78], kc * GEN ** 78, pc_5_6, pr_5_6)
    na = na * GEN
    pc_5_7 = auxc[na]
    pr_5_7 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 68], kc * GEN ** 68, cols[GEN ** 79], kc * GEN ** 79, pc_5_7, pr_5_7)
    na = na * GEN
    pc_5_8 = auxc[na]
    pr_5_8 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 68], kc * GEN ** 68, cols[GEN ** 80], kc * GEN ** 80, pc_5_8, pr_5_8)
    na = na * GEN
    pc_5_9 = auxc[na]
    pr_5_9 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 68], kc * GEN ** 68, cols[GEN ** 81], kc * GEN ** 81, pc_5_9, pr_5_9)
    na = na * GEN
    pc_5_10 = auxc[na]
    pr_5_10 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 71], kc * GEN ** 71, cols[GEN ** 151], kc * GEN ** 151, pc_5_10, pr_5_10)
    na = na * GEN
    pc_5_11 = auxc[na]
    pr_5_11 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 71], kc * GEN ** 71, cols[GEN ** 152], kc * GEN ** 152, pc_5_11, pr_5_11)
    na = na * GEN
    pc_5_12 = auxc[na]
    pr_5_12 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 71], kc * GEN ** 71, cols[GEN ** 154], kc * GEN ** 154, pc_5_12, pr_5_12)
    na = na * GEN
    pc_5_13 = auxc[na]
    pr_5_13 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 71], kc * GEN ** 71, cols[GEN ** 155], kc * GEN ** 155, pc_5_13, pr_5_13)
    na = na * GEN
    pc_5_14 = auxc[na]
    pr_5_14 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 71], kc * GEN ** 71, cols[GEN ** 156], kc * GEN ** 156, pc_5_14, pr_5_14)
    na = na * GEN
    pc_5_15 = auxc[na]
    pr_5_15 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 71], kc * GEN ** 71, cols[GEN ** 158], kc * GEN ** 158, pc_5_15, pr_5_15)
    na = na * GEN
    pc_5_16 = auxc[na]
    pr_5_16 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 82], kc * GEN ** 82, cols[GEN ** 146], kc * GEN ** 146, pc_5_16, pr_5_16)
    na = na * GEN
    pc_5_17 = auxc[na]
    pr_5_17 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 83], kc * GEN ** 83, cols[GEN ** 155], kc * GEN ** 155, pc_5_17, pr_5_17)
    na = na * GEN
    pc_5_18 = auxc[na]
    pr_5_18 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 83], kc * GEN ** 83, cols[GEN ** 156], kc * GEN ** 156, pc_5_18, pr_5_18)
    na = na * GEN
    pc_5_19 = auxc[na]
    pr_5_19 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 83], kc * GEN ** 83, cols[GEN ** 157], kc * GEN ** 157, pc_5_19, pr_5_19)
    na = na * GEN
    pc_5_20 = auxc[na]
    pr_5_20 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 83], kc * GEN ** 83, cols[GEN ** 158], kc * GEN ** 158, pc_5_20, pr_5_20)
    na = na * GEN
    pc_5_21 = auxc[na]
    pr_5_21 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 84], kc * GEN ** 84, cols[GEN ** 151], kc * GEN ** 151, pc_5_21, pr_5_21)
    na = na * GEN
    pc_5_22 = auxc[na]
    pr_5_22 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 84], kc * GEN ** 84, cols[GEN ** 152], kc * GEN ** 152, pc_5_22, pr_5_22)
    na = na * GEN
    pc_5_23 = auxc[na]
    pr_5_23 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 84], kc * GEN ** 84, cols[GEN ** 153], kc * GEN ** 153, pc_5_23, pr_5_23)
    na = na * GEN
    pc_5_24 = auxc[na]
    pr_5_24 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 84], kc * GEN ** 84, cols[GEN ** 158], kc * GEN ** 158, pc_5_24, pr_5_24)
    na = na * GEN
    pc_5_25 = auxc[na]
    pr_5_25 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 85], kc * GEN ** 85, cols[GEN ** 146], kc * GEN ** 146, pc_5_25, pr_5_25)
    na = na * GEN
    pc_5_26 = auxc[na]
    pr_5_26 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 86], kc * GEN ** 86, cols[GEN ** 146], kc * GEN ** 146, pc_5_26, pr_5_26)
    na = na * GEN
    pc_5_27 = auxc[na]
    pr_5_27 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 87], kc * GEN ** 87, cols[GEN ** 146], kc * GEN ** 146, pc_5_27, pr_5_27)
    na = na * GEN
    pc_5_28 = auxc[na]
    pr_5_28 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 88], kc * GEN ** 88, cols[GEN ** 146], kc * GEN ** 146, pc_5_28, pr_5_28)
    na = na * GEN
    pc_5_29 = auxc[na]
    pr_5_29 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 89], kc * GEN ** 89, cols[GEN ** 146], kc * GEN ** 146, pc_5_29, pr_5_29)
    na = na * GEN
    pc_5_30 = auxc[na]
    pr_5_30 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 90], kc * GEN ** 90, cols[GEN ** 146], kc * GEN ** 146, pc_5_30, pr_5_30)
    na = na * GEN
    pc_5_31 = auxc[na]
    pr_5_31 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 91], kc * GEN ** 91, cols[GEN ** 146], kc * GEN ** 146, pc_5_31, pr_5_31)
    na = na * GEN
    pc_5_32 = auxc[na]
    pr_5_32 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 91], kc * GEN ** 91, cols[GEN ** 148], kc * GEN ** 148, pc_5_32, pr_5_32)
    na = na * GEN
    pc_5_33 = auxc[na]
    pr_5_33 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 92], kc * GEN ** 92, cols[GEN ** 146], kc * GEN ** 146, pc_5_33, pr_5_33)
    na = na * GEN
    pc_5_34 = auxc[na]
    pr_5_34 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 92], kc * GEN ** 92, cols[GEN ** 148], kc * GEN ** 148, pc_5_34, pr_5_34)
    na = na * GEN
    pc_5_35 = auxc[na]
    pr_5_35 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 93], kc * GEN ** 93, cols[GEN ** 146], kc * GEN ** 146, pc_5_35, pr_5_35)
    na = na * GEN
    pc_5_36 = auxc[na]
    pr_5_36 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 93], kc * GEN ** 93, cols[GEN ** 148], kc * GEN ** 148, pc_5_36, pr_5_36)
    na = na * GEN
    pc_5_37 = auxc[na]
    pr_5_37 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 94], kc * GEN ** 94, cols[GEN ** 146], kc * GEN ** 146, pc_5_37, pr_5_37)
    na = na * GEN
    pc_5_38 = auxc[na]
    pr_5_38 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 94], kc * GEN ** 94, cols[GEN ** 148], kc * GEN ** 148, pc_5_38, pr_5_38)
    na = na * GEN
    pc_5_39 = auxc[na]
    pr_5_39 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 95], kc * GEN ** 95, cols[GEN ** 146], kc * GEN ** 146, pc_5_39, pr_5_39)
    na = na * GEN
    pc_5_40 = auxc[na]
    pr_5_40 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 96], kc * GEN ** 96, cols[GEN ** 146], kc * GEN ** 146, pc_5_40, pr_5_40)
    na = na * GEN
    pc_5_41 = auxc[na]
    pr_5_41 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 97], kc * GEN ** 97, cols[GEN ** 146], kc * GEN ** 146, pc_5_41, pr_5_41)
    na = na * GEN
    pc_5_42 = auxc[na]
    pr_5_42 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 98], kc * GEN ** 98, cols[GEN ** 146], kc * GEN ** 146, pc_5_42, pr_5_42)
    na = na * GEN
    pc_5_43 = auxc[na]
    pr_5_43 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 99], kc * GEN ** 99, cols[GEN ** 146], kc * GEN ** 146, pc_5_43, pr_5_43)
    na = na * GEN
    pc_5_44 = auxc[na]
    pr_5_44 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 100], kc * GEN ** 100, cols[GEN ** 146], kc * GEN ** 146, pc_5_44, pr_5_44)
    na = na * GEN
    pc_5_45 = auxc[na]
    pr_5_45 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 101], kc * GEN ** 101, cols[GEN ** 146], kc * GEN ** 146, pc_5_45, pr_5_45)
    na = na * GEN
    pc_5_46 = auxc[na]
    pr_5_46 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 110], kc * GEN ** 110, cols[GEN ** 147], kc * GEN ** 147, pc_5_46, pr_5_46)
    na = na * GEN
    pc_5_47 = auxc[na]
    pr_5_47 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 110], kc * GEN ** 110, cols[GEN ** 151], kc * GEN ** 151, pc_5_47, pr_5_47)
    na = na * GEN
    pc_5_48 = auxc[na]
    pr_5_48 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 110], kc * GEN ** 110, cols[GEN ** 152], kc * GEN ** 152, pc_5_48, pr_5_48)
    na = na * GEN
    pc_5_49 = auxc[na]
    pr_5_49 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 110], kc * GEN ** 110, cols[GEN ** 153], kc * GEN ** 153, pc_5_49, pr_5_49)
    na = na * GEN
    pc_5_50 = auxc[na]
    pr_5_50 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 110], kc * GEN ** 110, cols[GEN ** 154], kc * GEN ** 154, pc_5_50, pr_5_50)
    na = na * GEN
    pc_5_51 = auxc[na]
    pr_5_51 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 110], kc * GEN ** 110, cols[GEN ** 155], kc * GEN ** 155, pc_5_51, pr_5_51)
    na = na * GEN
    pc_5_52 = auxc[na]
    pr_5_52 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 110], kc * GEN ** 110, cols[GEN ** 156], kc * GEN ** 156, pc_5_52, pr_5_52)
    na = na * GEN
    pc_5_53 = auxc[na]
    pr_5_53 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 110], kc * GEN ** 110, cols[GEN ** 157], kc * GEN ** 157, pc_5_53, pr_5_53)
    na = na * GEN
    pc_5_54 = auxc[na]
    pr_5_54 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 110], kc * GEN ** 110, cols[GEN ** 158], kc * GEN ** 158, pc_5_54, pr_5_54)
    na = na * GEN
    pc_5_55 = auxc[na]
    pr_5_55 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 111], kc * GEN ** 111, cols[GEN ** 147], kc * GEN ** 147, pc_5_55, pr_5_55)
    na = na * GEN
    pc_5_56 = auxc[na]
    pr_5_56 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 111], kc * GEN ** 111, cols[GEN ** 151], kc * GEN ** 151, pc_5_56, pr_5_56)
    na = na * GEN
    pc_5_57 = auxc[na]
    pr_5_57 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 111], kc * GEN ** 111, cols[GEN ** 152], kc * GEN ** 152, pc_5_57, pr_5_57)
    na = na * GEN
    pc_5_58 = auxc[na]
    pr_5_58 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 111], kc * GEN ** 111, cols[GEN ** 153], kc * GEN ** 153, pc_5_58, pr_5_58)
    na = na * GEN
    pc_5_59 = auxc[na]
    pr_5_59 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 111], kc * GEN ** 111, cols[GEN ** 154], kc * GEN ** 154, pc_5_59, pr_5_59)
    na = na * GEN
    pc_5_60 = auxc[na]
    pr_5_60 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 111], kc * GEN ** 111, cols[GEN ** 155], kc * GEN ** 155, pc_5_60, pr_5_60)
    na = na * GEN
    pc_5_61 = auxc[na]
    pr_5_61 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 111], kc * GEN ** 111, cols[GEN ** 156], kc * GEN ** 156, pc_5_61, pr_5_61)
    na = na * GEN
    pc_5_62 = auxc[na]
    pr_5_62 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 111], kc * GEN ** 111, cols[GEN ** 157], kc * GEN ** 157, pc_5_62, pr_5_62)
    na = na * GEN
    pc_5_63 = auxc[na]
    pr_5_63 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 111], kc * GEN ** 111, cols[GEN ** 158], kc * GEN ** 158, pc_5_63, pr_5_63)
    na = na * GEN
    pc_5_64 = auxc[na]
    pr_5_64 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 112], kc * GEN ** 112, cols[GEN ** 147], kc * GEN ** 147, pc_5_64, pr_5_64)
    na = na * GEN
    pc_5_65 = auxc[na]
    pr_5_65 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 112], kc * GEN ** 112, cols[GEN ** 151], kc * GEN ** 151, pc_5_65, pr_5_65)
    na = na * GEN
    pc_5_66 = auxc[na]
    pr_5_66 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 112], kc * GEN ** 112, cols[GEN ** 152], kc * GEN ** 152, pc_5_66, pr_5_66)
    na = na * GEN
    pc_5_67 = auxc[na]
    pr_5_67 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 112], kc * GEN ** 112, cols[GEN ** 153], kc * GEN ** 153, pc_5_67, pr_5_67)
    na = na * GEN
    pc_5_68 = auxc[na]
    pr_5_68 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 112], kc * GEN ** 112, cols[GEN ** 154], kc * GEN ** 154, pc_5_68, pr_5_68)
    na = na * GEN
    pc_5_69 = auxc[na]
    pr_5_69 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 112], kc * GEN ** 112, cols[GEN ** 155], kc * GEN ** 155, pc_5_69, pr_5_69)
    na = na * GEN
    pc_5_70 = auxc[na]
    pr_5_70 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 112], kc * GEN ** 112, cols[GEN ** 156], kc * GEN ** 156, pc_5_70, pr_5_70)
    na = na * GEN
    pc_5_71 = auxc[na]
    pr_5_71 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 112], kc * GEN ** 112, cols[GEN ** 157], kc * GEN ** 157, pc_5_71, pr_5_71)
    na = na * GEN
    pc_5_72 = auxc[na]
    pr_5_72 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 112], kc * GEN ** 112, cols[GEN ** 158], kc * GEN ** 158, pc_5_72, pr_5_72)
    na = na * GEN
    pc_5_73 = auxc[na]
    pr_5_73 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 113], kc * GEN ** 113, cols[GEN ** 147], kc * GEN ** 147, pc_5_73, pr_5_73)
    na = na * GEN
    pc_5_74 = auxc[na]
    pr_5_74 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 113], kc * GEN ** 113, cols[GEN ** 151], kc * GEN ** 151, pc_5_74, pr_5_74)
    na = na * GEN
    pc_5_75 = auxc[na]
    pr_5_75 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 113], kc * GEN ** 113, cols[GEN ** 152], kc * GEN ** 152, pc_5_75, pr_5_75)
    na = na * GEN
    pc_5_76 = auxc[na]
    pr_5_76 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 113], kc * GEN ** 113, cols[GEN ** 153], kc * GEN ** 153, pc_5_76, pr_5_76)
    na = na * GEN
    pc_5_77 = auxc[na]
    pr_5_77 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 113], kc * GEN ** 113, cols[GEN ** 154], kc * GEN ** 154, pc_5_77, pr_5_77)
    na = na * GEN
    pc_5_78 = auxc[na]
    pr_5_78 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 113], kc * GEN ** 113, cols[GEN ** 155], kc * GEN ** 155, pc_5_78, pr_5_78)
    na = na * GEN
    pc_5_79 = auxc[na]
    pr_5_79 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 113], kc * GEN ** 113, cols[GEN ** 156], kc * GEN ** 156, pc_5_79, pr_5_79)
    na = na * GEN
    pc_5_80 = auxc[na]
    pr_5_80 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 113], kc * GEN ** 113, cols[GEN ** 157], kc * GEN ** 157, pc_5_80, pr_5_80)
    na = na * GEN
    pc_5_81 = auxc[na]
    pr_5_81 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 113], kc * GEN ** 113, cols[GEN ** 158], kc * GEN ** 158, pc_5_81, pr_5_81)
    na = na * GEN
    pc_5_82 = auxc[na]
    pr_5_82 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 114], kc * GEN ** 114, cols[GEN ** 147], kc * GEN ** 147, pc_5_82, pr_5_82)
    na = na * GEN
    pc_5_83 = auxc[na]
    pr_5_83 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 114], kc * GEN ** 114, cols[GEN ** 158], kc * GEN ** 158, pc_5_83, pr_5_83)
    na = na * GEN
    pc_5_84 = auxc[na]
    pr_5_84 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 115], kc * GEN ** 115, cols[GEN ** 147], kc * GEN ** 147, pc_5_84, pr_5_84)
    na = na * GEN
    pc_5_85 = auxc[na]
    pr_5_85 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 115], kc * GEN ** 115, cols[GEN ** 158], kc * GEN ** 158, pc_5_85, pr_5_85)
    na = na * GEN
    pc_5_86 = auxc[na]
    pr_5_86 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 116], kc * GEN ** 116, cols[GEN ** 147], kc * GEN ** 147, pc_5_86, pr_5_86)
    na = na * GEN
    pc_5_87 = auxc[na]
    pr_5_87 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 117], kc * GEN ** 117, cols[GEN ** 147], kc * GEN ** 147, pc_5_87, pr_5_87)
    na = na * GEN
    pc_5_88 = auxc[na]
    pr_5_88 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 118], kc * GEN ** 118, cols[GEN ** 147], kc * GEN ** 147, pc_5_88, pr_5_88)
    na = na * GEN
    pc_5_89 = auxc[na]
    pr_5_89 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 119], kc * GEN ** 119, cols[GEN ** 147], kc * GEN ** 147, pc_5_89, pr_5_89)
    na = na * GEN
    pc_5_90 = auxc[na]
    pr_5_90 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 120], kc * GEN ** 120, cols[GEN ** 147], kc * GEN ** 147, pc_5_90, pr_5_90)
    na = na * GEN
    pc_5_91 = auxc[na]
    pr_5_91 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 121], kc * GEN ** 121, cols[GEN ** 147], kc * GEN ** 147, pc_5_91, pr_5_91)
    na = na * GEN
    pc_5_92 = auxc[na]
    pr_5_92 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 122], kc * GEN ** 122, cols[GEN ** 147], kc * GEN ** 147, pc_5_92, pr_5_92)
    na = na * GEN
    pc_5_93 = auxc[na]
    pr_5_93 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 123], kc * GEN ** 123, cols[GEN ** 147], kc * GEN ** 147, pc_5_93, pr_5_93)
    na = na * GEN
    pc_5_94 = auxc[na]
    pr_5_94 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 124], kc * GEN ** 124, cols[GEN ** 147], kc * GEN ** 147, pc_5_94, pr_5_94)
    na = na * GEN
    pc_5_95 = auxc[na]
    pr_5_95 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 125], kc * GEN ** 125, cols[GEN ** 147], kc * GEN ** 147, pc_5_95, pr_5_95)
    na = na * GEN
    pc_5_96 = auxc[na]
    pr_5_96 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 126], kc * GEN ** 126, cols[GEN ** 147], kc * GEN ** 147, pc_5_96, pr_5_96)
    na = na * GEN
    pc_5_97 = auxc[na]
    pr_5_97 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 135], kc * GEN ** 135, cols[GEN ** 151], kc * GEN ** 151, pc_5_97, pr_5_97)
    na = na * GEN
    pc_5_98 = auxc[na]
    pr_5_98 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 135], kc * GEN ** 135, cols[GEN ** 155], kc * GEN ** 155, pc_5_98, pr_5_98)
    na = na * GEN
    pc_5_99 = auxc[na]
    pr_5_99 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 136], kc * GEN ** 136, cols[GEN ** 154], kc * GEN ** 154, pc_5_99, pr_5_99)
    na = na * GEN
    pc_5_100 = auxc[na]
    pr_5_100 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 136], kc * GEN ** 136, cols[GEN ** 158], kc * GEN ** 158, pc_5_100, pr_5_100)
    na = na * GEN
    pc_5_101 = auxc[na]
    pr_5_101 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 137], kc * GEN ** 137, cols[GEN ** 153], kc * GEN ** 153, pc_5_101, pr_5_101)
    na = na * GEN
    pc_5_102 = auxc[na]
    pr_5_102 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 137], kc * GEN ** 137, cols[GEN ** 157], kc * GEN ** 157, pc_5_102, pr_5_102)
    na = na * GEN
    pc_5_103 = auxc[na]
    pr_5_103 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 138], kc * GEN ** 138, cols[GEN ** 152], kc * GEN ** 152, pc_5_103, pr_5_103)
    na = na * GEN
    pc_5_104 = auxc[na]
    pr_5_104 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 138], kc * GEN ** 138, cols[GEN ** 156], kc * GEN ** 156, pc_5_104, pr_5_104)
    na = na * GEN
    pc_5_105 = auxc[na]
    pr_5_105 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 139], kc * GEN ** 139, cols[GEN ** 154], kc * GEN ** 154, pc_5_105, pr_5_105)
    na = na * GEN
    pc_5_106 = auxc[na]
    pr_5_106 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 139], kc * GEN ** 139, cols[GEN ** 158], kc * GEN ** 158, pc_5_106, pr_5_106)
    na = na * GEN
    pc_5_107 = auxc[na]
    pr_5_107 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 140], kc * GEN ** 140, cols[GEN ** 153], kc * GEN ** 153, pc_5_107, pr_5_107)
    na = na * GEN
    pc_5_108 = auxc[na]
    pr_5_108 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 140], kc * GEN ** 140, cols[GEN ** 157], kc * GEN ** 157, pc_5_108, pr_5_108)
    na = na * GEN
    pc_5_109 = auxc[na]
    pr_5_109 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 141], kc * GEN ** 141, cols[GEN ** 152], kc * GEN ** 152, pc_5_109, pr_5_109)
    na = na * GEN
    pc_5_110 = auxc[na]
    pr_5_110 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 141], kc * GEN ** 141, cols[GEN ** 156], kc * GEN ** 156, pc_5_110, pr_5_110)
    na = na * GEN
    pc_5_111 = auxc[na]
    pr_5_111 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 142], kc * GEN ** 142, cols[GEN ** 154], kc * GEN ** 154, pc_5_111, pr_5_111)
    na = na * GEN
    pc_5_112 = auxc[na]
    pr_5_112 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 142], kc * GEN ** 142, cols[GEN ** 158], kc * GEN ** 158, pc_5_112, pr_5_112)
    na = na * GEN
    pc_5_113 = auxc[na]
    pr_5_113 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 143], kc * GEN ** 143, cols[GEN ** 153], kc * GEN ** 153, pc_5_113, pr_5_113)
    na = na * GEN
    pc_5_114 = auxc[na]
    pr_5_114 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 143], kc * GEN ** 143, cols[GEN ** 157], kc * GEN ** 157, pc_5_114, pr_5_114)
    na = na * GEN
    pc_5_115 = auxc[na]
    pr_5_115 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 144], kc * GEN ** 144, cols[GEN ** 152], kc * GEN ** 152, pc_5_115, pr_5_115)
    na = na * GEN
    pc_5_116 = auxc[na]
    pr_5_116 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 144], kc * GEN ** 144, cols[GEN ** 156], kc * GEN ** 156, pc_5_116, pr_5_116)
    na = na * GEN
    pc_5_117 = auxc[na]
    pr_5_117 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 145], kc * GEN ** 145, cols[GEN ** 154], kc * GEN ** 154, pc_5_117, pr_5_117)
    na = na * GEN
    pc_5_118 = auxc[na]
    pr_5_118 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 145], kc * GEN ** 145, cols[GEN ** 158], kc * GEN ** 158, pc_5_118, pr_5_118)
    na = na * GEN
    pc_5_119 = auxc[na]
    pr_5_119 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 148], kc * GEN ** 148, cols[GEN ** 159], kc * GEN ** 159, pc_5_119, pr_5_119)
    na = na * GEN
    pc_5_120 = auxc[na]
    pr_5_120 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 148], kc * GEN ** 148, cols[GEN ** 160], kc * GEN ** 160, pc_5_120, pr_5_120)
    na = na * GEN
    pc_5_121 = auxc[na]
    pr_5_121 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 148], kc * GEN ** 148, cols[GEN ** 161], kc * GEN ** 161, pc_5_121, pr_5_121)
    na = na * GEN
    pc_5_122 = auxc[na]
    pr_5_122 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 148], kc * GEN ** 148, cols[GEN ** 162], kc * GEN ** 162, pc_5_122, pr_5_122)
    na = na * GEN
    pc_5_123 = auxc[na]
    pr_5_123 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 148], kc * GEN ** 148, cols[GEN ** 163], kc * GEN ** 163, pc_5_123, pr_5_123)
    na = na * GEN
    pc_5_124 = auxc[na]
    pr_5_124 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 148], kc * GEN ** 148, cols[GEN ** 164], kc * GEN ** 164, pc_5_124, pr_5_124)
    na = na * GEN
    pc_5_125 = auxc[na]
    pr_5_125 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 148], kc * GEN ** 148, cols[GEN ** 165], kc * GEN ** 165, pc_5_125, pr_5_125)
    na = na * GEN
    pc_5_126 = auxc[na]
    pr_5_126 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 148], kc * GEN ** 148, cols[GEN ** 166], kc * GEN ** 166, pc_5_126, pr_5_126)
    na = na * GEN
    pc_5_127 = auxc[na]
    pr_5_127 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 149], kc * GEN ** 149, cols[GEN ** 192], kc * GEN ** 192, pc_5_127, pr_5_127)
    na = na * GEN
    pc_5_128 = auxc[na]
    pr_5_128 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 149], kc * GEN ** 149, cols[GEN ** 193], kc * GEN ** 193, pc_5_128, pr_5_128)
    na = na * GEN
    pc_5_129 = auxc[na]
    pr_5_129 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 149], kc * GEN ** 149, cols[GEN ** 194], kc * GEN ** 194, pc_5_129, pr_5_129)
    na = na * GEN
    pc_5_130 = auxc[na]
    pr_5_130 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 149], kc * GEN ** 149, cols[GEN ** 195], kc * GEN ** 195, pc_5_130, pr_5_130)
    na = na * GEN
    pc_5_131 = auxc[na]
    pr_5_131 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 149], kc * GEN ** 149, cols[GEN ** 196], kc * GEN ** 196, pc_5_131, pr_5_131)
    na = na * GEN
    pc_5_132 = auxc[na]
    pr_5_132 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 149], kc * GEN ** 149, cols[GEN ** 197], kc * GEN ** 197, pc_5_132, pr_5_132)
    na = na * GEN
    pc_5_133 = auxc[na]
    pr_5_133 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 149], kc * GEN ** 149, cols[GEN ** 198], kc * GEN ** 198, pc_5_133, pr_5_133)
    na = na * GEN
    pc_5_134 = auxc[na]
    pr_5_134 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 149], kc * GEN ** 149, cols[GEN ** 199], kc * GEN ** 199, pc_5_134, pr_5_134)
    na = na * GEN
    pc_5_135 = auxc[na]
    pr_5_135 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 149], kc * GEN ** 149, cols[GEN ** 200], kc * GEN ** 200, pc_5_135, pr_5_135)
    na = na * GEN
    pc_5_136 = auxc[na]
    pr_5_136 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 149], kc * GEN ** 149, cols[GEN ** 201], kc * GEN ** 201, pc_5_136, pr_5_136)
    na = na * GEN
    pc_5_137 = auxc[na]
    pr_5_137 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 149], kc * GEN ** 149, cols[GEN ** 202], kc * GEN ** 202, pc_5_137, pr_5_137)
    na = na * GEN
    pc_5_138 = auxc[na]
    pr_5_138 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 151], kc * GEN ** 151, cols[GEN ** 171], kc * GEN ** 171, pc_5_138, pr_5_138)
    na = na * GEN
    pc_5_139 = auxc[na]
    pr_5_139 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 152], kc * GEN ** 152, cols[GEN ** 167], kc * GEN ** 167, pc_5_139, pr_5_139)
    na = na * GEN
    pc_5_140 = auxc[na]
    pr_5_140 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 152], kc * GEN ** 152, cols[GEN ** 172], kc * GEN ** 172, pc_5_140, pr_5_140)
    na = na * GEN
    pc_5_141 = auxc[na]
    pr_5_141 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 153], kc * GEN ** 153, cols[GEN ** 168], kc * GEN ** 168, pc_5_141, pr_5_141)
    na = na * GEN
    pc_5_142 = auxc[na]
    pr_5_142 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 154], kc * GEN ** 154, cols[GEN ** 169], kc * GEN ** 169, pc_5_142, pr_5_142)
    na = na * GEN
    pc_5_143 = auxc[na]
    pr_5_143 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 154], kc * GEN ** 154, cols[GEN ** 170], kc * GEN ** 170, pc_5_143, pr_5_143)
    na = na * GEN
    pc_5_144 = auxc[na]
    pr_5_144 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 155], kc * GEN ** 155, cols[GEN ** 171], kc * GEN ** 171, pc_5_144, pr_5_144)
    na = na * GEN
    pc_5_145 = auxc[na]
    pr_5_145 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 156], kc * GEN ** 156, cols[GEN ** 167], kc * GEN ** 167, pc_5_145, pr_5_145)
    na = na * GEN
    pc_5_146 = auxc[na]
    pr_5_146 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 156], kc * GEN ** 156, cols[GEN ** 172], kc * GEN ** 172, pc_5_146, pr_5_146)
    na = na * GEN
    pc_5_147 = auxc[na]
    pr_5_147 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 157], kc * GEN ** 157, cols[GEN ** 168], kc * GEN ** 168, pc_5_147, pr_5_147)
    na = na * GEN
    pc_5_148 = auxc[na]
    pr_5_148 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 158], kc * GEN ** 158, cols[GEN ** 169], kc * GEN ** 169, pc_5_148, pr_5_148)
    na = na * GEN
    pc_5_149 = auxc[na]
    pr_5_149 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 158], kc * GEN ** 158, cols[GEN ** 170], kc * GEN ** 170, pc_5_149, pr_5_149)
    na = na * GEN
    pc_5_150 = auxc[na]
    pr_5_150 = GEN ** ZK_AUX0 * na
    nr = zk_row(rows, nr, cols[GEN ** 158], kc * GEN ** 158, cols[GEN ** 192], kc * GEN ** 192, pc_5_150, pr_5_150)
    na = na * GEN
    ic = 0
    ir = zero
    kmo = tsel_0_23 * xp[GEN ** 2] * beta + tsel_0_23 * xp[GEN ** 2] * wts[GEN ** 0] * 1 + tsel_0_24 * xp[GEN ** 2] * beta + tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 0] * 4 + tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 3] * 32 + tsel_0_25 * xp[GEN ** 2] * beta + tsel_0_25 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_25 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_26 * xp[GEN ** 2] * beta + tsel_0_26 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_26 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_27 * xp[GEN ** 2] * beta + tsel_0_27 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_27 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_28 * xp[GEN ** 2] * beta + tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_29 * xp[GEN ** 2] * beta + tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_30 * xp[GEN ** 2] * beta + tsel_0_30 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_30 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_31 * xp[GEN ** 2] * beta + tsel_0_31 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_31 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_32 * xp[GEN ** 2] * beta + tsel_0_32 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_32 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_33 * xp[GEN ** 2] * beta + tsel_0_33 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_33 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_34 * xp[GEN ** 2] * beta + tsel_0_34 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_34 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_35 * xp[GEN ** 2] * beta + tsel_0_35 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_35 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_36 * xp[GEN ** 2] * beta + tsel_0_36 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_36 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_37 * xp[GEN ** 2] * beta + tsel_0_37 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_37 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_38 * xp[GEN ** 2] * beta + tsel_0_38 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_38 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_39 * xp[GEN ** 2] * beta + tsel_0_39 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_39 * xp[GEN ** 2] * wts[GEN ** 4] * 0 + tsel_0_39 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_40 * xp[GEN ** 2] * beta + tsel_0_40 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_40 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_41 * xp[GEN ** 2] * beta + tsel_0_41 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_41 * xp[GEN ** 2] * wts[GEN ** 4] * 0 + tsel_0_41 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_42 * xp[GEN ** 2] * beta + tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_43 * xp[GEN ** 2] * beta + tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_44 * xp[GEN ** 2] * beta + tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_45 * xp[GEN ** 2] * beta + tsel_0_45 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_45 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_46 * xp[GEN ** 2] * beta + tsel_0_46 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_46 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_47 * xp[GEN ** 2] * beta + tsel_0_47 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_47 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_48 * xp[GEN ** 2] * beta + tsel_0_48 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_48 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_49 * xp[GEN ** 2] * beta + tsel_0_49 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_49 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_50 * xp[GEN ** 2] * beta + tsel_0_50 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_50 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_51 * xp[GEN ** 2] * beta + tsel_0_51 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_51 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_52 * xp[GEN ** 2] * beta + tsel_0_52 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_52 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_53 * xp[GEN ** 2] * beta + tsel_0_53 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_53 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_0_54 * xp[GEN ** 2] * beta + tsel_0_54 * xp[GEN ** 2] * wts[GEN ** 0] * 2 + tsel_0_54 * xp[GEN ** 2] * wts[GEN ** 5] * 0 + tsel_1_23 * xp[GEN ** 3] * beta + tsel_1_23 * xp[GEN ** 3] * wts[GEN ** 0] * 1 + tsel_1_24 * xp[GEN ** 3] * beta + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 0] * 4 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 3] * 32 + tsel_1_25 * xp[GEN ** 3] * beta + tsel_1_25 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_25 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_26 * xp[GEN ** 3] * beta + tsel_1_26 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_26 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_27 * xp[GEN ** 3] * beta + tsel_1_27 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_27 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_28 * xp[GEN ** 3] * beta + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_29 * xp[GEN ** 3] * beta + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_30 * xp[GEN ** 3] * beta + tsel_1_30 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_30 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_31 * xp[GEN ** 3] * beta + tsel_1_31 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_31 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_32 * xp[GEN ** 3] * beta + tsel_1_32 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_32 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_33 * xp[GEN ** 3] * beta + tsel_1_33 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_33 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_34 * xp[GEN ** 3] * beta + tsel_1_34 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_34 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_35 * xp[GEN ** 3] * beta + tsel_1_35 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_35 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_36 * xp[GEN ** 3] * beta + tsel_1_36 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_36 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_37 * xp[GEN ** 3] * beta + tsel_1_37 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_37 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_38 * xp[GEN ** 3] * beta + tsel_1_38 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_38 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_39 * xp[GEN ** 3] * beta + tsel_1_39 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_39 * xp[GEN ** 3] * wts[GEN ** 4] * 0 + tsel_1_39 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_40 * xp[GEN ** 3] * beta + tsel_1_40 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_40 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_41 * xp[GEN ** 3] * beta + tsel_1_41 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_41 * xp[GEN ** 3] * wts[GEN ** 4] * 0 + tsel_1_41 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_42 * xp[GEN ** 3] * beta + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_43 * xp[GEN ** 3] * beta + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_44 * xp[GEN ** 3] * beta + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_45 * xp[GEN ** 3] * beta + tsel_1_45 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_45 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_46 * xp[GEN ** 3] * beta + tsel_1_46 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_46 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_47 * xp[GEN ** 3] * beta + tsel_1_47 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_47 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_48 * xp[GEN ** 3] * beta + tsel_1_48 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_48 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_49 * xp[GEN ** 3] * beta + tsel_1_49 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_49 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_50 * xp[GEN ** 3] * beta + tsel_1_50 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_50 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_51 * xp[GEN ** 3] * beta + tsel_1_51 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_51 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_52 * xp[GEN ** 3] * beta + tsel_1_52 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_52 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_53 * xp[GEN ** 3] * beta + tsel_1_53 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_53 * xp[GEN ** 3] * wts[GEN ** 5] * 0 + tsel_1_54 * xp[GEN ** 3] * beta + tsel_1_54 * xp[GEN ** 3] * wts[GEN ** 0] * 2 + tsel_1_54 * xp[GEN ** 3] * wts[GEN ** 5] * 0
    ic = ic + kmo * 1
    kmo = tsel_0_23 * xp[GEN ** 2] * wts[GEN ** 1] * 2 + tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_23 * xp[GEN ** 3] * wts[GEN ** 1] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * cols[GEN ** 67]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 67)
    kmo = tsel_0_23 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_23 * xp[GEN ** 3] * wts[GEN ** 2] * 1
    ic = ic + kmo * cols[GEN ** 68]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 68)
    kmo = tsel_0_25 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_25 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_5_0
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_0)
    kmo = tsel_0_26 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_26 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_5_1
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_1)
    kmo = tsel_0_27 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_27 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_5_2
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_2)
    kmo = tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_5_3
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_3)
    kmo = tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_0_30 * xp[GEN ** 2] * wts[GEN ** 1] * 2 + tsel_0_31 * xp[GEN ** 2] * wts[GEN ** 1] * 4 + tsel_0_32 * xp[GEN ** 2] * wts[GEN ** 1] * 8 + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 1] * 1 + tsel_1_30 * xp[GEN ** 3] * wts[GEN ** 1] * 2 + tsel_1_31 * xp[GEN ** 3] * wts[GEN ** 1] * 4 + tsel_1_32 * xp[GEN ** 3] * wts[GEN ** 1] * 8
    ic = ic + kmo * pc_5_4
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_4)
    kmo = tsel_0_33 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_1_33 * xp[GEN ** 3] * wts[GEN ** 1] * 1
    ic = ic + kmo * pc_5_5
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_5)
    kmo = tsel_0_34 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_0_35 * xp[GEN ** 2] * wts[GEN ** 1] * 2 + tsel_0_36 * xp[GEN ** 2] * wts[GEN ** 1] * 4 + tsel_0_37 * xp[GEN ** 2] * wts[GEN ** 1] * 8 + tsel_1_34 * xp[GEN ** 3] * wts[GEN ** 1] * 1 + tsel_1_35 * xp[GEN ** 3] * wts[GEN ** 1] * 2 + tsel_1_36 * xp[GEN ** 3] * wts[GEN ** 1] * 4 + tsel_1_37 * xp[GEN ** 3] * wts[GEN ** 1] * 8
    ic = ic + kmo * pc_5_6
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_6)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 1] * 2 + tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 1] * 4 + tsel_0_45 * xp[GEN ** 2] * wts[GEN ** 1] * 8 + tsel_0_46 * xp[GEN ** 2] * wts[GEN ** 1] * 16 + tsel_0_47 * xp[GEN ** 2] * wts[GEN ** 1] * 32 + tsel_0_48 * xp[GEN ** 2] * wts[GEN ** 1] * 64 + tsel_0_49 * xp[GEN ** 2] * wts[GEN ** 1] * 128 + tsel_0_50 * xp[GEN ** 2] * wts[GEN ** 1] * 256 + tsel_0_51 * xp[GEN ** 2] * wts[GEN ** 1] * 512 + tsel_0_52 * xp[GEN ** 2] * wts[GEN ** 1] * 1024 + tsel_0_53 * xp[GEN ** 2] * wts[GEN ** 1] * 2048 + tsel_0_54 * xp[GEN ** 2] * wts[GEN ** 1] * 4096 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 1] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 1] * 2 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 1] * 4 + tsel_1_45 * xp[GEN ** 3] * wts[GEN ** 1] * 8 + tsel_1_46 * xp[GEN ** 3] * wts[GEN ** 1] * 16 + tsel_1_47 * xp[GEN ** 3] * wts[GEN ** 1] * 32 + tsel_1_48 * xp[GEN ** 3] * wts[GEN ** 1] * 64 + tsel_1_49 * xp[GEN ** 3] * wts[GEN ** 1] * 128 + tsel_1_50 * xp[GEN ** 3] * wts[GEN ** 1] * 256 + tsel_1_51 * xp[GEN ** 3] * wts[GEN ** 1] * 512 + tsel_1_52 * xp[GEN ** 3] * wts[GEN ** 1] * 1024 + tsel_1_53 * xp[GEN ** 3] * wts[GEN ** 1] * 2048 + tsel_1_54 * xp[GEN ** 3] * wts[GEN ** 1] * 4096
    ic = ic + kmo * pc_5_7
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_7)
    kmo = tsel_0_38 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_0_39 * xp[GEN ** 2] * wts[GEN ** 1] * 2 + tsel_1_38 * xp[GEN ** 3] * wts[GEN ** 1] * 1 + tsel_1_39 * xp[GEN ** 3] * wts[GEN ** 1] * 2
    ic = ic + kmo * pc_5_8
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_8)
    kmo = tsel_0_40 * xp[GEN ** 2] * wts[GEN ** 1] * 1 + tsel_0_41 * xp[GEN ** 2] * wts[GEN ** 1] * 2 + tsel_1_40 * xp[GEN ** 3] * wts[GEN ** 1] * 1 + tsel_1_41 * xp[GEN ** 3] * wts[GEN ** 1] * 2
    ic = ic + kmo * pc_5_9
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_9)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 14] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 14] * 1
    ic = ic + kmo * cols[GEN ** 69]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 69)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_10
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_10)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_11
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_11)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_12
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_12)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_13
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_13)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_14
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_14)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_15
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_15)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 72]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 72)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 5] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 5] * 1
    ic = ic + kmo * cols[GEN ** 73]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 73)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 6] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 6] * 1
    ic = ic + kmo * cols[GEN ** 74]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 74)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 7] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 7] * 1
    ic = ic + kmo * cols[GEN ** 75]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 75)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 8] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 8] * 1
    ic = ic + kmo * cols[GEN ** 76]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 76)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 9] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 9] * 1
    ic = ic + kmo * cols[GEN ** 77]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 77)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 10] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 10] * 1
    ic = ic + kmo * cols[GEN ** 78]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 78)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 11] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 11] * 1
    ic = ic + kmo * cols[GEN ** 79]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 79)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 12] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 12] * 1
    ic = ic + kmo * cols[GEN ** 80]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 80)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 13] * 1 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 13] * 1
    ic = ic + kmo * cols[GEN ** 81]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 81)
    kmo = tsel_0_33 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_33 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 82]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 82)
    kmo = tsel_0_25 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_33 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_25 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_33 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_16
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_16)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_17
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_17)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_18
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_18)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_19
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_19)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_20
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_20)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_21
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_21)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_22
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_22)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_23
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_23)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_24
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_24)
    kmo = tsel_0_25 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_25 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 85]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 85)
    kmo = tsel_0_25 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_25 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_25 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_25 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_25
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_25)
    kmo = tsel_0_25 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_25 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 86]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 86)
    kmo = tsel_0_25 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_26 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_25 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_26 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_26
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_26)
    kmo = tsel_0_26 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_26 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 87]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 87)
    kmo = tsel_0_26 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_26 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_26 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_26 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_27
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_27)
    kmo = tsel_0_26 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_26 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 88]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 88)
    kmo = tsel_0_26 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_27 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_26 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_27 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_28
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_28)
    kmo = tsel_0_27 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_27 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 89]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 89)
    kmo = tsel_0_27 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_27 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_27 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_27 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_29
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_29)
    kmo = tsel_0_27 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_27 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 90]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 90)
    kmo = tsel_0_27 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_27 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_30
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_30)
    kmo = tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 91]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 91)
    kmo = tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_31
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_31)
    kmo = tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_32
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_32)
    kmo = tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 92]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 92)
    kmo = tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_33
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_33)
    kmo = tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_34
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_34)
    kmo = tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 93]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 93)
    kmo = tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_35
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_35)
    kmo = tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_36
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_36)
    kmo = tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 94]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 94)
    kmo = tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_30 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_30 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_37
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_37)
    kmo = tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_38
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_38)
    kmo = tsel_0_30 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_30 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 95]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 95)
    kmo = tsel_0_30 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_30 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_30 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_30 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_39
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_39)
    kmo = tsel_0_30 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_30 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 96]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 96)
    kmo = tsel_0_30 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_31 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_30 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_31 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_40
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_40)
    kmo = tsel_0_31 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_31 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 97]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 97)
    kmo = tsel_0_31 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_31 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_31 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_31 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_41
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_41)
    kmo = tsel_0_31 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_31 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 98]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 98)
    kmo = tsel_0_31 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_32 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_31 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_32 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_42
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_42)
    kmo = tsel_0_32 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_32 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 99]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 99)
    kmo = tsel_0_32 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_32 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_32 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_32 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_43
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_43)
    kmo = tsel_0_32 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_32 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 100]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 100)
    kmo = tsel_0_32 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_33 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_32 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_33 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_44
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_44)
    kmo = tsel_0_33 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_33 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 101]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 101)
    kmo = tsel_0_33 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_33 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_33 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_33 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_45
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_45)
    kmo = tsel_0_34 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_34 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 102]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 102)
    kmo = tsel_0_34 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_34 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 103]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 103)
    kmo = tsel_0_35 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_35 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 104]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 104)
    kmo = tsel_0_35 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_35 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 105]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 105)
    kmo = tsel_0_36 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_36 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 106]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 106)
    kmo = tsel_0_36 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_36 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 107]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 107)
    kmo = tsel_0_37 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_37 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 108]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 108)
    kmo = tsel_0_37 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_37 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 109]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 109)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 110]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 110)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_46
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_46)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 0 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 0
    ic = ic + kmo * pc_5_47
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_47)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_48
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_48)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_49
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_49)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_50
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_50)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_51
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_51)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_52
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_52)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_53
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_53)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_54
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_54)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 111]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 111)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_55
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_55)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 0 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 0
    ic = ic + kmo * pc_5_56
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_56)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_57
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_57)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_58
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_58)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_59
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_59)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_60
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_60)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_61
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_61)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_62
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_62)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_63
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_63)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 112]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 112)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_64
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_64)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_65
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_65)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_66
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_66)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_67
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_67)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_68
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_68)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_69
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_69)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_70
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_70)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_71
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_71)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_72
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_72)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 113]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 113)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_73
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_73)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_74
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_74)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_75
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_75)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_76
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_76)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_77
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_77)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_78
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_78)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_79
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_79)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_80
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_80)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_81
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_81)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 114]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 114)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_82
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_82)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_83
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_83)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 115]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 115)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_45 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_45 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_84
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_84)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_85
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_85)
    kmo = tsel_0_45 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_45 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 116]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 116)
    kmo = tsel_0_45 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_45 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_45 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_45 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_86
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_86)
    kmo = tsel_0_45 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_45 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 117]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 117)
    kmo = tsel_0_45 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_46 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_45 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_46 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_87
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_87)
    kmo = tsel_0_46 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_46 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 118]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 118)
    kmo = tsel_0_46 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_46 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_46 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_46 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_88
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_88)
    kmo = tsel_0_46 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_46 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 119]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 119)
    kmo = tsel_0_46 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_47 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_46 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_47 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_89
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_89)
    kmo = tsel_0_47 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_47 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 120]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 120)
    kmo = tsel_0_47 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_47 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_47 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_47 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_90
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_90)
    kmo = tsel_0_47 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_47 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 121]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 121)
    kmo = tsel_0_47 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_48 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_47 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_48 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_91
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_91)
    kmo = tsel_0_48 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_48 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 122]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 122)
    kmo = tsel_0_48 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_48 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_48 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_48 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_92
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_92)
    kmo = tsel_0_48 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_48 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 123]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 123)
    kmo = tsel_0_48 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_49 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_48 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_49 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_93
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_93)
    kmo = tsel_0_49 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_49 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 124]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 124)
    kmo = tsel_0_49 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_49 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_49 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_49 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_94
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_94)
    kmo = tsel_0_49 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_49 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 125]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 125)
    kmo = tsel_0_49 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_0_50 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_49 * xp[GEN ** 3] * wts[GEN ** 4] * 1 + tsel_1_50 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_95
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_95)
    kmo = tsel_0_50 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_50 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 126]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 126)
    kmo = tsel_0_50 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_0_50 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_50 * xp[GEN ** 3] * wts[GEN ** 3] * 1 + tsel_1_50 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_96
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_96)
    kmo = tsel_0_51 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_51 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 127]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 127)
    kmo = tsel_0_51 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_51 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 128]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 128)
    kmo = tsel_0_52 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_52 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 129]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 129)
    kmo = tsel_0_52 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_52 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 130]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 130)
    kmo = tsel_0_53 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_53 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 131]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 131)
    kmo = tsel_0_53 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_53 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 132]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 132)
    kmo = tsel_0_54 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_54 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * cols[GEN ** 133]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 133)
    kmo = tsel_0_54 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_54 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * cols[GEN ** 134]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 134)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_97
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_97)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_98
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_98)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_99
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_99)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_100
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_100)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_101
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_101)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_102
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_102)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_103
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_103)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_104
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_104)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_105
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_105)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_106
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_106)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_107
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_107)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_108
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_108)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_109
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_109)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_110
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_110)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_111
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_111)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_112
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_112)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_113
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_113)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_114
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_114)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_115
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_115)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_116
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_116)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_117
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_117)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_118
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_118)
    kmo = tsel_0_27 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_27 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_119
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_119)
    kmo = tsel_0_30 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_30 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_120
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_120)
    kmo = tsel_0_38 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_38 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_121
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_121)
    kmo = tsel_0_38 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_38 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_122
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_122)
    kmo = tsel_0_39 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_39 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_123
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_123)
    kmo = tsel_0_40 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_40 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_124
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_124)
    kmo = tsel_0_40 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_40 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_125
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_125)
    kmo = tsel_0_41 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_41 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_126
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_126)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_127
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_127)
    kmo = tsel_0_45 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_128
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_128)
    kmo = tsel_0_46 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_129
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_129)
    kmo = tsel_0_47 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_130
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_130)
    kmo = tsel_0_48 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_131
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_131)
    kmo = tsel_0_49 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_132
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_132)
    kmo = tsel_0_50 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_133
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_133)
    kmo = tsel_0_51 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_134
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_134)
    kmo = tsel_0_52 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_135
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_135)
    kmo = tsel_0_53 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_136
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_136)
    kmo = tsel_0_54 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_137
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_137)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_138
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_138)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_139
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_139)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_140
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_140)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_141
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_141)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_142
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_142)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_143
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_143)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_144
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_144)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_145
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_145)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_146
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_146)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_147
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_147)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 4] * 1 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 4] * 1
    ic = ic + kmo * pc_5_148
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_148)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 3] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 3] * 1
    ic = ic + kmo * pc_5_149
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_149)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 2] * 3
    ic = ic + kmo * pc_5_150
    ir, nn = zk_node(tape, nn, 1, ir, kmo, pr_5_150)
    kmo = tsel_0_25 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_25 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_18 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 173]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 173)
    kmo = tsel_0_26 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_26 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_19 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 174]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 174)
    kmo = tsel_0_27 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_27 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_20 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 175]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 175)
    kmo = tsel_0_28 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_28 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_21 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 176]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 176)
    kmo = tsel_0_29 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_29 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_22 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 177]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 177)
    kmo = tsel_0_30 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_30 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_23 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 178]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 178)
    kmo = tsel_0_31 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_31 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_24 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 179]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 179)
    kmo = tsel_0_32 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_32 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_25 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 180]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 180)
    kmo = tsel_0_33 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_33 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_26 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 181]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 181)
    kmo = tsel_0_34 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_34 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_27 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 182]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 182)
    kmo = tsel_0_35 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_35 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_28 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 183]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 183)
    kmo = tsel_0_36 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_36 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_29 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 184]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 184)
    kmo = tsel_0_37 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_37 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_30 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 185]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 185)
    kmo = tsel_0_38 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_38 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_31 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 186]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 186)
    kmo = tsel_0_39 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_39 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_32 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 187]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 187)
    kmo = tsel_0_40 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_40 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_33 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 188]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 188)
    kmo = tsel_0_41 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_41 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_34 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 189]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 189)
    kmo = tsel_0_42 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_42 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_35 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 190]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 190)
    kmo = tsel_0_43 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_43 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_36 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 191]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 191)
    kmo = tsel_0_44 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_44 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_37 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 192]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 192)
    kmo = tsel_0_45 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_45 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_38 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 193]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 193)
    kmo = tsel_0_46 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_46 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_39 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 194]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 194)
    kmo = tsel_0_47 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_47 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_40 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 195]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 195)
    kmo = tsel_0_48 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_48 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_41 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 196]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 196)
    kmo = tsel_0_49 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_49 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_42 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 197]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 197)
    kmo = tsel_0_50 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_50 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_43 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 198]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 198)
    kmo = tsel_0_51 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_51 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_44 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 199]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 199)
    kmo = tsel_0_52 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_52 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_45 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 200]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 200)
    kmo = tsel_0_53 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_53 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_46 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 201]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 201)
    kmo = tsel_0_54 * xp[GEN ** 2] * wts[GEN ** 2] * 1 + tsel_1_54 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_47 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 202]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 202)
    kmo = tsel_0_24 * xp[GEN ** 2] * wts[GEN ** 2] * 2 + tsel_1_24 * xp[GEN ** 3] * wts[GEN ** 2] * 1 + tsel_2_48 * xp[GEN ** 4] * 1 * 1
    ic = ic + kmo * cols[GEN ** 203]
    ir, nn = zk_node(tape, nn, 1, ir, kmo, kc * GEN ** 203)
    tmc = tmc + wt * ic
    tmr, nn = zk_node(tape, nn, 1, tmr, wt, ir)
    d, nn = zk_node(tape, nn, 1, tmr, 1, clr)
    nr = zk_row(rows, nr, tmc + clc, d, 1, zero, 0, zero)
    f0, cursor, nn, nr, na, nk, km0 = zk_keccak(f0, cursor, tape, nn, rows, nr, auxc, na, nk, chi, cols * GEN ** 110, kc * GEN ** 110, z_vals, slices, kdef, tabs, kbase[GEN ** (2 + TABLE_KECCAK)])
    zpows[GEN ** 0] = 1
    zpows[GEN ** 1] = 2
    zpows[GEN ** 2] = 4
    zpows[GEN ** 3] = 8
    zpows[GEN ** 4] = 16
    zpows[GEN ** 5] = 32
    zpows[GEN ** 6] = 64
    zpows[GEN ** 7] = 128
    zpows[GEN ** 8] = 256
    zpows[GEN ** 9] = 512
    zpows[GEN ** 10] = 1024
    zpows[GEN ** 11] = 2048
    zpows[GEN ** 12] = 4096
    zpows[GEN ** 13] = 8192
    zpows[GEN ** 14] = 16384
    zpows[GEN ** 15] = 32768
    zpows[GEN ** 16] = 65536
    zpows[GEN ** 17] = 131072
    zpows[GEN ** 18] = 262144
    zpows[GEN ** 19] = 524288
    zpows[GEN ** 20] = 1048576
    zpows[GEN ** 21] = 2097152
    zpows[GEN ** 22] = 4194304
    zpows[GEN ** 23] = 8388608
    zpows[GEN ** 24] = 16777216
    zpows[GEN ** 25] = 33554432
    zpows[GEN ** 26] = 67108864
    zpows[GEN ** 27] = 134217728
    zpows[GEN ** 28] = 268435456
    zpows[GEN ** 29] = 536870912
    zpows[GEN ** 30] = 1073741824
    zpows[GEN ** 31] = 2147483648
    zpows[GEN ** 32] = 4294967296
    zpows[GEN ** 33] = 8589934592
    zpows[GEN ** 34] = 17179869184
    zpows[GEN ** 35] = 34359738368
    zpows[GEN ** 36] = 68719476736
    zpows[GEN ** 37] = 137438953472
    zpows[GEN ** 38] = 274877906944
    zpows[GEN ** 39] = 549755813888
    zpows[GEN ** 40] = 1099511627776
    zpows[GEN ** 41] = 2199023255552
    zpows[GEN ** 42] = 4398046511104
    zpows[GEN ** 43] = 8796093022208
    zpows[GEN ** 44] = 17592186044416
    zpows[GEN ** 45] = 35184372088832
    zpows[GEN ** 46] = 70368744177664
    zpows[GEN ** 47] = 140737488355328
    zpows[GEN ** 48] = 281474976710656
    zpows[GEN ** 49] = 562949953421312
    zpows[GEN ** 50] = 1125899906842624
    zpows[GEN ** 51] = 2251799813685248
    zpows[GEN ** 52] = 4503599627370496
    zpows[GEN ** 53] = 9007199254740992
    zpows[GEN ** 54] = 18014398509481984
    zpows[GEN ** 55] = 36028797018963968
    zpows[GEN ** 56] = 72057594037927936
    zpows[GEN ** 57] = 144115188075855872
    zpows[GEN ** 58] = 288230376151711744
    zpows[GEN ** 59] = 576460752303423488
    zpows[GEN ** 60] = 1152921504606846976
    zpows[GEN ** 61] = 2305843009213693952
    zpows[GEN ** 62] = 4611686018427387904
    zpows[GEN ** 63] = 9223372036854775808
    zpows[GEN ** 64] = 1
    zpows[GEN ** 65] = 74962121387008428
    zpows[GEN ** 66] = 6150600619072481676
    zpows[GEN ** 67] = 12367163032243276435
    zpows[GEN ** 68] = 18446652706856364859
    zpows[GEN ** 69] = 12250358661049025734
    zpows[GEN ** 70] = 18442707865311310175
    zpows[GEN ** 71] = 49532994533529414
    zpows[GEN ** 72] = 6148825560630040792
    zpows[GEN ** 73] = 91471224164188690
    zpows[GEN ** 74] = 12315187176431281982
    zpows[GEN ** 75] = 12387995401662235817
    zpows[GEN ** 76] = 3616359975891
    zpows[GEN ** 77] = 498788020622539869
    zpows[GEN ** 78] = 6148532867225423880
    zpows[GEN ** 79] = 6033685127755540173
    zpows[GEN ** 80] = 18446655764902830315
    zpows[GEN ** 81] = 12677909653791316591
    zpows[GEN ** 82] = 6147313379997572035
    zpows[GEN ** 83] = 12679051974182972965
    zpows[GEN ** 84] = 12297745915489273189
    zpows[GEN ** 85] = 5814727570895082796
    zpows[GEN ** 86] = 18425645231552605959
    zpows[GEN ** 87] = 427279795841864518
    zpows[GEN ** 88] = 6148910218747307998
    zpows[GEN ** 89] = 6166284808360832839
    zpows[GEN ** 90] = 6187399572499404374
    zpows[GEN ** 91] = 12279333081767622763
    zpows[GEN ** 92] = 12297917920371809088
    zpows[GEN ** 93] = 17390623453210571215
    zpows[GEN ** 94] = 18403297838149860749
    zpows[GEN ** 95] = 17388929299115244825
    zpows[GEN ** 96] = 93462766681859
    zpows[GEN ** 97] = 5905596756705430089
    zpows[GEN ** 98] = 18374759335217970895
    zpows[GEN ** 99] = 333543505103297579
    zpows[GEN ** 100] = 12298177220369864553
    zpows[GEN ** 101] = 17704212638025472634
    zpows[GEN ** 102] = 12250163424587078027
    zpows[GEN ** 103] = 11599594458085659018
    zpows[GEN ** 104] = 18446444976415597643
    zpows[GEN ** 105] = 18037767078177954428
    zpows[GEN ** 106] = 12323790562935250684
    zpows[GEN ** 107] = 12615415993954870325
    zpows[GEN ** 108] = 483420094314131
    zpows[GEN ** 109] = 13285558756361077375
    zpows[GEN ** 110] = 6172265035440826047
    zpows[GEN ** 111] = 13276663646195007278
    zpows[GEN ** 112] = 12297834902921928959
    zpows[GEN ** 113] = 13831429398011971294
    zpows[GEN ** 114] = 18350442415831366782
    zpows[GEN ** 115] = 1538861736364640985
    zpows[GEN ** 116] = 12297194613610085652
    zpows[GEN ** 117] = 6589363219593802295
    zpows[GEN ** 118] = 12370490781691136004
    zpows[GEN ** 119] = 6577452611213565033
    zpows[GEN ** 120] = 12297904494308648769
    zpows[GEN ** 121] = 17138687079204183767
    zpows[GEN ** 122] = 220588150374878628
    zpows[GEN ** 123] = 1310823955321868035
    zpows[GEN ** 124] = 731905259297803
    zpows[GEN ** 125] = 11154177182981447315
    zpows[GEN ** 126] = 242823900447513115
    zpows[GEN ** 127] = 14964239640807081139
    zpows[GEN ** 128] = 1
    zpows[GEN ** 129] = 18039947418024139134
    zpows[GEN ** 130] = 5812368083904874709
    zpows[GEN ** 131] = 20614708171434510
    zpows[GEN ** 132] = 12612049045170180262
    zpows[GEN ** 133] = 13489313411629670834
    zpows[GEN ** 134] = 5769379176472839827
    zpows[GEN ** 135] = 130647478306242447
    zpows[GEN ** 136] = 18321212328940417678
    zpows[GEN ** 137] = 17369921468828457003
    zpows[GEN ** 138] = 12729272823516127214
    zpows[GEN ** 139] = 17655111755604846441
    zpows[GEN ** 140] = 12614615550327535529
    zpows[GEN ** 141] = 6052675115247481125
    zpows[GEN ** 142] = 1515864058666039125
    zpows[GEN ** 143] = 1312562292380698842
    zpows[GEN ** 144] = 80132871367001762
    zpows[GEN ** 145] = 12448934807522305702
    zpows[GEN ** 146] = 6289930096584278707
    zpows[GEN ** 147] = 17583259375119514876
    zpows[GEN ** 148] = 17461274697525699342
    zpows[GEN ** 149] = 17047761569897761226
    zpows[GEN ** 150] = 6322847605974878683
    zpows[GEN ** 151] = 12436491108394056300
    zpows[GEN ** 152] = 12326931691880399991
    zpows[GEN ** 153] = 5617722530586401376
    zpows[GEN ** 154] = 18388483524697064294
    zpows[GEN ** 155] = 13600383346916957073
    zpows[GEN ** 156] = 1147089552629349281
    zpows[GEN ** 157] = 5393466767302739960
    zpows[GEN ** 158] = 736376571723617843
    zpows[GEN ** 159] = 761666981909976746
    zpows[GEN ** 160] = 3193222135652212
    zpows[GEN ** 161] = 12148602949922616228
    zpows[GEN ** 162] = 12336310601144202318
    zpows[GEN ** 163] = 18275675828081184618
    zpows[GEN ** 164] = 18345100464232093918
    zpows[GEN ** 165] = 1107504163267797992
    zpows[GEN ** 166] = 6315526507272545658
    zpows[GEN ** 167] = 11854186053460498320
    zpows[GEN ** 168] = 6230988650604292985
    zpows[GEN ** 169] = 16399714355609812978
    zpows[GEN ** 170] = 2244986111057607538
    zpows[GEN ** 171] = 16514920100612375944
    zpows[GEN ** 172] = 18141819073274612981
    zpows[GEN ** 173] = 17506220599543435509
    zpows[GEN ** 174] = 16894936002499405217
    zpows[GEN ** 175] = 17355500718139958667
    zpows[GEN ** 176] = 12391121305231363663
    zpows[GEN ** 177] = 17125522916039446728
    zpows[GEN ** 178] = 17521279128681252891
    zpows[GEN ** 179] = 16772486714808559512
    zpows[GEN ** 180] = 5859801152441597577
    zpows[GEN ** 181] = 5254007607140424659
    zpows[GEN ** 182] = 17380148838814424219
    zpows[GEN ** 183] = 183351372907609791
    zpows[GEN ** 184] = 6220626633272141853
    zpows[GEN ** 185] = 5503931288274527412
    zpows[GEN ** 186] = 16409772111097205303
    zpows[GEN ** 187] = 2082845539206968180
    zpows[GEN ** 188] = 209472088434466754
    zpows[GEN ** 189] = 15524159974525946558
    zpows[GEN ** 190] = 4808594364976881391
    zpows[GEN ** 191] = 3595692160467091262
    zpows[GEN ** 192] = 1
    zpows[GEN ** 193] = 1406365973223339454
    zpows[GEN ** 194] = 5437469698763298952
    zpows[GEN ** 195] = 11699917141955904976
    zpows[GEN ** 196] = 16637286567612537920
    zpows[GEN ** 197] = 5534365736880585838
    zpows[GEN ** 198] = 18242107766064282758
    zpows[GEN ** 199] = 2172680278702709949
    zpows[GEN ** 200] = 1791104586889564209
    zpows[GEN ** 201] = 12559439722656850041
    zpows[GEN ** 202] = 17452053613955366735
    zpows[GEN ** 203] = 18019861361189708045
    zpows[GEN ** 204] = 5800406325982784549
    zpows[GEN ** 205] = 18329649365716371950
    zpows[GEN ** 206] = 6433441404181754406
    zpows[GEN ** 207] = 13380257106699956093
    zpows[GEN ** 208] = 5532225425759037722
    zpows[GEN ** 209] = 13161480362891768018
    zpows[GEN ** 210] = 16954332273916774775
    zpows[GEN ** 211] = 17938232780759293161
    zpows[GEN ** 212] = 539345007116068708
    zpows[GEN ** 213] = 6752734607945287067
    zpows[GEN ** 214] = 1277067515217894167
    zpows[GEN ** 215] = 798515117464690814
    zpows[GEN ** 216] = 13407431621792722790
    zpows[GEN ** 217] = 1638628865787596673
    zpows[GEN ** 218] = 5768540824025060770
    zpows[GEN ** 219] = 13659419163902210375
    zpows[GEN ** 220] = 12510989342802667528
    zpows[GEN ** 221] = 5787654866457429332
    zpows[GEN ** 222] = 11933890667716153959
    zpows[GEN ** 223] = 11833172510924650936
    zpows[GEN ** 224] = 17465559541434070915
    zpows[GEN ** 225] = 16581935951911860105
    zpows[GEN ** 226] = 12090679396420483998
    zpows[GEN ** 227] = 12409752539592964204
    zpows[GEN ** 228] = 1937364622763346260
    zpows[GEN ** 229] = 6007971468900686445
    zpows[GEN ** 230] = 1189534462486118256
    zpows[GEN ** 231] = 11595607699919729526
    zpows[GEN ** 232] = 398146561393282939
    zpows[GEN ** 233] = 16936721463306655054
    zpows[GEN ** 234] = 12208334839355600005
    zpows[GEN ** 235] = 2194207126196542941
    zpows[GEN ** 236] = 6578037062914108770
    zpows[GEN ** 237] = 16164483626850339516
    zpows[GEN ** 238] = 6243971168423552228
    zpows[GEN ** 239] = 209789251801566294
    zpows[GEN ** 240] = 13040466575833240978
    zpows[GEN ** 241] = 2294728277631782218
    zpows[GEN ** 242] = 6543700767627604394
    zpows[GEN ** 243] = 12763956466725810988
    zpows[GEN ** 244] = 12321872941821980420
    zpows[GEN ** 245] = 362878488443354528
    zpows[GEN ** 246] = 16229173505828830712
    zpows[GEN ** 247] = 132364154801082223
    zpows[GEN ** 248] = 13779265558540894641
    zpows[GEN ** 249] = 1604757052497856419
    zpows[GEN ** 250] = 18109250205173664268
    zpows[GEN ** 251] = 16506482437144835687
    zpows[GEN ** 252] = 13311687675957853924
    zpows[GEN ** 253] = 16138086616133762572
    zpows[GEN ** 254] = 12242252529261409194
    zpows[GEN ** 255] = 11452105988816421849
    zpows[GEN ** 256] = 1
    zpows[GEN ** 257] = 6656922126492271877
    zpows[GEN ** 258] = 13359044734667447757
    zpows[GEN ** 259] = 832949216205691178
    zpows[GEN ** 260] = 13081489766298454731
    zpows[GEN ** 261] = 1910632122154755107
    zpows[GEN ** 262] = 194942339488815512
    zpows[GEN ** 263] = 1350001302191854188
    zpows[GEN ** 264] = 12969455067531443315
    zpows[GEN ** 265] = 2237388527212003377
    zpows[GEN ** 266] = 5614815694391374505
    zpows[GEN ** 267] = 1147246810737188939
    zpows[GEN ** 268] = 1471237760960839836
    zpows[GEN ** 269] = 17640556891481905079
    zpows[GEN ** 270] = 1891412205550899856
    zpows[GEN ** 271] = 12088290357129425183
    zpows[GEN ** 272] = 12854470937230884840
    zpows[GEN ** 273] = 17997175786379180803
    zpows[GEN ** 274] = 5194347424535741805
    zpows[GEN ** 275] = 5902890950409923235
    zpows[GEN ** 276] = 13130543645464668250
    zpows[GEN ** 277] = 5258938138191571609
    zpows[GEN ** 278] = 1609297652159811054
    zpows[GEN ** 279] = 17459377577604993775
    zpows[GEN ** 280] = 5473526933778810428
    zpows[GEN ** 281] = 5669888511850671168
    zpows[GEN ** 282] = 1416142670271497363
    zpows[GEN ** 283] = 5042132624565190000
    zpows[GEN ** 284] = 1795024220677119259
    zpows[GEN ** 285] = 12645937728940066587
    zpows[GEN ** 286] = 17137433705421277135
    zpows[GEN ** 287] = 126688770963730115
    zpows[GEN ** 288] = 12933450780795347654
    zpows[GEN ** 289] = 6224168607122347384
    zpows[GEN ** 290] = 1268155251643711896
    zpows[GEN ** 291] = 17672823276588085241
    zpows[GEN ** 292] = 12958279553152176790
    zpows[GEN ** 293] = 11829571425272231002
    zpows[GEN ** 294] = 13765563318469411497
    zpows[GEN ** 295] = 16289950192016424964
    zpows[GEN ** 296] = 11784008784047770910
    zpows[GEN ** 297] = 1114816393961678839
    zpows[GEN ** 298] = 17497405876578151773
    zpows[GEN ** 299] = 11542283525422191518
    zpows[GEN ** 300] = 2200566899753935700
    zpows[GEN ** 301] = 303463162634589432
    zpows[GEN ** 302] = 175066922435643859
    zpows[GEN ** 303] = 6145696445498824008
    zpows[GEN ** 304] = 13177553303704548684
    zpows[GEN ** 305] = 6196061825702330047
    zpows[GEN ** 306] = 17535608851808507676
    zpows[GEN ** 307] = 4969077455468538080
    zpows[GEN ** 308] = 1090431394713039134
    zpows[GEN ** 309] = 18122414303960504307
    zpows[GEN ** 310] = 11600499185036955611
    zpows[GEN ** 311] = 5129292402427779134
    zpows[GEN ** 312] = 6455732560071360757
    zpows[GEN ** 313] = 11693161891436140639
    zpows[GEN ** 314] = 12342049162676645236
    zpows[GEN ** 315] = 12168955753371944046
    zpows[GEN ** 316] = 2197052590837873364
    zpows[GEN ** 317] = 2895351595298490345
    zpows[GEN ** 318] = 74416494474109365
    zpows[GEN ** 319] = 14158107666438059017
    zpows[GEN ** 320] = 1
    zpows[GEN ** 321] = 13174495406275522402
    zpows[GEN ** 322] = 12024447909651637749
    zpows[GEN ** 323] = 4885710113356648097
    zpows[GEN ** 324] = 13393486797395263463
    zpows[GEN ** 325] = 5266056241672128281
    zpows[GEN ** 326] = 11845719560249574086
    zpows[GEN ** 327] = 17048043978316084071
    zpows[GEN ** 328] = 16251283266509727112
    zpows[GEN ** 329] = 18165960445865948622
    zpows[GEN ** 330] = 12018730779157246298
    zpows[GEN ** 331] = 1469644779790912049
    zpows[GEN ** 332] = 18280283190972332837
    zpows[GEN ** 333] = 5099594664385937797
    zpows[GEN ** 334] = 6589481811395002148
    zpows[GEN ** 335] = 1321736949609824689
    zpows[GEN ** 336] = 1733189407169659334
    zpows[GEN ** 337] = 16172302655514479002
    zpows[GEN ** 338] = 393319127326269906
    zpows[GEN ** 339] = 17584567668572491603
    zpows[GEN ** 340] = 12163998255988938713
    zpows[GEN ** 341] = 12463186624577180523
    zpows[GEN ** 342] = 1918754074298706097
    zpows[GEN ** 343] = 4730604704761204616
    zpows[GEN ** 344] = 4645641153045312251
    zpows[GEN ** 345] = 13049892683362124806
    zpows[GEN ** 346] = 12739122793587468986
    zpows[GEN ** 347] = 4924975141212778967
    zpows[GEN ** 348] = 13322428533620765372
    zpows[GEN ** 349] = 12858953895744394726
    zpows[GEN ** 350] = 6786267955933361409
    zpows[GEN ** 351] = 17222405211527483354
    zpows[GEN ** 352] = 1771135578840730303
    zpows[GEN ** 353] = 2088404867052771372
    zpows[GEN ** 354] = 6347220394130316213
    zpows[GEN ** 355] = 908585541736439099
    zpows[GEN ** 356] = 4661087894756981727
    zpows[GEN ** 357] = 12565576189719920556
    zpows[GEN ** 358] = 4801971718846577988
    zpows[GEN ** 359] = 11717439303721726792
    zpows[GEN ** 360] = 13512824210286008284
    zpows[GEN ** 361] = 17501112953116911217
    zpows[GEN ** 362] = 18114066868479812456
    zpows[GEN ** 363] = 1663310510037327723
    zpows[GEN ** 364] = 1849845057445097389
    zpows[GEN ** 365] = 16624832592738760276
    zpows[GEN ** 366] = 11555582214597335799
    zpows[GEN ** 367] = 13279758910178975602
    zpows[GEN ** 368] = 16231189402756863273
    zpows[GEN ** 369] = 11630403661353686828
    zpows[GEN ** 370] = 13239260993375285333
    zpows[GEN ** 371] = 11924894722062489678
    zpows[GEN ** 372] = 17750418951372992025
    zpows[GEN ** 373] = 6220555225478926292
    zpows[GEN ** 374] = 12751076523865941630
    zpows[GEN ** 375] = 16808962450014656869
    zpows[GEN ** 376] = 17420566845246156710
    zpows[GEN ** 377] = 13579527728924082056
    zpows[GEN ** 378] = 12063335737937662798
    zpows[GEN ** 379] = 730805756311544049
    zpows[GEN ** 380] = 12185732862141165594
    zpows[GEN ** 381] = 15776253710006808540
    zpows[GEN ** 382] = 6864422864884918185
    zpows[GEN ** 383] = 14279950773841441890
    zpows[GEN ** 384] = 1
    zpows[GEN ** 385] = 98799108396552527
    zpows[GEN ** 386] = 7508852687479269
    zpows[GEN ** 387] = 16377646705614971421
    zpows[GEN ** 388] = 313291816297574
    zpows[GEN ** 389] = 12363572321019852651
    zpows[GEN ** 390] = 2051309156788280272
    zpows[GEN ** 391] = 5085194955728506420
    zpows[GEN ** 392] = 6076785667380547347
    zpows[GEN ** 393] = 18121698581730034875
    zpows[GEN ** 394] = 13538066639024870836
    zpows[GEN ** 395] = 4836112332347386018
    zpows[GEN ** 396] = 875272367584978439
    zpows[GEN ** 397] = 6432764574967583026
    zpows[GEN ** 398] = 17711403033813346583
    zpows[GEN ** 399] = 12917757563138364753
    zpows[GEN ** 400] = 13470757684146121986
    zpows[GEN ** 401] = 4996231059152331360
    zpows[GEN ** 402] = 6175144460799125700
    zpows[GEN ** 403] = 13083110247111317305
    zpows[GEN ** 404] = 11934635869363853649
    zpows[GEN ** 405] = 1289724876165520918
    zpows[GEN ** 406] = 12763774670279967400
    zpows[GEN ** 407] = 18128557732393085639
    zpows[GEN ** 408] = 4784279630848055973
    zpows[GEN ** 409] = 16835974454728938241
    zpows[GEN ** 410] = 13316851542690345583
    zpows[GEN ** 411] = 13046607961854415584
    zpows[GEN ** 412] = 1345577871140614292
    zpows[GEN ** 413] = 127650402158529490
    zpows[GEN ** 414] = 16296175123282597468
    zpows[GEN ** 415] = 16777214432767931537
    zpows[GEN ** 416] = 12749500389507444802
    zpows[GEN ** 417] = 18143865110040247971
    zpows[GEN ** 418] = 11595338079772721008
    zpows[GEN ** 419] = 17132292787959108785
    zpows[GEN ** 420] = 13815341062042630844
    zpows[GEN ** 421] = 248015205305620794
    zpows[GEN ** 422] = 16698725178856948332
    zpows[GEN ** 423] = 17497695990034998022
    zpows[GEN ** 424] = 12176797711177157532
    zpows[GEN ** 425] = 357756136849508074
    zpows[GEN ** 426] = 1967313052377810447
    zpows[GEN ** 427] = 16856113449990466424
    zpows[GEN ** 428] = 16379143416990048029
    zpows[GEN ** 429] = 12458870963995342424
    zpows[GEN ** 430] = 1220703822955095807
    zpows[GEN ** 431] = 511888297467546211
    zpows[GEN ** 432] = 16229157463674537425
    zpows[GEN ** 433] = 11833741035732403733
    zpows[GEN ** 434] = 5461997664233642816
    zpows[GEN ** 435] = 1688450983553241422
    zpows[GEN ** 436] = 13098494521185406847
    zpows[GEN ** 437] = 16957242100615206477
    zpows[GEN ** 438] = 12010825646880276289
    zpows[GEN ** 439] = 6844436552156286983
    zpows[GEN ** 440] = 5363503919520564747
    zpows[GEN ** 441] = 18307119631961856618
    zpows[GEN ** 442] = 1174437769542368623
    zpows[GEN ** 443] = 17329009824545548131
    zpows[GEN ** 444] = 2034567929892375062
    zpows[GEN ** 445] = 8793946142089117008
    zpows[GEN ** 446] = 1983325147744038199
    zpows[GEN ** 447] = 15911706985094435770
    zpows[GEN ** 448] = 1
    zpows[GEN ** 449] = 69649
    zpows[GEN ** 450] = 4311744769
    zpows[GEN ** 451] = 300171238899985
    zpows[GEN ** 452] = 281474976776218
    zpows[GEN ** 453] = 1157706583775027617
    zpows[GEN ** 454] = 72058805673394458
    zpows[GEN ** 455] = 1156204715243055626
    zpows[GEN ** 456] = 111669150020
    zpows[GEN ** 457] = 7777644629218564
    zpows[GEN ** 458] = 1873527540962903066
    zpows[GEN ** 459] = 11595395657381178945
    zpows[GEN ** 460] = 98517633419844840
    zpows[GEN ** 461] = 17721195178546253661
    zpows[GEN ** 462] = 1965051239618583364
    zpows[GEN ** 463] = 13302112368027285652
    zpows[GEN ** 464] = 69052
    zpows[GEN ** 465] = 4789245564
    zpows[GEN ** 466] = 295432497181116
    zpows[GEN ** 467] = 2047837615396252263
    zpows[GEN ** 468] = 989666022638660931
    zpows[GEN ** 469] = 1620483795186344850
    zpows[GEN ** 470] = 13625371164624751351
    zpows[GEN ** 471] = 1597590451914331240
    zpows[GEN ** 472] = 7508942884890096
    zpows[GEN ** 473] = 449789893309873077
    zpows[GEN ** 474] = 4898889780273483031
    zpows[GEN ** 475] = 16416060270203250278
    zpows[GEN ** 476] = 5324070505663473424
    zpows[GEN ** 477] = 2051567091053084120
    zpows[GEN ** 478] = 17330586847470350474
    zpows[GEN ** 479] = 5588794847359294685
    zpows[GEN ** 480] = 4300293456
    zpows[GEN ** 481] = 299364928983120
    zpows[GEN ** 482] = 94880242813113675
    zpows[GEN ** 483] = 1154334726086650967
    zpows[GEN ** 484] = 4994773784968294987
    zpows[GEN ** 485] = 4207487005867515
    zpows[GEN ** 486] = 2118045009212003017
    zpows[GEN ** 487] = 5293278780257166628
    zpows[GEN ** 488] = 521560368348205086
    zpows[GEN ** 489] = 5751574135543150247
    zpows[GEN ** 490] = 2007991005591083631
    zpows[GEN ** 491] = 12266801684073584420
    zpows[GEN ** 492] = 11541330092364876067
    zpows[GEN ** 493] = 1774564710858155614
    zpows[GEN ** 494] = 2290149611698918187
    zpows[GEN ** 495] = 6797326427689165116
    zpows[GEN ** 496] = 296795116402880
    zpows[GEN ** 497] = 2099173913023509723
    zpows[GEN ** 498] = 1191307831800267981
    zpows[GEN ** 499] = 18313239636724465286
    zpows[GEN ** 500] = 17668840858402469502
    zpows[GEN ** 501] = 13116435242945039078
    zpows[GEN ** 502] = 5273779252130774665
    zpows[GEN ** 503] = 16419774531384928184
    zpows[GEN ** 504] = 17572229338646518711
    zpows[GEN ** 505] = 495504725973531774
    zpows[GEN ** 506] = 875035917583879324
    zpows[GEN ** 507] = 4820926544172431654
    zpows[GEN ** 508] = 5063876111985236649
    zpows[GEN ** 509] = 14580375713938380035
    zpows[GEN ** 510] = 17814220335049270817
    zpows[GEN ** 511] = 15746557759983901341
    f0, nn, nr, na, rt_c, rt_r = zk_ring_switch(f0, km0, tape, nn, rows, nr, auxc, na, slices, kdef[GEN ** 3], mapc, zpows)
    state[GEN ** 0] = f0
    state[GEN ** 1] = cursor
    state[GEN ** 2] = nn
    state[GEN ** 3] = nr
    state[GEN ** 4] = na
    state[GEN ** 5] = nk
    state[GEN ** 6] = rt_c
    state[GEN ** 7] = rt_r
    state[GEN ** 8] = bp
    state[GEN ** 9] = chi
    state[GEN ** 10] = pubc
    state[GEN ** 11] = g_zc_n
    state[GEN ** 12] = z_vals
    state[GEN ** 13] = mapc
    state[GEN ** 14] = cols
    state[GEN ** 15] = kc
    state[GEN ** 16] = mm
    state[GEN ** 17] = km
    for k in unroll(0, BYTECODE_LOG):
        claim[GEN ** k] = bp[GEN ** k]
    for k in unroll(0, 4):
        claim[GEN ** (BYTECODE_LOG + k)] = slot[GEN ** k]
    claim[GEN ** BYTECODE_VARS] = bcv
    return
# ---- end of zk_hidden_walk ----


# ---- zk_verify_execution: written by crates/zk/tests/walk_guest.rs (ZW_BLESS=1), held to it ----
# The zero-knowledge execution verifier (zk::execution::verify_execution): the program's IV and the public
# input, two cells each, as a node's statement carries them; the proof from the hint streams (aggregation's
# zk_guest::zk_hints). It writes the fresh bytecode claim, its point then its value, into `claim`.
def zk_verify_execution(fsiv, pib, claim):
    stream = HeapBuf(ZK_STREAM_CAP)
    auxc = HeapBuf(ZK_AUX_CAP)
    tape = HeapBuf(const(ZK_NODES_CAP * ZK_NODE_CELLS))
    rows = HeapBuf(const(ZK_ROWS_CAP * ZK_ROW_CELLS))
    img = HeapBuf(const(ZK_NODE0 + ZK_NODES_CAP))
    kdef = HeapBuf(4)
    state = HeapBuf(ZK_STATE_CELLS)
    head = HeapBuf(12)
    pend = HeapBuf(8)
    eqbuf = HeapBuf(const(2 ** (ZK_LR_MIN + ZK_LR_ARMS)))
    pcs_pt = HeapBuf(ZK_PCS_POINT_CAP)
    shape_h = HeapBuf(1)
    selpt = HeapBuf(const(4 * SEL_NIBBLES))
    selpt1 = HeapBuf(const(4 * SEL_NIBBLES))
    abv = HeapBuf(const(4 * SEL_NIBBLES + 1))
    c_table = HeapBuf(BASE_FIELD_BITS)
    g_squares = exponent_tables()
    tabs = g_squares * GEN ** WIN_TAB_AT
    hint_witness(stream[0:ZK_STREAM_CAP], "stream")
    hint_witness(auxc[0:ZK_AUX_CAP], "aux")
    hint_witness(shape_h[0:1], "zk_pcs_shape")
    iv0, iv1 = zk_transcript_iv(fsiv[GEN ** 0], fsiv[GEN])
    pi0 = pib[GEN ** 0]
    pi1 = pib[GEN]
    sp = StackBuf(KECCAK_STATE)
    keccak([iv0, iv1], [pi0, pi1], sp[0:2], tail=[DS_SEED, 0, 0, 0], len=68)
    w0, pw, f0, cursor = opening_message(fs_ptr(sp), stream, head, 12, 0)
    g_log_mem = g_power_of_word(head[GEN ** 0])
    assert log(g_log_mem) < MAX_LOG_MEM + 1
    assert log(g_log_mem / GEN ** MIN_LOG_MEM) < COUNT_BITS
    rate_sel = g_power_of_word(head[GEN ** 7]) / GEN
    assert log(rate_sel) < LIG_N_RATES
    dims = HeapBuf(const(N_TABLES + 1))
    dims[GEN ** 0] = g_log_mem
    hint_witness(dims[1:1 + N_TABLES], "table_logs")
    trows = HeapBuf(N_TABLES)
    kbs = StackBuf(N_TABLES + 2)
    kbs[0] = 1
    for t in unroll(0, N_TABLES + 1):
        kbs[1 + t] = dims[GEN ** t]
    for t in unroll(0, N_TABLES):
        trows[GEN ** t] = head[GEN ** (1 + t)]
    push_total = GEN ** 0
    for b in unroll(SIDE_BLOCK_START[PUSH_SIDE], SIDE_BLOCK_START[PUSH_SIDE + 1]):
        push_total *= g_squares[kbs[BLOCK_KAPPA_SRC[b]] * GEN ** BLOCK_KAPPA_ADJ[b]]
    g_bus_mu = log2_ceil_in_the_exponent(push_total, g_squares, 0, SIZE_BITS)
    kbase = HeapBuf(N_TABLES + 2)
    for i in unroll(0, N_TABLES + 2):
        kbase[GEN ** i] = kbs[i]
    g_total, col_offsets = certify_placement(kbase, g_squares)
    gmv = log2_ceil_in_the_exponent(g_total, g_squares, PCS_MIN_MU, SIZE_BITS)
    assert log(gmv * INV_GEN ** ZK_STACK_MIN) < ZK_STACK_LOGS
    root_0 = head[GEN ** 8]
    root_1 = head[GEN ** 9]
    ood_0 = head[GEN ** 10]
    ood_1 = head[GEN ** 11]
    zk_hidden_walk(f0, cursor, w0, g_bus_mu, g_log_mem, dims, trows, kbase, g_squares, tabs, auxc, tape, rows, kdef, state, claim)
    f0 = state[GEN ** 0]
    cursor = state[GEN ** 1]
    nn = state[GEN ** 2]
    nr = state[GEN ** 3]
    na = state[GEN ** 4]
    nk = state[GEN ** 5]
    rt_c = state[GEN ** 6]
    rt_r = state[GEN ** 7]
    bp = state[GEN ** 8]
    chi = state[GEN ** 9]
    pubc = state[GEN ** 10]
    g_zc_n = state[GEN ** 11]
    z_vals = state[GEN ** 12]
    mapc = state[GEN ** 13]
    cols = state[GEN ** 14]
    kc = state[GEN ** 15]
    mm = state[GEN ** 16]
    km = state[GEN ** 17]
    f0, cursor, rows_value, gamma, mask, lam, opt, lr_g = zk_outer_dispatch(f0, pend, cursor, auxc, na, nr, g_squares, 0)
    no_rate = StackBuf(8)
    sp, beta = squeeze(f0, no_rate, 0)
    srate = StackBuf(8)
    s0, cursor = fs_next(srate, 0, cursor)
    s1, cursor = fs_next(srate, 1, cursor)
    s2, cursor = fs_next(srate, 2, cursor)
    sp, alpha = squeeze(sp, srate, 3)
    lo0, hi0 = split_limbs(pi0)
    lo1, hi1 = split_limbs(pi1)
    lc = beta * rt_c
    lw = beta
    lin = HeapBuf(298)
    lw = lw * beta
    lc = lc + lw * (mm[GEN ** 0])
    lin[GEN ** 0] = lw
    lin[GEN ** 1] = km * GEN ** 0
    lw = lw * beta
    lc = lc + lw * (mm[GEN ** 1])
    lin[GEN ** 2] = lw
    lin[GEN ** 3] = km * GEN ** 1
    lw = lw * beta
    lc = lc + lw * (mm[GEN ** 2])
    lin[GEN ** 4] = lw
    lin[GEN ** 5] = km * GEN ** 2
    lw = lw * beta
    lc = lc + lw * (mm[GEN ** 3])
    lin[GEN ** 6] = lw
    lin[GEN ** 7] = km * GEN ** 3
    lw = lw * beta
    lc = lc + lw * (mm[GEN ** 4])
    lin[GEN ** 8] = lw
    lin[GEN ** 9] = km * GEN ** 4
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 0])
    lin[GEN ** 10] = lw
    lin[GEN ** 11] = kc * GEN ** 0
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 1])
    lin[GEN ** 12] = lw
    lin[GEN ** 13] = kc * GEN ** 1
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 2])
    lin[GEN ** 14] = lw
    lin[GEN ** 15] = kc * GEN ** 2
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 3])
    lin[GEN ** 16] = lw
    lin[GEN ** 17] = kc * GEN ** 3
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 4])
    lin[GEN ** 18] = lw
    lin[GEN ** 19] = kc * GEN ** 4
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 5])
    lin[GEN ** 20] = lw
    lin[GEN ** 21] = kc * GEN ** 5
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 6])
    lin[GEN ** 22] = lw
    lin[GEN ** 23] = kc * GEN ** 6
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 7])
    lin[GEN ** 24] = lw
    lin[GEN ** 25] = kc * GEN ** 7
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 8])
    lin[GEN ** 26] = lw
    lin[GEN ** 27] = kc * GEN ** 8
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 9])
    lin[GEN ** 28] = lw
    lin[GEN ** 29] = kc * GEN ** 9
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 10])
    lin[GEN ** 30] = lw
    lin[GEN ** 31] = kc * GEN ** 10
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 11])
    lin[GEN ** 32] = lw
    lin[GEN ** 33] = kc * GEN ** 11
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 12])
    lin[GEN ** 34] = lw
    lin[GEN ** 35] = kc * GEN ** 12
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 13])
    lin[GEN ** 36] = lw
    lin[GEN ** 37] = kc * GEN ** 13
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 14])
    lin[GEN ** 38] = lw
    lin[GEN ** 39] = kc * GEN ** 14
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 15])
    lin[GEN ** 40] = lw
    lin[GEN ** 41] = kc * GEN ** 15
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 16])
    lin[GEN ** 42] = lw
    lin[GEN ** 43] = kc * GEN ** 16
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 17])
    lin[GEN ** 44] = lw
    lin[GEN ** 45] = kc * GEN ** 17
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 18])
    lin[GEN ** 46] = lw
    lin[GEN ** 47] = kc * GEN ** 18
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 19])
    lin[GEN ** 48] = lw
    lin[GEN ** 49] = kc * GEN ** 19
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 20])
    lin[GEN ** 50] = lw
    lin[GEN ** 51] = kc * GEN ** 20
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 21])
    lin[GEN ** 52] = lw
    lin[GEN ** 53] = kc * GEN ** 21
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 22])
    lin[GEN ** 54] = lw
    lin[GEN ** 55] = kc * GEN ** 22
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 23])
    lin[GEN ** 56] = lw
    lin[GEN ** 57] = kc * GEN ** 23
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 24])
    lin[GEN ** 58] = lw
    lin[GEN ** 59] = kc * GEN ** 24
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 25])
    lin[GEN ** 60] = lw
    lin[GEN ** 61] = kc * GEN ** 25
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 26])
    lin[GEN ** 62] = lw
    lin[GEN ** 63] = kc * GEN ** 26
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 27])
    lin[GEN ** 64] = lw
    lin[GEN ** 65] = kc * GEN ** 27
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 28])
    lin[GEN ** 66] = lw
    lin[GEN ** 67] = kc * GEN ** 28
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 29])
    lin[GEN ** 68] = lw
    lin[GEN ** 69] = kc * GEN ** 29
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 30])
    lin[GEN ** 70] = lw
    lin[GEN ** 71] = kc * GEN ** 30
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 31])
    lin[GEN ** 72] = lw
    lin[GEN ** 73] = kc * GEN ** 31
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 32])
    lin[GEN ** 74] = lw
    lin[GEN ** 75] = kc * GEN ** 32
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 33])
    lin[GEN ** 76] = lw
    lin[GEN ** 77] = kc * GEN ** 33
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 34])
    lin[GEN ** 78] = lw
    lin[GEN ** 79] = kc * GEN ** 34
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 35])
    lin[GEN ** 80] = lw
    lin[GEN ** 81] = kc * GEN ** 35
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 36])
    lin[GEN ** 82] = lw
    lin[GEN ** 83] = kc * GEN ** 36
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 37])
    lin[GEN ** 84] = lw
    lin[GEN ** 85] = kc * GEN ** 37
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 38])
    lin[GEN ** 86] = lw
    lin[GEN ** 87] = kc * GEN ** 38
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 39])
    lin[GEN ** 88] = lw
    lin[GEN ** 89] = kc * GEN ** 39
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 40])
    lin[GEN ** 90] = lw
    lin[GEN ** 91] = kc * GEN ** 40
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 41])
    lin[GEN ** 92] = lw
    lin[GEN ** 93] = kc * GEN ** 41
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 42])
    lin[GEN ** 94] = lw
    lin[GEN ** 95] = kc * GEN ** 42
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 43])
    lin[GEN ** 96] = lw
    lin[GEN ** 97] = kc * GEN ** 43
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 44])
    lin[GEN ** 98] = lw
    lin[GEN ** 99] = kc * GEN ** 44
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 45])
    lin[GEN ** 100] = lw
    lin[GEN ** 101] = kc * GEN ** 45
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 46])
    lin[GEN ** 102] = lw
    lin[GEN ** 103] = kc * GEN ** 46
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 47])
    lin[GEN ** 104] = lw
    lin[GEN ** 105] = kc * GEN ** 47
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 48])
    lin[GEN ** 106] = lw
    lin[GEN ** 107] = kc * GEN ** 48
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 49])
    lin[GEN ** 108] = lw
    lin[GEN ** 109] = kc * GEN ** 49
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 50])
    lin[GEN ** 110] = lw
    lin[GEN ** 111] = kc * GEN ** 50
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 51])
    lin[GEN ** 112] = lw
    lin[GEN ** 113] = kc * GEN ** 51
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 52])
    lin[GEN ** 114] = lw
    lin[GEN ** 115] = kc * GEN ** 52
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 53])
    lin[GEN ** 116] = lw
    lin[GEN ** 117] = kc * GEN ** 53
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 54])
    lin[GEN ** 118] = lw
    lin[GEN ** 119] = kc * GEN ** 54
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 55])
    lin[GEN ** 120] = lw
    lin[GEN ** 121] = kc * GEN ** 55
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 56])
    lin[GEN ** 122] = lw
    lin[GEN ** 123] = kc * GEN ** 56
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 57])
    lin[GEN ** 124] = lw
    lin[GEN ** 125] = kc * GEN ** 57
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 58])
    lin[GEN ** 126] = lw
    lin[GEN ** 127] = kc * GEN ** 58
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 59])
    lin[GEN ** 128] = lw
    lin[GEN ** 129] = kc * GEN ** 59
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 60])
    lin[GEN ** 130] = lw
    lin[GEN ** 131] = kc * GEN ** 60
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 61])
    lin[GEN ** 132] = lw
    lin[GEN ** 133] = kc * GEN ** 61
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 62])
    lin[GEN ** 134] = lw
    lin[GEN ** 135] = kc * GEN ** 62
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 63])
    lin[GEN ** 136] = lw
    lin[GEN ** 137] = kc * GEN ** 63
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 64])
    lin[GEN ** 138] = lw
    lin[GEN ** 139] = kc * GEN ** 64
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 65])
    lin[GEN ** 140] = lw
    lin[GEN ** 141] = kc * GEN ** 65
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 66])
    lin[GEN ** 142] = lw
    lin[GEN ** 143] = kc * GEN ** 66
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 67])
    lin[GEN ** 144] = lw
    lin[GEN ** 145] = kc * GEN ** 67
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 68])
    lin[GEN ** 146] = lw
    lin[GEN ** 147] = kc * GEN ** 68
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 69])
    lin[GEN ** 148] = lw
    lin[GEN ** 149] = kc * GEN ** 69
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 70])
    lin[GEN ** 150] = lw
    lin[GEN ** 151] = kc * GEN ** 70
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 71])
    lin[GEN ** 152] = lw
    lin[GEN ** 153] = kc * GEN ** 71
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 72])
    lin[GEN ** 154] = lw
    lin[GEN ** 155] = kc * GEN ** 72
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 73])
    lin[GEN ** 156] = lw
    lin[GEN ** 157] = kc * GEN ** 73
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 74])
    lin[GEN ** 158] = lw
    lin[GEN ** 159] = kc * GEN ** 74
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 75])
    lin[GEN ** 160] = lw
    lin[GEN ** 161] = kc * GEN ** 75
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 76])
    lin[GEN ** 162] = lw
    lin[GEN ** 163] = kc * GEN ** 76
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 77])
    lin[GEN ** 164] = lw
    lin[GEN ** 165] = kc * GEN ** 77
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 78])
    lin[GEN ** 166] = lw
    lin[GEN ** 167] = kc * GEN ** 78
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 79])
    lin[GEN ** 168] = lw
    lin[GEN ** 169] = kc * GEN ** 79
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 80])
    lin[GEN ** 170] = lw
    lin[GEN ** 171] = kc * GEN ** 80
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 81])
    lin[GEN ** 172] = lw
    lin[GEN ** 173] = kc * GEN ** 81
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 82])
    lin[GEN ** 174] = lw
    lin[GEN ** 175] = kc * GEN ** 82
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 83])
    lin[GEN ** 176] = lw
    lin[GEN ** 177] = kc * GEN ** 83
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 84])
    lin[GEN ** 178] = lw
    lin[GEN ** 179] = kc * GEN ** 84
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 85])
    lin[GEN ** 180] = lw
    lin[GEN ** 181] = kc * GEN ** 85
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 86])
    lin[GEN ** 182] = lw
    lin[GEN ** 183] = kc * GEN ** 86
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 87])
    lin[GEN ** 184] = lw
    lin[GEN ** 185] = kc * GEN ** 87
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 88])
    lin[GEN ** 186] = lw
    lin[GEN ** 187] = kc * GEN ** 88
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 89])
    lin[GEN ** 188] = lw
    lin[GEN ** 189] = kc * GEN ** 89
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 90])
    lin[GEN ** 190] = lw
    lin[GEN ** 191] = kc * GEN ** 90
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 91])
    lin[GEN ** 192] = lw
    lin[GEN ** 193] = kc * GEN ** 91
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 92])
    lin[GEN ** 194] = lw
    lin[GEN ** 195] = kc * GEN ** 92
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 93])
    lin[GEN ** 196] = lw
    lin[GEN ** 197] = kc * GEN ** 93
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 94])
    lin[GEN ** 198] = lw
    lin[GEN ** 199] = kc * GEN ** 94
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 95])
    lin[GEN ** 200] = lw
    lin[GEN ** 201] = kc * GEN ** 95
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 96])
    lin[GEN ** 202] = lw
    lin[GEN ** 203] = kc * GEN ** 96
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 97])
    lin[GEN ** 204] = lw
    lin[GEN ** 205] = kc * GEN ** 97
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 98])
    lin[GEN ** 206] = lw
    lin[GEN ** 207] = kc * GEN ** 98
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 99])
    lin[GEN ** 208] = lw
    lin[GEN ** 209] = kc * GEN ** 99
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 100])
    lin[GEN ** 210] = lw
    lin[GEN ** 211] = kc * GEN ** 100
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 101])
    lin[GEN ** 212] = lw
    lin[GEN ** 213] = kc * GEN ** 101
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 102])
    lin[GEN ** 214] = lw
    lin[GEN ** 215] = kc * GEN ** 102
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 103])
    lin[GEN ** 216] = lw
    lin[GEN ** 217] = kc * GEN ** 103
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 104])
    lin[GEN ** 218] = lw
    lin[GEN ** 219] = kc * GEN ** 104
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 105])
    lin[GEN ** 220] = lw
    lin[GEN ** 221] = kc * GEN ** 105
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 106])
    lin[GEN ** 222] = lw
    lin[GEN ** 223] = kc * GEN ** 106
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 107])
    lin[GEN ** 224] = lw
    lin[GEN ** 225] = kc * GEN ** 107
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 108])
    lin[GEN ** 226] = lw
    lin[GEN ** 227] = kc * GEN ** 108
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 109])
    lin[GEN ** 228] = lw
    lin[GEN ** 229] = kc * GEN ** 109
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 173])
    lin[GEN ** 230] = lw
    lin[GEN ** 231] = kc * GEN ** 173
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 174])
    lin[GEN ** 232] = lw
    lin[GEN ** 233] = kc * GEN ** 174
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 175])
    lin[GEN ** 234] = lw
    lin[GEN ** 235] = kc * GEN ** 175
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 176])
    lin[GEN ** 236] = lw
    lin[GEN ** 237] = kc * GEN ** 176
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 177])
    lin[GEN ** 238] = lw
    lin[GEN ** 239] = kc * GEN ** 177
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 178])
    lin[GEN ** 240] = lw
    lin[GEN ** 241] = kc * GEN ** 178
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 179])
    lin[GEN ** 242] = lw
    lin[GEN ** 243] = kc * GEN ** 179
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 180])
    lin[GEN ** 244] = lw
    lin[GEN ** 245] = kc * GEN ** 180
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 181])
    lin[GEN ** 246] = lw
    lin[GEN ** 247] = kc * GEN ** 181
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 182])
    lin[GEN ** 248] = lw
    lin[GEN ** 249] = kc * GEN ** 182
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 183])
    lin[GEN ** 250] = lw
    lin[GEN ** 251] = kc * GEN ** 183
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 184])
    lin[GEN ** 252] = lw
    lin[GEN ** 253] = kc * GEN ** 184
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 185])
    lin[GEN ** 254] = lw
    lin[GEN ** 255] = kc * GEN ** 185
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 186])
    lin[GEN ** 256] = lw
    lin[GEN ** 257] = kc * GEN ** 186
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 187])
    lin[GEN ** 258] = lw
    lin[GEN ** 259] = kc * GEN ** 187
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 188])
    lin[GEN ** 260] = lw
    lin[GEN ** 261] = kc * GEN ** 188
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 189])
    lin[GEN ** 262] = lw
    lin[GEN ** 263] = kc * GEN ** 189
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 190])
    lin[GEN ** 264] = lw
    lin[GEN ** 265] = kc * GEN ** 190
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 191])
    lin[GEN ** 266] = lw
    lin[GEN ** 267] = kc * GEN ** 191
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 192])
    lin[GEN ** 268] = lw
    lin[GEN ** 269] = kc * GEN ** 192
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 193])
    lin[GEN ** 270] = lw
    lin[GEN ** 271] = kc * GEN ** 193
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 194])
    lin[GEN ** 272] = lw
    lin[GEN ** 273] = kc * GEN ** 194
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 195])
    lin[GEN ** 274] = lw
    lin[GEN ** 275] = kc * GEN ** 195
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 196])
    lin[GEN ** 276] = lw
    lin[GEN ** 277] = kc * GEN ** 196
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 197])
    lin[GEN ** 278] = lw
    lin[GEN ** 279] = kc * GEN ** 197
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 198])
    lin[GEN ** 280] = lw
    lin[GEN ** 281] = kc * GEN ** 198
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 199])
    lin[GEN ** 282] = lw
    lin[GEN ** 283] = kc * GEN ** 199
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 200])
    lin[GEN ** 284] = lw
    lin[GEN ** 285] = kc * GEN ** 200
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 201])
    lin[GEN ** 286] = lw
    lin[GEN ** 287] = kc * GEN ** 201
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 202])
    lin[GEN ** 288] = lw
    lin[GEN ** 289] = kc * GEN ** 202
    lw = lw * beta
    lc = lc + lw * (cols[GEN ** 203])
    lin[GEN ** 290] = lw
    lin[GEN ** 291] = kc * GEN ** 203
    lw = lw * beta
    lc = lc + lw * (lo0 + pubc * (lo0 + lo1))
    lin[GEN ** 292] = lw
    lin[GEN ** 293] = GEN ** ZK_ZERO
    lw = lw * beta
    lc = lc + lw * (hi0 + pubc * (hi0 + hi1))
    lin[GEN ** 294] = lw
    lin[GEN ** 295] = GEN ** ZK_ZERO
    lw = lw * beta
    lc = lc + lw * (0)
    lin[GEN ** 296] = lw
    lin[GEN ** 297] = GEN ** ZK_ZERO
    eqr = zk_eq_table(opt, eqbuf, lr_g, g_squares)
    value = rows_value + lam * mask + zk_rows_constant(rows, eqr, gamma, nr) + lc
    target = value + alpha * (s0 + alpha * (s1 + alpha * s2))
    xl_g = gmv * GEN
    f0, cursor, last = zk_rounds(fs_ptr(sp), cursor, target, pcs_pt, xl_g)
    urate = StackBuf(8)
    u, cursor = fs_next(urate, 0, cursor)
    zk_slot_images(img, pcs_pt * GEN ** 2)
    zk_aux_images(img, nk, na)
    zk_keccak_defer(img, kdef)
    zk_forward(img, tape, nn)
    rows_image = zk_rows_image(rows, img, eqr, gamma, nr)
    image = zk_outer_image_rt(img, eqr, gamma, lam, opt, rows_image, nr, lr_g) + beta * img[rt_r]
    for i in unroll(0, 149):
        image += lin[GEN ** (2 * i)] * img[lin[GEN ** (2 * i + 1)]]
    r0 = pcs_pt[GEN ** 0]
    r1 = pcs_pt[GEN]
    limbs = (1 + r0) * (1 + r1) + Y_TOWER * (r0 * (1 + r1)) + Y_SQ * ((1 + r0) * r1)
    abv[GEN ** const(2 + ZK_SLOT_BITS)] = 1
    for xk in mul_range(GEN ** const(2 + ZK_SLOT_BITS), gmv):
        abv[xk * GEN] = abv[xk] * (1 + pcs_pt[xk])
    slots_at = image * limbs * abv[gmv] * pcs_pt[gmv]
    for xk in mul_range(1, xl_g):
        selpt[xk] = pcs_pt[xk]
    sel_tail = selpt * xl_g
    tail_g = GEN ** const(4 * SEL_NIBBLES) / xl_g
    for xk in mul_range(1, tail_g):
        sel_tail[xk] = 0
    for k in unroll(0, 4 * SEL_NIBBLES):
        selpt1[GEN ** k] = 1 + selpt[GEN ** k]
    zk_c_table(mapc, c_table)
    data_at = beta * zk_data_weight(g_squares, bp, chi, pubc, g_bus_mu, g_zc_n, g_log_mem, kbase[GEN ** (2 + TABLE_KECCAK)], kbase, beta, col_offsets, z_vals * GEN ** QKECCAK_VARS_CAP, c_table, selpt, selpt1, 0)
    a2 = alpha * alpha
    factor = (1 + alpha) * (1 + a2)
    assert (slots_at + data_at) * u * factor == last
    pcs_pt[xl_g] = alpha / (1 + alpha)
    pcs_pt[xl_g * GEN] = a2 / (1 + a2)
    shape_g = shape_h[GEN ** 0]
    assert log(shape_g) < ZK_PCS_SHAPES
    done = match(log(shape_g), range(0, ZK_PCS_SHAPES), lambda i: zk_pcs_at(root_0, root_1, ood_0, ood_1, pcs_pt, u, tabs, gmv, rate_sel, ZK_PCS_STACK[i], ZK_PCS_RATE[i]))
    return
# ---- end of zk_verify_execution ----
