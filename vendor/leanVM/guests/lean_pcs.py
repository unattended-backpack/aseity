# The in-guest verifier of a leanPCS opening (crates/lean_pcs/verifier, ZOOK Construction 11.1 on
# plain WHIR): zkDSL, not runnable Python (see crates/zkdsl_compiler/zkDSL.md). Its entry point is
# `pcs_verify`, which checks what lean_pcs_verifier::verify_at_rate checks.
#
# This file is spliced after the helpers of guests/lean_ethereum.py, the way upstream's
# zero-knowledge guest was: their constants, then this file's, then their functions, then this
# file's, then the caller's `main`. It reads lean_ethereum.py's Fiat-Shamir helpers (`fs_*`,
# `squeeze`, `plain_round`, `opening_message`, `challenge_lanes`, `grind_check`), its field packing
# (`pack64x2`, `split_limbs`, `top_limb`), `eqtree`, and the window table `exponent_tables` builds.
#
# Every name here starts with `pcs_` or `PCS_`, so nothing collides with the helpers. Every
# `*_PLACEHOLDER` is filled by the host (`zk_pcs::guest::placeholders`) from the Rust verifier's own
# numbers, so no shape is transcribed.
#
# The proof arrives as three hint streams (`zk_pcs::guest::hints`): `pcs_stream`, one entry of every
# scalar the Rust verifier reads, each absorbed as it is read; `pcs_leaf`, one opened row a query;
# `pcs_siblings`, one Merkle path a query. Each query's path is checked whole against the root, where
# the Rust verifier reads the paths' union once: the leaves it accepts are the same.
from snark_lib import *

# ------------------------------------------------------------------ the claim's bytes
# lean_pcs_verifier::VERSION, and the integer whose little-endian bytes are "leanPCS-ood" || VERSION:
# the first twelve bytes of each out-of-domain coordinate's hash input.
PCS_VERSION = PCS_VERSION_PLACEHOLDER
PCS_OOD_HEAD = PCS_OOD_HEAD_PLACEHOLDER
# The claim's bytes: VERSION, n, the root, then n + 3 elements of 24 bytes each.
PCS_CLAIM_HEAD = 34
PCS_ELEMENT_BYTES = 24
PCS_CLAIM_BYTES_CAP = PCS_CLAIM_HEAD + PCS_ELEMENT_BYTES * (PCS_MAX_N_PLACEHOLDER + 3)
PCS_CLAIM_CELLS_CAP = (PCS_CLAIM_BYTES_CAP + 15) // 16

# ------------------------------------------------------------------ the levels of every shape
# lean_pcs_verifier::ladder for every supported (n, log_inv_rate), flattened: shape
# (log_inv_rate - PCS_MIN_RATE) * PCS_N_COUNT + n - PCS_MIN_N has PCS_SHAPE_LEVELS levels from
# global level PCS_SHAPE_FIRST, and reads PCS_STREAM_LEN proof scalars. Per global level, the
# Level's fields and what whir.rs derives from them: PCS_LOW_BITS is carried_ood_weight's
# low_bits, PCS_FOLD_END the fold challenges through the level, PCS_PER_WORD and PCS_SAMPLES
# sample_queries' positions a challenge and challenges. At a code switch, PCS_NEXT_AUX is the next
# level's aux cells a lane, and induced_aux_weight's one_end, top_end and corrections: carried
# cell PCS_CORR_K whose factor differs from its row's middle cell's, the sum of the two factors
# coded 0 (1), 1 (What_(d_i)) or 2 (1 + What_(d_i)).
PCS_MIN_N = PCS_MIN_N_PLACEHOLDER
PCS_N_COUNT = PCS_N_COUNT_PLACEHOLDER
PCS_MIN_RATE = PCS_MIN_RATE_PLACEHOLDER
PCS_EXT_DEG = PCS_EXT_DEG_PLACEHOLDER
PCS_SHAPE_FIRST = PCS_SHAPE_FIRST_PLACEHOLDER
PCS_SHAPE_LEVELS = PCS_SHAPE_LEVELS_PLACEHOLDER
PCS_STREAM_LEN = PCS_STREAM_LEN_PLACEHOLDER
PCS_FOLD = PCS_FOLD_PLACEHOLDER
PCS_QUERIES = PCS_QUERIES_PLACEHOLDER
PCS_MAIN_VARS = PCS_MAIN_VARS_PLACEHOLDER
PCS_MASK_LEN = PCS_MASK_LEN_PLACEHOLDER
PCS_PAD_LEN = PCS_PAD_LEN_PLACEHOLDER
PCS_SEED_LEN = PCS_SEED_LEN_PLACEHOLDER
PCS_SEED_MASK_LEN = PCS_SEED_MASK_LEN_PLACEHOLDER
PCS_SMA_LEN = PCS_SMA_LEN_PLACEHOLDER
PCS_LANE_LEN = PCS_LANE_LEN_PLACEHOLDER
PCS_LOG_LANE = PCS_LOG_LANE_PLACEHOLDER
PCS_LOG_DOMAIN = PCS_LOG_DOMAIN_PLACEHOLDER
PCS_LOW_BITS = PCS_LOW_BITS_PLACEHOLDER
PCS_FOLD_END = PCS_FOLD_END_PLACEHOLDER
PCS_PER_WORD = PCS_PER_WORD_PLACEHOLDER
PCS_SAMPLES = PCS_SAMPLES_PLACEHOLDER
PCS_NEXT_AUX = PCS_NEXT_AUX_PLACEHOLDER
PCS_ONE_END = PCS_ONE_END_PLACEHOLDER
PCS_TOP_END = PCS_TOP_END_PLACEHOLDER
PCS_CORR_FIRST = PCS_CORR_FIRST_PLACEHOLDER
PCS_CORR_COUNT = PCS_CORR_COUNT_PLACEHOLDER
PCS_CORR_K = PCS_CORR_K_PLACEHOLDER
PCS_CORR_CODE = PCS_CORR_CODE_PLACEHOLDER
# The normalizers of What_i = W_i / W_i(beta_i): W_i(beta_i) (verifier::subspace_roots) and its
# inverse, for i below every level's log_lane_len.
PCS_SUBSPACE_ROOT = PCS_SUBSPACE_ROOT_PLACEHOLDER
PCS_SUBSPACE_INV = PCS_SUBSPACE_INV_PLACEHOLDER
# Frame runs, sized for every shape.
PCS_DEPTH_CAP = PCS_DEPTH_CAP_PLACEHOLDER
PCS_LOG_LANE_CAP = PCS_LOG_LANE_CAP_PLACEHOLDER
PCS_SMA_CAP = PCS_SMA_CAP_PLACEHOLDER
PCS_SAMPLE_BITS_CAP = PCS_SAMPLE_BITS_CAP_PLACEHOLDER
PCS_LEAF0_CAP = PCS_LEAF0_CAP_PLACEHOLDER
PCS_ROW_CELLS_CAP = PCS_ROW_CELLS_CAP_PLACEHOLDER
PCS_LANE_CAP = PCS_LANE_CAP_PLACEHOLDER
PCS_BASE_LOG_LANE_CAP = PCS_BASE_LOG_LANE_CAP_PLACEHOLDER
PCS_AUX_CAP = PCS_AUX_CAP_PLACEHOLDER
PCS_AUX_BITS = PCS_AUX_BITS_PLACEHOLDER
PCS_CORR_CAP = PCS_CORR_CAP_PLACEHOLDER
PCS_NOVEL_BUF = 2 ** (PCS_BASE_LOG_LANE_CAP + 1)
PCS_BASE_MAIN_CAP = PCS_BASE_MAIN_CAP_PLACEHOLDER


# ================================== the claim's bytes ==================================
# A claim's element is the big-endian integer c0 + c1 2^64 + c2 2^128 in 24 bytes, and the root and
# the elements sit at byte offsets that are not multiples of 8: no lane of the hash input is a limb.
# So each value is taken apart into its bytes, each a window of 8 bits hinted as g^byte, range
# checked below 256 and read back as its bit pattern through the window table `tabs`
# (`exponent_tables`); the bytes rebuild the value, which binds them. A byte b at byte i of a
# 16-byte hash cell weighs COORD_BASIS[8 i].


@inline
def pcs_bytes(word, out, tabs, at: Const, count: Const):
    # The first `count` bytes of `word`, little-endian, into out[at], out[at + 1], ...: hinted, range
    # checked and rebuilt into `word`, whose bits past them must be zero.
    wins = StackBuf(24)
    hint_windows_exponent(wins, word, 0, 8, count)
    rebuilt = 0
    for k in unroll(0, count):
        w = wins[k]
        assert log(w) < 256
        b = tabs[w]
        out[at + k] = b
        rebuilt += b * COORD_BASIS[8 * k]
    assert rebuilt == word
    return


@inline
def pcs_element_bytes(x, out, tabs, at: Const):
    # The 24 big-endian bytes of element x into out[at..at + 24]: little-endian byte k of limb l
    # (bit 64 l + 8 k) is byte 8 (2 - l) + 7 - k of the big-endian form.
    wins = StackBuf(24)
    hint_windows_exponent(wins, x, 0, 8, 24)
    rebuilt = 0
    for k in unroll(0, 24):
        w = wins[k]
        assert log(w) < 256
        b = tabs[w]
        out[at + 8 * (2 - k // 8) + 7 - k % 8] = b
        rebuilt += b * COORD_BASIS[8 * k]
    assert rebuilt == x
    return


def pcs_claim_iv(root_0, root_1, ood_0, ood_1, point, value, tabs, n: Const):
    # lean_pcs_verifier::claim_iv: the Keccak-256 of the encoded claim, VERSION || n || root ||
    # ood_0 || ood_1 || point || value, as its two cells.
    n_bytes = const(PCS_CLAIM_HEAD + PCS_ELEMENT_BYTES * (n + 3))
    n_cells = const((n_bytes + 15) // 16)
    mb = StackBuf(PCS_CLAIM_BYTES_CAP)
    mb[0] = PCS_VERSION
    mb[1] = n
    pcs_bytes(root_0, mb, tabs, 2, 16)
    pcs_bytes(root_1, mb, tabs, 18, 16)
    pcs_element_bytes(ood_0, mb, tabs, PCS_CLAIM_HEAD)
    pcs_element_bytes(ood_1, mb, tabs, PCS_CLAIM_HEAD + PCS_ELEMENT_BYTES)
    for j in unroll(0, n):
        pcs_element_bytes(point[GEN ** j], mb, tabs, PCS_CLAIM_HEAD + PCS_ELEMENT_BYTES * (2 + j))
    pcs_element_bytes(value, mb, tabs, PCS_CLAIM_HEAD + PCS_ELEMENT_BYTES * (2 + n))
    cells = StackBuf(PCS_CLAIM_CELLS_CAP)
    for c in unroll(0, n_cells):
        acc = mb[16 * c]
        for i in unroll(1, 16):
            if const((16 * c + i) // n_bytes == 0):
                acc = acc + mb[16 * c + i] * COORD_BASIS[8 * i]
        cells[c] = acc
    iv = StackBuf(2)
    keccak_cells(cells[0:n_cells], iv, len=n_bytes)
    return iv[0], iv[1]


@inline
def pcs_reversed_lane(bytes, at: Const, limb: Const):
    # The limb `limb` of an element whose big-endian 8 bytes are bytes[at..at + 8]: bytes[at + k] is
    # its little-endian byte 7 - k.
    acc = bytes[at + 7] * COORD_BASIS[64 * limb]
    for k in unroll(0, 7):
        acc = acc + bytes[at + k] * COORD_BASIS[64 * limb + 8 * (7 - k)]
    return acc


def pcs_ood_points(root_0, root_1, oods, tabs, n: Const):
    # lean_pcs_verifier::ood_points: coordinate b of point i, into oods[n i + b], is the last 24 bytes,
    # big-endian, of keccak256("leanPCS-ood" || VERSION || n || root || i || b), 47 bytes in three
    # cells: the 13 bytes before the root and its first 3, its next 16, then its last 13, i and b.
    rb = StackBuf(32)
    pcs_bytes(root_0, rb, tabs, 0, 16)
    pcs_bytes(root_1, rb, tabs, 16, 16)
    cell_0 = const(PCS_OOD_HEAD + n * 2 ** 96)
    for i in unroll(0, 3):
        cell_0 = cell_0 + rb[i] * COORD_BASIS[8 * (13 + i)]
    cell_1 = rb[3]
    for i in unroll(1, 16):
        cell_1 = cell_1 + rb[3 + i] * COORD_BASIS[8 * i]
    cell_2 = rb[19]
    for i in unroll(1, 13):
        cell_2 = cell_2 + rb[19 + i] * COORD_BASIS[8 * i]
    for index in unroll(0, 2):
        for b in unroll(0, n):
            d = StackBuf(2)
            keccak([cell_0, cell_1], [cell_2 + const(index * 2 ** 104 + b * 2 ** 112), 0], d, len=47)
            # Lanes 1, 2 and 3 of the digest are the big-endian c2, c1 and c0.
            lane_0, lane_1 = split_limbs(d[0])
            db = StackBuf(24)
            pcs_bytes(lane_1, db, tabs, 0, 8)
            pcs_bytes(d[1], db, tabs, 8, 16)
            c2 = pcs_reversed_lane(db, 0, 2)
            c1 = pcs_reversed_lane(db, 8, 1)
            c0 = pcs_reversed_lane(db, 16, 0)
            oods[GEN ** (n * index + b)] = c0 + c1 + c2
    return


# ===================================== the transcript =====================================
# The chain transcript of crates/verifier, as lean_ethereum.py steps it (`fs_*`, `squeeze`): the
# only state besides the digest is how many scalars wait, a compile-time count at every read
# below. Between functions the state travels as a pointer (`fs_ptr`).


@inline
def pcs_squeeze(sp, rate, k: Const):
    # A challenge from the step taking the k waiting scalars, and the new state's pointer.
    nxt, challenge = squeeze(sp, rate, k)
    return fs_ptr(nxt), challenge


@inline
def pcs_samples(sp, samples, first, count: Const):
    # `count` challenges into samples[0..count): the first, `first`, drawn by a grind's step, the
    # rest one step each (Sponge::sample after Sponge::absorb_nonce).
    samples[GEN ** 0] = first
    no_rate = StackBuf(8)
    for t in unroll(1, count):
        sp, c = pcs_squeeze(sp, no_rate, 0)
        samples[GEN ** t] = c
    return sp


# ===================================== query positions =====================================


def pcs_sample_bits(word, qb, xs, l: Const):
    # One challenge's query positions (verifier::sample_queries): its 192 bits, hinted, each 0 or 1
    # and together the word; then each PCS_LOG_DOMAIN-bit window from bit 0 is a position, its bits
    # into qb (position c at qb[c depth ..]) and its integer as the K element K(x) into xs[c].
    depth = PCS_LOG_DOMAIN[l]
    bits = StackBuf(192)
    hint_decompose_bits(bits, word, 192)
    rebuilt = 0
    for k in unroll(0, 192):
        b = bits[k]
        bits[k] = b * b
        rebuilt += b * COORD_BASIS[k]
    assert rebuilt == word
    for c in unroll(0, PCS_PER_WORD[l]):
        x = 0
        for k in unroll(0, depth):
            qb[GEN ** (c * depth + k)] = bits[c * depth + k]
            x += bits[c * depth + k] * COORD_BASIS[k]
        xs[GEN ** c] = x
    return


def pcs_positions(samples, qbits, xs, samples_g, l: Const):
    # Every position of a level, PCS_PER_WORD[l] a challenge.
    for s in mul_range(1, samples_g):
        pcs_sample_bits(samples[s], qbits * s ** (PCS_PER_WORD[l] * PCS_LOG_DOMAIN[l]), xs * s ** PCS_PER_WORD[l], l)
    return


@inline
def pcs_whats(x, what, ll: Const):
    # What_i(x) for i < ll into what[i] (Subspace::at): W_0 = x, W_(i+1) = W_i^2 + W_i(beta_i) W_i.
    basis = x
    for i in unroll(0, ll):
        what[GEN ** i] = basis * PCS_SUBSPACE_INV[i]
        if const(i + 1 != ll):
            basis = basis * basis + PCS_SUBSPACE_ROOT[i] * basis
    return


@inline
def pcs_path(node, qb, root_0, root_1, depth: Const):
    # A Merkle path from the leaf digest `node` to the root: its siblings hinted, bottom first, and
    # at each level the position's bit (qb) putting the node left (0) or right (1) of its sibling.
    sibs = StackBuf(2 * PCS_DEPTH_CAP)
    hint_witness(sibs[0:2 * depth], "pcs_siblings")
    c0 = node[0]
    c1 = node[1]
    for lv in unroll(0, depth):
        b = qb[GEN ** lv]
        s0 = sibs[2 * lv]
        s1 = sibs[2 * lv + 1]
        m0 = b * (c0 + s0)
        m1 = b * (c1 + s1)
        left_0 = c0 + m0
        left_1 = c1 + m1
        right_0 = s0 + m0
        right_1 = s1 + m1
        up = StackBuf(2)
        keccak([left_0, left_1], [right_0, right_1], up)
        c0 = up[0]
        c1 = up[1]
    assert c0 == root_0
    assert c1 == root_1
    return


@inline
def pcs_row_lanes(cells, lanes, n_lanes: Const):
    # A later level's row as its n_lanes elements of E: three words an element, two words a cell,
    # so cells 3p, 3p + 1, 3p + 2 hold lanes 2p and 2p + 1 (verifier::ext_row).
    for p in unroll(0, n_lanes // 2):
        lo, hi = split_limbs(cells[3 * p + 1])
        lanes[2 * p] = cells[3 * p] + Y_SQ * lo
        lanes[2 * p + 1] = hi + Y_TOWER * cells[3 * p + 2]
    return


def pcs_query(x, qb, what, root_0, root_1, eqs, l: Const, first: Const):
    # One query of a code switch: What_b at its position into `what`, its row hinted and hashed up
    # its path into the level's root, and the row folded by eqs = eq(alphas, .), which it returns.
    pcs_whats(x, what, PCS_LOG_LANE[l])
    node = StackBuf(2)
    lanes = 2 ** PCS_FOLD[l]
    if const(first == 1):
        # Level 0: a lane a word of K.
        words = StackBuf(PCS_LEAF0_CAP)
        hint_witness(words[0:lanes], "pcs_leaf")
        cells = StackBuf(PCS_LEAF0_CAP // 2)
        for p in unroll(0, lanes // 2):
            cells[p] = pack64x2(words[2 * p], words[2 * p + 1])
        keccak_cells(cells[0:lanes // 2], node)
        fold = eqs[GEN ** 0] * words[0]
        for u in unroll(1, lanes):
            fold = fold + eqs[GEN ** u] * words[u]
    else:
        n_cells = const(PCS_EXT_DEG * lanes // 2)
        cells = StackBuf(PCS_ROW_CELLS_CAP)
        hint_witness(cells[0:n_cells], "pcs_leaf")
        keccak_cells(cells[0:n_cells], node)
        row = StackBuf(PCS_LEAF0_CAP)
        pcs_row_lanes(cells, row, lanes)
        fold = eqs[GEN ** 0] * row[0]
        for u in unroll(1, lanes):
            fold = fold + eqs[GEN ** u] * row[u]
    pcs_path(node, qb, root_0, root_1, PCS_LOG_DOMAIN[l])
    return fold


def pcs_level_queries(samples, root_0, root_1, eqs, whats, lam, samples_g, queries_g, l: Const, first: Const):
    # The queries of a code switch (whir.rs `code_switch`): sum_q lam^q P_F(x_q), each P_F(x_q) the
    # row at x_q folded by eqs, every row opened against the level's root. Leaves What_b(x_q) at
    # whats[q PCS_LOG_LANE[l] + b].
    depth = PCS_LOG_DOMAIN[l]
    qbits = HeapBuf(samples_g ** (PCS_PER_WORD[l] * depth))
    xs = HeapBuf(samples_g ** PCS_PER_WORD[l])
    chain = HeapBuf((queries_g * GEN) ** 2)
    pcs_positions(samples, qbits, xs, samples_g, l)
    chain[GEN ** 0] = 0
    chain[GEN ** 1] = 1
    for q in mul_range(1, queries_g):
        rec = chain * q * q
        fold = pcs_query(xs[q], qbits * q ** PCS_LOG_DOMAIN[l], whats * q ** PCS_LOG_LANE[l], root_0, root_1, eqs, l, first)
        rec[GEN ** 2] = rec[GEN ** 0] + rec[GEN ** 1] * fold
        rec[GEN ** 3] = rec[GEN ** 1] * lam
    end = chain * queries_g * queries_g
    return end[GEN ** 0]


# ======================================== the weights ========================================


@inline
def pcs_mask_weight(cw, at: Const, mask_len: Const, sum):
    # mask_weight: the first mask_len / 2 generators 1, y, y^2, then each times `sum`, into cw[at..].
    if const(mask_len == 6):
        cw[GEN ** at] = 1
        cw[GEN ** (at + 1)] = Y_TOWER
        cw[GEN ** (at + 2)] = Y_SQ
        cw[GEN ** (at + 3)] = sum
        cw[GEN ** (at + 4)] = sum * Y_TOWER
        cw[GEN ** (at + 5)] = sum * Y_SQ
    else:
        cw[GEN ** at] = 1
        cw[GEN ** (at + 1)] = sum
    return


def pcs_carried_cells(oodp, lam, cw, betas, cells, l: Const):
    # The weight a code switch leaves on the next level's aux cells, before its queries' (whir.rs
    # `code_switch`, `aux_weight`): carried cell k < omega + 1 + p + a weighs its carried weight cw[k]
    # plus lam eq(ood_point, 2^d + k) (`carried_ood_weight`), pad cell j weighs lam betas[j].
    low_bits = PCS_LOW_BITS[l]
    high = lam
    for b in unroll(low_bits, PCS_LOG_LANE[l]):
        if const(b == PCS_MAIN_VARS[l]):
            high = high * oodp[GEN ** b]
        else:
            high = high * (1 + oodp[GEN ** b])
    tree = HeapBuf(GEN ** (2 ** (low_bits + 1) - 2))
    eqtree(oodp, tree, low_bits)
    eq_low = tree * GEN ** (2 ** low_bits - 2)
    for k in unroll(0, PCS_SMA_LEN[l]):
        cells[GEN ** k] = cw[GEN ** k] + high * eq_low[GEN ** k]
    for j in unroll(0, PCS_PAD_LEN[l]):
        cells[GEN ** (PCS_SMA_LEN[l] + j)] = lam * betas[GEN ** j]
    return


@inline
def pcs_bits_product(what, k: Const, ll: Const):
    # X_k = prod over the set bits b of k of what[b], k < 2^ll.
    prod = 1
    for b in unroll(0, ll):
        if const((k // 2 ** b) % 2 == 1):
            prod = prod * what[GEN ** b]
    return prod


def pcs_aux_query(rec, what, alphas, lam, l: Const, ln: Const, corr: Const):
    # One query's terms of induced_aux_weight at the code switch from level l, at the challenges
    # `alphas` of level ln: record rec holds the running totals, then the corrections' sums, then
    # lam^q; the next record, rec + R, receives them.
    na = PCS_NEXT_AUX[l]
    nc = PCS_CORR_COUNT[l]
    nxt = rec * GEN ** (na + nc + 1)
    weight = rec[GEN ** (na + nc)]
    top = what[GEN ** PCS_MAIN_VARS[l]]
    lane_sum = weight
    for b in unroll(0, PCS_FOLD[ln]):
        lane_sum = lane_sum * (1 + alphas[GEN ** b] * (1 + what[GEN ** b]))
    # X_h at aux_what = what[fold..], for h < top_end, by X_(2^b + j) = aux_what[b] X_j.
    xs = StackBuf(PCS_AUX_CAP)
    xs[0] = 1
    for b in unroll(0, PCS_AUX_BITS):
        for j in unroll(2 ** b, 2 ** (b + 1)):
            if const(j // PCS_TOP_END[l] == 0):
                xs[j] = xs[j - 2 ** b] * what[GEN ** (PCS_FOLD[ln] + b)]
    top_lane_sum = lane_sum * top
    for h in unroll(0, na):
        if const(h // PCS_ONE_END[l] == 0):
            nxt[GEN ** h] = rec[GEN ** h] + lane_sum * xs[h]
        elif const(h // PCS_TOP_END[l] == 0):
            nxt[GEN ** h] = rec[GEN ** h] + top_lane_sum * xs[h]
        else:
            nxt[GEN ** h] = rec[GEN ** h]
    for c in unroll(0, nc):
        basis = pcs_bits_product(what, PCS_CORR_K[corr + c], PCS_LOG_LANE[l])
        if const(PCS_CORR_CODE[corr + c] == 0):
            term = basis
        elif const(PCS_CORR_CODE[corr + c] == 1):
            term = top * basis
        else:
            term = (1 + top) * basis
        nxt[GEN ** (na + c)] = rec[GEN ** (na + c)] + weight * term
    nxt[GEN ** (na + nc)] = weight * lam
    return


def pcs_aux_weight(cells, eqs, alphas, whats, lam, aw, queries_g, l: Const, ln: Const, corr: Const):
    # The weight on level ln's aux cells after its rounds, at its challenges `alphas` and eqs =
    # eq(alphas, .): each aux cell h is its row of the carried cells `cells` folded by eqs, plus lam^2
    # times the weight of level l's queries (`induced_aux_weight`), into aw[h].
    na = PCS_NEXT_AUX[l]
    nc = PCS_CORR_COUNT[l]
    size = na + nc + 1
    chain = HeapBuf((queries_g * GEN) ** size)
    for j in unroll(0, na + nc):
        chain[GEN ** j] = 0
    chain[GEN ** (na + nc)] = 1
    for q in mul_range(1, queries_g):
        pcs_aux_query(chain * q ** (PCS_NEXT_AUX[l] + PCS_CORR_COUNT[l] + 1), whats * q ** PCS_LOG_LANE[l], alphas, lam, l, ln, corr)
    end = chain * queries_g ** size
    lanes = 2 ** PCS_FOLD[ln]
    lam_sqr = lam * lam
    for h in unroll(0, na):
        total = end[GEN ** h]
        for c in unroll(0, nc):
            if const(PCS_CORR_K[corr + c] // lanes == h):
                total = total + eqs[GEN ** (PCS_CORR_K[corr + c] % lanes)] * end[GEN ** (na + c)]
        acc = lam_sqr * total
        for u in unroll(0, lanes):
            acc = acc + eqs[GEN ** u] * cells[GEN ** (h * lanes + u)]
        aw[GEN ** h] = acc
    return


def pcs_induced(whats, lam, point, queries_g, l: Const):
    # induced_weight: sum_q lam^q sum_c eq(point, c) X_(start + c)(x_q) over the main cells c,
    # start = PCS_SEED_MASK_LEN[l], `point` the terminal point's last PCS_MAIN_VARS[l] coordinates,
    # by the carry recursion of whir.rs.
    chain = HeapBuf((queries_g * GEN) ** 2)
    chain[GEN ** 0] = 0
    chain[GEN ** 1] = 1
    for q in mul_range(1, queries_g):
        rec = chain * q * q
        what = whats * q ** PCS_LOG_LANE[l]
        no_carry = 1
        carry = 0
        for b in unroll(0, PCS_MAIN_VARS[l]):
            c = point[GEN ** b]
            w = what[GEN ** b]
            p_no_carry = c * no_carry
            p_carry = c * carry
            if const((PCS_SEED_MASK_LEN[l] // 2 ** b) % 2 == 1):
                next_no_carry = (no_carry + p_no_carry) * w
                next_carry = p_no_carry + carry + p_carry + p_carry * w
            else:
                next_no_carry = no_carry + p_no_carry + (p_no_carry + carry + p_carry) * w
                next_carry = p_carry
            no_carry = next_no_carry
            carry = next_carry
        at = no_carry + carry * what[GEN ** PCS_MAIN_VARS[l]]
        rec[GEN ** 2] = rec[GEN ** 0] + rec[GEN ** 1] * at
        rec[GEN ** 3] = rec[GEN ** 1] * lam
    end = chain * queries_g * queries_g
    return end[GEN ** 0]


@inline
def pcs_eq(a, b, n: Const):
    # eq(a, b) over n coordinates.
    acc = 1 + a[GEN ** 0] + b[GEN ** 0]
    for i in unroll(1, n):
        acc = acc * (1 + a[GEN ** i] + b[GEN ** i])
    return acc


@inline
def pcs_coefficient(ans, c: Const, l: Const):
    # Coefficient c of the base case's answer in the coefficient order [r | s | f | v], from the
    # answer in the weight order [f | r | s | v] (`to_coefficient_order`).
    main = 2 ** PCS_MAIN_VARS[l]
    sml = PCS_SEED_MASK_LEN[l]
    if const(c // sml == 0):
        out = ans[GEN ** (main + c)]
    elif const(c // (sml + main) == 0):
        out = ans[GEN ** (c - sml)]
    else:
        out = ans[GEN ** c]
    return out


def pcs_novel_eval(ans, what, l: Const):
    # sum_c coefficient(c) X_c(x) over the base case's lane, X_c the product of What_b(x) over the
    # set bits b of c (whir.rs `novel_eval`), folded lowest bit first: out[m] = in[2m] + What_i in[2m + 1].
    n = PCS_LANE_LEN[l]
    ll = PCS_LOG_LANE[l]
    buf = StackBuf(PCS_NOVEL_BUF)
    for i in unroll(0, ll):
        n_in = const((n + 2 ** i - 1) // 2 ** i)
        at = const(2 ** (ll + 1) - 2 ** (ll + 1 - i))
        w = what[GEN ** i]
        for m in unroll(0, (n_in + 1) // 2):
            if const(i == 0):
                lo = pcs_coefficient(ans, 2 * m, l)
                if const((2 * m + 1) // n_in == 0):
                    hi = pcs_coefficient(ans, 2 * m + 1, l)
            else:
                src = const(2 ** (ll + 1) - 2 ** (ll + 2 - i))
                lo = buf[src + 2 * m]
                if const((2 * m + 1) // n_in == 0):
                    hi = buf[src + 2 * m + 1]
            if const((2 * m + 1) // n_in == 0):
                buf[at + m] = lo + w * hi
            else:
                buf[at + m] = lo
    return buf[2 ** (ll + 1) - 4]


def pcs_base_query(x, qb, root_0, root_1, eqs, ans, gamma, l: Const):
    # One query of the base case: its row hinted, the element g = P_answer(x) + gamma* P_F(x) that
    # the proof leaves out appended (whir.rs `base_case`), and the leaf hashed up its path.
    what = StackBuf(PCS_LOG_LANE_CAP)
    whats = addr(what)
    pcs_whats(x, whats, PCS_LOG_LANE[l])
    lanes = 2 ** PCS_FOLD[l]
    n_cells = const(PCS_EXT_DEG * lanes // 2)
    cells = StackBuf(PCS_ROW_CELLS_CAP)
    hint_witness(cells[0:n_cells], "pcs_leaf")
    row = StackBuf(PCS_LEAF0_CAP)
    pcs_row_lanes(cells, row, lanes)
    fold = eqs[GEN ** 0] * row[0]
    for u in unroll(1, lanes):
        fold = fold + eqs[GEN ** u] * row[u]
    g = pcs_novel_eval(ans, whats, l) + gamma * fold
    top = top_limb(g)
    cells[n_cells] = g + Y_SQ * top
    cells[n_cells + 1] = top
    node = StackBuf(2)
    keccak_cells(cells[0:n_cells + 2], node, len=8 * PCS_EXT_DEG * (lanes + 1))
    pcs_path(node, qb, root_0, root_1, PCS_LOG_DOMAIN[l])
    return


def pcs_base_queries(samples, root_0, root_1, eqs, ans, gamma, samples_g, queries_g, l: Const):
    # Every query of the base case.
    depth = PCS_LOG_DOMAIN[l]
    qbits = HeapBuf(samples_g ** (PCS_PER_WORD[l] * depth))
    xs = HeapBuf(samples_g ** PCS_PER_WORD[l])
    pcs_positions(samples, qbits, xs, samples_g, l)
    for q in mul_range(1, queries_g):
        pcs_base_query(xs[q], qbits * q ** PCS_LOG_DOMAIN[l], root_0, root_1, eqs, ans, gamma, l)
    return


# ===================================== the verifier =====================================


def pcs_multilinear(ans, tail, mv: Const):
    # The multilinear of ans[0..2^mv) at `tail`, lowest coordinate first (multilinear_eval): round i
    # takes in[2m], in[2m + 1] to in[2m] + tail_i (in[2m] + in[2m + 1]), into buf from
    # 2^mv - 2^(mv - i).
    buf = StackBuf(PCS_BASE_MAIN_CAP)
    if const(mv == 0):
        out = ans[GEN ** 0]
    else:
        for i in unroll(0, mv):
            r = tail[GEN ** i]
            at = const(2 ** mv - 2 ** (mv - i))
            for m in unroll(0, 2 ** (mv - 1 - i)):
                if const(i == 0):
                    lo = ans[GEN ** (2 * m)]
                    hi = ans[GEN ** (2 * m + 1)]
                else:
                    src = const(2 ** mv - 2 ** (mv - i + 1))
                    lo = buf[src + 2 * m]
                    hi = buf[src + 2 * m + 1]
                buf[at + m] = lo + r * (lo + hi)
        out = buf[2 ** mv - 2]
    return out


def pcs_glued(point, oods, alphas, epss, lams, ood_ptrs, what_ptrs, first: Const, count: Const, n: Const):
    # The glued weight at the terminal point `alphas` (whir.rs `base_case`): the three initial claims'
    # eq weights, epsilon_0^h each, and each code switch's out-of-domain and query weights, lam and
    # lam^2, each times the epsilon of every level whose rounds came after it was glued: by Horner over
    # the levels, total <- total eps_i + (code switch i's terms).
    eps = epss[GEN ** 0]
    total = pcs_eq(point, alphas, n) + eps * (pcs_eq(oods, alphas, n) + eps * pcs_eq(oods * GEN ** n, alphas, n))
    for i in unroll(0, count):
        total = total * epss[GEN ** i]
        if const(i + 1 != count):
            total = total + pcs_switch_weight(ood_ptrs[GEN ** i], what_ptrs[GEN ** i], lams[GEN ** i], alphas, first + i)
    return total


def pcs_switch_weight(oodp, whats, lam, alphas, l: Const):
    # Code switch l's glued weights at the terminal point: lam eq(ood_point, tail || 0) + lam^2
    # induced_weight(tail), tail the point past the level's folds.
    mv = PCS_MAIN_VARS[l]
    tail = alphas * GEN ** PCS_FOLD_END[l]
    eq_ood = 1
    for b in unroll(0, PCS_LOG_LANE[l]):
        if const(b // mv == 0):
            eq_ood = eq_ood * (1 + oodp[GEN ** b] + tail[GEN ** b])
        else:
            eq_ood = eq_ood * (1 + oodp[GEN ** b])
    induced = pcs_induced(whats, lam, tail, GEN ** PCS_QUERIES[l], l)
    return lam * (eq_ood + lam * induced)


# ===================================== the verifier =====================================


def pcs_verify(root_0, root_1, ood_0, ood_1, point, value, tabs, n: Const, rate: Const):
    # lean_pcs_verifier::verify_at_rate of the claim (n, root, ood, point, value) at the rate exponent
    # `rate`, reading the proof from the hint streams `pcs_stream`, `pcs_leaf` and `pcs_siblings`
    # (`zk_pcs::guest::hints`). The root is its two digest halves, each a word whose top limb is zero;
    # the point is n words on the heap; `tabs` is the window table, `exponent_tables() * GEN **
    # WIN_TAB_AT`. The run fails unless the opening verifies. Returns the claim's IV (`claim_iv`), the
    # Keccak-256 of its bytes, as two cells: what a caller may publish to bind the claim.
    shape = (rate - PCS_MIN_RATE) * PCS_N_COUNT + n - PCS_MIN_N
    iv_0, iv_1 = pcs_levels(root_0, root_1, ood_0, ood_1, point, value, tabs, n, shape, PCS_SHAPE_FIRST[shape], PCS_SHAPE_LEVELS[shape])
    return iv_0, iv_1


def pcs_levels(root_0, root_1, ood_0, ood_1, point, value, tabs, n: Const, shape: Const, first: Const, count: Const):
    # whir.rs `verify_whir`, its levels unrolled: level i is global level first + i.
    iv_0, iv_1 = pcs_claim_iv(root_0, root_1, ood_0, ood_1, point, value, tabs, n)
    oods = HeapBuf(GEN ** (2 * n))
    pcs_ood_points(root_0, root_1, oods, tabs, n)
    # Transcript::new(proof, claim_iv, 0): the seed hashes the IV, a zero public input and the seed's suffix.
    seed = StackBuf(KECCAK_STATE)
    keccak([iv_0, iv_1], [0, 0], seed[0:2], tail=[DS_SEED, 0, 0, 0], len=68)
    sp = fs_ptr(seed)
    stream = HeapBuf(GEN ** PCS_STREAM_LEN[shape])
    hint_witness(stream[0:PCS_STREAM_LEN[shape]], "pcs_stream")
    cursor = stream
    # Every fold challenge, then the base case's sumcheck's: the terminal point.
    alphas = HeapBuf(GEN ** n)
    epss = HeapBuf(GEN ** count)
    lams = HeapBuf(GEN ** count)
    ood_ptrs = HeapBuf(GEN ** count)
    what_ptrs = HeapBuf(GEN ** count)
    # Steps 1 and 2 of level 0; its epsilon batches the three initial claims (`initial_state`).
    rate = StackBuf(8)
    mask_sum, cursor = fs_next(rate, 0, cursor)
    sp, eps = pcs_squeeze(sp, rate, 1)
    claim = value + eps * (ood_0 + eps * ood_1)
    for i in unroll(0, count):
        l = first + i
        epss[GEN ** i] = eps
        fold = PCS_FOLD[l]
        fold_start = PCS_FOLD_END[l] - PCS_FOLD[l]
        # Step 3 (`sumcheck_rounds`): the rounds on mu~ + epsilon mu.
        claim = mask_sum + eps * claim
        for r in unroll(0, fold):
            sp, cursor, claim, a = plain_round(sp, cursor, claim)
            alphas[GEN ** (fold_start + r)] = a
        level_alphas = alphas * GEN ** fold_start
        tree = HeapBuf(GEN ** (2 ** (fold + 1) - 2))
        eqtree(level_alphas, tree, fold)
        eqs = tree * GEN ** (2 ** fold - 2)
        alpha_sum = level_alphas[GEN ** 0]
        for r in unroll(1, fold):
            alpha_sum = alpha_sum + level_alphas[GEN ** r]
        # The weight on the carried cells [r | s | v]: none on the seed, sl_U(alphas, m) on the mask,
        # epsilon times the aux weight on the aux cells.
        cw = HeapBuf(GEN ** PCS_SMA_LEN[l])
        for k in unroll(0, PCS_SEED_LEN[l]):
            cw[GEN ** k] = 0
        pcs_mask_weight(cw, PCS_SEED_LEN[l], PCS_MASK_LEN[l], alpha_sum)
        if const(i != 0):
            aw = HeapBuf(GEN ** PCS_NEXT_AUX[l - 1])
            pcs_aux_weight(prev_cells, eqs, level_alphas, prev_whats, prev_lam, aw, GEN ** PCS_QUERIES[l - 1], l - 1, l, PCS_CORR_FIRST[l - 1])
            for h in unroll(0, PCS_NEXT_AUX[l - 1]):
                cw[GEN ** (PCS_SEED_MASK_LEN[l] + h)] = eps * aw[GEN ** h]
        if const(i + 1 != count):
            # Step 4 (`code_switch`).
            rate = StackBuf(8)
            next_0, cursor = fs_next_cell(rate, 0, cursor)
            next_1, cursor = fs_next_cell(rate, 1, cursor)
            oodp = HeapBuf(GEN ** PCS_LOG_LANE[l])
            sp, o = pcs_squeeze(sp, rate, 2)
            oodp[GEN ** 0] = o
            no_rate = StackBuf(8)
            for b in unroll(1, PCS_LOG_LANE[l]):
                sp, o = pcs_squeeze(sp, no_rate, 0)
                oodp[GEN ** b] = o
            betas = HeapBuf(GEN ** PCS_PAD_LEN[l])
            for j in unroll(0, PCS_PAD_LEN[l]):
                sp, beta = pcs_squeeze(sp, no_rate, 0)
                betas[GEN ** j] = beta
            rate = StackBuf(8)
            ood_value, cursor = fs_next(rate, 0, cursor)
            grind = fs_absorb_nonce(sp, rate, 1, cursor[GEN ** 0])
            cursor = cursor * GEN
            first_sample, pow_lane = challenge_lanes(grind)
            grind_check(pow_lane, tabs, QUERY_GRIND_BITS)
            samples = HeapBuf(GEN ** PCS_SAMPLES[l])
            sp = pcs_samples(fs_ptr(grind), samples, first_sample, PCS_SAMPLES[l])
            sp, lam = pcs_squeeze(sp, no_rate, 0)
            lams[GEN ** i] = lam
            whats = HeapBuf(GEN ** (PCS_QUERIES[l] * PCS_LOG_LANE[l]))
            batched = pcs_level_queries(samples, root_0, root_1, eqs, whats, lam, GEN ** PCS_SAMPLES[l], GEN ** PCS_QUERIES[l], l, 1 // (i + 1))
            claim = claim + lam * ood_value + lam * lam * batched
            cells = HeapBuf(GEN ** (PCS_SMA_LEN[l] + PCS_PAD_LEN[l]))
            pcs_carried_cells(oodp, lam, cw, betas, cells, l)
            ood_ptrs[GEN ** i] = oodp
            what_ptrs[GEN ** i] = whats
            prev_cells = cells
            prev_whats = whats
            prev_lam = lam
            root_0 = next_0
            root_1 = next_1
            # Steps 1 and 2 of the next level.
            rate = StackBuf(8)
            mask_sum, cursor = fs_next(rate, 0, cursor)
            sp, eps = pcs_squeeze(sp, rate, 1)
        else:
            # Step 5 (`base_case`).
            rate = StackBuf(8)
            mu_star, cursor = fs_next(rate, 0, cursor)
            sp, gamma = pcs_squeeze(sp, rate, 1)
            ans = HeapBuf(GEN ** PCS_LANE_LEN[l])
            first_sample, pow_lane, sp, cursor = opening_message(sp, cursor, ans, PCS_LANE_LEN[l], 1)
            grind_check(pow_lane, tabs, QUERY_GRIND_BITS)
            samples = HeapBuf(GEN ** PCS_SAMPLES[l])
            sp = pcs_samples(sp, samples, first_sample, PCS_SAMPLES[l])
            main = 2 ** PCS_MAIN_VARS[l]
            claim = mu_star + gamma * claim
            for k in unroll(0, PCS_SMA_LEN[l]):
                claim = claim + cw[GEN ** k] * ans[GEN ** (main + k)]
            for r in unroll(0, PCS_MAIN_VARS[l]):
                sp, cursor, claim, a = plain_round(sp, cursor, claim)
                alphas[GEN ** (PCS_FOLD_END[l] + r)] = a
            mle = pcs_multilinear(ans, alphas * GEN ** PCS_FOLD_END[l], PCS_MAIN_VARS[l])
            weight = pcs_glued(point, oods, alphas, epss, lams, ood_ptrs, what_ptrs, first, count, n)
            assert weight * mle == claim
            pcs_base_queries(samples, root_0, root_1, eqs, ans, gamma, GEN ** PCS_SAMPLES[l], GEN ** PCS_QUERIES[l], l)
    return iv_0, iv_1
