// CREDIT: https://github.com/succinctlabs/flock (flock-core), MIT OR Apache-2.0.
// Copyright (c) 2026 Bain Capital Crypto, LP and Ron Rothblum
// Modifications copyright 2026 Succinct Labs, Benedikt Bunz, William Wang
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! WHIR with affine folds (Annex B, protocol `fig:protocol`): the commitment to a stack of `K` words, and the opening
//! of one weighted claim on it.
//!
//! Level 0 commits `K` words; every challenge, round message, weight and folded lane is `E`, and a deeper level
//! commits its `E` lanes as two `K` words each. The encoding domains and their twiddles lie in `K`.
//!
//! The opening runs Annex B's levels. Level `i`
//!
//! 1. folds its lanes `ell_i` times (`FoldRounds`): level 0 on the weight's terms (`whir_lanes`), the
//!    deeper levels in the clear (`Dense`);
//! 2. below the last level, commits the folded lane's low part as the next level's message and sends its high part,
//!    sends the message's value at an OOD point, draws the queries and `lambda`, opens its own oracle at the queries,
//!    and adds the OOD and query claims' weights to the weight, the queries' by `induce_basis`;
//! 3. at the last level, sends the folded lane, opens its oracle at the queries, and closes with the tail sumcheck.

use fiat_shamir::merkle::Hash;
use primitives::field::{Acc8, F64, F128, F128x8, dot, powers};
use primitives::hash::OUT_LEN;
use primitives::multilinear::{eq_table, product_sumcheck};
use primitives::transcript::ProverState;

use crate::merkle::{LeafHasher, MerkleTree};
use crate::ntt::AdditiveNttF64;
use crate::whir_induce::induce_basis;
use crate::whir_lanes::LaneRounds;
use verifier::{
    FOLD_GRINDING_BITS, HIDING_COFACTOR_DEGREE, HIDING_DATA_LANE, HIDING_GROWTH_LOG, INITIAL_FOLDING_FACTOR,
    MIN_LOG_INV_RATE, OOD_GRINDING_BITS, QUERY_GRINDING_BITS, Subspace, WhirConfig,
};

/// Elements a task of a parallel pass takes.
const CHUNK: usize = 1 << 12;

/// The pairs `(v[2q], v[2q + 1])` for the eight `q` from `q`, as their first and their second elements, zero past `v`.
fn pairs8(v: &[F128], q: usize) -> (F128x8, F128x8) {
    let at = |i: usize| v.get(i).copied().unwrap_or(F128::ZERO);
    let first = core::array::from_fn(|j| at(2 * (q + j)));
    let second = core::array::from_fn(|j| at(2 * (q + j) + 1));
    (F128x8::from_array(&first), F128x8::from_array(&second))
}

/// `interp(x[2q], x[2q + 1], r)` for every pair: the pooled SIMD form of [`fold`](primitives::multilinear::fold)
/// `(x, 1, r)`, for the large weight table.
fn fold_pairs(x: &[F128], r: F128) -> Vec<F128> {
    let r = F128x8::splat(r);
    crate::collect_chunks(x.len() / 2, |k| {
        let (lo, hi) = pairs8(x, 8 * k);
        (lo + r * (lo + hi)).to_array()
    })
}

/// [`dot`] with the pool.
fn dot_par(a: &[F128], b: &[F128]) -> F128 {
    assert_eq!(a.len(), b.len());
    let chunk = |t: usize| t * CHUNK..((t + 1) * CHUNK).min(a.len());
    parallel::map_reduce(
        a.len().div_ceil(CHUNK),
        || F128::ZERO,
        |t| dot(&a[chunk(t)], &b[chunk(t)]),
        |a, v| a + v,
    )
}

/// A committed oracle: its codeword, kept whole, a row per domain point, and the Merkle tree over the rows.
pub(crate) struct ProverData {
    codeword: Vec<F64>,
    /// The row's width. A level-0 leaf is `2^ell_0` `K` words, the last lane first: the committed lanes' row behind
    /// the others' zeros. A deeper level's row is its leaf: `E` lanes, lane 0 first, two words each.
    row_words: usize,
    tree: MerkleTree,
}

impl ProverData {
    fn row(&self, q: usize) -> &[F64] {
        &self.codeword[q * self.row_words..][..self.row_words]
    }

    fn block_len(&self) -> usize {
        self.codeword.len() / self.row_words
    }

    pub(crate) fn root(&self) -> Hash {
        self.tree.root()
    }

    /// The Merkle opening of the rows at `queries`.
    fn open(&self, queries: &[usize]) -> Vec<u8> {
        self.tree.open(queries, |q| self.row(q))
    }
}

/// Commit to the `K` message of a `2^log_n`-word stack: its leading lane blocks of
/// `2^(log_n - INITIAL_FOLDING_FACTOR)` words, zero past them, one codeword per lane, and a Merkle leaf per domain point
/// across the `2^INITIAL_FOLDING_FACTOR` lanes.
///
/// Only the lanes that carry data are encoded. The others' codewords are zero, and lane `t` of a row is message block
/// `n_lanes - 1 - t`, so the absent lanes' zeros lead the leaf, where their whole blocks of zeros are one sponge state
/// every leaf shares (Annex B, `sec:pcs-opt`).
pub(crate) fn commit(message: &[F64], log_n: usize, log_inv_rate: usize) -> ProverData {
    assert!(log_inv_rate >= MIN_LOG_INV_RATE && log_n > INITIAL_FOLDING_FACTOR);
    let log_rows = log_n - INITIAL_FOLDING_FACTOR;
    let n_lanes = message.len() >> log_rows;
    assert!(
        message.len() == n_lanes << log_rows && (1..=1 << INITIAL_FOLDING_FACTOR).contains(&n_lanes),
        "the message is whole lane blocks of the stack"
    );
    let log_domain = log_rows + log_inv_rate;
    let hasher = LeafHasher::new(n_lanes, 1 << INITIAL_FOLDING_FACTOR);
    let mut leaves = parallel::filled(1 << log_domain, [0u8; OUT_LEN]);
    let codeword = tracing::info_span!("NTT", kind = "base encode", log_domain, lanes = n_lanes).in_scope(|| {
        AdditiveNttF64::standard(log_domain).encode_lane_major(
            message,
            n_lanes,
            log_inv_rate,
            &mut leaves,
            |rows, out| hasher.hash(rows, out),
        )
    });
    let tree = tracing::info_span!("Merkle").in_scope(|| MerkleTree::from_leaves(leaves));
    ProverData {
        codeword,
        row_words: n_lanes,
        tree,
    }
}

/// The point `s = 2^(mu + rate)` just past a level-0 domain, and `What_mu(s)`.
fn shift(mu: usize, log_inv_rate: usize) -> (F64, F64) {
    let s = 1u64 << (mu + log_inv_rate);
    (F64(s), F64(Subspace::new(mu).at(verifier::K(s))[mu].0))
}

/// `(X + s)^6 S(X)` in the novel basis, `HIDING_COFACTOR_DEGREE` coefficients longer than `S`.
pub(crate) fn times_cofactor(pad: &[F64], s: F64) -> Vec<F64> {
    let mut out = pad.to_vec();
    for _ in 0..HIDING_COFACTOR_DEGREE {
        let mut next: Vec<F64> = (0..=out.len()).map(|c| crate::xmul::x_at(&out, c)).collect();
        for (n, &o) in next.iter_mut().zip(&out) {
            *n += s * o;
        }
        out = next;
    }
    out
}

/// A zero-knowledge stack's level-0 commitment (layout H1 of `docs/zk-port-map.md` in the pcs repository): the
/// committed stack, its codeword and tree, and every lane's padding.
pub(crate) struct Hiding {
    pub(crate) stack: Vec<F64>,
    pub(crate) pads: Vec<Vec<F64>>,
}

/// Commit to `data` hidden in a `2^log_n`-word stack: the data from lane [`HIDING_DATA_LANE`], uniform words on
/// `random_lanes` (`verifier::key_random_lanes`), zero
/// elsewhere, and every one of the 64 lanes `M_u` committed as
/// `M_u(X) + What_mu(X + s) (X + s)^6 S_u(X)`, `S_u` uniform of `npad` coefficients.
///
/// With `T_u = (X + s)^6 S_u` and `What_mu(X + s) = What_mu(X) + What_mu(s)`, a padded lane's novel coefficients are
/// `M_u + What_mu(s) T_u` below `2^mu` and `T_u` from `2^mu`: `2^(mu + 1)` coefficients, encoded at one rate bit less
/// onto the same domain.
pub(crate) fn commit_hiding(
    data: &[F64],
    log_n: usize,
    log_inv_rate: usize,
    npad: usize,
    random_lanes: &[usize],
    rng: &mut impl rand::RngCore,
) -> (ProverData, Hiding) {
    let lanes = 1usize << INITIAL_FOLDING_FACTOR;
    let mu = log_n - INITIAL_FOLDING_FACTOR;
    let len = 1usize << mu;
    assert!(log_inv_rate >= MIN_LOG_INV_RATE && data.len() <= 1 << (log_n - HIDING_GROWTH_LOG));
    assert!(npad + HIDING_COFACTOR_DEGREE <= len, "the padding fits below 2^mu");
    let mut stack = vec![F64::ZERO; 1 << log_n];
    stack[HIDING_DATA_LANE * len..][..data.len()].copy_from_slice(data);
    for &u in random_lanes {
        stack[u * len..][..len]
            .iter_mut()
            .for_each(|w| *w = F64(rng.next_u64()));
    }
    let pads: Vec<Vec<F64>> = (0..lanes)
        .map(|_| (0..npad).map(|_| F64(rng.next_u64())).collect())
        .collect();
    let (s, what_s) = shift(mu, log_inv_rate);
    let mut message = vec![F64::ZERO; lanes << (mu + 1)];
    for (u, lane) in message.chunks_exact_mut(2 * len).enumerate() {
        lane[..len].copy_from_slice(&stack[u * len..][..len]);
        for (j, t) in times_cofactor(&pads[u], s).into_iter().enumerate() {
            lane[j] += what_s * t;
            lane[len + j] = t;
        }
    }
    let log_domain = mu + log_inv_rate;
    let hasher = LeafHasher::new(lanes, lanes);
    let mut leaves = parallel::filled(1 << log_domain, [0u8; OUT_LEN]);
    let codeword = tracing::info_span!("NTT", kind = "hiding encode", log_domain, lanes).in_scope(|| {
        AdditiveNttF64::standard(log_domain).encode_lane_major(
            &message,
            lanes,
            log_inv_rate - 1,
            &mut leaves,
            |rows, out| hasher.hash(rows, out),
        )
    });
    let tree = tracing::info_span!("Merkle").in_scope(|| MerkleTree::from_leaves(leaves));
    let data = ProverData {
        codeword,
        row_words: lanes,
        tree,
    };
    (data, Hiding { stack, pads })
}

/// The padding folded as level 0 folds the lanes, lanes `2m` (`F`) and `2m + 1` (`G`) into `G + (alpha + beta X) F`,
/// lowest bit first: `fold(S)`, `npad + 6` coefficients, which the verifier's correction multiplies back by the factor.
fn fold_padding(pads: &[Vec<F64>], rounds: &[FoldChallenges]) -> Vec<F128> {
    let mut lanes: Vec<Vec<F128>> = pads
        .iter()
        .map(|p| p.iter().map(|&k| F128::from(k)).collect())
        .collect();
    for ch in rounds {
        lanes = lanes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[f, g]| {
                (0..f.len().max(g.len()) + 1)
                    .map(|c| {
                        let at = |v: &[F128]| v.get(c).copied().unwrap_or(F128::ZERO);
                        at(g) + ch.alpha * at(f) + ch.beta * crate::xmul::x_at(f, c)
                    })
                    .collect()
            })
            .collect();
    }
    assert_eq!(lanes.len(), 1, "one round per lane bit");
    lanes.pop().unwrap()
}

/// Test hooks into a zero-knowledge opening's level 0: what it revealed, and a tamperer for its high part and folded
/// padding.
#[cfg(test)]
pub(crate) mod record {
    use super::{F64, F128, FoldChallenges};
    use std::cell::{Cell, RefCell};

    #[derive(Clone, Default)]
    pub(crate) struct Level0 {
        pub(crate) rounds: Vec<FoldChallenges>,
        /// The folded lane, its low part then its high part.
        pub(crate) folded: Vec<F128>,
        pub(crate) pf: Vec<F128>,
        pub(crate) queries: Vec<usize>,
        pub(crate) rows: Vec<Vec<F64>>,
    }

    pub(crate) type Tamper = fn(&mut Vec<F128>, &mut Vec<F128>);

    thread_local! {
        pub(crate) static LEVEL0: RefCell<Option<Level0>> = const { RefCell::new(None) };
        pub(crate) static TAMPER: Cell<Option<Tamper>> = const { Cell::new(None) };
    }
}

/// Commit to a deeper level's `E` message, `2^log_msg_cols` rows of `2^log_lanes` lanes.
fn commit_ext(message: &[F128], log_msg_cols: usize, log_lanes: usize, log_inv_rate: usize) -> ProverData {
    assert_eq!(message.len(), 1 << (log_msg_cols + log_lanes));
    let (log_domain, row_words) = (log_msg_cols + log_inv_rate, 2 << log_lanes);
    let hasher = LeafHasher::new(row_words, row_words);
    let mut leaves = parallel::filled(1 << log_domain, [0u8; OUT_LEN]);
    let codeword =
        tracing::info_span!("NTT", kind = "extension encode", log_domain, lanes = 1 << log_lanes).in_scope(|| {
            let words = primitives::cast_slice(message);
            AdditiveNttF64::standard(log_domain).encode_rows(
                words,
                row_words,
                log_inv_rate,
                &mut leaves,
                |rows, out| hasher.hash(rows, out),
            )
        });
    let tree = tracing::info_span!("Merkle").in_scope(|| MerkleTree::from_leaves(leaves));
    ProverData {
        codeword,
        row_words,
        tree,
    }
}

/// The challenges of one fold round.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FoldChallenges {
    pub(crate) alpha: F128,
    pub(crate) beta: F128,
}

/// What a fold round sends, with `W_i` the weight on the lanes whose folded bit is `i`:
/// `[v_G, v_F, t_0, t_1] = [<W_0, G>, <W_0 + W_1, F>, <W_0, X F>, <W_1, X F>]`.
pub(crate) type FoldTable = [F128; 4];

/// A level's fold rounds: each pairs the lanes `F` (folded bit 0) and `G` (folded bit 1) and sends their
/// [`FoldTable`]; after `(alpha, beta)` the lanes become `P = G + (alpha + beta X) F`, one coefficient longer, and the
/// weight `W(alpha, .)`. The weight covers a lane's low `2^mu` coefficients only, and so do the inner products: the
/// low coefficients of `X F` depend only on those of `F`.
pub(crate) trait FoldRounds {
    fn table(&mut self) -> FoldTable;
    fn fold(&mut self, ch: &FoldChallenges);
}

/// Level 0's rounds: after them, the folded lane `P`, its low coefficients then the high ones, and the weight over the
/// low ones.
pub(crate) trait Level0: FoldRounds {
    fn finish(self) -> (Vec<F128>, Vec<F128>);
}

impl Level0 for LaneRounds {
    fn finish(self) -> (Vec<F128>, Vec<F128>) {
        LaneRounds::finish(self)
    }
}

/// Level 0 with its weight written out (the key commitment's opening, whose weight is dense).
impl Level0 for Dense {
    fn finish(self) -> (Vec<F128>, Vec<F128>) {
        assert_eq!(self.stride, 1, "every lane bit folded");
        (self.f, self.w)
    }
}

/// Level `level`'s `k` fold rounds: each round's table, then `(alpha, beta)` after a grind. Returns the challenges.
fn fold_rounds(ps: &mut ProverState, lanes: &mut impl FoldRounds, level: usize, k: usize) -> Vec<FoldChallenges> {
    let mut rounds = Vec::with_capacity(k);
    for round in 0..k {
        let _span = tracing::info_span!("Fold round", level, round).entered();
        ps.add_scalars(&lanes.table());
        ps.grind(FOLD_GRINDING_BITS);
        let ch = FoldChallenges {
            alpha: ps.sample(),
            beta: ps.sample(),
        };
        lanes.fold(&ch);
        rounds.push(ch);
    }
    rounds
}

/// A deeper level's lanes and weight in the clear: coefficient `c` of lane `l` at `c * stride + l`, the lanes' low
/// coefficients then the high ones the level's folds have added, and the weight over the low ones. A round's pair `q`
/// is then `(F, G) = (f[2q], f[2q + 1])` under the weights `(w[2q], w[2q + 1])`.
pub(crate) struct Dense {
    pub(crate) f: Vec<F128>,
    pub(crate) w: Vec<F128>,
    pub(crate) stride: usize,
}

impl Dense {
    /// `X F` at pairs `q..q + 8`: coefficient `c` of `X` times lane `2m`, where pair `q` is `(c, m)`.
    fn xf8(&self, q: usize) -> F128x8 {
        let (f, s) = (&self.f, self.stride);
        F128x8::from_array(&core::array::from_fn(|j| {
            let (c, m) = ((q + j) / (s / 2), (q + j) % (s / 2));
            crate::xmul::x_coef(|i| f.get(i * s + 2 * m).copied().unwrap_or(F128::ZERO), c)
        }))
    }
}

impl FoldRounds for Dense {
    fn table(&mut self) -> FoldTable {
        assert!(self.stride >= 2 && self.stride.is_power_of_two());
        let low_pairs = self.w.len() / 2;
        parallel::map_reduce(
            low_pairs.div_ceil(CHUNK),
            || [F128::ZERO; 4],
            |t| {
                let mut acc = [Acc8::ZERO; 4];
                for q in (t * CHUNK..((t + 1) * CHUNK).min(low_pairs)).step_by(8) {
                    let ((f, g), (w0, w1), xf) = (pairs8(&self.f, q), pairs8(&self.w, q), self.xf8(q));
                    acc[0] += w0.mul_unreduced(g);
                    acc[1] += (w0 + w1).mul_unreduced(f);
                    acc[2] += w0.mul_unreduced(xf);
                    acc[3] += w1.mul_unreduced(xf);
                }
                acc.map(Acc8::sum)
            },
            |a, b| std::array::from_fn(|i| a[i] + b[i]),
        )
    }

    fn fold(&mut self, ch: &FoldChallenges) {
        let (alpha, beta) = (F128x8::splat(ch.alpha), F128x8::splat(ch.beta));
        // One column longer: `X F` reaches one coefficient past `F`.
        let pairs = (self.f.len() / self.stride + 1) * self.stride / 2;
        let f = crate::collect_chunks(pairs, |k| {
            let (f, g) = pairs8(&self.f, 8 * k);
            ((alpha.mul_unreduced(f) + beta.mul_unreduced(self.xf8(8 * k))).reduce() + g).to_array()
        });
        (self.f, self.w, self.stride) = (f, fold_pairs(&self.w, ch.alpha), self.stride / 2);
    }
}

/// `count` query positions in `0..block_len` in transcript order, duplicates kept: each challenge `c_0 + c_1 y`, as
/// the integer `c_0 + 2^64 c_1`, gives `floor(128 / log_2(block_len))` of them, its runs of `log_2(block_len)` bits
/// from the low end, as `verifier`'s `whir.rs` reads them.
fn sample_queries(ps: &mut ProverState, block_len: usize, count: usize) -> Vec<usize> {
    let d = block_len.trailing_zeros() as usize;
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let word = u128::from(ps.sample());
        for j in 0..(128 / d).min(count - out.len()) {
            out.push((word >> (j * d)) as usize & (block_len - 1));
        }
    }
    out
}

/// Prove the weighted claim `<W, f>` on the stack `f` committed in `committed`, `level0` holding its lanes and the
/// weight `W` as terms. The caller has bound the commitment and every claim the weight batches.
///
/// A zero-knowledge stack passes its lanes' padding and level 0's query count (`hiding`): level 0 then sends the
/// folded padding after the high part.
pub(crate) fn open(
    ps: &mut ProverState,
    config: &WhirConfig,
    mut level0: impl Level0,
    committed: ProverData,
    hiding: Option<(&[Vec<F64>], usize)>,
) {
    let levels = config.folds.len();
    let rounds0 = fold_rounds(ps, &mut level0, 0, config.folds[0]);
    let padding = hiding.map(|(pads, _)| fold_padding(pads, &rounds0));
    let queries_at = |level: usize| match hiding {
        Some((_, q0)) if level == 0 => q0,
        _ => config.queries[level],
    };
    // `p`: the folded lane `P`, its `2^mu` low coefficients then the high ones; `w`: the weight over the low ones.
    let (mut p, mut w) = level0.finish();
    // An opening in a zero-knowledge proof's hidden section sent level 0's rounds padded: the claim they leave,
    // `<w, P_low>`, goes out in the clear, and the outer proof ties it to the padded rounds.
    if ps.is_hidden() {
        ps.set_hidden(false);
        ps.add_scalar(dot_par(&p[..w.len()], &w));
    }
    let mut oracle = committed;
    for level in 0..levels {
        if level > 0 {
            let mut dense = Dense {
                f: p,
                w,
                stride: 1 << config.folds[level],
            };
            let _ = fold_rounds(ps, &mut dense, level, config.folds[level]);
            (p, w) = (dense.f, dense.w);
        }
        let mu = w.len().ilog2() as usize;
        let block_len = oracle.block_len();

        if level == levels - 1 {
            let _span = tracing::info_span!("Final level").entered();
            ps.add_scalars(&p);
            ps.grind(QUERY_GRINDING_BITS);
            let queries = sample_queries(ps, block_len, queries_at(level));
            ps.add_merkle_opening(oracle.open(&queries));
            p.truncate(1 << mu);
            tracing::info_span!("Tail").in_scope(|| product_sumcheck(ps, p, w, 1, F128::ONE));
            return;
        }

        // (commit) The low part is the next level's message, and the high part is sent.
        #[cfg(test)]
        let folded = p.clone();
        #[allow(unused_mut)]
        let mut high = p.split_off(1 << mu);
        #[allow(unused_mut)]
        let mut padding0 = padding.clone().filter(|_| level == 0);
        #[cfg(test)]
        if let (Some(tamper), Some(pf)) = (record::TAMPER.get(), padding0.as_mut()) {
            tamper(&mut high, pf);
        }
        let k = config.folds[level + 1];
        let next = tracing::info_span!("Commit", level = level + 1)
            .in_scope(|| commit_ext(&p, mu - k, k, config.log_inv_rates[level + 1]));
        ps.add_root(&next.root());
        ps.add_scalars(&high);
        if let Some(pf) = &padding0 {
            ps.add_scalars(pf);
        }

        // (ood) The message's value at a point the next level's list is bound by.
        ps.grind(OOD_GRINDING_BITS);
        let eq = eq_table(&ps.sample_vec(mu));
        ps.add_scalar(dot_par(&p, &eq));

        // (query) The queries and lambda, one message; then the oracle's rows there.
        ps.grind(QUERY_GRINDING_BITS);
        let queries = sample_queries(ps, block_len, queries_at(level));
        let lambda = ps.sample();
        ps.add_merkle_opening(oracle.open(&queries));
        #[cfg(test)]
        if let (0, Some(pf)) = (level, &padding0) {
            let rows = queries.iter().map(|&q| oracle.row(q).to_vec()).collect();
            let level0 = record::Level0 {
                rounds: rounds0.clone(),
                folded: folded.clone(),
                pf: pf.clone(),
                queries: queries.clone(),
                rows,
            };
            record::LEVEL0.set(Some(level0));
        }
        oracle = next;

        // (next level) `W += lambda eq(z, .) + sum_q lambda^(q+2) W_(x_q)`.
        let scalars = &powers(lambda, queries.len() + 2)[2..];
        let induced = tracing::info_span!("Induce", level).in_scope(|| induce_basis(mu, &queries, scalars));
        parallel::chunks_mut(&mut w, CHUNK, |i, w| {
            let at = i * CHUNK;
            for (j, w) in w.iter_mut().enumerate() {
                *w += lambda * eq[at + j] + induced[at + j];
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack_open::{RingSwitchOpen, StackClaim, commit, open};
    use crate::whir_induce::novel_basis_at;
    use crate::whir_induce::tests::novel_sum_at;
    use primitives::multilinear::fold;
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use verifier::Subspace;

    /// Committing only the lanes that carry data is indistinguishable from committing the whole `2^log_n` witness
    /// with an explicit zero tail: the same transcript, root included. Only the level-0 rows differ, by those lanes.
    #[test]
    fn truncated_lanes_match_an_explicit_zero_tail() {
        for (log_n, lanes) in [(16usize, &[1usize, 5, 64][..]), (18, &[5, 64][..])] {
            let lane_vars = log_n - INITIAL_FOLDING_FACTOR;
            let lane_block = 1usize << lane_vars;
            for &n_lanes in lanes {
                let mut rng = StdRng::seed_from_u64(0x5AFE + n_lanes as u64);
                let used = n_lanes * lane_block;
                let mut witness: Vec<F64> = (0..1usize << log_n).map(|_| rng.random()).collect();
                witness[used..].fill(F64::ZERO);
                // The first and the last committed lane, and the whole stack, whose weight reaches past them.
                let claims: Vec<_> = [(0, lane_vars), (used - lane_block, lane_vars), (0, log_n)]
                    .into_iter()
                    .map(|(offset, vars)| StackClaim {
                        offset,
                        low_point: (0..vars).map(|_| rng.random()).collect(),
                    })
                    .collect();
                let ring = RingSwitchOpen {
                    offset: 0,
                    points: Vec::new(),
                };
                let prove = |msg: &[F64]| {
                    let mut ps = ProverState::from_label(b"whir-test");
                    let committed = commit(&mut ps, msg, log_n, MIN_LOG_INV_RATE);
                    open(&mut ps, committed, msg.to_vec(), &claims, &ring);
                    ps.sample()
                };
                assert_eq!(prove(&witness[..used]), prove(&witness), "n_lanes = {n_lanes}");
            }
        }
    }

    fn challenges(rng: &mut impl Rng) -> FoldChallenges {
        FoldChallenges {
            alpha: rng.random(),
            beta: rng.random(),
        }
    }

    /// A dense round's table is the four inner products over the low columns, written out lane by lane, and its fold
    /// is `G + alpha F + beta X F` over every column and the weight's interpolation at `alpha`.
    #[test]
    fn dense_round_matches_the_direct_inner_products() {
        let mut rng = StdRng::seed_from_u64(0xF01D);
        for (log_stride, mu, high) in [
            (1usize, 0usize, 0usize),
            (1, 3, 2),
            (2, 5, 0),
            (3, 4, 3),
            (4, 9, 1),
            (4, 12, 5),
        ] {
            let (s, low) = (1usize << log_stride, 1usize << mu);
            let n_cols = low + high;
            let mut dense = Dense {
                f: (0..n_cols * s).map(|_| rng.random()).collect(),
                w: (0..low * s).map(|_| rng.random()).collect(),
                stride: s,
            };
            let ch = challenges(&mut rng);
            let lane = |v: &[F128], l: usize, cols: usize| (0..cols).map(|c| v[c * s + l]).collect::<Vec<_>>();
            let mut want = [F128::ZERO; 4];
            let mut folded = Vec::new();
            for m in 0..s / 2 {
                let (f, g) = (lane(&dense.f, 2 * m, n_cols), lane(&dense.f, 2 * m + 1, n_cols));
                let (w0, w1) = (lane(&dense.w, 2 * m, low), lane(&dense.w, 2 * m + 1, low));
                let xf: Vec<F128> = (0..=n_cols).map(|c| crate::xmul::x_at(&f, c)).collect();
                let ip = |w: &[F128], v: &[F128]| w.iter().zip(v).map(|(&a, &b)| a * b).sum::<F128>();
                for (s, v) in want
                    .iter_mut()
                    .zip([ip(&w0, &g), ip(&w0, &f) + ip(&w1, &f), ip(&w0, &xf), ip(&w1, &xf)])
                {
                    *s += v;
                }
                let at = |v: &[F128], c: usize| v.get(c).copied().unwrap_or(F128::ZERO);
                folded.push(
                    (0..=n_cols)
                        .map(|c| at(&g, c) + ch.alpha * at(&f, c) + ch.beta * xf[c])
                        .collect::<Vec<_>>(),
                );
            }
            let w_want = fold(&dense.w, 1, ch.alpha);
            assert_eq!(dense.table(), want, "table, stride {s}, mu {mu}, high {high}");
            dense.fold(&ch);
            let f_want: Vec<F128> = (0..(n_cols + 1) * s / 2)
                .map(|i| folded[i % (s / 2)][i / (s / 2)])
                .collect();
            assert_eq!(dense.f, f_want, "lanes, stride {s}, mu {mu}, high {high}");
            assert_eq!(dense.w, w_want, "weight, stride {s}, mu {mu}, high {high}");
            assert_eq!(dense.stride, s / 2);
        }
    }

    /// After a level's folds, the folded lane at a domain point is the codeword's row there folded by the level's
    /// challenges.
    #[test]
    fn folded_lane_matches_the_folded_codeword_rows() {
        let mut rng = StdRng::seed_from_u64(0xC0DE);
        for (k, mu, log_inv_rate) in [(1usize, 4usize, 1usize), (2, 6, 2), (4, 8, 1), (4, 10, 3)] {
            let f: Vec<F128> = (0..1 << (mu + k)).map(|_| rng.random()).collect();
            let oracle = commit_ext(&f, mu, k, log_inv_rate);
            let mut dense = Dense {
                f,
                w: (0..1 << (mu + k)).map(|_| rng.random()).collect(),
                stride: 1 << k,
            };
            let rounds: Vec<_> = (0..k).map(|_| challenges(&mut rng)).collect();
            for ch in &rounds {
                dense.fold(ch);
            }
            let p = dense.f;
            assert_eq!(p.len(), (1 << mu) + k);
            for q in (0..20).map(|_| rng.random_range(0..oracle.block_len())) {
                let x = F64(q as u64);
                // The row's lanes, lane 0 first, two words each, folded pairwise round by round.
                let lanes = oracle.row(q).as_chunks::<2>().0.iter();
                let mut vals: Vec<F128> = lanes.map(|&[lo, hi]| F128::new(lo.0, hi.0)).collect();
                for ch in &rounds {
                    let pairs = vals.as_chunks::<2>().0.iter();
                    vals = pairs.map(|&[f, g]| g + (ch.alpha + ch.beta.mul_base(x)) * f).collect();
                }
                let want = novel_sum_at(&p, &novel_basis_at(&Subspace::new(mu + 1), q));
                assert_eq!(vals, [want], "k {k}, mu {mu}, position {q}");
            }
        }
    }
}
