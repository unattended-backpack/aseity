// CREDIT: https://github.com/succinctlabs/flock (flock-core), MIT OR Apache-2.0.
//! The commitment to a stack and its opening: every claim on the committed stack in one WHIR opening (Annex B's
//! Open).
//!
//! The stack is `2^log_n` [`F64`] words, of which only the lane blocks that carry data are held, zero past them. The
//! claims are
//!
//! - **point claims** ([`StackClaim`]): multilinear evaluations of aligned slices of the stack, the weight
//!   `eq(low_point, .)` on `[offset, offset + 2^|low_point|)`, which may reach past the committed lanes;
//! - **ring-switched claims** ([`RingSwitchOpen`]): the bit slices of the slice `q_keccak` at a suffix point, each
//!   reduced by [`crate::ring_switch`] to the claim `<q_keccak, Phi(eq(point, .))>`, `q_keccak` also possibly reaching
//!   past the committed lanes.
//!
//! After one grind, the prover samples the ring switch's map and then one batching challenge `lambda`, of which the
//! ring claims take the first powers and the point claims the next: the weight is `W = sum_k lambda^k W_k` (the
//! batching step of `thm:rbr`). The caller bound every claim's slices and value through the transcript already, so
//! none is observed here. `W` stays factored (`basis`), and level 0's fold rounds run on its terms (`whir_lanes`).

use primitives::field::{F64, F128, powers};
use primitives::multilinear::{eq_table, mle_eval_par};
use primitives::transcript::ProverState;

use crate::ring_switch::{self, RingWeight};
use crate::whir::{self, Dense, Hiding, ProverData};
use crate::whir_lanes::LaneRounds;
use verifier::{BATCH_GRINDING_BITS, HIDING_GROWTH_LOG, INITIAL_FOLDING_FACTOR, MAX_STACKED_CLAIMS, OOD_GRINDING_BITS};

mod basis;

pub(crate) use basis::{LOW_VARS, Terms};

/// A point claim on the stack: `eq(low_point, .)` on the aligned slice `[offset, offset + 2^|low_point|)`; `offset`
/// must be a multiple of `2^|low_point|`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackClaim {
    pub offset: usize,
    pub low_point: Vec<F128>,
}

/// The ring-switched claims, all on the slice `q_keccak = stack[offset..offset + 2^qkeccak_vars]`, `offset` a multiple
/// of its length: per claim, the point of its 64 bit slices, which has `qkeccak_vars` coordinates. The caller sends
/// and checks the slices itself (the Keccak reduction checks them against its last claim), so the opening only binds
/// them to the commitment.
#[derive(Clone, Debug)]
pub struct RingSwitchOpen {
    pub offset: usize,
    pub points: Vec<Vec<F128>>,
}

impl RingSwitchOpen {
    /// `log_2` of `q_keccak`'s length in words: its claims' point length.
    pub(crate) fn qkeccak_vars(&self) -> usize {
        self.points.first().map_or(0, Vec::len)
    }
}

/// A committed stack: the codeword and its Merkle tree, and the OOD sample's claim, which [`open`] discharges last.
pub struct Committed {
    prover_data: ProverData,
    log_n: usize,
    log_inv_rate: usize,
    ood: StackClaim,
    /// A zero-knowledge stack's committed stack and padding.
    hiding: Option<Hiding>,
}

/// Commit to the `2^log_n`-word stack whose lane blocks that carry data are `stack` at rate `2^-log_inv_rate`, send
/// the root, and take the OOD sample.
///
/// The level-0 commitment takes no OOD points inside the opening, so on its own it binds a list of up to `L_0`
/// stacks. Right after its root comes its OOD sample: grind, sample `z` of the stack's `m` variables, then send the
/// stack's MLE at `z`. Two list members that differ collide there with probability at most `m / q`: the sample fails
/// to bind with at most `C(L_0, 2) m / q`, and every later challenge faces one candidate.
pub fn commit(ps: &mut ProverState, stack: &[F64], log_n: usize, log_inv_rate: usize) -> Committed {
    let prover_data = whir::commit(stack, log_n, log_inv_rate);
    bind(ps, prover_data, stack, log_n, log_inv_rate, None)
}

/// Send the root, then the OOD sample over the committed stack.
fn bind(
    ps: &mut ProverState,
    prover_data: ProverData,
    stack: &[F64],
    log_n: usize,
    log_inv_rate: usize,
    hiding: Option<Hiding>,
) -> Committed {
    ps.add_root(&prover_data.root());
    ps.grind(OOD_GRINDING_BITS);
    let low_point = ps.sample_vec(log_n);
    ps.add_scalar(tracing::info_span!("OOD").in_scope(|| mle_eval_par(stack, &low_point)));
    Committed {
        prover_data,
        log_n,
        log_inv_rate,
        ood: StackClaim { offset: 0, low_point },
        hiding,
    }
}

/// Commit to `2^data_log` words of `data` in a zero-knowledge stack `2^HIDING_GROWTH_LOG` times larger (layout K1 of
/// `docs/zk-port-map.md` in the pcs repository): the data on a quarter of the lanes, every lane padded
/// (`whir::commit_hiding`), every lane outside the data's quarter uniform, so that [`open_zk`] and [`open_keys`] may
/// send level 0 in the clear. The root and the OOD sample over the whole stack follow, as for [`commit`].
pub fn commit_zk(
    ps: &mut ProverState,
    slots: &[F64],
    data_log: usize,
    log_inv_rate: usize,
    rng: &mut impl rand::CryptoRng,
) -> Committed {
    commit_hiding_with(ps, slots, data_log, log_inv_rate, &verifier::key_random_lanes(), rng)
}

fn commit_hiding_with(
    ps: &mut ProverState,
    data: &[F64],
    data_log: usize,
    log_inv_rate: usize,
    random_lanes: &[usize],
    rng: &mut impl rand::CryptoRng,
) -> Committed {
    let log_n = data_log + HIDING_GROWTH_LOG;
    assert!(data.len() <= 1 << data_log);
    let (_, _, npad) = verifier::derive_zk_config(log_n, log_inv_rate)
        .unwrap_or_else(|e| panic!("zero-knowledge whir config for log_n={log_n}, log_inv_rate={log_inv_rate}: {e}"));
    let (prover_data, hiding) = whir::commit_hiding(data, log_n, log_inv_rate, npad, random_lanes, rng);
    let mut committed = bind(ps, prover_data, &hiding.stack, log_n, log_inv_rate, None);
    committed.hiding = Some(hiding);
    committed
}

#[cfg(test)]
impl Committed {
    pub(crate) fn hiding_stack(&self) -> &[F64] {
        &self.hiding.as_ref().expect("a zero-knowledge commitment").stack
    }

    pub(crate) fn hiding_pads(&self) -> &[Vec<F64>] {
        &self.hiding.as_ref().expect("a zero-knowledge commitment").pads
    }

    /// The OOD point and the committed stack's value there.
    pub(crate) fn ood_sample(&self, stack: &[F64]) -> (Vec<F128>, F128) {
        (self.ood.low_point.clone(), mle_eval_par(stack, &self.ood.low_point))
    }
}

/// Open the key commitment at one dense claim `<weight, slots>` on its data, its value already bound by the caller.
///
/// Level 0's messages go out in the clear, so a mask weight on the random lanes rides with the claim (layout K1):
/// after one grind, `zeta` (the lane's variables) and `gamma`; the mask `U = sum_u gamma^u [lane = u] eq(zeta, low)`
/// over `verifier::key_random_lanes`; its sum `s = <U, stack>` sent; after a second grind, `lambda`. The weight is
/// `claim + lambda U + lambda^2 eq(z_0, .)`, written out over the stack, which is small.
pub fn open_keys(ps: &mut ProverState, mut committed: Committed, weight: &[F128]) {
    let Hiding { stack, pads } = committed.hiding.take().expect("a zero-knowledge commitment");
    let Committed {
        prover_data,
        log_n,
        log_inv_rate,
        ood,
        hiding: _,
    } = committed;
    let (config, q0, _) = verifier::derive_zk_config(log_n, log_inv_rate)
        .unwrap_or_else(|e| panic!("zero-knowledge whir config for log_n={log_n}, log_inv_rate={log_inv_rate}: {e}"));
    let lanes = 1usize << INITIAL_FOLDING_FACTOR;
    let mu = log_n - INITIAL_FOLDING_FACTOR;
    let len = 1usize << mu;
    let data_offset = 1usize << (log_n - HIDING_GROWTH_LOG);
    assert!(weight.len() <= data_offset, "the claim lies in the data");

    ps.grind(BATCH_GRINDING_BITS);
    let zeta = ps.sample_vec(mu);
    let gamma = ps.sample();
    let low_eq = eq_table(&zeta);
    let gamma_powers = powers(gamma, lanes);
    let random = verifier::key_random_lanes();
    let s: F128 = random
        .iter()
        .map(|&u| {
            gamma_powers[u]
                * stack[u * len..][..len]
                    .iter()
                    .zip(&low_eq)
                    .map(|(&m, &e)| e.mul_base(m))
                    .sum::<F128>()
        })
        .sum();
    ps.add_scalar(s);
    ps.grind(BATCH_GRINDING_BITS);
    let lambda = ps.sample();

    let ood_eq = eq_table(&ood.low_point);
    let mut full: Vec<F128> = ood_eq.iter().map(|&e| lambda * lambda * e).collect();
    for (w, &d) in full[data_offset..].iter_mut().zip(weight) {
        *w += d;
    }
    for &u in &random {
        for (w, &e) in full[u * len..][..len].iter_mut().zip(&low_eq) {
            *w += lambda * gamma_powers[u] * e;
        }
    }
    // The dense layout: coefficient `c` of lane `l` at `c * 64 + l`.
    let mut f = vec![F128::ZERO; lanes * len];
    let mut w = vec![F128::ZERO; lanes * len];
    for l in 0..lanes {
        for c in 0..len {
            f[c * lanes + l] = F128::from(stack[l * len + c]);
            w[c * lanes + l] = full[l * len + c];
        }
    }
    whir::open(
        ps,
        &config,
        Dense { f, w, stride: lanes },
        prover_data,
        Some((&pads, q0)),
    );
}

/// The ring switch's map challenges, drawn under their grind: a zero-knowledge execution draws them in its hidden
/// section, before the outer proof, and hands them to [`open_zk`].
pub fn ring_challenges(ps: &mut ProverState) -> [F128; ring_switch::MAP_CHALLENGES] {
    ps.grind(BATCH_GRINDING_BITS);
    std::array::from_fn(|_| ps.sample())
}

/// A zero-knowledge execution's single opening (layout K1, in the clear, after the outer proof): `verifier`'s
/// `verify_zk_opening`, whose messages and batching order it follows.
///
/// `point_claims` and `ring` (one ring-switched claim) lie on the data, offsets in the data; `ring_challenges` are the
/// map's, drawn before the outer proof. `key_weight`, given the batch's powers of `lambda`, writes the key region's
/// weight over its `2^ZK_KEY_LOG` words, which sit at `key_offset` in the data.
pub fn open_zk(
    ps: &mut ProverState,
    mut committed: Committed,
    point_claims: &[StackClaim],
    ring: &RingSwitchOpen,
    ring_challenges: &[F128; ring_switch::MAP_CHALLENGES],
    key_offset: usize,
    key_weight: impl FnOnce(&[F128]) -> Vec<F128>,
) {
    let Hiding { stack, pads } = committed.hiding.take().expect("a zero-knowledge commitment");
    let Committed {
        prover_data,
        log_n,
        log_inv_rate,
        ood,
        hiding: _,
    } = committed;
    let (config, q0, _) = verifier::derive_zk_config(log_n, log_inv_rate)
        .unwrap_or_else(|e| panic!("zero-knowledge whir config for log_n={log_n}, log_inv_rate={log_inv_rate}: {e}"));
    let lanes = 1usize << INITIAL_FOLDING_FACTOR;
    let mu = log_n - INITIAL_FOLDING_FACTOR;
    let len = 1usize << mu;
    let data_offset = 1usize << (log_n - HIDING_GROWTH_LOG);
    let key_len = 1usize << verifier::ZK_KEY_LOG;
    assert_eq!(ring.points.len(), 1, "one ring-switched claim");
    let in_data = |offset: usize, vars: usize| offset.is_multiple_of(1 << vars) && offset + (1 << vars) <= key_offset;
    assert!(
        in_data(ring.offset, ring.qkeccak_vars()),
        "the ring claim lies before the keys"
    );
    assert!(
        point_claims.iter().all(|c| in_data(c.offset, c.low_point.len())),
        "every claim lies before the keys"
    );
    assert!(key_offset + key_len <= data_offset, "the keys lie in the data");
    let n = point_claims.len();
    assert!(n + 4 <= MAX_STACKED_CLAIMS);

    ps.grind(BATCH_GRINDING_BITS);
    let zeta = ps.sample_vec(mu);
    let gamma = ps.sample();
    let low_eq = eq_table(&zeta);
    let gamma_powers = powers(gamma, lanes);
    let random = verifier::key_random_lanes();
    let s: F128 = random
        .iter()
        .map(|&u| {
            gamma_powers[u]
                * stack[u * len..][..len]
                    .iter()
                    .zip(&low_eq)
                    .map(|(&m, &e)| e.mul_base(m))
                    .sum::<F128>()
        })
        .sum();
    ps.add_scalar(s);
    ps.grind(BATCH_GRINDING_BITS);
    let lambdas = powers(ps.sample(), n + 4);
    let (lambda_ood, lambda_mask) = (lambdas[n + 1], lambdas[n + 3]);

    // The point claims, the OOD, then the mask as one claim per random lane.
    let mut claims: Vec<StackClaim> = point_claims
        .iter()
        .map(|c| StackClaim {
            offset: data_offset + c.offset,
            low_point: c.low_point.clone(),
        })
        .collect();
    let mut claim_lambdas = lambdas[1..=n].to_vec();
    claims.push(ood);
    claim_lambdas.push(lambda_ood);
    for &u in &random {
        claims.push(StackClaim {
            offset: u * len,
            low_point: zeta.clone(),
        });
        claim_lambdas.push(lambda_mask * gamma_powers[u]);
    }
    let phi = ring_switch::coordinate_weights(ring_challenges);
    let rings = [RingWeight {
        phi: phi.map(|w| lambdas[0] * w),
        point: ring.points[0].clone(),
    }];
    let weight = key_weight(&lambdas);
    assert_eq!(weight.len(), key_len, "a weight per key word");
    let dense: Vec<(usize, [F128; basis::BLOCK])> = weight
        .as_chunks::<{ basis::BLOCK }>()
        .0
        .iter()
        .enumerate()
        .filter(|(_, w)| w.iter().any(|&x| x != F128::ZERO))
        .map(|(b, w)| (data_offset + key_offset + b * basis::BLOCK, *w))
        .collect();
    let lane_vars = log_n - INITIAL_FOLDING_FACTOR;
    let (terms, a) = tracing::info_span!("Basis").in_scope(|| {
        basis::initial_basis(
            log_n,
            lane_vars,
            &claims,
            &claim_lambdas,
            data_offset + ring.offset,
            &rings,
            &dense,
        )
    });
    whir::open(
        ps,
        &config,
        LaneRounds::new(stack, terms, a),
        prover_data,
        Some((&pads, q0)),
    );
}

/// Open the committed stack at every point claim, then the OOD sample's, and every ring-switched claim, in one WHIR
/// opening.
///
/// `stack` is the committed message, as given to [`commit`]; the opening frees it once level 0's rounds no longer read
/// it.
pub fn open(
    ps: &mut ProverState,
    committed: Committed,
    stack: Vec<F64>,
    point_claims: &[StackClaim],
    ring: &RingSwitchOpen,
) {
    assert!(
        committed.hiding.is_none(),
        "a zero-knowledge stack opens with open_zk or open_keys"
    );
    open_with(ps, committed, stack, point_claims, ring);
}

fn open_with(
    ps: &mut ProverState,
    committed: Committed,
    stack: Vec<F64>,
    point_claims: &[StackClaim],
    ring: &RingSwitchOpen,
) {
    let Committed {
        prover_data,
        log_n,
        log_inv_rate,
        ood,
        hiding: _,
    } = committed;
    let config = verifier::derive_config(log_n, log_inv_rate)
        .unwrap_or_else(|e| panic!("whir config for log_n={log_n}, log_inv_rate={log_inv_rate}: {e}"));
    let point_claims = [point_claims, &[ood]].concat();
    let qkeccak = 1usize << ring.qkeccak_vars();
    assert!(ring.offset.is_multiple_of(qkeccak), "q_keccak is aligned");
    assert!(ring.offset + qkeccak <= 1 << log_n, "q_keccak lies inside the stack");
    assert!(
        ring.points.iter().all(|point| point.len() == ring.qkeccak_vars()),
        "every ring claim is on q_keccak"
    );
    for StackClaim { offset, low_point } in &point_claims {
        assert!(
            offset + (1 << low_point.len()) <= 1 << log_n,
            "every claim lies inside the stack"
        );
    }
    assert!(ring.points.len() + point_claims.len() <= MAX_STACKED_CLAIMS);
    // One grind covers the map's challenges and lambda: one verifier message.
    ps.grind(BATCH_GRINDING_BITS);
    let phi = ring_switch::coordinate_weights(&std::array::from_fn(|_| ps.sample()));
    let lambdas = powers(ps.sample(), ring.points.len() + point_claims.len());
    let (ring_lambdas, point_lambdas) = lambdas.split_at(ring.points.len());
    let rings: Vec<RingWeight> = ring
        .points
        .iter()
        .zip(ring_lambdas)
        .map(|(point, &lambda)| RingWeight {
            phi: phi.map(|w| lambda * w),
            point: point.clone(),
        })
        .collect();

    let lane_vars = log_n - INITIAL_FOLDING_FACTOR;
    let (terms, a) = tracing::info_span!("Basis")
        .in_scope(|| basis::initial_basis(log_n, lane_vars, &point_claims, point_lambdas, ring.offset, &rings, &[]));
    whir::open(ps, &config, LaneRounds::new(stack, terms, a), prover_data, None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::whir::{Dense, FoldChallenges, FoldRounds};
    use primitives::multilinear::eq_table_serial;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    /// The OOD value sent is the zero-padded stack's MLE at the sampled point, written out one eq weight at a time.
    #[test]
    fn ood_value_is_the_padded_stack_evaluation() {
        let mut rng = StdRng::seed_from_u64(0x919);
        let (log_n, lane_vars) = (16, 10);
        let stack: Vec<F64> = (0..13 << lane_vars).map(|_| rng.random()).collect();
        let mut ps = ProverState::new([1; 4], [2; 4]);
        let StackClaim { offset, low_point } = commit(&mut ps, &stack, log_n, 1).ood;
        assert_eq!((offset, low_point.len()), (0, log_n));
        let naive: F128 = stack
            .iter()
            .enumerate()
            .map(|(j, &word)| {
                let eq = low_point.iter().enumerate().fold(F128::ONE, |w, (i, &p)| {
                    w * if (j >> i) & 1 == 1 { p } else { F128::ONE + p }
                });
                eq.mul_base(word)
            })
            .sum();
        let proof = ps.into_proof();
        assert_eq!(
            proof[proof.len() - 16..],
            verifier::E::new(naive.c0, naive.c1).to_bytes(),
            "the value is sent last"
        );
    }

    /// The level-0 rounds on the factored weight send the tables of the dense rounds on the transposed stack and dense
    /// weight, and leave the same lane and weight, across claims inside one lane and spanning lanes, strides above the
    /// lane bit, shared and distinct points, one over the whole stack past its lanes, runs of equal blocks, and a
    /// q_keccak ring both spanning lanes and selected by lane bits.
    #[test]
    fn projected_lane_rounds_match_the_dense_rounds() {
        const LANE_ROUNDS: usize = 6;
        let mut rng = StdRng::seed_from_u64(0xBA515);
        for (lane_vars, lanes_count, qkeccak_vars) in [
            (6usize, 1usize, 6usize),
            (6, 3, 7),
            (8, 13, 10),
            (8, 13, 8),
            (8, 5, 6),
            (10, 37, 12),
            (12, 5, 13),
            (14, 3, 15),
            (16, 3, 17),
        ] {
            let lane_block = 1usize << lane_vars;
            let mut stack: Vec<F64> = (0..lanes_count * lane_block).map(|_| rng.random()).collect();
            // Runs of equal blocks, which share their projections.
            for b in (1..stack.len() >> LOW_VARS).filter(|b| b % 4 != 0) {
                stack.copy_within((b - 1) << LOW_VARS..b << LOW_VARS, b << LOW_VARS);
            }
            let qkeccak_len = 1usize << qkeccak_vars;
            for offset in [0, qkeccak_len] {
                if offset + qkeccak_len > stack.len() {
                    continue;
                }
                let rings: Vec<RingWeight> = (0..2)
                    .map(|_| RingWeight {
                        phi: rng.random(),
                        point: (0..qkeccak_vars).map(|_| rng.random()).collect(),
                    })
                    .collect();
                let last_lane = (lanes_count - 1) * lane_block;
                let shared: Vec<F128> = (0..lane_vars).map(|_| rng.random()).collect();
                // Two claims on one low point at separated offsets: a pattern active on some blocks only.
                let separated: Vec<F128> = (0..10).map(|_| rng.random()).collect();
                let mut shapes = vec![
                    (1024, 10, Some(separated.clone())),
                    (6144, 10, Some(separated)),
                    (offset, qkeccak_vars, None),
                    (offset, qkeccak_vars, None),
                    (last_lane, lane_vars, Some(shared.clone())),
                    (0, lane_vars, Some(shared)),
                    (last_lane, lane_vars, None),
                    (8, 3, None),
                    (8, 3, None),
                    (0, 0, None),
                    (last_lane + 4, 2, None),
                ];
                for spanned in 1..=2 {
                    if lanes_count >= 1 << spanned {
                        shapes.push((0, lane_vars + spanned, None));
                    }
                }
                shapes.retain(|&(offset, vars, _)| offset + (1 << vars) <= stack.len());
                // The whole stack, past the committed lanes.
                shapes.push((0, lane_vars + LANE_ROUNDS, None));
                let claims: Vec<_> = shapes
                    .into_iter()
                    .map(|(offset, vars, point)| StackClaim {
                        offset,
                        low_point: point.unwrap_or_else(|| (0..vars).map(|_| rng.random()).collect()),
                    })
                    .collect();
                let mut claims = claims;
                let mut lambdas: Vec<F128> = (0..claims.len()).map(|_| rng.random()).collect();
                // A mask spread over several lanes: one low point, a coefficient per lane.
                let zeta: Vec<F128> = (0..lane_vars).map(|_| rng.random()).collect();
                for l in (0..1usize << LANE_ROUNDS).step_by(5) {
                    claims.push(StackClaim {
                        offset: l * lane_block,
                        low_point: zeta.clone(),
                    });
                    lambdas.push(rng.random());
                }
                // Dense blocks: a run in the last lane, and one past the committed lanes.
                let blocks: Vec<(usize, [F128; basis::BLOCK])> =
                    [last_lane, last_lane + basis::BLOCK, 2 * lane_block - basis::BLOCK]
                        .into_iter()
                        .filter(|&o| o + basis::BLOCK <= lane_block << LANE_ROUNDS)
                        .map(|o| (o, core::array::from_fn(|_| rng.random())))
                        .collect();

                // Oracle: the dense weight written out naively, one eq entry at a time.
                let mut dense = vec![F128::ZERO; lane_block << LANE_ROUNDS];
                for (o, w) in &blocks {
                    for (d, &x) in dense[*o..][..basis::BLOCK].iter_mut().zip(w) {
                        *d += x;
                    }
                }
                for ring in &rings {
                    let eq = eq_table_serial(&ring.point);
                    for (d, &e) in dense[offset..offset + qkeccak_len].iter_mut().zip(&eq) {
                        *d += ring.apply(e);
                    }
                }
                for (claim, &lambda) in claims.iter().zip(&lambdas) {
                    let StackClaim { offset, low_point } = claim;
                    for j in 0..1usize << low_point.len() {
                        let w = low_point.iter().enumerate().fold(lambda, |w, (i, &p_i)| {
                            w * if (j >> i) & 1 == 1 { p_i } else { F128::ONE + p_i }
                        });
                        dense[offset + j] += w;
                    }
                }

                let (terms, a) = basis::initial_basis(
                    lane_vars + LANE_ROUNDS,
                    lane_vars,
                    &claims,
                    &lambdas,
                    offset,
                    &rings,
                    &blocks,
                );
                let mut lanes = LaneRounds::new(stack.clone(), terms, a);
                let context =
                    format!("lane_vars={lane_vars}, lanes={lanes_count}, qkeccak_vars={qkeccak_vars}, offset={offset}");
                // The reference: the stack and the weight coefficient by coefficient, lanes interleaved, the stack's
                // absent ones zero.
                let stride = 1usize << LANE_ROUNDS;
                let transpose = |v: &dyn Fn(usize) -> F128| -> Vec<F128> {
                    (0..lane_block * stride)
                        .map(|i| v(i % stride * lane_block + i / stride))
                        .collect()
                };
                let mut reference = Dense {
                    f: transpose(&|i| stack.get(i).map_or(F128::ZERO, |&word| F128::from(word))),
                    w: transpose(&|i| dense[i]),
                    stride,
                };
                for round in 0..LANE_ROUNDS {
                    let ch = FoldChallenges {
                        alpha: rng.random(),
                        beta: rng.random(),
                    };
                    assert_eq!(lanes.table(), reference.table(), "{context}, round {round}");
                    reference.fold(&ch);
                    lanes.fold(&ch);
                }
                let (p, w) = lanes.finish();
                assert_eq!(p, reference.f, "{context}, lane");
                assert_eq!(w, reference.w, "{context}, weight");
            }
        }
    }
}
