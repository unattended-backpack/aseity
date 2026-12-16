//! The one commitment of a zero-knowledge proof on upstream's leanPCS, and its one opening (`docs/zk-deviations.md`,
//! "Zero knowledge on leanPCS").
//!
//! # The commitment
//!
//! `C` holds four regions of `2^x_log` words, the region its top two variables:
//!
//! ```text
//!     region 0   x: the execution's stack from 0, the key slots from 2^(x_log - 1) (four words each: c0, c1, c2, 0),
//!                the last PAD_WORDS words uniform, zero elsewhere
//!     region 1   H_0, uniform words
//!     region 2   H_1, uniform words
//!     region 3   H_2, uniform words
//! ```
//!
//! Its root and two out-of-domain values travel in the clear before the hidden section.
//!
//! # The opening, after the outer Spartan and its lambda
//!
//! Every claim is one linear claim `<W, x> = T`: the Spartan's on the slots, and the data's claims (the ring-switched
//! claim, then each column's point claim), batched by the powers of `beta`, their hidden values moved onto the keys
//! (`Record::weigh_with`), so that `T` is public.
//!
//! ```text
//!     clear    beta; S_j = <W, H_j> for j = 0, 1, 2; alpha
//!     clear    a sumcheck of x_log degree-2 rounds on <W, f> = T + alpha S_0 + alpha^2 S_1 + alpha^3 S_2,
//!              f = x + alpha H_0 + alpha^2 H_1 + alpha^3 H_2
//!     clear    u, C at (rho, b_0, b_1), b_0 = alpha / (1 + alpha), b_1 = alpha^2 / (1 + alpha^2)
//!     apart    leanPCS's opening of that point claim
//! ```
//!
//! At that point `C = f~(rho) / ((1 + alpha)(1 + alpha^2))`, the region weights being `1, alpha, alpha^2, alpha^3`.
//! `x` and `H` are committed and every `S_j` sent before `alpha`, so the sumcheck proves `<W, x> = T` except with
//! probability `3 / |E|`.
//!
//! # Zero knowledge
//!
//! Each word of `H_0 + alpha H_1 + alpha^2 H_2` is uniform in `E` when `alpha` is not in `K` (`1, alpha, alpha^2` a
//! basis), so `f` is uniform whatever `x`: every round message and `u` are functions of `f` and `W`. Given `x` and
//! `f`, `H` is fixed, so `S_j = <W, B_j(f)> + B_j(1) T` follows from public values, `B` the inverse of
//! `(h_0, h_1, h_2) -> alpha h_0 + alpha^2 h_1 + alpha^3 h_2`. The two out-of-domain values then reveal a map of `x`
//! that has rank six on the pad ([`tests`]).

use pcs::ring_switch::RingWeight;
use pcs::{Dense, FoldRounds};
use primitives::field::{F64, F192};
use primitives::transcript::ProverState;
use rand::rngs::StdRng;
use rand::{CryptoRng, Rng, SeedableRng};
use verifier::layout::{Layout, QKECCAK};
use verifier::ring_switch::ring_weight;
use verifier::{Digest, E, Transcript, VerifierError, eq_eval, powers, sumcheck};
use zk_pcs::{Commitment, Committed, PcsClaim, commit_at_rate, open, slot_words, verify_at_rate};

use crate::outer::{SlotClaim, prove_claims, read_claims};
use crate::record::{Record, Value};
use crate::{eq_table, to_e, to_f};

/// The words of a slot.
pub const SLOT_WORDS: usize = 4;

/// The uniform words at the end of `x`, which no claim weighs: they cover the out-of-domain values.
pub const PAD_WORDS: usize = 16;

/// The variables of `x` for a stack of `2^stack_log` words (`stack_log = 0` for none): the stack in the lower half,
/// the slots and the pad in the upper, which holds at least `2^16` words.
pub const fn x_log(stack_log: usize) -> usize {
    (if stack_log > 16 { stack_log } else { 16 }) + 1
}

/// The commitment's variables: `x`'s, then the region's two.
pub const fn committed_log(stack_log: usize) -> usize {
    x_log(stack_log) + 2
}

/// The most variables leanPCS commits.
pub const MAX_COMMITTED_LOG: usize = 32;

/// Words a task of the pool reduces at once.
const CHUNK: usize = 1 << 12;

/// The point of the region coordinate with weights `1, alpha, alpha^2, alpha^3`, and the factor between `C` there and
/// `f~`: `(b_0, b_1)` and `(1 + alpha)(1 + alpha^2)`.
fn region_point(alpha: E) -> ([E; 2], E) {
    let (t0, t1) = (alpha, alpha * alpha);
    let factor = (E::ONE + t0) * (E::ONE + t1);
    ([t0 * (E::ONE + t0).inv(), t1 * (E::ONE + t1).inv()], factor)
}

/// The data's claims as the hidden walk left them: each column's `(column, point, value)`, and the ring-switched claim
/// `(point, coefficients, target)`.
pub struct DataClaims<'a> {
    pub layout: &'a Layout<'a>,
    pub columns: &'a [(usize, Vec<E>, Value)],
    pub ring: (&'a [E], &'a [E], Value),
}

impl DataClaims<'_> {
    /// The hidden values with their batching coefficients: the ring's at `beta`, column `i`'s at `beta^(i + 2)`.
    fn linear(&self, beta: E) -> Vec<(Value, E)> {
        let scales = powers(beta, self.columns.len() + 2);
        std::iter::once((self.ring.2, scales[1]))
            .chain(self.columns.iter().zip(&scales[2..]).map(|(c, &s)| (c.2, s)))
            .collect()
    }

    /// The data's weight at `rho`, a point of `x`'s variables: the stack sits at the lower end.
    fn weight_at(&self, beta: E, rho: &[E]) -> E {
        let layout = self.layout;
        let s = layout.stack_log;
        let scales = powers(beta, self.columns.len() + 2);
        let qkeccak = layout.placements[QKECCAK].expect("q_keccak is committed");
        let (ring_point, coefficients, _) = self.ring;
        let mut w = scales[1] * qkeccak.eq_above(&rho[..s]) * ring_weight(ring_point, &rho[..qkeccak.variables], coefficients);
        for ((column, point, _), &scale) in self.columns.iter().zip(&scales[2..]) {
            let placement = layout.placements[*column].expect("a committed column's claim");
            w += scale * eq_eval(&placement.stack_point(point, s), &rho[..s]);
        }
        w * rho[s..].iter().map(|&c| E::ONE + c).product::<E>()
    }

    /// The data's dense weight on the stack's `2^stack_log` words, the ring's from the prover's map.
    fn dense(&self, beta: E, ring: &RingWeight) -> Vec<E> {
        let layout = self.layout;
        let scales = powers(beta, self.columns.len() + 2);
        let mut w = vec![E::ZERO; 1 << layout.stack_log];
        let qkeccak = layout.placements[QKECCAK].expect("q_keccak is committed");
        let ring_eq = eq_table(&ring.point.iter().map(|&p| to_e(p)).collect::<Vec<E>>());
        for (k, &e) in ring_eq.iter().enumerate() {
            w[qkeccak.index as usize + k] += scales[1] * to_e(ring.apply(to_f(e)));
        }
        for ((column, point, _), &scale) in self.columns.iter().zip(&scales[2..]) {
            let placement = layout.placements[*column].expect("a committed column's claim");
            for (k, &e) in eq_table(point).iter().enumerate() {
                w[placement.index as usize + k] += scale * e;
            }
        }
        w
    }
}

/// `sum_(l<3) eq(rho_low, l) y^l`, a slot's limbs read at the two low coordinates.
fn limbs_at(rho: &[E]) -> E {
    let y = E::new(0, 1, 0);
    let bits = |l: usize| [E::new(l as u64 & 1, 0, 0), E::new((l >> 1) as u64 & 1, 0, 0)];
    (0..3).map(|l| eq_eval(&rho[..2], &bits(l)) * y.pow(l as u64)).sum()
}

/// Every slot's image at `rho`, a point of `x`'s `x_log` variables: the slot's words read there.
fn slot_images(rho: &[E], n_slots: usize) -> Vec<E> {
    let x_log = rho.len();
    let slot_bits = n_slots.trailing_zeros() as usize;
    let above: E = rho[2 + slot_bits..x_log - 1].iter().map(|&c| E::ONE + c).product::<E>() * rho[x_log - 1];
    let scale = limbs_at(rho) * above;
    let mut images = eq_table(&rho[2..2 + slot_bits]);
    for image in &mut images {
        *image *= scale;
    }
    images
}

/// The prover's commitment.
pub struct Opener {
    x: Vec<F64>,
    masks: [Vec<F64>; 3],
    slots: Vec<E>,
    stack_log: usize,
    committed: Committed,
    rng: StdRng,
}

impl Opener {
    /// Commit `stack` (`2^stack_log` words or fewer, zero past them; empty for none) and `slots` (a power of two whose
    /// words fit the upper half before the pad) with fresh masks and pad, and send the commitment in the clear.
    ///
    /// # Panics
    ///
    /// If the sizes are not admitted, or `ps` is hiding.
    pub fn commit(
        ps: &mut ProverState,
        stack: &[F64],
        stack_log: usize,
        slots: Vec<E>,
        log_inv_rate: usize,
        rng: &mut impl CryptoRng,
    ) -> Self {
        assert!(!ps.is_hidden(), "the commitment travels in the clear");
        let x_log = x_log(stack_log);
        assert!(stack.len() <= 1 << stack_log, "the stack fits its size");
        assert!(slots.len().is_power_of_two() && SLOT_WORDS * slots.len() + PAD_WORDS <= 1 << (x_log - 1));
        let mut x = vec![F64::ZERO; 1 << x_log];
        x[..stack.len()].copy_from_slice(stack);
        let slot_offset = 1 << (x_log - 1);
        x[slot_offset..slot_offset + SLOT_WORDS * slots.len()].copy_from_slice(&slot_words(&slots));
        for word in &mut x[(1 << x_log) - PAD_WORDS..] {
            *word = F64(rng.random());
        }
        let masks: [Vec<F64>; 3] = std::array::from_fn(|_| (0..1 << x_log).map(|_| F64(rng.random())).collect());
        let words = [&x[..], &masks[0], &masks[1], &masks[2]].concat();
        let committed = commit_at_rate(words, log_inv_rate, rng);
        let commitment = committed.commitment();
        ps.add_root(&commitment.root.0);
        ps.add_scalars(&commitment.ood.map(to_f));
        Self {
            x,
            masks,
            slots,
            stack_log,
            committed,
            rng: StdRng::from_rng(rng),
        }
    }

    /// The key slots committed.
    pub fn slots(&self) -> &[E] {
        &self.slots
    }

    /// The outer proof of `record`, then the opening. `data` is the data's claims and the ring switch's map, if the
    /// proof has data. Returns leanPCS's opening, which travels apart from the transcript.
    pub fn prove(mut self, ps: &mut ProverState, record: &Record, data: Option<(DataClaims, &RingWeight)>) -> Vec<u8> {
        let (claims, sent, lambda) = prove_claims(ps, &self.slots, record);
        let beta = to_e(ps.sample());
        let linear = data.as_ref().map_or_else(Vec::new, |(d, _)| d.linear(beta));
        let n_slots = self.slots.len();
        let slot_claim = SlotClaim {
            record,
            claims,
            sent,
            lambda,
            linear,
        };
        let (slot_weights, _) = slot_claim.weights(n_slots);
        let x_log = x_log(self.stack_log);
        let mut w = vec![E::ZERO; 1 << x_log];
        if let Some((d, ring)) = &data {
            for (target, weight) in w.iter_mut().zip(d.dense(beta, ring)) {
                *target += weight;
            }
        }
        let y = E::new(0, 1, 0);
        let slot_offset = 1 << (x_log - 1);
        for (s, &weight) in slot_weights.iter().enumerate() {
            for (l, limb) in [E::ONE, y, y * y].into_iter().enumerate() {
                w[slot_offset + SLOT_WORDS * s + l] = weight * limb;
            }
        }
        let w: Vec<F192> = parallel::map_collect(w.len(), |i| to_f(w[i]));
        let sums: [E; 3] = std::array::from_fn(|j| {
            let mask = &self.masks[j];
            to_e(parallel::map_reduce(
                w.len().div_ceil(CHUNK),
                || F192::ZERO,
                |t| {
                    (t * CHUNK..((t + 1) * CHUNK).min(w.len()))
                        .map(|i| w[i] * F192::from(mask[i]))
                        .sum()
                },
                |a, b| a + b,
            ))
        });
        ps.add_scalars(&sums.map(to_f));
        let alpha = ps.sample();
        let (a1, a2, a3) = (alpha, alpha * alpha, alpha * alpha * alpha);
        let (x, masks) = (&self.x, &self.masks);
        let f: Vec<F192> = parallel::map_collect(1 << x_log, |i| {
            F192::from(x[i]) + a1 * F192::from(masks[0][i]) + a2 * F192::from(masks[1][i]) + a3 * F192::from(masks[2][i])
        });
        let alpha = to_e(alpha);
        let mut dense = Dense { f, w };
        let mut rho = Vec::with_capacity(x_log);
        for _ in 0..x_log {
            let [zero, square] = dense.message();
            ps.add_round_poly(&[zero, F192::ZERO, square], false);
            let r = ps.sample();
            dense.fold(r);
            rho.push(to_e(r));
        }
        let f = [to_e(dense.f[0])];
        let (region, factor) = region_point(alpha);
        let u = f[0] * factor.inv();
        ps.add_scalar(to_f(u));
        let point = [&rho[..], &region[..]].concat();
        let (pcs_claim, proof) = open(self.committed, &point, &mut self.rng);
        debug_assert_eq!(pcs_claim.value, u, "the opened value is the folded one's");
        proof
    }
}

/// The verifier's commitment, as read.
pub struct Opening {
    commitment: Commitment,
    stack_log: usize,
    n_slots: usize,
    log_inv_rate: usize,
}

impl Opening {
    /// Read the commitment of a stack of `2^stack_log` words (0 for none) and `n_slots` slots.
    pub fn read(
        t: &mut Transcript,
        stack_log: usize,
        n_slots: usize,
        log_inv_rate: usize,
    ) -> Result<Self, VerifierError> {
        let x_log = x_log(stack_log);
        if committed_log(stack_log) > MAX_COMMITTED_LOG
            || !n_slots.is_power_of_two()
            || SLOT_WORDS * n_slots + PAD_WORDS > 1 << (x_log - 1)
        {
            return Err(VerifierError::CommittedSize);
        }
        let root: Digest = t.next_digest()?;
        let ood = t.next_scalars(2)?;
        Ok(Self {
            commitment: Commitment {
                root,
                ood: [ood[0], ood[1]],
            },
            stack_log,
            n_slots,
            log_inv_rate,
        })
    }

    /// The slots committed.
    pub fn n_slots(&self) -> usize {
        self.n_slots
    }

    /// Verify the outer proof of `record` and the opening, read on from where the recorder stopped. `opening` is
    /// leanPCS's opening, sent apart.
    pub fn verify(
        self,
        t: &mut Transcript,
        record: &Record,
        data: Option<DataClaims>,
        opening: &[u8],
    ) -> Result<(), VerifierError> {
        let (claim, log_inv_rate) = self.claim(t, record, data)?;
        verify_at_rate(&claim, log_inv_rate, opening).map(drop)
    }

    /// [`Opening::verify`] but for leanPCS's opening: every check of the transcript, then the point claim on `C` it
    /// leaves and the rate it is opened at. What an in-guest verifier's hints are read from.
    pub fn claim(
        self,
        t: &mut Transcript,
        record: &Record,
        data: Option<DataClaims>,
    ) -> Result<(PcsClaim, usize), VerifierError> {
        if !crate::outer::fits_slots(record, self.n_slots) {
            return Err(VerifierError::CommittedSize);
        }
        let (claims, sent, lambda) = read_claims(t, record)?;
        let beta = t.sample();
        let linear = data.as_ref().map_or_else(Vec::new, |d| d.linear(beta));
        let slot_claim = SlotClaim {
            record,
            claims,
            sent,
            lambda,
            linear,
        };
        let sums = t.next_scalars(3)?;
        let alpha = t.sample();
        let (value, _) = slot_claim.image(|_| E::ZERO);
        let target = value + alpha * (sums[0] + alpha * (sums[1] + alpha * sums[2]));
        let x_log = x_log(self.stack_log);
        let (rho, last) = sumcheck(t, target, 3, &vec![None; x_log])?;
        let images = slot_images(&rho, self.n_slots);
        let (_, slots_at) = slot_claim.image(|s| images[s]);
        let data_at = data.as_ref().map_or(E::ZERO, |d| d.weight_at(beta, &rho));
        let u = t.next_scalar()?;
        let (region, factor) = region_point(alpha);
        if t.checked() && (slots_at + data_at) * u * factor != last {
            return Err(VerifierError::StackedClaims);
        }
        let claim = PcsClaim {
            commitment: self.commitment,
            point: [&rho[..], &region[..]].concat(),
            value: u,
        };
        Ok((claim, self.log_inv_rate))
    }
}

#[cfg(test)]
mod tests;
