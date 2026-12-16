//! The Keccak reduction's position weights, held as what they are made of.
//!
//! A claim weighs the 1600 bit positions of a state. [`crate::keccak`] holds those weights as a table, and sweeps it
//! twice a layer: once to build it, and once a layer later to evaluate it at the next local point. The table is
//! never arbitrary. The first claim's weighs the output words ([`crate::keccak::output_word_windows`]): bit `z` of a
//! word's window weighs the word's weight times `x^(to + z - from)`. Every later one is the transpose of theta, rho and pi on
//! `lanes[l] * eq(point, z)`: each of its lanes is a few rotations of the one vector `eq(point, .)`, scaled. This
//! module keeps the word weights, or the 25 lane weights and the point, and answers from them the three questions the reduction asks of
//! the table: its sum over a round constant's bits of lane 0, its value at the next local point, and its row
//! against the slots' weights. Each answer is the table's own, at a fraction of the products; the tests hold them
//! to the table [`crate::keccak::linear_transpose`] builds.
//!
//! For a verifier that pays for every product, as one in EVM bytecode does. With the feature `factored` the
//! reduction takes this route; without it the crate is unchanged.

use crate::field::{E, K};
use crate::hash::{KECCAK_PI, KECCAK_RHO, STATE_LANES};
use crate::keccak::{OUTPUT_WORDS, output_word_windows};
use crate::multilinear::{dot, eq_kernel, index_mle};

/// The variables of `z`, a bit's place in its lane.
const Z_BITS: usize = 6;

pub(crate) enum Weights {
    /// The first claim's: the weight of each output word. Words below [`STATE_LANES`] are the lanes whole.
    Words { words: Vec<E> },
    /// A later claim's: the transpose of theta, rho and pi on `lanes[l] * eq(point, z)`. `eq_z` is that kernel.
    Rounds { lanes: [E; STATE_LANES], point: [E; Z_BITS], eq_z: Vec<E> },
}

/// `c[k] = sum_z eq(fresh, z) * eq(held, (z + k) mod 64)`, for every rotation `k`.
///
/// Adding `k` to `z` is a carry chain over the six bits, low bit first. With `k`'s low bits fixed, `a` sums the
/// terms whose chain carries nothing into the next bit and `b` those that carry one. At a bit, `e` weighs a `z` bit
/// equal to the sum's bit, `p` a `z` bit of 0 under a sum bit of 1, and `q` a `z` bit of 1 under a sum bit of 0.
/// The carry out of the last bit is dropped, which is the rotation.
pub(crate) fn correlations(fresh: &[E], held: &[E]) -> [E; 64] {
    assert!(fresh.len() == Z_BITS && held.len() == Z_BITS);
    let mut a = [E::ZERO; 64];
    let mut b = [E::ZERO; 64];
    a[0] = E::ONE;
    for bit in 0..Z_BITS {
        let both = fresh[bit] * held[bit];
        let e = E::ONE + fresh[bit] + held[bit];
        let half = 1 << bit;
        if bit + 1 < Z_BITS {
            let (p, q) = (held[bit] + both, fresh[bit] + both);
            for k in 0..half {
                let (ak, bk) = (a[k], b[k]);
                // `k`'s bit 0: no carry stays none, a carry stays one only under a `z` bit of 1.
                a[k] = ak * e + bk * p;
                b[k] = bk * q;
                // `k`'s bit 1: no carry becomes one under a `z` bit of 1, a carry stays one.
                a[half + k] = ak * p;
                b[half + k] = ak * q + bk * e;
            }
        } else {
            // The last bit: both carries out count, so `p` and `q` meet as their sum.
            let unequal = fresh[bit] + held[bit];
            for k in 0..half {
                let (ak, bk) = (a[k], b[k]);
                a[k] = ak * e + bk * unequal;
                a[half + k] = ak * unequal + bk * e;
            }
        }
    }
    a
}

impl Weights {
    pub(crate) fn words(words: &[E]) -> Self {
        Self::Words {
            words: words[..words.len().min(OUTPUT_WORDS)].to_vec(),
        }
    }

    /// The word weights' windows past the whole lanes: each a weight and its window.
    fn partial_windows(words: &[E]) -> impl Iterator<Item = (E, crate::keccak::Window)> + '_ {
        words
            .iter()
            .enumerate()
            .skip(STATE_LANES)
            .flat_map(|(w, &weight)| output_word_windows(w).iter().map(move |&win| (weight, win)))
    }

    /// `eq_z` must be the kernel of `point`.
    pub(crate) fn rounds(lanes: [E; STATE_LANES], point: &[E], eq_z: Vec<E>) -> Self {
        assert!(point.len() == Z_BITS && eq_z.len() == 64);
        Self::Rounds { lanes, point: std::array::from_fn(|k| point[k]), eq_z }
    }

    /// The sum of lane 0's weights over the bits of `constant`: what iota's flips of a round constant weigh.
    pub(crate) fn constant_sum(&self, constant: u64) -> E {
        match self {
            // `sum_z x^z` over the constant's bits is the constant, read as an element of K; a window on lane 0 reads
            // its run of the constant, placed at `to`.
            Self::Words { words } => {
                let mut sum = words[0] * K(constant);
                for (weight, win) in Self::partial_windows(words).filter(|(_, win)| win.slot == 0) {
                    let run = constant >> win.from;
                    let run = if win.len < 64 { run & ((1 << win.len) - 1) } else { run };
                    sum += weight * K(run << win.to);
                }
                sum
            }
            // Lane 0 of the transpose is its own rotation, the column one along, and the column four along a bit on.
            Self::Rounds { lanes, eq_z, .. } => {
                let mut sum = E::ZERO;
                for lane in 0..STATE_LANES {
                    let on = match lane % 5 {
                        _ if lane == 0 => 0,
                        1 => 0,
                        4 => 1,
                        _ => continue,
                    };
                    let rotation = KECCAK_RHO[lane] as usize + on;
                    let bits = (0..64)
                        .filter(|z| constant >> z & 1 == 1)
                        .map(|z| eq_z[(z + rotation) % 64])
                        .sum::<E>();
                    sum += lanes[KECCAK_PI[lane]] * bits;
                }
                sum
            }
        }
    }

    /// `sum_{lane, z} eq_lane[lane] * eq(local_z, z) * weight[lane][z]`: the weights at the next local point.
    pub(crate) fn at(&self, local_z: &[E], eq_lane: &[E]) -> E {
        match self {
            // `sum_z eq(local_z, z) x^z` is the multilinear extension of the powers of x; a window sums its run.
            Self::Words { words } => {
                let mut sum = dot(&eq_lane[..STATE_LANES], &words[..STATE_LANES]) * index_mle(local_z);
                let eq_z = eq_kernel(local_z);
                for (weight, win) in Self::partial_windows(words) {
                    let run: E = (0..win.len).map(|z| eq_z[win.from + z] * K(1 << (win.to + z))).sum();
                    sum += weight * eq_lane[win.slot] * run;
                }
                sum
            }
            Self::Rounds { lanes, point, .. } => {
                let c = correlations(local_z, point);
                let mut own = [E::ZERO; STATE_LANES];
                let mut column = [E::ZERO; 5];
                let mut column_on = [E::ZERO; 5];
                for lane in 0..STATE_LANES {
                    let (weight, rotation) = (lanes[KECCAK_PI[lane]], KECCAK_RHO[lane] as usize);
                    own[lane] = weight * c[rotation];
                    column[lane % 5] += own[lane];
                    column_on[lane % 5] += weight * c[(rotation + 1) % 64];
                }
                (0..STATE_LANES)
                    .map(|lane| eq_lane[lane] * (own[lane] + column[(lane % 5 + 1) % 5] + column_on[(lane % 5 + 4) % 5]))
                    .sum()
            }
        }
    }

    /// `row[z] = sum_lane scale[lane] * weight[lane][z]`.
    pub(crate) fn row(&self, scale: &[E; STATE_LANES]) -> [E; 64] {
        match self {
            Self::Words { words } => {
                let sum = dot(scale, &words[..STATE_LANES]);
                let mut row: [E; 64] = std::array::from_fn(|z| sum * K(1 << z));
                for (weight, win) in Self::partial_windows(words) {
                    let scaled = weight * scale[win.slot];
                    for z in 0..win.len {
                        row[win.from + z] += scaled * K(1 << (win.to + z));
                    }
                }
                row
            }
            // A lane's rotation is read by its own lane and, through its column's sum, by the lanes of the column
            // before; the same rotation a bit on, by the lanes of the column after. Rotations that meet share a sweep.
            Self::Rounds { lanes, eq_z, .. } => {
                let column: [E; 5] = std::array::from_fn(|x| (0..5).map(|y| scale[x + 5 * y]).sum());
                let mut by_rotation = [E::ZERO; 64];
                for lane in 0..STATE_LANES {
                    let (weight, rotation) = (lanes[KECCAK_PI[lane]], KECCAK_RHO[lane] as usize);
                    by_rotation[rotation] += weight * (scale[lane] + column[(lane % 5 + 4) % 5]);
                    by_rotation[(rotation + 1) % 64] += weight * column[(lane % 5 + 1) % 5];
                }
                let mut row = [E::ZERO; 64];
                for (rotation, &weight) in by_rotation.iter().enumerate() {
                    if weight == E::ZERO {
                        continue;
                    }
                    for (z, out) in row.iter_mut().enumerate() {
                        *out += weight * eq_z[(z + rotation) % 64];
                    }
                }
                row
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::KECCAK_RC;
    use crate::keccak::{BITS, linear_transpose, output_weights};
    use crate::multilinear::eq_kernel;

    struct Random(u64);

    impl Random {
        fn word(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let mut x = self.0;
            x ^= x >> 33;
            x = x.wrapping_mul(0xff51afd7ed558ccd);
            x ^ x >> 29
        }

        fn element(&mut self) -> E {
            E::new(self.word(), self.word(), self.word())
        }

        fn elements(&mut self, n: usize) -> Vec<E> {
            (0..n).map(|_| self.element()).collect()
        }
    }

    /// The questions, asked of a table.
    fn constant_sum(table: &[E], constant: u64) -> E {
        (0..64).filter(|z| constant >> z & 1 == 1).map(|z| table[z]).sum()
    }

    fn at(table: &[E], eq_z: &[E], eq_lane: &[E]) -> E {
        table.chunks(64).zip(eq_lane).map(|(lane, &e)| e * dot(eq_z, lane)).sum()
    }

    fn row(table: &[E], scale: &[E; STATE_LANES]) -> [E; 64] {
        let mut row = [E::ZERO; 64];
        for (lane, weights) in table.chunks(64).enumerate() {
            for (out, &w) in row.iter_mut().zip(weights) {
                *out += scale[lane] * w;
            }
        }
        row
    }

    fn check(weights: &Weights, table: &[E], random: &mut Random) {
        assert_eq!(table.len(), BITS);
        for constant in KECCAK_RC.into_iter().chain([0, u64::MAX, 1 << 63]) {
            assert_eq!(weights.constant_sum(constant), constant_sum(table, constant), "constant {constant:#x}");
        }
        for _ in 0..8 {
            let local = random.elements(11);
            let (eq_z, eq_lane) = (eq_kernel(&local[..6]), eq_kernel(&local[6..]));
            assert_eq!(weights.at(&local[..6], &eq_lane), at(table, &eq_z, &eq_lane));
            let scale: [E; STATE_LANES] = std::array::from_fn(|_| random.element());
            let want = row(table, &scale);
            assert_eq!(weights.row(&scale), want);
        }
        // At the corners of the cube the local point picks one position out.
        for position in [0, 1, 63, 64, 65, 64 * 24 + 63, 777] {
            let local: Vec<E> = (0..11).map(|k| E::new(position as u64 >> k & 1, 0, 0)).collect();
            let eq_lane = eq_kernel(&local[6..]);
            assert_eq!(weights.at(&local[..6], &eq_lane), table[position], "position {position}");
        }
    }

    #[test]
    fn the_rotation_sums_are_the_plain_ones() {
        let mut random = Random(1);
        for _ in 0..16 {
            let (fresh, held) = (random.elements(6), random.elements(6));
            let (left, right) = (eq_kernel(&fresh), eq_kernel(&held));
            let c = correlations(&fresh, &held);
            for k in 0..64 {
                let plain: E = (0..64).map(|z| left[z] * right[(z + k) % 64]).sum();
                assert_eq!(c[k], plain, "rotation {k}");
            }
        }
    }

    #[test]
    fn the_first_claims_answers_are_its_tables() {
        let mut random = Random(2);
        for _ in 0..8 {
            let words = random.elements(OUTPUT_WORDS);
            check(&Weights::words(&words), &output_weights(&words), &mut random);
        }
    }

    #[test]
    fn a_later_claims_answers_are_its_tables() {
        let mut random = Random(3);
        for _ in 0..8 {
            let lanes: [E; STATE_LANES] = std::array::from_fn(|_| random.element());
            let point = random.elements(6);
            let eq_z = eq_kernel(&point);
            let table = linear_transpose(&(0..BITS).map(|j| lanes[j / 64] * eq_z[j % 64]).collect::<Vec<E>>());
            check(&Weights::rounds(lanes, &point, eq_z), &table, &mut random);
        }
    }

    /// A lane weight of zero, a point on the cube: the shapes a sweep could skip wrongly.
    #[test]
    fn sparse_weights_answer_as_their_tables() {
        let mut random = Random(4);
        for case in 0..25 {
            let lanes: [E; STATE_LANES] = std::array::from_fn(|lane| if lane == case { random.element() } else { E::ZERO });
            let point: Vec<E> = (0..6).map(|k| E::new(case as u64 >> k & 1, 0, 0)).collect();
            let eq_z = eq_kernel(&point);
            let table = linear_transpose(&(0..BITS).map(|j| lanes[j / 64] * eq_z[j % 64]).collect::<Vec<E>>());
            check(&Weights::rounds(lanes, &point, eq_z), &table, &mut random);
        }
    }
}
