//! A zero-knowledge proof's two commitments on upstream's leanPCS (`docs/zk-deviations.md`, "Zero knowledge on
//! leanPCS").
//!
//! leanPCS opens a commitment once, at one point, and reveals the value there and the commitment's two out-of-domain
//! values. A zero-knowledge execution proof commits twice:
//!
//! - the data `A`: the execution stack, its last [`PAD_WORDS`] words uniform and weighed by no claim of the walk;
//! - the slots `B`: the outer proof's dummies, mask and keys, each slot an element of `E` in [`SLOT_WORDS`] words
//!   `c_0, c_1, c_2, 0`, every slot no row uses uniform.
//!
//! Each reveals three elements of `E`, nine `K`-linear maps of its words. They are uniform whatever the data when
//! their restriction to the commitment's uniform words has rank nine ([`revealed_rank`]).

use primitives::field::F64;
use rand::{CryptoRng, Rng};
use verifier::{E, K, eq_eval};

pub mod guest;

pub use lean_pcs_prover::{Committed, commit_at_rate, open};
pub use lean_pcs_verifier::{Commitment, PcsClaim, ood_points, verify_at_rate};

/// The uniform words at the end of the data commitment.
pub const PAD_WORDS: usize = 16;

/// The words of a slot: `c_0, c_1, c_2`, then a zero word.
pub const SLOT_WORDS: usize = 4;

/// `y`, the generator of `E` over `K`.
const Y: E = E::new(0, 1, 0);

/// The data's words with its last [`PAD_WORDS`] words drawn uniform.
pub fn pad_data(mut words: Vec<F64>, rng: &mut impl CryptoRng) -> Vec<F64> {
    let len = words.len();
    assert!(len.is_power_of_two() && len >= PAD_WORDS);
    for word in &mut words[len - PAD_WORDS..] {
        *word = F64(rng.random());
    }
    words
}

/// The word indices of the data's pad, in a data of `2^n` words.
pub fn data_pad(n: usize) -> Vec<usize> {
    ((1 << n) - PAD_WORDS..1 << n).collect()
}

/// The slots as committed words: `c_0, c_1, c_2, 0` each.
pub fn slot_words(slots: &[E]) -> Vec<F64> {
    slots.iter().flat_map(|s| [F64(s.c0), F64(s.c1), F64(s.c2), F64(0)]).collect()
}

/// The point of the slot commitment whose value is `limb_scale()` times the slots' multilinear at `p`: the two limb
/// coordinates `y / (1 + y)` and `y^2 / (1 + y^2)`, then `p`. There `eq(t, l)` is `limb_scale() y^l` for each limb `l`.
pub fn limb_point(p: &[E]) -> Vec<E> {
    let y2 = Y * Y;
    let t0 = Y * (E::ONE + Y).inv();
    let t1 = y2 * (E::ONE + y2).inv();
    [t0, t1].into_iter().chain(p.iter().copied()).collect()
}

/// `1 / ((1 + y)(1 + y^2))`, the factor between the slot commitment at [`limb_point`] and the slots' multilinear.
pub fn limb_scale() -> E {
    ((E::ONE + Y) * (E::ONE + Y * Y)).inv()
}

/// The words of the last `count` slots but their zero words: uniform in an honest slot commitment whose last `count`
/// slots no row uses.
pub fn slot_pad(n: usize, count: usize) -> Vec<usize> {
    let slots = (1 << n) / SLOT_WORDS;
    (slots - count..slots).flat_map(|s| (0..3).map(move |l| s * SLOT_WORDS + l)).collect()
}

/// `eq(point, i)`, `point[0]` the lowest bit of `i`.
fn eq_at(point: &[E], i: usize) -> E {
    let bits: Vec<E> = (0..point.len()).map(|b| E::new((i >> b) as u64 & 1, 0, 0)).collect();
    eq_eval(point, &bits)
}

/// The rank over `K` of the map from the words at `pad` to the values of the multilinear at `points`, three
/// coordinates each.
pub fn revealed_rank(points: &[Vec<E>], pad: &[usize]) -> usize {
    let mut rows: Vec<Vec<K>> = Vec::new();
    for point in points {
        let weights: Vec<E> = pad.iter().map(|&i| eq_at(point, i)).collect();
        rows.push(weights.iter().map(|w| K(w.c0)).collect());
        rows.push(weights.iter().map(|w| K(w.c1)).collect());
        rows.push(weights.iter().map(|w| K(w.c2)).collect());
    }
    rank(rows)
}

/// The rank over `K` of `rows`, by Gaussian elimination.
fn rank(mut rows: Vec<Vec<K>>) -> usize {
    let columns = rows.first().map_or(0, Vec::len);
    let mut rank = 0;
    for c in 0..columns {
        let Some(pivot) = (rank..rows.len()).find(|&r| rows[r][c] != K::ZERO) else {
            continue;
        };
        rows.swap(rank, pivot);
        let inv = rows[rank][c].inv();
        let pivot_row: Vec<K> = rows[rank].iter().map(|&x| x * inv).collect();
        for (r, row) in rows.iter_mut().enumerate() {
            if r != rank && row[c] != K::ZERO {
                let factor = row[c];
                for (x, &p) in row.iter_mut().zip(&pivot_row) {
                    *x = *x + factor * p;
                }
            }
        }
        rows[rank] = pivot_row;
        rank += 1;
    }
    rank
}

#[cfg(test)]
mod tests;
