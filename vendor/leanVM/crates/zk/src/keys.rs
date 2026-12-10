//! The key slots: every one-time-pad key, the outer proof's dummy operands and its mask, and the toy's key commitment
//! that holds them alone. An execution proof puts the same slots in its data's key region (`execution`).
//!
//! The slots' layout is fixed by their count, so both sides know it before anything is sent. They are slots of `E`,
//! two words each (`c0` then `c1`):
//!
//! ```text
//!     6 dummy operands (two uniform pairs, then their products), the mask, then the keys in the order they pad
//! ```
//!
//! Every lane outside the data's quarter is uniform (layout K1), so its opening may send level 0 in the clear.

use pcs::{Committed, commit_zk, open_keys};
use primitives::field::{F64, F128};
use primitives::transcript::ProverState;
use rand::{CryptoRng, Rng};
use verifier::{E, HidingCommitment, Transcript, VerifierError};

use crate::spartan::mask_len;
use crate::to_f;

/// The first of the six dummy operands.
pub const DUMMY_SLOT: usize = 0;
const N_DUMMIES: usize = 6;
/// The first of the mask's coefficients.
pub const MASK_SLOT: usize = DUMMY_SLOT + N_DUMMIES;
/// The largest outer system, in variables of its row cube: the mask's room is sized for it.
pub const MAX_LOG_ROWS: usize = 24;
/// The first key.
pub const KEY_SLOT: usize = MASK_SLOT + mask_len(MAX_LOG_ROWS);

/// The key commitment's size and rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyShape {
    /// `2^data_log` words of slots, in a stack four times that.
    pub data_log: usize,
    pub log_inv_rate: usize,
}

impl KeyShape {
    /// The slots of `E` the data holds.
    pub const fn n_slots(self) -> usize {
        (1 << self.data_log) / 2
    }

    /// The most keys one proof uses: its hidden scalars, then its auxiliary values.
    pub const fn max_keys(self) -> usize {
        self.n_slots() - KEY_SLOT
    }
}

/// `y`, the second basis element of `E` over `K`: slot `s` is `c0 + c1 y`.
const Y: E = E::new(0, 1);

/// Each word's weight, from each slot's: `w` on `c0` and `w y` on `c1`.
pub fn word_weights(slot_weights: &[E]) -> Vec<E> {
    slot_weights.iter().flat_map(|&w| [w, w * Y]).collect()
}

/// `n_slots` uniform slots, the dummies' products in place: a proof's dummies, mask and keys, uncommitted.
pub fn draw_slots(n_slots: usize, rng: &mut impl CryptoRng) -> Vec<E> {
    let mut slots: Vec<E> = (0..n_slots).map(|_| E::new(rng.random(), rng.random())).collect();
    slots[DUMMY_SLOT + 2] = slots[DUMMY_SLOT] * slots[DUMMY_SLOT + 1];
    slots[DUMMY_SLOT + 5] = slots[DUMMY_SLOT + 3] * slots[DUMMY_SLOT + 4];
    slots
}

/// The slots as committed words, `c0` then `c1`.
pub fn slot_words(slots: &[E]) -> Vec<F64> {
    slots.iter().flat_map(|s| [F64(s.c0), F64(s.c1)]).collect()
}

/// A proof's keys, its outer proof's dummies and mask, committed: the prover's side of the key commitment.
pub struct Keys {
    shape: KeyShape,
    slots: Vec<E>,
    committed: Committed,
}

impl Keys {
    /// Draw a proof's keys, dummies and mask, commit them, and send the root.
    pub fn commit(ps: &mut ProverState, shape: KeyShape, rng: &mut impl CryptoRng) -> Self {
        let slots = draw_slots(shape.n_slots(), rng);
        let committed = commit_zk(ps, &slot_words(&slots), shape.data_log, shape.log_inv_rate, rng);
        Self {
            shape,
            slots,
            committed,
        }
    }

    pub const fn shape(&self) -> KeyShape {
        self.shape
    }

    /// The keys, in the order the hidden messages use them, as the prover's pad takes them.
    pub fn pad(&self) -> Vec<F128> {
        self.keys().iter().map(|&k| to_f(k)).collect()
    }

    /// The keys.
    pub fn keys(&self) -> &[E] {
        &self.slots[KEY_SLOT..]
    }

    pub fn slots(&self) -> &[E] {
        &self.slots
    }

    /// The outer proof's mask for a system of `2^log_rows` rows.
    pub fn mask(&self, log_rows: usize) -> &[E] {
        &self.slots[MASK_SLOT..MASK_SLOT + mask_len(log_rows)]
    }

    /// Prove `sum_s weights[s] slot_s = value`, the value a function of what was sent.
    pub fn open(self, ps: &mut ProverState, slot_weights: &[E]) {
        let weight: Vec<F128> = word_weights(slot_weights).into_iter().map(to_f).collect();
        open_keys(ps, self.committed, &weight);
    }
}

/// The verifier's side: the root and the commit-time OOD.
pub struct KeyCommitment {
    shape: KeyShape,
    commitment: HidingCommitment,
}

impl KeyCommitment {
    pub fn read(t: &mut Transcript, shape: KeyShape) -> Result<Self, VerifierError> {
        Ok(Self {
            shape,
            commitment: verifier::read_hiding_commitment(t, shape.data_log)?,
        })
    }

    pub const fn shape(&self) -> KeyShape {
        self.shape
    }

    /// Check `sum_s weights[s] slot_s = value`, the weights given by their dense evaluation at a point of the data's
    /// `data_log` variables.
    pub fn verify_at(self, t: &mut Transcript, weight_at: &dyn Fn(&[E]) -> E, value: E) -> Result<(), VerifierError> {
        verifier::verify_key_opening_at(t, self.commitment, self.shape.log_inv_rate, weight_at, value)
    }

    /// Check `sum_s weights[s] slot_s = value`.
    pub fn verify(self, t: &mut Transcript, slot_weights: &[E], value: E) -> Result<(), VerifierError> {
        verifier::verify_key_opening(
            t,
            self.commitment,
            self.shape.log_inv_rate,
            &word_weights(slot_weights),
            value,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A slot's two words weighed by [`word_weights`] give the slot times its weight.
    #[test]
    fn word_weights_reassemble_a_slot() {
        let (slot, w) = (E::new(0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321), E::new(77, 991));
        let ww = word_weights(&[w]);
        assert_eq!(ww[0] * E::new(slot.c0, 0) + ww[1] * E::new(slot.c1, 0), w * slot);
    }
}
