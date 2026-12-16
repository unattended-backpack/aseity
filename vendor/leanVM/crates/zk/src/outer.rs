//! The outer proof: the keys satisfy what the recorder recorded.
//!
//! After the recorded transcript, a zero-knowledge proof holds, in order:
//!
//! ```text
//!     hidden   each auxiliary value, under the keys after the hidden scalars'
//!     clear    the outer Spartan over the system's rows
//!     clear    lambda, which batches the Spartan's two claims into one linear claim on the slots
//!     clear    the key opening of that claim: the seam, [`KeyOpening`]
//! ```
//!
//! The system is a rank-one system over the slots:
//!
//! ```text
//!     rows 0 .. n        the record's, over the keys
//!     rows n, n + 1      the dummies: z_0 z_1 = z_2 and z_3 z_4 = z_5, on fresh uniform slots
//! ```
//!
//! # The slots
//!
//! Every key, the dummies and the mask are slots of `E`, in a layout fixed by their count, so both sides know it
//! before anything is sent:
//!
//! ```text
//!     6 dummy operands (two uniform pairs, then their products), the mask, then the keys in the order they pad
//! ```
//!
//! # The seam
//!
//! The outer proof ends in one linear claim on the slots, `sum_s w_s slot_s = value` ([`SlotClaim`]). How the slots
//! are committed and that claim opened is not this module's: a [`KeyOpener`] (prover) and a [`KeyOpening`]
//! (verifier) fill it. Their commitment must be in the transcript before the first hidden scalar, so that the keys are
//! fixed before any challenge the hidden section draws. [`clear`] is a test-only stand-in that sends the slots in
//! the clear: sound, and not zero knowledge.

use primitives::transcript::ProverState;
use rand::{CryptoRng, Rng};
use verifier::{E, Transcript, VerifierError};

use crate::record::{Evaluation, Record, Value};
use crate::spartan::{self, Claims, log_rows, mask_len};
use crate::{eq_table, to_e, to_f};

/// The first of the six dummy operands.
pub const DUMMY_SLOT: usize = 0;
const N_DUMMIES: usize = 6;
/// The first of the mask's coefficients.
pub const MASK_SLOT: usize = DUMMY_SLOT + N_DUMMIES;
/// The largest outer system, in variables of its row cube: the mask's room is sized for it.
pub const MAX_LOG_ROWS: usize = 24;
/// The first key.
pub const KEY_SLOT: usize = MASK_SLOT + mask_len(MAX_LOG_ROWS);

/// The dummy rows: each row's three slots.
const DUMMY_ROWS: [[usize; 3]; 2] = [
    [DUMMY_SLOT, DUMMY_SLOT + 1, DUMMY_SLOT + 2],
    [DUMMY_SLOT + 3, DUMMY_SLOT + 4, DUMMY_SLOT + 5],
];

/// `n_slots` uniform slots, the dummies' products in place: a proof's dummies, mask and keys, uncommitted.
pub fn draw_slots(n_slots: usize, rng: &mut impl CryptoRng) -> Vec<E> {
    let mut slots: Vec<E> = (0..n_slots)
        .map(|_| E::new(rng.random(), rng.random(), rng.random()))
        .collect();
    slots[DUMMY_SLOT + 2] = slots[DUMMY_SLOT] * slots[DUMMY_SLOT + 1];
    slots[DUMMY_SLOT + 5] = slots[DUMMY_SLOT + 3] * slots[DUMMY_SLOT + 4];
    slots
}

/// The keys among `slots`, in the order the hidden messages use them, as the prover's pad takes them.
pub fn pad(slots: &[E]) -> Vec<primitives::field::F192> {
    slots[KEY_SLOT..].iter().map(|&k| to_f(k)).collect()
}

/// The system's rows: the record's, then the dummies.
fn n_rows(record: &Record) -> usize {
    record.n_rows() + DUMMY_ROWS.len()
}

/// Whether the record fits `n_slots` slots: its keys and auxiliary values, and its rows within the mask's room.
pub fn fits_slots(record: &Record, n_slots: usize) -> bool {
    n_slots > KEY_SLOT
        && record.n_keys() + record.n_aux() <= n_slots - KEY_SLOT
        && log_rows(n_rows(record)) <= MAX_LOG_ROWS
}

/// The outer proof's claim on the slots, `sum_s w_s slot_s = value`: the Spartan's row claim pulled back onto the
/// slots, plus `lambda` times its mask claim. What the key opening proves.
pub struct SlotClaim<'a> {
    pub record: &'a Record,
    pub claims: Claims,
    /// The auxiliary values as sent.
    pub sent: Vec<E>,
    pub lambda: E,
    /// Values weighed beside the rows, each with its coefficient: the data's claims, moved onto the keys.
    pub linear: Vec<(Value, E)>,
}

impl SlotClaim<'_> {
    /// The rows' weights `eq`, `gamma eq` and `gamma^2 eq` at the rows' point.
    fn row_weights(&self) -> [Vec<E>; 3] {
        let rows = &self.claims.rows;
        let mut eq = eq_table(&rows.point);
        eq.truncate(n_rows(self.record));
        let on_b: Vec<E> = eq.iter().map(|&e| e * rows.gamma).collect();
        let on_c: Vec<E> = on_b.iter().map(|&e| e * rows.gamma).collect();
        [eq, on_b, on_c]
    }

    /// The outer claims' value, less the record's constant.
    fn outer(&self) -> E {
        self.claims.rows.value + self.lambda * self.claims.mask.value
    }

    /// Each of `n_slots` slots' weight, and the claim's value: what the prover opens.
    pub fn weights(&self, n_slots: usize) -> (Vec<E>, E) {
        let n = self.record.n_rows();
        let [eq, on_b, on_c] = self.row_weights();
        let mut slots = vec![E::ZERO; n_slots];
        let keys = self.record.weigh_with([&eq[..n], &on_b[..n], &on_c[..n]], &self.sent, &self.linear);
        for (i, w) in keys.keys.into_iter().enumerate() {
            slots[KEY_SLOT + i] += w;
        }
        for (d, row) in DUMMY_ROWS.iter().enumerate() {
            for (&slot, weights) in row.iter().zip([&eq, &on_b, &on_c]) {
                slots[slot] += weights[n + d];
            }
        }
        for (i, &w) in self.claims.mask.weight.iter().enumerate() {
            slots[MASK_SLOT + i] += self.lambda * w;
        }
        (slots, self.outer() + keys.constant)
    }

    /// The claim as a verifier or a guest computes it, no weight written out: its value, and the image
    /// `sum_s w_s psi(s)` of its weights under `psi`, slot `s`'s image. With `psi(s)` the slot's weight in a point
    /// evaluation of the opening's polynomial, the image is the claim's weight there.
    pub fn image(&self, psi: impl Fn(usize) -> E) -> (E, E) {
        let n = self.record.n_rows();
        let [eq, on_b, on_c] = self.row_weights();
        let (constant, mut image) =
            self.record
                .forward_with([&eq[..n], &on_b[..n], &on_c[..n]], &self.sent, &self.linear, |i| psi(KEY_SLOT + i));
        for (d, row) in DUMMY_ROWS.iter().enumerate() {
            for (&slot, weights) in row.iter().zip([&eq, &on_b, &on_c]) {
                image += weights[n + d] * psi(slot);
            }
        }
        for (i, &w) in self.claims.mask.weight.iter().enumerate() {
            image += self.lambda * w * psi(MASK_SLOT + i);
        }
        (self.outer() + constant, image)
    }
}

/// The multilinear extension of a slot vector at `point`: slot `s`'s image `eq(point, s)`, `point[0]` the lowest bit
/// of `s`. A natural [`SlotClaim::image`] `psi` for an opening that commits the slots as a multilinear over their
/// index; one that spreads a slot over several words scales it by the words' weights.
pub fn slot_images(point: &[E], n_slots: usize) -> Vec<E> {
    let mut images = eq_table(point);
    images.truncate(n_slots);
    images
}

/// SEAM, prover side: the slots, committed before the first hidden scalar, and the opening of one linear claim on
/// them. The opening must show `sum_s w_s slot_s = value` for the weights and value of [`SlotClaim::weights`], and,
/// for zero knowledge, reveal nothing of the slots beyond that claim.
pub trait KeyOpener {
    fn slots(&self) -> &[E];
    /// Returns what the opening sends apart from the transcript (empty if nothing).
    fn open(self, ps: &mut ProverState, claim: &SlotClaim) -> Vec<u8>;
}

/// SEAM, verifier side: the slots' commitment as read (before the hidden section), and the check of one linear claim
/// on them, `sum_s w_s slot_s = value`, with `value` and `w` from [`SlotClaim::image`] at whatever `psi` the opening
/// needs, or from [`SlotClaim::weights`].
pub trait KeyOpening {
    /// The slots committed: dummies, mask, then keys.
    fn n_slots(&self) -> usize;
    /// `opening` is what [`KeyOpener::open`] sent apart from the transcript.
    fn verify(self, t: &mut Transcript, claim: &SlotClaim, opening: &[u8]) -> Result<(), VerifierError>;
}

/// Prove the outer proof of a recorded transcript, then open its claim.
///
/// - `record` is what the recorder recorded over the prover's own proof so far (`ProverState::proof_so_far`);
/// - `ps` has sent exactly the record's hidden scalars, padded by the keys' first keys.
///
/// # Panics
///
/// Panics if the record outgrows the slots.
pub fn prove(ps: &mut ProverState, keys: impl KeyOpener, record: &Record) -> Vec<u8> {
    let (claims, sent, lambda) = prove_claims(ps, keys.slots(), record);
    keys.open(
        ps,
        &SlotClaim {
            record,
            claims,
            sent,
            lambda,
            linear: Vec::new(),
        },
    )
}

/// The outer proof up to its opening, over `slots` (the dummies, the mask, then the keys): the auxiliary values, the
/// Spartan, and `lambda`. Returns the Spartan's claims, the auxiliary values as sent, and `lambda`.
///
/// # Panics
///
/// Panics if the record outgrows the slots.
pub fn prove_claims(ps: &mut ProverState, slots: &[E], record: &Record) -> (Claims, Vec<E>, E) {
    assert!(fits_slots(record, slots.len()), "the record fits the slots");
    assert_eq!(ps.keys_used(), record.n_keys(), "the record's hidden scalars, all sent");
    let keys = &slots[KEY_SLOT..];
    let evaluation: Evaluation = record.evaluate(&keys[..record.n_keys()]);

    ps.set_hidden(true);
    for &a in evaluation.aux() {
        ps.add_scalar(to_f(a));
    }
    ps.set_hidden(false);
    let sent: Vec<E> = evaluation
        .aux()
        .iter()
        .zip(&keys[record.n_keys()..])
        .map(|(&a, &k)| a + k)
        .collect();

    let mut sides = record.sides(&evaluation);
    for row in DUMMY_ROWS {
        for (side, slot) in sides.iter_mut().zip(row) {
            side.push(slots[slot]);
        }
    }
    let mask = &slots[MASK_SLOT..MASK_SLOT + mask_len(log_rows(n_rows(record)))];
    let claims = spartan::prove(ps, sides, mask);
    let lambda = to_e(ps.sample());
    (claims, sent, lambda)
}

/// The outer proof up to the key opening: the auxiliary values sent, the Spartan's claims, and `lambda`.
#[doc(hidden)]
pub fn read_claims(t: &mut Transcript, record: &Record) -> Result<(Claims, Vec<E>, E), VerifierError> {
    t.set_hidden(true);
    let sent = t.next_scalars(record.n_aux())?;
    t.set_hidden(false);
    let claims = spartan::verify(t, n_rows(record))?;
    Ok((claims, sent, t.sample()))
}

/// Verify the outer proof of a recorded transcript, read on from where the recorder stopped, and open its claim.
pub fn verify(
    t: &mut Transcript,
    keys: impl KeyOpening,
    record: &Record,
    opening: &[u8],
) -> Result<(), VerifierError> {
    if !fits_slots(record, keys.n_slots()) {
        return Err(VerifierError::CommittedSize);
    }
    let (claims, sent, lambda) = read_claims(t, record)?;
    keys.verify(
        t,
        &SlotClaim {
            record,
            claims,
            sent,
            lambda,
            linear: Vec::new(),
        },
        opening,
    )
}

/// TEST-ONLY stand-in for the key opening: the slots sent in the clear when committed, and the claim checked against
/// them. Sound, and NOT zero knowledge: it reveals every key. For tests of the outer proof until the opening lands.
#[doc(hidden)]
pub mod clear {
    use super::*;

    /// The prover's slots, sent.
    pub struct ClearSlots(pub Vec<E>);

    impl ClearSlots {
        /// Send every slot in the clear.
        pub fn commit(ps: &mut ProverState, slots: Vec<E>) -> Self {
            assert!(!ps.is_hidden(), "the slots travel before the hidden section");
            ps.add_scalars(&slots.iter().map(|&s| to_f(s)).collect::<Vec<_>>());
            Self(slots)
        }
    }

    impl KeyOpener for ClearSlots {
        fn slots(&self) -> &[E] {
            &self.0
        }
        fn open(self, _: &mut ProverState, _: &SlotClaim) -> Vec<u8> {
            Vec::new()
        }
    }

    /// The verifier's slots, read.
    pub struct ClearOpening(pub Vec<E>);

    impl ClearOpening {
        pub fn read(t: &mut Transcript, n_slots: usize) -> Result<Self, VerifierError> {
            Ok(Self(t.next_scalars(n_slots)?))
        }
    }

    impl KeyOpening for ClearOpening {
        fn n_slots(&self) -> usize {
            self.0.len()
        }
        fn verify(self, _: &mut Transcript, claim: &SlotClaim, _: &[u8]) -> Result<(), VerifierError> {
            let (weights, value) = claim.weights(self.0.len());
            let opened: E = weights.iter().zip(&self.0).map(|(&w, &s)| w * s).sum();
            if opened == value { Ok(()) } else { Err(VerifierError::StackedClaims) }
        }
    }
}

/// A toy inner verifier and its prover, for tests here and of the guest's verifier, its keys opened by the
/// [`clear`] stand-in.
#[doc(hidden)]
pub mod toy {
    use super::clear::{ClearOpening, ClearSlots};
    use super::*;
    use crate::ops::Ops;
    use crate::record::Recorder;
    use rand::{SeedableRng, rngs::StdRng};
    use verifier::Digest;

    /// The toy's slots: the dummies and the mask's room, then its 4 keys and 3 auxiliary values, padded to a power of
    /// two.
    pub const N_SLOTS: usize = (KEY_SLOT + 7).next_power_of_two();

    /// A toy inner verifier: three hidden scalars `x, y, z` and a clear `w`, then `x y = z`, `x + w = 5`, `x != 0`,
    /// and a sumcheck-like line `x + challenge (y + z^2)` read back as a fourth hidden scalar.
    pub fn toy<O: Ops>(o: &mut O) -> Result<(), VerifierError> {
        o.set_hidden(true);
        let [x, y, z] = [o.next_scalar()?, o.next_scalar()?, o.next_scalar()?];
        o.set_hidden(false);
        let w = o.next_scalar()?;
        let c = o.sample();
        o.set_hidden(true);
        let line = o.next_scalar()?;
        o.set_hidden(false);
        let xy = o.mul(x, y);
        o.require_eq(xy, z, VerifierError::KeccakLayer)?;
        let xw = o.add(x, w);
        let five = o.constant(E::new(5, 0, 0));
        o.require_eq(xw, five, VerifierError::KeccakLayer)?;
        o.require_nonzero(x, VerifierError::KeccakLayer)?;
        let z2 = o.square(z);
        let yz2 = o.add(y, z2);
        let scaled = o.scale(yz2, c);
        let expect = o.add(x, scaled);
        o.require_eq(expect, line, VerifierError::KeccakLayer)
    }

    /// The prover of the toy: `x y = z` unless `lie`.
    pub fn prove_toy(lie: bool, seed: u64) -> Vec<u8> {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut ps = ProverState::new([0; 4], [0; 4]);
        let keys = ClearSlots::commit(&mut ps, draw_slots(N_SLOTS, &mut rng));
        ps.set_keys(pad(keys.slots()));
        let (x, y) = (E::new(12, 7, 3), E::new(0x99, 0x31, 0x5));
        let z = x * y + if lie { E::ONE } else { E::ZERO };
        let w = x + E::new(5, 0, 0);
        ps.set_hidden(true);
        ps.add_scalars(&[x, y, z].map(to_f));
        ps.set_hidden(false);
        ps.add_scalar(to_f(w));
        let c = to_e(ps.sample());
        ps.set_hidden(true);
        ps.add_scalar(to_f(x + c * (y + z.square())));
        ps.set_hidden(false);

        let record = {
            let snapshot = ps.proof_so_far();
            let mut t = Transcript::new(&snapshot, Digest([0; 32]), Digest([0; 32]), false);
            let _ = ClearOpening::read(&mut t, N_SLOTS).expect("the prover's own commitment");
            let mut recorder = Recorder::new(t);
            toy(&mut recorder).expect("the prover's own transcript");
            recorder.finish().0
        };
        prove(&mut ps, keys, &record);
        ps.into_proof()
    }

    /// The toy's verifier.
    pub fn verify_toy(proof: &[u8]) -> Result<Record, VerifierError> {
        let mut t = Transcript::new(proof, Digest([0; 32]), Digest([0; 32]), true);
        let keys = ClearOpening::read(&mut t, N_SLOTS)?;
        let mut recorder = Recorder::new(t);
        toy(&mut recorder)?;
        let (record, mut t) = recorder.finish();
        verify(&mut t, keys, &record, &[])?;
        t.finish()?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::toy::*;
    use super::*;
    use crate::record::Recorder;
    use rand::{SeedableRng, rngs::StdRng};
    use verifier::Digest;

    /// The image is the weights read the other way: the same value, and the dense weight's multilinear extension at a
    /// point, for the toy's record and random row weights.
    #[test]
    fn the_image_is_the_dense_weight_at_a_point() {
        let proof = prove_toy(false, 5);
        let mut t = Transcript::new(&proof, Digest([0; 32]), Digest([0; 32]), true);
        let _ = clear::ClearOpening::read(&mut t, N_SLOTS).unwrap();
        let mut o = Recorder::new(t);
        toy(&mut o).unwrap();
        let (record, _) = o.finish();
        let mut rng = StdRng::seed_from_u64(9);
        let mut r = || E::new(rng.random(), rng.random(), rng.random());
        let l = log_rows(n_rows(&record));
        let claims = Claims {
            rows: spartan::RowClaim {
                point: (0..l).map(|_| r()).collect(),
                gamma: r(),
                value: r(),
            },
            mask: spartan::MaskClaim {
                weight: (0..mask_len(l)).map(|_| r()).collect(),
                value: r(),
            },
        };
        let sent: Vec<E> = (0..record.n_aux()).map(|_| r()).collect();
        let lambda = r();
        let point: Vec<E> = (0..N_SLOTS.trailing_zeros()).map(|_| r()).collect();
        let claim = SlotClaim {
            record: &record,
            claims,
            sent,
            lambda,
            linear: Vec::new(),
        };
        let (weights, value) = claim.weights(N_SLOTS);
        let at = verifier::multilinear::multilinear_eval(&weights, &point).unwrap();
        let images = slot_images(&point, N_SLOTS);
        assert_eq!(claim.image(|s| images[s]), (value, at));
    }

    #[test]
    fn an_honest_toy_proof_verifies() {
        let record = verify_toy(&prove_toy(false, 1)).unwrap();
        assert_eq!((record.n_keys(), record.n_aux(), record.n_rows()), (4, 3, 6));
    }

    #[test]
    fn a_false_hidden_relation_is_refused() {
        assert!(verify_toy(&prove_toy(true, 2)).is_err());
    }

    /// The same statement twice: every hidden scalar travels differently.
    #[test]
    fn hidden_scalars_move_with_the_keys() {
        let sent = |proof: &[u8]| {
            let mut t = Transcript::new(proof, Digest([0; 32]), Digest([0; 32]), true);
            clear::ClearOpening::read(&mut t, N_SLOTS).unwrap();
            t.next_scalars(3).unwrap()
        };
        let (a, b) = (sent(&prove_toy(false, 3)), sent(&prove_toy(false, 4)));
        assert!(a.iter().zip(&b).all(|(x, y)| x != y), "{a:?} {b:?}");
    }
}
