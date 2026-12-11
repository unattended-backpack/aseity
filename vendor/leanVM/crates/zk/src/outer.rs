//! The outer proof: the keys satisfy what the recorder recorded.
//!
//! After the recorded transcript, a zero-knowledge proof holds, in order:
//!
//! ```text
//!     hidden   each auxiliary value, under the keys after the hidden scalars'
//!     clear    the outer Spartan over the system's rows
//!     clear    after a grind, lambda, which batches the Spartan's two claims into one claim on the slots
//! ```
//!
//! An execution proof opens that claim within its single opening, beside the data's claims (`execution`); the toy
//! opens it alone on a key commitment of its own ([`prove`], [`verify`]).
//!
//! The system is a rank-one system over the slots:
//!
//! ```text
//!     rows 0 .. n        the record's, over the keys
//!     rows n, n + 1      the dummies: z_0 z_1 = z_2 and z_3 z_4 = z_5, on fresh uniform slots
//! ```

use primitives::transcript::ProverState;
use verifier::{E, Transcript, VerifierError, grinding_bits};

use crate::keys::{DUMMY_SLOT, KEY_SLOT, KeyCommitment, Keys, MASK_SLOT, MAX_LOG_ROWS};
use crate::record::{Evaluation, Record, Value};
use crate::spartan::{self, Claims, log_rows};
use crate::{eq_table, to_e, to_f};

/// The dummy rows: each row's three slots.
const DUMMY_ROWS: [[usize; 3]; 2] = [
    [DUMMY_SLOT, DUMMY_SLOT + 1, DUMMY_SLOT + 2],
    [DUMMY_SLOT + 3, DUMMY_SLOT + 4, DUMMY_SLOT + 5],
];

/// `lambda` batches the two claims, degree one in it.
const LAMBDA_DEGREE: u128 = 1;

/// The system's rows: the record's, then the dummies.
fn n_rows(record: &Record) -> usize {
    record.n_rows() + DUMMY_ROWS.len()
}

/// Whether the record fits the key commitment: its keys, and its rows within the mask's room.
fn fits(record: &Record, max_keys: usize) -> bool {
    record.n_keys() + record.n_aux() <= max_keys && log_rows(n_rows(record)) <= MAX_LOG_ROWS
}

/// The batch beside the outer claim in a single opening: `scale`, the outer claim's coefficient, and `linear`, the
/// claims on hidden values (`sum coefficient * value`) pulled back with it.
#[derive(Clone, Copy)]
pub struct Beside<'a> {
    pub scale: E,
    pub linear: &'a [(Value, E)],
}

impl Beside<'_> {
    /// The outer claim alone, as the separate key opening's.
    pub const ALONE: Beside<'static> = Beside {
        scale: E::ONE,
        linear: &[],
    };
}

/// The rows' weights `eq`, `gamma eq` and `gamma^2 eq` at the rows' point, times `scale`.
fn row_weights(record: &Record, claims: &Claims, scale: E) -> [Vec<E>; 3] {
    let rows = &claims.rows;
    let mut eq = eq_table(&rows.point);
    eq.truncate(n_rows(record));
    eq.iter_mut().for_each(|e| *e *= scale);
    let on_b: Vec<E> = eq.iter().map(|&e| e * rows.gamma).collect();
    let on_c: Vec<E> = on_b.iter().map(|&e| e * rows.gamma).collect();
    [eq, on_b, on_c]
}

/// Whether the record fits `n_slots` key slots.
pub fn fits_slots(record: &Record, n_slots: usize) -> bool {
    n_slots > KEY_SLOT && fits(record, n_slots - KEY_SLOT)
}

/// The key opening's claim: the rows' claim pulled back onto the slots, plus `lambda` times the mask's claim, all
/// times `beside.scale`, plus `beside.linear` pulled back.
#[doc(hidden)]
pub fn opening_claim(
    record: &Record,
    claims: &Claims,
    sent: &[E],
    lambda: E,
    n_slots: usize,
    beside: Beside,
) -> (Vec<E>, E) {
    let rows = &claims.rows;
    let n = record.n_rows();
    let [eq, on_b, on_c] = row_weights(record, claims, beside.scale);
    let mut slots = vec![E::ZERO; n_slots];
    let keys = record.weigh([&eq[..n], &on_b[..n], &on_c[..n]], sent, beside.linear);
    for (i, w) in keys.keys.into_iter().enumerate() {
        slots[KEY_SLOT + i] += w;
    }
    for (d, row) in DUMMY_ROWS.iter().enumerate() {
        for (&slot, weights) in row.iter().zip([&eq, &on_b, &on_c]) {
            slots[slot] += weights[n + d];
        }
    }
    for (i, &w) in claims.mask.weight.iter().enumerate() {
        slots[MASK_SLOT + i] += beside.scale * lambda * w;
    }
    let outer = rows.value + lambda * claims.mask.value;
    (slots, beside.scale * outer + keys.constant)
}

/// Each slot's weight at `point`, the key data's `data_log` variables: slot `s` is the words `2s` and `2s + 1`, weighed
/// `w` and `w y` ([`crate::keys::word_weights`]), so its image is `eq(point[1..], s) ((1 + point_0) + y point_0)`.
pub fn slot_images(point: &[E], n_slots: usize) -> Vec<E> {
    let word = (E::ONE + point[0]) + E::new(0, 1) * point[0];
    let mut images = eq_table(&point[1..]);
    images.truncate(n_slots);
    images.iter_mut().for_each(|e| *e *= word);
    images
}

/// [`opening_claim`] as a guest computes it: the claim's value, and the dense weight's evaluation at `point`, the key
/// opening's terminal point, with no weight written out.
pub fn opening_claim_at(
    record: &Record,
    claims: &Claims,
    sent: &[E],
    lambda: E,
    point: &[E],
    beside: Beside,
) -> (E, E) {
    let rows = &claims.rows;
    let n = record.n_rows();
    let [eq, on_b, on_c] = row_weights(record, claims, beside.scale);
    let images = slot_images(point, 1 << (point.len() - 1));
    let (constant, mut image) = record.forward(
        [&eq[..n], &on_b[..n], &on_c[..n]],
        sent,
        |i| images[KEY_SLOT + i],
        beside.linear,
    );
    for (d, row) in DUMMY_ROWS.iter().enumerate() {
        for (&slot, weights) in row.iter().zip([&eq, &on_b, &on_c]) {
            image += weights[n + d] * images[slot];
        }
    }
    for (i, &w) in claims.mask.weight.iter().enumerate() {
        image += beside.scale * lambda * w * images[MASK_SLOT + i];
    }
    let outer = rows.value + lambda * claims.mask.value;
    (beside.scale * outer + constant, image)
}

/// Prove the outer proof of a recorded transcript.
///
/// - `record` is what the recorder recorded over the prover's own proof so far (`ProverState::snapshot`);
/// - `ps` has sent exactly the record's hidden scalars, padded by the keys' first keys.
///
/// # Panics
///
/// Panics if the record outgrows the key commitment.
pub fn prove(ps: &mut ProverState, keys: Keys, record: &Record) {
    let shape = keys.shape();
    let (claims, sent, lambda) = prove_claims(ps, keys.slots(), record);
    let (weights, _) = opening_claim(record, &claims, &sent, lambda, shape.n_slots(), Beside::ALONE);
    keys.open(ps, &weights);
}

/// The outer proof up to its opening, over `slots` (the dummies, the mask, then the keys): the auxiliary values, the
/// Spartan, and `lambda`. Returns the Spartan's claims, the auxiliary values as sent, and `lambda`.
///
/// # Panics
///
/// Panics if the record outgrows the slots.
pub fn prove_claims(ps: &mut ProverState, slots: &[E], record: &Record) -> (Claims, Vec<E>, E) {
    assert!(fits(record, slots.len() - KEY_SLOT), "the record fits the key slots");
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
    let mask = &slots[MASK_SLOT..MASK_SLOT + crate::spartan::mask_len(log_rows(n_rows(record)))];
    let claims = spartan::prove(ps, sides, mask);
    ps.grind(grinding_bits(LAMBDA_DEGREE));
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
    t.grind_check(grinding_bits(LAMBDA_DEGREE))?;
    Ok((claims, sent, t.sample()))
}

/// Verify the outer proof of a recorded transcript, read on from where the recorder stopped.
pub fn verify(t: &mut Transcript, commitment: KeyCommitment, record: &Record) -> Result<(), VerifierError> {
    let shape = commitment.shape();
    if !fits(record, shape.max_keys()) {
        return Err(VerifierError::CommittedSize);
    }
    let (claims, sent, lambda) = read_claims(t, record)?;
    let (value, _) = opening_claim_at(
        record,
        &claims,
        &sent,
        lambda,
        &vec![E::ZERO; shape.data_log],
        Beside::ALONE,
    );
    let weight_at = |x: &[E]| opening_claim_at(record, &claims, &sent, lambda, x, Beside::ALONE).1;
    commitment.verify_at(t, &weight_at, value)
}

/// A toy inner verifier and its prover, for tests here and of the guest's verifier.
#[doc(hidden)]
pub mod toy {
    use super::*;
    use crate::keys::KeyShape;
    use crate::ops::Ops;
    use crate::record::Recorder;
    use rand::{SeedableRng, rngs::StdRng};
    use verifier::Digest;

    pub const SHAPE: KeyShape = KeyShape {
        data_log: 15,
        log_inv_rate: 2,
    };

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
        let five = o.constant(E::new(5, 0));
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
        let keys = Keys::commit(&mut ps, SHAPE, &mut rng);
        ps.set_keys(keys.pad());
        let (x, y) = (E::new(12, 7), E::new(0x99, 0x31));
        let z = x * y + if lie { E::ONE } else { E::ZERO };
        let w = x + E::new(5, 0);
        ps.set_hidden(true);
        ps.add_scalars(&[x, y, z].map(to_f));
        ps.set_hidden(false);
        ps.add_scalar(to_f(w));
        let c = to_e(ps.sample());
        ps.set_hidden(true);
        ps.add_scalar(to_f(x + c * (y + z.square())));
        ps.set_hidden(false);

        let record = {
            let snapshot = ps.snapshot();
            let mut t = Transcript::new(&snapshot, Digest([0; 32]), Digest([0; 32]), false);
            let _ = KeyCommitment::read(&mut t, SHAPE).expect("the prover's own commitment");
            let mut recorder = Recorder::new(t);
            toy(&mut recorder).expect("the prover's own transcript");
            recorder.finish().0
        };
        prove(&mut ps, keys, &record);
        ps.into_proof()
    }
}

#[cfg(test)]
mod tests {
    use super::toy::*;
    use super::*;
    use crate::record::Recorder;
    use rand::{SeedableRng, rngs::StdRng};
    use verifier::Digest;

    /// The forward pass is the pull-back read the other way: the same value, and the dense weight's evaluation at a
    /// point, for the toy's record and random row weights.
    #[test]
    fn the_forward_pass_is_the_pull_back() {
        use rand::Rng;
        let proof = prove_toy(false, 5);
        let mut t = Transcript::new(&proof, Digest([0; 32]), Digest([0; 32]), true);
        let _ = KeyCommitment::read(&mut t, SHAPE).unwrap();
        let mut o = Recorder::new(t);
        toy(&mut o).unwrap();
        let (record, _) = o.finish();
        let mut rng = StdRng::seed_from_u64(9);
        let mut r = || E::new(rng.random(), rng.random());
        let l = log_rows(n_rows(&record));
        let claims = Claims {
            rows: spartan::RowClaim {
                point: (0..l).map(|_| r()).collect(),
                gamma: r(),
                value: r(),
            },
            mask: spartan::MaskClaim {
                weight: (0..spartan::mask_len(l)).map(|_| r()).collect(),
                value: r(),
            },
        };
        let sent: Vec<E> = (0..record.n_aux()).map(|_| r()).collect();
        let (lambda, point): (E, Vec<E>) = (r(), (0..SHAPE.data_log).map(|_| r()).collect());
        let (weights, value) = opening_claim(&record, &claims, &sent, lambda, SHAPE.n_slots(), Beside::ALONE);
        let dense = crate::keys::word_weights(&weights);
        let at = verifier::multilinear::multilinear_eval(&dense, &point).unwrap();
        assert_eq!(
            opening_claim_at(&record, &claims, &sent, lambda, &point, Beside::ALONE),
            (value, at)
        );
    }

    fn verify_toy(proof: &[u8]) -> Result<(), VerifierError> {
        let mut t = Transcript::new(proof, Digest([0; 32]), Digest([0; 32]), true);
        let commitment = KeyCommitment::read(&mut t, SHAPE)?;
        let mut recorder = Recorder::new(t);
        toy(&mut recorder)?;
        let (record, mut t) = recorder.finish();
        assert_eq!((record.n_keys(), record.n_aux(), record.n_rows()), (4, 3, 6));
        verify(&mut t, commitment, &record)?;
        t.finish().map(drop)
    }

    #[test]
    fn an_honest_toy_proof_verifies() {
        verify_toy(&prove_toy(false, 1)).unwrap();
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
            KeyCommitment::read(&mut t, SHAPE).unwrap();
            t.next_scalars(3).unwrap()
        };
        let (a, b) = (sent(&prove_toy(false, 3)), sent(&prove_toy(false, 4)));
        assert!(a.iter().zip(&b).all(|(x, y)| x != y), "{a:?} {b:?}");
    }
}
