use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use verifier::{Digest, E, multilinear_eval};

use crate::*;

fn element(rng: &mut StdRng) -> E {
    E::new(rng.random(), rng.random(), rng.random())
}

fn elements(count: usize, rng: &mut StdRng) -> Vec<E> {
    (0..count).map(|_| element(rng)).collect()
}

/// The slot commitment at the limb point is the slots' multilinear at `p`, times the limb scale.
#[test]
fn the_limb_point_reads_the_slots() {
    let mut rng = StdRng::seed_from_u64(1);
    for log_slots in [1, 4, 10] {
        let slots = elements(1 << log_slots, &mut rng);
        let words: Vec<E> = slot_words(&slots).iter().map(|w| E::new(w.0, 0, 0)).collect();
        let p = elements(log_slots, &mut rng);
        let committed = multilinear_eval(&words, &limb_point(&p)).unwrap();
        assert_eq!(committed, limb_scale() * multilinear_eval(&slots, &p).unwrap());
    }
}

/// What an opening of the data reveals, its value at a random point and its two out-of-domain values, is of rank nine
/// on the pad, at every size an opening admits and many roots and points.
#[test]
fn the_data_pad_covers_what_is_revealed() {
    let mut rng = StdRng::seed_from_u64(2);
    for n in 16..=32 {
        for _ in 0..8 {
            let root = Digest(rng.random());
            let [first, second] = ood_points(n as u8, &root);
            let r = elements(n, &mut rng);
            assert_eq!(revealed_rank(&[r, first, second], &data_pad(n)), 9, "n = {n}");
        }
    }
}

/// The same for the slots, at the limb point, on the last four slots.
#[test]
fn the_slot_pad_covers_what_is_revealed() {
    let mut rng = StdRng::seed_from_u64(3);
    for n in 16..=32 {
        for _ in 0..8 {
            let root = Digest(rng.random());
            let [first, second] = ood_points(n as u8, &root);
            let p = limb_point(&elements(n - 2, &mut rng));
            assert_eq!(revealed_rank(&[p, first, second], &slot_pad(n, 4)), 9, "n = {n}");
        }
    }
}

/// A pad smaller than what is revealed cannot cover it: the check is not vacuous.
#[test]
fn a_short_pad_does_not_cover() {
    let mut rng = StdRng::seed_from_u64(4);
    let n = 16;
    let root = Digest(rng.random());
    let [first, second] = ood_points(n as u8, &root);
    let r = elements(n, &mut rng);
    assert!(revealed_rank(&[r, first, second], &data_pad(n)[..8]) < 9);
}

/// Both commitments open through leanPCS and verify; the data's value at the limb point of a slot commitment is the
/// scaled slots' value.
#[test]
fn both_commitments_open() {
    let mut rng = StdRng::seed_from_u64(5);
    let n = 16;
    let data: Vec<F64> = (0..1 << n).map(|_| F64(rng.random::<u64>() & 0xffff)).collect();
    let data = pad_data(data, &mut rng);
    let committed = commit_at_rate(data, 2, &mut rng);
    let r = elements(n, &mut rng);
    let (claim, proof) = open(committed, &r, &mut rng);
    assert!(verify_at_rate(&claim, 2, &proof).is_ok());

    let slots = elements((1 << n) / SLOT_WORDS, &mut rng);
    let committed = commit_at_rate(slot_words(&slots), 2, &mut rng);
    let p = elements(n - 2, &mut rng);
    let (claim, proof) = open(committed, &limb_point(&p), &mut rng);
    assert!(verify_at_rate(&claim, 2, &proof).is_ok());
    assert_eq!(claim.value, limb_scale() * multilinear_eval(&slots, &p).unwrap());
}
