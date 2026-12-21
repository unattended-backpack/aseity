use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use verifier::{Digest, E, K, Transcript, eq_eval};
use zk_pcs::ood_points;

use super::*;
use crate::outer::toy::toy;
use crate::outer::{draw_slots, pad};
use crate::record::Recorder;

const N_SLOTS: usize = 1 << 13;
const RATE: usize = 2;

/// The toy of `outer::toy`, on the one commitment with no stack: the transcript and the opening sent apart.
fn prove(lie: bool, seed: u64) -> (Vec<u8>, Vec<u8>) {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut ps = ProverState::new([0; 4], [0; 4]);
    let opener = Opener::commit(&mut ps, &[], 0, draw_slots(N_SLOTS, &mut rng), RATE, &mut rng);
    ps.set_keys(pad(opener.slots()));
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
        let _ = Opening::read(&mut t, 0, N_SLOTS, RATE).expect("the prover's own commitment");
        let mut recorder = Recorder::new(t);
        toy(&mut recorder).expect("the prover's own transcript");
        recorder.finish().0
    };
    let opening = opener.prove(&mut ps, &record, None);
    (ps.into_proof(), opening)
}

fn verify((proof, opening): (&[u8], &[u8])) -> Result<(), VerifierError> {
    let mut t = Transcript::new(proof, Digest([0; 32]), Digest([0; 32]), true);
    let keys = Opening::read(&mut t, 0, N_SLOTS, RATE)?;
    let mut recorder = Recorder::new(t);
    toy(&mut recorder)?;
    let (record, mut t) = recorder.finish();
    keys.verify(&mut t, &record, None, opening)?;
    t.finish().map(drop)
}

#[test]
fn an_honest_proof_verifies() {
    let (proof, opening) = prove(false, 1);
    assert_eq!(verify((&proof, &opening)), Ok(()));
}

#[test]
fn a_false_hidden_relation_is_refused() {
    let (proof, opening) = prove(true, 2);
    assert!(verify((&proof, &opening)).is_err());
}

/// A flipped byte after the commitment, in the transcript or in the opening, is refused.
#[test]
fn tampering_is_refused() {
    let (proof, opening) = prove(false, 3);
    let mut rng = StdRng::seed_from_u64(30);
    for _ in 0..24 {
        let mut p = proof.clone();
        let at = rng.random_range(200..p.len());
        p[at] ^= 1 << rng.random_range(0..8);
        assert!(verify((&p, &opening)).is_err(), "proof byte {at}");
    }
    for _ in 0..24 {
        let mut o = opening.clone();
        let at = rng.random_range(0..o.len());
        o[at] ^= 1 << rng.random_range(0..8);
        assert!(verify((&proof, &o)).is_err(), "opening byte {at}");
    }
}

/// The same statement twice: every scalar of the opening (the rounds and the opened value) differs, but a structural
/// zero.
#[test]
fn the_opening_moves_with_the_masks() {
    let ((a, _), (b, _)) = (prove(false, 4), prove(false, 5));
    let tail = 24 * (2 * x_log(0) + 1);
    let (a, b) = (&a[a.len() - tail..], &b[b.len() - tail..]);
    let mut zeros = 0;
    for i in 0..tail / 24 {
        let (x, y) = (&a[24 * i..24 * (i + 1)], &b[24 * i..24 * (i + 1)]);
        // With no stack the weight is zero on the lower half, so the last round's constant is zero in every proof:
        // public, and the only scalar allowed to repeat.
        if x == [0; 24] && y == [0; 24] {
            zeros += 1;
            continue;
        }
        assert_ne!(x, y, "scalar {i}");
    }
    assert!(zeros <= 1, "{zeros} zero scalars");
}

fn element(rng: &mut StdRng) -> E {
    E::new(rng.random(), rng.random(), rng.random())
}

fn eq_at(point: &[E], index: usize) -> E {
    let bits: Vec<E> = (0..point.len()).map(|b| E::new((index >> b) as u64 & 1, 0, 0)).collect();
    eq_eval(point, &bits)
}

fn coordinates(e: E) -> [K; 3] {
    [K(e.c0), K(e.c1), K(e.c2)]
}

/// Solve the square system over `K` whose columns are `columns`, for `target`.
fn solve(columns: [[K; 3]; 3], target: [K; 3]) -> [K; 3] {
    let mut m: Vec<Vec<K>> = (0..3).map(|r| vec![columns[0][r], columns[1][r], columns[2][r], target[r]]).collect();
    for c in 0..3 {
        let p = (c..3).find(|&r| m[r][c] != K::ZERO).expect("independent columns");
        m.swap(c, p);
        let inv = m[c][c].inv();
        let pivot: Vec<K> = m[c].iter().map(|&x| x * inv).collect();
        for (r, row) in m.iter_mut().enumerate() {
            if r != c && row[c] != K::ZERO {
                let f = row[c];
                for (x, &p) in row.iter_mut().zip(&pivot) {
                    *x = *x + f * p;
                }
            }
        }
        m[c] = pivot;
    }
    [m[0][3], m[1][3], m[2][3]]
}

fn rank(mut rows: Vec<Vec<K>>) -> usize {
    let columns = rows[0].len();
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

/// Given `x` and `f`, the masks are `H(w) = B(f_w) + x_w B(1)`, so an out-of-domain value at `o` reveals
/// `sum_w x_w (eq(o, w) + sum_j B_j(1) eq(o, (j + 1) 2^x_log + w))` of `x`. On the pad that map must have rank six for
/// both points, at every size and many roots and challenges.
#[test]
fn the_pad_covers_the_out_of_domain_values() {
    let mut rng = StdRng::seed_from_u64(6);
    for stack_log in [0, 16, 18, 22, 26, 29] {
        let x_log = x_log(stack_log);
        let n = committed_log(stack_log);
        let pad: Vec<usize> = ((1 << x_log) - PAD_WORDS..1 << x_log).collect();
        for _ in 0..4 {
            let [first, second] = ood_points(n as u8, &Digest(rng.random()));
            let alpha = element(&mut rng);
            let b1 = solve(
                [alpha, alpha * alpha, alpha * alpha * alpha].map(coordinates),
                coordinates(E::ONE),
            );
            let mut rows = Vec::new();
            for o in [&first, &second] {
                let images: Vec<E> = pad
                    .iter()
                    .map(|&w| {
                        let masks: E = (0..3).map(|j| eq_at(o, ((j + 1) << x_log) + w) * E::new(b1[j].0, 0, 0)).sum();
                        eq_at(o, w) + masks
                    })
                    .collect();
                for c in 0..3 {
                    rows.push(images.iter().map(|&e| coordinates(e)[c]).collect());
                }
            }
            assert_eq!(rank(rows), 6, "stack log {stack_log}");
        }
    }
}

/// The region point weighs the four regions `1, alpha, alpha^2, alpha^3`, scaled by the factor's inverse.
#[test]
fn the_region_point_weighs_the_masks() {
    let mut rng = StdRng::seed_from_u64(7);
    let alpha = element(&mut rng);
    let ([b0, b1], factor) = region_point(alpha);
    let weights: Vec<E> = (0..4).map(|q| eq_at(&[b0, b1], q) * factor).collect();
    assert_eq!(weights, vec![E::ONE, alpha, alpha * alpha, alpha * alpha * alpha]);
}
