//! The zero-knowledge stack (layout K1) and its single opening against the verifier: the padded encoding point by
//! point, honest openings verify, wrong claims and tampered level-0 messages are rejected, and the rank model's view is
//! exactly what the real prover reveals.

use primitives::field::{F64, F128};
use primitives::multilinear::{eq_table, mle_eval_par};
use primitives::transcript::ProverState;
use rand::{Rng, SeedableRng, rngs::StdRng};
use verifier::{Digest, E, HIDING_COFACTOR_DEGREE, HIDING_DATA_LANE, Subspace, VerifierError, ZK_KEY_LOG};

use crate::hiding_model::{self, Challenges, Shape};
use crate::stack_open::{RingSwitchOpen, StackClaim, commit_zk, open_keys, open_zk, ring_challenges};
use crate::whir::record::{self, Level0, Tamper};
use crate::whir_induce::novel_basis_at;

const LANES: usize = 64;

fn to_e(x: F128) -> E {
    let [c0, c1] = x.to_limbs();
    E::new(c0, c1)
}

/// A random data vector and claims on it: the whole data, its first and last aligned eighth, and one word's slice.
fn instance(data_log: usize, rng: &mut StdRng) -> (Vec<F64>, Vec<StackClaim>) {
    let data: Vec<F64> = (0..1usize << data_log).map(|_| F64(rng.random())).collect();
    let point = |vars: usize, rng: &mut StdRng| (0..vars).map(|_| rng.random()).collect::<Vec<F128>>();
    let eighth = data_log - 3;
    let claims = vec![
        StackClaim {
            offset: 0,
            low_point: point(data_log, rng),
        },
        StackClaim {
            offset: 0,
            low_point: point(eighth, rng),
        },
        StackClaim {
            offset: 7 << eighth,
            low_point: point(eighth, rng),
        },
        StackClaim {
            offset: 1 << 5,
            low_point: point(5, rng),
        },
    ];
    (data, claims)
}

/// What one proof leaves for the checks: the verdict, level 0's record, the committed stack, the padding, and the OOD
/// point and answer.
type Proved = (
    Result<(), VerifierError>,
    Level0,
    Vec<F64>,
    Vec<Vec<F64>>,
    Vec<F128>,
    F128,
);

/// The 64 bit slices of `q` at `point`: `s_i = sum_y eq(point, y) bit_i(q[y])`.
fn bit_slices(q: &[F64], point: &[F128]) -> Vec<F128> {
    let eq = eq_table(point);
    (0..64)
        .map(|i| {
            q.iter()
                .zip(&eq)
                .filter(|(w, _)| w.0 >> i & 1 == 1)
                .map(|(_, &e)| e)
                .sum()
        })
        .collect()
}

/// How a proof is run: what tampering, and which claim is wrong after the prover sent it.
#[derive(Clone, Copy, Default)]
struct Run {
    tamper: Option<Tamper>,
    /// Flip slice 0 of the ring claim: a wrong slice the caller failed to catch.
    bad_slice: bool,
    /// Flip the key region's claimed value.
    bad_key: bool,
    /// Flip this point claim's value.
    bad_value: Option<usize>,
}

const RING: Run = Run {
    tamper: None,
    bad_slice: false,
    bad_key: false,
    bad_value: None,
};

/// The data's log size in a test commitment: the claims' `2^data_log` words, then the key region in a data twice that.
const fn commit_log(data_log: usize) -> usize {
    data_log + 1
}

/// Prove the claims on a zero-knowledge stack with its single opening (the claimed values and the ring claim's slices
/// sent after the commitment, then the map's challenges, the key region's value, and `open_zk`), then verify. Returns
/// the verdict and what level 0 revealed, with the prover's commitment-time state for the model.
fn prove_and_verify(data_log: usize, log_inv_rate: usize, seed: u64, how: Run) -> Proved {
    assert!(data_log >= ZK_KEY_LOG, "the key region lies past the claims");
    let mut rng = StdRng::seed_from_u64(seed);
    let (mut data, claims) = instance(data_log, &mut rng);
    // The ring claim: the data's second aligned eighth.
    let ring_vars = data_log - 3;
    let ring_offset = 1usize << ring_vars;
    let ring_point: Vec<F128> = (0..ring_vars).map(|_| rng.random()).collect();
    // The key region: the commitment's last 2^ZK_KEY_LOG words, uniform, and a weight on it.
    let key_len = 1usize << ZK_KEY_LOG;
    let key_offset = (1usize << commit_log(data_log)) - key_len;
    data.resize(key_offset, F64::ZERO);
    data.extend((0..key_len).map(|_| F64(rng.random())));
    let key_weight: Vec<F128> = (0..key_len).map(|_| rng.random()).collect();
    let key_value: F128 = key_weight
        .iter()
        .zip(&data[key_offset..])
        .map(|(&w, &k)| w.mul_base(k))
        .sum();

    let mut ps = ProverState::new([0; 4], [0; 4]);
    let committed = commit_zk(&mut ps, &data, commit_log(data_log), log_inv_rate, &mut rng);
    let stack = committed.hiding_stack().to_vec();
    let pads = committed.hiding_pads().to_vec();
    let (z0, ood) = committed.ood_sample(&stack);
    let values: Vec<F128> = claims
        .iter()
        .map(|c| mle_eval_par(&data[c.offset..][..1 << c.low_point.len()], &c.low_point))
        .collect();
    ps.add_scalars(&values);
    let slices = bit_slices(&data[ring_offset..][..1 << ring_vars], &ring_point);
    ps.add_scalars(&slices);
    let challenges = ring_challenges(&mut ps);
    ps.add_scalar(key_value);
    record::TAMPER.set(how.tamper);
    let ring = RingSwitchOpen {
        offset: ring_offset,
        points: vec![ring_point.clone()],
    };
    let n = claims.len();
    open_zk(&mut ps, committed, &claims, &ring, &challenges, key_offset, |lambdas| {
        key_weight.iter().map(|&w| lambdas[n + 2] * w).collect()
    });
    record::TAMPER.set(None);
    let level0 = record::LEVEL0.take().expect("level 0 recorded");
    let proof = ps.into_proof();

    let verdict = (|| {
        let mut t = verifier::Transcript::new(&proof, Digest([0; 32]), Digest([0; 32]), true);
        let commitment = verifier::read_hiding_commitment(&mut t, commit_log(data_log))?;
        let mut values = t.next_scalars(n)?;
        if let Some(i) = how.bad_value {
            values[i] += E::ONE;
        }
        let mut slices = t.next_scalars(64)?;
        if how.bad_slice {
            slices[0] += E::ONE;
        }
        t.grind_check(verifier::BATCH_GRINDING_BITS)?;
        let map = t.samples(2 * verifier::ring_switch::RING_MAP_WIDTH);
        let (f, g) = map.split_at(verifier::ring_switch::RING_MAP_WIDTH);
        let target = verifier::ring_switch::ring_target(&slices, f, g);
        let coefficients = verifier::ring_switch::ring_coefficients(f, g);
        let mut key_value = t.next_scalar()?;
        if how.bad_key {
            key_value += E::ONE;
        }
        let points: Vec<(u64, Vec<E>)> = claims
            .iter()
            .map(|c| (c.offset as u64, c.low_point.iter().map(|&x| to_e(x)).collect()))
            .collect();
        let key_weight: Vec<E> = key_weight.iter().map(|&w| to_e(w)).collect();
        let batch = |lambdas: &[E], x: &[E]| {
            let value = lambdas[0] * target
                + values.iter().zip(&lambdas[1..]).map(|(&v, &l)| v * l).sum::<E>()
                + lambdas[n + 2] * key_value;
            let weight = lambdas[n + 2] * verifier::multilinear::multilinear_eval(&key_weight, x).unwrap();
            (value, weight)
        };
        let ring = (
            ring_offset as u64,
            ring_point.iter().map(|&x| to_e(x)).collect(),
            coefficients,
        );
        verifier::verify_zk_opening(
            &mut t,
            commitment,
            log_inv_rate,
            key_offset as u64,
            ring,
            &points,
            &batch,
        )?;
        t.finish().map(drop)
    })();
    (verdict, level0, stack, pads, z0, ood)
}

/// Every opened row is the padded lanes at its domain point: lane `u` at `x` is
/// `M_u(x) + What_mu(x + s) (x + s)^6 S_u(x)`, read from the committed stack and padding directly.
#[test]
fn hiding_rows_are_the_padded_lanes() {
    for (data_log, rate) in [(15usize, 2usize), (16, 1)] {
        let (verdict, level0, stack, pads, _, _) = prove_and_verify(data_log, rate, 0xA11CE + data_log as u64, RING);
        verdict.unwrap();
        let log_n = commit_log(data_log) + 2;
        let mu = log_n - 6;
        let len = 1usize << mu;
        let subspace = Subspace::new(mu);
        let s = 1usize << (mu + rate);
        for (&q, row) in level0.queries.iter().zip(&level0.rows).take(8) {
            let what = novel_basis_at(&subspace, q);
            let shifted = what[mu] + novel_basis_at(&subspace, s)[mu];
            let factor = hiding_model::pad_factor(shifted, mu + rate, q);
            for u in 0..LANES {
                let m: F64 = (0..len).map(|c| stack[u * len + c] * novel(c, &what)).sum();
                let r: F64 = pads[u].iter().enumerate().map(|(j, &p)| p * novel(j, &what)).sum();
                // A leaf holds the last lane first.
                assert_eq!(row[LANES - 1 - u], m + factor * r, "lane {u}, query {q}");
            }
        }
    }
}

fn novel(c: usize, what: &[F64]) -> F64 {
    (0..usize::BITS as usize)
        .filter(|&i| (c >> i) & 1 == 1)
        .map(|i| what[i])
        .product()
}

/// Honest openings verify.
#[test]
fn honest_zk_openings_verify() {
    for (data_log, rate) in [(15usize, 2usize), (16, 1), (15, 4)] {
        let (verdict, ..) = prove_and_verify(data_log, rate, 0xB0B + rate as u64, RING);
        assert_eq!(verdict, Ok(()), "data_log {data_log}, rate {rate}");
    }
}

/// A wrong bit slice in the ring claim, which the caller failed to catch, and a wrong key claim are each caught by
/// the opening.
#[test]
fn a_wrong_claim_is_rejected() {
    for (name, how) in [
        (
            "slice",
            Run {
                bad_slice: true,
                ..RING
            },
        ),
        ("key region", Run { bad_key: true, ..RING }),
    ] {
        let (verdict, ..) = prove_and_verify(15, 2, 0x511CE, how);
        assert!(verdict.is_err(), "a wrong {name} was accepted");
    }
    // Each point claim's value in turn: each sits at its own power of the batch.
    for i in 0..4 {
        let how = Run {
            bad_value: Some(i),
            ..RING
        };
        let (verdict, ..) = prove_and_verify(15, 2, 0x511CE, how);
        assert!(verdict.is_err(), "a wrong value of claim {i} was accepted");
    }
}

/// A changed folded padding, a changed high part, and the old design's free shift (`pf + D`, `high + D`, `D` of
/// degree below 6, which moved the next message by `What_mu(s) D` before the cofactor) are each rejected.
#[test]
fn tampered_level0_messages_are_rejected() {
    let tampers: [(&str, Tamper); 3] = [
        ("pf", |_, pf| pf[3] += F128::ONE),
        ("high", |high, _| high[0] += F128::ONE),
        ("pf + D, high + D", |high, pf| {
            for j in 0..HIDING_COFACTOR_DEGREE {
                let d = F128::from(F64(0x51 + j as u64));
                high[j] += d;
                pf[j] += d;
            }
        }),
    ];
    for (name, tamper) in tampers {
        let (verdict, ..) = prove_and_verify(
            15,
            2,
            0xC0FFEE,
            Run {
                tamper: Some(tamper),
                ..RING
            },
        );
        assert!(verdict.is_err(), "{name} was accepted");
        println!("{name}: {verdict:?}");
    }
}

/// The rank model run on the real prover's randomness and challenges reveals exactly what the real opening does: the
/// OOD answer, the folded lane, the folded padding and every opened row. The rank checks on the model therefore
/// speak about this prover.
#[test]
fn the_model_view_is_the_real_view() {
    let (data_log, rate) = (15usize, 2usize);
    let (verdict, level0, stack, pads, z0, ood) = prove_and_verify(data_log, rate, 0xD00D, RING);
    verdict.unwrap();
    let mu = commit_log(data_log) + 2 - 6;
    let random = verifier::key_random_lanes();
    let len = 1usize << mu;
    let npad = pads[0].len();
    let data_lanes: Vec<usize> = (HIDING_DATA_LANE..2 * HIDING_DATA_LANE).collect();
    let shape = Shape {
        kappa: mu,
        log_inv_rate: rate,
        npad,
        queries: level0.queries.len(),
        data: data_lanes.clone(),
        random: random.clone(),
        padded: (0..LANES).collect(),
    };
    let ch = Challenges {
        z0,
        folds: level0.rounds.iter().map(|r| (r.alpha, r.beta)).collect(),
        queries: level0.queries.clone(),
    };
    let lanes_of = |set: &[usize]| {
        set.iter()
            .flat_map(|&u| stack[u * len..][..len].to_vec())
            .collect::<Vec<F64>>()
    };
    let data = lanes_of(&data_lanes);
    let rand = [lanes_of(&random), pads.concat()].concat();
    let run = hiding_model::run(&shape, &ch, &data, &rand);
    let ood_view = {
        let [lo, hi] = ood.to_limbs();
        [F64(lo), F64(hi)]
    };
    assert_eq!(run.view[..2], ood_view, "the OOD answer");
    assert_eq!(run.folded, level0.folded, "the folded lane");
    assert_eq!(run.pf, level0.pf, "the folded padding");
    for (lane, symbols) in run.symbols.iter().enumerate() {
        for (qi, row) in level0.rows.iter().enumerate() {
            assert_eq!(symbols[qi], row[LANES - 1 - lane], "lane {lane}, query {qi}");
        }
    }
}

/// The key commitment (layout K1) opens at a dense claim with its level-0 messages in the clear, and a wrong value is
/// rejected.
#[test]
fn key_openings_verify() {
    for (data_log, rate, lie) in [(14usize, 2usize, false), (15, 1, false), (14, 2, true)] {
        let mut rng = StdRng::seed_from_u64(0x4E75 + data_log as u64);
        let slots: Vec<F64> = (0..3 << (data_log - 2)).map(|_| F64(rng.random())).collect();
        let weight: Vec<F128> = (0..slots.len()).map(|_| rng.random()).collect();
        let value: F128 = weight.iter().zip(&slots).map(|(&w, &k)| w.mul_base(k)).sum();
        let mut ps = ProverState::new([0; 4], [0; 4]);
        let committed = commit_zk(&mut ps, &slots, data_log, rate, &mut rng);
        ps.add_scalar(if lie { value + F128::ONE } else { value });
        open_keys(&mut ps, committed, &weight);
        let proof = ps.into_proof();
        let verdict = (|| {
            let mut t = verifier::Transcript::new(&proof, Digest([0; 32]), Digest([0; 32]), true);
            let commitment = verifier::read_hiding_commitment(&mut t, data_log)?;
            let value = t.next_scalar()?;
            let weight: Vec<E> = weight.iter().map(|&w| to_e(w)).collect();
            verifier::verify_key_opening(&mut t, commitment, rate, &weight, value)?;
            t.finish().map(drop)
        })();
        assert_eq!(
            verdict.is_ok(),
            !lie,
            "data_log {data_log}, rate {rate}, lie {lie}: {verdict:?}"
        );
    }
}
