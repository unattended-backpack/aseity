//! Zero-knowledge execution proofs of the shared fixture's program, end to end: `prove_zk` against
//! `zk::execution::verify_execution`.

extern crate lean_vm_core;
#[path = "../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs"]
#[allow(dead_code)]
mod fixture;

use fixture::fixture;
use lean_vm_core::cpu::{prove_zk, prove_zk_corrupt, prove_zk_lying};
use rand::{SeedableRng, rngs::StdRng};
use verifier::VerifierError;
use zk::ProofKind;
use zk::execution::verify_execution;

fn proof(seed: u64, log_inv_rate: usize) -> Vec<u8> {
    let f = fixture();
    let mut rng = StdRng::seed_from_u64(seed);
    prove_zk(&f.program, &[], f.public_input, log_inv_rate, &mut rng)
        .unwrap()
        .0
}

fn verify(proof: &[u8]) -> Result<(), VerifierError> {
    let f = fixture();
    verify_execution(f.program.bytecode(), &f.public_input_bytes, proof)
}

#[test]
fn a_zero_knowledge_proof_verifies() {
    for rate in [1, 2, 3, 4] {
        let p = proof(0x2B + rate as u64, rate);
        assert_eq!(verify(&p), Ok(()), "rate {rate}");
    }
}

/// The wrong public input, and a flipped bit anywhere in the proof's scalars, are refused.
#[test]
fn a_tampered_proof_is_refused() {
    let f = fixture();
    let p = proof(0x51, 1);
    let mut other = f.public_input_bytes;
    other[0] ^= 1;
    assert!(verify_execution(f.program.bytecode(), &other, &p).is_err());
    let n = p.len() / 16;
    for at in (0..n).step_by(n / 41 + 1) {
        let mut q = p.clone();
        q[16 * at] ^= 1;
        assert!(verify(&q).is_err(), "scalar {at} of {n}");
    }
}

/// Each kind verifies as itself and is refused as the other.
#[test]
fn the_two_kinds_do_not_mix() {
    let f = fixture();
    let (code, pi) = (f.program.bytecode(), &f.public_input_bytes);
    let zk_proof = proof(0x77, 1);
    assert_eq!(zk::verify(ProofKind::ZeroKnowledge, code, pi, &zk_proof), Ok(()));
    assert_eq!(zk::verify(ProofKind::Plain, code, pi, &f.proof), Ok(()));
    assert!(zk::verify(ProofKind::Plain, code, pi, &zk_proof).is_err());
    assert!(zk::verify(ProofKind::ZeroKnowledge, code, pi, &f.proof).is_err());
}

/// Two proofs of one statement: no scalar of the hidden section travels the same in both.
#[test]
fn the_hidden_section_moves_with_the_keys() {
    let f = fixture();
    let scalars = |p: &[u8]| {
        let hidden = zk::execution::record(f.program.bytecode(), &f.public_input_bytes, p, true).unwrap();
        let n_keys = hidden.record.n_keys();
        (n_keys, zk::execution::verify_rest(hidden).unwrap().scalars)
    };
    let (keys, a) = scalars(&proof(1, 1));
    let (_, b) = scalars(&proof(2, 1));
    assert_eq!(a.len(), b.len());
    let same: Vec<usize> = (0..a.len()).filter(|&i| a[i] == b[i]).collect();
    // A grind's nonce is read among the scalars: small, in the clear, and two proofs may find the same one.
    let nonce = |e: verifier::E| e.c1 == 0 && e.c0 < 1 << 40;
    let nonzero: Vec<usize> = same.iter().copied().filter(|&i| !nonce(a[i]) || i < 8).collect();
    println!("{keys} hidden scalars; the same in both proofs: {same:?}, of them nonzero {nonzero:?}");
    let same = nonzero.len();
    assert!(same <= 2 + verifier::layout::N_TABLES + 1, "{same} scalars repeat");
}

/// A hidden scalar off by one under a consistent transcript, at points across the hidden section (the bus, the table
/// sumcheck, the Keccak reduction, the slices, level 0's tables, an auxiliary value): only the outer proof can refuse
/// it, and it does.
#[test]
fn a_consistent_lie_in_a_hidden_scalar_is_refused() {
    let f = fixture();
    let honest = proof(9, 1);
    let record = zk::execution::record(f.program.bytecode(), &f.public_input_bytes, &honest, true)
        .unwrap()
        .record;
    let (n, aux) = (record.n_keys(), record.n_aux());
    for lie in [0, n / 5, n / 2, 4 * n / 5, n - 70, n - 30, n - 1, n + aux / 2] {
        let mut rng = StdRng::seed_from_u64(10 + lie as u64);
        let p = prove_zk_lying(&f.program, &[], f.public_input, 1, &mut rng, lie)
            .unwrap()
            .0;
        let hidden = zk::execution::record(f.program.bytecode(), &f.public_input_bytes, &p, true)
            .expect("the inner walk accepts: the transcript is consistent");
        assert_eq!(
            zk::execution::verify_rest(hidden).map(drop),
            Err(VerifierError::WhirTerminal),
            "lie at key {lie} of {n} + {aux}"
        );
    }
}

/// The forward pass a guest runs equals the pull-back, on a real proof's record: random row weights, sent values and
/// point.
#[test]
fn the_forward_pass_is_the_pull_back_on_an_execution() {
    use rand::Rng;
    use verifier::E;
    use zk::spartan::{Claims, MaskClaim, RowClaim, mask_len};
    let f = fixture();
    let p = proof(0x31, 2);
    let hidden = zk::execution::record(f.program.bytecode(), &f.public_input_bytes, &p, true).unwrap();
    let record = &hidden.record;
    let mut rng = StdRng::seed_from_u64(4);
    let mut r = || E::new(rng.random(), rng.random());
    let l = 10;
    let claims = Claims {
        rows: RowClaim {
            point: (0..l).map(|_| r()).collect(),
            gamma: r(),
            value: r(),
        },
        mask: MaskClaim {
            weight: (0..mask_len(l)).map(|_| r()).collect(),
            value: r(),
        },
    };
    let sent: Vec<E> = (0..record.n_aux()).map(|_| r()).collect();
    let lambda = r();
    let point: Vec<E> = (0..verifier::ZK_KEY_LOG).map(|_| r()).collect();
    let lambdas: Vec<E> = (0..hidden.claims.len() + 4).map(|_| r()).collect();
    let values: Vec<_> = hidden.claims.iter().map(|(_, _, v)| *v).collect();
    let linear = zk::execution::linear_terms(hidden.ring_target, &values, &lambdas);
    for beside in [
        zk::outer::Beside::ALONE,
        zk::outer::Beside {
            scale: r(),
            linear: &linear,
        },
    ] {
        let n_slots = zk::execution::N_KEY_SLOTS;
        let (weights, value) = zk::outer::opening_claim(record, &claims, &sent, lambda, n_slots, beside);
        let at = verifier::multilinear::multilinear_eval(&zk::keys::word_weights(&weights), &point).unwrap();
        assert_eq!(
            zk::outer::opening_claim_at(record, &claims, &sent, lambda, &point, beside),
            (value, at)
        );
    }
}

/// A committed word other than the witness's, under an honest transcript: one per committed column, at its first and
/// a middle word, and a key the outer proof uses. Only the single opening can refuse these, so an accepted flip is a
/// column no claim binds. Every `ZK_CORRUPT_STRIDE`-th word of the list is tried, default 10; all 266 pass at stride 1.
#[test]
fn a_commitment_unlike_the_witness_is_refused() {
    let stride: usize = std::env::var("ZK_CORRUPT_STRIDE").map_or(10, |s| s.parse().unwrap());
    use zk::ops::Plain;
    let f = fixture();
    let honest = proof(0x99, 1);
    let t = verifier::Transcript::new(
        &honest,
        zk::execution::transcript_iv(f.program.bytecode().fiat_shamir_iv()),
        verifier::Digest(f.public_input_bytes),
        true,
    );
    let (layout, _) = zk::walk::announced(&mut Plain { transcript: t }, f.program.bytecode()).unwrap();
    let (_, key_offset) = zk::execution::data_layout(layout.stack_lanes, layout.stack_log);
    let mut words: Vec<(String, usize)> = Vec::new();
    for (column, placement) in layout.placements.iter().enumerate() {
        if let Some(p) = placement {
            let (start, len) = (p.index as usize, 1usize << p.variables);
            words.push((format!("column {column} first"), start));
            words.push((format!("column {column} middle"), start + len / 2 + 1 % len));
        }
    }
    words.push(("the first key".into(), key_offset as usize + 2 * zk::keys::KEY_SLOT));
    words.sort_by_key(|(_, w)| *w);
    words.dedup_by_key(|(_, w)| *w);
    let accepted: Vec<&String> = words
        .iter()
        .step_by(stride)
        .filter(|(_, word)| {
            let mut rng = StdRng::seed_from_u64(0x1000 + *word as u64);
            let p = prove_zk_corrupt(&f.program, &[], f.public_input, 1, &mut rng, *word)
                .unwrap()
                .0;
            verify(&p).is_ok()
        })
        .map(|(name, _)| name)
        .collect();
    println!("{} corrupted words tried", words.len().div_ceil(stride));
    assert!(accepted.is_empty(), "accepted: {accepted:?}");
}

/// A lie at every hidden scalar (every `ZK_LIE_STRIDE`-th, default 1) and every auxiliary value: each is refused. A
/// regression over the outer proof and the key indexing; the opening's binding is the corrupted-commitment test's.
#[test]
#[ignore]
fn every_consistent_lie_is_refused() {
    let f = fixture();
    let stride: usize = std::env::var("ZK_LIE_STRIDE").map_or(1, |s| s.parse().unwrap());
    let honest = proof(9, 1);
    let record = zk::execution::record(f.program.bytecode(), &f.public_input_bytes, &honest, true)
        .unwrap()
        .record;
    let total = record.n_keys() + record.n_aux();
    let accepted: Vec<usize> = (0..total)
        .step_by(stride)
        .filter(|&lie| {
            let mut rng = StdRng::seed_from_u64(1000 + lie as u64);
            let p = prove_zk_lying(&f.program, &[], f.public_input, 1, &mut rng, lie)
                .unwrap()
                .0;
            verify(&p).is_ok()
        })
        .collect();
    println!("{} lies of {total} tried", total.div_ceil(stride));
    assert!(accepted.is_empty(), "lies accepted at {accepted:?}");
}
