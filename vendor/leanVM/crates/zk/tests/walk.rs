//! The second walk against the real verifier, on the shared fixture's honest proof.
//!
//! - Plain, it reads the same proof: finishing with the real stacked opening and bytecode check accepts, and a
//!   tampered scalar in the hidden section is refused.
//! - Recorded over the hidden section with every key zero (a plain proof is a zero-knowledge proof padded by zero),
//!   the keys satisfy every row, the claims it leaves finish the real opening, and every nonzero key breaks a row.

extern crate lean_vm_core;
#[path = "../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs"]
#[allow(dead_code)]
mod fixture;

use fixture::fixture;
use verifier::bus::ColumnClaim as Claim;
use verifier::ring_switch::ring_weight;
use verifier::{E, StackClaim, Transcript, VerifierError};
use zk::ops::Plain;
use zk::record::Recorder;
use zk::walk::{Body, Inner, inner, ring_switch};

/// Finish a walk as the real verifier does, the ring switch's target given: the stacked opening of every claim, then
/// the bytecode check.
fn finish(t: &mut Transcript, walk: &Inner<'_, E>, target: E, coefficients: Vec<E>) -> Result<(), VerifierError> {
    let layout = &walk.layout;
    let point = walk.body.ring_point.clone();
    let qkeccak = layout.placements[verifier::layout::QKECCAK].unwrap();
    let mut stack_claims: Vec<StackClaim> = vec![(
        Box::new(move |x: &[E]| qkeccak.eq_above(x) * ring_weight(&point, &x[..qkeccak.variables], &coefficients)),
        target,
    )];
    let column_claims: Vec<Claim> = walk
        .body
        .claims
        .iter()
        .map(|c| Claim {
            column: c.column,
            point: c.point.clone(),
            value: c.value,
        })
        .collect();
    stack_claims.extend(column_claims.iter().filter_map(|c| c.on_stack(layout)));
    let (z, value) = walk.ood.clone();
    stack_claims.push((Box::new(move |x: &[E]| verifier::multilinear::eq_eval(&z, x)), value));
    verifier::verify_stacked_opening(
        t,
        walk.root,
        layout.stack_log,
        layout.stack_lanes,
        walk.log_inverse_rate,
        &stack_claims,
        false,
    )?;
    if layout.bytecode.evaluate(&walk.body.bytecode_point)? != walk.body.bytecode_value {
        return Err(VerifierError::BytecodeValue);
    }
    Ok(())
}

fn plain(proof: &[u8]) -> Result<(), VerifierError> {
    let f = fixture();
    let bytecode = f.program.bytecode();
    let mut o = Plain {
        transcript: Transcript::new(
            proof,
            verifier::Digest(bytecode.fiat_shamir_iv()),
            verifier::Digest(f.public_input_bytes),
            true,
        ),
    };
    let walk = inner(&mut o, bytecode, &f.public_input_bytes, false)?;
    let (target, coefficients) = ring_switch(&mut o, &walk.body.slices)?;
    finish(&mut o.transcript, &walk, target, coefficients)?;
    o.transcript.finish().map(drop)
}

#[test]
fn the_plain_walk_reads_the_proof() {
    let f = fixture();
    assert_eq!(plain(&f.proof), Ok(()));
}

#[test]
fn the_plain_walk_refuses_tampered_hidden_scalars() {
    let f = fixture();
    let keccak = f.summary.keccak_scalars.clone();
    // A scalar early in the bus, one in the table sumcheck's tail, and one of the Keccak reduction's.
    let bus_start = 2 + verifier::layout::N_TABLES + 2 + 1;
    for at in [bus_start + 1, keccak.start - 3, keccak.start + 5] {
        let mut proof = f.proof.clone();
        proof[16 * at] ^= 1;
        assert!(plain(&proof).is_err(), "scalar {at}");
        assert!(verifier::verify_execution(f.program.bytecode(), &f.public_input_bytes, &proof).is_err());
    }
}

#[test]
fn the_recorded_walk_is_satisfied_by_zero_keys() {
    let f = fixture();
    let bytecode = f.program.bytecode();
    let t = Transcript::new(
        &f.proof,
        verifier::Digest(bytecode.fiat_shamir_iv()),
        verifier::Digest(f.public_input_bytes),
        true,
    );
    let mut recorder = Recorder::new(t);
    let walk = inner(&mut recorder, bytecode, &f.public_input_bytes, true).unwrap();
    let (target, coefficients) = ring_switch(&mut recorder, &walk.body.slices).unwrap();
    let (record, mut t) = recorder.finish();
    println!(
        "hidden scalars {}, auxiliary values {}, rows {}",
        record.n_keys(),
        record.n_aux(),
        record.n_rows()
    );
    let zero = vec![E::ZERO; record.n_keys()];
    let evaluation = record.evaluate(&zero);
    let [a, b, c] = record.sides(&evaluation);
    let broken = (0..a.len()).filter(|&x| a[x] * b[x] != c[x]).count();
    assert_eq!(broken, 0, "rows the honest keys break");

    // The claims the opening checks: a hidden scalar no row reads is still bound if one of them moves with it.
    let opened_values: Vec<zk::record::Value> = walk
        .body
        .claims
        .iter()
        .filter(|c| walk.layout.placements[c.column].is_some())
        .map(|c| c.value)
        .collect();

    // The claims it leaves, at the zero keys, finish the real opening.
    let value = |v: zk::record::Value| match v {
        zk::record::Value::Public(e) => e,
        zk::record::Value::Hidden(n) => evaluation.node(n),
    };
    let opened = Inner {
        layout: walk.layout,
        log_inverse_rate: walk.log_inverse_rate,
        root: walk.root,
        ood: walk.ood,
        body: Body {
            claims: walk
                .body
                .claims
                .iter()
                .map(|c| zk::walk::ColumnClaim {
                    column: c.column,
                    point: c.point.clone(),
                    value: value(c.value),
                })
                .collect(),
            ring_point: walk.body.ring_point,
            slices: vec![],
            bytecode_point: walk.body.bytecode_point,
            bytecode_value: value(walk.body.bytecode_value),
        },
    };
    assert_eq!(finish(&mut t, &opened, value(target), coefficients), Ok(()));
    assert_eq!(t.finish().map(drop), Ok(()));

    // Every key is constrained: a nonzero one breaks a row, or moves a claim the opening checks (a committed column
    // no constraint reads, as the KECCAK table's `fill1`). An unconstrained hidden scalar would be the prover's to
    // choose.
    let at = |evaluation: &zk::record::Evaluation, v: zk::record::Value| match v {
        zk::record::Value::Public(e) => e,
        zk::record::Value::Hidden(n) => evaluation.node(n),
    };
    let n = record.n_keys();
    for k in 0..n {
        let mut keys = zero.clone();
        keys[k] = E::new(0x5eed, 1);
        let moved = record.evaluate(&keys);
        let [a, b, c] = record.sides(&moved);
        let breaks_a_row = (0..a.len()).any(|x| a[x] * b[x] != c[x]);
        let moves_an_opened_claim = opened_values.iter().any(|&v| at(&moved, v) != at(&evaluation, v));
        assert!(breaks_a_row || moves_an_opened_claim, "key {k} breaks no row and moves no opened claim");
    }
}
