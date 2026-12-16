//! The second walk against the real verifier, on the shared fixture's honest plain proof.
//!
//! - Plain, it reads the same proof: finishing with the real stacked opening and bytecode check accepts, and a
//!   tampered scalar in the hidden section is refused.
//! - Recorded over the hidden section with every key zero (a plain proof is a zero-knowledge proof padded by zero),
//!   the keys satisfy every row, the claims it leaves finish the real opening, and every nonzero key breaks a row or
//!   moves a claim the opening checks.

extern crate lean_vm_core;
#[path = "../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs"]
#[allow(dead_code)]
mod fixture;

use fixture::fixture;
use verifier::bus::ColumnClaim;
use verifier::layout::{Layout, QKECCAK};
use verifier::multilinear::eq_eval;
use verifier::ring_switch::ring_weight;
use verifier::{Digest, E, StackClaim, Transcript, VerifierError};
use zk::execution::{close, record_transcript};
use zk::ops::Plain;
use zk::record::{Evaluation, Value};
use zk::walk::{inner, ring_switch};

/// The root and OOD sample of a plain proof's commitment, as `read_commitments`.
type Commitment = (Digest, Vec<E>, E);

fn read_plain_commitment(t: &mut Transcript, layout: &Layout, _: usize) -> Result<Commitment, VerifierError> {
    let root = t.next_digest()?;
    let z = t.samples(layout.stack_log);
    Ok((root, z, t.next_scalar()?))
}

/// Finish a walk as the real verifier does: the stacked opening of the ring claim, the committed columns' claims in
/// order, and the OOD.
fn finish(
    t: &mut Transcript,
    layout: &Layout,
    log_inv_rate: usize,
    (root, z, ood): Commitment,
    (point, coefficients, target): (Vec<E>, Vec<E>, E),
    claims: Vec<ColumnClaim>,
) -> Result<(), VerifierError> {
    let qkeccak = layout.placements[QKECCAK].unwrap();
    let mut stack_claims: Vec<StackClaim> = vec![(
        Box::new(move |x: &[E]| qkeccak.eq_above(x) * ring_weight(&point, &x[..qkeccak.variables], &coefficients)),
        target,
    )];
    stack_claims.extend(claims.iter().filter_map(|c| c.on_stack(layout)));
    stack_claims.push((Box::new(move |x: &[E]| eq_eval(&z, x)), ood));
    verifier::verify_stacked_opening(t, root, layout.stack_log, layout.stack_lanes, log_inv_rate, &stack_claims)
}

fn plain(proof: &[u8]) -> Result<(), VerifierError> {
    let f = fixture();
    let bytecode = f.program.bytecode();
    let mut o = Plain {
        transcript: Transcript::new(
            proof,
            Digest(bytecode.fiat_shamir_iv()),
            Digest(f.public_input_bytes),
            true,
        ),
    };
    let walk = inner(&mut o, bytecode, &f.public_input_bytes, false)?;
    let (target, coefficients) = ring_switch(&mut o, &walk.body.slices)?;
    let claims = walk
        .body
        .claims
        .iter()
        .map(|c| ColumnClaim {
            column: c.column,
            point: c.point.clone(),
            value: c.value,
        })
        .collect();
    let (z, ood) = walk.ood.clone();
    finish(
        &mut o.transcript,
        &walk.layout,
        walk.log_inverse_rate,
        (walk.root, z, ood),
        (walk.body.ring_point.clone(), coefficients, target),
        claims,
    )?;
    if walk.layout.bytecode.evaluate(&walk.body.bytecode_point)? != walk.body.bytecode_value {
        return Err(VerifierError::BytecodeValue);
    }
    o.transcript.finish().map(drop)
}

#[test]
fn the_plain_walk_reads_the_proof() {
    let f = fixture();
    assert_eq!(plain(&f.proof), Ok(()));
}

/// The byte offset of the `at`-th entry of `Read::scalars`, past the root: a scalar is 24 bytes, and the root, which
/// the read records as two entries, is 32.
fn offset(at: usize) -> usize {
    let root = 2 + verifier::layout::N_TABLES;
    assert!(at >= root + 2);
    24 * at - 16
}

#[test]
fn the_plain_walk_refuses_tampered_hidden_scalars() {
    let f = fixture();
    let keccak = f.summary.keccak_scalars.clone();
    // A scalar early in the bus, one in the table sumcheck's tail, and one of the Keccak reduction's: their first
    // limb's low bit and their last limb's top bit.
    let bus_start = 2 + verifier::layout::N_TABLES + 2 + 1;
    for at in [bus_start + 1, keccak.start - 3, keccak.start + 5] {
        for (byte, bit) in [(0, 1), (23, 0x80)] {
            let mut proof = f.proof.clone();
            proof[offset(at) + byte] ^= bit;
            assert!(plain(&proof).is_err(), "scalar {at}");
            assert!(verifier::verify_execution(f.program.bytecode(), &f.public_input_bytes, &proof).is_err());
        }
    }
}

#[test]
fn the_recorded_walk_is_satisfied_by_zero_keys() {
    let f = fixture();
    let bytecode = f.program.bytecode();
    let t = Transcript::new(
        &f.proof,
        Digest(bytecode.fiat_shamir_iv()),
        Digest(f.public_input_bytes),
        true,
    );
    let hidden = record_transcript(t, bytecode, &f.public_input_bytes, read_plain_commitment).unwrap();
    let (record, mut t) = close(hidden.recorder);
    let record = &record;
    println!(
        "hidden scalars {}, auxiliary values {}, rows {}, nodes {}",
        record.n_keys(),
        record.n_aux(),
        record.n_rows(),
        record.n_nodes()
    );
    let zero = vec![E::ZERO; record.n_keys()];
    let evaluation = record.evaluate(&zero);
    let [a, b, c] = record.sides(&evaluation);
    let broken = (0..a.len()).filter(|&x| a[x] * b[x] != c[x]).count();
    assert_eq!(broken, 0, "rows the honest keys break");

    // The claims it leaves, at the zero keys, finish the real opening.
    let at = |evaluation: &Evaluation, v: Value| match v {
        Value::Public(e) => e,
        Value::Hidden(n) => evaluation.node(n),
    };
    let claims = hidden
        .claims
        .iter()
        .map(|(column, point, value)| ColumnClaim {
            column: *column,
            point: point.clone(),
            value: at(&evaluation, *value),
        })
        .collect();
    let (point, coefficients, target) = hidden.ring.clone();
    assert_eq!(
        finish(
            &mut t,
            &hidden.layout,
            hidden.log_inv_rate,
            hidden.commitments.clone(),
            (point, coefficients, at(&evaluation, target)),
            claims,
        ),
        Ok(())
    );
    assert_eq!(t.finish().map(drop), Ok(()));

    // Every key is constrained: a nonzero one breaks a row, or moves a claim the opening checks (a committed column
    // no constraint reads). An unconstrained hidden scalar would be the prover's to choose.
    let opened: Vec<Value> = hidden.claims.iter().map(|(_, _, v)| *v).collect();
    for k in 0..record.n_keys() {
        let mut keys = zero.clone();
        keys[k] = E::new(0x5eed, 1, 7);
        let moved = record.evaluate(&keys);
        let [a, b, c] = record.sides(&moved);
        let breaks_a_row = (0..a.len()).any(|x| a[x] * b[x] != c[x]);
        let moves_an_opened_claim = opened.iter().any(|&v| at(&moved, v) != at(&evaluation, v));
        assert!(breaks_a_row || moves_an_opened_claim, "key {k} breaks no row and moves no opened claim");
    }
}

/// The recorded walk and the plain walk read the same transcript: the record's hidden scalars are exactly the scalars
/// the plain walk reads between the commitment and the ring switch, less the bytecode share's, which travel clear.
#[test]
fn the_recorder_reads_what_the_plain_walk_reads() {
    let f = fixture();
    let bytecode = f.program.bytecode();
    let seed = || Transcript::new(&f.proof, Digest(bytecode.fiat_shamir_iv()), Digest(f.public_input_bytes), true);
    let hidden = record_transcript(seed(), bytecode, &f.public_input_bytes, read_plain_commitment).unwrap();
    let (record, transcript) = close(hidden.recorder);
    let mut o = Plain { transcript: seed() };
    let walk = inner(&mut o, bytecode, &f.public_input_bytes, false).unwrap();
    ring_switch(&mut o, &walk.body.slices).unwrap();
    assert_eq!(o.transcript.scalars_read(), transcript.scalars_read());
    let start = 2 + verifier::layout::N_TABLES + 2 + 1;
    let share = 1 + verifier::layout::BUS_BITS * 2 + 1;
    assert_eq!(record.n_keys(), o.transcript.scalars_read() - start - share);
}
