//! A zero-knowledge execution proof on leanPCS, end to end: `lean_vm_core::cpu::prove_zk` on the shared fixture's
//! program, verified by `zk::execution::verify_execution`, and refused when any part is tampered with or presented as
//! another statement's.

extern crate lean_vm_core;
#[path = "../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs"]
#[allow(dead_code)]
mod fixture;

use fixture::fixture;
use lean_vm_core::cpu::{ZkProof, prove_zk};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::sync::OnceLock;
use zk::execution::verify_execution;

fn proof() -> &'static ZkProof {
    static PROOF: OnceLock<ZkProof> = OnceLock::new();
    PROOF.get_or_init(|| {
        let f = fixture();
        let mut rng = StdRng::seed_from_u64(1);
        prove_zk(&f.program, &[], f.public_input, 1, &mut rng).expect("an honest run proves").0
    })
}

fn check(p: &ZkProof, public_input: &[u8; 32]) -> Result<(), verifier::VerifierError> {
    let f = fixture();
    verify_execution(f.program.bytecode(), public_input, &p.transcript, &p.opening)
}

#[test]
fn an_honest_proof_verifies() {
    let p = proof();
    eprintln!(
        "zk proof: transcript {} B, opening {} B; plain proof {} B",
        p.transcript.len(),
        p.opening.len(),
        fixture().proof.len()
    );
    assert_eq!(check(p, &fixture().public_input_bytes), Ok(()));
}

#[test]
fn another_public_input_is_refused() {
    let mut pi = fixture().public_input_bytes;
    pi[0] ^= 1;
    assert!(check(proof(), &pi).is_err());
}

#[test]
fn a_flipped_byte_anywhere_is_refused() {
    let mut rng = StdRng::seed_from_u64(2);
    let pi = fixture().public_input_bytes;
    for part in 0..2 {
        for _ in 0..16 {
            let mut p = proof().clone();
            let bytes = match part {
                0 => &mut p.transcript,
                _ => &mut p.opening,
            };
            let at = rng.random_range(0..bytes.len());
            bytes[at] ^= 1 << rng.random_range(0..8);
            assert!(check(&p, &pi).is_err(), "part {part}, byte {at}");
        }
    }
}

/// The same statement twice: the transcripts share only what is public (the announced sizes).
#[test]
fn two_proofs_share_little() {
    let f = fixture();
    let mut rng = StdRng::seed_from_u64(3);
    let (other, _) = prove_zk(&f.program, &[], f.public_input, 1, &mut rng).unwrap();
    let (a, b) = (&proof().transcript, &other.transcript);
    let same = a.chunks(24).zip(b.chunks(24)).filter(|(x, y)| x == y).count();
    eprintln!("{same} of {} 24-byte words agree", a.len() / 24);
    assert!(same < 16, "{same} words agree");
}
