//! The batch node's byte binding (`crates/hub/src/binding.rs`): the back of real node proofs, rebuilt from their
//! verified paths by the native reader's order and by the guest's tie rule, equals the proof's own bytes.

use hub::*;
use lean_vm_core::StableProver;

const SECRET: Word = [0x3c; 32];

fn check(name: &str, node: &NodeProof) {
    let summary = verifier::replay_unchecked(unified_guest().bytecode(), &node.public_input(), &node.proof).expect("the proof walks");
    let front = binding::front_bytes(&summary.read);
    let native = binding::back_native(&summary.read, &node.proof).expect("a row width fits");
    let ties = binding::back_by_ties(&summary.read, &node.proof).expect("a row width fits");
    println!(
        "{name}: {} bytes, front {front}, back {}, openings {:?} (distinct positions, siblings)",
        node.proof.len(),
        node.proof.len() - front,
        binding::counts(&summary.read)
    );
    assert_eq!(native, node.proof[front..], "{name}: the native order rebuilds the back");
    assert_eq!(ties, node.proof[front..], "{name}: the tie rule rebuilds the back");
}

#[test]
fn the_back_follows_from_the_verified_paths() {
    let facts = App::fact(STUB_FACT).expect("the stand-in fact program compiles");
    let own = vec![("stub_secret".to_string(), vec![<[verifier::E; 2]>::from(verifier::Digest(SECRET).halves()).to_vec()])];
    let (proof, _) = facts.prove_fact::<StableProver>(keccak256::hash_pair(&SECRET, &SECRET), own, 1).expect("proves");
    for rate in [1, 2, 4] {
        let (node, _) = prove_fact::<StableProver>(&facts, &proof, rate).expect("the fact node proves");
        check(&format!("fact node at rate {rate}"), &node);
    }
    let (node, _) = prove_fact::<StableProver>(&facts, &proof, 1).expect("the fact node proves");
    let (bundle, _) = prove_bundle::<StableProver>(&[node.clone(), node], caps::LOG_INV_RATE).expect("bundles");
    check("bundle of two at the posted rate", &bundle);
}
