//! A root wider than one bundle: bundles of bundles, settled as a root of one, verified as a contract verifies it.
//! Settlement takes any shape of tree, so the machines one root moves are not capped by one bundle's sixteen.

use hub::*;
use lean_vm_core::StableProver;
use std::sync::LazyLock;

static STUB: LazyLock<App> = LazyLock::new(|| App::new(STUB_LEAF).expect("the stand-in compiles"));

fn cells(word: &Word) -> Vec<verifier::E> {
    <[verifier::E; 2]>::from(verifier::Digest(*word).halves()).to_vec()
}

/// One lifted leaf of the stand-in on the machine of `domain`, from `before`.
fn lifted(domain: &Word, before: Word) -> NodeProof {
    let after = keccak256::hash_pair(&before, &before);
    let ledger = aseity::Ledger::default();
    let ends = Ends::of(&before, &ledger, &after, &ledger);
    let witness = vec![("stub_before".to_string(), vec![cells(&before)]), ("as_ledger".to_string(), vec![aseity::Ledger::default().cells()])];
    let (leaf, _) = STUB.prove_leaf::<StableProver>(domain, ends, witness, 1).expect("a leaf proves");
    prove_lift::<StableProver>(&STUB, &leaf, 1).expect("a lift proves").0
}

fn bundle(children: &[NodeProof]) -> NodeProof {
    let at = std::time::Instant::now();
    let (node, stats) = prove_bundle::<StableProver>(children, 1).expect("a bundle proves");
    println!("bundle of {}: {} cycles, {:.2} s", children.len(), stats.cycles, at.elapsed().as_secs_f64());
    node
}

/// A bundle of a bundle of one, a bundle of two and a bare lift proves, roots, and verifies against the program
/// commitment; its root's word is the nested lists' words.
#[test]
fn a_bundle_of_bundles_roots() {
    let machines: Vec<Word> = (0..4u8).map(|i| [0x40 + i; 32]).collect();
    let lifts: Vec<NodeProof> = machines.iter().map(|domain| lifted(domain, [0x11; 32])).collect();
    let one = bundle(&lifts[0..1]);
    let two = bundle(&lifts[1..3]);
    let top = bundle(&[one.clone(), two.clone(), lifts[3].clone()]);
    assert!(top.verify(), "a bundle of bundles verifies natively");
    let (root, stats) = prove_root_bundle(&[top.clone()], 1, 1).expect("the root proves");
    println!("root: {} cycles, proof {} bytes", stats.cycles, root.proof.len());
    root.verify(&commitment(1)).expect("the root verifies against the program commitment");
    let words: Vec<Word> = lifts.iter().map(|lift| lift.claim.word()).collect();
    let inner = word_list(&[word_list(&words[0..1]), word_list(&words[1..3]), words[3]]);
    assert_eq!(root.words, vec![inner], "the root claims the nested lists");
}
