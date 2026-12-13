//! The hub's join lifts the shielded app: a leaf that applies a transaction beside the transaction's proof, a leaf
//! that consumes a message plainly, and nothing else.

use hub::HubError;
use lean_vm_core::StableProver;
use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, Spend, Transaction, Word};
use shieldedapp::{Message, TxProof, app, lift, output_for, prove_leaf, prove_transaction};
use std::sync::LazyLock;

const DOMAIN: Word = [7; 32];

fn word(n: u8) -> Word {
    [n; 32]
}

/// A transaction on the empty ledger of two dummies and two notes of nothing: it moves the trees and no value.
fn nothing(key: Word, seed: u8) -> Transaction {
    Transaction::new(
        Ledger::default().root(),
        [Spend::dummy(key, word(seed + 1)), Spend::dummy(key, word(seed + 2))],
        [output_for(&key, 0, word(seed)), output_for(&key, 0, word(seed + 3))],
        shielded::Sealed { note: [seed; shielded::NOTE_CIPHERTEXT], change: [seed; shielded::CHANGE_CIPHERTEXT] },
    )
}

static PROOF: LazyLock<TxProof> =
    LazyLock::new(|| prove_transaction(&nothing(word(1), 10), &DOMAIN, &mut StdRng::seed_from_u64(1)).unwrap());

fn refusal() -> String {
    hub::last_refusal().unwrap_or_default()
}

#[test]
fn the_join_lifts_a_transaction_beside_its_proof() {
    let (leaf, _) = prove_leaf(&Ledger::default(), &Message::Witnessed(PROOF.published), &DOMAIN).unwrap();
    let started = std::time::Instant::now();
    let (node, stats) = lift(&leaf, Some(&PROOF), 1).expect("the claim lift proves");
    println!(
        "claim lift: {} cycles, proof {} bytes, {:.2} s",
        stats.cycles,
        node.proof.len(),
        started.elapsed().as_secs_f64()
    );
    assert!(node.verify());
    assert_eq!(node.claim.word(), leaf.proof.word());
}

#[test]
fn the_join_lifts_a_passed_message_plainly() {
    let message = Message::Whole { first: b"junk".to_vec(), second: vec![] };
    let (leaf, _) = prove_leaf(&Ledger::default(), &message, &DOMAIN).unwrap();
    let (node, _) = lift(&leaf, None, 1).expect("the lift proves");
    assert!(node.verify());
}

#[test]
fn a_leaf_naming_a_claim_does_not_lift_alone() {
    let (leaf, _) = prove_leaf(&Ledger::default(), &Message::Witnessed(PROOF.published), &DOMAIN).unwrap();
    assert!(matches!(lift(&leaf, None, 1), Err(HubError::InvalidInput(_))));
    assert!(hub::prove_lift_as::<StableProver>(app(), app(), &leaf.proof, 1, |_| {}).is_err());
}

#[test]
fn the_join_refuses_a_proof_of_another_transaction_or_machine() {
    let (leaf, _) = prove_leaf(&Ledger::default(), &Message::Witnessed(PROOF.published), &DOMAIN).unwrap();
    let other = prove_transaction(&nothing(word(2), 20), &DOMAIN, &mut StdRng::seed_from_u64(2)).unwrap();
    let elsewhere = prove_transaction(&nothing(word(1), 10), &word(8), &mut StdRng::seed_from_u64(3)).unwrap();
    for wrong in [&other, &elsewhere] {
        assert!(matches!(lift(&leaf, Some(wrong), 1), Err(HubError::InvalidInput(_))));
        // Driven past the host's check, the node's zero-knowledge verifier refuses it: the proof made another claim.
        let refused =
            hub::prove_claim_lift_as::<StableProver>(app(), app(), app(), &leaf.proof, &wrong.proof, 1, |_| {});
        assert!(refused.is_err());
        assert!(refusal().contains("zk_verify_execution"), "{}", refusal());
    }
}
