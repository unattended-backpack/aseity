//! A transfer's credential: its proof publishes exactly the outputs the reference makes, the hub's message node takes
//! it, and a credential whose outputs say anything else of the secret, the place, the nonce, the expiry or the
//! payload has no proof.
mod common;

use aseity::number;
use coins::{Place, Transfer};
use coinsapp::{LOG_INV_RATE, prove_credential, prove_transfer, spend_program, spend_streams};
use common::*;
use isa::Prover;
use lean_vm_core::StableProver;

fn rng() -> rand::rngs::StdRng {
    rand::SeedableRng::seed_from_u64(7)
}

#[test]
fn a_transfers_credential_publishes_the_references_outputs_and_its_message_node_proves() {
    StableProver::init();
    let transfer = Transfer::send([id(0), id(1)], key(&BOB), number(120));
    let (entry, proof) = prove_transfer(&transfer, &PLACE, &ALICE, &[9; 32], expiry(), &mut rng());
    assert_eq!(entry, transfer.entry(&PLACE, &ALICE, &[9; 32], expiry(), &spend_program().id()));
    assert_eq!(proof.outputs, keccak256::hash(&entry.outputs));
    assert!(proof.verify(spend_program()));
    let (node, stats) =
        hub::prove_message::<StableProver>(spend_program(), &proof, PLACE.machine, coins::SPEND, LOG_INV_RATE).expect("the message node proves");
    println!("a transfer's message node: {} cycles, {} bytes", stats.cycles, node.proof.len());
}

#[test]
fn a_credential_that_lies_has_no_proof() {
    let transfer = Transfer::send([id(0), id(1)], key(&BOB), number(120));
    let honest = transfer.credential(&PLACE, &ALICE, &[9; 32], expiry());
    let told = spend_streams(&PLACE, &ALICE, &[9; 32], expiry(), &honest.msg_hash);
    let elsewhere = Place { machine: 3, ..PLACE };
    let other = Transfer::send([id(0), id(1)], key(&BOB), number(121));
    let lies = [
        ("another secret's key and tag", transfer.credential(&PLACE, &BOB, &[9; 32], expiry())),
        ("another place", transfer.credential(&elsewhere, &ALICE, &[9; 32], expiry())),
        ("another nonce", transfer.credential(&PLACE, &ALICE, &[8; 32], expiry())),
        ("another expiry", transfer.credential(&PLACE, &ALICE, &[9; 32], expiry() + 1)),
        ("another payload", other.credential(&PLACE, &ALICE, &[9; 32], expiry())),
        ("no key", aseity::posted::Outputs { key: None, ..honest.clone() }),
        ("the key of another secret, the tag its own", aseity::posted::Outputs { key: Some(key(&BOB)), ..honest.clone() }),
    ];
    for (what, outputs) in lies {
        let refused = prove_credential(&keccak256::hash(&outputs.bytes()), told.clone(), &mut rng());
        assert!(refused.is_err(), "{what}: it proved");
    }
    prove_credential(&keccak256::hash(&honest.bytes()), told, &mut rng()).expect("the honest credential proves");
}
