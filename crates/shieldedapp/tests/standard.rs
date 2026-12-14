//! Shielded coins on the machine standard, proven and lifted: wei comes in as a deposit's note, moves in zero
//! knowledge as a posted spend, and leaves through the outbox; what is no deposit is paid back or passed.

mod common;

use aseity::posted::Verdict;
use aseity::{address as account, number};
use common::*;
use shielded::{Ledger, Note, Spend, Transaction, address, deposit_rho, inner};
use shieldedapp::{Message, lift, output_for, prove_leaf, prove_spend};

/// Prove a leaf of `message` against `ledger`, check it as an observer does, lift it, and apply it.
fn settled(ledger: &mut Ledger, message: &Message) -> u64 {
    let (leaf, stats) = prove_leaf(ledger, message, &domain());
    let mut checked = ledger.clone();
    leaf.verify(&mut checked).expect("an observer accepts the leaf");
    let (node, _) = lift(&leaf, shieldedapp::LOG_INV_RATE).expect("the leaf lifts");
    assert!(node.verify(), "the lift verifies");
    message.consume(ledger, &domain());
    assert_eq!(ledger.config(), checked.config());
    stats.cycles as u64
}

#[test]
fn wei_comes_in_moves_in_secret_and_leaves() {
    let (alice, bob) = ([0xa1; 32], [0xb0; 32]);
    let from = account(&[0xa1; 20]);
    let mut ledger = Ledger::default();
    let rcm = [3; 32];
    let rho = deposit_rho(&domain(), &ledger.accumulator());
    let deposit = Message::Queued {
        first: inner(&address(&alice), &rcm).to_vec(),
        second: b"a note to self".to_vec(),
        origin: from,
        value: number(ETHER),
    };
    println!("deposit: {} cycles", settled(&mut ledger, &deposit));
    let note = Note { owner: address(&alice), value: ETHER, rho, rcm };
    assert_eq!(ledger.commitments.leaf(0), note.commitment());
    let junk = Message::Queued { first: vec![9; 40], second: vec![], origin: from, value: number(7) };
    println!("refund: {} cycles", settled(&mut ledger, &junk));
    let pass = Message::Queued { first: vec![9; 32], second: vec![], origin: from, value: number(0) };
    println!("pass: {} cycles", settled(&mut ledger, &pass));
    assert_eq!(ledger.standard.outbox.exits(), 1);
    for message in batch(1, T0, Verdict::Accepted, &[dud()]) {
        println!("anchoring batch: {} cycles", settled(&mut ledger, &message));
    }
    // Alice pays Bob 0.3 ether in secret and takes 0.2 ether out to an L1 account, keeping 0.5.
    let tx = Transaction::new(
        PLACE,
        ledger.anchor().unwrap(),
        [Spend::at(note, alice, 0, &ledger.commitments), Spend::dummy(alice, [4; 32])],
        [output_for(&bob, ETHER * 3 / 10, [5; 32]), output_for(&alice, ETHER / 2, [6; 32])],
        &[0xa2; 20],
        ETHER / 5,
        sealed(7),
    );
    let proof = prove_spend(&tx, &mut rand::rng()).expect("a valid spend");
    assert!(proof.verify());
    for message in batch(2, T0 + 30, Verdict::Accepted, &[proof.entry()]) {
        println!("payment batch: {} cycles", settled(&mut ledger, &message));
    }
    assert_eq!(
        ledger.standard.outbox.leaves[1],
        aseity::exit_leaf(&account(&[0xa2; 20]), &number(ETHER / 5)),
        "the payout leaves through the outbox"
    );
    assert_eq!(ledger.held(), number(ETHER * 8 / 10));
    assert_eq!(ledger.standard.tags.slots(), 3);
}

/// The longest message the hub takes, sent with wei, is consumed and paid back; with no wei it is passed.
#[test]
fn the_longest_message_is_consumed() {
    const MAX_BYTES: usize = 32767;
    let from = account(&[0xa1; 20]);
    let mut ledger = Ledger::default();
    let longest = Message::Queued {
        first: vec![0xee; MAX_BYTES],
        second: vec![0xdd; MAX_BYTES],
        origin: from,
        value: number(1_000_000_007),
    };
    println!("longest, refunded: {} cycles", settled(&mut ledger, &longest));
    assert_eq!(ledger.standard.outbox.leaves, [aseity::exit_leaf(&from, &number(1_000_000_007))]);
    let unpaid = Message::Queued { first: vec![0xee; MAX_BYTES], second: vec![0xdd; MAX_BYTES], origin: from, value: number(0) };
    println!("longest, passed: {} cycles", settled(&mut ledger, &unpaid));
    assert_eq!(ledger.standard.outbox.exits(), 1);
}

/// A rejected batch's marker is consumed, proven and lifted, and records no anchor.
#[test]
fn a_rejected_batch_records_nothing() {
    let mut ledger = Ledger::default();
    primed(&mut ledger, 1, T0);
    let records = ledger.records.len();
    for message in batch(2, T0 + 60, Verdict::Rejected, &[dud()]) {
        settled(&mut ledger, &message);
    }
    assert_eq!(ledger.records.len(), records, "a rejected batch's close records no anchor");
}
