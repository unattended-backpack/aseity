//! Shielded coins on the machine standard, proven and lifted: wei comes in as a deposit's note, moves in zero
//! knowledge as a posted spend, and leaves through the outbox; what is no deposit is paid back or passed.

mod common;

use aseity::posted::Verdict;
use aseity::{address as account, number};
use common::*;
use shielded::{Ledger, Note, Spend, Transaction, address, deposit_rho, deposit_rhos, inner};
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
    let rhos = deposit_rhos(&domain(), &ledger.accumulator());
    let rho = rhos[0];
    assert_eq!(rho, deposit_rho(&domain(), &ledger.accumulator()), "the first note's rho is the deposit's");
    let deposit = Message::Queued {
        message: inner(&address(&alice), &rcm).to_vec(),
        origin: from,
        value: number(2 * ETHER),
    };
    println!("deposit: {} cycles", settled(&mut ledger, &deposit));
    // Two notes of one ether each: the first is the one spent here, the second sits beside it with its own rho.
    let note = Note { owner: address(&alice), value: ETHER, rho, rcm };
    assert_eq!(ledger.commitments.leaf(0), note.commitment());
    let other = Note { rho: rhos[1], ..note };
    assert_eq!(ledger.commitments.leaf(1), other.commitment());
    let junk = Message::Queued { message: vec![9; 40], origin: from, value: number(7) };
    println!("refund: {} cycles", settled(&mut ledger, &junk));
    let pass = Message::Queued { message: vec![9; 32], origin: from, value: number(0) };
    println!("pass: {} cycles", settled(&mut ledger, &pass));
    assert_eq!(ledger.standard.outbox.exits(), 1);
    for message in batch(1, Verdict::Accepted, &[dud()]) {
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
    for message in batch(2, Verdict::Accepted, &[proof.entry()]) {
        println!("payment batch: {} cycles", settled(&mut ledger, &message));
    }
    assert_eq!(
        ledger.standard.outbox.leaves[1],
        aseity::exit_leaf(&account(&[0xa2; 20]), &number(ETHER / 5)),
        "the payout leaves through the outbox"
    );
    assert_eq!(ledger.held(), number(ETHER * 18 / 10));
    assert_eq!(ledger.standard.tags.slots(), 3);
}

/// The longest message the hub takes, sent with wei, is consumed and paid back; with no wei it is passed.
#[test]
fn the_longest_message_is_consumed() {
    const MAX_BYTES: usize = 32767;
    let from = account(&[0xa1; 20]);
    let mut ledger = Ledger::default();
    let longest = Message::Queued {
        message: vec![0xee; MAX_BYTES],
        origin: from,
        value: number(1_000_000_007),
    };
    println!("longest, refunded: {} cycles", settled(&mut ledger, &longest));
    assert_eq!(ledger.standard.outbox.leaves, [aseity::exit_leaf(&from, &number(1_000_000_007))]);
    let unpaid = Message::Queued { message: vec![0xee; MAX_BYTES], origin: from, value: number(0) };
    println!("longest, passed: {} cycles", settled(&mut ledger, &unpaid));
    assert_eq!(ledger.standard.outbox.exits(), 1);
}

/// A deposit's two notes, through a leaf, for values whose halves are uneven or at the edges: the leaf makes what
/// the reference makes (`settled` checks the configurations agree).
#[test]
fn a_deposit_splits_in_the_leaf_as_in_the_reference() {
    let from = account(&[0xa1; 20]);
    let mut ledger = Ledger::default();
    for (k, value) in [1u128, 7, 1_000_000_007, u128::MAX].into_iter().enumerate() {
        let first = inner(&address(&[0xa1; 32]), &[k as u8; 32]).to_vec();
        let count = ledger.count;
        settled(&mut ledger, &Message::Queued { message: first, origin: from, value: number(value) });
        assert_eq!(ledger.count, count + 2, "a deposit of {value} makes two notes");
    }
}

/// A rejected batch's marker is consumed, proven and lifted, and records no anchor.
#[test]
fn a_rejected_batch_records_nothing() {
    let mut ledger = Ledger::default();
    ended(&mut ledger, 1);
    let records = ledger.records.len();
    for message in batch(2, Verdict::Rejected, &[dud()]) {
        settled(&mut ledger, &message);
    }
    assert_eq!(ledger.records.len(), records, "a rejected batch's close records no anchor");
}

/// A message of a deposit's length whose head is the standard's tag is the standard's, whatever wei it brings: it
/// makes no note, and its wei goes back.
#[test]
fn a_tagged_message_of_a_deposits_length_makes_no_note() {
    let from = account(&[0xa1; 20]);
    let mut ledger = Ledger::default();
    for tag in [aseity::TAG_PRIV, aseity::TAG_CANCEL] {
        let bytes = [&aseity::tag_cell(tag)[..], &[7u8; 16]].concat();
        assert_eq!(bytes.len(), shielded::DEPOSIT_BYTES);
        settled(&mut ledger, &Message::Queued { message: bytes, origin: from, value: number(5) });
    }
    assert_eq!(ledger.count, 0, "no note");
    assert_eq!(ledger.standard.outbox.leaves, [aseity::exit_leaf(&from, &number(5)), aseity::exit_leaf(&from, &number(5))]);
}
