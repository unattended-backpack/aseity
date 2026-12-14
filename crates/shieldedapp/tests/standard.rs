//! Shielded coins on the machine standard, proven: wei comes in as a deposit's note, moves in zero knowledge, and
//! leaves through the outbox; what is no deposit is paid back or passed.

use aseity::{address as account, number};
use shielded::{Ledger, Note, Spend, Transaction, Word, address, deposit_rho, inner};
use shieldedapp::{Message, lift, output_for, prove_leaf, prove_transaction};

const DOMAIN: Word = [0xd0; 32];

fn sealed(seed: u8) -> shielded::Sealed {
    shielded::Sealed { note: [seed; shielded::NOTE_CIPHERTEXT], change: [seed ^ 0xff; shielded::CHANGE_CIPHERTEXT] }
}

/// Prove a leaf of `message` against `ledger`, check it as an observer does, lift it, and apply it.
fn settle(ledger: &mut Ledger, message: &Message, tx: Option<&shieldedapp::TxProof>) -> u64 {
    let (leaf, stats) = prove_leaf(ledger, message, &DOMAIN).expect("the message is consumed");
    let mut checked = ledger.clone();
    leaf.verify(&mut checked).expect("an observer accepts the leaf");
    let (node, _) = lift(&leaf, tx, shieldedapp::LOG_INV_RATE).expect("the leaf lifts");
    assert!(node.verify(), "the lift verifies");
    message.consume(ledger, &DOMAIN).unwrap();
    assert_eq!(ledger.config(), checked.config());
    stats.cycles as u64
}

#[test]
fn wei_comes_in_moves_in_secret_and_leaves() {
    let (alice, bob) = ([0xa1; 32], [0xb0; 32]);
    let from = account(&[0xa1; 20]);
    let mut ledger = Ledger::default();
    // Alice deposits 1 ether to herself: her shielded address stays hidden behind the inner commitment.
    let rcm = [3; 32];
    let rho = deposit_rho(&DOMAIN, &ledger.accumulator());
    let ether = 1_000_000_000_000_000_000u128;
    let deposit = Message::Queued {
        first: inner(&address(&alice), &rcm).to_vec(),
        second: b"a note to self".to_vec(),
        origin: from,
        value: number(ether),
    };
    println!("deposit: {} cycles", settle(&mut ledger, &deposit, None));
    let note = Note { owner: address(&alice), value: ether, rho, rcm };
    assert_eq!(ledger.commitments.leaf(0), note.commitment());
    assert_eq!(ledger.held(), number(ether));
    // Wei with a stream that is no inner commitment is paid back; a message with none is passed.
    let junk = Message::Queued { first: vec![9; 40], second: vec![], origin: from, value: number(7) };
    println!("refund: {} cycles", settle(&mut ledger, &junk, None));
    let nothing = Message::Whole { first: vec![9; 32], second: vec![] };
    println!("pass: {} cycles", settle(&mut ledger, &nothing, None));
    assert_eq!(ledger.standard.outbox.exits(), 1);
    // Alice pays Bob 0.3 ether in secret and takes 0.2 ether out to an L1 account, keeping 0.5.
    let tx = Transaction::paying(
        ledger.root(),
        [Spend::at(note, alice, 0, &ledger.commitments), Spend::dummy(alice, [4; 32])],
        [output_for(&bob, ether * 3 / 10, [5; 32]), output_for(&alice, ether / 2, [6; 32])],
        &[0xa2; 20],
        ether / 5,
        sealed(7),
    );
    let proof = prove_transaction(&tx, &DOMAIN, &mut rand::rng()).expect("a valid transaction");
    assert!(proof.verify());
    println!("payment: {} cycles", settle(&mut ledger, &Message::Witnessed(proof.published), Some(&proof)));
    assert_eq!(
        ledger.standard.outbox.leaves[1],
        aseity::exit_leaf(&account(&[0xa2; 20]), &number(ether / 5)),
        "the payout leaves through the outbox"
    );
    assert_eq!(ledger.held(), number(ether * 8 / 10));
    assert_eq!(ledger.nullifiers.spent(), 2);
}

/// The longest message the hub takes (`Codec.MAX_BYTES` in each stream), sent with wei, is consumed and paid back:
/// no poster can stall the machine with a message no leaf consumes. The same bytes carried with no wei are passed.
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
    println!("longest, refunded: {} cycles", settle(&mut ledger, &longest, None));
    assert_eq!(ledger.standard.outbox.leaves, [aseity::exit_leaf(&from, &number(1_000_000_007))]);
    assert_eq!(ledger.held(), number(0));
    let whole = Message::Whole { first: vec![0xee; MAX_BYTES], second: vec![0xdd; MAX_BYTES] };
    println!("longest, passed: {} cycles", settle(&mut ledger, &whole, None));
    assert_eq!(ledger.standard.outbox.exits(), 1);
}
