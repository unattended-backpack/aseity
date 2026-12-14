//! A shielded transaction posted through the vault: its private commitment puts wei in the standard's escrow, and
//! the transaction that reveals it claims that wei into its balance, the note it makes hiding whose it is. Its tags
//! are the standard's, as a posted spend's are. A commitment no transaction reveals waits until its poster cancels it.

mod common;

use common::*;
use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, Refusal, Spend, Transaction, Word};
use shieldedapp::{Message, lift, opened_streams, output_for, prove_claim, prove_leaf, prove_opened, prove_spend};

const BLIND: Word = [0x0b; 32];

/// Two dummies spent, and `deposit` wei brought in, made into a note for `to`.
fn bringing(ledger: &Ledger, to: Word, deposit: u128, seed: u8) -> Transaction {
    let key = word(seed + 9);
    Transaction {
        deposit,
        ..Transaction::new(
            PLACE,
            ledger.anchor().expect("a batch has ended"),
            [Spend::dummy(key, word(seed + 1)), Spend::dummy(key, word(seed + 2))],
            [output_for(&to, deposit, word(seed)), output_for(&key, 0, word(seed + 3))],
            &[0; 20],
            0,
            sealed(seed),
        )
    }
}

/// The commitment `c`, posted through the vault from `from` with `value` wei.
fn committed(c: Word, from: Word, value: u128) -> Message {
    Message::Queued { first: vec![], second: c.to_vec(), origin: from, value: aseity::number(value) }
}

/// A cancel of the escrow's entry `index`, posted through the vault from `from`.
fn cancel(index: u64, from: Word) -> Message {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&index.to_be_bytes());
    Message::Queued { first: aseity::CANCEL.to_vec(), second: word.to_vec(), origin: from, value: aseity::ZERO }
}

/// Consume `message` as the leaf does, proving it.
fn proven(ledger: &mut Ledger, message: &Message) {
    let (leaf, _) = prove_leaf(ledger, message, &domain()).expect("it is consumed");
    leaf.verify(ledger).expect("the leaf verifies");
}

fn anchored() -> Ledger {
    let mut ledger = Ledger::default();
    primed(&mut ledger, 1, T0);
    ledger
}

#[test]
fn a_transaction_through_the_vault_claims_its_escrowed_wei() {
    let mut ledger = anchored();
    let bob = word(0xb0);
    let tx = bringing(&ledger, bob, 9, 10);
    tx.check().expect("the deposit balances the note");
    assert!(prove_spend(&tx, &mut StdRng::seed_from_u64(1)).is_err(), "only a reveal brings wei in");
    let proof = prove_opened(&tx, &BLIND, &mut StdRng::seed_from_u64(2)).expect("it proves");
    assert!(proof.verify());
    let (c, deposit) = proof.opens;
    assert_eq!((c, deposit), (tx.published().private_commitment(&BLIND), 9));

    // The commitment, holding 9 wei, goes into the escrow; other messages follow it before the reveal comes.
    proven(&mut ledger, &committed(c, origin(), 9));
    assert_eq!(ledger.held(), aseity::number(9));
    assert_eq!(ledger.escrowed(&c, 0), Some(aseity::number(9)));
    proven(&mut ledger, &Message::Whole { first: b"between".to_vec(), second: vec![] });
    proven(&mut ledger, &committed(word(0xcc), origin(), 4));

    let message = Message::Revealed { c, index: 0, published: proof.published };
    let (leaf, stats) = prove_leaf(&ledger, &message, &domain()).expect("the reveal is consumed");
    println!("leaf of the reveal: {} cycles", stats.cycles);
    assert_eq!(leaf.proof.claim, Some(proof.claim()));
    let (node, stats) = lift(&leaf, Some(&proof), 1).expect("the leaf lifts beside the opened proof");
    println!("claim lift: {} cycles, {} bytes", stats.cycles, node.proof.len());
    assert!(node.verify());
    leaf.verify(&mut ledger).expect("the leaf verifies");
    assert_eq!(ledger.held(), aseity::number(13), "the machine holds the wei, in a note no one sees the owner of");
    assert_eq!(ledger.escrowed(&c, 0), None, "the entry is claimed");
    assert_eq!(ledger.escrowed(&word(0xcc), 1), Some(aseity::number(4)), "another entry waits");
    assert_eq!(ledger.standard.outbox.exits(), 0);
    assert_eq!(ledger.commitments.leaf(0), tx.outputs[0].commitment());
    // Its tags are the standard's: spent once, they are spent for a posted spend too.
    assert!(tx.tags().iter().all(|t| ledger.standard.tags.contains(t)));
    // Claimed once: the same reveal again claims nothing.
    assert_eq!(message.consume(&mut ledger.clone(), &domain()), Err(Refusal::NoEntry));
}

/// The opened transaction's second input is worth nothing: told one that is worth something, the program refuses.
#[test]
fn an_opened_transactions_second_input_is_worth_nothing() {
    let mut ledger = Ledger::default();
    let key = word(0x31);
    let (one, s1) = given(&mut ledger, key, 5, 1);
    let (two, s2) = given(&mut ledger, key, 6, 2);
    primed(&mut ledger, 1, T0);
    let tx = Transaction {
        deposit: 1,
        ..Transaction::new(
            PLACE,
            ledger.anchor().unwrap(),
            [Spend::at(one, key, s1, &ledger.commitments), Spend::at(two, key, s2, &ledger.commitments)],
            [output_for(&key, 12, word(3)), output_for(&key, 0, word(4))],
            &[0; 20],
            0,
            sealed(5),
        )
    };
    tx.check().expect("it balances");
    assert_eq!(tx.check_opened(), Err(shielded::Invalid::SecondInput));
    let published = tx.published();
    let c = published.private_commitment(&BLIND);
    let claim = published.opened_claim(&domain(), &c, tx.deposit);
    let refused = prove_claim(&domain(), &claim, opened_streams(&tx, &BLIND), &mut StdRng::seed_from_u64(6));
    assert!(refused.is_err(), "the program refuses a second input worth something");
}

/// Revealing a commitment of another blind, or one holding other wei, names another claim: the opened proof does not
/// lift beside that leaf.
#[test]
fn an_opened_proof_lifts_beside_its_own_reveal_only() {
    let mut ledger = anchored();
    let tx = bringing(&ledger, word(0xb0), 9, 20);
    let proof = prove_opened(&tx, &BLIND, &mut StdRng::seed_from_u64(3)).unwrap();
    let other = tx.published().private_commitment(&[0x0c; 32]);
    let mut more = ledger.clone();
    proven(&mut ledger, &committed(other, origin(), 9));
    let (leaf, _) =
        prove_leaf(&ledger, &Message::Revealed { c: other, index: 0, published: proof.published }, &domain()).unwrap();
    assert!(lift(&leaf, Some(&proof), 1).is_err(), "another commitment's leaf does not lift beside it");
    // Driven past the host's check, the node's zero-knowledge verifier refuses it: the proof made another claim.
    let app = shieldedapp::app();
    let refused = hub::prove_claim_lift_as::<lean_vm_core::StableProver>(app, app, app, &leaf.proof, &proof.proof, 1, |_| {});
    assert!(refused.is_err());
    let why = hub::last_refusal().unwrap_or_default();
    assert!(why.contains("zk_verify_execution"), "{why}");
    assert!(lift(&leaf, None, 1).is_err(), "a leaf naming a claim does not lift alone");
    assert!(hub::prove_lift_as::<lean_vm_core::StableProver>(app, app, &leaf.proof, 1, |_| {}).is_err());
    let c = proof.opens.0;
    proven(&mut more, &committed(c, origin(), 10));
    let (leaf, _) = prove_leaf(&more, &Message::Revealed { c, index: 0, published: proof.published }, &domain()).unwrap();
    assert!(lift(&leaf, Some(&proof), 1).is_err(), "a commitment of other wei's leaf does not lift beside it");
}

#[test]
fn a_commitment_waits_until_its_poster_cancels_it() {
    let mut ledger = anchored();
    let c = word(0xcc);
    proven(&mut ledger, &committed(c, origin(), 5));
    assert_eq!(ledger.count, 0, "it makes no note");
    assert_eq!(ledger.standard.outbox.exits(), 0, "nothing is paid back yet");
    assert_eq!(ledger.escrowed(&c, 0), Some(aseity::number(5)));

    let eve = aseity::address(&[0xe5; 20]);
    proven(&mut ledger, &cancel(0, eve));
    assert_eq!(ledger.escrowed(&c, 0), Some(aseity::number(5)), "another account's cancel does nothing");
    proven(&mut ledger, &cancel(0, origin()));
    assert_eq!(ledger.escrowed(&c, 0), None);
    assert_eq!(ledger.standard.outbox.owed, vec![(origin(), aseity::number(5))]);
    assert_eq!(ledger.held(), aseity::ZERO);

    let tx = bringing(&ledger, word(0xb0), 9, 30);
    let mine = tx.published().private_commitment(&BLIND);
    let revealed = Message::Revealed { c: mine, index: 1, published: tx.published() };
    assert_eq!(revealed.consume(&mut ledger.clone(), &domain()), Err(Refusal::NoEntry));
    let mut huge = aseity::number(9);
    huge[0] = 1;
    let mut after = ledger.clone();
    after.take(&domain(), aseity::Entry::Queued { origin: origin(), value: huge }, b"", &mine);
    assert_eq!(revealed.consume(&mut after, &domain()), Err(Refusal::Deposit));
}

/// A note spent by a posted spend is refused to a reveal, and one revealed is refused to a posted spend: one spent set.
#[test]
fn a_note_spent_one_way_is_spent_the_other() {
    let key = word(0x41);
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, key, 7, 1);
    primed(&mut ledger, 1, T0);
    let spend = |ledger: &Ledger, deposit: u128, seed: u8| Transaction {
        deposit,
        ..Transaction::new(
            PLACE,
            ledger.anchor().unwrap(),
            [Spend::at(note, key, slot, &ledger.commitments), Spend::dummy(key, word(seed))],
            [output_for(&key, 7 + deposit, word(seed + 1)), output_for(&key, 0, word(seed + 2))],
            &[0; 20],
            0,
            sealed(seed),
        )
    };
    // Revealed first: the posted spend of the same note is refused by the standard.
    let mut revealed = ledger.clone();
    let opened = spend(&revealed, 2, 10);
    let c = opened.published().private_commitment(&BLIND);
    for message in [committed(c, origin(), 2), Message::Revealed { c, index: 0, published: opened.published() }] {
        message.consume(&mut revealed, &domain()).unwrap();
    }
    let posted = spend(&revealed, 0, 20).entry(&shieldedapp::spend_program().id());
    let mut after = revealed.clone();
    for message in batch(2, T0 + 30, aseity::posted::Verdict::Accepted, std::slice::from_ref(&posted)) {
        message.consume(&mut after, &domain()).unwrap();
    }
    assert_eq!(after.count, revealed.count, "the posted spend is refused");
    // Posted first: the reveal of the same note is refused.
    let mut first = ledger.clone();
    let posted = spend(&first, 0, 30).entry(&shieldedapp::spend_program().id());
    for message in batch(2, T0 + 30, aseity::posted::Verdict::Accepted, &[posted]) {
        message.consume(&mut first, &domain()).unwrap();
    }
    assert_eq!(first.count, ledger.count + 2, "the posted spend applies");
    let opened = spend(&first, 2, 40);
    let c = opened.published().private_commitment(&BLIND);
    committed(c, origin(), 2).consume(&mut first, &domain()).unwrap();
    let reveal = Message::Revealed { c, index: 0, published: opened.published() };
    assert_eq!(reveal.consume(&mut first.clone(), &domain()), Err(Refusal::Spent));
}

#[test]
fn every_cell_the_reveal_is_told_is_bound() {
    let mut ledger = anchored();
    let tx = bringing(&ledger, word(0xb0), 9, 40);
    let proof = prove_opened(&tx, &BLIND, &mut StdRng::seed_from_u64(5)).unwrap();
    let c = proof.opens.0;
    proven(&mut ledger, &committed(word(0xcc), origin(), 3));
    proven(&mut ledger, &committed(c, origin(), 9));
    let message = Message::Revealed { c, index: 1, published: proof.published };
    let (ends, claim, streams) = shieldedapp::leaf_witness(&ledger, &message, &domain()).unwrap();
    let refusal = |streams: &shieldedapp::Streams| {
        shieldedapp::app().claim_leaf_refusal::<lean_vm_core::StableProver>(
            &domain(),
            ends,
            claim,
            shieldedapp::to_witness(streams.clone()),
        )
    };
    assert_eq!(refusal(&streams), None, "the honest witness proves");
    let mut tried = 0;
    for name in ["sh_open_c", "as_eindex", "as_efrom", "as_epath", "sh_hist_expiry"] {
        let at = streams.iter().position(|(n, _)| n == name).unwrap_or_else(|| panic!("the leaf is told {name}"));
        for entry in 0..streams[at].1.len() {
            for cell in 0..streams[at].1[entry].len() {
                let mut told = streams.clone();
                let slot = &mut told[at].1[entry][cell];
                *slot += primitives::field::F128::new(1, 0);
                assert!(refusal(&told).is_some(), "{name} entry {entry} cell {cell} changed, the leaf still proves");
                tried += 1;
            }
        }
    }
    println!("{tried} cells changed, each refused");
}
