//! A shielded transaction posted through the vault: its private commitment holds wei, and the transaction that
//! opens it brings that wei into its balance, the note it makes hiding whose it is. A commitment no transaction opens
//! is taken alone, and its wei paid back.

use rand::{SeedableRng, rngs::StdRng};
use shielded::{Commitment, Ledger, Refusal, Spend, Transaction, Word};
use shieldedapp::{Message, lift, output_for, proof_streams, prove_claim, prove_leaf, prove_opened, prove_transaction};

const DOMAIN: Word = [7; 32];
const BLIND: Word = [0x0b; 32];

fn word(n: u8) -> Word {
    [n; 32]
}

fn origin() -> Word {
    aseity::address(&[0xee; 20])
}

fn sealed(seed: u8) -> shielded::Sealed {
    shielded::Sealed { note: [seed; shielded::NOTE_CIPHERTEXT], change: [seed ^ 0xa5; shielded::CHANGE_CIPHERTEXT] }
}

/// Two dummies spent, and `deposit` wei brought in, made into a note for `to`.
fn bringing(ledger: &Ledger, to: Word, deposit: u128, seed: u8) -> Transaction {
    let key = word(seed + 9);
    Transaction {
        deposit,
        ..Transaction::new(
            ledger.root(),
            [Spend::dummy(key, word(seed + 1)), Spend::dummy(key, word(seed + 2))],
            [output_for(&to, deposit, word(seed)), output_for(&key, 0, word(seed + 3))],
            sealed(seed),
        )
    }
}

#[test]
fn a_transaction_through_the_vault_brings_its_commitments_wei_in() {
    let mut ledger = Ledger::default();
    let bob = word(0xb0);
    let tx = bringing(&ledger, bob, 9, 10);
    tx.check().expect("the deposit balances the note");
    assert!(prove_transaction(&tx, &DOMAIN, &mut StdRng::seed_from_u64(1)).is_err(), "only an opening brings wei in");
    // Told the deposit without an opening, the program itself refuses: no plain claim brings wei in.
    let plain = tx.published().claim(&DOMAIN);
    assert!(prove_claim(&DOMAIN, &plain, proof_streams(&tx, None), &mut StdRng::seed_from_u64(4)).is_err());
    let proof = prove_opened(&tx, &DOMAIN, &BLIND, &mut StdRng::seed_from_u64(2)).expect("it proves");
    assert!(proof.verify());
    let (c, deposit) = proof.opens.unwrap();
    assert_eq!((c, deposit), (tx.published().private_commitment(&BLIND), 9));

    // What was posted: the commitment, holding 9 wei; then the reveal, the transaction's message.
    let commitment = Commitment { origin: origin(), value: aseity::number(9), c };
    let message = Message::Opened { commitment, published: proof.published };
    let (leaf, stats) = prove_leaf(&ledger, &message, &DOMAIN).expect("the pair is consumed");
    println!("leaf of the pair: {} cycles", stats.cycles);
    assert_eq!(leaf.proof.claim, Some(proof.claim()));
    lift(&leaf, Some(&proof), 1).expect("the leaf lifts beside the opened proof");
    let before = ledger.clone();
    leaf.verify(&mut ledger).expect("the leaf verifies");
    assert_eq!(ledger.held(), aseity::number(9), "the machine holds the wei, in a note no one sees the owner of");
    assert_eq!(ledger.standard.outbox.exits(), 0);
    let queued = aseity::Entry::Queued { origin: origin(), value: aseity::number(9) }
        .commitment(&coins::flat(b""), &coins::flat(&c));
    let reveal = aseity::Entry::Reveal { c }.commitment(&coins::flat(&proof.published.message()), &[0; 32]);
    assert_eq!(ledger.inbox(), aseity::h(&aseity::h(&before.inbox(), &queued), &reveal));
    assert_eq!(ledger.commitments.leaf(0), tx.outputs[0].commitment());
}

/// An opened proof counts wei brought in: as a plain transaction's it would mint them from nothing. Its claim is
/// another, and no leaf of the transaction alone lifts beside it.
#[test]
fn an_opened_proof_is_no_plain_transactions() {
    let ledger = Ledger::default();
    let tx = bringing(&ledger, word(0xb0), 9, 20);
    let proof = prove_opened(&tx, &DOMAIN, &BLIND, &mut StdRng::seed_from_u64(3)).unwrap();
    assert_ne!(proof.claim(), proof.published.claim(&DOMAIN));
    let (leaf, _) = prove_leaf(&ledger, &Message::Witnessed(proof.published), &DOMAIN).expect("the message applies");
    assert!(lift(&leaf, Some(&proof), 1).is_err(), "a plain leaf does not lift beside an opened proof");
    // Opening a commitment of another blind, or holding other wei, names another claim.
    let other = Commitment { origin: origin(), value: aseity::number(9), c: tx.published().private_commitment(&[0x0c; 32]) };
    let (leaf, _) = prove_leaf(&ledger, &Message::Opened { commitment: other, published: proof.published }, &DOMAIN).unwrap();
    assert!(lift(&leaf, Some(&proof), 1).is_err(), "another commitment's leaf does not lift beside it");
    let more = Commitment { value: aseity::number(10), c: proof.opens.unwrap().0, ..other };
    let (leaf, _) = prove_leaf(&ledger, &Message::Opened { commitment: more, published: proof.published }, &DOMAIN).unwrap();
    assert!(lift(&leaf, Some(&proof), 1).is_err(), "a commitment of other wei's leaf does not lift beside it");
}

/// A commitment no transaction opens, an empty first stream and 32 bytes, is taken alone: no deposit, whatever the 32
/// bytes are, and its wei paid back. A commitment of more wei than a note holds is never opened.
#[test]
fn an_unopened_commitment_is_refunded() {
    let mut ledger = Ledger::default();
    let c = word(0xcc);
    let message = Message::Queued { first: vec![], second: c.to_vec(), origin: origin(), value: aseity::number(5) };
    let (leaf, _) = prove_leaf(&ledger, &message, &DOMAIN).expect("it is consumed");
    leaf.verify(&mut ledger).expect("the leaf verifies");
    assert_eq!(ledger.count, 0, "it makes no note");
    assert_eq!(ledger.standard.outbox.owed, vec![(origin(), aseity::number(5))]);

    let tx = bringing(&ledger, word(0xb0), 9, 30);
    let mut huge = aseity::number(9);
    huge[0] = 1;
    let commitment = Commitment { origin: origin(), value: huge, c: tx.published().private_commitment(&BLIND) };
    let mut after = ledger.clone();
    assert_eq!(
        Message::Opened { commitment, published: tx.published() }.consume(&mut after, &DOMAIN),
        Err(Refusal::Deposit)
    );
}

/// Every cell the opened path is told that its ends and claim depend on is bound: changed, the leaf refuses to prove
/// the honest ends and claim. The commitment `c`, the queued entry's account and wei, the reveal's entry, and the
/// path bit itself.
#[test]
fn every_cell_the_opened_path_is_told_is_bound() {
    let ledger = Ledger::default();
    let tx = bringing(&ledger, word(0xb0), 9, 40);
    let proof = prove_opened(&tx, &DOMAIN, &BLIND, &mut StdRng::seed_from_u64(5)).unwrap();
    let commitment = Commitment { origin: origin(), value: aseity::number(9), c: proof.opens.unwrap().0 };
    let message = Message::Opened { commitment, published: proof.published };
    let (ends, claim, streams) = shieldedapp::leaf_witness(&ledger, &message, &DOMAIN).unwrap();
    let refusal = |streams: &shieldedapp::Streams| {
        shieldedapp::app().claim_leaf_refusal::<lean_vm_core::StableProver>(&DOMAIN, ends, claim, shieldedapp::to_witness(streams.clone()))
    };
    assert_eq!(refusal(&streams), None, "the honest witness proves");
    let mut tried = 0;
    for name in ["sh_open_c", "as_entry", "as_from", "sh_opens"] {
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
