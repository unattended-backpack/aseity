//! A shielded transaction posted through the vault: its private commitment puts wei in the standard's escrow, and
//! the transaction that reveals it, at the tip of the run whenever it comes, claims that wei into its balance, the
//! note it makes hiding whose it is. A commitment no transaction reveals waits until its poster cancels it.

use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, Refusal, Spend, Transaction, Word};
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
    let (leaf, _) = prove_leaf(ledger, message, &DOMAIN).expect("it is consumed");
    leaf.verify(ledger).expect("the leaf verifies");
}

#[test]
fn a_transaction_through_the_vault_claims_its_escrowed_wei() {
    let mut ledger = Ledger::default();
    let bob = word(0xb0);
    let tx = bringing(&ledger, bob, 9, 10);
    tx.check().expect("the deposit balances the note");
    assert!(prove_transaction(&tx, &DOMAIN, &mut StdRng::seed_from_u64(1)).is_err(), "only a reveal brings wei in");
    // Told the deposit without an opening, the program itself refuses: no plain claim brings wei in.
    let plain = tx.published().claim(&DOMAIN);
    assert!(prove_claim(&DOMAIN, &plain, proof_streams(&tx, None), &mut StdRng::seed_from_u64(4)).is_err());
    let proof = prove_opened(&tx, &DOMAIN, &BLIND, &mut StdRng::seed_from_u64(2)).expect("it proves");
    assert!(proof.verify());
    let (c, deposit) = proof.opens.unwrap();
    assert_eq!((c, deposit), (tx.published().private_commitment(&BLIND), 9));

    // The commitment, holding 9 wei, goes into the escrow; other messages follow it before the reveal comes.
    proven(&mut ledger, &committed(c, origin(), 9));
    assert_eq!(ledger.held(), aseity::number(9));
    assert_eq!(ledger.escrowed(&c, 0), Some(aseity::number(9)));
    proven(&mut ledger, &Message::Whole { first: b"between".to_vec(), second: vec![] });
    proven(&mut ledger, &committed(word(0xcc), origin(), 4));

    // The reveal, at the tip.
    let message = Message::Revealed { c, index: 0, published: proof.published };
    let (leaf, stats) = prove_leaf(&ledger, &message, &DOMAIN).expect("the reveal is consumed");
    println!("leaf of the reveal: {} cycles", stats.cycles);
    assert_eq!(leaf.proof.claim, Some(proof.claim()));
    lift(&leaf, Some(&proof), 1).expect("the leaf lifts beside the opened proof");
    let before = ledger.clone();
    leaf.verify(&mut ledger).expect("the leaf verifies");
    assert_eq!(ledger.held(), aseity::number(13), "the machine holds the wei, in a note no one sees the owner of");
    assert_eq!(ledger.escrowed(&c, 0), None, "the entry is claimed");
    assert_eq!(ledger.escrowed(&word(0xcc), 1), Some(aseity::number(4)), "another entry waits");
    assert_eq!(ledger.standard.outbox.exits(), 0);
    let reveal = aseity::Entry::Reveal { c, index: 0 }.commitment(&coins::flat(&proof.published.message()), &[0; 32]);
    assert_eq!(ledger.accumulator(), aseity::h(&before.accumulator(), &reveal));
    assert_eq!(ledger.commitments.leaf(0), tx.outputs[0].commitment());
    // Claimed once: the same reveal again claims nothing.
    assert_eq!(message.consume(&mut ledger.clone(), &DOMAIN), Err(Refusal::NoEntry));
}

/// An opened proof counts wei brought in: as a plain transaction's it would mint them from nothing. Its claim is
/// another, and no leaf of the transaction alone lifts beside it.
#[test]
fn an_opened_proof_is_no_plain_transactions() {
    let mut ledger = Ledger::default();
    let tx = bringing(&ledger, word(0xb0), 9, 20);
    let proof = prove_opened(&tx, &DOMAIN, &BLIND, &mut StdRng::seed_from_u64(3)).unwrap();
    assert_ne!(proof.claim(), proof.published.claim(&DOMAIN));
    let (leaf, _) = prove_leaf(&ledger, &Message::Witnessed(proof.published), &DOMAIN).expect("the message applies");
    assert!(lift(&leaf, Some(&proof), 1).is_err(), "a plain leaf does not lift beside an opened proof");
    // Revealing a commitment of another blind, or one holding other wei, names another claim.
    let other = tx.published().private_commitment(&[0x0c; 32]);
    let mut more = ledger.clone();
    proven(&mut ledger, &committed(other, origin(), 9));
    let (leaf, _) = prove_leaf(&ledger, &Message::Revealed { c: other, index: 0, published: proof.published }, &DOMAIN).unwrap();
    assert!(lift(&leaf, Some(&proof), 1).is_err(), "another commitment's leaf does not lift beside it");
    let c = proof.opens.unwrap().0;
    proven(&mut more, &committed(c, origin(), 10));
    let (leaf, _) = prove_leaf(&more, &Message::Revealed { c, index: 0, published: proof.published }, &DOMAIN).unwrap();
    assert!(lift(&leaf, Some(&proof), 1).is_err(), "a commitment of other wei's leaf does not lift beside it");
}

/// A commitment no transaction reveals, an empty first stream and 32 bytes, waits in the escrow: no deposit, whatever
/// the 32 bytes are, and no refund. Its poster's cancel pays it back; anyone else's cancel does nothing. A reveal of no
/// entry, or of one holding more wei than a note, is consumed by no leaf.
#[test]
fn a_commitment_waits_until_its_poster_cancels_it() {
    let mut ledger = Ledger::default();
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
    assert_eq!(revealed.consume(&mut ledger.clone(), &DOMAIN), Err(Refusal::NoEntry));
    let mut huge = aseity::number(9);
    huge[0] = 1;
    let mut after = ledger.clone();
    after.take(&DOMAIN, aseity::Entry::Queued { origin: origin(), value: huge }, b"", &mine);
    assert_eq!(revealed.consume(&mut after, &DOMAIN), Err(Refusal::Deposit));
}

/// Every cell the reveal's path is told that its ends and claim depend on is bound: changed, the leaf refuses to prove
/// the honest ends and claim. The commitment `c`, the entry the reveal names, the escrow's account, wei and path, and
/// the path bit itself.
#[test]
fn every_cell_the_reveal_is_told_is_bound() {
    let mut ledger = Ledger::default();
    let tx = bringing(&ledger, word(0xb0), 9, 40);
    let proof = prove_opened(&tx, &DOMAIN, &BLIND, &mut StdRng::seed_from_u64(5)).unwrap();
    let c = proof.opens.unwrap().0;
    proven(&mut ledger, &committed(word(0xcc), origin(), 3));
    proven(&mut ledger, &committed(c, origin(), 9));
    let message = Message::Revealed { c, index: 1, published: proof.published };
    let (ends, claim, streams) = shieldedapp::leaf_witness(&ledger, &message, &DOMAIN).unwrap();
    let refusal = |streams: &shieldedapp::Streams| {
        shieldedapp::app().claim_leaf_refusal::<lean_vm_core::StableProver>(&DOMAIN, ends, claim, shieldedapp::to_witness(streams.clone()))
    };
    assert_eq!(refusal(&streams), None, "the honest witness proves");
    let mut tried = 0;
    for name in ["sh_open_c", "as_eindex", "as_efrom", "as_epath", "sh_opens"] {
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
