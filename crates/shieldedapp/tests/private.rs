//! A shielded transaction that brings in wei through the vault: its private commitment puts the wei in the
//! standard's escrow, and its reveal, an entry of a posted batch, claims that wei into its balance, the note it makes
//! hiding whose it is. Its tags are the standard's, as a posted spend's are. A reveal whose escrow's entry is not
//! there is refused, the refusal proven; a commitment no reveal claims waits until its poster cancels it.

mod common;

use aseity::posted::Verdict;
use common::*;
use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, Reveal, Spend, Transaction, Unapplied, Word};
use shieldedapp::{
    Message, Streams, leaf_streams_on, output_for, prove_reveal, prove_reveal_credential, prove_spend, reveal_program,
    reveal_streams,
};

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
    Message::Queued { first: aseity::CANCEL.to_vec(), second: aseity::index_word(index).to_vec(), origin: from, value: aseity::ZERO }
}

fn anchored() -> Ledger {
    let mut ledger = Ledger::default();
    primed(&mut ledger, 1, T0);
    ledger
}

/// A batch of `entries` consumed through leaves, each proven and checked as an observer does.
fn settled(ledger: &mut Ledger, id: u8, entries: &[aseity::posted::Entry]) {
    for message in batch(id, T0 + 30, Verdict::Accepted, entries) {
        settle(ledger, &message);
    }
}

/// What each of `entries` comes to in one batch, by the reference.
fn outcomes(ledger: &Ledger, entries: &[aseity::posted::Entry]) -> Vec<Option<Unapplied>> {
    let mut after = ledger.clone();
    let messages = batch(9, T0 + 30, Verdict::Accepted, entries);
    messages[0].consume(&mut after, &domain());
    entries.iter().map(|e| after.take_entry(e, &mut aseity::Hints::default()).unapplied).collect()
}

#[test]
fn a_reveal_claims_its_escrowed_wei() {
    hub::unified_guest();
    let mut ledger = anchored();
    let bob = word(0xb0);
    let tx = bringing(&ledger, bob, 9, 10);
    tx.check().expect("the deposit balances the note");
    assert!(prove_spend(&tx, &mut StdRng::seed_from_u64(1)).is_err(), "only a reveal brings wei in");
    let proof = prove_reveal(&tx, &BLIND, 0, &mut StdRng::seed_from_u64(2)).expect("it proves");
    assert!(proof.verify());
    let c = proof.reveal.c;
    assert_eq!(c, tx.published().private_commitment(&BLIND));
    let entry = proof.entry();
    assert_eq!((entry.kind, entry.pid), (shielded::REVEAL, reveal_program().id()));
    let (node, stats) = proof.node(shieldedapp::LOG_INV_RATE).expect("the message node proves");
    println!("reveal's message node: {} cycles", stats.cycles);
    assert!(node.verify());
    assert_eq!(node.claim.word(), hub::posted::message_word(PLACE.machine, shielded::REVEAL, &reveal_program().id(), &entry.outputs));

    // The commitment, holding 9 wei, goes into the escrow; other messages follow it before the reveal comes.
    settle(&mut ledger, &committed(c, origin(), 9));
    assert_eq!(ledger.held(), aseity::number(9));
    assert_eq!(ledger.escrowed(&c, 0), Some(aseity::number(9)));
    settle(&mut ledger, &Message::Queued { first: b"between".to_vec(), second: vec![], origin: origin(), value: aseity::ZERO });
    settle(&mut ledger, &committed(word(0xcc), origin(), 4));

    settled(&mut ledger, 2, &[entry]);
    assert_eq!(ledger.held(), aseity::number(13), "the machine holds the wei, in a note no one sees the owner of");
    assert_eq!(ledger.escrowed(&c, 0), None, "the entry is claimed");
    assert_eq!(ledger.escrowed(&word(0xcc), 1), Some(aseity::number(4)), "another entry waits");
    assert_eq!(ledger.standard.outbox.exits(), 0);
    assert_eq!(ledger.commitments.leaf(0), tx.outputs[0].commitment());
    // Its tags are the standard's: spent once, they are spent for a posted spend too.
    assert!(tx.tags().iter().all(|t| ledger.standard.tags.contains(t)));
}

/// A reveal whose entry number names no entry, whose escrow's entry is under another commitment or holds other wei,
/// or is claimed already, is refused, and the leaf proves why.
#[test]
fn a_reveal_its_escrow_does_not_hold_is_refused() {
    let mut ledger = anchored();
    let tx = bringing(&ledger, word(0xb0), 9, 20);
    let pid = reveal_program().id();
    let right = tx.reveal(&BLIND, 1);
    settle(&mut ledger, &committed(word(0xcc), origin(), 9));
    settle(&mut ledger, &committed(right.c, origin(), 9));
    let far = Reveal { index: [0xff; 32], ..right };
    let other = tx.reveal(&BLIND, 0);
    let greedy = Reveal { deposit: aseity::number(10), ..right };
    let entries: Vec<_> = [far, other, greedy].iter().map(|r| tx.reveal_entry(&pid, r)).collect();
    assert_eq!(outcomes(&ledger, &entries), [Some(Unapplied::Index), Some(Unapplied::Escrow), Some(Unapplied::Escrow)]);
    settled(&mut ledger, 2, &entries);
    assert_eq!(ledger.escrowed(&right.c, 1), Some(aseity::number(9)), "the entry waits");
    assert!(tx.tags().iter().all(|t| !ledger.standard.tags.contains(t)), "a refused reveal spends no tag");
    settled(&mut ledger, 3, &[tx.reveal_entry(&pid, &right)]);
    assert_eq!(ledger.escrowed(&right.c, 1), None);
    // Another reveal of the claimed entry: its leaf is cleared.
    let again = bringing(&ledger, word(0xb0), 9, 30);
    let named = Reveal { c: right.c, ..again.reveal(&BLIND, 1) };
    let late = again.reveal_entry(&pid, &named);
    assert_eq!(outcomes(&ledger, std::slice::from_ref(&late)), [Some(Unapplied::Escrow)]);
    settled(&mut ledger, 4, &[late]);
}

/// Every reason a reveal may be refused for, claimed of one that applies, is refused by a check; and a reveal refused
/// for its entry, claimed applied, is refused by a check.
#[test]
fn no_reason_refuses_a_reveal_that_applies_and_none_applies_one_refused() {
    let mut ledger = anchored();
    let tx = bringing(&ledger, word(0xb0), 9, 40);
    let pid = reveal_program().id();
    let right = tx.reveal(&BLIND, 0);
    committed(right.c, origin(), 9).consume(&mut ledger, &domain());
    let good = tx.reveal_entry(&pid, &right);
    let far = tx.reveal_entry(&pid, &Reveal { index: [0xff; 32], ..right });
    let greedy = tx.reveal_entry(&pid, &Reveal { deposit: aseity::number(10), ..right });
    let messages = batch(2, T0 + 30, Verdict::Accepted, &[good.clone(), far.clone(), greedy.clone()]);
    let mut at = ledger.clone();
    messages[0].consume(&mut at, &domain());
    let applied_streams = leaf_streams_on(&at, &messages[1], &domain());
    // Applies: every reason claimed is refused.
    let mut refused = at.clone();
    refused.standard.take_entry(&good, &shielded::RULES, false, &mut aseity::Hints::default());
    let published = shielded::Published::from_message(&good.payload[..shielded::MESSAGE_BYTES]).unwrap();
    let held = at.history.leaf(published.slot);
    let leaf = at.standard.escrow.leaf(0);
    let (s0, o0, v0) = at.standard.escrow.entries[0].unwrap();
    let pre: Vec<_> = [s0, o0, v0].iter().flat_map(|w| [cell(&w[..16]), cell(&w[16..])]).collect();
    for reason in 0..8 {
        let forged = replaced(&applied_streams, "sh_outcome", vec![vec![cell(&coins::cell(0))]]);
        let forged = replaced(&forged, "sh_reason", vec![vec![gpow(reason)]]);
        let forged = replaced(&forged, "sh_hist_other", vec![vec![cell(&held[..16]), cell(&held[16..])]]);
        let forged = replaced(&forged, "sh_differ", vec![vec![cell(&coins::cell(0)), cell(&coins::cell(1))]]);
        let forged = replaced(&forged, "as_eleaf", vec![vec![cell(&leaf[..16]), cell(&leaf[16..])]]);
        let forged = replaced(&forged, "as_epre", vec![pre.clone()]);
        let forged = replaced(&forged, "as_ediff", vec![vec![gpow(0), cell(&coins::cell(1))]]);
        let why = refused_by_a_check(&forged, ends(&at, &refused));
        println!("reason {reason} claimed of a reveal that applies: {why}");
    }
    // Refused: claimed applied, each is refused. It is told what the applied reveal was told.
    for (k, entry) in [far, greedy].iter().enumerate() {
        let mut mid = at.clone();
        let consumed = mid.take_entry(entry, &mut aseity::Hints::default());
        assert!(consumed.unapplied.is_some());
        let honest: Streams = leaf_streams_on(&at, &messages[2 + k], &domain());
        let mut forged = replaced(&honest, "sh_outcome", vec![vec![cell(&coins::cell(1))]]);
        for (name, held) in &applied_streams {
            if !forged.iter().any(|(n, _)| n == name) {
                forged.push((name.clone(), held.clone()));
            }
        }
        let why = refused_by_a_check(&forged, ends(&at, &mid));
        println!("{:?} claimed applied: {why}", consumed.unapplied);
    }
}

/// A reveal's second input is worth nothing: told one that is worth something, the program refuses.
#[test]
fn a_reveals_second_input_is_worth_nothing() {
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
    assert!(prove_reveal(&tx, &BLIND, 0, &mut StdRng::seed_from_u64(6)).is_err());
    let outputs = keccak256::hash(&tx.reveal_outputs(&tx.reveal(&BLIND, 0)).bytes());
    let refused = prove_reveal_credential(&outputs, reveal_streams(&tx, &BLIND, 0), &mut StdRng::seed_from_u64(6));
    assert!(refused.is_err(), "the program refuses a second input worth something");
}

#[test]
fn a_commitment_waits_until_its_poster_cancels_it() {
    let mut ledger = anchored();
    let c = word(0xcc);
    settle(&mut ledger, &committed(c, origin(), 5));
    assert_eq!(ledger.count, 0, "it makes no note");
    assert_eq!(ledger.standard.outbox.exits(), 0, "nothing is paid back yet");
    assert_eq!(ledger.escrowed(&c, 0), Some(aseity::number(5)));

    let eve = aseity::address(&[0xe5; 20]);
    settle(&mut ledger, &cancel(0, eve));
    assert_eq!(ledger.escrowed(&c, 0), Some(aseity::number(5)), "another account's cancel does nothing");
    settle(&mut ledger, &cancel(0, origin()));
    assert_eq!(ledger.escrowed(&c, 0), None);
    assert_eq!(ledger.standard.outbox.owed, vec![(origin(), aseity::number(5))]);
    assert_eq!(ledger.held(), aseity::ZERO);

    // Wei too much for a note: no reveal claims it, and it waits for its cancel.
    let tx = bringing(&ledger, word(0xb0), 9, 30);
    let mine = tx.reveal(&BLIND, 1);
    let mut huge = aseity::number(9);
    huge[0] = 1;
    ledger.take(&domain(), aseity::Entry::Queued { origin: origin(), value: huge }, b"", &mine.c);
    let entry = tx.reveal_entry(&reveal_program().id(), &mine);
    assert_eq!(outcomes(&ledger, &[entry]), [Some(Unapplied::Escrow)]);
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
    let (spend_pid, reveal_pid) = (shieldedapp::spend_program().id(), reveal_program().id());
    let run = |ledger: &mut Ledger, id: u8, entries: &[aseity::posted::Entry]| {
        for message in batch(id, T0 + 30, Verdict::Accepted, entries) {
            message.consume(ledger, &domain());
        }
    };
    // Revealed first: the posted spend of the same note is refused by the standard.
    let mut revealed = ledger.clone();
    let opened = spend(&revealed, 2, 10);
    let reveal = opened.reveal(&BLIND, 0);
    committed(reveal.c, origin(), 2).consume(&mut revealed, &domain());
    run(&mut revealed, 2, &[opened.reveal_entry(&reveal_pid, &reveal)]);
    assert_eq!(revealed.count, ledger.count + 2, "the reveal applies");
    let posted = spend(&revealed, 0, 20).entry(&spend_pid);
    let mut after = revealed.clone();
    run(&mut after, 3, &[posted]);
    assert_eq!(after.count, revealed.count, "the posted spend is refused");
    // Posted first: the reveal of the same note is refused.
    let mut first = ledger.clone();
    let posted = spend(&first, 0, 30).entry(&spend_pid);
    run(&mut first, 2, &[posted]);
    assert_eq!(first.count, ledger.count + 2, "the posted spend applies");
    let opened = spend(&first, 2, 40);
    let reveal = opened.reveal(&BLIND, 0);
    committed(reveal.c, origin(), 2).consume(&mut first, &domain());
    let mut late = first.clone();
    run(&mut late, 3, &[opened.reveal_entry(&reveal_pid, &reveal)]);
    assert_eq!(late.count, first.count, "the reveal is refused");
    assert!(late.escrowed(&reveal.c, 0).is_some(), "its entry waits");
}
