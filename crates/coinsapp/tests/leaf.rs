//! The coins leaf against the reference machine: what the reference computes the leaf proves. Every message a poster
//! can send has an outcome the leaf proves, the reference's: a message no proof could pass would stop the machine for
//! good. Transfers and withdrawals are entries of posted batches; deposits and refunds go through the vault.
mod common;

use aseity::posted::Verdict;
use aseity::{Refusal, address, exit_leaf, number};
use coins::{Ledger, Outcome, Place, RULES, SPENT, Transfer, Why, mint, mint_id};
use coinsapp::witness::{self, Message};
use common::*;

/// Deposits make coins of the wei they hold, which a transfer spends; posted again, verbatim, the standard refuses
/// it as spent.
#[test]
fn deposits_and_a_transfer_prove() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let mut ledger = Ledger::default();
    println!("no messages: {} cycles", post(&mut ledger, &[]).0);
    // Two deposits of 100 wei, the second with a second stream the machine ignores.
    let (one, two) = (mint_id(&a, &salt(1)), mint_id(&a, &salt(2)));
    let (cycles, said) = post(&mut ledger, &[deposit(&a, 1, 100), paid(&mint(&a, &salt(2)), b"ignored", 100)]);
    println!("two deposits: {cycles} cycles");
    assert_eq!(said, [Outcome::Deposited { id: one }, Outcome::Deposited { id: two }]);
    // Both coins, 130 of their 200 to Bob, in a batch that a rejected one primes.
    let transfer = Transfer::send([one, two], b, number(130));
    let [to_bob, change] = transfer.outputs(&domain(), &a);
    let sent = entry(&transfer, &ALICE, 1);
    let (cycles, said) = post_batch(&mut ledger, std::slice::from_ref(&sent));
    println!("a priming batch and a batch of one transfer: {cycles} cycles");
    assert_eq!(said, [Outcome::Sent { spent: vec![one, two], paid: Some(to_bob), change: Some(change) }]);
    assert_eq!(ledger.owned(&b), vec![(to_bob, number(130))]);
    assert_eq!(ledger.owned(&a), vec![(change, number(70))]);
    assert!(ledger.standard.tags.contains(&PLACE.tag(&ALICE, &[1; 32])));
    // The replay.
    let root = ledger.tree.root();
    let (_, said) = post_batch(&mut ledger, &[sent]);
    assert_eq!(said, [Outcome::Refused(Refusal::Spent)]);
    assert_eq!(ledger.tree.root(), root);
}

/// The fix the ids are for, in proof: a transfer that spends another's change, consumed first, does nothing and spends
/// no tag, and the same entry posted again spends the change.
#[test]
fn a_transfer_ahead_of_its_coins_proves_and_waits() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let mut ledger = holding(&[(0, coin(a, 100))], &[]);
    let first = pay(0, 0, b, 30);
    let [_, change] = first.outputs(&domain(), &a);
    let second = Transfer::send([change; 2], b, number(50));
    let (t1, t2) = (entry(&first, &ALICE, 1), entry(&second, &ALICE, 2));
    let messages = batches(&ledger, &[&[t2.clone(), t1], &[t2]]);
    let (cycles, said) = post(&mut ledger, &messages);
    println!("two batches, three transfers: {cycles} cycles");
    assert_eq!(said[0], nothing(Why::Absent));
    assert!(matches!(said[1], Outcome::Sent { .. }) && matches!(said[2], Outcome::Sent { .. }));
    assert_eq!(ledger.owned(&a), vec![(second.outputs(&domain(), &a)[1], number(20))]);
    assert_eq!(ledger.standard.tags.slots(), 3, "the head and two tags, the second spent once");
}

/// An id is used once: a deposit under a used id is paid back, and a transfer that would make a coin under one does
/// nothing.
#[test]
fn used_ids_make_no_coins() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let transfer = pay(0, 0, b, 30);
    let [to_bob, _] = transfer.outputs(&domain(), &a);
    let mut ledger = holding(&[(0, coin(a, 100))], &[]);
    ledger.tree.set(&to_bob, SPENT);
    let mut messages = vec![deposit(&a, 1, 100), deposit(&a, 1, 7)];
    messages.extend(batch(&ledger, &[entry(&transfer, &ALICE, 1)]));
    let (_, said) = post(&mut ledger, &messages);
    assert_eq!(
        said,
        [Outcome::Deposited { id: mint_id(&a, &salt(1)) }, Outcome::Refunded { why: Why::Used, exit: 0 }, nothing(Why::Used)]
    );
    assert_eq!(ledger.standard.outbox.leaves, [exit_leaf(&address(&ALICE_L1), &number(7))]);
}

/// Messages through the vault of no kind change nothing but the inbox, or pay back what they hold; an old transfer's
/// bytes are such a message.
#[test]
fn streams_of_no_kind_do_nothing() {
    let a = key(&ALICE);
    let mut ledger = holding(&[(0, coin(a, 100))], &[]);
    let root = ledger.tree.root();
    let mut kind_one = mint(&a, &salt(1));
    kind_one[0] = 1;
    let messages = vec![
        unpaid(&noise(8, 1), b""),
        unpaid(&noise(1, 176), &noise(2, 5_696)),
        unpaid(&noise(3, 64), b""),
        unpaid(&noise(4, 3_000), &noise(5, 17)),
        unpaid(&kind_one, b""),
        paid(&noise(6, 100), b"", 0),
        paid(&noise(7, 176), b"", 9),
        paid(&kind_one, b"", 11),
    ];
    let (cycles, said) = post(&mut ledger, &messages);
    println!("eight messages of no kind: {cycles} cycles");
    assert_eq!(
        said,
        [
            nothing(Why::Shape),
            nothing(Why::Shape),
            nothing(Why::Kind),
            nothing(Why::Shape),
            nothing(Why::Kind),
            nothing(Why::Shape),
            Outcome::Refunded { why: Why::Shape, exit: 0 },
            Outcome::Refunded { why: Why::Kind, exit: 1 },
        ]
    );
    assert_eq!(ledger.tree.root(), root);
}

/// A transfer that fails any one check does nothing and spends no tag: an entry of another kind or length, outputs
/// with no key or two tags, a first cell of no kind, coins never made or spent, another key's coins (a credential of
/// another secret discloses another key, and of another machine another again), and more than they hold.
#[test]
fn transfers_that_fail_one_check_do_nothing() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let mut ledger = holding(&[(0, coin(a, 100)), (1, coin(a, 50)), (2, coin(b, 10))], &[3]);
    let good = pay(0, 1, b, 120);
    let mut other_kind = entry(&good, &ALICE, 1);
    other_kind.kind = 2;
    let mut short = entry(&good, &ALICE, 2);
    short.payload.pop();
    let mut long = entry(&good, &ALICE, 3);
    long.payload.push(0);
    let mut keyless = entry(&good, &ALICE, 4);
    keyless.outputs.truncate(keyless.outputs.len() - 32);
    let mut two_tags = entry(&good, &ALICE, 5);
    let read = aseity::posted::Outputs::read(&two_tags.outputs).unwrap();
    two_tags.outputs = aseity::posted::Outputs { tags: vec![[4; 32], [5; 32]], key: None, ..read }.bytes();
    let mut kind_three = good;
    kind_three.kind = 3;
    let mut kind_zero = good;
    kind_zero.kind = 0;
    let mut foreign = entry(&good, &ALICE, 13);
    let elsewhere = Place { machine: 3, ..PLACE };
    foreign.outputs = good.credential(&elsewhere, &ALICE, &[13; 32], expiry()).bytes();
    let entries = [
        other_kind,
        short,
        long,
        keyless,
        two_tags,
        entry(&kind_three, &ALICE, 6),
        entry(&kind_zero, &ALICE, 7),
        entry(&pay(9, 0, b, 1), &ALICE, 8),
        entry(&pay(3, 3, b, 1), &ALICE, 9),
        entry(&good, &BOB, 10),
        entry(&pay(0, 2, b, 1), &ALICE, 11),
        entry(&pay(0, 1, b, 151), &ALICE, 12),
        foreign,
    ];
    let root = ledger.tree.root();
    let (cycles, said) = post_batch(&mut ledger, &entries);
    println!("a batch of {} transfers that fail: {cycles} cycles", entries.len());
    let whys = [
        Why::Kind,
        Why::Shape,
        Why::Shape,
        Why::Credential,
        Why::Credential,
        Why::Kind,
        Why::Kind,
        Why::Absent,
        Why::Absent,
        Why::Owner,
        Why::Owner,
        Why::Amount,
        Why::Owner,
    ];
    assert_eq!(said, whys.map(nothing));
    assert_eq!(ledger.tree.root(), root);
    assert_eq!(ledger.standard.tags.slots(), 1, "no tag spent");
}

/// The edges of a transfer: all of the coins and no change, none of them and all change, one coin named twice,
/// values past 2^128, and two coins whose sum wraps past 2^256, as the guest adds.
#[test]
fn transfers_at_the_edges_pass() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let big = coins::Coin { owner: a, value: wide(200, 5) };
    let top = coins::Coin { owner: a, value: MAX };
    let mut ledger = holding(&[(0, coin(a, 100)), (1, big), (2, top), (3, coin(a, 1)), (4, coin(a, 9))], &[]);
    let all = pay(0, 0, b, 100);
    let none = pay(4, 4, b, 0);
    let wide_pay = Transfer::send([id(1); 2], b, wide(199, 0));
    let wrap = pay(2, 3, b, 0);
    let entries = [entry(&all, &ALICE, 1), entry(&none, &ALICE, 2), entry(&wide_pay, &ALICE, 3), entry(&wrap, &ALICE, 4)];
    let (_, said) = post_batch(&mut ledger, &entries);
    let [all_paid, _] = all.outputs(&domain(), &a);
    let [_, none_change] = none.outputs(&domain(), &a);
    let [wide_paid, wide_change] = wide_pay.outputs(&domain(), &a);
    assert_eq!(
        said,
        [
            Outcome::Sent { spent: vec![id(0)], paid: Some(all_paid), change: None },
            Outcome::Sent { spent: vec![id(4)], paid: None, change: Some(none_change) },
            Outcome::Sent { spent: vec![id(1)], paid: Some(wide_paid), change: Some(wide_change) },
            Outcome::Sent { spent: vec![id(2), id(3)], paid: None, change: None },
        ]
    );
    assert!(ledger.owned(&a).contains(&(wide_change, aseity::sub(&wide(200, 5), &wide(199, 0)).unwrap())));
}

/// A withdrawal pays an exit to its account, its change the owner's; one that fails a check does nothing, and one
/// the purse cannot pay (its coin backed by no wei, a test's state) is refused as an outbox that has no room.
#[test]
fn withdrawals_pay_exits_or_do_nothing() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let mut ledger = holding(&[(0, coin(a, 1000))], &[]);
    post(&mut ledger, &[deposit(&a, 1, 100), deposit(&b, 2, 10)]);
    let (one, bobs) = (mint_id(&a, &salt(1)), mint_id(&b, &salt(2)));
    assert_eq!(ledger.standard.held, number(110));
    let first = Transfer::withdraw([one; 2], &ALICE_L1, number(60));
    let [_, change] = first.outputs(&domain(), &a);
    let second = Transfer::withdraw([change; 2], &BOB_L1, number(40));
    let draw = |coins: coins::Id, amount: u128| Transfer::withdraw([coins; 2], &BOB_L1, number(amount));
    let cases: Vec<(&str, aseity::posted::Entry, Outcome)> = vec![
        ("60 of 100", entry(&first, &ALICE, 1), Outcome::Withdrawn { spent: vec![one], change: Some(change), exit: 0 }),
        ("all of the change", entry(&second, &ALICE, 2), Outcome::Withdrawn { spent: vec![change], change: None, exit: 1 }),
        ("one over", entry(&draw(bobs, 11), &BOB, 3), nothing(Why::Amount)),
        ("Bob's coin, Alice's key", entry(&draw(bobs, 1), &ALICE, 4), nothing(Why::Owner)),
        ("a coin withdrawn", entry(&draw(one, 1), &ALICE, 5), nothing(Why::Absent)),
        ("more than the purse holds", entry(&draw(id(0), 1000), &ALICE, 6), nothing(Why::Full)),
    ];
    let entries: Vec<_> = cases.iter().map(|(_, e, _)| e.clone()).collect();
    let (cycles, said) = post_batch(&mut ledger, &entries);
    println!("a batch of six withdrawals: {cycles} cycles");
    for ((what, _, want), got) in cases.iter().zip(&said) {
        assert_eq!(got, want, "{what}");
    }
    assert_eq!(
        ledger.standard.outbox.leaves,
        [exit_leaf(&address(&ALICE_L1), &number(60)), exit_leaf(&address(&BOB_L1), &number(40))]
    );
    assert_eq!(ledger.standard.held, number(10));
    assert_eq!(ledger.owned(&a), vec![(id(0), number(1000))]);
}

/// A leaf may end inside an open batch: it states the unsettled inbox, and the next leaf takes the batch's last entry
/// and states the inbox word.
#[test]
fn a_leaf_can_end_inside_an_open_batch() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let mut ledger = holding(&[(0, coin(a, 100)), (1, coin(a, 50))], &[]);
    let (t0, t1) = (entry(&pay(0, 0, b, 1), &ALICE, 1), entry(&pay(1, 1, b, 2), &ALICE, 2));
    let mut messages = batch(&ledger, &[t0, t1]);
    let last = messages.pop().unwrap();
    let leaf = witness::leaf_of(&mut ledger, &domain(), &messages);
    assert!(ledger.standard.cursor.is_open());
    assert_eq!(leaf.inbox, aseity::unsettled(&ledger.standard.inbox_word()));
    proves(&domain(), ends(&leaf), leaf.streams).expect("a leaf inside a batch proves");
    let (_, said) = post(&mut ledger, &[last]);
    assert!(matches!(said[0], Outcome::Sent { .. }));
    assert!(!ledger.standard.cursor.is_open());
    assert_eq!(ledger.inbox(), ledger.standard.inbox_word());
}

/// A rejected batch is one message: its entries are never consumed, and nothing moves but the inbox and the latest
/// batch end.
#[test]
fn a_rejected_batch_moves_no_coins() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let mut ledger = holding(&[(0, coin(a, 100))], &[]);
    let t = entry(&pay(0, 0, b, 1), &ALICE, 1);
    let e_m = aseity::posted::entries_step(&[0; 32], &t.hash());
    let root = ledger.tree.root();
    post(&mut ledger, &[Message::Marker { batch: [7; 32], e_m, time: T0, verdict: Verdict::Rejected }]);
    assert_eq!(ledger.tree.root(), root);
    assert_eq!(ledger.standard.end, T0 >> RULES.epoch_log);
}
