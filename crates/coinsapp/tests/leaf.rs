//! The coins leaf against the reference machine: what the reference computes the leaf proves, and nothing else.
//!
//! Three things are held here. Every message a poster can send has an outcome the leaf proves, the reference's
//! (a message no proof could pass would stop the machine for good). A posted signature is accepted exactly when
//! upstream's `lean_sphincs::verify` accepts it. And the outcome is the prover's to compute, not to choose: a
//! transfer, a withdrawal or a deposit that passes cannot be proven as one that does nothing, nor the reverse, nor
//! can any one cell the leaf is told be another.
use aseity::{Entry, Hints, address, exit_leaf, number};
use coins::{Coin, Id, Key, Ledger, Outcome, Posting, SIGNATURE_BYTES, SIGNATURE_TAILS, SPENT, Transfer, Why, Word, cell, flat, mint, mint_id, public_key};
use coinsapp::{app, witness};
use hub::Ends;
use lean_vm_core::StableProver;
use verifier::E;

const DOMAIN: Word = [3u8; 32];
const ALICE: [u8; 32] = [1u8; 32];
const BOB: [u8; 32] = [2u8; 32];
const ALICE_L1: [u8; 20] = [0xa1; 20];
const BOB_L1: [u8; 20] = [0xb0; 20];

type Message = (Vec<u8>, Vec<u8>);

/// An id that looks like any other: a hash.
fn id(n: u8) -> Id {
    coins::hash(&[n; 32], &[0; 32])
}

fn salt(n: u8) -> [u8; 16] {
    [n; 16]
}

/// A coin of `value` wei.
fn coin(owner: Key, value: u128) -> Coin {
    Coin { owner, value: number(value) }
}

/// The number `2^bit + low`, for a `bit` of 128 or more: past what a `u128` holds.
fn wide(bit: usize, low: u128) -> Word {
    let mut word = number(low);
    word[31 - bit / 8] |= 1 << (bit % 8);
    word
}

/// The largest number: every bit set.
const MAX: Word = [0xff; 32];

/// A machine holding these coins, under the ids `id(n)`, with the ids `id(n)` of `spent` marked spent. Its purse
/// holds nothing: a test's state.
fn holding(coins: &[(u8, Coin)], spent: &[u8]) -> Ledger {
    let pairs: Vec<(Id, Coin)> = coins.iter().map(|&(n, coin)| (id(n), coin)).collect();
    let mut ledger = Ledger::with(&pairs);
    for &n in spent {
        ledger.tree.set(&id(n), SPENT);
    }
    ledger
}

/// A transfer of the coins `id(x)` and `id(y)`.
fn pay(x: u8, y: u8, owner: Key, to: Key, amount: u128) -> Transfer {
    Transfer::send([id(x), id(y)], owner, to, number(amount))
}

/// A message posted through the vault from Alice's L1 account, holding `value` wei.
fn paid(first: &[u8], second: &[u8], value: u128) -> Posting {
    Posting::queued(first, second, address(&ALICE_L1), number(value))
}

/// The deposit of `value` wei for `owner`, under the salt `salt(n)`.
fn deposit(owner: &Key, n: u8, value: u128) -> Posting {
    paid(&mint(owner, &salt(n)), b"", value)
}

fn whole(message: &Message) -> Posting {
    Posting::whole(&message.0, &message.1)
}

fn ends(leaf: &witness::Leaf) -> Ends {
    Ends { before: leaf.before, after: leaf.after, inbox: leaf.inbox }
}

fn proves(domain: &Word, ends: Ends, streams: witness::Streams) -> Option<usize> {
    let (proof, stats) = app().prove_leaf::<StableProver>(domain, ends, streams, 1).ok()?;
    assert!(proof.verify(app()), "a proof made verifies");
    Some(stats.cycles)
}

/// Prove the machine's run over the postings, which leaves it where the reference is left. Returns the cycles.
fn post(ledger: &mut Ledger, postings: &[Posting]) -> usize {
    let leaf = witness::leaf_of(ledger, &DOMAIN, postings);
    proves(&DOMAIN, ends(&leaf), leaf.streams).expect("the leaf proves what the reference computed")
}

/// [`post`], of messages staged whole.
fn prove(ledger: &mut Ledger, messages: &[Message]) -> usize {
    post(ledger, &messages.iter().map(whole).collect::<Vec<_>>())
}

/// A transfer or a withdrawal signed by the secret, for the test's machine.
fn signed(transfer: Transfer, secret: &[u8; 32]) -> Message {
    (transfer.body().to_vec(), transfer.sign(&DOMAIN, secret))
}

/// What the reference makes of each posting, in turn, from this state.
fn taken(ledger: &Ledger, postings: &[Posting]) -> Vec<Outcome> {
    let mut reference = ledger.clone();
    postings.iter().map(|posting| reference.take(&DOMAIN, posting).expect("a posting the machine may consume")).collect()
}

/// [`taken`], of messages staged whole.
fn outcomes(ledger: &Ledger, messages: &[Message]) -> Vec<Outcome> {
    taken(ledger, &messages.iter().map(whole).collect::<Vec<_>>())
}

fn nothing(why: Why) -> Outcome {
    Outcome::Nothing(why)
}

/// Bytes that are the same every run.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// Deposits make coins of the wei they hold, which a transfer spends; posted again, the transfer does nothing.
#[test]
fn deposits_and_a_transfer_prove() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let mut ledger = Ledger::default();
    println!("no messages: {} cycles", prove(&mut ledger, &[]));
    // Two deposits of 100 wei, the second with a second stream the machine ignores.
    let postings = [deposit(&a, 1, 100), paid(&mint(&a, &salt(2)), b"ignored", 100)];
    let (one, two) = (mint_id(&a, &salt(1)), mint_id(&a, &salt(2)));
    assert_eq!(taken(&ledger, &postings), [Outcome::Deposited { id: one }, Outcome::Deposited { id: two }]);
    println!("two deposits: {} cycles", post(&mut ledger, &postings));
    let mut held = vec![(one, number(100)), (two, number(100))];
    held.sort();
    assert_eq!(ledger.owned(&a), held);
    assert_eq!(ledger.standard.held, number(200));
    let transfer = Transfer::send([one, two], a, b, number(130));
    let [paid, change] = transfer.outputs(&DOMAIN);
    let message = signed(transfer, &ALICE);
    assert_eq!(
        outcomes(&ledger, std::slice::from_ref(&message)),
        [Outcome::Sent { spent: vec![one, two], paid: Some(paid), change: Some(change) }]
    );
    println!("one transfer of two coins: {} cycles", prove(&mut ledger, std::slice::from_ref(&message)));
    assert_eq!(ledger.owned(&b), vec![(paid, number(130))]);
    assert_eq!(ledger.owned(&a), vec![(change, number(70))]);
    // Posted again, it proves as a message that does nothing: its coins are spent.
    let root = ledger.tree.root();
    assert_eq!(outcomes(&ledger, std::slice::from_ref(&message)), [nothing(Why::Absent)]);
    println!("the transfer again: {} cycles", prove(&mut ledger, &[message]));
    assert_eq!(ledger.tree.root(), root);
    assert_eq!(ledger.standard.held, number(200));
}

/// The fix ids are for: a transfer that spends another's change, consumed ahead of it, proves as nothing, and
/// the same bytes posted again spend the change. The coins end as they would in order.
#[test]
fn a_transfer_ahead_of_its_coins_proves_and_waits() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let start = holding(&[(0, coin(a, 100))], &[]);
    let first = pay(0, 0, a, b, 30);
    let [_, change] = first.outputs(&DOMAIN);
    let second = Transfer::send([change; 2], a, b, number(50));
    let (t1, t2) = (signed(first, &ALICE), signed(second, &ALICE));
    let mut in_order = start.clone();
    prove(&mut in_order, &[t1.clone(), t2.clone()]);
    let mut reordered = start.clone();
    let messages = [t2.clone(), t1, t2];
    let said = outcomes(&reordered, &messages);
    assert_eq!(said[0], nothing(Why::Absent));
    assert!(matches!(said[1], Outcome::Sent { .. }) && matches!(said[2], Outcome::Sent { .. }));
    let cycles = prove(&mut reordered, &messages);
    println!("a transfer ahead of its coins, then both: {cycles} cycles");
    assert_eq!(reordered.tree.root(), in_order.tree.root());
    assert_eq!(reordered.owned(&a), vec![(second.outputs(&DOMAIN)[1], number(20))]);
}

/// An id is used once: a deposit whose id a coin has, or had, makes no coin and is refunded; a transfer whose
/// coin's id is taken does nothing, which no hash makes happen but a state can be built to show.
#[test]
fn used_ids_make_no_coins() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let mut ledger = Ledger::default();
    let first = mint_id(&a, &salt(1));
    let transfer = Transfer::send([first; 2], a, b, number(100));
    let [paid, _] = transfer.outputs(&DOMAIN);
    let postings = [deposit(&a, 1, 100), deposit(&a, 1, 100), whole(&signed(transfer, &ALICE)), deposit(&a, 1, 100)];
    let said = taken(&ledger, &postings);
    assert_eq!(said[1], Outcome::Refunded { why: Why::Used, exit: 0 });
    assert!(matches!(said[2], Outcome::Sent { .. }));
    // Spent, and still used.
    assert_eq!(said[3], Outcome::Refunded { why: Why::Used, exit: 1 });
    post(&mut ledger, &postings);
    assert_eq!(ledger.owned(&a), vec![]);
    assert_eq!(ledger.owned(&b), vec![(paid, number(100))]);
    assert_eq!(ledger.standard.held, number(100));
    assert_eq!(ledger.standard.outbox.leaves, vec![exit_leaf(&address(&ALICE_L1), &number(100)); 2]);
    // The ids a transfer would make, taken: the recipient's coin's, then the change's.
    for taken_id in 0..2 {
        let transfer = pay(0, 0, a, b, 40);
        let target = transfer.outputs(&DOMAIN)[taken_id];
        let mut ledger = Ledger::with(&[(id(0), coin(a, 100)), (target, coin(b, 1))]);
        let before = ledger.tree.root();
        let message = signed(transfer, &ALICE);
        assert_eq!(outcomes(&ledger, std::slice::from_ref(&message)), [nothing(Why::Used)]);
        prove(&mut ledger, &[message]);
        assert_eq!(ledger.tree.root(), before);
    }
}

/// Every stream a poster can send that is of no kind: the leaf proves it changed nothing but the inbox, or, if it
/// held wei, that the wei went back to its account and nothing else changed. A deposit's bytes with no wei do
/// nothing.
#[test]
fn streams_of_no_kind_do_nothing() {
    let a = public_key(&ALICE);
    let mut ledger = holding(&[(0, coin(a, 100))], &[]);
    let good = signed(pay(0, 0, a, a, 1), &ALICE);
    let mut messages: Vec<Message> = Vec::new();
    // First streams of every length around the kinds', around a chunk, and the longest the inbox takes.
    for len in [0, 1, 16, 48, 63, 65, 128, 159, 161, 175, 177, 271, 272, 273, 544, 7776, 32_767] {
        messages.push((noise(len as u64, len), good.1.clone()));
    }
    // A transfer's first stream beside a second of another length, the signature cut or grown by a byte among them.
    for len in [0, 1, 7775, 7777, 7792, 32_767] {
        let mut second = good.1.clone();
        second.resize(len, 0);
        messages.push((good.0.clone(), second));
    }
    let expected = vec![nothing(Why::Shape); messages.len()];
    assert_eq!(outcomes(&ledger, &messages), expected);
    // A deposit and a transfer whose first cell is not their kind's: another number, and a cell that is no number.
    let mut kinds: Vec<Message> = Vec::new();
    for kind in [cell(1), cell(2), cell(u64::MAX), [0xff; 16], {
        let mut high = [0u8; 16];
        high[8] = 1;
        high
    }] {
        let mut first = mint(&a, &salt(9));
        first[..16].copy_from_slice(&kind);
        kinds.push((first, vec![]));
    }
    // Neither a transfer's cell 1 nor a withdrawal's cell 2.
    for kind in [cell(0), cell(3), [0xff; 16], {
        let mut high = cell(1);
        high[15] = 0x80;
        high
    }] {
        let mut transfer = good.0.clone();
        transfer[..16].copy_from_slice(&kind);
        // Signed as it stands, so that the kind is all that is wrong with it.
        let message = coins::message(&coins::digest(&DOMAIN, &transfer));
        let signature = coins::pad(&lean_sphincs::key_gen(&ALICE), &lean_sphincs::sign(&ALICE, &message));
        kinds.push((transfer, signature));
    }
    assert_eq!(outcomes(&ledger, &kinds), vec![nothing(Why::Kind); kinds.len()]);
    messages.extend(kinds.iter().cloned());
    // With wei: a stream of no length, a deposit of another kind and a transfer that would pass are each refunded.
    // Without: a deposit's bytes, queued or staged whole, and a queued stream of no length, do nothing.
    let mut postings: Vec<Posting> = messages.iter().map(whole).collect();
    let costly = [
        (paid(&noise(65, 65), b"", 5), Outcome::Refunded { why: Why::Shape, exit: 0 }),
        (paid(&kinds[0].0, b"", 6), Outcome::Refunded { why: Why::Kind, exit: 1 }),
        (paid(&good.0, &good.1, 7), Outcome::Refunded { why: Why::Shape, exit: 2 }),
        (deposit(&a, 9, 0), nothing(Why::Unpaid)),
        (Posting::whole(&mint(&a, &salt(9)), b""), nothing(Why::Unpaid)),
        (paid(&noise(65, 65), b"", 0), nothing(Why::Shape)),
    ];
    let (extra, said): (Vec<Posting>, Vec<Outcome>) = costly.into_iter().unzip();
    assert_eq!(taken(&ledger, &extra), said);
    postings.extend(extra);
    let before = ledger.tree.root();
    let cycles = post(&mut ledger, &postings);
    println!("{} messages of no kind: {cycles} cycles", postings.len());
    assert_eq!(ledger.tree.root(), before);
    assert_eq!(ledger.standard.held, number(0));
    let refunds: Vec<Word> = [5, 6, 7].iter().map(|&v| exit_leaf(&address(&ALICE_L1), &number(v))).collect();
    assert_eq!(ledger.standard.outbox.leaves, refunds);
    // The coin is still there to spend.
    prove(&mut ledger, &[good]);
    let mut values: Vec<Word> = ledger.owned(&a).into_iter().map(|(_, value)| value).collect();
    values.sort();
    assert_eq!(values, [number(1), number(99)]);
}

/// A transfer with one thing wrong with it, each signed by the owner as it stands: nothing happens, and the
/// reference names the thing.
#[test]
fn transfers_that_fail_one_check_do_nothing() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let start = holding(
        &[
            (0, coin(a, 100)),
            (1, coin(a, 50)),
            (2, coin(b, 7)),
            (5, Coin { owner: a, value: MAX }),
            (6, coin(a, 1)),
            (8, coin(a, u128::MAX)),
            (9, Coin { owner: a, value: wide(200, 1) }),
        ],
        // 3 and 4 were spent; 7, and 10 and up, were never used.
        &[3, 4],
    );
    let transfer = |x: u8, y: u8, amount: Word| Transfer::send([id(x), id(y)], a, b, amount);
    let cases: Vec<(&str, Message, Why)> = vec![
        // Amounts past 2^128, whose low cell the coin covers: the high cell is the amount's too.
        ("amount, bit 128", signed(transfer(0, 0, wide(128, 1)), &ALICE), Why::Amount),
        ("amount, bit 255", signed(transfer(0, 0, wide(255, 1)), &ALICE), Why::Amount),
        // Ids with no coin: spent, never used.
        ("coin a spent", signed(transfer(3, 3, number(1)), &ALICE), Why::Absent),
        ("coin a never made", signed(transfer(7, 7, number(1)), &ALICE), Why::Absent),
        ("coin b spent", signed(transfer(0, 4, number(1)), &ALICE), Why::Absent),
        ("coin b never made", signed(transfer(0, 200, number(1)), &ALICE), Why::Absent),
        // Another key's coin, first or second.
        ("slot a is Bob's", signed(transfer(2, 2, number(1)), &ALICE), Why::Owner),
        ("slot b is Bob's", signed(transfer(0, 2, number(1)), &ALICE), Why::Owner),
        // More than the coins hold, by one: small coins, and coins whose sum carries from the low cell into the
        // high one. Then the largest amount there is.
        ("one coin, one over", signed(transfer(0, 0, number(101)), &ALICE), Why::Amount),
        ("two coins, one over", signed(transfer(0, 1, number(151)), &ALICE), Why::Amount),
        (
            "two coins past 2^128, one over",
            signed(transfer(8, 9, aseity::add(&wide(200, 1), &wide(128, 1))), &ALICE),
            Why::Amount,
        ),
        ("the most there is", signed(transfer(1, 1, MAX), &ALICE), Why::Amount),
        // Coins whose sum passes 2^256: it is taken modulo 2^256, as the guest adds, and holds nothing.
        ("coins that wrap", signed(transfer(5, 6, number(1)), &ALICE), Why::Amount),
        // A signature that is not the owner's of this transfer here.
        ("signed by Bob", signed(transfer(0, 0, number(1)), &BOB), Why::Signature),
        ("signed for another machine", {
            let t = transfer(0, 0, number(1));
            (t.body().to_vec(), t.sign(&[4u8; 32], &ALICE))
        }, Why::Signature),
        ("another transfer's signature", {
            let t = transfer(0, 0, number(1));
            (t.body().to_vec(), transfer(0, 0, number(2)).sign(&DOMAIN, &ALICE))
        }, Why::Signature),
    ];
    let messages: Vec<Message> = cases.iter().map(|(_, message, _)| message.clone()).collect();
    for ((name, _, why), outcome) in cases.iter().zip(outcomes(&start, &messages)) {
        assert_eq!(outcome, nothing(*why), "{name}");
    }
    let mut ledger = start.clone();
    let cycles = prove(&mut ledger, &messages);
    println!("{} transfers that fail one check: {cycles} cycles", messages.len());
    assert_eq!(ledger.tree.root(), start.tree.root());
}

/// The edges that pass: the whole of the coins, nothing at all, a coin named twice, a sum that carries from one
/// cell to the other, the largest sum.
#[test]
fn transfers_at_the_edges_pass() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let mut ledger = holding(
        &[
            (0, coin(a, 100)),
            (1, coin(a, 50)),
            (2, Coin { owner: a, value: aseity::sub_mod(&MAX, &number(1)) }),
            (3, coin(a, 1)),
            (4, coin(a, 9)),
            (5, coin(a, u128::MAX)),
            (6, coin(a, 1)),
        ],
        &[],
    );
    let transfers = [
        // Exactly what two coins hold: no change.
        pay(0, 1, a, b, 150),
        // The largest sum there is, all of it.
        Transfer::send([id(2), id(3)], a, b, MAX),
        // Nothing: the coin comes back whole as change, under a new id.
        pay(4, 4, a, b, 0),
        // Two coins that sum to 2^128, all of it.
        Transfer::send([id(5), id(6)], a, b, wide(128, 0)),
    ];
    let out = |k: usize, i: usize| transfers[k].outputs(&DOMAIN)[i];
    let messages: Vec<Message> = transfers.iter().map(|t| signed(*t, &ALICE)).collect();
    assert_eq!(
        outcomes(&ledger, &messages),
        [
            Outcome::Sent { spent: vec![id(0), id(1)], paid: Some(out(0, 0)), change: None },
            Outcome::Sent { spent: vec![id(2), id(3)], paid: Some(out(1, 0)), change: None },
            Outcome::Sent { spent: vec![id(4)], paid: None, change: Some(out(2, 1)) },
            Outcome::Sent { spent: vec![id(5), id(6)], paid: Some(out(3, 0)), change: None },
        ]
    );
    let cycles = prove(&mut ledger, &messages);
    println!("four transfers at the edges: {cycles} cycles");
    let mut paid = vec![(out(0, 0), number(150)), (out(1, 0), MAX), (out(3, 0), wide(128, 0))];
    paid.sort();
    assert_eq!(ledger.owned(&b), paid);
    assert_eq!(ledger.owned(&a), vec![(out(2, 1), number(9))]);
}

/// A withdrawal that passes spends its coins, makes the change, and pays the amount from the purse as an exit to
/// the account it names. One with one thing wrong with it does nothing and makes no exit, and the reference names
/// the thing.
#[test]
fn withdrawals_pay_exits_or_do_nothing() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    // Alice's coin `id(0)` holds wei the purse never took, a test's state; the two deposits back theirs.
    let mut ledger = holding(&[(0, coin(a, 1000))], &[]);
    for posting in [deposit(&a, 1, 100), deposit(&b, 2, 10)] {
        ledger.take(&DOMAIN, &posting).unwrap();
    }
    let (one, bobs) = (mint_id(&a, &salt(1)), mint_id(&b, &salt(2)));
    assert_eq!(ledger.standard.held, number(110));
    // 60 of Alice's 100 to her account, then the whole of the 40 of change to Bob's.
    let first = Transfer::withdraw([one; 2], a, &ALICE_L1, number(60));
    let [_, change] = first.outputs(&DOMAIN);
    let second = Transfer::withdraw([change; 2], a, &BOB_L1, number(40));
    let draw = |owner: Key, coins: Id, amount: u128| Transfer::withdraw([coins; 2], owner, &BOB_L1, number(amount));
    let cases: Vec<(&str, Message, Outcome)> = vec![
        ("60 of 100", signed(first, &ALICE), Outcome::Withdrawn { spent: vec![one], change: Some(change), exit: 0 }),
        ("all of the change", signed(second, &ALICE), Outcome::Withdrawn { spent: vec![change], change: None, exit: 1 }),
        ("one over", signed(draw(b, bobs, 11), &BOB), nothing(Why::Amount)),
        ("signed by Alice", signed(draw(b, bobs, 1), &ALICE), nothing(Why::Signature)),
        ("Bob's coin, Alice's key", signed(draw(a, bobs, 1), &ALICE), nothing(Why::Owner)),
        ("a coin withdrawn", signed(draw(a, one, 1), &ALICE), nothing(Why::Absent)),
        ("signed for another machine", {
            let t = draw(b, bobs, 1);
            (t.body().to_vec(), t.sign(&[4u8; 32], &BOB))
        }, nothing(Why::Signature)),
        // A coin that holds it, from a purse that does not: the 10 wei left are Bob's.
        ("more than the purse holds", signed(draw(a, id(0), 500), &ALICE), nothing(Why::Full)),
    ];
    let messages: Vec<Message> = cases.iter().map(|(_, message, _)| message.clone()).collect();
    for ((name, _, expected), outcome) in cases.iter().zip(outcomes(&ledger, &messages)) {
        assert_eq!(outcome, *expected, "{name}");
    }
    let cycles = prove(&mut ledger, &messages);
    println!("{} withdrawals, two that pass: {cycles} cycles", messages.len());
    assert_eq!(ledger.standard.held, number(10));
    assert_eq!(
        ledger.standard.outbox.leaves,
        [exit_leaf(&address(&ALICE_L1), &number(60)), exit_leaf(&address(&BOB_L1), &number(40))]
    );
    assert_eq!(ledger.owned(&b), vec![(bobs, number(10))]);
    assert_eq!(ledger.owned(&a), vec![(id(0), number(1000))]);
}

/// A posted signature is accepted exactly when upstream's verifier accepts it, and the leaf proves either way:
/// signatures with one value of each kind changed, and streams of noise.
#[test]
fn a_signature_is_upstreams_to_judge() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    // Where each kind of value is in the stream (the leaf's CS_H_* and CS_T_* constants): a value's head cell, and
    // the tail bytes from SIGNATURE_TAILS, the counters, then each value's last two bytes.
    let layer = |k: usize| 179 + 41 * k;
    let tail = |j: usize| SIGNATURE_TAILS + 12 + 2 * j;
    let changes: Vec<(&str, usize)> = vec![
        ("the key's seed", 0),
        ("the key's root", 16 + 15),
        ("the key's seed's tail", tail(0)),
        ("the key's root's tail", tail(1) + 1),
        ("the randomizer", 16 * 2),
        ("the randomizer's tail", tail(2) + 1),
        ("the first FORS secret", 16 * 3),
        ("a FORS node", 16 * 4),
        ("a FORS node's tail", tail(5)),
        ("the last FORS node", 16 * 178 + 15),
        ("a counter", SIGNATURE_TAILS),
        ("a counter's fourth byte", SIGNATURE_TAILS + 4 + 3),
        ("the last counter's last byte", SIGNATURE_TAILS + 11),
        ("a chain value", 16 * layer(0)),
        ("a chain value's tail", tail(layer(1) + 7)),
        ("the last chain value", 16 * (layer(2) + 35) + 7),
        ("a path node", 16 * (layer(0) + 36)),
        ("the last path node", 16 * 314 + 15),
        ("the last path node's tail", tail(314) + 1),
        ("the first zero byte after the tails", tail(315)),
        ("the last zero byte", SIGNATURE_BYTES - 1),
    ];
    let count = changes.len() as u8 + 6;
    let coins: Vec<(u8, Coin)> = (0..count).map(|n| (n, coin(a, 10))).collect();
    let mut ledger = holding(&coins, &[]);
    let mut messages: Vec<Message> = Vec::new();
    let mut expected: Vec<Outcome> = Vec::new();
    for (n, (name, at)) in changes.iter().enumerate() {
        let (body, mut signature) = signed(pay(n as u8, n as u8, a, b, 10), &ALICE);
        signature[*at] ^= 1;
        let digest = coins::digest(&DOMAIN, &body);
        assert!(!coins::signed(&a, &digest, &signature), "{name}: upstream refuses it");
        messages.push((body, signature));
        expected.push(nothing(Why::Signature));
    }
    // Noise, zeros, and a signature of the right key over the wrong digest.
    for k in 0..4u8 {
        let n = changes.len() as u8 + k;
        let body = pay(n, n, a, b, 10).body().to_vec();
        let signature = match k {
            0 => vec![0u8; SIGNATURE_BYTES],
            1 => vec![0xff; SIGNATURE_BYTES],
            2 => noise(u64::from(k), SIGNATURE_BYTES),
            _ => pay(n, n, a, b, 11).sign(&DOMAIN, &ALICE),
        };
        messages.push((body, signature));
        expected.push(nothing(Why::Signature));
    }
    // And two that are good, among them: one after the bad ones, one over a key that is noise for the recipient.
    for k in 4..6u8 {
        let n = changes.len() as u8 + k;
        let to: Key = noise(u64::from(k) + 99, 32).try_into().unwrap();
        let transfer = pay(n, n, a, to, 10);
        messages.push(signed(transfer, &ALICE));
        expected.push(Outcome::Sent { spent: vec![id(n)], paid: Some(transfer.outputs(&DOMAIN)[0]), change: None });
    }
    assert_eq!(outcomes(&ledger, &messages), expected);
    let cycles = prove(&mut ledger, &messages);
    println!("{} signatures judged: {cycles} cycles", messages.len());
    assert_eq!(ledger.coins.len(), usize::from(count));
}

/// Why the prover makes no proof of a witness, or `None` if it makes one.
fn refusal(domain: &Word, ends: Ends, streams: &witness::Streams) -> Option<String> {
    app().leaf_refusal::<StableProver>(domain, ends, streams.clone())
}

/// The witness with every stream given many more entries than the leaf reads, each a copy of the stream's last.
/// A leaf ignores entries it does not read, so this changes nothing of an honest run; and a forged run that asks
/// for more than the honest one did is given it, so that what stops it is a check and not a stream run dry.
fn padded(streams: &witness::Streams) -> witness::Streams {
    let mut out = streams.clone();
    for (_, entries) in &mut out {
        if let Some(last) = entries.last().cloned() {
            entries.extend(std::iter::repeat_n(last, 400));
        }
    }
    out
}

/// Entries added to a stream of the witness, which is made if the witness has none of that name.
fn with(streams: &witness::Streams, name: &str, entries: &[Vec<E>]) -> witness::Streams {
    let mut out = streams.clone();
    match out.iter_mut().find(|(stream, _)| stream == name) {
        Some((_, held)) => held.extend(entries.iter().cloned()),
        None => out.push((name.to_string(), entries.to_vec())),
    }
    out
}

fn entries<'a>(streams: &'a witness::Streams, name: &str) -> &'a [Vec<E>] {
    streams.iter().find(|(stream, _)| stream == name).map_or(&[], |(_, held)| held.as_slice())
}

/// The forged witness is refused by a check of the guest's. The guest has three: an assertion that two values are
/// one (a second write to a cell written once, which the prover reports as a conflict); `assert_in_k`, an
/// assertion that a value is of the base field (compiled to a jump the machine cannot make on any other value);
/// and a range check (a read of memory at the value, which the machine can make only at a small generator power).
/// A witness the leaf could not read (a stream run dry, a stream given twice) is no evidence of a check, and
/// fails this; so does any other way of stopping, to be looked at.
fn refused(what: &str, kinds: &mut std::collections::BTreeMap<String, usize>, domain: &Word, ends: Ends, streams: &witness::Streams) {
    let said = refusal(domain, ends, streams).unwrap_or_else(|| panic!("{what}: it proved"));
    assert!(!said.contains("witness stream"), "{what}: stopped for want of a witness, not by a check: {said}");
    let kind = if said.contains("write-once conflict") {
        "equal"
    } else if said.contains("is not a K-valued word") {
        "in K"
    } else if said.contains("DEREF address is not a g-power") {
        // A range check: the value is used as a place in memory, which only a small power of the generator is.
        "range"
    } else {
        panic!("{what}: stopped otherwise than by a check: {said}")
    };
    let place = said.rsplit(" (in ").next().unwrap_or("").split(' ').next().unwrap_or("");
    *kinds.entry(format!("{place} ({kind})")).or_default() += 1;
}

/// Every cell the leaf is told of an honest run, changed one at a time in the streams `only` (all of them if it
/// is empty): with any one of them another, a check refuses the run. The witness is the padded one, so a change
/// that makes the leaf read further finds something to read. Returns how many runs were refused.
fn every_cell(leaf: &witness::Leaf, only: &[&str], kinds: &mut std::collections::BTreeMap<String, usize>) -> usize {
    let base = padded(&leaf.streams);
    let mut tried = 0;
    for (stream, (name, held)) in leaf.streams.iter().enumerate() {
        if !only.is_empty() && !only.contains(&name.as_str()) {
            continue;
        }
        for entry in 0..held.len() {
            let len = held[entry].len();
            // Every cell of a short entry; of a long one, its ends and two inside.
            let picks: Vec<usize> = if len <= 6 { (0..len).collect() } else { vec![0, 1, len / 2, len - 1] };
            for cell in picks {
                // Another value: the next one up, and (for a count, a digit or a byte held in the exponent) the
                // next power of the generator.
                for change in 0..2 {
                    let mut streams = base.clone();
                    let slot = &mut streams[stream].1[entry][cell];
                    let was = *slot;
                    *slot = if change == 0 { was + E::new(1, 0) } else { was * E::from(machine::gpow(1)) };
                    if *slot == was {
                        continue;
                    }
                    // The count of exits or of escrow entries, `g^0`, one up is zero: no power of the generator. The
                    // standard's `as_count` asserts the count is a product of powers of it, which no bits make zero,
                    // but the prover's machine computes those bits and refuses first, which is no evidence of a check.
                    if name == "as_ledger" && (cell == 6 || cell == 9) && *slot == E::new(0, 0) {
                        continue;
                    }
                    // Told a message is a reveal, the leaf takes the reveal's path and reads what it was never told
                    // (`cs_open_c`): that path's own bindings are `tests/standard.rs`'s.
                    if name == "cs_opens" {
                        continue;
                    }
                    refused(&format!("{name} entry {entry} cell {cell}"), kinds, &DOMAIN, ends(leaf), &streams);
                    tried += 1;
                }
            }
        }
    }
    tried
}

/// The outcome is not the prover's to choose.
#[test]
fn the_prover_has_no_say() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let other_domain: Word = [4u8; 32];
    let mut start = holding(&[(0, coin(a, 100)), (1, coin(a, 50))], &[]);
    // A purse that backs the coins, for a withdrawal to pay from.
    start.standard.held = number(150);
    let good = signed(pay(0, 1, a, b, 120), &ALICE);
    let mut bad = good.clone();
    bad.1[16 * 300] ^= 1;
    let mut kinds = std::collections::BTreeMap::new();

    // The honest runs prove, and prove still when given more witness than they read.
    let mut applied = start.clone();
    let honest = witness::leaf(&mut applied, &DOMAIN, std::slice::from_ref(&good));
    assert_eq!(refusal(&DOMAIN, ends(&honest), &honest.streams), None);
    assert_eq!(refusal(&DOMAIN, ends(&honest), &padded(&honest.streams)), None);
    let mut idle = start.clone();
    let declined = witness::leaf(&mut idle, &DOMAIN, std::slice::from_ref(&bad));
    assert_eq!(refusal(&DOMAIN, ends(&declined), &declined.streams), None);
    assert_eq!(idle.tree.root(), start.tree.root());
    assert_ne!(applied.tree.root(), start.tree.root());
    // A transfer is told the leaves and paths of the coins it would make whether or not it passes: two beyond
    // the two it spends by.
    assert_eq!(entries(&honest.streams, "cs_path").len(), 4);
    assert_eq!(entries(&declined.streams, "cs_path").len(), 4);

    // A transfer that passes, claimed to have done nothing: the state before, the inbox moved.
    let mut skipped = start.clone();
    skipped.standard.inbox = applied.accumulator();
    let claim = Ends { before: honest.before, after: skipped.configuration(), inbox: honest.inbox };
    refused("a passing transfer proven as nothing", &mut kinds, &DOMAIN, claim, &padded(&honest.streams));

    // A transfer that fails, claimed to have passed: told what the leaf would be told had it passed.
    let mut forced = start.clone();
    forced.consume(&DOMAIN, &good.0, &good.1, Entry::Whole);
    forced.standard.inbox = idle.accumulator();
    let claim = Ends { before: declined.before, after: forced.configuration(), inbox: declined.inbox };
    refused("a failing transfer proven as passed", &mut kinds, &DOMAIN, claim, &padded(&declined.streams));

    // The same of the other branches. A paid stream of no kind, refunded; claimed to have made a deposit's coin,
    // told the leaf and path a deposit is told.
    let dep = deposit(&b, 1, 100);
    let mut deposited = start.clone();
    let dep_leaf = witness::leaf_of(&mut deposited, &DOMAIN, std::slice::from_ref(&dep));
    assert_eq!(refusal(&DOMAIN, ends(&dep_leaf), &dep_leaf.streams), None);
    let mut long = mint(&b, &salt(1));
    long.push(0);
    let mut nowhere = start.clone();
    let none_leaf = witness::leaf_of(&mut nowhere, &DOMAIN, &[paid(&long, b"", 100)]);
    assert_eq!(refusal(&DOMAIN, ends(&none_leaf), &none_leaf.streams), None);
    assert_eq!(nowhere.standard.outbox.exits(), 1);
    let mut would = deposited.clone();
    would.standard.inbox = nowhere.accumulator();
    let claim = Ends { before: none_leaf.before, after: would.configuration(), inbox: none_leaf.inbox };
    let told = with(&none_leaf.streams, "cs_path", entries(&dep_leaf.streams, "cs_path"));
    let told = with(&told, "cs_leaf", entries(&dep_leaf.streams, "cs_leaf"));
    refused("a paid stream of no kind proven as a deposit", &mut kinds, &DOMAIN, claim, &padded(&told));
    // A deposit claimed to have been refunded, told the outbox's path a refund is told; and claimed to have kept
    // the wei and made no coin.
    let mut refunded = start.clone();
    let mut unused = Hints::default();
    refunded.standard.take(&dep.entry, &flat(&dep.first), &flat(&dep.second), &mut unused);
    assert!(refunded.standard.exit(true, &address(&ALICE_L1), &number(100), &mut unused));
    let claim = Ends { before: dep_leaf.before, after: refunded.configuration(), inbox: dep_leaf.inbox };
    let told = with(&dep_leaf.streams, "as_path", entries(&none_leaf.streams, "as_path"));
    refused("a deposit proven as refunded", &mut kinds, &DOMAIN, claim, &padded(&told));
    let mut kept = deposited.clone();
    kept.tree = start.tree.clone();
    let claim = Ends { before: dep_leaf.before, after: kept.configuration(), inbox: dep_leaf.inbox };
    refused("a deposit proven as wei kept and no coin", &mut kinds, &DOMAIN, claim, &padded(&dep_leaf.streams));

    // A withdrawal that passes, claimed to have done nothing, or to have paid another account; and one badly
    // signed, claimed to have paid, told the outbox's path the one that passes is told.
    let drawn = signed(Transfer::withdraw([id(0), id(1)], a, &ALICE_L1, number(120)), &ALICE);
    let mut paid_out = start.clone();
    let draw_leaf = witness::leaf(&mut paid_out, &DOMAIN, std::slice::from_ref(&drawn));
    assert_eq!(refusal(&DOMAIN, ends(&draw_leaf), &draw_leaf.streams), None);
    assert_eq!(paid_out.standard.outbox.leaves, [exit_leaf(&address(&ALICE_L1), &number(120))]);
    let mut unpaid = start.clone();
    unpaid.standard.inbox = paid_out.accumulator();
    let claim = Ends { before: draw_leaf.before, after: unpaid.configuration(), inbox: draw_leaf.inbox };
    refused("a passing withdrawal proven as nothing", &mut kinds, &DOMAIN, claim, &padded(&draw_leaf.streams));
    let mut misdirected = paid_out.clone();
    misdirected.standard.outbox.leaves[0] = exit_leaf(&address(&BOB_L1), &number(120));
    let claim = Ends { before: draw_leaf.before, after: misdirected.configuration(), inbox: draw_leaf.inbox };
    refused("a withdrawal proven as paid to another account", &mut kinds, &DOMAIN, claim, &padded(&draw_leaf.streams));
    let mut bad_draw = drawn.clone();
    bad_draw.1[16 * 300] ^= 1;
    let mut held_back = start.clone();
    let held_leaf = witness::leaf(&mut held_back, &DOMAIN, std::slice::from_ref(&bad_draw));
    assert_eq!(refusal(&DOMAIN, ends(&held_leaf), &held_leaf.streams), None);
    assert_eq!(held_back.standard.outbox.exits(), 0);
    let mut drained = paid_out.clone();
    drained.standard.inbox = held_back.accumulator();
    let claim = Ends { before: held_leaf.before, after: drained.configuration(), inbox: held_leaf.inbox };
    let told = with(&held_leaf.streams, "as_path", entries(&draw_leaf.streams, "as_path"));
    refused("a failing withdrawal proven as paid", &mut kinds, &DOMAIN, claim, &padded(&told));

    // Another key's coins spent: Bob signs for Alice's coins, and is told what a passing transfer is told.
    let theft = signed(pay(0, 1, b, b, 120), &BOB);
    let mut robbed = start.clone();
    let theft_leaf = witness::leaf(&mut robbed, &DOMAIN, std::slice::from_ref(&theft));
    assert_eq!(robbed.tree.root(), start.tree.root());
    assert_eq!(refusal(&DOMAIN, ends(&theft_leaf), &theft_leaf.streams), None);
    let bobs = holding(&[(0, coin(b, 100)), (1, coin(b, 50))], &[]);
    let mut taken_by = bobs.clone();
    taken_by.standard = start.standard.clone();
    taken_by.consume(&DOMAIN, &theft.0, &theft.1, Entry::Whole);
    taken_by.standard.inbox = robbed.accumulator();
    let claim = Ends { before: theft_leaf.before, after: taken_by.configuration(), inbox: theft_leaf.inbox };
    refused("another key's coins proven as spent", &mut kinds, &DOMAIN, claim, &padded(&theft_leaf.streams));
    // And with the coins said to be Bob's own: the leaves the tree holds are not his.
    let mut lied = theft_leaf.streams.clone();
    let mut as_bob = bobs.clone();
    let as_bob_leaf = witness::leaf(&mut as_bob, &DOMAIN, std::slice::from_ref(&theft));
    for name in ["cs_leaf", "cs_coin", "cs_path"] {
        let stream = lied.iter_mut().find(|(stream, _)| stream == name).unwrap();
        stream.1 = entries(&as_bob_leaf.streams, name).to_vec();
    }
    refused("another key's coins said to be the signer's", &mut kinds, &DOMAIN, claim, &padded(&lied));

    // A transfer signed for this machine, proven for another: the leaf is handed the other's domain.
    refused("another machine's proof", &mut kinds, &other_domain, ends(&honest), &padded(&honest.streams));
    // And one signed for another machine does nothing here, whatever the prover would like.
    let elsewhere = {
        let t = pay(0, 1, a, b, 120);
        (t.body().to_vec(), t.sign(&other_domain, &ALICE))
    };
    let mut other = start.clone();
    let leaf = witness::leaf(&mut other, &DOMAIN, std::slice::from_ref(&elsewhere));
    assert_eq!(other.tree.root(), start.tree.root());
    assert_eq!(refusal(&DOMAIN, ends(&leaf), &leaf.streams), None);
    let mut there = start.clone();
    let passed = witness::leaf(&mut there, &other_domain, std::slice::from_ref(&elsewhere));
    assert_ne!(there.tree.root(), start.tree.root());
    assert_eq!(refusal(&other_domain, ends(&passed), &passed.streams), None);
    // Claimed to have passed here, told what it is told where it passes.
    let mut here = there.clone();
    here.standard.inbox = other.accumulator();
    let claim = Ends { before: leaf.before, after: here.configuration(), inbox: leaf.inbox };
    refused("a transfer signed for another machine proven as passed", &mut kinds, &DOMAIN, claim, &padded(&leaf.streams));
    println!("forged outcomes, by the function whose check refused each: {kinds:?}");

    // Every cell the leaf is told is bound: of the transfer's run, every stream; of the withdrawal's, the
    // standard's (the ledger it starts from, the entry, the outbox's path).
    let mut cells = std::collections::BTreeMap::new();
    let tried = every_cell(&honest, &[], &mut cells) + every_cell(&draw_leaf, &["as_ledger", "as_entry", "as_path"], &mut cells);
    println!("{tried} cells changed one at a time, each refused by a check; by function: {cells:?}");
}

/// A spent id is not the prover's to revive: a deposit whose id was spent cannot be proven as making its coin
/// again, and a transfer of a spent coin cannot be proven as spending it, even told the leaves of a tree where it
/// is live.
#[test]
fn spent_ids_stay_spent() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let mut kinds = std::collections::BTreeMap::new();
    let minted = mint_id(&a, &salt(1));
    let live = Ledger::with(&[(minted, coin(a, 100))]);
    let mut start = live.clone();
    start.tree.set(&minted, SPENT);
    start.coins.clear();

    // The deposit again: honestly refunded. Claimed to have made its coin, told the leaves of the tree where the
    // id is free.
    let again = deposit(&a, 1, 100);
    let mut idle = start.clone();
    let honest = witness::leaf_of(&mut idle, &DOMAIN, std::slice::from_ref(&again));
    assert_eq!(idle.tree.root(), start.tree.root());
    assert_eq!(idle.standard.outbox.exits(), 1);
    assert_eq!(refusal(&DOMAIN, ends(&honest), &honest.streams), None);
    let mut free = Ledger::default();
    let free_leaf = witness::leaf_of(&mut free, &DOMAIN, std::slice::from_ref(&again));
    let mut revived = live.clone();
    revived.standard.take(&again.entry, &flat(&again.first), &flat(&again.second), &mut Hints::default());
    assert_eq!(revived.inbox(), idle.inbox());
    let claim = Ends { before: honest.before, after: revived.configuration(), inbox: honest.inbox };
    let mut lied = honest.streams.clone();
    for name in ["cs_leaf", "cs_path"] {
        lied.iter_mut().find(|(stream, _)| stream == name).unwrap().1 = entries(&free_leaf.streams, name).to_vec();
    }
    refused("a spent deposit id made again", &mut kinds, &DOMAIN, claim, &padded(&lied));

    // A transfer of the spent coin: honestly nothing. Claimed to have passed, told the leaves where it is live.
    let transfer = signed(Transfer::send([minted; 2], a, b, number(60)), &ALICE);
    let mut idle = start.clone();
    let honest = witness::leaf(&mut idle, &DOMAIN, std::slice::from_ref(&transfer));
    assert_eq!(idle.tree.root(), start.tree.root());
    assert_eq!(refusal(&DOMAIN, ends(&honest), &honest.streams), None);
    let mut as_live = live.clone();
    let live_leaf = witness::leaf(&mut as_live, &DOMAIN, std::slice::from_ref(&transfer));
    assert_ne!(as_live.tree.root(), live.tree.root());
    let mut spent_twice = as_live.clone();
    spent_twice.standard.inbox = idle.accumulator();
    let claim = Ends { before: honest.before, after: spent_twice.configuration(), inbox: honest.inbox };
    let mut lied = honest.streams.clone();
    for name in ["cs_leaf", "cs_coin", "cs_path"] {
        let told = entries(&live_leaf.streams, name).to_vec();
        match lied.iter_mut().find(|(stream, _)| stream == name) {
            Some(stream) => stream.1 = told,
            None => lied.push((name.to_string(), told)),
        }
    }
    refused("a spent coin spent again", &mut kinds, &DOMAIN, claim, &padded(&lied));
    println!("spent ids revived, by the function whose check refused each: {kinds:?}");
}

/// Witnessed transfers: the signature is the prover's, the leaf asserts it, and every other check fails with
/// nothing done. The reorder case again, all witnessed: the transfer ahead of its coin proves as nothing.
#[test]
fn witnessed_transfers_prove() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let start = holding(&[(0, coin(a, 100))], &[]);
    let first = pay(0, 0, a, b, 30);
    let [_, change] = first.outputs(&DOMAIN);
    let second = Transfer::send([change; 2], a, b, number(50));
    let w = |t: Transfer| Posting::witnessed(&t.body(), &t.sign(&DOMAIN, &ALICE));
    let postings = [w(second), w(first), w(second), deposit(&b, 4, 100)];
    let mut reference = start.clone();
    let said: Vec<Outcome> = postings.iter().map(|p| reference.take(&DOMAIN, p).unwrap()).collect();
    assert_eq!(said[0], nothing(Why::Absent));
    assert!(matches!(said[1], Outcome::Sent { .. }) && matches!(said[2], Outcome::Sent { .. }));
    assert_eq!(said[3], Outcome::Deposited { id: mint_id(&b, &salt(4)) });
    let mut ledger = start.clone();
    let leaf = witness::leaf_of(&mut ledger, &DOMAIN, &postings);
    let cycles = proves(&DOMAIN, ends(&leaf), leaf.streams).expect("witnessed transfers prove");
    println!("three witnessed transfers and a deposit: {cycles} cycles");
    assert_eq!(ledger.configuration(), reference.configuration());
    assert_eq!(ledger.owned(&a), vec![(second.outputs(&DOMAIN)[1], number(20))]);
}

/// The stream `name` of `streams` with every entry replaced.
fn replaced(streams: &witness::Streams, name: &str, entries: Vec<Vec<E>>) -> witness::Streams {
    let mut out = streams.clone();
    out.iter_mut().find(|(stream, _)| stream == name).unwrap().1 = entries;
    out
}

/// Which kind a message is, and whether a witnessed one is signed, are not the prover's to say.
#[test]
fn witnessing_is_not_the_provers_to_choose() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let start = holding(&[(0, coin(a, 100))], &[]);
    let transfer = pay(0, 0, a, b, 30);
    let mut kinds = std::collections::BTreeMap::new();
    // The one message's entry, said to be witnessed.
    let as_witnessed = || vec![vec![aseity::gpow(Entry::Witnessed.number())]];

    // A transfer with a bad signature, witnessed: posted whole it proves as nothing; claimed witnessed, with
    // the state as it was and the inbox over the body alone, the leaf's assertion refuses it.
    let mut bad = transfer.sign(&DOMAIN, &ALICE);
    bad[16 * 300] ^= 1;
    let mut idle = start.clone();
    let whole_leaf = witness::leaf(&mut idle, &DOMAIN, &[(transfer.body().to_vec(), bad.clone())]);
    assert_eq!(refusal(&DOMAIN, ends(&whole_leaf), &whole_leaf.streams), None);
    let mut claimed = start.clone();
    claimed.standard.inbox = coins::hash(&start.accumulator(), &coins::witnessed_commitment(&transfer.body()));
    let claim = Ends { before: whole_leaf.before, after: claimed.configuration(), inbox: claimed.inbox() };
    refused("a witnessed transfer badly signed", &mut kinds, &DOMAIN, claim, &padded(&replaced(&whole_leaf.streams, "as_entry", as_witnessed())));

    // A witnessed transfer claimed as posted whole, and a whole one claimed as witnessed: the entry is the
    // prover's to say, and the inbox it makes is not the one claimed.
    let signature = transfer.sign(&DOMAIN, &ALICE);
    let mut by_witness = start.clone();
    let witnessed = witness::leaf_of(&mut by_witness, &DOMAIN, &[Posting::witnessed(&transfer.body(), &signature)]);
    assert_eq!(refusal(&DOMAIN, ends(&witnessed), &witnessed.streams), None);
    let mut as_whole = start.clone();
    let posted = witness::leaf(&mut as_whole, &DOMAIN, &[(transfer.body().to_vec(), signature.clone())]);
    assert_eq!(as_whole.tree.root(), by_witness.tree.root());
    refused("a witnessed transfer claimed whole", &mut kinds, &DOMAIN, ends(&posted), &padded(&witnessed.streams));
    refused("a whole transfer claimed witnessed", &mut kinds, &DOMAIN, ends(&witnessed), &padded(&posted.streams));
    refused("a whole transfer said witnessed", &mut kinds, &DOMAIN, ends(&posted), &padded(&replaced(&posted.streams, "as_entry", as_witnessed())));

    // A deposit's bytes said witnessed: only a transfer or a withdrawal may be. The claim is what the leaf would
    // compute of it but for that assertion: the state as it was, the inbox over the first stream alone.
    let bytes = mint(&b, &salt(1));
    let mut unpaid = start.clone();
    let unpaid_leaf = witness::leaf(&mut unpaid, &DOMAIN, &[(bytes.clone(), vec![])]);
    assert_eq!(unpaid.tree.root(), start.tree.root());
    let mut claimed = start.clone();
    claimed.standard.inbox = coins::hash(&start.accumulator(), &coins::witnessed_commitment(&bytes));
    let claim = Ends { before: unpaid_leaf.before, after: claimed.configuration(), inbox: claimed.inbox() };
    refused("a deposit's bytes said witnessed", &mut kinds, &DOMAIN, claim, &padded(&replaced(&unpaid_leaf.streams, "as_entry", as_witnessed())));
    println!("forged witnessing, by the function whose check refused each: {kinds:?}");
}
