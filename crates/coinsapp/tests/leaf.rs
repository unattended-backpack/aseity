//! The coins leaf against the reference machine: what the reference computes the leaf proves, and nothing else.
//!
//! Three things are held here. Every message a poster can send has an outcome the leaf proves, the reference's
//! (a message no proof could pass would stop the machine for good). A posted signature is accepted exactly when
//! upstream's `lean_sphincs::verify` accepts it. And the outcome is the prover's to compute, not to choose: a
//! transfer that passes cannot be proven as one that does nothing, nor the reverse, nor can any one cell the
//! leaf is told be another.
use coins::{BODY_BYTES, Coin, Id, Key, Ledger, Outcome, Posting, SIGNATURE_BYTES, SPENT, Transfer, Why, Word, cell, mint, mint_id, public_key};
use coinsapp::{app, witness};
use hub::Ends;
use lean_vm_core::StableProver;
use verifier::E;

const DOMAIN: Word = [3u8; 32];
const ALICE: [u8; 32] = [1u8; 32];
const BOB: [u8; 32] = [2u8; 32];

type Message = (Vec<u8>, Vec<u8>);

/// An id that looks like any other: a hash.
fn id(n: u8) -> Id {
    coins::hash(&[n; 32], &[0; 32])
}

fn salt(n: u8) -> [u8; 16] {
    [n; 16]
}

/// A machine holding these coins, under the ids `id(n)`, with the ids `id(n)` of `spent` marked spent.
fn holding(coins: &[(u8, Coin)], spent: &[u8]) -> Ledger {
    let pairs: Vec<(Id, Coin)> = coins.iter().map(|&(n, coin)| (id(n), coin)).collect();
    let mut ledger = Ledger::with(&pairs);
    for &n in spent {
        ledger.tree.set(&id(n), SPENT);
    }
    ledger
}

/// A transfer of the coins `id(x)` and `id(y)`.
fn pay(x: u8, y: u8, owner: Key, to: Key, amount: u32) -> Transfer {
    Transfer { coins: [id(x), id(y)], owner, to, amount }
}

fn ends(leaf: &witness::Leaf) -> Ends {
    Ends { before: leaf.before, after: leaf.after, inbox: leaf.inbox }
}

fn proves(domain: &Word, ends: Ends, streams: witness::Streams) -> Option<usize> {
    let (proof, stats) = app().prove_leaf::<StableProver>(domain, ends, streams, 1).ok()?;
    assert!(proof.verify(app()), "a proof made verifies");
    Some(stats.cycles)
}

/// Prove the machine's run over the messages, which leaves it where the reference is left. Returns the cycles.
fn prove(ledger: &mut Ledger, messages: &[Message]) -> usize {
    let leaf = witness::leaf(ledger, &DOMAIN, messages);
    proves(&DOMAIN, ends(&leaf), leaf.streams).expect("the leaf proves what the reference computed")
}

/// A transfer signed by the secret, for the test's machine.
fn signed(transfer: Transfer, secret: &[u8; 32]) -> Message {
    (transfer.body().to_vec(), transfer.sign(&DOMAIN, secret))
}

/// What the reference makes of each message, in turn, from this state.
fn outcomes(ledger: &Ledger, messages: &[Message]) -> Vec<Outcome> {
    let mut reference = ledger.clone();
    messages.iter().map(|(first, second)| reference.consume(&DOMAIN, first, second)).collect()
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

#[test]
fn mints_and_a_transfer_prove() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let mut ledger = Ledger::default();
    println!("no messages: {} cycles", prove(&mut ledger, &[]));
    let cycles = prove(&mut ledger, &[(mint(&a, &salt(1)), vec![]), (mint(&a, &salt(2)), b"ignored".to_vec())]);
    println!("two mints: {cycles} cycles");
    let (one, two) = (mint_id(&a, &salt(1)), mint_id(&a, &salt(2)));
    let mut held = vec![(one, 100), (two, 100)];
    held.sort();
    assert_eq!(ledger.owned(&a), held);
    let transfer = Transfer { coins: [one, two], owner: a, to: b, amount: 130 };
    let [paid, change] = transfer.outputs(&DOMAIN);
    let message = signed(transfer, &ALICE);
    assert_eq!(
        outcomes(&ledger, std::slice::from_ref(&message)),
        [Outcome::Sent { spent: vec![one, two], paid: Some(paid), change: Some(change) }]
    );
    println!("one transfer of two coins: {} cycles", prove(&mut ledger, std::slice::from_ref(&message)));
    assert_eq!(ledger.owned(&b), vec![(paid, 130)]);
    assert_eq!(ledger.owned(&a), vec![(change, 70)]);
    // Posted again, it proves as a message that does nothing: its coins are spent.
    let root = ledger.tree.root();
    assert_eq!(outcomes(&ledger, std::slice::from_ref(&message)), [nothing(Why::Absent)]);
    println!("the transfer again: {} cycles", prove(&mut ledger, &[message]));
    assert_eq!(ledger.tree.root(), root);
}

/// The fix ids are for: a transfer that spends another's change, consumed ahead of it, proves as nothing, and
/// the same bytes posted again spend the change. The coins end as they would in order.
#[test]
fn a_transfer_ahead_of_its_coins_proves_and_waits() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let start = holding(&[(0, Coin { owner: a, value: 100 })], &[]);
    let first = pay(0, 0, a, b, 30);
    let [_, change] = first.outputs(&DOMAIN);
    let second = Transfer { coins: [change; 2], owner: a, to: b, amount: 50 };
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
    assert_eq!(reordered.owned(&a), vec![(second.outputs(&DOMAIN)[1], 20)]);
}

/// An id is used once: a mint whose id a coin has, or had, does nothing; so does a transfer whose coin's id is
/// taken, which no hash makes happen but a state can be built to show.
#[test]
fn used_ids_do_nothing() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let mut ledger = Ledger::default();
    let first = mint_id(&a, &salt(1));
    let transfer = Transfer { coins: [first; 2], owner: a, to: b, amount: 100 };
    let messages = [(mint(&a, &salt(1)), vec![]), (mint(&a, &salt(1)), vec![]), signed(transfer, &ALICE), (mint(&a, &salt(1)), vec![])];
    let said = outcomes(&ledger, &messages);
    assert_eq!(said[1], nothing(Why::Used));
    assert!(matches!(said[2], Outcome::Sent { .. }));
    // Spent, and still used.
    assert_eq!(said[3], nothing(Why::Used));
    prove(&mut ledger, &messages);
    assert_eq!(ledger.owned(&a), vec![]);
    // The ids a transfer would make, taken: the recipient's coin's, then the change's.
    for taken in 0..2 {
        let transfer = pay(0, 0, a, b, 40);
        let target = transfer.outputs(&DOMAIN)[taken];
        let mut ledger = Ledger::with(&[(id(0), Coin { owner: a, value: 100 }), (target, Coin { owner: b, value: 1 })]);
        let before = ledger.tree.root();
        let message = signed(transfer, &ALICE);
        assert_eq!(outcomes(&ledger, std::slice::from_ref(&message)), [nothing(Why::Used)]);
        prove(&mut ledger, &[message]);
        assert_eq!(ledger.tree.root(), before);
    }
}

/// Every stream a poster can send that is neither kind: the leaf proves it changed nothing but the accumulator.
#[test]
fn streams_of_no_kind_do_nothing() {
    let a = public_key(&ALICE);
    let mut ledger = holding(&[(0, Coin { owner: a, value: 100 })], &[]);
    let good = signed(pay(0, 0, a, a, 1), &ALICE);
    let mut messages: Vec<Message> = Vec::new();
    // First streams of every length around the two kinds', around a chunk, and the longest the inbox takes.
    for len in [0, 1, 16, 48, 63, 65, 128, 159, 161, 271, 272, 273, 544, 7776, 32_767] {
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
    // A mint and a transfer whose first cell is not their kind's: another number, and a cell that is no number.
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
    for kind in [cell(0), cell(2), [0xff; 16], {
        let mut high = cell(1);
        high[15] = 0x80;
        high
    }] {
        let mut transfer = good.0.clone();
        transfer[..16].copy_from_slice(&kind);
        // Signed as it stands, so that the kind is all that is wrong with it.
        let signature = coins::pad(&lean_sphincs::sign(&ALICE, &coins::digest(&DOMAIN, &transfer)));
        kinds.push((transfer, signature));
    }
    assert_eq!(outcomes(&ledger, &kinds), vec![nothing(Why::Kind); kinds.len()]);
    messages.extend(kinds);
    let before = ledger.tree.root();
    let cycles = prove(&mut ledger, &messages);
    println!("{} messages of no kind: {cycles} cycles", messages.len());
    assert_eq!(ledger.tree.root(), before);
    // The coin is still there to spend.
    prove(&mut ledger, &[good]);
    assert_eq!(ledger.owned(&a).iter().map(|&(_, value)| value).sum::<u32>(), 100);
    assert_eq!(ledger.owned(&a).len(), 2);
}

/// A transfer with one thing wrong with it, each signed by the owner as it stands: nothing happens, and the
/// reference names the thing.
#[test]
fn transfers_that_fail_one_check_do_nothing() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let start = holding(
        &[
            (0, Coin { owner: a, value: 100 }),
            (1, Coin { owner: a, value: 50 }),
            (2, Coin { owner: b, value: 7 }),
            (5, Coin { owner: a, value: u32::MAX }),
            (6, Coin { owner: a, value: 1 }),
        ],
        // 3 and 4 were spent; 7 and up were never used.
        &[3, 4],
    );
    let transfer = |x: u8, y: u8, amount: u32| pay(x, y, a, b, amount);
    // A body with one cell replaced, signed as it stands.
    let with = |base: Transfer, at: usize, value: [u8; 16]| -> Message {
        let mut body = base.body().to_vec();
        body[at..at + 16].copy_from_slice(&value);
        let signature = coins::pad(&lean_sphincs::sign(&ALICE, &coins::digest(&DOMAIN, &body)));
        (body, signature)
    };
    let big = |low: u32, byte: usize| {
        let mut out = cell(low.into());
        out[byte] = 1;
        out
    };
    let cases: Vec<(&str, Message, Why)> = vec![
        // Amounts that are not below 2^32: bit 32, a bit of the high limb. Their low bits are an amount the coin
        // covers.
        ("amount, bit 32", with(transfer(0, 0, 1), 144, big(1, 4)), Why::Number),
        ("amount, high limb", with(transfer(0, 0, 1), 144, big(1, 9)), Why::Number),
        // Ids with no coin: spent, never used.
        ("coin a spent", signed(transfer(3, 3, 1), &ALICE), Why::Absent),
        ("coin a never made", signed(transfer(7, 7, 1), &ALICE), Why::Absent),
        ("coin b spent", signed(transfer(0, 4, 1), &ALICE), Why::Absent),
        ("coin b never made", signed(transfer(0, 200, 1), &ALICE), Why::Absent),
        // Another key's coin, first or second.
        ("slot a is Bob's", signed(transfer(2, 2, 1), &ALICE), Why::Owner),
        ("slot b is Bob's", signed(transfer(0, 2, 1), &ALICE), Why::Owner),
        // More than the coins hold, by one; and coins that hold more than a coin can, by one.
        ("one coin, one over", signed(transfer(0, 0, 101), &ALICE), Why::Amount),
        ("two coins, one over", signed(transfer(0, 1, 151), &ALICE), Why::Amount),
        ("the most there is", signed(transfer(1, 1, u32::MAX), &ALICE), Why::Amount),
        ("coins that overflow", signed(transfer(5, 6, 1), &ALICE), Why::Amount),
        // A signature that is not the owner's of this transfer here.
        ("signed by Bob", signed(transfer(0, 0, 1), &BOB), Why::Signature),
        ("signed for another machine", {
            let t = transfer(0, 0, 1);
            (t.body().to_vec(), t.sign(&[4u8; 32], &ALICE))
        }, Why::Signature),
        ("another transfer's signature", {
            let t = transfer(0, 0, 1);
            (t.body().to_vec(), transfer(0, 0, 2).sign(&DOMAIN, &ALICE))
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

/// The edges that pass: the whole of the coins, nothing at all, a coin named twice, the largest sum.
#[test]
fn transfers_at_the_edges_pass() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let mut ledger = holding(
        &[
            (0, Coin { owner: a, value: 100 }),
            (1, Coin { owner: a, value: 50 }),
            (2, Coin { owner: a, value: u32::MAX - 1 }),
            (3, Coin { owner: a, value: 1 }),
            (4, Coin { owner: a, value: 9 }),
        ],
        &[],
    );
    let transfers = [
        // Exactly what two coins hold: no change.
        pay(0, 1, a, b, 150),
        // The largest sum a coin can hold, all of it.
        pay(2, 3, a, b, u32::MAX),
        // Nothing: the coin comes back whole as change, under a new id.
        pay(4, 4, a, b, 0),
    ];
    let out = |k: usize, i: usize| transfers[k].outputs(&DOMAIN)[i];
    let messages: Vec<Message> = transfers.iter().map(|t| signed(*t, &ALICE)).collect();
    assert_eq!(
        outcomes(&ledger, &messages),
        [
            Outcome::Sent { spent: vec![id(0), id(1)], paid: Some(out(0, 0)), change: None },
            Outcome::Sent { spent: vec![id(2), id(3)], paid: Some(out(1, 0)), change: None },
            Outcome::Sent { spent: vec![id(4)], paid: None, change: Some(out(2, 1)) },
        ]
    );
    let cycles = prove(&mut ledger, &messages);
    println!("three transfers at the edges: {cycles} cycles");
    let mut paid = vec![(out(0, 0), 150), (out(1, 0), u32::MAX)];
    paid.sort();
    assert_eq!(ledger.owned(&b), paid);
    assert_eq!(ledger.owned(&a), vec![(out(2, 1), 9)]);
}

/// A posted signature is accepted exactly when upstream's verifier accepts it, and the leaf proves either way:
/// signatures with one value of each kind changed, and streams of noise.
#[test]
fn a_signature_is_upstreams_to_judge() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    // Where each kind of value is in the stream, in cells (the leaf's CS_SIG_* constants).
    let layer = |k: usize| 265 + [0, 73, 146][k];
    let changes: Vec<(&str, usize)> = vec![
        ("the randomizer", 0),
        ("the first FORS secret", 16),
        ("a FORS node", 16 * 2),
        ("the last FORS node", 16 * 264 + 15),
        ("a counter", 16 * layer(0)),
        ("a counter's fourth byte", 16 * layer(1) + 3),
        ("the byte after a counter", 16 * layer(0) + 4),
        ("a counter's last padding byte", 16 * layer(2) + 15),
        ("a chain value", 16 * (layer(0) + 1)),
        ("the last chain value", 16 * (layer(2) + 64) + 7),
        ("a path node", 16 * (layer(0) + 65)),
        ("the last path node", SIGNATURE_BYTES - 1),
    ];
    let count = changes.len() as u8 + 6;
    let coins: Vec<(u8, Coin)> = (0..count).map(|n| (n, Coin { owner: a, value: 10 })).collect();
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
            _ => noise(u64::from(k), SIGNATURE_BYTES),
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

/// The outcome is not the prover's to choose.
#[test]
fn the_prover_has_no_say() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let other_domain: Word = [4u8; 32];
    let start = holding(&[(0, Coin { owner: a, value: 100 }), (1, Coin { owner: a, value: 50 })], &[]);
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

    // A transfer that passes, claimed to have done nothing: the state before, the accumulator moved.
    let mut skipped = start.clone();
    skipped.inbox = applied.inbox;
    let claim = Ends { before: honest.before, after: skipped.configuration(), inbox: honest.inbox };
    refused("a passing transfer proven as nothing", &mut kinds, &DOMAIN, claim, &padded(&honest.streams));

    // A transfer that fails, claimed to have passed: told what the leaf would be told had it passed.
    let mut forced = start.clone();
    forced.consume(&DOMAIN, &good.0, &good.1);
    forced.inbox = idle.inbox;
    let claim = Ends { before: declined.before, after: forced.configuration(), inbox: declined.inbox };
    refused("a failing transfer proven as passed", &mut kinds, &DOMAIN, claim, &padded(&declined.streams));

    // The same of the other branches. A mint claimed to have done nothing, and a stream of no kind claimed to
    // have minted (told the path a mint is told).
    let mut minted = start.clone();
    let mint_leaf = witness::leaf(&mut minted, &DOMAIN, &[(mint(&b, &salt(1)), vec![])]);
    assert_eq!(refusal(&DOMAIN, ends(&mint_leaf), &mint_leaf.streams), None);
    let mut unminted = start.clone();
    unminted.inbox = minted.inbox;
    let claim = Ends { before: mint_leaf.before, after: unminted.configuration(), inbox: mint_leaf.inbox };
    refused("a mint proven as nothing", &mut kinds, &DOMAIN, claim, &padded(&mint_leaf.streams));
    let mut long = mint(&b, &salt(1));
    long.push(0);
    let mut nowhere = start.clone();
    let none_leaf = witness::leaf(&mut nowhere, &DOMAIN, &[(long, vec![])]);
    assert_eq!(refusal(&DOMAIN, ends(&none_leaf), &none_leaf.streams), None);
    let mut would = minted.clone();
    would.inbox = nowhere.inbox;
    let claim = Ends { before: none_leaf.before, after: would.configuration(), inbox: none_leaf.inbox };
    let told = with(&none_leaf.streams, "cs_path", entries(&mint_leaf.streams, "cs_path"));
    let told = with(&told, "cs_leaf", entries(&mint_leaf.streams, "cs_leaf"));
    refused("a stream of no kind proven as a mint", &mut kinds, &DOMAIN, claim, &padded(&told));

    // Another key's coins spent: Bob signs for Alice's coins, and is told what a passing transfer is told.
    let theft = signed(pay(0, 1, b, b, 120), &BOB);
    let mut robbed = start.clone();
    let theft_leaf = witness::leaf(&mut robbed, &DOMAIN, std::slice::from_ref(&theft));
    assert_eq!(robbed.tree.root(), start.tree.root());
    assert_eq!(refusal(&DOMAIN, ends(&theft_leaf), &theft_leaf.streams), None);
    let mut taken = holding(&[(0, Coin { owner: b, value: 100 }), (1, Coin { owner: b, value: 50 })], &[]);
    taken.consume(&DOMAIN, &theft.0, &theft.1);
    taken.inbox = robbed.inbox;
    let claim = Ends { before: theft_leaf.before, after: taken.configuration(), inbox: theft_leaf.inbox };
    refused("another key's coins proven as spent", &mut kinds, &DOMAIN, claim, &padded(&theft_leaf.streams));
    // And with the coins said to be Bob's own: the leaves the tree holds are not his.
    let mut lied = theft_leaf.streams.clone();
    let bobs = holding(&[(0, Coin { owner: b, value: 100 }), (1, Coin { owner: b, value: 50 })], &[]);
    let mut as_bob = bobs.clone();
    let as_bob_leaf = witness::leaf(&mut as_bob, &DOMAIN, std::slice::from_ref(&theft));
    for name in ["cs_leaf", "cs_coin", "cs_path"] {
        let stream = lied.iter_mut().find(|(stream, _)| stream == name).unwrap();
        stream.1 = entries(&as_bob_leaf.streams, name).to_vec();
    }
    let claim = Ends { before: theft_leaf.before, after: taken.configuration(), inbox: theft_leaf.inbox };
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
    here.inbox = other.inbox;
    let claim = Ends { before: leaf.before, after: here.configuration(), inbox: leaf.inbox };
    refused("a transfer signed for another machine proven as passed", &mut kinds, &DOMAIN, claim, &padded(&leaf.streams));
    println!("forged outcomes, by the function whose check refused each: {kinds:?}");

    // Every cell the leaf is told is bound: with any one of them another, a check refuses the run. The witness
    // is the padded one, so a change that makes the leaf read further finds something to read.
    let base = padded(&honest.streams);
    let mut cells = std::collections::BTreeMap::new();
    let mut tried = 0;
    for (stream, (name, held)) in honest.streams.iter().enumerate() {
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
                    refused(&format!("{name} entry {entry} cell {cell}"), &mut cells, &DOMAIN, ends(&honest), &streams);
                    tried += 1;
                }
            }
        }
    }
    println!("{tried} cells changed one at a time, each refused by a check; by function: {cells:?}");
    let _ = BODY_BYTES;
}

/// A spent id is not the prover's to revive: a mint whose id was spent cannot be proven as minting again, and a
/// transfer of a spent coin cannot be proven as spending it, even told the leaves of a tree where it is live.
#[test]
fn spent_ids_stay_spent() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let mut kinds = std::collections::BTreeMap::new();
    let minted = mint_id(&a, &salt(1));
    let live = Ledger::with(&[(minted, Coin { owner: a, value: 100 })]);
    let mut start = live.clone();
    start.tree.set(&minted, SPENT);
    start.coins.clear();

    // The mint again: honestly nothing. Claimed to have minted, told the leaves of the tree where the id is free.
    let again = (mint(&a, &salt(1)), vec![]);
    let mut idle = start.clone();
    let honest = witness::leaf(&mut idle, &DOMAIN, std::slice::from_ref(&again));
    assert_eq!(idle.tree.root(), start.tree.root());
    assert_eq!(refusal(&DOMAIN, ends(&honest), &honest.streams), None);
    let mut free = Ledger::default();
    let free_leaf = witness::leaf(&mut free, &DOMAIN, std::slice::from_ref(&again));
    let mut revived = live.clone();
    revived.inbox = idle.inbox;
    let claim = Ends { before: honest.before, after: revived.configuration(), inbox: honest.inbox };
    let mut lied = honest.streams.clone();
    for name in ["cs_leaf", "cs_path"] {
        lied.iter_mut().find(|(stream, _)| stream == name).unwrap().1 = entries(&free_leaf.streams, name).to_vec();
    }
    refused("a spent mint id minted again", &mut kinds, &DOMAIN, claim, &padded(&lied));

    // A transfer of the spent coin: honestly nothing. Claimed to have passed, told the leaves where it is live.
    let transfer = signed(Transfer { coins: [minted; 2], owner: a, to: b, amount: 60 }, &ALICE);
    let mut idle = start.clone();
    let honest = witness::leaf(&mut idle, &DOMAIN, std::slice::from_ref(&transfer));
    assert_eq!(idle.tree.root(), start.tree.root());
    assert_eq!(refusal(&DOMAIN, ends(&honest), &honest.streams), None);
    let mut as_live = live.clone();
    let live_leaf = witness::leaf(&mut as_live, &DOMAIN, std::slice::from_ref(&transfer));
    assert_ne!(as_live.tree.root(), live.tree.root());
    let mut spent_twice = as_live.clone();
    spent_twice.inbox = idle.inbox;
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
    let start = holding(&[(0, Coin { owner: a, value: 100 })], &[]);
    let first = pay(0, 0, a, b, 30);
    let [_, change] = first.outputs(&DOMAIN);
    let second = Transfer { coins: [change; 2], owner: a, to: b, amount: 50 };
    let w = |t: Transfer| Posting::witnessed(&t.body(), &t.sign(&DOMAIN, &ALICE));
    let postings = [w(second), w(first), w(second), (Posting::whole(&mint(&b, &salt(4)), &[]))];
    let mut reference = start.clone();
    let said: Vec<Outcome> = postings.iter().map(|p| reference.take(&DOMAIN, p).unwrap()).collect();
    assert_eq!(said[0], nothing(Why::Absent));
    assert!(matches!(said[1], Outcome::Sent { .. }) && matches!(said[2], Outcome::Sent { .. }));
    let mut ledger = start.clone();
    let leaf = witness::leaf_of(&mut ledger, &DOMAIN, &postings);
    let cycles = proves(&DOMAIN, ends(&leaf), leaf.streams).expect("witnessed transfers prove");
    println!("three witnessed transfers and a mint: {cycles} cycles");
    assert_eq!(ledger.configuration(), reference.configuration());
    assert_eq!(ledger.owned(&a), vec![(second.outputs(&DOMAIN)[1], 20)]);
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
    let start = holding(&[(0, Coin { owner: a, value: 100 })], &[]);
    let transfer = pay(0, 0, a, b, 30);
    let mut kinds = std::collections::BTreeMap::new();
    let flag = |on: bool| vec![vec![E::new(u64::from(on), 0)]];

    // A transfer with a bad signature, witnessed: posted whole it proves as nothing; claimed witnessed, with
    // the state as it was and the inbox over the body alone, the leaf's assertion refuses it.
    let mut bad = transfer.sign(&DOMAIN, &ALICE);
    bad[16 * 300] ^= 1;
    let mut idle = start.clone();
    let whole = witness::leaf(&mut idle, &DOMAIN, &[(transfer.body().to_vec(), bad.clone())]);
    assert_eq!(refusal(&DOMAIN, ends(&whole), &whole.streams), None);
    let mut claimed = start.clone();
    claimed.inbox = coins::hash(&start.inbox, &coins::witnessed_commitment(&transfer.body()));
    let claim = Ends { before: whole.before, after: claimed.configuration(), inbox: claimed.inbox };
    refused("a witnessed transfer badly signed", &mut kinds, &DOMAIN, claim, &padded(&replaced(&whole.streams, "cs_witnessed", flag(true))));

    // A witnessed transfer claimed as posted whole, and a whole one claimed as witnessed: the flag is the
    // prover's, and the accumulator it makes is not the one claimed.
    let signature = transfer.sign(&DOMAIN, &ALICE);
    let mut as_witnessed = start.clone();
    let witnessed = witness::leaf_of(&mut as_witnessed, &DOMAIN, &[Posting::witnessed(&transfer.body(), &signature)]);
    assert_eq!(refusal(&DOMAIN, ends(&witnessed), &witnessed.streams), None);
    let mut as_whole = start.clone();
    let posted = witness::leaf(&mut as_whole, &DOMAIN, &[(transfer.body().to_vec(), signature.clone())]);
    assert_eq!(as_whole.tree.root(), as_witnessed.tree.root());
    refused("a witnessed transfer claimed whole", &mut kinds, &DOMAIN, ends(&posted), &padded(&witnessed.streams));
    refused("a whole transfer claimed witnessed", &mut kinds, &DOMAIN, ends(&witnessed), &padded(&posted.streams));
    refused("a whole transfer flagged witnessed", &mut kinds, &DOMAIN, ends(&posted), &padded(&replaced(&posted.streams, "cs_witnessed", flag(true))));

    // A mint flagged witnessed: only a transfer may be.
    let mut minted = start.clone();
    let mint_leaf = witness::leaf(&mut minted, &DOMAIN, &[(mint(&b, &salt(1)), vec![])]);
    let mut claimed = minted.clone();
    claimed.inbox = coins::hash(&start.inbox, &coins::witnessed_commitment(&mint(&b, &salt(1))));
    let claim = Ends { before: mint_leaf.before, after: claimed.configuration(), inbox: claimed.inbox };
    refused("a mint flagged witnessed", &mut kinds, &DOMAIN, claim, &padded(&replaced(&mint_leaf.streams, "cs_witnessed", flag(true))));
    println!("forged witnessing, by the function whose check refused each: {kinds:?}");
}
