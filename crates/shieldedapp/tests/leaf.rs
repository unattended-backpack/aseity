//! The shielded app's two modes: a transaction's proof makes the claim of what the reference accepts and refuses
//! what it refuses, every transaction announcing the same sizes; a leaf consumes one message of the inbox as the
//! reference does (a transaction's message applied, a deposit's note made, other wei paid back, the rest passed),
//! and nothing else.

use primitives::field::F128;
use std::collections::BTreeMap;
use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, Note, Spend, Transaction, Word, ZERO};
use shieldedapp::{
    Message, Refused, Streams, TxProof, app, leaf_streams, output_for, proof_streams, prove_claim, prove_leaf,
    prove_transaction, to_witness,
};

const DOMAIN: Word = [7; 32];
/// One ether, in wei: what a test deposits.
const ETHER: u128 = 1_000_000_000_000_000_000;

fn word(n: u8) -> Word {
    [n; 32]
}

/// The L1 account a test's deposits come from, as a word.
fn origin() -> Word {
    aseity::address(&[0xee; 20])
}

/// A deposit of `value` wei to `key`, hidden by the rcm `word(seed)`, into `ledger` as it stands: the queued message
/// and the note it makes in the ledger's next slot.
fn deposit(ledger: &Ledger, key: Word, value: u128, seed: u8) -> (Message, Note) {
    let rho = shielded::deposit_rho(&DOMAIN, &ledger.accumulator());
    let note = Note { owner: shielded::address(&key), value, rho, rcm: word(seed) };
    let message =
        Message::Queued { first: note.inner().to_vec(), second: vec![], origin: origin(), value: aseity::number(value) };
    (message, note)
}

/// Consume a message through a leaf, as an observer checks it.
fn settle(ledger: &mut Ledger, message: &Message) {
    let started = std::time::Instant::now();
    let (leaf, stats) = prove_leaf(ledger, message, &DOMAIN).expect("it is consumed");
    println!("leaf: {} cycles, {:.2} s", stats.cycles, started.elapsed().as_secs_f64());
    leaf.verify(ledger).expect("the leaf verifies");
}

/// Deposit through a leaf: the note made, and its slot.
fn deposited(ledger: &mut Ledger, key: Word, value: u128, seed: u8) -> (Note, u32) {
    let (message, note) = deposit(ledger, key, value, seed);
    let slot = ledger.count as u32;
    settle(ledger, &message);
    assert_eq!(ledger.commitments.leaf(slot), note.commitment());
    (note, slot)
}

/// Deposit as the reference does, with no leaf: for a test whose subject is elsewhere.
fn given(ledger: &mut Ledger, key: Word, value: u128, seed: u8) -> (Note, u32) {
    let (message, note) = deposit(ledger, key, value, seed);
    let slot = ledger.count as u32;
    message.consume(ledger, &DOMAIN).unwrap();
    (note, slot)
}

/// A transaction of two dummies and two notes of nothing, anchored to the ledger's newest root: one that moves the
/// trees and no value.
fn nothing(ledger: &Ledger, key: Word, seed: u8) -> Transaction {
    Transaction::new(
        ledger.root(),
        [Spend::dummy(key, word(seed + 1)), Spend::dummy(key, word(seed + 2))],
        [output_for(&key, 0, word(seed)), output_for(&key, 0, word(seed + 3))],
        sealed(seed),
    )
}

/// `from` sends all of `held`, in `slot`, to `to`, anchored to the ledger's newest root.
fn send(ledger: &Ledger, held: Note, slot: u32, from: Word, to: Word, seed: u8) -> Transaction {
    Transaction::new(
        ledger.root(),
        [Spend::at(held, from, slot, &ledger.commitments), Spend::dummy(from, word(seed + 1))],
        [output_for(&to, held.value, word(seed)), output_for(&from, 0, word(seed + 2))],
        sealed(seed),
    )
}

/// `from` pays `value` of `held`, in `slot`, out to the L1 account `to`, and keeps the rest.
fn pay_out(ledger: &Ledger, held: Note, slot: u32, from: Word, to: &[u8; 20], value: u128, seed: u8) -> Transaction {
    Transaction::paying(
        ledger.root(),
        [Spend::at(held, from, slot, &ledger.commitments), Spend::dummy(from, word(seed + 1))],
        [output_for(&from, held.value - value, word(seed)), output_for(&from, 0, word(seed + 2))],
        to,
        value,
        sealed(seed),
    )
}

/// Note ciphertexts: bytes the proof binds and does not read.
fn sealed(seed: u8) -> shielded::Sealed {
    shielded::Sealed { note: [seed; shielded::NOTE_CIPHERTEXT], change: [seed ^ 0xa5; shielded::CHANGE_CIPHERTEXT] }
}

fn proven(tx: &Transaction, seed: u64) -> TxProof {
    let started = std::time::Instant::now();
    let proof = prove_transaction(tx, &DOMAIN, &mut StdRng::seed_from_u64(seed)).expect("a valid transaction");
    println!("transaction proof: {} bytes, {:.2} s", proof.proof.proof.len(), started.elapsed().as_secs_f64());
    assert!(proof.verify());
    proof
}

/// Apply a transaction's message through a leaf, as an observer checks it.
fn apply(ledger: &mut Ledger, proof: &TxProof) {
    let started = std::time::Instant::now();
    let (leaf, stats) = prove_leaf(ledger, &Message::Witnessed(proof.published), &DOMAIN).expect("it applies");
    println!("leaf: {} cycles, {:.2} s", stats.cycles, started.elapsed().as_secs_f64());
    assert_eq!(leaf.proof.claim, Some(proof.published.claim(&DOMAIN)));
    leaf.verify(ledger).expect("the leaf verifies");
}

/// The announced sizes: the proof's first eight scalars (the memory's log, six tables' rows, the rate).
fn announcement(proof: &TxProof) -> &[u8] {
    &proof.proof.proof[..8 * 16]
}

/// The ends of a leaf from `before` to `after`.
fn ends(before: &Ledger, after: &Ledger) -> hub::Ends {
    hub::Ends::of(&before.app(), &before.standard, &after.app(), &after.standard)
}

/// `ledger` after `message`, as the reference consumes it.
fn after(ledger: &Ledger, message: &Message) -> Ledger {
    let mut after = ledger.clone();
    message.consume(&mut after, &DOMAIN).expect("it is consumed");
    after
}

fn cell(bytes: &[u8]) -> F128 {
    F128::new(u64::from_le_bytes(bytes[..8].try_into().unwrap()), u64::from_le_bytes(bytes[8..16].try_into().unwrap()))
}

fn cells(w: &Word) -> Vec<F128> {
    w.chunks(16).map(cell).collect()
}

/// A value's cell, as the guest holds it.
fn value_cell(v: u128) -> F128 {
    cell(&shielded::value_cell(v))
}

fn entries<'a>(streams: &'a Streams, name: &str) -> &'a [Vec<F128>] {
    streams.iter().find(|(n, _)| n == name).map_or(&[], |(_, held)| held.as_slice())
}

/// The stream `name` of `streams` with every entry replaced; made if there is none.
fn replaced(streams: &Streams, name: &str, with: Vec<Vec<F128>>) -> Streams {
    let mut out = streams.clone();
    match out.iter_mut().find(|(n, _)| n == name) {
        Some((_, held)) => *held = with,
        None => out.push((name.to_string(), with)),
    }
    out
}

/// The first entry of the stream `name` set to `value`.
fn set(streams: &mut Streams, name: &str, value: Vec<F128>) {
    streams.iter_mut().find(|(n, _)| n == name).unwrap().1[0] = value;
}

/// The witness with every stream given many more entries than the leaf reads, each a copy of the stream's last: a
/// forged run that asks for more than the honest one did is given it, so that what stops it is a check and not a
/// stream run dry.
fn padded(streams: &Streams) -> Streams {
    let mut out = streams.clone();
    for (_, held) in &mut out {
        if let Some(last) = held.last().cloned() {
            held.extend(std::iter::repeat_n(last, 100));
        }
    }
    out
}

/// Why the leaf refuses `streams` claiming `ends` and naming `claim`, or `None` if it proves.
fn refusal(streams: &Streams, ends: hub::Ends, claim: Option<Word>) -> Option<String> {
    app().claim_leaf_refusal::<lean_vm_core::StableProver>(&DOMAIN, ends, claim, to_witness(padded(streams)))
}

/// The leaf refuses `streams` claiming `ends` and naming `claim`, by a check: a stream run dry is no evidence of
/// one. Returns why.
fn refused_by_a_check(streams: &Streams, ends: hub::Ends, claim: Option<Word>) -> String {
    let why = refusal(streams, ends, claim).expect("the leaf refuses");
    assert!(!why.contains("witness stream"), "stopped for want of a witness, not by a check: {why}");
    println!("refused: {why}");
    why
}

/// The leaf's refusal of `streams` claiming `ends` and naming `claim`, which must name `check`.
fn refused(streams: Streams, ends: hub::Ends, claim: Option<Word>, check: &str) {
    let why = refused_by_a_check(&streams, ends, claim);
    assert!(why.contains(check), "{why}");
}

#[test]
fn the_app_fits_a_lift() {
    let app = app();
    println!(
        "shielded app: {} instructions, {} rows used, {} pages",
        app.program().code_len(),
        hub::App::rows_used(app.program()),
        app.pages()
    );
    assert!(app.pages() <= hub::MAX_PAGES);
}

#[test]
fn alice_to_bob_to_carol() {
    let (alice, bob, carol) = (word(1), word(2), word(3));
    let mut ledger = Ledger::default();
    let (note, slot) = deposited(&mut ledger, alice, ETHER, 10);
    assert_eq!((slot, ledger.held()), (0, aseity::number(ETHER)));
    let to_bob = send(&ledger, note, slot, alice, bob, 20);
    let bob_proof = proven(&to_bob, 2);
    apply(&mut ledger, &bob_proof);
    let to_carol = send(&ledger, to_bob.outputs[0], 2, bob, carol, 30);
    let carol_proof = proven(&to_carol, 3);
    apply(&mut ledger, &carol_proof);
    // Carol takes a fifth out to an L1 account and keeps the rest.
    let out = pay_out(&ledger, to_carol.outputs[0], 4, carol, &[0xca; 20], ETHER / 5, 40);
    let out_proof = proven(&out, 4);
    apply(&mut ledger, &out_proof);
    assert_eq!((ledger.count, ledger.nullifiers.spent()), (8, 6));
    // The wei held stands where the supply stood: what came in, less what went out.
    assert_eq!(ledger.held(), aseity::number(ETHER - ETHER / 5));
    assert_eq!(
        ledger.standard.outbox.leaves,
        [aseity::exit_leaf(&aseity::address(&[0xca; 20]), &aseity::number(ETHER / 5))]
    );
    // Every transaction announces the same sizes, the one that pays out among them.
    assert_eq!(announcement(&bob_proof), announcement(&carol_proof));
    assert_eq!(announcement(&carol_proof), announcement(&out_proof));
}

#[test]
fn transactions_proven_on_one_anchor_apply_in_turn() {
    let (alice, bob) = (word(1), word(2));
    let mut ledger = Ledger::default();
    let mut held = Vec::new();
    for (key, seed) in [(alice, 10), (bob, 14)] {
        held.push(deposited(&mut ledger, key, ETHER, seed));
    }
    // Both proven before either applies, against the same root.
    let from_alice = proven(&send(&ledger, held[0].0, held[0].1, alice, bob, 20), 3);
    let from_bob = proven(&send(&ledger, held[1].0, held[1].1, bob, alice, 30), 4);
    // A leaf proven against the ledger before the first applies is stale after it; the proof is not.
    let (early, _) = prove_leaf(&ledger, &Message::Witnessed(from_bob.published), &DOMAIN).unwrap();
    apply(&mut ledger, &from_alice);
    assert_eq!(early.verify(&mut ledger.clone()), Err(Refused::Stale));
    apply(&mut ledger, &from_bob);
    // Neither applies twice.
    assert!(prove_leaf(&ledger, &Message::Witnessed(from_alice.published), &DOMAIN).is_err());
}

#[test]
fn a_message_that_brings_nothing_is_passed() {
    let mut ledger = Ledger::default();
    given(&mut ledger, word(1), ETHER, 10);
    // Posted whole, or queued with no wei: whatever its bytes, even a deposit's, it moves the inbox alone.
    let (as_deposit, _) = deposit(&ledger, word(2), 0, 11);
    for message in [Message::Whole { first: b"anything at all".to_vec(), second: vec![0xff; 300] }, as_deposit] {
        let before = ledger.clone();
        let (leaf, _) = prove_leaf(&ledger, &message, &DOMAIN).expect("it is passed");
        assert_eq!(leaf.proof.claim, None);
        leaf.verify(&mut ledger).unwrap();
        assert_eq!((ledger.app(), ledger.held()), (before.app(), before.held()));
        assert_eq!(ledger.standard.outbox, before.standard.outbox);
        assert_eq!(ledger.accumulator(), aseity::h(&before.accumulator(), &message.commitment()));
    }
}

#[test]
fn a_paid_message_that_is_no_deposit_is_paid_back() {
    let mut ledger = Ledger::default();
    // Wei with a first stream that is no inner commitment; wei of 2^128 or more beside one; and a transaction's
    // message posted with wei. Each goes back to its account, and the machine holds none of it.
    let mut huge = [0u8; 32];
    huge[15] = 1;
    let message = nothing(&ledger, word(1), 10).published().message();
    let all = [
        Message::Queued { first: vec![9; 40], second: vec![], origin: origin(), value: aseity::number(7) },
        Message::Queued { first: vec![9; 32], second: b"too much".to_vec(), origin: origin(), value: huge },
        Message::Queued { first: message, second: vec![], origin: origin(), value: aseity::number(3) },
    ];
    for (i, message) in all.iter().enumerate() {
        settle(&mut ledger, message);
        let Message::Queued { value, .. } = message else { unreachable!() };
        assert_eq!(ledger.standard.outbox.leaves[i], aseity::exit_leaf(&origin(), value));
    }
    assert_eq!((ledger.count, ledger.held()), (0, ZERO));
}

#[test]
fn a_deposits_value_is_public_and_its_owner_hidden() {
    // Deposits stand where mints stood: the value comes in public, the owner behind an inner commitment.
    let ledger = Ledger::default();
    let (alice, bob) = (word(1), word(2));
    let (message, note) = deposit(&ledger, alice, ETHER, 10);
    // The inbox sees the value and an inner commitment, never the owner's address.
    let Message::Queued { first, value, .. } = &message else { unreachable!() };
    assert_eq!((first.as_slice(), *value), (note.inner().as_slice(), aseity::number(ETHER)));
    assert!(!first.windows(32).any(|w| w == shielded::address(&alice)));
    let honest = after(&ledger, &message);
    assert_eq!(honest.commitments.leaf(0), note.commitment());
    let streams = leaf_streams(&ledger, &message);
    assert_eq!(refusal(&streams, ends(&ledger, &honest), None), None);
    // The note it makes is the one it names: told another value, or Bob's inner commitment, the leaf computes another
    // inbox than the hub holds.
    let lie = |message: &Message| {
        let mut lie = after(&ledger, message);
        lie.standard.inbox = honest.inbox();
        lie
    };
    let (more, _) = deposit(&ledger, alice, 2 * ETHER, 10);
    let told = replaced(&streams, "as_from", entries(&leaf_streams(&ledger, &more), "as_from").to_vec());
    refused_by_a_check(&told, ends(&ledger, &lie(&more)), None);
    let (bobs, _) = deposit(&ledger, bob, ETHER, 10);
    let told = replaced(&streams, "sh_block", entries(&leaf_streams(&ledger, &bobs), "sh_block").to_vec());
    refused_by_a_check(&told, ends(&ledger, &lie(&bobs)), None);
}

#[test]
fn a_deposit_and_a_refund_are_not_the_provers_to_swap() {
    // With the next test, this stands where a whole message whose second half differed from the witness tag in its
    // second cell stood: `sh_whole` and the halves' opening are gone.
    // The leaf decides from the message which it is: a stream of 32 bytes with wei below 2^128 is a deposit, any
    // other paid stream a refund. Whatever the prover tells it, the ends it reaches are that one's.
    let mut start = Ledger::default();
    given(&mut start, word(3), ETHER, 9);
    let (dep, _) = deposit(&start, word(1), ETHER, 10);
    let junk = Message::Queued { first: vec![9; 40], second: vec![], origin: origin(), value: aseity::number(ETHER) };
    let (dep_streams, junk_streams) = (leaf_streams(&start, &dep), leaf_streams(&start, &junk));
    let (deposited, refunded) = (after(&start, &dep), after(&start, &junk));
    assert_eq!(refusal(&dep_streams, ends(&start, &deposited), None), None);
    assert_eq!(refusal(&junk_streams, ends(&start, &refunded), None), None);
    // A refund proven as a deposit's note: told the paths a deposit is told.
    let mut would = deposited.clone();
    would.standard.inbox = refunded.inbox();
    let told = replaced(&junk_streams, "sh_cm_path", entries(&dep_streams, "sh_cm_path").to_vec());
    let told = replaced(&told, "sh_hist_append", entries(&dep_streams, "sh_hist_append").to_vec());
    refused_by_a_check(&told, ends(&start, &would), None);
    // A refund proven as wei kept and nothing paid back.
    let mut kept = start.clone();
    kept.standard = refunded.standard.clone();
    kept.standard.outbox = start.standard.outbox.clone();
    kept.standard.held = deposited.held();
    refused_by_a_check(&junk_streams, ends(&start, &kept), None);
    // A deposit proven as refunded, told the outbox's path a refund is told.
    let mut paid_back = refunded.clone();
    paid_back.standard.inbox = deposited.inbox();
    let told = replaced(&dep_streams, "as_path", entries(&junk_streams, "as_path").to_vec());
    refused_by_a_check(&told, ends(&start, &paid_back), None);
    // A deposit proven as wei kept and no note made.
    let mut no_note = start.clone();
    no_note.standard = deposited.standard.clone();
    refused_by_a_check(&dep_streams, ends(&start, &no_note), None);
}

#[test]
fn a_transactions_message_cannot_be_passed() {
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, word(1), ETHER, 9);
    // A prover passing a witnessed message as if it were whole: told a whole entry, and the tag a witnessed message
    // is committed with as its second stream's digest, which the guest takes as a hint. The commitment is the
    // witnessed one, so the inbox moves as the hub's did; `as_take` refuses the tag as a whole message's digest,
    // whether the transaction applies or not.
    let applies = send(&ledger, note, slot, word(1), word(2), 10).published();
    let mut spent = ledger.clone();
    spent.apply(&applies).unwrap();
    let proven: Vec<&str> = [("it applies", &ledger), ("it is spent", &spent)]
        .into_iter()
        .filter(|(_, ledger)| {
            let streams = leaf_streams(ledger, &Message::Whole { first: applies.message(), second: vec![] });
            let streams = replaced(&streams, "sh_second", vec![cells(&aseity::WITNESSED)]);
            let mut moved = (*ledger).clone();
            moved.standard.inbox = aseity::h(&ledger.inbox(), &applies.commitment());
            refusal(&streams, ends(ledger, &moved), None).is_none()
        })
        .map(|(case, _)| case)
        .collect();
    assert!(proven.is_empty(), "passed as whole, where {proven:?}");
}

#[test]
fn a_witnessed_message_that_does_not_apply_cannot_be_consumed() {
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, word(1), ETHER, 9);
    let published = send(&ledger, note, slot, word(1), word(2), 10).published();
    let fresh = ledger.clone();
    ledger.apply(&published).unwrap();
    let claim = Some(published.claim(&DOMAIN));
    let still = |ledger: &Ledger| ends(ledger, ledger);
    // Again: its nullifiers are spent.
    refused(leaf_streams(&ledger, &Message::Witnessed(published)), still(&ledger), claim, "sh_nullify");
    // Anchored to no root the tree has had, and to the zero word.
    let stray = shielded::Published { anchor: word(99), ..published };
    refused(leaf_streams(&fresh, &Message::Witnessed(stray)), still(&fresh), Some(stray.claim(&DOMAIN)), "sh_apply");
    let zero = shielded::Published { anchor: ZERO, ..published };
    refused(leaf_streams(&fresh, &Message::Witnessed(zero)), still(&fresh), Some(zero.claim(&DOMAIN)), "sh_apply");
    // Paying out more wei than the machine holds: no exit can be made, and the leaf asserts the one it wants. (This
    // stands where a mint byte that was no bit stood: there are no mints.)
    let greedy = shielded::Published {
        to: aseity::address(&[0xb0; 20]),
        value: ETHER + 1,
        ..nothing(&fresh, word(1), 20).published()
    };
    assert_eq!(fresh.check(&greedy), Err(shielded::Refusal::Exit));
    let streams = leaf_streams(&fresh, &Message::Witnessed(greedy));
    assert!(entries(&streams, "as_path").is_empty());
    refused(streams, still(&fresh), Some(greedy.claim(&DOMAIN)), "sh_apply");
}

#[test]
fn a_transaction_that_lies_is_refused() {
    let mut ledger = Ledger::default();
    let (alice, bob) = (word(1), word(2));
    let mut rng = StdRng::seed_from_u64(9);
    let claim_of = |tx: &Transaction| tx.published().claim(&DOMAIN);
    // A note of value under no anchor.
    let forged = Note { owner: shielded::address(&bob), value: 50, rho: word(40), rcm: word(40) };
    let fake = Transaction::new(
        ledger.root(),
        [Spend::at(forged, bob, 0, &ledger.commitments), Spend::dummy(bob, word(41))],
        [output_for(&bob, 50, word(40)), output_for(&bob, 0, word(42))],
        sealed(40),
    );
    let why = prove_claim(&DOMAIN, &claim_of(&fake), proof_streams(&fake, None), &mut rng).unwrap_err().to_string();
    assert!(why.contains("sh_spend"), "{why}");
    // Another key's note.
    let (note, slot) = given(&mut ledger, alice, 100, 10);
    let theft = Transaction {
        spends: [Spend::at(note, bob, slot, &ledger.commitments), Spend::dummy(bob, word(43))],
        ..send(&ledger, note, slot, alice, bob, 44)
    };
    assert!(prove_claim(&DOMAIN, &claim_of(&theft), proof_streams(&theft, None), &mut rng).is_err());
    // More made than spent.
    let mut greedy = send(&ledger, note, slot, alice, bob, 45);
    greedy.outputs[1].value = 1;
    let why = prove_claim(&DOMAIN, &claim_of(&greedy), proof_streams(&greedy, None), &mut rng).unwrap_err().to_string();
    assert!(why.contains("app_proof"), "{why}");
    // More paid out than spent: the prover's `sh_pay` says one wei more than the transaction balanced.
    let drained = pay_out(&ledger, note, slot, alice, &[0xa2; 20], 30, 46);
    let mut overpaid = drained;
    overpaid.value = 31;
    let streams = proof_streams(&overpaid, None);
    assert_eq!(entries(&streams, "sh_pay")[0][2], value_cell(31));
    let why = prove_claim(&DOMAIN, &claim_of(&overpaid), streams, &mut rng).unwrap_err().to_string();
    assert!(why.contains("app_proof"), "{why}");
    // A payout redirected in the proof's hints: the claim proven is not the transaction's.
    let mut streams = proof_streams(&drained, None);
    let elsewhere = aseity::address(&[0xb0; 20]);
    set(&mut streams, "sh_pay", [cells(&elsewhere), vec![value_cell(30)]].concat());
    assert!(prove_claim(&DOMAIN, &claim_of(&drained), streams, &mut rng).is_err());
    // A proof that claims other data than the transaction publishes.
    let honest = send(&ledger, note, slot, alice, bob, 47);
    assert!(prove_claim(&DOMAIN, &claim_of(&greedy), proof_streams(&honest, None), &mut rng).is_err());
    // Faerie gold: a note made with a rho of the maker's choosing commits to what no proof can make.
    let mut gold = honest;
    gold.outputs[0].rho = word(48);
    assert!(prove_claim(&DOMAIN, &claim_of(&gold), proof_streams(&gold, None), &mut rng).is_err());
}

#[test]
fn a_proof_does_not_follow_its_ciphertexts_or_its_payout_elsewhere() {
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, word(1), ETHER, 9);
    let proof = proven(&pay_out(&ledger, note, slot, word(1), &[0xa2; 20], ETHER / 2, 10), 11);
    // Another ciphertext beside the same proof: the claim it would need is not the one proven.
    let mut swapped = proof.clone();
    swapped.published.sealed.note[700] ^= 1;
    assert!(!swapped.verify());
    swapped.proof.claim = swapped.published.claim(&DOMAIN);
    assert!(!swapped.verify());
    // The leaf of the swapped message names that other claim, which the proof does not make.
    let (leaf, _) = prove_leaf(&ledger, &Message::Witnessed(swapped.published), &DOMAIN).unwrap();
    assert_ne!(leaf.proof.claim, Some(proof.proof.claim));
    // The same of the payout: to another account, or of another value.
    for redirected in [
        shielded::Published { to: aseity::address(&[0xb0; 20]), ..proof.published },
        shielded::Published { value: ETHER / 2 + 1, ..proof.published },
    ] {
        let mut swapped = proof.clone();
        swapped.published = redirected;
        assert!(!swapped.verify());
        swapped.proof.claim = redirected.claim(&DOMAIN);
        assert!(!swapped.verify());
    }
}

#[test]
fn a_payout_goes_where_the_transaction_says() {
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, word(1), 100, 9);
    let published = pay_out(&ledger, note, slot, word(1), &[0xa2; 20], 30, 10).published();
    let message = Message::Witnessed(published);
    let claim = Some(published.claim(&DOMAIN));
    let honest = after(&ledger, &message);
    let streams = leaf_streams(&ledger, &message);
    assert_eq!(refusal(&streams, ends(&ledger, &honest), claim), None);
    // Claimed paid to another account, paid more, or not paid at all.
    let mut elsewhere = honest.clone();
    elsewhere.standard.outbox.leaves[0] = aseity::exit_leaf(&aseity::address(&[0xb0; 20]), &aseity::number(30));
    refused_by_a_check(&streams, ends(&ledger, &elsewhere), claim);
    let mut more = honest.clone();
    more.standard.outbox.leaves[0] = aseity::exit_leaf(&aseity::address(&[0xa2; 20]), &aseity::number(31));
    more.standard.held = aseity::number(69);
    refused_by_a_check(&streams, ends(&ledger, &more), claim);
    let mut unpaid = honest.clone();
    unpaid.standard.outbox = ledger.standard.outbox.clone();
    unpaid.standard.held = ledger.held();
    refused_by_a_check(&streams, ends(&ledger, &unpaid), claim);
    // Told another path to the outbox's next leaf, the empty leaf does not climb to the root.
    let mut path = entries(&streams, "as_path")[0].clone();
    path[5] += F128::new(1, 0);
    refused_by_a_check(&replaced(&streams, "as_path", vec![path]), ends(&ledger, &honest), claim);
}

/// Apply published data through a leaf, with no transaction's proof: a leaf applies whatever words it is given.
fn apply_published(ledger: &mut Ledger, published: shielded::Published) {
    let (leaf, _) = prove_leaf(ledger, &Message::Witnessed(published), &DOMAIN).expect("it applies");
    leaf.verify(ledger).expect("the leaf verifies");
}

#[test]
fn an_anchor_never_expires() {
    let mut ledger = Ledger::default();
    let first = nothing(&ledger, word(1), 10).published();
    apply_published(&mut ledger, first);
    let anchored = ledger.root();
    for i in 0..20 {
        let next = nothing(&ledger, word(2), 20 + 4 * i).published();
        apply_published(&mut ledger, next);
    }
    // Twenty transactions on, a transaction anchored to the root after the first applies.
    let late = shielded::Published { anchor: anchored, ..nothing(&ledger, word(3), 120).published() };
    apply_published(&mut ledger, late);
    assert_eq!(ledger.count, 44);
}

#[test]
fn nullifiers_sharing_a_prefix_both_apply() {
    let mut ledger = Ledger::default();
    let base = nothing(&ledger, word(1), 10).published();
    let mut a = word(0x40);
    let mut b = word(0x40);
    // The same first sixteen bytes, and more: they differ in their last byte only.
    a[31] = 1;
    b[31] = 2;
    apply_published(&mut ledger, shielded::Published { nullifiers: [a, b], ..base });
    let mut c = word(0x40);
    let mut d = word(0x40);
    c[0] = 0x41;
    d[15] = 0x41;
    let next = shielded::Published { nullifiers: [d, c], ..nothing(&ledger, word(1), 20).published() };
    apply_published(&mut ledger, next);
    for nf in [a, b, c, d] {
        assert!(ledger.nullifiers.contains(&nf));
    }
}

#[test]
fn a_low_leaf_that_lies_is_refused() {
    let mut ledger = Ledger::default();
    let (low, high) = (word(0x10), word(0x20));
    let first = shielded::Published { nullifiers: [low, high], ..nothing(&ledger, word(1), 10).published() };
    apply_published(&mut ledger, first);
    // 0x30.. goes after 0x20..; a prover tells the leaf 0x10.., in the tree and below it, whose next is below it too.
    let published =
        shielded::Published { nullifiers: [word(0x30), word(0x31)], ..nothing(&ledger, word(1), 20).published() };
    let after = after(&ledger, &Message::Witnessed(published));
    let mut streams = leaf_streams(&ledger, &Message::Witnessed(published));
    let slot = ledger.nullifiers.low(&word(0x11));
    let leaf = ledger.nullifiers.leaves[&slot];
    assert_eq!((leaf.value, leaf.next), (low, high));
    set(&mut streams, "sh_low", [cells(&low), cells(&high)].concat());
    set(&mut streams, "sh_low_slot", vec![F128::new(slot.into(), 0)]);
    set(&mut streams, "sh_low_path", ledger.nullifiers.tree.path(slot).iter().flat_map(cells).collect());
    refused(streams, ends(&ledger, &after), Some(published.claim(&DOMAIN)), "sh_nullify");
}

/// Every cell of an honest leaf's witness, changed one at a time (the next value up, and the next power of the
/// generator): each run is refused by a check of the guest's. The guest has three: an assertion that two values are
/// one (a second write to a cell written once), `assert_in_k`, and a range check (a read of memory at a value, which
/// the machine makes only at a small generator power). Only the first `read` streams are the honest run's; any after
/// are there for a changed run to read. Returns the runs refused, by the function whose check refused each.
fn every_cell(
    streams: &Streams,
    read: usize,
    ends: hub::Ends,
    claim: Option<Word>,
    kinds: &mut BTreeMap<String, usize>,
) -> usize {
    let mut tried = 0;
    for (stream, (name, held)) in streams.iter().enumerate().take(read) {
        for entry in 0..held.len() {
            let len = held[entry].len();
            // Every cell of a short entry (the standard's ledger is one); of a long one, its ends and two inside.
            let picks: Vec<usize> = if len <= 10 { (0..len).collect() } else { vec![0, 1, len / 2, len - 1] };
            for cell in picks {
                for change in 0..2 {
                    let mut told = streams.clone();
                    let slot = &mut told[stream].1[entry][cell];
                    let was = *slot;
                    *slot = if change == 0 { was + F128::new(1, 0) } else { was * F128::from(aseity::gpow(1)) };
                    if *slot == was {
                        continue;
                    }
                    // The counts of exits and of escrow entries are `g^n`; one up is no power of the generator. The
                    // standard's `as_count` asserts it is one, but the prover's machine computes its bits natively
                    // and refuses first, which is no evidence of a check.
                    if name == "as_ledger" && (cell == 6 || cell == 9) && change == 0 {
                        continue;
                    }
                    // A witnessed message is committed with the witness tag in place of a second stream: the
                    // leaf is told a digest it never reads.
                    if name == "sh_second" && claim.is_some() {
                        continue;
                    }
                    // Told it is a reveal, the leaf takes the reveal's path and reads what this message was never told
                    // (`sh_open_c`): that path's own bindings are `tests/private.rs`'s.
                    if name == "sh_opens" {
                        continue;
                    }
                    // So too told it is a fact entry: that path takes the entry under the fact tag, and its bindings
                    // are `tests/fact.rs`'s.
                    if name == "sh_fact" {
                        continue;
                    }
                    let what = format!("{name} entry {entry} cell {cell} change {change}");
                    let why = refusal(&told, ends, claim).unwrap_or_else(|| panic!("{what}: it proved"));
                    let kind = if why.contains("write-once conflict") {
                        "equal"
                    } else if why.contains("is not a K-valued word") {
                        "in K"
                    } else if why.contains("DEREF address is not a g-power") {
                        "range"
                    } else {
                        panic!("{what}: stopped otherwise than by a check: {why}")
                    };
                    let place = why.rsplit(" (in ").next().unwrap_or("").split(' ').next().unwrap_or("");
                    *kinds.entry(format!("{place} ({kind})")).or_default() += 1;
                    tried += 1;
                }
            }
        }
    }
    tried
}

#[test]
fn every_cell_the_leaf_is_told_is_bound() {
    // Of a deposit's leaf, a refund's and a paying transaction's: the kind's streams and the standard's (the ledger
    // it starts from, the entry, the origin and value, the outbox's path). The ledger holds wei and has paid some
    // out, so none of its cells is zero by chance.
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, word(1), 100, 9);
    Message::Queued { first: vec![9; 40], second: vec![], origin: origin(), value: aseity::number(5) }
        .consume(&mut ledger, &DOMAIN)
        .unwrap();
    let (dep, _) = deposit(&ledger, word(2), 70, 10);
    let refund = Message::Queued { first: vec![9; 40], second: vec![], origin: origin(), value: aseity::number(7) };
    let pays = Message::Witnessed(pay_out(&ledger, note, slot, word(1), &[0xa2; 20], 30, 11).published());
    let mut kinds = BTreeMap::new();
    let mut tried = 0;
    let all = [dep, refund, pays];
    let told: Vec<Streams> = all.iter().map(|message| leaf_streams(&ledger, message)).collect();
    for (message, streams) in all.iter().zip(&told) {
        let claim = message.consume(&mut ledger.clone(), &DOMAIN).unwrap();
        let ends = ends(&ledger, &after(&ledger, message));
        assert_eq!(refusal(streams, ends, claim), None);
        // A changed cell may turn the leaf down another branch: it is told what the others are told, so that it
        // has something to read there.
        let (read, mut streams) = (streams.len(), streams.clone());
        for (name, held) in told.iter().flatten() {
            if entries(&streams, name).is_empty() {
                streams.push((name.clone(), held.clone()));
            }
        }
        tried += every_cell(&streams, read, ends, claim, &mut kinds);
    }
    println!("{tried} cells changed one at a time, each refused by a check; by function: {kinds:?}");
}
