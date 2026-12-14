//! A shielded spend as a posted entry: its credential publishes the standard's outputs, which the Rust reference
//! computes; the leaf consumes a batch's marker and entries as the reference does, applying or refusing each spend
//! with the outcome proven; and the outcome is not the prover's to choose.

mod common;

use aseity::posted::Verdict;
use common::*;
use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, Transaction, Unapplied};
use shieldedapp::{Message, SpendProof, leaf_streams_on, prove_spend, spend_program};

fn proven(tx: &Transaction, seed: u64) -> SpendProof {
    let started = std::time::Instant::now();
    let proof = prove_spend(tx, &mut StdRng::seed_from_u64(seed)).expect("a valid spend proves");
    println!("spend credential: {} bytes, {:.2} s", proof.proof.proof.len(), started.elapsed().as_secs_f64());
    proof
}

#[test]
fn the_credential_publishes_the_standards_outputs() {
    hub::unified_guest();
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, word(1), ETHER, 10);
    primed(&mut ledger, 1, T0);
    let tx = pay_out(&ledger, note, slot, word(1), word(2), &[0xa1; 20], ETHER / 4, 20);
    let proof = proven(&tx, 1);
    // The guest's tags, message hash and outputs hash are the reference's: else the proof would not verify.
    assert!(proof.verify(), "the credential verifies against the reference's outputs");
    let entry = proof.entry();
    assert_eq!(entry.pid, spend_program().id());
    assert_eq!(aseity::posted::Outputs::read(&entry.outputs).unwrap().tags, tx.tags().to_vec());
    // The message node takes it, for this machine and kind.
    let (node, stats) = proof.node(shieldedapp::LOG_INV_RATE).expect("the message node proves");
    println!("message node: {} cycles", stats.cycles);
    assert!(node.verify());
    let word = hub::posted::message_word(PLACE.machine, shielded::SPEND, &spend_program().id(), &entry.outputs);
    assert_eq!(node.claim.word(), word);
    // A credential whose outputs claim another expiry is another statement: it does not verify.
    let mut lie = proof.clone();
    let mut outputs = tx.outputs();
    outputs.expiry += 1;
    lie.proof.outputs = keccak256::hash(&outputs.bytes());
    assert!(!lie.verify());
}

#[test]
fn a_batch_applies_and_refuses_each_spend_with_its_outcome_proven() {
    hub::unified_guest();
    let (alice, bob) = (word(1), word(2));
    let mut ledger = Ledger::default();
    let (a, a_slot) = deposited(&mut ledger, alice, ETHER, 10);
    let (b, b_slot) = deposited(&mut ledger, bob, ETHER, 11);
    // The first batch refuses its spend: no batch has ended, so there is no anchor; it records the first.
    for message in batch(1, T0, Verdict::Accepted, &[dud()]) {
        settle(&mut ledger, &message);
    }
    assert_eq!(ledger.records.len(), 1);
    let pid = spend_program().id();
    let to_bob = send(&ledger, a, a_slot, alice, bob, 20);
    let wrong_kind = {
        let mut e = send(&ledger, b, b_slot, bob, alice, 21).entry(&pid);
        e.kind = 2;
        e
    };
    let wrong_expiry = {
        let mut e = send(&ledger, b, b_slot, bob, alice, 22).entry(&pid);
        let mut o = aseity::posted::Outputs::read(&e.outputs).unwrap();
        o.expiry += 1;
        e.outputs = o.bytes();
        e
    };
    let greedy = Transaction { to: aseity::address(&[0xb0; 20]), value: 3 * ETHER, ..send(&ledger, b, b_slot, bob, alice, 23) };
    let entries = [to_bob.entry(&pid), to_bob.entry(&pid), wrong_kind, wrong_expiry, greedy.entry(&pid)];
    let mut reference = ledger.clone();
    let mut outcomes = Vec::new();
    let messages = batch(2, T0 + 30, Verdict::Accepted, &entries);
    for message in &messages {
        if let Message::Entry(entry) = message {
            let mut r = reference.clone();
            outcomes.push(r.take_entry(entry, &mut aseity::Hints::default()));
        }
        message.consume(&mut reference, &domain()).unwrap();
        settle(&mut ledger, message);
    }
    let seen: Vec<_> = outcomes.iter().map(|c| (c.applied.is_some(), c.standard.refusal, c.unapplied)).collect();
    assert_eq!(
        seen,
        [
            (true, None, None),
            (false, Some(aseity::Refusal::Spent), None),
            (false, None, Some(Unapplied::Kind)),
            (false, None, Some(Unapplied::History)),
            (false, None, Some(Unapplied::Exit)),
        ]
    );
    assert_eq!(ledger.config(), reference.config());
    assert_eq!((ledger.records.len(), ledger.standard.tags.slots()), (2, 3), "the batch's end is recorded");
}

#[test]
fn the_outcome_is_not_the_provers_to_choose() {
    hub::unified_guest();
    let alice = word(1);
    let mut ledger = Ledger::default();
    let (a, a_slot) = given(&mut ledger, alice, ETHER, 10);
    primed(&mut ledger, 1, T0);
    let pid = spend_program().id();
    let good = send(&ledger, a, a_slot, alice, alice, 20).entry(&pid);
    // Another spend of fresh tags, its expiry other than its anchor's: the standard takes it, the kind refuses it.
    let mut stale = nothing(&ledger, alice, 30).entry(&pid);
    let mut o = aseity::posted::Outputs::read(&stale.outputs).unwrap();
    o.expiry += 1;
    stale.outputs = o.bytes();
    // Open a batch of the two, as the reference does.
    let messages = batch(2, T0 + 30, Verdict::Accepted, &[good.clone(), stale.clone()]);
    let mut open = ledger.clone();
    messages[0].consume(&mut open, &domain()).unwrap();
    // The good spend called refused, for a reason that does not hold (its anchor's record is there).
    let honest = leaf_streams_on(&open, &messages[1], &domain());
    let forged = replaced(&honest, "sh_outcome", vec![vec![cell(&coins::cell(0))]]);
    let forged = replaced(&forged, "sh_reason", vec![vec![gpow(Unapplied::History.number())]]);
    // Its evidence: the leaf the history holds at its slot, which is its own record, so no cell differs.
    let published = shielded::Published::from_message(&good.payload).unwrap();
    let held = open.history.leaf(published.slot);
    let path: Vec<_> = open.history.path(published.slot).iter().flat_map(|w| [cell(&w[..16]), cell(&w[16..])]).collect();
    let forged = replaced(&forged, "sh_hist_other", vec![vec![cell(&held[..16]), cell(&held[16..])]]);
    let forged = replaced(&forged, "sh_hist_path", vec![path]);
    let forged = replaced(&forged, "sh_differ", vec![vec![cell(&coins::cell(0)), cell(&coins::cell(1))]]);
    let mut refused = open.clone();
    refused.standard.take_entry(&good, &shielded::RULES, false, &mut aseity::Hints::default());
    let why = refused_by_a_check(&forged, ends(&open, &refused), None);
    println!("a good spend refused: {why}");
    // The stale spend called applied: its history record is not its anchor's.
    let mut mid = open.clone();
    messages[1].consume(&mut mid, &domain()).unwrap();
    let mut after = mid.clone();
    assert_eq!(after.take_entry(&stale, &mut aseity::Hints::default()).unapplied, Some(Unapplied::History));
    let honest = leaf_streams_on(&mid, &messages[2], &domain());
    let forged = replaced(&honest, "sh_outcome", vec![vec![cell(&coins::cell(1))]]);
    let why = refused_by_a_check(&forged, ends(&mid, &after), None);
    assert!(why.contains("in sh_recorded"), "refused by the kind's own check: {why}");
}

#[test]
fn two_leaves_chain_across_a_batch_under_the_claim_wrapper() {
    hub::unified_guest();
    let alice = word(1);
    let mut ledger = Ledger::default();
    let (a, a_slot) = given(&mut ledger, alice, ETHER, 10);
    primed(&mut ledger, 1, T0);
    let tx = send(&ledger, a, a_slot, alice, alice, 20);
    let messages = batch(2, T0 + 30, Verdict::Accepted, &[tx.entry(&spend_program().id())]);
    // The marker's leaf ends inside the batch, stating the unsettled inbox; the entry's closes it.
    let (marker, _) = shieldedapp::prove_leaf(&ledger, &messages[0], &domain()).unwrap();
    let mut middle = ledger.clone();
    marker.verify(&mut middle).unwrap();
    assert_eq!(marker.proof.ends.inbox, aseity::unsettled(&middle.standard.inbox_word()));
    let (entry, _) = shieldedapp::prove_leaf(&middle, &messages[1], &domain()).unwrap();
    let mut last = middle.clone();
    entry.verify(&mut last).unwrap();
    assert_eq!(entry.proof.ends.inbox, last.standard.inbox_word());
    let lifted: Vec<_> =
        [&marker, &entry].iter().map(|l| shieldedapp::lift(l, None, shieldedapp::LOG_INV_RATE).unwrap().0).collect();
    let (chain, _) = hub::prove_chain::<lean_vm_core::StableProver>(&lifted, shieldedapp::LOG_INV_RATE).unwrap();
    assert!(chain.verify());
    match &chain.claim {
        hub::Claim::One { ends, .. } => assert_eq!(ends.inbox, last.standard.inbox_word()),
        other => panic!("a chain claims one span: {other:?}"),
    }
}

fn stream(streams: &shieldedapp::Streams, name: &str) -> Vec<Vec<primitives::field::F128>> {
    streams.iter().find(|(n, _)| n == name).map(|(_, held)| held.clone()).unwrap_or_default()
}

fn credential_refusal(tx: &Transaction, outputs: &aseity::posted::Outputs, streams: shieldedapp::Streams) -> String {
    let hash = keccak256::hash(&outputs.bytes());
    match shieldedapp::prove_credential(&hash, streams, &mut StdRng::seed_from_u64(7)) {
        Ok(_) => panic!("a lying spend proved: {:?}", tx.published().tags),
        Err(why) => why.to_string(),
    }
}

/// A spend that lies has no credential: a note under no anchor, another key's note, more made than spent, more paid
/// out than spent, a payout or an expiry or a place told otherwise in the hints, other outputs than the transaction's,
/// a note of a `rho` the maker chose.
#[test]
fn a_spend_that_lies_has_no_credential() {
    let (alice, bob) = (word(1), word(2));
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, alice, 100, 10);
    primed(&mut ledger, 1, T0);
    let streams = shieldedapp::spend_streams;
    let refused = |tx: &Transaction| credential_refusal(tx, &tx.outputs(), streams(tx));
    // A note of value under no anchor: slot 0 holds Alice's.
    let forged = shielded::Note { owner: shielded::address(&bob), value: 50, rho: word(40), rcm: word(40) };
    let fake = Transaction {
        spends: [shielded::Spend::at(forged, bob, slot, &ledger.commitments), shielded::Spend::dummy(bob, word(41))],
        ..send(&ledger, note, slot, alice, bob, 40)
    };
    let why = refused(&fake);
    assert!(why.contains("sh_spend"), "{why}");
    // Another key's note.
    let theft = Transaction {
        spends: [shielded::Spend::at(note, bob, slot, &ledger.commitments), shielded::Spend::dummy(bob, word(43))],
        ..send(&ledger, note, slot, alice, bob, 44)
    };
    println!("theft: {}", refused(&theft));
    // More made than spent.
    let mut greedy = send(&ledger, note, slot, alice, bob, 45);
    greedy.outputs[1].value = 1;
    println!("greedy: {}", refused(&greedy));
    // More paid out than spent.
    let drained = pay_out(&ledger, note, slot, alice, bob, &[0xa2; 20], 30, 46);
    let overpaid = Transaction { value: 31, ..drained };
    println!("overpaid: {}", refused(&overpaid));
    // A payout redirected in the hints, the outputs the transaction's.
    let mut told = streams(&drained);
    let elsewhere = aseity::address(&[0xb0; 20]);
    let pay = told.iter_mut().find(|(n, _)| n == "sh_pay").unwrap();
    pay.1[0][..2].copy_from_slice(&[cell(&elsewhere[..16]), cell(&elsewhere[16..])]);
    println!("redirected: {}", credential_refusal(&drained, &drained.outputs(), told));
    // An expiry, or a machine, told otherwise in the hints.
    for (name, at) in [("sh_expiry", 0), ("sh_place", 4)] {
        let mut told = streams(&drained);
        told.iter_mut().find(|(n, _)| n == name).unwrap().1[0][at] += primitives::field::F128::new(1, 0);
        println!("{name} told otherwise: {}", credential_refusal(&drained, &drained.outputs(), told));
    }
    // Outputs of another transaction than the one the hints make.
    let honest = send(&ledger, note, slot, alice, bob, 47);
    println!("other outputs: {}", credential_refusal(&honest, &greedy.outputs(), streams(&honest)));
    // Faerie gold: a note made with a rho of the maker's choosing commits to what no proof makes.
    let mut gold = honest;
    gold.outputs[0].rho = word(48);
    println!("faerie gold: {}", refused(&gold));
}

/// The binding of a payload to its credential is the hub's, at append: a payload its outputs do not sign, the same
/// length as the honest one with its payout redirected, is no entry the hub delivers.
#[test]
fn a_payload_its_outputs_do_not_sign_is_refused_at_append() {
    let alice = word(1);
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, alice, 100, 10);
    primed(&mut ledger, 1, T0);
    let tx = pay_out(&ledger, note, slot, alice, alice, &[0xa2; 20], 30, 20);
    let good = tx.entry(&spend_program().id());
    let context = context();
    let standard = hub::posted::conformance::Standard::new(context);
    assert_eq!(standard.refusal(&good, true), None);
    let mut redirected = good.clone();
    redirected.payload[shielded::CIPHERTEXTS_AT - 48 + 31] ^= 1;
    assert_eq!(redirected.payload.len(), good.payload.len());
    assert_eq!(standard.refusal(&redirected, true), Some("its payload is not the one its credential signs"));
}

fn context() -> hub::posted::conformance::Context {
    let epoch = (T0 + 30) >> shielded::RULES.epoch_log;
    hub::posted::conformance::Context {
        chain: PLACE.chain,
        hub: PLACE.hub,
        machine: PLACE.machine,
        epoch,
        bound: (T0 >> shielded::RULES.epoch_log) + shielded::RULES.life,
    }
}

/// The shielded ledger on the standard's harness: everything a consumed batch moves is its inbox (the inbox word, the
/// cursor, the latest end, and the history of batch ends); the rest is the notes, the spent tags, the purse and the
/// outbox. An entry the hub refuses at append is never delivered: its batch's marker alone is taken.
#[derive(Clone)]
struct Harnessed {
    ledger: Ledger,
    context: hub::posted::conformance::Context,
    batches: u8,
}

impl hub::posted::conformance::Machine for Harnessed {
    fn inbox(&self) -> shielded::Word {
        let l = &self.ledger;
        let s = &l.standard;
        let batch = aseity::h(&aseity::h(&s.inbox_word(), &s.cursor.entries), &aseity::posted::number(s.end));
        aseity::h(&batch, &aseity::h(&l.history.root(), &aseity::posted::number(l.records.len() as u64)))
    }

    fn rest(&self) -> shielded::Word {
        let l = &self.ledger;
        let notes = aseity::h(&l.commitments.root(), &aseity::posted::number(l.count));
        let tags = aseity::h(&l.standard.tags.root(), &aseity::posted::number(l.standard.tags.slots()));
        aseity::h(&aseity::h(&notes, &tags), &aseity::h(&l.held(), &l.standard.outbox.root()))
    }

    fn consume(&mut self, entry: &aseity::posted::Entry, accepted: bool) -> hub::posted::conformance::Outcome {
        use hub::posted::conformance::Outcome;
        self.batches += 1;
        let time = (self.context.epoch << shielded::RULES.epoch_log) + 30;
        let verdict = if accepted { Verdict::Accepted } else { Verdict::Rejected };
        let e_m = aseity::posted::entries_step(&[0; 32], &entry.hash());
        let marker = Message::Marker { batch: word(0x80 + self.batches), e_m, time, verdict };
        marker.consume(&mut self.ledger, &domain()).unwrap();
        if !accepted {
            return Outcome::Refused("its batch was rejected".into());
        }
        let standard = hub::posted::conformance::Standard::new(self.context);
        if let Some(why) = standard.refusal(entry, true).filter(|why| why.contains("payload") || why.contains("another")) {
            return Outcome::Refused(format!("the hub refuses it at append: {why}"));
        }
        let consumed = self.ledger.take_entry(entry, &mut aseity::Hints::default());
        match (consumed.applied, consumed.standard.refusal, consumed.unapplied) {
            (Some(_), ..) => Outcome::Applied,
            (None, Some(why), _) => Outcome::Refused(format!("{why:?}")),
            (None, None, why) => Outcome::Refused(format!("the kind refuses it: {why:?}")),
        }
    }
}

#[test]
fn the_shielded_ledger_passes_the_standards_harness() {
    let alice = word(1);
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, alice, 100, 10);
    primed(&mut ledger, 1, T0);
    let good = pay_out(&ledger, note, slot, alice, alice, &[0xa2; 20], 30, 20).entry(&spend_program().id());
    let machine = Harnessed { ledger, context: context(), batches: 0 };
    hub::posted::conformance::check(&machine, &context(), &good).unwrap();
}

/// A spend from an older batch end, still inside its window, applies; the same spend once that end's expiry has
/// passed is refused by the standard.
#[test]
fn a_spend_from_an_older_anchor_applies_inside_its_window() {
    hub::unified_guest();
    let alice = word(1);
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, alice, 100, 10);
    primed(&mut ledger, 1, T0);
    let first = ledger.anchor().unwrap();
    primed(&mut ledger, 2, T0 + 1_100);
    assert_eq!(ledger.records.len(), 2);
    let tx = Transaction::new(
        PLACE,
        first,
        [shielded::Spend::at(note, alice, slot, &ledger.commitments), shielded::Spend::dummy(alice, word(50))],
        [shieldedapp::output_for(&alice, 100, word(51)), shieldedapp::output_for(&alice, 0, word(52))],
        &[0; 20],
        0,
        sealed(53),
    );
    let entry = tx.entry(&spend_program().id());
    let mut late = ledger.clone();
    for message in batch(3, T0 + 2_200, Verdict::Accepted, std::slice::from_ref(&entry)) {
        settle(&mut ledger, &message);
    }
    assert_eq!(ledger.count, 4, "the spend from the older end applies");
    let expired = (first.2 + 1) << shielded::RULES.epoch_log;
    for message in batch(3, expired, Verdict::Accepted, &[entry]) {
        message.consume(&mut late, &domain()).unwrap();
    }
    assert_eq!(late.count, 2, "past its expiry it is refused");
}

/// Every reason a spend may be refused for, claimed of one that applies, is refused by a check; and a spend refused
/// for its kind, its length, its slot or its payout, claimed applied, is refused by a check.
#[test]
fn no_reason_refuses_a_spend_that_applies_and_none_applies_one_refused() {
    let alice = word(1);
    let mut ledger = Ledger::default();
    let (a, a_slot) = given(&mut ledger, alice, 100, 10);
    primed(&mut ledger, 1, T0);
    let pid = spend_program().id();
    let good = pay_out(&ledger, a, a_slot, alice, alice, &[0xa2; 20], 30, 20).entry(&pid);
    let resign = |mut e: aseity::posted::Entry| {
        let mut o = aseity::posted::Outputs::read(&e.outputs).unwrap();
        o.msg_hash = keccak256::hash(&e.payload);
        e.outputs = o.bytes();
        e
    };
    let wrong_kind = aseity::posted::Entry { kind: 2, ..nothing(&ledger, alice, 30).entry(&pid) };
    let long = resign({
        let mut e = nothing(&ledger, alice, 32).entry(&pid);
        e.payload.push(0);
        e
    });
    let far = resign({
        let mut e = nothing(&ledger, alice, 34).entry(&pid);
        e.payload[32] = 1;
        e
    });
    let greedy = Transaction { to: aseity::address(&[0xb0; 20]), value: 1_000, ..nothing(&ledger, alice, 36) }.entry(&pid);
    let entries = [good.clone(), wrong_kind, long, far, greedy];
    let messages = batch(2, T0 + 30, Verdict::Accepted, &entries);
    let mut at = ledger.clone();
    messages[0].consume(&mut at, &domain()).unwrap();
    let mut seen = Vec::new();
    let mut applied_streams = shieldedapp::Streams::new();
    for (k, message) in messages[1..].iter().enumerate() {
        let Message::Entry(entry) = message else { unreachable!() };
        let honest = leaf_streams_on(&at, message, &domain());
        let mut after = at.clone();
        let consumed = after.take_entry(entry, &mut aseity::Hints::default());
        // The honest leaf proves.
        let mut checked = at.clone();
        settle(&mut checked, message);
        assert_eq!(checked.config(), after.config());
        seen.push(consumed.unapplied);
        if k == 0 {
            applied_streams = honest.clone();
            // Applies: every reason claimed is refused.
            let mut refused = at.clone();
            let mut told = aseity::Hints::default();
            refused.standard.take_entry(entry, &shielded::RULES, false, &mut told);
            let published = shielded::Published::from_message(&entry.payload).unwrap();
            let held = at.history.leaf(published.slot);
            for reason in 0..6 {
                let forged = replaced(&honest, "sh_outcome", vec![vec![cell(&coins::cell(0))]]);
                let forged = replaced(&forged, "sh_reason", vec![vec![gpow(reason)]]);
                let forged = replaced(&forged, "sh_hist_other", vec![vec![cell(&held[..16]), cell(&held[16..])]]);
                let forged = replaced(&forged, "sh_differ", vec![vec![cell(&coins::cell(0)), cell(&coins::cell(1))]]);
                let why = refused_by_a_check(&forged, ends(&at, &refused), None);
                println!("reason {reason} claimed of a spend that applies: {why}");
            }
        } else {
            // Refused: claimed applied, it is refused. It is told what the applied spend was told, so that it has
            // something to read down that branch.
            let mut forged = replaced(&honest, "sh_outcome", vec![vec![cell(&coins::cell(1))]]);
            for (name, held) in &applied_streams {
                if !forged.iter().any(|(n, _)| n == name) {
                    forged.push((name.clone(), held.clone()));
                }
            }
            if consumed.unapplied == Some(Unapplied::Exit) {
                // Its own paths, from a purse rich enough that it would apply; the ledger it is told is the real one.
                let mut rich = at.clone();
                rich.standard.held = aseity::number(10_000);
                forged = replaced(&leaf_streams_on(&rich, message, &domain()), "as_ledger", stream(&honest, "as_ledger"));
            }
            let why = refused_by_a_check(&forged, ends(&at, &after), None);
            println!("{:?} claimed applied: {why}", consumed.unapplied);
            if consumed.unapplied == Some(Unapplied::Exit) {
                assert!(why.contains("in sh_spend_apply") || why.contains("in as_exit"), "{why}");
            }
        }
        at = after;
    }
    assert_eq!(
        seen,
        [None, Some(Unapplied::Kind), Some(Unapplied::Length), Some(Unapplied::Slot), Some(Unapplied::Exit)]
    );
}
