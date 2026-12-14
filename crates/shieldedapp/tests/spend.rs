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
