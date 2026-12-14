//! The shielded leaf's messages through the vault, and what every leaf is told: a deposit's note made, other wei paid
//! back, the rest passed; the prover cannot swap one for another; and every cell a leaf is told, of a deposit, a
//! refund and a spend that pays out, is bound.

mod common;

use aseity::posted::Verdict;
use common::*;
use primitives::field::F128;
use shielded::{Ledger, ZERO};
use shieldedapp::{Message, Streams, app, leaf_streams_on, prove_leaf, spend_program, to_witness};
use std::collections::BTreeMap;

fn after(ledger: &Ledger, message: &Message) -> Ledger {
    let mut after = ledger.clone();
    message.consume(&mut after, &domain()).unwrap();
    after
}

fn entries<'a>(streams: &'a Streams, name: &str) -> &'a [Vec<F128>] {
    streams.iter().find(|(n, _)| n == name).map_or(&[], |(_, held)| held.as_slice())
}

fn refusal(streams: &Streams, ends: hub::Ends, claim: Option<shielded::Word>) -> Option<String> {
    app().claim_leaf_refusal::<lean_vm_core::StableProver>(&domain(), ends, claim, to_witness(padded(streams)))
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
fn a_message_that_brings_nothing_is_passed() {
    let mut ledger = Ledger::default();
    given(&mut ledger, word(1), ETHER, 10);
    let (as_deposit, _) = deposit(&ledger, word(2), 0, 11);
    for message in [Message::Whole { first: b"anything at all".to_vec(), second: vec![0xff; 300] }, as_deposit] {
        let before = ledger.clone();
        let (leaf, _) = prove_leaf(&ledger, &message, &domain()).expect("it is passed");
        assert_eq!(leaf.proof.claim, None);
        leaf.verify(&mut ledger).unwrap();
        assert_eq!((ledger.app(), ledger.held()), (before.app(), before.held()));
        assert_eq!(ledger.standard.outbox, before.standard.outbox);
        assert_ne!(ledger.accumulator(), before.accumulator());
    }
}

#[test]
fn a_paid_message_that_is_no_deposit_is_paid_back() {
    let mut ledger = Ledger::default();
    let mut huge = [0u8; 32];
    huge[15] = 1;
    let all = [
        Message::Queued { first: vec![9; 40], second: vec![], origin: origin(), value: aseity::number(7) },
        Message::Queued { first: vec![9; 32], second: b"too much".to_vec(), origin: origin(), value: huge },
        Message::Queued { first: vec![1; shielded::MESSAGE_BYTES], second: vec![], origin: origin(), value: aseity::number(3) },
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
    let ledger = Ledger::default();
    let (alice, bob) = (word(1), word(2));
    let (message, note) = deposit(&ledger, alice, ETHER, 10);
    let Message::Queued { first, value, .. } = &message else { unreachable!() };
    assert_eq!((first.as_slice(), *value), (note.inner().as_slice(), aseity::number(ETHER)));
    assert!(!first.windows(32).any(|w| w == shielded::address(&alice)));
    let honest = after(&ledger, &message);
    assert_eq!(honest.commitments.leaf(0), note.commitment());
    let streams = leaf_streams_on(&ledger, &message, &domain());
    assert_eq!(refusal(&streams, ends(&ledger, &honest), None), None);
    // Told another value, or Bob's inner commitment, the leaf computes another inbox than the hub holds.
    let lie = |message: &Message| {
        let mut lie = after(&ledger, message);
        lie.standard.inbox = honest.accumulator();
        lie
    };
    let (more, _) = deposit(&ledger, alice, 2 * ETHER, 10);
    let told = replaced(&streams, "as_from", entries(&leaf_streams_on(&ledger, &more, &domain()), "as_from").to_vec());
    refused_by_a_check(&told, ends(&ledger, &lie(&more)), None);
    let (bobs, _) = deposit(&ledger, bob, ETHER, 10);
    let told = replaced(&streams, "sh_block", entries(&leaf_streams_on(&ledger, &bobs, &domain()), "sh_block").to_vec());
    refused_by_a_check(&told, ends(&ledger, &lie(&bobs)), None);
}

#[test]
fn a_deposit_and_a_refund_are_not_the_provers_to_swap() {
    let mut start = Ledger::default();
    given(&mut start, word(3), ETHER, 9);
    let (dep, _) = deposit(&start, word(1), ETHER, 10);
    let junk = Message::Queued { first: vec![9; 40], second: vec![], origin: origin(), value: aseity::number(ETHER) };
    let (dep_streams, junk_streams) = (leaf_streams_on(&start, &dep, &domain()), leaf_streams_on(&start, &junk, &domain()));
    let (deposited, refunded) = (after(&start, &dep), after(&start, &junk));
    assert_eq!(refusal(&dep_streams, ends(&start, &deposited), None), None);
    assert_eq!(refusal(&junk_streams, ends(&start, &refunded), None), None);
    // A refund proven as a deposit's note: told the paths a deposit is told.
    let mut would = deposited.clone();
    would.standard.inbox = refunded.accumulator();
    let told = replaced(&junk_streams, "sh_cm_path", entries(&dep_streams, "sh_cm_path").to_vec());
    refused_by_a_check(&told, ends(&start, &would), None);
    // A refund proven as wei kept and nothing paid back.
    let mut kept = start.clone();
    kept.standard = refunded.standard.clone();
    kept.standard.outbox = start.standard.outbox.clone();
    kept.standard.held = deposited.held();
    refused_by_a_check(&junk_streams, ends(&start, &kept), None);
    // A deposit proven as refunded, told the outbox's path a refund is told.
    let mut paid_back = refunded.clone();
    paid_back.standard.inbox = deposited.accumulator();
    let told = replaced(&dep_streams, "as_path", entries(&junk_streams, "as_path").to_vec());
    refused_by_a_check(&told, ends(&start, &paid_back), None);
    // A deposit proven as wei kept and no note made.
    let mut no_note = start.clone();
    no_note.standard = deposited.standard.clone();
    refused_by_a_check(&dep_streams, ends(&start, &no_note), None);
}

/// Change every cell of the first `read` streams of `streams` (of a long entry, its ends and two inside), one at a
/// time, two ways; each run must be refused by a check. Returns the runs refused.
fn every_cell(
    streams: &Streams,
    read: usize,
    ends: hub::Ends,
    claim: Option<shielded::Word>,
    kinds: &mut BTreeMap<String, usize>,
) -> usize {
    let mut tried = 0;
    for (stream, (name, held)) in streams.iter().enumerate().take(read) {
        // What the message is, and whether an entry applies, turn the leaf down another branch: those branches'
        // bindings are this file's and `tests/spend.rs`'s.
        // So too the standard's word that a tag is spent: its branches are the standard's conformance corpus's.
        if ["sh_what", "sh_outcome", "as_tspent"].contains(&name.as_str()) {
            continue;
        }
        for entry in 0..held.len() {
            let len = held[entry].len();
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
                    // Counts that are `g^n` (exits, escrow entries, spent slots): one up is no power of the generator,
                    // which the prover's machine refuses natively before the standard's check.
                    if name == "as_ledger" && [6, 9, 14].contains(&cell) && change == 0 {
                        continue;
                    }
                    if ["as_tslot", "as_tlow_slot", "as_chunks"].contains(&name.as_str()) && change == 0 {
                        continue;
                    }
                    let what = format!("{name} entry {entry} cell {cell} change {change}");
                    let why = refusal(&told, ends, claim).unwrap_or_else(|| panic!("{what}: it proved"));
                    let kind = if why.contains("write-once conflict") {
                        "equal"
                    } else if why.contains("is not a K-valued word") {
                        "in K"
                    } else if why.contains("DEREF address is not a g-power") || why.contains("g-power") {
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
    // Of a deposit's leaf, a refund's and a spend's that pays out: the kind's streams and the standard's. The ledger
    // holds wei and has paid some out, so none of its cells is zero by chance.
    let mut ledger = Ledger::default();
    let (note, slot) = given(&mut ledger, word(1), 100, 9);
    Message::Queued { first: vec![9; 40], second: vec![], origin: origin(), value: aseity::number(5) }
        .consume(&mut ledger, &domain())
        .unwrap();
    primed(&mut ledger, 1, T0);
    let (dep, _) = deposit(&ledger, word(2), 70, 10);
    let refund = Message::Queued { first: vec![9; 40], second: vec![], origin: origin(), value: aseity::number(7) };
    let spend = pay_out(&ledger, note, slot, word(1), word(1), &[0xa2; 20], 30, 11).entry(&spend_program().id());
    let messages = batch(2, T0 + 30, Verdict::Accepted, &[spend]);
    let mut open = ledger.clone();
    messages[0].consume(&mut open, &domain()).unwrap();
    let mut kinds = BTreeMap::new();
    let mut tried = 0;
    let all = [(&ledger, &dep), (&ledger, &refund), (&open, &messages[1])];
    let told: Vec<Streams> = all.iter().map(|(from, message)| leaf_streams_on(from, message, &domain())).collect();
    for ((from, message), streams) in all.iter().zip(&told) {
        let ends = ends(from, &after(from, message));
        assert_eq!(refusal(streams, ends, None), None);
        // A changed cell may turn the leaf down another branch: it is told what the others are told, so that it has
        // something to read there.
        let (read, mut streams) = (streams.len(), streams.clone());
        for (name, held) in told.iter().flatten() {
            if entries(&streams, name).is_empty() {
                streams.push((name.clone(), held.clone()));
            }
        }
        tried += every_cell(&streams, read, ends, None, &mut kinds);
    }
    println!("{tried} cells changed one at a time, each refused by a check; by function: {kinds:?}");
}

/// What a message is (`sh_what`: the vault's, a reveal, a marker, an entry) is not the prover's to say: told any other,
/// a deposit's, a reveal's, a marker's and an entry's leaves are each refused by a check.
#[test]
fn what_a_message_is_is_bound() {
    let mut ledger = Ledger::default();
    let key = word(0x51);
    let (note, slot) = given(&mut ledger, key, 100, 9);
    primed(&mut ledger, 1, T0);
    let (dep, _) = deposit(&ledger, word(2), 70, 10);
    let spend = pay_out(&ledger, note, slot, key, key, &[0xa2; 20], 30, 11).entry(&spend_program().id());
    let messages = batch(2, T0 + 30, Verdict::Accepted, &[spend]);
    let mut open = ledger.clone();
    messages[0].consume(&mut open, &domain()).unwrap();
    // A reveal of an opened transaction bringing 9 wei, its commitment in the escrow.
    let opened = shielded::Transaction {
        deposit: 9,
        ..shielded::Transaction::new(
            PLACE,
            ledger.anchor().unwrap(),
            [shielded::Spend::dummy(key, word(60)), shielded::Spend::dummy(key, word(61))],
            [shieldedapp::output_for(&key, 9, word(62)), shieldedapp::output_for(&key, 0, word(63))],
            &[0; 20],
            0,
            sealed(64),
        )
    };
    let c = opened.published().private_commitment(&[0x0b; 32]);
    let mut escrowed = ledger.clone();
    Message::Queued { first: vec![], second: c.to_vec(), origin: origin(), value: aseity::number(9) }
        .consume(&mut escrowed, &domain())
        .unwrap();
    let reveal = Message::Revealed { c, index: 0, published: opened.published() };
    let all = [(&ledger, &dep), (&escrowed, &reveal), (&ledger, &messages[0]), (&open, &messages[1])];
    let told: Vec<Streams> = all.iter().map(|(from, message)| leaf_streams_on(from, message, &domain())).collect();
    let mut tried = 0;
    for (k, ((from, message), streams)) in all.iter().zip(&told).enumerate() {
        let (ends, claim, _) = shieldedapp::leaf_witness(from, message, &domain()).unwrap();
        assert_eq!(refusal(streams, ends, claim), None);
        for what in (0..4u64).filter(|&w| w != k as u64) {
            let mut forged = replaced(streams, "sh_what", vec![vec![cell(&coins::cell(what))]]);
            for (name, held) in told.iter().flatten() {
                if entries(&forged, name).is_empty() {
                    forged.push((name.clone(), held.clone()));
                }
            }
            let why = refused_by_a_check(&forged, ends, claim);
            println!("message {k} told it is {what}: {why}");
            tried += 1;
        }
    }
    assert_eq!(tried, 12);
}

/// A witnessed message is no shielded machine's: the reference, the replica and the operator refuse one, and so does
/// the leaf. Told a whole message's streams were witnessed, and claiming the inbox the witnessed commitment makes, it
/// is refused by a check.
#[test]
fn a_witnessed_message_is_no_shielded_machines() {
    let mut ledger = Ledger::default();
    given(&mut ledger, word(1), 100, 9);
    let first = vec![0x77; 300];
    let message = Message::Whole { first: first.clone(), second: vec![] };
    let streams = leaf_streams_on(&ledger, &message, &domain());
    let mut witnessed = ledger.clone();
    witnessed.standard.take(&aseity::Entry::Witnessed, &coins::flat(&first), &shielded::ZERO, &mut aseity::Hints::default());
    let forged = replaced(&streams, "as_entry", vec![vec![gpow(2)]]);
    let forged = replaced(&forged, "sh_second", vec![vec![cell(&aseity::WITNESSED[..16]), cell(&aseity::WITNESSED[16..])]]);
    let why = refused_by_a_check(&forged, ends(&ledger, &witnessed), None);
    println!("a witnessed message: {why}");
}
