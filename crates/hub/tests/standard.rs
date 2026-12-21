//! The machine standard (`aseity`) in a proof: a stand-in kind takes messages through the vault, deposits and
//! commitments and cancels, and asks for exits, and its leaf proves exactly the ledger the Rust standard computes.

use aseity::{Entry, Exit, Hints, Ledger, TAG_CANCEL, TAG_PRIV, Word, address, cancel_message, cells, commit_message, flat, gpow, number, stream_hints, tag_cell, tagged};
use hub::*;
use isa::Prover;
use lean_vm_core::StableProver;
use std::sync::LazyLock;

const DOMAIN: Word = [0x5a; 32];
const APP: Word = [0x33; 32];

static KIND: LazyLock<App> = LazyLock::new(|| App::new(STUB_STANDARD).expect("the stand-in kind compiles"));

/// A message as the stand-in takes it: its entry, its bytes, and the exit asked after it.
#[derive(Clone)]
struct Message {
    entry: Entry,
    bytes: Vec<u8>,
    ask: Option<Exit>,
}

fn message(entry: Entry, bytes: &[u8], ask: Option<(Word, Word)>) -> Message {
    Message { entry, bytes: bytes.to_vec(), ask: ask.map(|(to, value)| Exit::payment(&to, &value)) }
}

/// The ledger the run ends with, its ends, and the leaf's witness.
fn run(from: &Ledger, messages: &[Message]) -> (Ledger, Ends, Witness, Vec<bool>) {
    let mut ledger = from.clone();
    let mut hints = Hints::default();
    hints.push("as_ledger", from.cells());
    hints.push("stub_before", cells(&APP).to_vec());
    hints.push("stub_messages", vec![gpow(messages.len() as u64)]);
    let mut made = Vec::new();
    for message in messages {
        stream_hints(&mut hints, &message.bytes);
        hints.push("stub_what", vec![verifier::E::new(0, 0, 0)]);
        let taken = ledger.take(&message.entry, &flat(&message.bytes), &mut hints);
        if tagged(&message.bytes).is_some() {
            ledger.wei(&message.bytes, &taken, false, &mut hints);
            made.push(false);
            continue;
        }
        let (want, exit) = match &message.ask {
            Some(exit) => (true, exit.clone()),
            None => (false, Exit::default()),
        };
        let words = [exit.to, exit.value, flat(&exit.data), exit.origin, exit.owner];
        hints.push("stub_ask", [vec![verifier::E::new(u64::from(want), 0, 0)], words.iter().flat_map(cells).collect()].concat());
        made.push(ledger.call(want, exit, &mut hints));
    }
    let ends = Ends::of(&APP, from, &APP, &ledger);
    (ledger, ends, hints.0, made)
}

#[test]
fn deposits_and_exits_prove_as_the_standard_computes() {
    StableProver::init();
    let alice = address(&[0xa1; 20]);
    let bob = address(&[0xb0; 20]);
    let messages = [
        // A deposit of ten wei, paid back in full.
        message(Entry::Queued { origin: alice, value: number(10) }, b"ten wei", Some((alice, number(10)))),
        // A message holding nothing: an exit of five is refused.
        message(Entry::Queued { origin: alice, value: [0; 32] }, b"nothing", Some((bob, number(5)))),
        // A deposit beyond 2^128, of which three wei leave.
        message(Entry::Queued { origin: bob, value: { let mut v = number(7); v[0] = 1; v } }, &[3; 300], Some((bob, number(3)))),
        // Two queued messages of no value ask nothing.
        message(Entry::Queued { origin: bob, value: [0; 32] }, b"", None),
        message(Entry::Queued { origin: alice, value: [0; 32] }, &[7; 15], None),
        // A deposit of six wei, two of them sent on as a call with data, from Alice's account in the machine, which
        // Bob may give up.
        Message {
            ask: Some(Exit { to: address(&[0xc0; 20]), value: number(2), data: b"pcs/call: any bytes at all".to_vec(), origin: [0x0a; 32], owner: bob }),
            ..message(Entry::Queued { origin: alice, value: number(6) }, b"call", None)
        },
    ];
    let (ledger, ends, witness, made) = run(&Ledger::default(), &messages);
    assert_eq!(made, [true, false, true, false, false, true]);
    assert_eq!(ledger.outbox.exits(), 3);
    assert_eq!(ledger.held, { let mut v = number(8); v[0] = 1; v });
    let (proof, stats) = KIND.prove_leaf::<StableProver>(&DOMAIN, ends, witness.clone(), 1).expect("the leaf proves");
    println!("standard stand-in: {} messages, {} cycles", messages.len(), stats.cycles);
    assert!(proof.verify(&KIND));

    // From where that run ended, a second leaf pays out what is left.
    let more = [message(Entry::Queued { origin: bob, value: [0; 32] }, b"the rest", Some((alice, ledger.held)))];
    let (end, ends2, witness2, made2) = run(&ledger, &more);
    assert_eq!(made2, [true]);
    assert_eq!(end.held, [0; 32]);
    assert_eq!(ends2.before, ends.after);
    KIND.prove_leaf::<StableProver>(&DOMAIN, ends2, witness2, 1).expect("the second leaf proves");

    // A prover that calls the message of no wei a deposit reaches another inbox: the ends it claims are not the run's.
    let mut lying = messages.clone();
    lying[1].entry = Entry::Queued { origin: bob, value: number(5) };
    let (_, lie, lie_witness, _) = run(&Ledger::default(), &lying);
    assert_ne!(lie.inbox, ends.inbox);
    assert!(KIND.leaf_refusal::<StableProver>(&DOMAIN, ends, lie_witness).is_some(), "the inbox binds the entry");
    // And a configuration the run does not reach is refused.
    let mut wrong = ends;
    wrong.after = [0; 32];
    assert!(KIND.leaf_refusal::<StableProver>(&DOMAIN, wrong, witness).is_some());
}

/// A cancel of entry `index`, from `origin`, holding `value` wei.
fn cancel(origin: Word, value: u128, index: u128) -> Message {
    let w = number(index);
    Message { entry: Entry::Queued { origin, value: number(value) }, bytes: [&tag_cell(TAG_CANCEL)[..], &w].concat(), ask: None }
}

#[test]
fn the_escrow_takes_commitments_and_pays_cancels() {
    StableProver::init();
    let (alice, bob, eve) = (address(&[0xa1; 20]), address(&[0xb0; 20]), address(&[0xee; 20]));
    let (c, d, e) = ([0xc1; 32], [0xd1; 32], [0xe1; 32]);
    let commit = |origin: Word, value: u128, c: &Word| message(Entry::Queued { origin, value: number(value) }, &commit_message(c), None);
    let messages = vec![
        // Eve copies Alice's `c` with 1 wei before Alice's commitment lands; then Alice's 10 wei, Bob's 5, Eve's 3.
        commit(eve, 1, &c),
        commit(alice, 10, &c),
        commit(bob, 5, &d),
        commit(eve, 3, &e),
        // Bob cancels his entry, holding 2 wei: 7 go back.
        cancel(bob, 2, 2),
        // Alice cancels her entry: her 10 go back. She cancels Eve's, not hers, and an entry past 2^32: each is
        // nothing.
        cancel(alice, 0, 1),
        cancel(alice, 0, 3),
        cancel(alice, 0, 1 << 40),
        // A cancel of another length, which no vault posts, holding 4 wei: they go back. The tag alone, its eight
        // bytes with no zeros after, is a cancel's head too.
        garbled(alice, 4, &[0x55; 5]),
        garbled(alice, 0, &[]),
        garbled(alice, 0, &[0x66; 600]),
        message(Entry::Queued { origin: alice, value: number(0) }, b"pcs/cncl", None),
        // A commitment of another length, holding 6 wei: they go back, and nothing enters the escrow.
        message(Entry::Queued { origin: bob, value: number(6) }, &[&tag_cell(TAG_PRIV)[..], &[0xc1; 31]].concat(), None),
        // The message a vault's `cancel` posts, of Eve's own entry 3, holding nothing: her 3 wei go back.
        message(Entry::Queued { origin: eve, value: number(0) }, &cancel_message(3), None),
    ];
    let (ledger, ends, witness, _) = run(&Ledger::default(), &messages);
    assert_eq!(ledger.escrow.count(), 4);
    let open: Vec<_> = ledger.escrow.open().map(|(i, _, o, v)| (i, o, v)).collect();
    assert_eq!(open, [(0, eve, number(1))], "only Eve's copy of c is open, and it took nothing");
    assert_eq!(
        ledger.outbox.owed,
        [
            aseity::Exit::payment(&bob, &number(7)),
            aseity::Exit::payment(&alice, &number(10)),
            aseity::Exit::payment(&alice, &number(4)),
            aseity::Exit::payment(&bob, &number(6)),
            aseity::Exit::payment(&eve, &number(3)),
        ]
    );
    assert_eq!(ledger.held, number(1));
    let (proof, stats) = KIND.prove_leaf::<StableProver>(&DOMAIN, ends, witness.clone(), 1).expect("the leaf proves");
    println!("escrow stand-in: {} messages, {} cycles", messages.len(), stats.cycles);
    assert!(proof.verify(&KIND));

    // A prover that says Bob's entry is cleared, to miss his cancel, climbs to another root: refused.
    let mut lying = witness.clone();
    let leaves = lying.iter_mut().find(|(name, _)| name == "as_eleaf").expect("the cancels name leaves");
    leaves.1[0] = cells(&[0; 32]).to_vec();
    assert!(KIND.leaf_refusal::<StableProver>(&DOMAIN, ends, lying).is_some(), "the root binds the leaf");
    // A prover that calls the cancel of 21 bytes one of 48 has no bytes whose digest is the inbox's: refused.
    let mut short = witness.clone();
    let lengths = short.iter_mut().find(|(name, _)| name == "as_length").expect("every message is read whole");
    let k = messages.iter().position(|m| m.bytes.len() == 21).expect("the five-byte cancel");
    lengths.1[k] = vec![verifier::E::new(48, 0, 0)];
    assert!(KIND.leaf_refusal::<StableProver>(&DOMAIN, ends, short).is_some(), "the digest binds the length");
    // Nor can a prover make a cancel the kind's, or the kind's a commitment, by the head it gives: the inbox binds it.
    for k in [messages.iter().position(|m| m.bytes == cancel_message(3)).unwrap(), 0] {
        let mut forged = witness.clone();
        let blocks = forged.iter_mut().find(|(name, _)| name == "as_block").expect("every message is read whole");
        let block = messages[..k].iter().map(|m| m.bytes.len().div_ceil(aseity::CHUNK)).sum::<usize>();
        blocks.1[block][0] = if k == 0 { verifier::E::new(1, 0, 0) } else { verifier::E::new(TAG_PRIV, 0, 0) };
        assert!(KIND.leaf_refusal::<StableProver>(&DOMAIN, ends, forged).is_some(), "the inbox binds message {k}'s head");
    }
    // A claim of a cancelled entry finds none, and nor does one naming an entry under another commitment.
    let mut again = ledger.clone();
    assert!(again.claim(&c, 1, &mut Hints::default()).is_none());
    assert!(again.claim(&c, 3, &mut Hints::default()).is_none());
}

/// A cancel whose bytes after its tag are `rest`, from `origin`, holding `value` wei.
fn garbled(origin: Word, value: u128, rest: &[u8]) -> Message {
    Message { entry: Entry::Queued { origin, value: number(value) }, bytes: [&tag_cell(TAG_CANCEL)[..], rest].concat(), ask: None }
}
