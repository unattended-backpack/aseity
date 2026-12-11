//! The machine standard (`aseity`) in a proof: a stand-in kind takes deposits, whole and witnessed messages, and asks
//! for exits, and its leaf proves exactly the ledger the Rust standard computes.

use aseity::{Entry, Hints, Ledger, Word, address, cells, gpow, number};
use hub::*;
use isa::Prover;
use lean_vm_core::StableProver;
use std::sync::LazyLock;

const DOMAIN: Word = [0x5a; 32];
const APP: Word = [0x33; 32];

static KIND: LazyLock<App> = LazyLock::new(|| App::new(STUB_STANDARD).expect("the stand-in kind compiles"));

/// A message as the stand-in takes it: its entry, its digests, and the exit asked after it.
struct Message {
    entry: Entry,
    first: Word,
    second: Word,
    ask: Option<(Word, Word)>,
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
        hints.push("stub_digests", [cells(&message.first), cells(&message.second)].concat());
        ledger.take(&message.entry, &message.first, &message.second, &mut hints);
        let (want, to, value) = match message.ask {
            Some((to, value)) => (true, to, value),
            None => (false, [0; 32], [0; 32]),
        };
        hints.push(
            "stub_ask",
            [vec![verifier::E::new(u64::from(want), 0)], cells(&to).to_vec(), cells(&value).to_vec()].concat(),
        );
        made.push(ledger.exit(want, &to, &value, &mut hints));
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
        Message { entry: Entry::Queued { origin: alice, value: number(10) }, first: [1; 32], second: [2; 32], ask: Some((alice, number(10))) },
        // A whole message holds nothing: an exit of five is refused.
        Message { entry: Entry::Whole, first: [1; 32], second: [2; 32], ask: Some((bob, number(5))) },
        // A deposit beyond 2^128, of which three wei leave.
        Message {
            entry: Entry::Queued { origin: bob, value: { let mut v = number(7); v[0] = 1; v } },
            first: [3; 32],
            second: [4; 32],
            ask: Some((bob, number(3))),
        },
        // A queued message of no value, and a witnessed one, ask nothing.
        Message { entry: Entry::Queued { origin: bob, value: [0; 32] }, first: [5; 32], second: [6; 32], ask: None },
        Message { entry: Entry::Witnessed, first: [7; 32], second: [0; 32], ask: None },
    ];
    let (ledger, ends, witness, made) = run(&Ledger::default(), &messages);
    assert_eq!(made, [true, false, true, false, false]);
    assert_eq!(ledger.outbox.exits(), 2);
    assert_eq!(ledger.held, { let mut v = number(4); v[0] = 1; v });
    let (proof, stats) = KIND.prove_leaf::<StableProver>(&DOMAIN, ends, witness.clone(), 1).expect("the leaf proves");
    println!("standard stand-in: {} messages, {} cycles", messages.len(), stats.cycles);
    assert!(proof.verify(&KIND));

    // From where that run ended, a second leaf pays out what is left.
    let more = [Message { entry: Entry::Whole, first: [8; 32], second: [9; 32], ask: Some((alice, ledger.held)) }];
    let (end, ends2, witness2, made2) = run(&ledger, &more);
    assert_eq!(made2, [true]);
    assert_eq!(end.held, [0; 32]);
    assert_eq!(ends2.before, ends.after);
    KIND.prove_leaf::<StableProver>(&DOMAIN, ends2, witness2, 1).expect("the second leaf proves");

    // A prover that calls the whole message a deposit reaches another inbox: the ends it claims are not the run's.
    let mut lying = messages;
    lying[1].entry = Entry::Queued { origin: bob, value: number(5) };
    let (_, lie, lie_witness, _) = run(&Ledger::default(), &lying);
    assert_ne!(lie.inbox, ends.inbox);
    assert!(KIND.leaf_refusal::<StableProver>(&DOMAIN, ends, lie_witness).is_some(), "the inbox binds the entry");
    // And a configuration the run does not reach is refused.
    let mut wrong = ends;
    wrong.after = [0; 32];
    assert!(KIND.leaf_refusal::<StableProver>(&DOMAIN, wrong, witness).is_some());
}
