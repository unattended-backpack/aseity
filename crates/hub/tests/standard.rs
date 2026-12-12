//! The machine standard (`aseity`) in a proof: a stand-in kind takes deposits, whole and witnessed messages, and asks
//! for exits, and its leaf proves exactly the ledger the Rust standard computes.

use aseity::{CANCEL, Entry, Hints, Ledger, Word, address, cells, flat, gpow, number};
use hub::*;
use isa::Prover;
use lean_vm_core::StableProver;
use std::sync::LazyLock;

const DOMAIN: Word = [0x5a; 32];
const APP: Word = [0x33; 32];

static KIND: LazyLock<App> = LazyLock::new(|| App::new(STUB_STANDARD).expect("the stand-in kind compiles"));

/// A message as the stand-in takes it: its entry, its digests, its second stream (a cancel's entry number), and the
/// exit asked after it. A reveal's second digest is the private commitment it claims the escrow's entry of.
#[derive(Clone)]
struct Message {
    entry: Entry,
    first: Word,
    second: Word,
    stream: Vec<u8>,
    ask: Option<(Word, Word)>,
}

fn message(entry: Entry, first: Word, second: Word, ask: Option<(Word, Word)>) -> Message {
    Message { entry, first, second, stream: Vec::new(), ask }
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
        let reveal = matches!(message.entry, Entry::Reveal { .. });
        hints.push("stub_reveal", vec![verifier::E::new(u64::from(reveal), 0)]);
        if reveal {
            let Entry::Reveal { c, index } = message.entry else { unreachable!() };
            ledger.reveal(&message.first, &c, index, &mut hints).expect("the escrow holds the entry");
        } else {
            let taken = ledger.take(&message.entry, &message.first, &message.second, &mut hints);
            if taken.entry == 0 && (message.first == flat(b"") || message.first == flat(CANCEL)) {
                ledger.wei(&message.first, &message.second, &message.stream, &taken, false, &mut hints);
                made.push(false);
                continue;
            }
        }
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
        message(Entry::Queued { origin: alice, value: number(10) }, [1; 32], [2; 32], Some((alice, number(10)))),
        // A whole message holds nothing: an exit of five is refused.
        message(Entry::Whole, [1; 32], [2; 32], Some((bob, number(5)))),
        // A deposit beyond 2^128, of which three wei leave.
        message(Entry::Queued { origin: bob, value: { let mut v = number(7); v[0] = 1; v } }, [3; 32], [4; 32], Some((bob, number(3)))),
        // A queued message of no value, and a witnessed one, ask nothing.
        message(Entry::Queued { origin: bob, value: [0; 32] }, [5; 32], [6; 32], None),
        message(Entry::Witnessed, [7; 32], [0; 32], None),
    ];
    let (ledger, ends, witness, made) = run(&Ledger::default(), &messages);
    assert_eq!(made, [true, false, true, false, false]);
    assert_eq!(ledger.outbox.exits(), 2);
    assert_eq!(ledger.held, { let mut v = number(4); v[0] = 1; v });
    let (proof, stats) = KIND.prove_leaf::<StableProver>(&DOMAIN, ends, witness.clone(), 1).expect("the leaf proves");
    println!("standard stand-in: {} messages, {} cycles", messages.len(), stats.cycles);
    assert!(proof.verify(&KIND));

    // From where that run ended, a second leaf pays out what is left.
    let more = [message(Entry::Whole, [8; 32], [9; 32], Some((alice, ledger.held)))];
    let (end, ends2, witness2, made2) = run(&ledger, &more);
    assert_eq!(made2, [true]);
    assert_eq!(end.held, [0; 32]);
    assert_eq!(ends2.before, ends.after);
    KIND.prove_leaf::<StableProver>(&DOMAIN, ends2, witness2, 1).expect("the second leaf proves");

    // A prover that calls the whole message a deposit reaches another inbox: the ends it claims are not the run's.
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
    Message { entry: Entry::Queued { origin, value: number(value) }, first: flat(CANCEL), second: flat(&w), stream: w.to_vec(), ask: None }
}

#[test]
fn the_escrow_takes_commitments_and_pays_reveals_and_cancels() {
    StableProver::init();
    let (alice, bob, eve) = (address(&[0xa1; 20]), address(&[0xb0; 20]), address(&[0xee; 20]));
    let (c, d, e) = ([0xc1; 32], [0xd1; 32], [0xe1; 32]);
    let commit = |origin: Word, value: u128, c: &Word| message(Entry::Queued { origin, value: number(value) }, flat(b""), flat(c), None);
    let messages = vec![
        // Eve copies Alice's `c` with 1 wei before Alice's commitment lands; then Alice's 10 wei, Bob's 5, Eve's 3.
        commit(eve, 1, &c),
        commit(alice, 10, &c),
        commit(bob, 5, &d),
        commit(eve, 3, &e),
        // Alice's reveal, staged later, names her entry: it claims it, and the kind's rule pays the 10 back.
        message(Entry::Reveal { c, index: 1 }, [7; 32], c, Some((alice, number(10)))),
        // Bob cancels his entry, holding 2 wei: 7 go back.
        cancel(bob, 2, 2),
        // Alice cancels her entry, already claimed, and Eve's, not hers, and an entry past 2^32: each is nothing.
        cancel(alice, 0, 1),
        cancel(alice, 0, 3),
        cancel(alice, 0, 1 << 40),
        // A cancel whose second stream is no 32-byte word, which no vault posts, holding 4 wei: they go back.
        garbled(alice, 4, &[0x55; 5]),
        garbled(alice, 0, &[]),
        garbled(alice, 0, &[0x66; 600]),
    ];
    let (ledger, ends, witness, _) = run(&Ledger::default(), &messages);
    assert_eq!(ledger.escrow.count(), 4);
    let open: Vec<_> = ledger.escrow.open().map(|(i, _, o, v)| (i, o, v)).collect();
    assert_eq!(open, [(0, eve, number(1)), (3, eve, number(3))], "only Eve's entries are open: her copy of c took nothing");
    assert_eq!(ledger.outbox.owed, [(alice, number(10)), (bob, number(7)), (alice, number(4))]);
    assert_eq!(ledger.held, number(4));
    let (proof, stats) = KIND.prove_leaf::<StableProver>(&DOMAIN, ends, witness.clone(), 1).expect("the leaf proves");
    println!("escrow stand-in: {} messages, {} cycles", messages.len(), stats.cycles);
    assert!(proof.verify(&KIND));

    // A prover that says Bob's entry is cleared, to miss his cancel, climbs to another root: refused.
    let mut lying = witness.clone();
    let leaves = lying.iter_mut().find(|(name, _)| name == "as_eleaf").expect("the cancels name leaves");
    leaves.1[0] = cells(&[0; 32]).to_vec();
    assert!(KIND.leaf_refusal::<StableProver>(&DOMAIN, ends, lying).is_some(), "the root binds the leaf");
    // A prover that says Alice's reveal names Eve's copy, entry 0 under the same `c`, folds another commitment
    // into the inbox than the run's: refused.
    let mut swapped = witness.clone();
    let named = swapped.iter_mut().find(|(name, _)| name == "as_eindex").expect("the reveal names its entry");
    named.1[0] = cells(&aseity::index_word(0)).to_vec();
    assert!(KIND.leaf_refusal::<StableProver>(&DOMAIN, ends, swapped).is_some(), "the inbox binds the entry a reveal names");
    // A prover that calls the five-byte cancel a 32-byte one has no bytes whose digest is the inbox's: refused.
    let mut short = witness.clone();
    let lengths = short.iter_mut().find(|(name, _)| name == "as_length").expect("the cancels are read whole");
    let k = lengths.1.len() - 3;
    lengths.1[k] = vec![verifier::E::new(32, 0)];
    assert!(KIND.leaf_refusal::<StableProver>(&DOMAIN, ends, short).is_some(), "the digest binds the length");
    // A reveal of a claimed entry finds none, and nor does one naming an entry under another commitment.
    let mut again = ledger.clone();
    assert!(again.reveal(&[7; 32], &c, 1, &mut Hints::default()).is_none());
    assert!(again.reveal(&[7; 32], &c, 3, &mut Hints::default()).is_none());
}

/// A cancel whose second stream is `stream`, from `origin`, holding `value` wei.
fn garbled(origin: Word, value: u128, stream: &[u8]) -> Message {
    Message { entry: Entry::Queued { origin, value: number(value) }, first: flat(CANCEL), second: flat(stream), stream: stream.to_vec(), ask: None }
}
