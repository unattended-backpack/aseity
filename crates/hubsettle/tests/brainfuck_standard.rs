//! Brainfuck on the machine standard, proven: it runs messages queued or staged whole, and pays back whatever wei
//! a message holds, the moment it consumes it.

use aseity::{address, number};
use hubsettle::{brainfuck, leaf_span};
use lean_vm_core::StableProver;
use machine::{Machine, Message};

const DOMAIN: [u8; 32] = [7; 32];
const HELLO: &[u8] = b"++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.";

#[test]
fn brainfuck_runs_and_refunds_on_the_standard() {
    let alice = address(&[0xa1; 20]);
    let mut machine = Machine::on_standard();
    let genesis = machine.configuration();
    machine.post(Message::queued(HELLO, b"", alice, number(1_000_000_007)).unwrap());
    machine.post(Message::new(b",.", b"x").unwrap());
    machine.post(Message::queued(b"+.", b"", alice, number(0)).unwrap());
    let mut ends = Vec::new();
    loop {
        let leaf = machine::witness::leaf_within(&mut machine, 512, 4_000_000);
        if leaf.steps == 0 {
            break;
        }
        let span = leaf_span(&leaf);
        let (proof, stats) =
            brainfuck().prove_leaf::<StableProver>(&DOMAIN, span, leaf.streams, 1).expect("the leaf proves");
        assert!(proof.verify(brainfuck()));
        println!("{} micro-steps: {} cycles", leaf.steps, stats.cycles);
        ends.push(span);
    }
    assert_eq!(ends[0].before, genesis);
    for pair in ends.windows(2) {
        assert_eq!(pair[0].after, pair[1].before, "the leaves chain");
    }
    assert_eq!(String::from_utf8_lossy(&machine.output), "Hello World!\nxy");
    let ledger = machine.standard.as_ref().unwrap();
    assert_eq!(ledger.held, [0; 32], "Brainfuck keeps no wei");
    assert_eq!(ledger.outbox.leaves, [aseity::exit_leaf(&alice, &number(1_000_000_007))]);
    assert_eq!(machine.config.inbox, [0; 32], "the inbox is the standard's");
    assert_ne!(ledger.inbox, [0; 32]);
}

/// What a leaf that consumes one message costs, against what `leaf_within` weighs it at: the weight must bound the
/// cycles, or a leaf the planner thinks fits may not prove. Measured for an empty message, which runs nothing, for an
/// empty program, and for the longest message the hub takes (`Codec.MAX_BYTES`), a program and a little input, each
/// sent with wei and paid back.
#[test]
fn a_paid_load_weighs_no_more_than_its_weight() {
    let alice = address(&[0xa1; 20]);
    let longest = machine::payload(&vec![b'+'; machine::MAX_BYTES - 31], &[b'x'; 15]);
    assert_eq!(longest.len(), machine::MAX_BYTES);
    for (name, bytes) in [("empty", Vec::new()), ("no program", machine::payload(b"", b"")), ("longest", longest)] {
        let mut machine = Machine::on_standard();
        machine.post_queued(aseity::Posting::queued(&bytes, alice, number(1_000_000_007)));
        let chunks = machine.next_load().unwrap() as u64;
        let weight = machine::witness::LOAD_WEIGHT + machine::witness::CHUNK_WEIGHT * chunks;
        let leaf = machine::witness::leaf_within(&mut machine, 1, u64::MAX);
        assert_eq!(leaf.steps, 1, "the consume alone");
        let span = leaf_span(&leaf);
        let (proof, stats) =
            brainfuck().prove_leaf::<StableProver>(&DOMAIN, span, leaf.streams, 1).expect("the leaf proves");
        assert!(proof.verify(brainfuck()));
        println!("{name}: {chunks} chunks, {} cycles, weighed {weight}", stats.cycles);
        assert!(stats.cycles as u64 <= weight, "{name}: {} cycles, weighed {weight}", stats.cycles);
        let ledger = machine.standard.as_ref().unwrap();
        assert_eq!(ledger.outbox.leaves, [aseity::exit_leaf(&alice, &number(1_000_000_007))], "{name}: paid back");
        assert_eq!(machine.config.mode == machine::Mode::Idle, name == "empty", "{name}: runs if it parses");
    }
}

/// A message's bytes decide what it does, whoever posted them: a commitment's wei goes into the escrow and it runs
/// nothing; bytes that are no program and input run nothing and are paid back; a program and input run.
#[test]
fn a_message_runs_only_if_it_is_a_program_and_input() {
    let alice = address(&[0xa1; 20]);
    let mut machine = Machine::on_standard();
    let genesis = machine.configuration();
    let posts = [
        aseity::commit_message(&[0xc1; 32]),
        b"+.".to_vec(),
        [&machine::payload(b"+.", b"")[..], b"!"].concat(),
        machine::payload(b"++.", b""),
    ];
    for bytes in &posts {
        machine.post_queued(aseity::Posting::queued(bytes, alice, number(3)));
    }
    let mut ends = Vec::new();
    loop {
        let leaf = machine::witness::leaf_within(&mut machine, 512, 4_000_000);
        if leaf.steps == 0 {
            break;
        }
        let span = leaf_span(&leaf);
        let (proof, _) = brainfuck().prove_leaf::<StableProver>(&DOMAIN, span, leaf.streams, 1).expect("the leaf proves");
        assert!(proof.verify(brainfuck()));
        ends.push(span);
    }
    assert_eq!(ends[0].before, genesis);
    assert_eq!(machine.output, [2], "only the last ran");
    let ledger = machine.standard.as_ref().unwrap();
    assert_eq!(ledger.escrow.open().map(|(_, _, o, v)| (o, v)).collect::<Vec<_>>(), [(alice, number(3))]);
    assert_eq!(ledger.outbox.leaves.len(), 3, "the three others paid back");
}

/// Every cell the standard tells a Brainfuck leaf (`as_ledger`, `as_from`, `as_path`), changed one at a time, is
/// refused by a guest check: the prover has no say in the ledger the leaf starts from, whom a message is from, what
/// it brings, or where its refund goes in the outbox. Tried on a consume that pays wei back, and on one of no wei,
/// whose witness holds no outbox path: a prover that raises its value is lent the path the first case used (the same
/// outbox), and every stream is padded, so that what stops it is a check, never the witness running dry.
#[test]
fn every_cell_the_standard_tells_is_bound() {
    use verifier::E;
    let alice = address(&[0xa1; 20]);
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    let mut tried = 0;
    let mut lent: Option<(String, Vec<Vec<E>>)> = None;
    for message in [Message::queued(b"+.", b"x", alice, number(77)).unwrap(), Message::queued(b"+.", b"x", alice, number(0)).unwrap()] {
        let mut machine = Machine::on_standard();
        // A refund already in the outbox, so the path climbs past a leaf that is not empty.
        machine.post(Message::queued(b"", b"", alice, number(5)).unwrap());
        machine.run(u64::MAX);
        machine.post(message);
        assert!(machine.next_load().is_some(), "the next micro-step consumes the message");
        let leaf = machine::witness::leaf_within(&mut machine, 1, u64::MAX);
        assert!(leaf.streams.iter().any(|(name, held)| name == "as_ledger" && !held.is_empty()));
        let ends = leaf_span(&leaf);
        let refusal = |streams: &machine::witness::Streams| {
            brainfuck().leaf_refusal::<StableProver>(&DOMAIN, ends, streams.clone())
        };
        assert_eq!(refusal(&leaf.streams), None, "the honest leaf proves");
        // The outbox path the paying case used, lent to the case of no wei.
        let path = leaf.streams.iter().find(|(name, held)| name == "as_path" && !held.is_empty()).cloned();
        let forged = |mut streams: machine::witness::Streams| {
            if !streams.iter().any(|(name, held)| name == "as_path" && !held.is_empty()) {
                streams.retain(|(name, _)| name != "as_path");
                streams.extend(lent.clone());
            }
            for (_, entries) in &mut streams {
                if let Some(last) = entries.last().cloned() {
                    entries.extend(std::iter::repeat_n(last, 400));
                }
            }
            streams
        };
        for (stream, (name, held)) in leaf.streams.iter().enumerate() {
            if !name.starts_with("as_") {
                continue;
            }
            for entry in 0..held.len() {
                for cell in 0..held[entry].len() {
                    // The next value up, and the next power of the generator (an entry's kind, a count).
                    for change in 0..2 {
                        let mut streams = leaf.streams.clone();
                        let slot = &mut streams[stream].1[entry][cell];
                        let was = *slot;
                        *slot = if change == 0 { was + E::new(1, 0, 0) } else { was * E::from(machine::gpow(1)) };
                        // The counts of exits, of escrow entries and of spent-tag slots are powers of the generator: one up is none, which
                        // the prover's bit decomposition refuses before any check, no evidence either way. The next
                        // power is tried.
                        if *slot == was || (name == "as_ledger" && (cell == 6 || cell == 9 || cell == 14) && change == 0) {
                            continue;
                        }
                        let what = format!("{name} entry {entry} cell {cell}");
                        let said = refusal(&forged(streams)).unwrap_or_else(|| panic!("{what}: it proved"));
                        assert!(!said.contains("witness stream"), "{what}: stopped for want of a witness: {said}");
                        let kind = if said.contains("write-once conflict") {
                            "equal"
                        } else if said.contains("is not a K-valued word") {
                            "in K"
                        } else if said.contains("DEREF address is not a g-power") {
                            "range"
                        } else {
                            panic!("{what}: stopped otherwise than by a check: {said}")
                        };
                        let place = said.rsplit(" (in ").next().unwrap_or("").split(' ').next().unwrap_or("");
                        *kinds.entry(format!("{place} ({kind})")).or_default() += 1;
                        tried += 1;
                    }
                }
            }
        }
        if lent.is_none() {
            lent = path;
        }
    }
    println!("{tried} changes refused: {kinds:?}");
    assert!(tried > 100);
}
