//! Brainfuck's private messages, run in segments (`crates/machine/guests/private.py`): each segment a leaf that names
//! a claim and a zero-knowledge proof that makes it, lifted together and chained as any of the machine's leaves.

use hub::{Claim, Ends};
use hubsettle::{Plan, Report, brainfuck, brainfuck_node, brainfuck_segment, chain_down};
use machine::{Machine, Message};

const DOMAIN: [u8; 32] = [7; 32];
const SEED: [u8; 32] = [0x5e; 32];
/// Reads a byte into cell zero, adds ten to it in a loop, and prints it.
const SECRET: &[u8] = b",>++++++++++[<+>-]<.";

#[test]
fn a_private_message_runs_in_segments_and_the_machine_goes_on() {
    let mut machine = Machine::on_standard();
    // A public message first, so that the private one finds a tape that is not blank.
    machine.post(Message::new(b"+>++>+++", b"").unwrap());
    machine.run(u64::MAX);
    let before = machine.configuration();
    let output = machine.config.output;
    let run = machine.run_private(SECRET, b">", 48, &DOMAIN, &SEED).expect("the message runs");
    println!("{} segments, residue {:?}", run.segments.len(), run.residue);
    assert!(run.segments.len() >= 3, "the message spans segments");
    assert_eq!(machine.config.output, output, "a private message prints nothing the machine keeps");
    assert_eq!(run.residue, [b'>' + 2 + 10, 0, 3]);
    assert_eq!(machine.cells[..3], run.residue[..]);

    let plan = Plan::default();
    let mut report = Report::default();
    let nodes: Vec<_> = run
        .segments
        .iter()
        .map(|segment| brainfuck_segment(&DOMAIN, segment, &plan, &mut report).expect("the segment proves"))
        .collect();
    let node = chain_down(nodes, &plan, &mut report, &mut |_| ());
    let ledger = machine.standard.as_ref().unwrap();
    assert_eq!(
        node.claim,
        Claim::One {
            program: brainfuck().id(),
            domain: DOMAIN,
            ends: Ends { before, after: machine.configuration(), inbox: ledger.inbox }
        }
    );

    // From the residue alone, the machine goes on: a public message reads the tape the private one left.
    machine.post(Message::new(b".", b"").unwrap());
    let leaf = machine::witness::leaf(&mut machine, 64);
    brainfuck_node(&DOMAIN, leaf, &plan, &mut report).expect("a public leaf after the private message proves");
    assert_eq!(machine.output.last(), Some(&run.residue[0]));
    print!("{}", report.lines());
}

/// How many micro-steps a segment's zero-knowledge proof holds, and what it costs: for the record, not a check.
#[test]
#[ignore]
fn measure_segments() {
    for segment in [4_096u64, 8_192, 16_384, 32_768] {
        let mut machine = Machine::on_standard();
        // Spins for the whole budget.
        let run = machine.run_private(b"+[]", b"", segment, &DOMAIN, &SEED).unwrap();
        let first = &run.segments[1];
        let at = std::time::Instant::now();
        match hubsettle::brainfuck_claim(&DOMAIN, &first.claim, first.proof.clone(), 1) {
            Ok((proof, cycles)) => println!(
                "{segment} micro-steps: {cycles} cycles, {} bytes, {:.2} s",
                proof.proof.len(),
                at.elapsed().as_secs_f64()
            ),
            Err(error) => println!("{segment} micro-steps: refused, {error}"),
        }
    }
}

/// Replace the entries of stream `name`.
fn set(streams: &mut machine::witness::Streams, name: &str, entries: Vec<Vec<verifier::E>>) {
    streams.iter_mut().find(|(n, _)| n == name).expect("the stream is there").1 = entries;
}

/// The claim a segment's proof makes, proven or refused.
fn proves(claim: &aseity::Word, streams: machine::witness::Streams) -> bool {
    hubsettle::brainfuck_claim(&DOMAIN, claim, streams, 1).is_ok()
}

/// What a segment's proof refuses, each beside a control that proves: a state that is not the running word's, a later
/// segment taken for a first, a run ended before it is over, a residue that is not the tape. And what the chain
/// refuses: a segment twice, a segment after an abort. An abort itself proves, from any running word back to its
/// public one.
#[test]
fn a_private_run_takes_no_other_course() {
    use aseity::{Role, running, segment};
    use machine::private::hidden;
    use machine::witness::cells;
    let mut machine = Machine::on_standard();
    let public = machine.config.clone();
    let p = public.hash();
    let run = machine.run_private(SECRET, b">", 48, &DOMAIN, &SEED).unwrap();
    let (s0, s1, s2) = (&run.segments[0], &run.segments[1], &run.segments[2]);
    let (first, root) = (machine::flat(&run.residue), machine::private::residue_root(&run.residue));
    let blind = |k: u128| aseity::h(&SEED, &aseity::number(k));

    // The control: the middle segment as made.
    assert!(proves(&s1.claim, s1.proof.clone()));
    // Another state under the running word: the hidden commitment is the state's, and opens to no other.
    let mut other = Machine::on_standard();
    let elsewhere = other.run_private(b",>+++++[<+>-]<.", b"?", 48, &DOMAIN, &SEED).unwrap();
    let mut spliced = s1.proof.clone();
    let state = elsewhere.segments[1].proof.iter().find(|(n, _)| n == "bf_state").unwrap().1.clone();
    set(&mut spliced, "bf_state", state);
    assert!(!proves(&s1.claim, spliced), "a state that is not the one sealed");
    // A later segment taken for a first, at the public word: it opens a running word, which the public word is not.
    let as_first = segment(&DOMAIN, &p, &s1.after, &first, &root, Role { first: false, last: false });
    assert!(!proves(&as_first, s1.proof.clone()), "a middle segment from the public word");
    // A run ended before it is over: the first segment said to be the last, with a residue of the tape it does
    // reach, so that only the machine, which is not idle, stops it.
    let mut early = s0.proof.clone();
    let reached = s1.start.tape;
    set(&mut early, "bf_role", vec![vec![verifier::E::new(1, 0), verifier::E::new(1, 0)]]);
    set(&mut early, "bf_blind", vec![]);
    set(&mut early, "bf_residue", vec![cells(&[first, reached])]);
    let mut halfway = machine.config.clone();
    halfway.tape = reached;
    let ended = segment(&DOMAIN, &p, &halfway.hash(), &first, &reached, Role { first: true, last: true });
    assert!(!proves(&ended, early), "a first segment that ends a run not over");
    // A residue that is not the tape: the last segment, consistent with it from its start, ends on another tape.
    let wrong = machine::private::residue_root(&[1, 2, 3]);
    let mut lying = s2.proof.clone();
    set(&mut lying, "bf_residue", vec![cells(&[first, wrong])]);
    let before = running(&p, &hidden(&s2.start, &first, &wrong, &blind(1)));
    let mut after = machine.config.clone();
    after.tape = wrong;
    let lie = segment(&DOMAIN, &before, &after.hash(), &first, &wrong, Role { first: false, last: true });
    assert!(!proves(&lie, lying), "a residue that is not the tape the run leaves");
    // The control for the last: as made.
    assert!(proves(&s2.claim, s2.proof.clone()));

    // The chain: a segment twice, and a segment after an abort, do not chain.
    let plan = Plan::default();
    let mut report = Report::default();
    let nodes: Vec<_> =
        run.segments.iter().map(|segment| brainfuck_segment(&DOMAIN, segment, &plan, &mut report).unwrap()).collect();
    assert!(hub::prove_chain::<lean_vm_core::StableProver>(&nodes, 1).is_ok(), "the control: the segments chain");
    let twice = [nodes[0].clone(), nodes[1].clone(), nodes[1].clone()];
    assert!(hub::prove_chain::<lean_vm_core::StableProver>(&twice, 1).is_err(), "a segment twice");
    // An abort after the first segment proves, back to the public word, and the second segment no longer follows.
    let ledger = &s0.ledgers.1;
    let streams = machine::private::abort(&public, s0.hidden.as_ref().unwrap(), ledger);
    let ends = Ends::of(&s0.after, ledger, &p, ledger);
    let (leaf, _) = brainfuck().prove_leaf::<lean_vm_core::StableProver>(&DOMAIN, ends, streams, 1).expect("an abort proves");
    let (aborted, _) = hub::prove_lift::<lean_vm_core::StableProver>(brainfuck(), &leaf, 1).unwrap();
    assert!(hub::prove_chain::<lean_vm_core::StableProver>(&[nodes[0].clone(), aborted.clone()], 1).is_ok());
    assert!(
        hub::prove_chain::<lean_vm_core::StableProver>(&[nodes[0].clone(), aborted, nodes[1].clone()], 1).is_err(),
        "a segment after an abort"
    );
    // An abort to a public word other than the one the running word holds: refused.
    let mut moved = public.clone();
    moved.steps = 1;
    let streams = machine::private::abort(&moved, s0.hidden.as_ref().unwrap(), ledger);
    let ends = Ends::of(&s0.after, ledger, &moved.hash(), ledger);
    assert!(brainfuck().leaf_refusal::<lean_vm_core::StableProver>(&DOMAIN, ends, streams).is_some());
    let _ = s2;
}

/// A run that fits one segment: one leaf both takes and ends the message.
#[test]
fn a_private_message_of_one_segment() {
    let mut machine = Machine::on_standard();
    let before = machine.configuration();
    let run = machine.run_private(SECRET, b"!", 4_096, &DOMAIN, &SEED).unwrap();
    assert_eq!(run.segments.len(), 1);
    assert_eq!(run.segments[0].role, aseity::Role { first: true, last: true });
    let plan = Plan::default();
    let mut report = Report::default();
    let node = brainfuck_segment(&DOMAIN, &run.segments[0], &plan, &mut report).expect("the segment proves");
    let ledger = machine.standard.as_ref().unwrap();
    assert_eq!(
        node.claim,
        Claim::One {
            program: brainfuck().id(),
            domain: DOMAIN,
            ends: Ends { before, after: machine.configuration(), inbox: ledger.inbox }
        }
    );
    assert_eq!(run.residue, [b'!' + 10]);
}
