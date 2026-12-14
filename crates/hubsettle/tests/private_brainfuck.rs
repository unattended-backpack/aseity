//! Brainfuck's private messages, run in segments (`crates/machine/guests/private.py`): each segment a leaf that names
//! a claim and a zero-knowledge proof that makes it, lifted together and chained as any of the machine's leaves.

use hub::{Claim, Ends};
use hubsettle::{Plan, Report, brainfuck, brainfuck_node, brainfuck_segment, chain_down};
use machine::private::SEGMENT_WEIGHT;
use machine::{Machine, Message};

const DOMAIN: [u8; 32] = [7; 32];
const SEED: [u8; 32] = [0x5e; 32];
/// Segments of a few micro-steps past the first's loads, so that a short message spans several.
const WEIGHT: u64 = machine::witness::LOAD_WEIGHT + 2 * machine::witness::CHUNK_WEIGHT + 24 * machine::witness::STEP_WEIGHT;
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
    let run = machine.run_private(SECRET, b">", WEIGHT, &DOMAIN, &SEED, None).expect("the message runs");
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
            ends: Ends { before, after: machine.configuration(), inbox: ledger.stated_inbox() }
        }
    );

    // From the residue alone, the machine goes on: a public message reads the tape the private one left.
    machine.post(Message::new(b".", b"").unwrap());
    let leaf = machine::witness::leaf(&mut machine, 64);
    brainfuck_node(&DOMAIN, leaf, &plan, &mut report).expect("a public leaf after the private message proves");
    assert_eq!(machine.output.last(), Some(&run.residue[0]));
    print!("{}", report.lines());
}

/// The commitment `c`, posted through the vault from `origin` with `value` wei.
fn committed(c: &[u8; 32], origin: aseity::Word, value: u128) -> Message {
    let mut message = Message::new(b"", c).unwrap();
    message.entry = aseity::Entry::Queued { origin, value: aseity::number(value) };
    message
}

/// A private message posted through the vault: its commitment, holding 7 wei, goes into the escrow, and other
/// messages run after it. The run's first segment, proven at the tip, claims the entry with the reveal and pays the
/// wei back, as Brainfuck pays back every deposit; the proof's ends are where the chain's view stands.
#[test]
fn a_private_message_through_the_vault_claims_its_escrow() {
    let mut machine = Machine::on_standard();
    let origin = aseity::address(&[0xa1; 20]);
    let c = machine::private::commitment(SECRET, b"#", &[0x0b; 32]).unwrap();
    machine.post(committed(&c, origin, 7));
    machine.post(Message::new(b"+>++", b"").unwrap());
    machine.run(u64::MAX);
    assert!(machine.standard.as_ref().unwrap().outbox.owed.is_empty(), "the escrow holds the wei");
    let before = machine.configuration();
    let opening = machine::private::Opening { blind: [0x0b; 32], entry: 0 };
    let run = machine.run_private(SECRET, b"#", WEIGHT, &DOMAIN, &SEED, Some(&opening)).expect("the message runs");
    assert_eq!(run.opens, Some((c, 0)));
    assert!(run.segments[0].role.opens && run.segments.iter().skip(1).all(|s| !s.role.opens));
    let ledger = machine.standard.as_ref().unwrap().clone();
    assert_eq!(ledger.outbox.owed, vec![(origin, aseity::number(7))], "the wei goes back to the account that posted it");
    let plan = Plan::default();
    let mut report = Report::default();
    let nodes: Vec<_> = run
        .segments
        .iter()
        .map(|segment| brainfuck_segment(&DOMAIN, segment, &plan, &mut report).expect("the segment proves"))
        .collect();
    let node = chain_down(nodes, &plan, &mut report, &mut |_| ());
    assert_eq!(
        node.claim,
        Claim::One { program: brainfuck().id(), domain: DOMAIN, ends: Ends { before, after: machine.configuration(), inbox: ledger.stated_inbox() } }
    );
    // The inbox took the reveal at the tip.
    let reveal = aseity::Entry::Reveal { c, index: 0 }.commitment(&aseity::flat(&run.residue), &aseity::ZERO);
    let start = run.segments[0].ledgers.0.inbox;
    assert_eq!(ledger.inbox, aseity::h(&start, &reveal));
    assert!(ledger.escrow.open().next().is_none(), "the entry is claimed");
    print!("{}", report.lines());
}

/// A leaf told another commitment than the one its proof derives from the program, the input and the blind proves
/// nothing: the commitment a run opens is the one its proof made, and no other posted one.
#[test]
fn a_leaf_cannot_open_a_commitment_its_proof_did_not_make() {
    let mut machine = Machine::on_standard();
    let origin = aseity::address(&[0xa1; 20]);
    let c = machine::private::commitment(SECRET, b"#", &[0x0b; 32]).unwrap();
    let other = machine::private::commitment(SECRET, b"#", &[0x0c; 32]).unwrap();
    // Both are in the escrow: the leaf told the other claims nothing its proof made.
    machine.post(committed(&c, origin, 7));
    machine.post(committed(&other, origin, 7));
    machine.run(u64::MAX);
    let opening = machine::private::Opening { blind: [0x0b; 32], entry: 0 };
    let run = machine.run_private(SECRET, b"#", WEIGHT, &DOMAIN, &SEED, Some(&opening)).expect("the message runs");
    assert_ne!(Some(other), run.opens.map(|(c, _)| c));
    let mut segment = run.segments[0].clone();
    let told = segment.leaf.iter_mut().find(|(name, _)| name == "bf_open_c").expect("the leaf is told c");
    told.1 = vec![machine::witness::cells(&[other])];
    let plan = Plan::default();
    let mut report = Report::default();
    let proven = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| brainfuck_segment(&DOMAIN, &segment, &plan, &mut report)));
    if let Ok(Err(why)) = &proven {
        println!("refused: {why}");
    }
    assert!(!matches!(proven, Ok(Ok(_))), "a leaf opening another commitment must not prove");
}

/// A segment cut at [`SEGMENT_WEIGHT`] proves in zero knowledge, for the cheapest micro-steps and for the dearest (an
/// input byte read), and its cycles stay under the weight the estimates gave it. Slow: a whole budget of each.
#[test]
#[ignore]
fn segments_cut_by_weight_fit_one_proof() {
    // Nothing but input reads, the dearest micro-step: the worst a segment's cycles can be.
    let reads = vec![b','; 12_000];
    for (program, input) in [(&b"+[]"[..], &b""[..]), (&reads[..], &[7u8; 4096][..])] {
        let mut machine = Machine::on_standard();
        let run = machine.run_private(program, input, SEGMENT_WEIGHT, &DOMAIN, &SEED, None).unwrap();
        let steps: u64 = run.segments.iter().map(|segment| segment.steps).sum();
        println!("{} bytes of program: {} segments, {steps} micro-steps", program.len(), run.segments.len());
        // The fullest segment, and the first, which also loads the message.
        for segment in [&run.segments[1], &run.segments[0]] {
            let at = std::time::Instant::now();
            let (_, cycles) = hubsettle::brainfuck_claim(&DOMAIN, &segment.claim, segment.proof.clone(), 1)
                .expect("a segment cut by weight proves");
            println!("  {} micro-steps: {cycles} cycles, {:.1} s", segment.steps, at.elapsed().as_secs_f64());
            assert!((cycles as u64) < SEGMENT_WEIGHT + 1_000_000);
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
/// segment taken for a first, a run ended before it is over, a residue that is not the tape. What the chain refuses: a
/// segment twice. And a span that ends partway through the run states an inbox no settlement takes.
#[test]
fn a_private_run_takes_no_other_course() {
    use aseity::{Role, running, segment};
    use machine::private::hidden;
    use machine::witness::cells;
    let mut machine = Machine::on_standard();
    let public = machine.config.clone();
    let p = public.hash();
    let run = machine.run_private(SECRET, b">", WEIGHT, &DOMAIN, &SEED, None).unwrap();
    let (s0, s1, s2) = (&run.segments[0], &run.segments[1], &run.segments[2]);
    let (first, root) = (machine::flat(&run.residue), machine::private::residue_root(&run.residue));
    let blind = |k: u128| aseity::h(&SEED, &aseity::number(k));

    // The control: the middle segment as made.
    assert!(proves(&s1.claim, s1.proof.clone()));
    // Another state under the running word: the hidden commitment is the state's, and opens to no other.
    let mut other = Machine::on_standard();
    let elsewhere = other.run_private(b",>+++++[<+>-]<.", b"?", WEIGHT, &DOMAIN, &SEED, None).unwrap();
    let mut spliced = s1.proof.clone();
    let state = elsewhere.segments[1].proof.iter().find(|(n, _)| n == "bf_state").unwrap().1.clone();
    set(&mut spliced, "bf_state", state);
    assert!(!proves(&s1.claim, spliced), "a state that is not the one sealed");
    // A later segment taken for a first, at the public word: it opens a running word, which the public word is not.
    let as_first = segment(&DOMAIN, &p, &s1.after, &first, &root, Role { first: false, last: false, opens: false });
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
    let ended = segment(&DOMAIN, &p, &halfway.hash(), &first, &reached, Role { first: true, last: true, opens: false });
    assert!(!proves(&ended, early), "a first segment that ends a run not over");
    // A residue that is not the tape: the last segment, consistent with it from its start, ends on another tape.
    let wrong = machine::private::residue_root(&[1, 2, 3]);
    let mut lying = s2.proof.clone();
    set(&mut lying, "bf_residue", vec![cells(&[first, wrong])]);
    let before = running(&p, &hidden(&s2.start, &first, &wrong, &blind(1)));
    let mut after = machine.config.clone();
    after.tape = wrong;
    let lie = segment(&DOMAIN, &before, &after.hash(), &first, &wrong, Role { first: false, last: true, opens: false });
    assert!(!proves(&lie, lying), "a residue that is not the tape the run leaves");
    // The control for the last: as made.
    assert!(proves(&s2.claim, s2.proof.clone()));

    // The chain: a segment twice does not chain.
    let plan = Plan::default();
    let mut report = Report::default();
    let nodes: Vec<_> =
        run.segments.iter().map(|segment| brainfuck_segment(&DOMAIN, segment, &plan, &mut report).unwrap()).collect();
    assert!(hub::prove_chain::<lean_vm_core::StableProver>(&nodes, 1).is_ok(), "the control: the segments chain");
    let twice = [nodes[0].clone(), nodes[1].clone(), nodes[1].clone()];
    assert!(hub::prove_chain::<lean_vm_core::StableProver>(&twice, 1).is_err(), "a segment twice");
    // A span that ends partway through the run states an inbox no run consumes, so no settlement takes it: the
    // first segment alone, and the first two chained. The whole run states the inbox itself.
    let unsettled = aseity::unsettled(&s0.ledgers.1.inbox_word());
    let Claim::One { ends, .. } = &nodes[0].claim else { panic!() };
    assert_eq!((ends.after, ends.inbox), (aseity::Ledger::configuration(&s0.ledgers.1, &s0.after), unsettled));
    let (two, _) = hub::prove_chain::<lean_vm_core::StableProver>(&nodes[..2], 1).unwrap();
    let Claim::One { ends, .. } = &two.claim else { panic!() };
    assert_eq!(ends.inbox, unsettled);
    let (all, _) = hub::prove_chain::<lean_vm_core::StableProver>(&nodes, 1).unwrap();
    let Claim::One { ends, .. } = &all.claim else { panic!() };
    assert_eq!(ends.inbox, machine.standard.as_ref().unwrap().inbox);
    // A leaf that would state the inbox itself, partway through: the guest says it is partway, so it does not prove.
    let mut plain = Ends::of(&s0.before, &s0.ledgers.0, &s0.after, &s0.ledgers.1);
    assert_ne!(plain.inbox, unsettled);
    assert!(brainfuck().claim_leaf_refusal::<lean_vm_core::StableProver>(&DOMAIN, plain, Some(s0.claim), s0.leaf.clone()).is_some());
    plain.inbox = unsettled;
    assert!(brainfuck().claim_leaf_refusal::<lean_vm_core::StableProver>(&DOMAIN, plain, Some(s0.claim), s0.leaf.clone()).is_none());
}

/// A run that fits one segment: one leaf both takes and ends the message.
#[test]
fn a_private_message_of_one_segment() {
    let mut machine = Machine::on_standard();
    let before = machine.configuration();
    let run = machine.run_private(SECRET, b"!", SEGMENT_WEIGHT, &DOMAIN, &SEED, None).unwrap();
    assert_eq!(run.segments.len(), 1);
    assert_eq!(run.segments[0].role, aseity::Role { first: true, last: true, opens: false });
    let plan = Plan::default();
    let mut report = Report::default();
    let node = brainfuck_segment(&DOMAIN, &run.segments[0], &plan, &mut report).expect("the segment proves");
    let ledger = machine.standard.as_ref().unwrap();
    assert_eq!(
        node.claim,
        Claim::One {
            program: brainfuck().id(),
            domain: DOMAIN,
            ends: Ends { before, after: machine.configuration(), inbox: ledger.stated_inbox() }
        }
    );
    assert_eq!(run.residue, [b'!' + 10]);
}

/// The residue's edges: a run that leaves the tape blank has an empty residue, and one that writes past the first
/// chunk of a stream (272 bytes) has a residue of two.
#[test]
fn residues_blank_and_past_a_chunk() {
    let far = [vec![b'>'; 300], vec![b'+']].concat();
    for (program, length) in [(b"+-".to_vec(), 0), (far, 301)] {
        let mut machine = Machine::on_standard();
        let before = machine.configuration();
        let run = machine.run_private(&program, b"", SEGMENT_WEIGHT, &DOMAIN, &SEED, None).unwrap();
        assert_eq!(run.residue.len(), length);
        let plan = Plan::default();
        let mut report = Report::default();
        let node = brainfuck_segment(&DOMAIN, &run.segments[0], &plan, &mut report).expect("the segment proves");
        let Claim::One { ends, .. } = node.claim else { panic!() };
        assert_eq!((ends.before, ends.after), (before, machine.configuration()));
    }
}
