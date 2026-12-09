//! Hello World under the proof tree: posted, run, cut into leaves, joined, and closed as a root that verifies against
//! the program commitment, as a contract would verify it.

use lean_vm_core::StableProver;
use machine::witness::Leaf;
use machine::{Inbox, Machine, Message};
use settle::*;

const HELLO: &[u8] =
    b"++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.";
const DOMAIN: tree::Word = [0x5a; 32];

fn plan() -> Plan {
    let leaf_steps = std::env::var("LEAF_STEPS").ok().map_or(512, |n| n.parse().unwrap());
    Plan { leaf_steps, ..Plan::default() }
}

#[test]
fn hello_world_settles_as_one_root() {
    init();
    let guest = tree::unified_guest();
    println!("guest: {} instructions, padded to 2^{}", guest.code_len(), guest.prog.len().trailing_zeros());
    let program = tree::commitment(4);

    let mut inbox = Inbox::default();
    let message = Message::new(HELLO, b"").unwrap();
    let posted = inbox.post(&message);
    let mut machine = Machine::default();
    let genesis = machine.config.clone();
    machine.post(message);

    let (root, report) = prove(&mut machine, u64::MAX, &DOMAIN, &plan());
    print!("{}", report.lines());
    assert_eq!(machine.output, b"Hello World!\n");
    assert_eq!(root.ends, span(&genesis, &machine.config));
    assert_eq!(root.ends.inbox, posted, "the machine consumed what the inbox holds");
    root.verify(&DOMAIN, &program).expect("the root settles");
    assert!(root.verify(&[0x5b; 32], &program).is_err(), "another domain");

    // Nothing left to do: a span of no micro-step, which settles too and moves nothing.
    let (idle, report) = prove(&mut machine, u64::MAX, &DOMAIN, &plan());
    print!("{}", report.lines());
    assert_eq!(idle.ends.before, idle.ends.after);
    idle.verify(&DOMAIN, &program).expect("an empty span settles");
}

/// One leaf of the tree's guest: the first `n` micro-steps of Hello World.
fn first_steps(n: u64) -> Leaf {
    let mut machine = Machine::default();
    machine.post(Message::new(HELLO, b"").unwrap());
    machine::witness::leaf(&mut machine, n)
}

fn proves(ends: tree::Ends, leaf: &Leaf) -> bool {
    match tree::prove_leaf::<StableProver>(&DOMAIN, ends, leaf.streams.clone(), 1) {
        Ok((proof, _)) => proof.verify(&DOMAIN),
        Err(_) => false,
    }
}

/// Under the tree a leaf states the span its micro-steps cover and no other, and proves no micro-step the machine
/// would not take.
#[test]
fn a_leaf_of_the_tree_states_what_the_machine_did() {
    init();
    let leaf = first_steps(40);
    let honest = span(&leaf.before, &leaf.after);
    assert!(proves(honest, &leaf), "the honest leaf proves");

    // Another start, another end, another inbox word: the guest computes the statement from the configurations it
    // hashed, so none of these is what it publishes.
    for (what, word) in [("start", 0), ("end", 1), ("inbox word", 2)] {
        let mut lie = honest;
        match word {
            0 => lie.before[5] ^= 1,
            1 => lie.after[5] ^= 1,
            _ => lie.inbox[5] ^= 1,
        }
        assert!(!proves(lie, &leaf), "another {what} proves");
    }
    // The inbox word stated is the one in the configuration after, not the one before it: a leaf that consumed a
    // message cannot state the empty inbox.
    let mut stale = honest;
    stale.inbox = leaf.before.inbox;
    assert_ne!(stale.inbox, honest.inbox);
    assert!(!proves(stale, &leaf), "the inbox word of the configuration before proves");

    // One lie at a time in what the step function is told, the span left honest.
    let flipped = |stream: &str, entry: usize, cell: usize| -> Leaf {
        let mut lie = leaf.clone();
        let entries = &mut lie.streams.iter_mut().find(|(name, _)| name == stream).expect("the stream").1;
        entries[entry][cell] = entries[entry][cell] + verifier::E::ONE;
        lie
    };
    for (stream, entry, cell) in [
        ("bf_config", 0, 0),
        ("bf_config", 0, 11),
        ("bf_len", 0, 0),
        ("bf_len", 1, 0),
        ("bf_chunks", 0, 0),
        ("bf_block", 0, 0),
        ("bf_block", 0, 6),
        ("bf_op", 0, 0),
        ("bf_op", 20, 0),
        ("bf_path", 0, 0),
        ("bf_path", 7, 29),
        ("bf_cell", 0, 0),
        ("bf_cell", 5, 0),
    ] {
        assert!(!proves(honest, &flipped(stream, entry, cell)), "a lie in {stream}[{entry}][{cell}] proves");
    }
    // One micro-step more or fewer than the span covers.
    for steps in [39, 41] {
        let mut lie = leaf.clone();
        lie.streams.iter_mut().find(|(name, _)| name == "bf_steps").unwrap().1[0][0] = verifier::E::from(machine::gpow(steps));
        assert!(!proves(honest, &lie), "{steps} micro-steps prove a span of 40");
    }
}

/// A leaf's cost follows its micro-steps except where it consumes messages. Five messages whose programs are empty
/// and whose inputs are the longest there are take ten micro-steps, far under a leaf's count, and each load weighs
/// what thousands of micro-steps do: the leaves are cut by weight, two messages each, and every leaf runs fewer
/// cycles than the weight it was cut at.
#[test]
fn long_messages_are_cut_by_weight() {
    init();
    let input: Vec<u8> = (0..machine::MAX_BYTES).map(|i| b'!' + (i % 90) as u8).collect();
    let mut machine = Machine::default();
    let genesis = machine.config.clone();
    for _ in 0..5 {
        machine.post(Message::new(b"", &input).unwrap());
    }
    let plan = plan();
    let (root, report) = prove(&mut machine, u64::MAX, &DOMAIN, &plan);
    print!("{}", report.lines());
    assert_eq!(report.micro_steps, 10);
    assert_eq!(report.leaves.iter().map(|leaf| leaf.0).collect::<Vec<_>>(), [4, 4, 2]);
    assert!(report.leaves.iter().all(|leaf| (leaf.1 as u64) < plan.leaf_weight), "the estimates are upper bounds");
    assert_eq!(root.ends, span(&genesis, &machine.config));
    root.verify(&DOMAIN, &tree::commitment(4)).expect("the root settles");
}

/// The shape an operator closes a span in: the leaves joined down to one node and the root a join of that one,
/// whatever the leaves number. One leaf, a few, and more than a join takes.
#[test]
fn a_span_closes_under_a_root_of_one() {
    init();
    let program = tree::commitment(4);
    for (leaf_steps, leaves, joins) in [(2048, 1, 0), (512, 4, 1), (100, 18, 3)] {
        let mut machine = Machine::default();
        let genesis = machine.config.clone();
        machine.post(Message::new(HELLO, b"").unwrap());
        let plan = Plan { leaf_steps, join_root: true, ..Plan::default() };
        let (root, report) = prove(&mut machine, u64::MAX, &DOMAIN, &plan);
        assert_eq!((report.leaves.len(), report.joins.len(), report.root.0), (leaves, joins, 1), "{leaf_steps}");
        assert_eq!(root.ends, span(&genesis, &machine.config));
        root.verify(&DOMAIN, &program).expect("the root settles");
        // What the landing script reads of it names the same span.
        let json = landing_json(&root, &DOMAIN);
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert!(json.contains(&format!("\"after\": \"0x{}\"", hex(&root.ends.after))));
        assert!(json.contains(&format!("\"public_input\": \"0x{}\"", hex(&root.public_input(&DOMAIN)))));
    }
}
