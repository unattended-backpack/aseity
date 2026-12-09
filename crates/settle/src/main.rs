//! The roots a contract settles, for the Solidity tests and the run on a chain.
//!
//! `cargo run --release -p settle -- <out_dir> <chain_id> <contract> [leaf_steps]`
//!
//! Three messages are posted: Hello World, an echo of `lean`, and the longest message there is, an echo whose
//! program and input are each 32,767 bytes. They are settled in three steps: the first stops inside Hello World,
//! the second runs to the end of the echo, the third consumes the longest message and stops inside it. Beside
//! them, three roots that prove and that the contract must refuse: one over a message nobody posted, one made for
//! another contract, and one made for another chain.
//! Each root is written as `<name>.proof` and `<name>.settle` (`portgen committed` turns the pair into the fixture
//! the tests read), and `session.json` holds what was posted and what each settlement must leave on chain.
//!
//! `settle leaf <micro_steps> [log_inv_rate]`, `settle load <bytes> [log_inv_rate]`, `settle shapes <out_dir>` and
//! `settle run <out_dir> <name> <copies> <leaf_steps>` measure: a leaf of a size, a leaf that only consumes a
//! message of a size, Hello World settled as roots of several shapes, and a longer run settled as one root.
//! `settle program` prints the guest's commitment, which a contract is deployed with.

use machine::{Inbox, Machine, Message};
use settle::*;
use std::fmt::Write as _;
use std::path::Path;

const HELLO: &[u8] =
    b"++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.";
const ECHO: (&[u8], &[u8]) = (b",[.,]", b"lean");
/// The micro-steps of the first settlement: the message consumed, then part of Hello World.
const FIRST: u64 = 1000;
/// The micro-steps of the third: the longest message consumed, then the start of it.
const THIRD: u64 = 300;

/// The longest message: an echo, its source padded with a comment to the most a program holds, reading the most
/// an input holds, no byte of it zero.
fn longest() -> Message {
    let mut program = b",[.,] ".to_vec();
    while program.len() < machine::MAX_BYTES {
        program.extend_from_slice(b"the longest message there is; ");
    }
    program.truncate(machine::MAX_BYTES);
    let input: Vec<u8> = (0..machine::MAX_BYTES).map(|i| b'!' + (i * 7 % 90) as u8).collect();
    Message::new(&program, &input).unwrap()
}

/// A stream of `bytes` bytes, none of them zero.
fn filler(bytes: usize) -> Vec<u8> {
    (0..bytes).map(|i| b'!' + (i * 7 % 90) as u8).collect()
}

/// `settle load <bytes> [log_inv_rate]`: one leaf of one micro-step, which consumes a message whose program and
/// input are each `bytes` long, proven alone. What a message costs to take in, and whether the longest fits a
/// leaf. One process a size, for its peak memory.
fn measure_load(args: &[String]) {
    let bytes: usize = args[2].parse().expect("bytes");
    let rate: usize = args.get(3).map_or(1, |r| r.parse().expect("log_inv_rate"));
    init();
    let domain = [0x5a; 32];
    let mut machine = Machine::default();
    machine.post(Message::new(&filler(bytes), &filler(bytes)).unwrap());
    let leaf = machine::witness::leaf(&mut machine, 1);
    assert_eq!(leaf.steps, 1);
    let ends = span(&leaf.before, &leaf.after);
    let started = std::time::Instant::now();
    let (proof, stats) =
        tree::prove_leaf::<lean_vm_core::StableProver>(&domain, ends, leaf.streams, rate).expect("the leaf proves");
    let seconds = started.elapsed().as_secs_f64();
    assert!(proof.verify(&domain));
    println!(
        "load of {bytes} bytes a stream at rate 1/{}: {} cycles, {} words committed, proof {} bytes, {seconds:.2} s, peak {} MiB",
        1 << rate,
        stats.cycles,
        stats.total_committed,
        proof.proof.len(),
        peak_mib()
    );
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::from("\"0x");
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out.push('"');
    out
}

fn write(out: &Path, name: &str, root: &tree::RootProof, domain: &tree::Word, report: &Report) {
    let program = tree::commitment(root.program_log_inv_rate);
    root.verify(domain, &program).expect("the root verifies against the program commitment");
    std::fs::write(out.join(format!("{name}.proof")), &root.proof).unwrap();
    std::fs::write(out.join(format!("{name}.settle")), root.settle_file(domain, &program)).unwrap();
    print!("{name}: {}", report.lines());
}

/// This process's peak resident memory, in MiB.
fn peak_mib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|line| line.starts_with("VmHWM:")).unwrap_or("VmHWM: 0 kB");
    line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() / 1024
}

/// A machine with Hello World posted `copies` times.
fn hellos(copies: usize) -> Machine {
    let mut machine = Machine::default();
    for _ in 0..copies {
        machine.post(Message::new(HELLO, b"").unwrap());
    }
    machine
}

/// `settle leaf <micro_steps> [log_inv_rate]`: one leaf of that many micro-steps of Hello World, posted as often as
/// it takes, proven alone. One process a size, for its peak memory.
fn measure_leaf(args: &[String]) {
    let steps: u64 = args[2].parse().expect("micro_steps");
    let rate: usize = args.get(3).map_or(1, |r| r.parse().expect("log_inv_rate"));
    init();
    let domain = [0x5a; 32];
    let mut machine = hellos(steps as usize / 1708 + 1);
    let leaf = machine::witness::leaf(&mut machine, steps);
    assert_eq!(leaf.steps, steps);
    let ends = span(&leaf.before, &leaf.after);
    let started = std::time::Instant::now();
    let (proof, stats) =
        tree::prove_leaf::<lean_vm_core::StableProver>(&domain, ends, leaf.streams, rate).expect("the leaf proves");
    let seconds = started.elapsed().as_secs_f64();
    assert!(proof.verify(&domain));
    println!(
        "leaf of {steps} micro-steps at rate 1/{}: {} cycles ({:.0} a micro-step), {} words committed, proof {} bytes, {seconds:.2} s, peak {} MiB",
        1 << rate,
        stats.cycles,
        stats.cycles as f64 / steps as f64,
        stats.total_committed,
        proof.proof.len(),
        peak_mib()
    );
}

/// `settle shapes <out_dir>`: one root each for runs cut into leaves six ways, written as `<name>.proof` and
/// `<name>.settle` for the contract's planner to price.
fn measure_shapes(args: &[String]) {
    let out = Path::new(&args[2]);
    std::fs::create_dir_all(out).unwrap();
    init();
    let domain = [0x5a; 32];
    // The leaf's micro-steps, the fan-out and the messages posted, each on the tape the one before left. Hello World
    // alone as one leaf, as a join of 2, of 4 and of 16; then sixteen messages, 156,036 micro-steps, under three
    // levels of joins and under two.
    for (name, leaf_steps, fanout, copies) in [
        ("leaf", 2048, 16, 1),
        ("join2", 1024, 16, 1),
        ("join4", 512, 16, 1),
        ("join16", 107, 16, 1),
        ("tree3", 512, 16, 16),
        ("long16", 2048, 16, 16),
    ] {
        let mut machine = hellos(copies);
        let plan = Plan { leaf_steps, fanout, ..Plan::default() };
        let (root, report) = prove(&mut machine, u64::MAX, &domain, &plan);
        write(out, name, &root, &domain, &report);
    }
    // One leaf closed under a join of one: Hello World, and the longest message consumed.
    let plan = Plan { leaf_steps: 2048, join_root: true, ..Plan::default() };
    let (root, report) = prove(&mut hellos(1), u64::MAX, &domain, &plan);
    write(out, "join1", &root, &domain, &report);
    let mut machine = Machine::default();
    machine.post(longest());
    let (root, report) = prove(&mut machine, THIRD, &domain, &plan);
    write(out, "join1long", &root, &domain, &report);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("leaf") => return measure_leaf(&args),
        Some("load") => return measure_load(&args),
        Some("shapes") => return measure_shapes(&args),
        Some("run") => {
            // `settle run <out_dir> <name> <copies> <leaf_steps>`: Hello World posted `copies` times, each on the tape
            // the one before left, run to the end and settled as one root.
            let out = Path::new(&args[2]);
            std::fs::create_dir_all(out).unwrap();
            let copies: usize = args[4].parse().expect("copies");
            let leaf_steps: u64 = args[5].parse().expect("leaf_steps");
            init();
            let domain = [0x5a; 32];
            let mut machine = hellos(copies);
            let plan = Plan { leaf_steps, ..Plan::default() };
            let (root, report) = prove(&mut machine, u64::MAX, &domain, &plan);
            write(out, &args[3], &root, &domain, &report);
            println!("{} bytes output, peak {} MiB", machine.output.len(), peak_mib());
            return;
        }
        Some("program") => {
            // What a contract is deployed with: the guest's commitment at the root's rate.
            init();
            let program = tree::commitment(Plan::default().program_rate);
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            println!("iv={}\nlog_stacked={}\nroot={}\nlog_inv_rate={}", hex(&program.fiat_shamir_iv), program.log_stacked, hex(&program.root), program.log_inv_rate);
            let guest = tree::unified_guest();
            println!("instructions={}\npadded_log={}", guest.code_len(), guest.prog.len().trailing_zeros());
            return;
        }
        _ => {}
    }
    let out = Path::new(args.get(1).expect("out_dir"));
    let chain_id: u64 = args.get(2).expect("chain_id").parse().expect("chain_id");
    let contract: [u8; 20] = {
        let text = args.get(3).expect("contract").trim_start_matches("0x");
        let bytes: Vec<u8> = (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect();
        bytes.try_into().expect("an address is twenty bytes")
    };
    let leaf_steps = args.get(4).map_or(512, |n| n.parse().expect("leaf_steps"));
    let plan = Plan { leaf_steps, ..Plan::default() };
    std::fs::create_dir_all(out).unwrap();
    init();
    let domain = machine::domain(chain_id, &contract);

    // What is posted, and the inbox's accumulator after each.
    let messages = [Message::new(HELLO, b"").unwrap(), Message::new(ECHO.0, ECHO.1).unwrap(), longest()];
    let mut inbox = Inbox::default();
    let mut machine = Machine::default();
    let genesis = machine.config.clone();
    let mut posted = Vec::new();
    for message in &messages {
        posted.push(inbox.post(message));
        machine.post(message.clone());
    }

    // The micro-steps the first two messages take, by a machine that is given only those.
    let mut two = Machine::default();
    two.post(messages[0].clone());
    two.post(messages[1].clone());
    let both = two.run(u64::MAX);

    // The three settlements.
    let (first, report) = prove(&mut machine, FIRST, &domain, &plan);
    write(out, "first", &first, &domain, &report);
    let middle = machine.config.clone();
    let (second, report) = prove(&mut machine, both - FIRST, &domain, &plan);
    write(out, "second", &second, &domain, &report);
    let echoed = machine.config.clone();
    assert_eq!(first.ends, span(&genesis, &middle));
    assert_eq!(second.ends, span(&middle, &echoed));
    assert_eq!(second.ends.inbox, posted[1]);
    assert_eq!(machine.output, b"Hello World!\nlean");
    let (third, report) = prove(&mut machine, THIRD, &domain, &plan);
    write(out, "third", &third, &domain, &report);
    assert_eq!(third.ends, span(&echoed, &machine.config));
    assert_eq!(third.ends.inbox, posted[2]);

    // A root over a message nobody posted: it proves, and its accumulator is none of the inbox's.
    let mut liar = Machine::default();
    liar.post(Message::new(b"+.", b"").unwrap());
    let (forged, report) = prove(&mut liar, u64::MAX, &domain, &plan);
    write(out, "forged", &forged, &domain, &report);
    assert!(!posted.contains(&forged.ends.inbox));

    // The first settlement again, for another contract and for another chain.
    let mut other = contract;
    other[19] ^= 1;
    for (name, elsewhere) in
        [("othercontract", machine::domain(chain_id, &other)), ("otherchain", machine::domain(chain_id + 1, &contract))]
    {
        let mut again = Machine::default();
        again.post(messages[0].clone());
        let (root, report) = prove(&mut again, FIRST, &elsewhere, &plan);
        write(out, name, &root, &elsewhere, &report);
        assert_eq!(root.ends, first.ends, "the same span, stated elsewhere");
    }

    let list = |words: &[[u8; 32]]| format!("[{}]", words.iter().map(|w| hex(w)).collect::<Vec<_>>().join(", "));
    let json = format!(
        "{{\n\"chain_id\": {chain_id},\n\"contract\": {},\n\"domain\": {},\n\"leaf_steps\": {leaf_steps},\n\
         \"programs\": [{}],\n\"inputs\": [{}],\n\"accumulators\": {},\n\"genesis\": {},\n\
         \"configurations\": {},\n\"consumed\": {},\n\"output\": {},\n\"final_words\": {}\n}}\n",
        hex(&contract),
        hex(&domain),
        messages.iter().map(|m| hex(&m.program)).collect::<Vec<_>>().join(", "),
        messages.iter().map(|m| hex(&m.input)).collect::<Vec<_>>().join(", "),
        list(&posted),
        hex(&genesis.hash()),
        list(&[middle.hash(), echoed.hash(), machine.config.hash()]),
        list(&[middle.inbox, echoed.inbox, machine.config.inbox]),
        hex(&machine.output),
        list(&machine.config.words()),
    );
    std::fs::write(out.join("session.json"), json).unwrap();
    println!("session -> {}", out.join("session.json").display());
}
