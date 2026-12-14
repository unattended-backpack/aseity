//! The hub's roots, for the Solidity tests and the run on a chain.
//!
//! `cargo run --release -p hubsettle -- <out_dir> <chain_id> <hub> [leaf_steps]`
//!
//! Five machines of three apps on one hub, each on the machine standard (`crates/aseity`), with its own inbox,
//! outbox, state and domain: machines 0 and 2 run Brainfuck, machines 1 and 3 hold coins, machine 4 holds shielded
//! coins. Thirteen messages are posted through the machines' vaults from two L1 accounts, the machines' interleaved,
//! some bringing wei: deposits of coins, a deposit to Carol on the shielded machine, and a tip Brainfuck pays back.
//! Three settlements, each one root: the first over machines 0 and 1 (machine 0 stopped inside Hello World, machine
//! 1 through its two deposits); the second over all five (machine 2 through its first message only, machine 4
//! passing the junk posted to it and making Carol's note); the third over machine 2 alone. Each consumes queued
//! messages only. The fourth consumes messages that were never posted, carried by the run itself: on machine 1 a
//! witnessed transfer and a witnessed withdrawal, on machine 3 a witnessed transfer, on machine 4 Carol's shielded
//! payment to Dave, which also pays wei out, witnessed, its zero-knowledge proof verified beside its leaf by the
//! root; on machine 2 a private message, its program and input its poster's, run in segments of zero-knowledge proofs
//! and carried by the tape it leaves; and `fourth3` proves machine 3's step of it alone. Beside them, roots that prove and that the contract must
//! not settle as they are: one over a message nobody posted or staged, and the first step of machine 0 made for
//! another hub.
//! Each root is written as `<name>.proof`, `<name>.settle` (`portgen committed` turns the pair into the fixture
//! the tests read) and `<name>.land.json`; `session.json` holds what was posted and what each settlement must
//! leave on chain.
//!
//! `hubsettle parity <out_dir> <chain_id> <hub> <vault>` writes the roots of settlements wider than one bundle, and
//! of facts: see [`parity`].
//!
//! `hubsettle program` prints the hub guest's commitment, which a contract is deployed with, and the apps' ids.

use hubsettle::*;
use shieldedapp::{Message as Shielded, TxProof};
use coins::{Ledger, Outcome, Posting, Transfer, Why};
use replica::run::{Entry, Point};
use aseity::{address as account, number};
use machine::{Machine, Message};
use std::fmt::Write as _;
use std::path::Path;

const HELLO: &[u8] =
    b"++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.";
const ECHO: &[u8] = b",[.,]";
/// The secrets of the session's two keys.
const ALICE: [u8; 32] = [0xa1; 32];
const BOB: [u8; 32] = [0xb0; 32];
/// The shielded machine's two spending keys.
const CAROL: [u8; 32] = [0xc0; 32];
/// What is posted on L1 to the shielded machine: no transaction's message, which it passes.
const JUNK: &[u8] = b"posted on L1, and no shielded transaction";
/// What hides Carol's deposited note.
const CAROL_RCM: [u8; 32] = [0xc3; 32];
/// The micro-steps machine 0 takes in the first settlement: the message consumed, then part of Hello World.
const FIRST: u64 = 1000;
/// The L1 accounts the session posts from, through the machines' vaults.
const ALICE_L1: [u8; 20] = [0xa1; 20];
const BOB_L1: [u8; 20] = [0xb0; 20];
/// The wei sent with Brainfuck's second message, which the machine pays back.
const TIP: u128 = 5_000_000_000;
/// A private message to machine 2 in the fourth settlement: it doubles the byte it reads into the cell two to its
/// right, by way of the cell between. No one but its poster sees the program or the input.
const SECRET: &[u8] = b",[>+<-]>[>++<-]";
const SECRET_INPUT: &[u8] = b"d";
/// What a segment of the private message weighs: some 400 micro-steps, so that the message spans segments.
const SEGMENT: u64 = 400 * machine::witness::STEP_WEIGHT;

/// A message posted to the shielded machine, as its leaf takes it.
fn shielded_queued(posting: &Posting) -> Shielded {
    Shielded::Queued {
        first: posting.first.clone(),
        second: posting.second.clone(),
        origin: origin_of(posting),
        value: value_of(posting),
    }
}

/// A Brainfuck message, as `posting` posts it.
fn program(posting: &Posting) -> Message {
    let mut message = Message::new(&posting.first, &posting.second).expect("a message within the limits");
    message.entry = posting.entry;
    message
}

/// A 32-byte word from its hex, with or without `0x`.
fn word_arg(text: Option<&String>) -> [u8; 32] {
    let text = text.expect("a word in hex");
    let text = text.strip_prefix("0x").unwrap_or(text);
    let bytes: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex")).collect();
    bytes.try_into().expect("32 bytes")
}

/// The account a queued message was posted from, as a word.
fn origin_of(posting: &Posting) -> Word {
    match posting.entry {
        aseity::Entry::Queued { origin, .. } => origin,
        _ => [0; 32],
    }
}

/// The wei a queued message sent.
fn value_of(posting: &Posting) -> Word {
    match posting.entry {
        aseity::Entry::Queued { value, .. } => value,
        _ => [0; 32],
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::from("\"0x");
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out.push('"');
    out
}

fn write(out: &Path, name: &str, root: &RootProof, steps: &[Step], report: &Report) {
    let program = hub::commitment(root.program_log_inv_rate);
    root.verify(&program).expect("the root verifies against the program commitment");
    std::fs::write(out.join(format!("{name}.proof")), &root.proof).unwrap();
    std::fs::write(out.join(format!("{name}.settle")), settle_file(root)).unwrap();
    std::fs::write(out.join(format!("{name}.land.json")), landing_json(root, steps)).unwrap();
    print!("{name}: {} machines, proof {} bytes\n{}", steps.len(), root.proof.len(), report.lines());
}

/// `hubsettle probe`: the smallest settlement there is, timed stage by stage, with the most memory the process
/// has held after each. One coins transfer is proven as a leaf and lifted; the span is bundled and closed as a
/// root. What a machine with no operator behind it would have to do for one message.
fn probe() {
    let peak = || {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let kb = status.lines().find_map(|line| line.strip_prefix("VmHWM:")?.trim().strip_suffix("kB")?.trim().parse::<f64>().ok());
        kb.map_or(String::from("?"), |kb| format!("{:.2} GiB", kb / 1024.0 / 1024.0))
    };
    let at = std::time::Instant::now();
    init();
    let _ = coinsapp::app();
    println!("guests compiled: {:.2} s, peak {}", at.elapsed().as_secs_f64(), peak());
    let plan = Plan::default();
    let at = std::time::Instant::now();
    let program = hub::commitment(plan.program_rate);
    println!("program commitment: {:.2} s, peak {}", at.elapsed().as_secs_f64(), peak());
    let domain = domain(1337, &[0x11; 20], 0);
    let place = coins::Place { chain: 1337, hub: [0x11; 20], machine: 0 };
    let alice = coins::public_key(&place, &ALICE);
    let coin = [0x5a; 32];
    let mut ledger = Ledger::with(&[(coin, coins::Coin { owner: alice, value: number(100) })]);
    // A transfer is a posted entry since step 6c; the probe proves a vault message, a deposit's bytes staged whole.
    let message = (coins::mint(&alice, &[1; 16]), Vec::new());
    let mut said = 0;
    let tell = |report: &Report, said: &mut usize| {
        for (kind, cycles, bytes, seconds) in &report.proofs[*said..] {
            println!("{kind}: {cycles} cycles, {seconds:.2} s, proof {bytes} bytes, peak {}", peak());
        }
        *said = report.proofs.len();
    };
    let mut report = Report::default();
    let span = coins_span(&mut ledger, &domain, &[message], &plan, &mut report);
    tell(&report, &mut said);
    let closed = root(&[span], &plan, &mut report);
    tell(&report, &mut said);
    closed.verify(&program).expect("the root verifies");
    let total: f64 = report.proofs.iter().map(|proof| proof.3).sum();
    println!("four proofs: {total:.2} s in all; peak {}", peak());
}

/// What `parity` writes for a root: as `write` does, with the facts and the tree's shape in `<name>.land.json`.
fn write_tree(out: &Path, name: &str, root: &RootProof, steps: &[Step], tree: &Tree, report: &Report) {
    write(out, name, root, steps, report);
    std::fs::write(out.join(format!("{name}.land.json")), landing_json_tree(root, steps, tree)).unwrap();
    println!("{name}: {} facts, shape of {} bytes", tree.facts().len(), tree.shape().len());
}

/// `hubsettle parity <out_dir> <chain_id> <hub> <vault>`: twenty Brainfuck machines on a hub of their own, each sent
/// one message, and a hash-locked vault (`FactVault.sol`) at `vault`. Three roots:
///
/// - `wide`: all twenty machines and two facts, made as two operators would make them apart: one bundles machines 0
///   to 9 beside a plain proof that the lock directs payout 0, the other machines 10 to 19 beside a zero-knowledge
///   proof that it directs payout 1; a third settles the two bundles as they are, under one root.
/// - `canonical`: machines 0 to 16, in the canonical tree: seventeen, one more than a bundle.
/// - `facts`: payout 2 alone, a fact and no machine, proven in zero knowledge.
///
/// `parity.json` holds what was posted and what each root must leave on chain.
fn parity(args: &[String]) {
    const N: usize = 20;
    const SECRET: Word = [0x5e; 32];
    const TO: [u8; 20] = [0xb0; 20];
    const AMOUNT: u128 = 1_000_000_000_000_000_000;
    let address = |text: &str| -> [u8; 20] {
        let text = text.trim_start_matches("0x");
        let bytes: Vec<u8> = (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect();
        bytes.try_into().expect("an address is twenty bytes")
    };
    let out = Path::new(args.get(2).expect("out_dir"));
    let chain_id: u64 = args.get(3).expect("chain_id").parse().expect("chain_id");
    let contract = address(args.get(4).expect("hub"));
    let vault = address(args.get(5).expect("vault"));
    std::fs::create_dir_all(out).unwrap();
    init();
    let plan = Plan::default();
    let domains: Vec<Word> = (0..N).map(|i| domain(chain_id, &contract, i as u64)).collect();
    let posts: Vec<(Vec<u8>, Vec<u8>)> = (0..N).map(|i| (ECHO.to_vec(), vec![b'a' + i as u8])).collect();
    // Each machine on the standard, its message posted from no account with no wei, as `Parity.t.sol` posts it.
    let genesis = Machine::on_standard().configuration();
    let mut machines: Vec<Machine> = posts
        .iter()
        .map(|(first, second)| {
            let mut machine = Machine::on_standard();
            machine.post(Message::queued(first, second, [0; 32], [0; 32]).unwrap());
            machine
        })
        .collect();
    let mut report = Report::default();
    let nodes: Vec<NodeProof> =
        (0..N).map(|i| brainfuck_span(&mut machines[i], u64::MAX, &domains[i], &plan, &mut report)).collect();
    let steps: Vec<Step> = (0..N)
        .map(|i| {
            let posted = aseity::Entry::Queued { origin: [0; 32], value: [0; 32] };
            let commitment = posted.commitment(&coins::flat(&posts[i].0), &coins::flat(&posts[i].1));
            step(i as u64, &nodes[i], Point::start([0; 32], 0), &[(Entry::queued(), commitment)])
        })
        .collect();
    for (i, machine) in machines.iter().enumerate() {
        assert_eq!(machine.output, vec![b'a' + i as u8], "machine {i} echoes its message");
    }
    let payload = |nonce: u64| vault_payload(chain_id, &vault, &TO, AMOUNT, nonce);
    let facts = [
        lock_proof(&SECRET, &payload(0), false, &plan, &mut report),
        lock_proof(&SECRET, &payload(1), true, &plan, &mut report),
        lock_proof(&SECRET, &payload(2), true, &plan, &mut report),
    ];
    let fact_nodes: Vec<NodeProof> =
        facts.iter().map(|proof| fact_node(lock(), proof, &plan, &mut report).expect("the fact node proves")).collect();
    print!("leaves and facts\n{}", report.lines());

    // Two operators, each with half the machines and one fact, each bundling what it holds; a third settles both.
    let mut report = Report::default();
    let half = |range: std::ops::Range<usize>, fact: usize, report: &mut Report| -> Tree {
        let mut leaves: Vec<Tree> = nodes[range].iter().cloned().map(Tree::Step).collect();
        leaves.push(Tree::Fact(fact_nodes[fact].clone()));
        Tree::List(leaves, None).proven(&plan, report)
    };
    let one = half(0..10, 0, &mut report);
    let two = half(10..20, 1, &mut report);
    let wide = Tree::List(vec![one, two], None);
    let wide_root = root_of(&wide, &plan, &mut report);
    write_tree(out, "wide", &wide_root, &steps, &wide, &report);

    let mut report = Report::default();
    let seventeen = canonical_tree(nodes[..17].iter().cloned().map(Tree::Step).collect());
    let canonical_root = root_of(&seventeen, &plan, &mut report);
    write_tree(out, "canonical", &canonical_root, &steps[..17], &seventeen, &report);

    let mut report = Report::default();
    let alone = Tree::List(vec![Tree::Fact(fact_nodes[2].clone())], None);
    let facts_root = root_of(&alone, &plan, &mut report);
    write_tree(out, "facts", &facts_root, &[], &alone, &report);

    let list = |words: &[[u8; 32]]| format!("[{}]", words.iter().map(|w| hex(w)).collect::<Vec<_>>().join(", "));
    let json = format!(
        "{{\n\"chain_id\": {chain_id},\n\"contract\": {},\n\"vault\": {},\n\"domains\": {},\n\"kind\": {},\n\"genesis\": {},\n\
         \"post_first\": [{}],\n\"post_second\": [{}],\n\"configurations\": {},\n\"lock_program\": {},\n\"lock\": {},\n\
         \"to\": {},\n\"amount\": \"{AMOUNT}\",\n\"facts\": {}\n}}\n",
        hex(&contract),
        hex(&vault),
        list(&domains),
        hex(&brainfuck().id()),
        hex(&genesis),
        posts.iter().map(|post| hex(&post.0)).collect::<Vec<_>>().join(", "),
        posts.iter().map(|post| hex(&post.1)).collect::<Vec<_>>().join(", "),
        list(&machines.iter().map(|machine| machine.configuration()).collect::<Vec<_>>()),
        hex(&lock().id()),
        hex(&lock_of(&SECRET)),
        hex(&TO),
        list(&facts.iter().map(|proof| proof.fact).collect::<Vec<_>>()),
    );
    std::fs::write(out.join("parity.json"), json).unwrap();
    println!("parity -> {}", out.join("parity.json").display());
}

fn word(bytes: &[u8]) -> String {
    format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// A private message to a Brainfuck machine where its run stands: its residue, the node of its segments, and the
/// configuration it starts at.
fn private_brainfuck(
    followed: &replica::Followed,
    program: &[u8],
    input: &[u8],
    blind: Option<Word>,
    entry: Option<u64>,
) -> Result<(Vec<u8>, NodeProof, Word, Option<(Word, u64)>), String> {
    init();
    let mut machine = Machine::on_standard();
    let run = followed.run();
    // Through the vault: the escrow holds the commitment's entry, and the reveal names it and claims it at the run's
    // tip. Anyone may post a commitment of a `c` they saw: of several entries under `c`, the poster names its own.
    let opening = match blind {
        Some(blind) => {
            let c = machine::private::commitment(program, input, &blind).map_err(|why| format!("{why:?}"))?;
            let under = followed.follow.as_ref().map(|f| f.standard().escrow.under(&c)).unwrap_or_default();
            let entry = match (entry, under.as_slice()) {
                (_, []) => return Err(format!("the machine's escrow holds no entry under the commitment {}: post it first", replica::hex(&c))),
                (Some(entry), _) if under.iter().any(|(i, _, _)| *i == entry) => entry,
                (Some(entry), _) => return Err(format!("entry {entry} of the escrow is not open under the commitment {}", replica::hex(&c))),
                (None, [(i, _, _)]) => *i,
                (None, _) => {
                    let list: Vec<String> = under.iter().map(|(i, o, v)| format!("entry {i} from 0x{} holding {} wei", replica::hex(&o[12..]), replica::wei(v))).collect();
                    return Err(format!("the escrow holds several entries under the commitment {}: {}; name yours", replica::hex(&c), list.join(", ")));
                }
            };
            Some(machine::private::Opening { blind, entry })
        }
        None => None,
    };
    for taken in run {
        // A batch's marker: the marker, then its entries for this machine, as the operator posts them.
        if let Some(b) = &taken.batch {
            machine.post_marker(b.batch, b.e_m, b.time, b.verdict);
            // A rejected batch is consumed whole: its entries are never read.
            for entry in b.entries.iter().filter(|_| b.verdict == aseity::posted::Verdict::Accepted) {
                machine.post_entry(entry.clone());
            }
            continue;
        }
        let mut posted = machine::Message::new(&taken.first, &taken.second).map_err(|_| "a message of the run is too long")?;
        posted.entry = taken.entry;
        machine.post(posted);
    }
    machine.run(u64::MAX);
    let before = machine.configuration();
    let seed: [u8; 32] = rand::random();
    let run = machine
        .run_private(program, input, machine::private::SEGMENT_WEIGHT, &followed.domain, &seed, opening.as_ref())
        .map_err(|why| format!("the message does not run: {why:?}"))?;
    let plan = Plan::default();
    let mut report = Report::default();
    let nodes = run
        .segments
        .iter()
        .map(|segment| brainfuck_segment(&followed.domain, segment, &plan, &mut report))
        .collect::<Result<Vec<_>, _>>()?;
    eprintln!("{} segments", nodes.len());
    let node = chain_down(nodes, &plan, &mut report, &mut |_| ());
    eprintln!("{}", report.lines());
    Ok((run.residue, node, before, run.opens))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("program") {
        init();
        let program = hub::commitment(Plan::default().program_rate);
        let bare = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        println!(
            "iv={}\nlog_stacked={}\nroot={}\nlog_inv_rate={}",
            bare(&program.fiat_shamir_iv),
            program.log_stacked,
            bare(&program.root),
            program.log_inv_rate
        );
        let guest = hub::unified_guest();
        println!("instructions={}\npadded_log={}", guest.code_len(), guest.prog.len().trailing_zeros());
        // Where a machine of each app starts: what `Hub.create` is given beside the app's id.
        println!(
            "brainfuck_genesis={}\ncoins_genesis={}\nshielded_genesis={}",
            bare(&Machine::on_standard().configuration()),
            bare(&Ledger::default().configuration()),
            bare(&shielded::Ledger::default().config())
        );
        for (name, app) in [("brainfuck", brainfuck()), ("coins", coinsapp::app()), ("shielded", shieldedapp::app())] {
            println!(
                "{name}={}\n{name}_instructions={}\n{name}_pages={}",
                bare(&app.id()),
                app.program().code_len(),
                app.pages()
            );
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("probe") {
        return probe();
    }
    if args.get(1).map(String::as_str) == Some("parity") {
        return parity(&args);
    }
    // `hubsettle lock <secret>`: the lock program's id and the lock of a 32-byte secret (hex), as a vault's
    // constructor takes them, one a line.
    if args.get(1).map(String::as_str) == Some("lock") {
        let secret = word_arg(args.get(2));
        println!("{}\n{}", hex(&lock().id()).trim_matches('"'), hex(&lock_of(&secret)).trim_matches('"'));
        return;
    }
    // `hubsettle lock-fact <chain_id> <vault> <to> <amount> <nonce> <secret> <zk>`: a fact node stating that the
    // lock of `secret` directs the vault's payout of `amount` wei to `to`, nonce `nonce`, proven in zero knowledge
    // if `zk` is 1. Prints the fact, then the node's bytes as an operator takes them, each in hex, one a line.
    if args.get(1).map(String::as_str) == Some("lock-fact") {
        let number = |k: usize| args.get(k).and_then(|a| a.parse::<u128>().ok()).expect("a number");
        let address = |k: usize| -> [u8; 20] {
            let text = args.get(k).expect("an address");
            let bytes = (0..20).map(|i| u8::from_str_radix(&text[2 + 2 * i..4 + 2 * i], 16).expect("hex")).collect::<Vec<_>>();
            bytes.try_into().expect("20 bytes")
        };
        init();
        let plan = Plan::default();
        let mut report = Report::default();
        let payload = vault_payload(number(2) as u64, &address(3), &address(4), number(5), number(6) as u64);
        let proof = lock_proof(&word_arg(args.get(7)), &payload, number(8) == 1, &plan, &mut report);
        let node = fact_node(lock(), &proof, &plan, &mut report).expect("the fact node proves");
        eprint!("{}", report.lines());
        println!("{}\n{}", hex(&proof.fact).trim_matches('"'), hex(&node_bytes(&node)).trim_matches('"'));
        return;
    }
    // `hubsettle deployment`: what the deployment script reads from its environment for a hub that pins this
    // join, as lines a shell evaluates.
    if args.get(1).map(String::as_str) == Some("deployment") {
        init();
        let program = hub::commitment(Plan::default().program_rate);
        println!("export PROGRAM_IV={}", word(&program.fiat_shamir_iv));
        println!("export PROGRAM_ROOT={}", word(&program.root));
        println!("export PROGRAM_LOG_BYTECODE={}", hub::unified_guest().prog.len().trailing_zeros());
        println!("export PROGRAM_LOG_INV_RATE={}", program.log_inv_rate);
        return;
    }
    // `hubsettle kind coins`: a kind of machine (the id of the program it runs), the configuration a machine of it
    // starts from, and the kind's own word in that configuration, on one line: a vault is given the id and the
    // word, and creates the machine at the genesis.
    if args.get(1).map(String::as_str) == Some("kind") {
        // The fourth is the program the machine fixes for each kind of posted message, kind 1 first, comma-separated
        // (`Hub.createWithPrograms`).
        let (kind, genesis, app, programs) = match args.get(2).map(String::as_str) {
            Some("brainfuck") => (
                brainfuck().id(),
                Machine::on_standard().configuration(),
                Machine::default().config.hash(),
                vec![hubsettle::bf_credential().id()],
            ),
            Some("coins") => (
                coinsapp::app().id(),
                Ledger::default().configuration(),
                Ledger::default().tree.root(),
                vec![coinsapp::spend_program().id()],
            ),
            Some("shielded") => (
                shieldedapp::app().id(),
                shielded::Ledger::default().config(),
                shielded::Ledger::default().app(),
                vec![shieldedapp::spend_program().id()],
            ),
            _ => {
                eprintln!("hubsettle: the kinds are brainfuck, coins and shielded");
                std::process::exit(1);
            }
        };
        let programs: Vec<String> = programs.iter().map(|p| word(p)).collect();
        println!("{} {} {} {}", word(&kind), word(&genesis), word(&app), programs.join(","));
        return;
    }
    // `hubsettle private <config.json> <logs.json> <machine> <program> <input>`: a private message, proven by its
    // poster. The machine is followed from the hub's logs (`eth_getLogs`' answer) with the operator's settings
    // (`config.json`), to where its run stands; the message runs there in segments, each proven in zero knowledge,
    // lifted and chained to one node. Prints `{first, node, before}`: the message's public first stream and the
    // node, in hex, which an operator takes as a message brought proven, and the configuration it starts at.
    // `hubsettle private-commit <program> <input>`: the commitment a private message is posted through the vault
    // under, and the blind it hides the program and the input with (fresh each time): `{c, blind}`. Post an empty
    // first stream and `c` as the second, then prove with `private ... <blind> [entry]`.
    // `hubsettle hollow-commit <first hex>`: the commitment a coins machine's private message is posted under, the
    // reveal's digest under the zero blind (`coins::hollow_commitment`).
    // A posted entry and its credential's proof, as a page hands them to an operator (its `entry` frame):
    // `hubsettle entry brainfuck <chain> <hub> <machine> <expiry> <program file> <input file>` or
    // `hubsettle entry coins <chain> <hub> <machine> <expiry> <secret hex> <payload hex>`. A Brainfuck entry's
    // secret and nonce are fresh; a coins entry's nonce is.
    if args.get(1).map(String::as_str) == Some("entry") {
        let usage = "hubsettle entry brainfuck|coins <chain> <hub> <machine> <expiry> ...";
        let arg = |k: usize| args.get(k).expect(usage).as_str();
        let hub: [u8; 20] = replica::unhex(arg(4)).expect("the hub in hex").try_into().expect("an address");
        let place = aseity::posted::Place { chain: arg(3).parse().expect("chain"), hub, machine: arg(5).parse().expect("machine") };
        let expiry: u64 = arg(6).parse().expect("expiry");
        let x: Word = rand::random();
        let mut rng = rand::rng();
        let (entry, proof) = match arg(2) {
            "brainfuck" => {
                let read = |k: usize| std::fs::read(arg(k)).expect("a file");
                let payload = machine::payload(&read(7), &read(8));
                let secret: Word = rand::random();
                let outputs = machine::credential(&place, &secret, &x, expiry, &payload);
                let entry = aseity::posted::Entry {
                    machine: place.machine,
                    kind: machine::KIND_MESSAGE,
                    pid: hubsettle::bf_credential().id(),
                    outputs: outputs.bytes(),
                    payload,
                };
                let streams = hubsettle::bf_credential_streams(&place, &secret, &x, expiry, &outputs.msg_hash);
                let proof = hubsettle::prove_credential(hubsettle::bf_credential(), &keccak256::hash(&entry.outputs), streams, &mut rng)
                    .expect("the credential proves");
                (entry, proof)
            }
            "coins" => {
                let secret: Word = replica::unhex(arg(7)).expect("the secret in hex").try_into().expect("a word");
                let payload = replica::unhex(arg(8)).expect("the payload in hex");
                coinsapp::entry_of(&place, &secret, &payload, expiry, &mut rng).expect("the credential proves")
            }
            other => panic!("no entries for the kind {other}: {usage}"),
        };
        println!(
            "{}",
            serde_json::json!({
                "entry": {
                    "machine": entry.machine, "kind": entry.kind, "pid": replica::hex(&entry.pid),
                    "outputs": replica::hex(&entry.outputs), "payload": replica::hex(&entry.payload),
                },
                "proof": replica::hex(&proof.proof),
            })
        );
        return;
    }
    // `hubsettle batch <hub> <uploads> <body.json>...`: a posted batch with no operator, its transactions printed as
    // JSON, in order, for anyone to send. Each body is an entry and its credential's proof as a wallet hands them over
    // (`{entry, proof}`); each proof is checked, each message node proven, then the aggregate over them.
    if args.get(1).map(String::as_str) == Some("batch") {
        let usage = "hubsettle batch <hub> <uploads> <body.json>...";
        let (hub, uploads) = (args.get(2).expect(usage), args.get(3).expect(usage));
        let stream = |v: &serde_json::Value| replica::unhex(v.as_str().expect(usage)).expect("hex");
        let mut entries = Vec::new();
        let mut nodes = Vec::new();
        for file in &args[4..] {
            let body: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(file).expect("a body")).expect("JSON");
            let e = &body["entry"];
            let entry = aseity::posted::Entry {
                machine: e["machine"].as_u64().expect("machine"),
                kind: e["kind"].as_u64().expect("kind"),
                pid: stream(&e["pid"]).try_into().expect("a program id"),
                outputs: stream(&e["outputs"]),
                payload: stream(&e["payload"]),
            };
            let app = [hubsettle::bf_credential(), coinsapp::spend_program(), shieldedapp::spend_program()]
                .into_iter()
                .find(|app| app.id() == entry.pid)
                .expect("no credential program of ours has this id");
            let credential =
                hub::CredentialProof { program: entry.pid, outputs: keccak256::hash(&entry.outputs), proof: stream(&body["proof"]) };
            assert!(credential.verify(app), "{file}: the credential's proof does not verify");
            let (node, _) = hub::prove_message::<lean_vm_core::StableProver>(app, &credential, entry.machine, entry.kind, hub::caps::LOG_INV_RATE)
                .expect("the message node proves");
            nodes.push(node);
            entries.push(entry);
        }
        assert!(!entries.is_empty(), "{usage}");
        let words: Vec<Word> =
            entries.iter().map(|e| aseity::posted::message_word(e.machine, e.kind, &e.pid, &e.outputs)).collect();
        let aggregate = hubsettle::prove_aggregate(&nodes, &Plan::default(), &mut Report::default());
        assert_eq!(aggregate.claim.word(), hub::posted::aggregate_word(&words), "the aggregate claims its entries' word");
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
        let (to_uploads, to_hub) = hubsettle::posting::calls(&aggregate, &entries, &words, nonce);
        let mut transactions: Vec<serde_json::Value> =
            to_uploads.iter().map(|data| serde_json::json!({ "to": uploads, "data": replica::hex(data) })).collect();
        transactions.push(serde_json::json!({ "to": hub, "data": replica::hex(&to_hub) }));
        println!("{}", serde_json::json!({ "entries": entries.len(), "bytes": aggregate.proof.len(), "transactions": transactions }));
        return;
    }
    if args.get(1).map(String::as_str) == Some("hollow-commit") {
        let first = replica::unhex(args.get(2).expect("hubsettle hollow-commit <first hex>")).expect("hex");
        println!("{}", replica::hex(&coins::hollow_commitment(&first)));
        return;
    }
    if args.get(1).map(String::as_str) == Some("private-commit") {
        let read = |k: usize| std::fs::read(args.get(k).expect("hubsettle private-commit <program> <input>")).expect("a file");
        let blind: Word = rand::random();
        let c = machine::private::commitment(&read(2), &read(3), &blind).expect("a program and an input that fit");
        println!("{}", serde_json::json!({ "c": replica::hex(&c), "blind": replica::hex(&blind) }));
        return;
    }
    if args.get(1).map(String::as_str) == Some("private") {
        let read = |k: usize| std::fs::read(args.get(k).expect("hubsettle private <config.json> <logs.json> <machine> <program> <input>")).expect("a file");
        let config: serde_json::Value = serde_json::from_slice(&read(2)).expect("config.json");
        let logs: Vec<serde_json::Value> = serde_json::from_slice(&read(3)).expect("logs.json");
        let machine: usize = args.get(4).expect("machine").parse().expect("machine");
        let (program, input) = (read(5), read(6));
        // A seventh argument, the blind: the message was posted through the vault as `private-commit` gave it. An
        // eighth, the number of the escrow's entry its commitment went into, if the escrow holds several under it.
        let blind = args.get(7).map(|text| replica::unhex_word(text).expect("a blind is 32 bytes in hex"));
        let entry = args.get(8).map(|text| text.parse().expect("an entry is a number"));
        let hub: [u8; 20] = replica::unhex(config["hub"].as_str().expect("hub")).unwrap().try_into().expect("an address");
        let settings = replica::Settings::of_apps(config["chain"].as_u64().expect("chain"), hub, &config["apps"]).expect("apps");
        let mut replica = replica::Replica::new(settings);
        for log in &logs {
            replica.take_rpc_log(log).expect("a log");
        }
        let followed = replica.machines.get(machine).expect("no such machine");
        let kind = followed.of.as_ref().map(|kind| kind.name()).unwrap_or("none");
        let node = match kind {
            "brainfuck" => private_brainfuck(followed, &program, &input, blind, entry),
            _ => Err(format!("a machine of kind {kind} has no private run yet")),
        };
        match node {
            Ok((first, node, before, opens)) => println!(
                "{}",
                serde_json::json!({
                    "first": replica::hex(&first), "node": replica::hex(&node_bytes(&node)), "before": replica::hex(&before),
                    "opens": opens.map(|(c, _)| replica::hex(&c)), "entry": opens.map(|(_, i)| i),
                })
            ),
            Err(why) => {
                eprintln!("hubsettle: {why}");
                std::process::exit(1);
            }
        }
        return;
    }
    let out = Path::new(args.get(1).expect("out_dir"));
    let chain_id: u64 = args.get(2).expect("chain_id").parse().expect("chain_id");
    let contract: [u8; 20] = {
        let text = args.get(3).expect("hub").trim_start_matches("0x");
        let bytes: Vec<u8> =
            (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect();
        bytes.try_into().expect("an address is twenty bytes")
    };
    let leaf_steps = args.get(4).map_or(512, |n| n.parse().expect("leaf_steps"));
    let plan = Plan { leaf_steps, ..Plan::default() };
    std::fs::create_dir_all(out).unwrap();
    init();
    let domains: [Word; 5] = std::array::from_fn(|index| domain(chain_id, &contract, index as u64));
    // Coins keys are disclosed keys of one machine (step 6c): Alice's and Bob's on machine 1, and on machine 3.
    let place = |machine: u64| coins::Place { chain: chain_id, hub: contract, machine };
    let (alice, bob) = (coins::public_key(&place(1), &ALICE), coins::public_key(&place(1), &BOB));
    let (alice3, bob3) = (coins::public_key(&place(3), &ALICE), coins::public_key(&place(3), &BOB));

    // What is posted through the vaults, in the chain's order: the machine, and the message as its inbox takes it,
    // from an L1 account and with the wei it sent. Each deposit's salt is its own, so each makes a coin of its own id.
    let (from_alice, from_bob) = (account(&ALICE_L1), account(&BOB_L1));
    let queued = |first: &[u8], second: &[u8], from: Word, wei: u128| Posting::queued(first, second, from, number(wei));
    let salts = [[1u8; 16], [2u8; 16], [3u8; 16]];
    let (alice_1, alice_2, bob_3) =
        (coins::mint_id(&alice, &salts[0]), coins::mint_id(&alice, &salts[1]), coins::mint_id(&bob3, &salts[2]));
    // Transfers are posted entries since step 6c, which this session takes once 6d brings batches into it; until then
    // their payloads go through the vault, where they are messages of no kind and do nothing.
    let pay = Transfer::send([alice_1, alice_2], bob, number(130));
    let back = Transfer::send([bob_3; 2], alice3, number(100));
    let [paid, change] = pay.outputs(&domains[1], &alice);
    let posts: Vec<(usize, Posting)> = vec![
        (0, queued(HELLO, b"", from_alice, 0)),
        (1, queued(&coins::mint(&alice, &salts[0]), b"", from_alice, 100)),
        (2, queued(ECHO, b"lean", from_bob, 0)),
        // A deposit's second stream is ignored.
        (1, queued(&coins::mint(&alice, &salts[1]), b"a note", from_alice, 100)),
        (3, queued(&coins::mint(&bob3, &salts[2]), b"", from_bob, 100)),
        // Sent with wei, which Brainfuck pays back.
        (0, queued(ECHO, b"hub", from_alice, TIP)),
        // Alice's two coins, 130 of their 200 to Bob; Bob's coin on machine 3 to Alice, twice: payloads only.
        (1, queued(&pay.payload(), b"", from_alice, 0)),
        (3, queued(&back.payload(), b"", from_bob, 0)),
        (3, queued(&back.payload(), b"", from_bob, 0)),
        (2, queued(HELLO, b"", from_bob, 0)),
        (2, queued(b"+.", b"", from_bob, 0)),
        (4, queued(JUNK, b"", from_alice, 0)),
        // Carol's deposit of 100 wei to herself, posted from Bob's account: the note's owner stays hidden.
        (4, queued(&shielded::inner(&shielded::address(&CAROL), &CAROL_RCM), b"", from_bob, 100)),
    ];
    let of = |index: usize| -> Vec<Posting> { posts.iter().filter(|post| post.0 == index).map(|post| post.1.clone()).collect() };
    let coins_of = |postings: &[Posting]| -> Vec<coinsapp::witness::Message> { postings.iter().cloned().map(Into::into).collect() };
    // Each machine's queue, by commitment, and where its next run starts.
    let queues: Vec<Vec<Word>> = (0..5).map(|index| of(index).iter().map(Posting::commitment).collect()).collect();
    let mut starts = [Point::start([0; 32], 0); 5];
    // The step of `node` for `machine`, consuming the queue from where its run starts as far as the node's inbox.
    let mut queued = |machine: usize, node: &NodeProof| -> Step {
        let from = starts[machine];
        let Claim::One { ends, .. } = &node.claim else { panic!("a node of one machine") };
        let mut entries = Vec::new();
        let mut at = from;
        while at.accumulator != ends.inbox {
            let commitment = queues[machine][at.queue as usize];
            entries.push((Entry::queued(), commitment));
            at = at.after(replica::run::Kind::Queued, &commitment);
        }
        starts[machine] = at;
        step(machine as u64, node, from, &entries)
    };

    // The reference machines, and each machine's accumulator after each of its messages.
    let mut brainfuck_machines = [Machine::on_standard(), Machine::on_standard()];
    let mut ledgers = [Ledger::default(), Ledger::default()];
    let mut vault = shielded::Ledger::default();
    let geneses: [Word; 5] = [
        brainfuck_machines[0].configuration(),
        ledgers[0].configuration(),
        brainfuck_machines[1].configuration(),
        ledgers[1].configuration(),
        vault.config(),
    ];
    let mut heads = [[0u8; 32]; 5];
    let mut accumulators = Vec::new();
    for (index, posting) in &posts {
        if *index == 0 || *index == 2 {
            brainfuck_machines[index / 2].post(program(posting));
        }
        heads[*index] = coins::hash(&heads[*index], &posting.commitment());
        accumulators.push(heads[*index]);
    }
    // What the coins' messages do, by the reference.
    let mut reference = [Ledger::default(), Ledger::default()];
    let outcomes: Vec<Outcome> = posts
        .iter()
        .filter(|post| post.0 % 2 == 1)
        .map(|(index, posting)| reference[index / 2].take(posting).expect("a queued message is taken"))
        .collect();
    assert_eq!(outcomes[2], Outcome::Deposited { id: bob_3 });
    assert_eq!(outcomes[3..6], [Outcome::Nothing(Why::Shape), Outcome::Nothing(Why::Shape), Outcome::Nothing(Why::Shape)]);
    let _ = (paid, change);

    // The first settlement: machine 0 part of the way into Hello World, machine 1 through its two mints.
    let mut report = Report::default();
    let nodes = [
        brainfuck_span(&mut brainfuck_machines[0], FIRST, &domains[0], &plan, &mut report),
        coins_span_of(&mut ledgers[0], &domains[1], &coins_of(&of(1)[..2]), &plan, &mut report),
    ];
    let first_steps = [queued(0, &nodes[0]), queued(1, &nodes[1])];
    let first = root(&nodes, &plan, &mut report);
    write(out, "first", &first, &first_steps, &report);
    assert_eq!(first_steps[1].ends.inbox, accumulators[3]);
    let mut minted = vec![(alice_1, number(100)), (alice_2, number(100))];
    minted.sort();
    assert_eq!(ledgers[0].owned(&alice), minted);

    // The second: all five machines, machine 2 through its first message only, the machines listed out of order.
    let mut echo = Machine::default();
    echo.post(Message::new(ECHO, b"lean").unwrap());
    let through = echo.run(u64::MAX);
    let mut report = Report::default();
    let nodes = [
        coins_span_of(&mut ledgers[1], &domains[3], &coins_of(&of(3)), &plan, &mut report),
        coins_span_of(&mut ledgers[0], &domains[1], &coins_of(&of(1)[2..]), &plan, &mut report),
        brainfuck_span(&mut brainfuck_machines[1], through, &domains[2], &plan, &mut report),
        brainfuck_span(&mut brainfuck_machines[0], u64::MAX, &domains[0], &plan, &mut report),
        shielded_span(&mut vault, &domains[4], &of(4).iter().map(|p| (shielded_queued(p), None)).collect::<Vec<_>>(), &plan, &mut report),
    ];
    let second_steps =
        [queued(3, &nodes[0]), queued(1, &nodes[1]), queued(2, &nodes[2]), queued(0, &nodes[3]), queued(4, &nodes[4])];
    let second = root(&nodes, &plan, &mut report);
    write(out, "second", &second, &second_steps, &report);
    assert_eq!(second_steps[1].ends.before, first_steps[1].ends.after);
    assert_eq!(second_steps[3].ends.before, first_steps[0].ends.after);
    assert_eq!(brainfuck_machines[0].output, b"Hello World!\nhub");
    assert_eq!(brainfuck_machines[1].output, b"lean");
    assert!(ledgers[0].owned(&bob).is_empty());
    assert_eq!(ledgers[0].owned(&alice), minted);
    assert_eq!(ledgers[1].owned(&bob3), vec![(bob_3, number(100))]);
    let refunds = &brainfuck_machines[0].standard.as_ref().unwrap().outbox;
    assert_eq!(refunds.leaves, [aseity::exit_leaf(&from_alice, &number(TIP))], "Brainfuck paid the tip back");

    // A fact about machine 1 as the second leaves it: Alice's first coin of 100 is held there, proven in zero
    // knowledge and stated by a root of its own.
    let change = alice_1;
    let mut report = Report::default();
    let (holding_fact, own) = coinsapp::holding_fact(&ledgers[0], &change).expect("machine 1 holds the coin");
    let holding_configuration = ledgers[0].configuration();
    assert_eq!(holding_configuration, second_steps[1].ends.after);
    let holding_statement = coinsapp::holding_statement(&change, &ledgers[0].coins[&change]);
    let proof = fact_proof(coinsapp::holding(), holding_fact, own, true, &plan, &mut report);
    let node = fact_node(coinsapp::holding(), &proof, &plan, &mut report).expect("the holding fact node proves");
    let holding_tree = Tree::List(vec![Tree::Fact(node)], None);
    let holding_root = root_of(&holding_tree, &plan, &mut report);
    write_tree(out, "holding", &holding_root, &[], &holding_tree, &report);
    assert_eq!(ledgers[0].configuration(), reference[0].configuration());
    assert_eq!(ledgers[1].configuration(), reference[1].configuration());

    // The third: machine 2 alone, to the end.
    let mut report = Report::default();
    let node = brainfuck_span(&mut brainfuck_machines[1], u64::MAX, &domains[2], &plan, &mut report);
    let third_steps = [queued(2, &node)];
    let third = root(&[node], &plan, &mut report);
    write(out, "third", &third, &third_steps, &report);
    assert_eq!(third_steps[0].ends.before, second_steps[2].ends.after);
    assert_eq!(brainfuck_machines[1].output, b"leanHello World!\n\x01");
    let third_of_two = brainfuck_machines[1].configuration();

    // The fourth: messages nobody posted, carried by the runs. Until 6d brings batches into this session the coins
    // machines' runs carry payloads staged whole, which they pass: on machine 1 a gift and a withdrawal, on machine 3
    // a tip.
    let gift = Transfer::send([paid; 2], alice, number(30));
    let tip = Transfer::send([bob_3; 2], alice3, number(40));
    let withdrawal = Transfer::withdraw([change; 2], &ALICE_L1, number(50));
    let ones: Vec<coinsapp::witness::Message> =
        [Posting::whole(&gift.payload(), b""), Posting::whole(&withdrawal.payload(), b"")].into_iter().map(Into::into).collect();
    let threes: Vec<coinsapp::witness::Message> = vec![Posting::whole(&tip.payload(), b"").into()];
    let postings_of = |messages: &[coinsapp::witness::Message]| -> Vec<Posting> {
        messages.iter().map(|m| match m {
            coinsapp::witness::Message::Vault(p) => p.clone(),
            _ => unreachable!("the session's coins runs carry vault messages only until 6d"),
        }).collect()
    };
    let (one_postings, three_postings) = (postings_of(&ones), postings_of(&threes));
    // Carol's payment to Dave is a posted entry since step 6b of `docs/posted-batches.md`, and a batch carries it;
    // step 6d brings batches into this session. Until then machine 4's run carries a message posted whole, which it
    // passes, and Carol's deposited note stays unspent.
    let carol_note = shielded::Note {
        owner: shielded::address(&CAROL),
        value: 100,
        rho: shielded::deposit_rho(&domains[4], &coins::hash(&[0; 32], &queues[4][0])),
        rcm: CAROL_RCM,
    };
    assert_eq!(vault.commitments.leaf(0), carol_note.commitment(), "the deposit made Carol's note");
    let passed = Posting::whole(b"a message the shielded machine passes", &[]);
    let fours: Vec<(Shielded, Option<TxProof>)> =
        vec![(Shielded::Whole { first: passed.first.clone(), second: passed.second.clone() }, None)];
    let four_entries: Vec<(Entry, Word)> = vec![(Entry::whole(&passed.first, &passed.second), passed.commitment())];
    let entries_of = |postings: &[Posting]| -> Vec<(Entry, Word)> {
        postings
            .iter()
            .map(|p| {
                let entry = if p.is_witnessed() { Entry::witnessed(&p.first) } else { Entry::whole(&p.first, &p.second) };
                (entry, p.commitment())
            })
            .collect()
    };
    let mut three_alone = ledgers[1].clone();
    let mut report = Report::default();
    // Machine 2's private message, run in segments by its poster, who proves each segment's claim in zero
    // knowledge: the chain sees its residue alone, the tape it leaves.
    let seed: Word = rand::random();
    let tape_before = brainfuck_machines[1].cells[..3].to_vec();
    let private = brainfuck_machines[1]
        .run_private(SECRET, SECRET_INPUT, SEGMENT, &domains[2], &seed, None)
        .expect("the private message runs");
    assert!(private.segments.len() > 1, "the private message spans segments");
    let segments: Vec<NodeProof> = private
        .segments
        .iter()
        .map(|segment| brainfuck_segment(&domains[2], segment, &plan, &mut report).expect("a segment proves"))
        .collect();
    let first_segment = segments[0].clone();
    let before_private = starts[2];
    let private_entries = [(
        Entry::witnessed(&private.residue),
        aseity::Entry::Witnessed.commitment(&machine::flat(&private.residue), &[0; 32]),
    )];
    let nodes = [
        coins_span_of(&mut ledgers[0], &domains[1], &ones, &plan, &mut report),
        coins_span_of(&mut ledgers[1], &domains[3], &threes, &plan, &mut report),
        shielded_span(&mut vault, &domains[4], &fours, &plan, &mut report),
        chain_down(segments, &plan, &mut report, &mut |_| ()),
    ];
    let fourth_steps = [
        step(1, &nodes[0], starts[1], &entries_of(&one_postings)),
        step(3, &nodes[1], starts[3], &entries_of(&three_postings)),
        step(4, &nodes[2], starts[4], &four_entries),
        step(2, &nodes[3], starts[2], &private_entries),
    ];
    let fourth = root(&nodes, &plan, &mut report);
    write(out, "fourth", &fourth, &fourth_steps, &report);
    assert!(fourth_steps.iter().all(|s| s.reached.batched));
    assert_eq!(fourth_steps[0].ends.before, second_steps[1].ends.after);
    assert_eq!(ledgers[0].owned(&alice).len(), 2, "the two deposits, unmoved");
    assert!(ledgers[0].standard.outbox.leaves.is_empty());
    assert_eq!(ledgers[0].standard.held, number(200), "200 deposited");
    assert_eq!(ledgers[1].owned(&bob3), vec![(bob_3, number(100))]);
    assert_eq!((vault.count, vault.held()), (2, number(100)));
    assert!(vault.standard.outbox.leaves.is_empty());
    assert_eq!(fourth_steps[3].ends.before, third_of_two);
    // It reads its input into cell 0, moves it into cell 1 and adds cell 1 twice over to cell 2.
    let doubled = tape_before[2].wrapping_add(tape_before[1].wrapping_add(SECRET_INPUT[0]).wrapping_mul(2));
    assert_eq!(brainfuck_machines[1].cells[..3], [0, 0, doubled], "the private message doubled what it read");
    let mut report = Report::default();
    let node = coins_span_of(&mut three_alone, &domains[3], &threes, &plan, &mut report);
    let alone_steps = [step(3, &node, starts[3], &entries_of(&three_postings))];
    let alone = root(&[node], &plan, &mut report);
    write(out, "fourth3", &alone, &alone_steps, &report);
    assert_eq!(alone_steps[0].ends, fourth_steps[1].ends);
    (starts[1], starts[3], starts[4], starts[2]) =
        (fourth_steps[0].reached, fourth_steps[1].reached, fourth_steps[2].reached, fourth_steps[3].reached);

    // A root that leaves machine 2 partway through its private message: the first segment alone, over the run that
    // stages the message. Its span states an inbox no run consumes, so the contract skips it, staged or not.
    let mut report = Report::default();
    let Claim::One { ends: midway, .. } = first_segment.claim else { unreachable!() };
    let (stages, reached) = replica::run::stages(2, before_private, &private_entries, STAGE_BYTES);
    assert_eq!(midway.inbox, aseity::unsettled(&reached.accumulator));
    let midrun_steps = [Step { machine: 2, ends: midway, reached, stages }];
    let midrun = root(&[first_segment], &plan, &mut report);
    write(out, "midrun", &midrun, &midrun_steps, &report);

    // A root over a message nobody posted to machine 1: it proves, and its accumulator is none of that inbox's. The
    // message is a deposit of the bytes machine 3 was sent first, staged whole: it sends no wei, and does nothing.
    let mut report = Report::default();
    let mut liar = Ledger::default();
    let node = coins_span(&mut liar, &domains[1], &[(coins::mint(&bob, &salts[2]), vec![])], &plan, &mut report);
    let forged_mint = coins::mint(&bob, &salts[2]);
    let forged_steps =
        [step(1, &node, Point::start([0; 32], 0), &[(Entry::whole(&forged_mint, &[]), coins::commitment(&forged_mint, &[]))])];
    let forged = root(&[node], &plan, &mut report);
    write(out, "forged", &forged, &forged_steps, &report);
    let held = |index: usize| -> Vec<Word> {
        posts.iter().zip(&accumulators).filter(|(post, _)| post.0 == index).map(|(_, word)| *word).collect()
    };
    assert!(!held(1).contains(&forged_steps[0].ends.inbox));
    assert!(!held(3).contains(&forged_steps[0].ends.inbox));
    assert_eq!(forged_steps[0].ends.before, geneses[1]);

    // Machine 0's first step again, made for another hub.
    let mut other = contract;
    other[19] ^= 1;
    let mut report = Report::default();
    let mut again = Machine::on_standard();
    again.post(program(&posts[0].1));
    let node = brainfuck_span(&mut again, FIRST, &domain(chain_id, &other, 0), &plan, &mut report);
    let elsewhere_steps = [step(0, &node, Point::start([0; 32], 0), &[(Entry::queued(), queues[0][0])])];
    let elsewhere = root(&[node], &plan, &mut report);
    write(out, "otherhub", &elsewhere, &elsewhere_steps, &report);
    assert_eq!(elsewhere_steps[0].ends, first_steps[0].ends, "the same span, stated elsewhere");

    let list = |words: &[[u8; 32]]| format!("[{}]", words.iter().map(|w| hex(w)).collect::<Vec<_>>().join(", "));
    let apps = [brainfuck().id(), coinsapp::app().id(), brainfuck().id(), coinsapp::app().id(), shieldedapp::app().id()];
    // Where the third settlement leaves the machines; the fourth moves all but machine 0 on.
    let configurations = [
        brainfuck_machines[0].configuration(),
        second_steps[1].ends.after,
        third_of_two,
        second_steps[0].ends.after,
        second_steps[4].ends.after,
    ];
    let fourth_configurations = fourth_steps.each_ref().map(|step| step.ends.after);
    let final_configurations = [
        configurations[0],
        fourth_configurations[0],
        fourth_configurations[3],
        fourth_configurations[1],
        fourth_configurations[2],
    ];
    assert_eq!(final_configurations[4], vault.config());
    // Each machine as the last settlement leaves it, opened: its app word and its standard ledger, which a vault
    // reads its exits under. And the app word each starts from, which a vault creates its machine with.
    let standard = |machine: &Machine| machine.standard.clone().expect("on the standard");
    let opened: [(Word, aseity::Ledger); 5] = [
        (brainfuck_machines[0].config.hash(), standard(&brainfuck_machines[0])),
        (ledgers[0].tree.root(), ledgers[0].standard.clone()),
        (brainfuck_machines[1].config.hash(), standard(&brainfuck_machines[1])),
        (ledgers[1].tree.root(), ledgers[1].standard.clone()),
        (vault.app(), vault.standard.clone()),
    ];
    for (k, (app, ledger)) in opened.iter().enumerate() {
        assert_eq!(ledger.configuration(app), final_configurations[k], "machine {k} opens to where it settled");
    }
    let starts_from = [
        Machine::default().config.hash(),
        Ledger::default().tree.root(),
        Machine::default().config.hash(),
        Ledger::default().tree.root(),
        shielded::Ledger::default().app(),
    ];
    // Every exit the machines owe: Brainfuck's refund of the tip. Alice's withdrawal is a posted entry since step 6c,
    // and this session posts no batch: through the vault its payload is a message of no kind, and pays nothing.
    let exits: [(usize, Word, Word); 1] = [(0, from_alice, number(TIP))];
    for (k, (_, ledger)) in opened.iter().enumerate() {
        let owed: Vec<Word> =
            exits.iter().filter(|(machine, ..)| *machine == k).map(|(_, to, value)| aseity::exit_leaf(to, value)).collect();
        assert_eq!(ledger.outbox.leaves, owed, "machine {k} owes the exits listed");
    }
    let json = format!(
        "{{\n\"chain_id\": {chain_id},\n\"contract\": {},\n\"domains\": {},\n\"apps\": {},\n\"geneses\": {},\n\
         \"post_machine\": [{}],\n\"post_first\": [{}],\n\"post_second\": [{}],\n\"post_origin\": [{}],\n\"post_value\": {},\n\"commitments\": {},\n\
         \"configurations\": {},\n\"fourth_configurations\": {},\n\"final_configurations\": {},\n\"queues\": [{}],\n\"inboxes\": {},\n\"outputs\": [{}],\n\"keys\": {},\n\
         \"app_words\": {},\n\"final_apps\": {},\n\"final_inboxes\": {},\n\"final_held\": {},\n\"final_outboxes\": {},\n\
         \"final_exits\": [{}],\n\"final_escrows\": {},\n\"final_posted\": {},\n\"exit_machine\": [{}],\n\"exit_to\": {},\n\"exit_value\": {},\n\
         \"holding_program\": {},\n\"holding_configuration\": {},\n\"holding_statement\": {},\n\"holding_fact\": {}\n}}\n",
        hex(&contract),
        list(&domains),
        list(&apps),
        list(&geneses),
        posts.iter().map(|post| post.0.to_string()).collect::<Vec<_>>().join(", "),
        posts.iter().map(|post| hex(&post.1.first)).collect::<Vec<_>>().join(", "),
        posts.iter().map(|post| hex(&post.1.second)).collect::<Vec<_>>().join(", "),
        posts.iter().map(|post| hex(&origin_of(&post.1)[12..])).collect::<Vec<_>>().join(", "),
        list(&posts.iter().map(|post| value_of(&post.1)).collect::<Vec<_>>()),
        list(&posts.iter().map(|post| post.1.commitment()).collect::<Vec<_>>()),
        list(&configurations),
        list(&fourth_configurations),
        list(&final_configurations),
        starts.iter().map(|s| s.queue.to_string()).collect::<Vec<_>>().join(", "),
        list(&starts.map(|s| s.accumulator)),
        brainfuck_machines.iter().map(|machine| hex(&machine.output)).collect::<Vec<_>>().join(", "),
        list(&[alice, bob]),
        list(&starts_from),
        list(&opened.each_ref().map(|(app, _)| *app)),
        list(&opened.each_ref().map(|(_, ledger)| ledger.inbox_word())),
        list(&opened.each_ref().map(|(_, ledger)| ledger.held)),
        list(&opened.each_ref().map(|(_, ledger)| ledger.outbox.root())),
        opened.iter().map(|(_, ledger)| ledger.outbox.exits().to_string()).collect::<Vec<_>>().join(", "),
        list(&opened.each_ref().map(|(_, ledger)| ledger.escrow_word())),
        list(&opened.each_ref().map(|(_, ledger)| ledger.posted_word())),
        exits.iter().map(|(machine, ..)| machine.to_string()).collect::<Vec<_>>().join(", "),
        list(&exits.map(|(_, to, _)| to)),
        list(&exits.map(|(.., value)| value)),
        hex(&coinsapp::holding().id()),
        hex(&holding_configuration),
        hex(&holding_statement),
        hex(&holding_fact),
    );
    std::fs::write(out.join("session.json"), json).unwrap();
    println!("session -> {}", out.join("session.json").display());
}
