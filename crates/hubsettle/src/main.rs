//! The hub's roots, for the Solidity tests and the run on a chain.
//!
//! `cargo run --release -p hubsettle -- <out_dir> <chain_id> <hub> [leaf_steps]`
//!
//! Five machines of three apps on one hub, each with its own inbox, state and domain: machines 0 and 2 run
//! Brainfuck, machines 1 and 3 hold coins, machine 4 holds shielded coins. Fourteen messages are posted, the
//! machines' interleaved. Three settlements, each one root: the first over machines 0, 1 and 4 (machine 0 stopped
//! inside Hello World, machine 1 through its two mints, machine 4 through a shielded mint); the second over all five
//! (machine 2 through its first message only, machine 4 past a message it skips and through a shielded transfer);
//! the third over machine 2 alone. Beside them, roots that prove and that the contract must refuse: one over a
//! message nobody posted, a shielded transaction nobody posted, and the first step of machine 0 made for another
//! hub.
//! Each root is written as `<name>.proof`, `<name>.settle` (`portgen committed` turns the pair into the fixture
//! the tests read) and `<name>.land.json`; `session.json` holds what was posted and what each settlement must
//! leave on chain.
//!
//! `hubsettle program` prints the hub guest's commitment, which a contract is deployed with, and the apps' ids.

use coins::{Ledger, Outcome, Transfer, Why};
use hubsettle::*;
use machine::{Inbox, Machine, Message};
use shielded::{Consumed, MINT, Spend, Transaction};
use shieldedapp::note_for;
use std::fmt::Write as _;
use std::path::Path;

const HELLO: &[u8] =
    b"++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.";
const ECHO: &[u8] = b",[.,]";
/// The secrets of the session's two keys.
const ALICE: [u8; 32] = [0xa1; 32];
const BOB: [u8; 32] = [0xb0; 32];
/// The spending keys of the session's two shielded wallets.
const CAROL: [u8; 32] = [0xc0; 32];
const DAVE: [u8; 32] = [0xd0; 32];
/// The micro-steps machine 0 takes in the first settlement: the message consumed, then part of Hello World.
const FIRST: u64 = 1000;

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
        let kb = status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:")?.trim().strip_suffix("kB")?.trim().parse::<f64>().ok());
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
    let alice = coins::public_key(&ALICE);
    let mut ledger = Ledger::with(&[(0, coins::Coin { owner: alice, value: 100 })], 1);
    let pay = Transfer { slots: [0, 0], owner: alice, to: coins::public_key(&BOB), amount: 30 };
    let at = std::time::Instant::now();
    let message = (pay.body().to_vec(), pay.sign(&domain, &ALICE));
    println!("signature: {:.3} s", at.elapsed().as_secs_f64());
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

fn word(bytes: &[u8]) -> String {
    format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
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
            bare(&Machine::default().config.hash()),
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
    // `hubsettle kind coins`: a kind of machine (the id of the program it runs) and the configuration a machine of
    // it starts from, on one line: what `Hub.create` is given.
    if args.get(1).map(String::as_str) == Some("kind") {
        let (kind, genesis) = match args.get(2).map(String::as_str) {
            Some("brainfuck") => (brainfuck().id(), Machine::default().config.hash()),
            Some("coins") => (coinsapp::app().id(), Ledger::default().configuration()),
            Some("shielded") => (shieldedapp::app().id(), shielded::Ledger::default().config()),
            _ => {
                eprintln!("hubsettle: the kinds are brainfuck, coins and shielded");
                std::process::exit(1);
            }
        };
        println!("{} {}", word(&kind), word(&genesis));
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
    let (alice, bob) = (coins::public_key(&ALICE), coins::public_key(&BOB));

    // The shielded machine's messages, as their makers hold them: Carol mints, a message no transaction stands
    // behind, Carol sends Dave 40 of her 100.
    let rho = |n: u8| -> Word { [n; 32] };
    let minted = note_for(&CAROL, MINT, rho(1));
    let carol_mints = Transaction {
        spends: [Spend::dummy(CAROL, rho(2)), Spend::dummy(CAROL, rho(3))],
        outputs: [minted, note_for(&CAROL, 0, rho(4))],
        mint: true,
    };
    let to_dave = Transaction {
        spends: [Spend { note: minted, key: CAROL, slot: 0 }, Spend::dummy(CAROL, rho(5))],
        outputs: [note_for(&DAVE, 40, rho(6)), note_for(&CAROL, 60, rho(7))],
        mint: false,
    };
    let junk = Shielded::Skip(b"no transaction stands behind this".to_vec(), b"posted by anyone".to_vec());
    let shielded_messages = [Shielded::Transaction(carol_mints), junk, Shielded::Transaction(to_dave)];

    // What is posted, in the chain's order: the machine, and its two streams.
    let pay = Transfer { slots: [0, 1], owner: alice, to: bob, amount: 130 };
    let back = Transfer { slots: [0, 0], owner: bob, to: alice, amount: 100 };
    let posts: Vec<(usize, Vec<u8>, Vec<u8>)> = vec![
        (0, HELLO.to_vec(), vec![]),
        (1, coins::mint(&alice), vec![]),
        (2, ECHO.to_vec(), b"lean".to_vec()),
        // A mint's second stream is ignored.
        (1, coins::mint(&alice), b"a note".to_vec()),
        (3, coins::mint(&bob), vec![]),
        (0, ECHO.to_vec(), b"hub".to_vec()),
        // Alice's two coins, 130 of their 200 to Bob.
        (1, pay.body().to_vec(), pay.sign(&domains[1], &ALICE)),
        // Bob's coin on machine 3, signed for machine 1: it does nothing there. Then signed for machine 3.
        (3, back.body().to_vec(), back.sign(&domains[1], &BOB)),
        (3, back.body().to_vec(), back.sign(&domains[3], &BOB)),
        (2, HELLO.to_vec(), vec![]),
        (2, b"+.".to_vec(), vec![]),
    ];
    // The shielded machine's three, among the others'.
    let mut posts = posts;
    for (at, message) in [(2, &shielded_messages[0]), (8, &shielded_messages[1]), (11, &shielded_messages[2])] {
        let (first, second) = message.message();
        posts.insert(at, (4, first, second));
    }
    let of = |index: usize| -> Vec<(Vec<u8>, Vec<u8>)> {
        posts.iter().filter(|post| post.0 == index).map(|post| (post.1.clone(), post.2.clone())).collect()
    };

    // The reference machines, and each machine's accumulator after each of its messages.
    let mut brainfuck_machines = [Machine::default(), Machine::default()];
    let mut ledgers = [Ledger::default(), Ledger::default()];
    let mut shielded_ledger = shielded::Ledger::default();
    let geneses: [Word; 5] = [
        brainfuck_machines[0].config.hash(),
        ledgers[0].configuration(),
        brainfuck_machines[1].config.hash(),
        ledgers[1].configuration(),
        shielded_ledger.config(),
    ];
    let mut inboxes = [Inbox::default(), Inbox::default()];
    let mut heads = [[0u8; 32]; 5];
    let mut accumulators = Vec::new();
    for (index, first, second) in &posts {
        heads[*index] = if *index == 0 || *index == 2 {
            let message = Message::new(first, second).unwrap();
            let next = inboxes[index / 2].post(&message);
            brainfuck_machines[index / 2].post(message);
            next
        } else {
            coins::accumulate(&heads[*index], first, second)
        };
        accumulators.push(heads[*index]);
    }
    // What the coins' messages do, by the reference.
    let mut reference = [Ledger::default(), Ledger::default()];
    let outcomes: Vec<Outcome> = posts
        .iter()
        .filter(|post| post.0 == 1 || post.0 == 3)
        .map(|(index, first, second)| reference[index / 2].consume(&domains[*index], first, second))
        .collect();
    assert_eq!(outcomes[2], Outcome::Minted { slot: 0 });
    assert_eq!(outcomes[3], Outcome::Sent { spent: vec![0, 1], paid: Some(2), change: Some(3) });
    assert_eq!(outcomes[4], Outcome::Nothing(Why::Signature));
    assert_eq!(outcomes[5], Outcome::Sent { spent: vec![0], paid: Some(1), change: None });
    // What the shielded machine's do, by an observer's replay: applied, skipped, applied.
    let mut shielded_reference = shielded::Ledger::default();
    let consumed: Vec<Consumed> =
        of(4).iter().map(|(first, second)| shielded_reference.consume(first, second)).collect();
    assert!(matches!(consumed[..], [Consumed::Applied(_), Consumed::Skipped, Consumed::Applied(_)]));

    // Each machine's accumulators, in its order.
    let held = |index: usize| -> Vec<Word> {
        posts.iter().zip(&accumulators).filter(|(post, _)| post.0 == index).map(|(_, word)| *word).collect()
    };

    // The first settlement: machine 0 part of the way into Hello World, machine 1 through its two mints, machine 4
    // through Carol's mint.
    let mut report = Report::default();
    let nodes = [
        brainfuck_span(&mut brainfuck_machines[0], FIRST, &domains[0], &plan, &mut report),
        coins_span(&mut ledgers[0], &domains[1], &of(1)[..2], &plan, &mut report),
        shielded_span(&mut shielded_ledger, &domains[4], &shielded_messages[..1], &plan, &mut report),
    ];
    let first_steps = [step(0, &nodes[0]), step(1, &nodes[1]), step(4, &nodes[2])];
    let first = root(&nodes, &plan, &mut report);
    write(out, "first", &first, &first_steps, &report);
    assert_eq!(first_steps[1].ends.inbox, held(1)[1]);
    assert_eq!(first_steps[2].ends.inbox, held(4)[0]);
    assert_eq!(ledgers[0].owned(&alice), vec![(0, 100), (1, 100)]);

    // The second: all five machines, machine 2 through its first message only, machine 4 past the message it skips
    // and through Carol's transfer, the machines listed out of order.
    let mut echo = Machine::default();
    echo.post(Message::new(ECHO, b"lean").unwrap());
    let through = echo.run(u64::MAX);
    let mut report = Report::default();
    let nodes = [
        coins_span(&mut ledgers[1], &domains[3], &of(3), &plan, &mut report),
        coins_span(&mut ledgers[0], &domains[1], &of(1)[2..], &plan, &mut report),
        brainfuck_span(&mut brainfuck_machines[1], through, &domains[2], &plan, &mut report),
        brainfuck_span(&mut brainfuck_machines[0], u64::MAX, &domains[0], &plan, &mut report),
        shielded_span(&mut shielded_ledger, &domains[4], &shielded_messages[1..], &plan, &mut report),
    ];
    let second_steps =
        [step(3, &nodes[0]), step(1, &nodes[1]), step(2, &nodes[2]), step(0, &nodes[3]), step(4, &nodes[4])];
    let second = root(&nodes, &plan, &mut report);
    write(out, "second", &second, &second_steps, &report);
    assert_eq!(second_steps[1].ends.before, first_steps[1].ends.after);
    assert_eq!(second_steps[3].ends.before, first_steps[0].ends.after);
    assert_eq!(brainfuck_machines[0].output, b"Hello World!\nhub");
    assert_eq!(brainfuck_machines[1].output, b"lean");
    assert_eq!(ledgers[0].owned(&bob), vec![(2, 130)]);
    assert_eq!(ledgers[0].owned(&alice), vec![(3, 70)]);
    assert_eq!(ledgers[1].owned(&alice), vec![(1, 100)]);
    assert!(ledgers[1].owned(&bob).is_empty());
    assert_eq!(ledgers[0].configuration(), reference[0].configuration());
    assert_eq!(ledgers[1].configuration(), reference[1].configuration());
    assert_eq!(second_steps[4].ends.before, first_steps[2].ends.after);
    assert_eq!(shielded_ledger.config(), shielded_reference.config());
    assert_eq!((shielded_ledger.count, shielded_ledger.supply), (4, 100));

    // The third: machine 2 alone, to the end.
    let mut report = Report::default();
    let node = brainfuck_span(&mut brainfuck_machines[1], u64::MAX, &domains[2], &plan, &mut report);
    let third_steps = [step(2, &node)];
    let third = root(&[node], &plan, &mut report);
    write(out, "third", &third, &third_steps, &report);
    assert_eq!(third_steps[0].ends.before, second_steps[2].ends.after);
    assert_eq!(brainfuck_machines[1].output, b"leanHello World!\n\x01");

    // A root over a message nobody posted to machine 1: it proves, and its accumulator is none of that inbox's.
    // The message is the one machine 3 was sent first, so the accumulator is one another machine's inbox held.
    let mut report = Report::default();
    let mut liar = Ledger::default();
    let node = coins_span(&mut liar, &domains[1], &[(coins::mint(&bob), vec![])], &plan, &mut report);
    let forged_steps = [step(1, &node)];
    let forged = root(&[node], &plan, &mut report);
    write(out, "forged", &forged, &forged_steps, &report);
    assert!(!held(1).contains(&forged_steps[0].ends.inbox));
    assert!(held(3).contains(&forged_steps[0].ends.inbox));
    assert_eq!(forged_steps[0].ends.before, geneses[1]);

    // A shielded transaction nobody posted, from machine 4's genesis: Dave mints. It proves, and its accumulator is
    // none machine 4's inbox held.
    let mut report = Report::default();
    let dave_mints = Transaction {
        spends: [Spend::dummy(DAVE, rho(8)), Spend::dummy(DAVE, rho(9))],
        outputs: [note_for(&DAVE, MINT, rho(10)), note_for(&DAVE, 0, rho(11))],
        mint: true,
    };
    let mut unposted_ledger = shielded::Ledger::default();
    let node =
        shielded_span(&mut unposted_ledger, &domains[4], &[Shielded::Transaction(dave_mints)], &plan, &mut report);
    let unposted_steps = [step(4, &node)];
    let unposted = root(&[node], &plan, &mut report);
    write(out, "unposted", &unposted, &unposted_steps, &report);
    assert_eq!(unposted_steps[0].ends.before, geneses[4]);
    assert!(!held(4).contains(&unposted_steps[0].ends.inbox));

    // Machine 0's first step again, made for another hub.
    let mut other = contract;
    other[19] ^= 1;
    let mut report = Report::default();
    let mut again = Machine::default();
    again.post(Message::new(HELLO, b"").unwrap());
    let node = brainfuck_span(&mut again, FIRST, &domain(chain_id, &other, 0), &plan, &mut report);
    let elsewhere_steps = [step(0, &node)];
    let elsewhere = root(&[node], &plan, &mut report);
    write(out, "otherhub", &elsewhere, &elsewhere_steps, &report);
    assert_eq!(elsewhere_steps[0].ends, first_steps[0].ends, "the same span, stated elsewhere");

    let list = |words: &[[u8; 32]]| format!("[{}]", words.iter().map(|w| hex(w)).collect::<Vec<_>>().join(", "));
    let apps =
        [brainfuck().id(), coinsapp::app().id(), brainfuck().id(), coinsapp::app().id(), shieldedapp::app().id()];
    let configurations = [
        brainfuck_machines[0].config.hash(),
        ledgers[0].configuration(),
        brainfuck_machines[1].config.hash(),
        ledgers[1].configuration(),
        shielded_ledger.config(),
    ];
    let json = format!(
        "{{\n\"chain_id\": {chain_id},\n\"contract\": {},\n\"domains\": {},\n\"apps\": {},\n\"geneses\": {},\n\
         \"post_machine\": [{}],\n\"post_first\": [{}],\n\"post_second\": [{}],\n\"accumulators\": {},\n\
         \"configurations\": {},\n\"inboxes\": {},\n\"outputs\": [{}],\n\"keys\": {}\n}}\n",
        hex(&contract),
        list(&domains),
        list(&apps),
        list(&geneses),
        posts.iter().map(|post| post.0.to_string()).collect::<Vec<_>>().join(", "),
        posts.iter().map(|post| hex(&post.1)).collect::<Vec<_>>().join(", "),
        posts.iter().map(|post| hex(&post.2)).collect::<Vec<_>>().join(", "),
        list(&accumulators),
        list(&configurations),
        list(&heads),
        brainfuck_machines.iter().map(|machine| hex(&machine.output)).collect::<Vec<_>>().join(", "),
        list(&[alice, bob]),
    );
    std::fs::write(out.join("session.json"), json).unwrap();
    println!("session -> {}", out.join("session.json").display());
}
