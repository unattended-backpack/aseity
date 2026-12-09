//! Phase 2's test vectors: the reference machine run on a handful of sessions, with every root and hash a guest or
//! a contract must reproduce.
//!
//! `cargo run --release -p machine -- [out_dir]` (default `artifacts/phase2`).

use machine::*;
use std::fmt::Write as _;
use std::path::PathBuf;

const HELLO: &[u8] =
    b"++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.";

fn hex(bytes: &[u8]) -> String {
    let mut out = String::from("\"0x");
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out.push('"');
    out
}

fn words(words: &[Word]) -> String {
    format!("[{}]", words.iter().map(|word| hex(word)).collect::<Vec<_>>().join(", "))
}

fn numbers(numbers: impl IntoIterator<Item = u64>) -> String {
    format!("[{}]", numbers.into_iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", "))
}

/// A session: messages posted to a fresh machine, which runs until it has nothing to do.
fn session(name: &str, messages: &[(&[u8], &[u8])], domain: &Word) -> String {
    let mut machine = Machine::default();
    let mut inbox = Inbox::default();
    let mut posted = Vec::new();
    for (program, input) in messages {
        let message = Message::new(program, input).expect("the message is no longer than the trees");
        inbox.post(&message);
        posted.push(format!(
            "{{\"program\": {}, \"input\": {}, \"program_digest\": {}, \"input_digest\": {}, \"program_root\": {}, \
             \"input_root\": {}, \"commitment\": {}, \"inbox\": {}",
            hex(program),
            hex(input),
            hex(&flat(program)),
            hex(&flat(input)),
            hex(&message.program_root()),
            hex(&message.input_root()),
            hex(&message.commitment()),
            hex(inbox.accumulators.last().unwrap()),
        ));
        machine.post(message);
    }

    // Every configuration the session passes through, to cut it anywhere.
    let mut configs = vec![machine.config.clone()];
    let mut interesting = vec![0u64, 1];
    let (mut seen_forward, mut seen_backward) = (false, false);
    let (mut index, mut start, mut out_start) = (0, 0u64, 0);
    while let Some(step) = machine.step() {
        configs.push(machine.config.clone());
        let at = configs.len() as u64 - 1;
        if machine.config.mode == Mode::Forward && !seen_forward {
            seen_forward = true;
            interesting.push(at);
        }
        if machine.config.mode == Mode::Backward && !seen_backward {
            seen_backward = true;
            interesting.push(at);
        }
        if let Some(end) = step.end {
            write!(
                posted[index],
                ", \"steps\": {}, \"end\": \"{end:?}\", \"output\": {}}}",
                at - start,
                hex(&machine.output[out_start..]),
            )
            .unwrap();
            (index, start, out_start) = (index + 1, at, machine.output.len());
            interesting.push(at);
        }
    }
    assert_eq!(index, messages.len(), "every message ended");
    let last = configs.len() as u64 - 1;
    let stride = (last / 6).max(1);
    interesting.extend((0..=last).step_by(stride as usize));
    interesting.push(last);
    interesting.sort_unstable();
    interesting.dedup();

    let cut = |at: u64| &configs[at as usize];
    let statements: Vec<Word> =
        interesting.windows(2).map(|pair| statement(domain, &cut(pair[0]).hash(), cut(pair[1]))).collect();
    let cells: Vec<(u64, u64)> = machine
        .cells
        .iter()
        .enumerate()
        .filter(|(_, cell)| **cell != 0)
        .map(|(index, cell)| (index as u64, *cell as u64))
        .collect();
    println!(
        "session `{name}`: {} messages, {last} micro-steps, {} bytes output, {} cuts",
        messages.len(),
        machine.output.len(),
        interesting.len()
    );
    format!(
        "{{\"name\": \"{name}\", \"message_count\": {}, \"messages\": [{}], \"steps\": {last}, \"output\": {}, \"config_words\": {}, \
         \"config\": {}, \"cell_index\": {}, \"cell_value\": {}, \"cut_step\": {}, \"cut_config\": {}, \
         \"cut_inbox\": {}, \"cut_mode\": {}, \"cut_dp\": {}, \"cut_ip\": {}, \"cut_depth\": {}, \"cut_cursor\": {}, \
         \"cut_steps\": {}, \"cut_words\": {}, \"statement\": {}}}",
        messages.len(),
        posted.join(", "),
        hex(&machine.output),
        words(&machine.config.words()),
        hex(&machine.config.hash()),
        numbers(cells.iter().map(|cell| cell.0)),
        numbers(cells.iter().map(|cell| cell.1)),
        numbers(interesting.iter().copied()),
        words(&interesting.iter().map(|&at| cut(at).hash()).collect::<Vec<_>>()),
        words(&interesting.iter().map(|&at| cut(at).inbox).collect::<Vec<_>>()),
        numbers(interesting.iter().map(|&at| cut(at).mode as u64)),
        numbers(interesting.iter().map(|&at| cut(at).dp)),
        numbers(interesting.iter().map(|&at| cut(at).ip)),
        numbers(interesting.iter().map(|&at| cut(at).depth)),
        numbers(interesting.iter().map(|&at| cut(at).cursor)),
        numbers(interesting.iter().map(|&at| cut(at).steps)),
        // Every cut's eight words, one cut after another.
        words(&interesting.iter().flat_map(|&at| cut(at).words()).collect::<Vec<_>>()),
        words(&statements),
    )
}

fn main() {
    let out = std::env::args().nth(1).map_or_else(|| PathBuf::from("artifacts/phase2"), PathBuf::from);
    std::fs::create_dir_all(&out).unwrap();

    let chain_id = 1337;
    let contract = [0x5a; 20];
    let domain = domain(chain_id, &contract);
    let genesis = Config::genesis();

    let mut longest = vec![b'+'; MAX_BYTES];
    *longest.last_mut().unwrap() = b'.';
    let sessions = [
        session("hello", &[(HELLO, b"")], &domain),
        session("echo", &[(b",[.,]", b"lean")], &domain),
        session(
            "edges",
            &[
                (b">>+++", b""),
                (b">>.,.", b"x"),
                (b"+[]", b""),
                (b">>.", b""),
                // A `]` with no partner, then one at the program's first byte: the cell is not zero.
                (b"+]", b""),
                (b"]+.", b""),
                // On a cell that is zero: a `[` with no partner, one skipped to its partner, a `]` passed over.
                (b">>>>[++", b""),
                (b">>>>[+++[-]]+.", b""),
                (b">>>>>]+. a comment", b""),
                (b"", b""),
                (b"<-", b""),
                (b",,,+.", b"\x00"),
                // The budget spent while walking back to a bracket.
                (b"+[          ]", b""),
            ],
            &domain,
        ),
        session("longest", &[(&longest, &vec![7; MAX_BYTES])], &domain),
    ];

    let json = format!(
        "{{\n\"depth\": {DEPTH},\n\"budget\": {BUDGET},\n\"powers\": {},\n\"opcodes\": {},\n\"tape_uniform\": {},\n\
         \"program_uniform\": {},\n\"input_uniform\": {},\n\"genesis_words\": {},\n\"genesis\": {},\n\
         \"domain_chain_id\": {chain_id},\n\"domain_contract\": {},\n\"domain\": {},\n\"sessions\": [\n{}\n]\n}}\n",
        words(&(0..256).map(power).collect::<Vec<_>>()),
        numbers((0..=255u8).map(|byte| opcode(byte) as u64)),
        words(&uniform(power(0))),
        words(&uniform(power(op::END as u64))),
        words(&uniform(ZERO)),
        words(&genesis.words()),
        hex(&genesis.hash()),
        hex(&contract),
        hex(&domain),
        sessions.join(",\n"),
    );
    let path = out.join("vectors.json");
    std::fs::write(&path, json).unwrap();
    println!("genesis {}", hex(&genesis.hash()));
    println!("vectors -> {}", path.display());
}
