//! The step guest (`guests/machine.py`) against the reference machine: `bf_leaf` must prove the reference's
//! statement for any run of micro-steps, and no other.
//!
//! Run with `--test-threads=1`: the larger proofs take tens of GiB each. The tests named `measure_*` are ignored
//! by default; each prints figures, and wants a process of its own for its peak memory to mean anything.

use isa::{Program, Prover};
use machine::witness::{Leaf, Streams, cells, leaf};
use machine::*;
use stable_lean_vm_core::{StableProver, cpu};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use std::time::Instant;
use verifier::{Digest, E};
use zkdsl_compiler::{compile, parse};

/// What a test adds to the guest: the statement of `lib.rs`, published.
const MAIN: &str = r#"

def main():
    domain = StackBuf(2)
    hint_witness(domain, "domain")
    out = HeapBuf(6)
    bf_leaf(out)
    ends = StackBuf(2)
    keccak(domain, out[0:2], ends)
    after = StackBuf(2)
    keccak(out[2:4], out[4:6], after)
    statement = StackBuf(2)
    keccak(ends, after, statement)
    p = GEN ** 0
    p[1] = statement[0]
    p[GEN] = statement[1]
    return
"#;

const HELLO: &[u8] =
    b"++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.";

struct Guest {
    program: Program,
    prepared: verifier::Bytecode,
}

/// The guest's text. `BF_GUEST` names another file to test in its place.
fn leaf_source() -> String {
    match std::env::var("BF_GUEST") {
        Ok(path) => std::fs::read_to_string(path).expect("BF_GUEST names a file"),
        Err(_) => include_str!("../guests/machine.py").to_string(),
    }
}

fn guest(leaf: &str) -> Guest {
    let source = format!("{leaf}{MAIN}");
    let program = Program::from(compile(&parse(&source).expect("the guest parses")));
    let prepared = verifier::Bytecode::new(program.stacked_bytecode()).expect("the compiler emits a program");
    Guest { program, prepared }
}

static GUEST: LazyLock<Guest> = LazyLock::new(|| guest(&leaf_source()));

/// The guest with one line changed: the bits of a climb's index come from a stream, `bf_bits`, where the guest
/// has the prover's machine compute them. Both are hints, and a prover may give either what it likes; this one a
/// test can lie through.
static GUEST_TOLD_BITS: LazyLock<Guest> = LazyLock::new(|| {
    let (leaf, computed) = (leaf_source(), "hint_decompose_bits_exponent(bits, index, BF_DEPTH)");
    assert_eq!(leaf.matches(computed).count(), 1, "the climb takes its bits in one place");
    guest(&leaf.replace(computed, "hint_witness(bits[0:BF_DEPTH], \"bf_bits\")"))
});

fn public(word: Word) -> [E; 2] {
    <[E; 2]>::from(Digest(word).halves())
}

fn with_domain(streams: &Streams, domain: &Word) -> Streams {
    let mut all = streams.clone();
    all.push(("domain".to_string(), vec![cells(&[*domain])]));
    all
}

/// Run a guest on `streams` with `statement` as its public input, without proving.
fn execute_on(
    guest: &Guest,
    streams: &Streams,
    domain: &Word,
    statement: Word,
) -> Result<cpu::Execution, cpu::ExecError> {
    let witness: Vec<(String, Vec<Vec<_>>)> = with_domain(streams, domain)
        .into_iter()
        .map(|(name, entries)| {
            (name, entries.into_iter().map(|entry| entry.into_iter().map(cpu::from_scalar).collect()).collect())
        })
        .collect();
    cpu::execute(&guest.program, &witness, public(statement).map(cpu::from_scalar))
}

/// Run the guest on `streams` with `statement` as its public input, without proving.
fn execute(streams: &Streams, domain: &Word, statement: Word) -> Result<cpu::Execution, cpu::ExecError> {
    execute_on(&GUEST, streams, domain, statement)
}

/// Prove the guest's run on `streams` with `statement` as its public input, and verify the proof.
fn prove(
    streams: &Streams,
    domain: &Word,
    statement: Word,
    log_inv_rate: usize,
) -> Result<(Vec<u8>, isa::Stats), String> {
    let (proof, stats) =
        StableProver::prove(&GUEST.program, &with_domain(streams, domain), public(statement), log_inv_rate)?;
    verifier::verify_execution(&GUEST.prepared, &statement, &proof).map_err(|error| format!("{error:?}"))?;
    Ok((proof, stats))
}

/// The guest runs on `streams` to `statement`, reading no cell that nothing wrote.
fn runs(streams: &Streams, domain: &Word, statement: Word, what: &str) -> cpu::Execution {
    let run = execute(streams, domain, statement).unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(run.unconstrained_reads.is_empty(), "{what}: the guest read cells nothing wrote");
    run
}

/// The guest does not run on `streams` to `statement`, and so does not prove: it stops in `function`, on a
/// second value for a written cell (a failed equality) unless `fault` names another fault.
fn fails(streams: &Streams, domain: &Word, statement: Word, function: &str, fault: &str, what: &str) {
    let error = match execute(streams, domain, statement) {
        Ok(_) => panic!("{what}: the guest ran"),
        Err(error) => error,
    };
    let seen = format!("{:?}", error.fault);
    assert!(seen.starts_with(fault), "{what}: stopped on {error}, not on {fault}");
    assert!(
        error.site.split(|c: char| !c.is_alphanumeric() && c != '_').any(|word| word == function),
        "{what}: stopped at {error}, not in {function}"
    );
    assert!(
        StableProver::prove(&GUEST.program, &with_domain(streams, domain), public(statement), 1).is_err(),
        "{what}: the guest proved"
    );
}

fn test_domain() -> Word {
    domain(1337, &[0x5a; 20])
}

fn told(leaf: &Leaf, domain: &Word) -> Word {
    statement(domain, &leaf.before.hash(), &leaf.after)
}

/// A stream of a leaf's hints, to change.
fn stream<'a>(streams: &'a mut Streams, name: &str) -> &'a mut Vec<Vec<E>> {
    &mut streams.iter_mut().find(|(stream, _)| stream == name).unwrap_or_else(|| panic!("no stream {name}")).1
}

fn peak_memory_gib() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with("VmHWM:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<f64>().unwrap() / (1024.0 * 1024.0)
}

// ------------------------------------------------------------------------------------------------------------
// The vectors of `artifacts/phase2/vectors.json`, read as the file has them: its statements are what a contract
// will be given, so they are not recomputed here.

#[derive(Debug)]
enum Json {
    Number(u64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn parse(text: &str) -> Json {
        let bytes = text.as_bytes();
        let mut at = 0;
        let value = Self::value(bytes, &mut at);
        assert!(bytes[at..].iter().all(u8::is_ascii_whitespace));
        value
    }

    fn space(bytes: &[u8], at: &mut usize) {
        while bytes[*at].is_ascii_whitespace() {
            *at += 1;
        }
    }

    fn text(bytes: &[u8], at: &mut usize) -> String {
        assert_eq!(bytes[*at], b'"');
        let start = *at + 1;
        let end = start + bytes[start..].iter().position(|&byte| byte == b'"').unwrap();
        assert!(!bytes[start..end].contains(&b'\\'));
        *at = end + 1;
        String::from_utf8(bytes[start..end].to_vec()).unwrap()
    }

    fn value(bytes: &[u8], at: &mut usize) -> Json {
        Self::space(bytes, at);
        match bytes[*at] {
            b'"' => Json::Text(Self::text(bytes, at)),
            b'[' | b'{' => {
                let object = bytes[*at] == b'{';
                *at += 1;
                let (mut list, mut fields) = (Vec::new(), Vec::new());
                loop {
                    Self::space(bytes, at);
                    if bytes[*at] == b']' || bytes[*at] == b'}' {
                        *at += 1;
                        break;
                    }
                    if bytes[*at] == b',' {
                        *at += 1;
                        continue;
                    }
                    if object {
                        let key = Self::text(bytes, at);
                        Self::space(bytes, at);
                        assert_eq!(bytes[*at], b':');
                        *at += 1;
                        fields.push((key, Self::value(bytes, at)));
                    } else {
                        list.push(Self::value(bytes, at));
                    }
                }
                if object { Json::Object(fields) } else { Json::List(list) }
            }
            _ => {
                let start = *at;
                while bytes[*at].is_ascii_digit() {
                    *at += 1;
                }
                Json::Number(std::str::from_utf8(&bytes[start..*at]).unwrap().parse().unwrap())
            }
        }
    }

    fn get(&self, key: &str) -> &Json {
        match self {
            Json::Object(fields) => {
                &fields.iter().find(|(name, _)| name == key).unwrap_or_else(|| panic!("no {key}")).1
            }
            _ => panic!("not an object"),
        }
    }

    fn list(&self) -> &[Json] {
        match self {
            Json::List(list) => list,
            _ => panic!("not a list"),
        }
    }

    fn number(&self) -> u64 {
        match self {
            Json::Number(number) => *number,
            _ => panic!("not a number"),
        }
    }

    fn string(&self) -> &str {
        match self {
            Json::Text(text) => text,
            _ => panic!("not a string"),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let hex = self.string().strip_prefix("0x").unwrap();
        (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    fn word(&self) -> Word {
        self.bytes().try_into().unwrap()
    }
}

static VECTORS: LazyLock<Json> = LazyLock::new(|| {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../artifacts/phase2/vectors.json");
    Json::parse(&std::fs::read_to_string(path).expect("the vectors of phase 2 are in artifacts/phase2"))
});

/// A session of the vectors: its messages posted to a fresh machine, and what the file says of it.
struct Session {
    machine: Machine,
    domain: Word,
    cut_step: Vec<u64>,
    cut_config: Vec<Word>,
    cut_inbox: Vec<Word>,
    statement: Vec<Word>,
}

fn session(name: &str) -> Session {
    let domain = VECTORS.get("domain").word();
    let session = VECTORS.get("sessions").list().iter().find(|session| session.get("name").string() == name).unwrap();
    let mut machine = Machine::default();
    for message in session.get("messages").list() {
        machine.post(Message::new(&message.get("program").bytes(), &message.get("input").bytes()).unwrap());
    }
    let words = |key: &str| session.get(key).list().iter().map(Json::word).collect::<Vec<_>>();
    Session {
        machine,
        domain,
        cut_step: session.get("cut_step").list().iter().map(Json::number).collect(),
        cut_config: words("cut_config"),
        cut_inbox: words("cut_inbox"),
        statement: words("statement"),
    }
}

/// Every cut of a session proves, at rate 1/2, with the statement the file gives for it.
fn cuts_prove(name: &str) {
    let Session { mut machine, domain, cut_step, cut_config, statement, .. } = session(name);
    assert_eq!(statement.len(), cut_step.len() - 1);
    let (mut most, mut total) = (0, 0.0);
    for (cut, statement) in statement.iter().enumerate() {
        let asked = cut_step[cut + 1] - cut_step[cut];
        let Leaf { before, after, steps, streams, .. } = leaf(&mut machine, asked);
        assert_eq!(steps, asked);
        assert_eq!((before.hash(), after.hash()), (cut_config[cut], cut_config[cut + 1]));
        if steps <= 512 {
            runs(&streams, &domain, *statement, name);
        }
        let start = Instant::now();
        let (proof, stats) = prove(&streams, &domain, *statement, 1)
            .unwrap_or_else(|error| panic!("{name}, cut {cut}, {steps} micro-steps: {error}"));
        let seconds = start.elapsed().as_secs_f64();
        total += seconds;
        most = most.max(steps);
        if steps >= 1024 {
            println!(
                "{name} cut {cut}: {steps} micro-steps, {} cycles, {} KECCAK, proof {} bytes, {seconds:.1} s, peak {:.1} GiB",
                stats.cycles,
                stats.table_heights[5],
                proof.len(),
                peak_memory_gib()
            );
        }
    }
    println!("{name}: {} cuts proved in {total:.1} s, the longest of {most} micro-steps", statement.len());
}

#[test]
fn vectors_hello() {
    cuts_prove("hello");
}

#[test]
fn vectors_echo() {
    cuts_prove("echo");
}

#[test]
fn vectors_edges() {
    cuts_prove("edges");
}

#[test]
fn vectors_longest() {
    cuts_prove("longest");
}

/// A whole session in one proof, at rate `2^-log_inv_rate`: from the file's first configuration to its last, with
/// the statement built of the file's words alone.
fn whole(name: &str, log_inv_rate: usize) {
    let Session { mut machine, domain, cut_step, cut_config, cut_inbox, .. } = session(name);
    let last = cut_step.len() - 1;
    let Leaf { steps, streams, .. } = leaf(&mut machine, cut_step[last]);
    assert_eq!(steps, cut_step[last]);
    let statement = hash(&hash(&domain, &cut_config[0]), &hash(&cut_config[last], &cut_inbox[last]));
    let start = Instant::now();
    let (proof, stats) =
        prove(&streams, &domain, statement, log_inv_rate).unwrap_or_else(|error| panic!("{name}: {error}"));
    println!(
        "{name} whole, rate 1/{}: {steps} micro-steps, {} cycles, rows {:?}, {} cells, 2^{:.2} words committed, proof {} bytes, {:.2} s, peak {:.2} GiB",
        1 << log_inv_rate,
        stats.cycles,
        stats.table_heights,
        stats.memory_used,
        (stats.total_committed as f64).log2(),
        proof.len(),
        start.elapsed().as_secs_f64(),
        peak_memory_gib()
    );
}

#[test]
fn whole_sessions() {
    whole("hello", 1);
    whole("echo", 1);
}

// ------------------------------------------------------------------------------------------------------------
// What a micro-step is, for the tests to say which kinds they have run.

const SYMBOLS: [&str; 10] = [">", "<", "+", "-", ".", ",", "[", "]", "nop", "end"];

/// The kind of the micro-step `step`, which took the machine from `before` to `after`: its mode, its opcode, and
/// which way it went where there are several.
fn kind(before: &Config, step: &Step, after: &Config) -> String {
    if step.consumed.is_some() {
        return "consume".to_string();
    }
    let code = (0..10).find(|&code| step.fetch.as_ref().unwrap().leaf == power(code)).unwrap() as usize;
    let symbol = SYMBOLS[code];
    let cell = step.cell.as_ref().map(|cell| (0..256).find(|&value| cell.leaf == power(value)).unwrap());
    let way = match (before.mode, code as u8) {
        (Mode::Run, op::RIGHT) if after.dp == 0 => ":wrap",
        (Mode::Run, op::LEFT) if before.dp == 0 => ":wrap",
        (Mode::Run, op::INC) if cell == Some(255) => ":wrap",
        (Mode::Run, op::DEC) if cell == Some(0) => ":wrap",
        (Mode::Run, op::IN) if after.cursor == before.cursor => ":end",
        (Mode::Run, op::IN) => ":byte",
        (Mode::Run, op::OPEN) if cell == Some(0) => ":zero",
        (Mode::Run, op::OPEN) => ":enter",
        (Mode::Run, op::CLOSE) if cell == Some(0) => ":zero",
        (Mode::Run, op::CLOSE) if before.ip == 0 => ":first",
        (Mode::Run, op::CLOSE) => ":back",
        (Mode::Forward, op::CLOSE) if after.depth == 0 => ":found",
        (Mode::Backward, op::OPEN) if after.depth == 0 => ":found",
        (Mode::Backward, _) if before.ip == 0 => ":first",
        _ => "",
    };
    let mode = match before.mode {
        Mode::Run => "run",
        Mode::Forward => "forward",
        Mode::Backward => "backward",
        Mode::Idle => unreachable!(),
    };
    // The budget spent by a micro-step that would otherwise have gone on, or by the one that ends the message.
    let spent = match (step.end, after.steps) {
        (Some(End::Exhausted), _) => ":spent",
        (Some(_), 0) => ":spent-at-end",
        _ => "",
    };
    format!("{mode}:{symbol}{way}{spent}")
}

/// The micro-steps a session takes.
fn total_steps(messages: &[(Vec<u8>, Vec<u8>)]) -> u64 {
    let mut machine = Machine::default();
    for (program, input) in messages {
        machine.post(Message::new(program, input).unwrap());
    }
    machine.run(u64::MAX)
}

/// Runs a session through the guest in pieces, and keeps count of the kinds of micro-step the guest ran.
struct Runner {
    domain: Word,
    /// The machine the guest's hints are taken from.
    machine: Machine,
    /// The same machine, stepped by hand to see what each micro-step is.
    twin: Machine,
    kinds: BTreeMap<String, u64>,
    /// Micro-steps run through the guest, and leaves.
    steps: u64,
    leaves: u64,
    /// Whether each leaf is also proved, at rate 1/2, and the proof verified.
    prove: bool,
}

impl Runner {
    fn new(messages: &[(Vec<u8>, Vec<u8>)]) -> Self {
        let (mut machine, mut twin) = (Machine::default(), Machine::default());
        for (program, input) in messages {
            machine.post(Message::new(program, input).unwrap());
            twin.post(Message::new(program, input).unwrap());
        }
        Self { domain: test_domain(), machine, twin, kinds: BTreeMap::new(), steps: 0, leaves: 0, prove: false }
    }

    /// `n` micro-steps on the reference alone.
    fn skip(&mut self, n: u64) {
        self.machine.run(n);
        self.twin.run(n);
    }

    /// Up to `n` micro-steps through the guest: it must run to the reference's statement.
    fn guest(&mut self, n: u64, what: &str) -> Leaf {
        for _ in 0..n {
            let before = self.twin.config.clone();
            let Some(step) = self.twin.step() else { break };
            *self.kinds.entry(kind(&before, &step, &self.twin.config)).or_default() += 1;
        }
        let leaf = leaf(&mut self.machine, n);
        assert_eq!(self.machine.config, self.twin.config);
        runs(&leaf.streams, &self.domain, told(&leaf, &self.domain), what);
        if self.prove {
            prove(&leaf.streams, &self.domain, told(&leaf, &self.domain), 1)
                .unwrap_or_else(|error| panic!("{what}: {error}"));
        }
        self.steps += leaf.steps;
        self.leaves += 1;
        leaf
    }
}

// ------------------------------------------------------------------------------------------------------------
// The guest against the reference on programs nobody chose.

/// xorshift64*: enough for picking programs.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A program with its brackets matched and nothing else promised: many never end. As in `semantics.rs`.
fn wild_program(rng: &mut Rng, budget: usize, depth: usize, out: &mut Vec<u8>) {
    let mut left = budget;
    while left > 0 {
        left -= 1;
        match rng.below(20) {
            0..=3 => out.push(b'+'),
            4..=7 => out.push(b'-'),
            8..=10 => out.push(b'>'),
            11..=13 => out.push(b'<'),
            14 => out.push(b'.'),
            15 => out.push(b','),
            16 => out.push(b' '),
            _ if depth < 4 && left >= 2 => {
                let inner = rng.below(left.min(8) as u64) as usize;
                left -= inner.min(left);
                out.push(b'[');
                wild_program(rng, inner, depth + 1, out);
                if rng.below(4) != 0 {
                    out.push(b'-');
                }
                out.push(b']');
            }
            _ => out.push(b'+'),
        }
    }
}

/// A program that ends: each loop counts its own cell down from a small number, and its body works on the cells
/// to the right and comes back. As in `semantics.rs`.
fn counted_program(rng: &mut Rng, budget: usize, depth: usize, out: &mut Vec<u8>) {
    let mut offset = 0;
    for _ in 0..budget {
        match rng.below(16) {
            0..=2 => out.push(b'+'),
            3..=4 => out.push(b'-'),
            5..=6 => {
                out.push(b'>');
                offset += 1;
            }
            7..=8 if offset > 0 => {
                out.push(b'<');
                offset -= 1;
            }
            9 => out.push(b'.'),
            10 => out.push(b','),
            11 => out.push(b'#'),
            12..=13 if depth < 3 => {
                out.extend_from_slice(b"[-]");
                out.extend(std::iter::repeat_n(b'+', rng.below(5) as usize));
                out.extend_from_slice(b"[>");
                let inner = rng.below(6) as usize;
                counted_program(rng, inner, depth + 1, out);
                out.extend_from_slice(b"<-]");
            }
            _ => out.push(b'+'),
        }
    }
    out.extend(std::iter::repeat_n(b'<', offset));
}

/// A program of neither kind: any bytes, brackets as they fall.
fn loose_program(rng: &mut Rng, length: usize, out: &mut Vec<u8>) {
    for _ in 0..length {
        out.push(b"+-<>.,[] "[rng.below(9) as usize]);
    }
}

/// A session cut at random and run through the guest piece by piece: stretches of at most `piece` micro-steps
/// go through the guest, longer ones through the reference alone, and the session's first and last micro-steps
/// always through the guest.
fn run_in_pieces(runner: &mut Runner, messages: &[(Vec<u8>, Vec<u8>)], rng: &mut Rng, piece: u64, what: &str) {
    let total = total_steps(messages);
    let mut cuts: Vec<u64> = (0..2 + rng.below(8)).map(|_| rng.below(total + 1)).collect();
    cuts.extend([0, total.min(1 + rng.below(40)), total - total.min(1 + rng.below(40)), total]);
    cuts.sort_unstable();
    for pair in cuts.windows(2) {
        let n = pair[1] - pair[0];
        if n <= piece {
            // Now and then ask for more than the session has: the guest is told what was taken.
            let more = if pair[1] == total && rng.below(2) == 0 { 7 } else { 0 };
            let leaf = runner.guest(n + more, what);
            assert_eq!(leaf.steps, n);
        } else {
            runner.skip(n);
        }
    }
    assert_eq!(runner.machine.config.mode, Mode::Idle);
    assert!(runner.machine.step().is_none());
}

#[test]
fn differential() {
    let mut rng = Rng(0x243F6A8885A308D3);
    let (mut programs, mut steps, mut all, mut whole, mut leaves, mut proved) = (0, 0, 0, 0, 0, 0);
    let mut kinds = BTreeMap::new();
    for round in 0..120 {
        // One to three messages a session: a leaf may span them.
        let mut messages = Vec::new();
        for _ in 0..1 + rng.below(3) {
            let mut program = Vec::new();
            let length = 1 + rng.below(40) as usize;
            match rng.below(10) {
                0 => wild_program(&mut rng, length, 0, &mut program),
                1 => loose_program(&mut rng, length, &mut program),
                _ => counted_program(&mut rng, length, 0, &mut program),
            }
            let input: Vec<u8> = (0..rng.below(6)).map(|_| rng.below(256) as u8).collect();
            messages.push((program, input));
        }
        programs += messages.len();
        let mut runner = Runner::new(&messages);
        let what = messages
            .iter()
            .map(|(program, _)| String::from_utf8_lossy(program).into_owned())
            .collect::<Vec<_>>()
            .join(" | ");
        run_in_pieces(&mut runner, &messages, &mut rng, 2500, &what);
        all += total_steps(&messages);
        whole += (runner.steps == total_steps(&messages)) as u64;
        steps += runner.steps;
        leaves += runner.leaves;
        for (kind, count) in runner.kinds {
            *kinds.entry(kind).or_insert(0) += count;
        }
        // One session in eight: a random cut of it is proved, and the proof verified.
        if round % 8 == 0 {
            let mut machine = Machine::default();
            for (program, input) in &messages {
                machine.post(Message::new(program, input).unwrap());
            }
            let total = total_steps(&messages);
            machine.run(rng.below(total.min(300) + 1));
            let leaf = leaf(&mut machine, 1 + rng.below(120));
            prove(&leaf.streams, &test_domain(), told(&leaf, &test_domain()), 1)
                .unwrap_or_else(|error| panic!("{what}: {error}"));
            proved += 1;
        }
    }
    println!(
        "{programs} programs in 120 sessions of {all} micro-steps: {leaves} leaves of {steps} micro-steps ran to the reference's statement, {whole} sessions from end to end, {proved} leaves proved; {} kinds of micro-step",
        kinds.len()
    );
    assert!(programs >= 200);
}

// ------------------------------------------------------------------------------------------------------------
// Every way a micro-step can go, by hand.

/// `-[-]` takes a cell of zero back to zero in 1,020 micro-steps.
const TURN: &[u8] = b"-[-]";
const TURN_STEPS: u64 = 1020;

fn repeat(bytes: &[u8], times: usize) -> Vec<u8> {
    bytes.repeat(times)
}

/// Every kind of micro-step the reference can take.
fn every_kind() -> BTreeSet<String> {
    let mut kinds: BTreeSet<String> = [
        "consume",
        "run:>",
        "run:>:wrap",
        "run:<",
        "run:<:wrap",
        "run:+",
        "run:+:wrap",
        "run:-",
        "run:-:wrap",
        "run:.",
        "run:,:byte",
        "run:,:end",
        "run:[:zero",
        "run:[:enter",
        "run:]:zero",
        "run:]:back",
        "run:]:first",
        "run:nop",
        "run:end",
        "forward:[",
        "forward:]",
        "forward:]:found",
        "forward:end",
        "backward:[",
        "backward:[:found",
        "backward:[:first",
        "backward:]",
        "backward:]:first",
        // The budget spent in each mode, and by the micro-step that ends the message anyway.
        "run:nop:spent",
        "run:]:back:spent",
        "forward:nop:spent",
        "backward:nop:spent",
        "run:end:spent-at-end",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    // A walk passes every opcode that is no bracket, in both directions; at the first opcode, some of them.
    for symbol in [">", "<", "+", "-", ".", ",", "nop"] {
        kinds.insert(format!("forward:{symbol}"));
        kinds.insert(format!("backward:{symbol}"));
    }
    kinds.insert("backward:+:first".to_string());
    kinds
}

/// Sessions that between them take a micro-step of every kind.
fn sessions_by_hand() -> Vec<Vec<(Vec<u8>, Vec<u8>)>> {
    let spend = |tail: &[u8]| [repeat(TURN, 34), tail.to_vec()].concat();
    let left = (BUDGET - 34 * TURN_STEPS) as usize;
    // The message after one that spends its budget: it still runs.
    let then = (b".".to_vec(), vec![]);
    vec![
        // Hello World, whole: loops entered, left and walked back.
        vec![(HELLO.to_vec(), vec![])],
        // The pointer and the cells wrap, both ways; input read, and read past its end.
        vec![(b"<+>->-<<.>.,.,.,.".to_vec(), b"\xff\x00".to_vec())],
        vec![(b"-.+.+.-.".to_vec(), vec![])],
        // A skipped loop holding every opcode, brackets among them: the walk forward passes each.
        vec![(b"[><+-., [x[]]y].".to_vec(), vec![])],
        // A loop holding every opcode behind a `]` that walks back over them: `,` past the end sets the cell to
        // zero, so the inner loop is skipped, then the cell counts down from two.
        vec![(b"++[>,[><+-., x]<-]".to_vec(), vec![])],
        // A walk back over brackets: the inner pair is passed at depth two.
        vec![(b"+>+<[>[-]<-]".to_vec(), vec![]), (b"++[>[]<-]".to_vec(), vec![])],
        // Brackets with no partner. `[` on zero walks off the end. `]` on a cell that is not zero walks back
        // off the start: from the first opcode, over an opcode, over a `]`, and over a `[` that is not its own.
        vec![
            (b"[+>".to_vec(), vec![]),
            (b"+".to_vec(), vec![]),
            (b"]".to_vec(), vec![]),
            (b"+]".to_vec(), vec![]),
            (b"[-]]+]".to_vec(), vec![]),
            (b"[-]+]".to_vec(), vec![]),
            (b"[-]]".to_vec(), vec![]),
            (b"".to_vec(), vec![]),
        ],
        vec![(b"[-]+]".to_vec(), vec![])],
        // The budget spent while running, in a loop that never ends.
        vec![(b"+[]".to_vec(), vec![]), (b".".to_vec(), vec![])],
        // Spent while running straight on: `left` micro-steps after the turns, each a no-op.
        vec![(spend(&repeat(b" ", left + 5)), vec![]), (b".".to_vec(), vec![])],
        // Spent by the micro-step that finds the end of the program.
        vec![(spend(&repeat(b" ", left - 1)), vec![]), (b".".to_vec(), vec![])],
        // Spent while walking forward: a `[` on zero, with no partner in what is left.
        vec![(spend(&[b"[".to_vec(), repeat(b" ", left + 5)].concat()), vec![]), (b".".to_vec(), vec![])],
        // Spent by the `]` of a loop too long to close, and ten opcodes into the walk back from one.
        vec![(spend(&[b"+[".to_vec(), repeat(b" ", left - 3), b"]".to_vec()].concat()), vec![]), then.clone()],
        vec![(spend(&[b"+[".to_vec(), repeat(b" ", left - 13), b"]".to_vec()].concat()), vec![]), then.clone()],
        // A walk back that passes a `]` at the program's first opcode, where it ends.
        vec![(b"]+]".to_vec(), vec![])],
    ]
}

#[test]
fn every_kind_of_micro_step() {
    let sessions = sessions_by_hand();
    let mut rng = Rng(0x13198A2E03707344);
    let mut kinds = BTreeMap::new();
    let (mut steps, mut leaves) = (0, 0);
    for messages in &sessions {
        let mut runner = Runner::new(messages);
        runner.prove = true;
        let total = total_steps(messages);
        if total <= 4000 {
            // Whole, in leaves of every length up to 64.
            let mut taken = 0;
            while taken < total {
                taken += runner.guest(rng.below(65), "a session by hand").steps;
            }
        } else {
            // The long ones: their first micro-steps and their last, which hold the message's end and the
            // message after it.
            runner.guest(40, "a long session, its start");
            runner.skip(total - 40 - 60);
            runner.guest(25, "a long session, towards its end");
            runner.guest(60, "a long session, its end");
        }
        assert_eq!(runner.machine.config.mode, Mode::Idle);
        assert!(runner.machine.step().is_none());
        steps += runner.steps;
        leaves += runner.leaves;
        for (kind, count) in runner.kinds {
            *kinds.entry(kind).or_insert(0u64) += count;
        }
    }
    let seen: BTreeSet<String> = kinds.keys().cloned().collect();
    let missing: Vec<_> = every_kind().difference(&seen).cloned().collect();
    assert!(missing.is_empty(), "no session by hand takes a micro-step of kind {missing:?}; seen {kinds:?}");
    println!("{leaves} leaves of {steps} micro-steps proved, of {} kinds: {kinds:?}", kinds.len());
}

#[test]
fn leaves_of_no_micro_steps_and_of_idle_machines() {
    let domain = test_domain();
    // No micro-steps, from the first configuration: the statement goes from it to itself.
    let mut machine = Machine::default();
    let none = leaf(&mut machine, 0);
    assert_eq!((none.steps, &none.before), (0, &none.after));
    assert_eq!(none.before, Config::genesis());
    runs(&none.streams, &domain, told(&none, &domain), "no micro-steps at the start");
    prove(&none.streams, &domain, told(&none, &domain), 1).unwrap();
    // An idle machine with nothing posted takes no micro-step, however many are asked for.
    let idle = leaf(&mut machine, 9);
    assert_eq!(idle.steps, 0);
    runs(&idle.streams, &domain, told(&idle, &domain), "nothing posted");
    // No micro-steps in the middle of a message, in each mode, and after its end.
    machine.post(Message::new(b"[ ]++[>+<-]", b"").unwrap());
    let mut modes = BTreeSet::new();
    loop {
        let none = leaf(&mut machine, 0);
        assert_eq!(none.steps, 0);
        modes.insert(none.before.mode as u8);
        runs(&none.streams, &domain, told(&none, &domain), "no micro-steps");
        if machine.step().is_none() {
            break;
        }
    }
    assert_eq!(modes.len(), 4);
    // A leaf that starts in the middle of one message and stops in the middle of the one after the next.
    let mut machine = Machine::default();
    for program in [&b"++>+"[..], b"<.", b",[.,]"] {
        machine.post(Message::new(program, b"ab").unwrap());
    }
    machine.run(3);
    let spanning = leaf(&mut machine, 11);
    assert_eq!(spanning.steps, 11);
    assert_ne!(spanning.before.inbox, spanning.after.inbox);
    assert_eq!((spanning.before.mode, spanning.after.mode), (Mode::Run, Mode::Run));
    runs(&spanning.streams, &domain, told(&spanning, &domain), "three messages");
    prove(&spanning.streams, &domain, told(&spanning, &domain), 1).unwrap();
}

// ------------------------------------------------------------------------------------------------------------
// Lies. Each must stop the guest, in the place that catches it, and so must not prove.

/// A message that reads a byte, changes it, outputs it and skips a loop, with the reference's leaf of its first
/// `n` micro-steps, and the machine after them. The micro-steps: the message consumed, `,`, `+`, `.`, `>`, `[`.
fn scene(n: u64) -> (Machine, Leaf) {
    let mut machine = Machine::default();
    machine.post(Message::new(b",+.>[-]", b"A").unwrap());
    let leaf = leaf(&mut machine, n);
    assert_eq!(leaf.steps, n);
    (machine, leaf)
}

fn cell(n: u64) -> E {
    E::from(gpow(n))
}

#[test]
fn lies_do_not_prove() {
    let domain = test_domain();
    let (machine, honest) = scene(6);
    let statement = told(&honest, &domain);
    runs(&honest.streams, &domain, statement, "the honest leaf");
    prove(&honest.streams, &domain, statement, 1).unwrap();
    // The hints of the six micro-steps: five opcodes, ten climbs (an opcode each, the input's leaf for `,`, the
    // cell for `,`, `+`, `.` and `[`), four cells, one byte of input, and one message: two streams, each with its
    // length, its count of chunks and its one chunk.
    let count = |name: &str| honest.streams.iter().find(|(stream, _)| stream == name).unwrap().1.len();
    let counts = ["bf_op", "bf_path", "bf_cell", "bf_byte", "bf_len", "bf_chunks", "bf_block"].map(count);
    assert_eq!(counts, [5, 10, 4, 1, 2, 2, 2]);
    let lie = |change: &dyn Fn(&mut Streams)| {
        let mut streams = honest.streams.clone();
        change(&mut streams);
        streams
    };

    // A wrong opcode leaf: `-` where the program has `+`. It does not climb to the program's root.
    let streams = lie(&|streams| stream(streams, "bf_op")[1][0] = cell(op::DEC as u64));
    fails(&streams, &domain, statement, "bf_open", "Conflict", "a wrong opcode");
    // An opcode that is none: the range check stops it before any dispatch.
    for wrong in [cell(10), cell(11), cell(1 << 20), E::default(), public(statement)[0]] {
        let streams = lie(&|streams| stream(streams, "bf_op")[1][0] = wrong);
        fails(&streams, &domain, statement, "bf_fetch", "", "an opcode out of range");
    }

    // A wrong sibling, in each of the ten climbs and at each height.
    for climb in 0..10 {
        for at in [0, 1, 2 * (climb + 1), 2 * (climb + 1) + 1, 28, 29] {
            let streams = lie(&|streams| stream(streams, "bf_path")[climb][at] = cell(77));
            fails(&streams, &domain, statement, "bf_open", "Conflict", "a wrong sibling");
        }
    }

    // A wrong cell value: for `,` (which only needs it to find the new root), `+`, `.` and `[`.
    for read in 0..4 {
        let streams = lie(&|streams| stream(streams, "bf_cell")[read][0] = cell(64));
        fails(&streams, &domain, statement, "bf_open", "Conflict", "a wrong cell value");
    }
    // A cell read from another place: the value and the siblings of cell 0 for the read of cell 1.
    let streams = lie(&|streams| {
        let (value, path) = (stream(streams, "bf_cell")[2].clone(), stream(streams, "bf_path")[6].clone());
        stream(streams, "bf_cell")[3] = value;
        stream(streams, "bf_path")[9] = path;
    });
    fails(&streams, &domain, statement, "bf_open", "Conflict", "a cell read from another place");

    // A wrong input byte, and an input said to have ended.
    for wrong in [cell(b'B' as u64), E::default()] {
        let streams = lie(&|streams| stream(streams, "bf_byte")[0][0] = wrong);
        fails(&streams, &domain, statement, "bf_open", "Conflict", "a wrong input byte");
    }

    // A wrong written value. The guest takes no hint for what it writes, so the lie is in what is claimed: the
    // tape after holds 67 where the machine wrote 66.
    let claim = |change: &dyn Fn(&mut Config)| {
        let mut after = honest.after.clone();
        change(&mut after);
        assert_ne!(after, honest.after);
        machine::statement(&domain, &honest.before.hash(), &after)
    };
    let other = climb(power(67), 0, &machine.cell_path(0));
    assert_eq!(climb(power(66), 0, &machine.cell_path(0)), honest.after.tape);
    fails(&honest.streams, &domain, claim(&|after| after.tape = other), "main", "Conflict", "a wrong written value");
    // A wrong budget, the same way: one micro-step more left than the machine has, or the whole budget.
    fails(&honest.streams, &domain, claim(&|after| after.steps += 1), "main", "Conflict", "a wrong budget");
    fails(&honest.streams, &domain, claim(&|after| after.steps = BUDGET), "main", "Conflict", "a wrong budget");
    // And every other word of the configuration after.
    fails(&honest.streams, &domain, claim(&|after| after.output = ZERO), "main", "Conflict", "a wrong output");
    fails(&honest.streams, &domain, claim(&|after| after.program = after.input), "main", "Conflict", "a wrong program");
    fails(&honest.streams, &domain, claim(&|after| after.input = after.program), "main", "Conflict", "a wrong input");
    fails(&honest.streams, &domain, claim(&|after| after.inbox = ZERO), "main", "Conflict", "a wrong inbox");
    fails(&honest.streams, &domain, claim(&|after| after.dp = 0), "main", "Conflict", "a wrong data pointer");
    fails(&honest.streams, &domain, claim(&|after| after.ip += 1), "main", "Conflict", "a wrong instruction pointer");
    fails(&honest.streams, &domain, claim(&|after| after.mode = Mode::Run), "main", "Conflict", "a wrong mode");
    fails(&honest.streams, &domain, claim(&|after| after.depth = 0), "main", "Conflict", "a wrong depth");
    fails(&honest.streams, &domain, claim(&|after| after.cursor = 0), "main", "Conflict", "a wrong cursor");

    // A skipped micro-step: `>` left out of the hints. The opcode after it is not the one at the place the
    // machine is in.
    let streams = lie(&|streams| {
        stream(streams, "bf_op").remove(3);
        stream(streams, "bf_path").remove(7);
        stream(streams, "bf_steps")[0][0] = cell(5);
    });
    fails(&streams, &domain, statement, "bf_open", "Conflict", "a skipped micro-step");
    // The last micro-step left out, and all else honest: the guest proves five micro-steps, not the statement
    // of six.
    let (_, five) = scene(5);
    runs(&five.streams, &domain, told(&five, &domain), "five micro-steps");
    fails(&five.streams, &domain, statement, "main", "Conflict", "a micro-step short");
    // One micro-step more, and all else honest: the guest proves seven, not the statement of six.
    let (_, seven) = scene(7);
    runs(&seven.streams, &domain, told(&seven, &domain), "seven micro-steps");
    fails(&seven.streams, &domain, statement, "main", "Conflict", "a micro-step over");
    // A wrong count over the honest hints of six: one fewer leaves the statement of five.
    let streams = lie(&|streams| stream(streams, "bf_steps")[0][0] = cell(5));
    fails(&streams, &domain, statement, "main", "Conflict", "a count one short");
    // A count that is no count, or past the most a leaf may hold.
    for wrong in [E::default(), cell(1 << 17), cell(u64::MAX - 1), public(statement)[1]] {
        let streams = lie(&|streams| stream(streams, "bf_steps")[0][0] = wrong);
        fails(&streams, &domain, statement, "bf_leaf", "", "a count out of range");
    }

    // A message consumed with another byte in a chunk: its first, `,`, told as `+`, or the input's `A` as `B`.
    // The guest builds the trees of the bytes it is told, so with more micro-steps after it the opcode fetched
    // does not climb to the program's root, nor the input's leaf to the other.
    let other = |streams: &mut Streams, block: usize, byte: u8| {
        let cell = &mut stream(streams, "bf_block")[block][0];
        *cell = E::new(cell.c0 & !0xff | byte as u64, cell.c1, cell.c2);
    };
    for (block, byte) in [(0, b'+'), (1, b'B')] {
        let streams = lie(&|streams| other(streams, block, byte));
        fails(&streams, &domain, statement, "bf_open", "Conflict", "another byte, then a fetch");
    }
    // Alone, the guest has nothing to check the chunks against: it runs, to a statement that is not the
    // reference's, the one of the message those bytes are. What stops it is the accumulator it states, which
    // is not the inbox's.
    let (_, consumed) = scene(1);
    for (block, byte, program, input) in [(0, b'+', &b"++.>[-]"[..], &b"A"[..]), (1, b'B', &b",+.>[-]"[..], &b"B"[..])] {
        let mut streams = consumed.streams.clone();
        other(&mut streams, block, byte);
        fails(&streams, &domain, told(&consumed, &domain), "main", "Conflict", "another byte");
        let message = Message::new(program, input).unwrap();
        let mut made_up = consumed.after.clone();
        (made_up.program, made_up.input) = (message.program_root(), message.input_root());
        made_up.inbox = hash(&consumed.before.inbox, &message.commitment());
        assert_ne!(made_up.inbox, consumed.after.inbox);
        runs(&streams, &domain, machine::statement(&domain, &consumed.before.hash(), &made_up), "its own statement");
    }
    // A length the chunk does not hold with less than a chunk to spare, or a count of chunks the length does
    // not allow: the load stops, whatever the statement.
    for (name, wrong) in [("bf_len", cell(0)), ("bf_len", cell(273)), ("bf_chunks", cell(0)), ("bf_chunks", cell(2))] {
        let mut streams = consumed.streams.clone();
        stream(&mut streams, name)[0][0] = wrong;
        stream(&mut streams, "bf_block").push(vec![E::default(); 17]);
        fails(&streams, &domain, told(&consumed, &domain), "bf_load", "", "a length and chunks that disagree");
    }

    // A program made up whole, with a leaf that is no opcode: a tree no message's bytes build, its root in the
    // configuration the leaf starts from, which is the prover's to give. The leaf climbs to that root, so only
    // its range stops it, and before the dispatch.
    for wrong in [power(10), power(200), ZERO] {
        let made_up = Tree::new([wrong], power(op::END as u64));
        let mut before = consumed.after.clone();
        before.program = made_up.root();
        let streams: Streams = vec![
            ("bf_steps".to_string(), vec![vec![cell(1)]]),
            ("bf_config".to_string(), vec![cells(&before.words())]),
            ("bf_op".to_string(), vec![vec![cells(&[wrong])[0]]]),
            ("bf_path".to_string(), vec![cells(&made_up.path(0))]),
        ];
        let any = machine::statement(&domain, &before.hash(), &before);
        fails(&streams, &domain, any, "bf_fetch", "", "a leaf that is no opcode");
    }

    // A tampered configuration before, a cell at a time, from the middle of the message: the five micro-steps
    // after it is consumed. With the honest hints the guest stops somewhere, often for want of the hints the
    // other configuration would need. So the same lie is also told with no micro-steps, which need no hints:
    // then the guest stops on a promise the configuration breaks, or on the statement, whose hash of the
    // configuration before is not the honest one.
    let mut machine = Machine::default();
    machine.post(Message::new(b",+.>[-]", b"A").unwrap());
    machine.run(1);
    let middle = leaf(&mut machine, 5);
    let told_middle = told(&middle, &domain);
    runs(&middle.streams, &domain, told_middle, "from the middle");
    let still = machine::statement(&domain, &middle.before.hash(), &middle.before);
    let place = |error: &cpu::ExecError| error.site.split(' ').next().unwrap().to_string();
    let (mut with_steps, mut without) = (BTreeMap::new(), BTreeMap::new());
    for at in 0..16 {
        for wrong in [cell(0), cell(1), cell(2), cell(3), cell(40000), E::default(), public(statement)[0]] {
            let mut streams = middle.streams.clone();
            if stream(&mut streams, "bf_config")[0][at] == wrong {
                continue;
            }
            stream(&mut streams, "bf_config")[0][at] = wrong;
            let error = execute(&streams, &domain, told_middle).err().expect("a tampered configuration ran");
            *with_steps.entry((at, place(&error))).or_insert(0) += 1;
            let all = with_domain(&streams, &domain);
            assert!(StableProver::prove(&GUEST.program, &all, public(told_middle), 1).is_err());
            stream(&mut streams, "bf_steps")[0][0] = cell(0);
            let error = execute(&streams, &domain, still).err().expect("a tampered configuration ran");
            assert!(!matches!(error.fault, cpu::Fault::Witness(_)), "cell {at}: {error}");
            assert!(["bf_check", "main"].contains(&place(&error).as_str()), "cell {at}: {error}");
            *without.entry((at, place(&error))).or_insert(0) += 1;
            assert!(StableProver::prove(&GUEST.program, &with_domain(&streams, &domain), public(still), 1).is_err());
        }
    }
    println!("a tampered cell of the configuration before, with five micro-steps, stops the guest in: {with_steps:?}");
    println!("and with none, in: {without:?}");
    // Configurations that keep none of a configuration's promises, with the statement made to match: each is
    // refused by `bf_check`, whatever is claimed of it.
    let broken: [&dyn Fn(&mut Config); 7] = [
        &|config| config.dp = 1 << 15,
        &|config| config.ip = 1 << 15,
        &|config| config.depth = 1 << 15,
        &|config| config.cursor = 1 << 15,
        &|config| config.steps = BUDGET + 1,
        &|config| config.steps = 0,
        &|config| (config.mode, config.depth) = (Mode::Forward, 0),
    ];
    for change in broken {
        let mut before = middle.before.clone();
        change(&mut before);
        let mut streams = middle.streams.clone();
        stream(&mut streams, "bf_config")[0] = cells(&before.words());
        stream(&mut streams, "bf_steps")[0][0] = cell(0);
        let own = machine::statement(&domain, &before.hash(), &before);
        fails(&streams, &domain, own, "bf_check", "", "a configuration that keeps no promise");
    }
    // A mode that is none of the four.
    let mut streams = middle.streams.clone();
    stream(&mut streams, "bf_config")[0][12] = cell(4);
    fails(&streams, &domain, told_middle, "bf_check", "", "a fifth mode");

    // A wrong statement: one bit of it, and the honest statement of another domain.
    let mut wrong = statement;
    wrong[31] ^= 1;
    fails(&honest.streams, &domain, wrong, "main", "Conflict", "a wrong statement");
    let elsewhere = machine::domain(1, &[0x5a; 20]);
    fails(&honest.streams, &domain, told(&honest, &elsewhere), "main", "Conflict", "another domain's statement");
    // And no micro-steps do not make another configuration.
    let (_, mut none) = scene(0);
    none.after = honest.after.clone();
    fails(&none.streams, &domain, told(&none, &domain), "main", "Conflict", "no micro-steps to another configuration");
}

/// The bits of an index, the lowest first, as a climb is told them.
fn bits_of(index: u64) -> Vec<E> {
    (0..DEPTH).map(|bit| if (index >> bit) & 1 == 1 { cell(0) } else { E::default() }).collect()
}

/// The bits of every climb of a leaf of `n` micro-steps, in the guest's order: the opcode's, the input leaf's,
/// the cell's, and the cell's again where it is written. `machine` is a machine in the state the leaf starts in.
fn bits_told(machine: &mut Machine, n: u64) -> Vec<Vec<E>> {
    let mut told = Vec::new();
    for _ in 0..n {
        let before = machine.config.clone();
        let step = machine.step().unwrap();
        if step.consumed.is_some() {
            continue;
        }
        told.push(bits_of(before.ip));
        if step.input.is_some() {
            told.push(bits_of(before.cursor));
        }
        if step.cell.is_some() {
            told.push(bits_of(before.dp));
        }
        if step.written.is_some() {
            told.push(bits_of(before.dp));
        }
    }
    told
}

/// A climb's bits are a hint the tests above cannot lie through: the prover's machine computes them. Here they
/// are told (`GUEST_TOLD_BITS`), and a prover that tells the bits of another leaf, with that leaf and its
/// siblings, reads the tree where the machine is not.
#[test]
fn a_climb_is_from_the_index_it_is_given() {
    let domain = test_domain();
    let post = |machine: &mut Machine| machine.post(Message::new(b"+>.<[-]", b"").unwrap());
    let (mut machine, mut twin) = (Machine::default(), Machine::default());
    (post(&mut machine), post(&mut twin));
    // The message consumed, `+`, `>`, `.`: the last reads cell 1, which holds zero, where cell 0 holds one.
    let honest = leaf(&mut machine, 4);
    let statement = told(&honest, &domain);
    // A lie stops the guest on an equality of the climb: one in the body of its loop (a bit that is none) or one
    // after it (bits that spell another index).
    let fails = |streams: &Streams, in_loop: bool, what: &str| {
        let error = execute_on(&GUEST_TOLD_BITS, streams, &domain, statement)
            .err()
            .unwrap_or_else(|| panic!("{what}: the guest ran"));
        assert!(matches!(error.fault, cpu::Fault::Conflict { .. }), "{what}: {error}");
        let function = error.site.split(' ').next().unwrap();
        assert!(function == "bf_climb" || (in_loop && function == "__loop0_bf_climb"), "{what}: {error}");
    };
    let mut streams = honest.streams.clone();
    streams.push(("bf_bits".to_string(), bits_told(&mut twin, 4)));
    let run = execute_on(&GUEST_TOLD_BITS, &streams, &domain, statement).expect("the guest runs on its indices' bits");
    assert!(run.unconstrained_reads.is_empty());
    // The climbs: `+` fetched, cell 0 read and written, `>` fetched, `.` fetched, cell 1 read.
    assert_eq!((stream(&mut streams, "bf_bits").len(), stream(&mut streams, "bf_path").len()), (6, 5));

    // The `.` made to output cell 0: its value, its siblings and its bits, which climb to the tape's root.
    let mut lie = streams.clone();
    stream(&mut lie, "bf_cell")[1] = vec![cell(1)];
    stream(&mut lie, "bf_path")[4] = cells(&machine.cell_path(0));
    stream(&mut lie, "bf_bits")[5] = bits_of(0);
    assert_eq!(climb(power(1), 0, &machine.cell_path(0)), honest.after.tape);
    fails(&lie, false, "a cell read from another place");
    // The `.` fetched from where the `+` is: the opcode, the siblings and the bits of the program's first leaf.
    let mut lie = streams.clone();
    let first = |name: &str| honest.streams.iter().find(|(stream, _)| stream == name).unwrap().1[0].clone();
    (stream(&mut lie, "bf_op")[2], stream(&mut lie, "bf_path")[3], stream(&mut lie, "bf_bits")[4]) =
        (first("bf_op"), first("bf_path"), bits_of(0));
    fails(&lie, false, "an opcode fetched from another place");
    // The write of `+` made at cell 1: the read is honest, the new leaf climbs the same siblings from the other
    // side of the first pair.
    let mut lie = streams.clone();
    stream(&mut lie, "bf_bits")[2] = bits_of(1);
    fails(&lie, false, "a cell written at another place");
    // Bits that are not bits, in each climb: two, and the word that would spell the index if a bit could be it.
    for at in 0..6 {
        for wrong in [cell(1), public(statement)[0]] {
            let mut lie = streams.clone();
            stream(&mut lie, "bf_bits")[at][0] = wrong;
            fails(&lie, true, "a bit that is none");
        }
    }
}

// ------------------------------------------------------------------------------------------------------------
// Figures. `cargo test --release -p machine --test step -- --ignored --nocapture --exact <name>`, one at a time.

/// The guest's instructions, by function.
#[test]
#[ignore]
fn measure_instructions() {
    let mut functions: BTreeMap<String, usize> = BTreeMap::new();
    for pc in 0..GUEST.program.code_len() {
        let site = GUEST.program.site_at(pc as u32);
        *functions.entry(site.split(' ').next().unwrap().to_string()).or_default() += 1;
    }
    // All but the test's `main`: the leaf's functions, their loops' bodies and the tables of their dispatches.
    let leaf: usize = functions.iter().filter(|(name, _)| *name != "main").map(|(_, count)| count).sum();
    println!("{} instructions, {leaf} of them the leaf's: {functions:?}", GUEST.program.code_len());
}

/// What each kind of micro-step costs: a leaf of that one micro-step, less a leaf of none.
#[test]
#[ignore]
fn measure_kinds() {
    let domain = test_domain();
    let none = leaf(&mut Machine::default(), 0);
    let base = runs(&none.streams, &domain, told(&none, &domain), "no micro-steps");
    let rows = base.rows();
    println!("a leaf of no micro-steps: {} cycles, rows {rows:?} (XOR, MUL, SET, DEREF, JUMP, KECCAK)", base.cycles);
    // Per kind: how many seen, then the fewest and the most cycles, KECCAK rows and cells.
    let mut kinds: BTreeMap<String, (u64, [usize; 2], [usize; 2])> = BTreeMap::new();
    for messages in sessions_by_hand() {
        let total = total_steps(&messages);
        let mut runner = Runner::new(&messages);
        let mut taken = 0;
        while taken < total {
            if total > 4000 && taken == 40 {
                runner.skip(total - 40 - 85);
                taken = total - 85;
            }
            let before = runner.kinds.clone();
            let one = runner.guest(1, "one micro-step");
            let name = runner.kinds.iter().find(|(kind, count)| before.get(*kind) != Some(*count)).unwrap().0.clone();
            let run = execute(&one.streams, &domain, told(&one, &domain)).unwrap();
            let (cycles, keccak) = (run.cycles - base.cycles, run.rows()[5] - base.rows()[5]);
            let entry = kinds.entry(name).or_insert((0, [cycles; 2], [keccak; 2]));
            entry.0 += 1;
            entry.1 = [entry.1[0].min(cycles), entry.1[1].max(cycles)];
            entry.2 = [entry.2[0].min(keccak), entry.2[1].max(keccak)];
            taken += 1;
        }
    }
    for (kind, (count, cycles, keccak)) in kinds {
        let ([low, high], [fewest, most]) = (cycles, keccak);
        println!("{kind:28} seen {count:5}: cycles {low:5} to {high:5}, KECCAK {fewest:2} to {most:2}");
    }
}

/// Hello World in one proof, at the rate `BF_RATE` names (1 for 1/2, the default; 4 for 1/16).
#[test]
#[ignore]
fn measure_hello() {
    let rate = std::env::var("BF_RATE").map_or(1, |rate| rate.parse().unwrap());
    StableProver::init();
    whole("hello", rate);
}

/// The first `BF_STEPS` micro-steps of a loop that never ends, in one proof at rate 1/2 (or `BF_RATE`): each
/// three micro-steps fetch three opcodes and read the cell twice.
#[test]
#[ignore]
fn measure_long() {
    let steps: u64 = std::env::var("BF_STEPS").expect("BF_STEPS").parse().unwrap();
    let rate = std::env::var("BF_RATE").map_or(1, |rate| rate.parse().unwrap());
    let domain = test_domain();
    StableProver::init();
    let mut machine = Machine::default();
    machine.post(Message::new(b"+[]", b"").unwrap());
    let leaf = leaf(&mut machine, steps);
    assert_eq!(leaf.steps, steps);
    let start = Instant::now();
    let (proof, stats) = prove(&leaf.streams, &domain, told(&leaf, &domain), rate).unwrap();
    println!(
        "{steps} micro-steps of `+[]`, rate 1/{}: {} cycles, rows {:?}, {} cells, 2^{:.2} words committed, proof {} bytes, {:.1} s, peak {:.1} GiB",
        1 << rate,
        stats.cycles,
        stats.table_heights,
        stats.memory_used,
        (stats.total_committed as f64).log2(),
        proof.len(),
        start.elapsed().as_secs_f64(),
        peak_memory_gib()
    );
}
