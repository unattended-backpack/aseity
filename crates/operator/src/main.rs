//! The machine's operator.
//!
//! It reads the machine's contract on a chain and does three things. It watches: every message comes from a
//! `Posted` log, never from a request made to the operator, and a replica of the machine runs each as it arrives.
//! It proves: the micro-steps since the settled configuration are cut into leaves, no leaf holding micro-steps of
//! two messages, and proven one at a time as messages arrive. And when asked it settles: the leaves of every
//! message posted so far are joined, closed as one root, and that root is landed on the chain by the same script
//! a person would run (`contracts/script/Land.s.sol`), which picks a landing up where the chain is if a sender
//! died part way.
//!
//! It serves one page and a small JSON API on a local address. The page posts messages through the operator,
//! which signs them with a development key; a message posted by anyone else is watched and proven the same way.
//!
//! `operator --rpc <url> --machine <address> [--from-block <n>] [--listen <addr:port>] [--data <dir>]
//! [--contracts <dir>] [--leaf-steps <n>]`, with `LAND_KEY` and `POST_KEY` in the environment: the key that sends
//! a root's transactions and the key that posts. They must differ: a landing fixes its nonces before it sends.

mod chain;

use chain::{Rpc, Word, hex};
use machine::{End, Inbox, Machine, Message, Mode};
use serde_json::{Value, json};
use settle::{Plan, Report};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tree::TreeProof;

const PAGE: &str = include_str!("../web/index.html");

struct Settings {
    rpc: String,
    machine: String,
    verifier: String,
    from_block: u64,
    listen: String,
    data: PathBuf,
    contracts: PathBuf,
    land_key: String,
    post_key: String,
    lander: String,
    poster: String,
    chain_id: u64,
    domain: Word,
    plan: Plan,
    /// The page read from disk at each request, for whoever is editing it.
    web: Option<PathBuf>,
    instructions: usize,
    program_root: Word,
    posted: Word,
    settled: Word,
}

/// A message, as the chain gave it and as the replica ran it.
struct Msg {
    index: u64,
    block: u64,
    tx: String,
    program: Vec<u8>,
    input: Vec<u8>,
    accumulator: Word,
    /// The micro-step, counted from the machine's first, that consumes it, and the micro-steps it takes.
    start: u64,
    steps: u64,
    output: Vec<u8>,
    end: &'static str,
    leaves: u64,
    cycles: u64,
    seconds: f64,
}

/// A proven leaf, held until the micro-steps it covers are settled.
struct Held {
    end: u64,
    proof: TreeProof,
}

#[derive(Clone, Default)]
struct Stats {
    first: u64,
    through: u64,
    leaves: u64,
    joins: u64,
    root_cycles: u64,
    root_bytes: u64,
    prove_seconds: f64,
    transactions: u64,
    gas: u64,
    land_seconds: f64,
}

impl Stats {
    fn json(&self) -> Value {
        json!({
            "first": self.first, "through": self.through, "leaves": self.leaves, "joins": self.joins,
            "root_cycles": self.root_cycles, "root_bytes": self.root_bytes, "prove_seconds": self.prove_seconds,
            "transactions": self.transactions, "gas": self.gas, "land_seconds": self.land_seconds,
        })
    }

    fn of(value: &Value) -> Self {
        let n = |key: &str| value[key].as_u64().unwrap_or(0);
        let f = |key: &str| value[key].as_f64().unwrap_or(0.0);
        Self {
            first: n("first"),
            through: n("through"),
            leaves: n("leaves"),
            joins: n("joins"),
            root_cycles: n("root_cycles"),
            root_bytes: n("root_bytes"),
            prove_seconds: f("prove_seconds"),
            transactions: n("transactions"),
            gas: n("gas"),
            land_seconds: f("land_seconds"),
        }
    }
}

/// A `Settled` log.
struct Settlement {
    before: Word,
    after: Word,
    inbox: Word,
    block: u64,
    tx: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Waiting for the leaves of the batch's messages.
    Leaves,
    /// Joining the leaves and proving the root.
    Closing,
    /// The root's transactions are being sent.
    Sending,
    Done,
    Failed,
}

impl Stage {
    fn name(self) -> &'static str {
        match self {
            Stage::Leaves => "leaves",
            Stage::Closing => "closing",
            Stage::Sending => "sending",
            Stage::Done => "done",
            Stage::Failed => "failed",
        }
    }

    fn under_way(self) -> bool {
        matches!(self, Stage::Leaves | Stage::Closing | Stage::Sending)
    }
}

/// A settlement someone asked for.
struct Landing {
    stage: Stage,
    /// The micro-step it settles up to: the end of the last message posted when it was asked for.
    target: u64,
    note: String,
    sent: u64,
    total: Option<u64>,
    started: u64,
    finished: Option<u64>,
    error: Option<String>,
    resumed: bool,
    stats: Stats,
}

/// A root on its way to the chain, as `landing.json` keeps it across a restart.
#[derive(Clone)]
struct Record {
    name: String,
    before: Word,
    after: Word,
    target: u64,
    start_block: u64,
    started: u64,
    stats: Stats,
}

impl Record {
    fn json(&self) -> Value {
        json!({
            "name": self.name, "before": hex(&self.before), "after": hex(&self.after), "target": self.target,
            "start_block": self.start_block, "started": self.started, "stats": self.stats.json(),
        })
    }

    fn of(value: &Value) -> Option<Self> {
        Some(Self {
            name: value["name"].as_str()?.to_string(),
            before: chain::unhex_word(value["before"].as_str()?).ok()?,
            after: chain::unhex_word(value["after"].as_str()?).ok()?,
            target: value["target"].as_u64()?,
            start_block: value["start_block"].as_u64()?,
            started: value["started"].as_u64()?,
            stats: Stats::of(&value["stats"]),
        })
    }
}

/// The replica where every message posted has run: what the machine holds, derived from what the chain holds.
#[derive(Default)]
struct Tip {
    hash: Word,
    inbox: Word,
    dp: u64,
    /// The cells that are not zero, the first few hundred of them.
    cells: Vec<(usize, u8)>,
    nonzero: usize,
    output_len: usize,
    output_tail: Vec<u8>,
}

#[derive(Default)]
struct State {
    head: u64,
    scanned: u64,
    synced: bool,
    rpc_error: Option<String>,
    alarm: Option<String>,

    /// The configuration the contract holds, and the micro-step it is the replica's configuration after.
    settled: Option<Word>,
    settled_step: Option<u64>,
    settled_inbox: Word,
    messages: Vec<Msg>,
    total_steps: u64,
    tip: Tip,
    /// Configurations whose micro-step is known: the genesis, each message's end, each leaf's end.
    boundaries: HashMap<Word, u64>,

    /// Raised when the prover must start again from `base`: a settlement that ended where no held leaf does.
    epoch: u64,
    /// The micro-step the held leaves start from, and the one they are proven up to.
    base: u64,
    proven: u64,
    held: VecDeque<Held>,
    busy: Option<String>,
    halted: bool,

    landing: Option<Landing>,
    settlements: Vec<Settlement>,
    stats: HashMap<Word, Stats>,
    /// What proving each message took, by its index: its leaves, their cycles and their seconds. Kept across a
    /// restart, which proves again only what is not settled.
    kept: HashMap<u64, (u64, u64, f64)>,
}

struct Shared {
    settings: Settings,
    state: Mutex<State>,
    /// One post at a time: two would fetch the same nonce.
    posting: Mutex<()>,
}

fn lock(shared: &Shared) -> MutexGuard<'_, State> {
    shared.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn say(text: &str) {
    println!("[{}] {text}", now());
}

// ---------------------------------------------------------------------------------------------------------------
// Settling: where the contract's configuration is on the replica's path.

/// The contract holds `hash`, the replica's configuration after `step` micro-steps. Leaves that end at or before
/// it are settled and dropped. If no held leaf ends there, the prover starts again from it.
fn settle_at(state: &mut State, hash: Word, step: u64) {
    if state.settled == Some(hash) && state.settled_step == Some(step) {
        return;
    }
    state.settled = Some(hash);
    state.settled_step = Some(step);
    if step == state.base {
        return;
    }
    if state.held.iter().any(|held| held.end == step) {
        while state.held.front().is_some_and(|held| held.end <= step) {
            state.held.pop_front();
        }
    } else {
        state.epoch += 1;
        state.held.clear();
        state.proven = step;
    }
    state.base = step;
}

/// The micro-step after which a machine given `messages` holds the configuration `target`, by running one.
fn locate(messages: &[(Vec<u8>, Vec<u8>)], target: &Word) -> Option<u64> {
    let mut machine = Machine::default();
    if machine.config.hash() == *target {
        return Some(0);
    }
    for (program, input) in messages {
        machine.post(Message::new(program, input).ok()?);
    }
    let mut steps = 0;
    while machine.step().is_some() {
        steps += 1;
        if machine.config.hash() == *target {
            return Some(steps);
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------------------------
// The watcher.

struct Replica {
    machine: Machine,
    inbox: Inbox,
    steps: u64,
    next_block: u64,
}

fn tip_of(replica: &Replica) -> Tip {
    let machine = &replica.machine;
    let nonzero = machine.cells.iter().filter(|cell| **cell != 0).count();
    let cells = machine.cells.iter().enumerate().filter(|(_, cell)| **cell != 0).map(|(i, cell)| (i, *cell)).take(512).collect();
    let tail = machine.output.len().saturating_sub(4096);
    Tip {
        hash: machine.config.hash(),
        inbox: machine.config.inbox,
        dp: machine.config.dp,
        cells,
        nonzero,
        output_len: machine.output.len(),
        output_tail: machine.output[tail..].to_vec(),
    }
}

fn take_posted(shared: &Shared, replica: &mut Replica, log: &chain::Log) {
    let Some(posted) = chain::posted(log) else {
        lock(shared).alarm = Some(format!("a Posted log of block {} does not decode", log.block));
        return;
    };
    let Ok(message) = Message::new(&posted.program, &posted.input) else {
        lock(shared).alarm = Some(format!("message {} is longer than a message may be", posted.index));
        return;
    };
    let accumulator = replica.inbox.post(&message);
    replica.machine.post(message);
    let start = replica.steps;
    let (mut output, mut end) = (Vec::new(), "running");
    while let Some(step) = replica.machine.step() {
        replica.steps += 1;
        output.extend(step.output);
        if let Some(kind) = step.end {
            end = match kind {
                End::Halted => "halted",
                End::Unmatched => "unmatched bracket",
                End::Exhausted => "budget spent",
                End::Private => "ran in private",
            };
        }
    }
    let after = replica.machine.config.hash();
    let tip = tip_of(replica);
    let mut state = lock(shared);
    if accumulator != posted.accumulator {
        state.alarm = Some(format!("message {} chains to another accumulator than the contract logged", posted.index));
    }
    say(&format!("message {} posted in block {}: {} micro-steps", posted.index, log.block, replica.steps - start));
    state.messages.push(Msg {
        index: posted.index,
        block: log.block,
        tx: log.tx.clone(),
        program: posted.program,
        input: posted.input,
        accumulator,
        start,
        steps: replica.steps - start,
        output,
        end,
        leaves: 0,
        cycles: 0,
        seconds: 0.0,
    });
    if let (Some(kept), Some(message)) = (state.kept.get(&posted.index).copied(), state.messages.last_mut()) {
        (message.leaves, message.cycles, message.seconds) = kept;
    }
    state.boundaries.insert(after, replica.steps);
    state.total_steps = replica.steps;
    state.tip = tip;
}

fn sync(shared: &Shared, rpc: &Rpc, replica: &mut Replica) -> Result<(), String> {
    let settings = &shared.settings;
    let head = rpc.block_number()?;
    while replica.next_block <= head {
        let to = head.min(replica.next_block + 1999);
        for log in rpc.logs(&settings.machine, replica.next_block, to)? {
            if log.topics.first() == Some(&settings.posted) {
                take_posted(shared, replica, &log);
            } else if log.topics.first() == Some(&settings.settled) {
                if let Some(event) = chain::settled(&log) {
                    lock(shared).settlements.push(Settlement {
                        before: event.before,
                        after: event.after,
                        inbox: event.inbox,
                        block: log.block,
                        tx: log.tx.clone(),
                    });
                }
            }
        }
        replica.next_block = to + 1;
        lock(shared).scanned = to;
    }
    // What is settled is what the contract holds, read from it and not inferred from the logs: at the block the
    // logs were read up to, so that a post mined since is not taken for a disagreement.
    let settled = rpc.call_word_at(&settings.machine, "configuration()", head)?;
    let consumed = rpc.call_word_at(&settings.machine, "inbox()", head)?;
    let search = {
        let mut state = lock(shared);
        state.head = head;
        if consumed != state.tip.inbox {
            state.alarm = Some(format!("at block {head} the contract's inbox is not the one its logs chain to"));
        }
        if state.settled == Some(settled) && state.settled_step.is_some() {
            None
        } else if let Some(step) = state.boundaries.get(&settled).copied() {
            settle_at(&mut state, settled, step);
            None
        } else {
            Some(state.messages.iter().map(|m| (m.program.clone(), m.input.clone())).collect::<Vec<_>>())
        }
    };
    if let Some(messages) = search {
        // Settled where neither a message nor a leaf of ours ends: someone else's cut. Find it by running.
        let found = locate(&messages, &settled);
        let mut state = lock(shared);
        match found {
            Some(step) => {
                say(&format!("the settled configuration is the replica's after {step} micro-steps"));
                state.boundaries.insert(settled, step);
                settle_at(&mut state, settled, step);
            }
            None => {
                state.settled = Some(settled);
                state.settled_step = None;
                state.alarm = Some("the settled configuration is not on the replica's path".to_string());
            }
        }
    }
    let mut state = lock(shared);
    if let Some(step) = state.settled_step {
        // The inbox word the settled configuration has consumed: the last message that starts before it.
        state.settled_inbox = state.messages.iter().rev().find(|m| m.start < step).map_or([0; 32], |m| m.accumulator);
    }
    Ok(())
}

fn watch(shared: Arc<Shared>) {
    let rpc = Rpc::new(&shared.settings.rpc);
    let mut replica =
        Replica { machine: Machine::default(), inbox: Inbox::default(), steps: 0, next_block: shared.settings.from_block };
    {
        let mut state = lock(&shared);
        state.boundaries.insert(replica.machine.config.hash(), 0);
        state.tip = tip_of(&replica);
    }
    let mut first = true;
    loop {
        let result = sync(&shared, &rpc, &mut replica);
        {
            let mut state = lock(&shared);
            match &result {
                Ok(()) => {
                    state.rpc_error = None;
                    state.synced = true;
                }
                Err(error) => state.rpc_error = Some(error.clone()),
            }
        }
        if result.is_ok() && first {
            first = false;
            say("in step with the chain");
            pick_up(&shared, &rpc);
        }
        std::thread::sleep(Duration::from_millis(700));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The prover: one proof at a time.

fn prove(shared: Arc<Shared>) {
    let plan = shared.settings.plan;
    let domain = shared.settings.domain;
    let mut machine = Machine::default();
    let mut fed = 0usize;
    let mut at = 0u64;
    let mut epoch: Option<u64> = None;
    loop {
        // What changed since the last turn: an epoch to start again from, messages to feed, a landing to close.
        let turn = {
            let mut guard = lock(&shared);
            let state = &mut *guard;
            if state.settled_step.is_none() || state.halted {
                None
            } else {
                let rebuild = epoch != Some(state.epoch);
                let from = if rebuild { 0 } else { fed };
                let messages: Vec<Message> = state.messages[from..]
                    .iter()
                    .map(|m| Message::new(&m.program, &m.input).expect("the watcher took it"))
                    .collect();
                let mut close = None;
                if let Some(landing) = &mut state.landing {
                    if landing.stage == Stage::Leaves && !rebuild && state.proven >= landing.target {
                        let proofs: Vec<TreeProof> = state
                            .held
                            .iter()
                            .take_while(|held| held.end <= landing.target)
                            .map(|held| held.proof.clone())
                            .collect();
                        let ends = state.held.iter().take_while(|held| held.end <= landing.target).last().map(|h| h.end);
                        if ends == Some(landing.target) && Some(state.base) == state.settled_step {
                            landing.stage = Stage::Closing;
                            landing.note = format!("{} leaves to join", proofs.len());
                            landing.stats.leaves = proofs.len() as u64;
                            close = Some((proofs, landing.target, state.settled.unwrap_or_default()));
                        } else {
                            landing.stage = Stage::Failed;
                            landing.error = Some("nothing is left to settle up to that message".to_string());
                            landing.finished = Some(now());
                        }
                    }
                }
                Some((state.epoch, state.base, rebuild, messages, close))
            }
        };
        let Some((current, base, rebuild, messages, close)) = turn else {
            std::thread::sleep(Duration::from_millis(300));
            continue;
        };
        if rebuild {
            epoch = Some(current);
            machine = Machine::default();
            fed = 0;
        }
        fed += messages.len();
        for message in messages {
            machine.post(message);
        }
        if rebuild {
            at = machine.run(base);
            assert_eq!(at, base, "the replica runs as far as the settled configuration");
            say(&format!("proving from micro-step {base}"));
        }

        if let Some((proofs, target, before)) = close {
            close_and_land(&shared, proofs, target, before);
            continue;
        }

        if machine.config.mode == Mode::Idle && machine.next_load().is_none() {
            std::thread::sleep(Duration::from_millis(250));
            continue;
        }
        let leaf = machine::witness::leaf_cut(&mut machine, plan.leaf_steps, plan.leaf_weight, true);
        if leaf.steps == 0 {
            continue;
        }
        let (start, end, after) = (at, at + leaf.steps, leaf.after.hash());
        at = end;
        let index = {
            let mut state = lock(&shared);
            let index = state.messages.iter().position(|m| m.start <= start && start < m.start + m.steps);
            state.busy = Some(match index {
                Some(i) => format!("a leaf of message {}: micro-steps {} to {}", state.messages[i].index, start, end),
                None => format!("a leaf: micro-steps {start} to {end}"),
            });
            index
        };
        let began = Instant::now();
        let proved = settle::leaf_proof(&domain, leaf, &plan);
        let seconds = began.elapsed().as_secs_f64();
        let mut state = lock(&shared);
        state.busy = None;
        match proved {
            Ok((proof, cycles)) => {
                // A settlement that moved the base while this was proven: the next turn starts again.
                if Some(state.epoch) == epoch {
                    state.held.push_back(Held { end, proof });
                    state.proven = end;
                    state.boundaries.insert(after, end);
                    if let Some(message) = index.and_then(|i| state.messages.get_mut(i)) {
                        // The message's first leaf, proven anew after a restart: its count starts again.
                        if start == message.start {
                            (message.leaves, message.cycles, message.seconds) = (0, 0, 0.0);
                        }
                        message.leaves += 1;
                        message.cycles += cycles as u64;
                        message.seconds += seconds;
                        let kept = (message.index, (message.leaves, message.cycles, message.seconds));
                        state.kept.insert(kept.0, kept.1);
                        let all: serde_json::Map<String, Value> =
                            state.kept.iter().map(|(index, kept)| (index.to_string(), json!(kept))).collect();
                        let _ = std::fs::write(shared.settings.data.join("proving.json"), Value::Object(all).to_string());
                    }
                    say(&format!("leaf proven: micro-steps {start} to {end}, {cycles} cycles, {seconds:.1} s"));
                }
            }
            Err(error) => {
                state.alarm = Some(format!("a leaf does not prove: {error}"));
                state.halted = true;
            }
        }
    }
}

/// Join the leaves, prove the root, check it as a contract will, write it down and start sending it.
fn close_and_land(shared: &Arc<Shared>, proofs: Vec<TreeProof>, target: u64, before: Word) {
    let settings = &shared.settings;
    let began = Instant::now();
    let mut report = Report::default();
    lock(shared).busy = Some("the joins and the root of a settlement".to_string());
    let root = settle::close(&settings.domain, proofs, &settings.plan, &mut report, &mut |note| {
        if let Some(landing) = &mut lock(shared).landing {
            landing.note = note;
        }
    });
    let fail = |error: String| {
        let mut state = lock(shared);
        state.busy = None;
        if let Some(landing) = &mut state.landing {
            landing.stage = Stage::Failed;
            landing.error = Some(error);
            landing.finished = Some(now());
        }
    };
    if root.ends.before != before {
        return fail("the root starts elsewhere than the settled configuration".to_string());
    }
    if let Err(error) = root.verify(&settings.domain, &tree::commitment(settings.plan.program_rate)) {
        return fail(format!("the root does not verify: {error:?}"));
    }
    let name = format!("root-{}", &hex(&root.ends.after)[2..18]);
    let roots = settings.data.join("roots");
    let written = std::fs::create_dir_all(&roots)
        .and_then(|()| std::fs::write(roots.join(format!("{name}.proof")), &root.proof))
        .and_then(|()| std::fs::write(roots.join(format!("{name}.json")), settle::landing_json(&root, &settings.domain)));
    if let Err(error) = written {
        return fail(format!("the root could not be written: {error}"));
    }
    let record = {
        let mut state = lock(shared);
        state.busy = None;
        let head = state.head;
        let Some(landing) = &mut state.landing else { return };
        landing.stats.joins = report.joins.len() as u64;
        landing.stats.root_cycles = report.root.1 as u64;
        landing.stats.root_bytes = report.root.2 as u64;
        landing.stats.prove_seconds = began.elapsed().as_secs_f64();
        landing.stage = Stage::Sending;
        landing.note = "planning the transactions".to_string();
        Record {
            name,
            before,
            after: root.ends.after,
            target,
            start_block: head,
            started: landing.started,
            stats: landing.stats.clone(),
        }
    };
    say(&format!(
        "root proven: {} leaves, {} joins, root {} cycles, {} bytes, {:.1} s",
        record.stats.leaves, record.stats.joins, record.stats.root_cycles, record.stats.root_bytes, record.stats.prove_seconds
    ));
    let _ = std::fs::write(settings.data.join("landing.json"), record.json().to_string());
    let shared = shared.clone();
    std::thread::spawn(move || land(shared, record));
}

// ---------------------------------------------------------------------------------------------------------------
// Landing a root: the script a person would run, watched.

fn land(shared: Arc<Shared>, record: Record) {
    let settings = &shared.settings;
    let rpc = Rpc::new(&settings.rpc);
    let nonce = rpc.nonce(&settings.lander).unwrap_or(0);
    let root = settings.data.join("roots").join(&record.name);
    say(&format!("landing {}", record.name));
    let spawned = Command::new("forge")
        .current_dir(&settings.contracts)
        .args(["script", "script/Land.s.sol:Land", "--rpc-url", &settings.rpc, "--private-key", &settings.land_key])
        .args(["--broadcast", "--slow", "--non-interactive", "--gas-estimate-multiplier", "110"])
        .env("MACHINE", &settings.machine)
        .env("ROOT", &root)
        .env("FOUNDRY_SCRIPT_EXECUTION_PROTECTION", "false")
        .env("FOUNDRY_DISABLE_NIGHTLY_WARNING", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => return landed(&shared, &rpc, &record, Some(format!("forge did not start: {error}"))),
    };
    let _ = std::fs::write(settings.data.join("landing.pid"), child.id().to_string());

    // What the script says, kept for whoever reads a failure, and searched for the count it will send.
    let lines: Arc<Mutex<Vec<String>>> = Arc::default();
    let mut readers = Vec::new();
    let log = settings.data.join("landing.log");
    for pipe in [child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>), child.stderr.take().map(|p| Box::new(p) as _)]
        .into_iter()
        .flatten()
    {
        let (lines, log) = (lines.clone(), log.clone());
        readers.push(std::thread::spawn(move || {
            let mut file = std::fs::OpenOptions::new().create(true).append(true).open(log).ok();
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                if let Some(file) = &mut file {
                    let _ = writeln!(file, "{line}");
                }
                lines.lock().unwrap().push(line);
            }
        }));
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(_) => break None,
        }
        let total = lines.lock().unwrap().iter().find_map(|line| {
            line.trim().strip_prefix("to send: ").and_then(|rest| rest.split(' ').next()?.parse::<u64>().ok())
        });
        let sent = rpc.nonce(&settings.lander).map_or(0, |now| now.saturating_sub(nonce));
        if let Some(landing) = &mut lock(&shared).landing {
            landing.total = total.or(landing.total);
            landing.sent = sent;
            if total.is_some() {
                landing.note = "sending the transactions".to_string();
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    for reader in readers {
        let _ = reader.join();
    }
    let _ = std::fs::remove_file(settings.data.join("landing.pid"));
    let sent = rpc.nonce(&settings.lander).map_or(0, |now| now.saturating_sub(nonce));
    let error = match status {
        Some(status) if status.success() => None,
        // No exit code: a signal took the sender.
        Some(status) if status.code().is_none() => Some(format!(
            "The sender was stopped after {sent} transactions. The root is kept: settle again to send what is left."
        )),
        _ => {
            // What the script said of its failure, or failing that its last words.
            let lines = lines.lock().unwrap();
            let said = |line: &&String| !line.trim().is_empty();
            let errors: Vec<&str> =
                lines.iter().filter(|l| l.contains("Error") || l.contains("revert")).take(3).map(|l| l.trim()).collect();
            let tail: Vec<&str> = lines.iter().rev().filter(said).take(3).map(|l| l.trim()).collect();
            let shown = if errors.is_empty() { tail.into_iter().rev().collect::<Vec<_>>() } else { errors };
            Some(format!("The landing script stopped after {sent} transactions: {}", shown.join(" | ")))
        }
    };
    landed(&shared, &rpc, &record, error);
}

/// After a landing: settled if the contract holds the root's end, whatever the script said.
fn landed(shared: &Shared, rpc: &Rpc, record: &Record, error: Option<String>) {
    let settings = &shared.settings;
    let holds = rpc.call_word(&settings.machine, "configuration()");
    if holds.as_ref() != Ok(&record.after) {
        let error = error.unwrap_or_else(|| "the script ended and the machine is not settled".to_string());
        say(&format!("landing failed: {error}"));
        let mut state = lock(shared);
        if let Some(landing) = &mut state.landing {
            landing.stage = Stage::Failed;
            landing.error = Some(error);
            landing.finished = Some(now());
        }
        return;
    }
    let head = rpc.block_number().unwrap_or(record.start_block);
    let (transactions, gas) = rpc.spent(&settings.lander, record.start_block, head).unwrap_or((0, 0));
    let mut stats = record.stats.clone();
    stats.transactions = transactions;
    stats.gas = gas;
    stats.land_seconds = now().saturating_sub(record.started) as f64 - stats.prove_seconds;
    say(&format!("settled: {transactions} transactions, {gas} gas"));
    let mut state = lock(shared);
    state.stats.insert(record.after, stats.clone());
    settle_at(&mut state, record.after, record.target);
    if let Some(landing) = &mut state.landing {
        landing.stage = Stage::Done;
        landing.stats = stats;
        landing.finished = Some(now());
        landing.sent = transactions;
        landing.total = Some(transactions);
        landing.note = "settled".to_string();
    }
    let all: serde_json::Map<String, Value> = state.stats.iter().map(|(after, stats)| (hex(after), stats.json())).collect();
    let _ = std::fs::write(settings.data.join("settlements.json"), Value::Object(all).to_string());
    let _ = std::fs::remove_file(settings.data.join("landing.json"));
}

/// At the first sync: a landing a previous run of the operator left part way is picked up, or put away if the
/// chain has moved past it.
fn pick_up(shared: &Arc<Shared>, rpc: &Rpc) {
    let settings = &shared.settings;
    let path = settings.data.join("landing.json");
    let Some(record) = std::fs::read_to_string(&path).ok().and_then(|text| Record::of(&serde_json::from_str(&text).ok()?)) else {
        let _ = std::fs::remove_file(&path);
        return;
    };
    // A sender the last run left behind would race this one for nonces.
    if let Ok(pid) = std::fs::read_to_string(settings.data.join("landing.pid")) {
        let command = std::fs::read(format!("/proc/{}/cmdline", pid.trim())).unwrap_or_default();
        if String::from_utf8_lossy(&command).contains("forge") {
            say(&format!("stopping the sender a previous run left (pid {})", pid.trim()));
            let _ = Command::new("kill").arg(pid.trim()).status();
            std::thread::sleep(Duration::from_secs(2));
        }
        let _ = std::fs::remove_file(settings.data.join("landing.pid"));
    }
    let settled = lock(shared).settled;
    let landing = Landing {
        stage: Stage::Sending,
        target: record.target,
        note: "picked up after a restart".to_string(),
        sent: 0,
        total: None,
        started: record.started,
        finished: None,
        error: None,
        resumed: true,
        stats: record.stats.clone(),
    };
    if settled == Some(record.after) {
        lock(shared).landing = Some(landing);
        landed(shared, rpc, &record, None);
    } else if settled == Some(record.before) && settings.data.join("roots").join(format!("{}.proof", record.name)).exists() {
        say("picking up a landing a previous run left part way");
        lock(shared).landing = Some(landing);
        let shared = shared.clone();
        std::thread::spawn(move || land(shared, record));
    } else {
        let _ = std::fs::remove_file(&path);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The API.

fn status_of(state: &State, message: &Msg) -> &'static str {
    let end = message.start + message.steps;
    if state.settled_step.is_some_and(|step| step >= end) {
        return "settled";
    }
    if state.landing.as_ref().is_some_and(|l| matches!(l.stage, Stage::Closing | Stage::Sending) && end <= l.target) {
        return "settling";
    }
    if state.settled_step.is_some() && state.proven >= end {
        return "proven";
    }
    if state.settled_step.is_some() && state.proven >= message.start && !state.halted {
        return "proving";
    }
    "posted"
}

fn state_json(shared: &Shared) -> Value {
    let settings = &shared.settings;
    let state = lock(shared);
    let clip = |bytes: &[u8]| hex(&bytes[..bytes.len().min(2048)]);
    let messages: Vec<Value> = state
        .messages
        .iter()
        .map(|m| {
            let proven = state.proven.saturating_sub(m.start).min(m.steps);
            json!({
                "index": m.index, "block": m.block, "tx": m.tx, "accumulator": hex(&m.accumulator),
                "program": clip(&m.program), "program_len": m.program.len(),
                "input": clip(&m.input), "input_len": m.input.len(),
                "output": clip(&m.output), "output_len": m.output.len(),
                "status": status_of(&state, m), "end": m.end,
                "start": m.start, "steps": m.steps,
                "proven_steps": if state.settled_step.is_some() { proven } else { 0 },
                "leaves": m.leaves, "cycles": m.cycles, "seconds": m.seconds,
            })
        })
        .collect();
    let settlements: Vec<Value> = state
        .settlements
        .iter()
        .map(|s| {
            json!({
                "before": hex(&s.before), "after": hex(&s.after), "inbox": hex(&s.inbox), "block": s.block, "tx": s.tx,
                "step": state.boundaries.get(&s.after),
                "stats": state.stats.get(&s.after).map(Stats::json),
            })
        })
        .collect();
    let unsettled = match state.settled_step {
        Some(step) => state.messages.iter().filter(|m| m.start + m.steps > step).count(),
        None => 0,
    };
    let landing = state.landing.as_ref().map(|l| {
        json!({
            "stage": l.stage.name(), "target": l.target, "note": l.note, "sent": l.sent, "total": l.total,
            "started": l.started, "finished": l.finished, "error": l.error, "resumed": l.resumed,
            "stats": l.stats.json(),
            "leaves_proven": state.held.iter().filter(|held| held.end <= l.target).count(),
        })
    });
    json!({
        "now": now(),
        "chain": {
            "id": settings.chain_id, "rpc": settings.rpc, "machine": settings.machine, "verifier": settings.verifier,
            "head": state.head, "scanned": state.scanned, "synced": state.synced, "error": state.rpc_error,
            "poster": settings.poster, "lander": settings.lander,
        },
        "program": { "root": hex(&settings.program_root), "instructions": settings.instructions },
        "limits": { "bytes": machine::MAX_BYTES, "budget": machine::BUDGET, "leaf_steps": settings.plan.leaf_steps },
        "alarm": state.alarm,
        "settled": {
            "configuration": state.settled.map(|w| hex(&w)), "step": state.settled_step, "inbox": hex(&state.settled_inbox),
        },
        "tip": {
            "configuration": hex(&state.tip.hash), "inbox": hex(&state.tip.inbox), "step": state.total_steps,
            "dp": state.tip.dp, "cells": state.tip.cells, "nonzero": state.tip.nonzero,
            "output_len": state.tip.output_len, "output_tail": hex(&state.tip.output_tail),
        },
        "prover": { "busy": state.busy, "proven": state.proven, "held": state.held.len(), "halted": state.halted },
        "unsettled": unsettled,
        "messages": messages,
        "settlements": settlements,
        "landing": landing,
    })
}

fn message_json(shared: &Shared, index: u64) -> Option<Value> {
    let state = lock(shared);
    let m = state.messages.iter().find(|m| m.index == index)?;
    Some(json!({ "index": m.index, "program": hex(&m.program), "input": hex(&m.input), "output": hex(&m.output) }))
}

/// Post a message with the development key. The operator learns of it as it learns of any: from the chain.
fn post(shared: &Shared, body: &Value) -> Result<Value, String> {
    let settings = &shared.settings;
    let field = |name: &str| -> Result<Vec<u8>, String> {
        let text = body[name].as_str().unwrap_or("");
        let bytes = if body[format!("{name}_hex")].as_bool() == Some(true) {
            chain::unhex(text.trim()).map_err(|error| format!("the {name}: {error}"))?
        } else {
            text.as_bytes().to_vec()
        };
        if bytes.len() > machine::MAX_BYTES {
            return Err(format!("the {name} is {} bytes, and at most {} fit", bytes.len(), machine::MAX_BYTES));
        }
        Ok(bytes)
    };
    let (program, input) = (field("program")?, field("input")?);
    let _one = shared.posting.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let output = Command::new("cast")
        .args(["send", "--rpc-url", &settings.rpc, "--private-key", &settings.post_key, "--json"])
        .args([settings.machine.as_str(), "post(bytes,bytes)", &hex(&program), &hex(&input)])
        .env("FOUNDRY_DISABLE_NIGHTLY_WARNING", "1")
        .output()
        .map_err(|error| format!("cast did not start: {error}"))?;
    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        return Err(format!("the post was not sent: {}", said.lines().last().unwrap_or("").trim()));
    }
    let receipt: Value = serde_json::from_slice(&output.stdout).map_err(|_| "cast returned no receipt".to_string())?;
    if receipt["status"].as_str() != Some("0x1") {
        return Err("the post reverted".to_string());
    }
    Ok(json!({ "tx": receipt["transactionHash"], "block": receipt["blockNumber"], "gas": receipt["gasUsed"] }))
}

/// Ask for a settlement of every message posted so far. A landing that failed with its root proven is sent again.
fn ask(shared: &Arc<Shared>) -> Result<Value, String> {
    let settings = &shared.settings;
    let mut state = lock(shared);
    if state.landing.as_ref().is_some_and(|l| l.stage.under_way()) {
        return Err("a settlement is under way".to_string());
    }
    let Some(settled) = state.settled_step else {
        return Err("the settled configuration is not located yet".to_string());
    };
    if state.halted {
        return Err("the prover has stopped: see the alarm".to_string());
    }
    let retry = std::fs::read_to_string(settings.data.join("landing.json"))
        .ok()
        .and_then(|text| Record::of(&serde_json::from_str(&text).ok()?))
        .filter(|record| state.settled == Some(record.before));
    if let Some(record) = retry {
        state.landing = Some(Landing {
            stage: Stage::Sending,
            target: record.target,
            note: "sending again a root already proven".to_string(),
            sent: 0,
            total: None,
            started: record.started,
            finished: None,
            error: None,
            resumed: true,
            stats: record.stats.clone(),
        });
        let shared = shared.clone();
        std::thread::spawn(move || land(shared, record));
        return Ok(json!({ "resumed": true }));
    }
    // The batch is fixed here: the messages posted now, up to the end of the last.
    let unsettled: Vec<&Msg> = state.messages.iter().filter(|m| m.start + m.steps > settled).collect();
    let (Some(first), Some(last)) = (unsettled.first(), unsettled.last()) else {
        return Err("nothing to settle: every message posted is settled".to_string());
    };
    let stats = Stats { first: first.index, through: last.index, ..Stats::default() };
    let target = last.start + last.steps;
    state.landing = Some(Landing {
        stage: Stage::Leaves,
        target,
        note: "proving the leaves".to_string(),
        sent: 0,
        total: None,
        started: now(),
        finished: None,
        error: None,
        resumed: false,
        stats: stats.clone(),
    });
    say(&format!("asked to settle messages {} to {}", stats.first, stats.through));
    Ok(json!({ "first": stats.first, "through": stats.through }))
}

fn respond(request: tiny_http::Request, status: u16, kind: &str, body: Vec<u8>) {
    let header = |name: &str, value: &str| tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap();
    let response = tiny_http::Response::from_data(body)
        .with_status_code(status)
        .with_header(header("Content-Type", kind))
        .with_header(header("Cache-Control", "no-store"))
        .with_header(header("X-Content-Type-Options", "nosniff"));
    let _ = request.respond(response);
}

fn handle(shared: &Arc<Shared>, mut request: tiny_http::Request) {
    const JSON: &str = "application/json";
    let header = |request: &tiny_http::Request, name: &'static str| {
        request.headers().iter().find(|h| h.field.equiv(name)).map(|h| h.value.as_str().to_string())
    };
    // The page is for this machine only: a request that names another host, or a write that is not the page's
    // own JSON, is someone else's.
    let port = shared.settings.listen.rsplit(':').next().unwrap_or("");
    let host = header(&request, "Host").unwrap_or_default();
    if host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}") {
        return respond(request, 403, "text/plain", b"another host".to_vec());
    }
    let url = request.url().split('?').next().unwrap_or("").to_string();
    let get = *request.method() == tiny_http::Method::Get;
    let post_json = *request.method() == tiny_http::Method::Post
        && header(&request, "Content-Type").is_some_and(|kind| kind.starts_with(JSON));
    let reply = |result: Result<Value, String>| match result {
        Ok(value) => (200, value.to_string()),
        Err(error) => (400, json!({ "error": error }).to_string()),
    };
    match (get, post_json, url.as_str()) {
        (true, _, "/") => {
            let page = match &shared.settings.web {
                Some(path) => std::fs::read_to_string(path).unwrap_or_else(|_| PAGE.to_string()),
                None => PAGE.to_string(),
            };
            respond(request, 200, "text/html; charset=utf-8", page.into_bytes())
        }
        (true, _, "/api/state") => respond(request, 200, JSON, state_json(shared).to_string().into_bytes()),
        (true, _, path) if path.starts_with("/api/message/") => {
            match path["/api/message/".len()..].parse().ok().and_then(|index| message_json(shared, index)) {
                Some(value) => respond(request, 200, JSON, value.to_string().into_bytes()),
                None => respond(request, 404, JSON, b"{\"error\":\"no such message\"}".to_vec()),
            }
        }
        (_, true, "/api/post") => {
            let mut text = String::new();
            let read = request.as_reader().take(1 << 20).read_to_string(&mut text);
            let body = read.ok().and_then(|_| serde_json::from_str::<Value>(&text).ok());
            let (status, body) = reply(body.ok_or_else(|| "the request is no JSON".to_string()).and_then(|b| post(shared, &b)));
            respond(request, status, JSON, body.into_bytes())
        }
        (_, true, "/api/settle") => {
            let (status, body) = reply(ask(shared));
            respond(request, status, JSON, body.into_bytes())
        }
        _ => respond(request, 404, "text/plain", b"nothing here".to_vec()),
    }
}

// ---------------------------------------------------------------------------------------------------------------

fn address_of(key: &str) -> Result<String, String> {
    let output = Command::new("cast")
        .args(["wallet", "address", "--private-key", key])
        .env("FOUNDRY_DISABLE_NIGHTLY_WARNING", "1")
        .output()
        .map_err(|error| format!("cast did not start: {error}"))?;
    let address = String::from_utf8_lossy(&output.stdout).trim().to_lowercase();
    if !output.status.success() || address.len() != 42 {
        return Err("a key gives no address".to_string());
    }
    Ok(address)
}

fn settings() -> Result<Settings, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().position(|arg| arg == name).and_then(|at| args.get(at + 1)).cloned();
    let rpc_url = flag("--rpc").ok_or("--rpc <url> is missing")?;
    let machine = flag("--machine").ok_or("--machine <address> is missing")?.to_lowercase();
    let address: [u8; 20] = chain::unhex(&machine)?.try_into().map_err(|_| "--machine is no address")?;
    let key = |name: &str| std::env::var(name).map_err(|_| format!("{name} is not in the environment"));
    let (land_key, post_key) = (key("LAND_KEY")?, key("POST_KEY")?);
    let (lander, poster) = (address_of(&land_key)?, address_of(&post_key)?);
    if lander == poster {
        return Err("LAND_KEY and POST_KEY are one key: a post in the middle of a landing would take its nonce".to_string());
    }
    let rpc = Rpc::new(&rpc_url);
    let chain_id = rpc.chain_id()?;
    let plan = Plan {
        leaf_steps: flag("--leaf-steps").map_or(Ok(2048), |n| n.parse().map_err(|_| "--leaf-steps is no number"))?,
        join_root: true,
        ..Plan::default()
    };

    // The guest this operator proves with must be the one the machine pins, and the domain the one it states.
    say("compiling the guest");
    settle::init();
    let program = tree::commitment(plan.program_rate);
    let pinned = rpc.call_word(&machine, "programRoot()").map_err(|error| format!("no machine at {machine}: {error}"))?;
    if pinned != program.root || rpc.call_word(&machine, "iv()")? != program.fiat_shamir_iv {
        return Err(format!(
            "the machine at {machine} pins another program than this operator proves: deploy a machine for {}",
            hex(&program.root)
        ));
    }
    let domain = machine::domain(chain_id, &address);
    if rpc.call_word(&machine, "domain()")? != domain {
        return Err("the machine states another domain than its chain and address give".to_string());
    }
    let verifier = hex(&rpc.call_word(&machine, "verifier()")?[12..]);
    let guest = tree::unified_guest();
    Ok(Settings {
        rpc: rpc_url,
        machine,
        verifier,
        from_block: flag("--from-block").map_or(Ok(0), |n| n.parse().map_err(|_| "--from-block is no number"))?,
        listen: flag("--listen").unwrap_or_else(|| "127.0.0.1:18550".to_string()),
        data: std::path::absolute(flag("--data").unwrap_or_else(|| "artifacts/operator".to_string())).map_err(|e| e.to_string())?,
        contracts: PathBuf::from(flag("--contracts").unwrap_or_else(|| "contracts".to_string())),
        land_key,
        post_key,
        lander,
        poster,
        chain_id,
        domain,
        plan,
        web: std::env::var("OPERATOR_WEB").ok().map(PathBuf::from),
        instructions: guest.code_len(),
        program_root: program.root,
        posted: chain::topic("Posted(uint256,bytes32,bytes,bytes)"),
        settled: chain::topic("Settled(bytes32,bytes32,bytes32)"),
    })
}

fn kept_from(path: &Path) -> HashMap<u64, (u64, u64, f64)> {
    let Some(Value::Object(all)) = std::fs::read_to_string(path).ok().and_then(|text| serde_json::from_str(&text).ok()) else {
        return HashMap::new();
    };
    all.iter()
        .filter_map(|(index, kept)| Some((index.parse().ok()?, (kept[0].as_u64()?, kept[1].as_u64()?, kept[2].as_f64()?))))
        .collect()
}

fn stats_from(path: &Path) -> HashMap<Word, Stats> {
    let Some(Value::Object(all)) = std::fs::read_to_string(path).ok().and_then(|text| serde_json::from_str(&text).ok()) else {
        return HashMap::new();
    };
    all.iter().filter_map(|(after, stats)| Some((chain::unhex_word(after).ok()?, Stats::of(stats)))).collect()
}

fn main() {
    let settings = match settings() {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("operator: {error}");
            std::process::exit(1);
        }
    };
    if !settings.listen.starts_with("127.0.0.1:") {
        eprintln!("operator: it signs with development keys and listens on 127.0.0.1 only");
        std::process::exit(1);
    }
    std::fs::create_dir_all(&settings.data).expect("the data directory");
    let server = match tiny_http::Server::http(&settings.listen) {
        Ok(server) => Arc::new(server),
        Err(error) => {
            eprintln!("operator: cannot listen on {}: {error}", settings.listen);
            std::process::exit(1);
        }
    };
    say(&format!("machine {} on chain {}, page at http://{}/", settings.machine, settings.chain_id, settings.listen));
    let state = State {
        stats: stats_from(&settings.data.join("settlements.json")),
        kept: kept_from(&settings.data.join("proving.json")),
        ..State::default()
    };
    let shared = Arc::new(Shared { settings, state: Mutex::new(state), posting: Mutex::new(()) });
    {
        let shared = shared.clone();
        std::thread::spawn(move || watch(shared));
    }
    {
        let shared = shared.clone();
        std::thread::spawn(move || prove(shared));
    }
    let mut servers = Vec::new();
    for _ in 0..4 {
        let (shared, server) = (shared.clone(), server.clone());
        servers.push(std::thread::spawn(move || {
            while let Ok(request) = server.recv() {
                handle(&shared, request);
            }
        }));
    }
    for server in servers {
        let _ = server.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(byte: u8) -> Word {
        [byte; 32]
    }

    /// A settlement where the held leaves start moves nothing; one where no held leaf ends starts the prover again
    /// from it.
    #[test]
    fn a_settlement_off_the_held_leaves_starts_the_prover_again() {
        let mut state = State::default();
        settle_at(&mut state, word(1), 0);
        assert_eq!((state.epoch, state.base, state.settled_step), (0, 0, Some(0)));
        state.proven = 40;
        settle_at(&mut state, word(2), 25);
        assert_eq!((state.epoch, state.base, state.proven, state.settled_step), (1, 25, 25, Some(25)));
        // The same word again changes nothing.
        settle_at(&mut state, word(2), 25);
        assert_eq!((state.epoch, state.base), (1, 25));
    }

    /// The settled configuration is found by running the messages, wherever a settlement cut them.
    #[test]
    fn a_settled_configuration_is_found_on_the_replicas_path() {
        let messages = vec![(b"++>+.".to_vec(), Vec::new()), (b",.".to_vec(), b"x".to_vec())];
        let mut machine = Machine::default();
        assert_eq!(locate(&messages, &machine.config.hash()), Some(0));
        for (program, input) in &messages {
            machine.post(Message::new(program, input).unwrap());
        }
        let mut hashes = Vec::new();
        while machine.step().is_some() {
            hashes.push(machine.config.hash());
        }
        assert!(hashes.len() > 8);
        for at in [1, 4, hashes.len()] {
            assert_eq!(locate(&messages, &hashes[at - 1]), Some(at as u64));
        }
        assert_eq!(locate(&messages, &word(9)), None);
    }

    /// A `Posted` log as the contract encodes it, and ones that say less than they claim.
    #[test]
    fn a_posted_log_decodes_or_is_refused() {
        let (program, input) = (b"+[>+<-]>.".to_vec(), vec![7u8; 40]);
        let pad = |bytes: &[u8]| {
            let mut out = vec![0u8; 32];
            out[24..].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(bytes);
            out.resize(32 + bytes.len().div_ceil(32) * 32, 0);
            out
        };
        let offset = |at: u64| {
            let mut out = [0u8; 32];
            out[24..].copy_from_slice(&at.to_be_bytes());
            out
        };
        let mut data = word(0xaa).to_vec();
        data.extend(offset(96));
        data.extend(offset(96 + pad(&program).len() as u64));
        data.extend(pad(&program));
        data.extend(pad(&input));
        let mut index = [0u8; 32];
        index[31] = 5;
        let log = chain::Log { topics: vec![word(0), index], data: data.clone(), block: 1, tx: String::new() };
        let posted = chain::posted(&log).expect("it decodes");
        assert_eq!((posted.index, posted.accumulator, posted.program, posted.input), (5, word(0xaa), program, input));
        // Cut short, or with a length that runs past the end.
        let short = chain::Log { topics: vec![word(0), index], data: data[..data.len() - 33].to_vec(), block: 1, tx: String::new() };
        assert!(chain::posted(&short).is_none());
        let mut long = data;
        long[96 + 31] = 0xff;
        let long = chain::Log { topics: vec![word(0), index], data: long, block: 1, tx: String::new() };
        assert!(chain::posted(&long).is_none());
    }
}
