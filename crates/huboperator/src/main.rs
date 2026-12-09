//! The hub's operator.
//!
//! `huboperator --rpc <url> --hub <address> [--from-block n] [--listen 127.0.0.1:18551] [--data artifacts/hubop]
//!              [--contracts contracts] [--web artifacts/site-live] [--pkg web/pkg]
//!              [--leaf-steps 2048] [--ws 127.0.0.1:18552] [--public-rpc <url>] [--poll-ms 700] [--log-range 2000]
//!              [--confirmations 0]`. Without `--rpc` the node's address is `ETH_RPC_URL`'s.
//!
//! The operator holds no key and pays for nothing: it proves, and a page asks it over a WebSocket (`ws.rs`) for
//! each message's proof and for a settlement's root with the transactions that land it, which the page's own
//! account sends.
//!
//! One process, three jobs, for every machine of a hub at once:
//!
//! - It watches. The hub's logs are its only source: they are fed to a `replica`, which runs the reference
//!   machines (Brainfuck and coins) over what was posted, in the chain's order.
//! - It proves. Each machine's messages are proven as leaves of that machine's own app as they land, and each
//!   leaf is lifted into a node of the hub's proof tree and held.
//! - It lands. Asked to settle, it chains each machine's held nodes into one span, bundles the spans of every
//!   machine with unsettled work under one root, sends that root to the verifier in transactions under the gas
//!   cap, and calls `Hub.settle` once: every machine moves, or none.
//!
//! What a page needs of the machines' state it can rebuild itself from the chain, with the same replica compiled
//! to WebAssembly. The operator adds what only it knows: how far proving has come, and the landing.
//!
//! The keys are development keys and the page has no login: it listens on 127.0.0.1 only.

mod chain;
mod ws;

use chain::Rpc;
use coins::Ledger;
use hubsettle::{NodeProof, Plan, Report};
use machine::{Machine, Message};
use replica::{Body, Replica, Word, hex, unhex, unhex_word};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The machines one settlement moves, at most: `Hub.MAX_STEPS`.
const MAX_STEPS: usize = 16;
/// What the page may ask the chain through the operator.
const READS: [&str; 6] =
    ["eth_chainId", "eth_blockNumber", "eth_getLogs", "eth_call", "eth_getTransactionReceipt", "eth_getBlockByNumber"];

struct Settings {
    rpc: String,
    hub: String,
    verifier: String,
    from_block: u64,
    listen: String,
    /// Where the WebSocket listens: the page's port and one, unless told.
    ws_listen: String,
    /// The node's address as pages are told it: one a browser may ask. The operator's own may hold a provider's
    /// key, and is told to no one.
    public_rpc: Option<String>,
    /// How often the chain is read, how many blocks' logs are asked for at once, and how many blocks behind the
    /// head the operator stays: it cannot take back a log a reorganization removes.
    poll: Duration,
    log_range: u64,
    confirmations: u64,
    data: PathBuf,
    contracts: PathBuf,
    web: PathBuf,
    pkg: PathBuf,
    chain_id: u64,
    plan: Plan,
    program_root: Word,
    instructions: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Waiting for the leaves of the batch's messages.
    Leaves,
    /// Chaining each machine's leaves, bundling the machines and proving the root.
    Closing,
    /// The root's transactions are being worked out, for a page to send.
    Planning,
    /// The root and its transactions are there for whoever asks.
    Ready,
    Done,
    Failed,
}

impl Stage {
    fn name(self) -> &'static str {
        match self {
            Stage::Leaves => "leaves",
            Stage::Closing => "closing",
            Stage::Planning => "planning",
            Stage::Ready => "ready",
            Stage::Done => "done",
            Stage::Failed => "failed",
        }
    }

    fn under_way(self) -> bool {
        matches!(self, Stage::Leaves | Stage::Closing | Stage::Planning)
    }
}

#[derive(Clone, Default)]
struct Stats {
    machines: u64,
    messages: u64,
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
            "machines": self.machines, "messages": self.messages, "leaves": self.leaves, "joins": self.joins,
            "root_cycles": self.root_cycles, "root_bytes": self.root_bytes, "prove_seconds": self.prove_seconds,
            "transactions": self.transactions, "gas": self.gas, "land_seconds": self.land_seconds,
        })
    }

    fn of(value: &Value) -> Self {
        let n = |key: &str| value[key].as_u64().unwrap_or(0);
        let f = |key: &str| value[key].as_f64().unwrap_or(0.0);
        Self {
            machines: n("machines"),
            messages: n("messages"),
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

/// A settlement someone asked for.
struct Landing {
    stage: Stage,
    /// The machines it settles, and how far each: a position in the machine's run.
    steps: Vec<(u64, u64)>,
    note: String,
    sent: u64,
    total: Option<u64>,
    started: u64,
    finished: Option<u64>,
    error: Option<String>,
    resumed: bool,
    stats: Stats,
    /// The root's name, once it is proven.
    id: Option<String>,
}

/// One machine's step of a root on disk.
#[derive(Clone)]
struct Move {
    machine: u64,
    before: Word,
    after: Word,
    target: u64,
}

/// A root proven and written, which a landing sends: kept on disk until the hub holds it or it is of no use.
#[derive(Clone)]
struct Record {
    name: String,
    moves: Vec<Move>,
    start_block: u64,
    started: u64,
    stats: Stats,
}

/// A root with the transactions that land it, as a page is sent them.
struct Prepared {
    record: Record,
    frame: Arc<String>,
}

impl Record {
    fn json(&self) -> Value {
        json!({
            "name": self.name, "start_block": self.start_block, "started": self.started, "stats": self.stats.json(),
            "moves": self.moves.iter().map(|m| json!({
                "machine": m.machine, "before": hex(&m.before), "after": hex(&m.after), "target": m.target,
            })).collect::<Vec<_>>(),
        })
    }

    fn of(value: &Value) -> Option<Self> {
        let moves = value["moves"]
            .as_array()?
            .iter()
            .map(|m| {
                Some(Move {
                    machine: m["machine"].as_u64()?,
                    before: unhex_word(m["before"].as_str()?).ok()?,
                    after: unhex_word(m["after"].as_str()?).ok()?,
                    target: m["target"].as_u64()?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            name: value["name"].as_str()?.to_string(),
            moves,
            start_block: value["start_block"].as_u64()?,
            started: value["started"].as_u64()?,
            stats: Stats::of(&value["stats"]),
        })
    }
}

/// How far proving has come for one machine: what the prover says of it.
#[derive(Clone, Default)]
struct Progress {
    /// The prover stands on the settled configuration, or on nodes that start there.
    anchored: bool,
    /// The position its held nodes reach.
    proven: u64,
    held: usize,
    leaves: u64,
    cycles: u64,
    seconds: f64,
    broken: Option<String>,
}

struct State {
    replica: Replica,
    head: u64,
    synced: bool,
    rpc_error: Option<String>,
    alarm: Option<String>,
    progress: Vec<Progress>,
    busy: Option<String>,
    landing: Option<Landing>,
    /// The landings that ended, the newest last: each a record with what it cost.
    landings: Vec<Value>,
    /// The root a page asked for, with its transactions, until the hub holds it or has moved elsewhere.
    prepared: Option<Prepared>,
}

struct Shared {
    settings: Settings,
    state: Mutex<State>,
    /// One plan at a time: the tool that works a root's transactions out writes them to one place.
    planning: Mutex<()>,
    /// The last plan made again for a page: the root's name, when making it began, and its frame.
    plans: Mutex<Option<(String, Instant, Arc<String>)>>,
    /// A page said it posted: the watcher looks at the chain now.
    nudge: AtomicBool,
}

/// A message that a page may read, without the node's address: an error of the node's, or of the tool that asks
/// it, may quote the address, and a provider's address holds a key.
fn scrub(settings: &Settings, text: &str) -> String {
    let mut out = text.replace(&settings.rpc, "the node");
    // The key is most often the address's last part.
    if let Some(last) = settings.rpc.trim_end_matches('/').rsplit('/').next().filter(|last| last.len() >= 16) {
        out = out.replace(last, "...");
    }
    out
}

fn lock(shared: &Shared) -> MutexGuard<'_, State> {
    shared.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn say(text: &str) {
    let seconds = now() % 86_400;
    println!("[{:02}:{:02}:{:02}] {text}", seconds / 3600, seconds / 60 % 60, seconds % 60);
    let _ = std::io::stdout().flush();
}

// ---------------------------------------------------------------------------------------------------------------
// The watcher.

fn sync(shared: &Shared, rpc: &Rpc) -> Result<(), String> {
    let head = rpc.block_number()?;
    let read_to = head.saturating_sub(shared.settings.confirmations);
    let mut from = lock(shared).replica.next_block.max(shared.settings.from_block);
    while from <= read_to {
        let to = (from + shared.settings.log_range - 1).min(read_to);
        let logs = rpc.logs(&shared.settings.hub, from, to)?;
        let mut state = lock(shared);
        let (machines, messages) = (state.replica.machines.len(), state.replica.timeline.len());
        for log in &logs {
            state.replica.take_rpc_log(log)?;
        }
        state.replica.scanned_to(to + 1);
        for followed in &state.replica.machines[machines..] {
            match followed.kind() {
                Some(kind) => say(&format!("machine {}: {kind}", followed.index)),
                None => say(&format!("machine {} is not followed", followed.index)),
            }
        }
        for (machine, index) in &state.replica.timeline[messages..] {
            say(&format!("machine {machine}: message {index} posted"));
        }
        from = to + 1;
    }
    let mut state = lock(shared);
    state.head = head;
    state.alarm = state.replica.machines.iter().find_map(|followed| {
        followed.alarm.as_ref().map(|alarm| format!("machine {}: {alarm}", followed.index))
    });
    Ok(())
}

fn watch(shared: Arc<Shared>) {
    let rpc = Rpc::new(&shared.settings.rpc);
    let mut first = true;
    loop {
        match sync(&shared, &rpc) {
            Ok(()) => {
                if first {
                    first = false;
                    pick_up(&shared, &rpc);
                }
                {
                    let mut state = lock(&shared);
                    state.synced = true;
                    state.rpc_error = None;
                }
                ws::settlement_seen(&shared);
            }
            Err(error) => lock(&shared).rpc_error = Some(scrub(&shared.settings, &error)),
        }
        // A page that says it posted brings the next read forward, and never closer than a second to the last:
        // any page can say so as often as it likes, and the node's answers may be metered.
        let read = Instant::now();
        let floor = shared.settings.poll.min(Duration::from_secs(1));
        while read.elapsed() < shared.settings.poll {
            if read.elapsed() >= floor && shared.nudge.swap(false, Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The prover.

enum Engine {
    Brainfuck(Box<Machine>),
    Coins(Box<Ledger>),
}

/// One machine's prover: the reference machine it proves from, and the nodes it holds.
struct Prover {
    engine: Engine,
    /// The messages the engine has been given, and the position their end is at.
    fed: usize,
    fed_end: u64,
    /// Where the engine stands.
    at: u64,
    /// Where the held nodes start: the settled position they were anchored at.
    base: u64,
    /// Nodes of consecutive spans from `base`, each with the position it ends at: a node a message, or the span
    /// a settlement joined some into.
    held: Vec<(NodeProof, u64)>,
    /// The messages given to the engine and not yet wholly proven, the one being proven first: its index, where
    /// it ends, and whether it is proven from its first micro-step (it is not, if the hub was settled inside it).
    bounds: VecDeque<(u64, u64, bool)>,
    /// The leaves proven so far of the message being proven, lifted: joined into its one node when it ends.
    parts: Vec<NodeProof>,
    broken: Option<String>,
}

/// A message as a prover takes it: its two streams, its index, and where it starts and ends in the machine's run.
struct Fed {
    first: Vec<u8>,
    second: Vec<u8>,
    index: u64,
    start: u64,
    end: u64,
}

/// A machine's messages from one on.
fn feed(shared: &Shared, machine: usize, from: usize) -> Vec<Fed> {
    let state = lock(shared);
    match &state.replica.machines[machine].body {
        Body::Brainfuck(body) => body
            .messages
            .iter()
            .skip(from)
            .map(|m| Fed { first: m.program.clone(), second: m.input.clone(), index: m.index, start: m.start, end: m.start + m.steps })
            .collect(),
        Body::Coins(body) => body
            .messages
            .iter()
            .skip(from)
            .map(|m| Fed { first: m.first.clone(), second: m.second.clone(), index: m.index, start: m.index, end: m.index + 1 })
            .collect(),
        Body::Skipped(_) => Vec::new(),
    }
}

impl Prover {
    /// A prover standing where the hub is settled: the reference run that far, proving nothing.
    fn at(shared: &Shared, machine: usize, coins: bool, position: u64, settled: &Word, domain: &Word) -> Self {
        let messages = feed(shared, machine, 0);
        let mut prover = Self {
            engine: Engine::Coins(Box::default()),
            fed: 0,
            fed_end: 0,
            at: position,
            base: position,
            held: Vec::new(),
            bounds: VecDeque::new(),
            parts: Vec::new(),
            broken: None,
        };
        let stands = if coins {
            let mut ledger = Ledger::default();
            for message in messages.iter().take(position as usize) {
                ledger.consume(domain, &message.first, &message.second);
            }
            (prover.fed, prover.fed_end) = (position as usize, position);
            let stands = ledger.configuration();
            prover.engine = Engine::Coins(Box::new(ledger));
            stands
        } else {
            let mut machine = Machine::default();
            for message in &messages {
                if message.start >= position {
                    break;
                }
                match Message::new(&message.first, &message.second) {
                    Ok(posted) => machine.post(posted),
                    Err(_) => prover.broken = Some("a message is longer than a message may be".to_string()),
                }
                (prover.fed, prover.fed_end) = (prover.fed + 1, message.end);
                // Settled inside this message: what is left of it is proven, and is no proof of the whole.
                if message.end > position {
                    prover.bounds.push_back((message.index, message.end, false));
                }
            }
            machine.run(position);
            let stands = machine.config.hash();
            prover.engine = Engine::Brainfuck(Box::new(machine));
            stands
        };
        if stands != *settled {
            prover.broken = Some("the reference does not reach the settled configuration".to_string());
        }
        prover
    }
}

fn tell(shared: &Shared, machine: usize, prover: &Prover, leaf: Option<(u64, f64)>) {
    let mut state = lock(shared);
    if state.progress.len() <= machine {
        state.progress.resize_with(machine + 1, Progress::default);
    }
    let progress = &mut state.progress[machine];
    progress.anchored = true;
    progress.proven = prover.at;
    progress.held = prover.held.len();
    progress.broken = prover.broken.clone();
    if let Some((cycles, seconds)) = leaf {
        progress.leaves += 1;
        progress.cycles += cycles;
        progress.seconds += seconds;
    }
}

/// What became of a look for a kept proof of a machine's next message.
enum Kept {
    /// None is kept, or what is kept is no proof of this message here: the message is proven.
    None,
    /// The proof is this message's: it is held, and the engine stands after the message.
    Taken,
    /// The proof passed every check that could be made before the engine ran the message, and the engine did not
    /// arrive where it says. Its file is gone; the engine is past the message and proves nothing of it.
    Spoiled,
}

/// Look for a proof an earlier run kept of the next message, and take it if it is that message's proof here.
/// A file is believed for nothing but what is checked: it must claim this machine's app and domain, start at the
/// configuration the reference stands at, consume the inbox up to the accumulator the chain logged for the
/// message, verify, and end at the configuration the reference reaches by running the message.
fn kept(shared: &Shared, machine: usize, p: &mut Prover, domain: &Word, limit: u64) -> Kept {
    if !p.parts.is_empty() {
        return Kept::None;
    }
    // The message, from the chain: its index, where it starts and ends, its streams, its accumulator, its app.
    let found = {
        let state = lock(shared);
        let followed = &state.replica.machines[machine];
        let apps = &state.replica.settings;
        match (&p.engine, &followed.body) {
            (Engine::Brainfuck(_), Body::Brainfuck(body)) => p
                .bounds
                .front()
                .filter(|bound| bound.2)
                .and_then(|bound| body.messages.iter().find(|m| m.index == bound.0))
                .filter(|m| m.start == p.at)
                .map(|m| (m.index, m.start + m.steps, Vec::new(), Vec::new(), m.accumulator, apps.brainfuck)),
            (Engine::Coins(_), Body::Coins(body)) => body
                .messages
                .get(p.fed)
                .filter(|m| m.index < limit)
                .map(|m| (m.index, m.index + 1, m.first.clone(), m.second.clone(), m.accumulator, apps.coins)),
            _ => None,
        }
    };
    let Some((index, end, first, second, accumulator, app)) = found else { return Kept::None };
    let stands = match &p.engine {
        Engine::Brainfuck(engine) => engine.config.hash(),
        Engine::Coins(engine) => engine.configuration(),
    };
    let Some(node) = ws::kept_node(shared, machine as u64, index) else { return Kept::None };
    let hubsettle::Claim::One { program, domain: claimed, ends } = &node.claim else { return Kept::None };
    if *program != app || claimed != domain || ends.before != stands || ends.inbox != accumulator {
        return Kept::None;
    }
    if !std::panic::catch_unwind(|| node.verify()).unwrap_or(false) {
        return Kept::None;
    }
    let arrives = match &mut p.engine {
        Engine::Brainfuck(engine) => {
            let ran = engine.run(end - p.at);
            (ran == end - p.at).then(|| engine.config.hash())
        }
        Engine::Coins(engine) => {
            engine.consume(domain, &first, &second);
            Some(engine.configuration())
        }
    };
    if arrives != Some(ends.after) {
        say(&format!("machine {machine}: the proof kept of message {index} is not of this message: it is proven again"));
        ws::forget(shared, machine as u64, index);
        return Kept::Spoiled;
    }
    match &p.engine {
        Engine::Brainfuck(_) => {
            p.bounds.pop_front();
        }
        Engine::Coins(_) => (p.fed, p.fed_end) = (p.fed + 1, end),
    }
    p.at = end;
    p.held.push((node, end));
    say(&format!("machine {machine}: message {index} was proven by an earlier run: its proof is taken"));
    Kept::Taken
}

/// Move one machine's prover on by at most one leaf. Returns whether it did anything.
fn advance(shared: &Shared, machine: usize, prover: &mut Option<Prover>) -> bool {
    let plan = &shared.settings.plan;
    // What the chain says of the machine, and what a landing under way asks of it.
    let (coins, position, settled, domain, limit) = {
        let state = lock(shared);
        if !state.synced {
            return false;
        }
        let followed = &state.replica.machines[machine];
        let Some(position) = followed.position else { return false };
        let limit = match &state.landing {
            // A landing's machines are proven as far as it settles them, and no further until it has its root:
            // where a span must end is where a leaf must. The other machines wait.
            Some(landing) if landing.stage == Stage::Leaves => match landing.steps.iter().find(|s| s.0 == machine as u64) {
                Some(step) => step.1,
                None => return false,
            },
            Some(landing) if landing.stage == Stage::Closing => return false,
            _ => u64::MAX,
        };
        (matches!(followed.body, Body::Coins(_)), position, followed.settled, followed.domain, limit)
    };

    // Stand where the hub is settled: on the nodes held, if one of them ends there, or afresh.
    let stale = match prover {
        None => true,
        Some(p) if p.base == position => false,
        Some(p) => match p.held.iter().position(|held| held.1 == position) {
            Some(through) => {
                p.held.drain(..=through);
                p.base = position;
                tell(shared, machine, p, None);
                false
            }
            None => true,
        },
    };
    if stale {
        let fresh = Prover::at(shared, machine, coins, position, &settled, &domain);
        if let Some(error) = &fresh.broken {
            say(&format!("machine {machine}: {error}"));
        }
        tell(shared, machine, &fresh, None);
        *prover = Some(fresh);
        return true;
    }
    let p = prover.as_mut().unwrap();
    if p.broken.is_some() {
        return false;
    }

    // Give the Brainfuck engine the messages posted since, as far as the limit.
    if let Engine::Brainfuck(engine) = &mut p.engine {
        for message in feed(shared, machine, p.fed) {
            if message.start >= limit {
                break;
            }
            let Ok(posted) = Message::new(&message.first, &message.second) else {
                say(&format!("machine {machine}: message {} is longer than a message may be", message.index));
                p.broken = Some("a message is longer than a message may be".to_string());
                tell(shared, machine, p, None);
                return true;
            };
            engine.post(posted);
            (p.fed, p.fed_end) = (p.fed + 1, message.end);
            p.bounds.push_back((message.index, message.end, true));
        }
    }

    // The next message, if none of it is proven yet: a proof of it kept by an earlier run is taken in the place
    // of proving it again.
    match kept(shared, machine, p, &domain, limit) {
        Kept::Taken => {
            tell(shared, machine, p, None);
            return true;
        }
        Kept::Spoiled => {
            // The engine has moved, and not as the proof kept says: stand afresh, and prove the message.
            *prover = None;
            return true;
        }
        Kept::None => {}
    }

    // Prove one leaf of what the engine has. A leaf holds micro-steps of one message only, so that each message
    // ends in a node of its own. The provers stop by panicking when a witness is not what they expect: that stops
    // this machine's proving and no other's.
    let began = Instant::now();
    let mut report = Report::default();
    let said = |note: String| lock(shared).busy = Some(note);
    let step = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Option<Result<NodeProof, String>> {
        match &mut p.engine {
            Engine::Brainfuck(engine) => {
                if p.at >= p.fed_end {
                    return None;
                }
                let leaf = machine::witness::leaf_cut(engine, plan.leaf_steps, plan.leaf_weight, true);
                if leaf.steps == 0 {
                    return None;
                }
                said(format!("machine {machine}: a leaf of {} micro-steps", leaf.steps));
                p.at += leaf.steps;
                Some(hubsettle::brainfuck_node(&domain, leaf, plan, &mut report))
            }
            Engine::Coins(engine) => {
                let message = feed(shared, machine, p.fed).into_iter().next().filter(|message| message.start < limit)?;
                said(format!("machine {machine}: message {}", message.index));
                let leaf = coinsapp::witness::leaf(engine, &domain, &[(message.first, message.second)]);
                p.fed += 1;
                (p.fed_end, p.at) = (p.fed as u64, p.fed as u64);
                p.bounds.push_back((message.index, message.end, true));
                let ends = hubsettle::Ends { before: leaf.before, after: leaf.after, inbox: leaf.inbox };
                Some(hubsettle::lifted(coinsapp::app(), &domain, ends, leaf.streams, plan, &mut report))
            }
        }
    }));
    let node = match step {
        Ok(None) => return false,
        Ok(Some(Ok(node))) => Some(node),
        Ok(Some(Err(error))) => {
            say(&format!("machine {machine}: a leaf did not prove: {error}"));
            p.broken = Some(format!("a leaf did not prove: {error}"));
            None
        }
        Err(_) => {
            say(&format!("machine {machine}: the prover stopped on a message"));
            p.broken = Some("the prover stopped on a message: see the operator's log".to_string());
            None
        }
    };
    if let Some(node) = node {
        p.parts.push(node);
        // The message's last micro-step is proven: its leaves are one node, which is the message's proof.
        if let Some(&(index, end, whole)) = p.bounds.front().filter(|bound| bound.1 == p.at) {
            let parts = std::mem::take(&mut p.parts);
            let joined = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                hubsettle::chain_down(parts, plan, &mut report, &mut |_| ())
            }));
            match joined {
                Ok(node) => {
                    p.bounds.pop_front();
                    if whole {
                        ws::publish(shared, machine as u64, index, &node);
                    }
                    p.held.push((node, end));
                }
                Err(_) => p.broken = Some("a message's leaves did not join: see the operator's log".to_string()),
            }
        }
    }
    let cycles: usize = report.proofs.iter().map(|proof| proof.1).sum();
    tell(shared, machine, p, Some((cycles as u64, began.elapsed().as_secs_f64())));
    lock(shared).busy = None;
    true
}

fn fail(shared: &Shared, error: String) {
    say(&format!("landing failed: {error}"));
    let error = scrub(&shared.settings, &error);
    let mut state = lock(shared);
    state.busy = None;
    if let Some(landing) = &mut state.landing {
        landing.stage = Stage::Failed;
        landing.error = Some(error);
        landing.finished = Some(now());
    }
}

/// Once every machine of a landing is proven as far as it settles: chain each machine's nodes into its span,
/// bundle the spans, prove the root, and make it ready for a page to send. Returns whether it did anything.
fn close(shared: &Arc<Shared>, provers: &mut [Option<Prover>]) -> bool {
    let settings = &shared.settings;
    let plan = &settings.plan;
    // Each machine of the landing is settled that far already (by someone else), ready, or not yet.
    let mut ready = Vec::new();
    {
        let state = lock(shared);
        let Some(landing) = state.landing.as_ref().filter(|landing| landing.stage == Stage::Leaves) else { return false };
        for (machine, target) in &landing.steps {
            let followed = &state.replica.machines[*machine as usize];
            if followed.position.is_some_and(|position| position >= *target) {
                continue;
            }
            let Some(prover) = provers.get(*machine as usize).and_then(Option::as_ref) else { return false };
            if let Some(error) = &prover.broken {
                let error = format!("machine {machine} cannot be proven: {error}");
                drop(state);
                fail(shared, error);
                return true;
            }
            if Some(prover.base) != followed.position {
                return false;
            }
            match prover.held.iter().position(|held| held.1 == *target) {
                Some(through) => ready.push((*machine, *target, through)),
                None => return false,
            }
        }
    }
    if ready.is_empty() {
        fail(shared, "every machine of the batch was settled by someone else first".to_string());
        return true;
    }
    {
        let mut state = lock(shared);
        state.busy = Some("the chains, the bundle and the root of a settlement".to_string());
        if let Some(landing) = &mut state.landing {
            landing.stage = Stage::Closing;
            landing.note = "joining the leaves".to_string();
        }
    }
    let began = Instant::now();
    let mut report = Report::default();
    let mut leaves = 0;
    // The provers' own code stops by panicking when a proof it expects does not come: that ends this landing,
    // and leaves the nodes held as they were.
    let proven = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (mut spans, mut steps) = (Vec::new(), Vec::new());
        for (machine, target, through) in &ready {
            let prover = provers[*machine as usize].as_mut().unwrap();
            let nodes: Vec<NodeProof> = prover.held[..=*through].iter().map(|held| held.0.clone()).collect();
            leaves += nodes.len();
            let span = hubsettle::chain_down(nodes, plan, &mut report, &mut |note| {
                if let Some(landing) = &mut lock(shared).landing {
                    landing.note = format!("machine {machine}: {note}");
                }
            });
            // The span is held in the place of the nodes it joins: a landing that fails is sent again, or joined
            // with what came after, without proving them twice.
            prover.held.splice(..=*through, [(span.clone(), *target)]);
            steps.push(hubsettle::step(*machine, &span));
            spans.push(span);
        }
        if let Some(landing) = &mut lock(shared).landing {
            landing.note = format!("the root over {} machines", spans.len());
        }
        let root = hubsettle::root(&spans, plan, &mut report);
        (root, steps)
    }));
    let Ok((root, steps)) = proven else {
        fail(shared, "a proof of the settlement did not come: see the operator's log".to_string());
        return true;
    };
    if let Err(error) = root.verify(&hub::commitment(plan.program_rate)) {
        fail(shared, format!("the root does not verify: {error:?}"));
        return true;
    }
    let name = format!("root-{}", &hex(&keccak256::hash(&root.public_input()))[2..18]);
    let roots = settings.data.join("roots");
    let written = std::fs::create_dir_all(&roots)
        .and_then(|()| std::fs::write(roots.join(format!("{name}.proof")), &root.proof))
        .and_then(|()| std::fs::write(roots.join(format!("{name}.land.json")), hubsettle::landing_json(&root, &steps)));
    if let Err(error) = written {
        fail(shared, format!("the root could not be written: {error}"));
        return true;
    }
    let of = |kind: &'static str| report.proofs.iter().filter(move |proof| proof.0 == kind);
    let record = {
        let mut state = lock(shared);
        state.busy = None;
        let head = state.head;
        let Some(landing) = &mut state.landing else { return true };
        landing.stats.leaves = leaves as u64;
        landing.stats.joins = of("chain").count() as u64 + of("bundle").count() as u64;
        landing.stats.root_cycles = of("root").map(|proof| proof.1 as u64).sum();
        landing.stats.root_bytes = root.proof.len() as u64;
        landing.stats.prove_seconds = began.elapsed().as_secs_f64();
        landing.stage = Stage::Planning;
        landing.note = "planning the transactions".to_string();
        landing.id = Some(name.clone());
        Record {
            name,
            moves: steps
                .iter()
                .zip(&ready)
                .map(|(step, (machine, target, _))| Move {
                    machine: *machine,
                    before: step.ends.before,
                    after: step.ends.after,
                    target: *target,
                })
                .collect(),
            start_block: head,
            started: landing.started,
            stats: landing.stats.clone(),
        }
    };
    say(&format!(
        "root proven over {} machines: {} leaves, {} joins, root {} cycles, {} bytes, {:.1} s",
        record.moves.len(),
        record.stats.leaves,
        record.stats.joins,
        record.stats.root_cycles,
        record.stats.root_bytes,
        record.stats.prove_seconds
    ));
    let _ = std::fs::write(settings.data.join("landing.json"), record.json().to_string());
    let shared = shared.clone();
    std::thread::spawn(move || ws::prepare(shared, record));
    true
}

fn prove(shared: Arc<Shared>) {
    let mut provers: Vec<Option<Prover>> = Vec::new();
    loop {
        let count = lock(&shared).replica.machines.len();
        provers.resize_with(count, || None);
        let mut worked = false;
        for (machine, prover) in provers.iter_mut().enumerate() {
            worked |= advance(&shared, machine, prover);
        }
        worked |= close(&shared, &mut provers);
        if !worked {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Roots on the chain.

/// The configuration the hub holds for a machine.
fn held_by_hub(rpc: &Rpc, hub: &str, machine: u64) -> Result<Word, String> {
    let words = rpc.call(hub, "machines(uint256)", &[machine])?;
    words.get(32..64).and_then(|word| word.try_into().ok()).ok_or_else(|| "the hub returned no machine".to_string())
}

fn hub_stands(rpc: &Rpc, hub: &str, record: &Record, after: bool) -> bool {
    record.moves.iter().all(|m| held_by_hub(rpc, hub, m.machine).ok() == Some(if after { m.after } else { m.before }))
}

fn resumed(record: &Record, note: &str) -> Landing {
    Landing {
        stage: Stage::Planning,
        steps: record.moves.iter().map(|m| (m.machine, m.target)).collect(),
        note: note.to_string(),
        sent: 0,
        total: None,
        started: record.started,
        finished: None,
        error: None,
        resumed: true,
        stats: record.stats.clone(),
        id: Some(record.name.clone()),
    }
}

/// At start: a root a page asked for, which the last run left, is made ready again.
fn pick_up(shared: &Arc<Shared>, rpc: &Rpc) {
    let settings = &shared.settings;
    let path = settings.data.join("landing.json");
    let Some(record) = std::fs::read_to_string(&path).ok().and_then(|text| Record::of(&serde_json::from_str(&text).ok()?)) else {
        let _ = std::fs::remove_file(&path);
        return;
    };
    let proven = settings.data.join("roots").join(format!("{}.proof", record.name)).exists();
    if !hub_stands(rpc, &settings.hub, &record, true) && hub_stands(rpc, &settings.hub, &record, false) && proven {
        say("picking up a root a previous run left");
        lock(shared).landing = Some(resumed(&record, "picked up after a restart"));
        let shared = shared.clone();
        std::thread::spawn(move || ws::prepare(shared, record));
    } else {
        let _ = std::fs::remove_file(&path);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The API.

/// Where a message of the timeline starts and ends in its machine's run.
fn span_of(entry: &Value) -> (u64, u64) {
    match entry["kind"].as_str() {
        Some("brainfuck") => {
            let start = entry["start"].as_u64().unwrap_or(0);
            (start, start + entry["steps"].as_u64().unwrap_or(0))
        }
        _ => {
            let index = entry["index"].as_u64().unwrap_or(0);
            (index, index + 1)
        }
    }
}

fn status_of(state: &State, machine: u64, start: u64, end: u64) -> &'static str {
    let Some(position) = state.replica.machines.get(machine as usize).and_then(|followed| followed.position) else {
        return "posted";
    };
    if position >= end {
        return "settled";
    }
    let settling = state.landing.as_ref().is_some_and(|landing| {
        landing.stage == Stage::Closing && landing.steps.iter().any(|s| s.0 == machine && end <= s.1)
    });
    if settling {
        return "settling";
    }
    match state.progress.get(machine as usize) {
        Some(progress) if progress.anchored && progress.broken.is_none() && progress.proven >= end => "proven",
        Some(progress) if progress.anchored && progress.broken.is_none() && progress.proven >= start => "proving",
        _ => "posted",
    }
}

/// The state: under `hub`, every machine, the messages in the chain's order and the landings (what the replica
/// holds, with what only the operator knows added: each machine's proving, each message's status); beside it,
/// the chain as the operator sees it, the landing under way or last ended, and its limits.
fn state_json(shared: &Shared) -> Value {
    let settings = &shared.settings;
    let state = lock(shared);
    let mut hub = state.replica.state();
    for (machine, progress) in hub["machines"].as_array_mut().into_iter().flatten().zip(&state.progress) {
        machine["prover"] = json!({
            "anchored": progress.anchored, "proven": progress.proven, "held": progress.held, "leaves": progress.leaves,
            "cycles": progress.cycles, "seconds": progress.seconds, "broken": progress.broken,
        });
    }
    for entry in hub["timeline"].as_array_mut().into_iter().flatten() {
        let (start, end) = span_of(entry);
        entry["status"] = json!(status_of(&state, entry["machine"].as_u64().unwrap_or(0), start, end));
    }
    hub["landings"] = Value::Array(state.landings.clone());
    let unsettled: u64 = state.replica.machines.iter().map(replica::Followed::unsettled).sum();
    hub["unsettled"] = json!(unsettled);
    let landing = state.landing.as_ref().map(|l| {
        json!({
            "stage": l.stage.name(), "note": l.note, "sent": l.sent, "total": l.total, "id": l.id,
            "started": l.started, "finished": l.finished, "error": l.error, "resumed": l.resumed,
            "stats": l.stats.json(),
            "steps": l.steps.iter().map(|s| json!({ "machine": s.0, "target": s.1 })).collect::<Vec<_>>(),
            "leaves_proven": l.steps.iter().filter_map(|s| state.progress.get(s.0 as usize)).map(|p| p.held).sum::<usize>(),
        })
    });
    json!({
        "now": now(),
        "chain": {
            "id": settings.chain_id, "rpc": settings.public_rpc, "hub": settings.hub, "verifier": settings.verifier,
            "head": state.head, "scanned": state.replica.next_block.saturating_sub(1),
            "synced": state.synced, "error": state.rpc_error,
            "from_block": settings.from_block,
        },
        "program": { "root": hex(&settings.program_root), "instructions": settings.instructions },
        "limits": {
            "bytes": machine::MAX_BYTES, "budget": machine::BUDGET, "leaf_steps": settings.plan.leaf_steps,
            "coins_leaf": settings.plan.coins_leaf, "machines": MAX_STEPS,
        },
        "alarm": state.alarm,
        "prover": { "busy": state.busy, "halted": state.progress.iter().any(|p| p.broken.is_some()) },
        "landing": landing,
        "hub": hub,
    })
}

/// Ask for a settlement/// Ask for a settlement of every message posted so far, to every machine: the root and its transactions are
/// made ready for a page to send. A root already proven for exactly these messages is not proven again.
fn ask(shared: &Arc<Shared>) -> Result<Value, String> {
    let settings = &shared.settings;
    let mut state = lock(shared);
    if state.landing.as_ref().is_some_and(|l| l.stage.under_way()) {
        return Err("a settlement is under way".to_string());
    }
    if !state.synced {
        return Err("the chain is not read yet".to_string());
    }
    // The batch is fixed here: for each machine with messages not settled, the end of the last one posted now.
    let broken = |machine: u64| state.progress.get(machine as usize).is_some_and(|p| p.broken.is_some());
    let steps: Vec<(u64, u64)> = state
        .replica
        .machines
        .iter()
        .filter(|followed| followed.unsettled() > 0 && !broken(followed.index))
        .filter_map(|followed| Some((followed.index, followed.tip()?)))
        .take(MAX_STEPS)
        .collect();
    let covers = |record: &Record| record.moves.iter().map(|m| (m.machine, m.target)).collect::<Vec<_>>() == steps;
    let stands = |record: &Record| {
        record.moves.iter().all(|m| state.replica.machines.get(m.machine as usize).is_some_and(|f| f.settled == m.before))
    };
    if state.prepared.as_ref().is_some_and(|prepared| covers(&prepared.record) && stands(&prepared.record)) {
        return Ok(json!({ "ready": true }));
    }
    // A root kept from before, if it still covers everything.
    let kept = std::fs::read_to_string(settings.data.join("landing.json"))
        .ok()
        .and_then(|text| Record::of(&serde_json::from_str(&text).ok()?))
        .filter(|record| stands(record) && covers(record));
    if let Some(record) = kept {
        state.landing = Some(resumed(&record, "a root already proven"));
        let shared = shared.clone();
        std::thread::spawn(move || ws::prepare(shared, record));
        return Ok(json!({ "resumed": true }));
    }
    if steps.is_empty() {
        return Err("nothing to settle: every message posted is settled".to_string());
    }
    let messages: u64 = steps.iter().map(|s| state.replica.machines[s.0 as usize].unsettled()).sum();
    let stats = Stats { machines: steps.len() as u64, messages, ..Stats::default() };
    say(&format!("asked to settle {messages} messages of {} machines", steps.len()));
    state.prepared = None;
    state.landing = Some(Landing {
        stage: Stage::Leaves,
        steps: steps.clone(),
        note: "proving the leaves".to_string(),
        sent: 0,
        total: None,
        started: now(),
        finished: None,
        error: None,
        resumed: false,
        stats,
        id: None,
    });
    Ok(json!({ "machines": steps.iter().map(|s| s.0).collect::<Vec<_>>(), "messages": messages }))
}

/// A read of the chain for the page, which a browser may not be let make itself.
fn relay(shared: &Shared, text: &str) -> Result<Value, String> {
    let body: Value = serde_json::from_str(text).map_err(|_| "the request is no JSON".to_string())?;
    let method = body["method"].as_str().ok_or("the request names no method")?;
    if !READS.contains(&method) {
        return Err(format!("{method} is not a read this relays"));
    }
    let result = Rpc::new(&shared.settings.rpc).request(method, body["params"].clone())?;
    Ok(json!({ "jsonrpc": "2.0", "id": body["id"], "result": result }))
}

/// The parts of a request's path that name a file of the page's directory, or `None` for a path that could leave
/// it or reach what is not the page's: an empty part, a part that starts with a dot (`..` among them), a
/// backslash, a colon or a NUL. Nothing is decoded: a percent-encoded dot is a file name no build has.
fn asset_parts(url: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = url.strip_prefix('/')?.split('/').collect();
    let fine = |part: &&str| !part.is_empty() && !part.starts_with('.') && !part.contains(['\\', ':', '\0']);
    parts.iter().all(|part| fine(part)).then_some(parts)
}

/// The file of the page's directory a path names, if it names one and the file is inside the directory once
/// links are followed.
fn asset(root: &std::path::Path, url: &str) -> Option<PathBuf> {
    let path = asset_parts(url)?.iter().fold(root.to_path_buf(), |path, part| path.join(part));
    let (real, root) = (std::fs::canonicalize(path).ok()?, std::fs::canonicalize(root).ok()?);
    (real.starts_with(&root) && real.is_file()).then_some(real)
}

fn content_type(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|extension| extension.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript",
        "css" => "text/css",
        "wasm" => "application/wasm",
        "json" | "map" => "application/json",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "txt" | "ts" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn respond(request: tiny_http::Request, status: u16, kind: &str, body: Vec<u8>) {
    let header = |name: &str, value: &str| tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap();
    let response = tiny_http::Response::from_data(body)
        .with_status_code(status)
        .with_header(header("Content-Type", kind))
        .with_header(header("Cache-Control", "no-store"));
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
    let local = host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}");
    // The node is not lent to another host's pages.
    if !local && request.url() == "/api/rpc" {
        return respond(request, 404, JSON, b"{\"error\":\"reads of the chain are relayed to this machine's pages only\"}".to_vec());
    }
    let url = request.url().split('?').next().unwrap_or("").to_string();
    let get = *request.method() == tiny_http::Method::Get;
    let post_json = *request.method() == tiny_http::Method::Post
        && header(&request, "Content-Type").is_some_and(|kind| kind.starts_with(JSON));
    let mut text = String::new();
    if post_json && request.as_reader().take(1 << 20).read_to_string(&mut text).is_err() {
        return respond(request, 400, JSON, b"{\"error\":\"the request did not arrive\"}".to_vec());
    }
    let file = |path: PathBuf, kind: &str, request: tiny_http::Request| match std::fs::read(path) {
        Ok(bytes) => respond(request, 200, kind, bytes),
        Err(_) => respond(request, 404, "text/plain", b"nothing here".to_vec()),
    };
    match (get, post_json, url.as_str()) {
        (true, _, "/") => file(shared.settings.web.join("index.html"), "text/html; charset=utf-8", request),
        (true, _, "/pkg/replica.js") => file(shared.settings.pkg.join("replica.js"), "text/javascript", request),
        (true, _, "/pkg/replica_bg.wasm") => file(shared.settings.pkg.join("replica_bg.wasm"), "application/wasm", request),
        (true, _, "/pkg/replica.d.ts") => file(shared.settings.pkg.join("replica.d.ts"), "text/plain; charset=utf-8", request),
        // The page's icon if it has one; if not, that is said plainly, so a browser's console stays clean.
        (true, _, "/favicon.ico") => match asset(&shared.settings.web, "/favicon.ico") {
            Some(path) => file(path, "image/x-icon", request),
            None => respond(request, 204, "image/x-icon", Vec::new()),
        },
        (true, _, "/config.json") => {
            // What a page follows, and that an operator is here to ask: a static copy's says there is none.
            let settings = &shared.settings;
            let apps = lock(shared).replica.settings.clone();
            let config = json!({
                "chain": settings.chain_id, "hub": settings.hub, "rpc": settings.public_rpc, "from": settings.from_block,
                "apps": { "brainfuck": hex(&apps.brainfuck), "coins": hex(&apps.coins) }, "operator": true,
                "ws": own_ws(&host, settings),
            });
            respond(request, 200, JSON, config.to_string().into_bytes())
        }
        // What the page suggests, in place of the one it was built with: this operator, and the node it tells pages of.
        (true, _, "/suggestions.json") => {
            let settings = &shared.settings;
            let suggestions = json!({ "rpc": settings.public_rpc.iter().collect::<Vec<_>>(), "operator": [own_ws(&host, settings)] });
            respond(request, 200, JSON, suggestions.to_string().into_bytes())
        }
        (true, _, "/api/state") => respond(request, 200, JSON, state_json(shared).to_string().into_bytes()),
        (true, _, path) if path.starts_with("/api/message/") => {
            // `/api/message/<machine>/<index>`.
            let numbers: Vec<Option<u64>> = path["/api/message/".len()..].split('/').map(|part| part.parse().ok()).collect();
            let found = match numbers[..] {
                [Some(machine), Some(index)] => lock(shared).replica.message(machine, index),
                _ => None,
            };
            match found {
                Some(value) => respond(request, 200, JSON, value.to_string().into_bytes()),
                None => respond(request, 404, JSON, b"{\"error\":\"no such message\"}".to_vec()),
            }
        }
        (_, true, "/api/rpc") => {
            let (status, body) = match relay(shared, &text) {
                Ok(value) => (200, value.to_string()),
                Err(error) => (400, json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32000, "message": error } }).to_string()),
            };
            respond(request, status, JSON, body.into_bytes())
        }
        // Any other file of the page's directory: a built page is its index.html and the files beside it.
        (true, _, path) => match asset(&shared.settings.web, path) {
            Some(found) => {
                let kind = content_type(&found);
                file(found, kind, request)
            }
            None => respond(request, 404, "text/plain", b"nothing here".to_vec()),
        },
        _ => respond(request, 404, "text/plain", b"nothing here".to_vec()),
    }
}

/// This operator's WebSocket, as a page that reached it at `host` reaches it: the host it asked, and the port the
/// WebSocket listens on.
fn own_ws(host: &str, settings: &Settings) -> String {
    format!("ws://{}:{}", host.rsplit_once(':').map_or(host, |h| h.0), settings.ws_listen.rsplit(':').next().unwrap_or(""))
}

// ---------------------------------------------------------------------------------------------------------------

fn settings() -> Result<(Settings, replica::Settings), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().position(|arg| arg == name).and_then(|at| args.get(at + 1)).cloned();
    let number = |name: &str, default: u64| -> Result<u64, String> {
        flag(name).map_or(Ok(default), |n| n.parse().map_err(|_| format!("{name} is no number")))
    };
    let rpc_url = flag("--rpc")
        .or_else(|| std::env::var("ETH_RPC_URL").ok().filter(|url| !url.is_empty()))
        .ok_or("--rpc <url> is missing, and ETH_RPC_URL is not in the environment")?;
    // A node on this machine has no key in its address; any other is told to pages only if it is given as theirs.
    let on_this_machine = ["http://127.0.0.1", "http://localhost", "http://[::1]"].iter().any(|own| rpc_url.starts_with(own));
    let public_rpc = flag("--public-rpc").filter(|url| !url.is_empty()).or_else(|| on_this_machine.then(|| rpc_url.clone()));
    let hub = flag("--hub").ok_or("--hub <address> is missing")?.to_lowercase();
    let address: [u8; 20] = unhex(&hub)?.try_into().map_err(|_| "--hub is no address")?;
    let listen = flag("--listen").unwrap_or_else(|| "127.0.0.1:18551".to_string());
    let ws_listen = match flag("--ws") {
        Some(ws) => ws,
        None => {
            let (host, port) = listen.rsplit_once(':').ok_or("--listen is no host and port")?;
            format!("{host}:{}", port.parse::<u16>().map_err(|_| "--listen has no port")? + 1)
        }
    };
    let rpc = Rpc::new(&rpc_url);
    let chain_id = rpc.chain_id()?;
    let plan = Plan {
        leaf_steps: number("--leaf-steps", 2048)?,
        // A message a leaf: each coins message ends in a node of its own, which is its proof.
        coins_leaf: 1,
        ..Plan::default()
    };

    // The join this operator proves with must be the one the hub pins.
    say("compiling the guests");
    hubsettle::init();
    let program = hub::commitment(plan.program_rate);
    let pinned = rpc.call_word(&hub, "programRoot()").map_err(|error| format!("no hub at {hub}: {error}"))?;
    if pinned != program.root || rpc.call_word(&hub, "iv()")? != program.fiat_shamir_iv {
        return Err(format!(
            "the hub at {hub} pins another program than this operator proves: deploy a hub for {}",
            hex(&program.root)
        ));
    }
    let verifier = hex(&rpc.call_word(&hub, "verifier()")?[12..]);
    let apps = replica::Settings {
        chain_id,
        hub: address,
        brainfuck: hubsettle::brainfuck().id(),
        coins: coinsapp::app().id(),
    };
    let path = |name: &str, default: &str| -> Result<PathBuf, String> {
        std::path::absolute(flag(name).unwrap_or_else(|| default.to_string())).map_err(|e| e.to_string())
    };
    let settings = Settings {
        rpc: rpc_url,
        hub,
        verifier,
        from_block: number("--from-block", 0)?,
        listen,
        ws_listen,
        public_rpc,
        poll: Duration::from_millis(number("--poll-ms", 700)?.max(50)),
        log_range: number("--log-range", 2000)?.max(1),
        confirmations: number("--confirmations", 0)?,
        data: path("--data", "artifacts/hubop")?,
        contracts: path("--contracts", "contracts")?,
        web: path("--web", "artifacts/site-live")?,
        pkg: path("--pkg", "web/pkg")?,
        chain_id,
        plan,
        program_root: program.root,
        instructions: hub::unified_guest().code_len(),
    };
    Ok((settings, apps))
}

fn main() {
    let (settings, apps) = match settings() {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("huboperator: {error}");
            std::process::exit(1);
        }
    };
    let socket = match std::net::TcpListener::bind(&settings.ws_listen) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("huboperator: cannot listen on {}: {error}", settings.ws_listen);
            std::process::exit(1);
        }
    };
    std::fs::create_dir_all(&settings.data).expect("the data directory");
    let server = match tiny_http::Server::http(&settings.listen) {
        Ok(server) => Arc::new(server),
        Err(error) => {
            eprintln!("huboperator: cannot listen on {}: {error}", settings.listen);
            std::process::exit(1);
        }
    };
    say(&format!("hub {} on chain {}, page at http://{}/", settings.hub, settings.chain_id, settings.listen));
    say(&format!("pages ask at ws://{}", settings.ws_listen));
    say(&format!("apps: brainfuck {}, coins {}", hex(&apps.brainfuck), hex(&apps.coins)));
    let landings = std::fs::read_to_string(settings.data.join("landings.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<Vec<Value>>(&text).ok())
        .unwrap_or_default();
    let state = State {
        replica: Replica::new(apps),
        head: 0,
        synced: false,
        rpc_error: None,
        alarm: None,
        progress: Vec::new(),
        busy: None,
        landing: None,
        landings,
        prepared: None,
    };
    let shared = Arc::new(Shared {
        settings,
        state: Mutex::new(state),
        planning: Mutex::new(()),
        plans: Mutex::new(None),
        nudge: AtomicBool::new(false),
    });
    {
        let shared = shared.clone();
        std::thread::spawn(move || ws::listen(shared, socket));
    }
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

    #[test]
    fn a_path_names_a_file_of_the_page_or_nothing() {
        assert_eq!(asset_parts("/_astro/hub.Dx3.js"), Some(vec!["_astro", "hub.Dx3.js"]));
        assert_eq!(asset_parts("/index.html"), Some(vec!["index.html"]));
        for refused in ["", "/", "x", "/..", "/../x", "/a/../b", "/a/./b", "/.env", "/a/.git/config", "//etc/passwd", "/a//b", "/a/", "/a\\b", "/c:/x", "/a\0b"] {
            assert_eq!(asset_parts(refused), None, "{refused:?}");
        }
        // Nothing is decoded, so an encoded way out is only an odd file name.
        assert_eq!(asset_parts("/%2e%2e/x"), Some(vec!["%2e%2e", "x"]));
        // Inside this crate: a file is found, a directory is not one, and a file outside is not reached.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        assert!(asset(root, "/Cargo.toml").is_some());
        assert!(asset(root, "/src").is_none());
        assert!(asset(root, "/src/main.rs").is_some());
        assert!(asset(&root.join("src"), "/Cargo.toml").is_none());
        assert_eq!(content_type(std::path::Path::new("a/b.wasm")), "application/wasm");
        assert_eq!(content_type(std::path::Path::new("a/b.woff2")), "font/woff2");
    }
}
