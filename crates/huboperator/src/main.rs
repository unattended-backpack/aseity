//! The hub's operator.
//!
//! `huboperator --rpc <url> --hub <address> [--from-block n] [--listen 127.0.0.1:18551] [--data artifacts/hubop]
//!              [--contracts contracts] [--web artifacts/site-live] [--pkg web/pkg]
//!              [--leaf-steps 2048] [--ws 127.0.0.1:18552] [--public-rpc <url>] [--poll-ms 700] [--log-range 2000]
//!              [--confirmations 0] [--p2p <multiaddr,...>] [--p2p-external <multiaddr,...>]
//!              [--bootstrap <multiaddr,...>] [--mdns]`. Without `--rpc`
//!              the node's address is `ETH_RPC_URL`'s. Without `--p2p` the operator joins no gossip network.
//!
//! The operator holds no key and pays for nothing: it proves, and a page asks it over a WebSocket (`ws.rs`) for
//! each message's proof and for a settlement's root with the transactions that land it, which the page's own
//! account sends.
//!
//! One process, three jobs, for every machine of a hub at once:
//!
//! - It watches. The hub's logs are its only source: they are fed to a `replica`, which runs the reference
//!   machines (Brainfuck, coins and shielded coins) over what was posted, in the chain's order.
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
mod facts;
mod gossip;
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
    /// How often the pool is sealed into the runs: a message's notes are in its machine's run, its leaf proven,
    /// within that, and a settlement later lands whatever has gathered. None seals only when a settlement is asked.
    seal: Option<Duration>,
    data: PathBuf,
    contracts: PathBuf,
    web: PathBuf,
    pkg: PathBuf,
    chain_id: u64,
    plan: Plan,
    program_root: Word,
    instructions: usize,
    /// The topics' scope: chain, genesis block and hub.
    scope: String,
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
    /// The facts it states, by word: every fact pooled when it was asked for.
    facts: Vec<Word>,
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
    /// The facts the root states, each its program and its fact, in the order the root lists them.
    facts: Vec<(Word, Word)>,
    /// How many of them each part of the root states as one set, in order: a root of one part states one.
    fact_sets: Vec<usize>,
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
            "facts": self.facts.iter().map(|(program, fact)| json!({ "program": hex(program), "fact": hex(fact) })).collect::<Vec<_>>(),
            "fact_sets": self.fact_sets,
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
        // A record from before facts has none.
        let facts = match value["facts"].as_array() {
            None => Vec::new(),
            Some(list) => list
                .iter()
                .map(|f| Some((unhex_word(f["program"].as_str()?).ok()?, unhex_word(f["fact"].as_str()?).ok()?)))
                .collect::<Option<Vec<_>>>()?,
        };
        // A record from before parts states its facts as one set.
        let fact_sets = value["fact_sets"].as_array().map(|sets| sets.iter().filter_map(Value::as_u64).map(|n| n as usize).collect());
        Some(Self {
            name: value["name"].as_str()?.to_string(),
            moves,
            facts,
            fact_sets: fact_sets.unwrap_or_default(),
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
    /// Messages pages handed this operator, not posted to any queue: each waits for the next seal (or settlement
    /// asked for), which takes them into its machine's run after its queued messages, sorted by
    /// `hash(T, commitment)` for the configuration `T` at the run's tip then.
    pool: Vec<Pending>,
    /// Whether the pool a previous run kept has been taken back: until then, the file is not written over.
    restored: bool,
    /// Facts handed to this operator or heard from its peers, each proven by a node, for the next settlement.
    facts: Vec<facts::Held>,
}

/// A message in the pool: its machine, the message, when it came, and how many of the run's messages were settled
/// then (a settlement after that which consumes it takes it out of the pool).
#[derive(Clone)]
struct Pending {
    pub machine: u64,
    pub taken: replica::Taken,
    pub came: u64,
    pub from: usize,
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
    /// A fingerprint of the pool as last written to disk; held while it is written, so two writes never cross.
    kept_pool: Mutex<u64>,
    /// The gossip network, if the operator joined one.
    gossip: Option<gossip::Gossip>,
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
        let logs = rpc.with_stage_calls(&shared.settings.hub, rpc.logs(&shared.settings.hub, from, to)?)?;
        let mut state = lock(shared);
        let (machines, messages) = (state.replica.machines.len(), state.replica.timeline.len());
        let settlements = state.replica.settlements.len();
        for log in &logs {
            state.replica.take_rpc_log(log)?;
        }
        // Facts the hub stated, by whichever operator: they leave the pool.
        let stated = facts::stated_in(&logs);
        if !stated.is_empty() {
            let before = state.facts.len();
            state.facts.retain(|f| !stated.contains(&f.word()));
            if state.facts.len() < before {
                say(&format!("{} pooled facts stated by the hub leave the pool", before - state.facts.len()));
            }
            for word in &stated {
                let _ = std::fs::remove_file(facts::path(shared, word));
            }
        }
        // A settlement moved these machines: what their runs carried past it, never posted, goes back to the pool,
        // to be ordered again from where each now stands, as every other operator orders it.
        // A settlement that consumed what this run held there leaves its tail in place: that order was fixed when
        // it was sealed, and the roots past it may be anchors already.
        let moved: std::collections::BTreeSet<u64> =
            state.replica.settlements[settlements..].iter().filter(|s| !s.agreed).map(|s| s.machine).collect();
        for &machine in &moved {
            let Some(followed) = state.replica.machines.get_mut(machine as usize) else { continue };
            let released = followed.release();
            let from = followed.settled_count;
            if !released.is_empty() {
                say(&format!("machine {machine}: {} messages the settlement did not carry go back to the pool", released.len()));
            }
            for taken in released {
                if !state.pool.iter().any(|p| p.machine == machine && p.taken.commitment == taken.commitment) {
                    state.pool.push(Pending { machine, taken, came: now(), from });
                }
            }
        }
        // A landing still gathering its leaves, for a machine another settlement moved short of where it settles
        // it, would wait for a leaf its run no longer has: it ends, and a page may ask again from where the
        // machine now stands.
        let short = state.landing.as_ref().filter(|landing| landing.stage == Stage::Leaves).and_then(|landing| {
            landing
                .steps
                .iter()
                .find(|(machine, target)| {
                    moved.contains(machine)
                        && state.replica.machines.get(*machine as usize).is_some_and(|f| f.position.is_none_or(|p| p < *target))
                })
                .map(|step| step.0)
        });
        if let Some(machine) = short {
            say(&format!("landing failed: another settlement moved machine {machine} first"));
            state.busy = None;
            if let Some(landing) = &mut state.landing {
                landing.stage = Stage::Failed;
                landing.error = Some(format!("another settlement moved machine {machine} first: ask again"));
                landing.finished = Some(now());
            }
        }
        state.replica.scanned_to(to + 1);
        for followed in &state.replica.machines[machines..] {
            match followed.kind() {
                Some(kind) => {
                    say(&format!("machine {}: {kind}", followed.index));
                    if let Some(gossip) = &shared.gossip {
                        gossip.follow(followed.index);
                    }
                }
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
    // A message a settlement consumed since it came, or one the queue now holds, leaves the pool: another
    // operator's settlement may have carried what this one never asked to settle. So does a shielded transaction
    // that no longer applies where the run stands (another spent a note of it first): no leaf will consume it.
    let state = &mut *state;
    let replica = &state.replica;
    let mut dead = Vec::new();
    state.pool.retain(|pending| {
        replica.machines.get(pending.machine as usize).is_some_and(|followed| {
            let live = !followed.consumed_since(pending.from, &pending.taken.commitment)
                && !followed.holds_unsettled(&pending.taken.commitment);
            let applies = match &followed.body {
                Body::Shielded(body) => body.consumes(&pending.taken),
                _ => true,
            };
            if live && !applies {
                dead.push((pending.machine, pending.taken.id()));
            }
            live && applies
        })
    });
    for (machine, id) in dead {
        say(&format!("machine {machine}: message {id} no longer applies where the run stands: it leaves the pool"));
    }
    state.alarm = state.replica.machines.iter().find_map(|followed| {
        followed.alarm.as_ref().map(|alarm| format!("machine {}: {alarm}", followed.index))
    });
    Ok(())
}

fn watch(shared: Arc<Shared>) {
    let rpc = Rpc::new(&shared.settings.rpc);
    let mut first = true;
    let mut settlements = 0;
    loop {
        match sync(&shared, &rpc) {
            Ok(()) => {
                if first {
                    first = false;
                    restore_pool(&shared);
                    facts::restore(&shared);
                    pick_up(&shared, &rpc);
                }
                keep_pool(&shared);
                let now_settled = lock(&shared).replica.settlements.len();
                if settlements != now_settled || settlements == 0 {
                    settlements = now_settled;
                    prune_spans(&shared);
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
    Shielded(Box<shielded::Ledger>),
}

/// The apps a machine's prover can run.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Brainfuck,
    Coins,
    Shielded,
}

fn sort_of(body: &Body) -> Option<Sort> {
    match body {
        Body::Brainfuck(_) => Some(Sort::Brainfuck),
        Body::Coins(_) => Some(Sort::Coins),
        Body::Shielded(_) => Some(Sort::Shielded),
        Body::Skipped(_) => None,
    }
}

/// One machine's prover: the reference machine it proves from, and the nodes it holds.
struct Prover {
    engine: Engine,
    /// The messages the engine has been given, the position their end is at, and the accumulator after the last:
    /// a run that has another there now has been projected again, and the prover stands afresh.
    fed: usize,
    fed_end: u64,
    fed_accumulator: Option<Word>,
    /// Where the engine stands.
    at: u64,
    /// Where the held nodes start: the settled position they were anchored at.
    base: u64,
    /// Nodes of consecutive spans from `base`, each with the position it ends at: a node a message, or the span
    /// a settlement joined some into.
    held: Vec<(NodeProof, u64)>,
    /// The messages given to the engine and not yet wholly proven, the one being proven first: its index, where
    /// it ends, and whether it is proven from its first micro-step (it is not, if the hub was settled inside it).
    bounds: VecDeque<(String, u64, bool)>,
    /// The leaves proven so far of the message being proven, lifted: joined into its one node when it ends.
    parts: Vec<NodeProof>,
    broken: Option<String>,
}

/// A message as a prover takes it: the posting, what names it, the accumulator after it, and where it starts and
/// ends in the machine's run.
struct Fed {
    posting: coins::Posting,
    id: String,
    accumulator: Word,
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
            .map(|m| Fed {
                posting: m.taken.posting(),
                id: m.taken.id(),
                accumulator: m.accumulator,
                start: m.start,
                end: m.start + m.steps,
            })
            .collect(),
        Body::Coins(body) => body
            .messages
            .iter()
            .enumerate()
            .skip(from)
            .map(|(k, m)| Fed {
                posting: m.taken.posting(),
                id: m.taken.id(),
                accumulator: m.accumulator,
                start: k as u64,
                end: k as u64 + 1,
            })
            .collect(),
        Body::Shielded(body) => body
            .messages
            .iter()
            .enumerate()
            .skip(from)
            .map(|(k, m)| Fed {
                posting: m.taken.posting(),
                id: m.taken.id(),
                accumulator: m.accumulator,
                start: k as u64,
                end: k as u64 + 1,
            })
            .collect(),
        Body::Skipped(_) => Vec::new(),
    }
}

/// The accumulator after the run's message `k`, if there is one.
fn accumulator_after(shared: &Shared, machine: usize, k: usize) -> Option<Word> {
    let state = lock(shared);
    match &state.replica.machines[machine].body {
        Body::Brainfuck(body) => body.messages.get(k).map(|m| m.accumulator),
        Body::Coins(body) => body.messages.get(k).map(|m| m.accumulator),
        Body::Shielded(body) => body.messages.get(k).map(|m| m.accumulator),
        Body::Skipped(_) => None,
    }
}

/// A coins machine takes a message as the chain has it: a witnessed one read from the chain has no signature,
/// and was judged by the proof that settled it.
fn take_coins(ledger: &mut Ledger, domain: &Word, posting: &coins::Posting) {
    if !posting.is_witnessed() {
        ledger.consume(domain, &posting.first, &posting.second, posting.entry);
    } else if posting.second.is_empty() {
        ledger.replay_witnessed(domain, &posting.first);
    } else {
        let _ = ledger.consume_witnessed(domain, &posting.first, &posting.second);
    }
}

/// A shielded machine takes a message as the chain has it: a witnessed one is a transaction's, which it applies
/// (the proof that settled it answered for it); anything else deposits the wei it brings, pays it back, or moves
/// only the inbox.
fn take_shielded(ledger: &mut shielded::Ledger, domain: &Word, posting: &coins::Posting) {
    if posting.is_witnessed() {
        if let Some(published) = shielded::Published::from_message(&posting.first) {
            let _ = ledger.apply(&published);
        }
    } else {
        ledger.take(domain, posting.entry, &posting.first, &posting.second);
    }
}

/// The message a shielded leaf consumes, and the transaction's proof that the claim lift verifies beside it: the
/// witnessed message's second stream, which only the operator holds.
fn shielded_message(domain: &Word, posting: &coins::Posting) -> Result<(shieldedapp::Message, Option<shieldedapp::TxProof>), String> {
    if !posting.is_witnessed() {
        let (first, second) = (posting.first.clone(), posting.second.clone());
        let message = match posting.entry {
            aseity::Entry::Queued { origin, value } => shieldedapp::Message::Queued { first, second, origin, value },
            _ => shieldedapp::Message::Whole { first, second },
        };
        return Ok((message, None));
    }
    let published = shielded::Published::from_message(&posting.first).ok_or("a witnessed message that is no transaction's")?;
    if posting.second.is_empty() {
        return Err("a transaction whose proof this operator does not hold".to_string());
    }
    let proof = hub::ClaimProof { program: shieldedapp::app().id(), claim: published.claim(domain), proof: posting.second.clone() };
    Ok((shieldedapp::Message::Witnessed(published), Some(shieldedapp::TxProof { domain: *domain, published, proof })))
}

/// The most bytes a shielded transaction's proof may be, as the witness of its message.
pub(crate) const MAX_SHIELDED_PROOF: usize = 1 << 20;

impl Prover {
    /// A prover standing where the hub is settled: the reference run that far, proving nothing.
    fn at(shared: &Shared, machine: usize, sort: Sort, position: u64, settled: &Word, domain: &Word) -> Self {
        let messages = feed(shared, machine, 0);
        let mut prover = Self {
            engine: Engine::Coins(Box::default()),
            fed: 0,
            fed_end: 0,
            fed_accumulator: None,
            at: position,
            base: position,
            held: Vec::new(),
            bounds: VecDeque::new(),
            parts: Vec::new(),
            broken: None,
        };
        let stands = if sort == Sort::Shielded {
            let mut ledger = shielded::Ledger::default();
            for message in messages.iter().take(position as usize) {
                take_shielded(&mut ledger, domain, &message.posting);
                prover.fed_accumulator = Some(message.accumulator);
            }
            (prover.fed, prover.fed_end) = (position as usize, position);
            let stands = ledger.config();
            prover.engine = Engine::Shielded(Box::new(ledger));
            stands
        } else if sort == Sort::Coins {
            let mut ledger = Ledger::default();
            for message in messages.iter().take(position as usize) {
                take_coins(&mut ledger, domain, &message.posting);
                prover.fed_accumulator = Some(message.accumulator);
            }
            (prover.fed, prover.fed_end) = (position as usize, position);
            let stands = ledger.configuration();
            prover.engine = Engine::Coins(Box::new(ledger));
            stands
        } else {
            let mut machine = Machine::on_standard();
            for message in &messages {
                if message.start >= position {
                    break;
                }
                match Message::new(&message.posting.first, &message.posting.second) {
                    Ok(mut posted) => {
                        posted.entry = message.posting.entry;
                        machine.post(posted)
                    }
                    Err(_) => prover.broken = Some("a message is longer than a message may be".to_string()),
                }
                (prover.fed, prover.fed_end) = (prover.fed + 1, message.end);
                prover.fed_accumulator = Some(message.accumulator);
                // Settled inside this message: what is left of it is proven, and is no proof of the whole.
                if message.end > position {
                    prover.bounds.push_back((message.id.clone(), message.end, false));
                }
            }
            machine.run(position);
            let stands = machine.configuration();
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
                .and_then(|bound| body.messages.iter().find(|m| m.taken.id() == bound.0 && m.start == p.at))
                .map(|m| (m.taken.id(), m.start + m.steps, m.taken.posting(), m.accumulator, apps.brainfuck)),
            (Engine::Coins(_), Body::Coins(body)) => body
                .messages
                .get(p.fed)
                .filter(|_| (p.fed as u64) < limit)
                .map(|m| (m.taken.id(), p.fed as u64 + 1, m.taken.posting(), m.accumulator, apps.coins)),
            (Engine::Shielded(_), Body::Shielded(body)) => body
                .messages
                .get(p.fed)
                .filter(|_| (p.fed as u64) < limit)
                .zip(apps.shielded)
                .map(|(m, app)| (m.taken.id(), p.fed as u64 + 1, m.taken.posting(), m.accumulator, app)),
            _ => None,
        }
    };
    let Some((index, end, posting, accumulator, app)) = found else { return Kept::None };
    let stands = match &p.engine {
        Engine::Brainfuck(engine) => engine.configuration(),
        Engine::Coins(engine) => engine.configuration(),
        Engine::Shielded(engine) => engine.config(),
    };
    // None kept here: a peer may hold it. What a peer sends is checked as what this operator kept is.
    let (node, from) = match ws::kept_node(shared, machine as u64, &index) {
        Some(node) => (node, None),
        None => {
            let Some((bytes, peer)) = shared.gossip.as_ref().and_then(|g| g.fetch(machine as u64, &index)) else {
                return Kept::None;
            };
            // Nothing a peer sent is kept, or given to a page, until it has passed every check below.
            match std::panic::catch_unwind(|| ws::node_in(&bytes)).ok().flatten() {
                Some(node) => (node, Some(peer)),
                None => {
                    if let Some(gossip) = &shared.gossip {
                        gossip.distrust(peer);
                    }
                    return Kept::None;
                }
            }
        }
    };
    // A proof that is not this message's here: a peer's may be of the message from another configuration, which
    // is no fault of the peer's.
    let refuse = |guilty: bool| {
        if let (true, Some(peer), Some(gossip)) = (guilty, from, &shared.gossip) {
            gossip.distrust(peer);
        }
        Kept::None
    };
    let hubsettle::Claim::One { program, domain: claimed, ends } = &node.claim else { return refuse(true) };
    if *program != app || claimed != domain || ends.before != stands || ends.inbox != accumulator {
        return refuse(false);
    }
    if !std::panic::catch_unwind(|| node.verify()).unwrap_or(false) {
        return refuse(true);
    }
    let arrives = match &mut p.engine {
        Engine::Brainfuck(engine) => {
            let ran = engine.run(end - p.at);
            (ran == end - p.at).then(|| engine.configuration())
        }
        Engine::Coins(engine) => {
            take_coins(engine, domain, &posting);
            Some(engine.configuration())
        }
        Engine::Shielded(engine) => {
            take_shielded(engine, domain, &posting);
            Some(engine.config())
        }
    };
    if arrives != Some(ends.after) {
        say(&format!("machine {machine}: the proof kept of message {index} is not of this message: it is proven again"));
        match (from, &shared.gossip) {
            (Some(peer), Some(gossip)) => gossip.distrust(peer),
            _ => ws::forget(shared, machine as u64, &index),
        }
        return Kept::Spoiled;
    }
    match &p.engine {
        Engine::Brainfuck(_) => {
            p.bounds.pop_front();
        }
        Engine::Coins(_) | Engine::Shielded(_) => (p.fed, p.fed_end) = (p.fed + 1, end),
    }
    p.fed_accumulator = Some(accumulator);
    p.at = end;
    match from {
        Some(peer) => {
            say(&format!("machine {machine}: message {index} was proven by peer {peer}: its proof is taken"));
            // Kept as this operator's own, and offered on.
            ws::publish(shared, machine as u64, &index, &node);
        }
        None => say(&format!("machine {machine}: message {index} was proven by an earlier run: its proof is taken")),
    }
    p.held.push((node, end));
    Kept::Taken
}

/// Look for a span a peer keeps of this machine's run from where the hub has it settled, reaching further than
/// what is proven here, and take it in the place of the leaves and joins it proves. A span is believed for
/// nothing but what is checked, as a leaf's proof kept is: it claims this machine's app and domain, starts at the
/// settled configuration, ends at one of the run's messages having consumed the inbox exactly as far as that
/// message (which binds every message it took, in order), verifies, and ends where the reference arrives by
/// running those messages. A peer whose span fails a check that is its fault is set aside.
fn spanned(shared: &Shared, machine: usize, p: &mut Prover, domain: &Word, limit: u64) -> Kept {
    let Some(gossip) = &shared.gossip else { return Kept::None };
    // Between messages, and not inside one the hub was settled in.
    if !p.parts.is_empty() || p.bounds.front().is_some_and(|bound| !bound.2) {
        return Kept::None;
    }
    let proven = p.held.last().map_or(p.base, |held| held.1);
    let (settled, app, boundaries) = {
        let state = lock(shared);
        let followed = &state.replica.machines[machine];
        if followed.position != Some(p.base) {
            return Kept::None;
        }
        let app = match followed.body {
            Body::Brainfuck(_) => state.replica.settings.brainfuck,
            Body::Coins(_) => state.replica.settings.coins,
            Body::Shielded(_) => match state.replica.settings.shielded {
                Some(app) => app,
                None => return Kept::None,
            },
            Body::Skipped(_) => return Kept::None,
        };
        (followed.settled, app, followed.boundaries(p.base, limit))
    };
    // Only a span that reaches past what is proven here is worth asking for.
    if boundaries.last().is_none_or(|b| b.end <= proven) {
        return Kept::None;
    }
    let afters: Vec<Word> = boundaries.iter().map(|b| b.after).collect();
    let Some((bytes, peer)) = gossip.fetch_span(machine as u64, &settled, &afters) else { return Kept::None };
    let distrust = |why: &str| {
        say(&format!("machine {machine}: the span peer {peer} sent {why}"));
        gossip.distrust(peer);
        Kept::None
    };
    let Some(node) = std::panic::catch_unwind(|| ws::node_in(&bytes)).ok().flatten() else { return distrust("is no node") };
    let hubsettle::Claim::One { program, domain: claimed, ends } = node.claim.clone() else { return distrust("claims no machine") };
    if program != app || claimed != *domain || ends.before != settled {
        return distrust("is of another machine, or starts elsewhere");
    }
    // Where it ends, among this run's messages: it consumed exactly the run's messages that far.
    let Some(boundary) = boundaries.iter().find(|b| b.after == ends.after && b.accumulator == ends.inbox).copied() else {
        return distrust("ends at none of the configurations asked for");
    };
    if boundary.end <= proven {
        return Kept::None;
    }
    if !std::panic::catch_unwind(|| node.verify()).unwrap_or(false) {
        return distrust("does not verify");
    }
    // The engine is taken there by running the messages the span proves.
    let arrives = match &mut p.engine {
        Engine::Brainfuck(engine) => {
            let steps = boundary.end - p.at;
            (engine.run(steps) == steps).then(|| engine.configuration())
        }
        Engine::Coins(engine) => {
            for message in feed(shared, machine, p.fed).iter().take(boundary.index + 1 - p.fed) {
                take_coins(engine, domain, &message.posting);
            }
            Some(engine.configuration())
        }
        Engine::Shielded(engine) => {
            for message in feed(shared, machine, p.fed).iter().take(boundary.index + 1 - p.fed) {
                take_shielded(engine, domain, &message.posting);
            }
            Some(engine.config())
        }
    };
    if arrives != Some(ends.after) {
        say(&format!("machine {machine}: the span peer {peer} sent is no span of this run: the machine is proven afresh"));
        gossip.distrust(peer);
        return Kept::Spoiled;
    }
    match &p.engine {
        Engine::Brainfuck(_) => {
            while p.bounds.front().is_some_and(|bound| bound.1 <= boundary.end) {
                p.bounds.pop_front();
            }
        }
        Engine::Coins(_) | Engine::Shielded(_) => {
            (p.fed, p.fed_end, p.fed_accumulator) = (boundary.index + 1, boundary.end, Some(boundary.accumulator))
        }
    }
    p.at = boundary.end;
    let messages = boundaries.iter().take_while(|b| b.end <= boundary.end).count();
    say(&format!(
        "machine {machine}: {messages} messages were proven by peer {peer} as one span: it is taken in the place of their leaves and joins"
    ));
    // Kept as this operator's own, and served on.
    ws::keep_span(shared, machine as u64, &node);
    p.held.clear();
    p.held.push((node, boundary.end));
    Kept::Taken
}

/// Move one machine's prover on by at most one leaf. Returns whether it did anything.
fn advance(shared: &Shared, machine: usize, prover: &mut Option<Prover>) -> bool {
    let plan = &shared.settings.plan;
    // What the chain says of the machine, and what a landing under way asks of it.
    let (sort, position, settled, domain, limit) = {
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
        let Some(sort) = sort_of(&followed.body) else { return false };
        (sort, position, followed.settled, followed.domain, limit)
    };

    // Stand where the hub is settled: on the nodes held, if one of them ends there, or afresh. A prover whose last
    // message is no longer the run's there (a settlement consumed another run) stands afresh.
    let moved = prover.as_ref().is_some_and(|p| p.fed > 0 && p.fed_accumulator != accumulator_after(shared, machine, p.fed - 1));
    let stale = match prover {
        None => true,
        Some(_) if moved => true,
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
        let fresh = Prover::at(shared, machine, sort, position, &settled, &domain);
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
            let Ok(mut posted) = Message::new(&message.posting.first, &message.posting.second) else {
                say(&format!("machine {machine}: message {} is longer than a message may be", message.id));
                p.broken = Some("a message is longer than a message may be".to_string());
                tell(shared, machine, p, None);
                return true;
            };
            posted.entry = message.posting.entry;
            engine.post(posted);
            (p.fed, p.fed_end) = (p.fed + 1, message.end);
            p.fed_accumulator = Some(message.accumulator);
            p.bounds.push_back((message.id.clone(), message.end, true));
        }
    }

    // A span of the run from where the machine is settled, made by a peer, is taken in the place of what it
    // proves; then the next message, if none of it is proven yet: a proof of it kept by an earlier run, or a
    // peer's, is taken in the place of proving it again.
    let taken = match spanned(shared, machine, p, &domain, limit) {
        Kept::None => kept(shared, machine, p, &domain, limit),
        other => other,
    };
    match taken {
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
                said(format!("machine {machine}: message {}", message.id));
                let posting = &message.posting;
                if posting.is_witnessed() && Ledger::witnessable(&domain, &posting.first, &posting.second).is_err() {
                    return Some(Err(format!("message {} is witnessed and no proof can include it", message.id)));
                }
                let leaf = coinsapp::witness::leaf_of(engine, &domain, std::slice::from_ref(posting));
                p.fed += 1;
                (p.fed_end, p.at) = (p.fed as u64, p.fed as u64);
                p.fed_accumulator = Some(message.accumulator);
                p.bounds.push_back((message.id.clone(), message.end, true));
                let ends = hubsettle::Ends { before: leaf.before, after: leaf.after, inbox: leaf.inbox };
                Some(hubsettle::lifted(coinsapp::app(), &domain, ends, leaf.streams, plan, &mut report))
            }
            Engine::Shielded(engine) => {
                let message = feed(shared, machine, p.fed).into_iter().next().filter(|message| message.start < limit)?;
                said(format!("machine {machine}: message {}", message.id));
                let proven = (|| -> Result<NodeProof, String> {
                    let (consumed, tx) = shielded_message(&domain, &message.posting)?;
                    let at = Instant::now();
                    let (leaf, stats) = shieldedapp::prove_leaf(engine, &consumed, &domain).map_err(|why| format!("{why:?}"))?;
                    report.add("leaf", stats.cycles, leaf.proof.proof.len(), at);
                    let at = Instant::now();
                    let (node, stats) = shieldedapp::lift(&leaf, tx.as_ref(), plan.inner_rate).map_err(|why| format!("{why:?}"))?;
                    report.add(if tx.is_some() { "claim lift" } else { "lift" }, stats.cycles, node.proof.len(), at);
                    consumed.consume(engine, &domain).map_err(|why| format!("{why:?}"))?;
                    Ok(node)
                })();
                if let Err(error) = &proven {
                    return Some(Err(format!("message {}: {error}", message.id)));
                }
                p.fed += 1;
                (p.fed_end, p.at) = (p.fed as u64, p.fed as u64);
                p.fed_accumulator = Some(message.accumulator);
                p.bounds.push_back((message.id.clone(), message.end, true));
                Some(proven)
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
        if let Some((index, end, whole)) = p.bounds.front().filter(|bound| bound.1 == p.at).cloned() {
            let parts = std::mem::take(&mut p.parts);
            let joined = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                hubsettle::chain_down(parts, plan, &mut report, &mut |_| ())
            }));
            match joined {
                Ok(node) => {
                    p.bounds.pop_front();
                    if whole {
                        ws::publish(shared, machine as u64, &index, &node);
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
    // Each machine's run, from where it settled to where the landing settles it.
    let mut runs: Vec<(replica::run::Point, Vec<(replica::run::Entry, Word)>)> = Vec::new();
    // The facts the landing states: those of its words still pooled.
    let fact_nodes: Vec<facts::Held>;
    {
        let state = lock(shared);
        let Some(landing) = state.landing.as_ref().filter(|landing| landing.stage == Stage::Leaves) else { return false };
        fact_nodes = state.facts.iter().filter(|f| landing.facts.contains(&f.word())).cloned().collect();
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
                Some(through) => {
                    ready.push((*machine, *target, through));
                    let to = followed.consumed_by(*target);
                    runs.push((followed.start(), followed.entries(followed.settled_count, to)));
                }
                None => return false,
            }
        }
    }
    if ready.is_empty() && fact_nodes.is_empty() {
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
        for ((machine, target, through), (from, entries)) in ready.iter().zip(&runs) {
            let prover = provers[*machine as usize].as_mut().unwrap();
            let nodes: Vec<NodeProof> = prover.held[..=*through].iter().map(|held| held.0.clone()).collect();
            leaves += nodes.len();
            let span = hubsettle::chain_down(nodes, plan, &mut report, &mut |note| {
                if let Some(landing) = &mut lock(shared).landing {
                    landing.note = format!("machine {machine}: {note}");
                }
            });
            // The span is held in the place of the nodes it joins: a landing that fails is sent again, or joined
            // with what came after, without proving them twice. It is kept on disk too, for a peer that comes to
            // the same run, as one on the far side of a partition does once it hears of these messages.
            prover.held.splice(..=*through, [(span.clone(), *target)]);
            ws::keep_span(shared, *machine, &span);
            steps.push(hubsettle::step(*machine, &span, *from, entries));
            spans.push(span);
        }
        if let Some(landing) = &mut lock(shared).landing {
            landing.note = format!("the root over {} machines and {} facts", spans.len(), fact_nodes.len());
        }
        // The machines' spans, then the facts, in the canonical tree: any shape would do, and this one needs no
        // more bundles than the leaves ask for.
        let leaves: Vec<hubsettle::Tree> = spans
            .into_iter()
            .map(hubsettle::Tree::Step)
            .chain(fact_nodes.iter().map(|f| hubsettle::Tree::Fact(f.node.clone())))
            .collect();
        let tree = hubsettle::canonical_tree(leaves);
        let root = hubsettle::root_of(&tree, plan, &mut report);
        (root, steps, tree)
    }));
    let Ok((root, steps, tree)) = proven else {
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
        .and_then(|()| {
            std::fs::write(roots.join(format!("{name}.land.json")), hubsettle::landing_json_tree(&root, &steps, &tree))
        });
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
            facts: tree.facts(),
            // Each part states its facts as a set of its own (`Hub.applyPart`).
            fact_sets: tree.parts(hubsettle::PART_GAS).iter().map(|part| part.facts.len()).filter(|&n| n > 0).collect(),
            start_block: head,
            started: landing.started,
            stats: landing.stats.clone(),
        }
    };
    say(&format!(
        "root proven over {} machines and {} facts: {} leaves, {} joins, root {} cycles, {} bytes, {:.1} s",
        record.moves.len(),
        record.facts.len(),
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

/// Whether every machine of a root stands where it starts (`after` false) or where it ends (`after` true); and,
/// ended, whether the hub has stated the root's facts.
fn hub_stands(rpc: &Rpc, hub: &str, record: &Record, after: bool) -> bool {
    record.moves.iter().all(|m| held_by_hub(rpc, hub, m.machine).ok() == Some(if after { m.after } else { m.before }))
        && (!after || facts::stated_on_chain(rpc, hub, &record.facts, &record.fact_sets))
}

/// Whether the hub would take a root: some step still starts where its machine stands, or its facts are not
/// stated yet. A root of facts is never stale: a fact holds whatever the machines did.
fn hub_applies(rpc: &Rpc, hub: &str, record: &Record) -> bool {
    record.moves.iter().any(|m| held_by_hub(rpc, hub, m.machine).ok() == Some(m.before))
        || !facts::stated_on_chain(rpc, hub, &record.facts, &record.fact_sets)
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
        facts: record.facts.iter().map(|(program, fact)| hub::word_fact(program, fact)).collect(),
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
            let position = entry["index"].as_u64().unwrap_or(0);
            (position, position + 1)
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
    hub["pool"] = Value::Array(state.pool.iter().map(pending_json).collect());
    let gossip = shared.gossip.as_ref().map(|gossip| {
        let ours = |machine: u64| state.replica.machines.get(machine as usize).map(run_of);
        gossip.json(&ours)
    });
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
            "coins_leaf": settings.plan.coins_leaf,
        },
        "alarm": state.alarm,
        "prover": { "busy": state.busy, "halted": state.progress.iter().any(|p| p.broken.is_some()) },
        "landing": landing,
        "facts": state.facts.iter().map(|f| json!({ "word": hex(&f.word()), "program": hex(&f.program), "fact": hex(&f.fact) })).collect::<Vec<_>>(),
        "gossip": gossip,
        "network": shared.gossip.as_ref().map(gossip::Gossip::summary),
        "hub": hub,
    })
}

/// Ask for a settlement of every message posted so far, to every machine: the root and its transactions are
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
    // What waits in the pool is sealed into the runs now, so the batch takes it in.
    seal(&mut state, shared.gossip.as_ref());
    // The batch is fixed here: for each machine with messages not settled, the end of its run now.
    let broken = |machine: u64| state.progress.get(machine as usize).is_some_and(|p| p.broken.is_some());
    let steps: Vec<(u64, u64)> = state
        .replica
        .machines
        .iter()
        .filter(|followed| followed.unsettled() > 0 && !broken(followed.index))
        .filter_map(|followed| Some((followed.index, followed.tip()?)))
        .collect();
    // Every fact pooled: facts depend on nothing, so each settlement states all it holds.
    let pooled: Vec<Word> = state.facts.iter().map(facts::Held::word).collect();
    // A root over the same machines, each settled no further than its run's tip: the runs grow between seals,
    // and a root proven over less of them still lands, the rest settling with the next. It must state every fact
    // pooled now.
    let covers = |record: &Record| {
        let stated: Vec<Word> = record.facts.iter().map(|(program, fact)| hub::word_fact(program, fact)).collect();
        record.moves.len() == steps.len()
            && record.moves.iter().zip(&steps).all(|(m, (machine, tip))| m.machine == *machine && m.target <= *tip)
            && pooled.iter().all(|word| stated.contains(word))
    };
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
    if steps.is_empty() && pooled.is_empty() {
        return Err("nothing to settle: every message posted is settled, and no fact is pooled".to_string());
    }
    let messages: u64 = steps.iter().map(|s| state.replica.machines[s.0 as usize].unsettled()).sum();
    let stats = Stats { machines: steps.len() as u64, messages, ..Stats::default() };
    say(&format!("asked to settle {messages} messages of {} machines, and {} facts", steps.len(), pooled.len()));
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
        facts: pooled.clone(),
    });
    Ok(json!({ "machines": steps.iter().map(|s| s.0).collect::<Vec<_>>(), "messages": messages, "facts": pooled.len() }))
}

/// Take the pool into the runs: each machine's after the queued messages its run holds, sorted by
/// `hash(T, commitment)` for the configuration `T` at the run's tip, which no poster knows before the run before
/// it is fixed. A shielded transaction that does not apply where the run stands is dropped. The peers are told
/// each run that grew. Returns how many messages were taken in.
fn seal(state: &mut State, gossip: Option<&gossip::Gossip>) -> usize {
    let pool = std::mem::take(&mut state.pool);
    let mut by_machine: std::collections::BTreeMap<u64, Vec<replica::Taken>> = std::collections::BTreeMap::new();
    for pending in pool {
        by_machine.entry(pending.machine).or_default().push(pending.taken);
    }
    let mut sealed = 0;
    let mut grew = Vec::new();
    for (machine, mut takens) in by_machine {
        let Some(followed) = state.replica.machines.get_mut(machine as usize) else { continue };
        takens.retain(|taken| !followed.holds_unsettled(&taken.commitment));
        let tip = followed.tip_configuration().unwrap_or(followed.settled);
        takens.sort_by_key(|taken| coins::hash(&tip, &taken.commitment));
        let offered = takens.len();
        let left = followed.admit(takens);
        if offered > left.len() {
            sealed += offered - left.len();
            grew.push(machine);
            say(&format!("machine {machine}: {} messages from the pool sealed into its run", offered - left.len()));
        }
        for taken in left {
            say(&format!("machine {machine}: message {} no longer applies where the run stands: it is dropped", taken.id()));
        }
    }
    // Each machine's run from its settled configuration, told to the peers: an operator sees whether others
    // settle what it does.
    if let Some(gossip) = gossip {
        for followed in state.replica.machines.iter().filter(|f| grew.contains(&f.index) && f.unsettled() > 0) {
            let (settled, count, digest) = run_of(followed);
            gossip.announce(gossip::Announce::Run { machine: followed.index, settled, count, digest });
        }
    }
    sealed
}

/// Seal the pool into the runs every `settings.seal`, once the chain is read and the kept pool taken back.
fn sealer(shared: Arc<Shared>) {
    let Some(every) = shared.settings.seal else { return };
    loop {
        std::thread::sleep(every);
        let sealed = {
            let mut state = lock(&shared);
            if !state.synced || !state.restored || state.pool.is_empty() {
                continue;
            }
            seal(&mut state, shared.gossip.as_ref())
        };
        if sealed > 0 {
            keep_pool(&shared);
        }
    }
}

/// A machine's run past its last settlement, as an announcement carries it.
fn run_of(followed: &replica::Followed) -> (String, u64, String) {
    let run = followed.run();
    let tail: Vec<Word> = run[followed.settled_count.min(run.len())..].iter().map(|t| t.commitment).collect();
    (hex(&followed.settled), tail.len() as u64, gossip::digest(&tail))
}

fn pending_json(pending: &Pending) -> Value {
    json!({
        "machine": pending.machine, "id": pending.taken.id(), "source": pending.taken.source.kind().name(),
        "first_len": pending.taken.first.len(), "second_len": pending.taken.second.len(), "came": pending.came,
        "status": "pending",
    })
}

/// The messages the pool holds, at most.
const MAX_POOL: usize = 4096;

/// Why a message was not taken into the pool.
pub enum Refused {
    /// It failed a check that needs no state: no operator should relay it, and a peer that does is counted against.
    Invalid(String),
    /// It is not taken here now, for a reason of this operator's: a machine it does not follow or has not read, a
    /// full pool.
    Not(String),
}

impl Refused {
    fn text(self) -> String {
        match self {
            Refused::Invalid(text) | Refused::Not(text) => text,
        }
    }
}

/// Take a message into the pool, if it passes the checks a relay makes of a message: its machine is followed, its
/// streams fit, and its app's checks that need no state pass (a coins transfer is signed by its owner for this
/// machine, a witnessed message is a transfer, a Brainfuck message is posted whole). A message the pool, the
/// queue or a run already holds is not taken twice. Returns its id, and whether it is new here.
fn take(shared: &Shared, machine: u64, first: &[u8], second: &[u8], witnessed: bool) -> Result<(String, bool), Refused> {
    take_at(shared, machine, first, second, witnessed, None)
}

/// Take a message into the pool, as `take` does; one a previous run kept comes with when it came and how many of
/// the run's messages were settled then, and is dropped if a settlement consumed it since.
fn take_at(
    shared: &Shared,
    machine: u64,
    first: &[u8],
    second: &[u8],
    witnessed: bool,
    origin: Option<(u64, usize)>,
) -> Result<(String, bool), Refused> {
    // A shielded transaction's proof is checked first, natively and with the state let go: it is the witness of
    // its message, which no one reading the chain sees, so the operator answers for it.
    let shielded_domain = {
        let state = lock(shared);
        state.replica.machines.get(machine as usize).filter(|f| matches!(f.body, Body::Shielded(_))).map(|f| f.domain)
    };
    if let Some(domain) = shielded_domain {
        check_shielded(&domain, first, second, witnessed)?;
    }
    let mut state = lock(shared);
    let followed = state.replica.machines.get(machine as usize).ok_or(Refused::Not("no such machine".to_string()))?;
    let witness_cap = if shielded_domain.is_some() && witnessed { MAX_SHIELDED_PROOF } else { machine::MAX_BYTES };
    if first.len() > machine::MAX_BYTES || second.len() > witness_cap {
        return Err(Refused::Invalid("a stream is longer than a message may be".to_string()));
    }
    match &followed.body {
        Body::Skipped(_) => return Err(Refused::Not("this operator does not follow that machine".to_string())),
        Body::Brainfuck(_) if witnessed => return Err(Refused::Invalid("a Brainfuck message is posted whole".to_string())),
        Body::Brainfuck(_) => {}
        Body::Coins(_) => {
            // A deposit holds the wei it mints, which only a post through the machine's vault brings.
            if first.len() == coins::MINT_BYTES && first[..16] == coins::cell(coins::KIND_DEPOSIT) {
                return Err(Refused::Invalid("a deposit is posted through the machine's vault, holding its wei".to_string()));
            }
            Ledger::witnessable(&followed.domain, first, second).map_err(|why| {
                Refused::Invalid(match why {
                    coins::Unwitnessed::Shape => "a coins message is a mint or a transfer".to_string(),
                    coins::Unwitnessed::Signature => "the transfer is not signed by its owner for this machine".to_string(),
                })
            })?;
        }
        // Whether it applies where the run stands now; the settlement that takes it in checks again.
        Body::Shielded(body) => {
            if !body.consumes(&replica::Taken::carried(first, second, witnessed)) {
                return Err(Refused::Not(
                    "the transaction does not apply where the machine stands: a note it spends is spent, it is anchored to no root the machine has had, or its notes are not yet in the run"
                        .to_string(),
                ));
            }
        }
    }
    let taken = replica::Taken::carried(first, second, witnessed);
    let id = taken.id();
    // A message whose bytes wait in the queue is consumed from there, and one the run already carries is carried:
    // the copy is dropped. One settled before is a repost, and is taken.
    if followed.holds_unsettled(&taken.commitment) || state.pool.iter().any(|p| p.machine == machine && p.taken.commitment == taken.commitment) {
        return Ok((id, false));
    }
    let (came, from) = origin.map_or((now(), followed.settled_count), |(came, from)| (came, from.min(followed.settled_count)));
    if origin.is_some() && followed.consumed_since(from, &taken.commitment) {
        return Ok((id, false));
    }
    if state.pool.len() >= MAX_POOL {
        return Err(Refused::Not("the pool is full: post to the hub instead".to_string()));
    }
    say(&format!("machine {machine}: a {} message joined the pool", taken.source.kind().name()));
    state.pool.push(Pending { machine, taken, came, from });
    Ok((id, true))
}

/// The checks a shielded message passes before any pool takes it: a witnessed one is a transaction's published data
/// with its proof as the witness, and the proof verifies for this machine.
fn check_shielded(domain: &Word, first: &[u8], second: &[u8], witnessed: bool) -> Result<(), Refused> {
    if !witnessed {
        return Ok(());
    }
    if second.len() > MAX_SHIELDED_PROOF {
        return Err(Refused::Invalid("the transaction's proof is longer than one may be".to_string()));
    }
    let posting = if witnessed { coins::Posting::witnessed(first, second) } else { coins::Posting::whole(first, second) };
    let (_, tx) = shielded_message(domain, &posting).map_err(Refused::Invalid)?;
    let tx = tx.expect("a witnessed message's proof");
    if !std::panic::catch_unwind(|| tx.verify()).unwrap_or(false) {
        return Err(Refused::Invalid("the transaction's proof does not verify for this machine".to_string()));
    }
    Ok(())
}

/// Take a message a page handed over, and pass it to the operator's peers if it is new here. Returns its id.
fn submit(shared: &Shared, machine: u64, first: &[u8], second: &[u8], witnessed: bool) -> Result<String, String> {
    let (id, new) = take(shared, machine, first, second, witnessed).map_err(Refused::text)?;
    if new {
        // On disk before the page is told it was taken: a restart does not lose it.
        keep_pool(shared);
        if let Some(gossip) = &shared.gossip {
            gossip.spread(machine, &id, first, second, witnessed);
        }
    }
    Ok(id)
}

/// Where the pool is kept between runs: what waits in it, and what a run carries that no settlement has consumed
/// (a restart rebuilds the runs from the chain alone, so those go back to the pool).
fn pool_path(shared: &Shared) -> std::path::PathBuf {
    shared.settings.data.join("pool.json")
}

/// Write the pool to disk, if it changed since it was last written: a fingerprint of what it holds (no message's
/// bytes) is taken on every read of the chain, and the file, which may be large, is written only when it differs.
fn keep_pool(shared: &Shared) {
    use std::hash::{Hash, Hasher};
    let mut kept = shared.kept_pool.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let (text, print) = {
        let state = lock(shared);
        if !state.restored {
            return;
        }
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        for p in &state.pool {
            (p.machine, p.taken.commitment, p.came, p.from).hash(&mut hasher);
        }
        for followed in &state.replica.machines {
            for t in followed.carried_unsettled() {
                (followed.index, t.commitment, followed.settled_count).hash(&mut hasher);
            }
        }
        let print = hasher.finish() | 1;
        if *kept == print {
            return;
        }
        let entry = |machine: u64, taken: &replica::Taken, came: Option<u64>, from: usize| {
            json!({
                "machine": machine, "first": replica::hex(&taken.first), "second": replica::hex(&taken.second),
                "witnessed": taken.source == replica::Source::Witnessed, "came": came, "from": from,
            })
        };
        let mut messages: Vec<Value> = state.pool.iter().map(|p| entry(p.machine, &p.taken, Some(p.came), p.from)).collect();
        for followed in &state.replica.machines {
            messages.extend(followed.carried_unsettled().into_iter().map(|t| entry(followed.index, t, None, followed.settled_count)));
        }
        (json!({ "messages": messages }).to_string(), print)
    };
    let path = pool_path(shared);
    let part = path.with_extension("json.part");
    let written = std::fs::File::create(&part)
        .and_then(|mut file| file.write_all(text.as_bytes()).and_then(|()| file.sync_all()))
        .and_then(|()| std::fs::rename(&part, &path));
    match written {
        Ok(()) => *kept = print,
        Err(error) => say(&format!("the pool could not be kept: {error}")),
    }
}

/// Take back the pool a previous run kept, once the chain is read: each message passes the checks a message
/// handed in does, and one a settlement consumed meanwhile, or that the queue now holds, is dropped. What is
/// taken back is passed to the peers, which may have pulled this operator's pool before it was restored.
fn restore_pool(shared: &Shared) {
    let saved: Value = std::fs::read_to_string(pool_path(shared)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null);
    let mut messages = saved["messages"].as_array().cloned().unwrap_or_default();
    // What a run carried (kept with no time it came) goes back first, in its order, each into the run before the
    // next is checked: a spend may be anchored to a root that only the messages before it make.
    messages.sort_by_key(|message| !message["came"].is_null());
    let (mut back, mut dropped) = (0, 0);
    for message in &messages {
        let bytes = |key: &str| message[key].as_str().and_then(|t| replica::unhex(t).ok());
        let (Some(machine), Some(first), Some(second)) = (message["machine"].as_u64(), bytes("first"), bytes("second")) else {
            dropped += 1;
            continue;
        };
        let witnessed = message["witnessed"].as_bool().unwrap_or(false);
        let origin = (message["came"].as_u64().unwrap_or_else(now), message["from"].as_u64().unwrap_or(0) as usize);
        match take_at(shared, machine, &first, &second, witnessed, Some(origin)) {
            Ok((id, true)) => {
                back += 1;
                if message["came"].is_null() {
                    carry_back(shared, machine, &id);
                }
                if let Some(gossip) = &shared.gossip {
                    gossip.publish(machine, &first, &second, witnessed);
                }
            }
            _ => dropped += 1,
        }
    }
    if !messages.is_empty() {
        say(&format!("{back} messages a previous run kept are back in the pool; {dropped} were settled since, held elsewhere, or refused"));
    }
    lock(shared).restored = true;
}

/// Move message `id` of `machine` from the pool into the run, where a previous run of this operator carried it.
fn carry_back(shared: &Shared, machine: u64, id: &str) {
    let mut state = lock(shared);
    let Some(at) = state.pool.iter().position(|p| p.machine == machine && p.taken.id() == id) else { return };
    let pending = state.pool.remove(at);
    if let Some(followed) = state.replica.machines.get_mut(machine as usize) {
        for taken in followed.admit(vec![pending.taken]) {
            say(&format!("machine {machine}: message {} no longer applies where the run stands: it is dropped", taken.id()));
        }
    }
}

/// Delete the spans no prover can use again: every span a settlement joins starts at its machine's settled
/// configuration, so one that starts anywhere else is of a run the hub has moved past.
fn prune_spans(shared: &Shared) {
    let settled: std::collections::HashMap<String, String> = lock(shared)
        .replica
        .machines
        .iter()
        .map(|f| (f.index.to_string(), replica::hex(&f.settled)[2..].to_string()))
        .collect();
    let Ok(entries) = std::fs::read_dir(shared.settings.data.join("spans")) else { return };
    let mut pruned = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        // One being written now is renamed into place in a moment.
        if name.ends_with(".part") {
            continue;
        }
        let mut parts = name.splitn(3, '-');
        let (machine, before) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let current = name.ends_with(".json") && settled.get(machine).is_some_and(|s| s == before);
        if !current && std::fs::remove_file(entry.path()).is_ok() {
            pruned += 1;
        }
    }
    if pruned > 0 {
        say(&format!("{pruned} spans of runs the hub has moved past were deleted"));
    }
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
    // A request's body, at most: a shielded transaction's proof, in hex, fits with room to spare.
    const MAX_BODY: u64 = 4 << 20;
    let mut text = String::new();
    if post_json && request.as_reader().take(MAX_BODY + 1).read_to_string(&mut text).is_err() {
        return respond(request, 400, JSON, b"{\"error\":\"the request did not arrive\"}".to_vec());
    }
    if text.len() as u64 > MAX_BODY {
        return respond(request, 413, JSON, b"{\"error\":\"the request is longer than this operator takes\"}".to_vec());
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
                "apps": { "brainfuck": hex(&apps.brainfuck), "coins": hex(&apps.coins), "shielded": apps.shielded.map(|id| hex(&id)) },
                "operator": true,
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
            // `/api/message/<machine>/<id>`: an id is `q<index>` or a commitment; a bare number is a queued index.
            let parts: Vec<&str> = path["/api/message/".len()..].split('/').collect();
            let found = match parts[..] {
                [machine, id] => machine.parse::<u64>().ok().and_then(|machine| {
                    let id = if id.chars().all(|c| c.is_ascii_digit()) { format!("q{id}") } else { id.to_string() };
                    lock(shared).replica.message(machine, &id)
                }),
                _ => None,
            };
            match found {
                Some(value) => respond(request, 200, JSON, value.to_string().into_bytes()),
                None => respond(request, 404, JSON, b"{\"error\":\"no such message\"}".to_vec()),
            }
        }
        // `{machine, first, second, witnessed}`, the streams in hex: a message handed over for the pool, as a page's
        // `submit` hands one over the WebSocket. For a client that holds no WebSocket, such as the shielded wallet.
        (_, true, "/api/submit") => {
            let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            let stream = |name: &str| body[name].as_str().and_then(|text| unhex(text).ok());
            let (status, answer) = match (body["machine"].as_u64(), stream("first"), stream("second")) {
                (Some(machine), Some(first), Some(second)) => {
                    let witnessed = body["witnessed"].as_bool().unwrap_or(false);
                    match submit(shared, machine, &first, &second, witnessed) {
                        Ok(id) => (200, json!({ "machine": machine, "id": id })),
                        Err(error) => (400, json!({ "error": error })),
                    }
                }
                _ => (400, json!({ "error": "a message is its machine and its streams, in hex" })),
            };
            respond(request, status, JSON, answer.to_string().into_bytes())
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
        shielded: Some(shieldedapp::app().id()),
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
        seal: Some(number("--seal-ms", 2000)?).filter(|&ms| ms > 0).map(Duration::from_millis),
        data: path("--data", "artifacts/hubop")?,
        contracts: path("--contracts", "contracts")?,
        web: path("--web", "artifacts/site-live")?,
        pkg: path("--pkg", "web/pkg")?,
        chain_id,
        plan,
        program_root: program.root,
        instructions: hub::unified_guest().code_len(),
        scope: String::new(),
    };
    let mut settings = settings;
    // Two local chains may share an id, and a hub's address is the same on every chain CreateX is on: the genesis
    // block tells them apart.
    let genesis = rpc.request("eth_getBlockByNumber", json!(["0x0", false]))?;
    let genesis = genesis["hash"].as_str().ok_or("the node gave no genesis block")?.to_lowercase();
    settings.scope = format!("pcs/{chain_id}/{}/{}", &genesis[2..18.min(genesis.len())], settings.hub);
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
    let p2p = {
        let args: Vec<String> = std::env::args().collect();
        let flag = |name: &str| args.iter().position(|arg| arg == name).and_then(|at| args.get(at + 1)).cloned();
        gossip::Config::of(flag("--p2p"), flag("--p2p-external"), flag("--bootstrap"), args.iter().any(|arg| arg == "--mdns"))
    };
    let network = match p2p {
        Ok(Some(config)) => match gossip::start(config, &settings.data, settings.scope.clone()) {
            Ok(started) => Some(started),
            Err(error) => {
                eprintln!("huboperator: the gossip network: {error}");
                std::process::exit(1);
            }
        },
        Ok(None) => None,
        Err(error) => {
            eprintln!("huboperator: {error}");
            std::process::exit(1);
        }
    };
    if network.is_some() {
        say(&format!("gossip on topics {}/<machine>/...", settings.scope));
    }
    let (gossip, starter) = match network {
        Some((gossip, starter)) => (Some(gossip), Some(starter)),
        None => (None, None),
    };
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
        pool: Vec::new(),
        restored: false,
        facts: Vec::new(),
    };
    let shared = Arc::new(Shared {
        settings,
        state: Mutex::new(state),
        planning: Mutex::new(()),
        plans: Mutex::new(None),
        nudge: AtomicBool::new(false),
        kept_pool: Mutex::new(0),
        gossip,
    });
    if let Some(starter) = starter {
        starter.run(shared.clone());
    }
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
    {
        let shared = shared.clone();
        std::thread::spawn(move || sealer(shared));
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
