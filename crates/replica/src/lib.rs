//! The hub's machines, rebuilt from the chain's logs alone.
//!
//! The hub contract keeps a few words a machine. Everything else is in its logs: `Created` names a machine's app
//! and where it starts, `Posted` carries each queued message's bytes in the chain's order, `Staged` where a
//! `Hub.stage` call took a run (the bytes of the messages it carries are that call's calldata, fetched beside the
//! log as its `stageCalls`), `Settled` which run a proof consumed and where it moved the machine. A [`Replica`] is fed those logs, in order, and runs the reference machines over them: the
//! Brainfuck machine (`machine`) and the coins (`coins`). What it holds is what anyone can check from the chain,
//! with no operator to trust and no prover to run.
//!
//! It is compiled twice: natively into the operator, and to WebAssembly for a page.
//!
//! `create` is anyone's to call, so a machine may be of an app this replica does not know, or start somewhere
//! other than the app's genesis. Such a machine is not followed, and stops nothing.

pub mod run;

use aseity::Entry;
use coins::{Ledger, Outcome, Why};
use machine::{End, Machine, Message};
use serde_json::{Value, json};
use std::collections::HashMap;

pub type Word = [u8; 32];

/// The events of `Hub.sol`.
pub const CREATED: &str = "Created(uint256,bytes32,address,bytes32,string)";
pub const POSTED: &str = "Posted(uint256,uint256,bytes32,address,uint256,bytes,bytes)";
pub const SETTLED: &str = "Settled(uint256,bytes32,bytes32,bytes32,uint256,bool)";
/// `MachineVault.post`: a message is posted through its machine's vault, which holds the wei it sends.
pub const POST: &str = "post(bytes,bytes)";
/// The bytes of a stream shown in a state, at most: the whole of it is a message's own to ask for.
pub const CLIP: usize = 2048;

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + 2 * bytes.len());
    out.push_str("0x");
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap());
        out.push(char::from_digit(u32::from(byte & 15), 16).unwrap());
    }
    out
}

pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    if text.len() % 2 != 0 || !text.is_ascii() {
        return Err("not hex".to_string());
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| "not hex".to_string()))
        .collect()
}

pub fn unhex_word(text: &str) -> Result<Word, String> {
    unhex(text)?.try_into().map_err(|_| "not 32 bytes".to_string())
}

/// The first topic of an event.
pub fn topic(signature: &str) -> Word {
    keccak256::hash(signature.as_bytes())
}

/// Where machine `index` of the hub at `hub` on chain `chain_id` settles: `Hub.domain`.
pub fn domain(chain_id: u64, hub: &[u8; 20], index: u64) -> Word {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&index.to_be_bytes());
    machine::hash(&machine::domain(chain_id, hub), &word)
}

/// The calldata of `MachineVault.post(first, second)`, sent to the machine's vault.
pub fn post_calldata(first: &[u8], second: &[u8]) -> Vec<u8> {
    let number = |n: usize| {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&(n as u64).to_be_bytes());
        word
    };
    let padded = |len: usize| len.div_ceil(32) * 32;
    let mut out = topic(POST)[..4].to_vec();
    out.extend(number(64));
    out.extend(number(64 + 32 + padded(first.len())));
    for stream in [first, second] {
        out.extend(number(stream.len()));
        out.extend(stream);
        out.resize(out.len() + padded(stream.len()) - stream.len(), 0);
    }
    out
}

/// Where a log is in the chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct At {
    pub block: u64,
    /// The transaction's hash, as the node gave it.
    pub tx: String,
    /// The log's index in its block.
    pub log: u64,
}

impl At {
    fn json(&self) -> Value {
        json!({ "block": self.block, "tx": self.tx, "log": self.log })
    }
}

/// What the replica is told to follow: a hub, and the ids of the apps it can run.
#[derive(Clone, Debug)]
pub struct Settings {
    pub chain_id: u64,
    pub hub: [u8; 20],
    pub brainfuck: Word,
    pub coins: Word,
    /// The shielded coins app's id; a replica told none follows no shielded machine.
    pub shielded: Option<Word>,
}

/// Where a message of a run came from: the machine's queue (by its index there), or a run that carried it
/// whole or witnessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Queued(u64),
    Whole,
    Witnessed,
}

impl Source {
    pub fn kind(self) -> run::Kind {
        match self {
            Source::Queued(_) => run::Kind::Queued,
            Source::Whole => run::Kind::Whole,
            Source::Witnessed => run::Kind::Witnessed,
        }
    }

    /// Its index in the queue, for a queued message.
    pub fn queued(self) -> Option<u64> {
        match self {
            Source::Queued(index) => Some(index),
            _ => None,
        }
    }
}

/// A message of a machine's run, as it is consumed: where it came from, its streams (a witnessed message read
/// from the chain has no second), what the inbox commits to of it, and where its bytes were logged.
#[derive(Clone, Debug)]
pub struct Taken {
    pub source: Source,
    /// How the inbox takes it: for a queued message, with the account that posted it and the wei it holds.
    pub entry: Entry,
    pub first: Vec<u8>,
    pub second: Vec<u8>,
    pub commitment: Word,
    pub at: At,
}

impl Taken {
    /// A message carried by a run, not posted: whole, or witnessed with its signature (which the operator that
    /// proves it holds, and no one reading the chain does).
    pub fn carried(first: &[u8], second: &[u8], witnessed: bool) -> Self {
        let (source, entry, commitment) = if witnessed {
            (Source::Witnessed, Entry::Witnessed, coins::witnessed_commitment(first))
        } else {
            (Source::Whole, Entry::Whole, coins::commitment(first, second))
        };
        Self { source, entry, first: first.to_vec(), second: second.to_vec(), commitment, at: At::default() }
    }

    /// What names it among a machine's messages: `q<index>` for a queued one, the commitment for another.
    pub fn id(&self) -> String {
        match self.source {
            Source::Queued(index) => format!("q{index}"),
            _ => hex(&self.commitment),
        }
    }

    /// The posting a prover consumes, if it holds all of it.
    pub fn posting(&self) -> coins::Posting {
        coins::Posting { first: self.first.clone(), second: self.second.clone(), entry: self.entry }
    }
}

/// A message posted to a machine's queue.
#[derive(Clone, Debug)]
pub struct Queued {
    pub index: u64,
    pub at: At,
    pub commitment: Word,
    /// The account that posted it through the vault, as a word, and the wei it sent.
    pub origin: Word,
    pub value: Word,
    pub first: Vec<u8>,
    pub second: Vec<u8>,
}

impl Queued {
    /// How the inbox takes it.
    pub fn entry(&self) -> Entry {
        Entry::Queued { origin: self.origin, value: self.value }
    }
}

/// One `Hub.stage` call, kept until a settlement consumes its run or moves past where it starts.
#[derive(Clone, Debug)]
struct Piece {
    at: run::Point,
    entries: Vec<run::Entry>,
    logged: At,
}

/// A message to a Brainfuck machine, and what running it did.
#[derive(Clone, Debug)]
pub struct Program {
    pub taken: Taken,
    /// The inbox's accumulator after it.
    pub accumulator: Word,
    /// The machine's micro-step when it took this message, and the micro-steps the message ran for.
    pub start: u64,
    pub steps: u64,
    pub output: Vec<u8>,
    pub end: &'static str,
    /// The machine's configuration once the message has run.
    pub after: Word,
    /// The index of the exit that paid back the wei it held, if it held any.
    pub refund: Option<u64>,
}

/// Where a message of a run ends: what a span that ends with it claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boundary {
    pub end: u64,
    pub index: usize,
    pub after: Word,
    pub accumulator: Word,
}

/// A message to a coins machine, and what it did.
#[derive(Clone, Debug)]
pub struct Payment {
    pub taken: Taken,
    pub accumulator: Word,
    pub outcome: Outcome,
}

impl Payment {
    /// The wei the message sent, in decimal.
    fn taken_value(&self) -> String {
        match &self.taken.entry {
            Entry::Queued { value, .. } => wei(value),
            _ => "0".to_string(),
        }
    }
}

pub struct Brainfuck {
    /// On the machine standard: its inbox is the standard's, and it pays back whatever wei a message holds.
    pub machine: Machine,
    /// The micro-steps taken.
    pub steps: u64,
    pub messages: Vec<Program>,
    /// The micro-step at which the machine stood at a configuration: its genesis and the end of each message.
    boundaries: HashMap<Word, u64>,
}

impl Default for Brainfuck {
    fn default() -> Self {
        let machine = Machine::on_standard();
        let boundaries = HashMap::from([(machine.configuration(), 0)]);
        Self { machine, steps: 0, messages: Vec::new(), boundaries }
    }
}

pub struct Coins {
    pub ledger: Ledger,
    pub messages: Vec<Payment>,
    /// The configuration after each count of messages: `configurations[k]` after `k`.
    pub configurations: Vec<Word>,
}

impl Default for Coins {
    fn default() -> Self {
        let ledger = Ledger::default();
        let configurations = vec![ledger.configuration()];
        Self { ledger, messages: Vec::new(), configurations }
    }
}

/// A message to a shielded coins machine: a transaction's witnessed message, which it applied, or any other
/// message, which it passed.
#[derive(Clone, Debug)]
pub struct Shielding {
    pub taken: Taken,
    pub accumulator: Word,
    /// What the transaction published, if it is one.
    pub published: Option<shielded::Published>,
    /// What any other message did: a deposit's note, a refund, or nothing.
    pub outcome: Option<shielded::Taken>,
}

pub struct Shielded {
    pub ledger: shielded::Ledger,
    pub messages: Vec<Shielding>,
    /// The configuration after each count of messages.
    pub configurations: Vec<Word>,
}

impl Default for Shielded {
    fn default() -> Self {
        let ledger = shielded::Ledger::default();
        let configurations = vec![ledger.config()];
        Self { ledger, messages: Vec::new(), configurations }
    }
}

impl Shielded {
    /// Whether the machine, as it stands, can consume `taken`: a witnessed message only if it is a transaction's
    /// and applies, since no leaf consumes one that does not. Anything else is passed.
    pub fn consumes(&self, taken: &Taken) -> bool {
        taken.source != Source::Witnessed
            || shielded::Published::from_message(&taken.first).is_some_and(|p| self.ledger.check(&p).is_ok())
    }
}

pub enum Body {
    Brainfuck(Box<Brainfuck>),
    Coins(Box<Coins>),
    Shielded(Box<Shielded>),
    /// Not followed, and why.
    Skipped(&'static str),
}

/// One settlement of one machine.
#[derive(Clone, Debug)]
pub struct Settlement {
    pub machine: u64,
    pub at: At,
    pub before: Word,
    pub after: Word,
    pub inbox: Word,
    pub queue: u64,
    pub batched: bool,
    /// The messages its run consumed.
    pub messages: usize,
    /// Where `after` is in the machine's run, if it was found.
    pub position: Option<u64>,
    /// Whether what it consumed is what this replica's run held there: its unsettled tail still follows on.
    pub agreed: bool,
}

/// A machine of the hub.
///
/// Its run is every message it has consumed, in order: first the runs settlements consumed, as the hub logged
/// them; then a projection of what is to come, which is this replica's own (the queue's messages not yet
/// consumed, and on an operator the messages it took in). A settlement that consumed something else than the
/// projection's start replaces it: the machine is run again over the settled run and what is left.
pub struct Followed {
    pub index: u64,
    /// What its creator named it, as the `Created` log has it.
    pub name: String,
    pub app: Word,
    /// What created it, and alone posts to it: on the standard, the machine's vault, which anyone posts through.
    pub creator: [u8; 20],
    pub genesis: Word,
    pub domain: Word,
    pub created: At,
    pub body: Body,
    /// The messages posted to its queue, followed or not.
    pub posted: u64,
    pub queue: Vec<Queued>,
    /// The configuration the hub holds for it, the inbox accumulator and queue position it settled at, and how
    /// many messages of the run the settlements consumed.
    pub settled: Word,
    pub settled_inbox: Word,
    pub taken: u64,
    pub settled_count: usize,
    /// Where the settled configuration is in the machine's run: micro-steps taken for Brainfuck, messages
    /// consumed for coins. `None` for a machine not followed, or settled where the reference never stood.
    pub position: Option<u64>,
    /// Something the chain said that the reference does not agree with.
    pub alarm: Option<String>,
    /// The runs staged and not yet consumed or passed, by where each starts, and where each call starts and ends.
    pieces: HashMap<(run::Point, run::Point, run::Point), Piece>,
}

impl Followed {
    pub fn kind(&self) -> Option<&'static str> {
        match self.body {
            Body::Brainfuck(_) => Some("brainfuck"),
            Body::Coins(_) => Some("coins"),
            Body::Shielded(_) => Some("shielded"),
            Body::Skipped(_) => None,
        }
    }

    /// The run: every message the machine has consumed, settled or projected.
    pub fn run(&self) -> Vec<&Taken> {
        match &self.body {
            Body::Brainfuck(body) => body.messages.iter().map(|m| &m.taken).collect(),
            Body::Coins(body) => body.messages.iter().map(|m| &m.taken).collect(),
            Body::Shielded(body) => body.messages.iter().map(|m| &m.taken).collect(),
            Body::Skipped(_) => Vec::new(),
        }
    }

    /// Where the run's messages end past `position`, as far as `limit`: for each, the position it ends at, its
    /// index in the run, the configuration the machine stands at there, and the inbox accumulator. A message the
    /// machine was settled inside is not one a span from `position` can end with.
    pub fn boundaries(&self, position: u64, limit: u64) -> Vec<Boundary> {
        match &self.body {
            Body::Brainfuck(body) => body
                .messages
                .iter()
                .enumerate()
                .filter(|(_, m)| m.start >= position && m.start + m.steps > position && m.start + m.steps <= limit)
                .map(|(k, m)| Boundary { end: m.start + m.steps, index: k, after: m.after, accumulator: m.accumulator })
                .collect(),
            Body::Coins(body) => body
                .messages
                .iter()
                .enumerate()
                .skip(position as usize)
                .take_while(|(k, _)| (*k as u64) < limit)
                .map(|(k, m)| Boundary { end: k as u64 + 1, index: k, after: body.configurations[k + 1], accumulator: m.accumulator })
                .collect(),
            Body::Shielded(body) => body
                .messages
                .iter()
                .enumerate()
                .skip(position as usize)
                .take_while(|(k, _)| (*k as u64) < limit)
                .map(|(k, m)| Boundary { end: k as u64 + 1, index: k, after: body.configurations[k + 1], accumulator: m.accumulator })
                .collect(),
            Body::Skipped(_) => Vec::new(),
        }
    }

    /// The messages never posted in the run's unsettled tail: an operator took them from its pool into a run that
    /// no settlement has consumed yet.
    pub fn carried_unsettled(&self) -> Vec<&Taken> {
        let run = self.run();
        run[self.settled_count.min(run.len())..].iter().copied().filter(|t| t.source.queued().is_none()).collect()
    }

    /// Whether a message of this commitment waits to be consumed: in the queue past the last settlement, or in the
    /// run's unsettled tail. A message settled before may be posted or handed over again: the app decides what a
    /// second copy does.
    pub fn holds_unsettled(&self, commitment: &Word) -> bool {
        let run = self.run();
        self.queue.iter().any(|q| q.index >= self.taken && q.commitment == *commitment)
            || run[self.settled_count.min(run.len())..].iter().any(|t| t.commitment == *commitment)
    }

    /// Whether a settlement consumed a message of this commitment among the run's messages `from..` that are settled.
    pub fn consumed_since(&self, from: usize, commitment: &Word) -> bool {
        let run = self.run();
        run[from.min(self.settled_count).min(run.len())..self.settled_count.min(run.len())].iter().any(|t| t.commitment == *commitment)
    }

    /// Take out of the run's unsettled tail the messages never posted, keeping its queued ones. A settlement moved
    /// the machine and did not carry them: they are ordered again, after the queue, from where it now stands.
    pub fn release(&mut self) -> Vec<Taken> {
        let run = self.run();
        let start = self.settled_count.min(run.len());
        if run[start..].iter().all(|t| t.source.queued().is_some()) {
            return Vec::new();
        }
        let mut keep: Vec<Taken> = run[..start].iter().map(|t| (*t).clone()).collect();
        let mut out = Vec::new();
        for taken in &run[start..] {
            match taken.source {
                Source::Queued(_) => keep.push((*taken).clone()),
                _ => out.push((*taken).clone()),
            }
        }
        self.rebuild(keep);
        out
    }

    /// Where the machine stands with every message of its run taken: the end of its run so far.
    pub fn tip(&self) -> Option<u64> {
        match &self.body {
            Body::Brainfuck(body) => Some(body.steps),
            Body::Coins(body) => Some(body.messages.len() as u64),
            Body::Shielded(body) => Some(body.messages.len() as u64),
            Body::Skipped(_) => None,
        }
    }

    /// The configuration at the tip.
    pub fn tip_configuration(&self) -> Option<Word> {
        match &self.body {
            Body::Brainfuck(body) => Some(body.machine.configuration()),
            Body::Coins(body) => Some(body.ledger.configuration()),
            Body::Shielded(body) => Some(body.ledger.config()),
            Body::Skipped(_) => None,
        }
    }

    /// The messages not wholly settled.
    pub fn unsettled(&self) -> u64 {
        let Some(position) = self.position else { return 0 };
        match &self.body {
            Body::Brainfuck(body) => body.messages.iter().filter(|m| m.start + m.steps > position).count() as u64,
            Body::Coins(body) => (body.messages.len() as u64).saturating_sub(position),
            Body::Shielded(body) => (body.messages.len() as u64).saturating_sub(position),
            Body::Skipped(_) => 0,
        }
    }

    /// Where the machine's next run starts.
    pub fn start(&self) -> run::Point {
        run::Point::start(self.settled_inbox, self.taken)
    }

    /// The run's messages past the last settled one, each with its commitment, as a run's entries: what a
    /// settlement of the whole projection stages. A witnessed message is carried by its first stream alone.
    pub fn entries(&self, from: usize, to: usize) -> Vec<(run::Entry, Word)> {
        self.run()[from..to]
            .iter()
            .map(|taken| {
                let entry = match taken.source {
                    Source::Queued(_) => run::Entry::queued(),
                    Source::Whole => run::Entry::whole(&taken.first, &taken.second),
                    Source::Witnessed => run::Entry::witnessed(&taken.first),
                };
                (entry, taken.commitment)
            })
            .collect()
    }

    /// The count of the run's messages consumed by micro-step `position` (Brainfuck), or `position` (coins).
    pub fn consumed_by(&self, position: u64) -> usize {
        match &self.body {
            Body::Brainfuck(body) => body.messages.iter().take_while(|m| m.start < position || m.steps == 0 && m.start <= position).count(),
            Body::Coins(_) | Body::Shielded(_) => position as usize,
            Body::Skipped(_) => 0,
        }
    }

    /// Take one more message into the run.
    fn push(&mut self, taken: Taken) {
        let domain = self.domain;
        let mut alarm = None;
        match &mut self.body {
            Body::Skipped(_) => {}
            Body::Brainfuck(body) => {
                // A witnessed message is a private one, carried by its residue alone (`machine::private`).
                let private = taken.source == Source::Witnessed;
                let message = match Message::new(&taken.first, &taken.second) {
                    Ok(mut message) if !private || taken.second.is_empty() => {
                        message.entry = taken.entry;
                        message
                    }
                    _ => {
                        alarm = Some(format!("message {} is none a Brainfuck machine can consume", taken.id()));
                        Message::new(b"", b"").unwrap()
                    }
                };
                let exits = body.machine.standard.as_ref().map_or(0, |ledger| ledger.outbox.exits());
                body.machine.post(message);
                let start = body.steps;
                let (mut output, mut end) = (Vec::new(), "running");
                while let Some(step) = body.machine.step() {
                    body.steps += 1;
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
                let after = body.machine.configuration();
                body.boundaries.insert(after, body.steps);
                let ledger = body.machine.standard.as_ref().expect("a followed Brainfuck machine is on the standard");
                let accumulator = ledger.inbox;
                let refund = (ledger.outbox.exits() > exits).then_some(exits);
                body.messages.push(Program { taken, accumulator, start, steps: body.steps - start, output, end, after, refund });
            }
            Body::Coins(body) => {
                let outcome = match taken.source {
                    Source::Witnessed if taken.second.is_empty() => body.ledger.replay_witnessed(&domain, &taken.first),
                    Source::Witnessed => body.ledger.consume_witnessed(&domain, &taken.first, &taken.second).ok(),
                    _ => Some(body.ledger.consume(&domain, &taken.first, &taken.second, taken.entry)),
                };
                let outcome = outcome.unwrap_or_else(|| {
                    alarm = Some(format!("message {} is no witnessed transfer", taken.id()));
                    let flat = coins::flat(&taken.first);
                    body.ledger.standard.take(&Entry::Witnessed, &flat, &[0; 32], &mut aseity::Hints::default());
                    Outcome::Nothing(Why::Shape)
                });
                body.configurations.push(body.ledger.configuration());
                body.messages.push(Payment { taken, accumulator: body.ledger.inbox(), outcome });
            }
            Body::Shielded(body) => {
                // A witnessed message is a transaction's, and is applied; anything else deposits the wei it brings,
                // pays it back, or changes nothing but the inbox. A witnessed message that does not apply is consumed
                // by no leaf: a run read from the chain never holds one, and a projection does not take one in
                // (`Followed::admit`).
                let (published, outcome) = if taken.source == Source::Witnessed {
                    match shielded::Published::from_message(&taken.first).map(|p| body.ledger.apply(&p).map(|()| p)) {
                        Some(Ok(published)) => (Some(published), None),
                        _ => {
                            self.alarm = Some(format!("message {} is a witnessed message no leaf consumes", taken.id()));
                            return;
                        }
                    }
                } else {
                    (None, Some(body.ledger.take(&domain, taken.entry, &taken.first, &taken.second)))
                };
                body.configurations.push(body.ledger.config());
                body.messages.push(Shielding { taken, accumulator: body.ledger.inbox(), published, outcome });
            }
        }
        if alarm.is_some() {
            self.alarm = alarm;
        }
    }

    /// Run the machine again from its genesis over `run`.
    fn rebuild(&mut self, run: Vec<Taken>) {
        self.body = match self.body {
            Body::Skipped(why) => Body::Skipped(why),
            Body::Brainfuck(_) => Body::Brainfuck(Box::default()),
            Body::Coins(_) => Body::Coins(Box::default()),
            Body::Shielded(_) => Body::Shielded(Box::default()),
        };
        for taken in run {
            // A shielded transaction the projection held that no longer applies (another run spent its note first)
            // drops out of it.
            if let Body::Shielded(body) = &self.body
                && taken.at.tx.is_empty()
                && !body.consumes(&taken)
            {
                continue;
            }
            self.push(taken);
        }
    }

    /// Take into the run messages that were never posted: an operator's, which a settlement may carry. Returns
    /// those the machine cannot consume where its run stands (a shielded transaction that does not apply), which
    /// are left out.
    pub fn admit(&mut self, messages: Vec<Taken>) -> Vec<Taken> {
        let mut left = Vec::new();
        for taken in messages {
            match &self.body {
                Body::Shielded(body) if !body.consumes(&taken) => left.push(taken),
                _ => self.push(taken),
            }
        }
        left
    }

    /// Where configuration `after` is in the run, from `settled_count` messages on.
    fn locate(&self, after: &Word) -> Option<u64> {
        match &self.body {
            Body::Skipped(_) => None,
            Body::Brainfuck(body) => body.boundaries.get(after).copied().or_else(|| locate(&body.messages, after)),
            Body::Coins(body) => body.configurations.iter().position(|c| c == after).map(|k| k as u64),
            Body::Shielded(body) => body.configurations.iter().position(|c| c == after).map(|k| k as u64),
        }
    }
}

/// Where a Brainfuck machine sent `messages` stands at `target`, in micro-steps, by running it from its genesis.
pub fn locate(messages: &[Program], target: &Word) -> Option<u64> {
    let mut machine = Machine::on_standard();
    if machine.configuration() == *target {
        return Some(0);
    }
    for message in messages {
        let mut posted = Message::new(&message.taken.first, &message.taken.second).ok()?;
        posted.entry = message.taken.entry;
        machine.post(posted);
    }
    let mut steps = 0;
    while machine.step().is_some() {
        steps += 1;
        if machine.configuration() == *target {
            return Some(steps);
        }
    }
    None
}

pub struct Replica {
    pub settings: Settings,
    pub machines: Vec<Followed>,
    /// Every message posted to a followed machine, in the chain's order: the machine and the message's index.
    pub timeline: Vec<(u64, u64)>,
    pub settlements: Vec<Settlement>,
    /// Steps a settlement verified and did not apply: the machine, where, the step's start, and the reason.
    pub skipped: Vec<(u64, At, Word, u64)>,
    /// The first block not yet taken.
    pub next_block: u64,
    /// Logs that were not the hub's own, or did not decode.
    pub strays: u64,
    topics: [Word; 5],
    geneses: [Word; 3],
}

fn number(word: &[u8]) -> Option<u64> {
    (word.len() == 32 && word[..24].iter().all(|byte| *byte == 0)).then(|| u64::from_be_bytes(word[24..].try_into().unwrap()))
}

/// The `bytes` whose offset is the word at `at` of an event's data.
fn bytes_at(data: &[u8], at: usize) -> Option<Vec<u8>> {
    let offset = usize::try_from(number(data.get(at..at + 32)?)?).ok()?;
    let len = usize::try_from(number(data.get(offset..offset.checked_add(32)?)?)?).ok()?;
    Some(data.get(offset + 32..(offset + 32).checked_add(len)?)?.to_vec())
}

fn why(why: Why) -> &'static str {
    match why {
        Why::Shape => "its streams are of no kind's lengths",
        Why::Kind => "its first cell names no kind",
        Why::Absent => "a coin it spends is not there: never made, or spent",
        Why::Owner => "a coin it spends is another key's",
        Why::Amount => "the amount is more than its coins hold",
        Why::Signature => "the signature is not the owner's of this transfer on this machine",
        Why::Used => "the id of a coin it would make has been used",
        Why::Unpaid => "a deposit that sent no wei",
        Why::Full => "the outbox is full: the wei it sent stays held",
    }
}

fn clip(bytes: &[u8]) -> String {
    hex(&bytes[..bytes.len().min(CLIP)])
}

/// A value in wei from the decimal number it is written as.
pub fn unwei(text: &str) -> Result<Word, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("not a decimal number".to_string());
    }
    let mut word = [0u8; 32];
    for digit in text.bytes() {
        let mut carry = u32::from(digit - b'0');
        for byte in word.iter_mut().rev() {
            let at = u32::from(*byte) * 10 + carry;
            *byte = at as u8;
            carry = at >> 8;
        }
        if carry != 0 {
            return Err("more than 2^256 wei".to_string());
        }
    }
    Ok(word)
}

/// A value in wei, as the decimal number it is.
pub fn wei(word: &Word) -> String {
    let mut digits = Vec::new();
    let mut n = *word;
    while n.iter().any(|byte| *byte != 0) {
        let mut rest = 0u32;
        for byte in n.iter_mut() {
            let at = (rest << 8) | u32::from(*byte);
            *byte = (at / 10) as u8;
            rest = at % 10;
        }
        digits.push(b'0' + rest as u8);
    }
    if digits.is_empty() {
        digits.push(b'0');
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

impl Replica {
    pub fn new(settings: Settings) -> Self {
        Self {
            topics: [topic(CREATED), topic(POSTED), topic(SETTLED), topic(run::STAGED), topic(run::SKIPPED)],
            geneses: [Machine::on_standard().configuration(), Ledger::default().configuration(), shielded::Ledger::default().config()],
            settings,
            machines: Vec::new(),
            timeline: Vec::new(),
            settlements: Vec::new(),
            skipped: Vec::new(),
            next_block: 0,
            strays: 0,
        }
    }

    /// The topics a filter for the hub's logs names, in the order `Created`, `Posted`, `Settled`, `Staged`,
    /// `Skipped`.
    pub fn topics(&self) -> [Word; 5] {
        self.topics
    }

    /// Take a log as `eth_getLogs` gives it. Logs must come in the chain's order, each once.
    pub fn take_rpc_log(&mut self, log: &Value) -> Result<(), String> {
        let field = |name: &str| log[name].as_str().ok_or_else(|| format!("a log has no {name}"));
        let count = |name: &str| -> Result<u64, String> {
            u64::from_str_radix(field(name)?.trim_start_matches("0x"), 16).map_err(|_| format!("a log's {name} is no number"))
        };
        let address = unhex(field("address")?)?;
        if address != self.settings.hub {
            self.strays += 1;
            return Ok(());
        }
        let topics: Vec<Word> = log["topics"]
            .as_array()
            .ok_or("a log has no topics")?
            .iter()
            .map(|t| unhex_word(t.as_str().unwrap_or("")))
            .collect::<Result<_, _>>()?;
        let data = unhex(field("data")?)?;
        let at = At { block: count("blockNumber")?, tx: field("transactionHash")?.to_string(), log: count("logIndex")? };
        // A `Staged` log comes with the `Hub.stage` calls of its transaction, which hold its entries: whoever
        // fetched the log fetched them (`run::stage_calls`).
        let calls: Vec<Vec<u8>> = log["stageCalls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|call| call.as_str().and_then(|text| unhex(text).ok()))
            .collect();
        self.take_with(&topics, &data, at, &calls);
        Ok(())
    }

    /// Take a log of the hub: its topics, its data, where it is.
    pub fn take(&mut self, topics: &[Word], data: &[u8], at: At) {
        self.take_with(topics, data, at, &[]);
    }

    /// Take a log of the hub, with the `Hub.stage` calls of its transaction.
    pub fn take_with(&mut self, topics: &[Word], data: &[u8], at: At, calls: &[Vec<u8>]) {
        self.next_block = self.next_block.max(at.block + 1);
        let taken = match topics.first() {
            Some(first) if *first == self.topics[0] => self.created(topics, data, at),
            Some(first) if *first == self.topics[1] => self.posted(topics, data, at),
            Some(first) if *first == self.topics[2] => self.settled(topics, data, at),
            Some(first) if *first == self.topics[3] => self.staged(topics, data, at, calls),
            Some(first) if *first == self.topics[4] => self.skip(topics, data, at),
            _ => None,
        };
        if taken.is_none() {
            self.strays += 1;
        }
    }

    /// Every block below `block` has been asked for.
    pub fn scanned_to(&mut self, block: u64) {
        self.next_block = self.next_block.max(block);
    }

    fn created(&mut self, topics: &[Word], data: &[u8], at: At) -> Option<()> {
        let index = number(topics.get(1)?)?;
        let app = *topics.get(2)?;
        let creator: [u8; 20] = topics.get(3)?[12..].try_into().ok()?;
        let genesis: Word = data.get(..32)?.try_into().ok()?;
        let name: String = String::from_utf8_lossy(&bytes_at(data, 32)?).chars().filter(|c| !c.is_control()).take(64).collect();
        if index != self.machines.len() as u64 {
            return None;
        }
        let known = [Some(self.settings.brainfuck), Some(self.settings.coins), self.settings.shielded]
            .iter()
            .position(|id| *id == Some(app));
        let body = match known {
            None => Body::Skipped("its app is none this replica runs"),
            Some(kind) if genesis != self.geneses[kind] => Body::Skipped("it starts elsewhere than its app's genesis"),
            Some(0) => Body::Brainfuck(Box::default()),
            Some(1) => Body::Coins(Box::default()),
            Some(_) => Body::Shielded(Box::default()),
        };
        let position = (!matches!(body, Body::Skipped(_))).then_some(0);
        self.machines.push(Followed {
            index,
            name,
            app,
            creator,
            genesis,
            domain: domain(self.settings.chain_id, &self.settings.hub, index),
            created: at,
            body,
            posted: 0,
            queue: Vec::new(),
            settled: genesis,
            settled_inbox: [0; 32],
            taken: 0,
            settled_count: 0,
            position,
            alarm: None,
            pieces: HashMap::new(),
        });
        Some(())
    }

    fn posted(&mut self, topics: &[Word], data: &[u8], at: At) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let index = number(data.get(..32)?)?;
        let commitment: Word = data.get(32..64)?.try_into().ok()?;
        let origin: Word = data.get(64..96)?.try_into().ok()?;
        let value: Word = data.get(96..128)?.try_into().ok()?;
        let (first, second) = (bytes_at(data, 128)?, bytes_at(data, 160)?);
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        if index != followed.posted {
            followed.alarm = Some(format!("message {index} was logged where message {} belongs", followed.posted));
        }
        followed.posted += 1;
        if matches!(followed.body, Body::Skipped(_)) {
            return Some(());
        }
        let entry = Entry::Queued { origin, value };
        if entry.commitment(&coins::flat(&first), &coins::flat(&second)) != commitment {
            followed.alarm = Some(format!("message {index} commits otherwise than the hub logged"));
        }
        followed.queue.push(Queued { index, at: at.clone(), commitment, origin, value, first: first.clone(), second: second.clone() });
        followed.push(Taken { source: Source::Queued(index), entry, first, second, commitment, at });
        self.timeline.push((machine, index));
        Some(())
    }

    fn staged(&mut self, topics: &[Word], data: &[u8], at: At, calls: &[Vec<u8>]) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let mut staged = run::decode_staged(machine, data)?;
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        // Its entries, from the call it is of. A log whose call was not fetched (made inside another contract, by a
        // reader that cannot trace) stages nothing here: a settlement that consumes its run raises an alarm.
        let queue = &followed.queue;
        staged.entries = run::entries_of(&staged, calls, |position| {
            queue.iter().find(|q| q.index == position).map(|q| q.commitment)
        })?;
        // A run that starts before the machine's next is of no use to any settlement to come. One that starts
        // further on may be of use once the settlements before it land.
        if staged.from.queue >= followed.taken {
            followed.pieces.insert((staged.from, staged.at, staged.reached), Piece { at: staged.at, entries: staged.entries, logged: at });
        }
        Some(())
    }

    fn skip(&mut self, topics: &[Word], data: &[u8], at: At) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let before: Word = data.get(..32)?.try_into().ok()?;
        let reason = number(data.get(32..64)?)?;
        self.skipped.push((machine, at, before, reason));
        Some(())
    }

    fn settled(&mut self, topics: &[Word], data: &[u8], at: At) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let word = |k: usize| -> Option<Word> { data.get(32 * k..32 * k + 32)?.try_into().ok() };
        let (before, after, inbox) = (word(0)?, word(1)?, word(2)?);
        let queue = number(data.get(96..128)?)?;
        let batched = match number(data.get(128..160)?)? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        if before != followed.settled {
            followed.alarm = Some("a settlement starts elsewhere than the last one ended".to_string());
        }
        let from = followed.start();
        let reached = run::Point { accumulator: inbox, queue, batched };

        // The run the settlement consumed, from the staging calls back to where it starts.
        let mut chunks = Vec::new();
        let mut end = reached;
        let mut found = true;
        while end != from {
            let Some((key, _)) = followed.pieces.iter().find(|(key, _)| key.0 == from && key.2 == end) else {
                found = false;
                break;
            };
            let key = *key;
            let piece = followed.pieces[&key].clone();
            end = piece.at;
            chunks.push(piece);
        }
        let mut consumed = Vec::new();
        let mut next_queued = from.queue;
        for piece in chunks.iter().rev() {
            for entry in &piece.entries {
                let taken = match entry.kind {
                    run::Kind::Queued => {
                        let Some(queued) = followed.queue.get(next_queued as usize) else {
                            found = false;
                            break;
                        };
                        next_queued += 1;
                        Taken {
                            source: Source::Queued(queued.index),
                            entry: queued.entry(),
                            first: queued.first.clone(),
                            second: queued.second.clone(),
                            commitment: queued.commitment,
                            at: queued.at.clone(),
                        }
                    }
                    run::Kind::Whole | run::Kind::Witnessed => {
                        let mut taken = Taken::carried(&entry.first, &entry.second, entry.kind == run::Kind::Witnessed);
                        taken.at = piece.logged.clone();
                        taken
                    }
                };
                consumed.push(taken);
            }
        }
        let skipped = matches!(followed.body, Body::Skipped(_));
        if !found && !skipped {
            followed.alarm = Some("a settlement consumed a run this replica never saw staged".to_string());
        }

        // The projection's start is what was consumed, or the machine is run again over what was.
        let mut agreed = false;
        if found && !skipped {
            let start = followed.settled_count;
            let run = followed.run();
            let agrees = run.len() >= start + consumed.len()
                && run[start..start + consumed.len()].iter().zip(&consumed).all(|(a, b)| a.commitment == b.commitment);
            agreed = agrees;
            if !agrees {
                let mut carried: Vec<Word> = consumed.iter().filter(|t| t.source.queued().is_none()).map(|t| t.commitment).collect();
                let mut rest = Vec::new();
                for taken in &run[start..] {
                    match taken.source {
                        Source::Queued(index) if index < queue => {}
                        Source::Queued(_) => rest.push((*taken).clone()),
                        _ => match carried.iter().position(|c| *c == taken.commitment) {
                            Some(k) => {
                                carried.swap_remove(k);
                            }
                            None => rest.push((*taken).clone()),
                        },
                    }
                }
                // Queued messages the projection had not taken yet, which the settled run leaves in the queue.
                let mut whole: Vec<Taken> = run[..start].iter().map(|t| (*t).clone()).collect();
                whole.extend(consumed.iter().cloned());
                let mut have: std::collections::HashSet<u64> =
                    whole.iter().chain(rest.iter()).filter_map(|t| t.source.queued()).collect();
                for queued in &followed.queue {
                    if queued.index >= queue && have.insert(queued.index) {
                        rest.push(Taken {
                            source: Source::Queued(queued.index),
                            entry: queued.entry(),
                            first: queued.first.clone(),
                            second: queued.second.clone(),
                            commitment: queued.commitment,
                            at: queued.at.clone(),
                        });
                    }
                }
                rest.sort_by_key(|t| t.source.queued().map_or(1, |_| 0));
                whole.extend(rest);
                followed.rebuild(whole);
            }
            followed.settled_count = start + consumed.len();
        }
        followed.settled = after;
        followed.settled_inbox = inbox;
        followed.taken = queue;
        followed.pieces.retain(|key, _| key.0 != from && key.0.queue >= queue);
        followed.position = followed.locate(&after);
        if followed.position.is_none() && !skipped {
            followed.alarm = Some("the hub settled a configuration the reference never stood at".to_string());
        }
        let position = followed.position;
        self.settlements.push(Settlement {
            machine,
            at,
            before,
            after,
            inbox,
            queue,
            batched,
            messages: consumed.len(),
            position,
            agreed,
        });
        Some(())
    }

    /// One message, whole: its streams and (for a program) its output. `id` is `q<index>` or a commitment.
    pub fn message(&self, machine: u64, id: &str) -> Option<Value> {
        let followed = self.machines.get(usize::try_from(machine).ok()?)?;
        match &followed.body {
            Body::Brainfuck(body) => {
                let m = body.messages.iter().find(|m| m.taken.id() == id)?;
                Some(json!({
                    "machine": machine, "id": id, "queued": m.taken.source.queued(),
                    "first": hex(&m.taken.first), "second": hex(&m.taken.second), "output": hex(&m.output),
                }))
            }
            Body::Coins(body) => {
                let m = body.messages.iter().find(|m| m.taken.id() == id)?;
                Some(json!({
                    "machine": machine, "id": id, "queued": m.taken.source.queued(),
                    "first": hex(&m.taken.first), "second": hex(&m.taken.second),
                }))
            }
            Body::Shielded(body) => {
                let m = body.messages.iter().find(|m| m.taken.id() == id)?;
                Some(json!({
                    "machine": machine, "id": id, "queued": m.taken.source.queued(),
                    "first": hex(&m.taken.first), "second_len": m.taken.second.len(),
                }))
            }
            Body::Skipped(_) => None,
        }
    }

    /// The coins a key holds on a machine: id (hex) and value in wei (decimal), by id.
    pub fn owned(&self, machine: u64, owner: &coins::Key) -> Vec<(String, String)> {
        match self.machines.get(machine as usize).map(|followed| &followed.body) {
            Some(Body::Coins(body)) => body.ledger.owned(owner).into_iter().map(|(id, value)| (hex(&id), wei(&value))).collect(),
            _ => Vec::new(),
        }
    }

    fn machine_json(&self, followed: &Followed) -> Value {
        let tip = match &followed.body {
            Body::Skipped(_) => Value::Null,
            Body::Brainfuck(body) => {
                let machine = &body.machine;
                let cells: Vec<(usize, u8)> =
                    machine.cells.iter().enumerate().filter(|(_, cell)| **cell != 0).map(|(i, cell)| (i, *cell)).collect();
                let tail = machine.output.len().saturating_sub(4096);
                let ledger = machine.standard.as_ref().expect("a followed Brainfuck machine is on the standard");
                json!({
                    "configuration": hex(&machine.configuration()), "inbox": hex(&ledger.inbox),
                    "held": wei(&ledger.held), "exits": ledger.outbox.exits(), "outbox": hex(&ledger.outbox.root()),
                    "position": body.steps, "dp": machine.config.dp,
                    "cells": cells.iter().take(512).collect::<Vec<_>>(), "nonzero": cells.len(),
                    "output_len": machine.output.len(), "output_tail": hex(&machine.output[tail..]),
                })
            }
            Body::Coins(body) => {
                let ledger = &body.ledger;
                let coins: Vec<Value> = ledger
                    .coins
                    .iter()
                    .take(1024)
                    .map(|(id, coin)| json!({ "id": hex(id), "owner": hex(&coin.owner), "value": wei(&coin.value) }))
                    .collect();
                json!({
                    "configuration": hex(&ledger.configuration()), "inbox": hex(&ledger.inbox()),
                    "position": body.messages.len(), "root": hex(&ledger.tree.root()),
                    "coins": coins, "live": ledger.coins.len(), "held": wei(&ledger.standard.held),
                    "exits": ledger.standard.outbox.exits(), "outbox": hex(&ledger.standard.outbox.root()),
                })
            }
            Body::Shielded(body) => {
                let ledger = &body.ledger;
                let transactions = body.messages.iter().filter(|m| m.published.is_some()).count();
                json!({
                    "configuration": hex(&ledger.config()), "inbox": hex(&ledger.inbox()),
                    "position": body.messages.len(), "anchor": hex(&ledger.root()),
                    "notes": ledger.count, "spent": ledger.nullifiers.spent(), "held": wei(&ledger.held()),
                    "exits": ledger.standard.outbox.exits(), "outbox": hex(&ledger.standard.outbox.root()),
                    "roots": ledger.anchors.len(), "transactions": transactions,
                    "nullifier_root": hex(&ledger.nullifiers.root()), "history_root": hex(&ledger.history.root()),
                })
            }
        };
        let skipped = match followed.body {
            Body::Skipped(why) => Some(why),
            _ => None,
        };
        json!({
            "index": followed.index, "name": followed.name, "app": hex(&followed.app), "kind": followed.kind(), "skipped": skipped,
            "creator": hex(&followed.creator),
            "domain": hex(&followed.domain), "genesis": hex(&followed.genesis), "created": followed.created.json(),
            "posted": followed.posted, "unsettled": followed.unsettled(), "taken": followed.taken,
            "settled": {
                "configuration": hex(&followed.settled), "position": followed.position, "inbox": hex(&followed.settled_inbox),
                "queue": followed.taken, "messages": followed.settled_count,
            },
            "tip": tip, "alarm": followed.alarm,
        })
    }

    fn taken_json(taken: &Taken) -> Value {
        let (origin, value) = match &taken.entry {
            Entry::Queued { origin, value } => (Some(hex(&origin[12..])), Some(wei(value))),
            _ => (None, None),
        };
        json!({
            "id": taken.id(), "queued": taken.source.queued(), "source": taken.source.kind().name(),
            "at": taken.at.json(), "commitment": hex(&taken.commitment), "origin": origin, "value": value,
        })
    }

    fn entry_json(followed: &Followed, k: usize) -> Option<Value> {
        let machine = followed.index;
        let position = followed.position.unwrap_or(0);
        let mut out = match &followed.body {
            Body::Skipped(_) => return None,
            Body::Brainfuck(body) => {
                let m = body.messages.get(k)?;
                let done = position.saturating_sub(m.start).min(m.steps);
                let mut out = Self::taken_json(&m.taken);
                let fields = json!({
                    "machine": machine, "kind": "brainfuck", "accumulator": hex(&m.accumulator),
                    "program": clip(&m.taken.first), "program_len": m.taken.first.len(),
                    "input": clip(&m.taken.second), "input_len": m.taken.second.len(),
                    "output": clip(&m.output), "output_len": m.output.len(),
                    "end": m.end, "start": m.start, "steps": m.steps, "refund": m.refund,
                    "settled_steps": done, "settled": k < followed.settled_count && position >= m.start + m.steps,
                });
                out.as_object_mut()?.extend(fields.as_object()?.clone());
                out
            }
            Body::Coins(body) => {
                let m = body.messages.get(k)?;
                let first = &m.taken.first;
                // What the message asks for, read as each kind reads it, whatever came of it.
                let asks = if first.len() == coins::MINT_BYTES {
                    json!({
                        "what": "deposit", "owner": hex(&first[16..48]), "salt": hex(&first[48..64]),
                        "id": hex(&coins::mint_id(first[16..48].try_into().unwrap(), first[48..64].try_into().unwrap())),
                    })
                } else if first.len() == coins::BODY_BYTES {
                    let withdraw = first[..16] == coins::cell(coins::KIND_WITHDRAW);
                    json!({
                        "what": if withdraw { "withdrawal" } else { "transfer" },
                        "coins": [hex(&first[16..48]), hex(&first[48..80])],
                        "owner": hex(&first[80..112]),
                        "to": if withdraw { hex(&first[124..144]) } else { hex(&first[112..144]) },
                        "amount": wei(first[144..176].try_into().unwrap()),
                    })
                } else {
                    json!({ "what": "neither" })
                };
                let outcome = match &m.outcome {
                    Outcome::Deposited { id } => json!({ "did": "deposited", "id": hex(id), "value": m.taken_value() }),
                    Outcome::Refunded { why: reason, exit } => json!({ "did": "refunded", "why": why(*reason), "exit": exit }),
                    Outcome::Withdrawn { spent, change, exit } => json!({
                        "did": "withdrew",
                        "spent": spent.iter().map(|id| hex(id)).collect::<Vec<_>>(),
                        "change": change.map(|id| hex(&id)), "exit": exit,
                    }),
                    Outcome::Sent { spent, paid, change } => json!({
                        "did": "sent",
                        "spent": spent.iter().map(|id| hex(id)).collect::<Vec<_>>(),
                        "paid": paid.map(|id| hex(&id)), "change": change.map(|id| hex(&id)),
                    }),
                    Outcome::Nothing(reason) => json!({ "did": "nothing", "why": why(*reason) }),
                };
                let mut out = Self::taken_json(&m.taken);
                let fields = json!({
                    "machine": machine, "kind": "coins", "accumulator": hex(&m.accumulator),
                    "first": clip(first), "first_len": first.len(), "second_len": m.taken.second.len(),
                    "asks": asks, "outcome": outcome, "settled": k < followed.settled_count,
                });
                out.as_object_mut()?.extend(fields.as_object()?.clone());
                out
            }
            Body::Shielded(body) => {
                let m = body.messages.get(k)?;
                // A transaction's whole published data: what a wallet rebuilds the machine from, and the note
                // ciphertexts it scans for its own notes.
                let transaction = m.published.map(|p| {
                    json!({
                        "anchor": hex(&p.anchor), "nullifiers": [hex(&p.nullifiers[0]), hex(&p.nullifiers[1])],
                        "commitments": [hex(&p.commitments[0]), hex(&p.commitments[1])],
                        "to": hex(&p.to), "paid": p.value.to_string(),
                        "ciphertexts": [hex(&p.sealed.note), hex(&p.sealed.change)],
                    })
                });
                // A deposit's note: its commitment and slot, which its owner's wallet finds by the inner commitment
                // it posted.
                let did = m.outcome.map(|outcome| match outcome {
                    shielded::Taken::Deposited { commitment, slot } => {
                        json!({ "did": "deposited", "commitment": hex(&commitment), "slot": slot })
                    }
                    shielded::Taken::Refunded { exit } => json!({ "did": "refunded", "exit": exit }),
                    shielded::Taken::Passed => json!({ "did": "nothing" }),
                });
                let mut out = Self::taken_json(&m.taken);
                let fields = json!({
                    "machine": machine, "kind": "shielded", "accumulator": hex(&m.accumulator),
                    "first": clip(&m.taken.first), "first_len": m.taken.first.len(), "second_len": m.taken.second.len(),
                    "transaction": transaction, "outcome": did, "after": hex(&body.configurations[k + 1]),
                    "settled": k < followed.settled_count,
                });
                out.as_object_mut()?.extend(fields.as_object()?.clone());
                out
            }
        };
        // Its place in the machine's run: what a page counts and orders a machine's messages by.
        out["index"] = json!(k);
        Some(out)
    }

    /// Every message of every followed machine's run, in the chain's order of where its bytes were logged (a
    /// message the chain has not seen, last).
    pub fn timeline_json(&self) -> Vec<Value> {
        let mut entries: Vec<(u64, u64, u64, Value)> = Vec::new();
        for followed in &self.machines {
            let run = followed.run();
            for (k, taken) in run.iter().enumerate() {
                if let Some(entry) = Self::entry_json(followed, k) {
                    let unseen = taken.at.tx.is_empty();
                    let block = if unseen { u64::MAX } else { taken.at.block };
                    entries.push((block, taken.at.log, followed.index, entry));
                }
            }
        }
        entries.sort_by_key(|(block, log, machine, _)| (*block, *log, *machine));
        entries.into_iter().map(|entry| entry.3).collect()
    }

    /// Everything the replica holds, for a page: the machines, their messages, the settlements.
    pub fn state(&self) -> Value {
        json!({
            "chain_id": self.settings.chain_id, "hub": hex(&self.settings.hub),
            "apps": {
                "brainfuck": hex(&self.settings.brainfuck), "coins": hex(&self.settings.coins),
                "shielded": self.settings.shielded.map(|id| hex(&id)),
            },
            "limits": {
                "bytes": machine::MAX_BYTES, "budget": machine::BUDGET,
                "signature_bytes": coins::SIGNATURE_BYTES,
            },
            "next_block": self.next_block, "strays": self.strays,
            "machines": self.machines.iter().map(|followed| self.machine_json(followed)).collect::<Vec<_>>(),
            "timeline": self.timeline_json(),
            "settlements": self.settlements.iter().map(|s| json!({
                "machine": s.machine, "at": s.at.json(), "before": hex(&s.before), "after": hex(&s.after),
                "inbox": hex(&s.inbox), "queue": s.queue, "batched": s.batched, "messages": s.messages,
                "position": s.position,
            })).collect::<Vec<_>>(),
            "skipped": self.skipped.iter().map(|(machine, at, before, reason)| json!({
                "machine": machine, "at": at.json(), "before": hex(before), "reason": reason,
            })).collect::<Vec<_>>(),
        })
    }
}

/// The logs a hub would emit, for tests and for a page with no chain: the same bytes the contract logs.
pub mod logs {
    use super::*;

    fn number(n: u64) -> Word {
        let mut word = [0; 32];
        word[24..].copy_from_slice(&n.to_be_bytes());
        word
    }

    fn log(hub: &[u8; 20], topics: &[Word], data: &[u8], block: u64, index: u64) -> Value {
        json!({
            "address": hex(hub), "topics": topics.iter().map(|t| hex(t)).collect::<Vec<_>>(), "data": hex(data),
            "blockNumber": format!("0x{block:x}"), "transactionHash": hex(&keccak256::hash(&number(block << 16 | index))),
            "logIndex": format!("0x{index:x}"),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn created(
        hub: &[u8; 20],
        machine: u64,
        app: &Word,
        creator: &[u8; 20],
        genesis: &Word,
        name: &str,
        block: u64,
        index: u64,
    ) -> Value {
        let mut data = genesis.to_vec();
        data.extend(number(64));
        data.extend(number(name.len() as u64));
        data.extend(name.as_bytes());
        data.resize(data.len().div_ceil(32) * 32, 0);
        log(hub, &[topic(CREATED), number(machine), *app, aseity::address(creator)], &data, block, index)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn posted(
        hub: &[u8; 20],
        machine: u64,
        message: u64,
        entry: &Entry,
        first: &[u8],
        second: &[u8],
        block: u64,
        index: u64,
    ) -> Value {
        let padded = |len: usize| len.div_ceil(32) * 32;
        let Entry::Queued { origin, value } = entry else { panic!("only a queued message is posted") };
        let commitment = entry.commitment(&coins::flat(first), &coins::flat(second));
        let mut data = Vec::new();
        data.extend(number(message));
        data.extend(commitment);
        data.extend(origin);
        data.extend(value);
        data.extend(number(192));
        data.extend(number(192 + 32 + padded(first.len()) as u64));
        for stream in [first, second] {
            data.extend(number(stream.len() as u64));
            data.extend(stream);
            data.resize(data.len() + padded(stream.len()) - stream.len(), 0);
        }
        log(hub, &[topic(POSTED), number(machine)], &data, block, index)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn settled(
        hub: &[u8; 20],
        machine: u64,
        before: &Word,
        after: &Word,
        reached: &run::Point,
        block: u64,
        index: u64,
    ) -> Value {
        let data = [
            before.as_slice(),
            after,
            &reached.accumulator,
            &number(reached.queue),
            &number(u64::from(reached.batched)),
        ]
        .concat();
        log(hub, &[topic(SETTLED), number(machine)], &data, block, index)
    }

    /// The `Staged` log of a `Hub.stage` call, from its calldata and where it reached, with the call beside it as a
    /// reader fetches it (`stageCalls`).
    pub fn staged(hub: &[u8; 20], calldata: &[u8], reached: &run::Point, block: u64, index: u64) -> Value {
        let body = &calldata[4..];
        let machine = number(u64::from_be_bytes(body[24..32].try_into().unwrap()));
        let mut data = Vec::new();
        data.extend(&body[32..32 * 6]);
        data.extend(reached.accumulator);
        data.extend(number(reached.queue));
        data.extend(number(u64::from(reached.batched)));
        let mut log = log(hub, &[topic(run::STAGED), machine], &data, block, index);
        log["stageCalls"] = serde_json::json!([hex(calldata)]);
        log
    }
}

/// Checks that are the same wherever this is compiled: a page runs them in the browser, a test natively, and
/// the two must say the same. Returns what it computed, to compare, or what failed.
pub fn selftest() -> Result<String, String> {
    use coins::{Coin, Transfer};
    let ensure = |ok: bool, what: &str| if ok { Ok(()) } else { Err(what.to_string()) };
    let domain = domain(1337, &[0x11; 20], 3);
    let (alice, bob) = ([0xa1u8; 32], [0xb0u8; 32]);
    let (a, b) = (coins::public_key(&alice), coins::public_key(&bob));
    let mut said = vec![hex(&domain), hex(&a), hex(&b)];

    // Coins by id: a mint, a transfer of it, and one that spends the transfer's change ahead of it.
    let salt = [7u8; 16];
    let minted = coins::mint_id(&a, &salt);
    let pay = Transfer::send([minted; 2], a, b, aseity::number(40));
    let signature = pay.sign(&domain, &alice);
    said.push(hex(&keccak256::hash(&signature)));
    ensure(coins::signed(&a, &pay.digest(&domain), &signature), "a signature made here is accepted here")?;
    let mut flipped = signature.clone();
    flipped[4000] ^= 1;
    ensure(!coins::signed(&a, &pay.digest(&domain), &flipped), "a changed signature is refused")?;
    let [paid, change] = pay.outputs(&domain);
    let next = Transfer::send([change; 2], a, b, aseity::number(60));
    let next_signature = next.sign(&domain, &alice);
    let mut ledger = Ledger::default();
    let wallet = aseity::address(&[0xa1; 20]);
    let deposit = Entry::Queued { origin: wallet, value: aseity::number(100) };
    let whole = Entry::Whole;
    ensure(ledger.consume(&domain, &coins::mint(&a, &salt), &[], deposit) == Outcome::Deposited { id: minted }, "a deposit")?;
    ensure(
        ledger.consume(&domain, &coins::mint(&a, &salt), &[], deposit) == Outcome::Refunded { why: Why::Used, exit: 0 },
        "a deposit again, refunded",
    )?;
    ensure(ledger.consume(&domain, &coins::mint(&a, &[8; 16]), &[], whole) == Outcome::Nothing(Why::Unpaid), "a deposit of nothing")?;
    ensure(
        ledger.consume(&domain, &next.body(), &next_signature, whole) == Outcome::Nothing(Why::Absent),
        "a transfer ahead of its coin",
    )?;
    ensure(
        ledger.consume(&domain, &pay.body(), &signature, whole)
            == Outcome::Sent { spent: vec![minted], paid: Some(paid), change: Some(change) },
        "a transfer",
    )?;
    ensure(
        matches!(ledger.consume(&domain, &next.body(), &next_signature, whole), Outcome::Sent { change: None, .. }),
        "the transfer ahead of its coin, posted again",
    )?;
    ensure(ledger.owned(&a).is_empty(), "the change is spent")?;
    let held = ledger.owned(&b).iter().fold([0; 32], |sum, (_, value)| aseity::add(&sum, value));
    ensure(held == aseity::number(100), "Bob holds it all")?;
    ensure(ledger.standard.held == aseity::number(100), "the machine holds the first deposit, and paid back the second")?;
    said.push(hex(&ledger.configuration()));
    let ledger = Ledger::with(&[([0x5a; 32], Coin { owner: a, value: aseity::number(100) })]);
    said.push(hex(&ledger.configuration()));

    // A Brainfuck machine: Hello World, sent with wei it pays back, then an echo, on one tape.
    let mut machine = Machine::on_standard();
    let hello = b"++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.";
    machine.post(Message::queued(hello, b"", wallet, aseity::number(7)).map_err(|_| "a message")?);
    machine.post(Message::new(b",[.,]", b"lean").map_err(|_| "a message")?);
    let steps = machine.run(u64::MAX);
    ensure(machine.output == b"Hello World!\nlean", "the machine's output")?;
    said.push(format!("{steps}"));
    let ledger = machine.standard.as_ref().unwrap();
    ensure(ledger.held == [0; 32] && ledger.outbox.exits() == 1, "the machine paid the wei back")?;
    said.push(hex(&machine.configuration()));
    Ok(said.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_selftest_passes() {
        let said = selftest().expect("the checks pass");
        println!("{said}");
    }

    #[test]
    fn wei_is_written_and_read() {
        for text in ["0", "7", "5000000000", "340282366920938463463374607431768211456"] {
            assert_eq!(wei(&unwei(text).unwrap()), text);
        }
        assert_eq!(unwei("340282366920938463463374607431768211456").unwrap(), {
            let mut word = [0; 32];
            word[15] = 1;
            word
        });
        assert!(unwei(&"9".repeat(78)).is_err());
        assert!(unwei("1e9").is_err());
    }

    #[test]
    fn calldata_is_the_abi_of_post() {
        let data = post_calldata(b"abc", &[7u8; 33]);
        assert_eq!(&data[..4], &topic(POST)[..4]);
        assert_eq!(data.len(), 4 + 32 * 2 + (32 + 32) + (32 + 64));
        assert_eq!(bytes_at(&data[4..], 0).unwrap(), b"abc");
        assert_eq!(bytes_at(&data[4..], 32).unwrap(), vec![7u8; 33]);
    }
}
