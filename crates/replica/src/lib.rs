//! The hub's machines, rebuilt from the chain's logs alone.
//!
//! The hub contract keeps a few words a machine. Everything else is in its logs: `Created` names a machine's app
//! and where it starts, `Posted` carries each queued message's bytes in the chain's order, `Staged` where a
//! `Hub.stage` call took a run (the bytes of the messages it carries are that call's calldata, fetched beside the
//! log as its `stageCalls`), `Settled` which run a proof consumed and where it moved the machine. A [`Replica`] is fed those logs, in order, and runs the reference machines over them: each
//! machine's kind, as registered ([`kinds`]). What it holds is what anyone can check from the chain,
//! with no operator to trust and no prover to run.
//!
//! It is compiled twice: natively into the operator, and to WebAssembly for a page.
//!
//! `create` is anyone's to call, so a machine may be of an app this replica does not know, or start somewhere
//! other than the app's genesis. Such a machine is not followed, and stops nothing.

pub mod kinds;
pub mod run;

use aseity::Entry;
use kinds::{Counts, Follow, Kind, Pushed};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

pub type Word = [u8; 32];

/// The events of `Hub.sol`.
pub const CREATED: &str = "Created(uint256,bytes32,address,bytes32,string)";
pub const POSTED: &str = "Posted(uint256,uint256,bytes32,address,uint256,bytes,bytes)";
pub const SETTLED: &str = "Settled(uint256,bytes32,bytes32,bytes32,uint256,bool)";
pub const PINNED: &str = "Pinned(uint256,bytes32)";
pub const STATED: &str = "Stated(bytes32,bytes32,bytes32,uint256)";
/// `Hub.create` with a fact program: the machine's queue takes facts of that program routed to it.
pub const ACCEPTS: &str = "Accepts(uint256,bytes32)";
/// `Hub.route`: a fact, stated, routed to a machine's queue as a fact entry (`docs/contention.md`).
pub const ROUTED: &str = "Routed(uint256,uint256,bytes32,bytes32,bytes32,bytes)";
/// A batch was posted (`Hub.postBatch`): its entries were logged as `Routed`, in its transaction, just before.
pub const BATCH: &str = "Batch(bytes32,address,bytes32,bytes32,uint256,bytes32,uint256)";
/// `Hub.Marker`: a posted batch's marker in a machine's queue (plan v4).
pub const MARKER: &str = "Marker(uint256,uint256,bytes32,bytes32,bytes32,uint256)";
/// `Hub.Messages`: a batch of posted messages (plan v4), with its aggregate's deferred claim.
pub const MESSAGES: &str = "Messages(bytes32,address,bytes32,bytes32,uint256,bytes32,bytes32,bytes32,uint256,bytes)";
/// `Uploads.appendEntry`, whose calldata holds a posted entry's bytes.
pub const APPEND_ENTRY: &str = "appendEntry(uint256,uint256,uint256,bytes32,bytes,bytes)";

/// A posted batch as one machine's queue takes it: its marker (the batch, the hash of the machine's entries in it,
/// the block's timestamp), the verdict it is taken under, and the machine's entries of it, in posted order. Whoever
/// fetches a `Marker` log fetches the entries beside it, from the upload's `appendEntry` calls (`batchEntries`).
///
/// Until step 7 the hub records no verdict but ACCEPTED, which a settlement records as it states the batch's fact:
/// a batch whose marker reaches a machine is taken as accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batched {
    pub batch: Word,
    pub e_m: Word,
    pub time: u64,
    pub verdict: aseity::posted::Verdict,
    pub entries: Vec<aseity::posted::Entry>,
}

impl Batched {
    /// Whether the entries are the ones the marker names.
    pub fn whole(&self) -> bool {
        self.entries.iter().fold([0; 32], |e, x| aseity::posted::entries_step(&e, &x.hash())) == self.e_m
    }
}

/// A posted entry's bytes from an `appendEntry` call's calldata, if it is one.
pub fn append_entry(input: &[u8]) -> Option<aseity::posted::Entry> {
    if input.get(..4)? != &topic(APPEND_ENTRY)[..4] {
        return None;
    }
    let data = &input[4..];
    Some(aseity::posted::Entry {
        machine: number(data.get(32..64)?)?,
        kind: number(data.get(64..96)?)?,
        pid: data.get(96..128)?.try_into().ok()?,
        outputs: bytes_at(data, 128)?,
        payload: bytes_at(data, 160)?,
    })
}
/// `Hub.pin(machine)`: anyone pins a machine's configuration, so its exits can be withdrawn under it.
pub const PIN: &str = "pin(uint256)";
/// `MachineVault.withdraw(envelope, index, to, value, path, payee)`.
pub const WITHDRAW: &str = "withdraw((bytes32,bytes32,uint256,bytes32,uint256,bytes32,bytes32),uint256,bytes32,uint256,bytes32[32],address)";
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

/// What the replica is told to follow: a hub, and the kinds of machine it can run, each by its app id.
#[derive(Clone)]
pub struct Settings {
    pub chain_id: u64,
    pub hub: [u8; 20],
    pub kinds: Vec<Arc<dyn Kind>>,
}

impl Settings {
    /// A hub's machines of the three kinds this crate knows, by their app ids; with no `shielded`, no shielded
    /// machine is followed.
    pub fn standard(chain_id: u64, hub: [u8; 20], brainfuck: Word, coins: Word, shielded: Option<Word>) -> Self {
        Self { chain_id, hub, kinds: kinds::standard(brainfuck, coins, shielded) }
    }

    /// A hub's machines of the kinds named in `apps` (a JSON object of name to app id, as an operator's
    /// `config.json` gives it), of those this crate knows; a name it does not know is passed over.
    pub fn of_apps(chain_id: u64, hub: [u8; 20], apps: &Value) -> Result<Self, String> {
        let id = |name: &str| -> Result<Option<Word>, String> {
            apps.get(name).and_then(Value::as_str).map(unhex_word).transpose().map_err(|why| format!("the {name} app's id: {why}"))
        };
        let mut kinds: Vec<Arc<dyn Kind>> = Vec::new();
        if let Some(app) = id("brainfuck")? {
            kinds.push(Arc::new(kinds::Brainfuck::new(app)));
        }
        if let Some(app) = id("coins")? {
            kinds.push(Arc::new(kinds::Coins::new(app)));
        }
        if let Some(app) = id("shielded")? {
            kinds.push(Arc::new(kinds::Shielded::new(app)));
        }
        Ok(Self { chain_id, hub, kinds })
    }

    /// The kind of an app id, if it is registered.
    pub fn kind(&self, app: &Word) -> Option<&Arc<dyn Kind>> {
        self.kinds.iter().find(|kind| kind.app() == *app)
    }

    /// The kind of a name, if it is registered.
    pub fn named(&self, name: &str) -> Option<&Arc<dyn Kind>> {
        self.kinds.iter().find(|kind| kind.name() == name)
    }
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kinds: Vec<(&str, String)> = self.kinds.iter().map(|kind| (kind.name(), hex(&kind.app()))).collect();
        f.debug_struct("Settings").field("chain_id", &self.chain_id).field("hub", &hex(&self.hub)).field("kinds", &kinds).finish()
    }
}

/// Where a message of a run came from: the machine's queue (by its index there), or a run that carried it
/// whole or witnessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Queued(u64),
    Whole,
    Witnessed,
    /// A private run's public stream, opening the commitment the queued message before it holds.
    Reveal,
    /// A fact entry staged in a run: its first stream, and the fact's word as its second.
    Fact,
}

impl Source {
    pub fn kind(self) -> run::Kind {
        match self {
            Source::Queued(_) => run::Kind::Queued,
            Source::Whole => run::Kind::Whole,
            Source::Witnessed => run::Kind::Witnessed,
            Source::Reveal => run::Kind::Reveal,
            Source::Fact => run::Kind::Fact,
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
    /// For a message brought proven (its poster's node, which no one else could make): the configuration its proof
    /// starts at. It applies there alone, so a run that would take it elsewhere leaves it out.
    pub from: Option<Word>,
    /// For a posted batch's marker: the batch and the machine's entries of it.
    pub batch: Option<Batched>,
}

impl Taken {
    /// A message carried by a run, not posted: whole, or witnessed with its signature (which the operator that
    /// proves it holds, and no one reading the chain does).
    pub fn carried(first: &[u8], second: &[u8], witnessed: bool) -> Self {
        let (source, entry, commitment) = if witnessed {
            (Source::Witnessed, Entry::Witnessed, aseity::witnessed_commitment(first))
        } else {
            (Source::Whole, Entry::Whole, aseity::commitment(first, second))
        };
        Self { source, entry, first: first.to_vec(), second: second.to_vec(), commitment, at: At::default(), from: None, batch: None }
    }

    /// A reveal: a private run's public stream `first`, opening the commitment `c` and claiming the escrow's entry
    /// `index`. Its second stream names both ([`aseity::reveal_stream`]).
    pub fn revealed(first: &[u8], c: &Word, index: u64) -> Self {
        let entry = Entry::Reveal { c: *c, index };
        let commitment = entry.commitment(&aseity::flat(first), &aseity::ZERO);
        let second = aseity::reveal_stream(c, index);
        Self { source: Source::Reveal, entry, first: first.to_vec(), second, commitment, at: At::default(), from: None, batch: None }
    }

    /// A fact entry staged in a run: its first stream `first`, and the word of the fact it carries.
    pub fn fact(first: &[u8], word: &Word) -> Self {
        let entry = Entry::Fact { word: *word };
        let commitment = entry.commitment(&aseity::flat(first), &aseity::ZERO);
        Self { source: Source::Fact, entry, first: first.to_vec(), second: word.to_vec(), commitment, at: At::default(), from: None, batch: None }
    }

    /// The same, brought proven from configuration `from`.
    pub fn proven_from(mut self, from: Word) -> Self {
        self.from = Some(from);
        self
    }

    /// What names it among a machine's messages: `q<index>` for a queued one, the commitment for another.
    pub fn id(&self) -> String {
        match self.source {
            Source::Queued(index) => format!("q{index}"),
            _ => hex(&self.commitment),
        }
    }

    /// The posting a prover consumes, if it holds all of it.
    pub fn posting(&self) -> aseity::Posting {
        aseity::Posting { first: self.first.clone(), second: self.second.clone(), entry: self.entry }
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
    /// For a fact routed to the queue (`Routed`), the word of the fact: its second stream is the word too.
    pub fact: Option<Word>,
    /// For a posted batch's marker: the batch and the machine's entries of it.
    pub batch: Option<Batched>,
}

impl Queued {
    /// How the inbox takes it.
    pub fn entry(&self) -> Entry {
        match self.fact {
            Some(word) => Entry::Fact { word },
            None => Entry::Queued { origin: self.origin, value: self.value },
        }
    }

    /// The message of the run it is.
    pub fn taken(&self) -> Taken {
        Taken {
            source: Source::Queued(self.index),
            entry: self.entry(),
            first: self.first.clone(),
            second: self.second.clone(),
            commitment: self.commitment,
            at: self.at.clone(),
            from: None,
            batch: self.batch.clone(),
        }
    }

    /// Whether it is a fact routed to the queue, which a run takes before any batched entry.
    pub fn routed(&self) -> bool {
        self.fact.is_some()
    }
}

/// One `Hub.stage` call, kept until a settlement consumes its run or moves past where it starts.
#[derive(Clone, Debug)]
struct Piece {
    at: run::Point,
    entries: Vec<run::Entry>,
    logged: At,
}

/// A configuration of the standard, opened: its kind's word and its standard ledger's words, which
/// `MachineVault.withdraw` reads an exit under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub app: Word,
    pub inbox: Word,
    pub held: Word,
    pub outbox: Word,
    pub exits: u64,
    /// The escrow's word, `H(root, entries)`.
    pub escrow: Word,
    /// The posted part's word (`aseity::Ledger::posted_word`).
    pub posted: Word,
}

impl Envelope {
    pub fn of(app: &Word, ledger: &aseity::Ledger) -> Self {
        Self {
            app: *app,
            inbox: ledger.inbox_word(),
            held: ledger.held,
            outbox: ledger.outbox.root(),
            exits: ledger.outbox.exits(),
            escrow: ledger.escrow_word(),
            posted: ledger.posted_word(),
        }
    }

    /// Its hash: the configuration it opens.
    pub fn hash(&self) -> Word {
        aseity::configuration(&self.app, &self.inbox, &self.held, &self.escrow, &self.outbox, self.exits, &self.posted)
    }

    pub fn json(&self) -> Value {
        json!({
            "app": hex(&self.app), "inbox": hex(&self.inbox), "held": wei(&self.held), "outbox": hex(&self.outbox),
            "exits": self.exits, "escrow": hex(&self.escrow), "posted": hex(&self.posted),
        })
    }

    /// Its seven words, as `MachineVault.withdraw` takes the struct.
    fn abi(&self) -> Vec<u8> {
        [self.app, self.inbox, self.held, self.outbox, aseity_word(self.exits), self.escrow, self.posted].concat()
    }
}

/// A number as a big-endian word, as the EVM has it.
fn aseity_word(n: u64) -> Word {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&n.to_be_bytes());
    word
}

/// A configuration a machine's creator, or anyone, pinned on the hub (`Hub.pin`).
#[derive(Clone, Debug)]
pub struct Pin {
    pub configuration: Word,
    pub at: At,
    /// The configuration opened, once found: it hashes to the configuration, so it stays right whatever the run
    /// becomes, and a pin inside a message is run to once.
    pub envelope: Option<Envelope>,
}

/// A message of a machine's run, and what taking it did: the accumulator after it, where it starts and ends (in
/// messages, or micro-steps for a kind that counts them), the configuration after it, and the kind's view of it.
#[derive(Clone, Debug)]
pub struct Record {
    pub taken: Taken,
    pub accumulator: Word,
    /// The verdict chain after it: the machine's, from its creation, over every batch whose marker its run crossed.
    pub vacc: Word,
    pub start: u64,
    pub end: u64,
    pub after: Word,
    /// The configuration after it, opened.
    pub envelope: Envelope,
    pub view: Value,
    pub detail: Value,
    /// What it did to the standard's escrow, read off the ledger before and after it.
    pub escrow: Option<Escrowed>,
}

/// What a message did to the standard's escrow: whichever kind took it, the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Escrowed {
    /// A commitment: its wei went in as entry `index`.
    Put(u64),
    /// A reveal claimed entry `index`.
    Claimed(u64),
    /// A cancel paid entry `index` back to its poster.
    Cancelled(u64),
    /// A cancel that found no open entry of its poster's at its index.
    Idle,
}

impl Escrowed {
    /// What `taken` did, the escrow `before` it and `after` it.
    fn of(taken: &Taken, before: &aseity::Escrow, after: &aseity::Escrow) -> Option<Self> {
        let cleared = (0..before.entries.len()).find(|&i| before.entries[i].is_some() && after.entries.get(i).is_some_and(Option::is_none));
        let cancel = matches!(taken.source, Source::Queued(_)) && taken.first == aseity::CANCEL;
        match cleared {
            Some(i) if taken.source == Source::Reveal => Some(Self::Claimed(i as u64)),
            Some(i) => Some(Self::Cancelled(i as u64)),
            None if after.entries.len() > before.entries.len() => Some(Self::Put(before.entries.len() as u64)),
            None if cancel => Some(Self::Idle),
            None => None,
        }
    }

    fn json(self) -> Value {
        match self {
            Self::Put(index) => json!({ "did": "escrowed", "index": index }),
            Self::Claimed(index) => json!({ "did": "claimed", "index": index }),
            Self::Cancelled(index) => json!({ "did": "cancelled", "index": index }),
            Self::Idle => json!({ "did": "idle", "index": null }),
        }
    }
}

/// Where a message of a run ends: what a span that ends with it claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boundary {
    pub end: u64,
    pub index: usize,
    pub after: Word,
    /// The inbox word a span that ends here claims (`Hub.inboxWord`).
    pub accumulator: Word,
}

impl Record {
    /// The inbox word a span that ends with this message claims: the accumulator alone until a batch is crossed,
    /// then `H(accumulator | vacc)` (`Hub.inboxWord`).
    pub fn inbox(&self) -> Word {
        aseity::inbox_word(&self.accumulator, &self.vacc)
    }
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
    /// Its kind, if this replica runs it; the machine as the kind runs it; or why it is not followed.
    pub of: Option<Arc<dyn Kind>>,
    pub follow: Option<Box<dyn Follow>>,
    pub skipped: Option<&'static str>,
    /// Its run: every message it has consumed, settled or projected.
    pub records: Vec<Record>,
    /// Where in the run the machine stood at each configuration it ended a message at, and at its genesis.
    stands: HashMap<Word, u64>,
    /// Its genesis, opened.
    genesis_envelope: Option<Envelope>,
    /// The configurations pinned on the hub, in the chain's order.
    pub pins: Vec<Pin>,
    /// What created it, and alone posts to it: on the standard, the machine's vault, which anyone posts through.
    pub creator: [u8; 20],
    pub genesis: Word,
    pub domain: Word,
    pub created: At,
    /// The messages posted to its queue, followed or not.
    pub posted: u64,
    pub queue: Vec<Queued>,
    /// The configuration the hub holds for it, the inbox accumulator and queue position it settled at, and how
    /// many messages of the run the settlements consumed.
    pub settled: Word,
    pub settled_inbox: Word,
    /// The verdict chain the hub holds for it (`Hub.vaccs`): over every batch its settled runs crossed.
    pub settled_vacc: Word,
    pub taken: u64,
    pub settled_count: usize,
    /// Where the settled configuration is in the machine's run: micro-steps taken for Brainfuck, messages
    /// consumed for coins. `None` for a machine not followed, or settled where the reference never stood.
    pub position: Option<u64>,
    /// Something the chain said that the reference does not agree with.
    pub alarm: Option<String>,
    /// The runs staged and not yet consumed or passed, by where each starts, and where each call starts and ends.
    pieces: HashMap<(run::Point, run::Point, run::Point), Piece>,
    /// The fact program whose facts may be routed to its queue (`Accepts`), if any.
    pub facts: Option<Word>,
}

impl Followed {
    pub fn kind(&self) -> Option<&'static str> {
        self.of.as_ref().map(|kind| kind.name())
    }

    /// The run: every message the machine has consumed, settled or projected.
    pub fn run(&self) -> Vec<&Taken> {
        self.records.iter().map(|record| &record.taken).collect()
    }

    /// Where the run's messages end past `position`, as far as `limit`: for each, the position it ends at, its
    /// index in the run, the configuration the machine stands at there, and the inbox accumulator. A message the
    /// machine was settled inside is not one a span from `position` can end with.
    pub fn boundaries(&self, position: u64, limit: u64) -> Vec<Boundary> {
        self.records
            .iter()
            .enumerate()
            .filter(|(_, m)| m.start >= position && m.end > position && m.end <= limit)
            .map(|(k, m)| Boundary { end: m.end, index: k, after: m.after, accumulator: m.inbox() })
            .collect()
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
        self.follow.as_ref().map(|_| self.records.last().map_or(0, |record| record.end))
    }

    /// The configuration at the tip.
    pub fn tip_configuration(&self) -> Option<Word> {
        self.follow.as_ref().map(|follow| follow.configuration())
    }

    /// The messages not wholly settled.
    pub fn unsettled(&self) -> u64 {
        let Some(position) = self.position else { return 0 };
        self.records.iter().filter(|m| m.end > position).count() as u64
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
                    Source::Reveal => run::Entry { kind: run::Kind::Reveal, first: taken.first.clone(), second: taken.second.clone() },
                    Source::Fact => run::Entry { kind: run::Kind::Fact, first: taken.first.clone(), second: taken.second.clone() },
                };
                (entry, taken.commitment)
            })
            .collect()
    }

    /// The count of the run's messages consumed by `position`: a message of no micro-step at `position` is.
    pub fn consumed_by(&self, position: u64) -> usize {
        self.records.iter().take_while(|m| m.start < position || m.start == m.end && m.start <= position).count()
    }

    /// Take one more message into the run.
    fn push(&mut self, taken: Taken) {
        let Some(follow) = &mut self.follow else { return };
        let escrow = follow.standard().escrow.clone();
        match follow.push(&taken) {
            Pushed::Refused(alarm) => self.alarm = Some(alarm),
            Pushed::Took(took) => {
                let start = self.records.last().map_or(0, |record| record.end);
                let end = start + took.steps;
                self.stands.entry(took.after).or_insert(end);
                if took.alarm.is_some() {
                    self.alarm = took.alarm;
                }
                let envelope = Envelope::of(&follow.app(), follow.standard());
                if envelope.hash() != took.after {
                    self.alarm = Some(format!("message {}: the configuration after it does not open to the standard's", taken.id()));
                }
                let (accumulator, after, view, detail) = (took.accumulator, took.after, took.view, took.detail);
                let escrow = Escrowed::of(&taken, &escrow, &follow.standard().escrow);
                let before = self.records.last().map_or(self.settled_vacc, |record| record.vacc);
                let vacc = taken.batch.as_ref().map_or(before, |b| aseity::posted::verdict_step(&before, &b.batch, b.verdict));
                self.records.push(Record { taken, accumulator, vacc, start, end, after, envelope, view, detail, escrow });
            }
        }
    }

    /// Run the machine again from its genesis over `run`.
    fn rebuild(&mut self, run: Vec<Taken>) {
        let Some(kind) = self.of.clone() else { return };
        let mut follow = kind.start(&self.domain);
        if let Some(program) = self.facts {
            follow.accept(&program);
        }
        self.stands = HashMap::from([(follow.configuration(), 0)]);
        self.genesis_envelope = Some(Envelope::of(&follow.app(), follow.standard()));
        self.follow = Some(follow);
        self.records.clear();
        for taken in run {
            // A message the projection held that no longer applies (a shielded transaction whose note another run
            // spent first) drops out of it.
            if taken.at.tx.is_empty() && !self.applies(&taken) {
                continue;
            }
            self.push(taken);
        }
    }

    /// Whether a message of the run is a routed fact this replica's operator projects, not yet logged: queued, and
    /// read from no log.
    fn speculative(taken: &Taken) -> bool {
        taken.source.queued().is_some() && taken.at.tx.is_empty()
    }

    /// The facts projected as routed and not yet logged, in the run's order.
    pub fn projected_routes(&self) -> Vec<&Taken> {
        self.run().into_iter().filter(|t| Self::speculative(t)).collect()
    }

    /// Project a fact this replica's operator is to route to the queue in its next settlement (`Hub.route`): the
    /// entry of first stream `first` and fact word `word`, at the queue's next free place, before the first batched
    /// message of the unsettled tail (rule F). The `Routed` log, when it comes, takes its place; a message logged to
    /// the queue first moves every projected route out (`posted`, `routed`). Returns the message, or `None` if the
    /// machine takes no facts.
    pub fn project_route(&mut self, first: &[u8], word: &Word) -> Option<Taken> {
        self.facts?;
        let index = self.posted + self.projected_routes().len() as u64;
        let entry = Entry::Fact { word: *word };
        let commitment = entry.commitment(&aseity::flat(first), &aseity::ZERO);
        let taken = Taken {
            source: Source::Queued(index),
            entry,
            first: first.to_vec(),
            second: word.to_vec(),
            commitment,
            at: At::default(),
            from: None,
            batch: None,
        };
        let run: Vec<Taken> = self.run().into_iter().cloned().collect();
        let start = self.settled_count.min(run.len());
        match run[start..].iter().position(|t| t.source.queued().is_none()) {
            None => self.push(taken.clone()),
            Some(k) => {
                let mut whole = run;
                whole.insert(start + k, taken.clone());
                self.rebuild(whole);
            }
        }
        Some(taken)
    }

    /// The queue's message `index` is logged with `commitment`: a projected route there of the same commitment is that
    /// message, and is given its log. Any other projected route is moved out of the run: its place in the queue is
    /// taken. Whether the message was projected.
    fn logged_to_queue(&mut self, index: u64, commitment: &Word, at: &At) -> bool {
        let found = self.records.iter_mut().find(|record| {
            Self::speculative(&record.taken) && record.taken.source == Source::Queued(index) && record.taken.commitment == *commitment
        });
        if let Some(record) = found {
            record.taken.at = at.clone();
            return true;
        }
        if self.projected_routes().is_empty() {
            return false;
        }
        let kept: Vec<Taken> = self.run().into_iter().filter(|t| !Self::speculative(t)).cloned().collect();
        self.rebuild(kept);
        false
    }

    /// Take a message no settlement has consumed out of the run, by its id: the run is taken again without it, and
    /// what no longer applies leaves with it. Whether it was there.
    pub fn drop_unsettled(&mut self, id: &str) -> bool {
        let run: Vec<Taken> = self.run().into_iter().cloned().collect();
        let Some(at) = run.iter().position(|taken| taken.id() == id).filter(|at| *at >= self.settled_count) else { return false };
        let kept: Vec<Taken> = run.into_iter().enumerate().filter(|(k, _)| *k != at).map(|(_, taken)| taken).collect();
        self.rebuild(kept);
        true
    }

    /// Take into the run messages that were never posted: an operator's, which a settlement may carry. Returns
    /// those the machine cannot consume where its run stands (a shielded transaction that does not apply), which
    /// are left out.
    pub fn admit(&mut self, messages: Vec<Taken>) -> Vec<Taken> {
        let mut left = Vec::new();
        for taken in messages {
            if !self.applies(&taken) {
                left.push(taken);
            } else {
                self.push(taken);
            }
        }
        left
    }

    /// Whether a message not posted applies where the run stands: the kind consumes it there, and one brought proven
    /// starts where its proof does.
    pub fn applies(&self, taken: &Taken) -> bool {
        let Some(follow) = &self.follow else { return true };
        // A reveal is no different: it applies at the tip, while the escrow holds an entry under its commitment.
        taken.from.is_none_or(|from| follow.configuration() == from) && follow.consumes(taken)
    }

    /// The configuration the run stood at before its message `k`.
    pub fn before(&self, k: usize) -> Word {
        k.checked_sub(1).map_or(self.genesis, |j| self.records[j].after)
    }

    /// Where configuration `after` is in the run.
    fn locate(&self, after: &Word) -> Option<u64> {
        let follow = self.follow.as_ref()?;
        self.stands.get(after).copied().or_else(|| follow.locate(&self.run(), after))
    }

    /// A configuration of the run, opened: at the genesis, after a message, or (for a kind that counts micro-steps)
    /// inside one, which the kind runs again to find.
    pub fn envelope_of(&self, configuration: &Word) -> Option<Envelope> {
        let follow = self.follow.as_ref()?;
        let found = if self.genesis_envelope.is_some_and(|e| e.hash() == *configuration) {
            self.genesis_envelope
        } else if let Some(record) = self.records.iter().find(|record| record.after == *configuration) {
            Some(record.envelope)
        } else {
            let position = self.locate(configuration)?;
            follow.envelope_at(&self.run(), position).map(|(app, ledger)| Envelope::of(&app, &ledger))
        };
        found.filter(|envelope| envelope.hash() == *configuration)
    }

    /// Whether a settlement has taken the machine to `configuration`, or past it: its genesis, a configuration pinned,
    /// or one its settled run ended a message at. Not one it is only projected to reach.
    pub fn stood_at(&self, configuration: &Word) -> bool {
        self.settled == *configuration
            || self.genesis == *configuration
            || self.pins.iter().any(|pin| pin.configuration == *configuration)
            || self.stands.get(configuration).is_some_and(|at| self.position.is_some_and(|settled| *at <= settled))
    }

    /// Every exit the run has made, in the outbox's order: each one's account and wei.
    pub fn exits(&self) -> &[(Word, Word)] {
        self.follow.as_ref().map_or(&[], |follow| &follow.standard().outbox.owed)
    }

    /// What `MachineVault.withdraw` is shown to pay exit `index` under the pinned configuration `configuration`:
    /// the envelope, the exit and its path. `None` if the configuration is not pinned, or holds no such exit.
    pub fn exit_proof(&self, configuration: &Word, index: u64) -> Option<(Envelope, Word, Word, [Word; aseity::DEPTH])> {
        let pin = self.pins.iter().find(|pin| pin.configuration == *configuration)?;
        let envelope = pin.envelope.or_else(|| self.envelope_of(configuration))?;
        if index >= envelope.exits {
            return None;
        }
        let exits = self.exits();
        let first = usize::try_from(envelope.exits).ok().filter(|n| *n <= exits.len())?;
        let outbox = aseity::Outbox {
            leaves: exits[..first].iter().map(|(to, value)| aseity::exit_leaf(to, value)).collect(),
            owed: exits[..first].to_vec(),
        };
        if outbox.root() != envelope.outbox {
            return None;
        }
        let (to, value) = exits[index as usize];
        Some((envelope, to, value, outbox.path(index)))
    }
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
    /// Every set of facts the hub stated, by its root: each fact's program and word, in the set's order.
    pub facts: std::collections::BTreeMap<Word, Vec<Option<(Word, Word)>>>,
    /// Every batch posted (`Hub.postBatch`), in the chain's order.
    pub batches: Vec<PostedBatch>,
    /// The batches of posted messages, in the chain's order.
    pub messages: Vec<MessagesBatch>,
    /// The `Routed` logs of the transaction being read, until its `Batch` log claims them.
    routed_in_tx: Vec<(String, BatchEntry)>,
    topics: [Word; 12],
}

/// One entry of a posted batch: the machine and queue place it took, and the fact it needs stated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchEntry {
    pub machine: u64,
    pub index: u64,
    pub program: Word,
    pub fact: Word,
}

/// A batch posted to the hub: its aggregate's upload, by fingerprint and length, the word the aggregate claims (the
/// list tree over its entries' facts), and its entries, in order.
#[derive(Clone, Debug)]
pub struct PostedBatch {
    pub id: Word,
    pub poster: [u8; 20],
    pub upload: Word,
    pub fingerprint: Word,
    pub length: u64,
    pub word: Word,
    pub entries: Vec<BatchEntry>,
    pub at: At,
}

impl PostedBatch {
    /// The facts its aggregate states, in order: what a root that takes the aggregate as a child states.
    pub fn facts(&self) -> Vec<(Word, Word)> {
        self.entries.iter().map(|e| (e.program, e.fact)).collect()
    }
}

/// A batch of posted messages (`Hub.Messages`): its upload, by id, fingerprint and length; the hash of the
/// aggregate's deferred claim and the claim's cells, which a lander needs beside the uploaded proof; the aggregate
/// word the hub computed; the entries hash; how many entries.
#[derive(Clone, Debug)]
pub struct MessagesBatch {
    pub id: Word,
    pub poster: [u8; 20],
    pub upload: Word,
    pub fingerprint: Word,
    pub length: u64,
    pub header: Word,
    pub word: Word,
    pub entries: Word,
    pub count: u64,
    pub header_cells: Vec<u8>,
    pub at: At,
}

/// `Hub.factWord(program, fact)`: a leaf of a set of facts.
pub fn fact_word(program: &Word, fact: &Word) -> Word {
    let mut tag = [0u8; 16];
    tag[..8].copy_from_slice(b"hub/fact");
    keccak256::hash(&[&program[..], &fact[..], &tag[..]].concat())
}

/// The siblings of leaf `index` of a set of facts, the lowest first, as `Hub.isFact` climbs them.
pub fn fact_path(words: &[Word], mut index: usize) -> Vec<Word> {
    let mut layer = words.to_vec();
    layer.resize(layer.len().next_power_of_two().max(1), [0; 32]);
    let mut path = Vec::new();
    while layer.len() > 1 {
        path.push(layer[index ^ 1]);
        layer = layer.chunks(2).map(|pair| keccak256::hash_pair(&pair[0], &pair[1])).collect();
        index /= 2;
    }
    path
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
            topics: [
                topic(CREATED),
                topic(POSTED),
                topic(SETTLED),
                topic(run::STAGED),
                topic(run::SKIPPED),
                topic(PINNED),
                topic(STATED),
                topic(ACCEPTS),
                topic(ROUTED),
                topic(BATCH),
                topic(MARKER),
                topic(MESSAGES),
            ],
            settings,
            machines: Vec::new(),
            timeline: Vec::new(),
            settlements: Vec::new(),
            skipped: Vec::new(),
            next_block: 0,
            strays: 0,
            facts: Default::default(),
            batches: Vec::new(),
            messages: Vec::new(),
            routed_in_tx: Vec::new(),
        }
    }

    /// The topics a filter for the hub's logs names, in the order `Created`, `Posted`, `Settled`, `Staged`,
    /// `Skipped`, `Pinned`, `Stated`, `Accepts`, `Routed`, `Batch`, `Marker`, `Messages`.
    pub fn topics(&self) -> [Word; 12] {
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
        // A `Marker` log comes with its batch's entries for the machine, read from the upload's calls.
        let entries: Vec<aseity::posted::Entry> = log["batchEntries"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|call| call.as_str().and_then(|text| unhex(text).ok()).and_then(|input| append_entry(&input)))
            .collect();
        self.take_full(&topics, &data, at, &calls, entries);
        Ok(())
    }

    /// Take a log of the hub: its topics, its data, where it is.
    pub fn take(&mut self, topics: &[Word], data: &[u8], at: At) {
        self.take_with(topics, data, at, &[]);
    }

    /// Take a log of the hub, with the `Hub.stage` calls of its transaction.
    pub fn take_with(&mut self, topics: &[Word], data: &[u8], at: At, calls: &[Vec<u8>]) {
        self.take_full(topics, data, at, calls, Vec::new());
    }

    /// Take a log of the hub, with the `Hub.stage` calls of its transaction and, for a `Marker`, its entries.
    pub fn take_full(&mut self, topics: &[Word], data: &[u8], at: At, calls: &[Vec<u8>], entries: Vec<aseity::posted::Entry>) {
        self.next_block = self.next_block.max(at.block + 1);
        let taken = match topics.first() {
            Some(first) if *first == self.topics[0] => self.created(topics, data, at),
            Some(first) if *first == self.topics[1] => self.posted(topics, data, at),
            Some(first) if *first == self.topics[2] => self.settled(topics, data, at),
            Some(first) if *first == self.topics[3] => self.staged(topics, data, at, calls),
            Some(first) if *first == self.topics[4] => self.skip(topics, data, at),
            Some(first) if *first == self.topics[5] => self.pinned(topics, data, at),
            Some(first) if *first == self.topics[6] => self.stated(topics, data),
            Some(first) if *first == self.topics[7] => self.accepts(topics),
            Some(first) if *first == self.topics[8] => self.routed(topics, data, at),
            Some(first) if *first == self.topics[9] => self.batch(topics, data, at),
            Some(first) if *first == self.topics[10] => self.marker(topics, data, at, entries),
            Some(first) if *first == self.topics[11] => self.messages_batch(topics, data, at),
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
        let (of, skipped) = match self.settings.kind(&app) {
            None => (None, Some("its app is none this replica runs")),
            Some(kind) if genesis != kind.genesis() => (None, Some("it starts elsewhere than its app's genesis")),
            Some(kind) => (Some(kind.clone()), None),
        };
        let position = of.is_some().then_some(0);
        let mut followed = Followed {
            index,
            name,
            app,
            creator,
            genesis,
            domain: domain(self.settings.chain_id, &self.settings.hub, index),
            created: at,
            of,
            follow: None,
            skipped,
            records: Vec::new(),
            stands: HashMap::new(),
            genesis_envelope: None,
            pins: Vec::new(),
            posted: 0,
            queue: Vec::new(),
            settled: genesis,
            settled_inbox: [0; 32],
            settled_vacc: [0; 32],
            taken: 0,
            settled_count: 0,
            position,
            alarm: None,
            pieces: HashMap::new(),
            facts: None,
        };
        followed.rebuild(Vec::new());
        self.machines.push(followed);
        Some(())
    }

    /// A posted batch's marker in a machine's queue: a queued message whose commitment is the marker's, taken with
    /// the machine's entries of the batch. A marker whose entries were not all fetched raises the alarm: the
    /// machine cannot go past it.
    fn marker(&mut self, topics: &[Word], data: &[u8], at: At, entries: Vec<aseity::posted::Entry>) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let word = |k: usize| -> Option<Word> { data.get(32 * k..32 * k + 32)?.try_into().ok() };
        let index = number(&word(0)?)?;
        let (commitment, batch, e_m) = (word(1)?, word(2)?, word(3)?);
        let time = number(&word(4)?)?;
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        if index != followed.posted {
            followed.alarm = Some(format!("message {index} was logged where message {} belongs", followed.posted));
        }
        followed.posted += 1;
        if followed.follow.is_none() {
            return Some(());
        }
        if aseity::posted::marker(&batch, &e_m, time) != commitment {
            followed.alarm = Some(format!("marker {index} commits otherwise than the hub logged"));
        }
        let batched = Batched { batch, e_m, time, verdict: aseity::posted::Verdict::Accepted, entries };
        if !batched.whole() {
            followed.alarm = Some(format!("the entries of marker {index} were not all read"));
        }
        let entry = Entry::Queued { origin: [0; 32], value: [0; 32] };
        followed.logged_to_queue(index, &commitment, &at);
        followed.queue.push(Queued {
            index,
            at: at.clone(),
            commitment,
            origin: [0; 32],
            value: [0; 32],
            first: Vec::new(),
            second: Vec::new(),
            fact: None,
            batch: Some(batched.clone()),
        });
        followed.push(Taken {
            source: Source::Queued(index),
            entry,
            first: Vec::new(),
            second: Vec::new(),
            commitment,
            at,
            from: None,
            batch: Some(batched),
        });
        self.timeline.push((machine, index));
        Some(())
    }

    fn messages_batch(&mut self, topics: &[Word], data: &[u8], at: At) -> Option<()> {
        let word = |k: usize| -> Option<Word> { data.get(32 * k..32 * k + 32)?.try_into().ok() };
        self.messages.push(MessagesBatch {
            id: *topics.get(1)?,
            poster: topics.get(2)?[12..].try_into().ok()?,
            upload: word(0)?,
            fingerprint: word(1)?,
            length: number(&word(2)?)?,
            header: word(3)?,
            word: word(4)?,
            entries: word(5)?,
            count: number(&word(6)?)?,
            header_cells: bytes_at(data, 7 * 32)?,
            at,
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
        if followed.follow.is_none() {
            return Some(());
        }
        let entry = Entry::Queued { origin, value };
        if entry.commitment(&aseity::flat(&first), &aseity::flat(&second)) != commitment {
            followed.alarm = Some(format!("message {index} commits otherwise than the hub logged"));
        }
        followed.logged_to_queue(index, &commitment, &at);
        followed.queue.push(Queued {
            index,
            at: at.clone(),
            commitment,
            origin,
            value,
            first: first.clone(),
            second: second.clone(),
            fact: None,
            batch: None,
        });
        followed.push(Taken { source: Source::Queued(index), entry, first, second, commitment, at, from: None, batch: None });
        self.timeline.push((machine, index));
        Some(())
    }

    fn accepts(&mut self, topics: &[Word]) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let program = *topics.get(2)?;
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        followed.facts = Some(program);
        if let Some(follow) = &mut followed.follow {
            follow.accept(&program);
        }
        Some(())
    }

    /// A fact routed to a machine's queue. It takes a place in the queue's order as a posted message does, and a run
    /// takes it before any batched entry (`Hub.sol`'s rule F): the projection puts it before the first message of
    /// its unsettled tail that was not queued, and runs again from there.
    /// A batch's log: it claims the `Routed` logs its transaction logged before it, its entries.
    fn batch(&mut self, topics: &[Word], data: &[u8], at: At) -> Option<()> {
        let id = *topics.get(1)?;
        let poster: [u8; 20] = topics.get(2)?[12..].try_into().ok()?;
        let upload: Word = data.get(..32)?.try_into().ok()?;
        let fingerprint: Word = data.get(32..64)?.try_into().ok()?;
        let length = number(data.get(64..96)?)?;
        let word: Word = data.get(96..128)?.try_into().ok()?;
        let count = usize::try_from(number(data.get(128..160)?)?).ok()?;
        let routed = std::mem::take(&mut self.routed_in_tx);
        let mine: Vec<BatchEntry> = routed.into_iter().filter(|(tx, _)| *tx == at.tx).map(|(_, e)| e).collect();
        if mine.len() < count {
            return None;
        }
        let entries = mine[mine.len() - count..].to_vec();
        self.batches.push(PostedBatch { id, poster, upload, fingerprint, length, word, entries, at });
        Some(())
    }

    fn routed(&mut self, topics: &[Word], data: &[u8], at: At) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let index = number(data.get(..32)?)?;
        let commitment: Word = data.get(32..64)?.try_into().ok()?;
        let program: Word = data.get(64..96)?.try_into().ok()?;
        let fact: Word = data.get(96..128)?.try_into().ok()?;
        let first = bytes_at(data, 128)?;
        self.routed_in_tx.retain(|(tx, _)| *tx == at.tx);
        self.routed_in_tx.push((at.tx.clone(), BatchEntry { machine, index, program, fact }));
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        if index != followed.posted {
            followed.alarm = Some(format!("message {index} was logged where message {} belongs", followed.posted));
        }
        followed.posted += 1;
        if followed.follow.is_none() {
            return Some(());
        }
        let word = fact_word(&program, &fact);
        if aseity::fact_commitment(&aseity::flat(&first), &word) != commitment {
            followed.alarm = Some(format!("fact {index} commits otherwise than the hub logged"));
        }
        let queued = Queued {
            index,
            at,
            commitment,
            origin: [0; 32],
            value: [0; 32],
            first,
            second: word.to_vec(),
            fact: Some(word),
            batch: None,
        };
        let taken = queued.taken();
        let projected = followed.logged_to_queue(index, &commitment, &taken.at);
        followed.queue.push(queued);
        if projected {
            self.timeline.push((machine, index));
            return Some(());
        }
        let run: Vec<Taken> = followed.run().into_iter().cloned().collect();
        let start = followed.settled_count.min(run.len());
        match run[start..].iter().position(|t| t.source.queued().is_none()) {
            None => followed.push(taken),
            Some(k) => {
                let mut whole = run;
                whole.insert(start + k, taken);
                followed.rebuild(whole);
            }
        }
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

    fn stated(&mut self, topics: &[Word], data: &[u8]) -> Option<()> {
        let (program, root) = (*topics.get(1)?, *topics.get(2)?);
        let fact: Word = data.get(..32)?.try_into().ok()?;
        let index = usize::try_from(number(data.get(32..64)?.try_into().ok()?)?).ok().filter(|i| *i < 1 << 16)?;
        let set = self.facts.entry(root).or_default();
        if set.len() <= index {
            set.resize(index + 1, None);
        }
        set[index] = Some((program, fact));
        Some(())
    }

    /// Where the hub stated that program `program` made `fact`: the set's root, the fact's place in it, and its path,
    /// as `Hub.isFact` takes them. `None` unless a set the replica has seen whole holds it.
    pub fn fact_place(&self, program: &Word, fact: &Word) -> Option<(Word, usize, Vec<Word>)> {
        self.facts.iter().find_map(|(root, set)| {
            let index = set.iter().position(|entry| *entry == Some((*program, *fact)))?;
            let words: Vec<Word> = set.iter().map(|entry| entry.map(|(p, f)| fact_word(&p, &f))).collect::<Option<_>>()?;
            Some((*root, index, fact_path(&words, index)))
        })
    }

    /// A fact about a machine read back: program `program` stated `statement` of `configuration`. Which machine the
    /// configuration is of, whether the hub pinned it there (`MachineFact.heldAt`) and whether the machine stands at
    /// it now (`MachineFact.holdsNow`), and where the hub stated it: the set's root, the fact's place and its path, as
    /// `Hub.isFact` takes them. `None` if no set the replica has seen whole holds it.
    pub fn machine_fact(&self, program: &Word, configuration: &Word, statement: &Word) -> Option<Value> {
        let fact = aseity::h(configuration, statement);
        let (root, index, path) = self.fact_place(program, &fact)?;
        let machines: Vec<Value> = self
            .machines
            .iter()
            .filter(|followed| followed.stood_at(configuration))
            .map(|followed| json!({
                "machine": followed.index, "kind": hex(&followed.app),
                "pinned": followed.pins.iter().any(|pin| pin.configuration == *configuration),
                "now": followed.settled == *configuration,
            }))
            .collect();
        Some(json!({
            "fact": hex(&fact), "root": hex(&root), "index": index,
            "path": path.iter().map(|w| hex(w)).collect::<Vec<_>>(), "machines": machines,
        }))
    }

    fn pinned(&mut self, topics: &[Word], data: &[u8], at: At) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let configuration: Word = data.get(..32)?.try_into().ok()?;
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        let envelope = followed.envelope_of(&configuration);
        followed.pins.push(Pin { configuration, at, envelope });
        Some(())
    }

    /// The calldata of `MachineVault.withdraw` for exit `index` of `machine` under the pinned `configuration`,
    /// paying `payee` when the exit's own account sends it; and what it pays, as JSON.
    pub fn withdrawal(&self, machine: u64, configuration: &Word, index: u64, payee: &[u8; 20]) -> Result<(Vec<u8>, Value), String> {
        let followed = self.machines.get(usize::try_from(machine).map_err(|_| "no such machine")?).ok_or("no such machine")?;
        let (envelope, to, value, path) =
            followed.exit_proof(configuration, index).ok_or("no such exit under a configuration pinned for that machine")?;
        let mut calldata = keccak256::hash(WITHDRAW.as_bytes())[..4].to_vec();
        calldata.extend(envelope.abi());
        calldata.extend(aseity_word(index));
        calldata.extend(to);
        calldata.extend(value);
        for sibling in path {
            calldata.extend(sibling);
        }
        calldata.extend([0u8; 12]);
        calldata.extend(payee);
        let shown = json!({ "envelope": envelope.json(), "index": index, "to": hex(&to[12..]), "value": wei(&value) });
        Ok((calldata, shown))
    }

    /// The calldata of `Hub.pin(machine)`.
    pub fn pin_calldata(machine: u64) -> Vec<u8> {
        [&keccak256::hash(PIN.as_bytes())[..4], &aseity_word(machine)[..]].concat()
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
        let mut reached = run::Point { accumulator: inbox, queue, batched };
        // Past a batch the step names the inbox word: a staged run ends at the accumulator that gives it
        // (`Hub.stagedAt`).
        if followed.settled_vacc != [0; 32]
            && let Some(end) = followed.pieces.keys().map(|key| key.2).find(|end| {
                end.queue == queue && end.batched == batched && aseity::inbox_word(&end.accumulator, &followed.settled_vacc) == inbox
            })
        {
            reached = end;
        }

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
        // The accumulator and the verdict chain the hub keeps after the step: the inbox the step states is the
        // accumulator alone until a batch is crossed, then `H(acc | vacc)` (`Hub.inboxWord`).
        let (mut acc_after, mut vacc_after) = (reached.accumulator, followed.settled_vacc);
        // A run of queued messages alone may settle unstaged: the hub walked the queue to it, chaining the verdict of
        // each batch whose marker it crossed. So does the replica.
        if !found && !batched && queue >= from.queue {
            let walked: Option<Vec<Taken>> =
                (from.queue..queue).map(|k| followed.queue.get(usize::try_from(k).ok()?).map(Queued::taken)).collect();
            if let Some(walked) = walked {
                let accumulator = walked.iter().fold(from.accumulator, |acc, t| aseity::h(&acc, &t.commitment));
                let vacc = walked.iter().filter_map(|t| t.batch.as_ref()).fold(followed.settled_vacc, |vacc, b| {
                    aseity::posted::verdict_step(&vacc, &b.batch, b.verdict)
                });
                if aseity::inbox_word(&accumulator, &vacc) == inbox {
                    found = true;
                    consumed = walked;
                    next_queued = queue;
                    (acc_after, vacc_after) = (accumulator, vacc);
                }
            }
        }
        for piece in if consumed.is_empty() { chunks.iter().rev().collect::<Vec<_>>() } else { Vec::new() } {
            for entry in &piece.entries {
                let taken = match entry.kind {
                    run::Kind::Queued => {
                        let Some(queued) = followed.queue.get(next_queued as usize) else {
                            found = false;
                            break;
                        };
                        next_queued += 1;
                        queued.taken()
                    }
                    run::Kind::Fact => {
                        let Ok(word) = Word::try_from(entry.second.as_slice()) else {
                            found = false;
                            break;
                        };
                        let mut taken = Taken::fact(&entry.first, &word);
                        taken.at = piece.logged.clone();
                        taken
                    }
                    run::Kind::Reveal => {
                        let Some((c, index)) = aseity::reveal_of(&entry.second) else {
                            found = false;
                            break;
                        };
                        let mut taken = Taken::revealed(&entry.first, &c, index);
                        taken.at = piece.logged.clone();
                        taken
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
        let skipped = followed.follow.is_none();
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
                        rest.push(queued.taken());
                    }
                }
                rest.sort_by_key(|t| t.source.queued().map_or(1, |_| 0));
                whole.extend(rest);
                followed.rebuild(whole);
            }
            followed.settled_count = start + consumed.len();
        }
        followed.settled = after;
        followed.settled_inbox = acc_after;
        followed.settled_vacc = vacc_after;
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
        let record = followed.records.iter().find(|record| record.taken.id() == id)?;
        let mut out = followed.of.as_ref()?.message(&record.taken, &record.detail);
        let fields = json!({ "machine": machine, "id": id, "queued": record.taken.source.queued() });
        out.as_object_mut()?.extend(fields.as_object()?.clone());
        Some(out)
    }

    /// Ask a machine's kind a question of its own (coins: `owned`), in JSON.
    pub fn query(&self, machine: u64, what: &str, argument: &Value) -> Value {
        match self.machines.get(machine as usize).and_then(|followed| followed.follow.as_ref()) {
            Some(follow) => follow.query(what, argument),
            None => Value::Null,
        }
    }

    /// The coins a key holds on a machine: id (hex) and value in wei (decimal), by id.
    pub fn owned(&self, machine: u64, owner: &coins::Key) -> Vec<(String, String)> {
        let pair = |item: &Value| Some((item[0].as_str()?.to_string(), item[1].as_str()?.to_string()));
        match self.query(machine, "owned", &json!(hex(owner))) {
            Value::Array(items) => items.iter().filter_map(pair).collect(),
            _ => Vec::new(),
        }
    }

    fn machine_json(&self, followed: &Followed) -> Value {
        let tip = match (&followed.follow, followed.tip()) {
            (Some(follow), Some(position)) => follow.tip(position),
            _ => Value::Null,
        };
        let skipped = followed.skipped;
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
            // The escrow's open entries at the tip: each commitment's index, digest, poster and wei, which a cancel names.
            "escrow": followed.follow.as_ref().map(|follow| follow.standard().escrow.open().take(1024).map(|(index, s, origin, value)| json!({
                "index": index, "commitment": hex(&s), "origin": hex(&origin[12..]), "value": wei(&value),
            })).collect::<Vec<_>>()),
            // The pinned configurations, opened, and the exits each holds: what a withdrawal reads.
            "pins": followed.pins.iter().map(|pin| json!({
                "configuration": hex(&pin.configuration), "at": pin.at.json(),
                "envelope": pin.envelope.or_else(|| followed.envelope_of(&pin.configuration)).map(|e| e.json()),
            })).collect::<Vec<_>>(),
            "exits": followed.exits().iter().take(1024).enumerate().map(|(k, (to, value))| json!({
                "index": k, "to": hex(&to[12..]), "value": wei(value),
            })).collect::<Vec<_>>(),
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
            // A reveal names the commitment `c` whose escrowed entry it claims, and that entry's number.
            "reveals": (taken.source == Source::Reveal).then(|| aseity::reveal_of(&taken.second).map(|(c, _)| hex(&c))).flatten(),
            "claims": (taken.source == Source::Reveal).then(|| aseity::reveal_of(&taken.second).map(|(_, i)| i)).flatten(),
        })
    }

    fn entry_json(followed: &Followed, k: usize) -> Option<Value> {
        let kind = followed.of.as_ref()?;
        let m = followed.records.get(k)?;
        let position = followed.position.unwrap_or(0);
        let mut out = Self::taken_json(&m.taken);
        let mut fields = json!({ "machine": followed.index, "kind": kind.name(), "accumulator": hex(&m.accumulator) });
        let more = match kind.counts() {
            // Partway through a message: how far of it is settled.
            Counts::Steps => {
                let steps = m.end - m.start;
                json!({
                    "start": m.start, "steps": steps, "settled_steps": position.saturating_sub(m.start).min(steps),
                    "settled": k < followed.settled_count && position >= m.end,
                })
            }
            Counts::Messages => json!({ "settled": k < followed.settled_count }),
        };
        fields.as_object_mut()?.extend(more.as_object()?.clone());
        if let Some(view) = m.view.as_object() {
            fields.as_object_mut()?.extend(view.clone());
        }
        out.as_object_mut()?.extend(fields.as_object()?.clone());
        // Its place in the machine's run: what a page counts and orders a machine's messages by.
        out["index"] = json!(k);
        out["escrow"] = m.escrow.map_or(Value::Null, Escrowed::json);
        // A commitment's `c`, which its reveal names: a page finds the entry a payment of its own is under by it.
        if matches!(m.escrow, Some(Escrowed::Put(_))) && m.taken.second.len() == 32 {
            out["escrow"]["c"] = json!(hex(&m.taken.second));
        }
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
            "apps": self.settings.kinds.iter().map(|kind| (kind.name().to_string(), json!(hex(&kind.app())))).collect::<serde_json::Map<_, _>>(),
            "limits": {
                "bytes": machine::MAX_BYTES, "budget": machine::BUDGET,
                "payload_bytes": coins::PAYLOAD_BYTES,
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

    pub fn stated(hub: &[u8; 20], program: &Word, fact: &Word, root: &Word, place: u64, block: u64, index: u64) -> Value {
        log(hub, &[topic(STATED), *program, *root], &[*fact, number(place)].concat(), block, index)
    }

    pub fn pinned(hub: &[u8; 20], machine: u64, configuration: &Word, block: u64, index: u64) -> Value {
        log(hub, &[topic(PINNED), number(machine)], configuration, block, index)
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
        let commitment = entry.commitment(&aseity::flat(first), &aseity::flat(second));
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

    /// The calldata of `Uploads.appendEntry` for `entry`, in the upload of nonce `nonce`.
    pub fn append_entry_calldata(nonce: u64, entry: &aseity::posted::Entry) -> Vec<u8> {
        let padded = |len: usize| len.div_ceil(32) * 32;
        let mut data = topic(APPEND_ENTRY)[..4].to_vec();
        data.extend(number(nonce));
        data.extend(number(entry.machine));
        data.extend(number(entry.kind));
        data.extend(entry.pid);
        data.extend(number(192));
        data.extend(number(192 + 32 + padded(entry.outputs.len()) as u64));
        for stream in [&entry.outputs, &entry.payload] {
            data.extend(number(stream.len() as u64));
            data.extend(stream.iter());
            data.resize(data.len() + padded(stream.len()) - stream.len(), 0);
        }
        data
    }

    /// The `Marker` log of a posted batch in a machine's queue, with the machine's entries of it beside it as a
    /// reader fetches them (`batchEntries`).
    #[allow(clippy::too_many_arguments)]
    pub fn marker(
        hub: &[u8; 20],
        machine: u64,
        message: u64,
        batch: &Word,
        entries: &[aseity::posted::Entry],
        time: u64,
        block: u64,
        index: u64,
    ) -> Value {
        let e_m = entries.iter().fold([0; 32], |e, x| aseity::posted::entries_step(&e, &x.hash()));
        let commitment = aseity::posted::marker(batch, &e_m, time);
        let data = [number(message), commitment, *batch, e_m, number(time)].concat();
        let mut log = log(hub, &[topic(MARKER), number(machine)], &data, block, index);
        log["batchEntries"] = serde_json::json!(entries.iter().map(|e| hex(&append_entry_calldata(1, e))).collect::<Vec<_>>());
        log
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
    use coins::{Coin, Ledger, Outcome, Place, Transfer, Why};
    use machine::{Machine, Message};
    let ensure = |ok: bool, what: &str| if ok { Ok(()) } else { Err(what.to_string()) };
    let place = Place { chain: 1337, hub: [0x11; 20], machine: 3 };
    let domain = domain(1337, &[0x11; 20], 3);
    ensure(place.domain() == domain, "a place's domain is the hub's")?;
    let (alice, bob) = ([0xa1u8; 32], [0xb0u8; 32]);
    let (a, b) = (coins::public_key(&place, &alice), coins::public_key(&place, &bob));
    let mut said = vec![hex(&domain), hex(&a), hex(&b)];

    // Coins by id: a mint, a transfer of it, and one that spends the transfer's change ahead of it, each a posted
    // entry; and the first posted again, verbatim.
    let salt = [7u8; 16];
    let minted = coins::mint_id(&a, &salt);
    let pay = Transfer::send([minted; 2], b, aseity::number(40));
    let [paid, change] = pay.outputs(&domain, &a);
    let next = Transfer::send([change; 2], b, aseity::number(60));
    let pid = [0x77; 32];
    let (t_pay, t_next) = (pay.entry(&place, &alice, &[1; 32], 2, &pid), next.entry(&place, &alice, &[2; 32], 2, &pid));
    said.push(hex(&t_pay.hash()));
    let mut ledger = Ledger::default();
    let wallet = aseity::address(&[0xa1; 20]);
    let deposit = Entry::Queued { origin: wallet, value: aseity::number(100) };
    let whole = Entry::Whole;
    ensure(ledger.consume(&coins::mint(&a, &salt), &[], deposit) == Outcome::Deposited { id: minted }, "a deposit")?;
    ensure(
        ledger.consume(&coins::mint(&a, &salt), &[], deposit) == Outcome::Refunded { why: Why::Used, exit: 0 },
        "a deposit again, refunded",
    )?;
    ensure(ledger.consume(&coins::mint(&a, &[8; 16]), &[], whole) == Outcome::Nothing(Why::Unpaid), "a deposit of nothing")?;
    let mut hints = aseity::Hints::default();
    ledger.take_marker(&[0xee; 32], &[0xee; 32], 2_500 - 1_024, aseity::posted::Verdict::Rejected, &mut hints);
    let mut batch = |ledger: &mut Ledger, id: u8, entries: &[&aseity::posted::Entry]| -> Vec<Outcome> {
        let e_m = entries.iter().fold([0; 32], |e, x| aseity::posted::entries_step(&e, &x.hash()));
        ledger.take_marker(&[id; 32], &e_m, 2_500, aseity::posted::Verdict::Accepted, &mut hints);
        entries.iter().map(|entry| ledger.take_entry(&domain, entry, &mut hints).outcome).collect()
    };
    let first = batch(&mut ledger, 1, &[&t_next, &t_pay]);
    ensure(first[0] == Outcome::Nothing(Why::Absent), "a transfer ahead of its coin")?;
    ensure(first[1] == Outcome::Sent { spent: vec![minted], paid: Some(paid), change: Some(change) }, "a transfer")?;
    let again = batch(&mut ledger, 2, &[&t_next, &t_pay]);
    ensure(matches!(again[0], Outcome::Sent { change: None, .. }), "the transfer ahead of its coin, posted again")?;
    ensure(again[1] == Outcome::Refused(aseity::Refusal::Spent), "a transfer posted again, its tag spent")?;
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

    /// A Brainfuck machine follows a posted batch from its `Marker` log and the entries read beside it, and a
    /// settlement that walks the queue past the marker states `H(acc | vacc)`, which the replica agrees with. A
    /// marker whose entries were not read raises the alarm.
    #[test]
    fn a_batch_is_followed_from_its_marker() {
        let hub = [0x11; 20];
        let app = [0xbf; 32];
        let mut replica = Replica::new(Settings::standard(1337, hub, app, [0xc0; 32], None));
        let genesis = machine::Machine::on_standard().configuration();
        replica.take_rpc_log(&logs::created(&hub, 0, &app, &[0x22; 20], &genesis, "bf", 1, 0)).unwrap();
        let place = aseity::posted::Place { chain: 1337, hub, machine: 0 };
        let entry = |program: &[u8], input: &[u8], kind: u64| {
            let payload = machine::payload(program, input);
            let outputs = machine::credential(&place, &[5; 32], &[6; 32], 2, &payload).bytes();
            aseity::posted::Entry { machine: 0, kind, pid: [0x77; 32], outputs, payload }
        };
        // A batch at epoch 2, within the lifetime of a machine that has ended none: one message, one of another kind.
        let entries = [entry(b",.", b"x", machine::KIND_MESSAGE), entry(b",.", b"z", 2)];
        replica.take_rpc_log(&logs::marker(&hub, 0, 0, &[1; 32], &entries, 2_500, 3, 0)).unwrap();
        let followed = &replica.machines[0];
        assert_eq!(followed.alarm, None);
        assert_eq!(followed.follow.as_ref().unwrap().query("output", &Value::Null), Value::String(hex(b"x")));
        // The settlement of the marker, by a walk of the queue.
        let records: Vec<Word> = followed.queue.iter().map(|q| q.commitment).collect();
        let acc = records.iter().fold([0; 32], |acc, c| aseity::h(&acc, c));
        let vacc = followed.queue.iter().filter_map(|q| q.batch.as_ref()).fold([0; 32], |v, b| {
            aseity::posted::verdict_step(&v, &b.batch, b.verdict)
        });
        let after = followed.follow.as_ref().unwrap().configuration();
        let reached = run::Point { accumulator: aseity::inbox_word(&acc, &vacc), queue: 1, batched: false };
        replica.take_rpc_log(&logs::settled(&hub, 0, &genesis, &after, &reached, 4, 0)).unwrap();
        let followed = &replica.machines[0];
        assert_eq!(followed.alarm, None, "the replica agrees with the settlement");
        assert_eq!((followed.settled_inbox, followed.settled_vacc), (acc, vacc));
        assert!(replica.settlements[0].agreed);
        // A marker whose entries were not read.
        let mut unread = logs::marker(&hub, 0, 1, &[2; 32], &entries, 2_500, 5, 0);
        unread["batchEntries"] = serde_json::json!([]);
        replica.take_rpc_log(&unread).unwrap();
        assert!(replica.machines[0].alarm.as_deref().is_some_and(|a| a.contains("not all read")));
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
