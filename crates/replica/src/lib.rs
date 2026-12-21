//! The hub's machines, rebuilt from the chain's logs alone.
//!
//! The hub contract keeps a few words a machine. Everything else is in its logs: `Created` names a machine's app
//! and where it starts, `Posted` carries each queued message's bytes in the chain's order, `Marker` each batch's
//! place in a machine's queue (its entries are the upload's calldata, fetched beside the log), `Settled` how far a
//! proof consumed the queue and where it moved the machine. A [`Replica`] is fed those logs, in order, and runs the
//! reference machines over them: each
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
pub const POSTED: &str = "Posted(uint256,uint256,bytes32,address,uint256,bytes)";
pub const SETTLED: &str = "Settled(uint256,bytes32,bytes32,bytes32,uint256)";
pub const PINNED: &str = "Pinned(uint256,bytes32)";
/// `Hub.Opened`: a configuration a settlement moved a machine to, opened.
pub const OPENED: &str = "Opened(uint256,bytes32,bytes32,bytes32,uint256,bytes32,uint256,bytes32,bytes32)";
/// `Hub.Owed`: an exit a settlement took into a machine's outbox, whole.
pub const OWED: &str = "Owed(uint256,uint256,bytes32,uint256,bytes32,bytes32,bytes)";
pub const STATED: &str = "Stated(bytes32,bytes32,bytes32,uint256)";
/// `Hub.Marker`: a posted batch's marker in a machine's queue (plan v4).
pub const MARKER: &str = "Marker(uint256,uint256,bytes32,bytes32,bytes32)";
/// `Hub.Verdict`: a batch's verdict, recorded by a landing that stated its fact or by the L1 judge.
pub const VERDICT: &str = "Verdict(bytes32,uint8)";
/// `Hub.Messages`: a batch of posted messages (plan v4), with its aggregate's deferred claim.
pub const MESSAGES: &str = "Messages(bytes32,address,bytes32,bytes32,uint256,bytes32,bytes32,bytes32,uint256,bytes)";
/// `Uploads.appendEntry`, whose calldata holds a posted entry's bytes.
pub const APPEND_ENTRY: &str = "appendEntry(uint256,uint256,uint256,bytes32,bytes,bytes)";
/// `Uploads.appendEntries`, whose calldata holds many: a batch's entries in one call.
pub const APPEND_ENTRIES: &str = "appendEntries(uint256,(uint256,uint256,bytes32,bytes,bytes)[])";

/// A posted batch as one machine's queue takes it: its marker (the batch, and the hash of the machine's entries in
/// it), the verdict it is taken under, and the machine's entries of it, in posted order. Whoever
/// fetches a `Marker` log fetches the entries beside it, from the upload's `appendEntry` calls (`batchEntries`).
///
/// Until step 7 the hub records no verdict but ACCEPTED, which a settlement records as it states the batch's fact:
/// a batch whose marker reaches a machine is taken as accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batched {
    pub batch: Word,
    pub e_m: Word,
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
/// The posted entries an `appendEntries` call's calldata holds, in order, if it is one.
pub fn append_entries(input: &[u8]) -> Option<Vec<aseity::posted::Entry>> {
    if input.get(..4)? != &topic(APPEND_ENTRIES)[..4] {
        return None;
    }
    let data = &input[4..];
    let at = |k: usize| -> Option<usize> { usize::try_from(number(data.get(k..k.checked_add(32)?)?)?).ok() };
    let array = at(32)?;
    let count = at(array)?;
    let base = array.checked_add(32)?;
    let stream = |start: usize, k: usize| -> Option<Vec<u8>> {
        let offset = start.checked_add(at(start.checked_add(k)?)?)?;
        let len = at(offset)?;
        Some(data.get(offset.checked_add(32)?..offset.checked_add(32)?.checked_add(len)?)?.to_vec())
    };
    (0..count.min(4096))
        .map(|k| {
            let tuple = base.checked_add(at(base.checked_add(32 * k)?)?)?;
            Some(aseity::posted::Entry {
                machine: u64::try_from(at(tuple)?).ok()?,
                kind: u64::try_from(at(tuple + 32)?).ok()?,
                pid: data.get(tuple + 64..tuple + 96)?.try_into().ok()?,
                outputs: stream(tuple, 96)?,
                payload: stream(tuple, 128)?,
            })
        })
        .collect()
}

/// The entry with the message word `word` (an `Entry` log's) that a transaction's input appends: in an
/// `appendEntry` or `appendEntries` call, the transaction's own or one a contract made for it, a smart account's or
/// a bundler's, whose calldata the transaction holds verbatim. The word binds every byte of the entry but its
/// payload, which its outputs bind by hash; the marker's entries hash checks the whole.
pub fn appended_entry(input: &[u8], word: &Word) -> Option<aseity::posted::Entry> {
    let (one, many) = (&topic(APPEND_ENTRY)[..4], &topic(APPEND_ENTRIES)[..4]);
    (0..input.len().saturating_sub(3)).find_map(|k| {
        let call = &input[k..];
        if &call[..4] == one {
            append_entry(call).filter(|e| e.word() == *word)
        } else if &call[..4] == many {
            append_entries(call)?.into_iter().find(|e| e.word() == *word)
        } else {
            None
        }
    })
}

/// `Hub.pin(machine)`: anyone pins a machine's configuration, so its exits can be withdrawn under it.
pub const PIN: &str = "pin(uint256)";
/// `MachineVault.execute(envelope, index, to, value, data, origin, owner, path)`: anyone makes an exit's call.
pub const EXECUTE: &str = "execute((bytes32,bytes32,uint256,bytes32,uint256,bytes32,bytes32),uint256,bytes32,uint256,bytes,bytes32,bytes32,bytes32[32])";
/// `MachineVault.abandon(envelope, index, to, value, data, origin, owner, path, payee)`: an exit's owner gives it up,
/// its data named by its digest.
pub const ABANDON: &str = "abandon((bytes32,bytes32,uint256,bytes32,uint256,bytes32,bytes32),uint256,bytes32,uint256,bytes32,bytes32,bytes32,bytes32[32],address)";
/// `MachineVault.post`: a message is posted through its machine's vault, which holds the wei it sends.
pub const POST: &str = "post(bytes)";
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

/// The calldata of `MachineVault.post(message)`, sent to the machine's vault.
pub fn post_calldata(message: &[u8]) -> Vec<u8> {
    let number = |n: usize| {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&(n as u64).to_be_bytes());
        word
    };
    let mut out = topic(POST)[..4].to_vec();
    out.extend(number(32));
    out.extend(number(message.len()));
    out.extend(message);
    out.resize(out.len() + message.len().div_ceil(32) * 32 - message.len(), 0);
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

/// A message of a machine's run, as it is consumed: its index in the queue, its bytes, what the inbox commits to of
/// it, and where its bytes were logged.
#[derive(Clone, Debug)]
pub struct Taken {
    pub index: u64,
    /// How the inbox takes it: with the account that posted it and the wei it holds.
    pub entry: Entry,
    pub message: Vec<u8>,
    pub commitment: Word,
    pub at: At,
    /// For a posted batch's marker: the batch and the machine's entries of it.
    pub batch: Option<Batched>,
}

impl Taken {
    /// What names it among a machine's messages: `q<index>`.
    pub fn id(&self) -> String {
        format!("q{}", self.index)
    }

    /// The posting a prover consumes.
    pub fn posting(&self) -> aseity::Posting {
        aseity::Posting { message: self.message.clone(), entry: self.entry }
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
    pub message: Vec<u8>,
    /// For a posted batch's marker: the batch and the machine's entries of it.
    pub batch: Option<Batched>,
}

impl Queued {
    /// How the inbox takes it.
    pub fn entry(&self) -> Entry {
        Entry::Queued { origin: self.origin, value: self.value }
    }

    /// The message of the run it is.
    pub fn taken(&self) -> Taken {
        Taken {
            index: self.index,
            entry: self.entry(),
            message: self.message.clone(),
            commitment: self.commitment,
            at: self.at.clone(),
            batch: self.batch.clone(),
        }
    }

    /// Whether it is a batch's marker.
    pub fn marker(&self) -> bool {
        self.batch.is_some()
    }
}

/// A configuration of the standard, opened: its kind's word and its standard ledger's words, which
/// `MachineVault.execute` reads an exit under.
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

    /// Its seven words, as `MachineVault.execute` takes the struct.
    fn abi(&self) -> Vec<u8> {
        [self.app, self.inbox, self.held, self.outbox, aseity_word(self.exits), self.escrow, self.posted].concat()
    }
}

/// What a settlement publishes of a step beside it (`Opening` in `Hub.sol`): the configuration it reaches, opened,
/// and the exits its outbox gained from `from` on, with the outbox's nodes left of `from` (`edge`), so that the hub
/// can check them against the outbox's root and every exit stands on the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub envelope: Envelope,
    /// How many exits the outbox held where the step starts: the first new exit's index.
    pub from: u64,
    /// At each height `k` where bit `k` of `from` is set, the lowest first, the node left of leaf `from`'s path.
    pub edge: Vec<Word>,
    pub exits: Vec<aseity::Exit>,
}

impl Opening {
    /// The opening of the configuration `ledger` stands at, under the kind's word `app`, for a step that started
    /// where the outbox held `from` exits.
    pub fn of(app: &Word, ledger: &aseity::Ledger, from: u64) -> Self {
        Self::within(Envelope::of(app, ledger), &ledger.outbox, from).expect("a step's outbox only grows")
    }

    /// The opening of `envelope` for a step that started at `from` exits, its exits read from `outbox`, which holds
    /// them all and may hold later ones: none if it holds too few, or `from` is past the envelope's count.
    pub fn within(envelope: Envelope, outbox: &aseity::Outbox, from: u64) -> Option<Self> {
        if from > envelope.exits || outbox.exits() < envelope.exits || (outbox.owed.len() as u64) < envelope.exits {
            return None;
        }
        // The nodes left of leaf `from` are over the exits before it alone: later exits change none of them.
        let path = outbox.path(from);
        let edge = (0..aseity::DEPTH).filter(|k| (from >> k) & 1 == 1).map(|k| path[k]).collect();
        let exits = outbox.owed[from as usize..envelope.exits as usize].to_vec();
        Some(Self { envelope, from, edge, exits })
    }

    /// As a root's `land.json` lists it, for `HubLander` to read: the envelope's seven words, the edge, and each
    /// exit's parts in lists of their own.
    pub fn json(&self) -> Value {
        let e = &self.envelope;
        let envelope: Vec<String> = [e.app, e.inbox, e.held, e.outbox, aseity_word(e.exits), e.escrow, e.posted].iter().map(|w| hex(w)).collect();
        json!({
            "envelope": envelope,
            "edge": self.edge.iter().map(|w| hex(w)).collect::<Vec<_>>(),
            "to": self.exits.iter().map(|x| hex(&x.to)).collect::<Vec<_>>(),
            "value": self.exits.iter().map(|x| hex(&x.value)).collect::<Vec<_>>(),
            "data": self.exits.iter().map(|x| hex(&x.data)).collect::<Vec<_>>(),
            "origin": self.exits.iter().map(|x| hex(&x.origin)).collect::<Vec<_>>(),
            "owner": self.exits.iter().map(|x| hex(&x.owner)).collect::<Vec<_>>(),
        })
    }

    /// One as [`Opening::json`] writes it, with `from` the count of exits before its own.
    pub fn from_json(value: &Value, from: u64) -> Option<Self> {
        let words = |key: &str| -> Option<Vec<Word>> { value[key].as_array()?.iter().map(|w| unhex_word(w.as_str()?).ok()).collect() };
        let e = words("envelope")?;
        let envelope = Envelope { app: e[0], inbox: e[1], held: e[2], outbox: e[3], exits: number(&e[4])?, escrow: e[5], posted: e[6] };
        let (to, value_, origin, owner) = (words("to")?, words("value")?, words("origin")?, words("owner")?);
        let data: Vec<Vec<u8>> = value["data"].as_array()?.iter().map(|d| unhex(d.as_str()?).ok()).collect::<Option<_>>()?;
        let exits = (0..to.len())
            .map(|k| aseity::Exit { to: to[k], value: value_[k], data: data[k].clone(), origin: origin[k], owner: owner[k] })
            .collect();
        Some(Self { envelope, from, edge: words("edge")?, exits })
    }

    /// The bytes it adds to a settlement's calldata, about: its words, and each exit's five words and data.
    pub fn size(&self) -> usize {
        32 * (7 + 4 + self.edge.len()) + self.exits.iter().map(|x| 32 * 8 + x.data.len().div_ceil(32) * 32).sum::<usize>()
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Escrowed {
    /// A commitment: its wei went in as entry `index`.
    Put(u64),
    /// A batch's reveals claimed these entries.
    Claimed(Vec<u64>),
    /// A cancel paid entry `index` back to its poster.
    Cancelled(u64),
    /// A cancel that found no open entry of its poster's at its index.
    Idle,
}

impl Escrowed {
    /// What `taken` did, the escrow `before` it and `after` it.
    fn of(taken: &Taken, before: &aseity::Escrow, after: &aseity::Escrow) -> Option<Self> {
        let cleared: Vec<u64> = (0..before.entries.len())
            .filter(|&i| before.entries[i].is_some() && after.entries.get(i).is_some_and(Option::is_none))
            .map(|i| i as u64)
            .collect();
        if taken.batch.is_some() {
            return (!cleared.is_empty()).then_some(Self::Claimed(cleared));
        }
        let cancel = matches!(aseity::tagged(&taken.message), Some(aseity::Tagged::Cancel(_)));
        match cleared.first().copied() {
            Some(i) => Some(Self::Cancelled(i)),
            None if after.entries.len() > before.entries.len() => Some(Self::Put(before.entries.len() as u64)),
            None if cancel => Some(Self::Idle),
            None => None,
        }
    }

    fn json(&self) -> Value {
        match self {
            Self::Put(index) => json!({ "did": "escrowed", "index": index }),
            Self::Claimed(indices) => json!({ "did": "claimed", "index": indices[0], "indices": indices }),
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
    /// The messages its run consumed.
    pub messages: usize,
    /// Where `after` is in the machine's run, if it was found.
    pub position: Option<u64>,
    /// Whether what it consumed is what this replica's run held there: its unsettled tail still follows on.
    pub agreed: bool,
}

/// A machine of the hub.
///
/// Its run is its queue, in order: the messages posted through its vault and its batches' markers, each taken with
/// its entries. Settlements consume a prefix of it; the rest is what is to come.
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
    /// Every configuration a settlement moved it to, opened as the settlement published it (`Hub.Opened`), which the
    /// hub checked: what the chain says the machine holds and owes, the page running its program or not.
    pub opened: HashMap<Word, Envelope>,
    /// Every exit settlements took into its outbox, whole, in the outbox's order (`Hub.Owed`).
    pub published: Vec<aseity::Exit>,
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
    /// A batch whose entries were not all read: the run stops at its marker, and takes nothing after it.
    pub stuck: bool,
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

    /// Whether a message of this commitment waits in the queue past the last settlement. A message settled before
    /// may be posted again: the app decides what a second copy does.
    pub fn holds_unsettled(&self, commitment: &Word) -> bool {
        self.queue.iter().any(|q| q.index >= self.taken && q.commitment == *commitment)
    }

    /// Whether a settlement consumed a message of this commitment among the run's messages `from..` that are settled.
    pub fn consumed_since(&self, from: usize, commitment: &Word) -> bool {
        let run = self.run();
        run[from.min(self.settled_count).min(run.len())..self.settled_count.min(run.len())].iter().any(|t| t.commitment == *commitment)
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

    /// The count of the run's messages consumed by `position`: a message of no micro-step at `position` is.
    pub fn consumed_by(&self, position: u64) -> usize {
        self.records.iter().take_while(|m| m.start < position || m.start == m.end && m.start <= position).count()
    }

    /// Take one more message into the run.
    fn push(&mut self, taken: Taken) {
        if self.stuck {
            return;
        }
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
                // The records run from genesis (a rebuild replays them all), so the chain starts from zero.
                let before = self.records.last().map_or([0; 32], |record| record.vacc);
                let vacc = taken.batch.as_ref().map_or(before, |b| aseity::posted::verdict_step(&before, &b.batch, b.verdict));
                self.records.push(Record { taken, accumulator, vacc, start, end, after, envelope, view, detail, escrow });
            }
        }
    }

    /// Run the machine again from its genesis over `run`.
    fn rebuild(&mut self, run: Vec<Taken>) {
        let Some(kind) = self.of.clone() else { return };
        let follow = kind.start(&self.domain);
        self.stands = HashMap::from([(follow.configuration(), 0)]);
        self.genesis_envelope = Some(Envelope::of(&follow.app(), follow.standard()));
        self.follow = Some(follow);
        self.records.clear();
        for taken in run {
            self.push(taken);
        }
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
        // What a settlement published, which the hub checked, for any machine; and else what the run says.
        if let Some(envelope) = self.opened.get(configuration) {
            return Some(*envelope);
        }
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
    /// What a settlement publishes of this machine's step from `before` to `after` ([`Opening`]): none if the run
    /// cannot open both.
    pub fn opening(&self, before: &Word, after: &Word) -> Option<Opening> {
        let from = self.envelope_of(before)?.exits;
        Opening::within(self.envelope_of(after)?, &self.follow.as_ref()?.standard().outbox, from)
    }

    pub fn stood_at(&self, configuration: &Word) -> bool {
        self.settled == *configuration
            || self.genesis == *configuration
            || self.pins.iter().any(|pin| pin.configuration == *configuration)
            || self.stands.get(configuration).is_some_and(|at| self.position.is_some_and(|settled| *at <= settled))
    }

    /// Every exit the run has made, in the outbox's order.
    pub fn exits(&self) -> &[aseity::Exit] {
        self.follow.as_ref().map_or(&[], |follow| &follow.standard().outbox.owed)
    }

    /// Every exit known of it: the run's, which holds those not settled yet too, or, for a machine not run, those
    /// settlements published.
    pub fn known_exits(&self) -> &[aseity::Exit] {
        if self.exits().len() >= self.published.len() { self.exits() } else { &self.published }
    }

    /// What `MachineVault.execute` is shown to make exit `index` under `configuration`, the one the machine stands at
    /// or one pinned: the envelope, the exit and its path. `None` if it is neither, or holds no such exit.
    pub fn exit_proof(&self, configuration: &Word, index: u64) -> Option<(Envelope, aseity::Exit, [Word; aseity::DEPTH])> {
        let pin = self.pins.iter().find(|pin| pin.configuration == *configuration);
        if pin.is_none() && self.settled != *configuration {
            return None;
        }
        let envelope = pin.and_then(|pin| pin.envelope).or_else(|| self.envelope_of(configuration))?;
        if index >= envelope.exits {
            return None;
        }
        // The exits settlements published, which every settled exit is among; and else the run's.
        let exits = if self.published.len() as u64 >= envelope.exits { &self.published[..] } else { self.exits() };
        let first = usize::try_from(envelope.exits).ok().filter(|n| *n <= exits.len())?;
        let outbox = aseity::Outbox {
            leaves: exits[..first].iter().map(aseity::Exit::leaf).collect(),
            owed: exits[..first].to_vec(),
        };
        if outbox.root() != envelope.outbox {
            return None;
        }
        Some((envelope, exits[index as usize].clone(), outbox.path(index)))
    }
}

/// The calldata of `MachineVault.execute` for exit `index` of the configuration `envelope` opens, whose siblings are
/// `path`: the head, then the data's length and its bytes, padded to a word.
pub fn execute_calldata(envelope: &Envelope, index: u64, exit: &aseity::Exit, path: &[Word; aseity::DEPTH]) -> Vec<u8> {
    let mut calldata = keccak256::hash(EXECUTE.as_bytes())[..4].to_vec();
    calldata.extend(envelope.abi());
    calldata.extend(aseity_word(index));
    calldata.extend(exit.to);
    calldata.extend(exit.value);
    // The data's offset, past the head: the envelope's seven words, the index, to and value, the offset itself, origin,
    // owner and the path.
    calldata.extend(aseity_word(32 * (7 + 3 + 1 + 2 + aseity::DEPTH as u64)));
    calldata.extend(exit.origin);
    calldata.extend(exit.owner);
    for sibling in path {
        calldata.extend(sibling);
    }
    calldata.extend(aseity_word(exit.data.len() as u64));
    calldata.extend(&exit.data);
    calldata.resize(calldata.len() + (32 - exit.data.len() % 32) % 32, 0);
    calldata
}

/// The calldata of `MachineVault.abandon` for exit `index`, as `execute_calldata`, its data named by its digest and its
/// wei sent to `payee`.
pub fn abandon_calldata(envelope: &Envelope, index: u64, exit: &aseity::Exit, path: &[Word; aseity::DEPTH], payee: &[u8; 20]) -> Vec<u8> {
    let mut calldata = keccak256::hash(ABANDON.as_bytes())[..4].to_vec();
    calldata.extend(envelope.abi());
    calldata.extend(aseity_word(index));
    calldata.extend(exit.to);
    calldata.extend(exit.value);
    calldata.extend(aseity::flat(&exit.data));
    calldata.extend(exit.origin);
    calldata.extend(exit.owner);
    for sibling in path {
        calldata.extend(sibling);
    }
    calldata.extend([0u8; 12]);
    calldata.extend(payee);
    calldata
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
    /// The batches of posted messages, in the chain's order.
    pub messages: Vec<MessagesBatch>,
    /// Each batch's verdict, once the hub records one (`Verdict`).
    pub verdicts: HashMap<Word, aseity::posted::Verdict>,
    /// Each machine as it would be with the entries an operator holds posted, in one batch, after its run.
    pending: HashMap<u64, Pending>,
    topics: [Word; 11],
}

/// A machine as it would be with entries not yet posted (an operator's pool) posted as one accepted batch after its
/// run: what a page shows of them, and asks of the machine, before the chain has them. Never the chain's word.
struct Pending {
    /// The entries, and the configuration at the run's tip it was worked out from: either changing works it out again.
    entries: Vec<aseity::posted::Entry>,
    at: Option<Word>,
    follow: Box<dyn Follow>,
    /// The machine's tip with them, and the kind's view of each.
    view: Value,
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
                topic(run::SKIPPED),
                topic(PINNED),
                topic(STATED),
                topic(MARKER),
                topic(MESSAGES),
                topic(VERDICT),
                topic(OPENED),
                topic(OWED),
            ],
            settings,
            machines: Vec::new(),
            timeline: Vec::new(),
            settlements: Vec::new(),
            skipped: Vec::new(),
            next_block: 0,
            strays: 0,
            facts: Default::default(),
            messages: Vec::new(),
            verdicts: HashMap::new(),
            pending: HashMap::new(),
        }
    }

    /// Take `entries`, those an operator holds and has not posted, as the machine's pending batch: the machine as it
    /// would be with them posted after its run, in this order, in one batch accepted. An entry for another machine,
    /// or one an accepted batch carried already, is left out; with none left, the machine has no pending batch.
    pub fn set_pending(&mut self, machine: u64, entries: Vec<aseity::posted::Entry>) {
        let Some(followed) = usize::try_from(machine).ok().and_then(|k| self.machines.get(k)) else { return };
        let carried: Vec<&aseity::posted::Entry> = followed
            .queue
            .iter()
            .filter_map(|queued| queued.batch.as_ref())
            .filter(|b| b.verdict == aseity::posted::Verdict::Accepted)
            .flat_map(|b| b.entries.iter())
            .collect();
        let entries: Vec<aseity::posted::Entry> =
            entries.into_iter().filter(|e| e.machine == machine && !carried.contains(&e)).collect();
        let (Some(kind), false) = (followed.of.clone(), entries.is_empty()) else {
            self.pending.remove(&machine);
            return;
        };
        let at = followed.tip_configuration();
        if self.pending.get(&machine).is_some_and(|p| p.entries == entries && p.at == at) {
            return;
        }
        let mut follow = kind.start(&followed.domain);
        let mut end = 0;
        for taken in followed.run() {
            if let Pushed::Took(took) = follow.push(taken) {
                end += took.steps;
            }
        }
        let e_m = entries.iter().fold([0; 32], |e, x| aseity::posted::entries_step(&e, &x.hash()));
        let batched = Batched { batch: e_m, e_m, verdict: aseity::posted::Verdict::Accepted, entries: entries.clone() };
        let taken = Taken {
            index: followed.posted,
            entry: Entry::Queued { origin: [0; 32], value: [0; 32] },
            message: Vec::new(),
            commitment: aseity::posted::marker(&e_m, &e_m),
            at: At::default(),
            batch: Some(batched),
        };
        let views = match follow.push(&taken) {
            Pushed::Took(took) => {
                end += took.steps;
                took.view["entries"].clone()
            }
            Pushed::Refused(_) => Value::Null,
        };
        let view = json!({ "tip": follow.tip(end), "entries": views });
        self.pending.insert(machine, Pending { entries, at, follow, view });
    }

    /// The coins a key holds on a machine with its pending batch posted, if it has one, else as [`Self::owned`].
    pub fn owned_pending(&self, machine: u64, owner: &coins::Key) -> Vec<(String, String)> {
        let Some(pending) = self.pending.get(&machine) else { return self.owned(machine, owner) };
        let pair = |item: &Value| Some((item[0].as_str()?.to_string(), item[1].as_str()?.to_string()));
        match pending.follow.query("owned", &json!(hex(owner))) {
            Value::Array(items) => items.iter().filter_map(pair).collect(),
            _ => Vec::new(),
        }
    }

    /// The topics a filter for the hub's logs names, in the order `Created`, `Posted`, `Settled`, `Skipped`,
    /// `Pinned`, `Stated`, `Marker`, `Messages`, `Verdict`, `Opened`, `Owed`.
    pub fn topics(&self) -> [Word; 11] {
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
        // A `Marker` log comes with its batch's entries for the machine, read from the upload's calls.
        let entries: Vec<aseity::posted::Entry> = log["batchEntries"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|call| call.as_str().and_then(|text| unhex(text).ok()).and_then(|input| append_entry(&input)))
            .collect();
        self.take_full(&topics, &data, at, entries);
        Ok(())
    }

    /// Take a log of the hub: its topics, its data, where it is.
    pub fn take(&mut self, topics: &[Word], data: &[u8], at: At) {
        self.take_full(topics, data, at, Vec::new());
    }

    /// Take a log of the hub, with, for a `Marker`, its entries.
    pub fn take_full(&mut self, topics: &[Word], data: &[u8], at: At, entries: Vec<aseity::posted::Entry>) {
        self.next_block = self.next_block.max(at.block + 1);
        let taken = match topics.first() {
            Some(first) if *first == self.topics[0] => self.created(topics, data, at),
            Some(first) if *first == self.topics[1] => self.posted(topics, data, at),
            Some(first) if *first == self.topics[2] => self.settled(topics, data, at),
            Some(first) if *first == self.topics[3] => self.skip(topics, data, at),
            Some(first) if *first == self.topics[4] => self.pinned(topics, data, at),
            Some(first) if *first == self.topics[5] => self.stated(topics, data),
            Some(first) if *first == self.topics[6] => self.marker(topics, data, at, entries),
            Some(first) if *first == self.topics[7] => self.messages_batch(topics, data, at),
            Some(first) if *first == self.topics[8] => self.verdict(topics, data),
            Some(first) if *first == self.topics[9] => self.opened(topics, data),
            Some(first) if *first == self.topics[10] => self.owed(topics, data),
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
            opened: HashMap::new(),
            published: Vec::new(),
            posted: 0,
            queue: Vec::new(),
            settled: genesis,
            settled_inbox: [0; 32],
            settled_vacc: [0; 32],
            taken: 0,
            settled_count: 0,
            position,
            alarm: None,
            stuck: false,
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
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        if index != followed.posted {
            followed.alarm = Some(format!("message {index} was logged where message {} belongs", followed.posted));
        }
        followed.posted += 1;
        if followed.follow.is_none() {
            return Some(());
        }
        if aseity::posted::marker(&batch, &e_m) != commitment {
            followed.alarm = Some(format!("marker {index} commits otherwise than the hub logged"));
        }
        // Taken as accepted until a verdict says otherwise (`verdict`); one recorded already stands.
        let verdict = self.verdicts.get(&batch).copied().unwrap_or(aseity::posted::Verdict::Accepted);
        let batched = Batched { batch, e_m, verdict, entries };
        if !batched.whole() {
            // The run cannot go past a batch it cannot read: its entries are what the machine takes next.
            followed.alarm = Some(format!("the entries of marker {index} were not all read: the run stops there"));
            followed.stuck = true;
        }
        let entry = Entry::Queued { origin: [0; 32], value: [0; 32] };
        followed.queue.push(Queued {
            index,
            at: at.clone(),
            commitment,
            origin: [0; 32],
            value: [0; 32],
            message: Vec::new(),
            batch: Some(batched.clone()),
        });
        followed.push(Taken { index, entry, message: Vec::new(), commitment, at, batch: Some(batched) });
        self.timeline.push((machine, index));
        Some(())
    }

    /// A batch's verdict. A marker is taken as accepted until one comes, as a landing that crosses it records; a
    /// batch the L1 judge rejects is taken again, rejected, on every machine it reached: its entries do nothing.
    fn verdict(&mut self, topics: &[Word], data: &[u8]) -> Option<()> {
        let batch = *topics.get(1)?;
        let verdict = match number(data.get(..32)?)? {
            1 => aseity::posted::Verdict::Accepted,
            2 => aseity::posted::Verdict::Rejected,
            _ => return None,
        };
        self.verdicts.insert(batch, verdict);
        for followed in &mut self.machines {
            let mut changed = false;
            for queued in &mut followed.queue {
                if let Some(b) = queued.batch.as_mut().filter(|b| b.batch == batch && b.verdict != verdict) {
                    b.verdict = verdict;
                    changed = true;
                }
            }
            if changed && followed.follow.is_some() {
                let run: Vec<Taken> = followed
                    .run()
                    .into_iter()
                    .cloned()
                    .map(|mut taken| {
                        if let Some(b) = taken.batch.as_mut().filter(|b| b.batch == batch) {
                            b.verdict = verdict;
                        }
                        taken
                    })
                    .collect();
                followed.rebuild(run);
            }
        }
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
        let message = bytes_at(data, 128)?;
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        if index != followed.posted {
            followed.alarm = Some(format!("message {index} was logged where message {} belongs", followed.posted));
        }
        followed.posted += 1;
        if followed.follow.is_none() {
            return Some(());
        }
        let entry = Entry::Queued { origin, value };
        if entry.commitment(&aseity::flat(&message)) != commitment {
            followed.alarm = Some(format!("message {index} commits otherwise than the hub logged"));
        }
        followed.queue.push(Queued {
            index,
            at: at.clone(),
            commitment,
            origin,
            value,
            message: message.clone(),
            batch: None,
        });
        followed.push(Taken { index, entry, message, commitment, at, batch: None });
        self.timeline.push((machine, index));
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

    /// The calldata of `MachineVault.execute` for exit `index` of `machine` under `configuration`, the configuration
    /// the machine is settled at or one pinned, and the exit as JSON.
    pub fn execution(&self, machine: u64, configuration: &Word, index: u64) -> Result<(Vec<u8>, Value), String> {
        let (envelope, exit, path) = self.exit_of(machine, configuration, index)?;
        Ok((execute_calldata(&envelope, index, &exit, &path), Self::exit_json(index, &exit)))
    }

    /// The calldata of `MachineVault.abandon` for exit `index` of `machine` under `configuration`, its wei sent to
    /// `payee`: only the exit's owner may send it.
    pub fn abandonment(&self, machine: u64, configuration: &Word, index: u64, payee: &[u8; 20]) -> Result<(Vec<u8>, Value), String> {
        let (envelope, exit, path) = self.exit_of(machine, configuration, index)?;
        Ok((abandon_calldata(&envelope, index, &exit, &path, payee), Self::exit_json(index, &exit)))
    }

    fn exit_of(&self, machine: u64, configuration: &Word, index: u64) -> Result<(Envelope, aseity::Exit, [Word; aseity::DEPTH]), String> {
        let followed = self.machines.get(usize::try_from(machine).map_err(|_| "no such machine")?).ok_or("no such machine")?;
        followed.exit_proof(configuration, index).ok_or_else(|| "no such exit under the configuration that machine stands at or one pinned".to_string())
    }

    /// An exit as the page shows it: its target, wei, data, origin and owner.
    pub fn exit_json(index: u64, exit: &aseity::Exit) -> Value {
        json!({
            "index": index, "to": hex(&exit.to[12..]), "value": wei(&exit.value), "data": hex(&exit.data),
            "origin": hex(&exit.origin), "owner": hex(&exit.owner[12..]),
        })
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
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        if before != followed.settled {
            followed.alarm = Some("a settlement starts elsewhere than the last one ended".to_string());
        }
        // The hub walked the queue from where the last step ended, chaining the verdict of each batch whose marker it
        // crossed (`Hub._queueRun`); so does the replica.
        let from = followed.start();
        let walked: Option<Vec<Taken>> = (from.queue..queue.max(from.queue))
            .map(|k| followed.queue.get(usize::try_from(k).ok()?).map(Queued::taken))
            .collect();
        let skipped = followed.follow.is_none();
        let (mut acc_after, mut vacc_after) = (from.accumulator, followed.settled_vacc);
        let mut consumed = 0;
        let mut agreed = false;
        match walked {
            Some(walked) if queue >= from.queue => {
                acc_after = walked.iter().fold(from.accumulator, |acc, t| aseity::h(&acc, &t.commitment));
                vacc_after = walked.iter().filter_map(|t| t.batch.as_ref()).fold(followed.settled_vacc, |vacc, b| {
                    aseity::posted::verdict_step(&vacc, &b.batch, b.verdict)
                });
                consumed = walked.len();
                agreed = aseity::inbox_word(&acc_after, &vacc_after) == inbox;
                if !agreed && !skipped {
                    followed.alarm = Some("a settlement consumed otherwise than the queue holds".to_string());
                }
            }
            _ if !skipped => followed.alarm = Some("a settlement consumed messages this replica never saw posted".to_string()),
            _ => {}
        }
        followed.settled_count += consumed;
        followed.settled = after;
        followed.settled_inbox = acc_after;
        followed.settled_vacc = vacc_after;
        followed.taken = queue;
        followed.position = followed.locate(&after);
        if followed.position.is_none() && !skipped {
            followed.alarm = Some("the hub settled a configuration the reference never stood at".to_string());
        }
        let position = followed.position;
        self.settlements.push(Settlement { machine, at, before, after, inbox, queue, messages: consumed, position, agreed });
        Some(())
    }

    fn opened(&mut self, topics: &[Word], data: &[u8]) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let word = |k: usize| -> Option<Word> { data.get(32 * k..32 * k + 32)?.try_into().ok() };
        let configuration = word(0)?;
        let envelope = Envelope {
            app: word(1)?,
            inbox: word(2)?,
            held: word(3)?,
            outbox: word(4)?,
            exits: number(&word(5)?)?,
            escrow: word(6)?,
            posted: word(7)?,
        };
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        if envelope.hash() != configuration {
            followed.alarm = Some("a settlement published an opening of another configuration".to_string());
            return None;
        }
        followed.opened.insert(configuration, envelope);
        // A pin taken before its configuration was published is opened now.
        for pin in followed.pins.iter_mut().filter(|pin| pin.configuration == configuration) {
            pin.envelope = Some(envelope);
        }
        Some(())
    }

    fn owed(&mut self, topics: &[Word], data: &[u8]) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let index = number(topics.get(2)?)?;
        let word = |k: usize| -> Option<Word> { data.get(32 * k..32 * k + 32)?.try_into().ok() };
        let exit = aseity::Exit { to: word(0)?, value: word(1)?, origin: word(2)?, owner: word(3)?, data: bytes_at(data, 128)? };
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        if index != followed.published.len() as u64 {
            followed.alarm = Some("a settlement published an exit out of the outbox's order".to_string());
            return None;
        }
        followed.published.push(exit);
        Some(())
    }

    /// One message, whole: its streams and (for a program) its output. `id` is `q<index>` or a commitment.
    pub fn message(&self, machine: u64, id: &str) -> Option<Value> {
        let followed = self.machines.get(usize::try_from(machine).ok()?)?;
        let record = followed.records.iter().find(|record| record.taken.id() == id)?;
        let mut out = followed.of.as_ref()?.message(&record.taken, &record.detail);
        let fields = json!({ "machine": machine, "id": id, "queued": record.taken.index });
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
            (Some(follow), Some(position)) => {
                let mut tip = follow.tip(position);
                // The outbox at the tip, beside the inbox the kind shows.
                if let Value::Object(fields) = &mut tip {
                    fields.insert("outbox".into(), json!(hex(&follow.standard().outbox.root())));
                }
                tip
            }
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
                // Opened: what a withdrawal reads with no pin.
                "envelope": followed.envelope_of(&followed.settled).map(|e| e.json()),
            },
            "tip": tip, "alarm": followed.alarm,
            // With the entries an operator holds and has not posted: the tip, and what each would do.
            "pending": self.pending.get(&followed.index).map(|p| p.view.clone()),
            // The escrow's open entries at the tip: each commitment's index, digest, poster and wei, which a cancel names.
            "escrow": followed.follow.as_ref().map(|follow| follow.standard().escrow.open().take(1024).map(|(index, s, origin, value)| json!({
                "index": index, "commitment": hex(&s), "origin": hex(&origin[12..]), "value": wei(&value),
            })).collect::<Vec<_>>()),
            // The pinned configurations, opened, and the exits each holds: what a withdrawal reads.
            "pins": followed.pins.iter().map(|pin| json!({
                "configuration": hex(&pin.configuration), "at": pin.at.json(),
                "envelope": pin.envelope.or_else(|| followed.envelope_of(&pin.configuration)).map(|e| e.json()),
            })).collect::<Vec<_>>(),
            "exits": followed.known_exits().iter().take(1024).enumerate().map(|(k, exit)| Self::exit_json(k as u64, exit)).collect::<Vec<_>>(),
        })
    }

    fn taken_json(taken: &Taken) -> Value {
        let Entry::Queued { origin, value } = &taken.entry;
        json!({
            "id": taken.id(), "queued": taken.index, "source": if taken.batch.is_some() { "marker" } else { "queued" },
            "at": taken.at.json(), "commitment": hex(&taken.commitment), "origin": hex(&origin[12..]), "value": wei(value),
            // A batch's marker: what a wallet takes it with, as the machine does, its entries' bytes whole.
            "marker": taken.batch.as_ref().map(|b| json!({
                "batch": hex(&b.batch), "e_m": hex(&b.e_m), "verdict": b.verdict as u64,
                "entries": b.entries.iter().map(|e| json!({
                    "machine": e.machine, "kind": e.kind, "pid": hex(&e.pid),
                    "outputs": hex(&e.outputs), "payload": hex(&e.payload),
                })).collect::<Vec<_>>(),
            })),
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
        out["escrow"] = m.escrow.as_ref().map_or(Value::Null, Escrowed::json);
        // A commitment's `c`, which its reveal names: a page finds the entry a payment of its own is under by it.
        if let (Some(Escrowed::Put(_)), Some(aseity::Tagged::Commit(Some(c)))) = (&m.escrow, aseity::tagged(&m.taken.message)) {
            out["escrow"]["c"] = json!(hex(&c));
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
                if let Some(mut entry) = Self::entry_json(followed, k) {
                    // Whether the hub has recorded the batch's verdict: a wallet anchors a spend to the end of a batch
                    // not yet decided only if it opts in (decision 17 of `docs/posted-batches.md`).
                    if let Some(b) = &taken.batch {
                        entry["marker"]["decided"] = json!(self.verdicts.contains_key(&b.batch));
                    }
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
                "inbox": hex(&s.inbox), "queue": s.queue, "messages": s.messages,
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
        bytes: &[u8],
        block: u64,
        index: u64,
    ) -> Value {
        let Entry::Queued { origin, value } = entry;
        let commitment = entry.commitment(&aseity::flat(bytes));
        let mut data = Vec::new();
        data.extend(number(message));
        data.extend(commitment);
        data.extend(origin);
        data.extend(value);
        data.extend(number(160));
        data.extend(number(bytes.len() as u64));
        data.extend(bytes);
        data.resize(data.len() + bytes.len().div_ceil(32) * 32 - bytes.len(), 0);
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
        ]
        .concat();
        log(hub, &[topic(SETTLED), number(machine)], &data, block, index)
    }

    /// The logs a settlement makes publishing `opening` of a step of `machine` (`Hub._open`): `Opened`, then an
    /// `Owed` for each exit, numbered from the opening's `from`.
    pub fn opening(hub: &[u8; 20], machine: u64, opening: &Opening, block: u64, index: u64) -> Vec<Value> {
        let e = &opening.envelope;
        let data = [e.hash(), e.app, e.inbox, e.held, e.outbox, number(e.exits), e.escrow, e.posted].concat();
        let mut out = vec![log(hub, &[topic(OPENED), number(machine)], &data, block, index)];
        for (k, exit) in opening.exits.iter().enumerate() {
            let mut data = [exit.to, exit.value, exit.origin, exit.owner, number(160), number(exit.data.len() as u64)].concat();
            data.extend(&exit.data);
            data.resize(data.len() + exit.data.len().div_ceil(32) * 32 - exit.data.len(), 0);
            let at = opening.from + k as u64;
            out.push(log(hub, &[topic(OWED), number(machine), number(at)], &data, block, index + 1 + k as u64));
        }
        out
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

    /// The calldata of `Uploads.appendEntries` for `entries`, in the upload of nonce `nonce`.
    pub fn append_entries_calldata(nonce: u64, entries: &[aseity::posted::Entry]) -> Vec<u8> {
        let padded = |len: usize| len.div_ceil(32) * 32;
        let tuple = |e: &aseity::posted::Entry| -> Vec<u8> {
            let mut t = [number(e.machine), number(e.kind), e.pid, number(160), number(160 + 32 + padded(e.outputs.len()) as u64)].concat();
            for stream in [&e.outputs, &e.payload] {
                t.extend(number(stream.len() as u64));
                t.extend(stream.iter());
                t.resize(t.len() + padded(stream.len()) - stream.len(), 0);
            }
            t
        };
        let tuples: Vec<Vec<u8>> = entries.iter().map(tuple).collect();
        let mut data = topic(APPEND_ENTRIES)[..4].to_vec();
        data.extend(number(nonce));
        data.extend(number(64));
        data.extend(number(entries.len() as u64));
        let mut offset = 32 * entries.len();
        for t in &tuples {
            data.extend(number(offset as u64));
            offset += t.len();
        }
        for t in tuples {
            data.extend(t);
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
        block: u64,
        index: u64,
    ) -> Value {
        let e_m = entries.iter().fold([0; 32], |e, x| aseity::posted::entries_step(&e, &x.hash()));
        let commitment = aseity::posted::marker(batch, &e_m);
        let data = [number(message), commitment, *batch, e_m].concat();
        let mut log = log(hub, &[topic(MARKER), number(machine)], &data, block, index);
        log["batchEntries"] = serde_json::json!(entries.iter().map(|e| hex(&append_entry_calldata(1, e))).collect::<Vec<_>>());
        log
    }

    /// The `Verdict` log of a batch: 1 accepted, 2 rejected.
    pub fn verdict(hub: &[u8; 20], batch: &Word, verdict: u64, block: u64, index: u64) -> Value {
        log(hub, &[topic(VERDICT), *batch], &number(verdict), block, index)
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
    let (t_pay, t_next) = (pay.entry(&place, &alice, &[1; 32], &pid), next.entry(&place, &alice, &[2; 32], &pid));
    said.push(hex(&t_pay.hash()));
    let mut ledger = Ledger::default();
    let wallet = aseity::address(&[0xa1; 20]);
    let deposit = Entry::Queued { origin: wallet, value: aseity::number(100) };
    let unpaid = Entry::Queued { origin: wallet, value: [0; 32] };
    ensure(ledger.consume(&coins::mint(&a, &salt), deposit) == Outcome::Deposited { id: minted }, "a deposit")?;
    ensure(
        ledger.consume(&coins::mint(&a, &salt), deposit) == Outcome::Refunded { why: Why::Used, exit: 0 },
        "a deposit again, refunded",
    )?;
    ensure(ledger.consume(&coins::mint(&a, &[8; 16]), unpaid) == Outcome::Nothing(Why::Unpaid), "a deposit of nothing")?;
    let mut hints = aseity::Hints::default();
    let mut batch = |ledger: &mut Ledger, id: u8, entries: &[&aseity::posted::Entry]| -> Vec<Outcome> {
        let e_m = entries.iter().fold([0; 32], |e, x| aseity::posted::entries_step(&e, &x.hash()));
        ledger.take_marker(&[id; 32], &e_m, aseity::posted::Verdict::Accepted, &mut hints);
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

    fn entry(seed: u8) -> aseity::posted::Entry {
        aseity::posted::Entry { machine: 1, kind: 1, pid: [seed; 32], outputs: vec![seed; 192], payload: vec![seed ^ 0xff; 80] }
    }

    #[test]
    fn an_entry_appended_through_a_smart_account_is_found_by_its_word() {
        // A smart account's call holds the `appendEntry` calldata verbatim, inside its own: two of them here, between
        // bytes of the account's own.
        let (a, b) = (entry(3), entry(4));
        let (call_a, call_b) = (logs::append_entry_calldata(1, &a), logs::append_entry_calldata(1, &b));
        let outer = [vec![0x51; 4], vec![0; 100], call_a.clone(), vec![7; 33], call_b.clone(), vec![0; 12]].concat();
        assert_eq!(appended_entry(&outer, &b.word()), Some(b.clone()), "b's call is found by its word");
        assert_eq!(appended_entry(&outer, &a.word()), Some(a.clone()));
        assert!(appended_entry(&outer, &entry(5).word()).is_none(), "no call of another word");
        assert_eq!(appended_entry(&call_b, &b.word()), Some(b.clone()), "a call to the uploads contract itself");
        // Many in one `appendEntries` call, inside a smart account's.
        let (c, d) = (entry(6), entry(7));
        let many = logs::append_entries_calldata(2, &[a.clone(), c.clone(), d.clone()]);
        assert_eq!(append_entries(&many), Some(vec![a.clone(), c.clone(), d.clone()]));
        let outer = [vec![0x52; 36], many.clone(), vec![0; 7]].concat();
        assert_eq!(appended_entry(&outer, &c.word()), Some(c));
        assert_eq!(appended_entry(&outer, &d.word()), Some(d));
        assert!(appended_entry(&outer, &b.word()).is_none());
    }

    #[test]
    fn a_batch_whose_entries_are_not_read_stops_the_run_and_raises_no_panic() {
        let hub = [0x11; 20];
        let settings = Settings::standard(1, hub, [0xbf; 32], [0xc0; 32], None);
        let genesis = settings.kind(&[0xc0; 32]).unwrap().genesis();
        let mut replica = Replica::new(settings);
        replica.take_rpc_log(&logs::created(&hub, 0, &[0xc0; 32], &[0xee; 20], &genesis, "coins", 1, 0)).unwrap();
        // Two batches, the first's entries unread: its marker opens a batch that nothing closes.
        let mut unread = logs::marker(&hub, 0, 0, &[1; 32], &[entry(3)], 2, 0);
        unread["batchEntries"] = serde_json::json!([]);
        replica.take_rpc_log(&unread).unwrap();
        replica.take_rpc_log(&logs::marker(&hub, 0, 1, &[2; 32], &[entry(4)], 3, 0)).unwrap();
        let followed = &replica.machines[0];
        assert!(followed.stuck && followed.alarm.as_deref().is_some_and(|a| a.contains("not all read")));
        assert_eq!((followed.posted, followed.records.len()), (2, 0), "the run stops at the unread batch");
        let _ = replica.state();
    }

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
            let outputs = machine::credential(&place, &[5; 32], &[6; 32], &payload).bytes();
            aseity::posted::Entry { machine: 0, kind, pid: [0x77; 32], outputs, payload }
        };
        // A batch: one message, one of another kind.
        let entries = [entry(b",.", b"x", machine::KIND_MESSAGE), entry(b",.", b"z", 2)];
        replica.take_rpc_log(&logs::marker(&hub, 0, 0, &[1; 32], &entries, 3, 0)).unwrap();
        let followed = &replica.machines[0];
        assert_eq!(followed.alarm, None);
        assert_eq!(followed.follow.as_ref().unwrap().query("output", &Value::Null), Value::String(hex(b"x")));
        // Taken as accepted, and not decided until the hub records the verdict (a wallet anchors past it only if it
        // opts in); an ACCEPTED verdict changes nothing the run did.
        let decided = |replica: &Replica| replica.timeline_json()[0]["marker"]["decided"].clone();
        assert_eq!(decided(&replica), Value::Bool(false));
        replica.take_rpc_log(&logs::verdict(&hub, &[1; 32], 1, 3, 1)).unwrap();
        assert_eq!(decided(&replica), Value::Bool(true));
        let followed = &replica.machines[0];
        assert_eq!(followed.alarm, None);
        // The settlement of the marker, by a walk of the queue.
        let records: Vec<Word> = followed.queue.iter().map(|q| q.commitment).collect();
        let acc = records.iter().fold([0; 32], |acc, c| aseity::h(&acc, c));
        let vacc = followed.queue.iter().filter_map(|q| q.batch.as_ref()).fold([0; 32], |v, b| {
            aseity::posted::verdict_step(&v, &b.batch, b.verdict)
        });
        let after = followed.follow.as_ref().unwrap().configuration();
        let reached = run::Point { accumulator: aseity::inbox_word(&acc, &vacc), queue: 1 };
        replica.take_rpc_log(&logs::settled(&hub, 0, &genesis, &after, &reached, 4, 0)).unwrap();
        let followed = &replica.machines[0];
        assert_eq!(followed.alarm, None, "the replica agrees with the settlement");
        assert_eq!((followed.settled_inbox, followed.settled_vacc), (acc, vacc));
        assert!(replica.settlements[0].agreed);
        // A marker whose entries were not read.
        let mut unread = logs::marker(&hub, 0, 1, &[2; 32], &entries, 5, 0);
        unread["batchEntries"] = serde_json::json!([]);
        replica.take_rpc_log(&unread).unwrap();
        assert!(replica.machines[0].alarm.as_deref().is_some_and(|a| a.contains("not all read")));
    }

    /// A rebuild after a settlement that crossed a batch runs the verdict chain from genesis again, so each batch is
    /// folded once: a second batch's rejection forces the rebuild.
    #[test]
    fn a_rebuild_past_a_settled_batch_folds_each_batch_once() {
        let hub = [0x11; 20];
        let app = [0xbf; 32];
        let mut replica = Replica::new(Settings::standard(1337, hub, app, [0xc0; 32], None));
        let genesis = machine::Machine::on_standard().configuration();
        replica.take_rpc_log(&logs::created(&hub, 0, &app, &[0x22; 20], &genesis, "bf", 1, 0)).unwrap();
        let place = aseity::posted::Place { chain: 1337, hub, machine: 0 };
        let payload = machine::payload(b",.", b"x");
        let outputs = machine::credential(&place, &[5; 32], &[6; 32], &payload).bytes();
        let entries = [aseity::posted::Entry { machine: 0, kind: machine::KIND_MESSAGE, pid: [0x77; 32], outputs, payload }];
        replica.take_rpc_log(&logs::marker(&hub, 0, 0, &[1; 32], &entries, 3, 0)).unwrap();
        let followed = &replica.machines[0];
        let (c0, b0) = (followed.queue[0].commitment, followed.queue[0].batch.clone().unwrap());
        let vacc0 = aseity::posted::verdict_step(&[0; 32], &b0.batch, b0.verdict);
        let after = followed.follow.as_ref().unwrap().configuration();
        let reached = run::Point { accumulator: aseity::inbox_word(&aseity::h(&[0; 32], &c0), &vacc0), queue: 1 };
        replica.take_rpc_log(&logs::settled(&hub, 0, &genesis, &after, &reached, 4, 0)).unwrap();
        assert_eq!(replica.machines[0].settled_vacc, vacc0);
        replica.take_rpc_log(&logs::marker(&hub, 0, 1, &[2; 32], &entries, 5, 0)).unwrap();
        replica.take_rpc_log(&logs::verdict(&hub, &[2; 32], 2, 6, 0)).unwrap();
        let followed = &replica.machines[0];
        assert_eq!(followed.alarm, None);
        let both = aseity::posted::verdict_step(&vacc0, &[2; 32], aseity::posted::Verdict::Rejected);
        let run: Vec<String> = followed.run().iter().map(|t| t.id()).collect();
        assert_eq!(run, vec!["q0".to_string(), "q1".to_string()]);
        assert_eq!(followed.records[0].vacc, vacc0, "each batch folded once, from zero");
        assert_eq!(followed.records[1].vacc, both);
    }

    /// A marker is taken as accepted until a verdict comes; a batch the judge rejects is taken again, rejected:
    /// its entries do nothing, and the run's verdict chain folds it as rejected. A marker logged after its batch's
    /// verdict takes the verdict at once.
    #[test]
    fn a_rejected_batch_is_taken_again_rejected() {
        let hub = [0x11; 20];
        let app = [0xbf; 32];
        let mut replica = Replica::new(Settings::standard(1337, hub, app, [0xc0; 32], None));
        let genesis = machine::Machine::on_standard().configuration();
        replica.take_rpc_log(&logs::created(&hub, 0, &app, &[0x22; 20], &genesis, "bf", 1, 0)).unwrap();
        let place = aseity::posted::Place { chain: 1337, hub, machine: 0 };
        let payload = machine::payload(b",.", b"x");
        let outputs = machine::credential(&place, &[5; 32], &[6; 32], &payload).bytes();
        let entries = [aseity::posted::Entry { machine: 0, kind: machine::KIND_MESSAGE, pid: [0x77; 32], outputs, payload }];
        replica.take_rpc_log(&logs::marker(&hub, 0, 0, &[1; 32], &entries, 3, 0)).unwrap();
        let output = |r: &Replica| r.machines[0].follow.as_ref().unwrap().query("output", &Value::Null);
        assert_eq!(output(&replica), Value::String(hex(b"x")), "taken as accepted");
        replica.take_rpc_log(&logs::verdict(&hub, &[1; 32], 2, 4, 0)).unwrap();
        let followed = &replica.machines[0];
        assert_eq!(followed.alarm, None);
        assert_eq!(output(&replica), Value::String(hex(b"")), "rejected, its entry did nothing");
        let b = replica.machines[0].queue[0].batch.clone().unwrap();
        assert_eq!(b.verdict, aseity::posted::Verdict::Rejected);
        assert_eq!(replica.machines[0].records[0].vacc, aseity::posted::verdict_step(&[0; 32], &[1; 32], aseity::posted::Verdict::Rejected));
        // A verdict first, then a marker of its batch.
        replica.take_rpc_log(&logs::verdict(&hub, &[2; 32], 2, 5, 0)).unwrap();
        replica.take_rpc_log(&logs::marker(&hub, 0, 1, &[2; 32], &entries, 6, 0)).unwrap();
        assert_eq!(replica.machines[0].queue[1].batch.as_ref().unwrap().verdict, aseity::posted::Verdict::Rejected);
        assert_eq!(output(&replica), Value::String(hex(b"")));
    }

    #[test]
    fn calldata_is_the_abi_of_post() {
        let data = post_calldata(&[7u8; 33]);
        assert_eq!(&data[..4], &topic(POST)[..4]);
        assert_eq!(data.len(), 4 + 32 + 32 + 64);
        assert_eq!(bytes_at(&data[4..], 0).unwrap(), vec![7u8; 33]);
        assert_eq!(post_calldata(b"").len(), 4 + 32 + 32);
    }
}
