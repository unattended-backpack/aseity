//! What a kind of machine is to a replica (D25): how one of its machines starts, takes a message, and shows itself.
//!
//! A kind is registered by its app id ([`Settings`](crate::Settings)). Nothing crosses these traits but bytes,
//! words and JSON: a kind may later run as a process of its own, and the replica never reaches into its types.
//! The three kinds this crate knows (Brainfuck, coins, shielded coins) are written against them as any other would
//! be.

use crate::{Source, Taken, Word, clip, hex, wei};
use coins::{Ledger, Outcome, Why};
use machine::{End, Machine, Message};
use serde_json::{Value, json};
use std::sync::Arc;

/// How a kind counts where its machine stands: by messages consumed, or (Brainfuck) by micro-steps taken, so that
/// a machine may be settled partway through a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counts {
    Messages,
    Steps,
}

/// A kind of machine: one a registry, by its app id.
pub trait Kind: Send + Sync {
    /// What a page calls it.
    fn name(&self) -> &'static str;
    /// The id of the program its machines run: what the hub's `Created` log names.
    fn app(&self) -> Word;
    /// The configuration each of its machines starts from.
    fn genesis(&self) -> Word;
    fn counts(&self) -> Counts {
        Counts::Messages
    }
    /// A machine of the kind, at its genesis, settling at `domain`.
    fn start(&self, domain: &Word) -> Box<dyn Follow>;
    /// One message whole, for a page that asks for it: its streams, and whatever the kind kept of it beside its
    /// view in the run (`detail`).
    fn message(&self, taken: &Taken, detail: &Value) -> Value {
        let mut out = json!({ "first": hex(&taken.first), "second": hex(&taken.second) });
        merge(&mut out, detail);
        out
    }
}

/// What a machine did with a message it consumed.
pub struct Took {
    /// How far it moved: one message, or the micro-steps the message ran for.
    pub steps: u64,
    pub after: Word,
    /// The inbox's accumulator after it.
    pub accumulator: Word,
    /// The kind's view of the message in the run, for a page: JSON fields beside the replica's own.
    pub view: Value,
    /// What [`Kind::message`] adds when the message is asked for whole.
    pub detail: Value,
    /// Something about the message the chain should not have let through.
    pub alarm: Option<String>,
}

pub enum Pushed {
    Took(Took),
    /// Consumed by no leaf: the run does not hold it, and the replica raises the alarm given.
    Refused(String),
}

/// One machine of a kind, as a replica runs it.
pub trait Follow: Send {
    /// Take the run's next message.
    fn push(&mut self, taken: &Taken) -> Pushed;
    /// Whether, where it stands, it consumes `taken`: a projection takes nothing in that no leaf would consume.
    fn consumes(&self, _taken: &Taken) -> bool {
        true
    }
    fn configuration(&self) -> Word;
    /// The machine as it stands, for a page, at `position` in its run.
    fn tip(&self, position: u64) -> Value;
    /// Where in a run configuration `after` is, if not at the end of a message: a kind that counts micro-steps
    /// runs `run` again from its genesis to find it.
    fn locate(&self, _run: &[&Taken], _after: &Word) -> Option<u64> {
        None
    }
    /// The kind's own word in its configuration, and its standard ledger: the configuration, opened.
    fn app(&self) -> Word;
    fn standard(&self) -> &aseity::Ledger;
    /// The configuration at `position` of a run, opened, if it is inside a message: a kind that counts micro-steps
    /// runs `run` again from its genesis to find it.
    fn envelope_at(&self, _run: &[&Taken], _position: u64) -> Option<(Word, aseity::Ledger)> {
        None
    }
    /// A question of the kind's own (coins: `owned`, what a key holds), answered in JSON.
    fn query(&self, _what: &str, _argument: &Value) -> Value {
        Value::Null
    }
}

fn merge(out: &mut Value, more: &Value) {
    if let (Some(out), Some(more)) = (out.as_object_mut(), more.as_object()) {
        out.extend(more.clone());
    }
}

/// The three kinds this crate knows, by their app ids; with no `shielded`, no shielded machine is followed.
pub fn standard(brainfuck: Word, coins: Word, shielded: Option<Word>) -> Vec<Arc<dyn Kind>> {
    let mut kinds: Vec<Arc<dyn Kind>> = vec![Arc::new(Brainfuck::new(brainfuck)), Arc::new(Coins::new(coins))];
    if let Some(app) = shielded {
        kinds.push(Arc::new(Shielded::new(app)));
    }
    kinds
}

// ---------------------------------------------------------------------------------------------------------------
// Brainfuck.

pub struct Brainfuck {
    app: Word,
    genesis: Word,
}

impl Brainfuck {
    pub fn new(app: Word) -> Self {
        Self { app, genesis: Machine::on_standard().configuration() }
    }
}

impl Kind for Brainfuck {
    fn name(&self) -> &'static str {
        "brainfuck"
    }
    fn app(&self) -> Word {
        self.app
    }
    fn genesis(&self) -> Word {
        self.genesis
    }
    fn counts(&self) -> Counts {
        Counts::Steps
    }
    fn start(&self, _domain: &Word) -> Box<dyn Follow> {
        Box::new(BrainfuckMachine { machine: Machine::on_standard() })
    }
}

/// A Brainfuck machine on the machine standard: its inbox is the standard's, and it pays back whatever wei a
/// message holds.
struct BrainfuckMachine {
    machine: Machine,
}

/// The message a Brainfuck machine takes for `taken`: a witnessed one is private, carried by its residue alone
/// (`machine::private`), and has no second stream.
fn program(taken: &Taken) -> Option<Message> {
    let private = taken.source == Source::Witnessed;
    let mut message = Message::new(&taken.first, &taken.second).ok().filter(|_| !private || taken.second.is_empty())?;
    message.entry = taken.entry;
    message.opened = taken.opened;
    Some(message)
}

impl Follow for BrainfuckMachine {
    fn push(&mut self, taken: &Taken) -> Pushed {
        let (message, alarm) = match program(taken) {
            Some(message) => (message, None),
            None => (
                Message::new(b"", b"").unwrap(),
                Some(format!("message {} is none a Brainfuck machine can consume", taken.id())),
            ),
        };
        let machine = &mut self.machine;
        let exits = machine.standard.as_ref().map_or(0, |ledger| ledger.outbox.exits());
        machine.post(message);
        let (mut steps, mut output, mut end) = (0, Vec::new(), "running");
        while let Some(step) = machine.step() {
            steps += 1;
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
        let ledger = machine.standard.as_ref().expect("a followed Brainfuck machine is on the standard");
        let refund = (ledger.outbox.exits() > exits).then_some(exits);
        // An opened commitment waits for its reveal, which takes the two in one micro-step: the inbox has taken it.
        let accumulator = if taken.opened { aseity::h(&ledger.inbox, &taken.commitment) } else { ledger.inbox };
        if taken.opened {
            end = "opened by the reveal after it";
        }
        Pushed::Took(Took {
            steps,
            after: machine.configuration(),
            accumulator,
            view: json!({
                "program": clip(&taken.first), "program_len": taken.first.len(),
                "input": clip(&taken.second), "input_len": taken.second.len(),
                "output": clip(&output), "output_len": output.len(), "end": end, "refund": refund,
            }),
            detail: json!({ "output": hex(&output) }),
            alarm,
        })
    }

    fn configuration(&self) -> Word {
        self.machine.configuration()
    }

    fn app(&self) -> Word {
        self.machine.config.hash()
    }

    fn standard(&self) -> &aseity::Ledger {
        self.machine.standard.as_ref().expect("a followed Brainfuck machine is on the standard")
    }

    fn envelope_at(&self, run: &[&Taken], position: u64) -> Option<(Word, aseity::Ledger)> {
        let mut machine = Machine::on_standard();
        for taken in run {
            let mut posted = Message::new(&taken.first, &taken.second).ok()?;
            posted.entry = taken.entry;
            posted.opened = taken.opened;
            machine.post(posted);
        }
        (machine.run(position) == position).then(|| (machine.config.hash(), machine.standard.clone().expect("on the standard")))
    }

    fn tip(&self, position: u64) -> Value {
        let machine = &self.machine;
        let cells: Vec<(usize, u8)> =
            machine.cells.iter().enumerate().filter(|(_, cell)| **cell != 0).map(|(i, cell)| (i, *cell)).collect();
        let tail = machine.output.len().saturating_sub(4096);
        let ledger = machine.standard.as_ref().expect("a followed Brainfuck machine is on the standard");
        json!({
            "configuration": hex(&machine.configuration()), "inbox": hex(&ledger.inbox),
            "held": wei(&ledger.held), "exits": ledger.outbox.exits(), "outbox": hex(&ledger.outbox.root()),
            "position": position, "dp": machine.config.dp,
            "cells": cells.iter().take(512).collect::<Vec<_>>(), "nonzero": cells.len(),
            "output_len": machine.output.len(), "output_tail": hex(&machine.output[tail..]),
        })
    }

    fn locate(&self, run: &[&Taken], target: &Word) -> Option<u64> {
        let mut machine = Machine::on_standard();
        if machine.configuration() == *target {
            return Some(0);
        }
        for taken in run {
            let mut posted = Message::new(&taken.first, &taken.second).ok()?;
            posted.entry = taken.entry;
            posted.opened = taken.opened;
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

    fn query(&self, what: &str, _argument: &Value) -> Value {
        match what {
            "output" => Value::String(hex(&self.machine.output)),
            _ => Value::Null,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Coins.

pub struct Coins {
    app: Word,
    genesis: Word,
}

impl Coins {
    pub fn new(app: Word) -> Self {
        Self { app, genesis: Ledger::default().configuration() }
    }
}

impl Kind for Coins {
    fn name(&self) -> &'static str {
        "coins"
    }
    fn app(&self) -> Word {
        self.app
    }
    fn genesis(&self) -> Word {
        self.genesis
    }
    fn start(&self, domain: &Word) -> Box<dyn Follow> {
        Box::new(CoinsMachine { ledger: Ledger::default(), domain: *domain, opening: None })
    }
}

struct CoinsMachine {
    ledger: Ledger,
    domain: Word,
    /// A commitment taken opened, which the reveal after it consumes with it: its account, its wei and `c`.
    opening: Option<(Word, Word, Word)>,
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

impl Follow for CoinsMachine {
    fn push(&mut self, taken: &Taken) -> Pushed {
        // A commitment the reveal after it opens waits for it: the two are one message of a leaf.
        if taken.opened {
            let (aseity::Entry::Queued { origin, value }, Ok(c)) = (taken.entry, <Word>::try_from(taken.second.as_slice())) else {
                return Pushed::Refused(format!("message {} is opened and is no commitment posted through the vault", taken.id()));
            };
            self.opening = Some((origin, value, c));
            let accumulator = aseity::h(&self.ledger.inbox(), &taken.commitment);
            return Pushed::Took(Took {
                steps: 0,
                after: self.ledger.configuration(),
                accumulator,
                view: json!({ "first_len": 0, "second_len": 32, "outcome": { "did": "opened by the reveal after it" } }),
                detail: Value::Null,
                alarm: None,
            });
        }
        let opening = self.opening.take();
        let (ledger, domain) = (&mut self.ledger, &self.domain);
        let mut alarm = None;
        let mut brought = None;
        let outcome = match taken.source {
            Source::Reveal => match opening {
                Some((origin, value, c)) => {
                    brought = Some(value);
                    match ledger.open(&origin, &value, &c, &taken.first) {
                        Some(outcome) => Some(outcome),
                        None => return Pushed::Refused(format!("message {} reveals another message than its commitment", taken.id())),
                    }
                }
                None => return Pushed::Refused(format!("message {} reveals no commitment just before it", taken.id())),
            },
            Source::Witnessed if taken.second.is_empty() => ledger.replay_witnessed(domain, &taken.first),
            Source::Witnessed => ledger.consume_witnessed(domain, &taken.first, &taken.second).ok(),
            _ => Some(ledger.consume(domain, &taken.first, &taken.second, taken.entry)),
        };
        let outcome = outcome.unwrap_or_else(|| {
            alarm = Some(format!("message {} is no witnessed transfer", taken.id()));
            let flat = aseity::flat(&taken.first);
            ledger.standard.take(&aseity::Entry::Witnessed, &flat, &[0; 32], &mut aseity::Hints::default());
            Outcome::Nothing(Why::Shape)
        });
        let first = &taken.first;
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
        let value = match (&taken.entry, brought) {
            (aseity::Entry::Queued { value, .. }, _) => wei(value),
            (_, Some(value)) => wei(&value),
            _ => "0".to_string(),
        };
        let did = match &outcome {
            Outcome::Deposited { id } => json!({ "did": "deposited", "id": hex(id), "value": value }),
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
        Pushed::Took(Took {
            steps: 1,
            after: ledger.configuration(),
            accumulator: ledger.inbox(),
            view: json!({
                "first": clip(first), "first_len": first.len(), "second_len": taken.second.len(),
                "asks": asks, "outcome": did,
            }),
            detail: Value::Null,
            alarm,
        })
    }

    fn configuration(&self) -> Word {
        self.ledger.configuration()
    }

    fn app(&self) -> Word {
        self.ledger.tree.root()
    }

    /// A reveal is consumed only of its own commitment, which anyone checks: a coins machine hides nothing.
    fn consumes(&self, taken: &Taken) -> bool {
        taken.source != Source::Reveal || taken.second == coins::hollow_commitment(&taken.first)
    }

    fn standard(&self) -> &aseity::Ledger {
        &self.ledger.standard
    }

    fn tip(&self, position: u64) -> Value {
        let ledger = &self.ledger;
        let coins: Vec<Value> = ledger
            .coins
            .iter()
            .take(1024)
            .map(|(id, coin)| json!({ "id": hex(id), "owner": hex(&coin.owner), "value": wei(&coin.value) }))
            .collect();
        json!({
            "configuration": hex(&ledger.configuration()), "inbox": hex(&ledger.inbox()),
            "position": position, "root": hex(&ledger.tree.root()),
            "coins": coins, "live": ledger.coins.len(), "held": wei(&ledger.standard.held),
            "exits": ledger.standard.outbox.exits(), "outbox": hex(&ledger.standard.outbox.root()),
        })
    }

    /// `owned`, of a key (hex): the coins it holds, as `[id, value]`, the id hex and the value in wei.
    fn query(&self, what: &str, argument: &Value) -> Value {
        let key = argument.as_str().and_then(|text| crate::unhex_word(text).ok());
        match (what, key) {
            ("owned", Some(owner)) => {
                Value::Array(self.ledger.owned(&owner).into_iter().map(|(id, value)| json!([hex(&id), wei(&value)])).collect())
            }
            _ => Value::Null,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Shielded coins.

pub struct Shielded {
    app: Word,
    genesis: Word,
}

impl Shielded {
    pub fn new(app: Word) -> Self {
        Self { app, genesis: shielded::Ledger::default().config() }
    }
}

impl Kind for Shielded {
    fn name(&self) -> &'static str {
        "shielded"
    }
    fn app(&self) -> Word {
        self.app
    }
    fn genesis(&self) -> Word {
        self.genesis
    }
    fn start(&self, domain: &Word) -> Box<dyn Follow> {
        Box::new(ShieldedMachine { ledger: shielded::Ledger::default(), domain: *domain, transactions: 0, opening: None })
    }
    /// A transaction's second stream is its proof, which no reader of the chain holds: only its length is shown.
    fn message(&self, taken: &Taken, _detail: &Value) -> Value {
        json!({ "first": hex(&taken.first), "second_len": taken.second.len() })
    }
}

struct ShieldedMachine {
    ledger: shielded::Ledger,
    domain: Word,
    transactions: u64,
    /// A private commitment taken opened, which the reveal after it consumes with it: the inbox it left, past it.
    opening: Option<(shielded::Commitment, Word)>,
}

impl Follow for ShieldedMachine {
    /// A witnessed message is a transaction's, and is applied; anything else deposits the wei it brings, pays it
    /// back, or changes nothing but the inbox. A witnessed message that does not apply is consumed by no leaf: a
    /// run read from the chain never holds one, and a projection does not take one in.
    fn push(&mut self, taken: &Taken) -> Pushed {
        // A commitment the reveal after it opens waits for it: the two are consumed together, in one leaf.
        if taken.opened {
            let aseity::Entry::Queued { origin, value } = taken.entry else {
                return Pushed::Refused(format!("message {} is opened and was not posted through the vault", taken.id()));
            };
            let Ok(c) = <Word>::try_from(taken.second.as_slice()) else {
                return Pushed::Refused(format!("message {} is opened and holds no commitment", taken.id()));
            };
            let accumulator = aseity::h(&self.ledger.inbox(), &taken.commitment);
            self.opening = Some((shielded::Commitment { origin, value, c }, accumulator));
            return Pushed::Took(Took {
                steps: 0,
                after: self.ledger.config(),
                accumulator,
                view: json!({ "first_len": 0, "second_len": 32, "outcome": { "did": "opened by the reveal after it" } }),
                detail: Value::Null,
                alarm: None,
            });
        }
        let ledger = &mut self.ledger;
        let (published, outcome) = if taken.source == Source::Reveal {
            let opened = self.opening.take();
            match (opened, shielded::Published::from_message(&taken.first)) {
                (Some((commitment, _)), Some(p)) if ledger.open(&commitment, &p, &mut aseity::Hints::default()).is_ok() => {
                    (Some(p), None)
                }
                _ => return Pushed::Refused(format!("message {} reveals a transaction no leaf consumes", taken.id())),
            }
        } else if taken.source == Source::Witnessed {
            match shielded::Published::from_message(&taken.first).map(|p| ledger.apply(&p).map(|()| p)) {
                Some(Ok(published)) => (Some(published), None),
                _ => return Pushed::Refused(format!("message {} is a witnessed message no leaf consumes", taken.id())),
            }
        } else {
            (None, Some(ledger.take(&self.domain, taken.entry, &taken.first, &taken.second)))
        };
        self.transactions += u64::from(published.is_some());
        // A transaction's whole published data: what a wallet rebuilds the machine from, and the note ciphertexts
        // it scans for its own notes.
        let transaction = published.map(|p| {
            json!({
                "anchor": hex(&p.anchor), "nullifiers": [hex(&p.nullifiers[0]), hex(&p.nullifiers[1])],
                "commitments": [hex(&p.commitments[0]), hex(&p.commitments[1])],
                "to": hex(&p.to), "paid": p.value.to_string(),
                "ciphertexts": [hex(&p.sealed.note), hex(&p.sealed.change)],
            })
        });
        // A deposit's note: its commitment and slot, which its owner's wallet finds by the inner commitment it
        // posted.
        let did = outcome.map(|outcome| match outcome {
            shielded::Taken::Deposited { commitment, slot } => {
                json!({ "did": "deposited", "commitment": hex(&commitment), "slot": slot })
            }
            shielded::Taken::Refunded { exit } => json!({ "did": "refunded", "exit": exit }),
            shielded::Taken::Passed => json!({ "did": "nothing" }),
        });
        let after = ledger.config();
        Pushed::Took(Took {
            steps: 1,
            after,
            accumulator: ledger.inbox(),
            view: json!({
                "first": clip(&taken.first), "first_len": taken.first.len(), "second_len": taken.second.len(),
                "transaction": transaction, "outcome": did, "after": hex(&after),
            }),
            detail: Value::Null,
            alarm: None,
        })
    }

    fn consumes(&self, taken: &Taken) -> bool {
        match taken.source {
            Source::Witnessed => shielded::Published::from_message(&taken.first).is_some_and(|p| self.ledger.check(&p).is_ok()),
            // A reveal is checked against the commitment it opens when the two are taken.
            Source::Reveal => shielded::Published::from_message(&taken.first).is_some(),
            _ => true,
        }
    }

    fn configuration(&self) -> Word {
        self.ledger.config()
    }

    fn app(&self) -> Word {
        self.ledger.app()
    }

    fn standard(&self) -> &aseity::Ledger {
        &self.ledger.standard
    }

    fn tip(&self, position: u64) -> Value {
        let ledger = &self.ledger;
        json!({
            "configuration": hex(&ledger.config()), "inbox": hex(&ledger.inbox()),
            "position": position, "anchor": hex(&ledger.root()),
            "notes": ledger.count, "spent": ledger.nullifiers.spent(), "held": wei(&ledger.held()),
            "exits": ledger.standard.outbox.exits(), "outbox": hex(&ledger.standard.outbox.root()),
            "roots": ledger.anchors.len(), "transactions": self.transactions,
            "nullifier_root": hex(&ledger.nullifiers.root()), "history_root": hex(&ledger.history.root()),
        })
    }
}
