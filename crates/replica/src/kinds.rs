//! What a kind of machine is to a replica (D25): how one of its machines starts, takes a message, and shows itself.
//!
//! A kind is registered by its app id ([`Settings`](crate::Settings)). Nothing crosses these traits but bytes,
//! words and JSON: a kind may later run as a process of its own, and the replica never reaches into its types.
//! The three kinds this crate knows (Brainfuck, coins, shielded coins) are written against them as any other would
//! be.

use crate::{Taken, Word, clip, hex, wei};
use coins::{Ledger, Outcome, Why};
use machine::{End, Machine};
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
    /// One message whole, for a page that asks for it: its bytes, and whatever the kind kept of it beside its view
    /// in the run (`detail`).
    fn message(&self, taken: &Taken, detail: &Value) -> Value {
        let mut out = json!({ "message": hex(&taken.message) });
        merge(&mut out, detail);
        out
    }
}

/// What the standard reads of a message whose head is one of its tags (`aseity::tagged`): which, and the word after
/// the tag if the message is as long as one; null for a message that is the kind's.
pub fn tagged_json(tagged: Option<aseity::Tagged>) -> Value {
    match tagged {
        Some(aseity::Tagged::Commit(word)) => json!({ "head": "commit", "word": word.map(|w| hex(&w)) }),
        Some(aseity::Tagged::Cancel(word)) => json!({ "head": "cancel", "word": word.map(|w| hex(&w)) }),
        None => Value::Null,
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
    /// The shielded machine as it stands, for an operator that proves its leaves.
    fn shielded(&self) -> Option<&shielded::Ledger> {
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
    /// One message whole: its bytes and, if they are a program and its input, each of them.
    fn message(&self, taken: &Taken, detail: &Value) -> Value {
        let mut out = json!({ "message": hex(&taken.message) });
        if let Some((program, input)) = machine::parse(&taken.message).filter(|_| aseity::tagged(&taken.message).is_none()) {
            out["program"] = json!(hex(&program));
            out["input"] = json!(hex(&input));
        }
        merge(&mut out, detail);
        out
    }
}

/// A Brainfuck machine on the machine standard: its inbox is the standard's, and it pays back whatever wei a
/// message holds.
struct BrainfuckMachine {
    machine: Machine,
}

/// Post `taken` to a Brainfuck machine: a batch's marker and its entries, or a message (`program`). `None` if it is
/// none the machine can consume.
fn post_taken(machine: &mut Machine, taken: &Taken) {
    match &taken.batch {
        Some(b) => {
            machine.post_marker(b.batch, b.e_m, b.verdict);
            // A rejected batch is consumed whole: its entries are never read.
            for entry in b.entries.iter().filter(|_| b.verdict == aseity::posted::Verdict::Accepted) {
                machine.post_entry(entry.clone());
            }
        }
        None => machine.post_queued(taken.posting()),
    }
}

/// Run a Brainfuck machine until it is idle with nothing queued: its micro-steps, its output and how it ended.
fn drain(machine: &mut Machine) -> (u64, Vec<u8>, Option<&'static str>) {
    let (mut steps, mut output, mut end) = (0, Vec::new(), None);
    while let Some(step) = machine.step() {
        steps += 1;
        output.extend(step.output);
        if let Some(kind) = step.end {
            end = Some(match kind {
                End::Halted => "halted",
                End::Unmatched => "unmatched bracket",
                End::Exhausted => "budget spent",
            });
        }
    }
    (steps, output, end)
}

impl Follow for BrainfuckMachine {
    fn push(&mut self, taken: &Taken) -> Pushed {
        let machine = &mut self.machine;
        let exits = machine.standard.as_ref().map_or(0, |ledger| ledger.outbox.exits());
        // A batch: its marker, then each entry its verdict lets through, the machine run dry after each, as one run
        // of the whole would be (it takes what is queued in order). Each entry's own steps and output, for a page.
        match &taken.batch {
            Some(b) => machine.post_marker(b.batch, b.e_m, b.verdict),
            None => post_taken(machine, taken),
        }
        let (mut steps, mut output, mut end) = (0, Vec::new(), "running");
        let mut tally = |(s, o, e): (u64, Vec<u8>, Option<&'static str>)| {
            steps += s;
            output.extend(&o);
            if let Some(e) = e {
                end = e;
            }
            (s, o, e)
        };
        // Where each entry's run starts, in micro-steps from the batch's first.
        let mut from = tally(drain(machine)).0;
        let mut runs = Vec::new();
        let accepted = taken.batch.as_ref().filter(|b| b.verdict == aseity::posted::Verdict::Accepted);
        for entry in accepted.map_or(&[][..], |b| &b.entries[..]) {
            machine.post_entry(entry.clone());
            let (s, o, e) = tally(drain(machine));
            let (program, input) = machine::parse(&entry.payload).unwrap_or_default();
            let at = from;
            from += s;
            runs.push(json!({
                "from": at,
                "program": clip(&program), "program_len": program.len(),
                "input": clip(&input), "input_len": input.len(),
                "output": clip(&o), "output_len": o.len(), "steps": s,
                "end": e.unwrap_or(if entry.kind == machine::KIND_MESSAGE { "refused by the standard" } else { "not a program" }),
            }));
        }
        let ledger = machine.standard.as_ref().expect("a followed Brainfuck machine is on the standard");
        let refund = (ledger.outbox.exits() > exits).then_some(exits);
        let accumulator = ledger.inbox;
        Pushed::Took(Took {
            steps,
            after: machine.configuration(),
            accumulator,
            view: match &taken.batch {
                Some(b) => json!({
                    "batch": hex(&b.batch), "entries": runs,
                    "output": clip(&output), "output_len": output.len(), "end": end,
                }),
                // A program and its input, as the message lays them out; bytes that are none, or a commitment or a
                // cancel, run nothing.
                None => match machine::parse(&taken.message).filter(|_| aseity::tagged(&taken.message).is_none()) {
                    Some((program, input)) => json!({
                        "program": clip(&program), "program_len": program.len(),
                        "input": clip(&input), "input_len": input.len(),
                        "message_len": taken.message.len(),
                        "output": clip(&output), "output_len": output.len(), "end": end, "refund": refund,
                    }),
                    None => json!({
                        "message": clip(&taken.message), "message_len": taken.message.len(),
                        "output": "0x", "output_len": 0, "end": "not a program", "refund": refund,
                    }),
                },
            },
            detail: json!({ "output": hex(&output) }),
            alarm: None,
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
            post_taken(&mut machine, taken);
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
            "configuration": hex(&machine.configuration()), "inbox": hex(&ledger.stated_inbox()),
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
            post_taken(&mut machine, taken);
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
        Box::new(CoinsMachine { ledger: Ledger::default(), domain: *domain })
    }
}

struct CoinsMachine {
    ledger: Ledger,
    domain: Word,
}

/// What the escrow did with a commitment or a cancel.
fn escrow_view(ruled: &aseity::Wei) -> Value {
    match ruled {
        aseity::Wei::Committed(Some(index)) => json!({ "did": "escrowed", "index": index }),
        aseity::Wei::Committed(None) => json!({ "did": "refunded", "why": "the escrow is full" }),
        aseity::Wei::Cancelled(Some(index), true) => json!({ "did": "cancelled", "index": index }),
        aseity::Wei::Cancelled(index, _) => json!({ "did": "nothing", "why": "a cancel of no open entry of its poster's", "index": index }),
        aseity::Wei::Kind(_) => json!({ "did": "nothing" }),
    }
}

/// A coins outcome, for a page: `value` the wei a vault message brought.
/// What a posted entry to a coins machine asks for, read as the machine reads it, whatever came of it: the key its
/// credential discloses spends the coins its payload names.
fn entry_asks(entry: &aseity::posted::Entry) -> Value {
    let read = (entry.kind == coins::SPEND).then(|| coins::Transfer::read(&entry.payload)).flatten();
    let Some(transfer) = read.filter(|t| t.kind == coins::KIND_TRANSFER || t.kind == coins::KIND_WITHDRAW) else {
        return json!({ "what": "neither" });
    };
    let owner = aseity::posted::Outputs::read(&entry.outputs).and_then(|outputs| outputs.key);
    let withdraw = transfer.kind == coins::KIND_WITHDRAW;
    let mut spent = vec![hex(&transfer.coins[0])];
    if transfer.coins[1] != transfer.coins[0] {
        spent.push(hex(&transfer.coins[1]));
    }
    json!({
        "what": if withdraw { "withdrawal" } else { "transfer" }, "coins": spent,
        "owner": owner.map(|key| hex(&key)), "to": if withdraw { hex(&transfer.to[12..]) } else { hex(&transfer.to) },
        "amount": wei(&transfer.amount),
    })
}

fn outcome_view(outcome: &Outcome, value: &str) -> Value {
    match outcome {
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
        Outcome::Escrow(ruled) => escrow_view(ruled),
        Outcome::Refused(refusal) => json!({ "did": "nothing", "why": format!("the standard refuses it: {refusal:?}") }),
        Outcome::Nothing(reason) => json!({ "did": "nothing", "why": why(*reason) }),
    }
}

fn why(why: Why) -> &'static str {
    match why {
        Why::Shape => "its streams are of no kind's lengths",
        Why::Kind => "its first cell names no kind",
        Why::Absent => "a coin it spends is not there: never made, or spent",
        Why::Owner => "a coin it spends is another key's",
        Why::Amount => "the amount is more than its coins hold",
        Why::Credential => "its credential's outputs carry no key, or not one tag",
        Why::Used => "the id of a coin it would make has been used",
        Why::Unpaid => "a deposit that sent no wei",
        Why::Full => "the outbox is full: the wei it sent stays held",
    }
}

impl Follow for CoinsMachine {
    fn push(&mut self, taken: &Taken) -> Pushed {
        if let Some(b) = &taken.batch {
            let (ledger, domain) = (&mut self.ledger, &self.domain);
            ledger.take_marker(&b.batch, &b.e_m, b.verdict, &mut aseity::Hints::default());
            let outcomes: Vec<Value> = if b.verdict == aseity::posted::Verdict::Accepted {
                b.entries
                    .iter()
                    .map(|entry| {
                        let outcome = outcome_view(&ledger.take_entry(domain, entry, &mut aseity::Hints::default()).outcome, "0");
                        json!({ "asks": entry_asks(entry), "outcome": outcome })
                    })
                    .collect()
            } else {
                Vec::new()
            };
            return Pushed::Took(Took {
                steps: 1,
                after: ledger.configuration(),
                accumulator: ledger.accumulator(),
                view: json!({ "batch": hex(&b.batch), "entries": outcomes }),
                detail: Value::Null,
                alarm: None,
            });
        }
        let ledger = &mut self.ledger;
        let outcome = ledger.consume(&taken.message, taken.entry);
        let bytes = &taken.message;
        // What the message asks for, read as each kind reads it, whatever came of it.
        let asks = if bytes.len() == coins::MINT_BYTES {
            json!({
                "what": "deposit", "owner": hex(&bytes[16..48]), "salt": hex(&bytes[48..64]),
                "id": hex(&coins::mint_id(bytes[16..48].try_into().unwrap(), bytes[48..64].try_into().unwrap())),
            })
        } else {
            json!({ "what": "neither" })
        };
        let aseity::Entry::Queued { value, .. } = &taken.entry;
        let value = wei(value);
        let did = outcome_view(&outcome, &value);
        Pushed::Took(Took {
            steps: 1,
            after: ledger.configuration(),
            accumulator: ledger.accumulator(),
            view: json!({
                "message": clip(bytes), "message_len": bytes.len(),
                "asks": asks, "outcome": did,
            }),
            detail: Value::Null,
            alarm: None,
        })
    }

    fn configuration(&self) -> Word {
        self.ledger.configuration()
    }

    fn app(&self) -> Word {
        self.ledger.tree.root()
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
        Box::new(ShieldedMachine { ledger: shielded::Ledger::default(), domain: *domain, transactions: 0 })
    }
    /// A message through the vault: its bytes.
    fn message(&self, taken: &Taken, _detail: &Value) -> Value {
        json!({ "message": hex(&taken.message) })
    }
}

struct ShieldedMachine {
    ledger: shielded::Ledger,
    domain: Word,
    transactions: u64,
}

impl Follow for ShieldedMachine {
    /// A batch's spends and reveals, each applied or refused as the leaf decides; a message through the vault
    /// deposits the wei it brings, pays it back, puts it in the escrow, cancels, or changes nothing but the inbox.
    fn push(&mut self, taken: &Taken) -> Pushed {
        let ledger = &mut self.ledger;
        if let Some(b) = &taken.batch {
            // A posted batch: its spends and reveals, each applied or refused as the leaf decides.
            ledger.take_marker(&b.batch, &b.e_m, b.verdict, &mut aseity::Hints::default());
            let mut spends = Vec::new();
            if b.verdict == aseity::posted::Verdict::Accepted {
                for entry in &b.entries {
                    let consumed = ledger.take_entry(entry, &mut aseity::Hints::default());
                    spends.push(match (&consumed.applied, consumed.standard.refusal) {
                        (Some(p), _) => {
                            self.transactions += 1;
                            let reveal = (entry.kind == shielded::REVEAL).then(|| shielded::Reveal::read(&entry.payload)).flatten();
                            json!({
                                "did": "applied", "kind": if reveal.is_some() { "reveal" } else { "spend" },
                                "claimed": reveal.and_then(|r| aseity::word_index(&r.index)), "slot": p.slot, "tags": [hex(&p.tags[0]), hex(&p.tags[1])],
                                "commitments": [hex(&p.commitments[0]), hex(&p.commitments[1])],
                                "to": hex(&p.to), "paid": p.value.to_string(),
                                "ciphertexts": [hex(&p.sealed.note), hex(&p.sealed.change)],
                            })
                        }
                        (None, Some(refusal)) => json!({ "did": "nothing", "why": format!("the standard refuses it: {refusal:?}") }),
                        (None, None) => json!({ "did": "nothing", "why": format!("{:?}", consumed.unapplied) }),
                    });
                }
            }
            return Pushed::Took(Took {
                steps: 1,
                after: ledger.config(),
                accumulator: ledger.accumulator(),
                view: json!({ "batch": hex(&b.batch), "entries": spends }),
                detail: Value::Null,
                alarm: None,
            });
        }
        let outcome = ledger.take(&self.domain, taken.entry, &taken.message);
        // A deposit's two notes: their commitments and the first's slot, which its owner's wallet finds by the inner
        // commitment it posted.
        let did = match outcome {
            shielded::Taken::Deposited { commitments, slot } => {
                json!({ "did": "deposited", "commitment": hex(&commitments[0]), "commitments": [hex(&commitments[0]), hex(&commitments[1])], "slot": slot })
            }
            shielded::Taken::Refunded { exit } => json!({ "did": "refunded", "exit": exit }),
            shielded::Taken::Passed => json!({ "did": "nothing" }),
        };
        let after = ledger.config();
        Pushed::Took(Took {
            steps: 1,
            after,
            accumulator: ledger.accumulator(),
            view: json!({
                "message": clip(&taken.message), "message_len": taken.message.len(),
                "outcome": did, "after": hex(&after),
                // A commitment's or a cancel's: what a wallet replays the escrow from.
                "tagged": tagged_json(aseity::tagged(&taken.message)),
            }),
            detail: Value::Null,
            alarm: None,
        })
    }

    fn configuration(&self) -> Word {
        self.ledger.config()
    }

    fn shielded(&self) -> Option<&shielded::Ledger> {
        Some(&self.ledger)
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
            "position": position, "anchor": ledger.anchor().map(|(root, slot)| json!([hex(&root), slot])),
            "notes": ledger.count, "spent": ledger.standard.tags.slots() - 1, "held": wei(&ledger.held()),
            "exits": ledger.standard.outbox.exits(), "outbox": hex(&ledger.standard.outbox.root()),
            "roots": ledger.records.len(), "transactions": self.transactions,
            "tag_root": hex(&ledger.standard.tags.root()), "history_root": hex(&ledger.history.root()),
        })
    }
}
