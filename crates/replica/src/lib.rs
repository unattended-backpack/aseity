//! The hub's machines, rebuilt from the chain's logs alone.
//!
//! The hub contract keeps one hash a machine. Everything else is in its logs: `Created` names a machine's app and
//! where it starts, `Posted` carries each message's bytes in the chain's order, `Settled` says how far a proof has
//! moved a machine. A [`Replica`] is fed those logs, in order, and runs the reference machines over them: the
//! Brainfuck machine (`machine`) and the coins (`coins`). What it holds is what anyone can check from the chain,
//! with no operator to trust and no prover to run.
//!
//! It is compiled twice: natively into the operator, and to WebAssembly for a page.
//!
//! `create` is anyone's to call, so a machine may be of an app this replica does not know, or start somewhere
//! other than the app's genesis. Such a machine is not followed, and stops nothing.

use coins::{Ledger, Outcome, Why};
use machine::{End, Inbox, Machine, Message};
use serde_json::{Value, json};
use std::collections::HashMap;

pub type Word = [u8; 32];

/// The events of `Hub.sol`.
pub const CREATED: &str = "Created(uint256,bytes32,bytes32,string)";
pub const POSTED: &str = "Posted(uint256,uint256,bytes32,bytes,bytes)";
pub const SETTLED: &str = "Settled(uint256,bytes32,bytes32,bytes32)";
/// `Hub.post`.
pub const POST: &str = "post(uint256,bytes,bytes)";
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

/// The calldata of `Hub.post(machine, first, second)`.
pub fn post_calldata(machine: u64, first: &[u8], second: &[u8]) -> Vec<u8> {
    let number = |n: usize| {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&(n as u64).to_be_bytes());
        word
    };
    let padded = |len: usize| len.div_ceil(32) * 32;
    let mut out = topic(POST)[..4].to_vec();
    out.extend(number(machine as usize));
    out.extend(number(96));
    out.extend(number(96 + 32 + padded(first.len())));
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
}

/// A message to a Brainfuck machine, and what running it did.
#[derive(Clone, Debug)]
pub struct Program {
    pub index: u64,
    pub at: At,
    pub accumulator: Word,
    pub program: Vec<u8>,
    pub input: Vec<u8>,
    /// The machine's micro-step when it took this message, and the micro-steps the message ran for.
    pub start: u64,
    pub steps: u64,
    pub output: Vec<u8>,
    pub end: &'static str,
}

/// A message to a coins machine, and what it did.
#[derive(Clone, Debug)]
pub struct Payment {
    pub index: u64,
    pub at: At,
    pub accumulator: Word,
    pub first: Vec<u8>,
    pub second: Vec<u8>,
    pub outcome: Outcome,
}

pub struct Brainfuck {
    pub machine: Machine,
    inbox: Inbox,
    /// The micro-steps taken.
    pub steps: u64,
    pub messages: Vec<Program>,
    /// The micro-step at which the machine stood at a configuration: its genesis and the end of each message.
    boundaries: HashMap<Word, u64>,
}

pub struct Coins {
    pub ledger: Ledger,
    pub messages: Vec<Payment>,
    /// The configuration after each count of messages: `configurations[k]` after `k`.
    pub configurations: Vec<Word>,
}

pub enum Body {
    Brainfuck(Box<Brainfuck>),
    Coins(Box<Coins>),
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
    /// Where `after` is in the machine's run, if it was found.
    pub position: Option<u64>,
}

/// A machine of the hub.
pub struct Followed {
    pub index: u64,
    /// What its creator named it, as the `Created` log has it.
    pub name: String,
    pub app: Word,
    pub genesis: Word,
    pub domain: Word,
    pub created: At,
    pub body: Body,
    /// The messages posted to it, followed or not.
    pub posted: u64,
    /// The configuration the hub holds for it.
    pub settled: Word,
    /// Where that configuration is in the machine's run: micro-steps taken for Brainfuck, messages consumed for
    /// coins. `None` for a machine not followed, or settled where the reference never stood.
    pub position: Option<u64>,
    /// Something the chain said that the reference does not agree with.
    pub alarm: Option<String>,
}

impl Followed {
    pub fn kind(&self) -> Option<&'static str> {
        match self.body {
            Body::Brainfuck(_) => Some("brainfuck"),
            Body::Coins(_) => Some("coins"),
            Body::Skipped(_) => None,
        }
    }

    /// Where the machine stands with every message posted taken: the end of its run so far.
    pub fn tip(&self) -> Option<u64> {
        match &self.body {
            Body::Brainfuck(body) => Some(body.steps),
            Body::Coins(body) => Some(body.messages.len() as u64),
            Body::Skipped(_) => None,
        }
    }

    /// The configuration at the tip.
    pub fn tip_configuration(&self) -> Option<Word> {
        match &self.body {
            Body::Brainfuck(body) => Some(body.machine.config.hash()),
            Body::Coins(body) => Some(body.ledger.configuration()),
            Body::Skipped(_) => None,
        }
    }

    /// The messages not wholly settled.
    pub fn unsettled(&self) -> u64 {
        let Some(position) = self.position else { return 0 };
        match &self.body {
            Body::Brainfuck(body) => body.messages.iter().filter(|m| m.start + m.steps > position).count() as u64,
            Body::Coins(body) => (body.messages.len() as u64).saturating_sub(position),
            Body::Skipped(_) => 0,
        }
    }
}

/// Where a Brainfuck machine sent `messages` stands at `target`, in micro-steps, by running it from its genesis.
pub fn locate(messages: &[Program], target: &Word) -> Option<u64> {
    let mut machine = Machine::default();
    if machine.config.hash() == *target {
        return Some(0);
    }
    for message in messages {
        machine.post(Message::new(&message.program, &message.input).ok()?);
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

pub struct Replica {
    pub settings: Settings,
    pub machines: Vec<Followed>,
    /// Every message posted to a followed machine, in the chain's order: the machine and the message's index.
    pub timeline: Vec<(u64, u64)>,
    pub settlements: Vec<Settlement>,
    /// The first block not yet taken.
    pub next_block: u64,
    /// Logs that were not the hub's own, or did not decode.
    pub strays: u64,
    topics: [Word; 3],
    geneses: [Word; 2],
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
        Why::Number => "a slot or the amount is not a number below 2^32",
        Why::Absent => "a slot it spends holds no coin",
        Why::Owner => "a coin it spends is another key's",
        Why::Amount => "the amount is more than its coins hold",
        Why::Full => "the machine has no slot left",
        Why::Signature => "the signature is not the owner's of this transfer on this machine",
    }
}

fn clip(bytes: &[u8]) -> String {
    hex(&bytes[..bytes.len().min(CLIP)])
}

/// A number held as a 16-byte cell, if it is one below 2^32.
fn small(cell: &[u8]) -> Option<u32> {
    (cell[4..].iter().all(|byte| *byte == 0)).then(|| u32::from_le_bytes(cell[..4].try_into().unwrap()))
}

impl Replica {
    pub fn new(settings: Settings) -> Self {
        Self {
            topics: [topic(CREATED), topic(POSTED), topic(SETTLED)],
            geneses: [Machine::default().config.hash(), Ledger::default().configuration()],
            settings,
            machines: Vec::new(),
            timeline: Vec::new(),
            settlements: Vec::new(),
            next_block: 0,
            strays: 0,
        }
    }

    /// The topics a filter for the hub's logs names, in the order `Created`, `Posted`, `Settled`.
    pub fn topics(&self) -> [Word; 3] {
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
        self.take(&topics, &data, at);
        Ok(())
    }

    /// Take a log of the hub: its topics, its data, where it is.
    pub fn take(&mut self, topics: &[Word], data: &[u8], at: At) {
        self.next_block = self.next_block.max(at.block + 1);
        let taken = match topics.first() {
            Some(first) if *first == self.topics[0] => self.created(topics, data, at),
            Some(first) if *first == self.topics[1] => self.posted(topics, data, at),
            Some(first) if *first == self.topics[2] => self.settled(topics, data, at),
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
        let genesis: Word = data.get(..32)?.try_into().ok()?;
        let name: String = String::from_utf8_lossy(&bytes_at(data, 32)?).chars().filter(|c| !c.is_control()).take(64).collect();
        if index != self.machines.len() as u64 {
            return None;
        }
        let known = [self.settings.brainfuck, self.settings.coins].iter().position(|id| *id == app);
        let body = match known {
            None => Body::Skipped("its app is none this replica runs"),
            Some(kind) if genesis != self.geneses[kind] => Body::Skipped("it starts elsewhere than its app's genesis"),
            Some(0) => {
                let machine = Machine::default();
                let boundaries = HashMap::from([(machine.config.hash(), 0)]);
                Body::Brainfuck(Box::new(Brainfuck { machine, inbox: Inbox::default(), steps: 0, messages: Vec::new(), boundaries }))
            }
            Some(_) => Body::Coins(Box::new(Coins {
                ledger: Ledger::default(),
                messages: Vec::new(),
                configurations: vec![self.geneses[1]],
            })),
        };
        let position = (!matches!(body, Body::Skipped(_))).then_some(0);
        self.machines.push(Followed {
            index,
            name,
            app,
            genesis,
            domain: domain(self.settings.chain_id, &self.settings.hub, index),
            created: at,
            body,
            posted: 0,
            settled: genesis,
            position,
            alarm: None,
        });
        Some(())
    }

    fn posted(&mut self, topics: &[Word], data: &[u8], at: At) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let index = number(data.get(..32)?)?;
        let accumulator: Word = data.get(32..64)?.try_into().ok()?;
        let (first, second) = (bytes_at(data, 64)?, bytes_at(data, 96)?);
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        if index != followed.posted {
            followed.alarm = Some(format!("message {index} was logged where message {} belongs", followed.posted));
        }
        followed.posted += 1;
        let chained = match &mut followed.body {
            Body::Skipped(_) => return Some(()),
            Body::Brainfuck(body) => {
                let Ok(message) = Message::new(&first, &second) else {
                    followed.alarm = Some(format!("message {index} is longer than a message may be"));
                    return Some(());
                };
                let chained = body.inbox.post(&message);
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
                        };
                    }
                }
                body.boundaries.insert(body.machine.config.hash(), body.steps);
                body.messages.push(Program {
                    index,
                    at,
                    accumulator,
                    program: first,
                    input: second,
                    start,
                    steps: body.steps - start,
                    output,
                    end,
                });
                chained
            }
            Body::Coins(body) => {
                let outcome = body.ledger.consume(&followed.domain, &first, &second);
                body.configurations.push(body.ledger.configuration());
                body.messages.push(Payment { index, at, accumulator, first, second, outcome });
                body.ledger.inbox
            }
        };
        if chained != accumulator {
            followed.alarm = Some(format!("message {index} chains to another accumulator than the hub logged"));
        }
        self.timeline.push((machine, index));
        Some(())
    }

    fn settled(&mut self, topics: &[Word], data: &[u8], at: At) -> Option<()> {
        let machine = number(topics.get(1)?)?;
        let word = |k: usize| -> Option<Word> { data.get(32 * k..32 * k + 32)?.try_into().ok() };
        let (before, after, inbox) = (word(0)?, word(1)?, word(2)?);
        let followed = self.machines.get_mut(usize::try_from(machine).ok()?)?;
        if before != followed.settled {
            followed.alarm = Some("a settlement starts elsewhere than the last one ended".to_string());
        }
        followed.settled = after;
        followed.position = match &followed.body {
            Body::Skipped(_) => None,
            Body::Brainfuck(body) => body.boundaries.get(&after).copied().or_else(|| locate(&body.messages, &after)),
            Body::Coins(body) => body.configurations.iter().position(|c| *c == after).map(|k| k as u64),
        };
        if followed.position.is_none() && !matches!(followed.body, Body::Skipped(_)) {
            followed.alarm = Some("the hub settled a configuration the reference never stood at".to_string());
        }
        self.settlements.push(Settlement { machine, at, before, after, inbox, position: followed.position });
        Some(())
    }

    /// One message, whole: its streams and (for a program) its output.
    pub fn message(&self, machine: u64, index: u64) -> Option<Value> {
        let followed = self.machines.get(usize::try_from(machine).ok()?)?;
        match &followed.body {
            Body::Brainfuck(body) => {
                let m = body.messages.iter().find(|m| m.index == index)?;
                Some(json!({
                    "machine": machine, "index": index,
                    "first": hex(&m.program), "second": hex(&m.input), "output": hex(&m.output),
                }))
            }
            Body::Coins(body) => {
                let m = body.messages.iter().find(|m| m.index == index)?;
                Some(json!({ "machine": machine, "index": index, "first": hex(&m.first), "second": hex(&m.second) }))
            }
            Body::Skipped(_) => None,
        }
    }

    /// The coins a key holds on a machine: slot and value, by slot.
    pub fn owned(&self, machine: u64, owner: &coins::Key) -> Vec<(u32, u32)> {
        match self.machines.get(machine as usize).map(|followed| &followed.body) {
            Some(Body::Coins(body)) => body.ledger.owned(owner),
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
                json!({
                    "configuration": hex(&machine.config.hash()), "inbox": hex(&machine.config.inbox),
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
                    .map(|(slot, coin)| json!({ "slot": slot, "owner": hex(&coin.owner), "value": coin.value }))
                    .collect();
                json!({
                    "configuration": hex(&ledger.configuration()), "inbox": hex(&ledger.inbox),
                    "position": body.messages.len(), "root": hex(&ledger.tree.root()), "count": ledger.count,
                    "coins": coins, "live": ledger.coins.len(),
                    "supply": ledger.coins.values().map(|coin| u64::from(coin.value)).sum::<u64>(),
                })
            }
        };
        let skipped = match followed.body {
            Body::Skipped(why) => Some(why),
            _ => None,
        };
        json!({
            "index": followed.index, "name": followed.name, "app": hex(&followed.app), "kind": followed.kind(), "skipped": skipped,
            "domain": hex(&followed.domain), "genesis": hex(&followed.genesis), "created": followed.created.json(),
            "posted": followed.posted, "unsettled": followed.unsettled(),
            "settled": { "configuration": hex(&followed.settled), "position": followed.position },
            "tip": tip, "alarm": followed.alarm,
        })
    }

    fn entry_json(&self, machine: u64, index: u64) -> Option<Value> {
        let followed = self.machines.get(machine as usize)?;
        let position = followed.position.unwrap_or(0);
        match &followed.body {
            Body::Skipped(_) => None,
            Body::Brainfuck(body) => {
                let m = body.messages.iter().find(|m| m.index == index)?;
                let done = position.saturating_sub(m.start).min(m.steps);
                Some(json!({
                    "machine": machine, "kind": "brainfuck", "index": index, "at": m.at.json(),
                    "accumulator": hex(&m.accumulator),
                    "program": clip(&m.program), "program_len": m.program.len(),
                    "input": clip(&m.input), "input_len": m.input.len(),
                    "output": clip(&m.output), "output_len": m.output.len(),
                    "end": m.end, "start": m.start, "steps": m.steps,
                    "settled_steps": done, "settled": position >= m.start + m.steps,
                }))
            }
            Body::Coins(body) => {
                let m = body.messages.iter().find(|m| m.index == index)?;
                // What the message asks for, read as each kind reads it, whatever came of it.
                let asks = if m.first.len() == coins::MINT_BYTES {
                    json!({ "what": "mint", "owner": hex(&m.first[16..48]) })
                } else if m.first.len() == coins::BODY_BYTES {
                    json!({
                        "what": "transfer",
                        "slots": [small(&m.first[16..32]), small(&m.first[32..48])],
                        "owner": hex(&m.first[48..80]), "to": hex(&m.first[80..112]),
                        "amount": small(&m.first[112..128]),
                    })
                } else {
                    json!({ "what": "neither" })
                };
                let outcome = match &m.outcome {
                    Outcome::Minted { slot } => json!({ "did": "minted", "slot": slot, "value": coins::MINT }),
                    Outcome::Sent { spent, paid, change } => {
                        json!({ "did": "sent", "spent": spent, "paid": paid, "change": change })
                    }
                    Outcome::Nothing(reason) => json!({ "did": "nothing", "why": why(*reason) }),
                };
                Some(json!({
                    "machine": machine, "kind": "coins", "index": index, "at": m.at.json(),
                    "accumulator": hex(&m.accumulator),
                    "first": clip(&m.first), "first_len": m.first.len(), "second_len": m.second.len(),
                    "asks": asks, "outcome": outcome,
                    "settled": position > index,
                }))
            }
        }
    }

    /// Everything the replica holds, for a page: the machines, the messages in the chain's order, the settlements.
    pub fn state(&self) -> Value {
        json!({
            "chain_id": self.settings.chain_id, "hub": hex(&self.settings.hub),
            "apps": { "brainfuck": hex(&self.settings.brainfuck), "coins": hex(&self.settings.coins) },
            "limits": {
                "bytes": machine::MAX_BYTES, "budget": machine::BUDGET, "mint": coins::MINT,
                "signature_bytes": coins::SIGNATURE_BYTES,
            },
            "next_block": self.next_block, "strays": self.strays,
            "machines": self.machines.iter().map(|followed| self.machine_json(followed)).collect::<Vec<_>>(),
            "timeline": self.timeline.iter().filter_map(|(machine, index)| self.entry_json(*machine, *index)).collect::<Vec<_>>(),
            "settlements": self.settlements.iter().map(|s| json!({
                "machine": s.machine, "at": s.at.json(), "before": hex(&s.before), "after": hex(&s.after),
                "inbox": hex(&s.inbox), "position": s.position,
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

    pub fn created(hub: &[u8; 20], machine: u64, app: &Word, genesis: &Word, name: &str, block: u64, index: u64) -> Value {
        let mut data = genesis.to_vec();
        data.extend(number(64));
        data.extend(number(name.len() as u64));
        data.extend(name.as_bytes());
        data.resize(data.len().div_ceil(32) * 32, 0);
        log(hub, &[topic(CREATED), number(machine), *app], &data, block, index)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn posted(
        hub: &[u8; 20],
        machine: u64,
        message: u64,
        accumulator: &Word,
        first: &[u8],
        second: &[u8],
        block: u64,
        index: u64,
    ) -> Value {
        let padded = |len: usize| len.div_ceil(32) * 32;
        let mut data = Vec::new();
        data.extend(number(message));
        data.extend(accumulator);
        data.extend(number(128));
        data.extend(number(128 + 32 + padded(first.len()) as u64));
        for stream in [first, second] {
            data.extend(number(stream.len() as u64));
            data.extend(stream);
            data.resize(data.len() + padded(stream.len()) - stream.len(), 0);
        }
        log(hub, &[topic(POSTED), number(machine)], &data, block, index)
    }

    pub fn settled(hub: &[u8; 20], machine: u64, before: &Word, after: &Word, inbox: &Word, block: u64, index: u64) -> Value {
        let data = [before.as_slice(), after, inbox].concat();
        log(hub, &[topic(SETTLED), number(machine)], &data, block, index)
    }
}

/// Checks that are the same wherever this is compiled: a page runs them in the browser, a test natively, and
/// the two must say the same. Returns what it computed, to compare, or what failed.
pub fn selftest() -> Result<String, String> {
    use coins::{CAPACITY, Coin, Transfer};
    let ensure = |ok: bool, what: &str| if ok { Ok(()) } else { Err(what.to_string()) };
    let domain = domain(1337, &[0x11; 20], 3);
    let (alice, bob) = ([0xa1u8; 32], [0xb0u8; 32]);
    let (a, b) = (coins::public_key(&alice), coins::public_key(&bob));
    let mut said = vec![hex(&domain), hex(&a), hex(&b)];

    // The last slots of a coins machine: numbers at 2^32 and around it.
    let coin = [(0, Coin { owner: a, value: 100 })];
    let pay = Transfer { slots: [0, 0], owner: a, to: b, amount: 40 };
    let signature = pay.sign(&domain, &alice);
    said.push(hex(&keccak256::hash(&signature)));
    ensure(coins::signed(&a, &pay.digest(&domain), &signature), "a signature made here is accepted here")?;
    let mut flipped = signature.clone();
    flipped[4000] ^= 1;
    ensure(!coins::signed(&a, &pay.digest(&domain), &flipped), "a changed signature is refused")?;
    let mut ledger = Ledger::with(&coin, CAPACITY - 2);
    let outcome = ledger.consume(&domain, &pay.body(), &signature);
    ensure(
        outcome == Outcome::Sent { spent: vec![0], paid: Some(u32::MAX - 1), change: Some(u32::MAX) },
        "a transfer into the last two slots",
    )?;
    ensure(ledger.count == CAPACITY, "the machine is full")?;
    ensure(ledger.consume(&domain, &coins::mint(&a), &[]) == Outcome::Nothing(Why::Full), "a mint when full")?;
    ensure(ledger.owned(&b) == vec![(u32::MAX - 1, 40)], "the coin paid sits in the slot before the last")?;
    said.push(hex(&ledger.configuration()));
    let mut ledger = Ledger::with(&coin, CAPACITY - 1);
    ensure(ledger.consume(&domain, &pay.body(), &signature) == Outcome::Nothing(Why::Full), "a transfer with one slot left")?;
    ensure(ledger.consume(&domain, &coins::mint(&b), &[]) == Outcome::Minted { slot: u32::MAX }, "a mint into the last slot")?;
    said.push(hex(&ledger.configuration()));

    // A Brainfuck machine: Hello World, then an echo, on one tape.
    let mut machine = Machine::default();
    let hello = b"++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.";
    machine.post(Message::new(hello, b"").map_err(|_| "a message")?);
    machine.post(Message::new(b",[.,]", b"lean").map_err(|_| "a message")?);
    let steps = machine.run(u64::MAX);
    ensure(machine.output == b"Hello World!\nlean", "the machine's output")?;
    said.push(format!("{steps}"));
    said.push(hex(&machine.config.hash()));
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
    fn calldata_is_the_abi_of_post() {
        let data = post_calldata(3, b"abc", &[7u8; 33]);
        assert_eq!(&data[..4], &topic(POST)[..4]);
        assert_eq!(data.len(), 4 + 32 * 3 + (32 + 32) + (32 + 64));
        assert_eq!(number(&data[4..36]), Some(3));
        assert_eq!(bytes_at(&data[4..], 32).unwrap(), b"abc");
        assert_eq!(bytes_at(&data[4..], 64).unwrap(), vec![7u8; 33]);
    }
}
