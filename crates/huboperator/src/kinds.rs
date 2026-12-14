//! What a kind of machine is to an operator (D25): how one of its machines is proven. The follower half, which a page
//! shares, is `replica::kinds`.
//!
//! A kind is found by the name its follower gives it. Nothing crosses these traits but bytes, words, encoded nodes
//! and string errors: a kind may later run as a process of its own.

use coins::Ledger;
use replica::Taken;
use hubsettle::{NodeProof, Plan, Report};
use machine::{Machine, Message};
use replica::Word;
use std::collections::VecDeque;

/// A machine of a kind, as its prover runs it: fed the run's messages in order, it runs them unproven or proves them
/// a leaf at a time. Where it stands is counted as its follower counts (messages, or Brainfuck's micro-steps).
pub trait Prove: Send {
    /// The run's next message: a message through the vault, or a posted batch's marker with its entries.
    fn feed(&mut self, taken: &Taken) -> Result<(), String>;
    fn configuration(&self) -> Word;
    /// Run, proving nothing, as far as `end`: to check a kept proof or a peer's span. Whether it got there.
    fn run_to(&mut self, end: u64) -> bool;
    /// Prove one leaf of what was fed, never past the end of a message: the node and how far it moved. `None` when
    /// nothing fed is left.
    fn prove_leaf(&mut self, domain: &Word, plan: &Plan, report: &mut Report) -> Option<Result<(NodeProof, u64), String>>;
}

/// A kind of machine, to an operator.
pub trait ProverKind: Send + Sync {
    fn name(&self) -> &'static str;
    /// A machine of the kind at its genesis, settling at `domain`.
    fn engine(&self, domain: &Word) -> Box<dyn Prove>;
}

static KINDS: [&dyn ProverKind; 3] = [&Brainfuck, &Coins, &Shielded];

/// The prover of the kind its follower names.
pub fn of(name: &str) -> Option<&'static dyn ProverKind> {
    KINDS.iter().copied().find(|kind| kind.name() == name)
}

// ---------------------------------------------------------------------------------------------------------------
// Brainfuck.

pub struct Brainfuck;

struct BrainfuckProver {
    machine: Machine,
    at: u64,
}

impl ProverKind for Brainfuck {
    fn name(&self) -> &'static str {
        "brainfuck"
    }
    fn engine(&self, _domain: &Word) -> Box<dyn Prove> {
        Box::new(BrainfuckProver { machine: Machine::on_standard(), at: 0 })
    }
}

impl Prove for BrainfuckProver {
    fn feed(&mut self, taken: &Taken) -> Result<(), String> {
        if let Some(b) = &taken.batch {
            self.machine.post_marker(b.batch, b.e_m, b.time, b.verdict);
            // A rejected batch is consumed whole: its entries are never read.
            for entry in b.entries.iter().filter(|_| b.verdict == aseity::posted::Verdict::Accepted) {
                self.machine.post_entry(entry.clone());
            }
            return Ok(());
        }
        let mut message = Message::new(&taken.first, &taken.second).map_err(|_| "a message is longer than a message may be")?;
        message.entry = taken.entry;
        self.machine.post(message);
        Ok(())
    }
    fn configuration(&self) -> Word {
        self.machine.configuration()
    }
    fn run_to(&mut self, end: u64) -> bool {
        let wanted = end.saturating_sub(self.at);
        let ran = self.machine.run(wanted);
        self.at += ran;
        ran == wanted
    }
    fn prove_leaf(&mut self, domain: &Word, plan: &Plan, report: &mut Report) -> Option<Result<(NodeProof, u64), String>> {
        let leaf = machine::witness::leaf_cut(&mut self.machine, plan.leaf_steps, plan.leaf_weight, true);
        if leaf.steps == 0 {
            return None;
        }
        let steps = leaf.steps;
        self.at += steps;
        Some(hubsettle::brainfuck_node(domain, leaf, plan, report).map(|node| (node, steps)))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Coins.

pub struct Coins;

/// A machine that counts messages, as its prover runs it: the messages fed and not yet taken, and how many it has
/// taken.
struct Fed {
    domain: Word,
    fed: VecDeque<Taken>,
    taken: u64,
}

impl Fed {
    fn new(domain: &Word) -> Self {
        Self { domain: *domain, fed: VecDeque::new(), taken: 0 }
    }

    /// The next message fed, counted as taken.
    fn next(&mut self) -> Option<Taken> {
        let posting = self.fed.pop_front()?;
        self.taken += 1;
        Some(posting)
    }
}

struct CoinsProver {
    ledger: Ledger,
    run: Fed,
}

/// What a coins leaf consumes of a record: a message through the vault, or a batch's marker and (accepted) its
/// entries.
fn coins_messages(taken: &Taken) -> Vec<coinsapp::witness::Message> {
    match &taken.batch {
        Some(b) => {
            let mut out = vec![coinsapp::witness::Message::Marker { batch: b.batch, e_m: b.e_m, time: b.time, verdict: b.verdict }];
            if b.verdict == aseity::posted::Verdict::Accepted {
                out.extend(b.entries.iter().cloned().map(coinsapp::witness::Message::Entry));
            }
            out
        }
        None => vec![coinsapp::witness::Message::Vault(taken.posting())],
    }
}

/// A coins machine takes a message through its vault, or a batch's marker and its entries, as the chain has them.
fn take_coins(ledger: &mut Ledger, domain: &Word, taken: &Taken) {
    if taken.batch.is_some() {
        for message in coins_messages(taken) {
            match message {
                coinsapp::witness::Message::Marker { batch, e_m, time, verdict } => {
                    ledger.take_marker(&batch, &e_m, time, verdict, &mut aseity::Hints::default())
                }
                coinsapp::witness::Message::Entry(entry) => {
                    ledger.take_entry(domain, &entry, &mut aseity::Hints::default());
                }
                coinsapp::witness::Message::Vault(_) => unreachable!("a batch holds no vault message"),
            }
        }
        return;
    }
    let posting = &taken.posting();
    ledger.consume(&posting.first, &posting.second, posting.entry);
}

impl ProverKind for Coins {
    fn name(&self) -> &'static str {
        "coins"
    }
    fn engine(&self, domain: &Word) -> Box<dyn Prove> {
        Box::new(CoinsProver { ledger: Ledger::default(), run: Fed::new(domain) })
    }
}

impl Prove for CoinsProver {
    fn feed(&mut self, taken: &Taken) -> Result<(), String> {
        self.run.fed.push_back(taken.clone());
        Ok(())
    }
    fn configuration(&self) -> Word {
        self.ledger.configuration()
    }
    fn run_to(&mut self, end: u64) -> bool {
        while self.run.taken < end {
            let Some(posting) = self.run.next() else { return false };
            take_coins(&mut self.ledger, &self.run.domain, &posting);
        }
        true
    }
    fn prove_leaf(&mut self, domain: &Word, plan: &Plan, report: &mut Report) -> Option<Result<(NodeProof, u64), String>> {
        let taken = self.run.next()?;
        // A batch is proven in leaves of the plan's size, chained to one node.
        let messages = coins_messages(&taken);
        Some(Ok((hubsettle::coins_span(&mut self.ledger, domain, &messages, plan, report), 1)))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Shielded coins.

pub struct Shielded;

struct ShieldedProver {
    ledger: shielded::Ledger,
    run: Fed,
}

/// A shielded machine takes a message as the chain has it: a batch's marker and its spends and reveals, or a message
/// through the vault, which deposits the wei it brings, pays it back, escrows it, cancels, or moves only the inbox.
fn take_shielded(ledger: &mut shielded::Ledger, domain: &Word, taken: &Taken) {
    if let Some(b) = &taken.batch {
        ledger.take_marker(&b.batch, &b.e_m, b.time, b.verdict, &mut aseity::Hints::default());
        if b.verdict == aseity::posted::Verdict::Accepted {
            for entry in &b.entries {
                ledger.take_entry(entry, &mut aseity::Hints::default());
            }
        }
        return;
    }
    let posting = &taken.posting();
    ledger.take(domain, posting.entry, &posting.first, &posting.second);
}

impl ProverKind for Shielded {
    fn name(&self) -> &'static str {
        "shielded"
    }
    fn engine(&self, domain: &Word) -> Box<dyn Prove> {
        Box::new(ShieldedProver { ledger: shielded::Ledger::default(), run: Fed::new(domain) })
    }
}

impl Prove for ShieldedProver {
    fn feed(&mut self, taken: &Taken) -> Result<(), String> {
        self.run.fed.push_back(taken.clone());
        Ok(())
    }
    fn configuration(&self) -> Word {
        self.ledger.config()
    }
    fn run_to(&mut self, end: u64) -> bool {
        while self.run.taken < end {
            let Some(posting) = self.run.next() else { return false };
            take_shielded(&mut self.ledger, &self.run.domain, &posting);
        }
        true
    }
    fn prove_leaf(&mut self, domain: &Word, plan: &Plan, report: &mut Report) -> Option<Result<(NodeProof, u64), String>> {
        let taken = self.run.next()?;
        // A batch: its marker and (accepted) its entries, a leaf each, chained to one node. A message through the
        // vault: one leaf.
        let messages = match &taken.batch {
            Some(b) => {
                let mut messages = vec![shieldedapp::Message::Marker { batch: b.batch, e_m: b.e_m, time: b.time, verdict: b.verdict }];
                if b.verdict == aseity::posted::Verdict::Accepted {
                    messages.extend(b.entries.iter().cloned().map(shieldedapp::Message::Entry));
                }
                messages
            }
            None => {
                let aseity::Entry::Queued { origin, value } = taken.entry;
                vec![shieldedapp::Message::Queued { first: taken.first.clone(), second: taken.second.clone(), origin, value }]
            }
        };
        let mut level = Vec::new();
        for message in &messages {
            let at = std::time::Instant::now();
            let (leaf, stats) = shieldedapp::prove_leaf(&self.ledger, message, domain);
            report.add("leaf", stats.cycles, leaf.proof.proof.len(), at);
            let at = std::time::Instant::now();
            let (node, stats) = match shieldedapp::lift(&leaf, plan.inner_rate) {
                Ok(lifted) => lifted,
                Err(why) => return Some(Err(format!("{why:?}"))),
            };
            report.add("lift", stats.cycles, node.proof.len(), at);
            message.consume(&mut self.ledger, domain);
            level.push(node);
        }
        Some(Ok((hubsettle::chain_down(level, plan, report, &mut |_| ()), 1)))
    }
}
