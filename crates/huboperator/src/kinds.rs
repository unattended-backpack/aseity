//! What a kind of machine is to an operator (D25): how one of its machines is proven, and what it lets into the
//! pool. The follower half, which a page shares, is `replica::kinds`.
//!
//! A kind is found by the name its follower gives it. Nothing crosses these traits but bytes, words, encoded nodes
//! and string errors: a kind may later run as a process of its own.

use aseity::Posting;
use coins::Ledger;
use replica::Taken;
use hubsettle::{NodeProof, Plan, Report};
use machine::{Machine, Message};
use replica::Word;
use std::collections::VecDeque;

/// The longest witness any kind takes: a shielded transaction's proof. What the gossip network carries at most.
pub const MAX_WITNESS: usize = 1 << 20;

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
    /// Whether a message handed over off the chain may go into the pool. A witness only the operator holds is
    /// checked here, natively: no one reading the chain will see it.
    fn admit(&self, domain: &Word, first: &[u8], second: &[u8], witnessed: bool) -> Result<(), String>;
    /// The longest second stream it takes off the chain.
    fn witness_cap(&self, _witnessed: bool) -> usize {
        machine::MAX_BYTES
    }
    /// Whether a reveal may come without its poster's node: a kind whose private run keeps no secret, whose leaf
    /// any operator proves.
    fn reveals_alone(&self) -> bool {
        false
    }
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
    fn admit(&self, _domain: &Word, _first: &[u8], _second: &[u8], witnessed: bool) -> Result<(), String> {
        if witnessed {
            return Err("a Brainfuck message is posted whole".to_string());
        }
        Ok(())
    }
}

impl Prove for BrainfuckProver {
    fn feed(&mut self, taken: &Taken) -> Result<(), String> {
        if let Some(b) = &taken.batch {
            self.machine.post_marker(b.batch, b.e_m, b.time, b.verdict);
            for entry in &b.entries {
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

/// A coins machine takes a message through its vault as the chain has it. A transfer is a posted entry (step 6c), and
/// no coins leaf consumes a witnessed message: the operator skips one, and follows a coins machine's batches once
/// 6d ports them.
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
    if let aseity::Entry::Reveal { c, index } = posting.entry {
        let _ = ledger.reveal(&c, index, &posting.first);
    } else if !posting.is_witnessed() {
        ledger.consume(&posting.first, &posting.second, posting.entry);
    }
}

impl ProverKind for Coins {
    fn name(&self) -> &'static str {
        "coins"
    }
    fn engine(&self, domain: &Word) -> Box<dyn Prove> {
        Box::new(CoinsProver { ledger: Ledger::default(), run: Fed::new(domain) })
    }
    fn admit(&self, _domain: &Word, first: &[u8], _second: &[u8], _witnessed: bool) -> Result<(), String> {
        // A deposit holds the wei it mints, which only a post through the machine's vault brings.
        if first.len() == coins::MINT_BYTES && first[..16] == coins::cell(coins::KIND_DEPOSIT) {
            return Err("a deposit is posted through the machine's vault, holding its wei".to_string());
        }
        Err("a coins transfer is an entry of a posted batch, which the operator takes once step 6d ports it".to_string())
    }
    /// A coins machine's private run hides nothing: its leaf checks the commitment, and any operator proves it.
    fn reveals_alone(&self) -> bool {
        true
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
        if taken.batch.is_none() && taken.posting().is_witnessed() {
            return Some(Err("the message is witnessed and no coins leaf consumes one".to_string()));
        }
        // A batch is proven in leaves of the plan's size, chained to one node; a reveal like any message, since a
        // coins machine's private run keeps no secret.
        let messages = coins_messages(&taken);
        Some(Ok((hubsettle::coins_span_of(&mut self.ledger, domain, &messages, plan, report), 1)))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Shielded coins.

pub struct Shielded;

struct ShieldedProver {
    ledger: shielded::Ledger,
    run: Fed,
}

/// A shielded machine takes a message as the chain has it: a reveal opens its transaction; anything else deposits
/// the wei it brings, pays it back, or moves only the inbox. A shielded payment is a posted entry since step 6b of
/// `docs/posted-batches.md`, which this operator takes in step 6d: no witnessed message is the machine's.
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
    if let aseity::Entry::Reveal { c, index } = posting.entry {
        if let Some(published) = shielded::Published::from_message(&posting.first) {
            let _ = ledger.open(&c, index, &published, &mut aseity::Hints::default());
        }
    } else if posting.is_witnessed() || matches!(posting.entry, aseity::Entry::Fact { .. }) {
    } else {
        ledger.take(domain, posting.entry, &posting.first, &posting.second);
    }
}

/// The message a shielded leaf consumes, and the proof the claim lift verifies beside it: none, for any message but a
/// reveal, which is proven where it is handed over. A witnessed message or a fact entry is no shielded machine's
/// since step 6b of `docs/posted-batches.md`.
fn shielded_message(_domain: &Word, posting: &Posting) -> Result<(shieldedapp::Message, Option<shieldedapp::TxProof>), String> {
    if posting.is_witnessed() {
        return Err("a shielded payment is a posted entry: no witnessed message is the machine's".to_string());
    }
    let (first, second) = (posting.first.clone(), posting.second.clone());
    let message = match posting.entry {
        aseity::Entry::Queued { origin, value } => shieldedapp::Message::Queued { first, second, origin, value },
        aseity::Entry::Fact { .. } => return Err("a shielded machine takes no fact entries".to_string()),
        _ => shieldedapp::Message::Whole { first, second },
    };
    Ok((message, None))
}

impl ProverKind for Shielded {
    fn name(&self) -> &'static str {
        "shielded"
    }
    fn engine(&self, domain: &Word) -> Box<dyn Prove> {
        Box::new(ShieldedProver { ledger: shielded::Ledger::default(), run: Fed::new(domain) })
    }
    /// A transaction's proof is checked natively: it is the witness of its message, which no one reading the chain
    /// sees, so the operator answers for it.
    fn admit(&self, _domain: &Word, _first: &[u8], _second: &[u8], witnessed: bool) -> Result<(), String> {
        if witnessed {
            return Err("a shielded payment is a posted entry: no witnessed message is the machine's".to_string());
        }
        Ok(())
    }
    fn witness_cap(&self, witnessed: bool) -> usize {
        if witnessed { MAX_WITNESS } else { machine::MAX_BYTES }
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
        if let Some(b) = &taken.batch {
            // A batch: its marker and (accepted) its entries, a leaf each, chained to one node.
            let mut messages = vec![shieldedapp::Message::Marker { batch: b.batch, e_m: b.e_m, time: b.time, verdict: b.verdict }];
            if b.verdict == aseity::posted::Verdict::Accepted {
                messages.extend(b.entries.iter().cloned().map(shieldedapp::Message::Entry));
            }
            let proven = (|| -> Result<NodeProof, String> {
                let mut level = Vec::new();
                for message in &messages {
                    let at = std::time::Instant::now();
                    let (leaf, stats) = shieldedapp::prove_leaf(&self.ledger, message, domain).map_err(|why| format!("{why:?}"))?;
                    report.add("leaf", stats.cycles, leaf.proof.proof.len(), at);
                    let at = std::time::Instant::now();
                    let (node, stats) = shieldedapp::lift(&leaf, None, plan.inner_rate).map_err(|why| format!("{why:?}"))?;
                    report.add("lift", stats.cycles, node.proof.len(), at);
                    message.consume(&mut self.ledger, domain).map_err(|why| format!("{why:?}"))?;
                    level.push(node);
                }
                Ok(hubsettle::chain_down(level, plan, report, &mut |_| ()))
            })();
            return Some(proven.map(|node| (node, 1)));
        }
        let posting = taken.posting();
        if matches!(posting.entry, aseity::Entry::Reveal { .. }) {
            // Its poster proves it, and the node it brought is kept: this prover only follows it.
            take_shielded(&mut self.ledger, domain, &taken);
            return Some(Err("a private message through the vault is proven by its poster".to_string()));
        }
        let proven = (|| -> Result<NodeProof, String> {
            let (consumed, tx) = shielded_message(domain, &posting)?;
            let at = std::time::Instant::now();
            let (leaf, stats) = shieldedapp::prove_leaf(&self.ledger, &consumed, domain).map_err(|why| format!("{why:?}"))?;
            report.add("leaf", stats.cycles, leaf.proof.proof.len(), at);
            let at = std::time::Instant::now();
            let (node, stats) = shieldedapp::lift(&leaf, tx.as_ref(), plan.inner_rate).map_err(|why| format!("{why:?}"))?;
            report.add(if tx.is_some() { "claim lift" } else { "lift" }, stats.cycles, node.proof.len(), at);
            consumed.consume(&mut self.ledger, domain).map_err(|why| format!("{why:?}"))?;
            Ok(node)
        })();
        Some(proven.map(|node| (node, 1)))
    }
}
