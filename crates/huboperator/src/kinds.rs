//! What a kind of machine is to an operator (D25): how one of its machines is proven, and what it lets into the
//! pool. The follower half, which a page shares, is `replica::kinds`.
//!
//! A kind is found by the name its follower gives it. Nothing crosses these traits but bytes, words, encoded nodes
//! and string errors: a kind may later run as a process of its own.

use aseity::Posting;
use coins::Ledger;
use hubsettle::{NodeProof, Plan, Report};
use machine::{Machine, Message};
use replica::Word;
use std::collections::VecDeque;

/// The longest witness any kind takes: a shielded transaction's proof. What the gossip network carries at most.
pub const MAX_WITNESS: usize = 1 << 20;

/// A machine of a kind, as its prover runs it: fed the run's messages in order, it runs them unproven or proves them
/// a leaf at a time. Where it stands is counted as its follower counts (messages, or Brainfuck's micro-steps).
pub trait Prove: Send {
    /// The run's next message.
    fn feed(&mut self, posting: &Posting) -> Result<(), String>;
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
    fn feed(&mut self, posting: &Posting) -> Result<(), String> {
        let mut message = Message::new(&posting.first, &posting.second).map_err(|_| "a message is longer than a message may be")?;
        message.entry = posting.entry;
        message.opened = posting.opened;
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
    fed: VecDeque<Posting>,
    taken: u64,
}

impl Fed {
    fn new(domain: &Word) -> Self {
        Self { domain: *domain, fed: VecDeque::new(), taken: 0 }
    }

    /// The next message fed, counted as taken; a commitment the reveal after it opens is counted with that reveal.
    fn next(&mut self) -> Option<Posting> {
        let posting = self.fed.pop_front()?;
        self.taken += u64::from(!posting.opened);
        Some(posting)
    }
}

struct CoinsProver {
    ledger: Ledger,
    run: Fed,
    /// A commitment taken opened, which the reveal after it consumes with it.
    opening: Option<Posting>,
}

/// A coins machine takes a message as the chain has it: a witnessed one read from the chain has no signature,
/// and was judged by the proof that settled it.
fn take_coins(ledger: &mut Ledger, domain: &Word, posting: &Posting, opening: &mut Option<Posting>) {
    if posting.opened {
        *opening = Some(posting.clone());
    } else if let aseity::Entry::Reveal { c } = posting.entry {
        if let Some(Posting { entry: aseity::Entry::Queued { origin, value }, .. }) = opening.take() {
            let _ = ledger.open(&origin, &value, &c, &posting.first);
        }
    } else if !posting.is_witnessed() {
        ledger.consume(domain, &posting.first, &posting.second, posting.entry);
    } else if posting.second.is_empty() {
        ledger.replay_witnessed(domain, &posting.first);
    } else {
        let _ = ledger.consume_witnessed(domain, &posting.first, &posting.second);
    }
}

impl ProverKind for Coins {
    fn name(&self) -> &'static str {
        "coins"
    }
    fn engine(&self, domain: &Word) -> Box<dyn Prove> {
        Box::new(CoinsProver { ledger: Ledger::default(), run: Fed::new(domain), opening: None })
    }
    fn admit(&self, domain: &Word, first: &[u8], second: &[u8], _witnessed: bool) -> Result<(), String> {
        // A deposit holds the wei it mints, which only a post through the machine's vault brings.
        if first.len() == coins::MINT_BYTES && first[..16] == coins::cell(coins::KIND_DEPOSIT) {
            return Err("a deposit is posted through the machine's vault, holding its wei".to_string());
        }
        Ledger::witnessable(domain, first, second).map_err(|why| match why {
            coins::Unwitnessed::Shape => "a coins message is a mint or a transfer".to_string(),
            coins::Unwitnessed::Signature => "the transfer is not signed by its owner for this machine".to_string(),
        })
    }
    /// A coins machine's private run hides nothing: its leaf checks the commitment, and any operator proves it.
    fn reveals_alone(&self) -> bool {
        true
    }
}

impl Prove for CoinsProver {
    fn feed(&mut self, posting: &Posting) -> Result<(), String> {
        self.run.fed.push_back(posting.clone());
        Ok(())
    }
    fn configuration(&self) -> Word {
        self.ledger.configuration()
    }
    fn run_to(&mut self, end: u64) -> bool {
        while self.run.taken < end {
            let Some(posting) = self.run.next() else { return false };
            take_coins(&mut self.ledger, &self.run.domain, &posting, &mut self.opening);
        }
        true
    }
    fn prove_leaf(&mut self, domain: &Word, plan: &Plan, report: &mut Report) -> Option<Result<(NodeProof, u64), String>> {
        let posting = self.run.next()?;
        if posting.is_witnessed() && Ledger::witnessable(domain, &posting.first, &posting.second).is_err() {
            return Some(Err("the message is witnessed and no proof can include it".to_string()));
        }
        // An opened commitment and its reveal are one message of a leaf, which this operator proves: a coins machine's
        // private run keeps no secret.
        let postings = if posting.opened {
            let Some(reveal) = self.run.next() else {
                self.run.fed.push_front(posting);
                return None;
            };
            vec![posting, reveal]
        } else {
            vec![posting]
        };
        let leaf = coinsapp::witness::leaf_of(&mut self.ledger, domain, &postings);
        let ends = hubsettle::Ends { before: leaf.before, after: leaf.after, inbox: leaf.inbox };
        Some(hubsettle::lifted(coinsapp::app(), domain, ends, leaf.streams, plan, report).map(|node| (node, 1)))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Shielded coins.

pub struct Shielded;

struct ShieldedProver {
    ledger: shielded::Ledger,
    run: Fed,
    /// A commitment taken opened, which the reveal after it consumes with it.
    opening: Option<shielded::Commitment>,
}

/// A shielded machine takes a message as the chain has it: a witnessed one is a transaction's, which it applies
/// (the proof that settled it answered for it); anything else deposits the wei it brings, pays it back, or moves
/// only the inbox.
fn take_shielded(ledger: &mut shielded::Ledger, domain: &Word, posting: &Posting, opening: &mut Option<shielded::Commitment>) {
    if posting.opened {
        if let (aseity::Entry::Queued { origin, value }, Ok(c)) = (posting.entry, <Word>::try_from(posting.second.as_slice())) {
            *opening = Some(shielded::Commitment { origin, value, c });
        }
    } else if let aseity::Entry::Reveal { .. } = posting.entry {
        if let (Some(commitment), Some(published)) = (opening.take(), shielded::Published::from_message(&posting.first)) {
            let _ = ledger.open(&commitment, &published, &mut aseity::Hints::default());
        }
    } else if posting.is_witnessed() {
        if let Some(published) = shielded::Published::from_message(&posting.first) {
            let _ = ledger.apply(&published);
        }
    } else {
        ledger.take(domain, posting.entry, &posting.first, &posting.second);
    }
}

/// The message a shielded leaf consumes, and the transaction's proof that the claim lift verifies beside it: the
/// witnessed message's second stream, which only the operator holds.
fn shielded_message(domain: &Word, posting: &Posting) -> Result<(shieldedapp::Message, Option<shieldedapp::TxProof>), String> {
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
    Ok((shieldedapp::Message::Witnessed(published), Some(shieldedapp::TxProof { domain: *domain, published, proof, opens: None })))
}

impl ProverKind for Shielded {
    fn name(&self) -> &'static str {
        "shielded"
    }
    fn engine(&self, domain: &Word) -> Box<dyn Prove> {
        Box::new(ShieldedProver { ledger: shielded::Ledger::default(), run: Fed::new(domain), opening: None })
    }
    /// A transaction's proof is checked natively: it is the witness of its message, which no one reading the chain
    /// sees, so the operator answers for it.
    fn admit(&self, domain: &Word, first: &[u8], second: &[u8], witnessed: bool) -> Result<(), String> {
        if !witnessed {
            return Ok(());
        }
        if second.len() > MAX_WITNESS {
            return Err("the transaction's proof is longer than one may be".to_string());
        }
        let (_, tx) = shielded_message(domain, &Posting::witnessed(first, second))?;
        let tx = tx.expect("a witnessed message's proof");
        if !std::panic::catch_unwind(|| tx.verify()).unwrap_or(false) {
            return Err("the transaction's proof does not verify for this machine".to_string());
        }
        Ok(())
    }
    fn witness_cap(&self, witnessed: bool) -> usize {
        if witnessed { MAX_WITNESS } else { machine::MAX_BYTES }
    }
}

impl Prove for ShieldedProver {
    fn feed(&mut self, posting: &Posting) -> Result<(), String> {
        self.run.fed.push_back(posting.clone());
        Ok(())
    }
    fn configuration(&self) -> Word {
        self.ledger.config()
    }
    fn run_to(&mut self, end: u64) -> bool {
        while self.run.taken < end {
            let Some(posting) = self.run.next() else { return false };
            take_shielded(&mut self.ledger, &self.run.domain, &posting, &mut self.opening);
        }
        true
    }
    fn prove_leaf(&mut self, domain: &Word, plan: &Plan, report: &mut Report) -> Option<Result<(NodeProof, u64), String>> {
        let posting = self.run.next()?;
        if posting.opened || matches!(posting.entry, aseity::Entry::Reveal { .. }) {
            // Its poster proves it, and the node it brought is kept: this prover only follows it.
            take_shielded(&mut self.ledger, domain, &posting, &mut self.opening);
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
