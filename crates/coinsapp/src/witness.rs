//! What the coins leaf (`guests/coins.py`) is told: the machine's run over some messages as the leaf's hint streams.
//!
//! This follows the leaf, not the reference: the leaf computes every check of a transfer whatever the others say,
//! and spends and makes coins on roots it keeps only if all pass, so it wants an id's leaf and path even for a
//! transfer that will do nothing. What the two make of a message is compared after each ([`leaf_of`] panics if they
//! differ): the leaf's way and the reference's are two programs for one function.
//!
//! The wrapper pops the ledger the run starts from (`as_ledger`). The leaf pops the number of messages
//! (`cs_messages`) and the root before (`cs_config`), then for each message what it is (`cs_what`: 0 through the
//! vault, 1 a reveal, 2 a marker, 3 an entry).
//!
//! - A marker: what the standard's `as_marker` reads.
//! - An entry: what the standard's `as_entry_read` reads, and whether it applies (`cs_outcome`). For an entry the
//!   standard takes, of the transfer's kind and length with keyed outputs of one tag: each coin spent, its leaf
//!   (`cs_leaf`), siblings (`cs_path`) and, if it holds a coin, the coin (`cs_coin`); then for each coin it would make
//!   whose value is not zero, its id's leaf and siblings.
//! - Through the vault: its two streams, each as its chunk count (`cs_chunks`), its length (`cs_length`) and its
//!   chunks (`cs_block`); its entry as the standard takes it (`as_entry`, and `as_from` for a queued one), or for a
//!   reveal its commitment (`cs_open_c`) and what `as_reveal` reads. For a deposit-shaped message that holds wei,
//!   its id's leaf and siblings.
//!
//! Every exit made, a refund's or a withdrawal's, pops its siblings in the outbox (`as_path`).

use aseity::posted::{Entry as Posted, Outputs, Verdict};
use aseity::{Entry, Hints};
use coins::{CHUNK, Coin, Id, KIND_TRANSFER, KIND_WITHDRAW, Key, Ledger, MINT_BYTES, Outcome, PAYLOAD_BYTES, Posting, RULES, SPEND, SPENT, Word, ZERO, cell, flat};
use machine::gpow;
use verifier::E;

/// Named hint streams, as a prover takes them.
pub type Streams = Vec<(String, Vec<Vec<E>>)>;

/// The most messages a leaf consumes: one less than the leaf's `CS_MESSAGES`.
pub const MAX_MESSAGES: usize = 1024;

/// A message a coins machine consumes.
#[derive(Clone, Debug)]
pub enum Message {
    /// A message through the vault: queued, staged whole, a fact's, or a reveal.
    Vault(Posting),
    /// A batch's marker.
    Marker { batch: Word, e_m: Word, time: u64, verdict: Verdict },
    /// An entry of the open batch.
    Entry(Posted),
}

impl From<Posting> for Message {
    fn from(posting: Posting) -> Self {
        Self::Vault(posting)
    }
}

/// A run of messages, as the leaf proves it.
#[derive(Clone, Debug)]
pub struct Leaf {
    /// The hash of the configuration before the first message.
    pub before: Word,
    /// The hash of the configuration after the last.
    pub after: Word,
    /// The inbox the run states.
    pub inbox: Word,
    pub streams: Streams,
    /// What the reference made of each message.
    pub outcomes: Vec<Outcome>,
}

/// Sixteen bytes as a cell.
fn cell_of(bytes: &[u8]) -> E {
    E::new(
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
    )
}

fn cells(bytes: &[u8]) -> Vec<E> {
    bytes.chunks(16).map(cell_of).collect()
}

fn power(n: u64) -> E {
    E::from(gpow(n))
}

fn stream(hints: &mut Hints, stream: &[u8]) {
    let count = stream.len().div_ceil(CHUNK);
    hints.push("cs_chunks", vec![power(count as u64)]);
    hints.push("cs_length", vec![cell_of(&cell(stream.len() as u64))]);
    let mut padded = stream.to_vec();
    padded.resize(count * CHUNK, 0);
    for chunk in padded.chunks(CHUNK) {
        hints.push("cs_block", cells(chunk));
    }
}

fn path(hints: &mut Hints, ledger: &Ledger, id: &Id) {
    hints.push("cs_leaf", cells(&ledger.tree.leaf(id)));
    hints.push("cs_path", ledger.tree.path(id).iter().flat_map(|word| cells(word)).collect());
}

/// The leaf's `cs_spend`: the coin's value and whether it was unspent and the key's, marked spent if it was.
fn spend(hints: &mut Hints, ledger: &mut Ledger, id: &Id, owner: &Key) -> (Word, bool) {
    path(hints, ledger, id);
    let Some(coin) = ledger.coins.get(id).copied() else {
        let leaf = ledger.tree.leaf(id);
        assert!(leaf == ZERO || leaf == SPENT, "a leaf that is neither is a coin's");
        return (ZERO, false);
    };
    hints.push("cs_coin", [cells(&coin.owner), cells(&coin.value)].concat());
    if coin.owner != *owner {
        return (ZERO, false);
    }
    ledger.tree.set(id, SPENT);
    ledger.coins.remove(id);
    (coin.value, true)
}

/// The leaf's `cs_make`: whether the id was free, the coin made if it was.
fn make(hints: &mut Hints, ledger: &mut Ledger, id: &Id, owner: &Key, value: &Word) -> bool {
    if *value == ZERO {
        return true;
    }
    path(hints, ledger, id);
    if ledger.tree.leaf(id) != ZERO {
        return false;
    }
    let coin = Coin { owner: *owner, value: *value };
    ledger.tree.set(id, coin.leaf());
    ledger.coins.insert(*id, coin);
    true
}

/// Wei a message holds: a deposit-shaped message's coin, made if its id is free, or paid back.
fn deposit_or_refund(hints: &mut Hints, ledger: &mut Ledger, first: &[u8], origin: &Word, value: &Word) {
    let mut made = false;
    if first.len() == MINT_BYTES {
        let mut deposited = ledger.clone();
        let owner: Key = first[16..48].try_into().unwrap();
        let id = coins::mint_id(&owner, first[48..64].try_into().unwrap());
        let free = make(hints, &mut deposited, &id, &owner, value);
        if first[..16] == cell(0) && free {
            ledger.tree = deposited.tree;
            ledger.coins = deposited.coins;
            made = true;
        }
    }
    if !made {
        ledger.standard.exit(true, origin, value, hints);
    }
}

/// The reveal of a private commitment posted through the vault: it claims the escrow's entry, whose wei it holds.
fn revealed(hints: &mut Hints, ledger: &mut Ledger, reveal: &Posting) {
    let Entry::Reveal { c, index } = reveal.entry else { panic!("a reveal") };
    let first = reveal.first.as_slice();
    hints.push("cs_what", vec![E::new(1, 0)]);
    stream(hints, first);
    stream(hints, &[]);
    hints.push("cs_open_c", cells(&c));
    let (origin, value) = ledger.standard.reveal(&flat(first), &c, index, hints).expect("the escrow holds the entry");
    if value != ZERO {
        deposit_or_refund(hints, ledger, first, &origin, &value);
    }
}

/// A message through the vault that is not a reveal.
fn vault(hints: &mut Hints, ledger: &mut Ledger, posting: &Posting) {
    assert!(posting.entry != Entry::Witnessed, "no leaf consumes a witnessed message");
    let (first, second) = (posting.first.as_slice(), posting.second.as_slice());
    hints.push("cs_what", vec![E::new(0, 0)]);
    stream(hints, first);
    stream(hints, second);
    let taken = ledger.standard.take(&posting.entry, &flat(first), &flat(second), hints);
    if taken.entry == 0 && (first.is_empty() || first == aseity::CANCEL) {
        // A commitment, or a cancel: the standard's escrow rules on its wei.
        ledger.standard.wei(&flat(first), &flat(second), second, &taken, false, hints);
    } else if taken.paid {
        deposit_or_refund(hints, ledger, first, &taken.origin, &taken.value);
    }
}

/// An entry of the open batch, as the leaf's `cs_entry` computes it.
fn entry(hints: &mut Hints, ledger: &mut Ledger, domain: &Word, entry: &Posted) {
    hints.push("cs_what", vec![E::new(3, 0)]);
    let outputs = Outputs::read(&entry.outputs);
    let key = outputs.as_ref().and_then(|o| o.key.filter(|_| o.tags.len() == 1));
    let taken = ledger.standard.refusal(entry, &RULES).is_none();
    let (Some(owner), true, SPEND, PAYLOAD_BYTES) = (key, taken, entry.kind, entry.payload.len()) else {
        ledger.standard.take_entry(entry, &RULES, false, hints);
        hints.push("cs_outcome", vec![E::new(0, 0)]);
        return;
    };
    // Everything is computed on a copy: it is the machine's only if every check passes.
    let body = entry.payload.as_slice();
    let mut spent = ledger.clone();
    let word = |at: usize| -> Word { body[at..at + 32].try_into().unwrap() };
    let (a, b, to, amount) = (word(16), word(48), word(80), word(112));
    let (send, draw) = (body[..16] == cell(KIND_TRANSFER), body[..16] == cell(KIND_WITHDRAW));
    let (value_a, had_a) = spend(hints, &mut spent, &a, &owner);
    let (value_b, had_b) = if a == b { (ZERO, true) } else { spend(hints, &mut spent, &b, &owner) };
    let held = aseity::add(&value_a, &value_b);
    let fair = aseity::sub(&held, &amount).is_some();
    // The leaf's subtraction: the difference modulo 2^256, whatever `fair` says.
    let rest = aseity::sub_mod(&held, &amount);
    let digest = coins::digest(domain, body, &owner);
    let sent = if send { amount } else { ZERO };
    let free_paid = make(hints, &mut spent, &coins::out_id(&digest, 0), &to, &sent);
    let free_change = make(hints, &mut spent, &coins::out_id(&digest, 1), &owner, &rest);
    let good = (send || draw) && had_a && had_b && fair && free_paid && free_change;
    let want = draw && good;
    let room = ledger.standard.clone().exit(want, &to, &amount, &mut Hints::default());
    let applied = good && (!draw || room);
    ledger.standard.take_entry(entry, &RULES, applied, hints);
    hints.push("cs_outcome", vec![E::new(u64::from(applied), 0)]);
    ledger.standard.exit(want, &to, &amount, hints);
    if applied {
        ledger.tree = spent.tree;
        ledger.coins = spent.coins;
    }
}

/// The machine's run over `postings` through the vault, as the leaf proves it.
pub fn leaf(ledger: &mut Ledger, domain: &Word, postings: &[Posting]) -> Leaf {
    leaf_of(ledger, domain, &postings.iter().cloned().map(Message::from).collect::<Vec<_>>())
}

/// The machine's run over `messages`, as the leaf proves it. The machine is left after the last of them. Panics on a
/// message no leaf consumes: a witnessed one, or a reveal the escrow does not hold.
pub fn leaf_of(ledger: &mut Ledger, domain: &Word, messages: &[Message]) -> Leaf {
    assert!(messages.len() <= MAX_MESSAGES);
    let mut hints = Hints::default();
    hints.push("as_ledger", ledger.standard.cells());
    hints.push("cs_messages", vec![power(messages.len() as u64)]);
    hints.push("cs_config", cells(&ledger.tree.root()));
    let before = ledger.configuration();
    let mut reference = ledger.clone();
    let mut outcomes = Vec::new();
    for message in messages {
        match message {
            Message::Vault(posting) => {
                if matches!(posting.entry, Entry::Reveal { .. }) {
                    revealed(&mut hints, ledger, posting);
                } else {
                    vault(&mut hints, ledger, posting);
                }
                outcomes.push(reference.take(posting).expect("a message the machine may consume"));
            }
            Message::Marker { batch, e_m, time, verdict } => {
                hints.push("cs_what", vec![E::new(2, 0)]);
                ledger.take_marker(batch, e_m, *time, *verdict, &mut hints);
                reference.take_marker(batch, e_m, *time, *verdict, &mut Hints::default());
            }
            Message::Entry(posted) => {
                entry(&mut hints, ledger, domain, posted);
                outcomes.push(reference.take_entry(domain, posted, &mut Hints::default()).outcome);
            }
        }
        assert_eq!(ledger.configuration(), reference.configuration(), "the leaf's way and the reference's agree");
    }
    Leaf { before, after: ledger.configuration(), inbox: ledger.inbox(), streams: hints.0, outcomes }
}

