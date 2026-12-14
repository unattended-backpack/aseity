//! The shielded coins app, as executable Rust: toy coins held as notes, spent by nullifier, in transactions whose
//! every secret a zero-knowledge proof hides.
//!
//! This is the specification. The guest (`crates/shieldedapp/guests/shielded.py`) proves the same rules in two modes:
//! a transaction's proof, made in zero knowledge by whoever holds its secrets, and a leaf, made by anyone, which
//! applies what the transaction published to the state. An observer rebuilds the same state from what each settled
//! leaf consumed, with this very code.
//!
//! # Keys and notes
//!
//! A spending key is 32 secret bytes; its address is `keccak256(key | "shld/key")`. A note is an address, a value in
//! wei below 2^128, 32 bytes `rho` that make its nullifier unique, and 32 bytes `rcm` its maker chooses at random,
//! which hide what the commitment commits to. The note's inner commitment is `keccak256(address | rcm | "shld/inr")`,
//! its commitment `keccak256(inner | value | rho | "shld/not")` and its nullifier `keccak256(key | rho | "shld/nul")`,
//! which only the key's holder can compute. A tag or a count is a cell: sixteen bytes, little-endian. A value is the
//! cell the machine standard (`aseity`) hands over: the low sixteen bytes of the `uint256` word, big-endian
//! ([`value_cell`]). The inner commitment is what a deposit names: it hides the owner, and the value and `rho` the
//! machine supplies.
//!
//! A note's `rho` is no one's choice: the transaction that makes it derives it from the nullifiers it publishes,
//! `keccak256(nullifier 0 | nullifier 1 | index | "shld/rho")` ([`output_rho`]). Nullifiers are never applied twice,
//! so no two notes share a `rho`, and no two notes of one owner share a nullifier: a payer cannot hand a payee two
//! notes of which only one can be spent. The `rho` of a note is public (anyone can compute it from the
//! transaction), so the commitment's secrecy rests on `rcm`.
//!
//! # Note ciphertexts
//!
//! Each note made travels encrypted to its owner beside the transaction. The first note (the payment) takes
//! [`NOTE_CIPHERTEXT`] bytes: an ML-KEM encapsulation to its owner's encryption key, then the note's value and
//! `rcm` under the key it encapsulates. The second note is the maker's own change, sealed in
//! [`CHANGE_CIPHERTEXT`] bytes under a key its maker derives from its spending key, with the note's `rho` (public
//! and unique) as the nonce: it needs no key agreement with anyone (`crates/shieldedwallet`). The ciphertexts are
//! part of the transaction's message, and its proof claims them with the rest, so no one can swap them between the
//! payer and the chain. What a ciphertext holds is the payer's affair: the proof does not show that it decrypts to
//! the note, as Zcash's does not.
//!
//! # State
//!
//! - The commitment tree: a tree of depth 32, whose leaf `i` is the `i`-th commitment made, or zero. `count` is how
//!   many slots have been taken; a commitment is never removed.
//! - The nullifier tree: an indexed tree of depth 32, the spent notes' nullifiers as a list sorted by value
//!   ([`Ledger::nullifiers`]). Its leaf `0` is the list's head, the zero word; a transaction at `count` writes its two
//!   nullifiers into slots `count + 1` and `count + 2`. A leaf is `keccak256(value | next | "shld/nfl")`, where
//!   `next` is the least value in the list above `value`, or zero if there is none; a slot not yet written is zero. A
//!   nullifier is ordered as the number its first sixteen bytes are (little-endian), then the number its last sixteen
//!   are.
//! - The history: a tree of depth 32 whose leaf `i` is the commitment tree's root after the `i`-th transaction or
//!   deposit, leaf `0` the empty tree's root. Each takes two commitment slots and adds one root, so the history holds
//!   `count / 2 + 1` roots.
//!
//! The kind's word is the hash of the two trees' roots, `count` and the history's root ([`Ledger::app`]); the
//! configuration is the standard's envelope around it ([`Ledger::config`]), with the inbox, the wei held and the
//! outbox of the standard's ledger ([`Ledger::standard`]). The wei held is the sum of the notes' values: deposits
//! make notes of the wei they bring, and only an exit pays wei out.
//!
//! # Transactions
//!
//! A transaction spends two notes and makes two. It names an anchor, any root the commitment tree has had, and each spent
//! note is in the tree under that root or has value zero (a dummy, which proves nothing about the tree). The values
//! balance: the two spent against the two made and the value it pays out, to an L1 account it names (none, if zero).
//! What it pays out is public; everything else a transaction knows is not.
//!
//! A transaction publishes its anchor, its two nullifiers, its two commitments, and the account and value it pays out
//! ([`Published`]). Its proof makes one claim: the hash of the machine's domain and the published data
//! ([`Published::claim`]). The proof depends on no state but the anchor, so it is made once and stays good while its
//! notes are unspent: transactions need not wait on one another, and none expires.
//!
//! # Messages
//!
//! Every message a leaf consumes has exactly one outcome.
//!
//! - A witnessed message whose first stream is a transaction's published data ([`Published::message`]), and whose
//!   witness, kept off chain, is the transaction's proof, is applied ([`Ledger::apply`]): its anchor must be in the
//!   history (and its first cell not zero, which no root's is but with odds of 2^-128), its nullifiers absent from
//!   the list and apart, the trees must have room, and what it pays out must go into the outbox. A leaf that
//!   consumes it names its claim, and the hub settles that leaf only beside a proof of the claim. A witnessed
//!   message that fails any of this, or whose proof is not to be had, cannot be consumed at all: an operator leaves
//!   it out, as the hub lets it leave out any message that was not queued on L1.
//! - A queued message that brings wei is a deposit if its first stream is 32 bytes, an inner commitment: the machine
//!   makes the note of that inner commitment, of the wei it brought, with the `rho` of the inbox's accumulator before
//!   it on this machine ([`deposit_rho`]), in the next two slots (the second left empty), and the history takes the
//!   new root. The note's owner is hidden; its value is public, as every deposit's is on L1. Any other message that
//!   brings wei, a value of 2^128 or more, or a deposit the trees have no room for, is paid back to its account.
//! - Any other message, whatever its bytes, changes nothing but the inbox ([`Ledger::take`]). No message posted on L1
//!   can stop the machine; a shielded transaction never travels that way.
//!
//! The leaf has no choice to make: what it consumes, it consumes the one way. What an operator does choose is what
//! to consume, as for every machine of the hub.

use aseity::{Entry, Hints};
use coins::{cell, hash, witnessed_commitment};
use std::collections::BTreeMap;

pub use coins::{Word, ZERO};

/// The depth of the commitment tree.
pub const DEPTH: usize = 32;
/// The slots of the commitment tree, of the nullifier tree and of the history.
pub const CAPACITY: u64 = 1 << DEPTH;
/// The tags: an address's preimage, a note's, a nullifier's, a nullifier leaf's, a configuration's and a claim's end
/// with them.
pub const TAG_KEY: u64 = u64::from_le_bytes(*b"shld/key");
pub const TAG_NOTE: u64 = u64::from_le_bytes(*b"shld/not");
pub const TAG_NULLIFIER: u64 = u64::from_le_bytes(*b"shld/nul");
pub const TAG_NF_LEAF: u64 = u64::from_le_bytes(*b"shld/nfl");
pub const TAG_CONFIG: u64 = u64::from_le_bytes(*b"shld/cfg");
pub const TAG_CLAIM: u64 = u64::from_le_bytes(*b"shld/clm");
pub const TAG_RHO: u64 = u64::from_le_bytes(*b"shld/rho");
pub const TAG_INNER: u64 = u64::from_le_bytes(*b"shld/inr");
pub const TAG_DEPOSIT: u64 = u64::from_le_bytes(*b"shld/dep");
pub const TAG_RESERVE: u64 = u64::from_le_bytes(*b"shld/rsv");
/// The tag of the claim of a transaction that opens a private commitment posted through the vault.
pub const TAG_OPENED: u64 = u64::from_le_bytes(*b"shld/opn");
/// The tag a payment's fact ends with (`guests/shielded_fact.py` in crates/shieldedapp).
pub const TAG_ANCHORED: u64 = u64::from_le_bytes(*b"shld/anc");
/// The bytes of a deposit's first stream: the inner commitment of the note it makes.
pub const DEPOSIT_BYTES: usize = 32;

/// The bytes of a note's ciphertext: an ML-KEM-768 encapsulation (1088 bytes), then the note's value as a cell and
/// its `rcm`, encrypted (48 bytes), then a tag (16 bytes).
pub const NOTE_CIPHERTEXT: usize = 1152;
/// A note's ciphertext.
pub type Ciphertext = [u8; NOTE_CIPHERTEXT];
/// The bytes of the change note's ciphertext, sealed by its maker to itself: the note's value as a cell and its
/// `rcm`, encrypted (48 bytes), then a tag (16 bytes).
pub const CHANGE_CIPHERTEXT: usize = 64;
/// The change note's ciphertext.
pub type ChangeCiphertext = [u8; CHANGE_CIPHERTEXT];

/// The two notes a transaction makes, sealed: the first to its owner, the second (the change) by its maker to
/// itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub note: Ciphertext,
    pub change: ChangeCiphertext,
}

/// A spending key: 32 secret bytes.
pub type SpendingKey = Word;
/// An address: the hash of a spending key.
pub type Address = Word;

fn hash_cells(parts: &[&[u8]]) -> Word {
    keccak256::hash(&parts.concat())
}

/// The address of a spending key.
pub fn address(key: &SpendingKey) -> Address {
    hash_cells(&[key, &cell(TAG_KEY)])
}

/// A value as a cell: the low sixteen bytes of its `uint256` word, big-endian.
pub fn value_cell(value: u128) -> [u8; 16] {
    value.to_be_bytes()
}

/// The tag a reserve fact publishes for the note of `key` and `rho` and the reader's `payload`: the same for one note
/// under one payload, unlinkable across payloads, and of nothing the chain ever shows (the nullifier, which a spend
/// publishes, would name the note once spent).
pub fn reserve_tag(key: &SpendingKey, rho: &Word, payload: &Word) -> Word {
    hash_cells(&[key, rho, payload, &cell(TAG_RESERVE)])
}

/// What a reserve fact states of a configuration: for `payload`, a note worth at least `floor` wei is held unspent,
/// and its tag is `tag`.
pub fn reserve_statement(payload: &Word, floor: u128, tag: &Word) -> Word {
    hash_cells(&[payload, &value_cell(floor), tag, &cell(TAG_RESERVE)])
}

/// The inner commitment of a note of `owner` hidden by `rcm`: what a deposit names.
pub fn inner(owner: &Address, rcm: &Word) -> Word {
    hash_cells(&[owner, rcm, &cell(TAG_INNER)])
}

/// The commitment of a note whose inner commitment is `inner`.
pub fn note_commitment(inner: &Word, value: u128, rho: &Word) -> Word {
    hash_cells(&[inner, &value_cell(value), rho, &cell(TAG_NOTE)])
}

/// The `rho` of the note a deposit makes on the machine of `domain`, where the inbox's accumulator before it is
/// `accumulator`: unique on the machine, as accumulators are, and on no other machine, as domains are.
pub fn deposit_rho(domain: &Word, accumulator: &Word) -> Word {
    hash_cells(&[domain, accumulator, &cell(TAG_DEPOSIT)])
}

/// A note: `value` wei for `owner`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    pub owner: Address,
    pub value: u128,
    pub rho: Word,
    pub rcm: Word,
}

impl Note {
    pub fn inner(&self) -> Word {
        inner(&self.owner, &self.rcm)
    }

    pub fn commitment(&self) -> Word {
        note_commitment(&self.inner(), self.value, &self.rho)
    }

    /// The note's nullifier, which only `key`'s holder can compute.
    pub fn nullifier(&self, key: &SpendingKey) -> Word {
        hash_cells(&[key, &self.rho, &cell(TAG_NULLIFIER)])
    }
}

/// The `rho` of note `index` (0 or 1) that a transaction publishing `nullifiers` makes.
pub fn output_rho(nullifiers: &[Word; 2], index: u64) -> Word {
    hash_cells(&[&nullifiers[0], &nullifiers[1], &cell(index), &cell(TAG_RHO)])
}

/// A nullifier's place in the list's order: its first sixteen bytes as a number (little-endian), then its last.
pub fn order(nullifier: &Word) -> (u128, u128) {
    let half =
        |range: std::ops::Range<usize>| u128::from_le_bytes(nullifier[range].try_into().unwrap());
    (half(0..16), half(16..32))
}

/// A leaf of the nullifier tree: a nullifier in the list and the next above it (zero if none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NullifierLeaf {
    pub value: Word,
    pub next: Word,
}

impl NullifierLeaf {
    pub fn hash(&self) -> Word {
        hash_cells(&[&self.value, &self.next, &cell(TAG_NF_LEAF)])
    }

    /// Whether `nullifier` falls strictly between this leaf's value and its next: where it goes in the list.
    pub fn covers(&self, nullifier: &Word) -> bool {
        order(&self.value) < order(nullifier)
            && (self.next == ZERO || order(nullifier) < order(&self.next))
    }
}

/// What writing one nullifier into the tree reads: the leaf it goes after (the low leaf), that leaf's slot and its
/// siblings before the write, and the siblings of the slot the new leaf takes once the low leaf points at it.
#[derive(Clone, Copy, Debug)]
pub struct Insertion {
    pub low: NullifierLeaf,
    pub low_slot: u32,
    pub low_path: [Word; DEPTH],
    pub slot: u32,
    pub path: [Word; DEPTH],
}

/// The nullifier tree: the spent notes' nullifiers as a sorted list, in an append-only tree whose leaf `0` is the
/// list's head, the zero word.
#[derive(Clone)]
pub struct NullifierTree {
    pub tree: Tree,
    /// The leaves written, by slot.
    pub leaves: BTreeMap<u32, NullifierLeaf>,
    /// The slot of each value in the list, by order.
    by_order: BTreeMap<(u128, u128), u32>,
}

impl Default for NullifierTree {
    fn default() -> Self {
        let head = NullifierLeaf {
            value: ZERO,
            next: ZERO,
        };
        let mut tree = Tree::default();
        tree.set(0, head.hash());
        Self {
            tree,
            leaves: BTreeMap::from([(0, head)]),
            by_order: BTreeMap::from([(order(&ZERO), 0)]),
        }
    }
}

impl NullifierTree {
    pub fn root(&self) -> Word {
        self.tree.root()
    }

    /// Whether `nullifier` is in the list: spent, or the zero word, the list's head.
    pub fn contains(&self, nullifier: &Word) -> bool {
        self.by_order.contains_key(&order(nullifier))
    }

    /// The slot of the leaf that holds `nullifier`, if it is in the list.
    pub fn slot_of(&self, nullifier: &Word) -> Option<u32> {
        self.by_order.get(&order(nullifier)).copied()
    }

    /// The slot of the leaf `nullifier` would go after: the greatest value in the list below it (the head's, `0`, for
    /// the zero word, which has none).
    pub fn low(&self, nullifier: &Word) -> u32 {
        self.by_order
            .range(..order(nullifier))
            .next_back()
            .map_or(0, |(_, slot)| *slot)
    }

    /// The nullifiers written.
    pub fn spent(&self) -> usize {
        self.leaves.len() - 1
    }

    /// Write `nullifier`, which must not be in the list, into the empty `slot`, and return what the write read.
    pub fn insert(&mut self, nullifier: &Word, slot: u32) -> Insertion {
        assert!(!self.contains(nullifier), "a nullifier is written once");
        assert!(!self.leaves.contains_key(&slot), "a slot is written once");
        let low_slot = self.low(nullifier);
        let low = self.leaves[&low_slot];
        let low_path = self.tree.path(low_slot);
        self.leaves.get_mut(&low_slot).unwrap().next = *nullifier;
        self.tree.set(low_slot, self.leaves[&low_slot].hash());
        let path = self.tree.path(slot);
        let leaf = NullifierLeaf {
            value: *nullifier,
            next: low.next,
        };
        self.tree.set(slot, leaf.hash());
        self.leaves.insert(slot, leaf);
        self.by_order.insert(order(nullifier), slot);
        Insertion {
            low,
            low_slot,
            low_path,
            slot,
            path,
        }
    }
}

/// What a transaction publishes: all an observer needs to follow the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Published {
    pub anchor: Word,
    pub nullifiers: [Word; 2],
    pub commitments: [Word; 2],
    /// The L1 account it pays out to, as a word, and the wei it pays: none if zero.
    pub to: Word,
    pub value: u128,
    /// The notes made, each encrypted to its owner.
    pub sealed: Sealed,
}

/// Where a transaction's message holds the note ciphertexts: after the anchor, two nullifiers, two commitments, the
/// account it pays out to and the value's cell.
pub const CIPHERTEXTS_AT: usize = 208;
/// The bytes of a transaction's message.
pub const MESSAGE_BYTES: usize = CIPHERTEXTS_AT + NOTE_CIPHERTEXT + CHANGE_CIPHERTEXT;
/// The bytes of a fact entry's first stream: a transaction's message, then its anchor's slot as a word.
pub const FACT_BYTES: usize = MESSAGE_BYTES + 32;

/// A history slot as a word: its count's cell, then a zero cell.
pub fn slot_word(slot: u32) -> Word {
    let mut word = [0; 32];
    word[..16].copy_from_slice(&cell(slot.into()));
    word
}

impl Published {
    /// The first stream of the witnessed message a transaction travels as: the anchor, the nullifiers, the
    /// commitments, the account paid and the value's cell, then the note's ciphertext and the change's.
    pub fn message(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MESSAGE_BYTES);
        for word in [&self.anchor]
            .into_iter()
            .chain(&self.nullifiers)
            .chain(&self.commitments)
            .chain([&self.to])
        {
            bytes.extend_from_slice(word);
        }
        bytes.extend_from_slice(&value_cell(self.value));
        bytes.extend_from_slice(&self.sealed.note);
        bytes.extend_from_slice(&self.sealed.change);
        bytes
    }

    /// What a witnessed message's first stream publishes, if it is a transaction's.
    pub fn from_message(first: &[u8]) -> Option<Self> {
        if first.len() != MESSAGE_BYTES {
            return None;
        }
        let word = |i: usize| -> Word { first[32 * i..32 * i + 32].try_into().unwrap() };
        let change_at = CIPHERTEXTS_AT + NOTE_CIPHERTEXT;
        Some(Self {
            anchor: word(0),
            nullifiers: [word(1), word(2)],
            commitments: [word(3), word(4)],
            to: word(5),
            value: u128::from_be_bytes(first[192..208].try_into().unwrap()),
            sealed: Sealed {
                note: first[CIPHERTEXTS_AT..change_at].try_into().unwrap(),
                change: first[change_at..].try_into().unwrap(),
            },
        })
    }

    /// What the inbox commits to of the transaction's message.
    pub fn commitment(&self) -> Word {
        witnessed_commitment(&self.message())
    }

    /// The claim the transaction's proof makes on the machine of `domain`: the hash of the domain, the digest of the
    /// whole message (as the inbox digests a stream, [`coins::flat`]) and a tag. The domain keeps a proof to its one
    /// machine; the message's digest binds every byte of it, the note ciphertexts among them.
    pub fn claim(&self, domain: &Word) -> Word {
        hash_cells(&[domain, &coins::flat(&self.message()), &cell(TAG_CLAIM)])
    }

    /// The claim of the same transaction posted through the vault under the commitment `c`, bringing `deposit` wei
    /// into its balance: the hash of the domain, the message's digest, `c`, the deposit's cell and its own tag. Its
    /// proof derives `c` from the digest and a blind its maker keeps; the tag keeps it from passing for a plain
    /// transaction's, whose balance brings nothing in.
    pub fn opened_claim(&self, domain: &Word, c: &Word, deposit: u128) -> Word {
        hash_cells(&[domain, &coins::flat(&self.message()), c, &value_cell(deposit), &cell(TAG_OPENED)])
    }

    /// The fact the payment fact program states of this transaction on the machine of `domain`, its anchor standing
    /// at history slot `slot`: the hash of its claim, the slot's word and a tag. It holds wherever the machine
    /// stands, so the hub's fact node verifies the transaction once, for every history it is applied in.
    pub fn payment_fact(&self, domain: &Word, slot: u32) -> Word {
        fact_of(&self.claim(domain), &slot_word(slot))
    }

    /// The first stream of the fact entry this transaction travels as: its message, then its anchor's slot.
    pub fn fact_entry(&self, slot: u32) -> Vec<u8> {
        let mut bytes = self.message();
        bytes.extend_from_slice(&slot_word(slot));
        bytes
    }

    /// The commitment the transaction is posted through the vault under, hidden by `blind`.
    pub fn private_commitment(&self, blind: &Word) -> Word {
        aseity::private_commitment(&coins::flat(&self.message()), blind)
    }
}

/// Why published data does not apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The anchor is no root the commitment tree has had, or its first cell is zero.
    Anchor,
    /// A nullifier is already in the list: its note is spent (or it is the zero word, the list's head).
    Spent,
    /// The two nullifiers are one.
    Twice,
    /// The trees have no room for two more.
    Full,
    /// What it pays out cannot go into the outbox: the outbox is full, or the machine holds less.
    Exit,
    /// The commitment it opens holds more wei than a note's value can.
    Deposit,
    /// A reveal of a commitment the escrow holds no entry of.
    NoEntry,
}

/// Why a fact entry does not apply: the reasons its leaf proves, in the order the leaf's prover looks for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unapplied {
    /// The entry is not of a fact entry's length.
    Length,
    /// The word is not the payment fact of this message on this machine: another program's, another machine's,
    /// another slot's.
    Word,
    /// The anchor's first cell is zero.
    AnchorZero,
    /// The history holds another root at the anchor's slot: the anchor never was a root there, or is not one yet.
    History,
    /// The trees have no room for two more.
    Full,
    /// The first nullifier is in the list.
    FirstSpent,
    /// The second nullifier is in the list once the first is written: spent, or the first again.
    SecondSpent,
    /// What it pays out cannot go into the outbox.
    Exit,
}

impl Unapplied {
    /// The reason's number in the leaf (`sh_refuse`), as a power of the generator.
    pub fn number(self) -> u64 {
        match self {
            Unapplied::Length => 0,
            Unapplied::Word => 1,
            Unapplied::AnchorZero => 2,
            Unapplied::History => 3,
            Unapplied::FirstSpent => 4,
            Unapplied::SecondSpent => 5,
            Unapplied::Full => 6,
            Unapplied::Exit => 7,
        }
    }
}

/// The payment fact of a transaction's claim and its anchor's slot word: `H(claim | slot | "shld/anc")`.
pub fn fact_of(claim: &Word, slot: &Word) -> Word {
    hash_cells(&[claim, slot, &cell(TAG_ANCHORED)])
}

/// What a fact entry's first stream carries, if it is of a fact entry's length: the transaction and its anchor's slot
/// as a word.
pub fn read_fact_entry(first: &[u8]) -> Option<(Published, Word)> {
    if first.len() != FACT_BYTES {
        return None;
    }
    let published = Published::from_message(&first[..MESSAGE_BYTES])?;
    Some((published, first[MESSAGE_BYTES..].try_into().unwrap()))
}

/// What a message that is not witnessed did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// It brought wei and made the note of this commitment, in this slot.
    Deposited { commitment: Word, slot: u32 },
    /// It brought wei and was paid back, at this exit; or, the outbox full, the wei stays held.
    Refunded { exit: Option<u64> },
    /// It brought nothing, and changed nothing but the inbox.
    Passed,
}

/// A message the standard's escrow rules on when it is posted through the vault: a commitment (its first stream
/// empty) or a cancel. Its streams' digests and its second stream.
pub struct Escrowed {
    pub first: Word,
    pub second: Word,
    pub stream: Vec<u8>,
}

impl Escrowed {
    /// The escrow's part of a message of these streams, if it is a commitment or a cancel.
    pub fn of(first: &[u8], second: &[u8]) -> Option<Self> {
        (first.is_empty() || first == aseity::CANCEL)
            .then(|| Self { first: coins::flat(first), second: coins::flat(second), stream: second.to_vec() })
    }

    pub fn streams(&self) -> (&Word, &Word, &[u8]) {
        (&self.first, &self.second, &self.stream)
    }
}

/// Wei as a note's value: none if it is too much for one.
pub fn note_value(value: &Word) -> Option<u128> {
    (value[..16] == [0; 16]).then(|| u128::from_be_bytes(value[16..].try_into().unwrap()))
}

/// The machine's state.
#[derive(Clone)]
pub struct Ledger {
    pub commitments: Tree,
    pub count: u64,
    pub nullifiers: NullifierTree,
    /// Every root the commitment tree has had, leaf `i` its root after the `i`-th transaction or deposit.
    pub history: Tree,
    /// The slot of each root in the history.
    pub anchors: BTreeMap<Word, u32>,
    /// The standard's part: the inbox, the wei held and the outbox.
    pub standard: aseity::Ledger,
}

impl Default for Ledger {
    fn default() -> Self {
        let commitments = Tree::default();
        let mut history = Tree::default();
        history.set(0, commitments.root());
        let anchors = BTreeMap::from([(commitments.root(), 0)]);
        Self {
            commitments,
            count: 0,
            nullifiers: NullifierTree::default(),
            history,
            anchors,
            standard: aseity::Ledger::default(),
        }
    }
}

impl Ledger {
    /// The commitment tree's root now: the anchor a transaction made now names.
    pub fn root(&self) -> Word {
        self.commitments.root()
    }

    /// The kind's word: the commitment tree's root, `count`, the nullifier tree's root and the history's root.
    pub fn app(&self) -> Word {
        let (cm, nf) = (self.commitments.root(), self.nullifiers.root());
        hash_cells(&[&cm, &cell(self.count), &nf, &self.history.root(), &cell(TAG_CONFIG)])
    }

    /// The configuration's hash: the standard's envelope around the kind's word.
    pub fn config(&self) -> Word {
        self.standard.configuration(&self.app())
    }

    /// The inbox a span ending here states (`aseity::Ledger::stated_inbox`): the inbox word, or its unsettled form
    /// while a batch is open.
    pub fn inbox(&self) -> Word {
        self.standard.stated_inbox()
    }

    /// The inbox's accumulator over the messages consumed.
    pub fn accumulator(&self) -> Word {
        self.standard.inbox
    }

    /// The wei the machine holds: the sum of its notes' values.
    pub fn held(&self) -> Word {
        self.standard.held
    }

    /// Whether the trees have room for two more slots.
    fn room(&self) -> bool {
        self.count + 2 < CAPACITY
    }

    /// Take two commitment slots, the first for `commitment`, and add the new root to the history.
    fn make(&mut self, commitments: [Word; 2]) {
        for cm in commitments {
            self.commitments.set(self.count as u32, cm);
            self.count += 1;
        }
        let at = (self.count / 2) as u32;
        self.history.set(at, self.commitments.root());
        self.anchors.entry(self.commitments.root()).or_insert(at);
    }

    /// Whether `published` would apply, and why not.
    pub fn check(&self, published: &Published) -> Result<(), Refusal> {
        self.check_holding(published, &self.standard.held)
    }

    /// [`Ledger::check`], the machine holding `held` wei when the transaction pays out.
    fn check_holding(&self, published: &Published, held: &Word) -> Result<(), Refusal> {
        if published.anchor[..16] == [0; 16] || !self.anchors.contains_key(&published.anchor) {
            return Err(Refusal::Anchor);
        }
        if published.nullifiers[0] == published.nullifiers[1] {
            return Err(Refusal::Twice);
        }
        if published
            .nullifiers
            .iter()
            .any(|nf| self.nullifiers.contains(nf))
        {
            return Err(Refusal::Spent);
        }
        // The nullifier tree's two new slots are count + 1 and count + 2.
        if !self.room() {
            return Err(Refusal::Full);
        }
        if published.value != 0
            && (self.standard.outbox.exits() >= aseity::MAX_EXITS
                || aseity::sub(held, &aseity::number(published.value)).is_none())
        {
            return Err(Refusal::Exit);
        }
        Ok(())
    }

    /// Whether the fact entry of first stream `first` and word `word` applies on the machine of `domain`, whose
    /// payments are facts of `program`, and why not: the first reason, in the leaf prover's order, that holds.
    pub fn fact_outcome(&self, domain: &Word, program: &Word, first: &[u8], word: &Word) -> Result<Published, Unapplied> {
        let (published, slot) = read_fact_entry(first).ok_or(Unapplied::Length)?;
        let fact = fact_of(&published.claim(domain), &slot);
        if aseity::fact_word(program, &fact) != *word {
            return Err(Unapplied::Word);
        }
        // The fact program holds the slot to a count, so a word that matches names one.
        let at = u32::from_le_bytes(slot[..4].try_into().unwrap());
        assert!(slot[4..] == [0; 28], "a payment fact names a count for its slot");
        if published.anchor[..16] == [0; 16] {
            return Err(Unapplied::AnchorZero);
        }
        if self.history.leaf(at) != published.anchor {
            return Err(Unapplied::History);
        }
        if !self.room() {
            return Err(Unapplied::Full);
        }
        if self.nullifiers.contains(&published.nullifiers[0]) {
            return Err(Unapplied::FirstSpent);
        }
        if published.nullifiers[0] == published.nullifiers[1] || self.nullifiers.contains(&published.nullifiers[1]) {
            return Err(Unapplied::SecondSpent);
        }
        if published.value != 0
            && (self.standard.outbox.exits() >= aseity::MAX_EXITS
                || aseity::sub(&self.standard.held, &aseity::number(published.value)).is_none())
        {
            return Err(Unapplied::Exit);
        }
        Ok(published)
    }

    /// Consume a fact entry: apply the payment it carries if it applies, and otherwise change nothing but the inbox.
    /// Every fact entry is consumed, whatever it holds: a routed one waits in the queue, which no run passes over.
    pub fn apply_fact(&mut self, domain: &Word, program: &Word, first: &[u8], word: &Word) -> Result<Published, Unapplied> {
        self.apply_fact_hinted(domain, program, first, word, &mut Hints::default())
    }

    /// [`Ledger::apply_fact`], telling `hints` what the standard's guest functions are told.
    pub fn apply_fact_hinted(
        &mut self,
        domain: &Word,
        program: &Word,
        first: &[u8],
        word: &Word,
        hints: &mut Hints,
    ) -> Result<Published, Unapplied> {
        let outcome = self.fact_outcome(domain, program, first, word);
        let x = aseity::h(&coins::flat(first), word);
        self.standard.take(&Entry::Whole, &x, &aseity::FACTED, hints);
        match outcome {
            Ok(published) => {
                self.publish(&published, hints);
                Ok(published)
            }
            Err(Unapplied::Exit) => {
                let published = read_fact_entry(first).unwrap().0;
                let made = self.standard.exit(true, &published.to, &aseity::number(published.value), hints);
                assert!(!made, "a payment refused for its exit makes none");
                Err(Unapplied::Exit)
            }
            Err(why) => Err(why),
        }
    }

    /// Consume a transaction's witnessed message: apply what it published. Changes nothing if it is refused, and a
    /// refused message is one no leaf can consume.
    pub fn apply(&mut self, published: &Published) -> Result<(), Refusal> {
        self.apply_hinted(published, &mut Hints::default())
    }

    /// [`Ledger::apply`], telling `hints` what the standard's guest functions are told.
    pub fn apply_hinted(&mut self, published: &Published, hints: &mut Hints) -> Result<(), Refusal> {
        self.check(published)?;
        self.standard.take(&Entry::Witnessed, &coins::flat(&published.message()), &ZERO, hints);
        self.publish(published, hints);
        Ok(())
    }

    /// The wei the escrow's entry `index` would bring a transaction in, if it is open under the private commitment
    /// `c`.
    pub fn escrowed(&self, c: &Word, index: u64) -> Option<Word> {
        self.standard.escrow.holds(index, c).then(|| self.standard.escrow.entries[index as usize].unwrap().2)
    }

    /// Consume the reveal of the private commitment `c`, a transaction's message: it claims the escrow's entry
    /// `index`, whose wei the purse already holds, and goes into the transaction's balance, and the transaction
    /// applies. The wei it brings in. Changes nothing if that entry is not open under `c`, if the wei is too much for
    /// a note, or if the transaction is refused; then the reveal is one no leaf consumes, and the entry waits for
    /// another, or a cancel.
    pub fn open(&mut self, c: &Word, index: u64, published: &Published, hints: &mut Hints) -> Result<u128, Refusal> {
        let value = self.escrowed(c, index).ok_or(Refusal::NoEntry)?;
        let deposit = note_value(&value).ok_or(Refusal::Deposit)?;
        let held = self.standard.held;
        self.check_holding(published, &held)?;
        self.standard.reveal(&coins::flat(&published.message()), c, index, hints).expect("the escrow holds the entry");
        self.publish(published, hints);
        Ok(deposit)
    }

    /// What a transaction that applies publishes: its nullifiers, its notes and what it pays out.
    fn publish(&mut self, published: &Published, hints: &mut Hints) {
        for (i, nf) in published.nullifiers.iter().enumerate() {
            self.nullifiers.insert(nf, (self.count + 1 + i as u64) as u32);
        }
        self.make(published.commitments);
        let made = self.standard.exit(published.value != 0, &published.to, &aseity::number(published.value), hints);
        assert_eq!(made, published.value != 0, "a transaction that applies pays out what it says");
    }

    /// Replay a fact entry known by its commitment, as a reader that holds its outcome and not its proof does: the
    /// payment it applied (`published`), or none if it applied nothing. What a wallet rebuilds the machine with from an
    /// operator's state, which it checks against the configuration the run reaches.
    pub fn replay_fact(&mut self, commitment: &Word, published: Option<&Published>) {
        let mut hints = Hints::default();
        self.standard.take_committed(&Entry::Whole, commitment, &mut hints);
        if let Some(published) = published {
            self.publish(published, &mut hints);
        }
    }

    /// Consume a message that is not witnessed, queued from L1 or staged whole, on the machine of `domain`.
    pub fn take(&mut self, domain: &Word, entry: Entry, first: &[u8], second: &[u8]) -> Taken {
        self.take_hinted(domain, entry, first, second, &mut Hints::default())
    }

    /// [`Ledger::take`], telling `hints` what the standard's guest functions are told.
    pub fn take_hinted(&mut self, domain: &Word, entry: Entry, first: &[u8], second: &[u8], hints: &mut Hints) -> Taken {
        let commitment = entry.commitment(&coins::flat(first), &coins::flat(second));
        let inner = (first.len() == DEPOSIT_BYTES).then(|| first.try_into().unwrap());
        let escrow = Escrowed::of(first, second);
        self.take_known(domain, entry, &commitment, inner, escrow.as_ref().map(Escrowed::streams), hints)
    }

    /// [`Ledger::take`] of a message known by its commitment, by its first stream only if that is 32 bytes (an inner
    /// commitment), and by its streams' digests and its second stream only if it is the escrow's (a commitment or a
    /// cancel, [`Escrowed`]): what a reader of a run whose long streams are cut short replays.
    pub fn take_known(
        &mut self,
        domain: &Word,
        entry: Entry,
        commitment: &Word,
        inner: Option<&Word>,
        escrow: Option<(&Word, &Word, &[u8])>,
        hints: &mut Hints,
    ) -> Taken {
        assert!(entry != Entry::Witnessed, "a witnessed message is applied");
        let accumulator = self.standard.inbox;
        if let (Entry::Queued { .. }, Some((first, second, stream))) = (entry, escrow) {
            assert_eq!(entry.commitment(first, second), *commitment, "the escrow's streams are the message's");
            let taken = self.standard.take(&entry, first, second, hints);
            self.standard.wei(first, second, stream, &taken, false, hints);
            return Taken::Passed;
        }
        let taken = self.standard.take_committed(&entry, commitment, hints);
        if !taken.paid {
            return Taken::Passed;
        }
        let small = taken.value[..16] == [0; 16];
        if let Some(inner) = inner.filter(|_| small && self.room()) {
            let value = u128::from_be_bytes(taken.value[16..].try_into().unwrap());
            let commitment = note_commitment(inner, value, &deposit_rho(domain, &accumulator));
            let slot = self.count as u32;
            self.make([commitment, ZERO]);
            return Taken::Deposited { commitment, slot };
        }
        let exit = self.standard.outbox.exits();
        let made = self.standard.exit(true, &taken.origin, &taken.value, hints);
        Taken::Refunded { exit: made.then_some(exit) }
    }
}

/// A note being spent: the note, its owner's key, its slot in the commitment tree and the siblings on the slot's way
/// to the anchor (any slot and siblings for a dummy).
#[derive(Clone, Copy, Debug)]
pub struct Spend {
    pub note: Note,
    pub key: SpendingKey,
    pub slot: u32,
    pub path: [Word; DEPTH],
}

impl Spend {
    /// Spend the note in `slot` of `tree`, whose root is to be the anchor.
    pub fn at(note: Note, key: SpendingKey, slot: u32, tree: &Tree) -> Self {
        Self {
            note,
            key,
            slot,
            path: tree.path(slot),
        }
    }

    /// A dummy: a note of value zero under `key`, which spends nothing.
    pub fn dummy(key: SpendingKey, rho: Word) -> Self {
        Self {
            note: Note {
                owner: address(&key),
                value: 0,
                rho,
                rcm: ZERO,
            },
            key,
            slot: 0,
            path: [ZERO; DEPTH],
        }
    }
}

/// A note to be made, as its maker chooses it: its `rho` is the transaction's to derive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output {
    pub owner: Address,
    pub value: u128,
    pub rcm: Word,
}

/// A transaction as its maker knows it.
#[derive(Clone, Copy, Debug)]
pub struct Transaction {
    pub anchor: Word,
    pub spends: [Spend; 2],
    pub outputs: [Note; 2],
    /// The L1 account it pays out to, as a word, and the wei it pays: none if zero.
    pub to: Word,
    pub value: u128,
    pub sealed: Sealed,
    /// The wei it brings in, posted through the vault under its private commitment: zero for one that is not.
    pub deposit: u128,
}

/// Why a transaction cannot be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// A spent note of value above zero is not under the anchor in its slot.
    NotInTree,
    /// The note's owner is not the key's address.
    NotOwner,
    /// The values do not balance.
    Unbalanced,
    /// A note made has another `rho` than the transaction derives.
    Rho,
}

/// The root a leaf and its siblings climb to.
pub fn climb(leaf: &Word, slot: u32, path: &[Word; DEPTH]) -> Word {
    path.iter()
        .enumerate()
        .fold(*leaf, |node, (height, sibling)| {
            if (slot >> height) & 1 == 0 {
                hash(&node, sibling)
            } else {
                hash(sibling, &node)
            }
        })
}

impl Transaction {
    /// The transaction spending `spends` and making `outputs`, each note made with the `rho` it derives, and paying
    /// nothing out.
    pub fn new(anchor: Word, spends: [Spend; 2], outputs: [Output; 2], sealed: Sealed) -> Self {
        Self::paying(anchor, spends, outputs, &[0; 20], 0, sealed)
    }

    /// The same, paying `value` wei out to the L1 account `to`.
    pub fn paying(anchor: Word, spends: [Spend; 2], outputs: [Output; 2], to: &[u8; 20], value: u128, sealed: Sealed) -> Self {
        let nullifiers = spends.map(|s| s.note.nullifier(&s.key));
        let mut index = 0;
        let outputs = outputs.map(|o| {
            index += 1;
            Note {
                owner: o.owner,
                value: o.value,
                rho: output_rho(&nullifiers, index - 1),
                rcm: o.rcm,
            }
        });
        let to = if value == 0 { ZERO } else { aseity::address(to) };
        Self {
            anchor,
            spends,
            outputs,
            to,
            value,
            sealed,
            deposit: 0,
        }
    }

    /// The nullifiers it publishes.
    pub fn nullifiers(&self) -> [Word; 2] {
        self.spends.map(|s| s.note.nullifier(&s.key))
    }

    /// What it publishes.
    pub fn published(&self) -> Published {
        Published {
            anchor: self.anchor,
            nullifiers: self.nullifiers(),
            commitments: self.outputs.map(|n| n.commitment()),
            to: self.to,
            value: self.value,
            sealed: self.sealed,
        }
    }

    /// Whether the transaction is valid: what its proof shows. Whether it applies is the state's affair
    /// ([`Ledger::check`]).
    pub fn check(&self) -> Result<(), Invalid> {
        for s in &self.spends {
            if s.note.owner != address(&s.key) {
                return Err(Invalid::NotOwner);
            }
            if s.note.value > 0 && climb(&s.note.commitment(), s.slot, &s.path) != self.anchor {
                return Err(Invalid::NotInTree);
            }
        }
        // Over the integers: no sum of three values below 2^128 comes near 2^256.
        let sum = |values: &[u128]| values.iter().fold(ZERO, |sum, v| aseity::add(&sum, &aseity::number(*v)));
        let spent = sum(&[self.spends[0].note.value, self.spends[1].note.value, self.deposit]);
        if spent != sum(&[self.outputs[0].value, self.outputs[1].value, self.value]) {
            return Err(Invalid::Unbalanced);
        }
        let nullifiers = self.nullifiers();
        if (0..2).any(|j| self.outputs[j].rho != output_rho(&nullifiers, j as u64)) {
            return Err(Invalid::Rho);
        }
        Ok(())
    }
}

/// The commitment tree: [`DEPTH`] levels over leaves that are zero until written, leaf `i` the `i`-th commitment.
#[derive(Clone)]
pub struct Tree {
    /// The nodes that are not an empty subtree's, by height and index.
    nodes: BTreeMap<(u8, u32), Word>,
    /// The root of an empty subtree of each height.
    empty: [Word; DEPTH + 1],
}

impl Default for Tree {
    fn default() -> Self {
        let mut empty = [ZERO; DEPTH + 1];
        for height in 0..DEPTH {
            empty[height + 1] = hash(&empty[height], &empty[height]);
        }
        Self {
            nodes: BTreeMap::new(),
            empty,
        }
    }
}

impl Tree {
    fn node(&self, height: usize, index: u32) -> Word {
        self.nodes
            .get(&(height as u8, index))
            .copied()
            .unwrap_or(self.empty[height])
    }

    pub fn root(&self) -> Word {
        self.node(DEPTH, 0)
    }

    pub fn leaf(&self, slot: u32) -> Word {
        self.node(0, slot)
    }

    /// The siblings on a slot's way to the root, the lowest first.
    pub fn path(&self, slot: u32) -> [Word; DEPTH] {
        std::array::from_fn(|height| self.node(height, (slot >> height) ^ 1))
    }

    pub fn set(&mut self, slot: u32, leaf: Word) {
        self.nodes.insert((0, slot), leaf);
        let mut index = slot;
        for height in 0..DEPTH {
            index >>= 1;
            let parent = hash(
                &self.node(height, 2 * index),
                &self.node(height, 2 * index + 1),
            );
            self.nodes.insert(((height + 1) as u8, index), parent);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: Word = [0xd0; 32];

    fn word(n: u8) -> Word {
        [n; 32]
    }

    fn output(key: &SpendingKey, value: u128, seed: u8) -> Output {
        Output {
            owner: address(key),
            value,
            rcm: word(seed),
        }
    }

    fn ciphertexts(seed: u8) -> Sealed {
        Sealed {
            note: [seed; NOTE_CIPHERTEXT],
            change: [seed ^ 0xff; CHANGE_CIPHERTEXT],
        }
    }

    fn queued(value: u128) -> Entry {
        Entry::Queued { origin: aseity::address(&[0xee; 20]), value: aseity::number(value) }
    }

    /// A deposit of `value` wei to `key`, hidden by `rcm` of `seed`: the note it makes, and its slot.
    fn deposit(ledger: &mut Ledger, key: SpendingKey, value: u128, seed: u8) -> (Note, u32) {
        let rho = deposit_rho(&DOMAIN, &ledger.accumulator());
        let note = Note { owner: address(&key), value, rho, rcm: word(seed) };
        let Taken::Deposited { commitment, slot } = ledger.take(&DOMAIN, queued(value), &note.inner(), b"") else {
            panic!("a deposit makes a note")
        };
        assert_eq!(commitment, note.commitment());
        (note, slot)
    }

    /// A transaction of two dummies and two notes of nothing, anchored to the ledger's newest root: one that changes
    /// the trees and moves no value.
    fn nothing(ledger: &Ledger, key: SpendingKey, seed: u8) -> Transaction {
        Transaction::new(
            ledger.root(),
            [Spend::dummy(key, word(seed.wrapping_add(100))), Spend::dummy(key, word(seed.wrapping_add(101)))],
            [output(&key, 0, seed), output(&key, 0, seed + 1)],
            ciphertexts(seed),
        )
    }

    /// `from` sends all of `held`, in `slot`, to `to`, anchored to the ledger's newest root.
    fn send(ledger: &Ledger, held: Note, slot: u32, from: SpendingKey, to: SpendingKey, seed: u8) -> Transaction {
        Transaction::new(
            ledger.root(),
            [Spend::at(held, from, slot, &ledger.commitments), Spend::dummy(from, word(seed + 100))],
            [output(&to, held.value, seed), output(&from, 0, seed + 1)],
            ciphertexts(seed),
        )
    }

    #[test]
    fn alice_to_bob_to_carol() {
        let (alice, bob, carol) = (word(1), word(2), word(3));
        let mut ledger = Ledger::default();
        let (note, slot) = deposit(&mut ledger, alice, 100, 10);
        assert_eq!((slot, ledger.count, ledger.held()), (0, 2, aseity::number(100)));
        let to_bob = send(&ledger, note, slot, alice, bob, 20);
        to_bob.check().unwrap();
        ledger.apply(&to_bob.published()).unwrap();
        let to_carol = send(&ledger, to_bob.outputs[0], 2, bob, carol, 30);
        to_carol.check().unwrap();
        ledger.apply(&to_carol.published()).unwrap();
        assert_eq!((ledger.count, ledger.nullifiers.spent()), (6, 4));
        // Bob's note again: its nullifier is in the tree.
        assert_eq!(ledger.check(&to_carol.published()), Err(Refusal::Spent));
        // Bob's key cannot spend Carol's note, and a note under no anchor spends nothing.
        let theft = Transaction {
            spends: [Spend::at(to_carol.outputs[0], bob, 4, &ledger.commitments), Spend::dummy(bob, word(200))],
            ..send(&ledger, to_carol.outputs[0], 4, carol, bob, 40)
        };
        assert_eq!(theft.check(), Err(Invalid::NotOwner));
        let forged = Note { owner: address(&bob), value: 50, rho: word(50), rcm: word(50) };
        let fake = Transaction::new(
            ledger.root(),
            [Spend::at(forged, bob, 1, &ledger.commitments), Spend::dummy(bob, word(201))],
            [output(&bob, 50, 50), output(&bob, 0, 51)],
            ciphertexts(50),
        );
        assert_eq!(fake.check(), Err(Invalid::NotInTree));
    }

    #[test]
    fn deposits_come_in_and_payments_go_out() {
        let (alice, bob) = (word(1), word(2));
        let mut ledger = Ledger::default();
        let (a, a_slot) = deposit(&mut ledger, alice, 70, 10);
        let (b, b_slot) = deposit(&mut ledger, bob, 1 << 100, 11);
        assert_eq!((a_slot, b_slot), (0, 2));
        assert_eq!(ledger.held(), aseity::add(&aseity::number(70), &aseity::number(1 << 100)));
        // The second slot of a deposit stays empty, and each deposit's root is an anchor.
        assert_eq!(ledger.commitments.leaf(1), ZERO);
        assert_eq!(ledger.anchors.len(), 3);
        // Alice pays out 30 of her 70 to an L1 account and keeps 40; the 30 leave through the outbox.
        let out = Transaction::paying(
            ledger.root(),
            [Spend::at(a, alice, a_slot, &ledger.commitments), Spend::dummy(alice, word(150))],
            [output(&alice, 40, 20), output(&alice, 0, 21)],
            &[0xa1; 20],
            30,
            ciphertexts(20),
        );
        out.check().unwrap();
        ledger.apply(&out.published()).unwrap();
        assert_eq!(ledger.standard.outbox.leaves, [aseity::exit_leaf(&aseity::address(&[0xa1; 20]), &aseity::number(30))]);
        assert_eq!(ledger.held(), aseity::add(&aseity::number(40), &aseity::number(1 << 100)));
        // Paying out more than the notes spent is unbalanced, and more than the machine holds is no exit.
        let greedy = Transaction::paying(
            ledger.root(),
            [Spend::at(b, bob, b_slot, &ledger.commitments), Spend::dummy(bob, word(151))],
            [output(&bob, 0, 22), output(&bob, 0, 23)],
            &[0xb0; 20],
            (1 << 100) + 1,
            ciphertexts(22),
        );
        assert_eq!(greedy.check(), Err(Invalid::Unbalanced));
        let mut published = nothing(&ledger, bob, 24).published();
        published.to = aseity::address(&[0xb0; 20]);
        published.value = u128::MAX;
        assert_eq!(ledger.check(&published), Err(Refusal::Exit));
        // Sums are taken over the integers: notes of nearly 2^128 each balance a payment of their sum's share.
        let big = Transaction::paying(
            ledger.root(),
            [Spend::dummy(bob, word(152)), Spend::dummy(bob, word(153))],
            [output(&bob, u128::MAX, 25), output(&bob, 1, 26)],
            &[0; 20],
            0,
            ciphertexts(25),
        );
        assert_eq!(big.check(), Err(Invalid::Unbalanced));
    }

    #[test]
    fn what_is_no_deposit_is_paid_back_or_passed() {
        let mut ledger = Ledger::default();
        let origin = aseity::address(&[0xee; 20]);
        // Wei with a stream that is no inner commitment, and wei of 2^128 or more, go back to their account.
        assert_eq!(ledger.take(&DOMAIN, queued(5), &[7; 33], b""), Taken::Refunded { exit: Some(0) });
        let mut huge = [0u8; 32];
        huge[15] = 1;
        let entry = Entry::Queued { origin, value: huge };
        assert_eq!(ledger.take(&DOMAIN, entry, &[7; 32], b""), Taken::Refunded { exit: Some(1) });
        assert_eq!(ledger.held(), ZERO);
        assert_eq!(ledger.count, 0);
        // A message that brings nothing changes nothing but the inbox, whatever its bytes.
        let before = ledger.clone();
        assert_eq!(ledger.take(&DOMAIN, queued(0), &[7; 32], b""), Taken::Passed);
        assert_eq!(ledger.take(&DOMAIN, Entry::Whole, &[7; 32], b""), Taken::Passed);
        assert_eq!((ledger.count, ledger.app()), (before.count, before.app()));
        assert_ne!(ledger.inbox(), before.inbox());
    }

    #[test]
    fn a_deposits_rho_is_its_own() {
        // Two deposits of one inner commitment and one value make notes of different `rho`, on one machine and on two.
        let key = word(1);
        let mut one = Ledger::default();
        let (first, _) = deposit(&mut one, key, 5, 10);
        let (second, _) = deposit(&mut one, key, 5, 10);
        assert_ne!(first.rho, second.rho);
        assert_ne!(first.nullifier(&key), second.nullifier(&key));
        let elsewhere = deposit_rho(&word(0xd1), &ZERO);
        assert_ne!(first.rho, elsewhere, "every machine's first accumulator is zero; its domain is not");
    }

    #[test]
    fn a_payer_cannot_choose_a_notes_rho() {
        // Faerie gold: two notes to Carol with one `rho` would share a nullifier, and only one could be spent.
        let (alice, carol) = (word(1), word(3));
        let mut ledger = Ledger::default();
        let (note, slot) = deposit(&mut ledger, alice, 100, 10);
        let honest = send(&ledger, note, slot, alice, carol, 20);
        honest.check().unwrap();
        let mut gold = honest;
        gold.outputs[0].rho = word(99);
        assert_eq!(gold.check(), Err(Invalid::Rho));
        // The two notes a transaction makes differ in `rho`, and so do two transactions' notes.
        let other = send(&ledger, note, slot, alice, carol, 30);
        let rhos = [honest.outputs[0].rho, honest.outputs[1].rho, other.outputs[0].rho];
        assert!(rhos[0] != rhos[1] && rhos[0] != rhos[2]);
        // The value hides under `rcm`: the same note with another `rcm` commits otherwise.
        let mut hidden = honest.outputs[0];
        hidden.rcm = word(77);
        assert_ne!(hidden.commitment(), honest.outputs[0].commitment());
    }

    #[test]
    fn the_claim_binds_the_ciphertexts_and_the_payment() {
        let published = nothing(&Ledger::default(), word(1), 10).published();
        let mut swapped = published;
        swapped.sealed.note[500] ^= 1;
        assert_ne!(published.claim(&word(7)), swapped.claim(&word(7)));
        let mut swapped = published;
        swapped.sealed.change[40] ^= 1;
        assert_ne!(published.claim(&word(7)), swapped.claim(&word(7)));
        let mut swapped = published;
        swapped.to[31] ^= 1;
        assert_ne!(published.claim(&word(7)), swapped.claim(&word(7)));
        let mut swapped = published;
        swapped.value = 1;
        assert_ne!(published.claim(&word(7)), swapped.claim(&word(7)));
    }

    #[test]
    fn transactions_on_one_anchor_apply_one_after_another() {
        let (alice, bob) = (word(1), word(2));
        let mut ledger = Ledger::default();
        let (alices, a_slot) = deposit(&mut ledger, alice, 100, 10);
        let (bobs, b_slot) = deposit(&mut ledger, bob, 100, 12);
        // Both are made against the same root; the second applies after the first has moved the tree.
        let anchored = ledger.clone();
        let from_alice = send(&anchored, alices, a_slot, alice, bob, 20);
        let from_bob = send(&anchored, bobs, b_slot, bob, alice, 30);
        ledger.apply(&from_alice.published()).unwrap();
        ledger.apply(&from_bob.published()).unwrap();
        // An anchor however old still applies: thirty transactions later, Bob spends against the same root.
        for i in 0..30 {
            ledger.apply(&nothing(&ledger, word(9), 60 + 2 * i as u8).published()).unwrap();
        }
        let late = send(&anchored, from_alice.outputs[1], 4, bob, alice, 140);
        let late = Transaction { spends: [Spend::dummy(bob, word(150)), late.spends[1]], ..late };
        assert_eq!(late.anchor, anchored.root());
        ledger.apply(&late.published()).unwrap();
        // A word that was never a root is refused, and so is the zero word.
        for anchor in [word(77), ZERO] {
            let mut published = nothing(&ledger, alice, 200).published();
            published.anchor = anchor;
            assert_eq!(ledger.check(&published), Err(Refusal::Anchor));
        }
    }

    /// The nullifiers, as words a test picks: a leaf applies whatever words a transaction published.
    fn published_with(ledger: &Ledger, nullifiers: [Word; 2], rho: u8) -> Published {
        Published { nullifiers, ..nothing(ledger, word(1), rho).published() }
    }

    #[test]
    fn nullifiers_are_kept_whole_and_in_order() {
        let mut ledger = Ledger::default();
        let nf = |bytes: &[(usize, u8)]| {
            let mut w = word(0x40);
            for &(at, b) in bytes {
                w[at] = b;
            }
            w
        };
        // Pairs sharing their first eight bytes, their first sixteen, all but a low byte of the first half, and all but
        // a high one: each apply, so no nullifier can take another's place. A deposit between them leaves two slots
        // of the nullifier tree unwritten.
        let all = [
            [nf(&[(31, 1)]), nf(&[(31, 2)])],
            [nf(&[(16, 3)]), nf(&[(17, 3)])],
            [nf(&[(0, 9)]), nf(&[(15, 9)])],
            [nf(&[(8, 1)]), nf(&[(7, 1)])],
        ];
        for (i, pair) in all.iter().enumerate() {
            ledger.apply(&published_with(&ledger, *pair, 10 + 2 * i as u8)).unwrap();
            if i == 1 {
                deposit(&mut ledger, word(2), 9, 90);
            }
        }
        assert_eq!(ledger.nullifiers.spent(), 8);
        assert!(!ledger.nullifiers.leaves.contains_key(&5) && !ledger.nullifiers.leaves.contains_key(&6));
        let leaves: Vec<NullifierLeaf> = ledger.nullifiers.leaves.values().copied().collect();
        let mut values: Vec<(u128, u128)> = leaves.iter().map(|l| order(&l.value)).collect();
        values.sort();
        // The list runs through every value in order, from the head, and ends at zero.
        let mut at = ZERO;
        for value in &values[1..] {
            let leaf = leaves.iter().find(|l| l.value == at).unwrap();
            assert_eq!(order(&leaf.next), *value);
            at = leaf.next;
        }
        assert_eq!(leaves.iter().find(|l| l.value == at).unwrap().next, ZERO);
        // A spent nullifier, the same twice, and the head are refused.
        assert_eq!(ledger.check(&published_with(&ledger, [all[1][0], word(5)], 40)), Err(Refusal::Spent));
        assert_eq!(ledger.check(&published_with(&ledger, [word(5), word(5)], 41)), Err(Refusal::Twice));
        assert_eq!(ledger.check(&published_with(&ledger, [ZERO, word(5)], 42)), Err(Refusal::Spent));
        assert_eq!(order(&nf(&[(15, 1)])).0, 0x01404040_40404040_40404040_40404040);
    }

    #[test]
    fn a_transaction_travels_witnessed() {
        let published = nothing(&Ledger::default(), word(1), 10).published();
        let message = published.message();
        assert_eq!(message.len(), MESSAGE_BYTES);
        assert_eq!(Published::from_message(&message), Some(published));
        assert_eq!(Published::from_message(&message[1..]), None);
        let mut ledger = Ledger::default();
        ledger.apply(&published).unwrap();
        assert_eq!(ledger.accumulator(), hash(&ZERO, &witnessed_commitment(&message)));
        // The same bytes posted change nothing but the accumulator, and with wei they are paid back.
        let before = ledger.clone();
        assert_eq!(ledger.take(&DOMAIN, queued(0), &message, &[]), Taken::Passed);
        assert_eq!(ledger.take(&DOMAIN, queued(3), &message, &[]), Taken::Refunded { exit: Some(0) });
        assert_eq!((ledger.count, ledger.app()), (before.count, before.app()));
        // A claim is of its machine.
        assert_ne!(published.claim(&word(7)), published.claim(&word(8)));
    }
}
