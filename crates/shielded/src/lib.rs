//! The shielded coins app, as executable Rust: toy coins held as notes, spent by tag, in transactions whose every
//! secret a zero-knowledge proof hides.
//!
//! This is the specification. The guests (`crates/shieldedapp/guests`) prove the same rules: the credentials of a
//! spend and of a reveal, each made in zero knowledge by whoever holds its secrets and posted as an entry of a batch
//! (`docs/posted-standard.md`); and a leaf, made by anyone, which consumes one message of the machine's inbox. An observer rebuilds the same state from what each settled
//! leaf consumed, with this very code.
//!
//! # Keys and notes
//!
//! A spending key is 32 secret bytes; its address is `keccak256(key | "shld/key")`. A note is an address, a value in
//! wei below 2^128, 32 bytes `rho` that make its tag unique, and 32 bytes `rcm` its maker chooses at random, which
//! hide what the commitment commits to. The note's inner commitment is `keccak256(address | rcm | "shld/inr")`, its
//! commitment `keccak256(inner | value | rho | "shld/not")`. Its tag, which spends it, is the standard's
//! `H("hub/tag" | chain | hub | machine | key | rho)` ([`Note::tag`], plan v4's P1): of its one machine, and only the
//! key's holder can compute it. A tag or a count is a cell: sixteen bytes, little-endian. A value is the cell the
//! machine standard (`aseity`) hands over: the low sixteen bytes of the `uint256` word, big-endian ([`value_cell`]).
//!
//! A note's `rho` is no one's choice: the transaction that makes it derives it from the tags it spends,
//! `keccak256(tag 0 | tag 1 | index | "shld/rho")` ([`output_rho`]). Tags are never spent twice, so no two notes
//! share a `rho`, and no two notes of one owner share a tag: a payer cannot hand a payee two notes of which only one
//! can be spent. The `rho` of a note is public, so the commitment's secrecy rests on `rcm`.
//!
//! # Note ciphertexts
//!
//! Each note made travels encrypted to its owner beside the transaction. The first note (the payment) takes
//! [`NOTE_CIPHERTEXT`] bytes: an ML-KEM encapsulation to its owner's encryption key, then the note's value and `rcm`
//! under the key it encapsulates. The second note is the maker's own change, sealed in [`CHANGE_CIPHERTEXT`] bytes
//! under a key its maker derives from its spending key and the note's commitment (`crates/shieldedwallet`). The
//! ciphertexts are part of the transaction's message, which its proof binds, so no one can swap them between the
//! payer and the chain.
//!
//! # State
//!
//! - The commitment tree: a tree of depth 32, whose leaf `i` is the `i`-th commitment made, or zero. `count` is how
//!   many slots have been taken; a commitment is never removed.
//! - The spent tags: the standard's list (`aseity::Tags`, the ledger's cells 12 to 14), which the standard writes
//!   when an entry applies.
//! - The history: a tree of depth 32 whose leaves record the roots a spend may anchor to, `keccak256(root |
//!   "shld/his")` ([`history_leaf`]): leaf 0 the empty tree's, at genesis; then, in order, the root after each
//!   deposit and after each accepted batch's last entry on this machine. So a fresh machine has an anchor, and a
//!   deposited note is under one at once: no batch need end before a spend.
//!
//! The kind's word is the hash of the commitment tree's root, `count`, the history's root and how many it records
//! ([`Ledger::app`]); the configuration is the standard's envelope around it ([`Ledger::config`]).
//!
//! # Transactions
//!
//! A transaction spends two notes and makes two. It names an anchor, a batch end the history records, and each spent
//! note is in the tree under that root or has value zero (a dummy, whose `rho` its maker draws at random). The values
//! balance: the two spent against the two made, the value it pays out to an L1 account it names (none if zero), and
//! for a reveal the wei its commitment escrowed. What it pays out is public; everything else is not.
//!
//! A spend travels as an entry of a batch ([`Transaction::entry`]): kind [`SPEND`], its payload the transaction's
//! message ([`Published::message`]), its credential's outputs the standard's, with the two tags. A spend applies
//! only if its anchor's record is at the slot it names. Any batch end the history records stays an anchor, and
//! nothing expires: a wallet anchors to the newest, so its spends look alike, and cancels a spend it handed over by
//! spending the same note in another, whose batch comes first.
//!
//! # The private lane
//!
//! A transaction can bring in wei without showing who paid it in. Its maker posts a commitment through the vault,
//! `c = H(flat(message) | blind | "pcs/priv")` holding the wei, which the standard escrows. Later, the reveal travels
//! as an entry of a batch ([`Transaction::reveal_entry`]): kind [`REVEAL`], its payload the message, then `c`, the
//! number of the escrow's entry it claims and the wei it brings in ([`Reveal`]), its credential the spend's with the
//! commitment opened and its second input worth nothing. It applies as a spend does, and claims the escrow's entry,
//! which must be open under `c` holding that wei; otherwise it is refused, and the entry waits for another reveal or
//! its poster's cancel.
//!
//! # Messages
//!
//! Every message a leaf consumes has exactly one outcome.
//!
//! - A batch's marker and its entries: the standard opens and closes the batch, reads each entry, and refuses what
//!   it refuses (`aseity::Refusal`); a spend it takes applies unless the kind refuses it ([`Unapplied`]), and either
//!   way the leaf proves the outcome. At the batch's last entry the history records its end.
//! - A queued message that brings wei is a deposit if its first stream is 32 bytes, an inner commitment: the machine
//!   makes two notes of that inner commitment in the next two slots, the wei it brought split between them, the
//!   first the larger half ([`deposit_values`]), each with its own `rho` from the inbox's accumulator before it
//!   ([`deposit_rhos`]). So one deposit is two notes, which two spends can each spend at once, in one batch. Any
//!   other message that brings wei, a value of 2^128 or more, or a deposit the trees have no room for, is paid back
//!   to its account.
//! - Any other message changes nothing but the inbox ([`Ledger::take`]).

use aseity::posted::Verdict;
use aseity::{Entry, Hints, Rules};
use coins::{cell, hash};

pub use coins::{Word, ZERO};

/// The depth of the commitment tree and of the history.
pub const DEPTH: usize = 32;
/// The slots of the commitment tree and of the history.
pub const CAPACITY: u64 = 1 << DEPTH;
/// The tags: an address's preimage, a note's, a configuration's, an output's `rho`, an inner commitment's, a deposit's
/// `rho`, a reserve fact's, and a history leaf end with them.
pub const TAG_KEY: u64 = u64::from_le_bytes(*b"shld/key");
pub const TAG_NOTE: u64 = u64::from_le_bytes(*b"shld/not");
pub const TAG_CONFIG: u64 = u64::from_le_bytes(*b"shld/cfg");
pub const TAG_RHO: u64 = u64::from_le_bytes(*b"shld/rho");
pub const TAG_INNER: u64 = u64::from_le_bytes(*b"shld/inr");
pub const TAG_DEPOSIT: u64 = u64::from_le_bytes(*b"shld/dep");
pub const TAG_RESERVE: u64 = u64::from_le_bytes(*b"shld/rsv");
pub const TAG_HISTORY: u64 = u64::from_le_bytes(*b"shld/his");
/// The bytes of a deposit's first stream: the inner commitment of the note it makes.
pub const DEPOSIT_BYTES: usize = 32;
/// The kind of a spend's entry.
pub const SPEND: u64 = 1;
/// The kind of a reveal's entry: an opened transaction claiming the escrow's entry of its commitment.
pub const REVEAL: u64 = 2;
/// The machine's rules for posted batches: tags are spent.
pub const RULES: Rules = Rules { repeatable: false };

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

/// The commitment tree and the history: the standard's sparse tree.
pub type Tree = aseity::Sparse;

fn hash_cells(parts: &[&[u8]]) -> Word {
    keccak256::hash(&parts.concat())
}

/// Where a machine is: the standard's (`aseity::posted::Place`).
pub use aseity::posted::Place;

/// The address of a spending key.
pub fn address(key: &SpendingKey) -> Address {
    hash_cells(&[key, &cell(TAG_KEY)])
}

/// A value as a cell: the low sixteen bytes of its `uint256` word, big-endian.
pub fn value_cell(value: u128) -> [u8; 16] {
    value.to_be_bytes()
}

/// The tag a reserve fact publishes for the note of `key` and `rho` and the reader's `payload`: the same for one note
/// under one payload, unlinkable across payloads, and of nothing the chain ever shows (the note's own tag, which a
/// spend publishes, would name the note once spent).
pub fn reserve_tag(key: &SpendingKey, rho: &Word, payload: &Word) -> Word {
    hash_cells(&[key, rho, payload, &cell(TAG_RESERVE)])
}

/// What a reserve fact states of a configuration of the machine of `domain`: for `payload`, a note worth at least
/// `floor` wei is held unspent, and its tag is `tag`. The domain is the machine whose spent tags the note's was shown
/// absent from, which a reader checks is the machine it reads.
pub fn reserve_statement(payload: &Word, floor: u128, tag: &Word, domain: &Word) -> Word {
    hash_cells(&[payload, &value_cell(floor), tag, domain, &cell(TAG_RESERVE)])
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

/// The values of the two notes a deposit of `value` wei makes: the larger half first, so nothing is lost to rounding.
pub fn deposit_values(value: u128) -> [u128; 2] {
    let half = value / 2;
    [value - half, half]
}

/// The `rho` of each of the two notes a deposit makes ([`deposit_values`]): the first [`deposit_rho`], the second the
/// same with its index, `keccak256(domain | accumulator | 1 | "shld/dep")`. Each note has its own, so its own tag.
pub fn deposit_rhos(domain: &Word, accumulator: &Word) -> [Word; 2] {
    [deposit_rho(domain, accumulator), hash_cells(&[domain, accumulator, &cell(1), &cell(TAG_DEPOSIT)])]
}

/// A history leaf: the record of a batch end at commitment root `root`.
pub fn history_leaf(root: &Word) -> Word {
    hash_cells(&[root, &cell(TAG_HISTORY)])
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

    /// The note's tag on the machine at `place`, which only `key`'s holder can compute.
    pub fn tag(&self, key: &SpendingKey, place: &Place) -> Word {
        place.tag(key, &self.rho)
    }
}

/// The `rho` of note `index` (0 or 1) that a transaction spending `tags` makes.
pub fn output_rho(tags: &[Word; 2], index: u64) -> Word {
    hash_cells(&[&tags[0], &tags[1], &cell(index), &cell(TAG_RHO)])
}

/// What a transaction publishes: all an observer needs to follow the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Published {
    pub anchor: Word,
    /// The history slot of the anchor's record.
    pub slot: u32,
    pub tags: [Word; 2],
    pub commitments: [Word; 2],
    /// The L1 account it pays out to, as a word, and the wei it pays: none if zero.
    pub to: Word,
    pub value: u128,
    /// The notes made, each encrypted to its owner.
    pub sealed: Sealed,
}

/// Where a transaction's message holds the note ciphertexts: after the anchor, its slot's word, two tags, two
/// commitments, the account it pays out to and the value's cell.
pub const CIPHERTEXTS_AT: usize = 240;
/// The bytes of a transaction's message.
pub const MESSAGE_BYTES: usize = CIPHERTEXTS_AT + NOTE_CIPHERTEXT + CHANGE_CIPHERTEXT;
/// The bytes of a reveal's payload: the message, then three words.
pub const REVEAL_BYTES: usize = MESSAGE_BYTES + 96;

/// A reveal's payload after the transaction's message: the private commitment `c` it opens, the number of the
/// escrow's entry it claims as a uint256 word, and the wei it brings in as one. The words are as posted: the number
/// may name no entry, and the wei may be more than a note holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reveal {
    pub c: Word,
    pub index: Word,
    pub deposit: Word,
}

impl Reveal {
    /// The payload of a reveal of `published` with these words.
    pub fn payload(&self, published: &Published) -> Vec<u8> {
        [published.message(), self.c.to_vec(), self.index.to_vec(), self.deposit.to_vec()].concat()
    }

    /// The words of a reveal's payload, if it is of a reveal's length.
    pub fn read(payload: &[u8]) -> Option<Self> {
        if payload.len() != REVEAL_BYTES {
            return None;
        }
        let word = |i: usize| -> Word { payload[MESSAGE_BYTES + 32 * i..MESSAGE_BYTES + 32 * i + 32].try_into().unwrap() };
        Some(Self { c: word(0), index: word(1), deposit: word(2) })
    }
}

impl Published {
    /// The transaction's message: the anchor, its slot as a number, the tags, the commitments, the account paid and
    /// the value's cell, then the note's ciphertext and the change's. A spend's payload, and the head of a reveal's.
    pub fn message(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MESSAGE_BYTES);
        let slot = aseity::posted::number(self.slot.into());
        for word in [&self.anchor, &slot].into_iter().chain(&self.tags).chain(&self.commitments).chain([&self.to]) {
            bytes.extend_from_slice(word);
        }
        bytes.extend_from_slice(&value_cell(self.value));
        bytes.extend_from_slice(&self.sealed.note);
        bytes.extend_from_slice(&self.sealed.change);
        bytes
    }

    /// What a message publishes, if it is a transaction's: of its length, and its slot a number below 2^32.
    pub fn from_message(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != MESSAGE_BYTES {
            return None;
        }
        let word = |i: usize| -> Word { bytes[32 * i..32 * i + 32].try_into().unwrap() };
        let slot = aseity::word_small(&word(1), 32)?;
        let change_at = CIPHERTEXTS_AT + NOTE_CIPHERTEXT;
        Some(Self {
            anchor: word(0),
            slot: slot as u32,
            tags: [word(2), word(3)],
            commitments: [word(4), word(5)],
            to: word(6),
            value: u128::from_be_bytes(bytes[224..240].try_into().unwrap()),
            sealed: Sealed {
                note: bytes[CIPHERTEXTS_AT..change_at].try_into().unwrap(),
                change: bytes[change_at..].try_into().unwrap(),
            },
        })
    }

    /// The commitment the transaction is posted through the vault under, hidden by `blind`.
    pub fn private_commitment(&self, blind: &Word) -> Word {
        aseity::private_commitment(&coins::flat(&self.message()), blind)
    }
}

/// Why a spend or a reveal the standard takes does not apply: the kind's reasons, which its leaf proves, in the order
/// the leaf's prover looks for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unapplied {
    /// The entry is of neither kind.
    Kind,
    /// Its payload is not of its kind's length.
    Length,
    /// Its slot word is not a number below 2^32.
    Slot,
    /// The history's leaf at its slot is not the record of its anchor.
    History,
    /// The commitment tree has no room for two more.
    Full,
    /// What it pays out cannot go into the outbox.
    Exit,
    /// A reveal's entry number is not a number below 2^32.
    Index,
    /// The escrow's entry a reveal names is not open under its commitment holding the wei it brings in.
    Escrow,
}

impl Unapplied {
    /// The reason's number in the leaf (`sh_refuse`), as a power of the generator.
    pub fn number(self) -> u64 {
        self as u64
    }
}

/// What consuming an entry came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Consumed {
    /// What the standard decided, and whether the batch closed.
    pub standard: aseity::Consumed,
    /// Why the kind refused a spend or a reveal the standard took.
    pub unapplied: Option<Unapplied>,
    /// The transaction it applied.
    pub applied: Option<Published>,
}

/// What a queued message did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// It brought wei and made the two notes of these commitments, in this slot and the next ([`deposit_values`]).
    Deposited { commitments: [Word; 2], slot: u32 },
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
    /// The anchors recorded: the genesis root, then each deposit's and each accepted batch end's, in order.
    pub history: Tree,
    /// Each record's root, by slot.
    pub records: Vec<Word>,
    /// The standard's part: the inbox, the wei held, the outbox, the spent tags and the batch cursor.
    pub standard: aseity::Ledger,
}

impl Default for Ledger {
    /// A machine at genesis: the empty tree, recorded as the first anchor.
    fn default() -> Self {
        let mut ledger = Self {
            commitments: Tree::default(),
            count: 0,
            history: Tree::default(),
            records: Vec::new(),
            standard: aseity::Ledger::default(),
        };
        ledger.record();
        ledger
    }
}

impl Ledger {
    /// The commitment tree's root now.
    pub fn root(&self) -> Word {
        self.commitments.root()
    }

    /// The kind's word: the commitment tree's root, `count`, the history's root and how many it records.
    pub fn app(&self) -> Word {
        let (cm, history) = (self.commitments.root(), self.history.root());
        hash_cells(&[&cm, &cell(self.count), &history, &cell(self.records.len() as u64), &cell(TAG_CONFIG)])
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

    /// The newest anchor a transaction can name: its root and its slot.
    pub fn anchor(&self) -> Option<Anchor> {
        self.records.last().map(|&root| (root, self.records.len() as u32 - 1))
    }

    /// Whether the commitment tree has room for two more slots.
    fn room(&self) -> bool {
        self.count + 2 < CAPACITY
    }

    /// Take two commitment slots.
    fn make(&mut self, commitments: [Word; 2]) {
        for cm in commitments {
            self.commitments.set(self.count as u32, cm);
            self.count += 1;
        }
    }

    /// Whether what `value` pays out can go into the outbox, the machine holding `held` wei.
    fn pays(&self, value: u128, held: &Word) -> bool {
        value == 0
            || (self.standard.outbox.exits() < aseity::MAX_EXITS && aseity::sub(held, &aseity::number(value)).is_some())
    }

    /// Take a batch's marker for this machine.
    pub fn take_marker(&mut self, batch: &Word, e_m: &Word, verdict: Verdict, hints: &mut Hints) {
        self.standard.take_marker(batch, e_m, verdict, hints);
    }

    /// Why the kind refuses `entry`, which the standard takes: the first reason, in the leaf prover's order.
    pub fn unapplied(&self, entry: &aseity::posted::Entry) -> Option<Unapplied> {
        if entry.kind != SPEND && entry.kind != REVEAL {
            return Some(Unapplied::Kind);
        }
        let length = if entry.kind == SPEND { MESSAGE_BYTES } else { REVEAL_BYTES };
        if entry.payload.len() != length {
            return Some(Unapplied::Length);
        }
        let Some(published) = Published::from_message(&entry.payload[..MESSAGE_BYTES]) else {
            return Some(Unapplied::Slot);
        };
        if self.history.leaf(published.slot) != history_leaf(&published.anchor) {
            return Some(Unapplied::History);
        }
        if !self.room() {
            return Some(Unapplied::Full);
        }
        if !self.pays(published.value, &self.standard.held) {
            return Some(Unapplied::Exit);
        }
        if let Some(reveal) = Reveal::read(&entry.payload).filter(|_| entry.kind == REVEAL) {
            let Some(index) = aseity::word_index(&reveal.index) else { return Some(Unapplied::Index) };
            if !self.standard.escrows(&reveal.c, index, &reveal.deposit) {
                return Some(Unapplied::Escrow);
            }
        }
        None
    }

    /// Consume `entry`, the open batch's next: the standard reads it and spends its tags if it applies, which a spend
    /// or a reveal does unless the standard or the kind refuses it, a reveal claiming its escrow's entry; at the
    /// batch's last entry the history records its end.
    pub fn take_entry(&mut self, entry: &aseity::posted::Entry, hints: &mut Hints) -> Consumed {
        let refused = self.standard.refusal(entry, &RULES);
        let unapplied = if refused.is_none() { self.unapplied(entry) } else { None };
        let standard = self.standard.take_entry(entry, &RULES, refused.is_none() && unapplied.is_none(), hints);
        let applied = standard.applied.then(|| Published::from_message(&entry.payload[..MESSAGE_BYTES]).unwrap());
        if let (true, Some(reveal)) = (applied.is_some() && entry.kind == REVEAL, Reveal::read(&entry.payload)) {
            let index = aseity::word_index(&reveal.index).expect("a reveal that applies names an entry");
            self.standard.claim(&reveal.c, index, hints).expect("a reveal that applies claims its entry");
        }
        if let Some(published) = &applied {
            self.make(published.commitments);
            let made = self.standard.exit(published.value != 0, &published.to, &aseity::number(published.value), hints);
            assert_eq!(made, published.value != 0, "a spend that applies pays out what it says");
        }
        if standard.closed {
            self.record();
        }
        Consumed { standard, unapplied, applied }
    }

    /// Record the root now as an anchor: at genesis, after a deposit, and when a batch closes.
    fn record(&mut self) {
        self.history.set(self.records.len() as u32, history_leaf(&self.root()));
        self.records.push(self.root());
    }

    /// The wei the escrow's entry `index` would bring a transaction in, if it is open under the private commitment
    /// `c`.
    pub fn escrowed(&self, c: &Word, index: u64) -> Option<Word> {
        self.standard.escrow.holds(index, c).then(|| self.standard.escrow.entries[index as usize].unwrap().2)
    }

    /// Consume a queued message, posted through the vault, on the machine of `domain`.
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
        let accumulator = self.standard.inbox;
        if let Some((first, second, stream)) = escrow {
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
            let (values, rhos) = (deposit_values(value), deposit_rhos(domain, &accumulator));
            let commitments = [0, 1].map(|k| note_commitment(inner, values[k], &rhos[k]));
            let slot = self.count as u32;
            self.make(commitments);
            self.record();
            return Taken::Deposited { commitments, slot };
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
        Self { note, key, slot, path: tree.path(slot) }
    }

    /// A dummy: a note of value zero under `key`, of a `rho` its maker draws at random, which spends nothing.
    pub fn dummy(key: SpendingKey, rho: Word) -> Self {
        Self { note: Note { owner: address(&key), value: 0, rho, rcm: ZERO }, key, slot: 0, path: [ZERO; DEPTH] }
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
    /// The machine it is for.
    pub place: Place,
    /// The batch end it anchors to: its root and its history slot.
    pub anchor: Word,
    pub slot: u32,
    pub spends: [Spend; 2],
    pub outputs: [Note; 2],
    /// The L1 account it pays out to, as a word, and the wei it pays: none if zero.
    pub to: Word,
    pub value: u128,
    pub sealed: Sealed,
    /// The wei it brings in, posted through the vault under its private commitment: zero for a spend.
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
    /// A reveal's second input is worth something (plan v4, decision 15).
    SecondInput,
}

/// The root a leaf and its siblings climb to.
pub fn climb(leaf: &Word, slot: u32, path: &[Word; DEPTH]) -> Word {
    path.iter().enumerate().fold(*leaf, |node, (height, sibling)| {
        if (slot >> height) & 1 == 0 { hash(&node, sibling) } else { hash(sibling, &node) }
    })
}

/// The batch end a transaction anchors to: its root and its history slot.
pub type Anchor = (Word, u32);

impl Transaction {
    /// The transaction for the machine at `place` anchored at `anchor`, spending `spends` and making `outputs`, each
    /// note made with the `rho` it derives, and paying `value` wei out to the L1 account `to` (none if zero).
    pub fn new(
        place: Place,
        anchor: Anchor,
        spends: [Spend; 2],
        outputs: [Output; 2],
        to: &[u8; 20],
        value: u128,
        sealed: Sealed,
    ) -> Self {
        let tags = spends.map(|s| s.note.tag(&s.key, &place));
        let mut index = 0;
        let outputs = outputs.map(|o| {
            index += 1;
            Note { owner: o.owner, value: o.value, rho: output_rho(&tags, index - 1), rcm: o.rcm }
        });
        let to = if value == 0 { ZERO } else { aseity::address(to) };
        let (anchor, slot) = anchor;
        Self { place, anchor, slot, spends, outputs, to, value, sealed, deposit: 0 }
    }

    /// The tags it spends.
    pub fn tags(&self) -> [Word; 2] {
        self.spends.map(|s| s.note.tag(&s.key, &self.place))
    }

    /// What it publishes.
    pub fn published(&self) -> Published {
        Published {
            anchor: self.anchor,
            slot: self.slot,
            tags: self.tags(),
            commitments: self.outputs.map(|n| n.commitment()),
            to: self.to,
            value: self.value,
            sealed: self.sealed,
        }
    }

    /// Its credential's outputs: the message's hash, the machine's place and the two tags.
    pub fn outputs(&self) -> aseity::posted::Outputs {
        aseity::posted::Outputs {
            msg_hash: keccak256::hash(&self.published().message()),
            chain: self.place.chain,
            hub: self.place.hub,
            machine: self.place.machine,
            tags: self.tags().to_vec(),
            key: None,
        }
    }

    /// The entry the spend travels as, its credential a proof of `pid`.
    pub fn entry(&self, pid: &Word) -> aseity::posted::Entry {
        aseity::posted::Entry {
            machine: self.place.machine,
            kind: SPEND,
            pid: *pid,
            outputs: self.outputs().bytes(),
            payload: self.published().message(),
        }
    }

    /// The reveal it travels as, opening its private commitment under `blind` and claiming the escrow's entry
    /// `index`, which holds its deposit.
    pub fn reveal(&self, blind: &Word, index: u64) -> Reveal {
        Reveal {
            c: self.published().private_commitment(blind),
            index: aseity::index_word(index),
            deposit: aseity::number(self.deposit),
        }
    }

    /// A reveal's credential's outputs: as a spend's, of the reveal's payload.
    pub fn reveal_outputs(&self, reveal: &Reveal) -> aseity::posted::Outputs {
        aseity::posted::Outputs { msg_hash: keccak256::hash(&reveal.payload(&self.published())), ..self.outputs() }
    }

    /// The entry a reveal travels as, its credential a proof of `pid`.
    pub fn reveal_entry(&self, pid: &Word, reveal: &Reveal) -> aseity::posted::Entry {
        aseity::posted::Entry {
            machine: self.place.machine,
            kind: REVEAL,
            pid: *pid,
            outputs: self.reveal_outputs(reveal).bytes(),
            payload: reveal.payload(&self.published()),
        }
    }

    /// Whether the transaction is valid: what its proof shows. Whether it applies is the state's affair.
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
        let tags = self.tags();
        if (0..2).any(|j| self.outputs[j].rho != output_rho(&tags, j as u64)) {
            return Err(Invalid::Rho);
        }
        Ok(())
    }

    /// Whether it is valid as a reveal: valid, and its second input worth nothing.
    pub fn check_opened(&self) -> Result<(), Invalid> {
        self.check()?;
        if self.spends[1].note.value != 0 {
            return Err(Invalid::SecondInput);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
