//! The shielded coins app, as executable Rust: toy coins held as notes, spent by tag, in transactions whose every
//! secret a zero-knowledge proof hides.
//!
//! This is the specification. The guests (`crates/shieldedapp/guests`) prove the same rules: a spend's credential,
//! made in zero knowledge by whoever holds its secrets and posted as an entry of a batch (`docs/posted-standard.md`);
//! an opened transaction's proof, which reveals a private commitment through the vault; and a leaf, made by anyone,
//! which consumes one message of the machine's inbox. An observer rebuilds the same state from what each settled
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
//! - The history: a tree of depth 32 whose leaf `i` records the `i`-th accepted batch's end on this machine:
//!   `keccak256(root | expiry | "shld/his")` ([`history_leaf`]), the commitment tree's root after the batch's last
//!   entry and the expiry a spend anchored there carries, the batch's epoch plus the lifetime `E`.
//!
//! The kind's word is the hash of the commitment tree's root, `count`, the history's root and how many it records
//! ([`Ledger::app`]); the configuration is the standard's envelope around it ([`Ledger::config`]).
//!
//! # Transactions
//!
//! A transaction spends two notes and makes two. It names an anchor, a batch end the history records, and each spent
//! note is in the tree under that root or has value zero (a dummy, whose `rho` its maker draws at random). The values
//! balance: the two spent against the two made, the value it pays out to an L1 account it names (none if zero), and
//! for an opened transaction the wei its reveal brings in. What it pays out is public; everything else is not.
//!
//! A spend travels as an entry of a batch ([`Transaction::entry`]): kind [`SPEND`], its payload the transaction's
//! message ([`Published::message`]), its credential's outputs the standard's, with the two tags and the anchor's
//! expiry. A spend applies only if its anchor's record is at the slot it names with its expiry: so a spend is good
//! for `E` epochs after the batch it anchors to, and a reproof after that is linkable to it only through its notes.
//!
//! # Messages
//!
//! Every message a leaf consumes has exactly one outcome.
//!
//! - A batch's marker and its entries: the standard opens and closes the batch, reads each entry, and refuses what
//!   it refuses (`aseity::Refusal`); a spend it takes applies unless the kind refuses it ([`Unapplied`]), and either
//!   way the leaf proves the outcome. At the batch's last entry the history records its end.
//! - The reveal of a private commitment through the vault, an opened transaction's message ([`Ledger::open`]).
//! - A queued message that brings wei is a deposit if its first stream is 32 bytes, an inner commitment: the machine
//!   makes the note of that inner commitment, of the wei it brought, with the `rho` of the inbox's accumulator before
//!   it ([`deposit_rho`]), in the next two slots (the second left empty). Any other message that brings wei, a value
//!   of 2^128 or more, or a deposit the trees have no room for, is paid back to its account.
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
/// `rho`, a reserve fact's, an opened transaction's claim, and a history leaf end with them.
pub const TAG_KEY: u64 = u64::from_le_bytes(*b"shld/key");
pub const TAG_NOTE: u64 = u64::from_le_bytes(*b"shld/not");
pub const TAG_CONFIG: u64 = u64::from_le_bytes(*b"shld/cfg");
pub const TAG_RHO: u64 = u64::from_le_bytes(*b"shld/rho");
pub const TAG_INNER: u64 = u64::from_le_bytes(*b"shld/inr");
pub const TAG_DEPOSIT: u64 = u64::from_le_bytes(*b"shld/dep");
pub const TAG_RESERVE: u64 = u64::from_le_bytes(*b"shld/rsv");
pub const TAG_OPENED: u64 = u64::from_le_bytes(*b"shld/opn");
pub const TAG_HISTORY: u64 = u64::from_le_bytes(*b"shld/his");
/// The bytes of a deposit's first stream: the inner commitment of the note it makes.
pub const DEPOSIT_BYTES: usize = 32;
/// The kind of a spend's entry.
pub const SPEND: u64 = 1;
/// The machine's rules for posted batches: epochs of 2^10 seconds, a lifetime of eight, anchors.
pub const RULES: Rules = Rules { epoch_log: 10, life: 8, anchored: true };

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

/// Where a machine is: the chain, the hub and the machine's index, which every tag and the machine's domain name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub chain: u64,
    pub hub: [u8; 20],
    pub machine: u64,
}

impl Place {
    /// The machine's domain, as the hub derives it: `H(H(chain, hub), machine)`.
    pub fn domain(&self) -> Word {
        let (posted_number, posted_address) = (aseity::posted::number, aseity::posted::address);
        hash(&hash(&posted_number(self.chain), &posted_address(&self.hub)), &posted_number(self.machine))
    }

    /// The tag of `key` and `x`: the standard's, of this machine.
    pub fn tag(&self, key: &SpendingKey, x: &Word) -> Word {
        aseity::posted::credential_tag(self.chain, &self.hub, self.machine, key, x)
    }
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

/// A history leaf: the record of a batch end at commitment root `root`, a spend anchored there carrying `expiry`.
pub fn history_leaf(root: &Word, expiry: u64) -> Word {
    hash_cells(&[root, &cell(expiry), &cell(TAG_HISTORY)])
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

impl Published {
    /// The transaction's message: the anchor, its slot as a number, the tags, the commitments, the account paid and
    /// the value's cell, then the note's ciphertext and the change's. A spend's payload, and a reveal's first stream.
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

    /// The claim of the transaction posted through the vault under the commitment `c`, bringing `deposit` wei into
    /// its balance, on the machine of `domain`: the hash of the domain, the message's digest, `c`, the deposit's
    /// cell and its tag. Its proof derives `c` from the digest and a blind its maker keeps.
    pub fn opened_claim(&self, domain: &Word, c: &Word, deposit: u128) -> Word {
        hash_cells(&[domain, &coins::flat(&self.message()), c, &value_cell(deposit), &cell(TAG_OPENED)])
    }

    /// The commitment the transaction is posted through the vault under, hidden by `blind`.
    pub fn private_commitment(&self, blind: &Word) -> Word {
        aseity::private_commitment(&coins::flat(&self.message()), blind)
    }
}

/// Why a reveal does not apply: no leaf consumes it, and the escrow's entry waits for another or a cancel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The history records no batch end of the anchor at the slot it names.
    Anchor,
    /// A tag is spent, or is zero (the list's head).
    Spent,
    /// The two tags are one.
    Twice,
    /// The trees, or the spent list, have no room for two more.
    Full,
    /// What it pays out cannot go into the outbox: the outbox is full, or the machine holds less.
    Exit,
    /// The commitment it opens holds more wei than a note's value can.
    Deposit,
    /// A reveal of a commitment the escrow holds no entry of.
    NoEntry,
}

/// Why a spend the standard takes does not apply: the kind's reasons, which its leaf proves, in the order the leaf's
/// prover looks for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unapplied {
    /// The entry is of another kind than a spend.
    Kind,
    /// Its payload is not of a transaction's length.
    Length,
    /// Its slot word is not a number below 2^32.
    Slot,
    /// The history's leaf at its slot is not the record of its anchor with its expiry.
    History,
    /// The commitment tree has no room for two more.
    Full,
    /// What it pays out cannot go into the outbox.
    Exit,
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
    /// Why the kind refused a spend the standard took.
    pub unapplied: Option<Unapplied>,
    /// The transaction it applied.
    pub applied: Option<Published>,
}

/// What a message that is not an entry or a reveal did.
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
#[derive(Clone, Default)]
pub struct Ledger {
    pub commitments: Tree,
    pub count: u64,
    /// The batch ends recorded, leaf `i` the `i`-th accepted batch's.
    pub history: Tree,
    /// Each record's root and expiry, by slot.
    pub records: Vec<(Word, u64)>,
    /// The standard's part: the inbox, the wei held, the outbox, the spent tags and the batch cursor.
    pub standard: aseity::Ledger,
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

    /// The newest batch end a transaction can anchor to: its root, its slot and the expiry a spend anchored there
    /// carries.
    pub fn anchor(&self) -> Option<(Word, u32, u64)> {
        self.records.last().map(|&(root, expiry)| (root, self.records.len() as u32 - 1, expiry))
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
    pub fn take_marker(&mut self, batch: &Word, e_m: &Word, time: u64, verdict: Verdict, hints: &mut Hints) {
        self.standard.take_marker(batch, e_m, time, verdict, &RULES, hints);
    }

    /// Why the kind refuses `entry`, which the standard takes: the first reason, in the leaf prover's order.
    pub fn unapplied(&self, entry: &aseity::posted::Entry) -> Option<Unapplied> {
        if entry.kind != SPEND {
            return Some(Unapplied::Kind);
        }
        if entry.payload.len() != MESSAGE_BYTES {
            return Some(Unapplied::Length);
        }
        let Some(published) = Published::from_message(&entry.payload) else { return Some(Unapplied::Slot) };
        let expiry = aseity::posted::Outputs::read(&entry.outputs).expect("the standard takes it, so it reads").expiry;
        if self.history.leaf(published.slot) != history_leaf(&published.anchor, expiry) {
            return Some(Unapplied::History);
        }
        if !self.room() {
            return Some(Unapplied::Full);
        }
        if !self.pays(published.value, &self.standard.held) {
            return Some(Unapplied::Exit);
        }
        None
    }

    /// Consume `entry`, the open batch's next: the standard reads it and spends its tags if it applies, which a spend
    /// does unless the standard or the kind refuses it; at the batch's last entry the history records its end.
    pub fn take_entry(&mut self, entry: &aseity::posted::Entry, hints: &mut Hints) -> Consumed {
        let refused = self.standard.refusal(entry, &RULES);
        let unapplied = if refused.is_none() { self.unapplied(entry) } else { None };
        let standard = self.standard.take_entry(entry, &RULES, refused.is_none() && unapplied.is_none(), hints);
        let applied = standard.applied.then(|| Published::from_message(&entry.payload).unwrap());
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

    /// Record the batch that just closed: the root now, and the expiry a spend anchored here carries.
    fn record(&mut self) {
        let expiry = self.standard.end + RULES.life;
        self.history.set(self.records.len() as u32, history_leaf(&self.root(), expiry));
        self.records.push((self.root(), expiry));
    }

    /// The wei the escrow's entry `index` would bring a transaction in, if it is open under the private commitment
    /// `c`.
    pub fn escrowed(&self, c: &Word, index: u64) -> Option<Word> {
        self.standard.escrow.holds(index, c).then(|| self.standard.escrow.entries[index as usize].unwrap().2)
    }

    /// Whether the opened transaction `published` would apply, the machine holding `held` wei: its anchor recorded at
    /// its slot (whatever its expiry: the vault's lane has no clock), its tags apart and unspent, room, its exit.
    fn check_reveal(&self, published: &Published, held: &Word) -> Result<(), Refusal> {
        if self.records.get(published.slot as usize).map(|r| r.0) != Some(published.anchor) {
            return Err(Refusal::Anchor);
        }
        if published.tags[0] == published.tags[1] {
            return Err(Refusal::Twice);
        }
        if published.tags.iter().any(|t| self.standard.tags.contains(t)) {
            return Err(Refusal::Spent);
        }
        if !self.room() || self.standard.tags.slots() + 2 > aseity::MAX_SLOTS {
            return Err(Refusal::Full);
        }
        if !self.pays(published.value, held) {
            return Err(Refusal::Exit);
        }
        Ok(())
    }

    /// Consume the reveal of the private commitment `c`, an opened transaction's message: it claims the escrow's entry
    /// `index`, whose wei the purse already holds and goes into the transaction's balance, and the transaction
    /// applies, its tags spent. The wei it brings in. Changes nothing if that entry is not open under `c`, if the wei
    /// is too much for a note, or if the transaction is refused; then no leaf consumes the reveal.
    pub fn open(&mut self, c: &Word, index: u64, published: &Published, hints: &mut Hints) -> Result<u128, Refusal> {
        let value = self.escrowed(c, index).ok_or(Refusal::NoEntry)?;
        let deposit = note_value(&value).ok_or(Refusal::Deposit)?;
        self.check_reveal(published, &self.standard.held)?;
        self.standard.reveal(&coins::flat(&published.message()), c, index, hints).expect("the escrow holds the entry");
        for tag in &published.tags {
            self.standard.spend_tag(tag, hints);
        }
        self.make(published.commitments);
        let made = self.standard.exit(published.value != 0, &published.to, &aseity::number(published.value), hints);
        assert_eq!(made, published.value != 0, "a reveal that applies pays out what it says");
        Ok(deposit)
    }

    /// Consume a message that is not an entry or a reveal, queued from L1 or staged whole, on the machine of
    /// `domain`.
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
        assert!(!matches!(entry, Entry::Witnessed | Entry::Reveal { .. }), "a reveal is opened");
        assert!(!matches!(entry, Entry::Fact { .. }), "no leaf consumes a fact entry: a shielded payment is a posted entry");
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
    /// The batch end it anchors to: its root, its history slot and the expiry a spend anchored there carries.
    pub anchor: Word,
    pub slot: u32,
    pub expiry: u64,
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
    /// An opened transaction's second input is worth something (plan v4, decision 15).
    SecondInput,
}

/// The root a leaf and its siblings climb to.
pub fn climb(leaf: &Word, slot: u32, path: &[Word; DEPTH]) -> Word {
    path.iter().enumerate().fold(*leaf, |node, (height, sibling)| {
        if (slot >> height) & 1 == 0 { hash(&node, sibling) } else { hash(sibling, &node) }
    })
}

/// The batch end a transaction anchors to: its root, its history slot and the expiry a spend anchored there carries.
pub type Anchor = (Word, u32, u64);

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
        let (anchor, slot, expiry) = anchor;
        Self { place, anchor, slot, expiry, spends, outputs, to, value, sealed, deposit: 0 }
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

    /// Its credential's outputs: the message's hash, the machine's place, the anchor's expiry and the two tags.
    pub fn outputs(&self) -> aseity::posted::Outputs {
        aseity::posted::Outputs {
            msg_hash: keccak256::hash(&self.published().message()),
            chain: self.place.chain,
            hub: self.place.hub,
            machine: self.place.machine,
            expiry: self.expiry,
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

    /// Whether it is valid as an opened transaction, posted through the vault: valid, and its second input worth
    /// nothing.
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
