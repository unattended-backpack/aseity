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
//! A spending key is 32 secret bytes; its address is `keccak256(key | "shld/key")`. A note is an address, a value
//! below 2^32, 32 bytes `rho` that make its nullifier unique, and 32 bytes `rcm` its maker chooses at random, which
//! hide what the commitment commits to. Its commitment is `keccak256(address | value | rho | rcm | "shld/not")` and
//! its nullifier `keccak256(key | rho | "shld/nul")`, which only the key's holder can compute. Numbers and tags are
//! cells: sixteen bytes, little-endian.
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
//! - The commitment tree: a tree of depth 32, whose leaf `i` is the `i`-th commitment made. `count` is how many have
//!   been; a commitment is never removed.
//! - The nullifier tree: an indexed tree of depth 32, the spent notes' nullifiers as a list sorted by value
//!   ([`Ledger::nullifiers`]). Its leaf `0` is the list's head, the zero word; leaf `i` above it is the `i`-th
//!   nullifier written. A leaf is `keccak256(value | next | "shld/nfl")`, where `next` is the least value in the
//!   list above `value`, or zero if there is none; a slot not yet written is zero. A nullifier is ordered as the
//!   number its first sixteen bytes are (little-endian), then the number its last sixteen are.
//! - `supply`, the coins minted so far.
//! - The inbox's accumulator over every message the machine has consumed.
//! - The history: a tree of depth 32 whose leaf `i` is the commitment tree's root after the `i`-th transaction, leaf
//!   `0` the empty tree's root. Every transaction adds two commitments and one root, so the history holds
//!   `count / 2 + 1` roots.
//!
//! The configuration is the hash of all of them ([`Ledger::config`]).
//!
//! # Transactions
//!
//! A transaction spends two notes and makes two. It names an anchor, any root the commitment tree has had, and each spent
//! note is in the tree under that root or has value zero (a dummy, which proves nothing about the tree). The values
//! balance: the two spent and [`MINT`] if the transaction mints, against the two made. A mint raises `supply` by
//! [`MINT`], so mints are public; everything else a transaction knows is not.
//!
//! A transaction publishes its anchor, its two nullifiers, its two commitments and whether it mints ([`Published`]).
//! Its proof makes one claim: the hash of the machine's domain and the published data ([`Published::claim`]). The
//! proof depends on no state but the anchor, so it is made once and stays good while its notes are unspent:
//! transactions need not wait on one another, and none expires.
//!
//! # Messages
//!
//! Every message a leaf consumes has exactly one outcome.
//!
//! - A witnessed message whose first stream is a transaction's published data ([`Published::message`]), and whose
//!   witness, kept off chain, is the transaction's proof, is applied ([`Ledger::apply`]): its anchor must be in the
//!   history (and its first cell not zero, which no root's is but with odds of 2^-128), its nullifiers absent from
//!   the list and apart, the trees must have room and the supply stay below 2^32. A leaf that
//!   consumes it names its claim, and the hub settles that leaf only beside a proof of the claim. A witnessed
//!   message that fails any of this, or whose proof is not to be had, cannot be consumed at all: an operator leaves
//!   it out, as the hub lets it leave out any message that was not queued on L1.
//! - A whole message, whatever its bytes, changes nothing but the accumulator ([`Ledger::pass`]). Every message
//!   queued on L1 is whole, so none can stop the machine; a shielded transaction never travels that way. A leaf
//!   passing a message proves it whole by opening its commitment: the second half is a stream's digest, never the
//!   witnessed message's (the tag, then a zero cell), so no transaction's message can be passed.
//!
//! The leaf has no choice to make: what it consumes, it consumes the one way. What an operator does choose is what
//! to consume, as for every machine of the hub.

use coins::{accumulate, cell, hash, witnessed_commitment};
use std::collections::BTreeMap;

pub use coins::{Word, ZERO};

/// The depth of the commitment tree.
pub const DEPTH: usize = 32;
/// What a mint makes.
pub const MINT: u32 = 100;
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

/// A note: `value` coins for `owner`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    pub owner: Address,
    pub value: u32,
    pub rho: Word,
    pub rcm: Word,
}

impl Note {
    pub fn commitment(&self) -> Word {
        hash_cells(&[
            &self.owner,
            &cell(self.value.into()),
            &self.rho,
            &self.rcm,
            &cell(TAG_NOTE),
        ])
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
    pub leaves: Vec<NullifierLeaf>,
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
            leaves: vec![head],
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

    /// The slot of the leaf `nullifier` would go after: the greatest value in the list below it (the head's, `0`, for
    /// the zero word, which has none).
    pub fn low(&self, nullifier: &Word) -> u32 {
        self.by_order
            .range(..order(nullifier))
            .next_back()
            .map_or(0, |(_, slot)| *slot)
    }

    /// Write `nullifier`, which must not be in the list, and return what the write read.
    pub fn insert(&mut self, nullifier: &Word) -> Insertion {
        assert!(!self.contains(nullifier), "a nullifier is written once");
        let low_slot = self.low(nullifier);
        let low = self.leaves[low_slot as usize];
        let low_path = self.tree.path(low_slot);
        let slot = self.leaves.len() as u32;
        self.leaves[low_slot as usize].next = *nullifier;
        self.tree
            .set(low_slot, self.leaves[low_slot as usize].hash());
        let path = self.tree.path(slot);
        let leaf = NullifierLeaf {
            value: *nullifier,
            next: low.next,
        };
        self.tree.set(slot, leaf.hash());
        self.leaves.push(leaf);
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
    pub mint: bool,
    /// The notes made, each encrypted to its owner.
    pub sealed: Sealed,
}

/// Where a transaction's message holds the note ciphertexts: after the anchor, two nullifiers, two commitments and
/// a cell for the mint.
pub const CIPHERTEXTS_AT: usize = 176;
/// The bytes of a transaction's message.
pub const MESSAGE_BYTES: usize = CIPHERTEXTS_AT + NOTE_CIPHERTEXT + CHANGE_CIPHERTEXT;

impl Published {
    /// The first stream of the witnessed message a transaction travels as: the anchor, the nullifiers, the
    /// commitments, a cell that is one for a mint, then the note's ciphertext and the change's.
    pub fn message(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MESSAGE_BYTES);
        for word in [&self.anchor]
            .into_iter()
            .chain(&self.nullifiers)
            .chain(&self.commitments)
        {
            bytes.extend_from_slice(word);
        }
        bytes.extend_from_slice(&cell(self.mint.into()));
        bytes.extend_from_slice(&self.sealed.note);
        bytes.extend_from_slice(&self.sealed.change);
        bytes
    }

    /// What a witnessed message's first stream publishes, if it is a transaction's.
    pub fn from_message(first: &[u8]) -> Option<Self> {
        if first.len() != MESSAGE_BYTES
            || first[160] > 1
            || first[161..CIPHERTEXTS_AT].iter().any(|b| *b != 0)
        {
            return None;
        }
        let word = |i: usize| -> Word { first[32 * i..32 * i + 32].try_into().unwrap() };
        let change_at = CIPHERTEXTS_AT + NOTE_CIPHERTEXT;
        Some(Self {
            anchor: word(0),
            nullifiers: [word(1), word(2)],
            commitments: [word(3), word(4)],
            mint: first[160] == 1,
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
    /// The supply would pass 2^32.
    Supply,
}

/// The machine's state.
#[derive(Clone)]
pub struct Ledger {
    pub commitments: Tree,
    pub count: u64,
    pub nullifiers: NullifierTree,
    pub supply: u64,
    /// The inbox's accumulator over the messages consumed.
    pub inbox: Word,
    /// Every root the commitment tree has had, leaf `i` its root after the `i`-th transaction.
    pub history: Tree,
    /// The slot of each root in the history.
    pub anchors: BTreeMap<Word, u32>,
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
            supply: 0,
            inbox: ZERO,
            history,
            anchors,
        }
    }
}

impl Ledger {
    /// The commitment tree's root now: the anchor a transaction made now names.
    pub fn root(&self) -> Word {
        self.commitments.root()
    }

    /// The configuration's hash: the two trees' roots, `count`, `supply`, the inbox's accumulator and the history's
    /// root.
    pub fn config(&self) -> Word {
        let (cm, nf) = (self.commitments.root(), self.nullifiers.root());
        keccak256::hash(
            &[
                &cm[..],
                &cell(self.count),
                &nf,
                &cell(self.supply),
                &self.inbox,
                &self.history.root(),
                &cell(TAG_CONFIG),
            ]
            .concat(),
        )
    }

    /// Whether `published` would apply, and why not.
    pub fn check(&self, published: &Published) -> Result<(), Refusal> {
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
        if self.count + 2 >= CAPACITY {
            return Err(Refusal::Full);
        }
        if self.supply + if published.mint { u64::from(MINT) } else { 0 } >= 1 << 32 {
            return Err(Refusal::Supply);
        }
        Ok(())
    }

    /// Consume a transaction's witnessed message: apply what it published. Changes nothing if it is refused, and a
    /// refused message is one no leaf can consume.
    pub fn apply(&mut self, published: &Published) -> Result<(), Refusal> {
        self.check(published)?;
        for nf in &published.nullifiers {
            self.nullifiers.insert(nf);
        }
        for cm in published.commitments {
            self.commitments.set(self.count as u32, cm);
            self.count += 1;
        }
        if published.mint {
            self.supply += u64::from(MINT);
        }
        let at = (self.count / 2) as u32;
        self.history.set(at, self.commitments.root());
        self.anchors.entry(self.commitments.root()).or_insert(at);
        self.inbox = hash(&self.inbox, &published.commitment());
        Ok(())
    }

    /// Consume a whole message, which changes nothing but the accumulator.
    pub fn pass(&mut self, first: &[u8], second: &[u8]) {
        self.inbox = accumulate(&self.inbox, first, second);
    }

    /// Consume a whole message known by its commitment alone, as [`Ledger::pass`] does.
    pub fn pass_committed(&mut self, commitment: &Word) {
        self.inbox = hash(&self.inbox, commitment);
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
    pub value: u32,
    pub rcm: Word,
}

/// A transaction as its maker knows it.
#[derive(Clone, Copy, Debug)]
pub struct Transaction {
    pub anchor: Word,
    pub spends: [Spend; 2],
    pub outputs: [Note; 2],
    pub mint: bool,
    pub sealed: Sealed,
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
    /// The transaction spending `spends` and making `outputs`, each note made with the `rho` it derives.
    pub fn new(
        anchor: Word,
        spends: [Spend; 2],
        outputs: [Output; 2],
        mint: bool,
        sealed: Sealed,
    ) -> Self {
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
        Self {
            anchor,
            spends,
            outputs,
            mint,
            sealed,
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
            mint: self.mint,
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
        let value = |n: &Note| u64::from(n.value);
        let mint = if self.mint { u64::from(MINT) } else { 0 };
        let spent: u64 = self.spends.iter().map(|s| value(&s.note)).sum::<u64>() + mint;
        if spent != self.outputs.iter().map(value).sum::<u64>() {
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

    fn word(n: u8) -> Word {
        [n; 32]
    }

    fn output(key: &SpendingKey, value: u32, seed: u8) -> Output {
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

    /// A mint of [`MINT`] to `key`, anchored to the ledger's newest root.
    fn mint(ledger: &Ledger, key: SpendingKey, seed: u8) -> Transaction {
        Transaction::new(
            ledger.root(),
            [
                Spend::dummy(key, word(seed + 100)),
                Spend::dummy(key, word(seed + 101)),
            ],
            [output(&key, MINT, seed), output(&key, 0, seed + 1)],
            true,
            ciphertexts(seed),
        )
    }

    /// `from` sends all of `held`, in `slot`, to `to`, anchored to the ledger's newest root.
    fn send(
        ledger: &Ledger,
        held: Note,
        slot: u32,
        from: SpendingKey,
        to: SpendingKey,
        seed: u8,
    ) -> Transaction {
        Transaction::new(
            ledger.root(),
            [
                Spend::at(held, from, slot, &ledger.commitments),
                Spend::dummy(from, word(seed + 100)),
            ],
            [output(&to, held.value, seed), output(&from, 0, seed + 1)],
            false,
            ciphertexts(seed),
        )
    }

    #[test]
    fn alice_to_bob_to_carol() {
        let (alice, bob, carol) = (word(1), word(2), word(3));
        let mut ledger = Ledger::default();
        let minted = mint(&ledger, alice, 10);
        minted.check().unwrap();
        ledger.apply(&minted.published()).unwrap();
        assert_eq!((ledger.count, ledger.supply), (2, u64::from(MINT)));
        let to_bob = send(&ledger, minted.outputs[0], 0, alice, bob, 20);
        to_bob.check().unwrap();
        ledger.apply(&to_bob.published()).unwrap();
        let to_carol = send(&ledger, to_bob.outputs[0], 2, bob, carol, 30);
        to_carol.check().unwrap();
        ledger.apply(&to_carol.published()).unwrap();
        assert_eq!(ledger.count, 6);
        // Bob's note again: its nullifier is in the tree.
        assert_eq!(ledger.check(&to_carol.published()), Err(Refusal::Spent));
        // Bob's key cannot spend Carol's note, and a note under no anchor spends nothing.
        let theft = Transaction {
            spends: [
                Spend::at(to_carol.outputs[0], bob, 4, &ledger.commitments),
                Spend::dummy(bob, word(200)),
            ],
            ..send(&ledger, to_carol.outputs[0], 4, carol, bob, 40)
        };
        assert_eq!(theft.check(), Err(Invalid::NotOwner));
        let forged = Note {
            owner: address(&bob),
            value: 50,
            rho: word(50),
            rcm: word(50),
        };
        let fake = Transaction::new(
            ledger.root(),
            [
                Spend::at(forged, bob, 1, &ledger.commitments),
                Spend::dummy(bob, word(201)),
            ],
            [output(&bob, 50, 50), output(&bob, 0, 51)],
            false,
            ciphertexts(50),
        );
        assert_eq!(fake.check(), Err(Invalid::NotInTree));
    }

    #[test]
    fn a_payer_cannot_choose_a_notes_rho() {
        // Faerie gold: two notes to Carol with one `rho` would share a nullifier, and only one could be spent.
        let (alice, carol) = (word(1), word(3));
        let mut ledger = Ledger::default();
        let minted = mint(&ledger, alice, 10);
        ledger.apply(&minted.published()).unwrap();
        let honest = send(&ledger, minted.outputs[0], 0, alice, carol, 20);
        honest.check().unwrap();
        let mut gold = honest;
        gold.outputs[0].rho = word(99);
        assert_eq!(gold.check(), Err(Invalid::Rho));
        // The two notes a transaction makes differ in `rho`, and so do two transactions' notes.
        let other = send(&ledger, minted.outputs[0], 0, alice, carol, 30);
        let rhos = [
            honest.outputs[0].rho,
            honest.outputs[1].rho,
            other.outputs[0].rho,
        ];
        assert!(rhos[0] != rhos[1] && rhos[0] != rhos[2]);
        // The value hides under `rcm`: the same note with another `rcm` commits otherwise.
        let mut hidden = honest.outputs[0];
        hidden.rcm = word(77);
        assert_ne!(hidden.commitment(), honest.outputs[0].commitment());
    }

    #[test]
    fn the_claim_binds_the_ciphertexts() {
        let published = mint(&Ledger::default(), word(1), 10).published();
        let mut swapped = published;
        swapped.sealed.note[500] ^= 1;
        assert_ne!(published.claim(&word(7)), swapped.claim(&word(7)));
        let mut swapped = published;
        swapped.sealed.change[40] ^= 1;
        assert_ne!(published.claim(&word(7)), swapped.claim(&word(7)));
        // The mint's cell holds the mint alone.
        let mut bad = published.message();
        bad[170] = 1;
        assert_eq!(Published::from_message(&bad), None);
    }

    #[test]
    fn transactions_on_one_anchor_apply_one_after_another() {
        let (alice, bob) = (word(1), word(2));
        let mut ledger = Ledger::default();
        for (key, rho) in [(alice, 10), (bob, 12)] {
            ledger.apply(&mint(&ledger, key, rho).published()).unwrap();
        }
        // Both are made against the same root; the second applies after the first has moved the tree.
        let anchored = ledger.clone();
        let (alices, bobs) = (mint(&Ledger::default(), alice, 10).outputs[0], {
            let mut after = Ledger::default();
            after.apply(&mint(&after, alice, 10).published()).unwrap();
            mint(&after, bob, 12).outputs[0]
        });
        let from_alice = send(&anchored, alices, 0, alice, bob, 20);
        let from_bob = send(&anchored, bobs, 2, bob, alice, 30);
        ledger.apply(&from_alice.published()).unwrap();
        ledger.apply(&from_bob.published()).unwrap();
        // An anchor however old still applies: thirty transactions later, Bob spends against the same root.
        for i in 0..30 {
            ledger
                .apply(&mint(&ledger, word(9), 60 + 2 * i as u8).published())
                .unwrap();
        }
        let late = send(&anchored, from_alice.outputs[1], 4, bob, alice, 140);
        let late = Transaction {
            spends: [Spend::dummy(bob, word(150)), late.spends[1]],
            ..late
        };
        assert_eq!(late.anchor, anchored.root());
        ledger.apply(&late.published()).unwrap();
        // A word that was never a root is refused, and so is the zero word.
        for anchor in [word(77), ZERO] {
            let mut published = mint(&ledger, alice, 200).published();
            published.anchor = anchor;
            assert_eq!(ledger.check(&published), Err(Refusal::Anchor));
        }
    }

    /// The nullifiers, as words a test picks: a leaf applies whatever words a transaction published.
    fn published_with(ledger: &Ledger, nullifiers: [Word; 2], rho: u8) -> Published {
        Published {
            nullifiers,
            ..mint(ledger, word(1), rho).published()
        }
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
        // a high one: each apply, so no nullifier can take another's place.
        let all = [
            [nf(&[(31, 1)]), nf(&[(31, 2)])],
            [nf(&[(16, 3)]), nf(&[(17, 3)])],
            [nf(&[(0, 9)]), nf(&[(15, 9)])],
            [nf(&[(8, 1)]), nf(&[(7, 1)])],
        ];
        for (i, pair) in all.iter().enumerate() {
            ledger
                .apply(&published_with(&ledger, *pair, 10 + 2 * i as u8))
                .unwrap();
        }
        let mut values: Vec<(u128, u128)> = ledger
            .nullifiers
            .leaves
            .iter()
            .map(|l| order(&l.value))
            .collect();
        values.sort();
        // The list runs through every value in order, from the head, and ends at zero.
        let mut at = ZERO;
        for value in &values[1..] {
            let leaf = ledger
                .nullifiers
                .leaves
                .iter()
                .find(|l| l.value == at)
                .unwrap();
            assert_eq!(order(&leaf.next), *value);
            at = leaf.next;
        }
        assert_eq!(
            ledger
                .nullifiers
                .leaves
                .iter()
                .find(|l| l.value == at)
                .unwrap()
                .next,
            ZERO
        );
        // A spent nullifier, the same twice, and the head are refused.
        assert_eq!(
            ledger.check(&published_with(&ledger, [all[1][0], word(5)], 40)),
            Err(Refusal::Spent)
        );
        assert_eq!(
            ledger.check(&published_with(&ledger, [word(5), word(5)], 41)),
            Err(Refusal::Twice)
        );
        assert_eq!(
            ledger.check(&published_with(&ledger, [ZERO, word(5)], 42)),
            Err(Refusal::Spent)
        );
        assert_eq!(
            order(&nf(&[(15, 1)])).0,
            0x01404040_40404040_40404040_40404040
        );
    }

    #[test]
    fn a_whole_message_passes_and_a_transaction_travels_witnessed() {
        let key = word(1);
        let published = mint(&Ledger::default(), key, 10).published();
        let message = published.message();
        assert_eq!(message.len(), MESSAGE_BYTES);
        assert_eq!(Published::from_message(&message), Some(published));
        let mut bad = message.clone();
        bad[160] = 2;
        assert_eq!(Published::from_message(&bad), None);
        let mut ledger = Ledger::default();
        ledger.apply(&published).unwrap();
        assert_eq!(ledger.inbox, hash(&ZERO, &witnessed_commitment(&message)));
        // The same bytes posted whole change nothing but the accumulator.
        let before = ledger.clone();
        ledger.pass(&message, &[]);
        assert_eq!((ledger.count, ledger.supply), (before.count, before.supply));
        assert_eq!(ledger.commitments.root(), before.commitments.root());
        assert_eq!(ledger.inbox, accumulate(&before.inbox, &message, &[]));
        // A claim is of its machine.
        assert_ne!(published.claim(&word(7)), published.claim(&word(8)));
    }
}
