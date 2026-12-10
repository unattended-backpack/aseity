//! The shielded coins app, as executable Rust: toy coins held as notes, spent by nullifier, in transactions whose
//! every secret a zero-knowledge leaf hides.
//!
//! This is the specification. The guest (`crates/shieldedapp/guests/shielded.py`) proves the same transition, and an
//! observer rebuilds the same state from what each transaction publishes, with this very code.
//!
//! # Keys and notes
//!
//! A spending key is 32 secret bytes; its address is `keccak256(key | "shld/key")`. A note is an address, a value
//! below 2^32 and 32 bytes `rho` its maker chooses at random. Its commitment is
//! `keccak256(address | value | rho | "shld/not")` and its nullifier `keccak256(key | rho | "shld/nul")`, which
//! only the key's holder can compute. Numbers and tags are cells: sixteen bytes, little-endian.
//!
//! # State
//!
//! - The commitment tree: `coins`' tree of depth 32, whose leaf `i` is the `i`-th commitment made. `count` is how
//!   many have been; a commitment is never removed.
//! - The nullifier tree: a sparse tree of depth 64 whose leaf at a nullifier's first eight bytes (little-endian) is
//!   the nullifier once its note is spent, and zero before.
//! - `supply`, the coins minted so far.
//!
//! The configuration is the two roots, `count` and `supply`, hashed.
//!
//! # Transactions
//!
//! A transaction spends two notes and makes two. Each spent note is in the commitment tree, or has value zero (a
//! dummy, which proves nothing about the tree); its nullifier must be absent from the nullifier tree and is
//! written there. The values balance: the two spent and [`MINT`] if the transaction mints, against the two made.
//! A mint raises `supply` by [`MINT`], so mints are public; everything else a transaction knows is not.
//!
//! A transaction publishes its two nullifiers, its two commitments and whether it mints ([`Published`]), posted to
//! the machine's inbox as one message ([`Published::message`]), and its proof shows that the configuration they lead
//! to is the one the published data rebuilds and that the message it consumes is that data. A transaction is proven
//! against one configuration, so transactions apply one at a time: a proof made against a state that has since
//! moved is made again. Its message does not depend on the state, so it is posted first and proven when its turn
//! comes.
//!
//! The configuration holds the inbox's accumulator: every message the machine has consumed. Anyone can post, so a
//! message may be one no transaction stands behind; the machine skips it ([`Ledger::skip`]), moving the accumulator
//! and nothing else. A skip needs no secret. An observer applies a message that applies and skips one that does not;
//! a settled step that skipped a message that applies shows it in its configuration.

use coins::{accumulate, cell, hash};
use std::collections::BTreeMap;

pub use coins::{Word, ZERO};

/// The depth of the commitment tree.
pub const DEPTH: usize = 32;

/// What a mint makes.
pub const MINT: u32 = 100;
/// The depth of the nullifier tree.
pub const NF_DEPTH: usize = 64;
/// The slots of the commitment tree.
pub const CAPACITY: u64 = 1 << DEPTH;
/// The tags: an address's preimage, a note's, a nullifier's and a configuration's end with them.
pub const TAG_KEY: u64 = u64::from_le_bytes(*b"shld/key");
pub const TAG_NOTE: u64 = u64::from_le_bytes(*b"shld/not");
pub const TAG_NULLIFIER: u64 = u64::from_le_bytes(*b"shld/nul");
pub const TAG_CONFIG: u64 = u64::from_le_bytes(*b"shld/cfg");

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
}

impl Note {
    pub fn commitment(&self) -> Word {
        hash_cells(&[
            &self.owner,
            &cell(self.value.into()),
            &self.rho,
            &cell(TAG_NOTE),
        ])
    }

    /// The note's nullifier, which only `key`'s holder can compute.
    pub fn nullifier(&self, key: &SpendingKey) -> Word {
        hash_cells(&[key, &self.rho, &cell(TAG_NULLIFIER)])
    }
}

/// Where a nullifier sits in the nullifier tree: its first eight bytes, little-endian.
pub fn nullifier_key(nullifier: &Word) -> u64 {
    u64::from_le_bytes(nullifier[..8].try_into().unwrap())
}

/// The nullifier tree: [`NF_DEPTH`] levels over leaves that are zero until a nullifier is written.
#[derive(Clone)]
pub struct NullifierTree {
    nodes: BTreeMap<(u8, u64), Word>,
    empty: [Word; NF_DEPTH + 1],
}

impl Default for NullifierTree {
    fn default() -> Self {
        let mut empty = [ZERO; NF_DEPTH + 1];
        for height in 0..NF_DEPTH {
            empty[height + 1] = hash(&empty[height], &empty[height]);
        }
        Self {
            nodes: BTreeMap::new(),
            empty,
        }
    }
}

impl NullifierTree {
    fn node(&self, height: usize, index: u64) -> Word {
        self.nodes
            .get(&(height as u8, index))
            .copied()
            .unwrap_or(self.empty[height])
    }

    pub fn root(&self) -> Word {
        self.node(NF_DEPTH, 0)
    }

    pub fn contains(&self, nullifier: &Word) -> bool {
        self.node(0, nullifier_key(nullifier)) != ZERO
    }

    /// The siblings on a key's way to the root, the lowest first.
    pub fn path(&self, key: u64) -> [Word; NF_DEPTH] {
        std::array::from_fn(|height| self.node(height, (key >> height) ^ 1))
    }

    /// Write `leaf` at `key`.
    pub fn insert(&mut self, key: u64, leaf: Word) {
        self.nodes.insert((0, key), leaf);
        let mut index = key;
        for height in 0..NF_DEPTH {
            index >>= 1;
            let parent = hash(
                &self.node(height, 2 * index),
                &self.node(height, 2 * index + 1),
            );
            self.nodes.insert(((height + 1) as u8, index), parent);
        }
    }
}

/// What a transaction publishes: all an observer needs to follow the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Published {
    pub nullifiers: [Word; 2],
    pub commitments: [Word; 2],
    pub mint: bool,
}

/// The bytes of a transaction's message: two nullifiers, two commitments, a byte for the mint.
pub const MESSAGE_BYTES: usize = 129;

impl Published {
    /// The message a transaction posts: its first stream (the nullifiers, the commitments, then a byte that is one
    /// for a mint); its second stream is empty.
    pub fn message(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MESSAGE_BYTES);
        for word in self.nullifiers.iter().chain(&self.commitments) {
            bytes.extend_from_slice(word);
        }
        bytes.push(self.mint.into());
        bytes
    }

    /// What a posted message publishes, if it is a transaction's message.
    pub fn from_message(first: &[u8], second: &[u8]) -> Option<Self> {
        if first.len() != MESSAGE_BYTES || !second.is_empty() || first[128] > 1 {
            return None;
        }
        let word = |i: usize| -> Word { first[32 * i..32 * i + 32].try_into().unwrap() };
        Some(Self {
            nullifiers: [word(0), word(1)],
            commitments: [word(2), word(3)],
            mint: first[128] == 1,
        })
    }
}

/// Why a transaction does not apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A nullifier is already in the tree: its note is spent.
    Spent,
    /// The two nullifiers share their place in the tree.
    SameKey,
    /// The commitment tree has no room for two more.
    Full,
    /// The supply would pass 2^32.
    Supply,
}

/// The machine's state.
#[derive(Clone, Default)]
pub struct Ledger {
    pub commitments: Tree,
    pub count: u64,
    pub nullifiers: NullifierTree,
    pub supply: u64,
    /// The inbox's accumulator over the messages consumed.
    pub inbox: Word,
}

/// What consuming a message did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Consumed {
    /// It was a transaction's message, and applied.
    Applied(Published),
    /// It was skipped: not a transaction's message, or one that does not apply.
    Skipped,
}

impl Ledger {
    /// The configuration's hash: the two roots, `count`, `supply` and the inbox's accumulator.
    pub fn config(&self) -> Word {
        let (cm, nf) = (self.commitments.root(), self.nullifiers.root());
        hash_cells(&[
            &cm,
            &cell(self.count),
            &nf,
            &cell(self.supply),
            &self.inbox,
            &cell(TAG_CONFIG),
        ])
    }

    /// Skip a message: the accumulator moves past it and nothing else changes.
    pub fn skip(&mut self, first: &[u8], second: &[u8]) {
        self.inbox = accumulate(&self.inbox, first, second);
    }

    /// Consume a posted message as an observer does: apply it if it is a transaction's message that applies, skip it
    /// otherwise.
    pub fn consume(&mut self, first: &[u8], second: &[u8]) -> Consumed {
        if let Some(published) = Published::from_message(first, second) {
            if self.apply(&published).is_ok() {
                return Consumed::Applied(published);
            }
        }
        self.skip(first, second);
        Consumed::Skipped
    }

    /// Apply what a transaction published, its message consumed, as an observer does. Changes nothing if it is
    /// refused.
    pub fn apply(&mut self, tx: &Published) -> Result<(), Refusal> {
        let keys = tx.nullifiers.map(|nf| nullifier_key(&nf));
        if keys[0] == keys[1] {
            return Err(Refusal::SameKey);
        }
        if tx.nullifiers.iter().any(|nf| self.nullifiers.contains(nf)) {
            return Err(Refusal::Spent);
        }
        if self.count + 2 > CAPACITY {
            return Err(Refusal::Full);
        }
        let supply = self.supply + if tx.mint { u64::from(MINT) } else { 0 };
        if supply >= 1 << 32 {
            return Err(Refusal::Supply);
        }
        for (key, nf) in keys.into_iter().zip(tx.nullifiers) {
            self.nullifiers.insert(key, nf);
        }
        for cm in tx.commitments {
            self.commitments.set(self.count as u32, cm);
            self.count += 1;
        }
        self.supply = supply;
        self.inbox = accumulate(&self.inbox, &tx.message(), &[]);
        Ok(())
    }
}

/// A note being spent: the note, its owner's key, and its slot in the commitment tree (any slot for a dummy).
#[derive(Clone, Copy, Debug)]
pub struct Spend {
    pub note: Note,
    pub key: SpendingKey,
    pub slot: u32,
}

impl Spend {
    /// A dummy: a note of value zero under `key`, which spends nothing.
    pub fn dummy(key: SpendingKey, rho: Word) -> Self {
        Self {
            note: Note {
                owner: address(&key),
                value: 0,
                rho,
            },
            key,
            slot: 0,
        }
    }
}

/// A transaction as its maker knows it.
#[derive(Clone, Copy, Debug)]
pub struct Transaction {
    pub spends: [Spend; 2],
    pub outputs: [Note; 2],
    pub mint: bool,
}

/// Why a transaction cannot be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// A spent note of value above zero is not the commitment in its slot.
    NotInTree,
    /// The note's owner is not the key's address.
    NotOwner,
    /// The values do not balance.
    Unbalanced,
    /// It would not apply.
    Refused(Refusal),
}

impl Transaction {
    /// What it publishes.
    pub fn published(&self) -> Published {
        Published {
            nullifiers: self.spends.map(|s| s.note.nullifier(&s.key)),
            commitments: self.outputs.map(|n| n.commitment()),
            mint: self.mint,
        }
    }

    /// Whether the transaction is valid against `ledger`: what its proof shows.
    pub fn check(&self, ledger: &Ledger) -> Result<(), Invalid> {
        for s in &self.spends {
            if s.note.owner != address(&s.key) {
                return Err(Invalid::NotOwner);
            }
            if s.note.value > 0 && ledger.commitments.leaf(s.slot) != s.note.commitment() {
                return Err(Invalid::NotInTree);
            }
        }
        let value = |n: &Note| u64::from(n.value);
        let mint = if self.mint { u64::from(MINT) } else { 0 };
        let spent: u64 = self.spends.iter().map(|s| value(&s.note)).sum::<u64>() + mint;
        if spent != self.outputs.iter().map(value).sum::<u64>() {
            return Err(Invalid::Unbalanced);
        }
        ledger
            .clone()
            .apply(&self.published())
            .map_err(Invalid::Refused)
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
        Self { nodes: BTreeMap::new(), empty }
    }
}

impl Tree {
    fn node(&self, height: usize, index: u32) -> Word {
        self.nodes.get(&(height as u8, index)).copied().unwrap_or(self.empty[height])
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
            let parent = hash(&self.node(height, 2 * index), &self.node(height, 2 * index + 1));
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

    #[test]
    fn a_mint_then_a_transfer_then_a_double_spend() {
        let mut ledger = Ledger::default();
        let (alice, bob) = (word(1), word(2));
        let minted = Note {
            owner: address(&alice),
            value: MINT,
            rho: word(10),
        };
        let mint = Transaction {
            spends: [Spend::dummy(alice, word(20)), Spend::dummy(alice, word(21))],
            outputs: [
                minted,
                Note {
                    owner: address(&alice),
                    value: 0,
                    rho: word(11),
                },
            ],
            mint: true,
        };
        mint.check(&ledger).unwrap();
        ledger.apply(&mint.published()).unwrap();
        assert_eq!((ledger.count, ledger.supply), (2, 100));
        let send = Transaction {
            spends: [
                Spend {
                    note: minted,
                    key: alice,
                    slot: 0,
                },
                Spend::dummy(alice, word(22)),
            ],
            outputs: [
                Note {
                    owner: address(&bob),
                    value: 30,
                    rho: word(12),
                },
                Note {
                    owner: address(&alice),
                    value: 70,
                    rho: word(13),
                },
            ],
            mint: false,
        };
        send.check(&ledger).unwrap();
        let before = ledger.config();
        ledger.apply(&send.published()).unwrap();
        assert_ne!(before, ledger.config());
        // The same note again: its nullifier is in the tree.
        assert_eq!(send.check(&ledger), Err(Invalid::Refused(Refusal::Spent)));
        // Bob's key cannot spend Alice's note, and a note not in the tree spends nothing.
        let theft = Transaction {
            spends: [
                Spend {
                    note: minted,
                    key: bob,
                    slot: 0,
                },
                Spend::dummy(bob, word(23)),
            ],
            ..send
        };
        assert_eq!(theft.check(&ledger), Err(Invalid::NotOwner));
        let forged = Note {
            owner: address(&bob),
            value: 50,
            rho: word(14),
        };
        let fake = Transaction {
            spends: [
                Spend {
                    note: forged,
                    key: bob,
                    slot: 1,
                },
                Spend::dummy(bob, word(24)),
            ],
            outputs: [
                forged,
                Note {
                    owner: address(&bob),
                    value: 0,
                    rho: word(15),
                },
            ],
            mint: false,
        };
        assert_eq!(fake.check(&ledger), Err(Invalid::NotInTree));
    }

    #[test]
    fn a_message_is_consumed_or_skipped() {
        let key = word(1);
        let tx = Transaction {
            spends: [Spend::dummy(key, word(20)), Spend::dummy(key, word(21))],
            outputs: [
                Note {
                    owner: address(&key),
                    value: MINT,
                    rho: word(10),
                },
                Note {
                    owner: address(&key),
                    value: 0,
                    rho: word(11),
                },
            ],
            mint: true,
        };
        let published = tx.published();
        let message = published.message();
        assert_eq!(message.len(), MESSAGE_BYTES);
        assert_eq!(Published::from_message(&message, &[]), Some(published));
        assert_eq!(Published::from_message(&message, b"x"), None);
        let mut ledger = Ledger::default();
        assert_eq!(ledger.consume(&message, &[]), Consumed::Applied(published));
        assert_eq!(ledger.inbox, accumulate(&[0; 32], &message, &[]));
        // The same message again spends its nullifiers twice: skipped, the accumulator moved past it.
        let before = ledger.clone();
        assert_eq!(ledger.consume(&message, &[]), Consumed::Skipped);
        assert_eq!((ledger.count, ledger.supply), (before.count, before.supply));
        assert_eq!(ledger.inbox, accumulate(&before.inbox, &message, &[]));
        assert_ne!(ledger.config(), before.config());
    }
}
