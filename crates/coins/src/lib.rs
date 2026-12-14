//! The coins app, as executable Rust: coins of wei owned by leanSPHINCS keys, their whole state under one Keccak
//! hash, advanced by messages anyone posts, on the machine standard (`aseity`).
//!
//! This is the specification. The guest (`crates/coinsapp/guests/coins.py`) proves the same transition, and a
//! browser rebuilds the same state from a chain's logs with this very code: it holds no prover and no field
//! arithmetic, only Keccak-256 and upstream's leanSPHINCS.
//!
//! # State
//!
//! A sparse tree of depth [`DEPTH`] keyed by coin id: the leaf at an id's 256 bits is zero if no coin ever had
//! that id, the hash of the coin (`H(owner, value)`, the owner a leanSPHINCS public key of 32 bytes and the value
//! a `uint256` of wei) while it is unspent, and [`SPENT`] once it is spent, for good. The tree's root is the
//! kind's word in the standard's envelope, which also holds the inbox, the wei the machine holds and its outbox
//! ([`aseity::Ledger`]).
//!
//! # Ids
//!
//! A coin is named by its id, and an id depends on nothing but the message that makes the coin: never on where
//! that message falls in the inbox. So a transfer can spend the change of another that is not yet settled, and
//! whatever order the two are consumed in, the same bytes name the same coins.
//!
//! - A deposit's coin: `keccak256(owner | salt | TAG_MINT)`, the salt a cell the depositor picks.
//! - A transfer's coins: `keccak256(digest | index | TAG_OUT)`, the digest what the owner signed (it covers the
//!   machine's domain and the ids spent) and the index 0 for the recipient's coin, 1 for the change. A withdrawal
//!   makes only the change.
//!
//! An id is used once: a deposit whose id has been used is refunded, and a spent id stays spent. Since a
//! transfer's ids follow from coins it spends, which can be spent once, it too can make its coins once.
//!
//! # Messages
//!
//! A message is two byte streams, as every app of the hub takes them, and an entry of the inbox: queued (posted
//! through the machine's vault, from an account, holding wei), whole or witnessed. Every message has an outcome,
//! and the outcome is a function of the message and the state alone.
//!
//! - **Deposit.** A queued message that holds wei and whose first stream is 64 bytes: a zero cell, a key and a
//!   salt. A coin of the wei it holds is made for the key under the deposit's id. The second stream is ignored.
//! - **Transfer.** The first stream is 176 bytes: the cell `1`, two coin ids, the owner's key, the recipient's key
//!   and an amount, a `uint256`. The second is the owner's signature of the first, in this machine
//!   ([`Transfer::digest`]). The coins (one coin, if the ids are equal) must be unspent, the owner's, and hold at
//!   least the amount. They are spent, and two coins are made: the amount for the recipient, the rest for the
//!   owner, each only if it is not zero.
//! - **Withdrawal.** As a transfer, with the cell `2` and an L1 account (a word, the address in its low twenty
//!   bytes) where the recipient's key was. The amount leaves the machine as an exit to the account, which its
//!   vault pays; the rest is the owner's change.
//!
//! A message that holds wei and is not a deposit that makes its coin is refunded to the account it is from, and
//! does nothing else. A message of the deposit's shape that holds no wei does nothing: coins are made only of wei.
//! A transfer consumed before the coins it spends exist does nothing, and changes nothing: posted again, the same
//! bytes spend them.
//!
//! # Witnessed transfers
//!
//! A transfer or a withdrawal that travels off L1 may be consumed **witnessed**: its first stream is on L1 and its
//! signature is not. The inbox commits to it as `H(flat(first), WITNESSED)`, and the guest asserts the signature it
//! is given verifies: a witnessed message whose signature does not is no message at all, and no proof includes it
//! ([`Ledger::consume_witnessed`] refuses it). Every other check fails as it does for a posted transfer: with
//! nothing done. A replayer needs no signature, since every witnessed message consumed was signed.

use aseity::{Entry, Hints};
use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, Message, PUB_KEY_SIZE, SIG_SIZE, SecretKey};
use std::collections::BTreeMap;

/// A Keccak-256 hash.
pub type Word = [u8; 32];
/// A key's id: the hash of a leanSPHINCS public key ([`key_id`]). A coin is owned by an id, and a transfer's signature
/// carries the key whose id it is.
pub type Key = [u8; 32];
/// A coin's id.
pub type Id = [u8; 32];
pub const ZERO: Word = [0; 32];

/// The depth of the tree of coins: an id's bits.
pub const DEPTH: usize = 256;
/// The bytes a stream is hashed in chunks of (`Codec.flat`).
pub use aseity::CHUNK;
/// The longest stream the inbox takes.
pub const MAX_BYTES: usize = 32_767;
/// The bytes of a deposit's first stream.
pub const MINT_BYTES: usize = 64;
/// The bytes of a transfer's or a withdrawal's first stream.
pub const BODY_BYTES: usize = 176;
/// The first cell of each kind of message.
pub const KIND_DEPOSIT: u64 = 0;
pub const KIND_TRANSFER: u64 = 1;
pub const KIND_WITHDRAW: u64 = 2;
/// The 18-byte values of a transfer's second stream: the key's two, then the signature's, all but its counters.
pub const SIGNATURE_VALUES: usize = 2 + (SIG_SIZE - LAYERS * COUNTER_LEN) / N;
/// Where the second stream's tail bytes start: after a head cell per value.
pub const SIGNATURE_TAILS: usize = 16 * SIGNATURE_VALUES;
/// The bytes of a transfer's second stream ([`pad`]): each value's first 16 bytes as a cell, then the tail bytes, the
/// layers' counters and each value's last two bytes, zeros to the end of a cell.
pub const SIGNATURE_BYTES: usize = SIGNATURE_TAILS + (LAYERS * COUNTER_LEN + 2 * SIGNATURE_VALUES).next_multiple_of(16);
use lean_sphincs::internals::{COUNTER_LEN, LAYERS, N};
const _: () = assert!(N == 18 && PUB_KEY_SIZE == 2 * N && (SIG_SIZE - LAYERS * COUNTER_LEN).is_multiple_of(N));
const _: () = assert!(SIGNATURE_VALUES == 315 && SIGNATURE_BYTES == 5696 && SIGNATURE_BYTES <= MAX_BYTES);
/// The leaf of a spent coin: the cell 1, then a zero cell. No coin's hash is it.
pub const SPENT: Word = {
    let mut out = [0u8; 32];
    out[0] = 1;
    out
};
/// What a transfer's digest ends with.
pub const TAG_SPEND: u64 = u64::from_le_bytes(*b"coins/tx");
/// What a deposit's id ends with.
pub const TAG_MINT: u64 = u64::from_le_bytes(*b"coins/mi");
/// What the id of a coin a transfer makes ends with.
pub const TAG_OUT: u64 = u64::from_le_bytes(*b"coins/ou");
pub use aseity::WITNESSED;
/// A message, as every kind on the standard takes it: shared with all of them (`aseity`).
pub use aseity::{Posting, commitment, flat, witnessed_commitment};

/// A number as a cell: sixteen bytes, little-endian.
pub fn cell(n: u64) -> [u8; 16] {
    let mut out = [0; 16];
    out[..8].copy_from_slice(&n.to_le_bytes());
    out
}

/// A node of every tree here: the hash of its two children.
pub fn hash(left: &Word, right: &Word) -> Word {
    aseity::h(left, right)
}

/// The inbox's accumulator after a message staged whole.
pub fn accumulate(inbox: &Word, first: &[u8], second: &[u8]) -> Word {
    hash(inbox, &commitment(first, second))
}

/// Why a witnessed message cannot be consumed: no proof could include it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwitnessed {
    /// Its streams are not a transfer's lengths, or its first cell is not a transfer's or a withdrawal's.
    Shape,
    /// Its signature is not the owner's of this message in this machine.
    Signature,
}

/// `keccak256(a | b | cell(tag))`, the shape of both kinds of id.
fn tagged(a: &[u8; 32], b: &[u8; 16], tag: u64) -> Id {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(a);
    data[32..48].copy_from_slice(b);
    data[48..].copy_from_slice(&cell(tag));
    keccak256::hash(&data)
}

/// The id of the coin a deposit makes.
pub fn mint_id(owner: &Key, salt: &[u8; 16]) -> Id {
    tagged(owner, salt, TAG_MINT)
}

/// The id of a coin a transfer makes: index 0 the recipient's, 1 the owner's change.
pub fn out_id(digest: &[u8; 32], index: u64) -> Id {
    tagged(digest, &cell(index), TAG_OUT)
}

/// A coin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coin {
    pub owner: Key,
    /// Its wei, a `uint256` (`aseity::number`).
    pub value: Word,
}

impl Coin {
    /// The coin as its id's leaf: `H(owner, value)`.
    pub fn leaf(&self) -> Word {
        hash(&self.owner, &self.value)
    }
}

/// Bit `k` of an id: of its first cell for `k` below 128, else of its second, each little-endian.
pub fn bit(id: &Id, k: usize) -> bool {
    id[k / 8] >> (k % 8) & 1 == 1
}

/// An id with its bits below `height` cleared: the name of the subtree of that height it is in.
fn above(id: &Id, height: usize) -> Id {
    let mut out = *id;
    for k in 0..height.min(DEPTH) {
        out[k / 8] &= !(1 << (k % 8));
    }
    out
}

/// The tree of coins: [`DEPTH`] levels over leaves that are zero until written.
#[derive(Clone)]
pub struct Tree {
    /// The nodes that are not an empty subtree's, by height and the id of their subtree.
    nodes: BTreeMap<(u16, Id), Word>,
    /// The root of an empty subtree of each height.
    empty: Vec<Word>,
}

impl Default for Tree {
    fn default() -> Self {
        let mut empty = vec![ZERO; DEPTH + 1];
        for height in 0..DEPTH {
            empty[height + 1] = hash(&empty[height], &empty[height]);
        }
        Self { nodes: BTreeMap::new(), empty }
    }
}

impl Tree {
    fn node(&self, height: usize, id: &Id) -> Word {
        self.nodes.get(&(height as u16, above(id, height))).copied().unwrap_or(self.empty[height])
    }

    pub fn root(&self) -> Word {
        self.node(DEPTH, &ZERO)
    }

    pub fn leaf(&self, id: &Id) -> Word {
        self.node(0, id)
    }

    /// The siblings on an id's way to the root, the lowest first.
    pub fn path(&self, id: &Id) -> Vec<Word> {
        (0..DEPTH)
            .map(|height| {
                let mut sibling = *id;
                sibling[height / 8] ^= 1 << (height % 8);
                self.node(height, &sibling)
            })
            .collect()
    }

    pub fn set(&mut self, id: &Id, leaf: Word) {
        self.nodes.insert((0, *id), leaf);
        for height in 0..DEPTH {
            let mut left = above(id, height + 1);
            let mut right = left;
            right[height / 8] |= 1 << (height % 8);
            left = above(&left, height);
            let parent = hash(&self.node(height, &left), &self.node(height, &right));
            self.nodes.insert(((height + 1) as u16, above(id, height + 1)), parent);
        }
    }
}

/// Why a message changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Its streams have the lengths of neither kind.
    Shape,
    /// Its first cell is not a kind its lengths have.
    Kind,
    /// A coin it spends is not there: never made, or spent.
    Absent,
    /// A coin it spends is another key's.
    Owner,
    /// The coins hold less than the amount.
    Amount,
    /// The signature is not the owner's of this message in this machine.
    Signature,
    /// The id of a coin it would make has been used.
    Used,
    /// It is a deposit that holds no wei: coins are made only of wei.
    Unpaid,
    /// The outbox has no room for its exit.
    Full,
}

/// The commitment a coins machine's private message is posted under: the standard's private commitment of its
/// reveal's digest under the zero blind. A demonstration of the mechanism with nothing hidden: the reveal is the whole
/// message, so the leaf checks the commitment itself and no proof of the poster's is wanted.
pub fn hollow_commitment(first: &[u8]) -> Word {
    aseity::private_commitment(&flat(first), &ZERO)
}

/// What a message did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A deposit made a coin with this id.
    Deposited { id: Id },
    /// It held wei and made no coin of it, for this reason: the wei went back to its account as exit `exit`.
    Refunded { why: Why, exit: u64 },
    /// Coins were spent, and the recipient's coin and the owner's change made with these ids.
    Sent { spent: Vec<Id>, paid: Option<Id>, change: Option<Id> },
    /// Coins were spent, the amount left as exit `exit`, and the owner's change was made with this id.
    Withdrawn { spent: Vec<Id>, change: Option<Id>, exit: u64 },
    /// A commitment or a cancel: the standard's escrow took its wei, or cancelled (`aseity::Ledger::wei`).
    Escrow(aseity::Wei),
    Nothing(Why),
}

/// A transfer or a withdrawal, as its first stream says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// [`KIND_TRANSFER`] or [`KIND_WITHDRAW`].
    pub kind: u64,
    /// The ids of the coins spent: equal for one coin.
    pub coins: [Id; 2],
    pub owner: Key,
    /// The recipient's key, or for a withdrawal the L1 account paid, as a word.
    pub to: Word,
    /// The wei sent, a `uint256`.
    pub amount: Word,
}

impl Transfer {
    /// A transfer of `amount` wei to the key `to`.
    pub fn send(coins: [Id; 2], owner: Key, to: Key, amount: Word) -> Self {
        Self { kind: KIND_TRANSFER, coins, owner, to, amount }
    }

    /// A withdrawal of `amount` wei to the L1 account `to`.
    pub fn withdraw(coins: [Id; 2], owner: Key, to: &[u8; 20], amount: Word) -> Self {
        Self { kind: KIND_WITHDRAW, coins, owner, to: aseity::address(to), amount }
    }

    /// The first stream.
    pub fn body(&self) -> [u8; BODY_BYTES] {
        let mut out = [0u8; BODY_BYTES];
        out[..16].copy_from_slice(&cell(self.kind));
        out[16..48].copy_from_slice(&self.coins[0]);
        out[48..80].copy_from_slice(&self.coins[1]);
        out[80..112].copy_from_slice(&self.owner);
        out[112..144].copy_from_slice(&self.to);
        out[144..].copy_from_slice(&self.amount);
        out
    }

    /// What the owner signs: the message in the one machine whose domain this is. The domain is the hub's
    /// (`Hub.domain`): the chain, the hub and the machine's index, so a signature is good nowhere else.
    pub fn digest(&self, domain: &Word) -> [u8; 32] {
        digest(domain, &self.body())
    }

    /// The ids of the coins it makes, if it does: the recipient's, then the change.
    pub fn outputs(&self, domain: &Word) -> [Id; 2] {
        let digest = self.digest(domain);
        [out_id(&digest, 0), out_id(&digest, 1)]
    }

    /// The second stream: the key whose secret this is, and its signature.
    pub fn sign(&self, domain: &Word, secret: &SecretKey) -> Vec<u8> {
        let key = lean_sphincs::key_gen(secret);
        pad(&key, &lean_sphincs::sign(secret, &message(&self.digest(domain))))
    }
}

/// A deposit's first stream: the coin's key and salt.
pub fn mint(owner: &Key, salt: &[u8; 16]) -> Vec<u8> {
    let mut out = cell(KIND_DEPOSIT).to_vec();
    out.extend_from_slice(owner);
    out.extend_from_slice(salt);
    out
}

/// What is signed of a transfer's first stream.
pub fn digest(domain: &Word, body: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(32 + BODY_BYTES + 16);
    data.extend_from_slice(domain);
    data.extend_from_slice(body);
    data.extend_from_slice(&cell(TAG_SPEND));
    keccak256::hash(&data)
}

/// The id of the key of a secret.
pub fn public_key(secret: &SecretKey) -> Key {
    key_id(&lean_sphincs::key_gen(secret))
}

/// A key's id: the hash of its two values, each as a slot holds it, its 18 bytes then 14 zeros.
pub fn key_id(key: &LeanSphincsPublicKey) -> Key {
    let bytes = key.to_bytes();
    let mut slots = [0u8; 64];
    slots[..N].copy_from_slice(&bytes[..N]);
    slots[32..32 + N].copy_from_slice(&bytes[N..]);
    keccak256::hash(&slots)
}

/// What the key signs for a transfer's digest: the digest, then four zero bytes.
pub fn message(digest: &[u8; 32]) -> Message {
    let mut out = [0u8; MESSAGE_LEN];
    out[..32].copy_from_slice(digest);
    out
}

/// A key and its signature as a transfer's second stream. The values, the key's two and then the signature's in
/// upstream's order without its counters, each give their first 16 bytes as a cell; the tail bytes follow, each
/// layer's counter as upstream serializes it, then each value's last two bytes, then zeros. So every value is a
/// cell and two bytes the leaf reads into a slot, and nothing needs a byte moved within a cell.
pub fn pad(key: &LeanSphincsPublicKey, signature: &LeanSphincsSignature) -> Vec<u8> {
    let (mut values, mut counters) = (key.to_bytes().as_chunks::<N>().0.to_vec(), Vec::new());
    let bytes = signature.to_bytes();
    for (k, part) in signature_parts().into_iter().enumerate() {
        if k % 2 == 1 {
            counters.extend_from_slice(&bytes[part]);
        } else {
            values.extend(bytes[part].as_chunks::<N>().0);
        }
    }
    let mut out = Vec::with_capacity(SIGNATURE_BYTES);
    values.iter().for_each(|value| out.extend_from_slice(&value[..16]));
    out.extend_from_slice(&counters);
    values.iter().for_each(|value| out.extend_from_slice(&value[16..]));
    out.resize(SIGNATURE_BYTES, 0);
    out
}

/// Upstream's signature bytes in turn: values, a counter, values, a counter, values, a counter, values.
fn signature_parts() -> Vec<core::ops::Range<usize>> {
    use lean_sphincs::internals::{FORS_OPENING_SIZE, FORS_TREES, LAYER_HEIGHTS, V};
    let mut at = N + FORS_TREES * FORS_OPENING_SIZE;
    let mut parts = vec![0..at];
    for height in LAYER_HEIGHTS {
        parts.push(at..at + COUNTER_LEN);
        parts.push(at + COUNTER_LEN..at + COUNTER_LEN + (V + height) * N);
        at += COUNTER_LEN + (V + height) * N;
    }
    debug_assert_eq!(at, SIG_SIZE);
    parts
}

/// A second stream of the signature's length as the key and signature it holds, and whether the bytes after its
/// tail bytes are zero. A stream whose are not holds no signature.
pub fn unpad(stream: &[u8]) -> (LeanSphincsPublicKey, LeanSphincsSignature, bool) {
    assert_eq!(stream.len(), SIGNATURE_BYTES);
    let counters = &stream[SIGNATURE_TAILS..SIGNATURE_TAILS + LAYERS * COUNTER_LEN];
    let tails = &stream[SIGNATURE_TAILS + LAYERS * COUNTER_LEN..];
    let value = |j: usize| -> [u8; N] {
        let mut out = [0u8; N];
        out[..16].copy_from_slice(&stream[16 * j..16 * j + 16]);
        out[16..].copy_from_slice(&tails[2 * j..2 * j + 2]);
        out
    };
    let mut key = [0u8; PUB_KEY_SIZE];
    key[..N].copy_from_slice(&value(0));
    key[N..].copy_from_slice(&value(1));
    let (mut bytes, mut j) = (Vec::with_capacity(SIG_SIZE), 2);
    for (k, part) in signature_parts().into_iter().enumerate() {
        if k % 2 == 1 {
            bytes.extend_from_slice(&counters[COUNTER_LEN * (k / 2)..][..COUNTER_LEN]);
        } else {
            for _ in 0..part.len() / N {
                bytes.extend_from_slice(&value(j));
                j += 1;
            }
        }
    }
    let clean = tails[2 * SIGNATURE_VALUES..].iter().all(|&b| b == 0);
    let signature = LeanSphincsSignature::from_bytes(&bytes.try_into().unwrap());
    (LeanSphincsPublicKey::from_bytes(&key), signature, clean)
}

/// Whether a second stream of the signature's length holds a key whose id is `owner` and its signature of `digest`.
pub fn signed(owner: &Key, digest: &[u8; 32], stream: &[u8]) -> bool {
    let (key, signature, clean) = unpad(stream);
    clean && key_id(&key) == *owner && lean_sphincs::verify(&key, &message(digest), &signature)
}

/// The machine.
#[derive(Clone, Default)]
pub struct Ledger {
    pub tree: Tree,
    /// The coins not spent, by id.
    pub coins: BTreeMap<Id, Coin>,
    /// The standard's part: the inbox, the wei held and the outbox.
    pub standard: aseity::Ledger,
}

impl Ledger {
    /// A machine holding these coins: a state for tests to start from. The standard's purse holds nothing: such a
    /// machine's coins are not backed, and only a test makes one.
    pub fn with(coins: &[(Id, Coin)]) -> Self {
        let mut ledger = Self::default();
        for (id, coin) in coins {
            ledger.tree.set(id, coin.leaf());
            ledger.coins.insert(*id, *coin);
        }
        ledger
    }

    /// The hash of the configuration: what the hub holds of the machine.
    pub fn configuration(&self) -> Word {
        self.standard.configuration(&self.tree.root())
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

    /// The coins of a key, by id.
    pub fn owned(&self, owner: &Key) -> Vec<(Id, Word)> {
        self.coins.iter().filter(|(_, coin)| coin.owner == *owner).map(|(id, coin)| (*id, coin.value)).collect()
    }

    /// Whether an id has ever been used.
    pub fn used(&self, id: &Id) -> bool {
        self.tree.leaf(id) != ZERO
    }

    fn make(&mut self, id: &Id, coin: Coin) {
        self.tree.set(id, coin.leaf());
        self.coins.insert(*id, coin);
    }

    /// Whether a witnessed message may be consumed by the machine whose domain this is: a transfer or a
    /// withdrawal, signed.
    pub fn witnessable(domain: &Word, first: &[u8], second: &[u8]) -> Result<(), Unwitnessed> {
        let kind = first.get(..16);
        if first.len() != BODY_BYTES
            || second.len() != SIGNATURE_BYTES
            || (kind != Some(&cell(KIND_TRANSFER)) && kind != Some(&cell(KIND_WITHDRAW)))
        {
            return Err(Unwitnessed::Shape);
        }
        let owner: Key = first[80..112].try_into().unwrap();
        if !signed(&owner, &digest(domain, first), second) {
            return Err(Unwitnessed::Signature);
        }
        Ok(())
    }

    /// Consume a witnessed message, if it may be: otherwise the machine is left as it was, inbox and all.
    pub fn consume_witnessed(&mut self, domain: &Word, first: &[u8], second: &[u8]) -> Result<Outcome, Unwitnessed> {
        Self::witnessable(domain, first, second)?;
        Ok(self.replay_witnessed(domain, first).expect("a witnessable message is a transfer"))
    }

    /// Consume a witnessed message a settlement consumed, from its first stream alone: its signature was judged
    /// by the proof that settled it, and the machine needs nothing more of it. `None`, and nothing done, for a
    /// first stream no witnessed message has, which no settlement consumed.
    pub fn replay_witnessed(&mut self, domain: &Word, first: &[u8]) -> Option<Outcome> {
        let kind = first.get(..16);
        if first.len() != BODY_BYTES || (kind != Some(&cell(KIND_TRANSFER)) && kind != Some(&cell(KIND_WITHDRAW))) {
            return None;
        }
        self.standard.take(&Entry::Witnessed, &flat(first), &ZERO, &mut Hints::default());
        Some(match self.outcome(domain, first, None) {
            Ok(outcome) => outcome,
            Err(why) => Outcome::Nothing(why),
        })
    }

    /// Consume a message: `None`, and nothing done, for a witnessed one that may not be.
    pub fn take(&mut self, domain: &Word, posting: &Posting) -> Option<Outcome> {
        match posting.entry {
            Entry::Witnessed => self.consume_witnessed(domain, &posting.first, &posting.second).ok(),
            entry => Some(self.consume(domain, &posting.first, &posting.second, entry)),
        }
    }

    /// Consume the reveal `first` of the private commitment `c`: it claims the escrow's entry `index`, which must be
    /// open under `c`, and the entry's wei is what the reveal holds. A coins machine keeps no secret in its private run: its commitment is
    /// [`hollow_commitment`], which anyone holding the reveal checks, with no proof. `None`, and nothing done, if `c`
    /// is not the reveal's or entry `index` is not open under it: then no leaf consumes the reveal.
    pub fn reveal(&mut self, c: &Word, index: u64, first: &[u8]) -> Option<Outcome> {
        if *c != hollow_commitment(first) {
            return None;
        }
        let (origin, value) = self.standard.reveal(&flat(first), c, index, &mut Hints::default())?;
        if value == ZERO {
            return Some(Outcome::Nothing(Why::Unpaid));
        }
        let why = match self.deposit(first, &value) {
            Ok(id) => return Some(Outcome::Deposited { id }),
            Err(why) => why,
        };
        let exit = self.standard.outbox.exits();
        if self.standard.exit(true, &origin, &value, &mut Hints::default()) {
            return Some(Outcome::Refunded { why, exit });
        }
        Some(Outcome::Nothing(Why::Full))
    }

    /// Consume a message that is not witnessed: queued, or staged whole.
    pub fn consume(&mut self, domain: &Word, first: &[u8], second: &[u8], entry: Entry) -> Outcome {
        assert!(entry != Entry::Witnessed, "a witnessed message is consumed by `consume_witnessed`");
        let taken = self.standard.take(&entry, &flat(first), &flat(second), &mut Hints::default());
        if taken.entry == 0 && (first.is_empty() || first == aseity::CANCEL) {
            return Outcome::Escrow(self.standard.wei(&flat(first), &flat(second), second, &taken, false, &mut Hints::default()));
        }
        if taken.paid {
            let why = match self.deposit(first, &taken.value) {
                Ok(id) => return Outcome::Deposited { id },
                Err(why) => why,
            };
            let exit = self.standard.outbox.exits();
            if self.standard.exit(true, &taken.origin, &taken.value, &mut Hints::default()) {
                return Outcome::Refunded { why, exit };
            }
            return Outcome::Nothing(Why::Full);
        }
        if first.len() == MINT_BYTES {
            return Outcome::Nothing(if first[..16] == cell(KIND_DEPOSIT) { Why::Unpaid } else { Why::Kind });
        }
        match self.outcome(domain, first, Some(second)) {
            Ok(outcome) => outcome,
            Err(why) => Outcome::Nothing(why),
        }
    }

    /// A deposit of `value` wei: the coin's id, made, or why it was not.
    fn deposit(&mut self, first: &[u8], value: &Word) -> Result<Id, Why> {
        if first.len() != MINT_BYTES {
            return Err(Why::Shape);
        }
        if first[..16] != cell(KIND_DEPOSIT) {
            return Err(Why::Kind);
        }
        let owner: Key = first[16..48].try_into().unwrap();
        let id = mint_id(&owner, first[48..64].try_into().unwrap());
        if self.used(&id) {
            return Err(Why::Used);
        }
        self.make(&id, Coin { owner, value: *value });
        Ok(id)
    }

    /// What a transfer or a withdrawal does: `signature` is its second stream, or `None` for a witnessed one,
    /// whose signature was judged before.
    fn outcome(&mut self, domain: &Word, first: &[u8], signature: Option<&[u8]>) -> Result<Outcome, Why> {
        if first.len() != BODY_BYTES || signature.is_some_and(|second| second.len() != SIGNATURE_BYTES) {
            return Err(Why::Shape);
        }
        let withdraw = first[..16] == cell(KIND_WITHDRAW);
        if first[..16] != cell(KIND_TRANSFER) && !withdraw {
            return Err(Why::Kind);
        }
        let amount: Word = first[144..176].try_into().unwrap();
        let (a, b): (Id, Id) = (first[16..48].try_into().unwrap(), first[48..80].try_into().unwrap());
        let owner: Key = first[80..112].try_into().unwrap();
        let to: Word = first[112..144].try_into().unwrap();
        let mut spent = vec![a];
        if b != a {
            spent.push(b);
        }
        let mut held = ZERO;
        for id in &spent {
            let coin = self.coins.get(id).ok_or(Why::Absent)?;
            if coin.owner != owner {
                return Err(Why::Owner);
            }
            // Modulo 2^256, as the guest adds: no two coins of a machine whose vault is honest come near it.
            held = aseity::add(&held, &coin.value);
        }
        let rest = aseity::sub(&held, &amount).ok_or(Why::Amount)?;
        let digest = digest(domain, first);
        if signature.is_some_and(|second| !signed(&owner, &digest, second)) {
            return Err(Why::Signature);
        }
        let (paid, change) = (out_id(&digest, 0), out_id(&digest, 1));
        // Never so while ids are hashes: a message's ids are its own, and it makes them once.
        if (!withdraw && amount != ZERO && self.used(&paid)) || (rest != ZERO && self.used(&change)) {
            return Err(Why::Used);
        }
        let exit = self.standard.outbox.exits();
        if withdraw && !self.standard.exit(true, &to, &amount, &mut Hints::default()) {
            return Err(Why::Full);
        }
        for id in &spent {
            self.tree.set(id, SPENT);
            self.coins.remove(id);
        }
        let change = (rest != ZERO).then(|| {
            self.make(&change, Coin { owner, value: rest });
            change
        });
        if withdraw {
            return Ok(Outcome::Withdrawn { spent, change, exit });
        }
        let paid = (amount != ZERO).then(|| {
            self.make(&paid, Coin { owner: to, value: amount });
            paid
        });
        Ok(Outcome::Sent { spent, paid, change })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aseity::number;

    const DOMAIN: Word = [3u8; 32];
    const ALICE_L1: [u8; 20] = [0xa1; 20];

    fn salt(n: u8) -> [u8; 16] {
        [n; 16]
    }

    /// A deposit of `value` wei from Alice's L1 account.
    fn deposit(ledger: &mut Ledger, owner: &Key, salt: &[u8; 16], value: u128) -> Outcome {
        ledger.consume(&DOMAIN, &mint(owner, salt), b"", Entry::Queued { origin: aseity::address(&ALICE_L1), value: number(value) })
    }

    fn whole(ledger: &mut Ledger, first: &[u8], second: &[u8]) -> Outcome {
        ledger.consume(&DOMAIN, first, second, Entry::Whole)
    }

    #[test]
    fn a_signature_pads_and_unpads() {
        let secret = [7u8; 32];
        let key = public_key(&secret);
        let transfer = Transfer::send([[5; 32]; 2], key, [9; 32], number(5));
        let stream = transfer.sign(&DOMAIN, &secret);
        assert_eq!(stream.len(), SIGNATURE_BYTES);
        assert_eq!(SIGNATURE_BYTES % 16, 0);
        let (public, signature, clean) = unpad(&stream);
        assert!(clean && key_id(&public) == key);
        assert_eq!(pad(&public, &signature), stream);
        assert!(signed(&key, &transfer.digest(&DOMAIN), &stream));
        // Another machine's domain, another key's id, a byte past the tail bytes and a byte of a value's tail.
        assert!(!signed(&key, &transfer.digest(&[4u8; 32]), &stream));
        assert!(!signed(&public_key(&[8u8; 32]), &transfer.digest(&DOMAIN), &stream));
        let mut dirty = stream.clone();
        dirty[SIGNATURE_BYTES - 1] = 1;
        assert!(!signed(&key, &transfer.digest(&DOMAIN), &dirty));
        let mut tail = stream.clone();
        tail[SIGNATURE_TAILS + 12 + 2 * 5] ^= 1;
        assert!(!signed(&key, &transfer.digest(&DOMAIN), &tail));
    }

    #[test]
    fn the_tree_proves_its_leaves() {
        let mut tree = Tree::default();
        let ids = [[0u8; 32], [0xff; 32], mint_id(&[1; 32], &salt(1)), mint_id(&[1; 32], &salt(2))];
        for (n, id) in ids.iter().enumerate() {
            tree.set(id, [n as u8 + 1; 32]);
        }
        for id in ids.iter().chain([&[0x55u8; 32]]) {
            let mut node = tree.leaf(id);
            for (height, sibling) in tree.path(id).iter().enumerate() {
                node = if bit(id, height) { hash(sibling, &node) } else { hash(&node, sibling) };
            }
            assert_eq!(node, tree.root());
        }
    }

    #[test]
    fn coins_are_deposited_sent_withdrawn_and_spent_once() {
        let (alice, bob) = ([1u8; 32], [2u8; 32]);
        let (a, b) = (public_key(&alice), public_key(&bob));
        let mut ledger = Ledger::default();
        let empty = ledger.configuration();
        let (one, two) = (mint_id(&a, &salt(1)), mint_id(&a, &salt(2)));
        assert_eq!(deposit(&mut ledger, &a, &salt(1), 100), Outcome::Deposited { id: one });
        assert_eq!(deposit(&mut ledger, &a, &salt(2), 100), Outcome::Deposited { id: two });
        assert_ne!(ledger.configuration(), empty);
        assert_eq!(ledger.standard.held, number(200));
        // A deposit whose id is used is refunded; a deposit's bytes staged whole hold nothing and make nothing.
        let root = ledger.tree.root();
        assert_eq!(deposit(&mut ledger, &a, &salt(1), 5), Outcome::Refunded { why: Why::Used, exit: 0 });
        assert_eq!(whole(&mut ledger, &mint(&a, &salt(3)), b""), Outcome::Nothing(Why::Unpaid));
        assert_eq!(ledger.tree.root(), root);
        assert_eq!(ledger.standard.held, number(200));
        // Both coins, 130 of their 200 to Bob.
        let transfer = Transfer::send([one, two], a, b, number(130));
        let [paid, change] = transfer.outputs(&DOMAIN);
        let signature = transfer.sign(&DOMAIN, &alice);
        let sent = whole(&mut ledger, &transfer.body(), &signature);
        assert_eq!(sent, Outcome::Sent { spent: vec![one, two], paid: Some(paid), change: Some(change) });
        assert_eq!(ledger.owned(&b), vec![(paid, number(130))]);
        assert_eq!(ledger.owned(&a), vec![(change, number(70))]);
        // Posted again it does nothing: its coins are spent. With wei, the wei goes back.
        let root = ledger.tree.root();
        assert_eq!(whole(&mut ledger, &transfer.body(), &signature), Outcome::Nothing(Why::Absent));
        let paid_again = ledger.consume(
            &DOMAIN, &transfer.body(), &signature, Entry::Queued { origin: aseity::address(&ALICE_L1), value: number(9) },
        );
        assert_eq!(paid_again, Outcome::Refunded { why: Why::Shape, exit: 1 });
        assert_eq!(ledger.tree.root(), root);
        // Bob cannot spend Alice's change, and Alice cannot spend more than it.
        let theft = Transfer::send([change; 2], b, b, number(1));
        assert_eq!(whole(&mut ledger, &theft.body(), &theft.sign(&DOMAIN, &bob)), Outcome::Nothing(Why::Owner));
        let over = Transfer::send([change; 2], a, b, number(71));
        assert_eq!(whole(&mut ledger, &over.body(), &over.sign(&DOMAIN, &alice)), Outcome::Nothing(Why::Amount));
        // Alice withdraws 50 of her 70 to her L1 account: an exit, and 20 of change.
        let out = Transfer::withdraw([change; 2], a, &ALICE_L1, number(50));
        let [_, left] = out.outputs(&DOMAIN);
        assert_eq!(
            whole(&mut ledger, &out.body(), &out.sign(&DOMAIN, &alice)),
            Outcome::Withdrawn { spent: vec![change], change: Some(left), exit: 2 }
        );
        assert_eq!(ledger.owned(&a), vec![(left, number(20))]);
        assert_eq!(ledger.standard.held, number(150));
        assert_eq!(ledger.standard.outbox.leaves[2], aseity::exit_leaf(&aseity::address(&ALICE_L1), &number(50)));
        // Signed for another machine.
        let elsewhere = Transfer::send([paid, left], b, a, number(150));
        assert_eq!(
            whole(&mut ledger, &elsewhere.body(), &elsewhere.sign(&[4u8; 32], &bob)),
            Outcome::Nothing(Why::Owner)
        );
    }

    #[test]
    fn witnessed_transfers_are_signed_or_nothing() {
        let (alice, bob) = ([1u8; 32], [2u8; 32]);
        let (a, b) = (public_key(&alice), public_key(&bob));
        let coin = mint_id(&a, &salt(1));
        let mut ledger = Ledger::default();
        deposit(&mut ledger, &a, &salt(1), 100);
        let pay = Transfer::send([coin; 2], a, b, number(30));
        let signature = pay.sign(&DOMAIN, &alice);
        // A bad signature, a deposit, another machine's signature: refused, and the machine untouched.
        let before = ledger.configuration();
        let mut bad = signature.clone();
        bad[100] ^= 1;
        assert_eq!(ledger.consume_witnessed(&DOMAIN, &pay.body(), &bad), Err(Unwitnessed::Signature));
        assert_eq!(ledger.consume_witnessed(&DOMAIN, &mint(&a, &salt(2)), b""), Err(Unwitnessed::Shape));
        assert_eq!(
            ledger.consume_witnessed(&DOMAIN, &pay.body(), &pay.sign(&[4u8; 32], &alice)),
            Err(Unwitnessed::Signature)
        );
        assert_eq!(ledger.configuration(), before);
        // Signed: it spends, and the inbox commits to the body alone.
        let mut whole_one = ledger.clone();
        let sent = ledger.consume_witnessed(&DOMAIN, &pay.body(), &signature).unwrap();
        assert!(matches!(sent, Outcome::Sent { .. }));
        assert_eq!(whole(&mut whole_one, &pay.body(), &signature), sent);
        assert_eq!(whole_one.tree.root(), ledger.tree.root());
        assert_ne!(whole_one.inbox(), ledger.inbox());
        // Replayed from the body alone, as a reader of the chain does: the same machine, the same outcome.
        let mut replayed = Ledger::default();
        deposit(&mut replayed, &a, &salt(1), 100);
        assert_eq!(replayed.replay_witnessed(&DOMAIN, &pay.body()), Some(sent.clone()));
        assert_eq!(replayed.configuration(), ledger.configuration());
        assert_eq!(replayed.replay_witnessed(&DOMAIN, &mint(&a, &salt(3))), None);
        // Again, witnessed: signed, so it may be consumed, and does nothing: its coin is spent.
        assert_eq!(ledger.consume_witnessed(&DOMAIN, &pay.body(), &signature), Ok(Outcome::Nothing(Why::Absent)));
    }

    /// The fix the ids are for: a transfer that spends another's change, consumed first, does nothing and leaves
    /// no trace, and the same bytes posted again spend the change.
    #[test]
    fn a_transfer_ahead_of_its_coins_waits_for_them() {
        let (alice, bob) = ([1u8; 32], [2u8; 32]);
        let (a, b) = (public_key(&alice), public_key(&bob));
        let coin = mint_id(&a, &salt(1));
        let start = {
            let mut ledger = Ledger::default();
            deposit(&mut ledger, &a, &salt(1), 100);
            ledger
        };
        let first = Transfer::send([coin; 2], a, b, number(30));
        let [_, change] = first.outputs(&DOMAIN);
        let second = Transfer::send([change; 2], a, b, number(50));
        let t1 = (first.body().to_vec(), first.sign(&DOMAIN, &alice));
        let t2 = (second.body().to_vec(), second.sign(&DOMAIN, &alice));
        let run = |messages: &[&(Vec<u8>, Vec<u8>)]| {
            let mut ledger = start.clone();
            let outcomes: Vec<Outcome> = messages.iter().map(|(f, s)| whole(&mut ledger, f, s)).collect();
            (ledger, outcomes)
        };
        let (in_order, _) = run(&[&t1, &t2]);
        let (out_of_order, outcomes) = run(&[&t2, &t1, &t2]);
        assert_eq!(outcomes[0], Outcome::Nothing(Why::Absent));
        assert!(matches!(outcomes[1], Outcome::Sent { .. }));
        assert!(matches!(outcomes[2], Outcome::Sent { .. }));
        // The coins are the same; only the accumulator, which counts the extra message, differs.
        assert_eq!(in_order.tree.root(), out_of_order.tree.root());
        assert_eq!(in_order.owned(&a), out_of_order.owned(&a));
        assert_eq!(in_order.owned(&b), out_of_order.owned(&b));
        assert_eq!(in_order.owned(&a), vec![(second.outputs(&DOMAIN)[1], number(20))]);
    }
}
