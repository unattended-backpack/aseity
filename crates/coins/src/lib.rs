//! The coins app, as executable Rust: toy coins owned by leanSPHINCS keys, their whole state under one Keccak
//! hash, advanced by messages anyone posts.
//!
//! This is the specification. The guest (`crates/coinsapp/guests/coins.py`) proves the same transition, and a
//! browser rebuilds the same state from a chain's logs with this very code: it holds no prover and no field
//! arithmetic, only Keccak-256 and upstream's leanSPHINCS.
//!
//! # State
//!
//! A sparse tree of depth [`DEPTH`] keyed by coin id: the leaf at an id's 256 bits is zero if no coin ever had
//! that id, the hash of the coin (`keccak256(owner | value)`, the owner a leanSPHINCS public key of 32 bytes and
//! the value a 16-byte cell) while it is unspent, and [`SPENT`] once it is spent, for good. The configuration is
//! the tree's root and the inbox's accumulator, hashed.
//!
//! # Ids
//!
//! A coin is named by its id, and an id depends on nothing but the message that makes the coin: never on where
//! that message falls in the inbox. So a transfer can spend the change of another that is not yet settled, and
//! whatever order the two are consumed in, the same bytes name the same coins.
//!
//! - A mint's coin: `keccak256(owner | salt | TAG_MINT)`, the salt a cell the poster picks.
//! - A transfer's coins: `keccak256(digest | index | TAG_OUT)`, the digest what the owner signed (it covers the
//!   machine's domain and the ids spent) and the index 0 for the recipient's coin, 1 for the change.
//!
//! An id is used once: a mint whose id has been used does nothing, and a spent id stays spent. Since a
//! transfer's ids follow from coins it spends, which can be spent once, it too can make its coins once.
//!
//! # Messages
//!
//! A message is two byte streams, as every app of the hub takes them. Every pair of streams has an outcome, and
//! the outcome is a function of the streams and the state alone: what is not one of the two below changes
//! nothing but the accumulator.
//!
//! - **Mint.** The first stream is 64 bytes: a zero cell, a key and a salt. A coin of [`MINT`] is made for the
//!   key under the mint's id. The second stream is ignored.
//! - **Transfer.** The first stream is 160 bytes: the cell `1`, two coin ids, the owner's key, the recipient's
//!   key and an amount, a cell below 2^32. The second is the owner's signature of the first, in this machine
//!   ([`Transfer::digest`]). The coins (one coin, if the ids are equal) must be unspent, the owner's, and hold
//!   at least the amount. They are spent, and two coins are made: the amount for the recipient, the rest for
//!   the owner, each only if it is not zero.
//!
//! A transfer consumed before the coins it spends exist does nothing, and changes nothing: posted again, the
//! same bytes spend them.
//!
//! # Witnessed transfers
//!
//! A transfer that travels off L1 may be consumed **witnessed**: its first stream is on L1 and its signature is
//! not. The inbox commits to it as `hash(flat(first), WITNESSED)`, and the guest asserts the signature it is
//! given verifies: a witnessed transfer whose signature does not is no message at all, and no proof includes
//! it ([`Ledger::consume_witnessed`] refuses it). Every other check fails as it does for a posted transfer:
//! with nothing done. A replayer needs no signature, since every witnessed transfer consumed was signed.

use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, SIG_SIZE, SecretKey};
use std::collections::BTreeMap;

/// A Keccak-256 hash.
pub type Word = [u8; 32];
/// A leanSPHINCS public key: `PK.seed | PK.root`.
pub type Key = [u8; 32];
/// A coin's id.
pub type Id = [u8; 32];
pub const ZERO: Word = [0; 32];

/// The depth of the tree of coins: an id's bits.
pub const DEPTH: usize = 256;
/// What a mint makes.
pub const MINT: u32 = 100;
/// The bytes a stream is hashed in chunks of (`Codec.flat`).
pub const CHUNK: usize = 272;
/// The longest stream the inbox takes.
pub const MAX_BYTES: usize = 32_767;
/// The bytes of a mint's first stream.
pub const MINT_BYTES: usize = 64;
/// The bytes of a transfer's first stream.
pub const BODY_BYTES: usize = 160;
/// The bytes of a transfer's second stream: upstream's signature, each of its three counters widened from four
/// bytes to a cell.
pub const SIGNATURE_BYTES: usize = SIG_SIZE + 3 * COUNTER_PAD;
const COUNTER_PAD: usize = 12;
/// The leaf of a spent coin: the cell 1, then a zero cell. No coin's hash is it.
pub const SPENT: Word = {
    let mut out = [0u8; 32];
    out[0] = 1;
    out
};
/// What a transfer's digest ends with.
pub const TAG_SPEND: u64 = u64::from_le_bytes(*b"coins/tx");
/// What a configuration's preimage ends with.
pub const TAG_CONFIG: u64 = u64::from_le_bytes(*b"coins/c2");
/// What a mint's id ends with.
pub const TAG_MINT: u64 = u64::from_le_bytes(*b"coins/mi");
/// What the id of a coin a transfer makes ends with.
pub const TAG_OUT: u64 = u64::from_le_bytes(*b"coins/ou");
/// What stands for the second stream in a witnessed message's commitment: this tag as a cell, then a zero
/// cell. No stream's `flat` is it.
pub const TAG_WITNESS: u64 = u64::from_le_bytes(*b"pcs/witn");
pub const WITNESSED: Word = {
    let mut out = [0u8; 32];
    let tag = TAG_WITNESS.to_le_bytes();
    let mut i = 0;
    while i < 8 {
        out[i] = tag[i];
        i += 1;
    }
    out
};

/// A number as a cell: sixteen bytes, little-endian.
pub fn cell(n: u64) -> [u8; 16] {
    let mut out = [0; 16];
    out[..8].copy_from_slice(&n.to_le_bytes());
    out
}

/// A cell that is a number below 2^32, as that number.
fn small(cell: &[u8]) -> Option<u32> {
    cell[4..16].iter().all(|&b| b == 0).then(|| u32::from_le_bytes(cell[..4].try_into().unwrap()))
}

/// A node of every tree here: the hash of its two children.
pub fn hash(left: &Word, right: &Word) -> Word {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(left);
    data[32..].copy_from_slice(right);
    keccak256::hash(&data)
}

/// What the inbox hashes of a stream (`Codec.flat`): its bytes zero-padded to whole chunks, then 32 bytes that
/// start with its length.
pub fn flat(stream: &[u8]) -> Word {
    let padded = stream.len().div_ceil(CHUNK) * CHUNK;
    let mut data = vec![0u8; padded + 32];
    data[..stream.len()].copy_from_slice(stream);
    data[padded..padded + 8].copy_from_slice(&(stream.len() as u64).to_le_bytes());
    keccak256::hash(&data)
}

/// What the inbox commits to of a message posted whole.
pub fn commitment(first: &[u8], second: &[u8]) -> Word {
    hash(&flat(first), &flat(second))
}

/// What the inbox commits to of a witnessed message: its first stream only.
pub fn witnessed_commitment(first: &[u8]) -> Word {
    hash(&flat(first), &WITNESSED)
}

/// The inbox's accumulator after a message.
pub fn accumulate(inbox: &Word, first: &[u8], second: &[u8]) -> Word {
    hash(inbox, &commitment(first, second))
}

/// A message as a machine consumes it: whole, or witnessed (its second stream known to the prover only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Posting {
    pub first: Vec<u8>,
    pub second: Vec<u8>,
    pub witnessed: bool,
}

impl Posting {
    pub fn whole(first: &[u8], second: &[u8]) -> Self {
        Self { first: first.to_vec(), second: second.to_vec(), witnessed: false }
    }

    pub fn witnessed(first: &[u8], second: &[u8]) -> Self {
        Self { first: first.to_vec(), second: second.to_vec(), witnessed: true }
    }

    /// What the inbox commits to of it.
    pub fn commitment(&self) -> Word {
        if self.witnessed { witnessed_commitment(&self.first) } else { commitment(&self.first, &self.second) }
    }
}

/// Why a witnessed message cannot be consumed: no proof could include it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwitnessed {
    /// Its streams are not a transfer's lengths, or its first cell is not a transfer's.
    Shape,
    /// Its signature is not the owner's of this transfer in this machine.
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

/// The id of the coin a mint makes.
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
    pub value: u32,
}

impl Coin {
    /// The coin as its id's leaf.
    pub fn leaf(&self) -> Word {
        let mut data = [0u8; 48];
        data[..32].copy_from_slice(&self.owner);
        data[32..].copy_from_slice(&cell(self.value.into()));
        keccak256::hash(&data)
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
    /// Its first cell is not the kind its lengths are.
    Kind,
    /// The amount is not a number below 2^32.
    Number,
    /// A coin it spends is not there: never made, or spent.
    Absent,
    /// A coin it spends is another key's.
    Owner,
    /// The coins hold less than the amount, or more than a coin can.
    Amount,
    /// The signature is not the owner's of this transfer in this machine.
    Signature,
    /// The id of a coin it would make has been used.
    Used,
}

/// What a message did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A coin was made with this id.
    Minted { id: Id },
    /// Coins were spent, and the recipient's coin and the owner's change made with these ids.
    Sent { spent: Vec<Id>, paid: Option<Id>, change: Option<Id> },
    Nothing(Why),
}

/// A transfer, as its first stream says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// The ids of the coins spent: equal for one coin.
    pub coins: [Id; 2],
    pub owner: Key,
    pub to: Key,
    pub amount: u32,
}

impl Transfer {
    /// The first stream.
    pub fn body(&self) -> [u8; BODY_BYTES] {
        let mut out = [0u8; BODY_BYTES];
        out[..16].copy_from_slice(&cell(1));
        out[16..48].copy_from_slice(&self.coins[0]);
        out[48..80].copy_from_slice(&self.coins[1]);
        out[80..112].copy_from_slice(&self.owner);
        out[112..144].copy_from_slice(&self.to);
        out[144..].copy_from_slice(&cell(self.amount.into()));
        out
    }

    /// What the owner signs: the transfer in the one machine whose domain this is. The domain is the hub's
    /// (`Hub.domain`): the chain, the hub and the machine's index, so a signature is good nowhere else.
    pub fn digest(&self, domain: &Word) -> [u8; 32] {
        digest(domain, &self.body())
    }

    /// The ids of the coins it makes, if it does: the recipient's, then the change.
    pub fn outputs(&self, domain: &Word) -> [Id; 2] {
        let digest = self.digest(domain);
        [out_id(&digest, 0), out_id(&digest, 1)]
    }

    /// The second stream: the signature of the key whose secret this is.
    pub fn sign(&self, domain: &Word, secret: &SecretKey) -> Vec<u8> {
        pad(&lean_sphincs::sign(secret, &self.digest(domain)))
    }
}

/// A mint's first stream.
pub fn mint(owner: &Key, salt: &[u8; 16]) -> Vec<u8> {
    let mut out = cell(0).to_vec();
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

/// The public key of a secret.
pub fn public_key(secret: &SecretKey) -> Key {
    lean_sphincs::key_gen(secret).to_bytes()
}

/// Where the layers' counters are in upstream's serialization: after the randomizer and the FORS openings, each
/// layer's counter leads it.
fn counter_offsets() -> [usize; 3] {
    use lean_sphincs::internals::{COUNTER_LEN, FORS_OPENING_SIZE, FORS_TREES, LAYER_HEIGHTS, N, V};
    let mut at = N + FORS_TREES * FORS_OPENING_SIZE;
    LAYER_HEIGHTS.map(|height| {
        let here = at;
        at += COUNTER_LEN + V * N + height * N;
        here
    })
}

/// A signature as a transfer's second stream: upstream's bytes, with twelve zero bytes after each counter, so
/// that every value is a cell.
pub fn pad(signature: &LeanSphincsSignature) -> Vec<u8> {
    let bytes = signature.to_bytes();
    let mut out = Vec::with_capacity(SIGNATURE_BYTES);
    let mut from = 0;
    for at in counter_offsets() {
        out.extend_from_slice(&bytes[from..at + 4]);
        out.extend_from_slice(&[0; COUNTER_PAD]);
        from = at + 4;
    }
    out.extend_from_slice(&bytes[from..]);
    out
}

/// A second stream of the signature's length as upstream's bytes, and whether the bytes after its counters are
/// zero. A signature whose are not is no signature.
pub fn unpad(stream: &[u8]) -> ([u8; SIG_SIZE], bool) {
    assert_eq!(stream.len(), SIGNATURE_BYTES);
    let mut out = [0u8; SIG_SIZE];
    let (mut from, mut to, mut clean) = (0, 0, true);
    for (k, at) in counter_offsets().into_iter().enumerate() {
        let len = at + 4 - to;
        out[to..to + len].copy_from_slice(&stream[from..from + len]);
        clean &= stream[from + len..from + len + COUNTER_PAD].iter().all(|&b| b == 0);
        from += len + COUNTER_PAD;
        to += len;
        debug_assert_eq!(from, to + (k + 1) * COUNTER_PAD);
    }
    out[to..].copy_from_slice(&stream[from..]);
    (out, clean)
}

/// Whether a second stream of the signature's length is `owner`'s signature of `digest`.
pub fn signed(owner: &Key, digest: &[u8; 32], stream: &[u8]) -> bool {
    let (bytes, clean) = unpad(stream);
    clean
        && lean_sphincs::verify(
            &LeanSphincsPublicKey::from_bytes(owner),
            digest,
            &LeanSphincsSignature::from_bytes(&bytes),
        )
}

/// The machine.
#[derive(Clone, Default)]
pub struct Ledger {
    pub tree: Tree,
    /// The coins not spent, by id.
    pub coins: BTreeMap<Id, Coin>,
    /// The inbox's accumulator over the messages consumed.
    pub inbox: Word,
}

impl Ledger {
    /// A machine holding these coins: a state for tests to start from.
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
        let mut data = [0u8; 80];
        data[..32].copy_from_slice(&self.tree.root());
        data[32..64].copy_from_slice(&self.inbox);
        data[64..].copy_from_slice(&cell(TAG_CONFIG));
        keccak256::hash(&data)
    }

    /// The coins of a key, by id.
    pub fn owned(&self, owner: &Key) -> Vec<(Id, u32)> {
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

    /// Whether a witnessed message may be consumed by the machine whose domain this is: a transfer, signed.
    pub fn witnessable(domain: &Word, first: &[u8], second: &[u8]) -> Result<(), Unwitnessed> {
        if first.len() != BODY_BYTES || second.len() != SIGNATURE_BYTES || first[..16] != cell(1) {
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

    /// Consume a witnessed transfer a settlement consumed, from its first stream alone: its signature was judged
    /// by the proof that settled it, and the machine needs nothing more of it. `None`, and nothing done, for a
    /// first stream no witnessed transfer has, which no settlement consumed.
    pub fn replay_witnessed(&mut self, domain: &Word, first: &[u8]) -> Option<Outcome> {
        if first.len() != BODY_BYTES || first[..16] != cell(1) {
            return None;
        }
        self.inbox = hash(&self.inbox, &witnessed_commitment(first));
        Some(match self.outcome(domain, first, None) {
            Ok(outcome) => outcome,
            Err(why) => Outcome::Nothing(why),
        })
    }

    /// Consume a message either way: `None` for a witnessed one that may not be.
    pub fn take(&mut self, domain: &Word, posting: &Posting) -> Option<Outcome> {
        if posting.witnessed {
            self.consume_witnessed(domain, &posting.first, &posting.second).ok()
        } else {
            Some(self.consume(domain, &posting.first, &posting.second))
        }
    }

    /// Consume a message posted to the machine whose domain this is.
    pub fn consume(&mut self, domain: &Word, first: &[u8], second: &[u8]) -> Outcome {
        self.inbox = accumulate(&self.inbox, first, second);
        match self.outcome(domain, first, Some(second)) {
            Ok(outcome) => outcome,
            Err(why) => Outcome::Nothing(why),
        }
    }

    /// What a message does: `signature` is its second stream, or `None` for a witnessed transfer, whose signature
    /// was judged before.
    fn outcome(&mut self, domain: &Word, first: &[u8], signature: Option<&[u8]>) -> Result<Outcome, Why> {
        if first.len() == MINT_BYTES {
            if first[..16] != cell(0) {
                return Err(Why::Kind);
            }
            let owner: Key = first[16..48].try_into().unwrap();
            let id = mint_id(&owner, first[48..64].try_into().unwrap());
            if self.used(&id) {
                return Err(Why::Used);
            }
            self.make(&id, Coin { owner, value: MINT });
            return Ok(Outcome::Minted { id });
        }
        if first.len() != BODY_BYTES || signature.is_some_and(|second| second.len() != SIGNATURE_BYTES) {
            return Err(Why::Shape);
        }
        if first[..16] != cell(1) {
            return Err(Why::Kind);
        }
        let amount = small(&first[144..160]).ok_or(Why::Number)?;
        let (a, b): (Id, Id) = (first[16..48].try_into().unwrap(), first[48..80].try_into().unwrap());
        let owner: Key = first[80..112].try_into().unwrap();
        let to: Key = first[112..144].try_into().unwrap();
        let mut spent = vec![a];
        if b != a {
            spent.push(b);
        }
        let mut held = 0u64;
        for id in &spent {
            let coin = self.coins.get(id).ok_or(Why::Absent)?;
            if coin.owner != owner {
                return Err(Why::Owner);
            }
            held += u64::from(coin.value);
        }
        if held >> 32 != 0 || u64::from(amount) > held {
            return Err(Why::Amount);
        }
        let digest = digest(domain, first);
        if signature.is_some_and(|second| !signed(&owner, &digest, second)) {
            return Err(Why::Signature);
        }
        let rest = (held - u64::from(amount)) as u32;
        let (paid, change) = (out_id(&digest, 0), out_id(&digest, 1));
        // Never so while ids are hashes: a transfer's ids are its own, and it makes them once.
        if (amount != 0 && self.used(&paid)) || (rest != 0 && self.used(&change)) {
            return Err(Why::Used);
        }
        for id in &spent {
            self.tree.set(id, SPENT);
            self.coins.remove(id);
        }
        let paid = (amount != 0).then(|| {
            self.make(&paid, Coin { owner: to, value: amount });
            paid
        });
        let change = (rest != 0).then(|| {
            self.make(&change, Coin { owner, value: rest });
            change
        });
        Ok(Outcome::Sent { spent, paid, change })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: Word = [3u8; 32];

    fn salt(n: u8) -> [u8; 16] {
        [n; 16]
    }

    #[test]
    fn a_signature_pads_and_unpads() {
        let secret = [7u8; 32];
        let key = public_key(&secret);
        let transfer = Transfer { coins: [[5; 32]; 2], owner: key, to: [9; 32], amount: 5 };
        let stream = transfer.sign(&DOMAIN, &secret);
        assert_eq!(stream.len(), SIGNATURE_BYTES);
        assert_eq!(SIGNATURE_BYTES % 16, 0);
        let (bytes, clean) = unpad(&stream);
        assert!(clean);
        assert_eq!(pad(&LeanSphincsSignature::from_bytes(&bytes)), stream);
        assert!(signed(&key, &transfer.digest(&DOMAIN), &stream));
        // Another machine's domain, and a byte after a counter.
        assert!(!signed(&key, &transfer.digest(&[4u8; 32]), &stream));
        let mut dirty = stream.clone();
        dirty[counter_offsets()[0] + 4] = 1;
        assert!(!signed(&key, &transfer.digest(&DOMAIN), &dirty));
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
    fn coins_are_minted_sent_and_spent_once() {
        let (alice, bob) = ([1u8; 32], [2u8; 32]);
        let (a, b) = (public_key(&alice), public_key(&bob));
        let mut ledger = Ledger::default();
        let empty = ledger.configuration();
        let (one, two) = (mint_id(&a, &salt(1)), mint_id(&a, &salt(2)));
        assert_eq!(ledger.consume(&DOMAIN, &mint(&a, &salt(1)), b""), Outcome::Minted { id: one });
        assert_eq!(ledger.consume(&DOMAIN, &mint(&a, &salt(2)), b"anything"), Outcome::Minted { id: two });
        assert_ne!(ledger.configuration(), empty);
        // A mint posted again does nothing: its id is used.
        let root = ledger.tree.root();
        assert_eq!(ledger.consume(&DOMAIN, &mint(&a, &salt(1)), b""), Outcome::Nothing(Why::Used));
        assert_eq!(ledger.tree.root(), root);
        // Both coins, 130 of their 200 to Bob.
        let transfer = Transfer { coins: [one, two], owner: a, to: b, amount: 130 };
        let [paid, change] = transfer.outputs(&DOMAIN);
        let signature = transfer.sign(&DOMAIN, &alice);
        let sent = ledger.consume(&DOMAIN, &transfer.body(), &signature);
        assert_eq!(sent, Outcome::Sent { spent: vec![one, two], paid: Some(paid), change: Some(change) });
        assert_eq!(ledger.owned(&b), vec![(paid, 130)]);
        assert_eq!(ledger.owned(&a), vec![(change, 70)]);
        // Posted again it does nothing: its coins are spent.
        let root = ledger.tree.root();
        assert_eq!(ledger.consume(&DOMAIN, &transfer.body(), &signature), Outcome::Nothing(Why::Absent));
        assert_eq!(ledger.tree.root(), root);
        // A spent id is used: minting it again does nothing (here, a mint whose id is a spent mint's).
        assert_eq!(ledger.consume(&DOMAIN, &mint(&a, &salt(2)), b""), Outcome::Nothing(Why::Used));
        // Bob cannot spend Alice's change, and Alice cannot spend more than it.
        let theft = Transfer { coins: [change; 2], owner: b, to: b, amount: 1 };
        assert_eq!(ledger.consume(&DOMAIN, &theft.body(), &theft.sign(&DOMAIN, &bob)), Outcome::Nothing(Why::Owner));
        let over = Transfer { coins: [change; 2], owner: a, to: b, amount: 71 };
        assert_eq!(ledger.consume(&DOMAIN, &over.body(), &over.sign(&DOMAIN, &alice)), Outcome::Nothing(Why::Amount));
        // The whole coin: no change is made.
        let all = Transfer { coins: [change; 2], owner: a, to: b, amount: 70 };
        let [all_paid, _] = all.outputs(&DOMAIN);
        assert_eq!(
            ledger.consume(&DOMAIN, &all.body(), &all.sign(&DOMAIN, &alice)),
            Outcome::Sent { spent: vec![change], paid: Some(all_paid), change: None }
        );
        // Signed for another machine.
        let elsewhere = Transfer { coins: [paid, all_paid], owner: b, to: a, amount: 200 };
        assert_eq!(
            ledger.consume(&DOMAIN, &elsewhere.body(), &elsewhere.sign(&[4u8; 32], &bob)),
            Outcome::Nothing(Why::Signature)
        );
        assert!(matches!(
            ledger.consume(&DOMAIN, &elsewhere.body(), &elsewhere.sign(&DOMAIN, &bob)),
            Outcome::Sent { change: None, .. }
        ));
    }

    #[test]
    fn witnessed_transfers_are_signed_or_nothing() {
        let (alice, bob) = ([1u8; 32], [2u8; 32]);
        let (a, b) = (public_key(&alice), public_key(&bob));
        let coin = mint_id(&a, &salt(1));
        let mut ledger = Ledger::default();
        ledger.consume(&DOMAIN, &mint(&a, &salt(1)), b"");
        let pay = Transfer { coins: [coin; 2], owner: a, to: b, amount: 30 };
        let signature = pay.sign(&DOMAIN, &alice);
        // A bad signature, a mint, another machine's signature: refused, and the machine untouched.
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
        let mut whole = ledger.clone();
        let sent = ledger.consume_witnessed(&DOMAIN, &pay.body(), &signature).unwrap();
        assert!(matches!(sent, Outcome::Sent { .. }));
        assert_eq!(whole.consume(&DOMAIN, &pay.body(), &signature), sent);
        assert_eq!(whole.tree.root(), ledger.tree.root());
        assert_ne!(whole.inbox, ledger.inbox);
        assert_eq!(ledger.inbox, hash(&before_inbox(&whole, &DOMAIN), &witnessed_commitment(&pay.body())));
        // Replayed from the body alone, as a reader of the chain does: the same machine, the same outcome.
        let mut replayed = Ledger::default();
        replayed.consume(&DOMAIN, &mint(&a, &salt(1)), b"");
        assert_eq!(replayed.replay_witnessed(&DOMAIN, &pay.body()), Some(sent.clone()));
        assert_eq!(replayed.configuration(), ledger.configuration());
        assert_eq!(replayed.replay_witnessed(&DOMAIN, &mint(&a, &salt(3))), None);
        // Again, witnessed: signed, so it may be consumed, and does nothing: its coin is spent.
        assert_eq!(ledger.consume_witnessed(&DOMAIN, &pay.body(), &signature), Ok(Outcome::Nothing(Why::Absent)));
    }

    /// The inbox before the last message `ledger` consumed: here, the one after the mint.
    fn before_inbox(_: &Ledger, _: &Word) -> Word {
        let mut ledger = Ledger::default();
        ledger.consume(&DOMAIN, &mint(&public_key(&[1u8; 32]), &salt(1)), b"");
        ledger.inbox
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
            ledger.consume(&DOMAIN, &mint(&a, &salt(1)), b"");
            ledger
        };
        let first = Transfer { coins: [coin; 2], owner: a, to: b, amount: 30 };
        let [_, change] = first.outputs(&DOMAIN);
        let second = Transfer { coins: [change; 2], owner: a, to: b, amount: 50 };
        let t1 = (first.body().to_vec(), first.sign(&DOMAIN, &alice));
        let t2 = (second.body().to_vec(), second.sign(&DOMAIN, &alice));
        let run = |messages: &[&(Vec<u8>, Vec<u8>)]| {
            let mut ledger = start.clone();
            let outcomes: Vec<Outcome> = messages.iter().map(|(f, s)| ledger.consume(&DOMAIN, f, s)).collect();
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
        assert_eq!(in_order.owned(&a), vec![(second.outputs(&DOMAIN)[1], 20)]);
    }
}
