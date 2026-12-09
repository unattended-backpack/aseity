//! The coins app, as executable Rust: toy coins owned by leanSPHINCS keys, their whole state under one Keccak
//! hash, advanced by messages anyone posts.
//!
//! This is the specification. The guest (`crates/coinsapp/guests/coins.py`) proves the same transition, and a
//! browser rebuilds the same state from a chain's logs with this very code: it holds no prover and no field
//! arithmetic, only Keccak-256 and upstream's leanSPHINCS.
//!
//! # State
//!
//! A tree of depth [`DEPTH`] whose leaf `i` is the coin in slot `i`: `keccak256(owner | value)`, the owner a
//! leanSPHINCS public key (32 bytes) and the value a 16-byte cell, or the zero word if the slot is empty or its
//! coin is spent. Slots are filled in order and never reused: `count` is how many have been. The configuration
//! is the tree's root, `count` and the inbox's accumulator, hashed.
//!
//! # Messages
//!
//! A message is two byte streams, as every app of the hub takes them. Every pair of streams has an outcome, and
//! the outcome is a function of the streams and the state alone: what is not one of the two below changes
//! nothing but the accumulator.
//!
//! - **Mint.** The first stream is 48 bytes: a zero cell, then a key. A coin of [`MINT`] is made for the key.
//!   The second stream is ignored.
//! - **Transfer.** The first stream is 128 bytes: the cell `1`, two slots, the owner's key, the recipient's key
//!   and an amount, the three numbers cells below 2^32. The second is the owner's signature of the first, in
//!   this machine ([`Transfer::digest`]). The slots' coins (one coin, if the slots are equal) must be the
//!   owner's and hold at least the amount. They are spent, and two coins are made: the amount for the
//!   recipient, the rest for the owner, each only if it is not zero.
//!
//! A spent slot stays empty for good, so a transfer posted twice does nothing the second time.

use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, SIG_SIZE, SecretKey};
use std::collections::BTreeMap;

/// A Keccak-256 hash.
pub type Word = [u8; 32];
/// A leanSPHINCS public key: `PK.seed | PK.root`.
pub type Key = [u8; 32];
pub const ZERO: Word = [0; 32];

/// The depth of the tree of coins.
pub const DEPTH: usize = 32;
/// The slots there are.
pub const CAPACITY: u64 = 1 << DEPTH;
/// What a mint makes.
pub const MINT: u32 = 100;
/// The bytes a stream is hashed in chunks of (`Codec.flat`).
pub const CHUNK: usize = 272;
/// The longest stream the inbox takes.
pub const MAX_BYTES: usize = 32_767;
/// The bytes of a mint's first stream.
pub const MINT_BYTES: usize = 48;
/// The bytes of a transfer's first stream.
pub const BODY_BYTES: usize = 128;
/// The bytes of a transfer's second stream: upstream's signature, each of its three counters widened from four
/// bytes to a cell.
pub const SIGNATURE_BYTES: usize = SIG_SIZE + 3 * COUNTER_PAD;
const COUNTER_PAD: usize = 12;
/// What a transfer's digest ends with.
pub const TAG_SPEND: u64 = u64::from_le_bytes(*b"coins/tx");
/// What a configuration's preimage ends with.
pub const TAG_CONFIG: u64 = u64::from_le_bytes(*b"coins/cf");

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

/// The inbox's accumulator after a message.
pub fn accumulate(inbox: &Word, first: &[u8], second: &[u8]) -> Word {
    hash(inbox, &hash(&flat(first), &flat(second)))
}

/// A coin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coin {
    pub owner: Key,
    pub value: u32,
}

impl Coin {
    /// The coin as its slot's leaf.
    pub fn leaf(&self) -> Word {
        let mut data = [0u8; 48];
        data[..32].copy_from_slice(&self.owner);
        data[32..].copy_from_slice(&cell(self.value.into()));
        keccak256::hash(&data)
    }
}

/// The tree of coins: [`DEPTH`] levels over leaves that are zero until written.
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

/// Why a message changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Its streams have the lengths of neither kind.
    Shape,
    /// Its first cell is not the kind its lengths are.
    Kind,
    /// A slot or the amount is not a number below 2^32.
    Number,
    /// A slot holds no coin.
    Absent,
    /// A slot's coin is another key's.
    Owner,
    /// The coins hold less than the amount, or more than a coin can.
    Amount,
    /// There are no slots left.
    Full,
    /// The signature is not the owner's of this transfer in this machine.
    Signature,
}

/// What a message did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A coin was made in this slot.
    Minted { slot: u32 },
    /// Coins were spent, and the recipient's coin and the owner's change made in these slots.
    Sent { spent: Vec<u32>, paid: Option<u32>, change: Option<u32> },
    Nothing(Why),
}

/// A transfer, as its first stream says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// The slots of the coins spent: equal for one coin.
    pub slots: [u32; 2],
    pub owner: Key,
    pub to: Key,
    pub amount: u32,
}

impl Transfer {
    /// The first stream.
    pub fn body(&self) -> [u8; BODY_BYTES] {
        let mut out = [0u8; BODY_BYTES];
        out[..16].copy_from_slice(&cell(1));
        out[16..32].copy_from_slice(&cell(self.slots[0].into()));
        out[32..48].copy_from_slice(&cell(self.slots[1].into()));
        out[48..80].copy_from_slice(&self.owner);
        out[80..112].copy_from_slice(&self.to);
        out[112..].copy_from_slice(&cell(self.amount.into()));
        out
    }

    /// What the owner signs: the transfer in the one machine whose domain this is. The domain is the hub's
    /// (`Hub.domain`): the chain, the hub and the machine's index, so a signature is good nowhere else.
    pub fn digest(&self, domain: &Word) -> [u8; 32] {
        digest(domain, &self.body())
    }

    /// The second stream: the signature of the key whose secret this is.
    pub fn sign(&self, domain: &Word, secret: &SecretKey) -> Vec<u8> {
        pad(&lean_sphincs::sign(secret, &self.digest(domain)))
    }
}

/// What is signed of a transfer's first stream.
pub fn digest(domain: &Word, body: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(32 + BODY_BYTES + 16);
    data.extend_from_slice(domain);
    data.extend_from_slice(body);
    data.extend_from_slice(&cell(TAG_SPEND));
    keccak256::hash(&data)
}

/// A mint's first stream.
pub fn mint(owner: &Key) -> Vec<u8> {
    let mut out = cell(0).to_vec();
    out.extend_from_slice(owner);
    out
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
    /// The coins not spent, by slot.
    pub coins: BTreeMap<u32, Coin>,
    /// The slots filled.
    pub count: u64,
    /// The inbox's accumulator over the messages consumed.
    pub inbox: Word,
}

impl Ledger {
    /// A machine holding these coins, with `count` slots counted as filled: a state for tests to start from.
    /// Every coin's slot must be below `count`.
    pub fn with(coins: &[(u32, Coin)], count: u64) -> Self {
        let mut ledger = Self { count, ..Self::default() };
        for &(slot, coin) in coins {
            assert!(u64::from(slot) < count);
            ledger.tree.set(slot, coin.leaf());
            ledger.coins.insert(slot, coin);
        }
        ledger
    }

    /// The hash of the configuration: what the hub holds of the machine.
    pub fn configuration(&self) -> Word {
        let mut data = [0u8; 96];
        data[..32].copy_from_slice(&self.tree.root());
        data[32..48].copy_from_slice(&cell(self.count));
        data[48..80].copy_from_slice(&self.inbox);
        data[80..].copy_from_slice(&cell(TAG_CONFIG));
        keccak256::hash(&data)
    }

    /// The coins of a key, by slot.
    pub fn owned(&self, owner: &Key) -> Vec<(u32, u32)> {
        self.coins.iter().filter(|(_, coin)| coin.owner == *owner).map(|(&slot, coin)| (slot, coin.value)).collect()
    }

    fn make(&mut self, coin: Coin) -> u32 {
        let slot = self.count as u32;
        self.tree.set(slot, coin.leaf());
        self.coins.insert(slot, coin);
        self.count += 1;
        slot
    }

    /// Consume a message posted to the machine whose domain this is.
    pub fn consume(&mut self, domain: &Word, first: &[u8], second: &[u8]) -> Outcome {
        self.inbox = accumulate(&self.inbox, first, second);
        match self.outcome(domain, first, second) {
            Ok(outcome) => outcome,
            Err(why) => Outcome::Nothing(why),
        }
    }

    fn outcome(&mut self, domain: &Word, first: &[u8], second: &[u8]) -> Result<Outcome, Why> {
        if first.len() == MINT_BYTES {
            if first[..16] != cell(0) {
                return Err(Why::Kind);
            }
            if self.count >= CAPACITY {
                return Err(Why::Full);
            }
            let owner = first[16..].try_into().unwrap();
            return Ok(Outcome::Minted { slot: self.make(Coin { owner, value: MINT }) });
        }
        if first.len() != BODY_BYTES || second.len() != SIGNATURE_BYTES {
            return Err(Why::Shape);
        }
        if first[..16] != cell(1) {
            return Err(Why::Kind);
        }
        let number = |at: usize| small(&first[at..at + 16]).ok_or(Why::Number);
        let (a, b, amount) = (number(16)?, number(32)?, number(112)?);
        let owner: Key = first[48..80].try_into().unwrap();
        let to: Key = first[80..112].try_into().unwrap();
        let mut spent = vec![a];
        if b != a {
            spent.push(b);
        }
        let mut held = 0u64;
        for slot in &spent {
            let coin = self.coins.get(slot).ok_or(Why::Absent)?;
            if coin.owner != owner {
                return Err(Why::Owner);
            }
            held += u64::from(coin.value);
        }
        if held >= CAPACITY || u64::from(amount) > held {
            return Err(Why::Amount);
        }
        // Room for two coins, whether or not both are made.
        if self.count + 2 > CAPACITY {
            return Err(Why::Full);
        }
        if !signed(&owner, &digest(domain, first), second) {
            return Err(Why::Signature);
        }
        for slot in &spent {
            self.tree.set(*slot, ZERO);
            self.coins.remove(slot);
        }
        let rest = (held - u64::from(amount)) as u32;
        let paid = (amount != 0).then(|| self.make(Coin { owner: to, value: amount }));
        let change = (rest != 0).then(|| self.make(Coin { owner, value: rest }));
        Ok(Outcome::Sent { spent, paid, change })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_pads_and_unpads() {
        let secret = [7u8; 32];
        let key = public_key(&secret);
        let transfer = Transfer { slots: [0, 0], owner: key, to: [9; 32], amount: 5 };
        let domain = [3u8; 32];
        let stream = transfer.sign(&domain, &secret);
        assert_eq!(stream.len(), SIGNATURE_BYTES);
        assert_eq!(SIGNATURE_BYTES % 16, 0);
        let (bytes, clean) = unpad(&stream);
        assert!(clean);
        assert_eq!(pad(&LeanSphincsSignature::from_bytes(&bytes)), stream);
        assert!(signed(&key, &transfer.digest(&domain), &stream));
        // Another machine's domain, and a byte after a counter.
        assert!(!signed(&key, &transfer.digest(&[4u8; 32]), &stream));
        let mut dirty = stream.clone();
        dirty[counter_offsets()[0] + 4] = 1;
        assert!(!signed(&key, &transfer.digest(&domain), &dirty));
    }

    #[test]
    fn coins_are_minted_sent_and_spent_once() {
        let domain = [3u8; 32];
        let (alice, bob) = ([1u8; 32], [2u8; 32]);
        let (a, b) = (public_key(&alice), public_key(&bob));
        let mut ledger = Ledger::default();
        let empty = ledger.configuration();
        assert_eq!(ledger.consume(&domain, &mint(&a), b""), Outcome::Minted { slot: 0 });
        assert_eq!(ledger.consume(&domain, &mint(&a), b"anything"), Outcome::Minted { slot: 1 });
        assert_ne!(ledger.configuration(), empty);
        // Both coins, 130 of their 200 to Bob.
        let transfer = Transfer { slots: [0, 1], owner: a, to: b, amount: 130 };
        let signature = transfer.sign(&domain, &alice);
        let sent = ledger.consume(&domain, &transfer.body(), &signature);
        assert_eq!(sent, Outcome::Sent { spent: vec![0, 1], paid: Some(2), change: Some(3) });
        assert_eq!(ledger.owned(&b), vec![(2, 130)]);
        assert_eq!(ledger.owned(&a), vec![(3, 70)]);
        // Posted again it does nothing: its coins are spent.
        let root = ledger.tree.root();
        assert_eq!(ledger.consume(&domain, &transfer.body(), &signature), Outcome::Nothing(Why::Absent));
        assert_eq!(ledger.tree.root(), root);
        // Bob cannot spend Alice's change, and Alice cannot spend more than it.
        let theft = Transfer { slots: [3, 3], owner: b, to: b, amount: 1 };
        assert_eq!(
            ledger.consume(&domain, &theft.body(), &theft.sign(&domain, &bob)),
            Outcome::Nothing(Why::Owner)
        );
        let over = Transfer { slots: [3, 3], owner: a, to: b, amount: 71 };
        assert_eq!(
            ledger.consume(&domain, &over.body(), &over.sign(&domain, &alice)),
            Outcome::Nothing(Why::Amount)
        );
        // The whole coin: no change is made.
        let all = Transfer { slots: [3, 3], owner: a, to: b, amount: 70 };
        assert_eq!(
            ledger.consume(&domain, &all.body(), &all.sign(&domain, &alice)),
            Outcome::Sent { spent: vec![3], paid: Some(4), change: None }
        );
        // Signed for another machine.
        let elsewhere = Transfer { slots: [2, 4], owner: b, to: a, amount: 200 };
        assert_eq!(
            ledger.consume(&domain, &elsewhere.body(), &elsewhere.sign(&[4u8; 32], &bob)),
            Outcome::Nothing(Why::Signature)
        );
        assert_eq!(
            ledger.consume(&domain, &elsewhere.body(), &elsewhere.sign(&domain, &bob)),
            Outcome::Sent { spent: vec![2, 4], paid: Some(5), change: None }
        );
        assert_eq!(ledger.count, 6);
    }
}
