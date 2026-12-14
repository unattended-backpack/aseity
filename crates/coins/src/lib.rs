//! The coins app, as executable Rust: coins of wei owned by keys a machine's credential discloses, their whole state
//! under one Keccak hash, advanced by messages anyone posts, on the machine standard (`aseity`).
//!
//! This is the specification. The guests (`crates/coinsapp/guests`) prove the same transition, and a browser rebuilds
//! the same state from a chain's logs with this very code: it holds no prover and no field arithmetic, only
//! Keccak-256.
//!
//! # State
//!
//! A sparse tree of depth [`DEPTH`] keyed by coin id: the leaf at an id's 256 bits is zero if no coin ever had
//! that id, the hash of the coin (`H(owner, value)`, the owner a key and the value a `uint256` of wei) while it is
//! unspent, and [`SPENT`] once it is spent, for good. The tree's root is the kind's word in the standard's envelope,
//! which also holds the inbox, the wei the machine holds, its outbox and the spent tags ([`aseity::Ledger`]).
//!
//! # Keys
//!
//! A key is what the standard calls a disclosed key: `H("hub/dkey" | chain | hub | machine | secret)`, of one
//! machine ([`Place::key`]). Only the secret's holder can make a credential that discloses it, and a transfer's
//! credential does: the machine is transparent by design, and every transfer names the key whose coins it spends.
//!
//! # Ids
//!
//! A coin is named by its id, and an id depends on nothing but the message that makes the coin: never on where
//! that message falls in the inbox. So a transfer can spend the change of another that is not yet settled, and
//! whatever order the two are consumed in, the same bytes name the same coins.
//!
//! - A deposit's coin: `keccak256(owner | salt | TAG_MINT)`, the salt a cell the depositor picks.
//! - A transfer's coins: `keccak256(digest | index | TAG_OUT)`, the digest `H(domain | kind | coins | key | to |
//!   amount | TAG_SPEND)` ([`digest`]), which covers the machine's domain, the ids spent and the owner's key, and
//!   the index 0 for the recipient's coin, 1 for the change. A withdrawal makes only the change.
//!
//! An id is used once: a deposit whose id has been used is refunded, and a spent id stays spent. Since a
//! transfer's ids follow from coins it spends, which can be spent once, it too can make its coins once.
//!
//! # Messages
//!
//! Every message has an outcome, and the outcome is a function of the message and the state alone.
//!
//! - **Deposit.** A message through the vault that holds wei and whose first stream is 64 bytes: a zero cell, a key
//!   and a salt. A coin of the wei it holds is made for the key under the deposit's id. The second stream is ignored.
//!   Any other message through the vault that holds wei is refunded to its account, and a message through the vault
//!   that holds none does nothing; a witnessed one is refused, and no leaf consumes it.
//! - **Transfer.** An entry of a posted batch, of kind [`SPEND`], whose payload is 144 bytes ([`Transfer::payload`]):
//!   the cell `1`, two coin ids, the recipient's key and an amount, a `uint256`. Its credential's outputs carry one
//!   tag and the owner's key. The coins (one coin, if the ids are equal) must be unspent, the key's, and hold at
//!   least the amount. They are spent, and two coins are made: the amount for the recipient, the rest for the
//!   owner, each only if it is not zero.
//! - **Withdrawal.** As a transfer, with the cell `2` and an L1 account (a word, the address in its low twenty
//!   bytes) where the recipient's key was. The amount leaves the machine as an exit to the account, which its
//!   vault pays; the rest is the owner's change.
//!
//! The standard decides first whether it takes an entry (its batch accepted, its expiry inside the window, its tag
//! unspent); a transfer it takes applies unless the kind refuses it ([`Why`]), and then its tag is spent, so the same
//! entry posted again is refused as spent. A transfer the kind refuses spends no tag: consumed before the coins it
//! spends exist, it does nothing, and posted again the same entry spends them. The machine has no anchors: an
//! expiry runs from the batch's epoch to the latest batch end's plus [`RULES`]' lifetime.

use aseity::{Entry, Hints, Rules};
use std::collections::BTreeMap;

/// A Keccak-256 hash.
pub type Word = [u8; 32];
/// A key: the disclosed key of a secret on one machine ([`Place::key`]). A coin is owned by a key.
pub type Key = [u8; 32];
/// A secret, whose holder alone can disclose its key.
pub type Secret = [u8; 32];
/// A coin's id.
pub type Id = [u8; 32];
pub const ZERO: Word = [0; 32];

/// Where a machine is: the standard's.
pub use aseity::posted::Place;

/// The depth of the tree of coins: an id's bits.
pub const DEPTH: usize = 256;
/// The bytes a stream is hashed in chunks of (`Codec.flat`).
pub use aseity::CHUNK;
/// The longest stream the inbox takes.
pub const MAX_BYTES: usize = 32_767;
/// The bytes of a deposit's first stream.
pub const MINT_BYTES: usize = 64;
/// The bytes of a transfer's or a withdrawal's payload.
pub const PAYLOAD_BYTES: usize = 144;
/// The bytes a transfer's digest is taken over, its domain and tag aside: the payload with the owner's key after the
/// coins.
pub const BODY_BYTES: usize = PAYLOAD_BYTES + 32;
/// The first cell of each kind of message.
pub const KIND_DEPOSIT: u64 = 0;
pub const KIND_TRANSFER: u64 = 1;
pub const KIND_WITHDRAW: u64 = 2;
/// The kind of entry a transfer or a withdrawal travels as.
pub const SPEND: u64 = 1;
/// The machine's rules: no anchors, epochs of 2^10 seconds, an entry good for eight past the latest batch end.
pub const RULES: Rules = Rules { epoch_log: 10, life: 8, anchored: false, repeatable: false };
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
    /// Its streams or its payload have no kind's length.
    Shape,
    /// It is an entry of another kind, or its first cell is not a kind its length has.
    Kind,
    /// Its credential's outputs do not carry one tag and a key.
    Credential,
    /// A coin it spends is not there: never made, or spent.
    Absent,
    /// A coin it spends is another key's.
    Owner,
    /// The coins hold less than the amount.
    Amount,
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
    /// An entry the standard refused: nothing changed but the cursor.
    Refused(aseity::Refusal),
    Nothing(Why),
}

/// A transfer or a withdrawal, as its payload says it. Its owner is whoever's key its credential discloses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// [`KIND_TRANSFER`] or [`KIND_WITHDRAW`].
    pub kind: u64,
    /// The ids of the coins spent: equal for one coin.
    pub coins: [Id; 2],
    /// The recipient's key, or for a withdrawal the L1 account paid, as a word.
    pub to: Word,
    /// The wei sent, a `uint256`.
    pub amount: Word,
}

impl Transfer {
    /// A transfer of `amount` wei to the key `to`.
    pub fn send(coins: [Id; 2], to: Key, amount: Word) -> Self {
        Self { kind: KIND_TRANSFER, coins, to, amount }
    }

    /// A withdrawal of `amount` wei to the L1 account `to`.
    pub fn withdraw(coins: [Id; 2], to: &[u8; 20], amount: Word) -> Self {
        Self { kind: KIND_WITHDRAW, coins, to: aseity::address(to), amount }
    }

    /// The payload.
    pub fn payload(&self) -> [u8; PAYLOAD_BYTES] {
        let mut out = [0u8; PAYLOAD_BYTES];
        out[..16].copy_from_slice(&cell(self.kind));
        out[16..48].copy_from_slice(&self.coins[0]);
        out[48..80].copy_from_slice(&self.coins[1]);
        out[80..112].copy_from_slice(&self.to);
        out[112..].copy_from_slice(&self.amount);
        out
    }

    /// A payload as the transfer it says, if it is a payload's length.
    pub fn read(payload: &[u8]) -> Option<Self> {
        if payload.len() != PAYLOAD_BYTES {
            return None;
        }
        let word = |at: usize| -> Word { payload[at..at + 32].try_into().unwrap() };
        let kind = u64::from_le_bytes(payload[..8].try_into().unwrap());
        let kind = if payload[8..16].iter().all(|&b| b == 0) && kind <= 2 { kind } else { u64::MAX };
        Some(Self { kind, coins: [word(16), word(48)], to: word(80), amount: word(112) })
    }

    /// What its ids hang on, in the machine whose domain this is, spending `owner`'s coins (`digest`).
    pub fn digest(&self, domain: &Word, owner: &Key) -> [u8; 32] {
        digest(domain, &self.payload(), owner)
    }

    /// The ids of the coins it makes, if it does: the recipient's, then the change.
    pub fn outputs(&self, domain: &Word, owner: &Key) -> [Id; 2] {
        let digest = self.digest(domain, owner);
        [out_id(&digest, 0), out_id(&digest, 1)]
    }

    /// Its credential's outputs, made by the holder of `secret` on the machine at `place`: the payload's hash, the
    /// place, the expiry, one tag of the nonce `x`, and the key.
    pub fn credential(&self, place: &Place, secret: &Secret, x: &Word, expiry: u64) -> aseity::posted::Outputs {
        aseity::posted::Outputs {
            msg_hash: keccak256::hash(&self.payload()),
            chain: place.chain,
            hub: place.hub,
            machine: place.machine,
            expiry,
            tags: vec![place.tag(secret, x)],
            key: Some(place.key(secret)),
        }
    }

    /// The entry it travels as, its credential a proof of the program `pid` ([`Transfer::credential`]).
    pub fn entry(&self, place: &Place, secret: &Secret, x: &Word, expiry: u64, pid: &Word) -> aseity::posted::Entry {
        aseity::posted::Entry {
            machine: place.machine,
            kind: SPEND,
            pid: *pid,
            outputs: self.credential(place, secret, x, expiry).bytes(),
            payload: self.payload().to_vec(),
        }
    }
}

/// A deposit's first stream: the coin's key and salt.
pub fn mint(owner: &Key, salt: &[u8; 16]) -> Vec<u8> {
    let mut out = cell(KIND_DEPOSIT).to_vec();
    out.extend_from_slice(owner);
    out.extend_from_slice(salt);
    out
}

/// What a transfer's ids hang on: `H(domain | kind | coins | owner | to | amount | TAG_SPEND)`, the payload with the
/// owner's key after its coins.
pub fn digest(domain: &Word, payload: &[u8], owner: &Key) -> [u8; 32] {
    assert_eq!(payload.len(), PAYLOAD_BYTES);
    let mut data = Vec::with_capacity(32 + BODY_BYTES + 16);
    data.extend_from_slice(domain);
    data.extend_from_slice(&payload[..80]);
    data.extend_from_slice(owner);
    data.extend_from_slice(&payload[80..]);
    data.extend_from_slice(&cell(TAG_SPEND));
    keccak256::hash(&data)
}

/// The key of a secret on the machine at `place`.
pub fn public_key(place: &Place, secret: &Secret) -> Key {
    place.key(secret)
}

/// The machine.
#[derive(Clone, Default)]
pub struct Ledger {
    pub tree: Tree,
    /// The coins not spent, by id.
    pub coins: BTreeMap<Id, Coin>,
    /// The standard's part: the inbox, the wei held, the outbox, the spent tags and the batch cursor.
    pub standard: aseity::Ledger,
}

/// What an entry came to: the standard's account of it, and what it did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consumed {
    pub standard: aseity::Consumed,
    pub outcome: Outcome,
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

    /// Consume a message through the vault: `None`, and nothing done, for a witnessed one, which no leaf consumes.
    pub fn take(&mut self, posting: &Posting) -> Option<Outcome> {
        match posting.entry {
            Entry::Witnessed => None,
            Entry::Reveal { c, index } => self.reveal(&c, index, &posting.first),
            entry => Some(self.consume(&posting.first, &posting.second, entry)),
        }
    }

    /// Consume the reveal `first` of the private commitment `c`: it claims the escrow's entry `index`, which must be
    /// open under `c`, and the entry's wei is what the reveal holds. A coins machine keeps no secret in its private
    /// run: its commitment is [`hollow_commitment`], which anyone holding the reveal checks, with no proof. `None`,
    /// and nothing done, if `c` is not the reveal's or entry `index` is not open under it: then no leaf consumes the
    /// reveal.
    pub fn reveal(&mut self, c: &Word, index: u64, first: &[u8]) -> Option<Outcome> {
        if *c != hollow_commitment(first) {
            return None;
        }
        let (origin, value) = self.standard.reveal(&flat(first), c, index, &mut Hints::default())?;
        if value == ZERO {
            return Some(Outcome::Nothing(Why::Unpaid));
        }
        Some(self.deposit_or_refund(first, &origin, &value))
    }

    /// Consume a message through the vault that is neither witnessed nor a reveal: queued, staged whole, or a fact's.
    pub fn consume(&mut self, first: &[u8], second: &[u8], entry: Entry) -> Outcome {
        assert!(!matches!(entry, Entry::Witnessed | Entry::Reveal { .. }), "no leaf consumes a witnessed message, and a reveal is `reveal`'s");
        let taken = self.standard.take(&entry, &flat(first), &flat(second), &mut Hints::default());
        if taken.entry == 0 && (first.is_empty() || first == aseity::CANCEL) {
            return Outcome::Escrow(self.standard.wei(&flat(first), &flat(second), second, &taken, false, &mut Hints::default()));
        }
        if taken.paid {
            return self.deposit_or_refund(first, &taken.origin, &taken.value);
        }
        if first.len() == MINT_BYTES {
            return Outcome::Nothing(if first[..16] == cell(KIND_DEPOSIT) { Why::Unpaid } else { Why::Kind });
        }
        Outcome::Nothing(Why::Shape)
    }

    /// Wei a message holds: its deposit's coin, or paid back to `origin`.
    fn deposit_or_refund(&mut self, first: &[u8], origin: &Word, value: &Word) -> Outcome {
        let why = match self.deposit(first, value) {
            Ok(id) => return Outcome::Deposited { id },
            Err(why) => why,
        };
        let exit = self.standard.outbox.exits();
        if self.standard.exit(true, origin, value, &mut Hints::default()) {
            return Outcome::Refunded { why, exit };
        }
        Outcome::Nothing(Why::Full)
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

    /// Take a batch's marker for this machine.
    pub fn take_marker(&mut self, batch: &Word, e_m: &Word, time: u64, verdict: aseity::posted::Verdict, hints: &mut Hints) {
        self.standard.take_marker(batch, e_m, time, verdict, &RULES, hints);
    }

    /// What `entry` is to the kind, which the standard takes: the transfer and the key whose coins it spends, or why
    /// it is no transfer.
    pub fn read_entry(entry: &aseity::posted::Entry) -> Result<(Transfer, Key), Why> {
        if entry.kind != SPEND {
            return Err(Why::Kind);
        }
        let transfer = Transfer::read(&entry.payload).ok_or(Why::Shape)?;
        let outputs = aseity::posted::Outputs::read(&entry.outputs).expect("the standard takes it, so it reads");
        let Some(key) = outputs.key.filter(|_| outputs.tags.len() == 1) else { return Err(Why::Credential) };
        if transfer.kind != KIND_TRANSFER && transfer.kind != KIND_WITHDRAW {
            return Err(Why::Kind);
        }
        Ok((transfer, key))
    }

    /// Why the kind refuses `entry`, which the standard takes, in the machine whose domain this is: the first reason.
    pub fn unapplied(&self, domain: &Word, entry: &aseity::posted::Entry) -> Option<Why> {
        let (transfer, key) = match Self::read_entry(entry) {
            Ok(read) => read,
            Err(why) => return Some(why),
        };
        self.clone().transfer(domain, &transfer, &key).err()
    }

    /// Consume `entry`, the open batch's next, in the machine whose domain this is: the standard reads it and spends
    /// its tag if it applies, which a transfer does unless the standard or the kind refuses it.
    pub fn take_entry(&mut self, domain: &Word, entry: &aseity::posted::Entry, hints: &mut Hints) -> Consumed {
        let refused = self.standard.refusal(entry, &RULES);
        let unapplied = if refused.is_none() { self.unapplied(domain, entry) } else { None };
        let standard = self.standard.take_entry(entry, &RULES, refused.is_none() && unapplied.is_none(), hints);
        let outcome = match (refused, unapplied) {
            (Some(refusal), _) => Outcome::Refused(refusal),
            (None, Some(why)) => Outcome::Nothing(why),
            (None, None) => {
                let (transfer, key) = Self::read_entry(entry).expect("it applies");
                self.transfer(domain, &transfer, &key).expect("it applies")
            }
        };
        Consumed { standard, outcome }
    }

    /// What a transfer or a withdrawal of `owner`'s coins does, or why it does nothing (and changes nothing).
    fn transfer(&mut self, domain: &Word, transfer: &Transfer, owner: &Key) -> Result<Outcome, Why> {
        let withdraw = transfer.kind == KIND_WITHDRAW;
        let [a, b] = transfer.coins;
        let mut spent = vec![a];
        if b != a {
            spent.push(b);
        }
        let mut held = ZERO;
        for id in &spent {
            let coin = self.coins.get(id).ok_or(Why::Absent)?;
            if coin.owner != *owner {
                return Err(Why::Owner);
            }
            // Modulo 2^256, as the guest adds: no two coins of a machine whose vault is honest come near it.
            held = aseity::add(&held, &coin.value);
        }
        let amount = transfer.amount;
        let rest = aseity::sub(&held, &amount).ok_or(Why::Amount)?;
        let [paid, change] = transfer.outputs(domain, owner);
        // Never so while ids are hashes: a message's ids are its own, and it makes them once.
        if (!withdraw && amount != ZERO && self.used(&paid)) || (rest != ZERO && self.used(&change)) {
            return Err(Why::Used);
        }
        let exit = self.standard.outbox.exits();
        if withdraw && !self.standard.exit(true, &transfer.to, &amount, &mut Hints::default()) {
            return Err(Why::Full);
        }
        for id in &spent {
            self.tree.set(id, SPENT);
            self.coins.remove(id);
        }
        let change = (rest != ZERO).then(|| {
            self.make(&change, Coin { owner: *owner, value: rest });
            change
        });
        if withdraw {
            return Ok(Outcome::Withdrawn { spent, change, exit });
        }
        let paid = (amount != ZERO).then(|| {
            self.make(&paid, Coin { owner: transfer.to, value: amount });
            paid
        });
        Ok(Outcome::Sent { spent, paid, change })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aseity::number;
    use aseity::posted::{Verdict, entries_step};

    const PLACE: Place = Place { chain: 1337, hub: [0x11; 20], machine: 2 };
    const ALICE_L1: [u8; 20] = [0xa1; 20];
    const ALICE: Secret = [1u8; 32];
    const BOB: Secret = [2u8; 32];
    const PID: Word = [0x77; 32];
    /// The batches' time: epoch 2 of 2^10 seconds.
    const T0: u64 = 2_500;

    fn domain() -> Word {
        PLACE.domain()
    }

    fn salt(n: u8) -> [u8; 16] {
        [n; 16]
    }

    /// A deposit of `value` wei from Alice's L1 account.
    fn deposit(ledger: &mut Ledger, owner: &Key, salt: &[u8; 16], value: u128) -> Outcome {
        ledger.consume(&mint(owner, salt), b"", Entry::Queued { origin: aseity::address(&ALICE_L1), value: number(value) })
    }

    /// A batch whose entries are `entries`, accepted at `T0`: what each came to. A rejected batch first primes the
    /// anchorless window on a machine that has ended none.
    fn batch(ledger: &mut Ledger, entries: &[aseity::posted::Entry]) -> Vec<Outcome> {
        let mut hints = Hints::default();
        if ledger.standard.end == 0 {
            ledger.take_marker(&[0xee; 32], &[0xee; 32], T0 - 1_024, Verdict::Rejected, &mut hints);
        }
        let e_m = entries.iter().fold(ZERO, |e, x| entries_step(&e, &x.hash()));
        ledger.take_marker(&[0x01; 32], &e_m, T0, Verdict::Accepted, &mut hints);
        entries.iter().map(|entry| ledger.take_entry(&domain(), entry, &mut hints).outcome).collect()
    }

    /// The entry of `transfer` by the holder of `secret`, under the nonce `x`.
    fn entry(transfer: &Transfer, secret: &Secret, x: u8) -> aseity::posted::Entry {
        transfer.entry(&PLACE, secret, &[x; 32], T0 >> RULES.epoch_log, &PID)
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
    fn a_payload_reads_back_and_a_key_is_of_one_machine() {
        let pay = Transfer::send([[5; 32], [6; 32]], [9; 32], number(5));
        assert_eq!(Transfer::read(&pay.payload()), Some(pay));
        assert_eq!(Transfer::read(&pay.payload()[1..]), None);
        let elsewhere = Place { machine: 3, ..PLACE };
        assert_ne!(public_key(&PLACE, &ALICE), public_key(&elsewhere, &ALICE));
        let outputs = aseity::posted::Outputs::read(&entry(&pay, &ALICE, 1).outputs).unwrap();
        assert_eq!(outputs.key, Some(public_key(&PLACE, &ALICE)));
        assert_eq!(outputs.tags, vec![PLACE.tag(&ALICE, &[1; 32])]);
        assert_eq!(outputs.msg_hash, keccak256::hash(&pay.payload()));
    }

    #[test]
    fn coins_are_deposited_sent_withdrawn_and_spent_once() {
        let (a, b) = (public_key(&PLACE, &ALICE), public_key(&PLACE, &BOB));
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
        assert_eq!(ledger.consume(&mint(&a, &salt(3)), b"", Entry::Whole), Outcome::Nothing(Why::Unpaid));
        assert_eq!(ledger.tree.root(), root);
        assert_eq!(ledger.standard.held, number(200));
        // Both coins, 130 of their 200 to Bob.
        let transfer = Transfer::send([one, two], b, number(130));
        let [paid, change] = transfer.outputs(&domain(), &a);
        let sent = entry(&transfer, &ALICE, 1);
        assert_eq!(batch(&mut ledger, std::slice::from_ref(&sent)), [Outcome::Sent { spent: vec![one, two], paid: Some(paid), change: Some(change) }]);
        assert_eq!(ledger.owned(&b), vec![(paid, number(130))]);
        assert_eq!(ledger.owned(&a), vec![(change, number(70))]);
        // Posted again, verbatim, the standard refuses it: its tag is spent. Under a new nonce, its coins are spent.
        let root = ledger.tree.root();
        assert_eq!(batch(&mut ledger, &[sent]), [Outcome::Refused(aseity::Refusal::Spent)]);
        assert_eq!(batch(&mut ledger, &[entry(&transfer, &ALICE, 2)]), [Outcome::Nothing(Why::Absent)]);
        assert_eq!(ledger.tree.root(), root);
        // Bob cannot spend Alice's change, and Alice cannot spend more than it.
        let theft = Transfer::send([change; 2], b, number(1));
        assert_eq!(batch(&mut ledger, &[entry(&theft, &BOB, 3)]), [Outcome::Nothing(Why::Owner)]);
        let over = Transfer::send([change; 2], b, number(71));
        assert_eq!(batch(&mut ledger, &[entry(&over, &ALICE, 4)]), [Outcome::Nothing(Why::Amount)]);
        // A key of another machine owns nothing here.
        let elsewhere = Place { machine: 3, ..PLACE };
        let mut foreign = entry(&theft, &ALICE, 5);
        foreign.outputs = theft.credential(&elsewhere, &ALICE, &[5; 32], T0 >> RULES.epoch_log).bytes();
        assert_eq!(batch(&mut ledger, &[foreign]), [Outcome::Nothing(Why::Owner)]);
        // Alice withdraws 50 of her 70 to her L1 account: an exit, and 20 of change.
        let out = Transfer::withdraw([change; 2], &ALICE_L1, number(50));
        let [_, left] = out.outputs(&domain(), &a);
        assert_eq!(batch(&mut ledger, &[entry(&out, &ALICE, 6)]), [Outcome::Withdrawn { spent: vec![change], change: Some(left), exit: 1 }]);
        assert_eq!(ledger.owned(&a), vec![(left, number(20))]);
        assert_eq!(ledger.standard.held, number(150));
        assert_eq!(ledger.standard.outbox.leaves[1], aseity::exit_leaf(&aseity::address(&ALICE_L1), &number(50)));
    }

    #[test]
    fn entries_of_no_transfer_do_nothing() {
        let a = public_key(&PLACE, &ALICE);
        let mut ledger = Ledger::default();
        deposit(&mut ledger, &a, &salt(1), 100);
        let coin = mint_id(&a, &salt(1));
        let pay = Transfer::send([coin; 2], [9; 32], number(30));
        let mut other_kind = entry(&pay, &ALICE, 1);
        other_kind.kind = 2;
        let mut short = entry(&pay, &ALICE, 2);
        short.payload.pop();
        let mut keyless = entry(&pay, &ALICE, 3);
        keyless.outputs.truncate(keyless.outputs.len() - 32);
        let mut two_tags = entry(&pay, &ALICE, 4);
        two_tags.outputs = aseity::posted::Outputs { tags: vec![[4; 32], [5; 32]], key: None, ..aseity::posted::Outputs::read(&two_tags.outputs).unwrap() }.bytes();
        let mut no_kind = pay;
        no_kind.kind = 3;
        let before = ledger.tree.root();
        assert_eq!(
            batch(&mut ledger, &[other_kind, short, keyless, two_tags, entry(&no_kind, &ALICE, 5)]),
            [Why::Kind, Why::Shape, Why::Credential, Why::Credential, Why::Kind].map(Outcome::Nothing)
        );
        assert_eq!(ledger.tree.root(), before);
        // Every one of them is refused by the kind, so none spent its tag.
        assert_eq!(ledger.standard.tags.slots(), 1);
    }

    #[test]
    fn a_witnessed_message_is_refused() {
        let a = public_key(&PLACE, &ALICE);
        let mut ledger = Ledger::default();
        let before = ledger.configuration();
        assert_eq!(ledger.take(&Posting::witnessed(&mint(&a, &salt(1)), b"")), None);
        assert_eq!(ledger.configuration(), before);
        // An old transfer's bytes through the vault are a message of no kind.
        assert_eq!(ledger.take(&Posting::whole(&[1u8; 176], b"")), Some(Outcome::Nothing(Why::Shape)));
    }

    /// The fix the ids are for: a transfer that spends another's change, consumed first, does nothing and leaves
    /// no trace, its tag unspent, and the same entry posted again spends the change.
    #[test]
    fn a_transfer_ahead_of_its_coins_waits_for_them() {
        let (a, b) = (public_key(&PLACE, &ALICE), public_key(&PLACE, &BOB));
        let coin = mint_id(&a, &salt(1));
        let start = {
            let mut ledger = Ledger::default();
            deposit(&mut ledger, &a, &salt(1), 100);
            ledger
        };
        let first = Transfer::send([coin; 2], b, number(30));
        let [_, change] = first.outputs(&domain(), &a);
        let second = Transfer::send([change; 2], b, number(50));
        let (t1, t2) = (entry(&first, &ALICE, 1), entry(&second, &ALICE, 2));
        let mut in_order = start.clone();
        batch(&mut in_order, &[t1.clone(), t2.clone()]);
        let mut out_of_order = start.clone();
        let outcomes = batch(&mut out_of_order, &[t2.clone(), t1]);
        assert_eq!(outcomes[0], Outcome::Nothing(Why::Absent));
        assert!(matches!(outcomes[1], Outcome::Sent { .. }));
        assert!(matches!(batch(&mut out_of_order, &[t2])[0], Outcome::Sent { .. }));
        // The coins are the same; only the inbox, which counts the extra batch, differs.
        assert_eq!(in_order.tree.root(), out_of_order.tree.root());
        assert_eq!(in_order.owned(&a), out_of_order.owned(&a));
        assert_eq!(in_order.owned(&b), out_of_order.owned(&b));
        assert_eq!(in_order.owned(&a), vec![(second.outputs(&domain(), &a)[1], number(20))]);
    }
}
