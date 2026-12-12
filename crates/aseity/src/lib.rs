//! The machine standard every kind on the hub runs under (`docs/parity-decisions.md`, D20 and D21).
//!
//! A kind supplies its own state, one word of it in every configuration (`app`), and how it acts on a message. The
//! standard supplies the rest, the same for every kind: the inbox's commitments, the wei the machine holds, and an
//! outbox of exits, which the machine's vault (`contracts/src/hub/MachineVault.sol`) pays from. A configuration's
//! hash is the envelope
//!
//! ```text
//! H(H(app, inbox), H(held, H(outbox, exits)))
//! ```
//!
//! This crate is the standard in Rust, which a kind's reference machine and its prover use; `guests/aseity.py` is the
//! same standard in zkDSL, which the hub's wrappers compile under every kind (`crates/hub`, `app`). Where they
//! differ, the guest is what a proof holds a machine to, and this crate is wrong.
//!
//! Numbers are `uint256` as Ethereum writes them, big-endian in a word; addresses are words with the address in the
//! low twenty bytes.

use verifier::{Digest, E};

/// A 32-byte word.
pub type Word = [u8; 32];

/// The zero word.
pub const ZERO: Word = [0; 32];

/// The outbox's depth.
pub const DEPTH: usize = 32;

/// The most exits an outbox takes: one short of its leaves, so that the count stays below `2^32`.
pub const MAX_EXITS: u64 = (1 << DEPTH) - 1;

/// The tag "pcs/rvel" as a cell, then a zero cell: what a reveal's commitment `c` is hashed with.
pub const REVEALED: Word = {
    let mut word = [0; 32];
    let tag = *b"pcs/rvel";
    let mut i = 0;
    while i < 8 {
        word[i] = tag[i];
        i += 1;
    }
    word
};

/// The tag "pcs/witn" as a cell, then a zero cell: what stands for a witnessed message's second stream.
pub const WITNESSED: Word = {
    let mut word = [0; 32];
    let tag = *b"pcs/witn";
    let mut i = 0;
    while i < 8 {
        word[i] = tag[i];
        i += 1;
    }
    word
};

/// The standard's one hash: Keccak-256 of two words (`Codec.hash`).
pub fn h(left: &Word, right: &Word) -> Word {
    keccak256::hash_pair(left, right)
}

/// `n` as a word: a `uint256`, big-endian.
pub fn number(n: u128) -> Word {
    let mut word = [0; 32];
    word[16..].copy_from_slice(&n.to_be_bytes());
    word
}

/// An address as a word: its twenty bytes at the low end.
pub fn address(account: &[u8; 20]) -> Word {
    let mut word = [0; 32];
    word[12..].copy_from_slice(account);
    word
}

/// `a + b` modulo `2^256`, on numbers as words.
pub fn add(a: &Word, b: &Word) -> Word {
    let mut out = [0; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

/// `a - b`, or `None` if `b` is the greater, on numbers as words.
pub fn sub(a: &Word, b: &Word) -> Option<Word> {
    if b > a {
        return None;
    }
    let mut out = [0; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = 0;
        if diff < 0 {
            diff += 256;
            borrow = 1;
        }
        out[i] = diff as u8;
    }
    Some(out)
}

/// `a - b` modulo `2^256`, on numbers as words: what a guest's subtraction gives whether or not it borrows.
pub fn sub_mod(a: &Word, b: &Word) -> Word {
    let mut out = [0; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = 0;
        if diff < 0 {
            diff += 256;
            borrow = 1;
        }
        out[i] = diff as u8;
    }
    out
}

/// An entry of a machine's inbox, as the hub commits to it (`Hub.post`, `Hub.stage`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// Posted on L1 by the machine's creator, for `origin`, holding `value` wei.
    Queued { origin: Word, value: Word },
    /// Staged whole: both streams in the calldata.
    Whole,
    /// Staged with its first stream only: the second is the prover's.
    Witnessed,
    /// A private run's public stream, opening the commitment `c` the queued message before it holds: staged with its
    /// first stream and `c`.
    Reveal { c: Word },
}

impl Entry {
    /// The entry's number in the guest: 0, 1 or 2.
    pub fn number(&self) -> u64 {
        match self {
            Entry::Queued { .. } => 0,
            Entry::Whole => 1,
            Entry::Witnessed => 2,
            Entry::Reveal { .. } => 3,
        }
    }

    /// What the inbox commits to of a message with this entry and these streams' digests (`flat`): a witnessed
    /// one's second digest is not used.
    pub fn commitment(&self, first: &Word, second: &Word) -> Word {
        match self {
            Entry::Queued { origin, value } => h(&h(first, second), &h(origin, value)),
            Entry::Whole => h(first, second),
            Entry::Witnessed => h(first, &WITNESSED),
            Entry::Reveal { c } => h(first, &h(c, &REVEALED)),
        }
    }
}

/// The empty node at each height: `z_0` is the zero word, `z_(k+1) = H(z_k, z_k)`.
pub fn zeros() -> [Word; DEPTH + 1] {
    let mut z = [ZERO; DEPTH + 1];
    for k in 0..DEPTH {
        z[k + 1] = h(&z[k], &z[k]);
    }
    z
}

/// What a fact program states of a machine: that `statement` holds of the configuration whose hash is
/// `configuration`, `H(configuration, statement)`. The program opens the configuration with the standard's `as_hash`
/// and proves the statement of the kind's word; a reader checks on L1 that the hub stated the fact, that it pinned the
/// configuration for the machine it trusts, and that the machine is of the kind the program reads
/// (`contracts/src/hub/MachineFact.sol`).
pub fn fact(configuration: &Word, statement: &Word) -> Word {
    h(configuration, statement)
}

/// The tag of a running word, "pcs/runs", and of a segment's claim, "pcs/segm", each the low half of a cell.
pub const TAG_RUNS: u64 = u64::from_le_bytes(*b"pcs/runs");
pub const TAG_SEGMENT: u64 = u64::from_le_bytes(*b"pcs/segm");
/// A private message's commitment's tag (`as_commit`).
pub const TAG_PRIV: u64 = u64::from_le_bytes(*b"pcs/priv");

/// A private message's commitment, `H(payload | blind | "pcs/priv")`: posted through the vault as a queued message's
/// second stream, its first empty (`as_commit`).
pub fn private_commitment(payload: &Word, blind: &Word) -> Word {
    keccak256::hash(&[&payload[..], blind, &tag_cell(TAG_PRIV)].concat())
}

/// The inbox a span states when it ends partway through a message run in segments: `H(inbox, "pcs/runs" | 0)`, which
/// no run of the hub's consumes, so no settlement takes the span (`crates/hub/guests/app_claim_main.py`).
pub fn unsettled(inbox: &Word) -> Word {
    let mut runs = [0; 32];
    runs[..8].copy_from_slice(&TAG_RUNS.to_le_bytes());
    h(inbox, &runs)
}

/// A cell of `n`: sixteen bytes, `n` little-endian in the first eight.
pub fn tag_cell(n: u64) -> [u8; 16] {
    let mut cell = [0; 16];
    cell[..8].copy_from_slice(&n.to_le_bytes());
    cell
}

/// The kind's word of a machine partway through a message run in segments (`as_running`): `H(public | hidden |
/// "pcs/runs")` over cells, of the word it took the message at and the run's blinded commitment.
pub fn running(public: &Word, hidden: &Word) -> Word {
    keccak256::hash(&[&public[..], hidden, &tag_cell(TAG_RUNS)].concat())
}

/// The role of a segment: whether it takes the message and whether it ends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Role {
    pub first: bool,
    pub last: bool,
    /// The first segment of a run that opens a commitment posted through the vault.
    pub opens: bool,
}

impl Role {
    /// As the claim holds it: 1 if it takes the message, plus 2 if it ends it, plus 4 if it opens a commitment.
    pub fn number(&self) -> u64 {
        self.first as u64 + 2 * self.last as u64 + 4 * self.opens as u64
    }
}

/// The claim a segment names (`as_segment`): of the machine's `domain`, the kind's words `before` and `after` it, the
/// message's `first` digest, the word the kind `carries` through the run, and its `role`.
pub fn segment(domain: &Word, before: &Word, after: &Word, first: &Word, carries: &Word, role: Role) -> Word {
    keccak256::hash(&[&domain[..], before, after, first, carries, &tag_cell(role.number()), &tag_cell(TAG_SEGMENT)].concat())
}

/// The bytes of a stream's chunk: what the inbox hashes a stream in.
pub const CHUNK: usize = 272;

/// What the inbox hashes of a stream (`Codec.flat`): its bytes zero-padded to whole chunks, then 32 bytes that
/// start with its length.
pub fn flat(stream: &[u8]) -> Word {
    let padded = stream.len().div_ceil(CHUNK) * CHUNK;
    let mut data = vec![0u8; padded + 32];
    data[..stream.len()].copy_from_slice(stream);
    data[padded..padded + 8].copy_from_slice(&(stream.len() as u64).to_le_bytes());
    keccak256::hash(&data)
}

/// What the inbox commits to of a message staged whole.
pub fn commitment(first: &[u8], second: &[u8]) -> Word {
    Entry::Whole.commitment(&flat(first), &flat(second))
}

/// What the inbox commits to of a witnessed message: its first stream only.
pub fn witnessed_commitment(first: &[u8]) -> Word {
    Entry::Witnessed.commitment(&flat(first), &ZERO)
}

/// A message as a machine consumes it: its streams and its entry. A witnessed one's second stream is known to the
/// prover only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Posting {
    pub first: Vec<u8>,
    pub second: Vec<u8>,
    pub entry: Entry,
    /// A queued private commitment that the reveal after it opens: the two are taken together, in one leaf.
    pub opened: bool,
}

impl Posting {
    /// Posted through the vault, from `origin`, holding `value` wei.
    pub fn queued(first: &[u8], second: &[u8], origin: Word, value: Word) -> Self {
        Self { first: first.to_vec(), second: second.to_vec(), entry: Entry::Queued { origin, value }, opened: false }
    }

    pub fn whole(first: &[u8], second: &[u8]) -> Self {
        Self { first: first.to_vec(), second: second.to_vec(), entry: Entry::Whole, opened: false }
    }

    pub fn witnessed(first: &[u8], second: &[u8]) -> Self {
        Self { first: first.to_vec(), second: second.to_vec(), entry: Entry::Witnessed, opened: false }
    }

    pub fn is_witnessed(&self) -> bool {
        self.entry == Entry::Witnessed
    }

    /// What the inbox commits to of it.
    pub fn commitment(&self) -> Word {
        self.entry.commitment(&flat(&self.first), &flat(&self.second))
    }
}


/// The leaf of an exit of `value` wei to `to`: `H(to, value)`.
pub fn exit_leaf(to: &Word, value: &Word) -> Word {
    h(to, value)
}

/// An append-only Merkle tree of depth [`DEPTH`] whose leaf `i` is exit `i`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outbox {
    pub leaves: Vec<Word>,
    /// Each exit's account and wei, as its leaf hashes them: what a withdrawal shows the vault. Kept by a replica;
    /// no guest reads it.
    pub owed: Vec<(Word, Word)>,
}

impl Outbox {
    /// The nodes of each height, from the leaves up, each level as long as it is not wholly empty.
    fn levels(&self) -> Vec<Vec<Word>> {
        let z = zeros();
        let mut levels = vec![self.leaves.clone()];
        for k in 0..DEPTH {
            let level = &levels[k];
            let up = level.chunks(2).map(|pair| h(&pair[0], pair.get(1).unwrap_or(&z[k]))).collect();
            levels.push(up);
        }
        levels
    }

    pub fn root(&self) -> Word {
        if self.leaves.is_empty() {
            return zeros()[DEPTH];
        }
        self.levels()[DEPTH][0]
    }

    /// How many exits it holds.
    pub fn exits(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// The siblings of leaf `index`, the lowest first: what `MachineVault.withdraw` climbs, and what the guest
    /// climbs to append there.
    pub fn path(&self, index: u64) -> [Word; DEPTH] {
        let z = zeros();
        let levels = self.levels();
        std::array::from_fn(|k| {
            let sibling = ((index >> k) ^ 1) as usize;
            *levels[k].get(sibling).unwrap_or(&z[k])
        })
    }

    /// The root a leaf at `index` climbs to by `path`, as the vault climbs it.
    pub fn climb(leaf: &Word, index: u64, path: &[Word; DEPTH]) -> Word {
        let mut node = *leaf;
        for (k, sibling) in path.iter().enumerate() {
            node = if (index >> k) & 1 == 1 { h(sibling, &node) } else { h(&node, sibling) };
        }
        node
    }
}

/// The streams a guest reads its hints from, by name: each name's entries in the order the guest pops them.
#[derive(Clone, Debug, Default)]
pub struct Hints(pub Vec<(String, Vec<Vec<E>>)>);

impl Hints {
    /// Append an entry to the stream `name`.
    pub fn push(&mut self, name: &str, cells: Vec<E>) {
        match self.0.iter_mut().find(|(have, _)| have == name) {
            Some((_, entries)) => entries.push(cells),
            None => self.0.push((name.to_string(), vec![cells])),
        }
    }

    /// Append every entry of `other`, after this one's of the same name.
    pub fn extend(&mut self, other: Hints) {
        for (name, entries) in other.0 {
            for cells in entries {
                self.push(&name, cells);
            }
        }
    }
}

/// A word's two cells, as a guest holds it.
pub fn cells(word: &Word) -> [E; 2] {
    let (low, high) = Digest(*word).halves();
    [low, high]
}

/// `g^n` as a cell.
pub fn gpow(n: u64) -> E {
    verifier::layout::gpow(n)
}

/// What a message taken from the inbox is, as the standard gives it to the kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taken {
    /// The entry's number (`Entry::number`).
    pub entry: u64,
    /// The L1 account a queued message is from; zero for any other.
    pub origin: Word,
    /// The wei a queued message holds; zero for any other.
    pub value: Word,
    /// Whether it held any wei, which the purse now holds.
    pub paid: bool,
}

/// The standard's part of a configuration: the inbox, the purse and the outbox.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ledger {
    pub inbox: Word,
    /// The wei deposited and not paid out, as a number.
    pub held: Word,
    pub outbox: Outbox,
}

impl Ledger {
    /// The envelope's hash for a kind whose word is `app`.
    pub fn configuration(&self, app: &Word) -> Word {
        h(&h(app, &self.inbox), &h(&self.held, &h(&self.outbox.root(), &number(self.outbox.exits().into()))))
    }

    /// The seven cells a guest is told the ledger is: the inbox, the purse and the outbox's root, two cells each,
    /// then the count of exits as `g^n`.
    pub fn cells(&self) -> Vec<E> {
        [cells(&self.inbox), cells(&self.held), cells(&self.outbox.root())]
            .into_iter()
            .flatten()
            .chain([gpow(self.outbox.exits())])
            .collect()
    }

    /// Take a message with this entry and these digests: fold its commitment into the inbox and its wei into the
    /// purse, as `as_take` does, and write the hints that guest function reads.
    pub fn take(&mut self, entry: &Entry, first: &Word, second: &Word, hints: &mut Hints) -> Taken {
        self.take_committed(entry, &entry.commitment(first, second), hints)
    }

    /// [`Ledger::take`] of a message known by its commitment alone: what a reader that has not every byte of a
    /// message (a page, a wallet) replays. The commitment must be the entry's.
    pub fn take_committed(&mut self, entry: &Entry, commitment: &Word, hints: &mut Hints) -> Taken {
        hints.push("as_entry", vec![gpow(entry.number())]);
        self.inbox = h(&self.inbox, commitment);
        match *entry {
            Entry::Queued { origin, value } => {
                hints.push("as_from", [cells(&origin), cells(&value)].concat());
                let paid = value != ZERO;
                if paid {
                    self.held = add(&self.held, &value);
                }
                Taken { entry: 0, origin, value, paid }
            }
            _ => Taken { entry: entry.number(), origin: ZERO, value: ZERO, paid: false },
        }
    }

    /// Ask for an exit of `value` wei to `to`, if `want`: it is made if the purse holds the value and the outbox has
    /// room, as `as_exit` decides, and the hints that guest function reads are written. Whether it was made.
    pub fn exit(&mut self, want: bool, to: &Word, value: &Word, hints: &mut Hints) -> bool {
        if !want || self.outbox.exits() >= MAX_EXITS {
            return false;
        }
        let Some(left) = sub(&self.held, value) else {
            return false;
        };
        let index = self.outbox.exits();
        let path = self.outbox.path(index);
        hints.push("as_path", path.iter().flat_map(cells).collect());
        self.outbox.leaves.push(exit_leaf(to, value));
        self.outbox.owed.push((*to, *value));
        self.held = left;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_add_and_subtract_as_uint256() {
        let max = [0xff; 32];
        assert_eq!(add(&max, &number(1)), ZERO);
        assert_eq!(add(&number(u128::MAX), &number(1)), {
            let mut w = ZERO;
            w[15] = 1;
            w
        });
        assert_eq!(sub(&number(5), &number(7)), None);
        assert_eq!(sub(&number(7), &number(5)), Some(number(2)));
        assert_eq!(sub(&ZERO, &ZERO), Some(ZERO));
    }

    #[test]
    fn an_outbox_climbs_to_its_root() {
        let mut outbox = Outbox::default();
        assert_eq!(outbox.root(), zeros()[DEPTH]);
        for i in 0..5u8 {
            let leaf = exit_leaf(&address(&[i; 20]), &number(u128::from(i) + 1));
            let path = outbox.path(outbox.exits());
            assert_eq!(Outbox::climb(&ZERO, outbox.exits(), &path), outbox.root(), "the slot is empty");
            outbox.leaves.push(leaf);
            assert_eq!(Outbox::climb(&leaf, outbox.exits() - 1, &path), outbox.root(), "the path appends");
        }
        for i in 0..5u64 {
            assert_eq!(Outbox::climb(&outbox.leaves[i as usize], i, &outbox.path(i)), outbox.root());
        }
    }

    #[test]
    fn a_ledger_holds_what_it_takes_and_pays_no_more() {
        let mut ledger = Ledger::default();
        let mut hints = Hints::default();
        let alice = address(&[0xa1; 20]);
        let taken = ledger.take(&Entry::Queued { origin: alice, value: number(10) }, &[1; 32], &[2; 32], &mut hints);
        assert!(taken.paid);
        assert_eq!(ledger.held, number(10));
        let whole = ledger.take(&Entry::Whole, &[1; 32], &[2; 32], &mut hints);
        assert_eq!((whole.paid, whole.value, whole.origin), (false, ZERO, ZERO));
        assert!(!ledger.exit(true, &alice, &number(11), &mut hints));
        assert!(ledger.exit(true, &alice, &number(4), &mut hints));
        assert!(!ledger.exit(false, &alice, &number(1), &mut hints));
        assert_eq!(ledger.held, number(6));
        assert_eq!(ledger.outbox.exits(), 1);
        let names: Vec<_> = hints.0.iter().map(|(n, e)| (n.as_str(), e.len())).collect();
        assert_eq!(names, [("as_entry", 2), ("as_from", 1), ("as_path", 1)]);
    }
}

/// The standard in zkDSL, which the hub's wrappers compile ahead of every kind (`guests/aseity.py`).
pub const GUEST: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/aseity.py"));

#[cfg(test)]
mod vectors {
    use super::*;

    fn hex(word: &Word) -> String {
        word.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The vector `contracts/test/Vault.t.sol` checks the contracts against: the standard's encodings agree.
    #[test]
    fn the_contracts_agree() {
        let alice = address(&[0xa1; 20]);
        let queued = Entry::Queued { origin: alice, value: number(1_000_000_000_000_000_000) };
        let mut outbox = Outbox::default();
        outbox.leaves.push(exit_leaf(&alice, &number(1)));
        outbox.leaves.push(exit_leaf(&address(&[0xb0; 20]), &number(2)));
        let ledger = Ledger { inbox: [0x11; 32], held: number(3), outbox };
        let got = [
            hex(&queued.commitment(&[0x01; 32], &[0x02; 32])),
            hex(&zeros()[DEPTH]),
            hex(&ledger.outbox.root()),
            hex(&ledger.configuration(&[0x22; 32])),
        ];
        assert_eq!(
            got,
            [
                "2b032d8e2421ea16da92bbbacdb40d9e8a4da9b7f4682d7ba11cc3e5b36fe36e",
                "27ae5ba08d7291c96c8cbddcc148bf48a6d68c7974b94356f53754ef6171d757",
                "0f84afb8e7067249d6e27128d2e1e46fafff18ffe20e1d6434966e00f02b319d",
                "cc45de2bb0876fb9cadad0d61dc781fc9b3ef03f4718c5136a62aaf8cffe4f8a",
            ]
        );
    }
}
