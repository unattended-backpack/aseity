//! The machine standard every kind on the hub runs under (`docs/parity-decisions.md`, D20 and D21).
//!
//! A kind supplies its own state, one word of it in every configuration (`app`), and how it acts on a message. The
//! standard supplies the rest, the same for every kind: the inbox's commitments, the wei the machine holds, and an
//! outbox of exits, which the machine's vault (`contracts/src/hub/MachineVault.sol`) pays from. A configuration's
//! hash is the envelope
//!
//! ```text
//! H(H(app, inbox), H(H(held, escrow), H(H(outbox, exits), posted)))
//! ```
//!
//! This crate is the standard in Rust, which a kind's reference machine and its prover use; `guests/aseity.py` is the
//! same standard in zkDSL, which the hub's wrappers compile under every kind (`crates/hub`, `app`). Where they
//! differ, the guest is what a proof holds a machine to, and this crate is wrong.
//!
//! Numbers are `uint256` as Ethereum writes them, big-endian in a word; addresses are words with the address in the
//! low twenty bytes.

use verifier::{Digest, E};

pub mod posted;

/// A 32-byte word.
pub type Word = [u8; 32];

/// The zero word.
pub const ZERO: Word = [0; 32];

/// The outbox's depth, and the spent-tag tree's.
pub const DEPTH: usize = 32;

/// The cells of the standard's ledger in a guest (`AS_CELLS`).
pub const CELLS: usize = 22;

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

/// The tag "pcs/fact" as a cell, then a zero cell: what a fact entry's commitment ends with (`Codec.FACTED`).
pub const FACTED: Word = {
    let mut word = [0; 32];
    let tag = *b"pcs/fact";
    let mut i = 0;
    while i < 8 {
        word[i] = tag[i];
        i += 1;
    }
    word
};

/// What the inbox commits to of a fact entry, routed to a machine's queue or staged (`Hub.factEntry`): the digest
/// of its first stream beside the fact's word, then the tag. A leaf takes it as a whole entry whose first digest is
/// `H(first, word)` and whose second is the tag ([`Entry::Whole`]).
pub fn fact_commitment(first: &Word, word: &Word) -> Word {
    h(&h(first, word), &FACTED)
}

/// The word the hub states a fact by (`Hub.factWord`): Keccak-256 of the program's id, the fact, and the tag
/// "hub/fact" as a cell.
pub fn fact_word(program: &Word, fact: &Word) -> Word {
    let mut bytes = Vec::with_capacity(80);
    bytes.extend_from_slice(program);
    bytes.extend_from_slice(fact);
    bytes.extend_from_slice(b"hub/fact");
    bytes.extend_from_slice(&[0; 8]);
    keccak256::hash(&bytes)
}

/// The hash of a configuration: `H(H(app, inbox), H(H(held, escrow), H(H(outbox, exits), posted)))`, `inbox` the
/// inbox word ([`inbox_word`]), `escrow` the escrow's word (`Ledger::escrow_word`), `exits` the uint256 word of the
/// count and `posted` the word of the posted part ([`Posted::word`]) (`MachineVault.configuration`).
pub fn configuration(app: &Word, inbox: &Word, held: &Word, escrow: &Word, outbox: &Word, exits: u64, posted: &Word) -> Word {
    h(&h(app, inbox), &h(&h(held, escrow), &h(&h(outbox, &number(exits.into())), posted)))
}

/// The inbox word a configuration commits to (`Hub.inboxWord`): the queue's accumulator `acc` alone while the verdict
/// chain `vacc` is zero, and `H(acc | vacc)` once it is not (`docs/posted-standard.md`, "Verdict chain").
pub fn inbox_word(acc: &Word, vacc: &Word) -> Word {
    if *vacc == ZERO { *acc } else { h(acc, vacc) }
}

/// The tag of the posted part's word, "pcs/post", and of a spent-tag leaf, "pcs/tagl".
pub const TAG_POSTED: u64 = u64::from_le_bytes(*b"pcs/post");
pub const TAG_TAG_LEAF: u64 = u64::from_le_bytes(*b"pcs/tagl");

/// A tag's place in the spent list's order: its first sixteen bytes as a number (little-endian), then its last, as
/// the guest compares a word's two cells.
pub fn tag_order(tag: &Word) -> (u128, u128) {
    let half = |range: std::ops::Range<usize>| u128::from_le_bytes(tag[range].try_into().unwrap());
    (half(0..16), half(16..32))
}

/// A leaf of the spent-tag tree: a tag in the sorted list and the next above it (zero if none),
/// `H(value | next | "pcs/tagl")` over cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TagLeaf {
    pub value: Word,
    pub next: Word,
}

impl TagLeaf {
    pub fn hash(&self) -> Word {
        keccak256::hash(&[&self.value[..], &self.next, &tag_cell(TAG_TAG_LEAF)].concat())
    }

    /// Whether `tag` falls strictly between this leaf's value and its next: where it goes in the list.
    pub fn covers(&self, tag: &Word) -> bool {
        tag_order(&self.value) < tag_order(tag) && (self.next == ZERO || tag_order(tag) < tag_order(&self.next))
    }
}

/// What writing one tag into the tree reads: the leaf it goes after (the low leaf), that leaf's slot and siblings
/// before the write, and the siblings of the slot the new leaf takes once the low leaf points at it.
#[derive(Clone, Copy, Debug)]
pub struct TagInsertion {
    pub low: TagLeaf,
    pub low_slot: u64,
    pub low_path: [Word; DEPTH],
    pub slot: u64,
    pub path: [Word; DEPTH],
}

/// The spent tags (plan v4, P2): a sorted list in an append-only tree of depth [`DEPTH`] whose leaf `0` is the list's
/// head, the zero word, as shielded's nullifier tree. Every leaf after the head is a tag some applied entry spent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tags {
    /// The leaves, by slot.
    pub leaves: Vec<TagLeaf>,
    /// The slot of each value in the list, by order.
    by_order: std::collections::BTreeMap<(u128, u128), u64>,
    /// The tree over the leaves' hashes.
    tree: Sparse,
}

impl Default for Tags {
    fn default() -> Self {
        let head = TagLeaf { value: ZERO, next: ZERO };
        let mut tree = Sparse::default();
        tree.set(0, head.hash());
        Self { leaves: vec![head], by_order: [(tag_order(&ZERO), 0)].into(), tree }
    }
}

impl Tags {
    pub fn root(&self) -> Word {
        self.tree.root()
    }

    /// The slots written, the head's included: the next tag takes slot `slots()`.
    pub fn slots(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// Whether `tag` is in the list: spent, or the zero word, the list's head.
    pub fn contains(&self, tag: &Word) -> bool {
        self.by_order.contains_key(&tag_order(tag))
    }

    /// The slot of the leaf that holds `tag`, if it is in the list.
    pub fn slot_of(&self, tag: &Word) -> Option<u64> {
        self.by_order.get(&tag_order(tag)).copied()
    }

    /// The slot of the leaf `tag` would go after: the greatest value in the list below it.
    pub fn low(&self, tag: &Word) -> u64 {
        self.by_order.range(..tag_order(tag)).next_back().map_or(0, |(_, slot)| *slot)
    }

    /// The siblings of `slot`, the lowest first.
    pub fn path(&self, slot: u64) -> [Word; DEPTH] {
        self.tree.path(slot as u32)
    }

    /// Write `tag`, which must not be in the list, at the next slot, and return what the write read.
    pub fn insert(&mut self, tag: &Word) -> TagInsertion {
        assert!(!self.contains(tag), "a tag is spent once");
        let low_slot = self.low(tag);
        let low = self.leaves[low_slot as usize];
        let low_path = self.path(low_slot);
        self.leaves[low_slot as usize].next = *tag;
        self.tree.set(low_slot as u32, self.leaves[low_slot as usize].hash());
        let slot = self.slots();
        let path = self.path(slot);
        let leaf = TagLeaf { value: *tag, next: low.next };
        self.tree.set(slot as u32, leaf.hash());
        self.leaves.push(leaf);
        self.by_order.insert(tag_order(tag), slot);
        TagInsertion { low, low_slot, low_path, slot, path }
    }
}

/// A Merkle tree of depth [`DEPTH`] over leaves that are zero until written, kept as the nodes that are not an empty
/// subtree's: a write and a path cost `DEPTH` hashes, whatever the tree holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sparse {
    nodes: std::collections::BTreeMap<(u8, u32), Word>,
    empty: [Word; DEPTH + 1],
}

impl Default for Sparse {
    fn default() -> Self {
        Self { nodes: Default::default(), empty: zeros() }
    }
}

impl Sparse {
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
            let parent = h(&self.node(height, 2 * index), &self.node(height, 2 * index + 1));
            self.nodes.insert(((height + 1) as u8, index), parent);
        }
    }
}

/// Where a machine is in a batch it is partway through: the marker's entries hash `e_m`, the running hash over the
/// entries taken since, the batch's verdict (0 when no batch is open) and its epoch, "now" for its entries. A step
/// ends only with it closed (plan v4, P4), so the hub never sees one open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    pub marker: Word,
    pub entries: Word,
    pub verdict: u64,
    pub epoch: u64,
}

impl Cursor {
    pub fn is_open(&self) -> bool {
        self.verdict != 0
    }
}

/// A machine's rules for posted batches, fixed in its program: its epoch is `2^epoch_log` seconds of block time; an
/// entry's expiry is at most `life` epochs past the latest batch end on a machine without anchors; with `anchored`
/// the kind holds the expiry to its anchor's instead. A `repeatable` machine (plan v4) keeps no spent tags: anyone
/// may replay an entry until it expires, and the machine tolerates it; its tags are read and never looked up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    pub epoch_log: u32,
    pub life: u64,
    pub anchored: bool,
    pub repeatable: bool,
}

/// Why the standard refuses an entry of an accepted batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Its outputs do not read: `n` tags and nothing or one key after them.
    Unreadable,
    /// Its expiry is not a number below 2^64, or is before the batch's epoch.
    Expired,
    /// On a machine without anchors, its expiry is past the latest batch end's epoch plus the lifetime.
    Beyond,
    /// A tag of it is spent, or repeats one before it.
    Spent,
    /// The spent list has no room.
    Full,
}

/// The most slots the spent-tag tree takes: one short of its leaves.
pub const MAX_SLOTS: u64 = (1 << DEPTH) - 1;

/// The number in a uint256 word if it is below `2^bits`.
pub fn word_small(word: &Word, bits: u32) -> Option<u64> {
    let n = u128::from_be_bytes(word[16..].try_into().unwrap());
    (word[..16].iter().all(|&b| b == 0) && n < 1u128 << bits).then_some(n as u64)
}

/// The tags of outputs that read as the guest reads them: `n` below 2^9, and `192 + 32 n` bytes or 32 more.
fn tags_of(outputs: &[u8]) -> Option<Vec<Word>> {
    let word = |k: usize| -> Word { outputs.get(32 * k..32 * k + 32).map_or(ZERO, |w| w.try_into().unwrap()) };
    let n = word_small(&word(5), 9)? as usize;
    (outputs.len() == 192 + 32 * n || outputs.len() == 224 + 32 * n).then(|| (0..n).map(|k| word(6 + k)).collect())
}

/// What the standard made of an entry: whether it applied, and if not, the standard's refusal (`None` when the
/// standard took it and the kind refused).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Consumed {
    pub applied: bool,
    pub refusal: Option<Refusal>,
    /// Whether it ended its batch.
    pub closed: bool,
}

/// A word whose first cell is `cell` and whose second is zero.
pub fn cell_word(cell: [u8; 16]) -> Word {
    let mut w = ZERO;
    w[..16].copy_from_slice(&cell);
    w
}

/// The number `n` as one cell, as a guest holds it: `n` little-endian in the cell's first eight bytes.
pub fn number_cell(n: u64) -> E {
    cells(&cell_word(tag_cell(n)))[0]
}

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
    /// A private run's public stream, opening the commitment `c` and claiming the escrow's entry `index`, which
    /// holds it: carried with its first stream, and `c` and the index as its second ([`reveal_stream`]).
    Reveal { c: Word, index: u64 },
    /// A fact entry (`docs/contention.md`), routed to the queue or staged: its first stream, and the word of the fact
    /// it carries. The guest takes it as a whole entry whose first digest is `H(first, word)` and whose second is
    /// the tag [`FACTED`]; only a kind that reads facts consumes one.
    Fact { word: Word },
}

impl Entry {
    /// The entry's number in the guest: 0, 1 or 2.
    pub fn number(&self) -> u64 {
        match self {
            Entry::Queued { .. } => 0,
            Entry::Whole => 1,
            Entry::Witnessed => 2,
            Entry::Reveal { .. } => 3,
            Entry::Fact { .. } => 1,
        }
    }

    /// What the inbox commits to of a message with this entry and these streams' digests (`flat`): a witnessed
    /// one's second digest is not used.
    pub fn commitment(&self, first: &Word, second: &Word) -> Word {
        match self {
            Entry::Queued { origin, value } => h(&h(first, second), &h(origin, value)),
            Entry::Whole => h(first, second),
            Entry::Witnessed => h(first, &WITNESSED),
            Entry::Reveal { c, index } => h(first, &h(&h(c, &REVEALED), &index_word(*index))),
            Entry::Fact { word } => fact_commitment(first, word),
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
}

impl Posting {
    /// Posted through the vault, from `origin`, holding `value` wei.
    pub fn queued(first: &[u8], second: &[u8], origin: Word, value: Word) -> Self {
        Self { first: first.to_vec(), second: second.to_vec(), entry: Entry::Queued { origin, value } }
    }

    pub fn whole(first: &[u8], second: &[u8]) -> Self {
        Self { first: first.to_vec(), second: second.to_vec(), entry: Entry::Whole }
    }

    pub fn witnessed(first: &[u8], second: &[u8]) -> Self {
        Self { first: first.to_vec(), second: second.to_vec(), entry: Entry::Witnessed }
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

/// The nodes of each height of a tree of depth [`DEPTH`] over `leaves`, from the leaves up, each level as long as it
/// is not wholly empty.
fn levels_of(leaves: &[Word]) -> Vec<Vec<Word>> {
    let z = zeros();
    let mut levels = vec![leaves.to_vec()];
    for k in 0..DEPTH {
        let level = &levels[k];
        let up = level.chunks(2).map(|pair| h(&pair[0], pair.get(1).unwrap_or(&z[k]))).collect();
        levels.push(up);
    }
    levels
}

fn root_of(leaves: &[Word]) -> Word {
    if leaves.is_empty() {
        return zeros()[DEPTH];
    }
    levels_of(leaves)[DEPTH][0]
}

fn path_of(leaves: &[Word], index: u64) -> [Word; DEPTH] {
    let z = zeros();
    let levels = levels_of(leaves);
    std::array::from_fn(|k| {
        let sibling = ((index >> k) ^ 1) as usize;
        *levels[k].get(sibling).unwrap_or(&z[k])
    })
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
    pub fn root(&self) -> Word {
        root_of(&self.leaves)
    }

    /// How many exits it holds.
    pub fn exits(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// The siblings of leaf `index`, the lowest first: what `MachineVault.withdraw` climbs, and what the guest
    /// climbs to append there.
    pub fn path(&self, index: u64) -> [Word; DEPTH] {
        path_of(&self.leaves, index)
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

/// The tag of a cancel's first stream, "pcs/cncl": the vault posts no other message with that first stream.
pub const TAG_CANCEL: u64 = u64::from_le_bytes(*b"pcs/cncl");

/// A cancel's first stream.
pub const CANCEL: &[u8] = b"pcs/cncl";

/// An entry's number as a uint256 word, as a cancel and a reveal name it.
pub fn index_word(index: u64) -> Word {
    let mut w = ZERO;
    w[24..].copy_from_slice(&index.to_be_bytes());
    w
}

/// The number a uint256 word names, if it is below `2^32`, as `as_slot` reads it.
pub fn word_index(w: &Word) -> Option<u64> {
    w[..28].iter().all(|b| *b == 0).then(|| u64::from(u32::from_be_bytes(w[28..].try_into().unwrap())))
}

/// A reveal's second stream: the commitment `c` it opens, then the number of the escrow's entry it claims.
pub fn reveal_stream(c: &Word, index: u64) -> Vec<u8> {
    [c.as_slice(), &index_word(index)].concat()
}

/// The commitment and the entry a reveal's second stream names; `None` if it is not 64 bytes, or names a number
/// past `2^32`, which no entry has.
pub fn reveal_of(second: &[u8]) -> Option<(Word, u64)> {
    let (c, w): (Word, Word) = (second.get(..32)?.try_into().ok()?, second.get(32..)?.try_into().ok()?);
    Some((c, word_index(&w)?))
}

/// The escrow's leaf of an entry: `H(H(s, origin), value)`, `s` the commitment's second digest.
pub fn escrow_leaf(second: &Word, origin: &Word, value: &Word) -> Word {
    h(&h(second, origin), value)
}

/// The escrow: a Merkle tree of depth [`DEPTH`] whose leaf `i` is entry `i`, cleared once claimed or cancelled.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Escrow {
    pub leaves: Vec<Word>,
    /// Each open entry's second digest, account and wei, as its leaf hashes them; `None` once cleared.
    pub entries: Vec<Option<(Word, Word, Word)>>,
}

impl Escrow {
    pub fn root(&self) -> Word {
        root_of(&self.leaves)
    }

    /// How many entries it has had.
    pub fn count(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn path(&self, index: u64) -> [Word; DEPTH] {
        path_of(&self.leaves, index)
    }

    /// The leaf at `index`: zero past the last entry.
    pub fn leaf(&self, index: u64) -> Word {
        self.leaves.get(index as usize).copied().unwrap_or(ZERO)
    }

    /// Whether entry `index` is open and under the private commitment `c`: what a reveal of `c` naming it claims.
    pub fn holds(&self, index: u64, c: &Word) -> bool {
        let second = flat(c);
        self.entries.get(index as usize).is_some_and(|e| e.is_some_and(|(s, _, _)| s == second))
    }

    /// The open entries under the private commitment `c`: each one's index, account and wei, lowest first. A
    /// client's lookup, to name its own entry in a reveal or a cancel: anyone may post a commitment of a `c` they
    /// saw, and the standard claims only the entry a reveal names.
    pub fn under(&self, c: &Word) -> Vec<(u64, Word, Word)> {
        let second = flat(c);
        self.open().filter(|(_, s, _, _)| *s == second).map(|(i, _, o, v)| (i, o, v)).collect()
    }

    /// The open entries: each one's index, private commitment digest, account and wei.
    pub fn open(&self) -> impl Iterator<Item = (u64, Word, Word, Word)> + '_ {
        self.entries.iter().enumerate().filter_map(|(i, e)| e.map(|(s, o, v)| (i as u64, s, o, v)))
    }

    fn clear(&mut self, index: u64) {
        self.leaves[index as usize] = ZERO;
        self.entries[index as usize] = None;
    }
}

/// What the standard made of a message's wei (`as_wei`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wei {
    /// The kind's rule held: whether an exit was made.
    Kind(bool),
    /// A commitment, put in the escrow at this index (`None` if the escrow was full, and the wei paid back).
    Committed(Option<u64>),
    /// A cancel of this entry number, and whether it cleared an entry of the poster's: `None` if its second stream
    /// names no number below `2^32`, or is no 32-byte word at all.
    Cancelled(Option<u64>, bool),
}

impl Wei {
    /// A commitment or a cancel, which the kind does nothing with.
    pub fn special(&self) -> bool {
        !matches!(self, Wei::Kind(_))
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

/// What `as_stream_word` reads of a stream: its chunks as `g^n`, its length and its chunks' cells.
fn stream_hints(hints: &mut Hints, stream: &[u8]) {
    let count = stream.len().div_ceil(CHUNK);
    let mut length = ZERO;
    length[..8].copy_from_slice(&(stream.len() as u64).to_le_bytes());
    hints.push("as_chunks", vec![gpow(count as u64)]);
    hints.push("as_length", vec![cells(&length)[0]]);
    let mut padded = stream.to_vec();
    padded.resize(count * CHUNK, 0);
    for chunk in padded.chunks(CHUNK) {
        let mut cs = Vec::new();
        for half in chunk.chunks(32) {
            let mut w = ZERO;
            w[..half.len()].copy_from_slice(half);
            let [a, b] = cells(&w);
            cs.push(a);
            if half.len() > 16 {
                cs.push(b);
            }
        }
        hints.push("as_block", cs);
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

/// The standard's part of a configuration: the inbox, the purse, the outbox, the escrow, and the posted part.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ledger {
    /// The queue's accumulator: every commitment taken, folded in order.
    pub inbox: Word,
    /// The wei deposited and not paid out, as a number: the escrow's entries are part of it.
    pub held: Word,
    pub outbox: Outbox,
    pub escrow: Escrow,
    /// The verdict chain over the batches whose markers it took (`docs/posted-standard.md`, "Verdict chain").
    pub vacc: Word,
    pub tags: Tags,
    pub cursor: Cursor,
    /// The epoch of the latest batch it finished, accepted or rejected: its latest batch end's, which expiry counts
    /// from on a machine without anchors.
    pub end: u64,
}

impl Ledger {
    /// The envelope's hash for a kind whose word is `app`.
    pub fn configuration(&self, app: &Word) -> Word {
        configuration(
            app,
            &self.inbox_word(),
            &self.held,
            &self.escrow_word(),
            &self.outbox.root(),
            self.outbox.exits(),
            &self.posted_word(),
        )
    }

    /// The inbox word the configuration commits to: [`inbox_word`] of the accumulator and the verdict chain.
    pub fn inbox_word(&self) -> Word {
        inbox_word(&self.inbox, &self.vacc)
    }

    /// The inbox a span ending here states: the inbox word, or [`unsettled`] of it while a batch is open, which no
    /// settlement takes (plan v4, P4: a step cuts only at a batch boundary).
    pub fn stated_inbox(&self) -> Word {
        if self.cursor.is_open() { unsettled(&self.inbox_word()) } else { self.inbox_word() }
    }

    /// The posted part's word: `H(tags | slots | e_m | e | verdict | epoch | end | "pcs/post")` over cells, the
    /// numbers each one cell.
    pub fn posted_word(&self) -> Word {
        let c = &self.cursor;
        keccak256::hash(
            &[
                &self.tags.root()[..],
                &tag_cell(self.tags.slots()),
                &c.marker,
                &c.entries,
                &tag_cell(c.verdict),
                &tag_cell(c.epoch),
                &tag_cell(self.end),
                &tag_cell(TAG_POSTED),
            ]
            .concat(),
        )
    }

    /// The escrow's word in the configuration: `H(root, count)`.
    pub fn escrow_word(&self) -> Word {
        h(&self.escrow.root(), &number(self.escrow.count().into()))
    }

    /// The [`CELLS`] cells a guest is told the ledger is: the inbox, the purse and the outbox's root, two cells each,
    /// the count of exits as `g^n`, the escrow's root, two cells, and its count as `g^m`; then the verdict chain and
    /// the spent-tag tree's root, two cells each, its slots as `g^s`, the cursor's `e_m` and `e`, two cells each, its
    /// verdict and epoch, and the latest batch end's epoch, a number cell each.
    pub fn cells(&self) -> Vec<E> {
        let c = &self.cursor;
        [cells(&self.inbox), cells(&self.held), cells(&self.outbox.root())]
            .into_iter()
            .flatten()
            .chain([gpow(self.outbox.exits())])
            .chain(cells(&self.escrow.root()))
            .chain([gpow(self.escrow.count())])
            .chain(cells(&self.vacc))
            .chain(cells(&self.tags.root()))
            .chain([gpow(self.tags.slots())])
            .chain(cells(&c.marker))
            .chain(cells(&c.entries))
            .chain([number_cell(c.verdict), number_cell(c.epoch), number_cell(self.end)])
            .collect()
    }

    /// The wei of a message the kind took, as `as_wei` decides it: a queued commitment (its first stream empty) goes
    /// into the escrow, a queued cancel (its first stream [`CANCEL`], its second the 32-byte number of an entry)
    /// cancels, a cancel of any other second stream pays back its own wei, and any other message is paid back to
    /// its account if `want`, the kind's rule. `second_stream` is the
    /// message's second stream, which a cancel names its entry in.
    pub fn wei(&mut self, first: &Word, second: &Word, second_stream: &[u8], taken: &Taken, want: bool, hints: &mut Hints) -> Wei {
        if taken.entry == 0 && *first == flat(b"") {
            if self.escrow.count() >= MAX_EXITS {
                self.exit(taken.paid, &taken.origin, &taken.value, hints);
                return Wei::Committed(None);
            }
            let index = self.escrow.count();
            hints.push("as_epath", self.escrow.path(index).iter().flat_map(cells).collect());
            self.escrow.leaves.push(escrow_leaf(second, &taken.origin, &taken.value));
            self.escrow.entries.push(Some((*second, taken.origin, taken.value)));
            return Wei::Committed(Some(index));
        }
        if taken.entry == 0 && *first == flat(CANCEL) {
            stream_hints(hints, second_stream);
            let index = <Word>::try_from(second_stream).ok().and_then(|w| word_index(&w));
            let mut cleared = false;
            let (mut amount, mut pay) = (taken.value, taken.paid);
            if let Some(i) = index {
                let leaf = self.escrow.leaf(i);
                hints.push("as_eleaf", cells(&leaf).to_vec());
                hints.push("as_epath", self.escrow.path(i).iter().flat_map(cells).collect());
                if leaf != ZERO {
                    let (s, origin, value) = self.escrow.entries[i as usize].expect("a leaf that is not cleared is an entry");
                    hints.push("as_epre", [cells(&s), cells(&origin), cells(&value)].concat());
                    if origin == taken.origin {
                        self.escrow.clear(i);
                        cleared = true;
                        amount = add(&value, &taken.value);
                        pay = true;
                    }
                }
            }
            self.exit(pay, &taken.origin, &amount, hints);
            return Wei::Cancelled(index, cleared);
        }
        Wei::Kind(self.exit(want, &taken.origin, &taken.value, hints))
    }

    /// Take the reveal of the private commitment `c`, its public stream of digest `first`, and claim the escrow's
    /// entry `index` it names (`as_reveal`). The entry's account and wei, which the purse already holds, for the
    /// kind's rule; `None`, and nothing taken, if that entry is not open under `c`.
    pub fn reveal(&mut self, first: &Word, c: &Word, index: u64, hints: &mut Hints) -> Option<(Word, Word)> {
        if !self.escrow.holds(index, c) {
            return None;
        }
        let entry = Entry::Reveal { c: *c, index };
        hints.push("as_eindex", cells(&index_word(index)).to_vec());
        self.take_committed(&entry, &entry.commitment(first, &ZERO), hints);
        let (_, origin, value) = self.escrow.entries[index as usize].unwrap();
        hints.push("as_efrom", [cells(&origin), cells(&value)].concat());
        hints.push("as_epath", self.escrow.path(index).iter().flat_map(cells).collect());
        self.escrow.clear(index);
        Some((origin, value))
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

    /// Take a batch's marker (`as_marker`): of batch `batch`, its entries hash on this machine `e_m`, the posting
    /// block's timestamp `time`, and the verdict the hub records. A rejected batch is consumed whole; an accepted one
    /// opens the cursor. Either way the batch's epoch becomes the latest end's once it closes.
    pub fn take_marker(&mut self, batch: &Word, e_m: &Word, time: u64, verdict: posted::Verdict, rules: &Rules, hints: &mut Hints) {
        assert!(!self.cursor.is_open(), "a marker is taken between batches");
        hints.push(
            "as_marker",
            [cells(batch).to_vec(), cells(e_m).to_vec(), cells(&posted::number(time)).to_vec(), vec![number_cell(verdict as u64)]]
                .concat(),
        );
        self.inbox = h(&self.inbox, &posted::marker(batch, e_m, time));
        self.vacc = posted::verdict_step(&self.vacc, batch, verdict);
        let epoch = time >> rules.epoch_log;
        match verdict {
            posted::Verdict::Accepted => {
                self.cursor = Cursor { marker: *e_m, entries: ZERO, verdict: verdict as u64, epoch };
            }
            posted::Verdict::Rejected => {
                self.cursor = Cursor::default();
                self.end = epoch;
            }
        }
    }

    /// Why the standard refuses `entry` of the open batch, if it does: its outputs, its expiry and its tags against
    /// the spent list, as `as_entry_read` judges them. The kind's own rule is the kind's.
    pub fn refusal(&self, entry: &posted::Entry, rules: &Rules) -> Option<Refusal> {
        self.judge(entry, rules, &mut Hints::default()).1
    }

    /// The standard's judgement of `entry`, with the hints `as_entry_read` reads: the spent list were it applied, and
    /// the refusal.
    fn judge(&self, entry: &posted::Entry, rules: &Rules, hints: &mut Hints) -> (Tags, Option<Refusal>) {
        assert!(self.cursor.verdict == posted::Verdict::Accepted as u64, "an entry is read inside an accepted batch");
        hints.push(
            "as_ehead",
            [cells(&posted::number(entry.machine)), cells(&posted::number(entry.kind)), cells(&entry.pid)].concat(),
        );
        stream_hints(hints, &entry.outputs);
        stream_hints(hints, &entry.payload);
        let mut tags = self.tags.clone();
        let Some(list) = tags_of(&entry.outputs) else { return (tags, Some(Refusal::Unreadable)) };
        let now = self.cursor.epoch;
        let expiry = entry.outputs.get(128..160).and_then(|w| word_small(&w.try_into().unwrap(), 64));
        let timely = match expiry {
            None => Some(Refusal::Expired),
            Some(e) if e < now => Some(Refusal::Expired),
            Some(e) if !rules.anchored && self.end + rules.life < e => Some(Refusal::Beyond),
            Some(_) => None,
        };
        let mut spent = None;
        for tag in list.iter().filter(|_| !rules.repeatable) {
            if tags.slots() >= MAX_SLOTS {
                spent = Some(Refusal::Full);
                break;
            }
            if let Some(slot) = tags.slot_of(tag) {
                hints.push("as_tspent", vec![number_cell(1)]);
                hints.push("as_tnext", cells(&tags.leaves[slot as usize].next).to_vec());
                hints.push("as_tslot", vec![gpow(slot)]);
                hints.push("as_tpath", tags.path(slot).iter().flat_map(cells).collect());
                spent = Some(Refusal::Spent);
                break;
            }
            hints.push("as_tspent", vec![number_cell(0)]);
            let at = tags.insert(tag);
            hints.push("as_tlow", [cells(&at.low.value), cells(&at.low.next)].concat());
            hints.push("as_tlow_slot", vec![gpow(at.low_slot)]);
            hints.push("as_tpath", at.low_path.iter().flat_map(cells).collect());
            hints.push("as_tpath", at.path.iter().flat_map(cells).collect());
        }
        (tags, timely.or(spent))
    }

    /// Take `entry`, the open batch's next (`as_entry_read`, `as_entry_take`): applied if the standard takes it and
    /// `kind` (the kind's own rule) does, its tags then spent; otherwise refused, and only the cursor moves. The
    /// batch closes when its running hash reaches the marker's, and its epoch becomes the latest end's.
    pub fn take_entry(&mut self, entry: &posted::Entry, rules: &Rules, kind: bool, hints: &mut Hints) -> Consumed {
        let (tags, refusal) = self.judge(entry, rules, hints);
        let applied = refusal.is_none() && kind;
        if applied {
            self.tags = tags;
        }
        let e = posted::entries_step(&self.cursor.entries, &entry.hash());
        let closed = e == self.cursor.marker;
        if closed {
            self.end = self.cursor.epoch;
            self.cursor = Cursor::default();
        } else {
            self.cursor.entries = e;
        }
        Consumed { applied, refusal, closed }
    }

    /// Spend `tag`, which must be fresh and not zero, as the kind's own lane does (a reveal through the vault): the
    /// hints `as_tag_insert` reads, the low leaf, its slot and the two paths.
    pub fn spend_tag(&mut self, tag: &Word, hints: &mut Hints) {
        let at = self.tags.insert(tag);
        hints.push("as_tlow", [cells(&at.low.value), cells(&at.low.next)].concat());
        hints.push("as_tlow_slot", vec![gpow(at.low_slot)]);
        hints.push("as_tpath", at.low_path.iter().flat_map(cells).collect());
        hints.push("as_tpath", at.path.iter().flat_map(cells).collect());
    }

    /// Show `tag` is not spent, as a reserve fact does: the hints `as_tag_fresh` reads, the low leaf, its slot and its
    /// path. `None` if it is spent.
    pub fn fresh_tag(&self, tag: &Word, hints: &mut Hints) -> Option<()> {
        if self.tags.contains(tag) {
            return None;
        }
        let low_slot = self.tags.low(tag);
        let low = self.tags.leaves[low_slot as usize];
        hints.push("as_tlow", [cells(&low.value), cells(&low.next)].concat());
        hints.push("as_tlow_slot", vec![gpow(low_slot)]);
        hints.push("as_tpath", self.tags.path(low_slot).iter().flat_map(cells).collect());
        Some(())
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
    /// Two commitments of one `c` are two entries: a reveal claims the one it names, and only while it is open
    /// under `c`. Bob's copy of Alice's `c` takes no reveal of hers. A cancel of one leaves the other for its reveal.
    #[test]
    fn a_reveal_claims_the_entry_it_names() {
        use super::*;
        let (alice, bob) = (address(&[0xa1; 20]), address(&[0xb0; 20]));
        let c = [0xcc; 32];
        let commit = |ledger: &mut Ledger, from: Word, wei: u128| {
            let entry = Entry::Queued { origin: from, value: number(wei) };
            let (first, second) = (flat(b""), flat(&c));
            let taken = ledger.take(&entry, &first, &second, &mut Hints::default());
            ledger.wei(&first, &second, &c, &taken, true, &mut Hints::default())
        };
        let mut ledger = Ledger::default();
        assert_eq!(commit(&mut ledger, bob, 1), Wei::Committed(Some(0)));
        assert_eq!(commit(&mut ledger, alice, 3), Wei::Committed(Some(1)));
        assert_eq!(ledger.escrow.under(&c), vec![(0, bob, number(1)), (1, alice, number(3))]);
        let reveal = flat(b"the reveal");
        let mut twice = ledger.clone();
        assert_eq!(twice.reveal(&reveal, &c, 1, &mut Hints::default()), Some((alice, number(3))));
        assert_eq!(twice.reveal(&reveal, &c, 1, &mut Hints::default()), None, "a claimed entry is claimed once");
        assert_eq!(twice.reveal(&reveal, &[0xdd; 32], 0, &mut Hints::default()), None, "entry 0 is under another c");
        assert_eq!(twice.reveal(&reveal, &c, 2, &mut Hints::default()), None, "no entry 2");
        // The two reveals of one stream naming two entries are two commitments in the inbox.
        assert_ne!(Entry::Reveal { c, index: 0 }.commitment(&reveal, &ZERO), Entry::Reveal { c, index: 1 }.commitment(&reveal, &ZERO));
        // Bob cancels entry 0, his: Alice's reveal still claims hers.
        let index = index_word(0);
        let cancel = Entry::Queued { origin: bob, value: ZERO };
        let (first, second) = (flat(CANCEL), flat(&index));
        let taken = ledger.take(&cancel, &first, &second, &mut Hints::default());
        assert_eq!(ledger.wei(&first, &second, &index, &taken, true, &mut Hints::default()), Wei::Cancelled(Some(0), true));
        assert_eq!(ledger.outbox.owed, vec![(bob, number(1))]);
        assert_eq!(ledger.reveal(&reveal, &c, 1, &mut Hints::default()), Some((alice, number(3))));
        assert_eq!(ledger.held, number(3), "Bob's wei went out by his cancel; Alice's stays held, for the kind's rule");
    }

    /// A cancel whose second stream is no 32-byte word pays back its own wei and leaves the escrow: the bytes on the
    /// chain decide, whoever posted them.
    #[test]
    fn a_cancel_of_any_other_length_pays_back_its_wei() {
        use super::*;
        let alice = address(&[0xa1; 20]);
        let c = [0xcc; 32];
        let mut ledger = Ledger::default();
        let entry = Entry::Queued { origin: alice, value: number(3) };
        let taken = ledger.take(&entry, &flat(b""), &flat(&c), &mut Hints::default());
        ledger.wei(&flat(b""), &flat(&c), &c, &taken, true, &mut Hints::default());
        for stream in [vec![], vec![0u8; 5], vec![0u8; 31], vec![0u8; 33], vec![0u8; 64], vec![7u8; 32_767]] {
            let cancel = Entry::Queued { origin: alice, value: number(2) };
            let (first, second) = (flat(CANCEL), flat(&stream));
            let taken = ledger.take(&cancel, &first, &second, &mut Hints::default());
            let mut hints = Hints::default();
            assert_eq!(ledger.wei(&first, &second, &stream, &taken, true, &mut hints), Wei::Cancelled(None, false), "{} bytes", stream.len());
        }
        assert_eq!(ledger.escrow.under(&c), vec![(0, alice, number(3))], "the entry stays open");
        assert_eq!(ledger.outbox.owed.len(), 6);
        assert!(ledger.outbox.owed.iter().all(|(o, v)| *o == alice && *v == number(2)));
    }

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
        let ledger = Ledger { inbox: [0x11; 32], held: number(3), outbox, ..Default::default() };
        let got = [
            hex(&queued.commitment(&[0x01; 32], &[0x02; 32])),
            hex(&zeros()[DEPTH]),
            hex(&ledger.outbox.root()),
            hex(&ledger.configuration(&[0x22; 32])),
            hex(&Ledger::default().posted_word()),
        ];
        assert_eq!(
            got,
            [
                "2b032d8e2421ea16da92bbbacdb40d9e8a4da9b7f4682d7ba11cc3e5b36fe36e",
                "27ae5ba08d7291c96c8cbddcc148bf48a6d68c7974b94356f53754ef6171d757",
                "0f84afb8e7067249d6e27128d2e1e46fafff18ffe20e1d6434966e00f02b319d",
                "cc63bdecc1f8dbdb883c66ae265a8d852ec32bf3600a17bb6b9a605426a3ad2a",
                "573a77694969d6be845f6a267ecc4ec11888e6d6f63d21ec4c82740c83ba53f6",
            ]
        );
    }
}
