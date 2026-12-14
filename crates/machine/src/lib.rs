//! The reference machine: a Brainfuck machine whose whole configuration sits under one Keccak hash.
//!
//! This crate is the specification, executable. The leanVM guest proves this step function, and the contracts
//! compute these hashes; where they disagree with this crate, they are wrong.
//!
//! # Words
//!
//! Everything hashed is a 32-byte word, and every hash is Keccak-256 of two words, 64 bytes: one `KECCAK`
//! instruction in a guest, `keccak256(abi.encode(a, b))` in a contract. A word is a pair of leanVM memory cells,
//! each an element of GF(2^128) in its transport bytes, so a digest is its 32 bytes verbatim.
//!
//! A guest has no integers: it carries an index `n` as `g^n`, with `g = x` the generator of GF(2^64)'s units. So
//! every number the machine keeps is stored as that power. A tape cell `v`, an opcode and an input byte are each
//! the word `(g^v, 0)`; the machine's counters travel two to a word, `(g^a, g^b)`.
//!
//! # Trees
//!
//! The tape, a message's program and a message's input are each a binary tree of `2^15` leaf words, a node the
//! hash of its two children and the leaves the words themselves. The tape starts as cells of value zero. A program
//! is padded with [`op::END`] and an input with the zero word, which is no power of `g`: that is how the machine
//! knows where each ends, and why neither is longer than `2^15 - 1` bytes.
//!
//! # Messages
//!
//! Anyone posts a message: Brainfuck source and the bytes it will read. The inbox hashes each of the two as the
//! bytes they are ([`flat`]) and chains the message's commitment, the hash of the two digests, into its
//! accumulator. It builds no tree. The machine consumes messages in that order, and its configuration holds the
//! accumulator of those it has consumed, so a contract that knows the inbox's accumulators knows which messages
//! a configuration has run.
//!
//! The trees are the machine's own work, done when it consumes a message: it maps each source byte to its opcode
//! ([`opcode`]: the eight commands, and every other byte a no-op) and each input byte to its word, and builds
//! the two trees its micro-steps then read. A guest proves that work once a message, from the bytes the digests
//! bind.
//!
//! # Steps
//!
//! The machine moves in micro-steps ([`Machine::step`]), each reading at most one leaf of each tree. A bracket is
//! not jumped over: the machine walks to its partner one opcode a micro-step, counting nesting. A message ends at
//! the end of its program, at a bracket with no partner, or when its budget of micro-steps is spent; the tape
//! stays as the message left it, and the next message starts at cell zero.
//!
//! # On the machine standard
//!
//! On the hub Brainfuck runs on the standard (`aseity`, [`Machine::on_standard`]): the inbox is the standard's,
//! which commits to each message with its entry (queued from an L1 account holding wei, or staged whole), and the
//! configuration's own inbox word stays zero. Brainfuck keeps no value: whatever wei a message holds goes straight
//! back to its account as an exit, the moment the message is consumed. The configuration's hash is the standard's
//! envelope around [`Config::hash`] ([`Machine::configuration`]).
//!
//! # What a guest may assume
//!
//! A program's leaves and an input's leaves come from the bytes posted, by the trees a consuming micro-step
//! builds: a program leaf is one of the ten opcode words, an input leaf a byte's word or the zero word. A tape
//! leaf is a cell's word because the machine wrote it, from the tape of zeros on. None of this holds for a
//! configuration a guest was merely handed: every root it reads leaves from is one that configuration holds, and
//! a leaf under it is only as good as the configuration.

use std::collections::VecDeque;
use verifier::{Digest, E, K};

pub mod private;
pub mod witness;

/// The depth of every tree.
pub const DEPTH: usize = 15;
/// The leaves of every tree: the tape's cells.
pub const LEAVES: usize = 1 << DEPTH;
/// The longest program, and the longest input: one leaf is left for the padding that ends it.
pub const MAX_BYTES: usize = LEAVES - 1;
/// The micro-steps a message may take.
pub const BUDGET: u64 = 1 << 16;
/// The bytes a stream is hashed in at a time: two blocks of Keccak-256, seventeen cells of a guest.
pub const CHUNK: usize = 272;

/// 32 bytes: a digest, or two cells.
pub type Word = [u8; 32];
/// The zero word: the inbox before any message, the output before any byte, the padding of an input.
pub const ZERO: Word = [0; 32];

/// `g^n` in GF(2^64).
pub fn gpow(n: u64) -> K {
    let (mut base, mut out, mut n) = (K(2), K::ONE, n);
    while n != 0 {
        if n & 1 == 1 {
            out = out * base;
        }
        base = base.square();
        n >>= 1;
    }
    out
}

/// The word of the cells `(low, high)`, each in the 64-bit subfield.
pub fn pair(low: K, high: K) -> Word {
    Digest::from_halves(E::from(low), E::from(high)).0
}

/// The word `(g^n, 0)`: a tape cell of value `n`, opcode `n`, input byte `n`.
pub fn power(n: u64) -> Word {
    pair(gpow(n), K::ZERO)
}

/// Keccak-256 of two words.
pub fn hash(left: &Word, right: &Word) -> Word {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(left);
    data[32..].copy_from_slice(right);
    keccak256::hash(&data)
}

/// The opcodes, as a program's leaves hold them.
pub mod op {
    /// `>`: the next cell.
    pub const RIGHT: u8 = 0;
    /// `<`: the cell before.
    pub const LEFT: u8 = 1;
    /// `+`: the cell, plus one.
    pub const INC: u8 = 2;
    /// `-`: the cell, minus one.
    pub const DEC: u8 = 3;
    /// `.`: output the cell.
    pub const OUT: u8 = 4;
    /// `,`: read a byte of input into the cell.
    pub const IN: u8 = 5;
    /// `[`: if the cell is zero, go past the matching `]`.
    pub const OPEN: u8 = 6;
    /// `]`: if the cell is not zero, go back past the matching `[`.
    pub const CLOSE: u8 = 7;
    /// Any other byte of source.
    pub const NOP: u8 = 8;
    /// Past the program's last byte: the padding of its tree.
    pub const END: u8 = 9;
}

/// The opcode of a byte of source.
pub fn opcode(byte: u8) -> u8 {
    match byte {
        b'>' => op::RIGHT,
        b'<' => op::LEFT,
        b'+' => op::INC,
        b'-' => op::DEC,
        b'.' => op::OUT,
        b',' => op::IN,
        b'[' => op::OPEN,
        b']' => op::CLOSE,
        _ => op::NOP,
    }
}

/// The siblings of a leaf, the lowest first.
pub type Path = [Word; DEPTH];

/// A tree of [`LEAVES`] words.
#[derive(Clone)]
pub struct Tree {
    /// Node `i`'s children are `2i` and `2i + 1`; the root is node 1 and leaf `k` is node `LEAVES + k`.
    nodes: Vec<Word>,
}

impl Tree {
    /// The tree of `leaves`, padded with `padding`. Its cost is in the leaves given: the padding's subtrees are
    /// [`uniform`].
    pub fn new(leaves: impl IntoIterator<Item = Word>, padding: Word) -> Self {
        let uniform = uniform(padding);
        let mut nodes = vec![ZERO; 2 * LEAVES];
        for (height, root) in uniform.iter().enumerate() {
            let first = LEAVES >> height;
            nodes[first..2 * first].fill(*root);
        }
        let mut count = 0;
        for leaf in leaves {
            assert!(count < LEAVES, "more leaves than the tree holds");
            nodes[LEAVES + count] = leaf;
            count += 1;
        }
        for height in 1..=DEPTH {
            let first = LEAVES >> height;
            for node in first..first + count.div_ceil(1 << height) {
                nodes[node] = hash(&nodes[2 * node], &nodes[2 * node + 1]);
            }
        }
        Self { nodes }
    }

    pub fn root(&self) -> Word {
        self.nodes[1]
    }

    pub fn leaf(&self, index: usize) -> Word {
        self.nodes[LEAVES + index]
    }

    pub fn path(&self, index: usize) -> Path {
        std::array::from_fn(|level| self.nodes[((LEAVES + index) >> level) ^ 1])
    }

    pub fn set(&mut self, index: usize, leaf: Word) {
        let mut node = LEAVES + index;
        self.nodes[node] = leaf;
        while node > 1 {
            node >>= 1;
            self.nodes[node] = hash(&self.nodes[2 * node], &self.nodes[2 * node + 1]);
        }
    }
}

/// The root a leaf and its path climb to.
pub fn climb(leaf: Word, index: usize, path: &Path) -> Word {
    path.iter().enumerate().fold(leaf, |node, (level, sibling)| {
        if (index >> level) & 1 == 0 { hash(&node, sibling) } else { hash(sibling, &node) }
    })
}

/// The roots of the trees of every height whose leaves are all `leaf`: entry `h` is the root over `2^h` of them.
pub fn uniform(leaf: Word) -> [Word; DEPTH + 1] {
    let mut roots = [leaf; DEPTH + 1];
    for height in 1..=DEPTH {
        roots[height] = hash(&roots[height - 1], &roots[height - 1]);
    }
    roots
}

/// What the inbox hashes of a program or an input: Keccak-256 of its bytes, zero-padded to whole chunks of
/// [`CHUNK`] bytes (none for an empty stream), then 32 bytes that start with its length, little-endian, and are
/// zero after. The length is what tells a stream's last zero bytes from the padding; the chunks are what a
/// guest absorbs without a block whose length it would learn only as it runs.
pub fn flat(stream: &[u8]) -> Word {
    let padded = stream.len().div_ceil(CHUNK) * CHUNK;
    let mut data = vec![0u8; padded + 32];
    data[..stream.len()].copy_from_slice(stream);
    data[padded..padded + 8].copy_from_slice(&(stream.len() as u64).to_le_bytes());
    keccak256::hash(&data)
}

/// The kind of a Brainfuck message posted as an entry of a batch (plan v4, step 6d): its payload is [`payload`].
pub const KIND_MESSAGE: u64 = 1;

/// Brainfuck's rules for posted batches: epochs of 2^10 seconds, an expiry at most 8 epochs past the latest batch end,
/// no anchors, and repeatable. Brainfuck carries a credential and ignores it but for its expiry: it keeps no spent
/// tags, and anyone may replay a message until it expires, which runs it again.
pub const RULES: aseity::Rules = aseity::Rules { epoch_log: 10, life: 8, anchored: false, repeatable: true };

/// The payload of a message posted as an entry: a 16-byte head, the program's length then the input's, each eight
/// bytes with the low one first; the program, zero-padded to a multiple of 16 bytes; then the input.
pub fn payload(program: &[u8], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + program.len().div_ceil(16) * 16 + input.len());
    out.extend_from_slice(&(program.len() as u64).to_le_bytes());
    out.extend_from_slice(&(input.len() as u64).to_le_bytes());
    out.extend_from_slice(program);
    out.resize(16 + program.len().div_ceil(16) * 16, 0);
    out.extend_from_slice(input);
    out
}

/// The program and the input of a payload, if it is one: the head's lengths each at most [`MAX_BYTES`], and the
/// payload exactly as long as they say. The padding after the program is not read.
pub fn parse(payload: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let head = payload.get(..16)?;
    let lp = u64::from_le_bytes(head[..8].try_into().unwrap());
    let li = u64::from_le_bytes(head[8..].try_into().unwrap());
    if lp > MAX_BYTES as u64 || li > MAX_BYTES as u64 {
        return None;
    }
    let (lp, li) = (lp as usize, li as usize);
    let at = 16 + lp.div_ceil(16) * 16;
    (payload.len() == at + li).then(|| (payload[16..16 + lp].to_vec(), payload[at..].to_vec()))
}

/// The outputs of a message's credential on the machine at `place`: the payload's hash, the place, `expiry` and one
/// tag, of `secret` and the nonce `x`, with no key (`guests/bf_credential.py` of `crates/hubsettle`).
pub fn credential(place: &aseity::posted::Place, secret: &Word, x: &Word, expiry: u64, payload: &[u8]) -> aseity::posted::Outputs {
    aseity::posted::Outputs {
        msg_hash: keccak256::hash(payload),
        chain: place.chain,
        hub: place.hub,
        machine: place.machine,
        expiry,
        tags: vec![place.tag(secret, x)],
        key: None,
    }
}

/// What waits in a machine's inbox: a message through the vault, a batch's marker, or an entry of a batch.
#[derive(Clone)]
pub enum Item {
    Message(Message),
    Marker { batch: Word, e_m: Word, time: u64, verdict: aseity::posted::Verdict },
    Entry(aseity::posted::Entry),
}

/// A program or an input longer than [`MAX_BYTES`].
#[derive(Debug, PartialEq, Eq)]
pub struct TooLong;

/// A message: a program and the input it reads, and the entry the inbox takes it as on the standard.
#[derive(Clone)]
pub struct Message {
    pub program: Vec<u8>,
    pub input: Vec<u8>,
    /// Staged whole unless said otherwise ([`Message::queued`]). Only a machine on the standard reads it.
    pub entry: aseity::Entry,
    program_tree: Tree,
    input_tree: Tree,
}

impl Message {
    pub fn new(program: &[u8], input: &[u8]) -> Result<Self, TooLong> {
        if program.len() > MAX_BYTES || input.len() > MAX_BYTES {
            return Err(TooLong);
        }
        Ok(Self {
            program: program.to_vec(),
            input: input.to_vec(),
            entry: aseity::Entry::Whole,
            program_tree: Tree::new(program.iter().map(|&byte| power(opcode(byte) as u64)), power(op::END as u64)),
            input_tree: Tree::new(input.iter().map(|&byte| power(byte as u64)), ZERO),
        })
    }

    /// A message posted through the machine's vault, from `origin`, holding `value` wei.
    pub fn queued(program: &[u8], input: &[u8], origin: Word, value: Word) -> Result<Self, TooLong> {
        Ok(Self { entry: aseity::Entry::Queued { origin, value }, ..Self::new(program, input)? })
    }

    pub fn program_root(&self) -> Word {
        self.program_tree.root()
    }

    pub fn input_root(&self) -> Word {
        self.input_tree.root()
    }

    /// What the inbox chains: the hash of the two streams' digests.
    pub fn commitment(&self) -> Word {
        hash(&flat(&self.program), &flat(&self.input))
    }
}

/// The inbox: the accumulator after each message posted.
pub struct Inbox {
    /// Entry `k` is the accumulator of the first `k` messages; entry 0 is the zero word.
    pub accumulators: Vec<Word>,
}

impl Default for Inbox {
    fn default() -> Self {
        Self { accumulators: vec![ZERO] }
    }
}

impl Inbox {
    /// Chain a message's commitment. Returns the new accumulator.
    pub fn post(&mut self, message: &Message) -> Word {
        let next = hash(self.accumulators.last().unwrap(), &message.commitment());
        self.accumulators.push(next);
        next
    }
}

/// What the machine is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Executing the opcode under the instruction pointer.
    Run = 0,
    /// Walking forward to the `]` that matches a `[`.
    Forward = 1,
    /// Walking back to the `[` that matches a `]`.
    Backward = 2,
    /// Between messages: the next micro-step consumes one.
    Idle = 3,
}

/// The machine's whole state, as its hash commits to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The root of the tape.
    pub tape: Word,
    /// The accumulator of every byte output: `hash(output, power(byte))`, from the zero word.
    pub output: Word,
    /// The root of the current message's program.
    pub program: Word,
    /// The root of the current message's input.
    pub input: Word,
    /// The inbox's accumulator over the messages consumed.
    pub inbox: Word,
    /// The data pointer: a cell of the tape.
    pub dp: u64,
    /// The instruction pointer: a leaf of the program.
    pub ip: u64,
    pub mode: Mode,
    /// While walking to a bracket's partner: the brackets open between here and it, itself included.
    pub depth: u64,
    /// The input bytes read.
    pub cursor: u64,
    /// The micro-steps the current message has left.
    pub steps: u64,
}

impl Config {
    /// The configuration before any message: a tape of zeros, and nothing consumed.
    pub fn genesis() -> Self {
        Self {
            tape: uniform(power(0))[DEPTH],
            output: ZERO,
            program: ZERO,
            input: ZERO,
            inbox: ZERO,
            dp: 0,
            ip: 0,
            mode: Mode::Idle,
            depth: 0,
            cursor: 0,
            steps: 0,
        }
    }

    /// Its eight words: five digests, then its six counters as powers of `g`, two to a word.
    pub fn words(&self) -> [Word; 8] {
        [
            self.tape,
            self.output,
            self.program,
            self.input,
            self.inbox,
            pair(gpow(self.dp), gpow(self.ip)),
            pair(gpow(self.mode as u64), gpow(self.depth)),
            pair(gpow(self.cursor), gpow(self.steps)),
        ]
    }

    /// The root of the tree of its eight words.
    pub fn hash(&self) -> Word {
        let w = self.words();
        hash(
            &hash(&hash(&w[0], &w[1]), &hash(&w[2], &w[3])),
            &hash(&hash(&w[4], &w[5]), &hash(&w[6], &w[7])),
        )
    }
}

/// Where a statement is settled: `keccak256(abi.encode(chainId, contract))`. A guest takes it as given.
pub fn domain(chain_id: u64, contract: &[u8; 20]) -> Word {
    let (mut chain, mut address) = (ZERO, ZERO);
    chain[24..].copy_from_slice(&chain_id.to_be_bytes());
    address[12..].copy_from_slice(contract);
    hash(&chain, &address)
}

/// What a proof states, as its public input: in `domain`, the machine went from the configuration of hash
/// `before` to `after`. The inbox's accumulator in `after` is stated beside its hash, for the contract to find
/// among its own.
pub fn statement(domain: &Word, before: &Word, after: &Config) -> Word {
    hash(&hash(domain, before), &hash(&after.hash(), &after.inbox))
}

/// Why a message ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The instruction pointer reached the end of the program.
    Halted,
    /// A bracket had no partner.
    Unmatched,
    /// The budget of micro-steps was spent.
    Exhausted,
    /// A private message ([`private`]), which ran where no one saw it: the machine took its residue in one
    /// micro-step.
    Private,
}

/// A read of one leaf of a tree, with what a guest needs to check it.
#[derive(Clone, Debug)]
pub struct Read {
    pub index: usize,
    pub leaf: Word,
    pub path: Path,
}

/// What one micro-step did: the leaves it read, as they stood before it, and what it changed.
#[derive(Clone, Debug, Default)]
pub struct Step {
    /// The message consumed, by its two roots, if the machine was idle.
    pub consumed: Option<(Word, Word)>,
    /// That message's program and input, as posted.
    pub message: Option<(Vec<u8>, Vec<u8>)>,
    /// The opcode under the instruction pointer.
    pub fetch: Option<Read>,
    /// The cell under the data pointer, if the opcode reads or writes it.
    pub cell: Option<Read>,
    /// The cell's new value, if the opcode writes it.
    pub written: Option<u8>,
    /// The input leaf under the cursor, if the opcode is `,`.
    pub input: Option<Read>,
    /// The byte output, if the opcode is `.`.
    pub output: Option<u8>,
    /// Why the message ended, if this micro-step ended it.
    pub end: Option<End>,
    /// On the standard, what the micro-step that consumed a message told the standard's guest functions.
    pub standard: Option<aseity::Hints>,
    /// What an idle micro-step took (`bf_what`): 0 a message through the vault, 2 a batch's marker, 3 an entry.
    pub what: Option<u64>,
}

/// The machine: a configuration, and what its roots commit to.
pub struct Machine {
    pub config: Config,
    /// The tape's cells.
    pub cells: Vec<u8>,
    tape: Tree,
    /// The message being run, or the last one run.
    current: Option<Message>,
    /// Messages, markers and entries posted and not yet consumed.
    pending: VecDeque<Item>,
    /// Every byte output.
    pub output: Vec<u8>,
    /// On the standard, its ledger: the inbox, the wei held (none, for long) and the outbox of refunds.
    pub standard: Option<aseity::Ledger>,
}

impl Default for Machine {
    fn default() -> Self {
        Self {
            config: Config::genesis(),
            cells: vec![0; LEAVES],
            tape: Tree::new([], power(0)),
            current: None,
            pending: VecDeque::new(),
            output: Vec::new(),
            standard: None,
        }
    }
}

impl Machine {
    /// A machine on the standard, from its genesis.
    pub fn on_standard() -> Self {
        Self { standard: Some(aseity::Ledger::default()), ..Self::default() }
    }

    /// What the hub holds of the machine: on the standard the envelope of [`Config::hash`], else that hash.
    pub fn configuration(&self) -> Word {
        match &self.standard {
            Some(ledger) => ledger.configuration(&self.config.hash()),
            None => self.config.hash(),
        }
    }

    /// Queue a message, in the order the inbox holds them. On the standard a witnessed message is a private one, by
    /// its residue alone, as the chain shows it: its program is the residue and its input is empty.
    pub fn post(&mut self, message: Message) {
        self.pending.push_back(Item::Message(message));
    }

    /// Queue a batch's marker, as the hub posts it: the batch, its entries' hash `e_m`, the block's timestamp and
    /// the verdict. Only a machine on the standard takes one.
    pub fn post_marker(&mut self, batch: Word, e_m: Word, time: u64, verdict: aseity::posted::Verdict) {
        self.pending.push_back(Item::Marker { batch, e_m, time, verdict });
    }

    /// Queue an entry of the open batch. Only a machine on the standard takes one.
    pub fn post_entry(&mut self, entry: aseity::posted::Entry) {
        self.pending.push_back(Item::Entry(entry));
    }

    /// Queue any item.
    pub fn post_item(&mut self, item: Item) {
        self.pending.push_back(item);
    }

    /// The chunks of the message the next micro-step consumes, its program's and its input's together, if the
    /// machine is idle and a message waits. A chunk is what the guest hashes and decodes at once.
    pub fn next_load(&self) -> Option<usize> {
        match self.config.mode {
            Mode::Idle => self.pending.front().map(|item| match item {
                Item::Message(message) => message.program.len().div_ceil(CHUNK) + message.input.len().div_ceil(CHUNK),
                Item::Marker { .. } => 0,
                Item::Entry(entry) => entry.payload.len().div_ceil(CHUNK) + entry.outputs.len().div_ceil(CHUNK) + 1,
            }),
            _ => None,
        }
    }

    /// The path of a cell of the tape.
    pub fn cell_path(&self, index: usize) -> Path {
        self.tape.path(index)
    }

    fn read_cell(&self) -> (u8, Read) {
        let index = self.config.dp as usize;
        (self.cells[index], Read { index, leaf: self.tape.leaf(index), path: self.tape.path(index) })
    }

    fn write_cell(&mut self, value: u8) {
        let index = self.config.dp as usize;
        self.cells[index] = value;
        self.tape.set(index, power(value as u64));
        self.config.tape = self.tape.root();
    }

    /// One micro-step. `None` if the machine is idle and no message is posted: it has nothing to do.
    pub fn step(&mut self) -> Option<Step> {
        let mut step = Step::default();
        if self.config.mode == Mode::Idle {
            let message = match self.pending.pop_front()? {
                Item::Message(message) => message,
                Item::Marker { batch, e_m, time, verdict } => {
                    let ledger = self.standard.as_mut().expect("a batch reaches a machine on the standard");
                    let mut hints = aseity::Hints::default();
                    ledger.take_marker(&batch, &e_m, time, verdict, &RULES, &mut hints);
                    (step.what, step.standard) = (Some(2), Some(hints));
                    return Some(step);
                }
                Item::Entry(entry) => {
                    // The kind's rule: a message of its kind whose payload parses. The standard judges the rest.
                    let ledger = self.standard.as_mut().expect("a batch reaches a machine on the standard");
                    let parsed = if entry.kind == KIND_MESSAGE { parse(&entry.payload) } else { None };
                    let mut hints = aseity::Hints::default();
                    let consumed = ledger.take_entry(&entry, &RULES, parsed.is_some(), &mut hints);
                    (step.what, step.standard) = (Some(3), Some(hints));
                    let Some((program, input)) = parsed.filter(|_| consumed.applied) else { return Some(step) };
                    let message = Message::new(&program, &input).expect("a parsed payload's streams fit");
                    self.load(message, &mut step);
                    return Some(step);
                }
            };
            if matches!(message.entry, aseity::Entry::Witnessed | aseity::Entry::Reveal { .. }) && self.standard.is_some() {
                self.take_residue(&message.program, &message.entry, aseity::Hints::default(), &mut step);
                return Some(step);
            }
            match &mut self.standard {
                Some(ledger) => {
                    let mut hints = aseity::Hints::default();
                    // Brainfuck keeps no value: a message's wei goes back to its account. A commitment's goes into
                    // the escrow, and a cancel cancels; their programs (none, and "pcs/cncl") do nothing.
                    let (first, second) = (flat(&message.program), flat(&message.input));
                    let taken = ledger.take(&message.entry, &first, &second, &mut hints);
                    ledger.wei(&first, &second, &message.input, &taken, taken.paid, &mut hints);
                    step.standard = Some(hints);
                    step.what = Some(0);
                }
                // A private message's run ([`private`]): the standard's inbox took it, and the run's own word stays.
                None if message.entry == aseity::Entry::Witnessed => {}
                None => self.config.inbox = hash(&self.config.inbox, &message.commitment()),
            }
            step.message = Some((message.program.clone(), message.input.clone()));
            self.load(message, &mut step);
            return Some(step);
        }

        let message = self.current.as_ref().expect("a machine that is not idle is running a message");
        let ip = self.config.ip as usize;
        let code = message.program.get(ip).map_or(op::END, |&byte| opcode(byte));
        step.fetch = Some(Read { index: ip, leaf: message.program_tree.leaf(ip), path: message.program_tree.path(ip) });
        debug_assert_eq!(message.program_tree.leaf(ip), power(code as u64));

        match self.config.mode {
            Mode::Run => match code {
                op::RIGHT => {
                    self.config.dp = (self.config.dp + 1) % LEAVES as u64;
                    self.config.ip += 1;
                }
                op::LEFT => {
                    self.config.dp = (self.config.dp + LEAVES as u64 - 1) % LEAVES as u64;
                    self.config.ip += 1;
                }
                op::INC | op::DEC => {
                    let (value, read) = self.read_cell();
                    let next = if code == op::INC { value.wrapping_add(1) } else { value.wrapping_sub(1) };
                    step.cell = Some(read);
                    step.written = Some(next);
                    self.write_cell(next);
                    self.config.ip += 1;
                }
                op::OUT => {
                    let (value, read) = self.read_cell();
                    step.cell = Some(read);
                    step.output = Some(value);
                    self.config.output = hash(&self.config.output, &power(value as u64));
                    self.output.push(value);
                    self.config.ip += 1;
                }
                op::IN => {
                    let (_, read) = self.read_cell();
                    let cursor = self.config.cursor as usize;
                    let message = self.current.as_ref().unwrap();
                    step.input = Some(Read {
                        index: cursor,
                        leaf: message.input_tree.leaf(cursor),
                        path: message.input_tree.path(cursor),
                    });
                    // Past the input's last byte the cell is set to zero, and the cursor stays where it is.
                    let next = match message.input.get(cursor) {
                        Some(&byte) => {
                            self.config.cursor += 1;
                            byte
                        }
                        None => 0,
                    };
                    step.cell = Some(read);
                    step.written = Some(next);
                    self.write_cell(next);
                    self.config.ip += 1;
                }
                op::OPEN => {
                    let (value, read) = self.read_cell();
                    step.cell = Some(read);
                    if value == 0 {
                        self.config.mode = Mode::Forward;
                        self.config.depth = 1;
                    }
                    self.config.ip += 1;
                }
                op::CLOSE => {
                    let (value, read) = self.read_cell();
                    step.cell = Some(read);
                    if value != 0 {
                        self.config.mode = Mode::Backward;
                        self.config.depth = 1;
                        self.back(&mut step);
                    } else {
                        self.config.ip += 1;
                    }
                }
                op::NOP => self.config.ip += 1,
                _ => {
                    self.config.mode = Mode::Idle;
                    step.end = Some(End::Halted);
                }
            },
            Mode::Forward => match code {
                op::END => {
                    self.config.mode = Mode::Idle;
                    step.end = Some(End::Unmatched);
                }
                op::OPEN => {
                    self.config.depth += 1;
                    self.config.ip += 1;
                }
                op::CLOSE => {
                    self.config.depth -= 1;
                    self.config.ip += 1;
                    if self.config.depth == 0 {
                        self.config.mode = Mode::Run;
                    }
                }
                _ => self.config.ip += 1,
            },
            Mode::Backward => match code {
                op::CLOSE => {
                    self.config.depth += 1;
                    self.back(&mut step);
                }
                op::OPEN => {
                    self.config.depth -= 1;
                    if self.config.depth == 0 {
                        // The partner: go on from the opcode after it, as the cell is not zero.
                        self.config.mode = Mode::Run;
                        self.config.ip += 1;
                    } else {
                        self.back(&mut step);
                    }
                }
                _ => self.back(&mut step),
            },
            Mode::Idle => unreachable!(),
        }

        self.config.steps -= 1;
        if self.config.steps == 0 && self.config.mode != Mode::Idle {
            self.config.mode = Mode::Idle;
            step.end = Some(End::Exhausted);
        }
        Some(step)
    }

    /// A private message, as the chain shows it: the standard takes its residue as a witnessed entry, and the machine
    /// stands on the residue's tape, its output, inbox word and counters as they were, the message's roots zero
    /// (`bf_private_end` of `guests/private.py`). What [`Machine::run_private`] proves in segments, in one micro-step.
    fn take_residue(&mut self, residue: &[u8], entry: &aseity::Entry, mut hints: aseity::Hints, step: &mut Step) {
        let ledger = self.standard.as_mut().unwrap();
        match entry {
            // Through the vault: the reveal claims the escrow's entry, and its wei goes back, as every deposit's does.
            aseity::Entry::Reveal { c, index } => {
                let (origin, value) = ledger
                    .reveal(&flat(residue), c, *index, &mut hints)
                    .expect("a reveal is taken only of an entry the escrow holds under its commitment");
                ledger.exit(value != aseity::ZERO, &origin, &value, &mut hints);
            }
            _ => {
                ledger.take(entry, &flat(residue), &aseity::WITNESSED, &mut hints);
            }
        }
        self.cells = vec![0; LEAVES];
        self.cells[..residue.len()].copy_from_slice(residue);
        self.tape = Tree::new(residue.iter().map(|&byte| power(byte as u64)), power(0));
        let c = &mut self.config;
        c.tape = self.tape.root();
        (c.program, c.input) = (ZERO, ZERO);
        (c.dp, c.ip, c.depth, c.cursor, c.steps) = (0, 0, 0, 0, 0);
        step.end = Some(End::Private);
        step.standard = Some(hints);
    }

    /// Start running `message`: its roots are the configuration's, from cell zero and its first opcode, with its
    /// whole budget.
    fn load(&mut self, message: Message, step: &mut Step) {
        let c = &mut self.config;
        c.program = message.program_root();
        c.input = message.input_root();
        (c.dp, c.ip, c.depth, c.cursor) = (0, 0, 0, 0);
        c.mode = Mode::Run;
        c.steps = BUDGET;
        step.consumed = Some((c.program, c.input));
        self.current = Some(message);
    }

    /// One opcode back, while walking to a `[`. At the program's first opcode there is none: the `]` had no
    /// partner.
    fn back(&mut self, step: &mut Step) {
        if self.config.ip == 0 {
            self.config.mode = Mode::Idle;
            step.end = Some(End::Unmatched);
        } else {
            self.config.ip -= 1;
        }
    }

    /// Micro-steps until the machine has nothing to do, or `limit` of them. Returns how many it took.
    pub fn run(&mut self, limit: u64) -> u64 {
        let mut taken = 0;
        while taken < limit && self.step().is_some() {
            taken += 1;
        }
        taken
    }
}
