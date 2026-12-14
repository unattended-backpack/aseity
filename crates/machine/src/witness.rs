//! What the step guest (`guests/machine.py`) is told: the reference machine's micro-steps as the guest's hint
//! streams.
//!
//! The guest's `bf_leaf` takes nothing but hints. It pops, in this order: the number of micro-steps
//! (`bf_steps`), the sixteen cells of the configuration before (`bf_config`), then for each micro-step either
//! the message consumed or the opcode under the instruction pointer (`bf_op`) and its siblings (`bf_path`), then
//! for `,` the input's leaf (`bf_byte`) and its siblings, then for an opcode that reads the cell under the data
//! pointer its leaf (`bf_cell`) and its siblings. A leaf is given by its first cell: its second is zero in every
//! tree. The siblings of every climb share the one stream, in the order the guest climbs.
//!
//! A message consumed is given as its two streams, the program then the input, each as its length
//! (`bf_len`), the number of chunks it is hashed in (`bf_chunks`) and those chunks, seventeen cells each
//! (`bf_block`): the bytes as posted, zero-padded to whole chunks. The guest hashes and decodes them and builds
//! the two trees itself.

use crate::{Config, Machine, Word};
use verifier::{Digest, E};

/// Named hint streams, as a prover takes them: each `hint_witness` of a name pops that stream's next entry.
pub type Streams = Vec<(String, Vec<Vec<E>>)>;

/// A run of micro-steps, as `bf_leaf` proves it.
#[derive(Clone, Debug)]
pub struct Leaf {
    /// The configuration before the first micro-step.
    pub before: Config,
    /// The configuration after the last.
    pub after: Config,
    /// The micro-steps taken: fewer than asked for if the machine ran out of messages.
    pub steps: u64,
    /// The guest's hint streams.
    pub streams: Streams,
    /// On the standard, the machine's ledger before and after.
    pub ledgers: Option<(aseity::Ledger, aseity::Ledger)>,
}

impl Leaf {
    /// The hash of the configuration before, as the hub holds it: on the standard its envelope.
    pub fn before_hash(&self) -> Word {
        match &self.ledgers {
            Some((before, _)) => before.configuration(&self.before.hash()),
            None => self.before.hash(),
        }
    }

    /// The hash of the configuration after.
    pub fn after_hash(&self) -> Word {
        match &self.ledgers {
            Some((_, after)) => after.configuration(&self.after.hash()),
            None => self.after.hash(),
        }
    }

    /// The inbox the span states after: on the standard, the ledger's stated inbox.
    pub fn inbox(&self) -> Word {
        match &self.ledgers {
            Some((_, after)) => after.stated_inbox(),
            None => self.after.inbox,
        }
    }
}

/// The cells of words, two a word.
pub fn cells(words: &[Word]) -> Vec<E> {
    words.iter().flat_map(|word| <[E; 2]>::from(Digest(*word).halves())).collect()
}

/// A stream as the guest takes it in: its length and its chunk count, each a power of the generator, and its
/// chunks' cells.
pub fn stream_hints(stream: &[u8], lens: &mut Vec<Vec<E>>, chunks: &mut Vec<Vec<E>>, blocks: &mut Vec<Vec<E>>) {
    let count = stream.len().div_ceil(crate::CHUNK);
    lens.push(vec![E::from(crate::gpow(stream.len() as u64))]);
    chunks.push(vec![E::from(crate::gpow(count as u64))]);
    let mut padded = stream.to_vec();
    padded.resize(count * crate::CHUNK, 0);
    for chunk in padded.chunks(crate::CHUNK) {
        blocks.push(
            chunk
                .chunks(16)
                .map(|cell| {
                    let low = u64::from_le_bytes(cell[..8].try_into().unwrap());
                    let high = u64::from_le_bytes(cell[8..].try_into().unwrap());
                    E::new(low, high)
                })
                .collect(),
        );
    }
}

/// A leaf's first cell.
fn first(leaf: &Word) -> Vec<E> {
    vec![cells(&[*leaf])[0]]
}

/// What a micro-step of a message weighs in a leaf, in the guest's cycles, at most: an opcode fetched, a cell read
/// and written, an input byte read. The dearest kind measured, an input byte read, is 1,324.
pub const STEP_WEIGHT: u64 = 1_400;
/// What consuming a message weighs, at most: the tables and the two streams' fixed work, the standard's take and,
/// for a message that brings wei, its exit up the outbox's path (12,509 measured for two empty streams paid back,
/// the leaf's own work with it), then each chunk hashed, decoded and put under its tree, whole whatever it holds of
/// the stream (11,194 measured for a stream of one chunk, fewer a chunk in longer ones).
pub const LOAD_WEIGHT: u64 = 13_500;
pub const CHUNK_WEIGHT: u64 = 11_500;

/// Advance `machine` by up to `n` micro-steps, and say what the guest must be told to prove them.
///
/// It does not stop where a proof must: the guest refuses a leaf of `2^17` micro-steps or more (its
/// `BF_MAX_STEPS_LOG`), and a prover one whose witness it cannot hold. [`leaf_within`] does.
pub fn leaf(machine: &mut Machine, n: u64) -> Leaf {
    leaf_within(machine, n, u64::MAX)
}

/// The same, stopping before the micro-step that would take the leaf past `weight` cycles by the estimates above.
/// A leaf's cost follows its micro-steps except where it consumes messages, whose loads follow their lengths: a
/// run of short-lived long messages is cut by this and not by the count. The first micro-step is taken whatever
/// it weighs.
pub fn leaf_within(machine: &mut Machine, n: u64, weight: u64) -> Leaf {
    leaf_cut(machine, n, weight, false)
}

/// The same, and with `per_message` stopping before a micro-step that consumes a message unless it is the leaf's
/// first: no leaf then holds micro-steps of two messages, and where the leaves are cut follows from the inbox
/// alone. What an operator proves with, to say of each message whether it is proven.
pub fn leaf_cut(machine: &mut Machine, n: u64, weight: u64, per_message: bool) -> Leaf {
    let before = machine.config.clone();
    let ledger_before = machine.standard.clone();
    let mut standard = aseity::Hints::default();
    let mut weighed = 0u64;
    let (mut ops, mut paths, mut cell_leaves, mut bytes) = (vec![], vec![], vec![], vec![]);
    let (mut lens, mut chunks, mut blocks, mut whats) = (vec![], vec![], vec![], vec![]);
    let mut steps = 0;
    while steps < n {
        let next = match machine.next_load() {
            Some(chunks) => LOAD_WEIGHT + CHUNK_WEIGHT * chunks as u64,
            None => STEP_WEIGHT,
        };
        if steps > 0 && (weighed.saturating_add(next) > weight || (per_message && machine.next_load().is_some())) {
            break;
        }
        weighed += next;
        let Some(step) = machine.step() else { break };
        steps += 1;
        if let Some(what) = step.what {
            whats.push(vec![E::new(what, 0)]);
            if let Some((program, input)) = &step.message {
                stream_hints(program, &mut lens, &mut chunks, &mut blocks);
                stream_hints(input, &mut lens, &mut chunks, &mut blocks);
            }
            standard.extend(step.standard.expect("an idle micro-step on the standard tells the standard's functions"));
            continue;
        }
        if let Some((program, input)) = &step.message {
            stream_hints(program, &mut lens, &mut chunks, &mut blocks);
            stream_hints(input, &mut lens, &mut chunks, &mut blocks);
            continue;
        }
        let fetch = step.fetch.expect("a micro-step that consumes no message fetches an opcode");
        ops.push(first(&fetch.leaf));
        paths.push(cells(&fetch.path));
        if let Some(input) = step.input {
            bytes.push(first(&input.leaf));
            paths.push(cells(&input.path));
        }
        if let Some(cell) = step.cell {
            cell_leaves.push(first(&cell.leaf));
            paths.push(cells(&cell.path));
        }
    }
    let mut streams = vec![
        ("bf_leaf".to_string(), vec![vec![E::from(crate::gpow(0))]]),
        ("bf_steps".to_string(), vec![vec![E::from(crate::gpow(steps))]]),
        ("bf_config".to_string(), vec![cells(&before.words())]),
        ("bf_what".to_string(), whats),
        ("bf_len".to_string(), lens),
        ("bf_chunks".to_string(), chunks),
        ("bf_block".to_string(), blocks),
        ("bf_op".to_string(), ops),
        ("bf_path".to_string(), paths),
        ("bf_byte".to_string(), bytes),
        ("bf_cell".to_string(), cell_leaves),
    ];
    let ledgers = ledger_before.map(|from| {
        streams.push(("as_ledger".to_string(), vec![from.cells()]));
        streams.extend(standard.0);
        (from, machine.standard.clone().expect("a machine stays on the standard"))
    });
    Leaf { before, after: machine.config.clone(), steps, streams, ledgers }
}
