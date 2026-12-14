//! The posted-batch standard's formats (`docs/posted-standard.md`): every hash a posted batch, its entries and its
//! verdicts are bound by, as the hub and the guest compute them. Each preimage is a whole number of 16-byte cells.

use super::statement::{Word, word_list};
pub use aseity::posted::{
    Entry, MAX_STREAM, OUTPUT_HEAD, Outputs, Verdict, address, entries_step, flat, marker, message_word, message_word_of,
    number, tag, verdict_step,
};

fn hash(parts: &[&[u8]]) -> Word {
    keccak256::hash(&parts.concat())
}

/// The public input a credential proof of `pid` is verified under: `H(pid | H(outputs) | "hub/cred")`.
pub fn credential_input(pid: &Word, outputs: &[u8]) -> Word {
    credential_input_of(pid, &keccak256::hash(outputs))
}

/// [`credential_input`] from the outputs' hash.
pub fn credential_input_of(pid: &Word, outputs: &Word) -> Word {
    hash(&[pid, outputs, &tag(b"hub/cred")])
}

/// A tag: `H("hub/tag" | chain | hub | machine | secret | x)`.
pub fn credential_tag(chain: u64, hub: &[u8; 20], machine: u64, secret: &Word, x: &Word) -> Word {
    hash(&[&tag(b"hub/tag"), &number(chain), &address(hub), &number(machine), secret, x])
}

/// A disclosed key: `H("hub/dkey" | chain | hub | machine | secret)`.
pub fn disclosed_key(chain: u64, hub: &[u8; 20], machine: u64, secret: &Word) -> Word {
    hash(&[&tag(b"hub/dkey"), &number(chain), &address(hub), &number(machine), secret])
}


/// The canonical left-packed list tree over a batch's message words: one list of up to sixteen, or a list of lists.
pub fn aggregate_word(words: &[Word]) -> Word {
    assert!((1..=256).contains(&words.len()), "a batch holds 1 to 256 entries");
    if words.len() <= 16 {
        word_list(words)
    } else {
        word_list(&words.chunks(16).map(word_list).collect::<Vec<_>>())
    }
}

/// The batch's entries hash over each machine's `(machine, e_m, count)`, machines in ascending order.
pub fn entries_hash(machines: &[(u64, Word, u64)]) -> Word {
    assert!(machines.windows(2).all(|p| p[0].0 < p[1].0), "machines in ascending order, each once");
    let parts: Vec<u8> = machines.iter().flat_map(|(m, e, n)| [number(*m), *e, number(*n)].concat()).collect();
    keccak256::hash(&parts)
}

/// The hash of a header: the deferred claim's coordinates then its value, each a cell (`c0`, `c1` little-endian).
pub fn header_hash(point: &[[u64; 2]], value: [u64; 2]) -> Word {
    let cells: Vec<u8> = point.iter().chain([&value]).flat_map(|s| [s[0].to_le_bytes(), s[1].to_le_bytes()].concat()).collect();
    keccak256::hash(&cells)
}

/// An upload's id: `H(sender | nonce)`, `abi.encode`.
pub fn upload_id(sender: &[u8; 20], nonce: u64) -> Word {
    hash(&[&address(sender), &number(nonce)])
}

/// The bytes an upload takes at a time.
pub const BLOCK: usize = 4096;

/// An upload's fingerprint `U`: the chain of its blocks' hashes, and its length.
pub fn fingerprint(bytes: &[u8]) -> Word {
    let mut chain = [0u8; 32];
    for block in bytes.chunks(BLOCK) {
        chain = hash(&[&chain, &keccak256::hash(block)]);
    }
    fingerprint_of(&chain, bytes.len() as u64)
}

/// The fingerprint over a chain of blocks' hashes and a length: `H("pcs/upld" | chain | length | zero cell)`, the
/// length little-endian in its cell.
pub fn fingerprint_of(chain: &Word, length: u64) -> Word {
    let mut cell = [0u8; 16];
    cell[..8].copy_from_slice(&length.to_le_bytes());
    hash(&[&tag(b"pcs/upld"), chain, &cell, &[0u8; 16]])
}

/// `batchId = H(upload id | U | H(header) | word | E)`.
pub fn batch_id(upload: &Word, u: &Word, header: &Word, word: &Word, entries: &Word) -> Word {
    hash(&[upload, u, header, word, entries])
}

/// The batch fact: `H(batchId | U | H(header) | word | "hub/bfct" | zero cell)`, 160 bytes.
pub fn batch_fact(batch: &Word, u: &Word, header: &Word, word: &Word) -> Word {
    hash(&[batch, u, header, word, &tag(b"hub/bfct"), &[0u8; 16]])
}

/// The program a settlement's fact names to state a batch fact (`Hub.BATCH_FACT`, the string left-aligned): the
/// fact is then the batch id, and its word the batch fact the hub recorded for it.
pub const BATCH_FACT: Word = {
    let mut word = [0u8; 32];
    let tag = b"hub/batch";
    let mut k = 0;
    while k < tag.len() {
        word[k] = tag[k];
        k += 1;
    }
    word
};

/// A step's inbox word: `H(acc | vacc)`.
pub fn inbox(acc: &Word, vacc: &Word) -> Word {
    hash(&[acc, vacc])
}

/// The totality harness (`docs/posted-standard.md`, "Totality"): every machine on the standard consumes every entry
/// its queue delivers, applying it or refusing it, and a refusal moves nothing but the inbox. A machine's reference
/// implementation plugs in through [`conformance::Machine`]; [`conformance::check`] derives each class of entry the
/// standard can deliver from one well-formed entry and holds the machine to the rule on each.
pub mod conformance {
    use super::{Entry, Outputs, Word};

    /// Where a machine runs and what it takes as now.
    #[derive(Clone, Copy, Debug)]
    pub struct Context {
        pub chain: u64,
        pub hub: [u8; 20],
        pub machine: u64,
        /// The epoch the machine judges expiry by: the batch's.
        pub epoch: u64,
        /// The latest expiry it takes: on a machine without anchors, the latest batch end's epoch plus the lifetime.
        pub bound: u64,
    }

    /// A class of entry the standard can deliver.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Class {
        WellFormed,
        OtherMachine,
        OtherChain,
        OtherHub,
        Expired,
        Beyond,
        RepeatedTag,
        ZeroTag,
        SpentTag,
        PayloadMismatch,
        Unreadable,
        RejectedBatch,
    }

    /// What a machine did with an entry.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Outcome {
        Applied,
        Refused(String),
    }

    /// A machine on the standard, as its reference implementation runs it.
    pub trait Machine: Clone {
        /// The inbox word: what moves with every entry consumed.
        fn inbox(&self) -> Word;
        /// Everything but the inbox, as one word.
        fn rest(&self) -> Word;
        /// Consume one entry of a batch whose verdict is `accepted`.
        fn consume(&mut self, entry: &Entry, accepted: bool) -> Outcome;
    }

    /// Each class of entry, derived from `good`, a well-formed entry for `context`'s machine with at least one tag,
    /// and whether its batch was accepted. `SpentTag` is delivered after `good` has applied.
    pub fn entries(context: &Context, good: &Entry) -> Vec<(Class, Entry, bool)> {
        let outputs = Outputs::read(&good.outputs).expect("the well-formed entry's outputs read");
        assert!(!outputs.tags.is_empty(), "the well-formed entry carries a tag");
        let with = |edit: &dyn Fn(&mut Outputs)| {
            let mut changed = outputs.clone();
            edit(&mut changed);
            Entry { outputs: changed.bytes(), ..good.clone() }
        };
        let mut unreadable = good.clone();
        unreadable.outputs.truncate(super::OUTPUT_HEAD - 1);
        let mut mismatch = good.clone();
        mismatch.payload.push(0);
        vec![
            (Class::WellFormed, good.clone(), true),
            (Class::OtherMachine, with(&|o| o.machine = context.machine + 1), true),
            (Class::OtherChain, with(&|o| o.chain = context.chain + 1), true),
            (Class::OtherHub, with(&|o| o.hub[0] ^= 1), true),
            (Class::Expired, with(&|o| o.expiry = context.epoch.saturating_sub(1)), true),
            (Class::Beyond, with(&|o| o.expiry = context.bound + 1), true),
            (Class::RepeatedTag, with(&|o| o.tags.push(o.tags[0])), true),
            (Class::ZeroTag, with(&|o| o.tags.push([0; 32])), true),
            (Class::PayloadMismatch, mismatch, true),
            (Class::Unreadable, unreadable, true),
            (Class::RejectedBatch, good.clone(), false),
        ]
    }

    /// Hold `machine`, fresh, to the rule on every class: the well-formed entry applies, every other is refused, every
    /// entry moves the inbox, and a refusal moves nothing else. Then the well-formed entry again: its tag is spent.
    pub fn check<M: Machine>(machine: &M, context: &Context, good: &Entry) -> Result<(), String> {
        let judge = |m: &mut M, class: Class, entry: &Entry, accepted: bool| -> Result<(), String> {
            let (inbox, rest) = (m.inbox(), m.rest());
            let outcome = m.consume(entry, accepted);
            if m.inbox() == inbox {
                return Err(format!("{class:?}: the entry was not consumed"));
            }
            match (class, outcome) {
                (Class::WellFormed, Outcome::Applied) => Ok(()),
                (Class::WellFormed, Outcome::Refused(why)) => Err(format!("the well-formed entry was refused: {why}")),
                (_, Outcome::Applied) => Err(format!("{class:?}: applied")),
                (_, Outcome::Refused(_)) if m.rest() != rest => Err(format!("{class:?}: a refusal moved more than the inbox")),
                (_, Outcome::Refused(_)) => Ok(()),
            }
        };
        for (class, entry, accepted) in entries(context, good) {
            judge(&mut machine.clone(), class, &entry, accepted)?;
        }
        let mut after = machine.clone();
        judge(&mut after, Class::WellFormed, good, true)?;
        judge(&mut after, Class::SpentTag, good, true)
    }

    /// The standard's own checks and nothing of a kind's: the stand-in every machine's harness run is compared with,
    /// and the harness's own test. Its inbox is a running hash of the entries consumed; its rest, of the tags spent.
    #[derive(Clone, Debug)]
    pub struct Standard {
        pub context: Context,
        pub inbox: Word,
        pub spent: Vec<Word>,
    }

    impl Standard {
        pub fn new(context: Context) -> Self {
            Self { context, inbox: [0; 32], spent: Vec::new() }
        }

        /// Why the standard refuses `entry`, or `None`.
        pub fn refusal(&self, entry: &Entry, accepted: bool) -> Option<&'static str> {
            let c = &self.context;
            if !accepted {
                return Some("its batch was rejected");
            }
            let Some(o) = Outputs::read(&entry.outputs) else { return Some("its outputs do not read") };
            if o.machine != c.machine || entry.machine != c.machine {
                return Some("it is for another machine");
            }
            if o.chain != c.chain || o.hub != c.hub {
                return Some("it is for another chain or hub");
            }
            if o.expiry < c.epoch {
                return Some("it has expired");
            }
            if o.expiry > c.bound {
                return Some("its expiry is past the machine's window");
            }
            if o.msg_hash != keccak256::hash(&entry.payload) {
                return Some("its payload is not the one its credential signs");
            }
            if o.tags.iter().enumerate().any(|(k, t)| o.tags[..k].contains(t)) {
                return Some("it repeats a tag");
            }
            if o.tags.contains(&[0; 32]) {
                return Some("a tag is zero, the spent list's head");
            }
            if o.tags.iter().any(|t| self.spent.contains(t)) {
                return Some("a tag of it is spent");
            }
            None
        }
    }

    impl Machine for Standard {
        fn inbox(&self) -> Word {
            self.inbox
        }

        fn rest(&self) -> Word {
            keccak256::hash(&self.spent.concat())
        }

        fn consume(&mut self, entry: &Entry, accepted: bool) -> Outcome {
            self.inbox = super::entries_step(&self.inbox, &entry.hash());
            match self.refusal(entry, accepted) {
                Some(why) => Outcome::Refused(why.to_string()),
                None => {
                    let o = Outputs::read(&entry.outputs).expect("a readable entry");
                    self.spent.extend(o.tags);
                    Outcome::Applied
                }
            }
        }
    }
}
