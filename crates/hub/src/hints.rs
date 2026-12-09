//! Hint streams. Forked from `vendor/leanVM/crates/aggregation/src/hints.rs`: the stream container is upstream's, the
//! signature witnesses are gone (the tree verifies no signature).

use lean_vm_core::cpu::to_scalar;
use primitives::field::F128;

// The guest's header still declares both signature schemes' constants, which `placeholder_map` fills; nothing reads
// them. These are upstream's values for the three this file used to own.
pub(super) const DIGIT_GROUP: usize = 3;
pub(super) const LX_DIGIT_GROUP: usize = 4;
pub(super) const LX_WINDOW: usize = 8;

/// Named hint entries for a single sub-proof, ordered within each stream.
pub(super) type SubHints = Vec<(&'static str, Vec<F128>)>;

/// The `hint_witness` streams of a run: each a name and its entries, in the order the guest pops them.
#[derive(Default)]
pub struct Hints(pub(super) Vec<(String, Vec<Vec<F128>>)>);

impl Hints {
    pub(super) fn push(&mut self, name: &str, entry: Vec<F128>) {
        match self.0.iter_mut().find(|(n, _)| n == name) {
            Some((_, entries)) => entries.push(entry),
            None => self.0.push((name.to_string(), vec![entry])),
        }
    }

    pub(super) fn extend(&mut self, entries: SubHints) {
        for (name, entry) in entries {
            self.push(name, entry);
        }
    }

    /// Stream `name`'s entries, for a test to forge.
    pub fn stream_mut(&mut self, name: &str) -> &mut Vec<Vec<F128>> {
        let (_, entries) = self.0.iter_mut().find(|(n, _)| n == name).expect("a hinted stream");
        entries
    }

    /// Entry `i` of stream `name`, for a test to forge.
    pub fn entry_mut(&mut self, name: &str, i: usize) -> &mut Vec<F128> {
        &mut self.stream_mut(name)[i]
    }

    /// The streams as [`isa::Prover::prove`] takes them.
    pub(super) fn witness(self) -> Vec<(String, Vec<Vec<verifier::E>>)> {
        let scalars = |entry: Vec<F128>| entry.iter().map(to_scalar).collect();
        let streams = self.0.into_iter();
        streams
            .map(|(name, entries)| (name, entries.into_iter().map(scalars).collect()))
            .collect()
    }
}
