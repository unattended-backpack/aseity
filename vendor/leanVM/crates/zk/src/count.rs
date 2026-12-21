//! Operation counts of a walk, for sizing a port into the guest: an [`Ops`] that counts what another does.

use verifier::{Digest, E, K, VerifierError};

use crate::ops::Ops;

/// What a walk did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub adds: u64,
    pub scales: u64,
    pub muls: u64,
    pub checks: u64,
    pub scalars: u64,
    pub samples: u64,
    pub grinds: u64,
    pub merkle_queries: u64,
    /// Words of opened rows, summed over queries.
    pub merkle_row_words: u64,
    /// Hashes of the authentication paths, an upper bound: queries times height.
    pub merkle_path_hashes: u64,
}

/// [`Ops`] over `inner`, counting.
pub struct Counting<O> {
    pub inner: O,
    pub counts: Counts,
}

impl<O: Ops> Ops for Counting<O> {
    type V = O::V;

    fn constant(&mut self, e: E) -> O::V {
        self.inner.constant(e)
    }
    fn add(&mut self, a: O::V, b: O::V) -> O::V {
        self.counts.adds += 1;
        self.inner.add(a, b)
    }
    fn scale(&mut self, a: O::V, e: E) -> O::V {
        self.counts.scales += 1;
        self.inner.scale(a, e)
    }
    fn mul(&mut self, a: O::V, b: O::V) -> O::V {
        self.counts.muls += 1;
        self.inner.mul(a, b)
    }
    fn require_eq(&mut self, a: O::V, b: O::V, error: VerifierError) -> Result<(), VerifierError> {
        self.counts.checks += 1;
        self.inner.require_eq(a, b, error)
    }
    fn require_nonzero(&mut self, a: O::V, error: VerifierError) -> Result<(), VerifierError> {
        self.counts.checks += 1;
        self.inner.require_nonzero(a, error)
    }
    fn public(&self, a: O::V) -> Option<E> {
        self.inner.public(a)
    }
    fn next_scalar(&mut self) -> Result<O::V, VerifierError> {
        self.counts.scalars += 1;
        self.inner.next_scalar()
    }
    fn next_digest(&mut self) -> Result<Digest, VerifierError> {
        self.counts.scalars += 2;
        self.inner.next_digest()
    }
    fn sample(&mut self) -> E {
        self.counts.samples += 1;
        self.inner.sample()
    }
    fn grind_check(&mut self, bits: u32) -> Result<(), VerifierError> {
        self.counts.grinds += u64::from(bits > 0);
        self.inner.grind_check(bits)
    }
    fn checked(&self) -> bool {
        self.inner.checked()
    }
    fn set_hidden(&mut self, hidden: bool) {
        self.inner.set_hidden(hidden);
    }
    fn is_hidden(&self) -> bool {
        self.inner.is_hidden()
    }
    fn scalars_read(&self) -> usize {
        self.inner.scalars_read()
    }
    fn merkle(
        &mut self,
        root: Digest,
        height: usize,
        queries: &[u64],
        row_words: usize,
        leaf_words: usize,
    ) -> Result<Vec<Vec<K>>, VerifierError> {
        let q = queries.len() as u64;
        self.counts.merkle_queries += q;
        self.counts.merkle_row_words += q * row_words as u64;
        self.counts.merkle_path_hashes += q * height as u64;
        self.inner.merkle(root, height, queries, row_words, leaf_words)
    }
}
