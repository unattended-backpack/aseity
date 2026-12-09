//! Merkle hashing, and a query's whole path.

use crate::field::K;
use crate::hash::{Digest, keccak_hash};

pub fn hash_pair(left: &[u8], right: &[u8]) -> Digest {
    count!(pair_hashes += 1);
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(left);
    pair[32..].copy_from_slice(right);
    keccak_hash(&pair)
}

pub(crate) fn hash_leaf(image: &[K]) -> Digest {
    count!(leaf_hashes += 1, leaf_bytes += 8 * image.len());
    keccak_hash(&image.iter().flat_map(|word| word.to_bytes()).collect::<Vec<u8>>())
}

/// One query's whole path, as a walk of an opening rebuilds it ([`crate::Read`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerklePath {
    pub leaf_index: u64,
    /// The whole leaf image, its zero prefix included.
    pub leaf: Vec<K>,
    /// Bottom level first.
    pub siblings: Vec<[u8; 32]>,
}
