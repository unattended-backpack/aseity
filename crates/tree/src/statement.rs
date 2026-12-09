//! A node's statement: the machine's, under the proving environment and the node's deferred bytecode claim.

use super::cells::cell_bytes;
use super::deferred::DeferredBytecodeClaim;
use super::guest::fiat_shamir_iv_scalars;
use fiat_shamir_prover::merkle::hash_to_scalars;
use primitives::field::F128;

/// A 32-byte word: a configuration hash, an inbox accumulator, a domain.
pub type Word = [u8; 32];

// Upstream's guest header still declares these two; the tree hashes no claim list.
pub(super) const CLAIM_GROUP: usize = 17;
pub(super) const BIG_GROUPS: usize = 8;

/// The statement's fixed header, ahead of the deferred cells: the IV, then the machine's statement, two cells each.
pub(super) const STATEMENT_HEADER: usize = 4;

/// The span a proof covers: the configuration hash it starts from, the one it reaches, and the inbox accumulator the
/// machine has consumed by then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ends {
    pub before: Word,
    pub after: Word,
    pub inbox: Word,
}

/// `hash(hash(domain, before), hash(after, inbox))`: `machine::statement` and `Codec.statement`.
pub fn statement(domain: &Word, ends: &Ends) -> Word {
    let left = keccak256::hash_pair(domain, &ends.before);
    let right = keccak256::hash_pair(&ends.after, &ends.inbox);
    keccak256::hash_pair(&left, &right)
}

/// The cells a node's public input hashes: the IV, the statement, then the deferred claim (its point, then its value).
fn preimage(domain: &Word, ends: &Ends, defer: &DeferredBytecodeClaim) -> Vec<F128> {
    let header: [[F128; 2]; STATEMENT_HEADER / 2] =
        [fiat_shamir_iv_scalars(), hash_to_scalars(&statement(domain, ends))];
    header.into_iter().flatten().chain(defer.to_words()).collect()
}

/// A node's public input: the guest's `tree_digest`.
pub(super) fn statement_digest(domain: &Word, ends: &Ends, defer: &DeferredBytecodeClaim) -> [F128; 2] {
    hash_to_scalars(&keccak256::hash(&cell_bytes(preimage(domain, ends, defer))))
}

/// The bytes whose Keccak-256 is a node's public input, for a verifier that hashes them itself: the IV's 32 bytes, the
/// statement's 32, then 16 bytes a deferred cell, each cell's low limb first, little-endian.
pub fn statement_digest_bytes(domain: &Word, ends: &Ends, defer_point: &[verifier::E], defer_value: verifier::E) -> Vec<u8> {
    let defer = DeferredBytecodeClaim {
        bytecode_point: defer_point.iter().copied().map(F128::from).collect(),
        bytecode_value: defer_value.into(),
    };
    cell_bytes(preimage(domain, ends, &defer))
}
