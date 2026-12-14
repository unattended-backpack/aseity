//! Statements: a machine's span, the word a node publishes for it, a bundle's word, and a node's public input.

use super::cells::cell_bytes;
use super::deferred::DeferredBytecodeClaim;
use super::guest::fiat_shamir_iv_scalars;
use fiat_shamir_prover::merkle::hash_to_scalars;
use primitives::field::F128;

/// A 32-byte word: a configuration hash, an inbox accumulator, a domain, an app's id, a node's word.
pub type Word = [u8; 32];

// Upstream's guest header still declares these two; the hub hashes no claim list.
pub(super) const CLAIM_GROUP: usize = 17;
pub(super) const BIG_GROUPS: usize = 8;

/// The statement's fixed header, ahead of the deferred cells: the IV, then the node's word, two cells each.
pub(super) const STATEMENT_HEADER: usize = 4;

/// The tags that end a hash, each the low limb of a 16-byte cell: the guest's `HUB_TAG_*`.
pub const TAG_PROGRAM: u64 = u64::from_le_bytes(*b"hub/prog");
pub const TAG_ONE: u64 = u64::from_le_bytes(*b"hub/one\0");
pub const TAG_LIST: u64 = u64::from_le_bytes(*b"hub/list");
/// A claim's proof's word, and a leaf's that names a claim (`guests/app_claim_main.py`).
pub const TAG_PROOF: u64 = u64::from_le_bytes(*b"hub/prf\0");
pub const TAG_CLAIM: u64 = u64::from_le_bytes(*b"hub/clm\0");
/// A fact's word (`guests/app_fact_main.py`).
pub const TAG_FACT: u64 = u64::from_le_bytes(*b"hub/fact");

/// The span a proof covers: the configuration hash it starts from, the one it reaches, and the inbox accumulator the
/// machine has consumed by then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ends {
    pub before: Word,
    pub after: Word,
    pub inbox: Word,
}

impl Ends {
    /// The ends of a span over which a machine of the standard (`aseity`) goes from the kind's word `before` to
    /// `after`, with the ledger `from` before and `to` after.
    pub fn of(before: &Word, from: &aseity::Ledger, after: &Word, to: &aseity::Ledger) -> Self {
        Ends { before: from.configuration(before), after: to.configuration(after), inbox: to.stated_inbox() }
    }
}

/// `hash(hash(domain, before), hash(after, inbox))`: a machine's statement, as an app publishes it and the
/// settlement contract rebuilds it.
pub fn statement(domain: &Word, ends: &Ends) -> Word {
    let left = keccak256::hash_pair(domain, &ends.before);
    let right = keccak256::hash_pair(&ends.after, &ends.inbox);
    keccak256::hash_pair(&left, &right)
}

/// `hash(left | right | tag as a 16-byte cell)`, eighty bytes.
fn tagged(left: &Word, right: &Word, tag: u64) -> Word {
    let mut bytes = Vec::with_capacity(80);
    bytes.extend_from_slice(left);
    bytes.extend_from_slice(right);
    bytes.extend_from_slice(&u128::from(tag).to_le_bytes());
    keccak256::hash(&bytes)
}

/// The word of one machine's span: `hash(app id | statement | TAG_ONE as a 16-byte cell)`, eighty bytes.
pub fn word_one(program: &Word, statement: &Word) -> Word {
    tagged(program, statement, TAG_ONE)
}

/// What a proof of `program` making `claim` publishes: `hash(app id | claim | TAG_PROOF)`.
pub fn word_proof(program: &Word, claim: &Word) -> Word {
    tagged(program, claim, TAG_PROOF)
}

/// What a fact program `program` publishes when it states `fact`, and what a fact node claims:
/// `hash(program id | fact | TAG_FACT)`.
pub fn word_fact(program: &Word, fact: &Word) -> Word {
    tagged(program, fact, TAG_FACT)
}

/// What a leaf whose span's word is `word` publishes when it names the claim whose proof's word is `proof`:
/// `hash(word | proof | TAG_CLAIM)`.
pub fn word_claimed(word: &Word, proof: &Word) -> Word {
    tagged(word, proof, TAG_CLAIM)
}

/// A bundle's word: its children's words in order, zero-filled to [`super::MAX_RECURSIONS`], then one cell, `TAG_LIST`
/// in its low limb and `g^n` in its high one. `g` is `x`, so `g^n` is the word with bit `n` set.
///
/// # Panics
///
/// On more than [`super::MAX_RECURSIONS`] words.
pub fn word_list(words: &[Word]) -> Word {
    assert!(words.len() <= super::MAX_RECURSIONS);
    let mut bytes = vec![0; 32 * super::MAX_RECURSIONS];
    for (slot, word) in bytes.chunks_mut(32).zip(words) {
        slot.copy_from_slice(word);
    }
    bytes.extend_from_slice(&TAG_LIST.to_le_bytes());
    bytes.extend_from_slice(&(1u64 << words.len()).to_le_bytes());
    keccak256::hash(&bytes)
}

/// The cells a node's public input hashes: the IV, the node's word, then the deferred claim (its point, then its
/// value).
fn preimage(word: &Word, defer: &DeferredBytecodeClaim) -> Vec<F128> {
    let header: [[F128; 2]; STATEMENT_HEADER / 2] = [fiat_shamir_iv_scalars(), hash_to_scalars(word)];
    header.into_iter().flatten().chain(defer.to_words()).collect()
}

/// A node's public input: the guest's `hub_digest`.
pub(super) fn statement_digest(word: &Word, defer: &DeferredBytecodeClaim) -> [F128; 2] {
    hash_to_scalars(&keccak256::hash(&cell_bytes(preimage(word, defer))))
}

/// The bytes whose Keccak-256 is a node's public input, for a verifier that hashes them itself: the IV's 32 bytes, the
/// word's 32, then 16 bytes a deferred cell, each cell's low limb first, little-endian.
pub fn statement_digest_bytes(word: &Word, defer_point: &[verifier::E], defer_value: verifier::E) -> Vec<u8> {
    let defer = DeferredBytecodeClaim {
        bytecode_point: defer_point.iter().copied().map(F128::from).collect(),
        bytecode_value: defer_value.into(),
    };
    cell_bytes(preimage(word, &defer))
}
