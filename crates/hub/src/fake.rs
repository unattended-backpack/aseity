//! The fake prover: with `FAKE_PROOFS=1` in the environment, every node, leaf, fact proof and root the hub proves is
//! its claim with no proof, made at once, and an empty proof verifies. For operator and replica tests that check
//! what a run decides, not that it proves; the chain they run against takes roots on the operator's word
//! (`contracts/test/fakes/FakeVerifier.sol`). A proof made in earnest still verifies only if it is valid. Never set
//! it where anything is at stake: a node that proves nothing passes.

use std::sync::LazyLock;

static ON: LazyLock<bool> = LazyLock::new(|| {
    let on = std::env::var("FAKE_PROOFS").is_ok_and(|value| value == "1");
    if on {
        tracing::warn!("FAKE_PROOFS=1: proofs are claims and nothing more");
    }
    on
});

/// Whether proofs are faked here.
pub fn on() -> bool {
    *ON
}

/// Whether `proof` passes for what it claims without a check: an empty proof, while proofs are faked.
pub fn passes(proof: &[u8]) -> bool {
    on() && proof.is_empty()
}
