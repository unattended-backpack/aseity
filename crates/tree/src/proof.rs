//! A proof of a span, and its native verification.

use super::deferred::DeferredBytecodeClaim;
use super::guest::unified_guest;
use super::statement::{Ends, Word, statement_digest};
use lean_vm_core::cpu::{public_input_bytes, to_scalar};

/// A proof that the machine goes from `ends.before` to `ends.after`, having consumed the inbox up to `ends.inbox`.
#[derive(Clone, Debug)]
pub struct TreeProof {
    pub ends: Ends,
    /// The claim on the stacked bytecode this node defers, which whoever verifies the proof discharges.
    pub(super) defer: DeferredBytecodeClaim,
    /// The VM proof.
    pub proof: Vec<u8>,
}

impl TreeProof {
    /// The deferred claim's point, `log2` of the stacked bytecode's length long.
    pub fn defer_point(&self) -> Vec<verifier::E> {
        self.defer.bytecode_point.iter().map(to_scalar).collect()
    }

    /// The value the deferred claim gives the stacked bytecode at [`Self::defer_point`].
    pub fn defer_value(&self) -> verifier::E {
        to_scalar(&self.defer.bytecode_value)
    }

    /// The 32 bytes the VM proof is verified against.
    pub fn public_input(&self, domain: &Word) -> [u8; 32] {
        public_input_bytes(&statement_digest(domain, &self.ends, &self.defer))
    }

    /// Whether this proves its span on `domain`, the way upstream verifies an aggregate: the VM proof, a pass over the
    /// bytecode inside it, then a second pass for the deferred claim. The settlement contract makes neither pass: it
    /// opens the program commitment at both points instead (`program`).
    pub fn verify(&self, domain: &Word) -> bool {
        let public_input = self.public_input(domain);
        if let Err(error) = verifier::verify_execution(unified_guest().bytecode(), &public_input, &self.proof) {
            tracing::debug!(%error, "the proof does not verify");
            return false;
        }
        DeferredBytecodeClaim::recompute(self.defer.bytecode_point.clone()) == self.defer
    }
}
