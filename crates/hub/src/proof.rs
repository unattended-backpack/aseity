//! A node's proof, what it claims, and its native verification.

use super::deferred::DeferredBytecodeClaim;
use super::guest::unified_guest;
use super::statement::{Ends, Word, statement, statement_digest, word_fact, word_list, word_one};
use lean_vm_core::cpu::{from_scalar, public_input_bytes, to_scalar};

/// What a node proves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    /// The machine of `domain`, which runs the app `program`, goes from `ends.before` to `ends.after`, having
    /// consumed its inbox up to `ends.inbox`: a lift's claim, and a chain's.
    One { program: Word, domain: Word, ends: Ends },
    /// Each of these words is some node's, in order: a bundle's claim.
    List(Vec<Word>),
    /// The fact program `program` states `fact`: a fact node's claim. It is about no machine.
    Fact { program: Word, fact: Word },
}

impl Claim {
    /// The word a node publishes for this claim.
    pub fn word(&self) -> Word {
        match self {
            Claim::One { program, domain, ends } => word_one(program, &statement(domain, ends)),
            Claim::List(words) => word_list(words),
            Claim::Fact { program, fact } => word_fact(program, fact),
        }
    }
}

/// A proof of the hub's bytecode: a lift, a fact, a chain or a bundle.
#[derive(Clone, Debug)]
pub struct NodeProof {
    pub claim: Claim,
    /// The claim on the hub's stacked bytecode this node defers, which whoever verifies the proof discharges.
    pub(super) defer: DeferredBytecodeClaim,
    /// The VM proof.
    pub proof: Vec<u8>,
}

impl NodeProof {
    /// A node from its claim, the two limbs (`c0`, `c1`) of each scalar [`Self::defer_point`] and
    /// [`Self::defer_value`] gave of it, and its VM proof: for a node kept as bytes. `None` if the point is not as
    /// long as a point is. Nothing else is checked here: [`Self::verify`] says whether it proves its claim.
    pub fn from_parts(claim: Claim, defer_point: &[[u64; 2]], defer_value: [u64; 2], proof: Vec<u8>) -> Option<Self> {
        if defer_point.len() != super::deferred::bytecode_vars() {
            return None;
        }
        let scalar = |limbs: &[u64; 2]| from_scalar(verifier::E::new(limbs[0], limbs[1]));
        let defer = DeferredBytecodeClaim {
            bytecode_point: defer_point.iter().map(scalar).collect(),
            bytecode_value: scalar(&defer_value),
        };
        Some(Self { claim, defer, proof })
    }

    /// The deferred claim's point, `log2` of the stacked bytecode's length long.
    pub fn defer_point(&self) -> Vec<verifier::E> {
        self.defer.bytecode_point.iter().map(to_scalar).collect()
    }

    /// The value the deferred claim gives the stacked bytecode at [`Self::defer_point`].
    pub fn defer_value(&self) -> verifier::E {
        to_scalar(&self.defer.bytecode_value)
    }

    /// The 32 bytes the VM proof is verified against.
    pub fn public_input(&self) -> [u8; 32] {
        public_input_bytes(&statement_digest(&self.claim.word(), &self.defer))
    }

    /// Whether this proves its claim, the way upstream verifies an aggregate: the VM proof, a pass over the hub's
    /// bytecode inside it, then a second pass for the deferred claim. The settlement contract makes neither pass: it
    /// opens the program commitment at both points instead (`program`).
    pub fn verify(&self) -> bool {
        let public_input = self.public_input();
        if let Err(error) = verifier::verify_execution(unified_guest().bytecode(), &public_input, &self.proof) {
            tracing::debug!(%error, "the proof does not verify");
            return false;
        }
        DeferredBytecodeClaim::recompute(self.defer.bytecode_point.clone()) == self.defer
    }
}
