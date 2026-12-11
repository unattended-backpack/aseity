//! Zero knowledge for leanVM `main`.
//!
//! A zero-knowledge proof is the inner proof with its hidden section sent under one-time-pad keys, then the outer
//! proof that the keys satisfy what the verifier could not check:
//!
//! - [`record`]: the verifier's arithmetic over the padded transcript, a linear graph over the keys and rank-one rows;
//! - [`spartan`]: the outer zero-knowledge Spartan over those rows;
//! - [`keys`]: the key commitment, layout K1, holding the keys, the outer proof's dummies and its mask;
//! - [`outer`]: the outer proof, its claims pulled back onto the keys and opened;
//! - [`walk`] and [`opening`]: the execution verifier's walk and the hiding stack's opening over [`ops::Ops`];
//! - [`execution`]: the zero-knowledge execution proof's verifier.

pub mod count;
pub mod execution;
pub mod keys;
pub mod opening;
pub mod ops;
pub mod outer;
pub mod record;
pub mod spartan;
pub mod walk;

/// What a proof of execution is: plain, or zero knowledge (`execution`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofKind {
    Plain,
    ZeroKnowledge,
}

/// Verify a proof of execution of either kind. A proof of one kind is refused as the other: their transcripts start
/// from different IVs.
pub fn verify(
    kind: ProofKind,
    bytecode: &verifier::Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
) -> Result<(), verifier::VerifierError> {
    match kind {
        ProofKind::Plain => verifier::verify_execution(bytecode, public_input, proof).map(drop),
        ProofKind::ZeroKnowledge => execution::verify_execution(bytecode, public_input, proof),
    }
}

use primitives::field::F128;
use verifier::E;

/// The prover's field element as the verifier's: the same two limbs.
#[doc(hidden)]
pub fn to_e(x: F128) -> E {
    let [c0, c1] = x.to_limbs();
    E::new(c0, c1)
}

/// The verifier's field element as the prover's.
#[doc(hidden)]
pub fn to_f(x: E) -> F128 {
    F128::from_limbs([x.c0, x.c1])
}

/// `eq(point, x)` for every `x`, `point[0]` the lowest bit.
pub(crate) fn eq_table(point: &[E]) -> Vec<E> {
    let mut out = vec![E::ONE];
    for &p in point {
        out = out
            .iter()
            .map(|&v| v * (E::ONE + p))
            .chain(out.iter().map(|&v| v * p))
            .collect();
    }
    out
}
