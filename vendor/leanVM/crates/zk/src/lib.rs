//! Zero knowledge for leanVM `main`, the part that does not depend on how the keys are committed and opened.
//!
//! A zero-knowledge proof is the inner proof with its hidden section sent under one-time-pad keys, then the outer
//! proof that the keys satisfy what the verifier could not check:
//!
//! - [`record`]: the verifier's arithmetic over the padded transcript, a linear graph over the keys and rank-one rows;
//! - [`spartan`]: the outer zero-knowledge Spartan over those rows;
//! - [`outer`]: the outer proof, its claims pulled back onto the key slots, ending in one linear claim on the slots
//!   that the key opening discharges ([`outer::KeyOpening`], the seam the opening fills);
//! - [`walk`]: the execution verifier's walk over [`ops::Ops`], plain or recorded;
//! - [`execution`]: the zero-knowledge execution proof's transcript IV and its record, up to the outer proof;
//! - [`count`]: operation counts of a walk.

pub mod count;
pub mod execution;
pub mod ops;
pub mod outer;
pub mod record;
pub mod opening;
pub mod spartan;
pub mod walk;

use primitives::field::F192;
use verifier::E;

/// The prover's field element as the verifier's: the same three limbs.
#[doc(hidden)]
pub fn to_e(x: F192) -> E {
    let [c0, c1, c2] = x.to_limbs();
    E::new(c0, c1, c2)
}

/// The verifier's field element as the prover's.
#[doc(hidden)]
pub fn to_f(x: E) -> F192 {
    F192::from_limbs([x.c0, x.c1, x.c2])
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
