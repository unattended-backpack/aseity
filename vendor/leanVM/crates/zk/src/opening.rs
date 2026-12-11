//! The zero-knowledge stack's commitment, read generic over [`Ops`] (`verifier`'s `read_hiding_commitment`). Its
//! opening runs in the clear after the outer proof (`verifier::verify_zk_opening`), so no walk of it is recorded.

use verifier::whir::HIDING_GROWTH_LOG;
use verifier::{Digest, E, MAX_STACKED_LOG, MIN_STACKED_LOG, OOD_GRINDING_BITS, VerifierError};

use crate::ops::Ops;

/// A zero-knowledge stack's commitment, as read: its root, its size, and its OOD sample's point and value.
pub struct Commitment {
    pub root: Digest,
    pub stack_log: usize,
    pub ood: (Vec<E>, E),
}

fn public<O: Ops>(o: &O, v: O::V) -> E {
    o.public(v).expect("read in the clear")
}

/// Read a zero-knowledge stack's commitment over `2^data_log` words of data (`read_hiding_commitment`).
pub fn read_commitment<O: Ops>(o: &mut O, data_log: usize) -> Result<Commitment, VerifierError> {
    let stack_log = data_log + HIDING_GROWTH_LOG;
    if !(MIN_STACKED_LOG..=MAX_STACKED_LOG).contains(&stack_log) {
        return Err(VerifierError::CommittedSize);
    }
    let halves = o.next_scalars(2)?;
    let root = Digest::from_halves(public(o, halves[0]), public(o, halves[1]));
    let (point, value) = read_ood(o, stack_log)?;
    Ok(Commitment {
        root,
        stack_log,
        ood: (point, public(o, value)),
    })
}

fn read_ood<O: Ops>(o: &mut O, vars: usize) -> Result<(Vec<E>, O::V), VerifierError> {
    o.grind_check(OOD_GRINDING_BITS)?;
    let z = o.samples(vars);
    Ok((z, o.next_scalar()?))
}
