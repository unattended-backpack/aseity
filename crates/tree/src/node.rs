//! Proving one node of the tree: a leaf, or a join of sub-proofs whose spans chain.

use super::cells::count;
use super::child::gen_verify;
use super::deferred::{DeferredBytecodeClaim, aggregate_deferred_claims, bytecode_sums};
use super::error::AggregateError;
use super::guest::{fiat_shamir_iv_scalars, unified_guest};
use super::hints::Hints;
use super::proof::TreeProof;
use super::statement::{Ends, Word, statement_digest};
use super::{MAX_LOG_INV_RATE, MAX_RECURSIONS, MIN_LOG_INV_RATE};
use fiat_shamir_prover::merkle::hash_to_scalars;
use isa::{Prover, Stats};
use lean_vm_core::cpu::{from_scalar, public_input_bytes, to_scalar};
use primitives::field::F192;
use std::sync::{Mutex, PoisonError};

/// Hint streams as a prover takes them: a leaf's own.
pub type Witness = Vec<(String, Vec<Vec<verifier::E>>)>;

// Two proofs at once would share the pool and hold both proofs' memory.
pub(super) static PROVING: Mutex<()> = Mutex::new(());

/// What every node is told first: its child count, then the proving environment and the chain's domain.
fn head(children: usize, domain: &Word) -> Vec<F192> {
    let mut head = vec![count(children)];
    head.extend(fiat_shamir_iv_scalars());
    head.extend(hash_to_scalars::<F192>(domain));
    head
}

fn prove<P: Prover>(
    domain: &Word,
    ends: Ends,
    defer: DeferredBytecodeClaim,
    witness: Witness,
    log_inv_rate: usize,
) -> Result<(TreeProof, Stats), AggregateError> {
    let public_input = statement_digest(domain, &ends, &defer).map(|x| to_scalar(&x));
    let (proof, stats) = P::prove(unified_guest(), &witness, public_input, log_inv_rate).map_err(|error| {
        tracing::debug!(%error, "proving failed");
        AggregateError::ProvingFailed
    })?;
    Ok((TreeProof { ends, defer, proof }, stats))
}

fn check_rate(log_inv_rate: usize) -> Result<(), AggregateError> {
    if (MIN_LOG_INV_RATE..=MAX_LOG_INV_RATE).contains(&log_inv_rate) {
        Ok(())
    } else {
        Err(AggregateError::InvalidInput("log_inv_rate out of range"))
    }
}

/// Prove a leaf: the machine goes from `ends.before` to `ends.after`. `leaf` is the witness of the guest's `bf_leaf`
/// (`machine::witness`), whose stream names all start with `bf_`.
///
/// A wrong `ends`, or a witness that is not a run of the machine, makes proving fail.
pub fn prove_leaf<P: Prover>(
    domain: &Word,
    ends: Ends,
    leaf: Witness,
    log_inv_rate: usize,
) -> Result<(TreeProof, Stats), AggregateError> {
    let _proving = PROVING.lock().unwrap_or_else(PoisonError::into_inner);
    check_rate(log_inv_rate)?;
    let (defer, witness) = leaf_witness(domain, leaf);
    prove::<P>(domain, ends, defer, witness, log_inv_rate)
}

/// A leaf node's deferred claim and whole witness, from its `bf_leaf` streams.
pub(super) fn leaf_witness(domain: &Word, leaf: Witness) -> (DeferredBytecodeClaim, Witness) {
    let mut hints = Hints::default();
    hints.push("tree_head", head(0, domain));
    let defer = DeferredBytecodeClaim::leaf();
    hints.push("leaf_defer", vec![defer.bytecode_value]);
    let mut witness = hints.witness();
    witness.extend(leaf);
    (defer, witness)
}

/// Prove a join: `children`, in order, each starting where the one before it stopped. The proof's span runs from the
/// first child's start to the last child's end.
///
/// Children must be valid (checked with [`TreeProof::verify`]): otherwise proving fails.
pub fn prove_join<P: Prover>(
    domain: &Word,
    children: &[TreeProof],
    log_inv_rate: usize,
) -> Result<(TreeProof, Stats), AggregateError> {
    if !children.windows(2).all(|pair| pair[0].ends.after == pair[1].ends.before) {
        return Err(AggregateError::InvalidInput("the children's spans do not chain"));
    }
    prove_join_forged::<P>(domain, children, log_inv_rate, |_| {})
}

/// [`prove_join`] without its checks on the children, and with an edit to the node's hints before it proves: how a
/// test hands the guest a witness the honest host would not.
#[doc(hidden)]
pub fn prove_join_forged<P: Prover>(
    domain: &Word,
    children: &[TreeProof],
    log_inv_rate: usize,
    forge: impl FnOnce(&mut Hints),
) -> Result<(TreeProof, Stats), AggregateError> {
    let _proving = PROVING.lock().unwrap_or_else(PoisonError::into_inner);
    check_rate(log_inv_rate)?;
    let (ends, defer, mut hints) = join_witness::<P>(domain, children)?;
    forge(&mut hints);
    prove::<P>(domain, ends, defer, hints.witness(), log_inv_rate)
}

/// A join's span, the claim it defers and its hints, from its children.
pub(super) fn join_witness<P: Prover>(
    domain: &Word,
    children: &[TreeProof],
) -> Result<(Ends, DeferredBytecodeClaim, Hints), AggregateError> {
    if children.is_empty() {
        return Err(AggregateError::InvalidInput("a join has a child"));
    }
    if children.len() > MAX_RECURSIONS {
        return Err(AggregateError::InvalidInput("more than MAX_RECURSIONS children"));
    }

    // Nothing here verifies a child: the replay reads out of its proof the summary `gen_verify` builds the guest's
    // witness from, and fails only on a proof it cannot walk.
    let carried_points: Vec<Vec<F192>> = children.iter().map(|c| c.defer.bytecode_point.clone()).collect();
    let carried_sums = bytecode_sums::<P>(&carried_points);
    let carried: Vec<DeferredBytecodeClaim> = carried_points
        .into_iter()
        .zip(&carried_sums)
        .map(|(point, sums)| DeferredBytecodeClaim::from_sums(point, sums))
        .collect();
    // A child's carried value is recomputed from its point: a proof whose value differs is invalid.
    if children
        .iter()
        .zip(&carried)
        .any(|(child, defer)| child.defer.bytecode_value != defer.bytecode_value)
    {
        return Err(AggregateError::InvalidChild);
    }
    let public_inputs: Vec<[F192; 2]> = children
        .iter()
        .zip(&carried)
        .map(|(child, defer)| statement_digest(domain, &child.ends, defer))
        .collect();
    let summaries = P::map_collect(children.len(), |i| {
        let pi = public_input_bytes(&public_inputs[i]);
        verifier::replay_unchecked(unified_guest().bytecode(), &pi, &children[i].proof)
    });
    let summaries: Vec<verifier::Summary> = summaries
        .into_iter()
        .collect::<Result<_, _>>()
        .map_err(|_| AggregateError::InvalidChild)?;

    let mut hints = Hints::default();
    hints.push("tree_head", head(children.len(), domain));
    hints.push("tree_before", hash_to_scalars::<F192>(&children[0].ends.before).to_vec());

    // Each child's fresh claim, the one its verification raises.
    let fresh_points: Vec<Vec<F192>> = summaries
        .iter()
        .map(|summary| summary.bytecode_point.iter().copied().map(from_scalar).collect())
        .collect();
    let fresh_sums = bytecode_sums::<P>(&fresh_points);
    let kbc = unified_guest().prog.len().trailing_zeros() as usize;
    let verified = P::map_collect(children.len(), |i| gen_verify(kbc, &summaries[i]));
    drop(summaries);
    for ((child, carried), verified) in children.iter().zip(&carried).zip(verified) {
        let mut after = hash_to_scalars::<F192>(&child.ends.after).to_vec();
        after.extend(hash_to_scalars::<F192>(&child.ends.inbox));
        hints.push("tree_after", after);
        hints.push("child_defer", carried.to_words());
        hints.extend(verified?);
    }

    // Each child's fresh claim, then its carried one: the batch's order.
    let fresh = (fresh_points.into_iter().zip(&fresh_sums))
        .map(|(point, sums)| DeferredBytecodeClaim::from_sums(point, sums));
    let claims: Vec<_> = fresh
        .zip(carried)
        .flat_map(|(fresh, carried)| [fresh, carried])
        .collect();
    let sums = fresh_sums
        .into_iter()
        .zip(carried_sums)
        .flat_map(|(fresh, carried)| [fresh, carried]);
    let (batch_hints, defer) = aggregate_deferred_claims::<P>(&public_inputs, &claims, sums.collect());
    hints.extend(batch_hints);

    let ends = Ends {
        before: children[0].ends.before,
        after: children[children.len() - 1].ends.after,
        inbox: children[children.len() - 1].ends.inbox,
    };
    Ok((ends, defer, hints))
}
