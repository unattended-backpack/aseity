//! The program commitment, and a root that settles against it.
//!
//! Upstream ends the verification of an aggregate with two passes over the guest's bytecode: one inside
//! `verify_execution`, for the claim the root's own bus leaves on the stacked bytecode, and one for the claim the root
//! defers. A contract cannot make either pass over a program of 2^18 instructions. So the bytecode is committed once,
//! as a stack of its own, with the commitment every execution proof makes to its witness; and a root that is to be
//! verified on chain carries one more stacked opening, of that commitment at both claims' points, in the same
//! transcript (`verifier::verify_execution_committed`).
//!
//! This is our addition to leanVM's protocol. Its parts are upstream's: `stack_open::commit` and `stack_open::open`,
//! unchanged, on a stack that happens to be the bytecode, at the protocol's own parameters.

use super::deferred::DeferredBytecodeClaim;
use super::error::AggregateError;
use super::guest::unified_guest;
use super::node::{Witness, bundle_witness};
use super::proof::{Claim, NodeProof};
use super::statement::statement_digest;
use isa::Stats;
use lean_vm_core::cpu::{from_scalar, public_input_bytes, to_scalar};
use pcs::{RingSwitchOpen, StackClaim};
use primitives::field::{F64, F128};
use primitives::transcript::ProverState;
use std::sync::{Mutex, OnceLock, PoisonError};
use verifier::{MAX_LOG_INV_RATE, MIN_LOG_INV_RATE, ProgramCommitment};

/// The stacked bytecode as the stack the commitment is to: every lane, the words as the bus reads them.
fn stack() -> Vec<F64> {
    unified_guest().stacked_bytecode().iter().map(|&word| F64(word)).collect()
}

fn log_stacked() -> usize {
    unified_guest().stacked_bytecode().len().trailing_zeros() as usize
}

/// The commitment to the hub's bytecode at rate `2^-log_inv_rate`: what a contract that settles the tree's roots
/// holds. Anyone recomputes it from the bytecode.
pub fn commitment(log_inv_rate: usize) -> ProgramCommitment {
    static ROOTS: OnceLock<Mutex<Vec<Option<[u8; 32]>>>> = OnceLock::new();
    assert!((MIN_LOG_INV_RATE..=MAX_LOG_INV_RATE).contains(&log_inv_rate));
    let roots = ROOTS.get_or_init(|| Mutex::new(vec![None; MAX_LOG_INV_RATE + 1]));
    let mut roots = roots.lock().unwrap_or_else(PoisonError::into_inner);
    let root = *roots[log_inv_rate].get_or_insert_with(|| {
        // The commitment sends its root first, as two scalars, the digest's bytes in order.
        let mut ps = ProverState::from_label(b"program commitment");
        let _ = pcs::commit(&mut ps, &stack(), log_stacked(), log_inv_rate);
        ps.into_proof()[..32].try_into().unwrap()
    });
    ProgramCommitment {
        fiat_shamir_iv: unified_guest().bytecode().fiat_shamir_iv(),
        log_stacked: log_stacked(),
        root,
        log_inv_rate,
    }
}

/// A root, as a contract verifies it: a bundle's proof followed by the opening of the program commitment at the
/// claim the proof's own bus leaves and at the claim the node defers.
#[derive(Clone, Debug)]
pub struct RootProof {
    /// The bundle's words, in order: one for each machine's span the root settles.
    pub words: Vec<super::Word>,
    pub(super) defer: DeferredBytecodeClaim,
    /// The rate of the program commitment the proof opens.
    pub program_log_inv_rate: usize,
    pub proof: Vec<u8>,
}

impl RootProof {
    /// The deferred claim's point, `log2` of the stacked bytecode's length long.
    pub fn defer_point(&self) -> Vec<verifier::E> {
        self.defer.bytecode_point.iter().map(to_scalar).collect()
    }

    pub fn defer_value(&self) -> verifier::E {
        to_scalar(&self.defer.bytecode_value)
    }

    /// The deferred claim as a contract takes it: its point then its value, sixteen bytes a word.
    pub fn claim_bytes(&self) -> Vec<u8> {
        let words = self.defer_point().into_iter().chain([self.defer_value()]);
        words.flat_map(|x| x.to_bytes()).collect()
    }

    /// The 32 bytes the proof is verified against.
    pub fn public_input(&self) -> [u8; 32] {
        public_input_bytes(&statement_digest(&super::word_list(&self.words), &self.defer))
    }

    /// Whether this proves its words, to a verifier that holds `program` and no bytecode.
    pub fn verify(&self, program: &ProgramCommitment) -> Result<verifier::Summary, verifier::VerifierError> {
        let claim = (self.defer_point(), self.defer_value());
        verifier::verify_execution_committed(program, &self.public_input(), &self.proof, &[claim])
    }
}

/// Prove a bundle as a root: `witness` and `defer` are the node's, `program_log_inv_rate` the rate of the commitment
/// the contract holds.
fn prove_root(
    words: Vec<super::Word>,
    defer: DeferredBytecodeClaim,
    witness: Witness,
    log_inv_rate: usize,
    program_log_inv_rate: usize,
) -> Result<(RootProof, Stats), AggregateError> {
    if !(MIN_LOG_INV_RATE..=MAX_LOG_INV_RATE).contains(&program_log_inv_rate) {
        return Err(AggregateError::InvalidInput("the program commitment's rate is out of range"));
    }
    let guest = unified_guest();
    let public_input = statement_digest(&super::word_list(&words), &defer);
    let public_bytes = public_input_bytes(&public_input);
    let witness: Vec<(String, Vec<Vec<F128>>)> = witness
        .into_iter()
        .map(|(name, entries)| {
            let entries = entries.into_iter().map(|entry| entry.into_iter().map(from_scalar).collect());
            (name, entries.collect())
        })
        .collect();
    let deferred = defer.bytecode_point.clone();
    let deferred_value = defer.bytecode_value;
    let opening = |ps: &mut ProverState| {
        // The claim the proof's own bus leaves is at a point of its transcript: read it back off the proof as the
        // verifier will.
        let summary = verifier::replay_unchecked(guest.bytecode(), &public_bytes, &ps.proof_so_far())
            .expect("the prover's own proof walks");
        let own: Vec<F128> = summary.bytecode_point.into_iter().map(from_scalar).collect();
        // The deferred claim goes into the proof, its point and then its value, ahead of the commitment: the
        // verifier reads it there and holds it to the one in the statement.
        let sent: Vec<F128> = deferred.iter().copied().chain([deferred_value]).collect();
        ps.add_scalars(&sent);
        let stack = stack();
        let committed = pcs::commit(ps, &stack, log_stacked(), program_log_inv_rate);
        let claims = [own, deferred].map(|low_point| StackClaim { offset: 0, low_point });
        // No claim is ring-switched.
        let ring = RingSwitchOpen {
            offset: 0,
            points: Vec::new(),
        };
        pcs::open(ps, committed, stack, &claims, &ring);
    };
    let (proof, stats) = lean_vm_core::cpu::prove_then(guest, &witness, public_input, log_inv_rate, opening)
        .map_err(|error| {
            tracing::debug!(%error, "proving failed");
            AggregateError::ProvingFailed
        })?;
    let root = RootProof {
        words,
        defer,
        program_log_inv_rate,
        proof,
    };
    Ok((root, stats))
}

/// [`super::prove_bundle`], as a root: the bundle a contract verifies.
pub fn prove_root_bundle(
    children: &[NodeProof],
    log_inv_rate: usize,
    program_log_inv_rate: usize,
) -> Result<(RootProof, Stats), AggregateError> {
    let _proving = super::node::PROVING.lock().unwrap_or_else(PoisonError::into_inner);
    if super::fake::on() {
        let words = children.iter().map(|child| child.claim.word()).collect();
        let root = RootProof { words, defer: DeferredBytecodeClaim::leaf(), program_log_inv_rate, proof: Vec::new() };
        return Ok((root, Stats::default()));
    }
    let (claim, defer, hints) = bundle_witness::<lean_vm_core::StableProver>(children)?;
    let Claim::List(words) = claim else {
        unreachable!("a bundle claims a list");
    };
    prove_root(words, defer, hints.witness(), log_inv_rate, program_log_inv_rate)
}
