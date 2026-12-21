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
use primitives::field::{F64, F192};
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
    let witness: Vec<(String, Vec<Vec<F192>>)> = witness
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
        let own: Vec<F192> = summary.bytecode_point.into_iter().map(from_scalar).collect();
        // The deferred claim goes into the proof, its point and then its value, ahead of the commitment: the
        // verifier reads it there and holds it to the one in the statement.
        let sent: Vec<F192> = deferred.iter().copied().chain([deferred_value]).collect();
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

// Session 2 (`docs/posted-batches.md`, "Verdicts"; spike S0): an opening of the program commitment that stands on its own.
//
// A node's proof leaves two claims on the stacked bytecode: the one its own bus leaves (a point of its transcript, a
// value the verifier derives) and the one its statement defers. `prove_root` answers both inside the proof's own
// transcript, which a prover can only take up where the node's proof left it from inside `prove_then`. The opening below answers them in a
// transcript of its own, seeded with the program's IV and the node's public input, the claims' points then the values
// the opening proves sent first. Its inputs are the public bytecode and the points: anyone makes it. The commitment is
// `pcs::commit` of the stacked bytecode, which draws no randomness, so it is the root `commitment` gives.

/// The stacked bytecode's multilinear at an LSB-first point: what an honest opening claims there.
pub fn program_value(point: &[verifier::E]) -> verifier::E {
    unified_guest().bytecode().evaluate(point).expect("a point of log_stacked coordinates")
}

/// An opening of the hub's program commitment at rate `2^-program_log_inv_rate`, at each of `points`, with the true
/// values: made from the public bytecode alone. `seed` is the node's public input.
pub fn open_program(program_log_inv_rate: usize, seed: &[u8; 32], points: &[Vec<verifier::E>]) -> Vec<u8> {
    let claims: Vec<_> = points.iter().map(|point| (point.clone(), program_value(point))).collect();
    open_program_claiming(program_log_inv_rate, seed, &claims)
}

/// [`open_program`] with the values given: a lie when a value is not the bytecode's. For tests.
#[doc(hidden)]
pub fn open_program_claiming(
    program_log_inv_rate: usize,
    seed: &[u8; 32],
    claims: &[(Vec<verifier::E>, verifier::E)],
) -> Vec<u8> {
    let iv = verifier::Digest(unified_guest().bytecode().fiat_shamir_iv()).words();
    let mut ps = ProverState::new(iv, verifier::Digest(*seed).words());
    for (point, value) in claims {
        let sent: Vec<F192> = point.iter().chain([value]).map(|&x| from_scalar(x)).collect();
        ps.add_scalars(&sent);
    }
    let stack = stack();
    let committed = pcs::commit(&mut ps, &stack, log_stacked(), program_log_inv_rate);
    let claims: Vec<StackClaim> = claims
        .iter()
        .map(|(point, _)| StackClaim {
            offset: 0,
            low_point: point.iter().map(|&x| from_scalar(x)).collect(),
        })
        .collect();
    let ring = RingSwitchOpen {
        offset: 0,
        points: Vec::new(),
    };
    pcs::open(&mut ps, committed, stack, &claims, &ring);
    ps.into_proof()
}

/// Verify an [`open_program`] opening of `program` at `points`, holding no bytecode: the values it proves the stacked
/// bytecode takes there, in order. The same checks as `verifier::verify_execution_committed`'s stage 8, in a
/// transcript of the opening's own.
pub fn verify_program_opening(
    program: &ProgramCommitment,
    seed: &[u8; 32],
    opening: &[u8],
    points: &[Vec<verifier::E>],
) -> Result<Vec<verifier::E>, verifier::VerifierError> {
    use verifier::VerifierError;
    use verifier::multilinear::eq_eval;
    let vars = program.log_stacked;
    let fail = |error: VerifierError| Err(error);
    let mut transcript =
        verifier::Transcript::new(opening, verifier::Digest(program.fiat_shamir_iv), verifier::Digest(*seed), true);
    let mut values = Vec::with_capacity(points.len());
    for point in points {
        if point.len() != vars {
            return fail(VerifierError::ProgramClaim);
        }
        let sent = transcript.next_scalars(vars + 1)?;
        if sent[..vars] != point[..] {
            return fail(VerifierError::ProgramClaim);
        }
        values.push(sent[vars]);
    }
    let root = transcript.next_digest()?;
    if root != verifier::Digest(program.root) {
        return fail(VerifierError::ProgramRoot);
    }
    // The OOD sample, as the verifier's own `read_ood` reads it: a point of the committed variables, then the
    // committed multilinear there.
    let z = transcript.samples(vars);
    let ood: verifier::StackClaim = (Box::new(move |x| eq_eval(&z, x)), transcript.next_scalar()?);
    // The ring switch's map challenges, two rows of its width: nothing is ring-switched here.
    transcript.samples(2 * verifier::ring_switch::RING_MAP_WIDTH);
    let mut claims: Vec<verifier::StackClaim> = Vec::with_capacity(points.len() + 1);
    for (point, &value) in points.iter().zip(&values) {
        claims.push((Box::new(move |x| eq_eval(point, x)), value));
    }
    claims.push(ood);
    verifier::verify_stacked_opening(
        &mut transcript,
        root,
        vars,
        1 << verifier::INITIAL_FOLDING_FACTOR,
        program.log_inv_rate,
        &claims,
    )?;
    transcript.finish()?;
    Ok(values)
}

/// Session 2's verdict on a node's two bytecode claims, given an opening at their points: `Ok(true)` if both hold,
/// `Ok(false)` if the opening proves either false (the node's proof is invalid: a rejection anyone may record), and
/// an error if the opening itself does not verify (its sender's fault: nothing is recorded).
pub fn judge_claims(
    program: &ProgramCommitment,
    seed: &[u8; 32],
    opening: &[u8],
    claims: &[(Vec<verifier::E>, verifier::E)],
) -> Result<bool, verifier::VerifierError> {
    let points: Vec<_> = claims.iter().map(|(point, _)| point.clone()).collect();
    let values = verify_program_opening(program, seed, opening, &points)?;
    Ok(values.iter().zip(claims).all(|(proved, (_, claimed))| proved == claimed))
}
