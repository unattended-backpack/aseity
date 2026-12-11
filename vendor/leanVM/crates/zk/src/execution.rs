//! A zero-knowledge execution proof of `master`: the plain proof's protocol with its middle hidden, under one
//! commitment.
//!
//! ```text
//!     clear    the announced sizes and rate (as a plain proof)
//!     clear    the commitment (layout K1): the execution stack's columns, then the key region (the outer proof's
//!              dummies and mask, then the keys) in the data's last 2^ZK_KEY_LOG words; its root and OOD sample
//!     hidden   the bus (its bytecode share, a function of public data, in the clear), the table sumcheck, the
//!              Keccak reduction and its slices; the ring switch's map challenges, which need no scalar
//!     hidden   the outer proof's auxiliary values; clear, the outer Spartan and its lambda
//!     clear    the single opening: the data's claims, their hidden values moved onto the key region, the outer
//!              claim and the mask, batched (`verifier::verify_zk_opening`)
//! ```
//!
//! The recorder walks the same verifier code as the plain proof's (`walk`), so every check the plain verifier makes
//! on a hidden value is a row of the outer system. A claim's hidden value `v = c + <keys, k>` becomes the claim
//! `<data, W> + <keys, k> = c` on the one commitment. The bytecode's claim travels in the clear, so an aggregate defers
//! it as it does a plain proof's.

use verifier::layout::{K_BITS, QKECCAK};
use verifier::{Bytecode, Digest, E, HidingCommitment, Transcript, VerifierError, ZK_KEY_LOG, zk_data_layout};

use crate::keys::KeyShape;
use crate::opening::read_commitment;
use crate::ops::{Ops, Plain};
use crate::outer::{Beside, opening_claim_at, read_claims};
use crate::record::{Record, Recorder, Value};
use crate::walk::{announced, body, ring_switch};

/// The transcript's IV of a zero-knowledge proof of a program whose plain IV is `iv`: a proof of one kind is never
/// read as the other, by construction.
pub fn transcript_iv(iv: [u8; 32]) -> Digest {
    let mut message = TRANSCRIPT_TAG.to_vec();
    message.extend(iv);
    verifier::hash::keccak_hash(&message)
}

/// The zero-knowledge transcript's tag: 32 bytes, so that a guest hashes the tag and the IV as four whole cells.
pub const TRANSCRIPT_TAG: [u8; 32] = *b"leanVM ZK execution proof\0\0\0\0\0\0\0";

/// The key commitment's data, in `log_2` words: room for 16 330 keys, several times what an execution proof's
/// hidden section and outer system take (about 3 000 at the shared fixture), growing only with the logs of the sizes.
pub const KEY_DATA_LOG: usize = 15;

/// The key commitment's shape at the proof's rate.
pub const fn key_shape(log_inv_rate: usize) -> KeyShape {
    KeyShape {
        data_log: KEY_DATA_LOG,
        log_inv_rate,
    }
}

/// A zero-knowledge execution's hidden section, recorded: everything its outer proof and opening need.
pub struct Hidden<'p> {
    pub record: Record,
    /// The transcript, read up to the outer proof.
    pub transcript: Transcript<'p>,
    pub commitment: HidingCommitment,
    pub log_inv_rate: usize,
    /// Where the key region sits in the data.
    pub key_offset: u64,
    /// The data's point claims `(offset, point, value)`, in the opening's order.
    pub claims: Vec<(u64, Vec<E>, Value)>,
    /// The ring-switched claim: `(offset, point, coefficients)` and its target.
    pub ring: (u64, Vec<E>, Vec<E>),
    pub ring_target: Value,
}

/// The hidden values the opening batches, against the batch's powers: the ring's target at `lambdas[0]`, the point
/// claims' values at the next.
pub fn linear_terms(ring_target: Value, values: &[Value], lambdas: &[E]) -> Vec<(Value, E)> {
    let mut linear = vec![(ring_target, lambdas[0])];
    linear.extend(values.iter().zip(&lambdas[1..]).map(|(&v, &l)| (v, l)));
    linear
}

/// The key region's coefficient among the batch's powers, after the ring, `n_claims` point claims and the OOD.
pub const fn key_lambda_index(n_claims: usize) -> usize {
    n_claims + 2
}

/// The key slots a merged commitment holds.
pub const N_KEY_SLOTS: usize = 1 << (ZK_KEY_LOG - 1);

/// The data's `log_2` size and the key region's offset, for an execution stack of `2^stack_log` words of which
/// `stack_lanes` lanes are committed.
pub const fn data_layout(stack_lanes: usize, stack_log: usize) -> (usize, u64) {
    let committed_end = (stack_lanes as u64) << (stack_log - verifier::INITIAL_FOLDING_FACTOR);
    zk_data_layout(committed_end, stack_log)
}

/// Walk a zero-knowledge execution proof up to its outer proof.
pub fn record<'p>(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &'p [u8],
    checked: bool,
) -> Result<Hidden<'p>, VerifierError> {
    let transcript = Transcript::new(
        proof,
        transcript_iv(bytecode.fiat_shamir_iv()),
        Digest(*public_input),
        checked,
    );
    let mut plain = Plain { transcript };
    let (layout, log_inv_rate) = announced(&mut plain, bytecode)?;
    let (data_log, key_offset) = data_layout(layout.stack_lanes, layout.stack_log);

    let mut o = Recorder::new(plain.transcript);
    let commitment = read_commitment(&mut o, data_log)?;
    o.set_hidden(true);
    let body = body(&mut o, &layout, public_input)?;
    let mut claims = Vec::with_capacity(body.claims.len());
    for claim in body.claims {
        let Some(placement) = layout.placements[claim.column] else {
            continue;
        };
        if claim.point.len() != placement.variables {
            return Err(VerifierError::CommittedSize);
        }
        claims.push((placement.index, claim.point, claim.value));
    }
    let qkeccak = layout.placements[QKECCAK].expect("q_keccak is committed");
    if body.ring_point.len() != qkeccak.variables || body.slices.len() != K_BITS {
        return Err(VerifierError::CommittedSize);
    }
    let (ring_target, coefficients) = ring_switch(&mut o, &body.slices)?;
    let bytecode_value = o.constant(layout.bytecode.evaluate(&body.bytecode_point)?);
    o.require_eq(bytecode_value, body.bytecode_value, VerifierError::BytecodeValue)?;
    let (record, transcript) = o.finish();
    let (root, stack_log, (ood_point, ood_value)) = (commitment.root, commitment.stack_log, commitment.ood);
    Ok(Hidden {
        record,
        transcript,
        commitment: HidingCommitment::new(root, stack_log, ood_point, ood_value),
        log_inv_rate,
        key_offset,
        claims,
        ring: (qkeccak.index, body.ring_point, coefficients),
        ring_target,
    })
}

/// Verify a zero-knowledge execution proof of `bytecode` on `public_input`.
pub fn verify_execution(bytecode: &Bytecode, public_input: &[u8; 32], proof: &[u8]) -> Result<(), VerifierError> {
    verify_rest(record(bytecode, public_input, proof, true)?).map(drop)
}

/// Verify the rest of a recorded proof, its outer proof and opening, and return all it read.
pub fn verify_rest(hidden: Hidden) -> Result<verifier::Read, VerifierError> {
    let Hidden {
        record,
        mut transcript,
        commitment,
        log_inv_rate,
        key_offset,
        claims: data_claims,
        ring,
        ring_target,
    } = hidden;
    if !crate::outer::fits_slots(&record, N_KEY_SLOTS) {
        return Err(VerifierError::CommittedSize);
    }
    let (claims, sent, lambda) = read_claims(&mut transcript, &record)?;
    let points: Vec<(u64, Vec<E>)> = data_claims.iter().map(|(o, p, _)| (*o, p.clone())).collect();
    let values: Vec<Value> = data_claims.iter().map(|(_, _, v)| *v).collect();
    let batch = |lambdas: &[E], x: &[E]| {
        let linear = linear_terms(ring_target, &values, lambdas);
        let scale = lambdas[key_lambda_index(values.len())];
        opening_claim_at(&record, &claims, &sent, lambda, x, Beside { scale, linear: &linear })
    };
    verifier::verify_zk_opening(
        &mut transcript,
        commitment,
        log_inv_rate,
        key_offset,
        ring,
        &points,
        &batch,
    )?;
    transcript.finish()
}
