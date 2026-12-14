//! Proving one node of the hub: a lift of an app's leaf, a claim lift of a leaf and the zero-knowledge proof of the
//! claim it names, a fact a fact program's proof states, a chain of one machine's nodes, or a bundle of nodes.

use super::app::{App, ClaimProof, FactProof, LeafProof};
use super::cells::count;
use super::child::gen_verify;
use super::deferred::{DeferredBytecodeClaim, aggregate_deferred_claims, bytecode_sums};
use super::error::AggregateError;
use super::guest::{fiat_shamir_iv_scalars, unified_guest};
use super::hints::Hints;
use super::proof::{Claim, NodeProof};
use super::statement::statement_digest;
use super::{MAX_LOG_INV_RATE, MAX_RECURSIONS, MIN_LOG_INV_RATE};
use fiat_shamir_prover::merkle::hash_to_scalars;
use isa::{Prover, Stats};
use lean_vm_core::cpu::{from_scalar, public_input_bytes, to_scalar};
use primitives::field::F128;
use std::sync::{Mutex, PoisonError};

/// Hint streams as a prover takes them: an app leaf's own.
pub type Witness = Vec<(String, Vec<Vec<verifier::E>>)>;

thread_local! {
    static LAST_REFUSAL: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Why the last node this thread tried to prove did not run to its end: the execution's error, which names the
/// guest's function. For a test that wants to know which check refused.
#[doc(hidden)]
pub fn last_refusal() -> Option<String> {
    LAST_REFUSAL.with(|last| last.borrow().clone())
}

/// [`last_refusal`], cleared: a test that asks after each node reads only that node's refusal.
#[doc(hidden)]
pub fn take_refusal() -> Option<String> {
    LAST_REFUSAL.with(|last| last.borrow_mut().take())
}

// Two proofs at once would share the pool and hold both proofs' memory.
pub(super) static PROVING: Mutex<()> = Mutex::new(());

/// A node's kind, as the guest's `main` reads it: one for a lift, `g^3` for a claim lift, `g^4` for a fact, `g` for a
/// chain, anything else for a bundle.
#[derive(Clone, Copy)]
enum Kind {
    Lift,
    Chain,
    Bundle,
    ClaimLift,
    Fact,
    Batch,
}

/// What every node is told first: its kind, its child count, then the proving environment.
fn head(kind: Kind, children: usize) -> Vec<F128> {
    let kind = count(match kind {
        Kind::Lift => 0,
        Kind::Chain => 1,
        Kind::Bundle => 2,
        Kind::ClaimLift => 3,
        Kind::Fact => 4,
        Kind::Batch => 5,
    });
    let mut head = vec![kind, count(children)];
    head.extend(fiat_shamir_iv_scalars());
    head
}

fn prove<P: Prover>(
    claim: Claim,
    defer: DeferredBytecodeClaim,
    witness: Witness,
    log_inv_rate: usize,
) -> Result<(NodeProof, Stats), AggregateError> {
    let public_input = statement_digest(&claim.word(), &defer).map(|x| to_scalar(&x));
    let (proof, stats) = P::prove(unified_guest(), &witness, public_input, log_inv_rate).map_err(|error| {
        tracing::debug!(%error, "proving failed");
        // `HUB_WHY=1`: say where a node's execution stopped, for a test that wants to know which check refused.
        if std::env::var_os("HUB_WHY").is_some() {
            eprintln!("node refused: {error}");
        }
        LAST_REFUSAL.with(|last| *last.borrow_mut() = Some(error.to_string()));
        AggregateError::ProvingFailed
    })?;
    Ok((NodeProof { claim, defer, proof }, stats))
}

/// The fake prover's node (`super::fake`): the claim, and no proof.
fn faked(claim: Claim) -> Result<(NodeProof, Stats), AggregateError> {
    Ok((NodeProof::claim_only(claim), Stats::default()))
}

fn check_rate(log_inv_rate: usize) -> Result<(), AggregateError> {
    if (MIN_LOG_INV_RATE..=MAX_LOG_INV_RATE).contains(&log_inv_rate) {
        Ok(())
    } else {
        Err(AggregateError::InvalidInput("log_inv_rate out of range"))
    }
}

/// Prove a lift: `leaf` is a proof of `app`, so the node claims the leaf's span for the app's id.
///
/// The leaf must be valid (checked with [`LeafProof::verify`]): otherwise proving fails.
pub fn prove_lift<P: Prover>(
    app: &App,
    leaf: &LeafProof,
    log_inv_rate: usize,
) -> Result<(NodeProof, Stats), AggregateError> {
    if leaf.claim.is_some() {
        return Err(AggregateError::InvalidInput("a leaf that names a claim is lifted beside its proof"));
    }
    prove_lift_as::<P>(app, app, leaf, log_inv_rate, |_| {})
}

/// [`prove_lift`] with the rows of one app and a proof of another, and with an edit to the node's hints before it
/// proves: how a test hands the guest a witness the honest host would not. `image` is the app whose rows the lift is
/// given; `proved` is the app `leaf` is a proof of, under whose IV it is verified.
#[doc(hidden)]
pub fn prove_lift_as<P: Prover>(
    image: &App,
    proved: &App,
    leaf: &LeafProof,
    log_inv_rate: usize,
    forge: impl FnOnce(&mut Hints),
) -> Result<(NodeProof, Stats), AggregateError> {
    let _proving = PROVING.lock().unwrap_or_else(PoisonError::into_inner);
    check_rate(log_inv_rate)?;
    if super::fake::on() {
        return faked(Claim::One { program: leaf.program, domain: leaf.domain, ends: leaf.ends });
    }
    let (claim, defer, mut hints) = lift_witness(image, proved, leaf)?;
    forge(&mut hints);
    prove::<P>(claim, defer, hints.witness(), log_inv_rate)
}

/// A lift's claim, the claim it defers and its hints.
pub(super) fn lift_witness(
    image: &App,
    proved: &App,
    leaf: &LeafProof,
) -> Result<(Claim, DeferredBytecodeClaim, Hints), AggregateError> {
    // Nothing here verifies the leaf: the replay reads out of its proof the summary `gen_verify` builds the guest's
    // witness from, and fails only on a proof it cannot walk.
    let summary = verifier::replay_unchecked(proved.program().bytecode(), &leaf.public_input(), &leaf.proof)
        .map_err(|_| AggregateError::InvalidChild)?;
    let kbc = unified_guest().prog.len().trailing_zeros() as usize;
    let mut hints = Hints::default();
    hints.push("hub_head", head(Kind::Lift, 1));
    let statement = super::statement::statement(&leaf.domain, &leaf.ends);
    let mut lift = vec![count(image.pages())];
    lift.extend(hash_to_scalars::<F128>(&statement));
    lift.extend(proved.iv());
    hints.push("lift_head", lift);
    for block in image.blocks() {
        hints.push("app_block", block);
    }
    hints.extend(gen_verify(kbc, &summary)?);
    let defer = DeferredBytecodeClaim::leaf();
    hints.push("leaf_defer", vec![defer.bytecode_value]);
    let claim = Claim::One {
        program: leaf.program,
        domain: leaf.domain,
        ends: leaf.ends,
    };
    Ok((claim, defer, hints))
}

/// Prove a claim lift: `leaf` is a plain proof of `app` naming a claim, and `proof` a zero-knowledge proof of `app`
/// making that claim (`lean_vm_core::cpu::prove_zk`, after [`App::claim_head`]). The node claims the leaf's span for
/// the app's id, as a lift does; its own proof is plain.
///
/// The claim's proof is verified natively first: one that does not verify is [`AggregateError::InvalidChild`].
pub fn prove_claim_lift<P: Prover>(
    app: &App,
    leaf: &LeafProof,
    proof: &ClaimProof,
    log_inv_rate: usize,
) -> Result<(NodeProof, Stats), AggregateError> {
    if leaf.claim != Some(proof.claim) {
        return Err(AggregateError::InvalidInput("the leaf names another claim than the proof makes"));
    }
    prove_claim_lift_as::<P>(app, app, app, leaf, proof, log_inv_rate, |_| {})
}

/// [`prove_claim_lift`] with the rows of `image`, a leaf of `leaf_of` and a claim's proof of `proof_of`, and with an
/// edit to the node's hints before it proves: how a test hands the guest a witness the honest host would not. The
/// node is told the leaf's claim.
#[doc(hidden)]
pub fn prove_claim_lift_as<P: Prover>(
    image: &App,
    leaf_of: &App,
    proof_of: &App,
    leaf: &LeafProof,
    proof: &ClaimProof,
    log_inv_rate: usize,
    forge: impl FnOnce(&mut Hints),
) -> Result<(NodeProof, Stats), AggregateError> {
    let _proving = PROVING.lock().unwrap_or_else(PoisonError::into_inner);
    check_rate(log_inv_rate)?;
    if super::fake::on() {
        return faked(Claim::One { program: leaf.program, domain: leaf.domain, ends: leaf.ends });
    }
    let (claim, defer, mut hints) = claim_lift_witness(image, leaf_of, proof_of, leaf, proof)?;
    forge(&mut hints);
    prove::<P>(claim, defer, hints.witness(), log_inv_rate)
}

/// A claim lift's claim, the claim it defers and its hints: the plain verifier's, then the zero-knowledge verifier's,
/// in the order the node runs them (a stream both read is read by the plain one first).
pub(super) fn claim_lift_witness(
    image: &App,
    leaf_of: &App,
    proof_of: &App,
    leaf: &LeafProof,
    proof: &ClaimProof,
) -> Result<(Claim, DeferredBytecodeClaim, Hints), AggregateError> {
    let named = leaf.claim.ok_or(AggregateError::InvalidInput("a claim lift's leaf names a claim"))?;
    let summary = verifier::replay_unchecked(leaf_of.program().bytecode(), &leaf.public_input(), &leaf.proof)
        .map_err(|_| AggregateError::InvalidChild)?;
    // The zero-knowledge verifier's hints are made from the proof by verifying it natively.
    let verified = aggregation::zk_guest::zk_hints(proof_of.program().bytecode(), &proof.public_input(), &proof.proof)
        .map_err(|_| AggregateError::InvalidChild)?;
    let kbc = unified_guest().prog.len().trailing_zeros() as usize;
    let mut hints = Hints::default();
    hints.push("hub_head", head(Kind::ClaimLift, 1));
    let statement = super::statement::statement(&leaf.domain, &leaf.ends);
    let mut lift = vec![count(image.pages())];
    lift.extend(hash_to_scalars::<F128>(&statement));
    lift.extend(leaf_of.iv());
    lift.extend(hash_to_scalars::<F128>(&named));
    lift.extend(proof_of.iv());
    hints.push("lift_head", lift);
    for block in image.blocks() {
        hints.push("app_block", block);
    }
    hints.extend(gen_verify(kbc, &summary)?);
    for (name, entries) in verified {
        for entry in entries {
            hints.push(&name, entry);
        }
    }
    let defer = DeferredBytecodeClaim::leaf();
    hints.push("leaf_defer", vec![defer.bytecode_value]);
    let claim = Claim::One {
        program: leaf.program,
        domain: leaf.domain,
        ends: leaf.ends,
    };
    Ok((claim, defer, hints))
}

/// Prove a fact node: `proof` is a proof, plain or zero-knowledge, of the fact program `app` stating its fact, so the
/// node claims the fact for the program's id. Its own proof is plain, as every node's is.
///
/// The proof is verified natively first: one that does not verify is [`AggregateError::InvalidChild`].
pub fn prove_fact<P: Prover>(
    app: &App,
    proof: &FactProof,
    log_inv_rate: usize,
) -> Result<(NodeProof, Stats), AggregateError> {
    if !app.is_fact() {
        return Err(AggregateError::InvalidInput("a fact is a fact program's"));
    }
    if !proof.verify(app) {
        return Err(AggregateError::InvalidChild);
    }
    prove_fact_as::<P>(app, app, proof, log_inv_rate, |_| {})
}

/// [`prove_fact`] with the rows of `image` and a proof of `proved`, unchecked, and with an edit to the node's hints
/// before it proves: how a test hands the guest a witness the honest host would not.
#[doc(hidden)]
pub fn prove_fact_as<P: Prover>(
    image: &App,
    proved: &App,
    proof: &FactProof,
    log_inv_rate: usize,
    forge: impl FnOnce(&mut Hints),
) -> Result<(NodeProof, Stats), AggregateError> {
    let _proving = PROVING.lock().unwrap_or_else(PoisonError::into_inner);
    check_rate(log_inv_rate)?;
    if super::fake::on() {
        return faked(Claim::Fact { program: proof.program, fact: proof.fact });
    }
    let (claim, defer, mut hints) = fact_witness(image, proved, proof)?;
    forge(&mut hints);
    prove::<P>(claim, defer, hints.witness(), log_inv_rate)
}

/// A fact node's claim, the claim it defers and its hints.
pub(super) fn fact_witness(
    image: &App,
    proved: &App,
    proof: &FactProof,
) -> Result<(Claim, DeferredBytecodeClaim, Hints), AggregateError> {
    let kbc = unified_guest().prog.len().trailing_zeros() as usize;
    let mut hints = Hints::default();
    hints.push("hub_head", head(Kind::Fact, 1));
    let mut lift = vec![count(image.pages())];
    lift.extend(hash_to_scalars::<F128>(&proof.fact));
    lift.extend(proved.iv());
    lift.push(F128::new(u64::from(proof.zk), 0));
    hints.push("lift_head", lift);
    for block in image.blocks() {
        hints.push("app_block", block);
    }
    if proof.zk {
        // The zero-knowledge verifier's hints are made from the proof by verifying it natively.
        let verified =
            aggregation::zk_guest::zk_hints(proved.program().bytecode(), &proof.public_input(), &proof.proof)
                .map_err(|_| AggregateError::InvalidChild)?;
        for (name, entries) in verified {
            for entry in entries {
                hints.push(&name, entry);
            }
        }
    } else {
        // Nothing here verifies the proof: the replay reads the summary `gen_verify` builds the guest's witness from.
        let summary = verifier::replay_unchecked(proved.program().bytecode(), &proof.public_input(), &proof.proof)
            .map_err(|_| AggregateError::InvalidChild)?;
        hints.extend(gen_verify(kbc, &summary)?);
    }
    // A fact, not a message.
    hints.push("fact_message", vec![F128::ZERO; 5]);
    let defer = DeferredBytecodeClaim::leaf();
    hints.push("leaf_defer", vec![defer.bytecode_value]);
    let claim = Claim::Fact {
        program: image.id(),
        fact: proof.fact,
    };
    Ok((claim, defer, hints))
}

/// Prove a message node (`docs/posted-standard.md`, "Message word"): `proof` is a zero-knowledge proof of the
/// credential program `app` making a message's outputs, and the node claims the message word for `machine` and
/// `kind`. It is the fact node told it holds a credential: the proof publishes the credential's tag, and the node's
/// word is the message word, which no other node's is.
///
/// The proof is verified natively first: one that does not verify is [`AggregateError::InvalidChild`].
pub fn prove_message<P: Prover>(
    app: &App,
    proof: &super::CredentialProof,
    machine: u64,
    kind: u64,
    log_inv_rate: usize,
) -> Result<(NodeProof, Stats), AggregateError> {
    if !app.is_credential() {
        return Err(AggregateError::InvalidInput("a message is a credential program's"));
    }
    if !proof.verify(app) {
        return Err(AggregateError::InvalidChild);
    }
    let _proving = PROVING.lock().unwrap_or_else(PoisonError::into_inner);
    check_rate(log_inv_rate)?;
    let claim = Claim::Message { machine, kind, program: proof.program, outputs: proof.outputs };
    if super::fake::on() {
        return faked(claim);
    }
    let mut hints = Hints::default();
    hints.push("hub_head", head(Kind::Fact, 1));
    let mut lift = vec![count(app.pages())];
    lift.extend(hash_to_scalars::<F128>(&proof.outputs));
    lift.extend(app.iv());
    lift.push(F128::ONE);
    hints.push("lift_head", lift);
    for block in app.blocks() {
        hints.push("app_block", block);
    }
    let verified = aggregation::zk_guest::zk_hints(app.program().bytecode(), &proof.public_input(), &proof.proof)
        .map_err(|_| AggregateError::InvalidChild)?;
    for (name, entries) in verified {
        for entry in entries {
            hints.push(&name, entry);
        }
    }
    let mut message = vec![F128::ONE];
    message.extend(hash_to_scalars::<F128>(&super::posted::number(machine)));
    message.extend(hash_to_scalars::<F128>(&super::posted::number(kind)));
    hints.push("fact_message", message);
    let defer = DeferredBytecodeClaim::leaf();
    hints.push("leaf_defer", vec![defer.bytecode_value]);
    prove::<P>(claim, defer, hints.witness(), log_inv_rate)
}

/// Prove a chain: `children`, in order, are nodes of one app and one machine, each starting where the one before it
/// stopped. The node's span runs from the first child's start to the last child's end.
///
/// Children must be valid (checked with [`NodeProof::verify`]): otherwise proving fails.
pub fn prove_chain<P: Prover>(
    children: &[NodeProof],
    log_inv_rate: usize,
) -> Result<(NodeProof, Stats), AggregateError> {
    check_chain(children)?;
    prove_chain_forged::<P>(children, log_inv_rate, |_| {})
}

fn check_chain(children: &[NodeProof]) -> Result<(), AggregateError> {
    let spans: Option<Vec<_>> = children
        .iter()
        .map(|child| match &child.claim {
            Claim::One { program, domain, ends } => Some((program, domain, ends)),
            Claim::List(_) | Claim::Fact { .. } | Claim::Message { .. } | Claim::Batch { .. } => None,
        })
        .collect();
    let spans = spans.ok_or(AggregateError::InvalidInput(
        "a chain's children are of one machine each",
    ))?;
    if !spans
        .windows(2)
        .all(|pair| pair[0].0 == pair[1].0 && pair[0].1 == pair[1].1)
    {
        return Err(AggregateError::InvalidInput("a chain is of one app and one machine"));
    }
    if !spans.windows(2).all(|pair| pair[0].2.after == pair[1].2.before) {
        return Err(AggregateError::InvalidInput("the children's spans do not chain"));
    }
    Ok(())
}

/// [`prove_chain`] without its checks on the children, and with an edit to the node's hints before it proves. The
/// first child still names the app and the machine.
#[doc(hidden)]
pub fn prove_chain_forged<P: Prover>(
    children: &[NodeProof],
    log_inv_rate: usize,
    forge: impl FnOnce(&mut Hints),
) -> Result<(NodeProof, Stats), AggregateError> {
    let _proving = PROVING.lock().unwrap_or_else(PoisonError::into_inner);
    check_rate(log_inv_rate)?;
    if super::fake::on() {
        let span = |child: &NodeProof| match &child.claim {
            Claim::One { program, domain, ends } => Ok((*program, *domain, *ends)),
            _ => Err(AggregateError::InvalidInput("a chain's children are of one machine each")),
        };
        let (program, domain, first) = span(children.first().ok_or(AggregateError::InvalidInput("a join has a child"))?)?;
        let (_, _, last) = span(children.last().expect("a first child is a last"))?;
        let ends = super::Ends { before: first.before, after: last.after, inbox: last.inbox };
        return faked(Claim::One { program, domain, ends });
    }
    let (claim, defer, mut hints) = chain_witness::<P>(children)?;
    forge(&mut hints);
    prove::<P>(claim, defer, hints.witness(), log_inv_rate)
}

/// Prove a bundle: the node claims its children's words, in order. A child is any node: a lift, a chain, or a
/// bundle, whose word is then one entry of this one's list (a settlement's root is a bundle of one bundle).
///
/// Children must be valid (checked with [`NodeProof::verify`]): otherwise proving fails.
pub fn prove_bundle<P: Prover>(
    children: &[NodeProof],
    log_inv_rate: usize,
) -> Result<(NodeProof, Stats), AggregateError> {
    prove_bundle_forged::<P>(children, log_inv_rate, |_| {})
}

/// [`prove_bundle`], with an edit to the node's hints before it proves.
#[doc(hidden)]
pub fn prove_bundle_forged<P: Prover>(
    children: &[NodeProof],
    log_inv_rate: usize,
    forge: impl FnOnce(&mut Hints),
) -> Result<(NodeProof, Stats), AggregateError> {
    let _proving = PROVING.lock().unwrap_or_else(PoisonError::into_inner);
    check_rate(log_inv_rate)?;
    if super::fake::on() {
        if children.is_empty() || children.len() > MAX_RECURSIONS {
            return Err(AggregateError::InvalidInput("a bundle has 1 to MAX_RECURSIONS children"));
        }
        return faked(Claim::List(children.iter().map(|child| child.claim.word()).collect()));
    }
    let (claim, defer, mut hints) = bundle_witness::<P>(children)?;
    forge(&mut hints);
    prove::<P>(claim, defer, hints.witness(), log_inv_rate)
}

/// A batch node over `aggregate` for the batch `batch` (`docs/posted-standard.md`, "Batch fact"): it verifies the
/// aggregate, holds the bytes it verified to their fingerprint, and states the batch fact over the batch id, the
/// fingerprint, the hash of the aggregate's deferred claim (the header) and its word.
///
/// The aggregate must be valid (checked with [`NodeProof::verify`]): otherwise proving fails.
pub fn prove_batch<P: Prover>(
    aggregate: &NodeProof,
    batch: super::Word,
    log_inv_rate: usize,
) -> Result<(NodeProof, Stats), AggregateError> {
    prove_batch_forged::<P>(aggregate, batch, log_inv_rate, |_| {})
}

/// The claim a batch node over `aggregate` states for `batch`.
pub fn batch_claim(aggregate: &NodeProof, batch: super::Word) -> Claim {
    let limbs = |s: &verifier::E| [s.c0, s.c1];
    let point: Vec<[u64; 2]> = aggregate.defer_point().iter().map(limbs).collect();
    Claim::Batch {
        batch,
        upload: super::posted::fingerprint(&aggregate.proof),
        header: super::posted::header_hash(&point, limbs(&aggregate.defer_value())),
        word: aggregate.claim.word(),
    }
}

/// [`prove_batch`], with an edit to the node's hints before it proves.
#[doc(hidden)]
pub fn prove_batch_forged<P: Prover>(
    aggregate: &NodeProof,
    batch: super::Word,
    log_inv_rate: usize,
    forge: impl FnOnce(&mut Hints),
) -> Result<(NodeProof, Stats), AggregateError> {
    let _proving = PROVING.lock().unwrap_or_else(PoisonError::into_inner);
    check_rate(log_inv_rate)?;
    let claim = batch_claim(aggregate, batch);
    if super::fake::on() {
        return faked(claim);
    }
    let mut hints = Hints::default();
    let defer = verify_children::<P>(Kind::Batch, std::slice::from_ref(aggregate), &mut hints)?;
    let mut words = hash_to_scalars::<F128>(&aggregate.claim.word()).to_vec();
    words.extend(hash_to_scalars::<F128>(&batch));
    hints.push("batch_words", words);
    let summary = verifier::replay_unchecked(unified_guest().bytecode(), &aggregate.public_input(), &aggregate.proof)
        .map_err(|_| AggregateError::InvalidChild)?;
    let layout = super::binding::layout(&summary.read, &aggregate.proof).ok_or(AggregateError::InvalidChild)?;
    for (name, entry) in bind_hints(&layout) {
        hints.push(name, entry);
    }
    forge(&mut hints);
    prove::<P>(claim, defer, hints.witness(), log_inv_rate)
}

/// The binding's hints (`guests/binding.py`): the shape, the back in blocks of 512 lanes, and each opening's
/// sibling count at each level.
fn bind_hints(layout: &super::binding::Layout) -> Vec<(&'static str, Vec<F128>)> {
    const LANES: usize = 512;
    let n = layout.front_cells;
    let t = layout.lanes.len();
    let total = 2 * n + t;
    let blocks = total.div_ceil(LANES);
    let tail = total - LANES * (blocks - 1);
    let length = (16 * n + 8 * t) as u128;
    let shape = vec![
        count(t),
        count(t.div_ceil(LANES)),
        count(t / 2),
        F128::new((t % 2) as u64, 0),
        F128::new(length as u64, (length >> 64) as u64),
        count(blocks),
        count(tail / 2 / 17),
        count(tail / 2 % 17),
        F128::new((tail % 2) as u64, 0),
    ];
    let mut out = vec![("bind_shape", shape)];
    for block in layout.lanes.chunks(LANES) {
        let mut cells: Vec<F128> = block.iter().map(|&lane| F128::new(lane, 0)).collect();
        cells.resize(LANES, F128::ZERO);
        out.push(("bind_back", cells));
    }
    for levels in &layout.levels {
        for &c in levels {
            out.push(("bind_count", vec![count(c)]));
        }
    }
    out
}

/// What a chain and a bundle share: each child's verification, and the batch of the claims the children leave on the
/// hub's bytecode. Returns the claim the node defers.
fn verify_children<P: Prover>(
    kind: Kind,
    children: &[NodeProof],
    hints: &mut Hints,
) -> Result<DeferredBytecodeClaim, AggregateError> {
    if children.is_empty() {
        return Err(AggregateError::InvalidInput("a join has a child"));
    }
    if children.len() > MAX_RECURSIONS {
        return Err(AggregateError::InvalidInput("more than MAX_RECURSIONS children"));
    }
    hints.push("hub_head", head(kind, children.len()));

    // Nothing here verifies a child: the replay reads out of its proof the summary `gen_verify` builds the guest's
    // witness from, and fails only on a proof it cannot walk.
    let carried_points: Vec<Vec<F128>> = children.iter().map(|c| c.defer.bytecode_point.clone()).collect();
    let carried_sums = bytecode_sums::<P>(&carried_points);
    let carried: Vec<DeferredBytecodeClaim> = carried_points
        .into_iter()
        .zip(&carried_sums)
        .map(|(point, sums)| DeferredBytecodeClaim::from_sums(point, sums))
        .collect();
    let public_inputs: Vec<[F128; 2]> = children
        .iter()
        .zip(&carried)
        .map(|(child, defer)| statement_digest(&child.claim.word(), defer))
        .collect();
    let summaries = P::map_collect(children.len(), |i| {
        let pi = public_input_bytes(&public_inputs[i]);
        verifier::replay_unchecked(unified_guest().bytecode(), &pi, &children[i].proof)
    });
    let summaries: Vec<verifier::Summary> = summaries
        .into_iter()
        .collect::<Result<_, _>>()
        .map_err(|_| AggregateError::InvalidChild)?;

    // Each child's fresh claim, the one its verification raises.
    let fresh_points: Vec<Vec<F128>> = summaries
        .iter()
        .map(|summary| summary.bytecode_point.iter().copied().map(from_scalar).collect())
        .collect();
    let fresh_sums = bytecode_sums::<P>(&fresh_points);
    let kbc = unified_guest().prog.len().trailing_zeros() as usize;
    let verified = P::map_collect(children.len(), |i| gen_verify(kbc, &summaries[i]));
    drop(summaries);
    for (carried, verified) in carried.iter().zip(verified) {
        hints.push("child_defer", carried.to_words());
        hints.extend(verified?);
    }

    // Each child's fresh claim, then its carried one: the batch's order.
    let fresh =
        (fresh_points.into_iter().zip(&fresh_sums)).map(|(point, sums)| DeferredBytecodeClaim::from_sums(point, sums));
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
    Ok(defer)
}

/// A chain's claim, the claim it defers and its hints, from its children.
pub(super) fn chain_witness<P: Prover>(
    children: &[NodeProof],
) -> Result<(Claim, DeferredBytecodeClaim, Hints), AggregateError> {
    let mut hints = Hints::default();
    let defer = verify_children::<P>(Kind::Chain, children, &mut hints)?;
    let span = |child: &NodeProof| match &child.claim {
        Claim::One { program, domain, ends } => Ok((*program, *domain, *ends)),
        Claim::List(_) | Claim::Fact { .. } | Claim::Message { .. } | Claim::Batch { .. } => Err(AggregateError::InvalidInput(
            "a chain's children are of one machine each",
        )),
    };
    let (program, domain, first) = span(&children[0])?;
    let meta = [hash_to_scalars::<F128>(&program), hash_to_scalars::<F128>(&domain)];
    hints.push("chain_meta", meta.into_iter().flatten().collect());
    hints.push("chain_before", hash_to_scalars::<F128>(&first.before).to_vec());
    let mut last = first;
    for child in children {
        let (_, _, ends) = span(child)?;
        let mut after = hash_to_scalars::<F128>(&ends.after).to_vec();
        after.extend(hash_to_scalars::<F128>(&ends.inbox));
        hints.push("chain_after", after);
        last = ends;
    }
    let ends = super::Ends {
        before: first.before,
        after: last.after,
        inbox: last.inbox,
    };
    Ok((Claim::One { program, domain, ends }, defer, hints))
}

/// A bundle's claim, the claim it defers and its hints, from its children.
pub(super) fn bundle_witness<P: Prover>(
    children: &[NodeProof],
) -> Result<(Claim, DeferredBytecodeClaim, Hints), AggregateError> {
    let mut hints = Hints::default();
    let defer = verify_children::<P>(Kind::Bundle, children, &mut hints)?;
    let words: Vec<_> = children.iter().map(|child| child.claim.word()).collect();
    let mut cells: Vec<F128> = words.iter().flat_map(hash_to_scalars::<F128>).collect();
    cells.resize(2 * MAX_RECURSIONS, F128::ZERO);
    hints.push("bundle_words", cells);
    Ok((Claim::List(words), defer, hints))
}
