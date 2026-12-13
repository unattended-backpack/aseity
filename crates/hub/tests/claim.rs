//! The claim lift on a stand-in app whose leaves name a claim: a leaf naming a claim lifts beside the zero-knowledge
//! proof that makes it, chains and bundles like any lift, and the node refuses a proof of another program, a leaf
//! under the plain lift, and a proof of another claim.

use hub::*;
use lean_vm_core::StableProver;
use fiat_shamir_prover::merkle::hash_to_scalars;
use primitives::field::F128;
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::sync::LazyLock;

const DOMAIN: Word = [0x5a; 32];
const SECRET: Word = [0x3c; 32];

static STUB: LazyLock<App> =
    LazyLock::new(|| App::with_upstream_claims("", STUB_CLAIM_LEAF, &[]).expect("the stand-in compiles"));
/// The same app but for one row: another program, of another id.
static OTHER: LazyLock<App> = LazyLock::new(|| {
    let leaf = STUB_CLAIM_LEAF.replace("    keccak(secret, [dom_0, dom_1], out[0:2])", "    keccak(secret, [dom_0, dom_1], out[0:2])\n    x = secret[0] + secret[1]\n    assert x == secret[0] + secret[1]");
    App::with_upstream_claims("", &leaf, &[]).expect("the other stand-in compiles")
});

fn cells(word: &Word) -> Vec<verifier::E> {
    <[verifier::E; 2]>::from(verifier::Digest(*word).halves()).to_vec()
}

fn claim_of(secret: &Word, domain: &Word) -> Word {
    keccak256::hash_pair(secret, domain)
}

/// A zero-knowledge proof of `app` in its claim mode, told `secret`, under the head of `head_of` (the program cannot
/// check the id it is told).
fn claim_proof(app: &App, head_of: &App, secret: &Word, domain: &Word) -> ClaimProof {
    let mut witness = head_of.claim_head(domain);
    witness.push(("stub_secret".to_string(), vec![hash_to_scalars::<F128>(secret).to_vec()]));
    let made = ClaimProof {
        program: head_of.id(),
        claim: claim_of(secret, domain),
        proof: Vec::new(),
    };
    let mut rng = StdRng::seed_from_u64(7);
    let (proof, _) = lean_vm_core::cpu::prove_zk(app.program(), &witness, made.public_input_scalars(), 1, &mut rng)
        .expect("the claim proves");
    ClaimProof { proof, ..made }
}

/// A leaf from `before` to the claim, naming it if `named`.
fn leaf(app: &App, before: Word, claim: Word, named: bool) -> LeafProof {
    let ledger = aseity::Ledger::default();
    let ends = Ends::of(&before, &ledger, &claim, &ledger);
    let witness = vec![
        ("as_ledger".to_string(), vec![aseity::Ledger::default().cells()]),
        ("stub_before".to_string(), vec![cells(&before)]),
        ("stub_claim".to_string(), vec![cells(&claim)]),
        ("stub_named".to_string(), vec![vec![verifier::E::new(u64::from(named), 0)]]),
    ];
    app.prove_claim_leaf::<StableProver>(&DOMAIN, ends, named.then_some(claim), witness, 1).expect("a leaf proves").0
}

#[test]
fn a_leaf_lifts_beside_its_claims_proof_and_settles_in_a_root() {
    let proof = claim_proof(&STUB, &STUB, &SECRET, &DOMAIN);
    assert!(proof.verify(&STUB));
    let named = leaf(&STUB, [1; 32], proof.claim, true);
    let started = std::time::Instant::now();
    let (node, stats) = prove_claim_lift::<StableProver>(&STUB, &named, &proof, 1).expect("the claim lift proves");
    println!(
        "claim lift: {} cycles, proof {} bytes, {:.2} s",
        stats.cycles,
        node.proof.len(),
        started.elapsed().as_secs_f64()
    );
    assert!(node.verify());
    assert_eq!(node.claim.word(), named.word());
    // A leaf that names nothing lifts plainly, and chains after the claim lift.
    let plain = leaf(&STUB, proof.claim, [9; 32], false);
    let (next, _) = prove_lift::<StableProver>(&STUB, &plain, 1).expect("a plain leaf lifts");
    let (chained, _) = prove_chain::<StableProver>(&[node, next], 1).expect("the two chain");
    assert!(chained.verify());
    let (root, _) = prove_root_bundle(&[chained], 1, 1).expect("a root proves");
    assert!(root.verify(&commitment(1)).is_ok());
}

#[test]
fn the_claim_lift_refuses_a_proof_of_another_program() {
    // The other program, told it is the stand-in, makes the same claim: its proof publishes the very word the leaf
    // names, and only the rows tell it apart.
    let forged = claim_proof(&OTHER, &STUB, &SECRET, &DOMAIN);
    let named = leaf(&STUB, [1; 32], forged.claim, true);
    let refused = prove_claim_lift_as::<StableProver>(&STUB, &STUB, &OTHER, &named, &forged, 1, |_| {});
    assert!(refused.is_err());
    let why = last_refusal().expect("the node ran and was refused");
    assert!(why.contains("app_evaluate"), "{why}");
}

#[test]
fn a_leaf_that_names_a_claim_lifts_only_beside_its_proof() {
    let proof = claim_proof(&STUB, &STUB, &SECRET, &DOMAIN);
    let named = leaf(&STUB, [1; 32], proof.claim, true);
    assert!(matches!(prove_lift::<StableProver>(&STUB, &named, 1), Err(HubError::InvalidInput(_))));
    // Driven past the host's check, the plain lift's guest refuses it: the word it rebuilds is not what the leaf
    // published.
    assert!(prove_lift_as::<StableProver>(&STUB, &STUB, &named, 1, |_| {}).is_err());
    let why = last_refusal().expect("the node ran and was refused");
    assert!(!why.is_empty());
    // And a claim lift refuses a proof of another claim.
    let other = claim_proof(&STUB, &STUB, &[0x3d; 32], &DOMAIN);
    assert!(matches!(
        prove_claim_lift::<StableProver>(&STUB, &named, &other, 1),
        Err(HubError::InvalidInput(_))
    ));
    let mut misnamed = named.clone();
    misnamed.claim = Some(other.claim);
    assert!(prove_claim_lift_as::<StableProver>(&STUB, &STUB, &STUB, &misnamed, &other, 1, |_| {}).is_err());
}

#[test]
fn a_claim_is_of_its_machine() {
    // A proof made on another machine makes another claim: the domain is in it.
    let elsewhere = claim_proof(&STUB, &STUB, &SECRET, &[0x77; 32]);
    let here = claim_proof(&STUB, &STUB, &SECRET, &DOMAIN);
    assert_ne!(elsewhere.claim, here.claim);
}
