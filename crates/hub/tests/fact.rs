//! The fact node on a stand-in fact program: a plain proof and a zero-knowledge proof of a fact each become a node
//! that claims the fact for the program's id, bundle beside any machine's node and root; and the node refuses a proof
//! of another program, another fact, a machine's leaf, and the plain lift refuses a fact's proof.

use fiat_shamir_prover::merkle::hash_to_scalars;
use hub::*;
use lean_vm_core::StableProver;
use primitives::field::F192;
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::sync::LazyLock;

const SECRET: Word = [0x3c; 32];

static FACTS: LazyLock<App> = LazyLock::new(|| App::fact(STUB_FACT).expect("the stand-in fact program compiles"));
/// The same program but for one row: another program, of another id.
static OTHER: LazyLock<App> = LazyLock::new(|| {
    let source = STUB_FACT.replace(
        "    keccak(secret, secret, out[0:2])",
        "    keccak(secret, secret, out[0:2])\n    x = secret[0] + secret[1]\n    assert x == secret[0] + secret[1]",
    );
    App::fact(&source).expect("the other stand-in compiles")
});
static STUB: LazyLock<App> = LazyLock::new(|| App::new(STUB_LEAF).expect("the stand-in compiles"));

fn fact_of(secret: &Word) -> Word {
    keccak256::hash_pair(secret, secret)
}

fn own(secret: &Word) -> Witness {
    vec![("stub_secret".to_string(), vec![<[verifier::E; 2]>::from(verifier::Digest(*secret).halves()).to_vec()])]
}

fn plain(app: &App, secret: &Word) -> FactProof {
    let at = std::time::Instant::now();
    let (proof, stats) = app.prove_fact::<StableProver>(fact_of(secret), own(secret), 1).expect("the fact proves");
    println!("plain fact proof: {} cycles, {} bytes, {:.2} s", stats.cycles, proof.proof.len(), at.elapsed().as_secs_f64());
    proof
}

/// A zero-knowledge proof of `app` stating the fact of `secret`, told it is `head_of`.
fn zk(app: &App, head_of: &App, secret: &Word) -> FactProof {
    let mut witness = head_of.fact_head();
    witness.push(("stub_secret".to_string(), vec![hash_to_scalars::<F192>(secret).to_vec()]));
    let made = FactProof { program: head_of.id(), fact: fact_of(secret), zk: true, proof: Vec::new() };
    let mut rng = StdRng::seed_from_u64(7);
    let at = std::time::Instant::now();
    let (proof, _) = hub::prove_app_zk(app.program(), &witness, made.public_input_scalars(), 1, &mut rng)
        .expect("the fact proves in zero knowledge");
    println!("zero-knowledge fact proof: {} bytes, {:.2} s", proof.len(), at.elapsed().as_secs_f64());
    FactProof { proof, ..made }
}

fn node(app: &App, proof: &FactProof) -> NodeProof {
    let at = std::time::Instant::now();
    let (node, stats) = prove_fact::<StableProver>(app, proof, 1).expect("the fact node proves");
    println!(
        "fact node ({}): {} cycles, proof {} bytes, {:.2} s",
        if proof.zk { "zero-knowledge" } else { "plain" },
        stats.cycles,
        node.proof.len(),
        at.elapsed().as_secs_f64()
    );
    node
}

#[test]
fn a_plain_fact_and_a_zero_knowledge_fact_root_beside_a_machine() {
    println!("stand-in fact program: {} pages", FACTS.pages());
    let open = plain(&FACTS, &SECRET);
    assert!(open.verify(&FACTS));
    let hidden = zk(&FACTS, &FACTS, &[0x3d; 32]);
    assert!(hidden.verify(&FACTS));
    let a = node(&FACTS, &open);
    let b = node(&FACTS, &hidden);
    assert!(a.verify() && b.verify());
    assert_eq!(a.claim.word(), word_fact(&FACTS.id(), &fact_of(&SECRET)));
    assert_eq!(a.claim, Claim::Fact { program: FACTS.id(), fact: fact_of(&SECRET) });
    // Beside a machine's lift, in one bundle, rooted.
    let before = [0x11; 32];
    let after = keccak256::hash_pair(&before, &before);
    let ledger = aseity::Ledger::default();
    let ends = Ends::of(&before, &ledger, &after, &ledger);
    let witness = vec![("stub_before".to_string(), vec![<[verifier::E; 2]>::from(verifier::Digest(before).halves()).to_vec()]), ("as_ledger".to_string(), vec![aseity::Ledger::default().cells()])];
    let (leaf, _) = STUB.prove_leaf::<StableProver>(&[0x5a; 32], ends, witness, 1).expect("a leaf proves");
    let (lift, _) = prove_lift::<StableProver>(&STUB, &leaf, 1).expect("a lift proves");
    let (bundle, _) = prove_bundle::<StableProver>(&[lift.clone(), a.clone(), b.clone()], 1).expect("the bundle proves");
    let (root, _) = prove_root_bundle(&[bundle], 1, 1).expect("the root proves");
    root.verify(&commitment(1)).expect("the root verifies");
    assert_eq!(root.words, vec![word_list(&[lift.claim.word(), a.claim.word(), b.claim.word()])]);
}

#[test]
fn a_fact_node_refuses_a_proof_of_another_program() {
    // The other program, told it is the stand-in, states the same fact: its proof publishes the very word, and only
    // the rows tell it apart. Plain and in zero knowledge.
    let mut forged = OTHER.prove_fact::<StableProver>(fact_of(&SECRET), own(&SECRET), 1).expect("the other proves").0;
    assert_ne!(forged.program, FACTS.id());
    // Re-made under the stand-in's id: the program is told an id it cannot check.
    forged = {
        let made = FactProof { program: FACTS.id(), fact: fact_of(&SECRET), zk: false, proof: Vec::new() };
        let mut hints: Witness = vec![("app_head".to_string(), vec![<[verifier::E; 2]>::from(verifier::Digest(FACTS.id()).halves()).to_vec()])];
        hints.extend(own(&SECRET));
        let input = made.public_input_scalars().map(|x| lean_vm_core::cpu::to_scalar(&x));
        let (proof, _) = <StableProver as isa::Prover>::prove(OTHER.program(), &hints, input, 1).expect("the forgery proves");
        FactProof { proof, ..made }
    };
    assert!(!forged.verify(&FACTS));
    assert!(prove_fact_as::<StableProver>(&FACTS, &OTHER, &forged, 1, |_| {}).is_err());
    let why = last_refusal().expect("the node ran and was refused");
    assert!(why.contains("app_evaluate"), "{why}");
    let hidden = zk(&OTHER, &FACTS, &SECRET);
    assert!(prove_fact_as::<StableProver>(&FACTS, &OTHER, &hidden, 1, |_| {}).is_err());
    let why = last_refusal().expect("the node ran and was refused");
    assert!(why.contains("app_evaluate"), "{why}");
}

#[test]
fn a_fact_node_refuses_another_fact() {
    let open = plain(&FACTS, &SECRET);
    let mut wrong = open.clone();
    wrong.fact = fact_of(&[0x3e; 32]);
    assert!(matches!(prove_fact::<StableProver>(&FACTS, &wrong, 1), Err(HubError::InvalidChild)));
    // Driven past the host's check, the guest refuses: the word it rebuilds is not what the proof was made under.
    let refused = prove_fact_as::<StableProver>(&FACTS, &FACTS, &open, 1, |hints| {
        let head = hints.entry_mut("lift_head", 0);
        head[1] = F192::new(head[1].c0 ^ 1, head[1].c1, 0);
    });
    assert!(refused.is_err());
    let why = last_refusal().expect("the node ran and was refused");
    println!("another fact: {why}");
    assert!(!why.contains("app_evaluate"), "refused at the word, before the rows: {why}");
}

#[test]
fn a_leaf_is_no_fact_and_a_fact_is_no_leaf() {
    let before = [0x11; 32];
    let after = keccak256::hash_pair(&before, &before);
    let ledger = aseity::Ledger::default();
    let ends = Ends::of(&before, &ledger, &after, &ledger);
    let witness = vec![("stub_before".to_string(), vec![<[verifier::E; 2]>::from(verifier::Digest(before).halves()).to_vec()]), ("as_ledger".to_string(), vec![aseity::Ledger::default().cells()])];
    let (leaf, _) = STUB.prove_leaf::<StableProver>(&[0x5a; 32], ends, witness, 1).expect("a leaf proves");
    // A machine's leaf handed to the fact node as a fact of its program.
    let posing = FactProof { program: STUB.id(), fact: leaf.ends.after, zk: false, proof: leaf.proof.clone() };
    assert!(matches!(prove_fact::<StableProver>(&STUB, &posing, 1), Err(HubError::InvalidInput(_))));
    // Past the host's check the proof does not even replay: it was made under the leaf's word, and the fact node
    // would hold it to the fact's, whose tag no leaf's word has.
    assert!(matches!(prove_fact_as::<StableProver>(&STUB, &STUB, &posing, 1, |_| {}), Err(HubError::InvalidChild)));
    // A fact's proof handed to the plain lift as a leaf of its program.
    let open = plain(&FACTS, &SECRET);
    let posing = LeafProof { program: FACTS.id(), domain: [0x5a; 32], ends, proof: open.proof.clone() };
    assert!(prove_lift_as::<StableProver>(&FACTS, &FACTS, &posing, 1, |_| {}).is_err());
    match last_refusal() {
        Some(why) => println!("a fact as a leaf, refused by the guest: {why}"),
        None => println!("a fact as a leaf, refused by the host: it does not replay under a leaf's word"),
    }
}

/// No app proof the hub cannot take is made: a zero-knowledge proof at another rate is of another shape than the
/// hub's (`ZK_SHAPES`), and `prove_app_zk` refuses it before proving.
#[test]
fn a_zero_knowledge_proof_of_another_shape_is_not_made() {
    let mut witness = FACTS.fact_head();
    witness.push(("stub_secret".to_string(), vec![hash_to_scalars::<F192>(&SECRET).to_vec()]));
    let made = FactProof { program: FACTS.id(), fact: fact_of(&SECRET), zk: true, proof: Vec::new() };
    let shape = zk_shape(FACTS.program(), &witness, made.public_input_scalars(), 1).expect("the fact runs");
    assert!(ZK_SHAPES.contains(&shape), "at rate 1 the stand-in's shape {shape:?} is the hub's");
    let mut rng = StdRng::seed_from_u64(9);
    match prove_app_zk(FACTS.program(), &witness, made.public_input_scalars(), 2, &mut rng) {
        Err(ZkProveError::Shape(refused)) => assert_eq!(refused, (shape.0, 2)),
        other => panic!("a proof at rate 2 is refused for its shape, not {:?}", other.map(|(p, _)| p.len())),
    }
}
