//! The message node (`docs/posted-standard.md`, "Message word") on a stand-in credential program: a zero-knowledge
//! credential becomes a node that claims the message word for a machine and a kind; a batch of them bundles to the
//! canonical aggregate word the hub computes; and the node refuses a fact program's proof, a credential under the fact
//! tag, and a plain proof.

use fiat_shamir_prover::merkle::hash_to_scalars;
use hub::posted::{aggregate_word, message_word_of};
use hub::*;
use lean_vm_core::StableProver;
use primitives::field::F192;
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::sync::LazyLock;

static CRED: LazyLock<App> = LazyLock::new(|| App::credential(STUB_FACT).expect("the stand-in credential compiles"));
static FACTS: LazyLock<App> = LazyLock::new(|| App::fact(STUB_FACT).expect("the stand-in fact program compiles"));

/// The stand-in's "outputs' hash": the hash of a secret with itself.
fn outputs_of(secret: &Word) -> Word {
    keccak256::hash_pair(secret, secret)
}

fn credential(app: &App, secret: &Word, seed: u64) -> CredentialProof {
    let mut witness = app.fact_head();
    witness.push(("stub_secret".to_string(), vec![hash_to_scalars::<F192>(secret).to_vec()]));
    let made = CredentialProof { program: app.id(), outputs: outputs_of(secret), proof: Vec::new() };
    let mut rng = StdRng::seed_from_u64(seed);
    let (proof, _) = lean_vm_core::cpu::prove_zk(app.program(), &witness, made.public_input_scalars(), 1, &mut rng)
        .expect("the credential proves in zero knowledge");
    CredentialProof { proof: hub::zk_proof_bytes(&proof), ..made }
}

fn message(proof: &CredentialProof, machine: u64, kind: u64) -> NodeProof {
    let at = std::time::Instant::now();
    let (node, stats) = prove_message::<StableProver>(&CRED, proof, machine, kind, 1).expect("the message node proves");
    println!("message node: {} cycles, {} bytes, {:.2} s", stats.cycles, node.proof.len(), at.elapsed().as_secs_f64());
    node
}

#[test]
fn a_credential_is_a_message_and_a_batch_bundles_to_the_hubs_word() {
    println!("stand-in credential program: {} pages", CRED.pages());
    assert_ne!(CRED.id(), FACTS.id(), "the credential's wrapper makes it another program");
    let proofs: Vec<CredentialProof> = (0..17u8).map(|k| credential(&CRED, &[k + 1; 32], u64::from(k))).collect();
    assert!(proofs[0].verify(&CRED));
    let nodes: Vec<NodeProof> = proofs.iter().enumerate().map(|(k, p)| message(p, 3 + (k as u64 % 2), 1)).collect();
    for (k, node) in nodes.iter().enumerate() {
        assert!(node.verify());
        let word = message_word_of(3 + (k as u64 % 2), 1, &CRED.id(), &outputs_of(&[k as u8 + 1; 32]));
        assert_eq!(node.claim.word(), word);
        assert_eq!(node_of(&node_bytes(node)).map(|n| n.claim), Some(node.claim.clone()), "the node's bytes read back");
    }
    // A batch of one, and of seventeen: the canonical tree's top, the aggregate word the hub computes.
    let words: Vec<Word> = nodes.iter().map(|n| n.claim.word()).collect();
    let (one, _) = prove_bundle::<StableProver>(&nodes[..1], 1).expect("a batch of one bundles");
    assert_eq!(one.claim.word(), aggregate_word(&words[..1]));
    let (first, _) = prove_bundle::<StableProver>(&nodes[..16], 1).expect("sixteen bundle");
    let (last, _) = prove_bundle::<StableProver>(&nodes[16..], 1).expect("one more bundles");
    let (top, _) = prove_bundle::<StableProver>(&[first, last], 1).expect("the lists bundle");
    assert!(top.verify());
    assert_eq!(top.claim.word(), aggregate_word(&words));
}

#[test]
fn the_message_node_takes_only_a_credentials_zero_knowledge_proof() {
    let good = credential(&CRED, &[9; 32], 1);
    // A fact program's proof of the same "outputs": refused, the program is no credential program.
    let mut witness = FACTS.fact_head();
    witness.push(("stub_secret".to_string(), vec![hash_to_scalars::<F192>(&[9; 32]).to_vec()]));
    let fact = FactProof { program: FACTS.id(), fact: outputs_of(&[9; 32]), zk: true, proof: Vec::new() };
    let mut rng = StdRng::seed_from_u64(2);
    let (proof, _) = lean_vm_core::cpu::prove_zk(FACTS.program(), &witness, fact.public_input_scalars(), 1, &mut rng)
        .expect("the fact proves");
    let posing = CredentialProof { program: FACTS.id(), outputs: fact.fact, proof: hub::zk_proof_bytes(&proof) };
    assert!(prove_message::<StableProver>(&FACTS, &posing, 3, 1, 1).is_err());
    // The fact program's proof claimed of the credential program: its tag is the fact's, so it does not verify.
    let posing = CredentialProof { program: CRED.id(), outputs: fact.fact, proof: hub::zk_proof_bytes(&proof) };
    assert!(matches!(prove_message::<StableProver>(&CRED, &posing, 3, 1, 1), Err(HubError::InvalidChild)));
    // A credential's proof taken as a fact: the fact node refuses it.
    let as_fact = FactProof { program: CRED.id(), fact: good.outputs, zk: true, proof: good.proof.clone() };
    assert!(prove_fact::<StableProver>(&CRED, &as_fact, 1).is_err());
    // Another machine's or kind's word is another word.
    let node = message(&good, 3, 1);
    assert_ne!(node.claim.word(), message_word_of(4, 1, &CRED.id(), &good.outputs));
    assert_ne!(node.claim.word(), message_word_of(3, 2, &CRED.id(), &good.outputs));
}
