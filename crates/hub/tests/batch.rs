//! The batch node (`docs/posted-standard.md`, "Batch fact"; `guests/binding.py`): it verifies an aggregate, holds
//! the bytes it verified to their upload fingerprint, and states the batch fact; and it refuses to bind any other
//! bytes, length or count than the proof's.

use fiat_shamir_prover::merkle::hash_to_scalars;
use hub::posted::{batch_fact, fingerprint};
use hub::*;
use lean_vm_core::StableProver;
use primitives::field::F192;
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::sync::LazyLock;

static CRED: LazyLock<App> = LazyLock::new(|| App::credential(STUB_FACT).expect("the stand-in credential compiles"));

fn credential(secret: &Word, seed: u64) -> CredentialProof {
    let mut witness = CRED.fact_head();
    witness.push(("stub_secret".to_string(), vec![hash_to_scalars::<F192>(secret).to_vec()]));
    let made = CredentialProof { program: CRED.id(), outputs: keccak256::hash_pair(secret, secret), proof: Vec::new() };
    let mut rng = StdRng::seed_from_u64(seed);
    let (proof, _) = lean_vm_core::cpu::prove_zk(CRED.program(), &witness, made.public_input_scalars(), 1, &mut rng)
        .expect("the credential proves in zero knowledge");
    CredentialProof { proof: hub::zk_proof_bytes(&proof), ..made }
}

/// An aggregate of `n` messages at the posted rate.
fn aggregate(n: u8) -> NodeProof {
    let nodes: Vec<NodeProof> = (0..n)
        .map(|k| {
            let proof = credential(&[k + 1; 32], u64::from(k));
            prove_message::<StableProver>(&CRED, &proof, 3, 1, 1).expect("the message node proves").0
        })
        .collect();
    prove_bundle::<StableProver>(&nodes, caps::LOG_INV_RATE).expect("the batch bundles").0
}

const BATCH: Word = [0x5b; 32];

#[test]
fn a_batch_node_binds_the_aggregates_bytes() {
    let agg = aggregate(2);
    let at = std::time::Instant::now();
    let (node, stats) = prove_batch::<StableProver>(&agg, BATCH, 1).expect("the batch node proves");
    println!(
        "batch node over {} aggregate bytes: {} cycles, {} bytes, {:.2} s",
        agg.proof.len(),
        stats.cycles,
        node.proof.len(),
        at.elapsed().as_secs_f64()
    );
    assert!(node.verify());
    let Claim::Batch { batch, upload, header, word } = node.claim.clone() else { panic!("a batch claim") };
    assert_eq!((batch, upload, word), (BATCH, fingerprint(&agg.proof), agg.claim.word()));
    assert_eq!(node.claim.word(), batch_fact(&batch, &upload, &header, &word));
    assert_eq!(node_of(&node_bytes(&node)).map(|n| n.claim), Some(node.claim.clone()), "the node's bytes read back");
}

#[test]
fn a_batch_node_binds_nothing_else() {
    let agg = aggregate(1);
    let (honest, _) = prove_batch::<StableProver>(&agg, BATCH, 1).expect("the honest batch node proves");
    assert!(honest.verify());
    let refused = |name: &str, forge: &dyn Fn(&mut Hints)| {
        let result = prove_batch_forged::<StableProver>(&agg, BATCH, 1, forge);
        assert!(result.is_err(), "{name}: the batch node proved");
        let why = last_refusal().unwrap_or_default();
        assert!(why.contains("(in bind_"), "{name}: refused elsewhere than the binding: {why}");
    };
    refused("a lane of the back changed", &|h| {
        let lane = &mut h.entry_mut("bind_back", 0)[3];
        *lane += F192::ONE;
    });
    refused("a lane of the back's last row changed", &|h| {
        let n = h.stream_mut("bind_back").len();
        let lane = &mut h.entry_mut("bind_back", n - 1)[0];
        *lane += F192::ONE;
    });
    refused("a length eight bytes longer", &|h| {
        let length = &mut h.entry_mut("bind_shape", 0)[4];
        *length += F192::new(8, 0, 0);
    });
    refused("a level's count one more", &|h| {
        let count = &mut h.entry_mut("bind_count", 0)[0];
        *count *= F192::from(primitives::field::g_pow(1));
    });
}

/// A batch node over `agg`: proved, verified, its fingerprint the bytes', with its cycles and shape printed.
fn bound(name: &str, agg: &NodeProof) -> NodeProof {
    let at = std::time::Instant::now();
    let (node, stats) = prove_batch::<StableProver>(agg, BATCH, 1).expect("the batch node proves");
    let shape = shape_of(&agg.proof).expect("the aggregate has a shape");
    println!(
        "{name}: aggregate {} bytes (stack log {}, rows {:?}); batch node {} cycles, {} bytes, {:.2} s",
        agg.proof.len(),
        shape.stack_log,
        shape.table_rows,
        stats.cycles,
        node.proof.len(),
        at.elapsed().as_secs_f64()
    );
    assert!(node.verify());
    let Claim::Batch { upload, .. } = &node.claim else { panic!("a batch claim") };
    assert_eq!(*upload, fingerprint(&agg.proof), "{name}: U is the bytes' fingerprint");
    node
}

#[test]
fn a_batch_node_binds_wider_aggregates_and_stands_in_a_root() {
    let nodes: Vec<NodeProof> = (0..17u8)
        .map(|k| {
            let proof = credential(&[k + 1; 32], u64::from(k));
            prove_message::<StableProver>(&CRED, &proof, 3, 1, 1).expect("the message node proves").0
        })
        .collect();
    let rate = caps::LOG_INV_RATE;
    let (sixteen, _) = prove_bundle::<StableProver>(&nodes[..16], rate).expect("sixteen bundle");
    let (last, _) = prove_bundle::<StableProver>(&nodes[16..], rate).expect("one more bundles");
    let (top, _) = prove_bundle::<StableProver>(&[sixteen.clone(), last], rate).expect("the lists bundle");
    check_node(&top).expect("the two-level aggregate is inside the caps");
    bound("sixteen messages", &sixteen);
    let node = bound("seventeen messages, two levels", &top);
    // The batch node as a child: a bundle of it verifies, and its word is the batch fact the hub reads for the leaf.
    let (root, _) = prove_bundle::<StableProver>(std::slice::from_ref(&node), 1).expect("a bundle of the batch node");
    assert!(root.verify());
    assert_eq!(root.claim, Claim::List(vec![node.claim.word()]));
}

