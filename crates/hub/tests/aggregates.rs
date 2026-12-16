//! Real aggregates at the current join, for step 7's verdict work (`docs/posted-build.md`, "Step 7"): the aggregate
//! of 1, 16 and 17 messages, each with the bytes a poster uploads (`aggregate-<n>.proof`), the node's bytes
//! (`aggregate-<n>.node`) and what the hub records of it (`aggregate-<n>.json`: the message words, the header's cells,
//! the aggregate word, the fingerprint and the length).
//!
//!     cargo test --release -p hub --test aggregates -- --ignored

use fiat_shamir_prover::merkle::hash_to_scalars;
use hub::*;
use lean_vm_core::StableProver;
use primitives::field::F192;
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::sync::LazyLock;

static CRED: LazyLock<App> = LazyLock::new(|| App::credential(STUB_FACT).expect("the stand-in credential compiles"));

const OUT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../artifacts/posted/aggregates");

fn hex(bytes: &[u8]) -> String {
    format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn message(k: u64) -> NodeProof {
    let secret = keccak256::hash(&k.to_le_bytes());
    let mut witness = CRED.fact_head();
    witness.push(("stub_secret".to_string(), vec![hash_to_scalars::<F192>(&secret).to_vec()]));
    let made = CredentialProof { program: CRED.id(), outputs: keccak256::hash_pair(&secret, &secret), proof: Vec::new() };
    let mut rng = StdRng::seed_from_u64(k);
    let (proof, _) = lean_vm_core::cpu::prove_zk(CRED.program(), &witness, made.public_input_scalars(), 1, &mut rng)
        .expect("the credential proves in zero knowledge");
    let credential = CredentialProof { proof: hub::zk_proof_bytes(&proof), ..made };
    prove_message::<StableProver>(&CRED, &credential, 3, 1, 1).expect("the message node proves").0
}

#[test]
#[ignore = "proves 34 messages and three aggregates: minutes"]
fn write_aggregates() {
    std::fs::create_dir_all(OUT).unwrap();
    for n in [1u64, 16, 17] {
        let at = std::time::Instant::now();
        let messages: Vec<NodeProof> = (0..n).map(|k| message(1000 * n + k)).collect();
        let words: Vec<Word> = messages.iter().map(|m| m.claim.word()).collect();
        let (aggregate, stats) = if n <= 16 {
            prove_bundle::<StableProver>(&messages, caps::LOG_INV_RATE).expect("the batch bundles")
        } else {
            let lists: Vec<NodeProof> = messages
                .chunks(16)
                .map(|chunk| prove_bundle::<StableProver>(chunk, 1).expect("an inner list bundles").0)
                .collect();
            prove_bundle::<StableProver>(&lists, caps::LOG_INV_RATE).expect("the batch bundles")
        };
        assert!(aggregate.verify(), "the aggregate verifies");
        assert_eq!(aggregate.claim.word(), posted::aggregate_word(&words), "the aggregate claims the hub's word");
        let limbs = |s: &verifier::E| [s.c0, s.c1, s.c2];
        let point: Vec<[u64; 3]> = aggregate.defer_point().iter().map(limbs).collect();
        let value = limbs(&aggregate.defer_value());
        // The header: each word's 24 bytes, then zeros to a whole 16-byte cell.
        let mut cells: Vec<u8> = point.iter().chain([&value]).flatten().flat_map(|limb| limb.to_le_bytes()).collect();
        cells.resize(cells.len().next_multiple_of(16), 0);
        assert_eq!(keccak256::hash(&cells), posted::header_hash(&point, value));
        let json = serde_json::json!({
            "messages": n,
            "words": words.iter().map(|w| hex(w)).collect::<Vec<_>>(),
            "word": hex(&aggregate.claim.word()),
            "header": hex(&cells),
            "header_hash": hex(&keccak256::hash(&cells)),
            "fingerprint": hex(&posted::fingerprint(&aggregate.proof)),
            "length": aggregate.proof.len(),
            "public_input": hex(&aggregate.public_input()),
        });
        std::fs::write(format!("{OUT}/aggregate-{n}.json"), serde_json::to_string_pretty(&json).unwrap()).unwrap();
        std::fs::write(format!("{OUT}/aggregate-{n}.proof"), &aggregate.proof).unwrap();
        std::fs::write(format!("{OUT}/aggregate-{n}.node"), node_bytes(&aggregate)).unwrap();
        println!(
            "aggregate of {n}: {} bytes, top {} cycles, {:.1} s",
            aggregate.proof.len(),
            stats.cycles,
            at.elapsed().as_secs_f64()
        );
    }
}

/// Valid aggregates off the frozen shape (rates 1, 2 and 3): what native verification, the caps (`check_node`) and
/// the batch node's guest each say. Writes `aggregate-1-rate<r>.{proof,json}` for the Solidity leg.
#[test]
#[ignore = "proves an aggregate at three rates and a batch node over each: a minute"]
fn aggregates_off_the_frozen_rate() {
    std::fs::create_dir_all(OUT).unwrap();
    let messages: Vec<NodeProof> = (0..1).map(|k| message(1000 + k)).collect();
    let words: Vec<Word> = messages.iter().map(|m| m.claim.word()).collect();
    for rate in [1usize, 2, 3] {
        let (aggregate, _) = prove_bundle::<StableProver>(&messages, rate).expect("the batch bundles");
        let native = aggregate.verify();
        let capped = check_node(&aggregate).map(|_| ()).map_err(|e| format!("{e:?}"));
        let _ = take_refusal();
        let guest = prove_batch::<StableProver>(&aggregate, [0x5b; 32], 1).map(|_| ()).map_err(|e| format!("{e:?}: {:?}", take_refusal()));
        println!("rate {rate}: {} bytes; native {native}; caps {capped:?}; guest {guest:?}", aggregate.proof.len());
        let limbs = |s: &verifier::E| [s.c0, s.c1, s.c2];
        let point: Vec<[u64; 3]> = aggregate.defer_point().iter().map(limbs).collect();
        let value = limbs(&aggregate.defer_value());
        // The header: each word's 24 bytes, then zeros to a whole 16-byte cell.
        let mut cells: Vec<u8> = point.iter().chain([&value]).flatten().flat_map(|limb| limb.to_le_bytes()).collect();
        cells.resize(cells.len().next_multiple_of(16), 0);
        let json = serde_json::json!({
            "messages": 1, "rate": rate,
            "words": words.iter().map(|w| hex(w)).collect::<Vec<_>>(),
            "word": hex(&aggregate.claim.word()), "header": hex(&cells),
            "public_input": hex(&aggregate.public_input()), "length": aggregate.proof.len(),
            "native": native, "caps": capped.is_ok(), "guest": guest.is_ok(),
        });
        std::fs::write(format!("{OUT}/aggregate-1-rate{rate}.json"), serde_json::to_string_pretty(&json).unwrap()).unwrap();
        std::fs::write(format!("{OUT}/aggregate-1-rate{rate}.proof"), &aggregate.proof).unwrap();
    }
}
