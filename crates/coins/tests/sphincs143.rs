//! The 143-bit leanSPHINCS that ark/ and the coins machine sign with, leanVM's own (vendor/leanVM/crates/lean_sphincs,
//! upstream's 144b-signatures): every case of Ark's verification vectors (ark/contracts/test/vectors/verify.json) is accepted or
//! refused here as Ark's Solidity verifier and its signer expect. Upstream's known answer and its tampers, and fresh
//! signatures with another message.

use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, PUB_KEY_SIZE, SIG_SIZE, verify};

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let text = text.strip_prefix("0x").unwrap();
    assert_eq!(text.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn arks_vectors_verify_here_as_they_do_in_ark() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ark/contracts/test/vectors/verify.json");
    let vectors: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 34);
    let (mut accepted, mut refused) = (0, 0);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let key = LeanSphincsPublicKey::from_bytes(&unhex::<PUB_KEY_SIZE>(case["publicKey"].as_str().unwrap()));
        let message = unhex::<MESSAGE_LEN>(case["message"].as_str().unwrap());
        let signature = LeanSphincsSignature::from_bytes(&unhex::<SIG_SIZE>(case["signature"].as_str().unwrap()));
        let expected = case["expected"].as_bool().unwrap();
        assert_eq!(verify(&key, &message, &signature), expected, "{name}");
        if expected {
            accepted += 1
        } else {
            refused += 1
        }
    }
    assert_eq!((accepted, refused), (7, 27));
}
