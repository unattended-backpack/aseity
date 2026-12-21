//! The 160-bit leanSPHINCS that ark/ and the coins machine sign with, leanVM's own (vendor/leanVM/crates/lean_sphincs,
//! upstream's `bindings-v0.24.0`): every case of Ark's verification vectors (ark/contracts/test/vectors/verify.json) is
//! accepted or refused here as Ark's Solidity verifier and its signer expect: upstream's known answer and accepted
//! cases, fresh signatures, the known rejects, and every single-bit mutation of a key, a message and a signature.

use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, PUB_KEY_SIZE, SIG_SIZE, verify};
use std::collections::HashMap;

fn unhex(text: &str) -> Vec<u8> {
    let text = text.strip_prefix("0x").unwrap();
    (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// A case's key, message and signature, in the vectors' field order.
type Case = [Vec<u8>; 3];

fn accepts([key, message, signature]: &Case) -> bool {
    assert_eq!((key.len(), message.len(), signature.len()), (PUB_KEY_SIZE, MESSAGE_LEN, SIG_SIZE));
    let key = LeanSphincsPublicKey::from_bytes(key.as_slice().try_into().unwrap());
    let signature = LeanSphincsSignature::from_bytes(signature.as_slice().try_into().unwrap());
    verify(&key, message.as_slice().try_into().unwrap(), &signature)
}

#[test]
fn arks_vectors_verify_here_as_they_do_in_ark() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ark/contracts/test/vectors/verify.json");
    let vectors: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 79);
    let (mut accepted, mut refused) = (0, 0);
    let mut named = HashMap::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let fields: Case = ["publicKey", "message", "signature"].map(|field| unhex(case[field].as_str().unwrap()));
        let expected = case["expected"].as_bool().unwrap();
        assert_eq!(accepts(&fields), expected, "{name}");
        if expected {
            accepted += 1
        } else {
            refused += 1
        }
        named.insert(name.to_string(), fields);
    }
    assert_eq!((accepted, refused), (29, 50));

    let mutations = vectors["mutations"].as_array().unwrap();
    assert_eq!(mutations.len(), 860);
    for mutation in mutations {
        let name = mutation["name"].as_str().unwrap();
        let mut fields = named[mutation["base"].as_str().unwrap()].clone();
        assert!(accepts(&fields), "{name}: the base case is accepted");
        let field = mutation["field"].as_u64().unwrap() as usize;
        let offset = mutation["offset"].as_u64().unwrap() as usize;
        fields[field][offset] ^= mutation["mask"].as_u64().unwrap() as u8;
        assert_eq!(accepts(&fields), mutation["expected"].as_bool().unwrap(), "{name}");
    }
}
