//! The verifier's test vectors, as one JSON file the Solidity tests read.
//!
//! Three sources, each case carrying the result the reference `lean_sphincs::verify` gives:
//!
//! - upstream's known answer, `known_answer.hex`, under its fixed seed and message;
//! - upstream's rejected cases, `known_answer_rejects.hex`: the known answer with one field changed, and with one
//!   layer's counter replaced by the first whose digits sum to one less or one more than the target, every chain
//!   opened at its digit, so that the target-sum check alone rejects it;
//! - fresh signatures under keys and messages derived from a fixed label, each also with its message changed.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, Message, PUB_KEY_SIZE, SIG_SIZE};

use crate::{Result, hex, unhex, unhex_vec};

struct Case {
    name: String,
    public_key: [u8; PUB_KEY_SIZE],
    message: Message,
    signature: Vec<u8>,
    expected: bool,
}

pub fn write(tests: &Path, out: &Path) -> Result<()> {
    let mut cases = vec![known_answer(&tests.join("known_answer.hex"))?];
    cases.extend(rejects(&tests.join("known_answer_rejects.hex"))?);
    cases.extend(fresh_cases());
    for case in &cases {
        let reference = reference_verify(&case.public_key, &case.message, &case.signature);
        if reference != case.expected {
            return Err(format!("case {} expects {}, the reference gives {reference}", case.name, case.expected));
        }
    }
    let mut json = String::from("{\n  \"cases\": [\n");
    for (i, case) in cases.iter().enumerate() {
        // Keys in alphabetical order: forge decodes a JSON object into a struct field by field in that order.
        let _ = write!(
            json,
            "    {{\"expected\": {}, \"message\": \"{}\", \"name\": \"{}\", \"publicKey\": \"{}\", \"signature\": \"{}\"}}{}\n",
            case.expected,
            hex(&case.message),
            case.name,
            hex(&case.public_key),
            hex(&case.signature),
            if i + 1 == cases.len() { "" } else { "," },
        );
    }
    json.push_str("  ]\n}\n");
    fs::write(out, json).map_err(|e| format!("writing {}: {e}", out.display()))?;
    eprintln!("pqsa: {} cases to {}", cases.len(), out.display());
    Ok(())
}

/// What the reference gives: `false` for a signature of the wrong length, as the Solidity verifier does.
fn reference_verify(pk: &[u8; PUB_KEY_SIZE], message: &Message, signature: &[u8]) -> bool {
    let Ok(bytes) = <[u8; SIG_SIZE]>::try_from(signature) else {
        return false;
    };
    lean_sphincs::verify(&LeanSphincsPublicKey::from_bytes(pk), message, &LeanSphincsSignature::from_bytes(&bytes))
}

fn read_lines(path: &Path) -> Result<Vec<String>> {
    let text = fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    Ok(text.lines().map(str::trim).filter(|line| !line.is_empty()).map(String::from).collect())
}

/// Upstream's known answer: its public key, then its signature, of the message `7i + 3` under the seed `37i + 11`.
fn known_answer(path: &Path) -> Result<Case> {
    let lines = read_lines(path)?;
    let [public_key, signature] = lines.as_slice() else {
        return Err(format!("{}: expected two lines", path.display()));
    };
    let seed = core::array::from_fn(|i| (37 * i + 11) as u8);
    let public_key = unhex::<PUB_KEY_SIZE>(public_key)?;
    if lean_sphincs::key_gen(&seed).to_bytes() != public_key {
        return Err(format!("{}: the public key is not the seed's", path.display()));
    }
    Ok(Case {
        name: "upstream/known_answer".into(),
        public_key,
        message: core::array::from_fn(|i| (7 * i + 3) as u8),
        signature: unhex_vec(signature)?,
        expected: true,
    })
}

/// Upstream's rejected cases, each line a name, a public key, a message and a signature.
fn rejects(path: &Path) -> Result<Vec<Case>> {
    read_lines(path)?
        .iter()
        .map(|line| {
            let [name, public_key, message, signature] = line.split_whitespace().collect::<Vec<_>>()[..] else {
                return Err(format!("{}: a line without four fields", path.display()));
            };
            Ok(Case {
                name: format!("upstream/reject/{name}"),
                public_key: unhex::<PUB_KEY_SIZE>(public_key)?,
                message: unhex::<MESSAGE_LEN>(message)?,
                signature: unhex_vec(signature)?,
                expected: false,
            })
        })
        .collect()
}

/// A 32-byte digest of a label and an index.
fn derive(label: &str, i: u8) -> [u8; 32] {
    let mut data = label.as_bytes().to_vec();
    data.push(i);
    keccak256::hash(&data)
}

/// A message as the account signs it: a 32-byte digest, then four zero bytes.
fn account_message(digest: [u8; 32]) -> Message {
    let mut message = [0; MESSAGE_LEN];
    message[..32].copy_from_slice(&digest);
    message
}

/// Fresh signatures under keys and messages derived from a fixed label, and each with its message changed: in its
/// digest for even indices, and in its last byte, which the account always leaves zero, for odd ones.
fn fresh_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for i in 0..6 {
        let secret = derive("pqsa vectors secret", i);
        let message = account_message(derive("pqsa vectors message", i));
        let public_key = lean_sphincs::key_gen(&secret).to_bytes();
        let signature = lean_sphincs::sign(&secret, &message).to_bytes().to_vec();
        let mut other = message;
        other[if i % 2 == 0 { 31 } else { MESSAGE_LEN - 1 }] ^= 1;
        cases.push(Case { name: format!("fresh/{i}"), public_key, message, signature: signature.clone(), expected: true });
        cases.push(Case {
            name: format!("fresh/{i}/other_message"),
            public_key,
            message: other,
            signature,
            expected: false,
        });
    }
    cases
}
