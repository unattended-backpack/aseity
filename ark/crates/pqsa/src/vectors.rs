//! The verifier's test vectors, as one JSON file the Solidity tests read.
//!
//! Every case carries the result the reference `lean_sphincs::verify` gives, which the writer computes and checks. The
//! cases, each a public key, a message and a signature:
//!
//! - upstream's known answer, `known_answer.hex`, under its fixed seed and message;
//! - upstream's rejected cases, `known_answer_rejects.hex`: the known answer with one field changed, and with one
//!   layer's counter replaced by the first whose digits sum to one less or one more than the target, every chain
//!   opened at its digit, so that the target-sum check alone rejects it;
//! - the reference implementation's known answers, `reference.hex`: accepted signatures (a second counter, the counter
//!   0xfedcc9c1, top leaves outside the kept subtree) and rejected ones (each layer's digit sum off the target, a root
//!   off by one bit);
//! - fresh signatures under keys derived from a fixed label, of the account's messages (a digest, then eight zero
//!   bytes) and of arbitrary 40-byte messages, and one signature under a key whose halves are crossed with another's.
//!
//! The mutations, each a case with one bit of one field flipped, by name, field (0 the public key, 1 the message, 2
//! the signature), offset and mask: on two fresh signatures, every byte of the public key and of the message, a bit of
//! every 20-byte value of the signature (the randomizer, each FORS secret and path node, each layer's chain values and
//! path nodes), and every byte of each layer's counter.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use lean_sphincs::internals::{
    COUNTER_LEN, FORS_HEIGHT, FORS_OPENING_SIZE, FORS_TREES, LAYER_HEIGHTS, LAYERS, N, V, layer_sig_size,
};
use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, Message, PUB_KEY_SIZE, SIG_SIZE};

use crate::{Result, hex, unhex, unhex_vec};

struct Case {
    name: String,
    public_key: [u8; PUB_KEY_SIZE],
    message: Message,
    signature: Vec<u8>,
    expected: bool,
}

struct Mutation {
    name: String,
    base: String,
    field: usize,
    offset: usize,
    mask: u8,
    expected: bool,
}

/// The cases whose signatures the mutations change: an account's message, and an arbitrary one.
const MUTATED: [&str; 2] = ["fresh/0/0", "fresh/1/1"];

pub fn write(tests: &Path, out: &Path) -> Result<()> {
    let mut cases = vec![known_answer(&tests.join("known_answer.hex"))?];
    cases.extend(rejects(&tests.join("known_answer_rejects.hex"))?);
    cases.extend(reference(&tests.join("reference.hex"))?);
    cases.extend(fresh_cases());
    for case in &cases {
        let reference = reference_verify(&case.public_key, &case.message, &case.signature);
        if reference != case.expected {
            return Err(format!("case {} expects {}, the reference gives {reference}", case.name, case.expected));
        }
    }
    let mutations = MUTATED
        .iter()
        .map(|name| cases.iter().find(|c| c.name == *name).map(mutations).ok_or(format!("no case {name}")))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let mut json = String::from("{\n  \"cases\": [\n");
    for (i, case) in cases.iter().enumerate() {
        // Keys in alphabetical order: forge decodes a JSON object into a struct field by field in that order.
        let _ = writeln!(
            json,
            "    {{\"expected\": {}, \"message\": \"{}\", \"name\": \"{}\", \"publicKey\": \"{}\", \"signature\": \"{}\"}}{}",
            case.expected,
            hex(&case.message),
            case.name,
            hex(&case.public_key),
            hex(&case.signature),
            if i + 1 == cases.len() { "" } else { "," },
        );
    }
    json.push_str("  ],\n  \"mutations\": [\n");
    for (i, m) in mutations.iter().enumerate() {
        let _ = writeln!(
            json,
            "    {{\"base\": \"{}\", \"expected\": {}, \"field\": {}, \"mask\": {}, \"name\": \"{}\", \"offset\": {}}}{}",
            m.base,
            m.expected,
            m.field,
            m.mask,
            m.name,
            m.offset,
            if i + 1 == mutations.len() { "" } else { "," },
        );
    }
    json.push_str("  ]\n}\n");
    fs::write(out, json).map_err(|e| format!("writing {}: {e}", out.display()))?;
    let accepted = cases.iter().filter(|c| c.expected).count();
    eprintln!(
        "pqsa: {} cases ({accepted} accepted) and {} mutations ({} accepted) to {}",
        cases.len(),
        mutations.len(),
        mutations.iter().filter(|m| m.expected).count(),
        out.display()
    );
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

/// The reference implementation's known answers: each line a name, a verdict, then a public key, a message and a
/// signature in hex, or `@base`, an earlier line, and each field's changed bytes as `offset:hex` runs (`-` for none),
/// as the crate's own test reads them (`src/reference.rs`).
fn reference(path: &Path) -> Result<Vec<Case>> {
    let mut fields: Vec<(String, [Vec<u8>; 3])> = Vec::new();
    let mut cases = Vec::new();
    for line in read_lines(path)?.iter().filter(|line| !line.starts_with('#')) {
        let p: Vec<&str> = line.split(' ').collect();
        if p.len() < 5 {
            return Err(format!("{}: a line of {} fields", path.display(), p.len()));
        }
        let these = match p[2].strip_prefix('@') {
            None => [unhex_vec(p[2])?, unhex_vec(p[3])?, unhex_vec(p[4])?],
            Some(base) => {
                let mut these = fields
                    .iter()
                    .find(|(name, _)| name == base)
                    .ok_or(format!("{}: no base {base}", path.display()))?
                    .1
                    .clone();
                for (field, patch) in these.iter_mut().zip(&p[3..]).filter(|(_, patch)| **patch != "-") {
                    for run in patch.split(',') {
                        let (offset, bytes) = run.split_once(':').ok_or(format!("{}: a bad patch", path.display()))?;
                        let offset = usize::from_str_radix(offset, 16).map_err(|e| e.to_string())?;
                        let bytes = unhex_vec(bytes)?;
                        field[offset..offset + bytes.len()].copy_from_slice(&bytes);
                    }
                }
                these
            }
        };
        let [public_key, message, signature] = &these;
        cases.push(Case {
            name: format!("reference/{}", p[0]),
            public_key: public_key[..].try_into().map_err(|_| format!("{}: a key's length", p[0]))?,
            message: message[..].try_into().map_err(|_| format!("{}: a message's length", p[0]))?,
            signature: signature.clone(),
            expected: p[1] == "accept",
        });
        fields.push((p[0].into(), these));
    }
    Ok(cases)
}

/// A 32-byte digest of a label and an index.
fn derive(label: &str, i: u32) -> [u8; 32] {
    let mut data = label.as_bytes().to_vec();
    data.extend_from_slice(&i.to_be_bytes());
    keccak256::hash(&data)
}

/// A message as the account signs it: a 32-byte digest, then eight zero bytes.
fn account_message(digest: [u8; 32]) -> Message {
    let mut message = [0; MESSAGE_LEN];
    message[..32].copy_from_slice(&digest);
    message
}

/// An arbitrary 40-byte message, its last eight bytes nonzero.
fn any_message(i: u32) -> Message {
    let (head, tail) = (derive("pqsa vectors message head", i), derive("pqsa vectors message tail", i));
    let mut message = [0; MESSAGE_LEN];
    message[..32].copy_from_slice(&head);
    message[32..].copy_from_slice(&tail[..8]);
    message[MESSAGE_LEN - 1] |= 1;
    message
}

/// Fresh signatures: under each of six keys, of an account's message (`fresh/i/0`) and of two arbitrary messages
/// (`fresh/i/1`, `fresh/i/2`). Then the first signature under a key of the first key's root and the second key's
/// seed, and of the first key's seed and the second key's root.
fn fresh_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let mut keys = Vec::new();
    for i in 0..6 {
        let secret = derive("pqsa vectors secret", i);
        let public_key = lean_sphincs::key_gen(&secret).to_bytes();
        keys.push(public_key);
        let messages = [account_message(derive("pqsa vectors message", i)), any_message(2 * i), any_message(2 * i + 1)];
        for (j, message) in messages.into_iter().enumerate() {
            let signature = lean_sphincs::sign(&secret, &message).to_bytes().to_vec();
            cases.push(Case { name: format!("fresh/{i}/{j}"), public_key, message, signature, expected: true });
        }
    }
    let first = &cases[0];
    let (mut seed_crossed, mut root_crossed) = (keys[0], keys[0]);
    seed_crossed[..N].copy_from_slice(&keys[1][..N]);
    root_crossed[N..].copy_from_slice(&keys[1][N..]);
    let crossed = [("fresh/0/0/seed_of_1", seed_crossed), ("fresh/0/0/root_of_1", root_crossed)].map(|(name, key)| Case {
        name: name.into(),
        public_key: key,
        message: first.message,
        signature: first.signature.clone(),
        expected: false,
    });
    cases.extend(crossed);
    cases
}

/// The regions of a signature: each 20-byte value, by name, and each byte of each counter.
fn regions() -> Vec<(String, usize, usize)> {
    let mut regions = vec![("randomizer".to_string(), 0, N)];
    for c in 0..FORS_TREES {
        let at = N + c * FORS_OPENING_SIZE;
        regions.push((format!("fors_{c}/secret"), at, N));
        for z in 0..FORS_HEIGHT {
            regions.push((format!("fors_{c}/path_{z}"), at + N + z * N, N));
        }
    }
    let mut at = N + FORS_TREES * FORS_OPENING_SIZE;
    for layer in 0..LAYERS {
        for b in 0..COUNTER_LEN {
            regions.push((format!("layer_{layer}/counter_byte_{b}"), at + b, 1));
        }
        for i in 0..V {
            regions.push((format!("layer_{layer}/chain_{i}"), at + COUNTER_LEN + i * N, N));
        }
        for z in 0..LAYER_HEIGHTS[layer] {
            regions.push((format!("layer_{layer}/path_{z}"), at + COUNTER_LEN + V * N + z * N, N));
        }
        at += layer_sig_size(LAYER_HEIGHTS[layer]);
    }
    assert_eq!(at, SIG_SIZE);
    regions
}

/// The mutations of a case: one bit of each byte of the public key and the message, and one bit, chosen from a fixed
/// label, of each region of the signature. Each with the reference's verdict.
fn mutations(case: &Case) -> Vec<Mutation> {
    let mut targets: Vec<(String, usize, usize, usize)> = Vec::new();
    for b in 0..PUB_KEY_SIZE {
        let half = if b < N { "seed" } else { "root" };
        targets.push((format!("public_key/{half}_byte_{}", b % N), 0, b, 1));
    }
    for b in 0..MESSAGE_LEN {
        targets.push((format!("message/byte_{b}"), 1, b, 1));
    }
    targets.extend(regions().into_iter().map(|(name, at, len)| (format!("signature/{name}"), 2, at, len)));
    targets
        .into_iter()
        .enumerate()
        .map(|(k, (name, field, at, len))| {
            let pick = derive(&format!("pqsa vectors mutation {}", case.name), k as u32);
            let offset = at + usize::from(pick[0]) % len;
            let mask = 1u8 << (pick[1] % 8);
            let (mut pk, mut message, mut signature) = (case.public_key, case.message, case.signature.clone());
            match field {
                0 => pk[offset] ^= mask,
                1 => message[offset] ^= mask,
                _ => signature[offset] ^= mask,
            }
            Mutation {
                name: format!("{}/{name}", case.name),
                base: case.name.clone(),
                field,
                offset,
                mask,
                expected: reference_verify(&pk, &message, &signature),
            }
        })
        .collect()
}
