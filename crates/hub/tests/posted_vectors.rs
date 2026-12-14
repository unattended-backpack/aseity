//! The posted-batch standard's vectors (`docs/posted-standard.md`): every format computed in Rust from fixed inputs,
//! held to `artifacts/posted/vectors.json` (which the contracts check too, `PostedVectors.t.sol`), and the guest's own
//! hashing of the message word, the marker, the batch fact and the verdict chain proven equal to Rust's.
//!
//! `cargo test --release -p hub --test posted_vectors`; `WRITE_VECTORS=1` writes the file afresh.

use hub::posted::*;
use hub::{App, word_list};
use lean_vm_core::StableProver;
use serde_json::{Value, json};
use verifier::E;

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../artifacts/posted/vectors.json");

fn w(n: u8) -> [u8; 32] {
    keccak256::hash(&[n])
}

fn hex(bytes: &[u8]) -> String {
    format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

const HUB: [u8; 20] = [0x11; 20];

fn outputs(key: Option<[u8; 32]>) -> Outputs {
    Outputs { msg_hash: keccak256::hash(b"payload"), chain: 1, hub: HUB, machine: 3, expiry: 77, tags: vec![w(1), w(2)], key }
}

fn entries() -> Vec<Entry> {
    vec![
        Entry { machine: 3, kind: 1, pid: w(9), outputs: outputs(None).bytes(), payload: b"payload".to_vec() },
        Entry { machine: 3, kind: 2, pid: w(8), outputs: outputs(Some(w(7))).bytes(), payload: b"payload".to_vec() },
        Entry { machine: 5, kind: 1, pid: w(9), outputs: outputs(None).bytes(), payload: vec![0xab; 1456] },
    ]
}

/// Every vector, from the fixed inputs above.
fn vectors() -> Value {
    let plain = outputs(None);
    let open = outputs(Some(w(7)));
    let entries = entries();
    let (e3a, e5) = (entries_step(&[0; 32], &entries[0].hash()), entries_step(&[0; 32], &entries[2].hash()));
    let e3 = entries_step(&e3a, &entries[1].hash());
    let entries_word = entries_hash(&[(3, e3, 2), (5, e5, 1)]);
    let words: Vec<[u8; 32]> = (0..64u8).map(w).collect();
    let point = [[1u64, 2], [3, 4], [5, 6]];
    let header = header_hash(&point, [7, 8]);
    let upload_bytes: Vec<u8> = (0..10_000u32).map(|k| (k * 7 % 251) as u8).collect();
    let upload = upload_id(&[0x22; 20], 42);
    let u = fingerprint(&upload_bytes);
    let aggregate = aggregate_word(&entries.iter().map(Entry::word).collect::<Vec<_>>());
    let batch = batch_id(&upload, &u, &header, &aggregate, &entries_word);
    let v1 = verdict_step(&[0; 32], &batch, Verdict::Accepted);
    let v2 = verdict_step(&v1, &w(5), Verdict::Rejected);
    json!({
        "outputs_plain": hex(&plain.bytes()),
        "outputs_open": hex(&open.bytes()),
        "credential_input": hex(&credential_input(&w(9), &plain.bytes())),
        "message_word": hex(&message_word(3, 1, &w(9), &plain.bytes())),
        "tag": hex(&credential_tag(1, &HUB, 3, &w(3), &w(4))),
        "disclosed_key": hex(&disclosed_key(1, &HUB, 3, &w(3))),
        "entry_0": hex(&entries[0].hash()),
        "entries_3": hex(&e3),
        "entries_5": hex(&e5),
        "entries_hash": hex(&entries_word),
        "header_hash": hex(&header),
        "upload_id": hex(&upload),
        "fingerprint": hex(&u),
        "aggregate_3": hex(&aggregate),
        "aggregate_1": hex(&aggregate_word(&words[..1])),
        "aggregate_16": hex(&aggregate_word(&words[..16])),
        "aggregate_17": hex(&aggregate_word(&words[..17])),
        "aggregate_64": hex(&aggregate_word(&words)),
        "batch_id": hex(&batch),
        "marker": hex(&marker(&batch, &e3, 1234)),
        "batch_fact": hex(&batch_fact(&batch, &u, &header, &aggregate)),
        "verdict_1": hex(&v1),
        "verdict_2": hex(&v2),
        "inbox": hex(&inbox(&w(6), &v2)),
    })
}

#[test]
fn the_vectors_are_the_standards() {
    let made = vectors();
    if std::env::var("WRITE_VECTORS").is_ok() {
        std::fs::create_dir_all(std::path::Path::new(VECTORS).parent().unwrap()).unwrap();
        std::fs::write(VECTORS, serde_json::to_string_pretty(&made).unwrap()).unwrap();
    }
    let kept: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).expect("the vectors are kept")).unwrap();
    assert_eq!(made, kept, "the formats changed: that is a new standard");
}

#[test]
fn the_formats_read_back_and_keep_their_lengths() {
    let plain = outputs(None);
    let open = outputs(Some(w(7)));
    assert_eq!(plain.bytes().len(), OUTPUT_HEAD + 64);
    assert_eq!(Outputs::read(&plain.bytes()), Some(plain.clone()));
    assert_eq!(Outputs::read(&open.bytes()), Some(open));
    let mut long = plain.bytes();
    long.extend([0u8; 16]);
    assert_eq!(Outputs::read(&long), None, "outputs end with their tags or one key");
    // The node words' preimage lengths, each its own (`docs/posted-standard.md`, "Conventions").
    assert_eq!(aggregate_word(&[w(1)]), word_list(&[w(1)]));
    assert_ne!(message_word(3, 1, &w(9), &plain.bytes()), message_word(4, 1, &w(9), &plain.bytes()));
    assert_ne!(message_word(3, 1, &w(9), &plain.bytes()), message_word(3, 2, &w(9), &plain.bytes()));
}

/// The guest's hashing: a fact program that hashes the message word, the marker, the batch fact and a verdict step
/// from their fields with the standard's tags, then states the hash of the four. Rust's must be the same.
const GUEST: &str = r#"
from snark_lib import *

TAG_MSG = TAG_MSG_VALUE
TAG_BAT = TAG_BAT_VALUE
TAG_BFCT = TAG_BFCT_VALUE


def app_fact(out):
    f = StackBuf(22)
    hint_witness(f, "fields")
    # f: machine, kind, pid, H(outputs), batchId, e, block, U, H(header), word, verdict: a word each, two cells.
    m = StackBuf(2)
    keccak_cells([f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], TAG_MSG], m[0:2])
    k = StackBuf(2)
    keccak_cells([f[8], f[9], f[10], f[11], f[12], f[13], TAG_BAT], k[0:2])
    b = StackBuf(2)
    keccak_cells([f[8], f[9], f[14], f[15], f[16], f[17], f[18], f[19], TAG_BFCT, 0], b[0:2])
    v = StackBuf(2)
    # The verdict chain from zero: H(0 | batchId | 1).
    keccak_cells([0, 0, f[8], f[9], f[20], f[21]], v[0:2])
    keccak_cells([m[0], m[1], k[0], k[1], b[0], b[1], v[0], v[1]], out[0:2])
    return
"#;

fn cells(word: &[u8; 32]) -> [E; 2] {
    let limb = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
    [E::new(limb(&word[..8]), limb(&word[8..16])), E::new(limb(&word[16..24]), limb(&word[24..]))]
}

fn tag_value(text: &[u8]) -> String {
    let mut b = [0u8; 8];
    b[..text.len()].copy_from_slice(text);
    u64::from_le_bytes(b).to_string()
}

#[test]
fn the_guest_hashes_as_rust_does() {
    let plain = outputs(None).bytes();
    let (batch, e, u, header, word) = (w(20), w(21), w(22), w(23), w(24));
    let fields: Vec<E> = [number(3), number(1), w(9), keccak256::hash(&plain), batch, e, number(1234), u, header, word, number(1)]
        .iter()
        .flat_map(cells)
        .collect();
    let expected = keccak256::hash(
        &[
            message_word(3, 1, &w(9), &plain),
            marker(&batch, &e, 1234),
            batch_fact(&batch, &u, &header, &word),
            verdict_step(&[0; 32], &batch, Verdict::Accepted),
        ]
        .concat(),
    );
    let source = GUEST
        .replace("TAG_MSG_VALUE", &tag_value(b"hub/msg"))
        .replace("TAG_BAT_VALUE", &tag_value(b"hub/bat"))
        .replace("TAG_BFCT_VALUE", &tag_value(b"hub/bfct"));
    let app = App::fact(&source).expect("the vector program compiles");
    let witness = vec![("fields".to_string(), vec![fields])];
    let (proof, _) = app.prove_fact::<StableProver>(expected, witness, 1).expect("the guest hashes as Rust does");
    assert!(proof.verify(&app));
}

#[test]
fn the_standard_is_total_and_the_harness_catches_a_machine_that_is_not() {
    use hub::posted::conformance::*;
    let context = Context { chain: 1, hub: HUB, machine: 3, epoch: 70, bound: 80 };
    let good = crate::entries()[0].clone();
    check(&Standard::new(context), &context, &good).expect("the standard consumes every class");

    // A machine that does not move its inbox on a refusal, and one that keeps a refused entry's tags.
    #[derive(Clone)]
    struct Silent(Standard);
    impl Machine for Silent {
        fn inbox(&self) -> [u8; 32] { self.0.inbox }
        fn rest(&self) -> [u8; 32] { self.0.rest() }
        fn consume(&mut self, entry: &Entry, accepted: bool) -> Outcome {
            match self.0.refusal(entry, accepted) {
                Some(why) => Outcome::Refused(why.to_string()),
                None => self.0.consume(entry, accepted),
            }
        }
    }
    #[derive(Clone)]
    struct Greedy(Standard);
    impl Machine for Greedy {
        fn inbox(&self) -> [u8; 32] { self.0.inbox }
        fn rest(&self) -> [u8; 32] { self.0.rest() }
        fn consume(&mut self, entry: &Entry, accepted: bool) -> Outcome {
            let outcome = self.0.consume(entry, accepted);
            if let (Outcome::Refused(_), Some(o)) = (&outcome, Outputs::read(&entry.outputs)) {
                self.0.spent.extend(o.tags);
            }
            outcome
        }
    }
    assert!(check(&Silent(Standard::new(context)), &context, &good).unwrap_err().contains("not consumed"));
    assert!(check(&Greedy(Standard::new(context)), &context, &good).unwrap_err().contains("more than the inbox"));
}
