//! Step 7's corpus (`docs/posted-build.md`, "Step 7"), its native and guest legs: each case is a mutation of a real
//! aggregate (`artifacts/posted/aggregates`), named so the Solidity leg can make the same bytes. For every case the
//! native verifier must return an error and never panic, and the batch node's guest, run on the case's bytes with
//! nothing native in front of it, must refuse to prove the batch. The honest aggregate is accepted by both. The
//! cases and both legs' outcomes are written to `artifacts/posted/corpus.json`.
//!
//!     cargo test --release -p hub --test corpus -- --ignored --nocapture

use hub::*;
use lean_vm_core::StableProver;
use serde_json::{Value, json};
use std::panic::{AssertUnwindSafe, catch_unwind};

const AGGREGATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../artifacts/posted/aggregates");
const OUT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../artifacts/posted/corpus.json");
const BATCH: Word = [0x5b; 32];

/// A mutation of the aggregate's proof bytes, or of its header (the deferred claim's cells).
#[derive(Clone)]
enum Op {
    Flip { at: usize, mask: u8 },
    Delete { at: usize, len: usize },
    Insert { at: usize, bytes: Vec<u8> },
    Truncate { len: usize },
    Append { bytes: Vec<u8> },
    Header { cell: usize, mask: u8 },
    /// One of the eight scalars the proof announces first (24 bytes each), its low 16 bytes set to `value`.
    Announce { scalar: usize, value: u128 },
}

impl Op {
    fn json(&self) -> Value {
        let hex = |b: &[u8]| format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
        match self {
            Op::Flip { at, mask } => json!({ "op": "flip", "at": at, "mask": mask }),
            Op::Delete { at, len } => json!({ "op": "delete", "at": at, "len": len }),
            Op::Insert { at, bytes } => json!({ "op": "insert", "at": at, "bytes": hex(bytes) }),
            Op::Truncate { len } => json!({ "op": "truncate", "len": len }),
            Op::Append { bytes } => json!({ "op": "append", "bytes": hex(bytes) }),
            Op::Header { cell, mask } => json!({ "op": "header", "cell": cell, "mask": mask }),
            Op::Announce { scalar, value } => json!({ "op": "announce", "scalar": scalar, "value": value.to_string() }),
        }
    }

    /// The case's node: the aggregate's claim, its deferred claim (the header) and its proof, mutated.
    fn apply(&self, node: &NodeProof) -> Option<NodeProof> {
        let limbs = |s: &verifier::E| [s.c0, s.c1, s.c2];
        let mut point: Vec<[u64; 3]> = node.defer_point().iter().map(limbs).collect();
        let mut value = limbs(&node.defer_value());
        let mut proof = node.proof.clone();
        match self {
            Op::Flip { at, mask } => proof[*at] ^= mask,
            Op::Delete { at, len } => {
                proof.drain(*at..(*at + *len).min(proof.len()));
            }
            Op::Insert { at, bytes } => {
                proof.splice(*at..*at, bytes.iter().copied());
            }
            Op::Truncate { len } => proof.truncate(*len),
            Op::Append { bytes } => proof.extend_from_slice(bytes),
            Op::Header { cell, mask } => {
                let c = if *cell < point.len() { &mut point[*cell] } else { &mut value };
                c[0] ^= u64::from(*mask);
            }
            Op::Announce { scalar, value } => {
                let at = 24 * scalar;
                proof[at..at + 16].copy_from_slice(&value.to_le_bytes());
                proof[at + 16..at + 24].fill(0);
            }
        }
        NodeProof::from_parts(node.claim.clone(), &point, value, proof)
    }
}

/// The native verdict: `None` for accept, `Some(error)` for reject, and a panic is a failure of the corpus.
fn native(node: &NodeProof) -> Option<String> {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        verifier::verify_execution(unified_guest().bytecode(), &node.public_input(), &node.proof)
    }));
    match outcome {
        Err(_) => panic!("the native verifier panicked"),
        Ok(Ok(_)) if node.verify() => None,
        Ok(Ok(_)) => Some("the deferred claim does not hold".to_string()),
        Ok(Err(error)) => Some(format!("{error:?}")),
    }
}

/// The guest's verdict: whether the batch node's guest, executed on the case's bytes, would prove the batch. `None`
/// for accept, `Some(why)` for refuse. A refusal before the guest runs (a proof the witness builder cannot walk) is a
/// refusal too: no batch node can be made, and the batch is never accepted.
fn guest(node: &NodeProof) -> Option<String> {
    let _ = take_refusal();
    let outcome = catch_unwind(AssertUnwindSafe(|| prove_batch::<StableProver>(node, BATCH, 1)));
    match outcome {
        Err(_) => Some("the witness builder panicked".to_string()),
        Ok(Ok(_)) => None,
        // The guest ran and refused: its execution's error names the check.
        Ok(Err(error)) if matches!(error, HubError::ProvingFailed) => {
            Some(format!("the guest refused: {}", take_refusal().unwrap_or_default()))
        }
        // No witness: the builder's own walk of the proof failed, so the guest never ran.
        Ok(Err(error)) => {
            let walk = verifier::replay_unchecked(unified_guest().bytecode(), &node.public_input(), &node.proof);
            Some(format!("no witness ({error:?}): the walk {}", walk.err().map_or("succeeded, the binding layout failed".to_string(), |e| format!("failed with {e:?}"))))
        }
    }
}

fn read(n: usize) -> NodeProof {
    let bytes = std::fs::read(format!("{AGGREGATES}/aggregate-{n}.node")).expect("the aggregate fixtures: run aggregates.rs");
    node_of(&bytes).expect("a node")
}

/// Where the cursors meet: the front's bytes, 24 a scalar and 32 a root.
fn meeting(node: &NodeProof) -> usize {
    let summary = verifier::replay_unchecked(unified_guest().bytecode(), &node.public_input(), &node.proof).expect("a replay");
    binding::front_bytes(&summary.read)
}

fn cases(len: usize, meet: usize, header_cells: usize) -> Vec<(String, Op)> {
    let mut out: Vec<(String, Op)> = Vec::new();
    let mut add = |name: String, op: Op| out.push((name, op));
    // At the cursors' meeting point, and at the streams' bounds.
    for (at, what) in [(meet, "the meeting point"), (meet - 16, "a scalar before the meeting point"), (meet + 32, "a hash past it")] {
        add(format!("delete 1 byte at {what}"), Op::Delete { at, len: 1 });
        add(format!("delete 16 bytes at {what}"), Op::Delete { at, len: 16 });
        add(format!("delete 32 bytes at {what}"), Op::Delete { at, len: 32 });
        add(format!("insert 1 byte at {what}"), Op::Insert { at, bytes: vec![0] });
        add(format!("insert 16 bytes at {what}"), Op::Insert { at, bytes: vec![0; 16] });
        add(format!("insert 32 bytes at {what}"), Op::Insert { at, bytes: vec![0xab; 32] });
    }
    add("delete the first 16 bytes".into(), Op::Delete { at: 0, len: 16 });
    add("insert 16 bytes at the start".into(), Op::Insert { at: 0, bytes: vec![0; 16] });
    add("delete the last byte".into(), Op::Delete { at: len - 1, len: 1 });
    add("delete the last 32 bytes".into(), Op::Delete { at: len - 32, len: 32 });
    add("append 1 byte".into(), Op::Append { bytes: vec![0] });
    add("append 16 bytes".into(), Op::Append { bytes: vec![0; 16] });
    add("append 32 bytes".into(), Op::Append { bytes: vec![0xcd; 32] });
    // Deep truncations.
    for keep in [len / 2, meet, meet - 1, 4096, 128, 127, 64, 16, 1, 0] {
        add(format!("truncate to {keep} bytes"), Op::Truncate { len: keep });
    }
    // The header: the deferred claim's first coordinate, a middle one and its value.
    for cell in [0, header_cells / 2, header_cells - 1] {
        add(format!("flip header cell {cell}"), Op::Header { cell, mask: 1 });
    }
    // The announced scalars, each at values from the floor to past every cap.
    for scalar in 0..8 {
        for value in [0u128, 1, 31, 32, 1 << 30, 1 << 31, 1 << 63, u128::from(u64::MAX), 1 << 64, u128::MAX] {
            add(format!("announce {value} as scalar {scalar}"), Op::Announce { scalar, value });
        }
    }
    // Bit flips and masks spread over the whole proof, front and back.
    for k in 0..48 {
        let at = (k * len / 48 + 7 * k) % len;
        add(format!("flip bit 0 at {at}"), Op::Flip { at, mask: 1 });
        add(format!("mask 0xff at {at}"), Op::Flip { at, mask: 0xff });
    }
    out
}

#[test]
#[ignore = "runs every case through the native verifier and the batch node's guest: minutes"]
fn the_native_and_guest_legs_agree() {
    let mut written = Vec::new();
    let mut disagreements = Vec::new();
    for n in [1usize, 17] {
        let node = read(n);
        let meet = meeting(&node);
        println!("aggregate of {n}: {} bytes, cursors meet at {meet}", node.proof.len());
        assert_eq!(native(&node), None, "the native verifier accepts the honest aggregate");
        if n == 1 {
            let at = std::time::Instant::now();
            assert_eq!(guest(&node), None, "the guest proves the batch over the honest aggregate");
            println!("  the honest batch node proves in {:.1} s", at.elapsed().as_secs_f64());
        }
        let header_cells = node.defer_point().len() + 1;
        let list = cases(node.proof.len(), meet, header_cells);
        // The 17-message aggregate takes the boundary and truncation cases only: its flips repeat the first's.
        let list: Vec<_> = if n == 1 { list } else { list.into_iter().filter(|(name, _)| !name.starts_with("flip bit") && !name.starts_with("mask")).collect() };
        for (name, op) in list {
            let Some(case) = op.apply(&node) else {
                written.push(json!({ "aggregate": n, "case": name, "mutation": op.json(), "native": "the header does not read", "guest": "the header does not read" }));
                continue;
            };
            let (n_out, g_out) = (native(&case), guest(&case));
            let agree = n_out.is_some() && g_out.is_some();
            if !agree {
                disagreements.push(format!("aggregate {n}, {name}: native {n_out:?}, guest {g_out:?}"));
            }
            written.push(json!({
                "aggregate": n, "case": name, "mutation": op.json(),
                "native": n_out.unwrap_or_else(|| "ACCEPT".to_string()),
                "guest": g_out.unwrap_or_else(|| "ACCEPT".to_string()),
            }));
        }
    }
    std::fs::write(OUT, serde_json::to_string_pretty(&json!({ "cases": written })).unwrap()).unwrap();
    let mut errors: std::collections::BTreeMap<String, usize> = Default::default();
    for case in &written {
        let native = case["native"].as_str().unwrap_or("").split('(').next().unwrap_or("").to_string();
        *errors.entry(native).or_default() += 1;
    }
    println!("{} cases; native verdicts: {errors:?}", written.len());
    let ran = written.iter().filter(|c| c["guest"].as_str().is_some_and(|g| g.starts_with("the guest refused"))).count();
    println!("the guest ran and refused {ran} cases; the rest had no witness");
    assert!(disagreements.is_empty(), "disagreements:\n{}", disagreements.join("\n"));
}
