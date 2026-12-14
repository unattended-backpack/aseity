//! Step 1 of `docs/posted-batches.md`: the real aggregate. Message nodes over spend credentials, bundled in the canonical 16-ary list
//! tree a posted batch uses, proven at the posted rate, measured for bytes, proving time and memory, and held to the
//! caps every judge can verify.
//!
//! `cargo test --release -p shieldedapp --test aggregate -- --ignored --nocapture --test-threads 1`
//! `AGGREGATE=1,16` picks the sizes (default `1,16,64`).

use hub::{NodeProof, caps, check_node};
use lean_vm_core::StableProver;
use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, Note, Spend, Transaction, Word};
use shieldedapp::{Message, output_for, prove_spend};
use std::time::Instant;

const PLACE: shielded::Place = shielded::Place { chain: 1337, hub: [0x11; 20], machine: 3 };
const ETHER: u128 = 1_000_000_000_000_000_000;
/// The rate a spend's message node and an inner bundle are proven at: the operator's.
const INNER_RATE: usize = shieldedapp::LOG_INV_RATE;

fn word(n: u64) -> Word {
    let mut w = [0u8; 32];
    w[..8].copy_from_slice(&n.to_le_bytes());
    w[31] = 0x5a;
    w
}

/// The peak resident memory since the last reset, in MiB, then reset it.
fn peak_mib() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kib: f64 = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or(0.0);
    let _ = std::fs::write("/proc/self/clear_refs", "5");
    kib / 1024.0
}

/// `n` spends' message nodes: `n` deposits to distinct keys, a batch that records an anchor, then each key sends
/// its note.
fn spend_nodes(n: usize) -> Vec<NodeProof> {
    let mut ledger = Ledger::default();
    let mut held = Vec::new();
    for k in 0..n as u64 {
        let key = word(1_000 + k);
        let rho = shielded::deposit_rho(&PLACE.domain(), &ledger.accumulator());
        let note = Note { owner: shielded::address(&key), value: ETHER, rho, rcm: word(2_000 + k) };
        let message = Message::Queued {
            first: note.inner().to_vec(),
            second: vec![],
            origin: aseity::address(&[0xee; 20]),
            value: aseity::number(ETHER),
        };
        let slot = ledger.count as u32;
        message.consume(&mut ledger, &PLACE.domain()).unwrap();
        held.push((key, note, slot));
    }
    let dud = aseity::posted::Entry { machine: PLACE.machine, kind: 0, pid: [0; 32], outputs: vec![], payload: vec![] };
    let e_m = aseity::posted::entries_step(&[0; 32], &dud.hash());
    let marker =
        Message::Marker { batch: [1; 32], e_m, time: 2_500, verdict: aseity::posted::Verdict::Accepted };
    for message in [marker, Message::Entry(dud)] {
        message.consume(&mut ledger, &PLACE.domain()).unwrap();
    }
    let started = Instant::now();
    let mut nodes = Vec::new();
    for (k, (key, note, slot)) in held.into_iter().enumerate() {
        let to = word(3_000 + k as u64);
        let tx = Transaction::new(
            PLACE,
            ledger.anchor().unwrap(),
            [Spend::at(note, key, slot, &ledger.commitments), Spend::dummy(key, word(4_000 + k as u64))],
            [output_for(&to, note.value, word(5_000 + k as u64)), output_for(&key, 0, word(6_000 + k as u64))],
            &[0; 20],
            0,
            shielded::Sealed { note: [k as u8; shielded::NOTE_CIPHERTEXT], change: [!k as u8; shielded::CHANGE_CIPHERTEXT] },
        );
        let spend = prove_spend(&tx, &mut StdRng::seed_from_u64(k as u64)).expect("a valid spend");
        let (node, _) = spend.node(INNER_RATE).expect("the message node proves");
        nodes.push(node);
    }
    println!(
        "{n} spends' message nodes: {:.1} s, {:.2} s each, {} bytes each, peak {:.0} MiB",
        started.elapsed().as_secs_f64(),
        started.elapsed().as_secs_f64() / n as f64,
        nodes[0].proof.len(),
        peak_mib()
    );
    nodes
}

/// Bundle `children` at `rate`, reporting what it cost.
fn bundle(children: &[NodeProof], rate: usize, what: &str) -> NodeProof {
    peak_mib();
    let started = Instant::now();
    let (node, stats) = hub::prove_bundle::<StableProver>(children, rate).expect("the bundle proves");
    println!(
        "  {what}: {} children at rate 2^-{rate}: {} cycles, {:.2} s, {} bytes, peak {:.0} MiB",
        children.len(),
        stats.cycles,
        started.elapsed().as_secs_f64(),
        node.proof.len(),
        peak_mib()
    );
    node
}

/// The canonical left-packed 16-ary list tree over `leaves`: one bundle when there are at most 16, else a bundle
/// over bundles of 16. Inner bundles at the operator's rate, the top at the posted rate.
fn aggregate(leaves: &[NodeProof]) -> NodeProof {
    let mut level = leaves.to_vec();
    while level.len() > 16 {
        level = level.chunks(16).map(|chunk| bundle(chunk, INNER_RATE, "inner bundle")).collect();
    }
    bundle(&level, caps::LOG_INV_RATE, "top bundle")
}

#[test]
#[ignore = "proves up to 64 spends and their aggregate: minutes"]
fn the_real_aggregate_is_inside_the_caps() {
    let sizes: Vec<usize> = std::env::var("AGGREGATE")
        .unwrap_or_else(|_| "1,16,64".into())
        .split(',')
        .map(|s| s.trim().parse().expect("a size"))
        .collect();
    let most = *sizes.iter().max().unwrap();
    let nodes = spend_nodes(most);
    for &n in &sizes {
        println!("aggregate of {n}:");
        let started = Instant::now();
        let top = aggregate(&nodes[..n]);
        assert!(top.verify(), "the aggregate verifies");
        let front = hub::front_scalars(&top).unwrap();
        let checked = check_node(&top);
        println!(
            "  total {:.2} s; {} bytes ({} front scalars, {} back bytes); shape {:?}; caps: {:?}",
            started.elapsed().as_secs_f64(),
            top.proof.len(),
            front,
            top.proof.len() - 16 * front,
            hub::shape_of(&top.proof),
            checked.as_ref().map(|_| "inside"),
        );
        checked.expect("the aggregate is inside the caps");
    }
}
