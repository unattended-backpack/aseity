//! Brainfuck on posted batches (plan v4, step 6d), proven. Brainfuck is repeatable: it keeps no spent tags, so an
//! entry runs every time it is consumed until it expires. Whether an entry applies is read off the entry alone (its
//! kind, its payload and the standard's judgement), so the prover has no say in it.

use aseity::posted::{Entry as Posted, Outputs, Verdict, entries_step};
use hubsettle::{brainfuck, leaf_span};
use lean_vm_core::StableProver;
use machine::{KIND_MESSAGE, Machine, Message};
use verifier::E;

const DOMAIN: [u8; 32] = [7; 32];
/// The batches' time: epoch 2 of 2^10 seconds. A rejected batch a second earlier primes a fresh machine.
const T0: u64 = 2_500;
const EPOCH: u64 = T0 >> 10;
const ECHO: &[u8] = b",.";

/// An entry of `payload` of `kind`, whose credential's outputs carry `expiry` and one tag. The hub checks the message
/// hash at append; Brainfuck reads the expiry alone.
fn entry_of(kind: u64, payload: Vec<u8>, expiry: u64, tag: u8) -> Posted {
    let outputs = Outputs {
        msg_hash: [0x4d; 32],
        chain: 1337,
        hub: [0x11; 20],
        machine: 0,
        expiry,
        tags: vec![[tag; 32]],
        key: None,
    };
    Posted { machine: 0, kind, pid: [0x5c; 32], outputs: outputs.bytes(), payload }
}

fn entry(program: &[u8], input: &[u8], tag: u8) -> Posted {
    entry_of(KIND_MESSAGE, machine::payload(program, input), EPOCH, tag)
}

/// Post a batch of `entries`, accepted or not, primed by a rejected batch if the machine has ended none.
fn batch(machine: &mut Machine, k: u8, entries: &[Posted], verdict: Verdict) {
    if machine.standard.as_ref().unwrap().end == 0 && !primed(machine) {
        machine.post_marker([0xee; 32], [0xee; 32], T0 - 1_024, Verdict::Rejected);
    }
    let e_m = entries.iter().fold([0; 32], |e, x| entries_step(&e, &x.hash()));
    machine.post_marker([k; 32], e_m, T0, verdict);
    if verdict == Verdict::Accepted {
        for entry in entries {
            machine.post_entry(entry.clone());
        }
    }
}

/// Whether anything waits: the priming marker is posted before the machine's first batch.
fn primed(machine: &Machine) -> bool {
    machine.next_load().is_some()
}

/// Prove the machine's run in leaves of at most `n` micro-steps: the cycles of each.
fn prove(machine: &mut Machine, n: u64) -> Vec<usize> {
    let mut cycles = Vec::new();
    let mut last = None;
    loop {
        let leaf = machine::witness::leaf_within(machine, n, 4_000_000);
        if leaf.steps == 0 {
            return cycles;
        }
        let span = leaf_span(&leaf);
        if let Some(before) = last {
            assert_eq!(span.before, before, "the leaves chain");
        }
        last = Some(span.after);
        let (proof, stats) =
            brainfuck().prove_leaf::<StableProver>(&DOMAIN, span, leaf.streams, 1).expect("the leaf proves");
        assert!(proof.verify(brainfuck()));
        cycles.push(stats.cycles);
    }
}

#[test]
fn a_payload_parses_exactly() {
    let payload = machine::payload(b"+++.", b"input");
    assert_eq!(payload.len(), 16 + 16 + 5);
    assert_eq!(machine::parse(&payload), Some((b"+++.".to_vec(), b"input".to_vec())));
    assert_eq!(machine::parse(&machine::payload(b"", b"")), Some((vec![], vec![])));
    let sixteen = [b'+'; 16];
    assert_eq!(machine::payload(&sixteen, b"").len(), 32, "a program of whole cells is not padded");
    // One byte more or less, a head too short, a length past the longest stream.
    let mut long = payload.clone();
    long.push(0);
    assert_eq!(machine::parse(&long), None);
    assert_eq!(machine::parse(&payload[..payload.len() - 1]), None);
    assert_eq!(machine::parse(&payload[..15]), None);
    let mut huge = machine::payload(b"", b"");
    huge[..8].copy_from_slice(&(machine::MAX_BYTES as u64 + 1).to_le_bytes());
    huge.resize(16 + (machine::MAX_BYTES + 1).div_ceil(16) * 16, 0);
    assert_eq!(machine::parse(&huge), None);
    // The padding after the program is not read.
    let mut padded = payload.clone();
    padded[20..32].fill(b'+');
    assert_eq!(machine::parse(&padded), machine::parse(&payload));
}

/// Messages run from accepted batches, a replay runs again, and every entry that fails one rule does nothing: of
/// another kind, a payload that does not parse, expired, past the lifetime. A rejected batch runs nothing. Proven in
/// leaves of three micro-steps, so that leaves end inside open batches and state the unsettled inbox.
#[test]
fn messages_run_from_batches_and_again_when_replayed() {
    let mut machine = Machine::on_standard();
    let echo = entry(ECHO, b"x", 1);
    let mut unparsed = machine::payload(ECHO, b"x");
    unparsed.push(0);
    let mut padded = machine::payload(ECHO, b"x");
    padded[18..32].fill(b'+');
    let refused = [
        entry_of(2, machine::payload(ECHO, b"z"), EPOCH, 2),
        entry_of(KIND_MESSAGE, unparsed, EPOCH, 3),
        entry_of(KIND_MESSAGE, machine::payload(ECHO, b"z"), EPOCH - 1, 4),
        entry_of(KIND_MESSAGE, machine::payload(ECHO, b"z"), (EPOCH - 1) + machine::RULES.life + 1, 5),
    ];
    // The same entry twice in one batch, among the refused.
    let first: Vec<Posted> = [vec![echo.clone()], refused.to_vec(), vec![echo.clone()]].concat();
    batch(&mut machine, 1, &first, Verdict::Accepted);
    // The replay in a later batch, and the padded payload, whose padding is not run.
    batch(&mut machine, 2, &[echo.clone(), entry_of(KIND_MESSAGE, padded, EPOCH, 6)], Verdict::Accepted);
    batch(&mut machine, 3, &[entry(b"+.", b"", 7)], Verdict::Rejected);
    machine.post(Message::new(b"+.", b"").unwrap());
    let cycles = prove(&mut machine, 3);
    println!("{} leaves, {} cycles in all", cycles.len(), cycles.iter().sum::<usize>());
    assert_eq!(String::from_utf8_lossy(&machine.output), "xxxxy");
    let ledger = machine.standard.as_ref().unwrap();
    assert_eq!(ledger.tags.slots(), aseity::Ledger::default().tags.slots(), "a repeatable machine spends no tag");
    assert!(!ledger.cursor.is_open());
}

/// What an idle micro-step takes (`bf_what`) is the inbox's: a marker cannot pass as an entry or a message through
/// the vault, nor an entry as either.
#[test]
fn what_an_idle_step_takes_is_bound() {
    let mut machine = Machine::on_standard();
    batch(&mut machine, 1, &[entry(ECHO, b"x", 1), entry_of(2, machine::payload(b"", b""), EPOCH, 2)], Verdict::Accepted);
    let leaf = machine::witness::leaf_within(&mut machine, 64, u64::MAX);
    let span = leaf_span(&leaf);
    let refusal = |streams: &machine::witness::Streams| brainfuck().leaf_refusal::<StableProver>(&DOMAIN, span, streams.clone());
    assert_eq!(refusal(&leaf.streams), None, "the honest leaf proves");
    let at = leaf.streams.iter().position(|(name, _)| name == "bf_what").unwrap();
    let whats = leaf.streams[at].1.len();
    assert_eq!(whats, 4, "two markers and two entries");
    let mut tried = 0;
    for k in 0..whats {
        for other in [0u64, 1, 2, 3] {
            let mut streams = leaf.streams.clone();
            if streams[at].1[k][0] == E::new(other, 0) {
                continue;
            }
            streams[at].1[k][0] = E::new(other, 0);
            assert!(refusal(&streams).is_some(), "item {k} taken as {other} proved");
            tried += 1;
        }
    }
    assert_eq!(tried, 12);
}

/// The witness with every stream given many more entries than the leaf reads, each a copy of the stream's last: a
/// forged run that asks for more than the honest one did is given it, so that what stops it is a check.
fn padded(streams: &machine::witness::Streams) -> machine::witness::Streams {
    let mut out = streams.clone();
    for (_, entries) in &mut out {
        if let Some(last) = entries.last().cloned() {
            entries.extend(std::iter::repeat_n(last, 400));
        }
    }
    out
}

/// Every cell the standard tells the leaf of a marker and of an entry is bound: changed one at a time, each is refused
/// by a check, never by the prover running dry.
#[test]
fn every_cell_of_a_marker_and_an_entry_is_bound() {
    let mut machine = Machine::on_standard();
    batch(&mut machine, 1, &[entry(ECHO, b"x", 1)], Verdict::Accepted);
    let leaf = machine::witness::leaf_within(&mut machine, 3, u64::MAX);
    assert_eq!(leaf.steps, 3, "the priming marker, the batch's marker and its entry");
    let span = leaf_span(&leaf);
    let refusal = |streams: &machine::witness::Streams| brainfuck().leaf_refusal::<StableProver>(&DOMAIN, span, streams.clone());
    let base = padded(&leaf.streams);
    assert_eq!(refusal(&base), None, "the honest leaf proves");
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    let mut tried = 0;
    for (stream, (name, held)) in leaf.streams.iter().enumerate() {
        if !name.starts_with("as_") {
            continue;
        }
        for entry in 0..held.len() {
            for cell in 0..held[entry].len() {
                for change in 0..2 {
                    let mut streams = base.clone();
                    let slot = &mut streams[stream].1[entry][cell];
                    let was = *slot;
                    *slot = if change == 0 { was + E::new(1, 0) } else { was * E::from(machine::gpow(1)) };
                    // The ledger's counts are powers of the generator: one up is none, which the prover's bit
                    // decomposition refuses before any check. The next power is tried.
                    if *slot == was || (name == "as_ledger" && (cell == 6 || cell == 9 || cell == 14) && change == 0) {
                        continue;
                    }
                    let what = format!("{name} entry {entry} cell {cell} change {change}");
                    let said = refusal(&streams).unwrap_or_else(|| panic!("{what}: it proved"));
                    assert!(!said.contains("witness stream"), "{what}: stopped for want of a witness: {said}");
                    let kind = if said.contains("write-once conflict") {
                        "equal"
                    } else if said.contains("is not a K-valued word") {
                        "in K"
                    } else if said.contains("DEREF address is not a g-power") {
                        "range"
                    } else {
                        panic!("{what}: stopped otherwise than by a check: {said}")
                    };
                    let place = said.rsplit(" (in ").next().unwrap_or("").split(' ').next().unwrap_or("");
                    *kinds.entry(format!("{place} ({kind})")).or_default() += 1;
                    tried += 1;
                }
            }
        }
    }
    println!("{tried} changes refused: {kinds:?}");
    assert!(tried > 50);
}

/// What a leaf that takes a marker, or an entry, costs against what `leaf_within` weighs it at. The entry is
/// measured empty and as long as the payload goes: a program and an input of 16,368 bytes each.
#[test]
fn a_marker_and_an_entry_weigh_no_more_than_their_weight() {
    let long = vec![b'+'; 16_368];
    for (name, program, input) in [("empty", &b""[..], &b""[..]), ("longest", &long[..], &long[..])] {
        let mut machine = Machine::on_standard();
        let e = entry(program, input, 1);
        assert!(e.payload.len() <= aseity::posted::MAX_STREAM, "{name}: within the hub's cap");
        batch(&mut machine, 1, &[e], Verdict::Accepted);
        for step in ["priming marker", "marker", "entry"] {
            let chunks = machine.next_load().unwrap() as u64;
            let weight = machine::witness::LOAD_WEIGHT + machine::witness::CHUNK_WEIGHT * chunks;
            let leaf = machine::witness::leaf_within(&mut machine, 1, u64::MAX);
            assert_eq!(leaf.steps, 1);
            let span = leaf_span(&leaf);
            let (_, stats) =
                brainfuck().prove_leaf::<StableProver>(&DOMAIN, span, leaf.streams, 1).expect("the leaf proves");
            println!("{name} {step}: {chunks} chunks, {} cycles, weighed {weight}", stats.cycles);
            assert!(stats.cycles as u64 <= weight, "{name} {step}: {} cycles, weighed {weight}", stats.cycles);
        }
    }
}

/// A message's credential publishes the reference's outputs, and the hub's message node takes it for the Brainfuck
/// machine's kind; outputs for another place have no proof.
#[test]
fn a_messages_credential_proves_and_its_message_node_proves() {
    let place = aseity::posted::Place { chain: 1337, hub: [0x11; 20], machine: 0 };
    let (secret, x) = ([0x5e; 32], [0x0c; 32]);
    let payload = machine::payload(ECHO, b"x");
    let outputs = machine::credential(&place, &secret, &x, EPOCH, &payload);
    let digest = keccak256::hash(&outputs.bytes());
    let streams = hubsettle::bf_credential_streams(&place, &secret, &x, EPOCH, &outputs.msg_hash);
    let proof = hubsettle::prove_credential(hubsettle::bf_credential(), &digest, streams.clone(), &mut rand::rng())
        .expect("the credential proves");
    assert!(proof.verify(hubsettle::bf_credential()));
    let (node, stats) =
        hub::prove_message::<StableProver>(hubsettle::bf_credential(), &proof, place.machine, KIND_MESSAGE, 1)
            .expect("the message node proves");
    println!("a Brainfuck message node: {} cycles, {} bytes", stats.cycles, node.proof.len());
    let elsewhere = aseity::posted::Place { machine: 1, ..place };
    let lie = keccak256::hash(&machine::credential(&elsewhere, &secret, &x, EPOCH, &payload).bytes());
    assert!(hubsettle::prove_credential(hubsettle::bf_credential(), &lie, streams, &mut rand::rng()).is_err());
}
