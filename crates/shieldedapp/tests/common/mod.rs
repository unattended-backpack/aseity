//! What the shielded app's tests share: a machine's place, deposits and batches through leaves, and the leaf's
//! refusal of a forged witness.
#![allow(dead_code)]

use aseity::posted::Verdict;
use primitives::field::F128;
use shielded::{Ledger, Note, Place, Spend, Transaction, Word};
use shieldedapp::{Message, Streams, app, output_for, prove_leaf, to_witness};

pub const PLACE: Place = Place { chain: 1337, hub: [0x11; 20], machine: 3 };
/// One ether, in wei: what a test deposits.
pub const ETHER: u128 = 1_000_000_000_000_000_000;
/// A batch's time: epoch 2 of the machine's 2^10-second epochs.
pub const T0: u64 = 2_500;

pub fn domain() -> Word {
    PLACE.domain()
}

pub fn word(n: u8) -> Word {
    [n; 32]
}

/// The L1 account a test's deposits come from, as a word.
pub fn origin() -> Word {
    aseity::address(&[0xee; 20])
}

pub fn sealed(seed: u8) -> shielded::Sealed {
    shielded::Sealed { note: [seed; shielded::NOTE_CIPHERTEXT], change: [!seed; shielded::CHANGE_CIPHERTEXT] }
}

/// A deposit of `value` wei to `key`, hidden by the rcm `word(seed)`, into `ledger` as it stands: the queued message
/// and the note it makes in the ledger's next slot.
pub fn deposit(ledger: &Ledger, key: Word, value: u128, seed: u8) -> (Message, Note) {
    let rho = shielded::deposit_rho(&domain(), &ledger.accumulator());
    let note = Note { owner: shielded::address(&key), value, rho, rcm: word(seed) };
    let message =
        Message::Queued { first: note.inner().to_vec(), second: vec![], origin: origin(), value: aseity::number(value) };
    (message, note)
}

/// Consume a message through a leaf, as an observer checks it: the leaf's cycles.
pub fn settle(ledger: &mut Ledger, message: &Message) -> usize {
    let started = std::time::Instant::now();
    let (leaf, stats) = prove_leaf(ledger, message, &domain()).expect("it is consumed");
    println!("leaf: {} cycles, {:.2} s", stats.cycles, started.elapsed().as_secs_f64());
    leaf.verify(ledger).expect("the leaf verifies");
    stats.cycles
}

/// Deposit through a leaf: the note made, and its slot.
pub fn deposited(ledger: &mut Ledger, key: Word, value: u128, seed: u8) -> (Note, u32) {
    let (message, note) = deposit(ledger, key, value, seed);
    let slot = ledger.count as u32;
    settle(ledger, &message);
    assert_eq!(ledger.commitments.leaf(slot), note.commitment());
    (note, slot)
}

/// Deposit as the reference does, with no leaf.
pub fn given(ledger: &mut Ledger, key: Word, value: u128, seed: u8) -> (Note, u32) {
    let (message, note) = deposit(ledger, key, value, seed);
    let slot = ledger.count as u32;
    message.consume(ledger, &domain()).unwrap();
    (note, slot)
}

/// A batch's messages for the machine: its marker, then its entries if it is accepted.
pub fn batch(id: u8, time: u64, verdict: Verdict, entries: &[aseity::posted::Entry]) -> Vec<Message> {
    let e_m = entries.iter().fold([0; 32], |e, x| aseity::posted::entries_step(&e, &x.hash()));
    let mut out = vec![Message::Marker { batch: word(id), e_m, time, verdict }];
    if verdict == Verdict::Accepted {
        out.extend(entries.iter().cloned().map(Message::Entry));
    }
    out
}

/// An entry the standard refuses (its outputs do not read): a batch of it records an anchor all the same.
pub fn dud() -> aseity::posted::Entry {
    aseity::posted::Entry {
        machine: PLACE.machine,
        kind: shielded::SPEND,
        pid: shieldedapp::spend_program().id(),
        outputs: vec![],
        payload: vec![],
    }
}

/// A batch of one refused entry, as the reference does it: the anchor it records.
pub fn primed(ledger: &mut Ledger, id: u8, time: u64) {
    for message in batch(id, time, Verdict::Accepted, &[dud()]) {
        message.consume(ledger, &domain()).unwrap();
    }
}

/// A transaction of two dummies and two notes of nothing, anchored to the newest batch end.
pub fn nothing(ledger: &Ledger, key: Word, seed: u8) -> Transaction {
    Transaction::new(
        PLACE,
        ledger.anchor().expect("a batch has ended"),
        [Spend::dummy(key, word(seed.wrapping_add(100))), Spend::dummy(key, word(seed.wrapping_add(101)))],
        [output_for(&key, 0, word(seed)), output_for(&key, 0, word(seed + 1))],
        &[0; 20],
        0,
        sealed(seed),
    )
}

/// `from` sends all of `held`, in `slot`, to `to`, anchored to the newest batch end.
pub fn send(ledger: &Ledger, held: Note, slot: u32, from: Word, to: Word, seed: u8) -> Transaction {
    pay_out(ledger, held, slot, from, to, &[0; 20], 0, seed)
}

/// `from` spends `held`, in `slot`, paying `value` out to `account` and the rest to `to`.
#[allow(clippy::too_many_arguments)]
pub fn pay_out(
    ledger: &Ledger,
    held: Note,
    slot: u32,
    from: Word,
    to: Word,
    account: &[u8; 20],
    value: u128,
    seed: u8,
) -> Transaction {
    Transaction::new(
        PLACE,
        ledger.anchor().expect("a batch has ended"),
        [Spend::at(held, from, slot, &ledger.commitments), Spend::dummy(from, word(seed.wrapping_add(100)))],
        [output_for(&to, held.value - value, word(seed)), output_for(&from, 0, word(seed + 1))],
        account,
        value,
        sealed(seed),
    )
}

pub fn ends(before: &Ledger, after: &Ledger) -> hub::Ends {
    hub::Ends::of(&before.app(), &before.standard, &after.app(), &after.standard)
}

pub fn cell(bytes: &[u8]) -> F128 {
    F128::new(u64::from_le_bytes(bytes[..8].try_into().unwrap()), u64::from_le_bytes(bytes[8..16].try_into().unwrap()))
}

pub fn gpow(n: u64) -> F128 {
    let g = aseity::gpow(n);
    F128::new(g.c0, g.c1)
}

/// The stream `name` of `streams` with every entry replaced; made if there is none.
pub fn replaced(streams: &Streams, name: &str, with: Vec<Vec<F128>>) -> Streams {
    let mut out = streams.clone();
    match out.iter_mut().find(|(n, _)| n == name) {
        Some((_, held)) => *held = with,
        None => out.push((name.to_string(), with)),
    }
    out
}

/// The witness with every stream given many more entries than the leaf reads, each a copy of the stream's last: what
/// stops a forged run is then a check and not a stream run dry.
pub fn padded(streams: &Streams) -> Streams {
    let mut out = streams.clone();
    for (_, held) in &mut out {
        if let Some(last) = held.last().cloned() {
            held.extend(std::iter::repeat_n(last, 100));
        }
    }
    out
}

/// The leaf refuses `streams` claiming `ends` and naming `claim`, by a check: why.
pub fn refused_by_a_check(streams: &Streams, ends: hub::Ends, claim: Option<Word>) -> String {
    let why = app()
        .claim_leaf_refusal::<lean_vm_core::StableProver>(&domain(), ends, claim, to_witness(padded(streams)))
        .expect("the leaf refuses");
    assert!(!why.contains("witness stream"), "stopped for want of a witness, not by a check: {why}");
    println!("refused: {why}");
    why
}
