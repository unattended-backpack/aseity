//! What the coins suites share: a machine's place and its keys, messages of each kind, batches, and the leaf proven
//! or refused.
#![allow(dead_code)]

use aseity::posted::{Entry as Posted, Verdict, entries_step};
use aseity::{address, number};
use coins::{Coin, Id, Key, Ledger, Outcome, Place, Posting, RULES, SPENT, Secret, Transfer, Why, Word, ZERO};
use coinsapp::witness::{self, Message};
use coinsapp::{app, spend_program};
use hub::Ends;
use lean_vm_core::StableProver;
use verifier::E;

pub const PLACE: Place = Place { chain: 1337, hub: [0x11; 20], machine: 2 };
pub const ALICE: Secret = [1u8; 32];
pub const BOB: Secret = [2u8; 32];
pub const ALICE_L1: [u8; 20] = [0xa1; 20];
pub const BOB_L1: [u8; 20] = [0xb0; 20];
/// The batches' time: epoch 2 of 2^10 seconds. A machine that has ended no batch is primed by a rejected one at
/// epoch 1, so an entry may expire from epoch 2 to 9.
pub const T0: u64 = 2_500;

pub fn domain() -> Word {
    PLACE.domain()
}

/// The key of a secret on the test's machine.
pub fn key(secret: &Secret) -> Key {
    PLACE.key(secret)
}

/// The expiry every test's entry carries: the batches' epoch.
pub fn expiry() -> u64 {
    T0 >> RULES.epoch_log
}

/// An id that looks like any other: a hash.
pub fn id(n: u8) -> Id {
    coins::hash(&[n; 32], &[0; 32])
}

pub fn salt(n: u8) -> [u8; 16] {
    [n; 16]
}

/// A coin of `value` wei.
pub fn coin(owner: Key, value: u128) -> Coin {
    Coin { owner, value: number(value) }
}

/// The number `2^bit + low`, for a `bit` of 128 or more: past what a `u128` holds.
pub fn wide(bit: usize, low: u128) -> Word {
    let mut word = number(low);
    word[31 - bit / 8] |= 1 << (bit % 8);
    word
}

/// The largest number: every bit set.
pub const MAX: Word = [0xff; 32];

/// A machine holding these coins, under the ids `id(n)`, with the ids `id(n)` of `spent` marked spent. Its purse
/// holds nothing: a test's state.
pub fn holding(coins: &[(u8, Coin)], spent: &[u8]) -> Ledger {
    let pairs: Vec<(Id, Coin)> = coins.iter().map(|&(n, coin)| (id(n), coin)).collect();
    let mut ledger = Ledger::with(&pairs);
    for &n in spent {
        ledger.tree.set(&id(n), SPENT);
    }
    ledger
}

/// A transfer of the coins `id(x)` and `id(y)`.
pub fn pay(x: u8, y: u8, to: Key, amount: u128) -> Transfer {
    Transfer::send([id(x), id(y)], to, number(amount))
}

/// A message posted through the vault from Alice's L1 account, holding `value` wei.
pub fn paid(first: &[u8], second: &[u8], value: u128) -> Message {
    Message::Vault(Posting::queued(first, second, address(&ALICE_L1), number(value)))
}

/// The deposit of `value` wei for `owner`, under the salt `salt(n)`.
pub fn deposit(owner: &Key, n: u8, value: u128) -> Message {
    paid(&coins::mint(owner, &salt(n)), b"", value)
}

/// A message through the vault that holds no wei.
pub fn unpaid(first: &[u8], second: &[u8]) -> Message {
    Message::Vault(Posting::queued(first, second, address(&ALICE_L1), ZERO))
}

/// The entry of `transfer` by the holder of `secret`, under the nonce `[x; 32]`.
pub fn entry(transfer: &Transfer, secret: &Secret, x: u8) -> Posted {
    transfer.entry(&PLACE, secret, &[x; 32], expiry(), &spend_program().id())
}

/// The batches `groups`, each accepted at `T0`, with the rejected batch that primes the window first if `ledger` has
/// ended none.
pub fn batches(ledger: &Ledger, groups: &[&[Posted]]) -> Vec<Message> {
    let mut out = Vec::new();
    if ledger.standard.end == 0 {
        out.push(Message::Marker { batch: [0xee; 32], e_m: [0xee; 32], time: T0 - 1_024, verdict: Verdict::Rejected });
    }
    for (k, entries) in groups.iter().enumerate() {
        let e_m = entries.iter().fold(ZERO, |e, x| entries_step(&e, &x.hash()));
        let batch = [k as u8 + 1 + ledger.standard.vacc[0]; 32];
        out.push(Message::Marker { batch, e_m, time: T0, verdict: Verdict::Accepted });
        out.extend(entries.iter().cloned().map(Message::Entry));
    }
    out
}

/// One batch of `entries`.
pub fn batch(ledger: &Ledger, entries: &[Posted]) -> Vec<Message> {
    batches(ledger, &[entries])
}

pub fn ends(leaf: &witness::Leaf) -> Ends {
    Ends { before: leaf.before, after: leaf.after, inbox: leaf.inbox }
}

/// The cycles of the leaf's proof of `ends` from `streams`, if it proves.
pub fn proves(domain: &Word, ends: Ends, streams: witness::Streams) -> Option<usize> {
    let (proof, stats) = app().prove_leaf::<StableProver>(domain, ends, streams, 1).ok()?;
    assert!(proof.verify(app()), "a proof made verifies");
    Some(stats.cycles)
}

/// Prove the machine's run over `messages`, which leaves it where the reference is left: the cycles, and what the
/// reference made of each message that is not a marker.
pub fn post(ledger: &mut Ledger, messages: &[Message]) -> (usize, Vec<Outcome>) {
    let leaf = witness::leaf_of(ledger, &domain(), messages);
    let cycles = proves(&domain(), ends(&leaf), leaf.streams.clone()).unwrap_or_else(|| {
        panic!("the leaf proves what the reference computed: {:?}", refusal(&domain(), ends(&leaf), &leaf.streams))
    });
    (cycles, leaf.outcomes)
}

/// [`post`] of one batch of `entries`.
pub fn post_batch(ledger: &mut Ledger, entries: &[Posted]) -> (usize, Vec<Outcome>) {
    let messages = batch(ledger, entries);
    post(ledger, &messages)
}

pub fn nothing(why: Why) -> Outcome {
    Outcome::Nothing(why)
}

/// Bytes that are the same every run.
pub fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

pub fn refusal(domain: &Word, ends: Ends, streams: &witness::Streams) -> Option<String> {
    app().leaf_refusal::<StableProver>(domain, ends, streams.clone())
}

/// The witness with every stream given many more entries than the leaf reads, each a copy of the stream's last.
/// A leaf ignores entries it does not read, so this changes nothing of an honest run; and a forged run that asks
/// for more than the honest one did is given it, so that what stops it is a check and not a stream run dry.
pub fn padded(streams: &witness::Streams) -> witness::Streams {
    let mut out = streams.clone();
    for (_, entries) in &mut out {
        if let Some(last) = entries.last().cloned() {
            entries.extend(std::iter::repeat_n(last, 400));
        }
    }
    out
}

pub fn entries<'a>(streams: &'a witness::Streams, name: &str) -> &'a [Vec<E>] {
    streams.iter().find(|(stream, _)| stream == name).map_or(&[], |(_, held)| held.as_slice())
}

/// The stream `name` of `streams` with every entry replaced, made if the witness has none of that name.
pub fn replaced(streams: &witness::Streams, name: &str, with: Vec<Vec<E>>) -> witness::Streams {
    let mut out = streams.clone();
    match out.iter_mut().find(|(stream, _)| stream == name) {
        Some((_, held)) => *held = with,
        None => out.push((name.to_string(), with)),
    }
    out
}

/// Kinds of refusal, by the function whose check refused.
pub type Kinds = std::collections::BTreeMap<String, usize>;

/// The forged witness is refused by a check of the guest's. The guest has three: an assertion that two values are
/// one (a second write to a cell written once, which the prover reports as a conflict); `assert_in_k`, an
/// assertion that a value is of the base field (compiled to a jump the machine cannot make on any other value);
/// and a range check (a read of memory at the value, which the machine can make only at a small generator power).
/// A witness the leaf could not read (a stream run dry, a stream given twice) is no evidence of a check, and
/// fails this; so does any other way of stopping, to be looked at. Returns what the prover said.
pub fn refused(what: &str, kinds: &mut Kinds, domain: &Word, ends: Ends, streams: &witness::Streams) -> String {
    let said = refusal(domain, ends, streams).unwrap_or_else(|| panic!("{what}: it proved"));
    assert!(!said.contains("witness stream"), "{what}: stopped for want of a witness, not by a check: {said}");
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
    said
}

/// Every cell the leaf is told of an honest run, changed one at a time in the streams `only` (all of them if it
/// is empty): with any one of them another, a check refuses the run. The witness is the padded one, so a change
/// that makes the leaf read further finds something to read. Returns how many runs were refused.
pub fn every_cell(leaf: &witness::Leaf, only: &[&str], kinds: &mut Kinds) -> usize {
    let base = padded(&leaf.streams);
    let mut tried = 0;
    for (stream, (name, held)) in leaf.streams.iter().enumerate() {
        if !only.is_empty() && !only.contains(&name.as_str()) {
            continue;
        }
        // What a message is has its own test (`forged.rs`); whether a tag is spent is the standard's branch, bound by
        // the conformance corpus and `crates/hub/tests/batches.rs`.
        if name == "cs_what" || name == "as_tspent" {
            continue;
        }
        for entry in 0..held.len() {
            let len = held[entry].len();
            // Every cell of a short entry; of a long one, its ends and two inside.
            let picks: Vec<usize> = if len <= 6 { (0..len).collect() } else { vec![0, 1, len / 2, len - 1] };
            for cell in picks {
                // Another value: the next one up, and (for a count, a digit or a byte held in the exponent) the
                // next power of the generator.
                for change in 0..2 {
                    let mut streams = base.clone();
                    let slot = &mut streams[stream].1[entry][cell];
                    let was = *slot;
                    *slot = if change == 0 { was + E::new(1, 0) } else { was * E::from(machine::gpow(1)) };
                    if *slot == was {
                        continue;
                    }
                    // The count of exits or of escrow entries, the spent list's slots, or the low tag's slot, `g^0`,
                    // one up is zero: no power of the generator. The standard asserts each is a product of powers of it, which no bits
                    // make zero, but the prover's machine computes those bits and refuses first, which is no evidence
                    // of a check.
                    let counted = (name == "as_ledger" && matches!(cell, 6 | 9 | 14)) || name == "as_tlow_slot";
                    if counted && *slot == E::new(0, 0) {
                        continue;
                    }
                    refused(&format!("{name} entry {entry} cell {cell}"), kinds, &domain(), ends(leaf), &streams);
                    tried += 1;
                }
            }
        }
    }
    tried
}
