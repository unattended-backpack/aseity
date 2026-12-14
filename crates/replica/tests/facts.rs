//! Facts routed to a shielded machine's queue and staged in its runs (`docs/contention.md`), as a replica reads them
//! from the hub's logs: a routed payment takes its place in the queue and in the projection ahead of anything batched,
//! a run of queued entries alone settles with nothing staged, and a payment that does not apply is consumed all the
//! same and changes nothing but the inbox.
//!
//! Dark since step 6b of `docs/posted-batches.md`: a shielded payment is a posted entry, and no machine applies a
//! fact entry. Step 6e retires the facts lane and this file with it.
#![cfg(any())]

use replica::{Replica, Settings, Source, logs, run};
use serde_json::Value;
use shielded::{Note, Output, Published, Spend, Transaction, Word};

const HUB: [u8; 20] = [0x11; 20];
const CHAIN: u64 = 1337;
const SHIELDED: Word = [0x5e; 32];
/// The payment fact program, as `Accepts` names it: its id is all a replica needs.
const PROGRAM: Word = [0xfa; 32];
const VAULT: [u8; 20] = [0x22; 20];

fn number(n: u64) -> Word {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn log(topics: &[Word], data: &[u8], block: u64, index: u64) -> Value {
    serde_json::json!({
        "address": replica::hex(&HUB),
        "topics": topics.iter().map(|t| replica::hex(t)).collect::<Vec<_>>(),
        "data": replica::hex(data),
        "blockNumber": format!("0x{block:x}"),
        "transactionHash": format!("0x{:064x}", block * 100 + index),
        "logIndex": format!("0x{index:x}"),
    })
}

fn accepts(machine: u64, program: &Word, block: u64) -> Value {
    log(&[replica::topic(replica::ACCEPTS), number(machine), *program], &[], block, 1)
}

/// The `Routed` log of a fact routed to `machine`'s queue at `index`.
fn routed(machine: u64, index: u64, fact: &Word, first: &[u8], block: u64) -> Value {
    let word = aseity::fact_word(&PROGRAM, fact);
    let commitment = aseity::fact_commitment(&aseity::flat(first), &word);
    let mut data = Vec::new();
    data.extend(number(index));
    data.extend(commitment);
    data.extend(PROGRAM);
    data.extend(fact);
    data.extend(number(160));
    data.extend(number(first.len() as u64));
    data.extend(first);
    data.resize(data.len().div_ceil(32) * 32, 0);
    log(&[replica::topic(replica::ROUTED), number(machine)], &data, block, 0)
}

fn domain() -> Word {
    replica::domain(CHAIN, &HUB, 0)
}

fn word(n: u8) -> Word {
    [n; 32]
}

fn sealed(seed: u8) -> shielded::Sealed {
    shielded::Sealed { note: [seed; shielded::NOTE_CIPHERTEXT], change: [seed ^ 0xa5; shielded::CHANGE_CIPHERTEXT] }
}

/// `from` sends all of `held`, in `slot` of `ledger`, to `to`.
fn send(ledger: &shielded::Ledger, held: Note, slot: u32, from: Word, to: Word, seed: u8) -> Published {
    Transaction::new(
        ledger.root(),
        [Spend::at(held, from, slot, &ledger.commitments), Spend::dummy(from, word(seed + 1))],
        [
            Output { owner: shielded::address(&to), value: held.value, rcm: word(seed) },
            Output { owner: shielded::address(&from), value: 0, rcm: word(seed + 2) },
        ],
        sealed(seed),
    )
    .published()
}

struct Chain {
    replica: Replica,
    /// The machine as the reference runs the logs so far.
    ledger: shielded::Ledger,
    block: u64,
    queue: Vec<Word>,
}

impl Chain {
    fn new() -> Self {
        let settings = Settings::standard(CHAIN, HUB, [1; 32], [2; 32], Some(SHIELDED));
        let mut replica = Replica::new(settings);
        let genesis = shielded::Ledger::default().config();
        replica.take_rpc_log(&logs::created(&HUB, 0, &SHIELDED, &VAULT, &genesis, "shielded", 1, 0)).unwrap();
        replica.take_rpc_log(&accepts(0, &PROGRAM, 1)).unwrap();
        Self { replica, ledger: shielded::Ledger::default(), block: 2, queue: Vec::new() }
    }

    fn take(&mut self, log: Value) {
        self.replica.take_rpc_log(&log).unwrap();
        self.block += 1;
    }

    /// A deposit of `value` to `key`, posted through the vault: its note and slot.
    fn deposit(&mut self, key: Word, value: u128, seed: u8) -> (Note, u32) {
        let rho = shielded::deposit_rho(&domain(), &self.ledger.inbox());
        let note = Note { owner: shielded::address(&key), value, rho, rcm: word(seed) };
        let entry = aseity::Entry::Queued { origin: aseity::address(&[0xee; 20]), value: aseity::number(value) };
        let slot = self.ledger.count as u32;
        self.ledger.take(&domain(), entry, &note.inner(), b"");
        let index = self.queue.len() as u64;
        self.queue.push(entry.commitment(&aseity::flat(&note.inner()), &aseity::flat(b"")));
        let block = self.block;
        self.take(logs::posted(&HUB, 0, index, &entry, &note.inner(), b"", block, 0));
        (note, slot)
    }

    /// Route `published`'s payment fact, naming slot `slot`, as the hub logs it.
    fn route(&mut self, published: &Published, slot: u32) -> Vec<u8> {
        let first = published.fact_entry(slot);
        let fact = published.payment_fact(&domain(), slot);
        let index = self.queue.len() as u64;
        self.queue.push(aseity::fact_commitment(&aseity::flat(&first), &aseity::fact_word(&PROGRAM, &fact)));
        let block = self.block;
        self.take(routed(0, index, &fact, &first, block));
        first
    }

    fn machine(&self) -> &replica::Followed {
        &self.replica.machines[0]
    }
}

#[test]
fn a_routed_payment_projects_and_settles_by_a_queue_walk() {
    let mut chain = Chain::new();
    let (alice, bob) = (word(0xa1), word(0xb0));
    let (note, slot) = chain.deposit(alice, 1_000, 1);
    let at = chain.ledger.anchors[&chain.ledger.root()];
    let pays = send(&chain.ledger, note, slot, alice, bob, 10);
    chain.route(&pays, at);
    assert_eq!(chain.machine().facts, Some(PROGRAM));
    assert_eq!(chain.machine().queue.len(), 2);
    assert!(chain.machine().queue[1].routed());
    let projected = chain.machine().tip_configuration().unwrap();
    let mut reference = chain.ledger.clone();
    reference
        .apply_fact(&domain(), &PROGRAM, &pays.fact_entry(at), &aseity::fact_word(&PROGRAM, &pays.payment_fact(&domain(), at)))
        .expect("the payment applies");
    assert_eq!(projected, reference.config(), "the projection applies the routed payment");
    assert!(chain.machine().alarm.is_none(), "{:?}", chain.machine().alarm);

    // The queue walked, unstaged: deposit and payment in one settlement.
    let inbox = chain.queue.iter().fold([0; 32], |acc, c| aseity::h(&acc, c));
    assert_eq!(inbox, reference.inbox());
    let reached = run::Point { accumulator: inbox, queue: 2, batched: false };
    let (genesis, block) = (chain.machine().settled, chain.block);
    chain.take(logs::settled(&HUB, 0, &genesis, &reference.config(), &reached, block, 0));
    let machine = chain.machine();
    assert!(machine.alarm.is_none(), "{:?}", machine.alarm);
    assert_eq!(machine.settled_count, 2);
    assert_eq!(machine.taken, 2);
    assert_eq!(machine.unsettled(), 0);
}

#[test]
fn a_routed_payment_goes_ahead_of_batched_messages_in_the_projection() {
    let mut chain = Chain::new();
    let (alice, bob) = (word(0xa1), word(0xb0));
    let (note, slot) = chain.deposit(alice, 1_000, 1);
    let at = chain.ledger.anchors[&chain.ledger.root()];
    // An operator's whole message taken into the projection, then a payment routed.
    let carried = replica::Taken::carried(b"a whole message", b"", false);
    let left = chain.replica.machines[0].admit(vec![carried.clone()]);
    assert!(left.is_empty());
    let pays = send(&chain.ledger, note, slot, alice, bob, 10);
    chain.route(&pays, at);
    let run: Vec<Source> = chain.machine().run().iter().map(|t| t.source).collect();
    assert_eq!(run, vec![Source::Queued(0), Source::Queued(1), Source::Whole], "rule F: routed before batched");
    // The projection's run stages: the routed fact as a queued entry, before the batched one.
    let entries = chain.machine().entries(0, 3);
    let kinds: Vec<run::Kind> = entries.iter().map(|(e, _)| e.kind).collect();
    assert_eq!(kinds, vec![run::Kind::Queued, run::Kind::Queued, run::Kind::Whole]);
}

#[test]
fn a_payment_that_does_not_apply_is_consumed_and_changes_nothing() {
    let mut chain = Chain::new();
    let (alice, bob) = (word(0xa1), word(0xb0));
    let (note, slot) = chain.deposit(alice, 1_000, 1);
    let at = chain.ledger.anchors[&chain.ledger.root()];
    let pays = send(&chain.ledger, note, slot, alice, bob, 10);
    chain.route(&pays, at);
    let once = chain.machine().tip_configuration().unwrap();
    // The same payment routed again: its nullifiers are spent, and only the inbox moves.
    chain.route(&pays, at);
    let machine = chain.machine();
    assert!(machine.alarm.is_none(), "{:?}", machine.alarm);
    assert_eq!(machine.run().len(), 3);
    let twice = machine.tip_configuration().unwrap();
    assert_ne!(once, twice, "its inbox moved");
    let record = &machine.records[2];
    assert_eq!(record.view["outcome"]["did"], "unapplied", "{}", record.view);
    assert_eq!(record.view["outcome"]["why"], "FirstSpent");
}

#[test]
fn a_staged_fact_entry_is_read_back_from_its_call() {
    let mut chain = Chain::new();
    let (alice, bob) = (word(0xa1), word(0xb0));
    let (note, slot) = chain.deposit(alice, 1_000, 1);
    let at = chain.ledger.anchors[&chain.ledger.root()];
    let pays = send(&chain.ledger, note, slot, alice, bob, 10);
    let first = pays.fact_entry(at);
    let word = aseity::fact_word(&PROGRAM, &pays.payment_fact(&domain(), at));
    let fact = replica::Taken::fact(&first, &word);
    assert!(chain.replica.machines[0].admit(vec![fact.clone()]).is_empty());
    let entries = chain.machine().entries(0, 2);
    assert_eq!(entries[1].0.kind, run::Kind::Fact);
    let from = chain.machine().start();
    let (calls, reached) = run::stages(0, from, &entries, 100_000);
    let block = chain.block;
    for call in &calls {
        chain.take(logs::staged(&HUB, &call.data, &call.reached, block, 0));
    }
    let after = chain.machine().tip_configuration().unwrap();
    let (genesis, block) = (chain.machine().settled, chain.block);
    chain.take(logs::settled(&HUB, 0, &genesis, &after, &reached, block, 0));
    let machine = chain.machine();
    assert!(machine.alarm.is_none(), "{:?}", machine.alarm);
    assert_eq!(machine.settled_count, 2);
    assert_eq!(machine.run()[1].source, Source::Fact);
    assert!(machine.tip_configuration() == Some(after));
}

#[test]
fn a_projected_route_is_its_routed_log_when_that_comes() {
    let mut chain = Chain::new();
    let (alice, bob) = (word(0xa1), word(0xb0));
    let (note, slot) = chain.deposit(alice, 1_000, 1);
    let at = chain.ledger.anchors[&chain.ledger.root()];
    let pays = send(&chain.ledger, note, slot, alice, bob, 10);
    let first = pays.fact_entry(at);
    let word = aseity::fact_word(&PROGRAM, &pays.payment_fact(&domain(), at));
    let projected = chain.replica.machines[0].project_route(&first, &word).expect("the machine takes facts");
    assert_eq!(projected.source, Source::Queued(1));
    let tip = chain.machine().tip_configuration();
    assert_eq!(chain.machine().projected_routes().len(), 1);
    // The settlement that routes it lands: its log is the projected message.
    chain.route(&pays, at);
    let machine = chain.machine();
    assert!(machine.projected_routes().is_empty());
    assert_eq!(machine.run().len(), 2, "one message, not two");
    assert_eq!(machine.tip_configuration(), tip);
    assert!(!machine.run()[1].at.tx.is_empty());
}

#[test]
fn a_message_queued_first_moves_a_projected_route_out() {
    let mut chain = Chain::new();
    let (alice, bob) = (word(0xa1), word(0xb0));
    let (note, slot) = chain.deposit(alice, 1_000, 1);
    let at = chain.ledger.anchors[&chain.ledger.root()];
    let pays = send(&chain.ledger, note, slot, alice, bob, 10);
    let word = aseity::fact_word(&PROGRAM, &pays.payment_fact(&domain(), at));
    chain.replica.machines[0].project_route(&pays.fact_entry(at), &word).unwrap();
    // A deposit takes queue place 1 first: the projection is moved out, to be projected again after it.
    chain.deposit(bob, 5, 2);
    let machine = chain.machine();
    assert!(machine.projected_routes().is_empty());
    assert_eq!(machine.run().iter().map(|t| t.source).collect::<Vec<_>>(), vec![Source::Queued(0), Source::Queued(1)]);
    assert!(machine.alarm.is_none(), "{:?}", machine.alarm);
    let again = chain.replica.machines[0].project_route(&pays.fact_entry(at), &word).unwrap();
    assert_eq!(again.source, Source::Queued(2));
}
