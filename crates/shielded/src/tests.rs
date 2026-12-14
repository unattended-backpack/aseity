use super::*;

const PLACE: Place = Place { chain: 1, hub: [0x11; 20], machine: 4 };
const PID: Word = [0x9d; 32];
/// A batch's time: epoch 2 of the machine's 2^10-second epochs.
const T0: u64 = 2_500;

fn domain() -> Word {
    PLACE.domain()
}

fn word(n: u8) -> Word {
    [n; 32]
}

fn output(key: &SpendingKey, value: u128, seed: u8) -> Output {
    Output { owner: address(key), value, rcm: word(seed) }
}

fn ciphertexts(seed: u8) -> Sealed {
    Sealed { note: [seed; NOTE_CIPHERTEXT], change: [seed ^ 0xff; CHANGE_CIPHERTEXT] }
}

fn queued(value: u128) -> Entry {
    Entry::Queued { origin: aseity::address(&[0xee; 20]), value: aseity::number(value) }
}

/// A deposit of `value` wei to `key`, hidden by `rcm` of `seed`: the note it makes, and its slot.
fn deposit(ledger: &mut Ledger, key: SpendingKey, value: u128, seed: u8) -> (Note, u32) {
    let rho = deposit_rho(&domain(), &ledger.accumulator());
    let note = Note { owner: address(&key), value, rho, rcm: word(seed) };
    let Taken::Deposited { commitment, slot } = ledger.take(&domain(), queued(value), &note.inner(), b"") else {
        panic!("a deposit makes a note")
    };
    assert_eq!(commitment, note.commitment());
    (note, slot)
}

/// Post one accepted batch of `entries` for the machine at `time`: what each came to.
fn batch(ledger: &mut Ledger, id: u8, time: u64, entries: &[aseity::posted::Entry]) -> Vec<Consumed> {
    let e_m = entries.iter().fold(ZERO, |e, x| aseity::posted::entries_step(&e, &x.hash()));
    let mut hints = Hints::default();
    ledger.take_marker(&word(id), &e_m, time, Verdict::Accepted, &mut hints);
    entries.iter().map(|x| ledger.take_entry(x, &mut hints)).collect()
}

/// A batch whose one entry is refused: it records an anchor all the same.
fn prime(ledger: &mut Ledger, id: u8, time: u64) {
    let dud = aseity::posted::Entry { machine: PLACE.machine, kind: SPEND, pid: PID, outputs: vec![], payload: vec![] };
    let consumed = batch(ledger, id, time, &[dud]);
    assert!(consumed[0].applied.is_none() && consumed[0].standard.closed);
}

/// A transaction of two dummies and two notes of nothing, anchored to the newest batch end.
fn nothing(ledger: &Ledger, key: SpendingKey, seed: u8) -> Transaction {
    Transaction::new(
        PLACE,
        ledger.anchor().expect("a batch has ended"),
        [Spend::dummy(key, word(seed.wrapping_add(100))), Spend::dummy(key, word(seed.wrapping_add(101)))],
        [output(&key, 0, seed), output(&key, 0, seed + 1)],
        &[0; 20],
        0,
        ciphertexts(seed),
    )
}

/// `from` sends all of `held`, in `slot`, to `to`, anchored to the newest batch end.
fn send(ledger: &Ledger, held: Note, slot: u32, from: SpendingKey, to: SpendingKey, seed: u8) -> Transaction {
    Transaction::new(
        PLACE,
        ledger.anchor().expect("a batch has ended"),
        [Spend::at(held, from, slot, &ledger.commitments), Spend::dummy(from, word(seed + 100))],
        [output(&to, held.value, seed), output(&from, 0, seed + 1)],
        &[0; 20],
        0,
        ciphertexts(seed),
    )
}

#[test]
fn alice_to_bob_to_carol() {
    let (alice, bob, carol) = (word(1), word(2), word(3));
    let mut ledger = Ledger::default();
    let (note, slot) = deposit(&mut ledger, alice, 100, 10);
    assert_eq!((slot, ledger.count, ledger.held()), (0, 2, aseity::number(100)));
    prime(&mut ledger, 1, T0);
    let to_bob = send(&ledger, note, slot, alice, bob, 20);
    to_bob.check().unwrap();
    let out = batch(&mut ledger, 2, T0 + 10, &[to_bob.entry(&PID)]);
    assert_eq!(out[0].applied, Some(to_bob.published()));
    let to_carol = send(&ledger, to_bob.outputs[0], 2, bob, carol, 30);
    to_carol.check().unwrap();
    // Bob's note twice in one batch: the second is refused by the standard, its tag spent by the first.
    let out = batch(&mut ledger, 3, T0 + 20, &[to_carol.entry(&PID), to_carol.entry(&PID)]);
    assert!(out[0].applied.is_some());
    assert_eq!((out[1].applied, out[1].standard.refusal), (None, Some(aseity::Refusal::Spent)));
    assert_eq!((ledger.count, ledger.standard.tags.slots()), (6, 5));
    assert_eq!(ledger.records.len(), 3, "every accepted batch records its end");
    // Bob's key cannot spend Carol's note, and a note under no anchor spends nothing.
    let theft = Transaction {
        spends: [Spend::at(to_carol.outputs[0], bob, 4, &ledger.commitments), Spend::dummy(bob, word(200))],
        ..send(&ledger, to_carol.outputs[0], 4, carol, bob, 40)
    };
    assert_eq!(theft.check(), Err(Invalid::NotOwner));
    let forged = Note { owner: address(&bob), value: 50, rho: word(50), rcm: word(50) };
    let fake = Transaction::new(
        PLACE,
        ledger.anchor().unwrap(),
        [Spend::at(forged, bob, 1, &ledger.commitments), Spend::dummy(bob, word(201))],
        [output(&bob, 50, 50), output(&bob, 0, 51)],
        &[0; 20],
        0,
        ciphertexts(50),
    );
    assert_eq!(fake.check(), Err(Invalid::NotInTree));
}

#[test]
fn a_spend_is_good_for_e_epochs_after_its_anchor() {
    let alice = word(1);
    let mut ledger = Ledger::default();
    // No batch has ended: nothing to anchor to, and the first batch records the first anchor.
    assert_eq!(ledger.anchor(), None);
    prime(&mut ledger, 1, T0);
    let (root, slot, expiry) = ledger.anchor().unwrap();
    assert_eq!((slot, expiry), (0, (T0 >> RULES.epoch_log) + RULES.life));
    assert_eq!(root, ledger.root());
    let tx = nothing(&ledger, alice, 10);
    // Past its expiry the standard refuses it as expired; at its last epoch it applies.
    let late = (expiry + 1) << RULES.epoch_log;
    let mut stale = ledger.clone();
    let out = batch(&mut stale, 2, late, &[tx.entry(&PID)]);
    assert_eq!(out[0].standard.refusal, Some(aseity::Refusal::Expired));
    let out = batch(&mut ledger, 2, expiry << RULES.epoch_log, &[tx.entry(&PID)]);
    assert!(out[0].applied.is_some());
}

#[test]
fn the_kind_refuses_what_it_cannot_apply() {
    let alice = word(1);
    let mut ledger = Ledger::default();
    prime(&mut ledger, 1, T0);
    let tx = nothing(&ledger, alice, 10);
    let refused = |ledger: &Ledger, entry: aseity::posted::Entry| {
        let mut l = ledger.clone();
        let out = batch(&mut l, 9, T0 + 10, &[entry]);
        assert!(out[0].standard.refusal.is_none(), "the standard takes it");
        assert_eq!(l.app(), {
            let mut r = ledger.clone();
            r.record_for_test(T0 + 10);
            r.app()
        });
        out[0].unapplied
    };
    // Another kind; a payload of another length; a slot that is no count.
    let mut other = tx.entry(&PID);
    other.kind = 3;
    assert_eq!(refused(&ledger, other), Some(Unapplied::Kind));
    let mut short = tx;
    short.sealed.change = [0; CHANGE_CIPHERTEXT];
    let mut entry = short.entry(&PID);
    entry.payload.pop();
    let mut outputs = aseity::posted::Outputs::read(&entry.outputs).unwrap();
    outputs.msg_hash = keccak256::hash(&entry.payload);
    entry.outputs = outputs.bytes();
    assert_eq!(refused(&ledger, entry), Some(Unapplied::Length));
    let mut entry = tx.entry(&PID);
    entry.payload[32] = 1;
    assert_eq!(refused(&ledger, entry), Some(Unapplied::Slot));
    // Another expiry than its anchor's, and a slot where another root is recorded.
    let mut entry = tx.entry(&PID);
    let mut outputs = aseity::posted::Outputs::read(&entry.outputs).unwrap();
    outputs.expiry += 1;
    entry.outputs = outputs.bytes();
    assert_eq!(refused(&ledger, entry), Some(Unapplied::History));
    let wrong = Transaction { slot: 1, ..tx };
    assert_eq!(refused(&ledger, wrong.entry(&PID)), Some(Unapplied::History));
    // More paid out than the machine holds.
    let greedy = Transaction { to: aseity::address(&[0xa1; 20]), value: 5, ..tx };
    assert_eq!(refused(&ledger, greedy.entry(&PID)), Some(Unapplied::Exit));
}

impl Ledger {
    /// The ledger after an accepted batch at `time` that applies nothing, for comparing kind words.
    fn record_for_test(&mut self, time: u64) {
        self.standard.end = time >> RULES.epoch_log;
        self.record();
    }
}

#[test]
fn deposits_come_in_and_payments_go_out() {
    let (alice, bob) = (word(1), word(2));
    let mut ledger = Ledger::default();
    let (a, a_slot) = deposit(&mut ledger, alice, 70, 10);
    let (b, b_slot) = deposit(&mut ledger, bob, 1 << 100, 11);
    assert_eq!((a_slot, b_slot), (0, 2));
    assert_eq!(ledger.held(), aseity::add(&aseity::number(70), &aseity::number(1 << 100)));
    assert_eq!(ledger.commitments.leaf(1), ZERO);
    assert!(ledger.records.is_empty(), "a deposit records no anchor");
    prime(&mut ledger, 1, T0);
    // Alice pays out 30 of her 70 to an L1 account and keeps 40; the 30 leave through the outbox.
    let out = Transaction::new(
        PLACE,
        ledger.anchor().unwrap(),
        [Spend::at(a, alice, a_slot, &ledger.commitments), Spend::dummy(alice, word(150))],
        [output(&alice, 40, 20), output(&alice, 0, 21)],
        &[0xa1; 20],
        30,
        ciphertexts(20),
    );
    out.check().unwrap();
    assert!(batch(&mut ledger, 2, T0 + 10, &[out.entry(&PID)])[0].applied.is_some());
    assert_eq!(ledger.standard.outbox.leaves, [aseity::exit_leaf(&aseity::address(&[0xa1; 20]), &aseity::number(30))]);
    assert_eq!(ledger.held(), aseity::add(&aseity::number(40), &aseity::number(1 << 100)));
    // Paying out more than the notes spent is unbalanced.
    let greedy = Transaction::new(
        PLACE,
        ledger.anchor().unwrap(),
        [Spend::at(b, bob, b_slot, &ledger.commitments), Spend::dummy(bob, word(151))],
        [output(&bob, 0, 22), output(&bob, 0, 23)],
        &[0xb0; 20],
        (1 << 100) + 1,
        ciphertexts(22),
    );
    assert_eq!(greedy.check(), Err(Invalid::Unbalanced));
}

#[test]
fn what_is_no_deposit_is_paid_back_or_passed() {
    let mut ledger = Ledger::default();
    let origin = aseity::address(&[0xee; 20]);
    assert_eq!(ledger.take(&domain(), queued(5), &[7; 33], b""), Taken::Refunded { exit: Some(0) });
    let mut huge = [0u8; 32];
    huge[15] = 1;
    let entry = Entry::Queued { origin, value: huge };
    assert_eq!(ledger.take(&domain(), entry, &[7; 32], b""), Taken::Refunded { exit: Some(1) });
    assert_eq!((ledger.held(), ledger.count), (ZERO, 0));
    let before = ledger.clone();
    assert_eq!(ledger.take(&domain(), queued(0), &[7; 32], b""), Taken::Passed);
    assert_eq!((ledger.count, ledger.app()), (before.count, before.app()));
    assert_ne!(ledger.inbox(), before.inbox());
}

#[test]
fn a_notes_tag_is_of_its_machine_and_a_payer_cannot_choose_a_rho() {
    let (alice, carol) = (word(1), word(3));
    let mut ledger = Ledger::default();
    let (note, slot) = deposit(&mut ledger, alice, 100, 10);
    let (second, _) = deposit(&mut ledger, alice, 100, 10);
    assert_ne!(note.rho, second.rho, "two deposits of one inner commitment differ in rho");
    let elsewhere = Place { machine: 5, ..PLACE };
    assert_ne!(note.tag(&alice, &PLACE), note.tag(&alice, &elsewhere));
    assert_eq!(note.tag(&alice, &PLACE), aseity::posted::credential_tag(1, &[0x11; 20], 4, &alice, &note.rho));
    prime(&mut ledger, 1, T0);
    let honest = send(&ledger, note, slot, alice, carol, 20);
    honest.check().unwrap();
    let mut gold = honest;
    gold.outputs[0].rho = word(99);
    assert_eq!(gold.check(), Err(Invalid::Rho));
    let mut hidden = honest.outputs[0];
    hidden.rcm = word(77);
    assert_ne!(hidden.commitment(), honest.outputs[0].commitment());
}

#[test]
fn a_message_reads_back_and_its_outputs_bind_it() {
    let mut ledger = Ledger::default();
    prime(&mut ledger, 1, T0);
    let tx = nothing(&ledger, word(1), 10);
    let message = tx.published().message();
    assert_eq!(message.len(), MESSAGE_BYTES);
    assert_eq!(Published::from_message(&message), Some(tx.published()));
    assert_eq!(Published::from_message(&message[1..]), None);
    let outputs = aseity::posted::Outputs::read(&tx.entry(&PID).outputs).unwrap();
    assert_eq!((outputs.msg_hash, outputs.tags.clone()), (keccak256::hash(&message), tx.tags().to_vec()));
    assert_eq!(outputs.expiry, tx.expiry);
}

#[test]
fn a_reveal_claims_its_escrow_and_spends_from_the_same_list_as_a_spend() {
    let alice = word(1);
    let mut ledger = Ledger::default();
    let (note, slot) = deposit(&mut ledger, alice, 100, 10);
    prime(&mut ledger, 1, T0);
    let commit = Entry::Queued { origin: aseity::address(&[0xa1; 20]), value: aseity::number(7) };
    // Alice's note through a spend, then the same note through a reveal: the standard refuses the reveal, its tag
    // spent, and the escrow's entry waits.
    let tx = send(&ledger, note, slot, alice, alice, 20);
    assert!(batch(&mut ledger, 2, T0 + 10, &[tx.entry(&PID)])[0].applied.is_some());
    let mut spent = tx;
    spent.deposit = 7;
    spent.outputs[1].value += 7;
    let reveal = spent.reveal(&word(0xbb), 0);
    ledger.take(&domain(), commit, b"", &reveal.c);
    assert_eq!(ledger.escrowed(&reveal.c, 0), Some(aseity::number(7)));
    let refused = batch(&mut ledger, 3, T0 + 20, &[spent.reveal_entry(&PID, &reveal)]);
    assert_eq!(refused[0].standard.refusal, Some(aseity::Refusal::Spent));
    assert!(ledger.escrowed(&reveal.c, 0).is_some());
    // A fresh reveal: its entry's number names no entry, names one under another commitment, or claims more wei
    // than the entry holds, and the kind refuses it; named rightly, it applies and claims the entry.
    let fresh = nothing(&ledger, alice, 30);
    let mut opened = fresh;
    opened.deposit = 7;
    opened.outputs[0].value = 7;
    opened.check_opened().unwrap();
    let right = opened.reveal(&word(0xbc), 1);
    ledger.take(&domain(), commit, b"", &right.c);
    let far = Reveal { index: [0xff; 32], ..right };
    let other = opened.reveal(&word(0xbc), 0);
    let greedy = Reveal { deposit: aseity::number(8), ..right };
    let entries = [far, other, greedy].map(|r| opened.reveal_entry(&PID, &r));
    let why: Vec<_> = batch(&mut ledger, 4, T0 + 30, &entries).iter().map(|c| c.unapplied).collect();
    assert_eq!(why, [Some(Unapplied::Index), Some(Unapplied::Escrow), Some(Unapplied::Escrow)]);
    let held = ledger.held();
    let applied = batch(&mut ledger, 5, T0 + 40, &[opened.reveal_entry(&PID, &right)]);
    assert_eq!(applied[0].applied, Some(opened.published()));
    assert_eq!(ledger.escrowed(&right.c, 1), None, "the entry is claimed");
    assert_eq!(ledger.held(), held, "its wei was held already, and is now the notes'");
    // The spend of the same tags after it is refused by the standard.
    let again = batch(&mut ledger, 6, T0 + 50, &[fresh.entry(&PID)]);
    assert_eq!(again[0].standard.refusal, Some(aseity::Refusal::Spent));
    // A reveal whose second input is worth something is no valid one.
    let mut two = opened;
    two.spends[1].note.value = 1;
    assert!(two.check_opened().is_err());
}
