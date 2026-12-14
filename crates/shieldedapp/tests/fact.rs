//! Payments as facts (`docs/contention.md`): a transaction proven once as a fact of the payment fact program, verified
//! once by the hub's fact node, and applied by a leaf that names no claim and lifts plainly, in whatever history. A
//! fact entry is consumed whatever it holds: the leaf applies the payment, or proves one of the reasons it does not
//! apply and leaves the configuration as it was, and no prover chooses between the two.

use primitives::field::F128;
use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, Note, Published, Spend, Transaction, Unapplied, Word};
use shieldedapp::{
    Message, Streams, app, fact_program, leaf_streams_on, lift, output_for, payment_node, prove_leaf, prove_payment,
    prove_transaction, to_witness,
};
use std::time::Instant;

const DOMAIN: Word = [7; 32];
const ETHER: u128 = 1_000_000_000_000_000_000;

fn word(n: u8) -> Word {
    [n; 32]
}

fn sealed(seed: u8) -> shielded::Sealed {
    shielded::Sealed { note: [seed; shielded::NOTE_CIPHERTEXT], change: [seed ^ 0xa5; shielded::CHANGE_CIPHERTEXT] }
}

/// Deposit `value` to `key` as the reference does: the note and its slot.
fn given(ledger: &mut Ledger, key: Word, value: u128, seed: u8) -> (Note, u32) {
    let rho = shielded::deposit_rho(&DOMAIN, &ledger.accumulator());
    let note = Note { owner: shielded::address(&key), value, rho, rcm: word(seed) };
    let message = Message::Queued {
        first: note.inner().to_vec(),
        second: vec![],
        origin: aseity::address(&[0xee; 20]),
        value: aseity::number(value),
    };
    let slot = ledger.count as u32;
    message.consume(ledger, &DOMAIN).unwrap();
    (note, slot)
}

/// `from` sends all of `held`, in `slot`, to `to`, anchored to the ledger's newest root.
fn send(ledger: &Ledger, held: Note, slot: u32, from: Word, to: Word, seed: u8) -> Transaction {
    Transaction::new(
        ledger.root(),
        [Spend::at(held, from, slot, &ledger.commitments), Spend::dummy(from, word(seed + 1))],
        [output_for(&to, held.value, word(seed)), output_for(&from, 0, word(seed + 2))],
        sealed(seed),
    )
}

/// The history slot of the ledger's newest root.
fn newest(ledger: &Ledger) -> u32 {
    ledger.anchors[&ledger.root()]
}

/// The word of the payment fact of `published` at `slot` on this machine, as the fact node states it.
fn fact_word(published: &Published, slot: u32) -> Word {
    aseity::fact_word(&fact_program().id(), &published.payment_fact(&DOMAIN, slot))
}

fn fact_message(published: &Published, slot: u32) -> Message {
    Message::Fact { first: published.fact_entry(slot), word: fact_word(published, slot) }
}

fn ends(before: &Ledger, after: &Ledger) -> hub::Ends {
    hub::Ends::of(&before.app(), &before.standard, &after.app(), &after.standard)
}

/// Prove the leaf of `message` against `ledger`, check it as an observer does, and move the ledger.
fn settle(ledger: &mut Ledger, message: &Message) {
    let started = Instant::now();
    let (leaf, stats) = prove_leaf(ledger, message, &DOMAIN).expect("a fact entry is always consumed");
    println!("fact leaf: {} cycles, {:.2} s", stats.cycles, started.elapsed().as_secs_f64());
    assert!(leaf.proof.claim.is_none(), "a fact entry's leaf names no claim");
    leaf.verify(ledger).expect("the leaf verifies");
}

/// The ledger after a refused fact entry: only its inbox has moved.
fn only_the_inbox_moved(before: &Ledger, after: &Ledger) {
    assert_eq!(before.app(), after.app(), "a refused payment changes nothing of the kind");
    assert_eq!(before.standard.held, after.standard.held);
    assert_eq!(before.standard.outbox.exits(), after.standard.outbox.exits());
    assert_ne!(before.inbox(), after.inbox(), "the entry is consumed");
}

#[test]
fn the_programs_compile_and_the_leaf_holds_the_fact_programs_id() {
    let fact = fact_program();
    println!("payment fact program: id {}, {} pages", hex(&fact.id()), fact.pages());
    println!("app: id {}, {} pages", hex(&app().id()), app().pages());
    assert!(fact.is_fact());
    assert_ne!(fact.id(), [0; 32]);
}

fn hex(w: &[u8]) -> String {
    w.iter().map(|b| format!("{b:02x}")).collect()
}

/// A payment proven once as a fact, verified once by a fact node, applied by a leaf that lifts plainly. Beside it,
/// what the witnessed lane costs: a claim lift, which verifies the transaction's proof again in every history.
#[test]
fn a_payment_proven_as_a_fact_applies_and_lifts_plainly() {
    let mut ledger = Ledger::default();
    let (alice, bob) = (word(0xa1), word(0xb0));
    let (note, slot) = given(&mut ledger, alice, ETHER, 1);
    let tx = send(&ledger, note, slot, alice, bob, 10);
    let at = newest(&ledger);

    let started = Instant::now();
    let payment = prove_payment(&tx, &DOMAIN, at, &mut StdRng::seed_from_u64(1)).expect("a valid transaction");
    println!("payment fact proof (zk): {} bytes, {:.2} s", payment.proof.proof.len(), started.elapsed().as_secs_f64());
    assert!(payment.verify());

    let started = Instant::now();
    let (node, stats) = payment_node(&payment, 1).expect("the fact node proves");
    println!("fact node: {} cycles, {} bytes, {:.2} s", stats.cycles, node.proof.len(), started.elapsed().as_secs_f64());
    assert_eq!(node.claim, hub::Claim::Fact { program: fact_program().id(), fact: payment.fact() });

    let message = payment.message();
    let before = ledger.clone();
    let started = Instant::now();
    let (leaf, stats) = prove_leaf(&ledger, &message, &DOMAIN).expect("consumed");
    println!("fact leaf: {} cycles, {:.2} s", stats.cycles, started.elapsed().as_secs_f64());
    assert!(leaf.proof.claim.is_none());
    let started = Instant::now();
    let (lifted, stats) = lift(&leaf, None, 1).expect("a fact entry's leaf lifts plainly");
    println!("plain lift: {} cycles, {} bytes, {:.2} s", stats.cycles, lifted.proof.len(), started.elapsed().as_secs_f64());
    leaf.verify(&mut ledger).expect("the leaf verifies");
    assert!(ledger.nullifiers.contains(&payment.published.nullifiers[0]));
    assert_ne!(ledger.app(), before.app());

    // The witnessed lane, for the same transaction against the same state.
    let witnessed = prove_transaction(&tx, &DOMAIN, &mut StdRng::seed_from_u64(2)).unwrap();
    let (wleaf, stats) = prove_leaf(&before, &Message::Witnessed(witnessed.published), &DOMAIN).unwrap();
    println!("witnessed leaf: {} cycles", stats.cycles);
    let started = Instant::now();
    let (_, stats) = lift(&wleaf, Some(&witnessed), 1).unwrap();
    println!("claim lift: {} cycles, {:.2} s", stats.cycles, started.elapsed().as_secs_f64());
}

/// A payment that loses a race is applied, unchanged, in the history that won: its fact is the same, so nothing of
/// the user's or of the fact node's is proven again, only its leaf.
#[test]
fn a_payment_moves_onto_another_history_with_only_its_leaf_reproven() {
    let mut ledger = Ledger::default();
    let (alice, bob, carol) = (word(0xa1), word(0xb0), word(0xc0));
    let (a, a_slot) = given(&mut ledger, alice, ETHER, 1);
    let (c, c_slot) = given(&mut ledger, carol, 2 * ETHER, 2);
    let at = newest(&ledger);
    let pays = send(&ledger, a, a_slot, alice, bob, 10);
    let rival = send(&ledger, c, c_slot, carol, bob, 20);
    let (pays, rival) = (pays.published(), rival.published());

    // Ours proven on the ledger as it stood; the rival's lands first.
    let mut ours = ledger.clone();
    settle(&mut ours, &fact_message(&pays, at));
    let mut won = ledger.clone();
    settle(&mut won, &fact_message(&rival, at));
    // The same entry, word and all, applies on the history that won.
    settle(&mut won, &fact_message(&pays, at));
    assert!(won.nullifiers.contains(&pays.nullifiers[0]) && won.nullifiers.contains(&rival.nullifiers[0]));
}

/// Each reason a fact entry does not apply, proven by its leaf, with nothing but the inbox moved.
#[test]
fn every_refusal_is_proven_and_changes_nothing() {
    let mut ledger = Ledger::default();
    let (alice, bob) = (word(0xa1), word(0xb0));
    let (note, slot) = given(&mut ledger, alice, ETHER, 1);
    let at = newest(&ledger);
    let tx = send(&ledger, note, slot, alice, bob, 10).published();

    let cases: Vec<(&str, Ledger, Message, Unapplied)> = {
        let mut cases = Vec::new();
        cases.push(("a stream of another length", ledger.clone(), Message::Fact { first: vec![9; 100], word: word(3) }, Unapplied::Length));
        cases.push(("another program's word", ledger.clone(), Message::Fact { first: tx.fact_entry(at), word: word(4) }, Unapplied::Word));
        cases.push(("another slot's word", ledger.clone(), Message::Fact { first: tx.fact_entry(at), word: fact_word(&tx, at + 1) }, Unapplied::Word));
        let mut zero = tx;
        zero.anchor = [0; 32];
        cases.push(("an anchor whose first cell is zero", ledger.clone(), fact_message(&zero, at), Unapplied::AnchorZero));
        let mut stray = tx;
        stray.anchor = word(0x55);
        cases.push(("an anchor the history does not hold there", ledger.clone(), fact_message(&stray, at), Unapplied::History));
        cases.push(("an anchor not a root yet", ledger.clone(), fact_message(&tx, at + 1), Unapplied::History));
        let mut spent = ledger.clone();
        spent.apply_fact(&DOMAIN, &fact_program().id(), &tx.fact_entry(at), &fact_word(&tx, at)).unwrap();
        cases.push(("its first nullifier spent", spent.clone(), fact_message(&tx, at), Unapplied::FirstSpent));
        let mut second = tx;
        second.nullifiers = [word(0x31), tx.nullifiers[0]];
        cases.push(("its second nullifier spent", spent, fact_message(&second, at), Unapplied::SecondSpent));
        let mut twice = tx;
        twice.nullifiers = [word(0x32), word(0x32)];
        cases.push(("its two nullifiers one", ledger.clone(), fact_message(&twice, at), Unapplied::SecondSpent));
        let mut full = ledger.clone();
        full.count = shielded::CAPACITY - 1;
        cases.push(("no room left", full, fact_message(&tx, at), Unapplied::Full));
        let mut greedy = tx;
        greedy.to = aseity::address(&[0x77; 20]);
        greedy.value = 5 * ETHER;
        cases.push(("a payout the machine cannot make", ledger.clone(), fact_message(&greedy, at), Unapplied::Exit));
        cases
    };
    for (what, state, message, why) in cases {
        let Message::Fact { first, word } = &message else { unreachable!() };
        assert_eq!(state.fact_outcome(&DOMAIN, &fact_program().id(), first, word).err(), Some(why), "{what}");
        let mut moved = state.clone();
        settle(&mut moved, &message);
        only_the_inbox_moved(&state, &moved);
        println!("refused and proven: {what}");
    }
}

fn replaced(streams: &Streams, name: &str, with: Vec<Vec<F128>>) -> Streams {
    let mut out = streams.clone();
    match out.iter_mut().find(|(n, _)| n == name) {
        Some((_, held)) => *held = with,
        None => out.push((name.to_string(), with)),
    }
    out
}

fn padded(streams: &Streams) -> Streams {
    let mut out = streams.clone();
    for (_, held) in &mut out {
        if let Some(last) = held.last().cloned() {
            held.extend(std::iter::repeat_n(last, 100));
        }
    }
    out
}

fn gpow(n: u64) -> F128 {
    let g = aseity::gpow(n);
    F128::new(g.c0, g.c1)
}

/// The leaf refuses `streams` claiming `ends` at a check in one of `checks`.
fn refused_at(streams: &Streams, ends: hub::Ends, checks: &[&str]) {
    let why = app()
        .claim_leaf_refusal::<lean_vm_core::StableProver>(&DOMAIN, ends, None, to_witness(padded(streams)))
        .expect("the leaf refuses");
    assert!(checks.iter().any(|check| why.contains(check)), "refused elsewhere than {checks:?}: {why}");
    println!("refused at {}", checks.iter().find(|c| why.contains(*c)).unwrap());
}

/// `streams` with every stream of `evidence` put in place of its own.
fn with(streams: &Streams, evidence: Streams) -> Streams {
    evidence.into_iter().fold(streams.clone(), |out, (name, held)| replaced(&out, &name, held))
}

/// No prover refuses a payment that applies, by any reason, and none applies one that does not: the outcome is
/// the entry's and the state's, never the prover's.
#[test]
fn the_outcome_is_not_the_provers_to_choose() {
    let mut ledger = Ledger::default();
    let (alice, bob) = (word(0xa1), word(0xb0));
    let (note, slot) = given(&mut ledger, alice, ETHER, 1);
    let at = newest(&ledger);
    let tx = send(&ledger, note, slot, alice, bob, 10).published();
    let applies = fact_message(&tx, at);
    let honest = leaf_streams_on(&ledger, &applies, &DOMAIN);
    let unchanged = {
        let Message::Fact { first, word } = &applies else { unreachable!() };
        let mut after = ledger.clone();
        let x = aseity::h(&coins::flat(first), word);
        after.standard.take(&aseity::Entry::Whole, &x, &aseity::FACTED, &mut aseity::Hints::default());
        ends(&ledger, &after)
    };
    let refusing = |reason: u64, evidence: Streams| {
        let forged = with(&honest, vec![
            ("sh_outcome".to_string(), vec![vec![F128::ZERO]]),
            ("sh_reason".to_string(), vec![vec![gpow(reason)]]),
        ]);
        with(&forged, evidence)
    };
    let pick = |streams: Streams, names: &[&str]| -> Streams {
        streams.into_iter().filter(|(n, _)| names.contains(&n.as_str())).collect()
    };

    // Not of a transaction's length, nor of another word: the cells told to differ are equal.
    let equal = vec![("sh_differ".to_string(), vec![vec![F128::ZERO, F128::ONE]])];
    refused_at(&refusing(0, equal.clone()), unchanged, &["sh_differ"]);
    refused_at(&refusing(1, equal), unchanged, &["sh_differ"]);
    // Its anchor's first cell is not zero.
    refused_at(&refusing(2, vec![]), unchanged, &["sh_refuse"]);
    // The history holds the anchor itself at its slot.
    let mut stray = tx;
    stray.anchor = word(0x55);
    let evidence = pick(leaf_streams_on(&ledger, &fact_message(&stray, at), &DOMAIN), &["sh_hist_other", "sh_hist_path", "sh_differ"]);
    refused_at(&refusing(3, evidence), unchanged, &["sh_differ"]);
    // Its nullifiers are not in the list: another leaf's path climbs elsewhere.
    let mut spent = ledger.clone();
    let mut other = tx;
    other.nullifiers = [word(0x41), word(0x42)];
    spent.apply_fact(&DOMAIN, &fact_program().id(), &other.fact_entry(at), &fact_word(&other, at)).unwrap();
    let mut first_spent = tx;
    first_spent.nullifiers[0] = word(0x41);
    let evidence = pick(leaf_streams_on(&spent, &fact_message(&first_spent, at), &DOMAIN), &["sh_member_next", "sh_member_slot", "sh_member_path"]);
    refused_at(&refusing(4, evidence), unchanged, &["sh_member"]);
    let mut second_spent = tx;
    second_spent.nullifiers[1] = word(0x41);
    let evidence = pick(
        leaf_streams_on(&spent, &fact_message(&second_spent, at), &DOMAIN),
        &["sh_low", "sh_low_slot", "sh_low_path", "sh_nf_path", "sh_member_next", "sh_member_slot", "sh_member_path"],
    );
    refused_at(&refusing(5, evidence), unchanged, &["sh_nullify", "sh_member"]);
    // The trees have room.
    refused_at(&refusing(6, vec![]), unchanged, &["sh_refuse"]);
    // Its payout, of nothing, is made.
    refused_at(&refusing(7, vec![]), unchanged, &["sh_refuse"]);

    // Applying, told of payments that do not apply.
    let applied = {
        let mut l = ledger.clone();
        applies.consume(&mut l, &DOMAIN).unwrap();
        l
    };
    let applying = |state: &Ledger, message: &Message, published: &Published, slot: u32| {
        let told = leaf_streams_on(state, message, &DOMAIN);
        let told = with(&told, vec![("sh_outcome".to_string(), vec![vec![F128::ONE]])]);
        with(&told, shieldedapp::apply_streams(state, published, slot))
    };
    // A spent note: its nullifier has no low leaf.
    refused_at(&applying(&applied, &applies, &tx, at), ends(&applied, &applied), &["sh_nullify", "sh_apply"]);
    // A stray anchor: the history does not hold it at its slot.
    refused_at(&applying(&ledger, &fact_message(&stray, at), &stray, at), ends(&ledger, &ledger), &["sh_apply"]);
    // Another program's word: not the fact of this message.
    let foreign = Message::Fact { first: tx.fact_entry(at), word: word(4) };
    refused_at(&applying(&ledger, &foreign, &tx, at), ends(&ledger, &ledger), &["sh_fact"]);
    // A slot the anchor does not stand at: the history holds no root there yet.
    refused_at(&applying(&ledger, &fact_message(&tx, at + 1), &tx, at + 1), ends(&ledger, &ledger), &["sh_apply"]);
    // No room left in the trees.
    let mut full = ledger.clone();
    full.count = shielded::CAPACITY - 1;
    refused_at(&applying(&full, &fact_message(&tx, at), &tx, at), ends(&full, &full), &["sh_apply", "sh_counts"]);
    // A payout the machine cannot make: it holds less than the payment pays out.
    let mut greedy = tx;
    greedy.to = aseity::address(&[0x77; 20]);
    greedy.value = 5 * ETHER;
    refused_at(&applying(&ledger, &fact_message(&greedy, at), &greedy, at), ends(&ledger, &ledger), &["sh_apply", "as_exit", "sh_fact"]);

    // A fact entry taken as a whole message, and a whole message as a fact entry: each is taken under the other's
    // tag, and the inbox it claims is not the one the entry makes.
    let Message::Fact { first, word: w } = &applies else { unreachable!() };
    let whole = Message::Whole { first: first.clone(), second: w.to_vec() };
    let as_whole = with(&leaf_streams_on(&ledger, &whole, &DOMAIN), vec![]);
    refused_at(&as_whole, unchanged, &["as_take", "as_inbox", "(in main "]);
    let as_fact = with(&honest, vec![]);
    let passed = {
        let mut after = ledger.clone();
        whole.consume(&mut after, &DOMAIN).unwrap();
        ends(&ledger, &after)
    };
    refused_at(&as_fact, passed, &["as_take", "as_inbox", "(in main "]);
}
