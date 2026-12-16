//! A fact about a machine: the holding program (`crates/coinsapp/guests/holding.py`) states that a coins machine's
//! configuration holds a coin, plainly and in zero knowledge, and the join takes it as a fact node. A fact that
//! does not hold of the configuration is proven by no witness.

use aseity::number;
use coins::{Coin, Ledger};
use coinsapp::{holding, holding_fact, holding_statement};
use hubsettle::{Plan, Report, fact_node, fact_proof};
use lean_vm_core::StableProver;

fn ledger() -> Ledger {
    let (alice, bob) = ([0xa1; 32], [0xb0; 32]);
    let mut ledger = Ledger::with(&[
        ([1; 32], Coin { owner: alice, value: number(20) }),
        ([0x80; 32], Coin { owner: bob, value: number(1_000_000_007) }),
    ]);
    // A ledger past its genesis: some wei held, an exit made.
    ledger.standard.held = number(1_000_000_027);
    ledger.standard.outbox.leaves.push(aseity::exit_leaf(&[7; 32], &number(3)));
    ledger
}

#[test]
fn a_coin_held_is_a_fact_of_the_configuration() {
    let ledger = ledger();
    let plan = Plan::default();
    let mut report = Report::default();
    for id in [[1u8; 32], [0x80; 32]] {
        let (fact, own) = holding_fact(&ledger, &id).expect("the ledger holds the coin");
        assert_eq!(fact, aseity::fact(&ledger.configuration(), &holding_statement(&id, &ledger.coins[&id])));
        for zk in [false, true] {
            let proof = fact_proof(holding(), fact, own.clone(), zk, &plan, &mut report);
            let node = fact_node(holding(), &proof, &plan, &mut report).expect("the fact node proves");
            assert_eq!(node.claim, hub::Claim::Fact { program: holding().id(), fact }, "the join states it");
        }
    }
    print!("{}", report.lines());
}

#[test]
fn what_the_configuration_does_not_hold_is_proven_by_no_witness() {
    let ledger = ledger();
    let id = [1u8; 32];
    let (fact, own) = holding_fact(&ledger, &id).unwrap();
    let proves = |fact: aseity::Word, own: hub::Witness| holding().prove_fact::<StableProver>(fact, own, 1).is_ok();
    assert!(proves(fact, own.clone()), "the honest witness proves");
    // Another value, another owner, another configuration: each a fact the program refuses to state.
    let other = |coin: Coin| aseity::fact(&ledger.configuration(), &holding_statement(&id, &coin));
    let held = ledger.coins[&id];
    assert!(!proves(other(Coin { value: number(21), ..held }), own.clone()));
    assert!(!proves(other(Coin { owner: [0xb0; 32], ..held }), own.clone()));
    assert!(!proves(aseity::fact(&Ledger::default().configuration(), &holding_statement(&id, &held)), own.clone()));
    // Every cell of the witness changed, one at a time: the fact no longer follows.
    let mut tried = 0;
    for (stream, (_, entries)) in own.iter().enumerate() {
        let len = entries[0].len();
        let picks: Vec<usize> = if len <= 8 { (0..len).collect() } else { vec![0, 1, len / 2, len - 2, len - 1] };
        for cell in picks {
            let mut changed = own.clone();
            let slot = &mut changed[stream].1[0][cell];
            let was = *slot;
            *slot = was * aseity::gpow(1);
            // A zero cell times anything is zero: it is moved one up instead.
            if *slot == was {
                *slot = was + verifier::E::new(1, 0, 0);
            }
            assert!(!proves(fact, changed), "{} cell {cell}: it proved", own[stream].0);
            tried += 1;
        }
    }
    assert!(tried > 15);
    // A coin the tree does not hold: the empty leaf at its id is no coin's.
    let mut absent = own.clone();
    absent[1].1[0][..2].copy_from_slice(&aseity::cells(&[2; 32]));
    absent[2].1[0] = ledger.tree.path(&[2; 32]).iter().flat_map(aseity::cells).collect();
    let missing = aseity::fact(&ledger.configuration(), &holding_statement(&[2; 32], &held));
    assert!(!proves(missing, absent));
}

/// A fact about a private machine, in zero knowledge: a shielded machine holds a note worth at least a floor,
/// unspent, and the fact says nothing of which note or whose. Refused for a floor above the note, under a key that is
/// not the note's, and once the note is spent.
#[test]
fn a_shielded_reserve_is_a_fact_that_names_no_note() {
    use aseity::posted::{Entry, Verdict, entries_step};
    use shielded::{Note, Place, Spend, Transaction};
    use shieldedapp::{Message, reserve, reserve_fact};
    let place = Place { chain: 1337, hub: [0x11; 20], machine: 3 };
    let domain = place.domain();
    let (alice, bob) = ([0xa1; 32], [0xb0; 32]);
    let ether = 1_000_000_000_000_000_000u128;
    let mut ledger = shielded::Ledger::default();
    let mut rhos = Vec::new();
    // Bob's deposit first, so the commitment tree is not alone with Alice's notes. Each deposit is two notes of half
    // its wei: the first of each is the one used here.
    for (key, rcm, value) in [(bob, [4; 32], ether / 5), (alice, [3; 32], 2 * ether)] {
        rhos.push(shielded::deposit_rhos(&domain, &ledger.accumulator())[0]);
        let deposit = Message::Queued {
            first: shielded::inner(&shielded::address(&key), &rcm).to_vec(),
            second: vec![],
            origin: aseity::address(&[0xa1; 20]),
            value: number(value),
        };
        deposit.consume(&mut ledger, &domain);
    }
    // A batch the standard refuses whole: its close records an anchor all the same.
    let batch = |ledger: &mut shielded::Ledger, id: u8, entries: &[Entry]| {
        let e_m = entries.iter().fold([0; 32], |e, x| entries_step(&e, &x.hash()));
        Message::Marker { batch: [id; 32], e_m, verdict: Verdict::Accepted }.consume(ledger, &domain);
        for entry in entries {
            Message::Entry(entry.clone()).consume(ledger, &domain);
        }
    };
    let dud = Entry { machine: place.machine, kind: shielded::SPEND, pid: [0; 32], outputs: vec![], payload: vec![] };
    batch(&mut ledger, 1, &[dud]);
    let note = Note { owner: shielded::address(&alice), value: ether, rho: rhos[1], rcm: [3; 32] };
    assert_eq!(ledger.commitments.leaf(2), note.commitment(), "Alice's deposit is in slot 2");
    let spend = Spend::at(note, alice, 2, &ledger.commitments);
    let payload = [0x9a; 32];
    let proves = |fact: aseity::Word, own: hub::Witness| reserve().prove_fact::<StableProver>(fact, own, 1).is_ok();

    // Held: proven in zero knowledge, and the join states it.
    let (fact, tag, own) = reserve_fact(&ledger, &place, &spend, ether / 2, &payload).expect("Alice holds half an ether");
    assert_eq!(tag, shielded::reserve_tag(&alice, &note.rho, &payload));
    // The tag is of nothing a spend publishes: not of the note's P1 tag.
    assert_ne!(tag, shielded::reserve_tag(&note.tag(&alice, &place), &[0; 32], &payload));
    let plan = Plan::default();
    let mut report = Report::default();
    let proof = fact_proof(reserve(), fact, own.clone(), true, &plan, &mut report);
    let node = fact_node(reserve(), &proof, &plan, &mut report).expect("the fact node proves");
    assert_eq!(node.claim, hub::Claim::Fact { program: reserve().id(), fact });
    print!("{}", report.lines());
    // The trace is the same for another note, of another value at another slot: its shape names no note.
    let bob_note = Note { owner: shielded::address(&bob), value: ether / 10, rho: rhos[0], rcm: [4; 32] };
    assert_eq!(ledger.commitments.leaf(0), bob_note.commitment(), "Bob's deposit is in slot 0");
    let (bob_fact, _, bob_own) =
        reserve_fact(&ledger, &place, &Spend::at(bob_note, bob, 0, &ledger.commitments), 1, &payload).unwrap();
    let cycles = |fact, own| reserve().prove_fact::<StableProver>(fact, own, 1).unwrap().1.cycles;
    assert_eq!(cycles(fact, own.clone()), cycles(bob_fact, bob_own));
    // Another payload, another tag: one note backs facts no reader links.
    let (_, other_tag, _) = reserve_fact(&ledger, &place, &spend, ether / 2, &[0x9b; 32]).unwrap();
    assert_ne!(other_tag, tag);
    // Another machine's place: the same note's fact is another statement, and the witness told it proves nothing.
    let elsewhere = Place { machine: 4, ..place };
    let mut moved = own.clone();
    moved.iter_mut().find(|(name, _)| name == "sh_place").unwrap().1[0][5] += verifier::E::new(1, 0, 0);
    let moved_fact = aseity::fact(
        &ledger.config(),
        &shielded::reserve_statement(&payload, ether / 2, &tag, &elsewhere.domain()),
    );
    assert!(!proves(moved_fact, moved));

    // A floor above the note: no fact, and the witness told a higher floor proves nothing.
    assert!(reserve_fact(&ledger, &place, &spend, ether + 1, &payload).is_none());
    let mut higher = own.clone();
    let floor = higher.iter_mut().find(|(name, _)| name == "rs_floor").unwrap();
    let cell = shielded::value_cell(ether + 1);
    floor.1[0][0] = verifier::E::new(
        u64::from_le_bytes(cell[..8].try_into().unwrap()),
        u64::from_le_bytes(cell[8..].try_into().unwrap()),
        0,
    );
    let higher_fact =
        aseity::fact(&ledger.config(), &shielded::reserve_statement(&payload, ether + 1, &tag, &domain));
    assert!(!proves(higher_fact, higher));
    // Under Bob's key, Alice's note is no note: its owner is not Bob's address.
    let mut stolen = own.clone();
    stolen.iter_mut().find(|(name, _)| name == "sh_key").unwrap().1[0] = aseity::cells(&bob).to_vec();
    let bob_tag = shielded::reserve_tag(&bob, &note.rho, &payload);
    let stolen_fact =
        aseity::fact(&ledger.config(), &shielded::reserve_statement(&payload, ether / 2, &bob_tag, &domain));
    assert!(!proves(stolen_fact, stolen));

    // Alice spends the note, a posted entry: at the configuration after, it is held no more.
    let tx = Transaction::new(
        place,
        ledger.anchor().unwrap(),
        [spend, Spend::dummy(alice, [6; 32])],
        [shieldedapp::output_for(&bob, ether / 4, [7; 32]), shieldedapp::output_for(&alice, ether * 3 / 4, [8; 32])],
        &[0; 20],
        0,
        shielded::Sealed { note: [1; shielded::NOTE_CIPHERTEXT], change: [2; shielded::CHANGE_CIPHERTEXT] },
    );
    let mut spent = ledger.clone();
    batch(&mut spent, 2, &[tx.entry(&shieldedapp::spend_program().id())]);
    assert_eq!(spent.count, ledger.count + 2, "the spend applies");
    assert!(reserve_fact(&spent, &place, &spend, ether / 2, &payload).is_none());
    // The control: Alice's change, unspent at the configuration after, proves there.
    let change = tx.outputs[1];
    let change_spend = Spend::at(change, alice, 5, &spent.commitments);
    assert_eq!(spent.commitments.leaf(5), change.commitment(), "the change is in slot 5");
    let (change_fact, _, mut stale) = reserve_fact(&spent, &place, &change_spend, ether / 2, &payload).unwrap();
    assert!(proves(change_fact, stale.clone()), "the control proves");
    // The same witness for the spent note: it is still under the commitment root, and the leaf below its tag, whose
    // next is now the tag itself, brackets nothing.
    let spent_tag = note.tag(&alice, &place);
    let tags = &spent.standard.tags;
    let low_slot = tags.low(&spent_tag);
    let low = tags.leaves[low_slot as usize];
    assert_eq!(low.next, spent_tag, "the low leaf points at the spent tag");
    let set = |stale: &mut hub::Witness, name: &str, cells: Vec<verifier::E>| {
        stale.iter_mut().find(|(n, _)| n == name).unwrap().1[0] = cells;
    };
    let words = |words: &[aseity::Word]| -> Vec<verifier::E> { words.iter().flat_map(aseity::cells).collect() };
    let own_of = |name: &str| own.iter().find(|(n, _)| n == name).unwrap().1[0].clone();
    for name in ["sh_note", "sh_slot"] {
        set(&mut stale, name, own_of(name));
    }
    set(&mut stale, "sh_cm_path", words(&spent.commitments.path(2)));
    set(&mut stale, "as_tlow", words(&[low.value, low.next]));
    set(&mut stale, "as_tlow_slot", vec![verifier::E::from(aseity::gpow(low_slot))]);
    set(&mut stale, "as_tpath", words(&tags.path(low_slot)));
    let spent_fact = aseity::fact(&spent.config(), &shielded::reserve_statement(&payload, ether / 2, &tag, &domain));
    assert!(!proves(spent_fact, stale));
}
