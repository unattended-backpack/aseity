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
            *slot = was * verifier::E::from(aseity::gpow(1));
            // A zero cell times anything is zero: it is moved one up instead.
            if *slot == was {
                *slot = was + verifier::E::new(1, 0);
            }
            assert!(!proves(fact, changed), "{} cell {cell}: it proved", own[stream].0);
            tried += 1;
        }
    }
    assert!(tried > 15);
    // A coin the tree does not hold: the empty leaf at its id is no coin's.
    let mut absent = own.clone();
    absent[1].1[0][..2].copy_from_slice(&aseity::cells(&[2; 32]));
    let missing = aseity::fact(&ledger.configuration(), &holding_statement(&[2; 32], &held));
    assert!(!proves(missing, absent));
}
