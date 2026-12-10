//! The shielded leaf proves what the reference accepts, refuses what it refuses, and every transaction it proves
//! announces the same sizes.

use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, MINT, Note, Spend, Transaction, Word, address};
use shieldedapp::{Refused, ZkLeaf, app, note_for, prove, prove_streams, witness_unchecked};

const DOMAIN: Word = [7; 32];

fn word(n: u8) -> Word {
    [n; 32]
}

/// A mint for `key`: dummies spent, the minted note and a zero note made.
fn mint(key: Word, rho: u8) -> (Transaction, Note) {
    let minted = note_for(&key, MINT, word(rho));
    let tx = Transaction {
        spends: [
            Spend::dummy(key, word(rho + 1)),
            Spend::dummy(key, word(rho + 2)),
        ],
        outputs: [minted, note_for(&key, 0, word(rho + 3))],
        mint: true,
    };
    (tx, minted)
}

/// The announced sizes: the proof's first eight scalars (the memory's log, six tables' rows, the rate).
fn announcement(leaf: &ZkLeaf) -> &[u8] {
    &leaf.proof[..8 * 16]
}

#[test]
fn the_app_fits_a_lift() {
    let app = app();
    println!(
        "shielded app: {} instructions, {} rows used, {} pages",
        app.program().code_len(),
        hub::App::rows_used(app.program()),
        app.pages()
    );
    assert!(app.pages() <= hub::MAX_PAGES);
}

#[test]
fn a_mint_and_transfers_verify_and_announce_one_shape() {
    let mut rng = StdRng::seed_from_u64(1);
    let (alice, bob) = (word(1), word(2));
    let mut ledger = Ledger::default();
    let (tx, minted) = mint(alice, 10);
    let leaf = prove(&ledger, &tx, &DOMAIN, &mut rng);
    leaf.verify(&mut ledger).unwrap();
    let mut leaves = vec![leaf];
    // Alice sends Bob 30 and keeps 70; Bob sends 30 back with a dummy beside it, no change.
    let to_bob = note_for(&bob, 30, word(20));
    let change = note_for(&alice, 70, word(21));
    let tx = Transaction {
        spends: [
            Spend {
                note: minted,
                key: alice,
                slot: 0,
            },
            Spend::dummy(alice, word(22)),
        ],
        outputs: [to_bob, change],
        mint: false,
    };
    let leaf = prove(&ledger, &tx, &DOMAIN, &mut rng);
    let replay = leaf.clone();
    leaf.verify(&mut ledger).unwrap();
    leaves.push(leaf);
    let tx = Transaction {
        spends: [
            Spend::dummy(bob, word(30)),
            Spend {
                note: to_bob,
                key: bob,
                slot: 2,
            },
        ],
        outputs: [note_for(&alice, 30, word(31)), note_for(&bob, 0, word(32))],
        mint: false,
    };
    let leaf = prove(&ledger, &tx, &DOMAIN, &mut rng);
    leaf.verify(&mut ledger).unwrap();
    leaves.push(leaf);
    assert_eq!((ledger.count, ledger.supply), (6, 100));
    // One shape: every transaction announces the same sizes. A proof's length varies only with how many of its
    // random queries share Merkle nodes, which the challenges decide, not the witness.
    for leaf in &leaves[1..] {
        assert_eq!(announcement(leaf), announcement(&leaves[0]));
    }
    let lengths: Vec<usize> = leaves.iter().map(|l| l.proof.len()).collect();
    println!("proof bytes: {lengths:?}");
    // A spent transaction again: its before is gone.
    assert_eq!(
        replay.clone().verify(&mut ledger.clone()),
        Err(Refused::Stale)
    );
}

#[test]
fn an_observer_refuses_what_the_proof_does_not_show() {
    let mut rng = StdRng::seed_from_u64(2);
    let alice = word(1);
    let ledger = Ledger::default();
    let (tx, _) = mint(alice, 10);
    let leaf = prove(&ledger, &tx, &DOMAIN, &mut rng);
    // Other published data: the state it rebuilds is not the one proven.
    let mut forged = leaf.clone();
    forged.first[100] ^= 1;
    assert_eq!(forged.verify(&mut ledger.clone()), Err(Refused::Mismatch));
    // A changed proof.
    let mut tampered = leaf.clone();
    let at = tampered.proof.len() / 2;
    tampered.proof[at] ^= 1;
    assert_eq!(tampered.verify(&mut ledger.clone()), Err(Refused::Proof));
    // Another machine's domain: the proof is of another word.
    let mut moved = leaf.clone();
    moved.domain = word(8);
    assert_eq!(moved.verify(&mut ledger.clone()), Err(Refused::Proof));
    leaf.verify(&mut ledger.clone()).unwrap();
}

/// What the leaf itself refuses, past the reference's checks: each a transaction no proof exists for.
#[test]
fn the_leaf_refuses_invalid_transactions() {
    let mut rng = StdRng::seed_from_u64(3);
    let (alice, bob) = (word(1), word(2));
    let mut ledger = Ledger::default();
    let (tx, minted) = mint(alice, 10);
    prove(&ledger, &tx, &DOMAIN, &mut rng)
        .verify(&mut ledger)
        .unwrap();
    let refuses = |ledger: &Ledger, tx: &Transaction, what: &str| {
        let (ends, streams) = witness_unchecked(ledger, tx);
        let mut rng = StdRng::seed_from_u64(4);
        let refusal = prove_streams(&DOMAIN, &ends, streams, &mut rng);
        assert!(refusal.is_err(), "{what} proved");
    };
    let honest = Transaction {
        spends: [
            Spend {
                note: minted,
                key: alice,
                slot: 0,
            },
            Spend::dummy(alice, word(22)),
        ],
        outputs: [note_for(&bob, 30, word(20)), note_for(&alice, 70, word(21))],
        mint: false,
    };
    // More made than spent.
    let mut more = honest;
    more.outputs[1].value = 71;
    refuses(&ledger, &more, "an unbalanced transaction");
    // A mint that makes more than the mint.
    let (mut greedy, _) = mint(alice, 40);
    greedy.outputs[1].value = 1;
    refuses(&ledger, &greedy, "an overminting transaction");
    // Bob spending Alice's note: his key's address is not its owner.
    let mut theft = honest;
    theft.spends[0].key = bob;
    refuses(&ledger, &theft, "a theft");
    // A note that is not in the tree, of a value above zero.
    let mut forged = honest;
    forged.spends[0].note = Note {
        owner: address(&alice),
        value: 100,
        rho: word(77),
    };
    refuses(&ledger, &forged, "a forged note");
    // The same note twice in one transaction: the second nullifier finds the first.
    let mut twice = honest;
    twice.spends[1] = twice.spends[0];
    twice.outputs = [
        note_for(&bob, 130, word(20)),
        note_for(&alice, 70, word(21)),
    ];
    refuses(&ledger, &twice, "a double spend within a transaction");
    // A note spent before: its nullifier is in the tree.
    let mut l2 = ledger.clone();
    prove(&l2, &honest, &DOMAIN, &mut rng)
        .verify(&mut l2)
        .unwrap();
    let mut again = honest;
    again.outputs = [note_for(&bob, 100, word(50)), note_for(&alice, 0, word(51))];
    refuses(&l2, &again, "a double spend");
    // The honest transaction, claiming to have consumed another message than its own: the leaf hashes the data it
    // publishes into the accumulator, so the claimed one is not what it reaches.
    let (mut ends, streams) = witness_unchecked(&ledger, &honest);
    let mut other = honest.published().message();
    other[0] ^= 1;
    let mut claimed = ledger.clone();
    claimed.apply(&honest.published()).unwrap();
    claimed.inbox = coins::accumulate(&ledger.inbox, &other, &[]);
    ends.after = claimed.config();
    ends.inbox = claimed.inbox;
    assert!(
        prove_streams(&DOMAIN, &ends, streams, &mut rng).is_err(),
        "a transaction consumed another's message"
    );
    // The honest one proves.
    let (ends, streams) = witness_unchecked(&ledger, &honest);
    assert!(prove_streams(&DOMAIN, &ends, streams, &mut rng).is_ok());
}
