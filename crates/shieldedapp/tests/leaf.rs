//! The shielded app's two modes: a transaction's proof makes the claim of what the reference accepts and refuses
//! what it refuses, every transaction announcing the same sizes; a leaf applies what a transaction published or
//! passes a whole message, and nothing else.

use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, MINT, Note, Spend, Transaction, WINDOW, Word, ZERO};
use shieldedapp::{Message, Refused, TxProof, app, leaf_streams, note_for, proof_streams, prove_claim, prove_leaf, prove_transaction, to_witness};

const DOMAIN: Word = [7; 32];

fn word(n: u8) -> Word {
    [n; 32]
}

/// A mint of [`MINT`] to `key`, anchored to the ledger's newest root: dummies spent, the minted note and a zero note
/// made.
fn mint(ledger: &Ledger, key: Word, rho: u8) -> Transaction {
    Transaction {
        anchor: ledger.window[WINDOW - 1],
        spends: [Spend::dummy(key, word(rho + 1)), Spend::dummy(key, word(rho + 2))],
        outputs: [note_for(&key, MINT, word(rho)), note_for(&key, 0, word(rho + 3))],
        mint: true,
    }
}

/// `from` sends all of `held`, in `slot`, to `to`, anchored to the ledger's newest root.
fn send(ledger: &Ledger, held: Note, slot: u32, from: Word, to: Word, rho: u8) -> Transaction {
    Transaction {
        anchor: ledger.window[WINDOW - 1],
        spends: [Spend::at(held, from, slot, &ledger.commitments), Spend::dummy(from, word(rho + 1))],
        outputs: [note_for(&to, held.value, word(rho)), note_for(&from, 0, word(rho + 2))],
        mint: false,
    }
}

fn proven(tx: &Transaction, seed: u64) -> TxProof {
    let started = std::time::Instant::now();
    let proof = prove_transaction(tx, &DOMAIN, &mut StdRng::seed_from_u64(seed)).expect("a valid transaction");
    println!("transaction proof: {} bytes, {:.2} s", proof.proof.proof.len(), started.elapsed().as_secs_f64());
    assert!(proof.verify());
    proof
}

/// Apply a transaction's message through a leaf, as an observer checks it.
fn apply(ledger: &mut Ledger, proof: &TxProof) {
    let started = std::time::Instant::now();
    let (leaf, stats) = prove_leaf(ledger, &Message::Witnessed(proof.published), &DOMAIN).expect("it applies");
    println!("leaf: {} cycles, {:.2} s", stats.cycles, started.elapsed().as_secs_f64());
    assert_eq!(leaf.proof.claim, Some(proof.published.claim(&DOMAIN)));
    leaf.verify(ledger).expect("the leaf verifies");
}

/// The announced sizes: the proof's first eight scalars (the memory's log, six tables' rows, the rate).
fn announcement(proof: &TxProof) -> &[u8] {
    &proof.proof.proof[..8 * 16]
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
fn alice_to_bob_to_carol() {
    let (alice, bob, carol) = (word(1), word(2), word(3));
    let mut ledger = Ledger::default();
    let minted = mint(&ledger, alice, 10);
    let mint_proof = proven(&minted, 1);
    apply(&mut ledger, &mint_proof);
    let to_bob = send(&ledger, minted.outputs[0], 0, alice, bob, 20);
    let bob_proof = proven(&to_bob, 2);
    apply(&mut ledger, &bob_proof);
    let to_carol = send(&ledger, to_bob.outputs[0], 2, bob, carol, 30);
    let carol_proof = proven(&to_carol, 3);
    apply(&mut ledger, &carol_proof);
    assert_eq!((ledger.count, ledger.supply), (6, u64::from(MINT)));
    // Every transaction announces the same sizes.
    assert_eq!(announcement(&mint_proof), announcement(&bob_proof));
    assert_eq!(announcement(&bob_proof), announcement(&carol_proof));
}

#[test]
fn transactions_proven_on_one_anchor_apply_in_turn() {
    let (alice, bob) = (word(1), word(2));
    let mut ledger = Ledger::default();
    for (key, rho, seed) in [(alice, 10, 1), (bob, 14, 2)] {
        let tx = mint(&ledger, key, rho);
        apply(&mut ledger, &proven(&tx, seed));
    }
    // Both proven before either applies, against the same root.
    let from_alice = proven(&send(&ledger, note_for(&alice, MINT, word(10)), 0, alice, bob, 20), 3);
    let from_bob = proven(&send(&ledger, note_for(&bob, MINT, word(14)), 2, bob, alice, 30), 4);
    apply(&mut ledger, &from_alice);
    apply(&mut ledger, &from_bob);
    // Neither applies twice.
    assert!(prove_leaf(&ledger, &Message::Witnessed(from_alice.published), &DOMAIN).is_err());
}

#[test]
fn a_whole_message_is_passed() {
    let mut ledger = Ledger::default();
    let message = Message::Whole { first: b"anything at all".to_vec(), second: vec![0xff; 300] };
    let (leaf, _) = prove_leaf(&ledger, &message, &DOMAIN).expect("a whole message passes");
    assert_eq!(leaf.proof.claim, None);
    let before = ledger.clone();
    leaf.verify(&mut ledger).unwrap();
    assert_eq!(ledger.commitments.root(), before.commitments.root());
    assert_eq!(ledger.inbox, coins::accumulate(&before.inbox, b"anything at all", &[0xff; 300]));
}

/// The leaf's refusal of `streams` claiming `ends` and naming `claim`, which must name `check`.
fn refused(streams: shieldedapp::Streams, ends: hub::Ends, claim: Option<Word>, check: &str) {
    let why = app()
        .claim_leaf_refusal::<lean_vm_core::StableProver>(&DOMAIN, ends, claim, to_witness(streams))
        .expect("the leaf refuses");
    assert!(why.contains(check), "{why}");
}

#[test]
fn a_transactions_message_cannot_be_passed() {
    let ledger = Ledger::default();
    let published = mint(&ledger, word(1), 10).published();
    // A prover passing the witnessed message as if it were whole: its commitment's second half is the tag, which has
    // no inverse to show it is not.
    let mut streams = leaf_streams(&ledger, &Message::Whole { first: published.message(), second: vec![] });
    let whole = &mut streams.iter_mut().find(|(name, _)| name == "sh_whole").unwrap().1[0];
    whole[2] = primitives::field::F128::new(u64::from_le_bytes(*b"pcs/witn"), 0);
    whole[3] = primitives::field::F128::ZERO;
    let mut after = ledger.clone();
    after.inbox = coins::hash(&ledger.inbox, &published.commitment());
    let ends = hub::Ends { before: ledger.config(), after: after.config(), inbox: after.inbox };
    refused(streams, ends, None, "sh_pass");
}

#[test]
fn a_witnessed_message_that_does_not_apply_cannot_be_consumed() {
    let mut ledger = Ledger::default();
    let minted = mint(&ledger, word(1), 10);
    let published = minted.published();
    let fresh = ledger.clone();
    ledger.apply(&published).unwrap();
    let claim = Some(published.claim(&DOMAIN));
    let ends = |ledger: &Ledger| hub::Ends { before: ledger.config(), after: ledger.config(), inbox: ledger.inbox };
    // Again: its nullifiers are spent.
    refused(leaf_streams(&ledger, &Message::Witnessed(published)), ends(&ledger), claim, "sh_nullify");
    // Anchored to no root of the window.
    let stray = shielded::Published { anchor: word(99), ..published };
    refused(leaf_streams(&fresh, &Message::Witnessed(stray)), ends(&fresh), Some(stray.claim(&DOMAIN)), "sh_apply");
    // A mint byte that is no bit.
    let streams = leaf_streams(&fresh, &Message::Witnessed(published));
    let mut streams = streams;
    let msg = &mut streams.iter_mut().find(|(name, _)| name == "sh_message").unwrap().1[0];
    msg[10] = primitives::field::F128::new(2, 0);
    refused(streams, ends(&fresh), claim, "sh_apply");
    let _ = ZERO;
}

#[test]
fn a_transaction_that_lies_is_refused() {
    let ledger = Ledger::default();
    let (alice, bob) = (word(1), word(2));
    let mut rng = StdRng::seed_from_u64(9);
    let claim_of = |tx: &Transaction| tx.published().claim(&DOMAIN);
    // A note of value under no anchor.
    let forged = note_for(&bob, 50, word(40));
    let fake = Transaction {
        anchor: ledger.window[WINDOW - 1],
        spends: [Spend::at(forged, bob, 0, &ledger.commitments), Spend::dummy(bob, word(41))],
        outputs: [forged, note_for(&bob, 0, word(42))],
        mint: false,
    };
    let why = prove_claim(&DOMAIN, &claim_of(&fake), proof_streams(&fake), &mut rng).unwrap_err().to_string();
    assert!(why.contains("sh_spend"), "{why}");
    // Another key's note.
    let mut ledger = ledger;
    let minted = mint(&ledger, alice, 10);
    ledger.apply(&minted.published()).unwrap();
    let theft = Transaction {
        spends: [Spend::at(minted.outputs[0], bob, 0, &ledger.commitments), Spend::dummy(bob, word(43))],
        ..send(&ledger, minted.outputs[0], 0, alice, bob, 44)
    };
    assert!(prove_claim(&DOMAIN, &claim_of(&theft), proof_streams(&theft), &mut rng).is_err());
    // More out than in.
    let mut greedy = send(&ledger, minted.outputs[0], 0, alice, bob, 45);
    greedy.outputs[1] = note_for(&alice, 1, word(46));
    let why = prove_claim(&DOMAIN, &claim_of(&greedy), proof_streams(&greedy), &mut rng).unwrap_err().to_string();
    assert!(why.contains("app_proof"), "{why}");
    // A proof that claims other data than the transaction publishes.
    let honest = send(&ledger, minted.outputs[0], 0, alice, bob, 47);
    assert!(prove_claim(&DOMAIN, &claim_of(&greedy), proof_streams(&honest), &mut rng).is_err());
    let _ = Refused::Stale;
}
