//! The shielded app's two modes: a transaction's proof makes the claim of what the reference accepts and refuses
//! what it refuses, every transaction announcing the same sizes; a leaf applies what a transaction published or
//! passes a whole message, and nothing else.

use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, MINT, Note, Spend, Transaction, Word, ZERO};
use shieldedapp::{
    Message, Refused, TxProof, app, leaf_streams, output_for, proof_streams, prove_claim, prove_leaf,
    prove_transaction, to_witness,
};

const DOMAIN: Word = [7; 32];

fn word(n: u8) -> Word {
    [n; 32]
}

/// A mint of [`MINT`] to `key`, anchored to the ledger's newest root: dummies spent, the minted note and a zero note
/// made.
fn mint(ledger: &Ledger, key: Word, seed: u8) -> Transaction {
    Transaction::new(
        ledger.root(),
        [Spend::dummy(key, word(seed + 1)), Spend::dummy(key, word(seed + 2))],
        [output_for(&key, MINT, word(seed)), output_for(&key, 0, word(seed + 3))],
        true,
        sealed(seed),
    )
}

/// `from` sends all of `held`, in `slot`, to `to`, anchored to the ledger's newest root.
fn send(ledger: &Ledger, held: Note, slot: u32, from: Word, to: Word, seed: u8) -> Transaction {
    Transaction::new(
        ledger.root(),
        [Spend::at(held, from, slot, &ledger.commitments), Spend::dummy(from, word(seed + 1))],
        [output_for(&to, held.value, word(seed)), output_for(&from, 0, word(seed + 2))],
        false,
        sealed(seed),
    )
}

/// Note ciphertexts: bytes the proof binds and does not read.
fn sealed(seed: u8) -> shielded::Sealed {
    shielded::Sealed { note: [seed; shielded::NOTE_CIPHERTEXT], change: [seed ^ 0xa5; shielded::CHANGE_CIPHERTEXT] }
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
    let mut minted = Vec::new();
    for (key, rho, seed) in [(alice, 10, 1), (bob, 14, 2)] {
        let tx = mint(&ledger, key, rho);
        apply(&mut ledger, &proven(&tx, seed));
        minted.push(tx.outputs[0]);
    }
    // Both proven before either applies, against the same root.
    let from_alice = proven(&send(&ledger, minted[0], 0, alice, bob, 20), 3);
    let from_bob = proven(&send(&ledger, minted[1], 2, bob, alice, 30), 4);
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
    println!("refused: {why}");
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
    // Anchored to no root the tree has had, and to the zero word.
    let stray = shielded::Published { anchor: word(99), ..published };
    refused(leaf_streams(&fresh, &Message::Witnessed(stray)), ends(&fresh), Some(stray.claim(&DOMAIN)), "sh_apply");
    let zero = shielded::Published { anchor: ZERO, ..published };
    refused(leaf_streams(&fresh, &Message::Witnessed(zero)), ends(&fresh), Some(zero.claim(&DOMAIN)), "sh_apply");
    // A mint byte that is no bit.
    let streams = leaf_streams(&fresh, &Message::Witnessed(published));
    let mut streams = streams;
    let msg = &mut streams.iter_mut().find(|(name, _)| name == "sh_message").unwrap().1[0];
    msg[10] = primitives::field::F128::new(2, 0);
    refused(streams, ends(&fresh), claim, "sh_apply");
}

#[test]
fn a_transaction_that_lies_is_refused() {
    let ledger = Ledger::default();
    let (alice, bob) = (word(1), word(2));
    let mut rng = StdRng::seed_from_u64(9);
    let claim_of = |tx: &Transaction| tx.published().claim(&DOMAIN);
    // A note of value under no anchor.
    let forged = Note { owner: shielded::address(&bob), value: 50, rho: word(40), rcm: word(40) };
    let fake = Transaction::new(
        ledger.root(),
        [Spend::at(forged, bob, 0, &ledger.commitments), Spend::dummy(bob, word(41))],
        [output_for(&bob, 50, word(40)), output_for(&bob, 0, word(42))],
        false,
        sealed(40),
    );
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
    greedy.outputs[1].value = 1;
    let why = prove_claim(&DOMAIN, &claim_of(&greedy), proof_streams(&greedy), &mut rng).unwrap_err().to_string();
    assert!(why.contains("app_proof"), "{why}");
    // A proof that claims other data than the transaction publishes.
    let honest = send(&ledger, minted.outputs[0], 0, alice, bob, 47);
    assert!(prove_claim(&DOMAIN, &claim_of(&greedy), proof_streams(&honest), &mut rng).is_err());
    // Faerie gold: a note made with a rho of the maker's choosing commits to what no proof can make.
    let mut gold = honest;
    gold.outputs[0].rho = word(48);
    assert!(prove_claim(&DOMAIN, &claim_of(&gold), proof_streams(&gold), &mut rng).is_err());
    let _ = Refused::Stale;
}

#[test]
fn a_proof_does_not_follow_its_ciphertexts_elsewhere() {
    let proof = proven(&mint(&Ledger::default(), word(1), 10), 11);
    // Another ciphertext beside the same proof: the claim it would need is not the one proven.
    let mut swapped = proof.clone();
    swapped.published.sealed.note[700] ^= 1;
    assert!(!swapped.verify());
    swapped.proof.claim = swapped.published.claim(&DOMAIN);
    assert!(!swapped.verify());
    // The leaf of the swapped message names that other claim, which the proof does not make.
    let (leaf, _) = prove_leaf(&Ledger::default(), &Message::Witnessed(swapped.published), &DOMAIN).unwrap();
    assert_ne!(leaf.proof.claim, Some(proof.proof.claim));
}

/// Apply published data through a leaf, with no transaction's proof: a leaf applies whatever words it is given.
fn apply_published(ledger: &mut Ledger, published: shielded::Published) {
    let (leaf, _) = prove_leaf(ledger, &Message::Witnessed(published), &DOMAIN).expect("it applies");
    leaf.verify(ledger).expect("the leaf verifies");
}

#[test]
fn an_anchor_never_expires() {
    let mut ledger = Ledger::default();
    let first = mint(&ledger, word(1), 10).published();
    apply_published(&mut ledger, first);
    let anchored = ledger.root();
    for i in 0..20 {
        let next = mint(&ledger, word(2), 20 + 4 * i).published();
        apply_published(&mut ledger, next);
    }
    // Twenty transactions on, a transaction anchored to the root after the first applies.
    let late = shielded::Published { anchor: anchored, ..mint(&ledger, word(3), 120).published() };
    apply_published(&mut ledger, late);
    assert_eq!(ledger.count, 44);
}

#[test]
fn nullifiers_sharing_a_prefix_both_apply() {
    let mut ledger = Ledger::default();
    let base = mint(&ledger, word(1), 10).published();
    let mut a = word(0x40);
    let mut b = word(0x40);
    // The same first sixteen bytes, and more: they differ in their last byte only.
    a[31] = 1;
    b[31] = 2;
    apply_published(&mut ledger, shielded::Published { nullifiers: [a, b], ..base });
    let mut c = word(0x40);
    let mut d = word(0x40);
    c[0] = 0x41;
    d[15] = 0x41;
    let next = shielded::Published { nullifiers: [d, c], ..mint(&ledger, word(1), 20).published() };
    apply_published(&mut ledger, next);
    for nf in [a, b, c, d] {
        assert!(ledger.nullifiers.contains(&nf));
    }
}

#[test]
fn a_low_leaf_that_lies_is_refused() {
    let mut ledger = Ledger::default();
    let (low, high) = (word(0x10), word(0x20));
    let first = shielded::Published { nullifiers: [low, high], ..mint(&ledger, word(1), 10).published() };
    apply_published(&mut ledger, first);
    // 0x30.. goes after 0x20..; a prover tells the leaf 0x10.., in the tree and below it, whose next is below it too.
    let published =
        shielded::Published { nullifiers: [word(0x30), word(0x31)], ..mint(&ledger, word(1), 20).published() };
    let mut after = ledger.clone();
    after.apply(&published).unwrap();
    let mut streams = leaf_streams(&ledger, &Message::Witnessed(published));
    let slot = ledger.nullifiers.low(&word(0x11));
    let leaf = ledger.nullifiers.leaves[slot as usize];
    assert_eq!((leaf.value, leaf.next), (low, high));
    let cells = |w: &Word| -> Vec<primitives::field::F128> {
        w.chunks(16)
            .map(|c| {
                primitives::field::F128::new(
                    u64::from_le_bytes(c[..8].try_into().unwrap()),
                    u64::from_le_bytes(c[8..].try_into().unwrap()),
                )
            })
            .collect()
    };
    let set = |streams: &mut shieldedapp::Streams, name: &str, value: Vec<primitives::field::F128>| {
        streams.iter_mut().find(|(n, _)| n == name).unwrap().1[0] = value;
    };
    set(&mut streams, "sh_low", [cells(&low), cells(&high)].concat());
    set(&mut streams, "sh_low_slot", vec![primitives::field::F128::new(slot.into(), 0)]);
    set(&mut streams, "sh_low_path", ledger.nullifiers.tree.path(slot).iter().flat_map(|w| cells(w)).collect());
    let ends = hub::Ends { before: ledger.config(), after: after.config(), inbox: after.inbox };
    refused(streams, ends, Some(published.claim(&DOMAIN)), "sh_nullify");
}

#[test]
fn a_whole_message_whose_second_half_differs_only_in_its_second_cell_passes() {
    // The pass check's other branch: the first cell is the tag, the second is not zero. No stream hashes to this, but
    // the leaf consumes commitments, and this one is no witnessed message's.
    use primitives::field::F128;
    let ledger = Ledger::default();
    let first = word(0x55);
    let mut second = [0u8; 32];
    second[..8].copy_from_slice(b"pcs/witn");
    second[16] = 5;
    let commitment = coins::hash(&first, &second);
    let cells = |w: &Word| -> [F128; 2] {
        let c = |b: &[u8]| {
            F128::new(u64::from_le_bytes(b[..8].try_into().unwrap()), u64::from_le_bytes(b[8..16].try_into().unwrap()))
        };
        [c(&w[..16]), c(&w[16..])]
    };
    let mut streams = leaf_streams(&ledger, &Message::Whole { first: vec![], second: vec![] });
    let [a0, a1] = cells(&first);
    let [b0, b1] = cells(&second);
    streams.iter_mut().find(|(n, _)| n == "sh_whole").unwrap().1[0] = vec![a0, a1, b0, b1, F128::ZERO, b1.inv()];
    let mut after = ledger.clone();
    after.inbox = coins::hash(&ledger.inbox, &commitment);
    let ends = hub::Ends { before: ledger.config(), after: after.config(), inbox: after.inbox };
    app()
        .prove_claim_leaf::<lean_vm_core::StableProver>(
            &DOMAIN,
            ends,
            None,
            to_witness(streams),
            shieldedapp::LOG_INV_RATE,
        )
        .expect("it passes");
}
