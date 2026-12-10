//! The hub's join lifts a shielded leaf with its zero-knowledge lift node, and refuses a leaf whose word or program is
//! not the one it claims, and a proof of the wrong kind for the lift it is given.

use std::sync::LazyLock;
use std::time::Instant;

use fiat_shamir_prover::merkle::hash_to_scalars;
use hub::{App, Claim, Ends, HubError, LeafProof, STUB_LEAF, Word, statement, word_one};
use lean_vm_core::StableProver;
use primitives::field::F128;
use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, MINT, Spend, Transaction};
use shieldedapp::{ZkLeaf, app, note_for, prove_skip};

const DOMAIN: Word = [7; 32];

fn word(n: u8) -> Word {
    [n; 32]
}

/// A shielded mint for a key of `n`, proven in zero knowledge.
fn mint(n: u8) -> ZkLeaf {
    let key = word(n);
    let tx = Transaction {
        spends: [
            Spend::dummy(key, word(n + 1)),
            Spend::dummy(key, word(n + 2)),
        ],
        outputs: [
            note_for(&key, MINT, word(n + 3)),
            note_for(&key, 0, word(n + 4)),
        ],
        mint: true,
    };
    let mut rng = StdRng::seed_from_u64(n.into());
    shieldedapp::prove(&Ledger::default(), &tx, &DOMAIN, &mut rng)
}

static LEAF: LazyLock<ZkLeaf> = LazyLock::new(|| mint(1));

fn cells(w: &Word) -> Vec<F128> {
    hash_to_scalars::<F128>(w).to_vec()
}

fn refusal() -> String {
    hub::last_refusal().unwrap_or_default()
}

#[test]
fn the_join_lifts_a_shielded_leaf() {
    let leaf = LEAF.leaf_proof();
    let t = Instant::now();
    let (node, stats) =
        hub::prove_zk_lift::<StableProver>(app(), &leaf, 1).expect("the leaf lifts");
    println!(
        "zk lift node: {} cycles, proven in {:.1?}, proof {} bytes",
        stats.cycles,
        t.elapsed(),
        node.proof.len()
    );
    assert_eq!(
        node.claim,
        Claim::One {
            program: app().id(),
            domain: DOMAIN,
            ends: leaf.ends
        }
    );
    assert!(node.verify());
}

/// A skip consumes any message and holds no secret; the join lifts it like any leaf.
#[test]
fn the_join_lifts_a_skip() {
    let mut rng = StdRng::seed_from_u64(9);
    let skip = prove_skip(
        &Ledger::default(),
        b"no transaction stands behind this",
        b"",
        &DOMAIN,
        &mut rng,
    );
    let mut ledger = Ledger::default();
    assert_eq!(skip.verify(&mut ledger), Ok(false));
    assert_eq!((ledger.count, ledger.supply), (0, 0));
    let (node, _) =
        hub::prove_zk_lift::<StableProver>(app(), &skip.leaf_proof(), 1).expect("the skip lifts");
    assert!(node.verify());
}

/// The leaf's proof checks under its own word; the node told another statement rebuilds another word and seeds the
/// verifier's transcript with it.
#[test]
fn the_join_refuses_another_statement() {
    let leaf = LEAF.leaf_proof();
    let lie = Ends {
        after: word(9),
        ..leaf.ends
    };
    let told = statement(&DOMAIN, &lie);
    let refused = hub::prove_zk_lift_as::<StableProver>(app(), app(), &leaf, 1, |hints| {
        let head = hints.entry_mut("lift_head", 0);
        head[1..3].copy_from_slice(&cells(&told));
    });
    assert!(
        matches!(refused, Err(HubError::ProvingFailed)),
        "{refused:?}"
    );
    // The word seeds the walk's transcript: told another, the proof's first grind no longer holds.
    assert!(refusal().contains("zk_verify_execution"), "{}", refusal());
}

/// A zero-knowledge proof of another program that publishes the shielded app's id: the verifier accepts it under the
/// program's IV and leaves a claim on the program's bytecode, which the shielded rows do not meet.
#[test]
fn the_join_refuses_another_programs_proof() {
    let stub = App::new(STUB_LEAF).expect("the stand-in compiles");
    let before = word(3);
    let after = keccak256::hash_pair(&before, &before);
    let ends = Ends {
        before,
        after,
        inbox: after,
    };
    let claimed = word_one(&app().id(), &statement(&DOMAIN, &ends));
    let witness = vec![
        (
            "app_head".to_string(),
            vec![[cells(&app().id()), cells(&DOMAIN)].concat()],
        ),
        ("stub_before".to_string(), vec![cells(&before)]),
    ];
    let mut rng = StdRng::seed_from_u64(5);
    let (proof, _) = lean_vm_core::cpu::prove_zk(
        stub.program(),
        &witness,
        hash_to_scalars(&claimed),
        1,
        &mut rng,
    )
    .expect("the stand-in proves");
    let leaf = LeafProof {
        program: app().id(),
        domain: DOMAIN,
        ends,
        proof,
    };
    let refused = hub::prove_zk_lift_as::<StableProver>(app(), &stub, &leaf, 1, |_| {});
    assert!(
        matches!(refused, Err(HubError::ProvingFailed)),
        "{refused:?}"
    );
    assert!(refusal().contains("app_evaluate"), "{}", refusal());
}

/// Each lift takes its own kind of proof: a zero-knowledge proof is no plain proof, and a plain proof is no
/// zero-knowledge one.
#[test]
fn each_lift_refuses_the_other_kind() {
    let zk = LEAF.leaf_proof();
    assert!(hub::prove_lift::<StableProver>(app(), &zk, 1).is_err());
    let key = word(1);
    let tx = Transaction {
        spends: [Spend::dummy(key, word(2)), Spend::dummy(key, word(3))],
        outputs: [note_for(&key, MINT, word(4)), note_for(&key, 0, word(5))],
        mint: true,
    };
    let (ends, streams) = shieldedapp::witness(&Ledger::default(), &tx);
    let mut witness = vec![(
        "app_head".to_string(),
        vec![[cells(&app().id()), cells(&DOMAIN)].concat()],
    )];
    witness.extend(streams);
    let input = hash_to_scalars(&word_one(&app().id(), &statement(&DOMAIN, &ends)));
    let (proof, _) = lean_vm_core::cpu::prove(app().program(), &witness, input, 1)
        .expect("the leaf proves plainly");
    let plain = LeafProof {
        program: app().id(),
        domain: DOMAIN,
        ends,
        proof,
    };
    assert!(plain.verify(app()), "the plain leaf verifies plainly");
    assert!(matches!(
        hub::prove_zk_lift::<StableProver>(app(), &plain, 1),
        Err(HubError::InvalidChild)
    ));
}

/// The largest message the hub's inbox takes, two streams of 32,767 bytes, still skips and still lifts: no post can
/// stop the machine.
#[test]
fn the_join_lifts_a_skip_of_the_largest_message() {
    let first: Vec<u8> = (0..32_767u32).map(|i| (i * 7) as u8).collect();
    let second: Vec<u8> = (0..32_767u32).map(|i| (i * 13 + 1) as u8).collect();
    let mut rng = StdRng::seed_from_u64(11);
    let skip = prove_skip(&Ledger::default(), &first, &second, &DOMAIN, &mut rng);
    assert_eq!(skip.verify(&mut Ledger::default()), Ok(false));
    let lifted = hub::prove_zk_lift::<StableProver>(app(), &skip.leaf_proof(), 1);
    assert!(
        lifted.as_ref().is_ok_and(|(node, _)| node.verify()),
        "{:?}",
        lifted.err()
    );
}
