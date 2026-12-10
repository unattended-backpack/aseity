//! The zero-knowledge lift takes a shielded transaction's zero-knowledge leaf to a plain proof of the leaf's word,
//! and refuses a leaf whose word or program is not the one it claims.

use std::sync::LazyLock;
use std::time::Instant;

use fiat_shamir_prover::merkle::hash_to_scalars;
use hub::{App, Ends, STUB_LEAF, Word, statement, word_one};
use primitives::field::{F128, g_pow};
use rand::{SeedableRng, rngs::StdRng};
use shielded::{Ledger, MINT, Spend, Transaction};
use shieldedapp::{app, note_for};

const DOMAIN: Word = [7; 32];

fn word(n: u8) -> Word {
    [n; 32]
}

/// A shielded mint for a key of `n`, proven in zero knowledge: its ends and proof.
fn shielded_leaf(n: u8) -> shieldedapp::ZkLeaf {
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
    let mut rng = StdRng::seed_from_u64(n as u64);
    shieldedapp::prove(&Ledger::default(), &tx, &DOMAIN, &mut rng)
}

fn head(pages: usize, statement: &Word, iv: [F128; 2]) -> Vec<F128> {
    let mut head = vec![F128::from(g_pow(pages))];
    head.extend(hash_to_scalars::<F128>(statement));
    head.extend(iv);
    head
}

fn iv(app: &App) -> [F128; 2] {
    hash_to_scalars(&app.program().bytecode().fiat_shamir_iv())
}

fn input(word: &Word) -> [u8; 32] {
    lean_vm_core::cpu::public_input_bytes(&hash_to_scalars::<F128>(word))
}

static LEAF: LazyLock<shieldedapp::ZkLeaf> = LazyLock::new(|| shielded_leaf(1));

#[test]
fn a_shielded_leaf_lifts() {
    let leaf = &*LEAF;
    let program = zklift::program();
    println!(
        "zk lift: {} instructions, bytecode log {}",
        program.code_len(),
        program.prog.len().trailing_zeros()
    );
    let t = Instant::now();
    let lift = zklift::prove(app(), &leaf.domain, &leaf.ends, &leaf.proof).unwrap();
    println!(
        "zk lift: proven in {:.1?}, proof {} bytes",
        t.elapsed(),
        lift.proof.len()
    );
    assert_eq!(
        lift.word,
        word_one(&app().id(), &statement(&DOMAIN, &leaf.ends))
    );
    let t = Instant::now();
    lift.verify().unwrap();
    println!("zk lift: verified in {:.1?}", t.elapsed());
    lift.verify_for(&app().id(), &DOMAIN, &leaf.ends).unwrap();
    let lie = Ends {
        after: word(9),
        ..leaf.ends
    };
    assert!(lift.verify_for(&app().id(), &DOMAIN, &lie).is_err());
    let mut other = lift.clone();
    other.word[0] ^= 1;
    assert!(other.verify().is_err());
}

/// The leaf's proof checks under its own word; the lift told another statement rebuilds another word and seeds the
/// walk with it.
#[test]
fn the_lift_refuses_another_statement() {
    let leaf = &*LEAF;
    let lie = Ends {
        after: word(9),
        ..leaf.ends
    };
    let honest = word_one(&app().id(), &statement(&DOMAIN, &leaf.ends));
    let told = statement(&DOMAIN, &lie);
    let streams = zklift::witness_as(
        app(),
        app(),
        head(app().pages(), &told, iv(app())),
        &leaf.proof,
        &input(&honest),
    )
    .expect("the leaf verifies natively under its own word");
    let refused = zklift::prove_streams(word_one(&app().id(), &told), &streams);
    // The word seeds the walk's transcript: told another, the proof's first grind no longer holds.
    assert!(
        format!("{refused:?}").contains("site: \"zk_verify_execution"),
        "{refused:?}"
    );
    assert!(
        matches!(refused, Err(zklift::LiftError::Prove(_))),
        "{refused:?}"
    );
}

/// A proof of another program that publishes the shielded app's id: the walk verifies it under the program's IV and
/// leaves a claim on the program's bytecode, which the shielded rows do not meet.
#[test]
fn the_lift_refuses_another_programs_proof() {
    let stub = App::new(STUB_LEAF).expect("the stand-in compiles");
    let before = word(3);
    let after = keccak256::hash_pair(&before, &before);
    let ends = Ends {
        before,
        after,
        inbox: after,
    };
    let st = statement(&DOMAIN, &ends);
    let claimed = word_one(&app().id(), &st);
    let cells = |w: &Word| hash_to_scalars::<F128>(w).to_vec();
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
    let streams = zklift::witness_as(
        app(),
        &stub,
        head(app().pages(), &st, iv(&stub)),
        &proof,
        &input(&claimed),
    )
    .expect("the stand-in's proof verifies natively");
    let refused = zklift::prove_streams(claimed, &streams);
    // The walk accepts the proof under the stand-in's IV; the claim it leaves is the shielded rows' to meet.
    assert!(
        format!("{refused:?}").contains("site: \"app_evaluate"),
        "{refused:?}"
    );
    assert!(
        matches!(refused, Err(zklift::LiftError::Prove(_))),
        "{refused:?}"
    );
}
