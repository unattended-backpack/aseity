//! The transcript's chain against leanVM's own `KECCAK` instruction: a guest that hashes the seed, a step at each
//! count of waiting scalars and a grind's step must prove on the digests Keccak-256 gives of the same bytes.

use isa::{Program, Prover};
use lean_vm_core::StableProver;
use verifier::{Digest, E};
use zkdsl_compiler::{compile, parse};

fn cells(word: [u8; 32]) -> [E; 2] {
    Digest(word).halves().into()
}

/// A waiting scalar's 32 bytes: its three limbs, then its tag, each a little-endian lane.
fn bytes(scalar: E, tag: u64) -> Vec<u8> {
    [scalar.c0, scalar.c1, scalar.c2, tag].iter().flat_map(|lane| lane.to_le_bytes()).collect()
}

/// One step: the state, the waiting scalars with their tags, then their count as four bytes. Four scalars are two
/// blocks: the first ends with the count as a whole lane, before the fourth scalar.
fn step(state: &[u8; 32], scalars: &[(E, u64)]) -> [u8; 32] {
    let count = scalars.len() as u32;
    let mut message = state.to_vec();
    for (i, &(scalar, tag)) in scalars.iter().enumerate() {
        if i == 3 {
            message.extend(u64::from(count).to_le_bytes());
        }
        message.extend(bytes(scalar, tag));
    }
    message.extend(count.to_le_bytes());
    let digest = keccak256::hash(&message);
    // The verifier's own step over the same lanes.
    let mut lanes = Digest(*state).words().to_vec();
    lanes.extend(scalars.iter().flat_map(|&(scalar, tag)| [scalar.c0, scalar.c1, scalar.c2, tag]));
    assert_eq!(Digest(digest).words(), verifier::chain_hash(&lanes, u64::from(count)), "{count} scalars");
    digest
}

#[test]
fn a_guest_hashes_the_chain_in_one_instruction_a_step() {
    let source = include_str!("../guests/chain_step.py");
    let program = Program::from(compile(&parse(source).expect("the guest parses")));
    let prepared = verifier::Bytecode::new(program.stacked_bytecode()).expect("the compiler emits a program");

    let iv = keccak256::hash(b"an iv");
    let pi = keccak256::hash(b"a public input");
    let s: Vec<E> = (1..=4u64)
        .map(|k| {
            E::new(
                0x0123_4567_89ab_cdef ^ k,
                0xfedc_ba98_7654_3210u64.rotate_left(k as u32),
                0x0f1e_2d3c_4b5a_6978u64.rotate_right(k as u32),
            )
        })
        .collect();
    let nonce = E::new(0x1122_3344, 0, 0);

    let mut seed = iv.to_vec();
    seed.extend(pi);
    seed.extend([0xff, 0, 0, 0]);
    let mut want = vec![keccak256::hash(&seed)];
    for k in 0..=4 {
        let observed: Vec<(E, u64)> = s[..k].iter().map(|&scalar| (scalar, 1)).collect();
        want.push(step(want.last().unwrap(), &observed));
    }
    want.push(step(want.last().unwrap(), &[(s[0], 1), (nonce, 4)]));

    let witness = |want: &[[u8; 32]]| {
        vec![
            ("iv".to_string(), vec![cells(iv).to_vec()]),
            ("pi".to_string(), vec![cells(pi).to_vec()]),
            ("scalars".to_string(), vec![s.clone()]),
            ("nonce".to_string(), vec![vec![nonce]]),
            ("want".to_string(), vec![want.iter().flat_map(|&word| cells(word)).collect()]),
        ]
    };
    let last = *want.last().unwrap();
    let (proof, stats) = StableProver::prove(&program, &witness(&want), cells(last), 1)
        .unwrap_or_else(|error| panic!("the guest's hashes are not Keccak-256 of the chain's bytes: {error}"));
    verifier::verify_execution(&prepared, &last, &proof).expect("the proof verifies");
    println!("chain guest: {} instructions, {} cycles for 7 steps", program.code_len(), stats.cycles);

    // A digest off by a bit, at each step, does not prove.
    for at in 0..want.len() {
        let mut other = want.clone();
        other[at][7] ^= 1;
        assert!(StableProver::prove(&program, &witness(&other), cells(*other.last().unwrap()), 1).is_err(), "step {at}");
    }
}
