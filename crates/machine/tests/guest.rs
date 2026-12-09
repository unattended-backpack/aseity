//! The reference machine's hash formats against leanVM itself: a guest that climbs a path of the tape, hashes a
//! configuration and publishes a statement must prove on the values this crate computes. The semantic tests only
//! show the crate agrees with itself; this shows a guest's `KECCAK` hashes the same bytes.

use isa::{Program, Prover};
use machine::*;
use stable_lean_vm_core::StableProver;
use verifier::{Digest, E};
use zkdsl_compiler::{compile, parse};

fn cells(words: &[Word]) -> Vec<E> {
    words.iter().flat_map(|word| <[E; 2]>::from(Digest(*word).halves())).collect()
}

#[test]
fn a_guest_computes_the_same_hashes() {
    let source = include_str!("../guests/formats.py");
    let program = Program::from(compile(&parse(source).expect("the guest parses")));
    let prepared = verifier::Bytecode::new(program.stacked_bytecode()).expect("the compiler emits a program");

    // A machine partway through a message, mid-walk to a bracket's partner: every counter is in use.
    let mut machine = Machine::default();
    machine.post(Message::new(b"+>,>,[<<[->+<]>>-]<.[[", b"\x05\x03").unwrap());
    machine.run(10);
    let before = machine.config.hash();
    let index = 1;
    while machine.config.mode != Mode::Backward || machine.cells[index] == 0 {
        machine.step().expect("the message walks back to a bracket before it ends");
    }
    let config = machine.config.clone();
    assert!(config.dp != 0 && config.ip != 0 && config.cursor != 0 && config.depth != 0);

    let domain = domain(1337, &[0x5a; 20]);
    let statement = statement(&domain, &before, &config);
    let witness = |index: usize, leaf: Word| {
        vec![
            ("leaf".to_string(), vec![cells(&[leaf])]),
            ("index".to_string(), vec![vec![E::from(gpow(index as u64))]]),
            ("path".to_string(), vec![cells(&machine.cell_path(index))]),
            ("config".to_string(), vec![cells(&config.words())]),
            ("ends".to_string(), vec![cells(&[domain, before])]),
        ]
    };
    let public = |word: Word| <[E; 2]>::from(Digest(word).halves());

    let leaf = power(machine.cells[index] as u64);
    let (proof, stats) = StableProver::prove(&program, &witness(index, leaf), public(statement), 1)
        .unwrap_or_else(|error| panic!("the guest does not prove on the reference's values: {error}"));
    verifier::verify_execution(&prepared, &statement, &proof).expect("the proof verifies");
    println!(
        "formats guest: {} instructions, {} cycles, proof {} bytes",
        program.code_len(),
        stats.cycles,
        proof.len()
    );

    // Another statement, another cell's value, or the same value at another index: none proves.
    let mut other = statement;
    other[31] ^= 1;
    assert!(StableProver::prove(&program, &witness(index, leaf), public(other), 1).is_err());
    assert!(StableProver::prove(&program, &witness(index, power(0)), public(statement), 1).is_err());
    assert!(StableProver::prove(&program, &witness(index + 2, leaf), public(statement), 1).is_err());
}
