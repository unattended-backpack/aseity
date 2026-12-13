//! The recursion guest's Fiat-Shamir step, written as it is there (pcs patch 0004, the chain transcript): the seed
//! hashes the IV, the public input and the seed tag; a step hashes the state's digest, the waiting scalar and its tag
//! byte; a challenge is the step's first cell. Against `fiat_shamir_prover::FiatShamirState`.

use crate::common::compile;
use crate::common::f128_literal;
use fiat_shamir_prover::FiatShamirState;
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use zkdsl_compiler::parse;

const SRC: &str = r#"
from snark_lib import *

def main():
    sp = StackBuf(2)
    keccak([SEED_0, SEED_1], [0, 0], sp, tail=[255, 0, 0, 0], len=68)
    one = StackBuf(2)
    keccak(sp[0:2], [X_LIT, 1], one, len=52)
    first = one[0]
    two = StackBuf(2)
    keccak(one[0:2], [0, 0], two, len=36)
    second = two[0]
    p = GEN ** 0
    p[1] = first
    p[GEN] = second
    return
"#;

/// `SRC` with its seed and scalar filled in, and the two challenges the prover's transcript draws: seeded by the four
/// seed lanes (`FiatShamirState::new`, its public input zero), then one sample after observing the scalar `5 + 6y`,
/// then one with nothing waiting.
fn seeded(src: &str) -> (String, [F128; 2]) {
    let seed: [u64; 4] = std::array::from_fn(|i| 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(i as u64 + 1));
    let x = F128::new(5, 6);
    let mut fs = FiatShamirState::<F128>::new(seed, [0; 4]);
    fs.observe(x);
    let challenges = [fs.sample(), fs.sample()];
    let src = src
        .replace("X_LIT", &f128_literal(x))
        .replace("SEED_0", &f128_literal(F128::new(seed[0], seed[1])))
        .replace("SEED_1", &f128_literal(F128::new(seed[2], seed[3])));
    (src, challenges)
}

#[test]
fn guest_transcript_step_matches_the_prover_transcript() {
    let (src, [first, second]) = seeded(SRC);
    let program = compile(&parse(&src).expect("parse"));
    execute(&program, &[], [first, second]).expect("the guest's step is the prover's transcript");
    let wrong = second + F128::ONE;
    assert!(execute(&program, &[], [first, wrong]).is_err());
}

/// The step into a heap run, continued from it: the challenge read off the heap is the transcript's and no read is
/// left unconstrained.
#[test]
fn duplex_step_through_the_heap() {
    let (src, [first, second]) = seeded(
        &SRC.replace("    one = StackBuf(2)\n", "    one = HeapBuf(2)\n")
            .replace("[X_LIT, 1], one, len=52)", "[X_LIT, 1], one[0:2], len=52)")
            .replace("first = one[0]", "first = one[1]"),
    );
    assert!(src.contains("HeapBuf") && src.contains("one[1]\n"));
    let program = compile(&parse(&src).expect("parse"));
    let run = execute(&program, &[], [first, second]).expect("the heap step is the prover's transcript");
    assert!(run.unconstrained_reads.is_empty(), "{:?}", run.unconstrained_reads);
    assert!(execute(&program, &[], [first + F128::ONE, second]).is_err());
}
