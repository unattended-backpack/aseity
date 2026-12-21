//! The recursion guest's Fiat-Shamir step, written as it is there (pcs patch 0004, the chain transcript): the seed
//! hashes the IV, the public input and the seed's suffix; a step hashes the state's digest, each waiting scalar as its
//! two cells (its limbs, then its top limb and tag) and the suffix, their count; a challenge is the step's digest's
//! two cells read as words. Against `fiat_shamir_prover::FiatShamirState`.

use crate::common::compile;
use crate::common::word_literal;
use fiat_shamir_prover::FiatShamirState;
use lean_vm_core::cpu::execute;
use primitives::field::F192;
use zkdsl_compiler::parse;

const SRC: &str = r#"
from snark_lib import *

Y = 18446744073709551616
Y2 = 340282366920938463463374607431768211456

@inline
def challenge(c0, c1):
    # The digest's two cells as words: the sum of lane i times y^i for i < 4.
    return c0 + Y2 * c1

@inline
def fs_pack(rate, k: Const, x, tag):
    # Lanes 4k..4k+4: x's three limbs, then the tag.
    limbs = StackBuf(3)
    hint_limbs(limbs, x)
    assert_in_k(limbs[0], limbs[1])
    assert_in_k(limbs[2], tag)
    rate[2 * k] = limbs[0] + Y * limbs[1]
    rate[2 * k + 1] = limbs[2] + Y * tag
    assert x == rate[2 * k] + Y2 * limbs[2]
    return

def main():
    sp = StackBuf(2)
    keccak([SEED_0, SEED_1], [0, 0], sp, tail=[255, 0, 0, 0], len=68)
    rate = StackBuf(2)
    fs_pack(rate, 0, X_LIT, 1)
    one = StackBuf(2)
    keccak(sp[0:2], rate[0:2], one, tail=[1, 0, 0, 0], len=68)
    first = challenge(one[0], one[1])
    two = StackBuf(2)
    keccak(one[0:2], [0, 0], two, len=36)
    second = challenge(two[0], two[1])
    p = GEN ** 0
    p[1] = first
    p[GEN] = second
    return
"#;

/// `SRC` with its seed and scalar filled in, and the two challenges the prover's transcript draws: seeded by the four
/// seed lanes (`FiatShamirState::new`, its public input zero), then one sample after observing the scalar `5 + 6y + 7y^2`,
/// then one with nothing waiting.
fn seeded(src: &str) -> (String, [F192; 2]) {
    let seed: [u64; 4] = std::array::from_fn(|i| 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(i as u64 + 1));
    let x = F192::new(5, 6, 7);
    let mut fs = FiatShamirState::<F192>::new(seed, [0; 4]);
    fs.observe(x);
    let challenges = [fs.sample(), fs.sample()];
    let src = src
        .replace("X_LIT", &word_literal(x))
        .replace("SEED_0", &word_literal(F192::new(seed[0], seed[1], 0)))
        .replace("SEED_1", &word_literal(F192::new(seed[2], seed[3], 0)));
    (src, challenges)
}

#[test]
fn guest_transcript_step_matches_the_prover_transcript() {
    let (src, [first, second]) = seeded(SRC);
    let program = compile(&parse(&src).expect("parse"));
    execute(&program, &[], [first, second]).expect("the guest's step is the prover's transcript");
    let wrong = second + F192::ONE;
    assert!(execute(&program, &[], [first, wrong]).is_err());
}

/// The step into a heap run, continued from it: the challenge read off the heap is the transcript's and no read is
/// left unconstrained.
#[test]
fn duplex_step_through_the_heap() {
    let (src, [first, second]) = seeded(
        &SRC.replace("    one = StackBuf(2)\n", "    one = HeapBuf(2)\n")
            .replace("one, tail=[1, 0, 0, 0], len=68)", "one[0:2], tail=[1, 0, 0, 0], len=68)")
            .replace("challenge(one[0], one[1])", "challenge(one[1], one[GEN])")
            .replace("keccak(one[0:2], [0, 0], two, len=36)", "keccak([one[1], one[GEN]], [0, 0], two, len=36)"),
    );
    assert!(src.contains("HeapBuf") && src.contains("challenge(one[1], one[GEN])"));
    let program = compile(&parse(&src).expect("parse"));
    let run = execute(&program, &[], [first, second]).expect("the heap step is the prover's transcript");
    assert!(run.unconstrained_reads.is_empty(), "{:?}", run.unconstrained_reads);
    assert!(execute(&program, &[], [first + F192::ONE, second]).is_err());
}

/// Three scalars, one block as a bare permutation whose lane 16 is a constant, and four, two blocks (the count ending
/// the first, then `keccak_cells` continuing), as the guest's `fs_perm` steps them.
#[test]
fn three_and_four_scalars_step_as_the_prover_does() {
    let main = r#"
def main():
    sp = StackBuf(2)
    keccak([SEED_0, SEED_1], [0, 0], sp, tail=[255, 0, 0, 0], len=68)
    rate = StackBuf(8)
    fs_pack(rate, 0, X_LIT, 1)
    fs_pack(rate, 1, X_LIT + 1, 1)
    fs_pack(rate, 2, X_LIT + Y, 1)
    cap3 = StackBuf(13)
    cap3[8] = 9223372041149743107
    for c in unroll(9, 13):
        cap3[c] = 0
    one = StackBuf(13)
    keccak(sp[0:2], rate[0:2], one, tail=rate[2:6], state=cap3)
    first = challenge(one[0], one[1])
    fs_pack(rate, 3, X_LIT + Y2, 1)
    cap4 = StackBuf(13)
    cap4[8] = 4
    for c in unroll(9, 13):
        cap4[c] = 0
    block = StackBuf(13)
    keccak(one[0:2], rate[0:2], block, tail=rate[2:6], state=cap4)
    two = StackBuf(2)
    keccak_cells([rate[6], rate[7], 4], two, state=block, len=36)
    second = challenge(two[0], two[1])
    p = GEN ** 0
    p[1] = first
    p[GEN] = second
    return
"#;
    let src = SRC[..SRC.find("def main():").unwrap()].to_string() + main;
    // The same scalars through the prover: the first three, a challenge; the same three again with a fourth.
    let seed: [u64; 4] = std::array::from_fn(|i| 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(i as u64 + 1));
    let x = F192::new(5, 6, 7);
    let xs = [x, x + F192::ONE, x + F192::new(0, 1, 0), x + F192::new(0, 0, 1)];
    let mut fs = FiatShamirState::<F192>::new(seed, [0; 4]);
    xs[..3].iter().for_each(|&s| fs.observe(s));
    let first = fs.sample();
    xs.iter().for_each(|&s| fs.observe(s));
    let second = fs.sample();
    let src = src
        .replace("X_LIT", &word_literal(x))
        .replace("SEED_0", &word_literal(F192::new(seed[0], seed[1], 0)))
        .replace("SEED_1", &word_literal(F192::new(seed[2], seed[3], 0)));
    let program = compile(&parse(&src).expect("parse"));
    execute(&program, &[], [first, second]).expect("three and four scalars step as the prover's transcript");
    assert!(execute(&program, &[], [first, second + F192::ONE]).is_err());
}

/// The three- and four-scalar steps from a state behind a heap pointer, as a WHIR round's record carries it.
#[test]
fn three_and_four_scalars_from_a_pointer() {
    let src = SRC.replace("one = StackBuf(2)", "one = StackBuf(2)");
    let main = r#"
def main():
    sp0 = StackBuf(2)
    keccak([SEED_0, SEED_1], [0, 0], sp0, tail=[255, 0, 0, 0], len=68)
    rec = HeapBuf(1)
    rec[GEN ** 0] = addr(sp0)
    sp = rec[GEN ** 0]
    rate = StackBuf(8)
    fs_pack(rate, 0, X_LIT, 1)
    fs_pack(rate, 1, X_LIT + 1, 1)
    fs_pack(rate, 2, X_LIT + Y, 1)
    cap3 = StackBuf(13)
    cap3[8] = 9223372041149743107
    for c in unroll(9, 13):
        cap3[c] = 0
    one = StackBuf(13)
    keccak(sp[0:2], rate[0:2], one, tail=rate[2:6], state=cap3)
    first = challenge(one[0], one[1])
    rec2 = HeapBuf(1)
    rec2[GEN ** 0] = addr(one)
    sq = rec2[GEN ** 0]
    fs_pack(rate, 3, X_LIT + Y2, 1)
    cap4 = StackBuf(13)
    cap4[8] = 4
    for c in unroll(9, 13):
        cap4[c] = 0
    block = StackBuf(13)
    keccak(sq[0:2], rate[0:2], block, tail=rate[2:6], state=cap4)
    two = StackBuf(2)
    keccak_cells([rate[6], rate[7], 4], two, state=block, len=36)
    second = challenge(two[0], two[1])
    p = GEN ** 0
    p[1] = first
    p[GEN] = second
    return
"#;
    let src = src[..src.find("def main():").unwrap()].to_string() + main;
    let seed: [u64; 4] = std::array::from_fn(|i| 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(i as u64 + 1));
    let x = F192::new(5, 6, 7);
    let xs = [x, x + F192::ONE, x + F192::new(0, 1, 0), x + F192::new(0, 0, 1)];
    let mut fs = FiatShamirState::<F192>::new(seed, [0; 4]);
    xs[..3].iter().for_each(|&s| fs.observe(s));
    let first = fs.sample();
    xs.iter().for_each(|&s| fs.observe(s));
    let second = fs.sample();
    let src = src
        .replace("X_LIT", &word_literal(x))
        .replace("SEED_0", &word_literal(F192::new(seed[0], seed[1], 0)))
        .replace("SEED_1", &word_literal(F192::new(seed[2], seed[3], 0)));
    let program = compile(&parse(&src).expect("parse"));
    execute(&program, &[], [first, second]).expect("the steps from a pointer are the prover's");
}
