//! A measurement, not a test of the coins machine: what one step of a 143-bit leanSPHINCS chain costs in this VM.
//!
//! The 143-bit scheme's tweakable hash is `Truncate_18(Keccak-256(P | ADRSc | x))`, with an 18-byte `P`, a 22-byte
//! compressed address and an 18-byte value: the value starts at byte 40, the high lane of the third cell, and ends two
//! bytes into the fifth lane. A step here takes the previous digest as the VM's KECCAK writes it (two cells, 32
//! bytes), splits both cells into their lanes (`hint_f128_limbs`, `assert_in_k`), cuts the third lane to its low two
//! bytes by a 64-bit decomposition, places the 18 bytes, and hashes 58 bytes. Run against the native hash for every
//! step, and timed against the same chain with the value cell-aligned, as the old scheme lays it out.

use lean_vm_core::cpu::{execute, to_scalar};
use primitives::field::F128;
use zkdsl_compiler::{f128_literal, parse};

const P: [u8; 18] = *b"leanSPHINCS:n18:h5";
const A: [u8; 22] = [0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 3, 0, 0, 0, 5, 0, 0, 0, 9];

fn lane(bytes: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(b)
}
fn cell(bytes: &[u8]) -> F128 {
    F128::new(lane(&bytes[..8.min(bytes.len())]), lane(bytes.get(8..).unwrap_or(&[])))
}
fn lit(x: F128) -> String {
    f128_literal(to_scalar(&x))
}

/// The digest after `steps` truncated steps from `start`, natively.
fn native(start: [u8; 32], steps: usize, aligned: bool) -> [u8; 32] {
    let mut d = start;
    for _ in 0..steps {
        d = if aligned {
            // The old layout: P (16) | address (32) | value (16), every value on a cell.
            let mut m = Vec::new();
            m.extend_from_slice(&P[..16]);
            m.extend_from_slice(&[0u8; 32]);
            m.extend_from_slice(&d[..16]);
            keccak256::hash(&m)
        } else {
            let mut m = Vec::new();
            m.extend_from_slice(&P);
            m.extend_from_slice(&A);
            m.extend_from_slice(&d[..18]);
            keccak256::hash(&m)
        };
    }
    d
}

fn program(steps: usize, aligned: bool) -> String {
    let mut msg = Vec::new();
    msg.extend_from_slice(&P);
    msg.extend_from_slice(&A);
    let (c0, c1) = (cell(&msg[..16]), cell(&msg[16..32]));
    let alane = F128::new(lane(&msg[32..40]), 0);
    let p16 = cell(&P[..16]);
    let step = if aligned {
        format!(
            "@inline
def step(d0, d1):
    out = StackBuf(2)
    keccak([{p16}, 0], [0, d0], out, len=64)
    return out[0], out[1]
",
            p16 = lit(p16)
        )
    } else {
        format!(
            "@inline
def step(d0, d1):
    l = StackBuf(2)
    hint_f128_limbs(l, d0)
    assert_in_k(l[0], l[1])
    assert d0 == l[0] + 18446744073709551616 * l[1]
    m = StackBuf(2)
    hint_f128_limbs(m, d1)
    assert_in_k(m[0], m[1])
    assert d1 == m[0] + 18446744073709551616 * m[1]
    bits = StackBuf(64)
    hint_decompose_bits(bits, m[0], 64)
    t = 0
    rest = 0
    for k in unroll(0, 16):
        b = bits[k]
        bits[k] = b * b
        t = t + b * (2 ** k)
    for k in unroll(16, 64):
        b = bits[k]
        bits[k] = b * b
        rest = rest + b * (2 ** k)
    assert m[0] == t + rest
    out = StackBuf(2)
    keccak([{c0}, {c1}], [{alane} + 18446744073709551616 * l[0], l[1] + 18446744073709551616 * t], out, len=58)
    return out[0], out[1]
",
            c0 = lit(c0),
            c1 = lit(c1),
            alane = lit(alane)
        )
    };
    let mut main = String::from(
        "def main():
    d = StackBuf(2)
    hint_witness(d, \"d\")
    x00 = d[0]
    x01 = d[1]
",
    );
    for i in 0..steps {
        main += &format!("    y{i}0, y{i}1 = step(x{i}0, x{i}1)\n    x{n}0 = y{i}0\n    x{n}1 = y{i}1\n", n = i + 1);
    }
    main += &format!("    p = 1\n    p[1] = x{steps}0\n    p[GEN] = x{steps}1\n    return\n");
    step + "\n" + &main
}

fn cycles(steps: usize, aligned: bool) -> usize {
    // A digest's bytes past the value are not zero: the step must cut them.
    let start: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
    let want = native(start, steps, aligned);
    let src = program(steps, aligned);
    let program: isa::Program = zkdsl_compiler::compile(&parse(&src).expect("parse")).into();
    let witness = [("d".to_string(), vec![vec![cell(&start[..16]), cell(&start[16..])]])];
    let run = execute(&program, &witness, [cell(&want[..16]), cell(&want[16..])]).expect("the guest's chain is the native one");
    assert!(run.unconstrained_reads.is_empty());
    run.cycles
}

#[test]
fn a_143_bit_chain_step_costs() {
    for aligned in [true, false] {
        let (one, nine) = (cycles(1, aligned), cycles(9, aligned));
        println!("{}: {} cycles a step", if aligned { "cell-aligned (old layout)" } else { "143-bit layout" }, (nine - one) / 8);
    }
}
