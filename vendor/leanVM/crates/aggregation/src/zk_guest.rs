//! The zero-knowledge verifier in the guest (`guests/zk.py`, written beside this guest's helpers): its source, its
//! placeholders, and the hints its `zk_verify_execution` takes for one proof.
//!
//! `zk_verify_execution(fsiv, pib, claim)` verifies a zero-knowledge execution proof of a program of the bytecode log
//! it is compiled for, under the program's IV and public input it is given, and writes the fresh claim on the
//! program's bytecode into `claim` for its caller to answer. Everything else it reads is a hint stream [`zk_hints`]
//! makes from the proof.

use std::collections::BTreeMap;

use isa::Program;
use primitives::field::F128;
use verifier::{Bytecode, Digest, E, Transcript, VerifierError, grinding_bits};
use zk::keys::{KEY_SLOT, MASK_SLOT, MAX_LOG_ROWS};
use zk::ops::Plain;

/// The zero-knowledge verifier's zkDSL.
pub const ZK_SOURCE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guests/zk.py"));

/// The most auxiliary values the guest's tape holds.
pub const ZK_AUX_CAP: usize = 1 << 12;

/// A whole-number constant of `guests/zk.py`, from its line `NAME = value` (a literal or `2 ** n`).
pub fn zk_constant(name: &str) -> usize {
    let prefix = format!("{name} = ");
    let line = ZK_SOURCE.lines().find(|l| l.starts_with(&prefix)).expect(name);
    let value = line[prefix.len()..].split('#').next().unwrap().trim();
    match value.split_once(" ** ") {
        Some((base, exp)) => base.parse::<usize>().unwrap().pow(exp.parse().unwrap()),
        None => value.parse().unwrap(),
    }
}

/// A source's constants (and its import), then its functions.
fn split(source: &str) -> (&str, &str) {
    let at = ["\ndef ", "\n@inline"]
        .iter()
        .filter_map(|m| source.find(m))
        .min()
        .expect("a function");
    source.split_at(at)
}

/// The zero-knowledge verifier's placeholders, into `map`.
pub fn zk_placeholders(map: &mut BTreeMap<String, String>) {
    let tau_bits: Vec<String> = (0..=MAX_LOG_ROWS)
        .map(|l| grinding_bits(l as u128).to_string())
        .collect();
    let (tag_0, tag_1) = Digest(zk::execution::TRANSCRIPT_TAG).halves();
    let grinds: Vec<String> = (0..=4096u128).map(|n| grinding_bits(n).to_string()).collect();
    for (name, value) in [
        ("ZK_TAG_0", zkdsl_compiler::f128_literal(tag_0)),
        ("ZK_TAG_1", zkdsl_compiler::f128_literal(tag_1)),
        ("ZK_KEY_SLOT", KEY_SLOT.to_string()),
        ("ZK_MASK_SLOT", MASK_SLOT.to_string()),
        ("ZK_SLOT_LOG", (zk::execution::KEY_DATA_LOG - 1).to_string()),
        ("ZK_AUX_CAP", ZK_AUX_CAP.to_string()),
        ("ZK_KEY_LOG", verifier::ZK_KEY_LOG.to_string()),
        ("ZK_GROWTH_LOG", verifier::whir::HIDING_GROWTH_LOG.to_string()),
        ("ZK_FOLD0", verifier::INITIAL_FOLDING_FACTOR.to_string()),
        ("ZK_TAU_BITS", format!("[{}]", tau_bits.join(", "))),
        ("ZK_GB", format!("[{}]", grinds.join(", "))),
    ] {
        assert!(map.insert(format!("{name}_PLACEHOLDER"), value).is_none());
    }
}

/// This guest's helpers and the zero-knowledge verifier's, constants first, ending in `def main():`: a `main`'s body
/// (indented four spaces) follows.
pub fn zk_prelude() -> String {
    let (helpers, _) = super::guest::GUEST_SOURCE.split_once("\ndef main():").unwrap();
    let (guest_constants, guest_functions) = split(helpers);
    let (zk_constants, zk_functions) = split(ZK_SOURCE);
    let zk_constants = zk_constants.replace("from snark_lib import *\n", "");
    format!("{guest_constants}\n{zk_constants}\n{guest_functions}\n{zk_functions}\n\ndef main():\n")
}

/// The placeholders of a program over [`zk_prelude`] that verifies proofs of bytecode log `kbc`.
pub fn zk_placeholder_map(kbc: usize) -> BTreeMap<String, String> {
    let mut map = super::placeholders::placeholder_map_zk(kbc);
    zk_placeholders(&mut map);
    map
}

/// The program [`zk_prelude`] then `main` make, verifying proofs of bytecode log `kbc`, each of `extra` an identifier
/// replaced by its text.
pub fn zk_program(main: &str, extra: &[(&str, String)], kbc: usize) -> Program {
    let source = format!("{}{main}", zk_prelude());
    let mut map = zk_placeholder_map(kbc);
    for (name, value) in extra {
        map.insert((*name).to_string(), value.clone());
    }
    Program::from(zkdsl_compiler::compile(
        &zkdsl_compiler::parse_with_replacements(&source, &map).unwrap(),
    ))
}

fn words(values: &[E]) -> Vec<F128> {
    values.iter().map(|&e| zk::to_f(e)).collect()
}

fn padded(values: &[E], len: usize) -> Vec<E> {
    let mut out = values.to_vec();
    out.resize(len, E::ZERO);
    out
}

/// The hint streams `zk_verify_execution` reads for a zero-knowledge proof of `bytecode` under `public_input`, in the
/// order it pops them: the proof's scalars and the outer proof's sent values, padded to the guest's caps; the
/// placement hints of its announced layout; the stack's advice; the opening's Merkle paths. The proof is verified
/// natively first, so a proof the native verifier refuses makes no hints.
pub fn zk_hints(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
) -> Result<Vec<(String, Vec<Vec<F128>>)>, VerifierError> {
    let read = zk::execution::verify_rest(zk::execution::record(bytecode, public_input, proof, true)?)?;
    let mut hidden = zk::execution::record(bytecode, public_input, proof, false)?;
    let (_, sent, _) = zk::outer::read_claims(&mut hidden.transcript, &hidden.record)?;
    let iv = zk::execution::transcript_iv(bytecode.fiat_shamir_iv());
    let mut plain = Plain {
        transcript: Transcript::new(proof, iv, Digest(*public_input), false),
    };
    let (layout, log_inv_rate) = zk::walk::announced(&mut plain, bytecode)?;
    let (data_log, _) = zk::execution::data_layout(layout.stack_lanes, layout.stack_log);
    let stack_log = data_log + verifier::whir::HIDING_GROWTH_LOG;
    let stream = &read.scalars;
    if stream.len() > zk_constant("ZK_STREAM_CAP") || sent.len() > ZK_AUX_CAP {
        return Err(VerifierError::CommittedSize);
    }
    let mut hints: Vec<(String, Vec<Vec<F128>>)> = vec![
        (
            "stream".into(),
            vec![words(&padded(stream, zk_constant("ZK_STREAM_CAP")))],
        ),
        ("aux".into(), vec![words(&padded(&sent, ZK_AUX_CAP))]),
    ];
    let rows: [usize; verifier::layout::N_TABLES] = std::array::from_fn(|t| stream[1 + t].c0 as usize);
    for (name, entry) in super::child::execution_placement_hints(layout.log_bytecode, layout.log_memory, rows) {
        hints.push((name.into(), vec![entry]));
    }
    // The stack's advice: whether the plain stack's lanes and the key region fit its 2^m words, and if not, which bound
    // its placed words pass (`zk_stack_log`).
    let core = lean_vm_core::cpu::layout_of(layout.log_bytecode, layout.log_memory, rows);
    let placed: u64 = core
        .placements
        .iter()
        .filter(|p| p.n_vars != usize::MAX)
        .map(|p| 1u64 << p.n_vars)
        .sum();
    let m = layout.stack_log;
    let fits = data_log == m;
    let past_key = placed > (1u64 << m) - (1u64 << verifier::ZK_KEY_LOG);
    let which = !fits && !past_key;
    let bit = |b: bool| if b { E::ONE } else { E::ZERO };
    hints.push(("zk_stack".into(), vec![words(&[bit(fits), bit(which)])]));
    // The opening's Merkle paths, level 0 queried q_0 times.
    let (config, _, depth) = super::child::whir_levels(stack_log, log_inv_rate).ok_or(VerifierError::CommittedSize)?;
    let mut queries = config.queries.to_vec();
    queries[0] = verifier::zk_level0(stack_log, log_inv_rate)
        .ok_or(VerifierError::CommittedSize)?
        .0;
    for (name, entry) in super::child::merkle_hints(&queries, &depth, 0, &read.openings) {
        match hints.iter_mut().find(|(n, _)| n == name) {
            Some((_, entries)) => entries.push(entry),
            None => hints.push((name.to_string(), vec![entry])),
        }
    }
    Ok(hints)
}
