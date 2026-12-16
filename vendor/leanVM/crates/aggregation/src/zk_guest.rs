//! The zero-knowledge execution verifier in the guest (`guests/zk.py`, spliced after this guest's helpers and the
//! leanPCS verifier's, `guests/lean_pcs.py`): its source, its placeholders, and the hints its `zk_verify_execution`
//! takes for one proof.
//!
//! `zk_verify_execution(fsiv, pib, claim)` verifies a zero-knowledge execution proof (`lean_vm_core::cpu::ZkProof`) of
//! a program of the bytecode log it is compiled for, under the program's IV and the public input it is given (each
//! two cells, the digests' halves), and writes the fresh claim on the program's stacked bytecode, its point then its
//! value, into `claim` for its caller to answer, as an aggregate defers a plain proof's. Everything else it reads is a
//! hint stream [`zk_hints`] makes from the proof.

use std::collections::BTreeMap;

use isa::Program;
use primitives::field::F192;
use verifier::{Bytecode, E, VerifierError};

/// The zero-knowledge verifier's zkDSL.
pub const ZK_SOURCE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guests/zk.py"));

/// The key slots' images span `2^ZK_SLOT_LOG` slots: `zk::execution::N_KEY_SLOTS`.
pub const ZK_SLOT_LOG: usize = zk::execution::N_KEY_SLOTS.trailing_zeros() as usize;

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

/// This guest's helpers, the leanPCS verifier's and the zero-knowledge verifier's, constants first, ending in
/// `def main():`: a `main`'s body (indented four spaces) follows.
pub fn zk_prelude() -> String {
    let (helpers, _) = super::guest::GUEST_SOURCE.split_once("\ndef main():").unwrap();
    let (guest_constants, guest_functions) = split(helpers);
    let (pcs_constants, pcs_functions) = split(zk_pcs::guest::SOURCE);
    let (zk_constants, zk_functions) = split(ZK_SOURCE);
    let pcs_constants = pcs_constants.replace("from snark_lib import *\n", "");
    let zk_constants = zk_constants.replace("from snark_lib import *\n", "");
    format!(
        "{guest_constants}\n{pcs_constants}\n{zk_constants}\n{guest_functions}\n{pcs_functions}\n{zk_functions}\n\ndef main():\n"
    )
}

/// The zero-knowledge pieces' placeholders, for slots of `2^slot_log` and at most `aux_cap` auxiliary values.
pub fn zk_placeholders(map: &mut BTreeMap<String, String>, slot_log: usize, aux_cap: usize) {
    let tables = verifier::layout::tables();
    for (name, value) in [
        ("ZK_KEY_SLOT", zk::outer::KEY_SLOT),
        ("ZK_MASK_SLOT", zk::outer::MASK_SLOT),
        ("ZK_SLOT_LOG", slot_log),
        ("ZK_SLOT_LO", slot_log - slot_log / 2),
        ("ZK_AUX_CAP", aux_cap),
        ("ZK_POWERS", verifier::n_xi_powers(&tables)),
        ("ZK_COLS", tables.iter().map(|t| t.width()).sum()),
    ] {
        assert!(map.insert(format!("{name}_PLACEHOLDER"), value.to_string()).is_none());
    }
    let (tag_0, tag_1) = verifier::Digest(zk::execution::TRANSCRIPT_TAG).halves();
    for (name, value) in [("ZK_TAG_0", tag_0), ("ZK_TAG_1", tag_1)] {
        assert!(
            map.insert(format!("{name}_PLACEHOLDER"), zkdsl_compiler::word_literal(value))
                .is_none()
        );
    }
}

/// The placeholders of a program over [`zk_prelude`] that verifies proofs of bytecode log `kbc`: this guest's (its
/// opening candidates from above the PCS floor), the leanPCS verifier's, and the zero-knowledge verifier's.
pub fn zk_placeholder_map(kbc: usize) -> BTreeMap<String, String> {
    let mut map = super::placeholders::placeholder_map_above_floor(kbc);
    map.extend(zk_pcs::guest::placeholders());
    zk_placeholders(&mut map, ZK_SLOT_LOG, ZK_AUX_CAP);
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

/// A hint stream: its name and its entries.
pub type ZkHint = (String, Vec<Vec<F192>>);

fn words(values: &[E]) -> Vec<F192> {
    values.iter().map(|&e| F192::new(e.c0, e.c1, e.c2)).collect()
}

fn padded(values: &[E], len: usize) -> Vec<E> {
    let mut out = values.to_vec();
    out.resize(len, E::ZERO);
    out
}

/// The hint streams `zk_verify_execution` reads for a zero-knowledge proof of `bytecode` under `public_input`, its
/// `transcript` and leanPCS's `opening`: the transcript's scalars and the outer proof's auxiliary values, padded to the
/// guest's caps; the placement hints of its announced layout; the opening's streams. Nothing is checked here (the
/// guest checks it all): the proof is read as the native verifier reads it, so only a proof it cannot walk (sizes out
/// of range, too short or too long) makes no hints.
pub fn zk_hints(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    transcript: &[u8],
    opening: &[u8],
) -> Result<Vec<ZkHint>, VerifierError> {
    let zk::execution::Closed {
        record,
        mut transcript,
        layout,
        opening: commitment,
        claims,
        ring,
    } = zk::execution::record_closed(bytecode, public_input, transcript, false)?;
    // The outer proof opens with the auxiliary values, sent hidden.
    let aux_start = transcript.scalars_read();
    let data = zk::opening::DataClaims {
        layout: &layout,
        columns: &claims,
        ring: (&ring.0, &ring.1, ring.2),
    };
    let (claim, log_inv_rate) = commitment.claim(&mut transcript, &record, Some(data))?;
    let read = transcript.finish()?;
    let sent = &read.scalars[aux_start..aux_start + record.n_aux()];
    let stream = &read.scalars;
    if stream.len() > zk_constant("ZK_STREAM_CAP") || sent.len() > ZK_AUX_CAP {
        return Err(VerifierError::CommittedSize);
    }
    let mut hints: Vec<ZkHint> = vec![
        ("stream".into(), vec![words(&padded(stream, zk_constant("ZK_STREAM_CAP")))]),
        ("aux".into(), vec![words(&padded(sent, ZK_AUX_CAP))]),
    ];
    let rows: [usize; verifier::layout::N_TABLES] = std::array::from_fn(|t| stream[1 + t].c0 as usize);
    for (name, entry) in super::child::execution_placement_hints(layout.log_bytecode, layout.log_memory, rows) {
        hints.push((name.into(), vec![entry]));
    }
    for (name, entries) in zk_pcs::guest::hints(&claim, log_inv_rate, opening)? {
        hints.push((name, entries.iter().map(|e| words(e)).collect()));
    }
    Ok(hints)
}
