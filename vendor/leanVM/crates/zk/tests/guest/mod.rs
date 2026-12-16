//! Programs built from the aggregation guest's helpers and the zero-knowledge layer's (`guests/zk.py`), under a
//! `main` of a test's own.

use std::collections::BTreeMap;

use isa::Program;
use primitives::field::F192;
use verifier::E;

pub const ZK_SOURCE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guests/zk.py"));

/// A source's constants (and its import), then its functions.
fn split(source: &str) -> (&str, &str) {
    let at = ["\ndef ", "\n@inline"]
        .iter()
        .filter_map(|m| source.find(m))
        .min()
        .expect("a function");
    source.split_at(at)
}

/// The zero-knowledge pieces' placeholders, for slots of `2^slot_log` and at most `aux_cap` auxiliary values.
fn zk_placeholders(map: &mut BTreeMap<String, String>, slot_log: usize, aux_cap: usize) {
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
        assert!(map.insert(format!("{name}_PLACEHOLDER"), literal(value)).is_none());
    }
}

/// A field element as a guest literal.
pub fn literal(e: E) -> String {
    zkdsl_compiler::word_literal(e)
}

/// The guest's source before `main`'s body: the aggregation guest's helpers, then the leanPCS verifier's
/// (`guests/lean_pcs.py`), then `guests/zk.py`'s, constants first.
fn prelude() -> String {
    let (helpers, _) = aggregation::GUEST_SOURCE.split_once("\ndef main():").unwrap();
    let (guest_constants, guest_functions) = split(helpers);
    let (pcs_constants, pcs_functions) = split(zk_pcs::guest::SOURCE);
    let (zk_constants, zk_functions) = split(ZK_SOURCE);
    let pcs_constants = pcs_constants.replace("from snark_lib import *\n", "");
    let zk_constants = zk_constants.replace("from snark_lib import *\n", "");
    format!(
        "{guest_constants}\n{pcs_constants}\n{zk_constants}\n{guest_functions}\n{pcs_functions}\n{zk_functions}\n\ndef main():\n"
    )
}

/// The guest's helpers and the zero-knowledge pieces under `main` (its body, indented four spaces), for slots of
/// `2^slot_log`, at most `aux_cap` auxiliary values and a verified program of bytecode log `kbc`, each of `extra` an
/// identifier replaced by its text.
pub fn program(main: &str, slot_log: usize, aux_cap: usize, kbc: usize, extra: &[(&str, String)]) -> Program {
    let source = format!("{}{main}", prelude());
    let mut map = aggregation::placeholder_map_above_floor(kbc);
    map.extend(zk_pcs::guest::placeholders());
    zk_placeholders(&mut map, slot_log, aux_cap);
    // The leanPCS shapes the full verifier accepts: one, which a program that never opens C never reaches.
    aggregation::zk_guest::zk_shape_placeholders(&mut map, &[(16, 1)]);
    for (name, value) in extra {
        map.insert((*name).to_string(), value.clone());
    }
    Program::from(zkdsl_compiler::compile(
        &zkdsl_compiler::parse_with_replacements(&source, &map).unwrap(),
    ))
}

/// Field elements as a hint's entry.
pub fn words(values: &[E]) -> Vec<F192> {
    values.iter().map(|&e| zk::to_f(e)).collect()
}

/// The lines before `main`'s body, so that an error's line is `main_offset() + 1 + ` its index in `main`.
#[allow(dead_code)]
pub fn main_offset() -> usize {
    prelude().matches('\n').count()
}

/// A whole-number constant of `guests/zk.py`, from its line `NAME = value` (a literal or `2 ** n`).
#[allow(dead_code)]
pub fn zk_constant(name: &str) -> usize {
    let prefix = format!("{name} = ");
    let line = ZK_SOURCE.lines().find(|l| l.starts_with(&prefix)).expect(name);
    let value = line[prefix.len()..].split('#').next().unwrap().trim();
    match value.split_once(" ** ") {
        Some((base, exp)) => base.parse::<usize>().unwrap().pow(exp.parse().unwrap()),
        None => value.parse().unwrap(),
    }
}
