//! Programs built from the aggregation guest's helpers and the zero-knowledge verifier's (`guests/zk.py`), under a
//! `main` of a test's own.

use std::collections::BTreeMap;

use isa::Program;
use primitives::field::F128;
use verifier::{E, grinding_bits};
use zk::keys::{KEY_SLOT, MASK_SLOT, MAX_LOG_ROWS};

pub const ZK_SOURCE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guests/zk.py"));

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

/// The most auxiliary values a program's tape holds.
pub const AUX_CAP: usize = 1 << 12;

/// A source's constants (and its import), then its functions.
fn split(source: &str) -> (&str, &str) {
    let at = ["\ndef ", "\n@inline"]
        .iter()
        .filter_map(|m| source.find(m))
        .min()
        .expect("a function");
    source.split_at(at)
}

/// The zero-knowledge verifier's placeholders.
fn zk_placeholders(map: &mut BTreeMap<String, String>) {
    let tau_bits: Vec<String> = (0..=MAX_LOG_ROWS)
        .map(|l| grinding_bits(l as u128).to_string())
        .collect();
    let (tag_0, tag_1) = verifier::Digest(zk::execution::TRANSCRIPT_TAG).halves();
    for (name, value) in [
        ("ZK_TAG_0", word(tag_0)),
        ("ZK_TAG_1", word(tag_1)),
        ("ZK_KEY_SLOT", KEY_SLOT.to_string()),
        ("ZK_MASK_SLOT", MASK_SLOT.to_string()),
        ("ZK_SLOT_LOG", (zk::execution::KEY_DATA_LOG - 1).to_string()),
        ("ZK_AUX_CAP", AUX_CAP.to_string()),
        ("ZK_KEY_LOG", verifier::ZK_KEY_LOG.to_string()),
        ("ZK_GROWTH_LOG", verifier::whir::HIDING_GROWTH_LOG.to_string()),
        ("ZK_FOLD0", verifier::INITIAL_FOLDING_FACTOR.to_string()),
        ("ZK_TAU_BITS", format!("[{}]", tau_bits.join(", "))),
        (
            "ZK_GB",
            format!(
                "[{}]",
                (0..=4096u128)
                    .map(|n| grinding_bits(n).to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
    ] {
        assert!(map.insert(format!("{name}_PLACEHOLDER"), value).is_none());
    }
}

/// The guest's helpers and the zero-knowledge verifier's, under `main` (its body, indented four spaces), each
/// of `extra` an identifier replaced by its text.
#[allow(dead_code)]
pub fn program(main: &str, extra: &[(&str, String)]) -> Program {
    program_with(main, extra, aggregation::placeholder_map(18))
}

/// [`program`] with the opening's tables for zero-knowledge stacks (`LIG_HIDING`).
#[allow(dead_code)]
pub fn program_zk(main: &str, extra: &[(&str, String)]) -> Program {
    program_zk_for(main, extra, 18)
}

/// [`program_zk`] for a verified program of bytecode log `kbc`: its bus blocks' and columns' baked kappas.
#[allow(dead_code)]
pub fn program_zk_for(main: &str, extra: &[(&str, String)], kbc: usize) -> Program {
    program_with(main, extra, aggregation::placeholder_map_zk(kbc))
}

/// The guest's source before `main`'s body: the aggregation guest's helpers, then `guests/zk.py`'s.
fn prelude() -> String {
    let (helpers, _) = aggregation::GUEST_SOURCE.split_once("\ndef main():").unwrap();
    let (guest_constants, guest_functions) = split(helpers);
    let (zk_constants, zk_functions) = split(ZK_SOURCE);
    let zk_constants = zk_constants.replace("from snark_lib import *\n", "");
    format!("{guest_constants}\n{zk_constants}\n{guest_functions}\n{zk_functions}\n\ndef main():\n")
}

/// The lines before `main`'s body, so that an error's line is `main_offset() + 1 + ` its index in `main`.
#[allow(dead_code)]
pub fn main_offset() -> usize {
    prelude().matches('\n').count()
}

/// The line of the guest's source holding `text`, which must occur once before `main`.
#[allow(dead_code)]
pub fn prelude_line(text: &str) -> usize {
    let prelude = prelude();
    let at: Vec<usize> = prelude
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains(text))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(at.len(), 1, "{text}");
    at[0]
}

fn program_with(main: &str, extra: &[(&str, String)], mut map: BTreeMap<String, String>) -> Program {
    let source = format!("{}{main}", prelude());
    zk_placeholders(&mut map);
    for (name, value) in extra {
        map.insert((*name).to_string(), value.clone());
    }
    Program::from(zkdsl_compiler::compile(
        &zkdsl_compiler::parse_with_replacements(&source, &map).unwrap(),
    ))
}

/// Field elements as a hint's entry.
pub fn words(values: &[E]) -> Vec<F128> {
    values.iter().map(|&e| zk::to_f(e)).collect()
}

/// A field element as a guest literal.
fn word(e: verifier::E) -> String {
    zkdsl_compiler::f128_literal(e)
}
