//! Assembling the hub's guest and compiling it to a fixed point on its own size.
//!
//! The source is three pieces, joined here so that upstream's file is used as vendored, not copied:
//!
//! 1. upstream's guest from its first line through `verify_sub` (the constants, then the in-guest verifier);
//! 2. upstream's `aggregate_claims`, the batching of deferred bytecode claims;
//! 3. the hub's node, `guests/hub.py`, which holds `main`.
//!
//! It holds no app: an app is a program of its own (`app`).
//!
//! zkDSL wants every global constant above the first function, so our piece is split at its first function and its
//! constants go up with upstream's.

use super::placeholders::placeholder_map;
use fiat_shamir_prover::merkle::hash_to_scalars;
use isa::{CompiledProgram, Program};
use primitives::field::F128;
use std::sync::OnceLock;
use zkdsl_compiler::{compile, parse_with_replacements};

const UPSTREAM: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vendor/leanVM/guests/lean_ethereum.py"
));
const NODE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/hub.py"));
/// Where a piece's functions start: its first top-level `def` or decorator.
pub(super) fn first_function(source: &str) -> usize {
    let at = |needle: &str| {
        if source.starts_with(&needle[1..]) {
            Some(0)
        } else {
            source.find(needle).map(|i| i + 1)
        }
    };
    [at("\ndef "), at("\n@inline")]
        .into_iter()
        .flatten()
        .min()
        .expect("a guest piece defines a function")
}

/// Upstream's constants: its guest from the first line to its first function, placeholders and all.
pub fn upstream_constants() -> &'static str {
    &UPSTREAM[..first_function(UPSTREAM)]
}

/// One of upstream's guest functions as vendored: from its `def` (and the `@inline` above it, if it has one) to the
/// two blank lines that end it.
pub fn upstream_function(name: &str) -> &'static str {
    let def = UPSTREAM
        .find(&format!("\ndef {name}("))
        .unwrap_or_else(|| panic!("upstream's guest still defines {name}"))
        + 1;
    let start = if UPSTREAM[..def].ends_with("@inline\n") {
        def - "@inline\n".len()
    } else {
        def
    };
    let end = UPSTREAM[def..].find("\n\n\n").map_or(UPSTREAM.len(), |i| def + i + 1);
    &UPSTREAM[start..end]
}

/// The values of upstream's placeholders, for a guest that uses upstream's constants.
pub fn upstream_replacements() -> std::collections::BTreeMap<String, String> {
    placeholder_map(unified_guest().prog.len().trailing_zeros() as usize)
}

/// The whole guest's source.
pub(super) fn source() -> String {
    let verifier_end = UPSTREAM
        .find("\n# =============================== WOTS+C, both schemes")
        .expect("upstream's guest still marks where its signature schemes start");
    let batch = UPSTREAM
        .find("\ndef aggregate_claims(")
        .expect("upstream's guest still defines aggregate_claims");
    let (upstream_constants, upstream_verifier) = UPSTREAM[..verifier_end].split_at(first_function(UPSTREAM));
    let mut constants = upstream_constants.to_string();
    let mut functions = format!("{upstream_verifier}\n\n{}\n", &UPSTREAM[batch..]);
    for piece in [NODE] {
        let (piece_constants, piece_functions) = piece.split_at(first_function(piece));
        for line in piece_constants.lines() {
            // The one import zkDSL allows is already upstream's first line.
            if !line.starts_with("from snark_lib import") && !line.starts_with("import snark_lib") {
                constants.push_str(line);
                constants.push('\n');
            }
        }
        functions.push_str("\n\n");
        functions.push_str(piece_functions);
    }
    constants + &functions
}

/// The hub's bytecode, compiled to a fixed point on its own size: the one fixed program every node proves, and whose
/// stacked bytecode every node's bytecode claims are about.
///
/// The recursion placeholders are a function of the inner bytecode's log size, and here the inner bytecode is this
/// one, so the size has to agree with itself.
pub fn unified_guest() -> &'static Program {
    static GUEST: OnceLock<Program> = OnceLock::new();
    GUEST.get_or_init(|| {
        let source = source();
        // A guess at the guest's own size: right, it compiles once; wrong, one more round.
        let mut guess = 18;
        for _ in 0..8 {
            let guest = compile_guest(&source, guess);
            let actual = guest.prog.len().trailing_zeros() as usize;
            if actual == guess {
                return Program::from(guest);
            }
            guess = actual;
        }
        panic!("the hub bytecode's self-referential compile did not converge");
    })
}

/// The guest's Fiat-Shamir IV as the two words a statement carries it in.
pub(super) fn fiat_shamir_iv_scalars() -> [F128; 2] {
    hash_to_scalars(&unified_guest().bytecode().fiat_shamir_iv())
}

fn compile_guest(source: &str, kbc: usize) -> CompiledProgram {
    let replacements = placeholder_map(kbc);
    if let Ok(path) = std::env::var("DBG_SOURCE") {
        std::fs::write(&path, source).expect("write DBG_SOURCE");
    }
    let guest = compile(&parse_with_replacements(source, &replacements).expect("the hub guest must parse"));
    // `DBG_DISASM=path`: the guest's disassembly, function boundaries first.
    if let Ok(path) = std::env::var("DBG_DISASM") {
        let mut ranges: Vec<_> = guest.fn_ranges.iter().collect();
        ranges.sort_by_key(|(_, entry, _)| *entry);
        let mut dump = String::new();
        for (name, entry, len) in ranges {
            dump += &format!("# fn {entry:>7}..{:<7} {name}\n", entry + len);
        }
        dump += &zkdsl_compiler::disassemble(&guest.prog);
        std::fs::write(&path, dump).expect("write DBG_DISASM");
    }
    guest
}
