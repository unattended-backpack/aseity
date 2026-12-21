//! Assembling the hub's guest and compiling it to a fixed point on its own size.
//!
//! The source is five pieces, joined here so that upstream's files are used as vendored, not copied:
//!
//! 1. upstream's guest from its first line through `verify_sub` (the constants, then the in-guest verifier);
//! 2. upstream's `pack_pair` and `pack_last`, which lay a statement's deferred words out as its hash reads them, and
//!    `aggregate_claims`, the batching of deferred bytecode claims;
//! 3. upstream's zero-knowledge verifier, `guests/zk.py` (`zk_verify_execution`), with its own copy of the opening;
//! 4. a batch node's byte binding, `guests/binding.py`;
//! 5. the hub's node, `guests/hub.py`, which holds `main`.
//!
//! It holds no app: an app is a program of its own (`app`).
//!
//! zkDSL wants every global constant above the first function, so each piece is split at its first function and its
//! constants go up with upstream's.
//!
//! Both verifiers open a stack with upstream's `open_stacked`, which reads its shapes from global tables (`LIG_*`) that
//! upstream fills one way for a guest that opens plain stacks and another for one that opens zero-knowledge stacks
//! (`placeholder_map_zk`). The node verifies both kinds, so the zero-knowledge verifier gets copies of the functions
//! that read those tables, under the prefix `zh_`, reading copies of the tables under the prefix `ZH_`, which are filled
//! as upstream fills them for zero-knowledge stacks. Which functions are copied is computed: every function the
//! zero-knowledge verifier reaches that reads a table, or calls one that does.

use super::placeholders::placeholder_map;
use fiat_shamir_prover::merkle::hash_to_scalars;
use isa::{CompiledProgram, Program};
use primitives::field::F192;
use std::sync::OnceLock;
use zkdsl_compiler::{compile, parse_with_replacements};

const UPSTREAM: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vendor/leanVM/guests/lean_ethereum.py"
));
const NODE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/hub.py"));
/// A batch node's byte binding (`guests/binding.py`): read by the node, so assembled before it.
const BINDING: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/binding.py"));
/// The zero-knowledge verifier's guest source: leanPCS's verifier (`guests/lean_pcs.py`) and the zero-knowledge
/// verifier (`guests/zk.py`, `zk_verify_execution`), their constants first, then their functions.
fn zk_source() -> String {
    let pcs = zk_pcs::guest::SOURCE;
    let zk = aggregation::zk_guest::ZK_SOURCE;
    let (pcs_constants, pcs_functions) = pcs.split_at(first_function(pcs));
    let (zk_constants, zk_functions) = zk.split_at(first_function(zk));
    format!("{pcs_constants}\n{zk_constants}\n{pcs_functions}\n\n{zk_functions}")
}
/// The prefix of the zero-knowledge verifier's copies: `zh_` on a function, `ZH_` on a table.
const ZH_FUNCTION: &str = "zh_";
const ZH_TABLE: &str = "ZH_";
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
    placeholder_map(JOIN_LOG)
}

/// The identifiers of a piece of source, comments left out.
fn identifiers(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(|line| line.split('#').next().unwrap())
        .flat_map(|line| line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')))
        .filter(|word| word.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
}

/// `text` with every identifier in `renamed` replaced by its new name.
fn rename(text: &str, renamed: &std::collections::BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        out.push_str(renamed.get(word.as_str()).map_or(word.as_str(), String::as_str));
        word.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    out
}

/// A piece's top-level functions in order: each one's name and text, from its `def` (or the `@inline` above it) to
/// the next one's.
fn functions(piece: &str) -> Vec<(String, &str)> {
    let mut starts: Vec<(usize, String)> = Vec::new();
    let mut at = 0;
    for line in piece.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("def ") {
            let name = rest.split('(').next().unwrap().to_string();
            let start = if piece[..at].ends_with("@inline\n") {
                at - "@inline\n".len()
            } else {
                at
            };
            starts.push((start, name));
        }
        at += line.len();
    }
    let ends = starts.iter().skip(1).map(|(start, _)| *start).chain([piece.len()]);
    starts
        .iter()
        .zip(ends)
        .map(|((start, name), end)| (name.clone(), &piece[*start..end]))
        .collect()
}

/// The tables the opening reads and the constants made of them, by their names, and their copies' declarations.
fn opening_tables(constants: &str) -> (std::collections::BTreeSet<String>, String) {
    let mut tables = std::collections::BTreeSet::new();
    let mut lines: Vec<&str> = Vec::new();
    loop {
        let before = tables.len();
        for line in constants.lines() {
            let Some((name, _)) = line.split_once(" = ") else {
                continue;
            };
            if !name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                continue;
            }
            if (name.starts_with("LIG_") || identifiers(line).any(|word| tables.contains(word)))
                && tables.insert(name.to_string())
            {
                lines.push(line);
            }
        }
        if tables.len() == before {
            break;
        }
    }
    let renamed = tables
        .iter()
        .map(|name| (name.clone(), format!("{ZH_TABLE}{name}")))
        .collect();
    let mut copies = String::new();
    for line in lines {
        // A table's copy is its own placeholder: `ZH_LIG_X = ZH_LIG_X_PLACEHOLDER`.
        copies.push_str(&rename(line, &renamed).replace("= LIG_", &format!("= {ZH_TABLE}LIG_")));
        copies.push('\n');
    }
    (tables, copies)
}

/// The whole guest's source.
pub(super) fn source() -> String {
    let verifier_end = UPSTREAM
        .find("\n# ============================ a raw signature's claims")
        .expect("upstream's guest still marks where its signature schemes start");
    let pack = UPSTREAM
        .find("\n@inline\ndef pack_pair(")
        .expect("upstream's guest still defines pack_pair");
    let pack_end = pack
        + UPSTREAM[pack..]
            .find("\n# A declared claim list")
            .expect("upstream's guest still follows pack_last with its claim lists");
    assert!(UPSTREAM[pack..pack_end].contains("\ndef pack_last("), "upstream's guest defines pack_last beside pack_pair");
    let batch = UPSTREAM
        .find("\ndef aggregate_claims(")
        .expect("upstream's guest still defines aggregate_claims");
    let (upstream_constants, upstream_verifier) = UPSTREAM[..verifier_end].split_at(first_function(UPSTREAM));
    let upstream_functions = format!("{upstream_verifier}\n{}\n\n{}\n", &UPSTREAM[pack..pack_end], &UPSTREAM[batch..]);
    let mut constants = upstream_constants.to_string();

    // The opening's tables, their copies, and the functions the zero-knowledge verifier needs copies of.
    let (tables, table_copies) = opening_tables(upstream_constants);
    constants.push_str(&table_copies);
    let zk = zk_source();
    let (zk_constants, zk_functions) = zk.split_at(first_function(&zk));
    let ours = functions(&upstream_functions);
    let names: std::collections::BTreeSet<&str> = ours.iter().map(|(name, _)| name.as_str()).collect();
    let calls = |text: &str| -> std::collections::BTreeSet<String> {
        identifiers(text)
            .filter(|word| names.contains(word))
            .map(str::to_string)
            .collect()
    };
    let mut reads: std::collections::BTreeSet<String> = ours
        .iter()
        .filter(|(_, text)| identifiers(text).any(|word| tables.contains(word)))
        .map(|(name, _)| name.clone())
        .collect();
    loop {
        let more: Vec<String> = ours
            .iter()
            .filter(|(name, text)| !reads.contains(name) && calls(text).iter().any(|callee| reads.contains(callee)))
            .map(|(name, _)| name.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        reads.extend(more);
    }
    let mut reached = std::collections::BTreeSet::new();
    let mut pending: Vec<String> = calls(zk_functions).into_iter().collect();
    while let Some(name) = pending.pop() {
        if reached.insert(name.clone()) {
            let text = ours.iter().find(|(n, _)| *n == name).unwrap().1;
            pending.extend(calls(text));
        }
    }
    let copied: Vec<&(String, &str)> = ours
        .iter()
        .filter(|(name, _)| reads.contains(name) && reached.contains(name))
        .collect();
    let mut renamed: std::collections::BTreeMap<String, String> = tables
        .iter()
        .map(|name| (name.clone(), format!("{ZH_TABLE}{name}")))
        .collect();
    renamed.extend(
        copied
            .iter()
            .map(|(name, _)| (name.clone(), format!("{ZH_FUNCTION}{name}"))),
    );
    let mut zk_side = String::new();
    for (_, text) in &copied {
        zk_side.push_str(&rename(text, &renamed));
    }
    zk_side.push_str("\n\n");
    zk_side.push_str(&rename(zk_functions, &renamed));
    // The zero-knowledge verifier reads no plain table, and calls nothing that does.
    let plain_readers: std::collections::BTreeSet<&str> = reads.iter().map(String::as_str).collect();
    let stray: Vec<&str> = identifiers(&zk_side)
        .filter(|word| tables.contains(*word) || plain_readers.contains(word))
        .collect();
    assert!(
        stray.is_empty(),
        "the zero-knowledge verifier still reaches the plain opening: {stray:?}"
    );

    // The batch node's hooks go into the plain verifier only, after the zero-knowledge side took its copies.
    let mut functions = super::bind_patch::apply(&upstream_functions);
    for (index, piece) in [zk_constants, &BINDING[..first_function(BINDING)], &NODE[..first_function(NODE)]]
        .into_iter()
        .enumerate()
    {
        for line in piece.lines() {
            // The one import zkDSL allows is already upstream's first line.
            if !line.starts_with("from snark_lib import") && !line.starts_with("import snark_lib") {
                constants.push_str(line);
                constants.push('\n');
            }
        }
        if index == 0 {
            functions.push_str("\n\n");
            functions.push_str(&zk_side);
        }
    }
    functions.push_str("\n\n");
    functions.push_str(&BINDING[first_function(BINDING)..]);
    functions.push_str("\n\n");
    functions.push_str(&NODE[first_function(NODE)..]);
    constants + &functions
}

/// The log of the hub's bytecode size: what an app is padded to and what upstream's placeholders are built for, known
/// without compiling the join. [`unified_guest`] checks it, so a join that changes size stops here until it is set.
pub const JOIN_LOG: usize = 19;

/// The hub's bytecode, compiled to a fixed point on its own size: the one fixed program every node proves, and whose
/// stacked bytecode every node's bytecode claims are about.
///
/// The recursion placeholders are a function of the inner bytecode's log size, and here the inner bytecode is this
/// one, so the size has to agree with itself.
pub fn unified_guest() -> &'static Program {
    static GUEST: OnceLock<Program> = OnceLock::new();
    GUEST.get_or_init(|| {
        let source = source();
        // The guess is the size the apps are built for: right, it compiles once; wrong, the loop finds the size and
        // the check below names it.
        let mut guess = JOIN_LOG;
        for _ in 0..8 {
            let guest = compile_guest(&source, guess);
            let actual = guest.prog.len().trailing_zeros() as usize;
            if actual == guess {
                assert_eq!(actual, JOIN_LOG, "the join is 2^{actual} instructions: set guest::JOIN_LOG to {actual}");
                return Program::from(guest);
            }
            guess = actual;
        }
        panic!("the hub bytecode's self-referential compile did not converge");
    })
}

/// The guest's Fiat-Shamir IV as the two words a statement carries it in.
pub(super) fn fiat_shamir_iv_scalars() -> [F192; 2] {
    hash_to_scalars(&unified_guest().bytecode().fiat_shamir_iv())
}

/// Upstream's placeholders for the zero-knowledge verifier of proofs of bytecode log `kbc`: its opening's candidate
/// tables from above the PCS floor, leanPCS's verifier's and the zero-knowledge verifier's own.
fn zk_placeholder_map(kbc: usize) -> std::collections::BTreeMap<String, String> {
    aggregation::zk_guest::zk_placeholder_map(kbc, super::zkproof::ZK_SHAPES)
}

/// The zero-knowledge verifier's own placeholders, leanPCS's verifier's and the accepted shapes', added to the guest's.
fn zk_placeholders(replacements: &mut std::collections::BTreeMap<String, String>) {
    for (name, value) in zk_pcs::guest::placeholders() {
        assert!(replacements.insert(name, value).is_none(), "leanPCS's placeholders are its own");
    }
    aggregation::zk_guest::zk_placeholders(
        replacements,
        aggregation::zk_guest::ZK_SLOT_LOG,
        aggregation::zk_guest::ZK_AUX_CAP,
    );
    // The shapes the guest's leanPCS verifier is instantiated for: the hub's (`ZK_SHAPES`), no other.
    aggregation::zk_guest::zk_shape_placeholders(replacements, super::zkproof::ZK_SHAPES);
}

/// The guest's placeholders at inner bytecode log `kbc`: upstream's for the plain verifier, its zero-knowledge
/// opening tables under `ZH_`, and the zero-knowledge verifier's own.
pub(super) fn guest_replacements(kbc: usize) -> std::collections::BTreeMap<String, String> {
    let mut replacements = placeholder_map(kbc);
    for (name, value) in zk_placeholder_map(kbc) {
        if name.starts_with("LIG_") {
            replacements.insert(format!("{ZH_TABLE}{name}"), value);
        }
    }
    zk_placeholders(&mut replacements);
    replacements
}

fn compile_guest(source: &str, kbc: usize) -> CompiledProgram {
    let replacements = guest_replacements(kbc);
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
