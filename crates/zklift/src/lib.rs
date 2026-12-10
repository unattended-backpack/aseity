//! The zero-knowledge lift: a program that verifies a zero-knowledge proof of a hub app ([`hub::App`]) and publishes
//! the leaf's word, with a plain proof of its own.
//!
//! An app's leaf proven in zero knowledge (`lean_vm_core::cpu::prove_zk`) publishes the same word a plain leaf does:
//! hash(app id | statement | tag). The hub's lift verifies plain proofs only. This program is the hub's lift with the
//! zero-knowledge verifier in place of the plain one (`guests/zk_lift.py`), so its proof says what a lift's says: a
//! valid proof of the app's rows publishes this word. Its proof is plain, and need not be anything else: all it reads
//! of the leaf is the zero-knowledge proof, which hides the leaf's witness by itself.
//!
//! It is a program of its own, not a node of the hub's tree: the join's bytecode is settled, and taking this
//! program's proofs into it (a node kind of its own, or apps large enough to carry it) is a change to that bytecode.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use fiat_shamir_prover::merkle::hash_to_scalars;
use hub::{App, Ends, Word, statement, word_one};
use isa::Program;
use primitives::field::{F128, g_pow};
use verifier::VerifierError;

/// The hint streams a program reads: a name, then its entries in order.
pub type Streams = Vec<(String, Vec<Vec<F128>>)>;

/// The bytecode log of the programs the lift verifies: the hub's, which an app is padded to.
pub const APP_LOG: usize = 18;
/// The plain proof's rate.
pub const LOG_INV_RATE: usize = 1;

const LIFT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/zk_lift.py"));
const HUB: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../hub/guests/hub.py"));
/// The hub's functions the lift calls, as `guests/hub.py` defines them.
const HUB_FUNCTIONS: [&str; 4] = ["hub_word", "app_identity", "app_page", "app_evaluate"];

/// Where a piece's functions start: its first top-level `def` or decorator.
fn first_function(source: &str) -> usize {
    ["\ndef ", "\n@inline"]
        .iter()
        .filter_map(|m| source.find(m))
        .min()
        .map_or(0, |i| i + 1)
}

/// One of `source`'s top-level functions: from its `def` to the two blank lines that end it.
fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let def = source
        .find(&format!("\ndef {name}("))
        .unwrap_or_else(|| panic!("{name} is defined"))
        + 1;
    let end = source[def..]
        .find("\n\n\n")
        .map_or(source.len(), |i| def + i + 1);
    &source[def..end]
}

/// The lift's source: every piece's constants, then every piece's functions, then `main`.
pub fn source() -> String {
    let prelude = aggregation::zk_guest::zk_prelude();
    let prelude = prelude
        .strip_suffix("\ndef main():\n")
        .expect("the prelude ends at main");
    let (prelude_constants, prelude_functions) = prelude.split_at(first_function(prelude));
    let hub_constants = &HUB[..first_function(HUB)];
    let (lift_constants, lift_functions) = LIFT.split_at(first_function(LIFT));
    let hub_functions: Vec<&str> = HUB_FUNCTIONS
        .iter()
        .map(|name| function(HUB, name))
        .collect();
    format!(
        "{prelude_constants}\n{hub_constants}\n{lift_constants}\n{prelude_functions}\n{}\n{lift_functions}",
        hub_functions.join("\n\n")
    )
}

fn replacements() -> BTreeMap<String, String> {
    aggregation::zk_guest::zk_placeholder_map(APP_LOG)
}

/// The lift, compiled once.
pub fn program() -> &'static Program {
    static PROGRAM: OnceLock<Program> = OnceLock::new();
    PROGRAM.get_or_init(|| {
        let ast = zkdsl_compiler::parse_with_replacements(&source(), &replacements())
            .expect("the lift parses");
        Program::from(zkdsl_compiler::compile(&ast))
    })
}

/// A lift's proof: a valid zero-knowledge proof of the app whose id `word` names publishes `word`.
#[derive(Clone, Debug)]
pub struct LiftProof {
    pub word: Word,
    pub proof: Vec<u8>,
}

/// The public input of a proof that publishes `word`.
fn public_input(word: &Word) -> [F128; 2] {
    hash_to_scalars::<F128>(word)
}

/// The lift's witness for `proof`, a zero-knowledge proof of `app`'s leaf on the machine of `domain` claiming `ends`;
/// the native verifier's refusal if the proof does not verify.
pub fn witness(
    app: &App,
    domain: &Word,
    ends: &Ends,
    proof: &[u8],
) -> Result<Streams, VerifierError> {
    let st = statement(domain, ends);
    let word = word_one(&app.id(), &st);
    let leaf_input = lean_vm_core::cpu::public_input_bytes(&public_input(&word));
    let mut head = vec![F128::from(g_pow(app.pages()))];
    head.extend(hash_to_scalars::<F128>(&st));
    head.extend(hash_to_scalars::<F128>(
        &app.program().bytecode().fiat_shamir_iv(),
    ));
    witness_as(app, app, head, proof, &leaf_input)
}

/// [`witness`] with the rows of `image`, a proof of `proved` (checked natively under its bytecode and `leaf_input`)
/// and the lift's head given: how a test tells the lift what an honest host would not.
#[doc(hidden)]
pub fn witness_as(
    image: &App,
    proved: &App,
    head: Vec<F128>,
    proof: &[u8],
    leaf_input: &[u8; 32],
) -> Result<Streams, VerifierError> {
    let mut streams: Streams = vec![("lift_head".into(), vec![head])];
    let cells: Vec<F128> = image
        .image_bytes()
        .chunks(16)
        .map(|b| u128::from_le_bytes(b.try_into().unwrap()).into())
        .collect();
    streams.push((
        "app_block".into(),
        cells.chunks(17).map(<[F128]>::to_vec).collect(),
    ));
    streams.extend(aggregation::zk_guest::zk_hints(
        proved.program().bytecode(),
        leaf_input,
        proof,
    )?);
    Ok(streams)
}

/// Why a lift is not proven.
#[derive(Debug)]
pub enum LiftError {
    /// The native verifier refuses the leaf's proof.
    Leaf(VerifierError),
    /// The lift does not run to its end on this witness.
    Prove(lean_vm_core::cpu::ProveError),
}

/// Prove the lift of `proof`, a zero-knowledge proof of `app`'s leaf on the machine of `domain` claiming `ends`.
pub fn prove(app: &App, domain: &Word, ends: &Ends, proof: &[u8]) -> Result<LiftProof, LiftError> {
    let streams = witness(app, domain, ends, proof).map_err(LiftError::Leaf)?;
    let word = word_one(&app.id(), &statement(domain, ends));
    prove_streams(word, &streams)
}

/// Prove the lift on `streams`, claiming it publishes `word`.
#[doc(hidden)]
pub fn prove_streams(word: Word, streams: &Streams) -> Result<LiftProof, LiftError> {
    let (proof, _) =
        lean_vm_core::cpu::prove(program(), streams, public_input(&word), LOG_INV_RATE)
            .map_err(LiftError::Prove)?;
    Ok(LiftProof { word, proof })
}

impl LiftProof {
    /// Verify that the proof says what a verifier holds: a valid proof of the app of id `app` took the machine of
    /// `domain` across `ends`. The word is rebuilt here, not taken from the proof's maker.
    pub fn verify_for(&self, app: &Word, domain: &Word, ends: &Ends) -> Result<(), VerifierError> {
        let word = word_one(app, &statement(domain, ends));
        LiftProof {
            word,
            proof: self.proof.clone(),
        }
        .verify()
    }

    /// Verify the lift's proof: a plain execution proof of the lift that publishes `self.word`.
    pub fn verify(&self) -> Result<(), VerifierError> {
        let input = lean_vm_core::cpu::public_input_bytes(&public_input(&self.word));
        verifier::verify_execution(program().bytecode(), &input, &self.proof).map(drop)
    }
}
