//! An app: a leaf-only leanVM program the hub lifts, its image, and its id.
//!
//! The hub's join verifies a proof of any program of its own bytecode size, under an IV it is merely told. What ties
//! the proof to a program is this module's id: the hash of the program's rows. The app publishes its id inside its
//! public input, so its transcript is seeded with it; the lift recomputes the id from rows it is given and evaluates
//! those same rows at the one point the verification leaves a claim on.
//!
//! The image is the app's rows in pages of [`PAGE_ROWS`]. A row is the 13 words of a bytecode tuple (the opcode,
//! then twelve operands) as seven cells: two words a cell, the last cell one word. A page is hashed as
//! [`PAGE_CHUNKS`] blocks of 17 cells: its row cells, then three zero cells. Every row past the last page is the
//! compiler's padding instruction, which the lift accounts for in closed form.

use super::cells::{cell_bytes, count};
use super::error::AggregateError;
use super::guest::{JOIN_LOG, first_function, upstream_constants, upstream_replacements};
use super::hints::Hints;
use super::statement::{Ends, TAG_PROGRAM, Word, statement, word_claimed, word_fact, word_one, word_proof};
use super::{MAX_LOG_INV_RATE, MIN_LOG_INV_RATE, Witness};
use fiat_shamir_prover::merkle::hash_to_scalars;
use isa::{Program, Prover, Stats};
use lean_vm_core::cpu::{public_input_bytes, to_scalar};
use primitives::field::F128;
use verifier::layout::{BUS_BITS, OP_SET};
use zkdsl_compiler::{compile_at_least, parse, parse_with_replacements};

/// The words of a row: a bytecode tuple's opcode and operands (`isa`: `1 + BYTECODE_OPERANDS`).
pub const ROW_WORDS: usize = 13;
const ROW_CELLS: usize = 7;
/// The bus coordinate of a tuple's opcode (`isa`: `OPCODE_SLOT`).
const OPCODE_SLOT: usize = 3;
const PAGE_LOG: usize = 9;
/// The rows of a page.
pub const PAGE_ROWS: usize = 1 << PAGE_LOG;
const CHUNK_CELLS: usize = 17;
/// The 17-cell blocks a page is hashed as.
pub const PAGE_CHUNKS: usize = 211;
const PAGE_SPAN: usize = PAGE_CHUNKS * CHUNK_CELLS;
/// The most pages an app may have: the guest's `APP_PAGES_MAX`.
pub const MAX_PAGES: usize = 256;

const APP_MAIN: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/app_main.py"));
const APP_CLAIM_MAIN: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/app_claim_main.py"));
const APP_FACT_MAIN: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/app_fact_main.py"));
/// A stand-in fact program for the hub's own tests: the fact is the hash of a secret with itself.
pub const STUB_FACT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/stub_fact.py"));
/// A stand-in app that advances a 32-byte value by one hash, for the hub's own tests.
pub const STUB_LEAF: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/stub_leaf.py"));
/// A stand-in kind on the machine standard (`aseity`): it takes the messages it is given by their digests and asks
/// for the exits it is told to.
pub const STUB_STANDARD: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/stub_standard.py"));
/// The stand-in's twin whose leaves name a claim: the claim is the hash of a secret its proof is told, and the leaf
/// advances the value to the claim.
pub const STUB_CLAIM_LEAF: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/stub_claim_leaf.py"));

/// The wrapper a program is compiled under, which fixes what it publishes and what its witness's head holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wrapper {
    /// `app_main.py`: a leaf of a machine.
    Plain,
    /// `app_claim_main.py`: a leaf that may name a claim, or the claim's proof; the head carries a mode.
    Claims,
    /// `app_fact_main.py`: a fact program, about no machine; the head is the id alone.
    Fact,
    /// `app_fact_main.py` under the tag "hub/cred": a credential program, whose "fact" is the hash of a message's
    /// outputs (`docs/posted-standard.md`, "Credential outputs").
    Credential,
}

/// The fact wrapper with the credential's tag in place of the fact's.
static APP_CREDENTIAL_MAIN: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    let fact = format!("APP_TAG_FACT = {}", u64::from_le_bytes(*b"hub/fact"));
    assert!(APP_FACT_MAIN.contains(&fact), "the fact wrapper names its tag");
    APP_FACT_MAIN.replace(&fact, &format!("APP_TAG_FACT = {}", u64::from_le_bytes(*b"hub/cred")))
});

impl Wrapper {
    fn source(self) -> &'static str {
        match self {
            Wrapper::Plain => APP_MAIN,
            Wrapper::Claims => APP_CLAIM_MAIN,
            Wrapper::Fact => APP_FACT_MAIN,
            Wrapper::Credential => APP_CREDENTIAL_MAIN.as_str(),
        }
    }

    /// The wrapper under the machine standard (`aseity::GUEST`), as constants and functions: every program the hub
    /// takes is compiled with the standard ahead of its wrapper, so a leaf hashes its configurations as the standard
    /// does and a fact program can open them.
    fn parts(self) -> (String, String) {
        let main = self.source();
        let (main_constants, main_functions) = main.split_at(first_function(main));
        let standard = aseity::GUEST;
        let (standard_constants, standard_functions) = standard.split_at(first_function(standard));
        (format!("{standard_constants}\n{main_constants}"), format!("{standard_functions}\n\n{main_functions}"))
    }
}

/// A program the hub lifts, or states facts of.
#[derive(Debug)]
pub struct App {
    program: Program,
    wrapper: Wrapper,
    pages: usize,
    /// [`PAGE_SPAN`] cells a page.
    image: Vec<F128>,
    id: Word,
}

/// A proof of an app: its machine, of `domain`, goes from `ends.before` to `ends.after`. A leaf of an app under
/// [`App::with_upstream_claims`] may name a claim, which only a [`ClaimProof`] of the same app beside it discharges.
#[derive(Clone, Debug)]
pub struct LeafProof {
    pub program: Word,
    pub domain: Word,
    pub ends: Ends,
    pub claim: Option<Word>,
    pub proof: Vec<u8>,
}

/// A zero-knowledge proof of an app in its claim mode: the program, told secrets nobody else holds, made `claim`.
#[derive(Clone, Debug)]
pub struct ClaimProof {
    pub program: Word,
    pub claim: Word,
    pub proof: Vec<u8>,
}

impl ClaimProof {
    /// The word the proof publishes.
    pub fn word(&self) -> Word {
        word_proof(&self.program, &self.claim)
    }

    /// The word as the prover takes it.
    pub fn public_input_scalars(&self) -> [F128; 2] {
        hash_to_scalars::<F128>(&self.word())
    }

    /// The 32 bytes the VM proof is verified against.
    pub fn public_input(&self) -> [u8; 32] {
        public_input_bytes(&self.public_input_scalars())
    }

    /// Whether this is a zero-knowledge proof of `app` making its claim, verified natively.
    pub fn verify(&self, app: &App) -> bool {
        self.program == app.id()
            && aggregation::zk_guest::zk_hints(app.program().bytecode(), &self.public_input(), &self.proof).is_ok()
    }
}

/// A proof of a fact program stating `fact`: plain ([`App::prove_fact`]) or zero-knowledge
/// (`lean_vm_core::cpu::prove_zk`, after [`App::fact_head`]). Anyone who holds one can have the hub state the fact.
#[derive(Clone, Debug)]
pub struct FactProof {
    pub program: Word,
    pub fact: Word,
    /// Whether the proof is zero-knowledge.
    pub zk: bool,
    pub proof: Vec<u8>,
}

impl FactProof {
    /// The word the proof publishes, which a fact node claims.
    pub fn word(&self) -> Word {
        word_fact(&self.program, &self.fact)
    }

    /// The word as the prover takes it.
    pub fn public_input_scalars(&self) -> [F128; 2] {
        hash_to_scalars::<F128>(&self.word())
    }

    /// The 32 bytes the VM proof is verified against.
    pub fn public_input(&self) -> [u8; 32] {
        public_input_bytes(&self.public_input_scalars())
    }

    /// Whether this is a proof of the fact program `app` stating its fact, verified natively.
    pub fn verify(&self, app: &App) -> bool {
        if self.program != app.id() || app.wrapper != Wrapper::Fact {
            return false;
        }
        if super::fake::passes(&self.proof) {
            return true;
        }
        if self.zk {
            aggregation::zk_guest::zk_hints(app.program().bytecode(), &self.public_input(), &self.proof).is_ok()
        } else {
            verifier::verify_execution(app.program.bytecode(), &self.public_input(), &self.proof).is_ok()
        }
    }
}

/// `eq(point, i)` for every `i`, bit `j` of `i` against `point[j]`.
fn eq_table(point: &[F128]) -> Vec<F128> {
    let mut table = vec![F128::ONE];
    for &r in point {
        let (low, high): (Vec<F128>, Vec<F128>) = table.iter().map(|&w| (w * (F128::ONE + r), w * r)).unzip();
        table = low.into_iter().chain(high).collect();
    }
    table
}

/// A zero-knowledge proof of a credential program (`App::credential`) making a message's outputs: made by
/// `lean_vm_core::cpu::prove_zk` after [`App::fact_head`], against [`Self::public_input_scalars`].
#[derive(Clone, Debug)]
pub struct CredentialProof {
    pub program: Word,
    /// The hash of the outputs.
    pub outputs: Word,
    pub proof: Vec<u8>,
}

impl CredentialProof {
    /// The word the proof publishes: `H(program | outputs | "hub/cred")`.
    pub fn word(&self) -> Word {
        super::posted::credential_input_of(&self.program, &self.outputs)
    }

    /// The word as the prover takes it.
    pub fn public_input_scalars(&self) -> [F128; 2] {
        hash_to_scalars::<F128>(&self.word())
    }

    /// The 32 bytes the VM proof is verified against.
    pub fn public_input(&self) -> [u8; 32] {
        public_input_bytes(&self.public_input_scalars())
    }

    /// Whether this is a zero-knowledge proof of the credential program `app` making its outputs, verified natively.
    pub fn verify(&self, app: &App) -> bool {
        self.program == app.id()
            && app.wrapper == Wrapper::Credential
            && (super::fake::passes(&self.proof)
                || aggregation::zk_guest::zk_hints(app.program().bytecode(), &self.public_input(), &self.proof).is_ok())
    }
}

impl App {
    /// Compile an app from zkDSL that defines `app_leaf(out, dom_0, dom_1)`: the leaf, under the wrapper that publishes its
    /// statement beside the app's id, padded to the hub's bytecode size.
    pub fn new(leaf: &str) -> Result<Self, AggregateError> {
        Self::compile_plain(Wrapper::Plain, leaf)
    }

    /// Compile a fact program from zkDSL that defines `app_fact(out)`, which writes the fact, two cells: under the
    /// wrapper that publishes it beside the program's id (`guests/app_fact_main.py`), padded to the hub's bytecode
    /// size.
    pub fn fact(source: &str) -> Result<Self, AggregateError> {
        Self::compile_plain(Wrapper::Fact, source)
    }

    /// [`Self::fact`] for a program that uses upstream's guest library, as [`Self::with_upstream`] compiles a leaf.
    pub fn fact_with_upstream(
        library: &str,
        source: &str,
        overrides: &[(&str, &str)],
    ) -> Result<Self, AggregateError> {
        Self::compile_upstream(Wrapper::Fact, library, source, overrides)
    }

    /// Compile a credential program from zkDSL that defines `app_fact(out)`, which writes the hash of the message's
    /// outputs, two cells: under the fact wrapper with the tag "hub/cred". Its proofs are zero-knowledge
    /// ([`CredentialProof`]) and a message node takes them.
    pub fn credential(source: &str) -> Result<Self, AggregateError> {
        Self::compile_plain(Wrapper::Credential, source)
    }

    /// Whether this is a credential program.
    pub fn is_credential(&self) -> bool {
        self.wrapper == Wrapper::Credential
    }

    fn compile_plain(wrapper: Wrapper, leaf: &str) -> Result<Self, AggregateError> {
        let (leaf_constants, leaf_functions) = leaf.split_at(first_function(leaf));
        let (main_constants, main_functions) = wrapper.parts();
        // The standard's constants and the wrapper's first, so that a kind's own may name them.
        let source = format!("{main_constants}\n{leaf_constants}\n{leaf_functions}\n\n{main_functions}");
        let ast = parse(&source).map_err(|error| {
            tracing::debug!(%error, "the app does not parse");
            if std::env::var("HUB_WHY").is_ok() {
                eprintln!("the app does not parse: {error}");
            }
            AggregateError::InvalidInput("the app does not parse")
        })?;
        let log_rows = JOIN_LOG as u32;
        let compiled = compile_at_least(&ast, log_rows);
        if compiled.prog.len() != 1 << log_rows {
            return Err(AggregateError::InvalidInput("the app is larger than the hub's bytecode"));
        }
        Self::of_kind(Program::from(compiled), wrapper)
    }

    /// Compile an app that uses upstream's guest library: upstream's constants, then `library` (functions, as
    /// [`upstream_function`](crate::upstream_function) gives them or adapted from them), then the leaf, under the
    /// same wrapper as [`App::new`]. The compiler lowers every function it is given, so the library is only what
    /// the leaf calls. `overrides` are placeholders to set otherwise than upstream's guest has them.
    pub fn with_upstream(library: &str, leaf: &str, overrides: &[(&str, &str)]) -> Result<Self, AggregateError> {
        Self::compile_upstream(Wrapper::Plain, library, leaf, overrides)
    }

    /// [`Self::with_upstream`] under the claim wrapper (`guests/app_claim_main.py`): `leaf` defines `app_leaf`, which
    /// writes eight cells (the kind's words before and after, whether it names a claim, the claim, and whether it ends
    /// partway through a message run in segments), and `app_proof`, which
    /// writes the claim a zero-knowledge proof of the app in its other mode makes.
    pub fn with_upstream_claims(
        library: &str,
        leaf: &str,
        overrides: &[(&str, &str)],
    ) -> Result<Self, AggregateError> {
        Self::compile_upstream(Wrapper::Claims, library, leaf, overrides)
    }

    fn compile_upstream(
        wrapper: Wrapper,
        library: &str,
        leaf: &str,
        overrides: &[(&str, &str)],
    ) -> Result<Self, AggregateError> {
        let (leaf_constants, leaf_functions) = leaf.split_at(first_function(leaf));
        let (main_constants, main_functions) = wrapper.parts();
        let own: String = [main_constants.as_str(), leaf_constants]
            .iter()
            .flat_map(|piece| piece.lines())
            .filter(|line| !line.starts_with("from snark_lib import") && !line.starts_with("import snark_lib"))
            .map(|line| format!("{line}\n"))
            .collect();
        let source = format!(
            "{}\n{own}\n{library}\n\n{leaf_functions}\n\n{main_functions}",
            upstream_constants()
        );
        if let Ok(path) = std::env::var("DBG_APP_SOURCE") {
            std::fs::write(&path, &source).expect("write DBG_APP_SOURCE");
        }
        // An override is a placeholder given another value than upstream's guest is compiled with: a constant of
        // how the guest computes, never of what it computes.
        let mut replacements = upstream_replacements();
        for (name, value) in overrides {
            let previous = replacements.insert(format!("{name}_PLACEHOLDER"), value.to_string());
            assert!(previous.is_some(), "{name} is not one of upstream's placeholders");
        }
        let ast = parse_with_replacements(&source, &replacements).map_err(|error| {
            tracing::debug!(%error, "the app does not parse");
            if std::env::var("HUB_WHY").is_ok() {
                eprintln!("the app does not parse: {error}");
            }
            AggregateError::InvalidInput("the app does not parse")
        })?;
        let log_rows = JOIN_LOG as u32;
        let compiled = compile_at_least(&ast, log_rows);
        if let Ok(path) = std::env::var("DBG_APP_DISASM") {
            let mut ranges: Vec<_> = compiled.fn_ranges.iter().collect();
            ranges.sort_by_key(|(_, entry, _)| *entry);
            let dump: String = ranges
                .iter()
                .map(|(name, entry, len)| format!("# fn {entry:>7}..{:<7} {name}\n", entry + len))
                .collect();
            std::fs::write(&path, dump).expect("write DBG_APP_DISASM");
        }
        if compiled.prog.len() != 1 << log_rows {
            return Err(AggregateError::InvalidInput("the app is larger than the hub's bytecode"));
        }
        Self::of_kind(Program::from(compiled), wrapper)
    }

    /// The rows of the program that are not the compiler's padding, whether or not a lift can read that many.
    pub fn rows_used(program: &Program) -> usize {
        let stacked = program.stacked_bytecode();
        let rows = stacked.len() >> BUS_BITS;
        let pad = Self::pad_row();
        let row = |pc: usize| -> [u64; ROW_WORDS] { std::array::from_fn(|i| stacked[(OPCODE_SLOT + i) * rows + pc]) };
        (0..rows).rev().find(|&pc| row(pc) != pad).map_or(0, |last| last + 1)
    }

    /// The app a program of the hub's bytecode size is, under the plain wrapper.
    pub fn of(program: Program) -> Result<Self, AggregateError> {
        Self::of_kind(program, Wrapper::Plain)
    }

    fn of_kind(program: Program, wrapper: Wrapper) -> Result<Self, AggregateError> {
        let stacked = program.stacked_bytecode();
        let rows = stacked.len() >> BUS_BITS;
        if rows != 1 << JOIN_LOG {
            return Err(AggregateError::InvalidInput("an app is of the hub's bytecode size"));
        }
        let row = |pc: usize| -> [u64; ROW_WORDS] { std::array::from_fn(|i| stacked[(OPCODE_SLOT + i) * rows + pc]) };
        // The words of a tuple are all a row holds: the bus coordinates ahead of the opcode are zero.
        assert!(stacked[..OPCODE_SLOT * rows].iter().all(|&word| word == 0));
        let pad = Self::pad_row();
        let used = (0..rows).rev().find(|&pc| row(pc) != pad).map_or(0, |last| last + 1);
        let pages = used.div_ceil(PAGE_ROWS);
        if std::env::var("HUB_WHY").is_ok() {
            eprintln!("the app is {used} rows, {pages} pages of the {MAX_PAGES} a lift reads");
        }
        if pages > MAX_PAGES {
            return Err(AggregateError::InvalidInput("the app has more pages than a lift reads"));
        }
        let mut image = Vec::with_capacity(pages * PAGE_SPAN);
        for page in 0..pages {
            for pc in page * PAGE_ROWS..(page + 1) * PAGE_ROWS {
                let words = row(pc);
                image.extend(words.chunks(2).map(|pair| F128::new(pair[0], pair.get(1).copied().unwrap_or(0))));
            }
            image.resize((page + 1) * PAGE_SPAN, F128::ZERO);
        }
        let mut bytes = cell_bytes(image.iter().copied());
        bytes.extend(cell_bytes([count(pages), F128::new(TAG_PROGRAM, 0)]));
        let id = keccak256::hash(&bytes);
        Ok(Self {
            program,
            wrapper,
            pages,
            image,
            id,
        })
    }

    /// The row the compiler pads a program with: `SET` of zero at offset zero.
    fn pad_row() -> [u64; ROW_WORDS] {
        let mut row = [0; ROW_WORDS];
        row[0] = isa::g_pow(OP_SET as u32);
        row[1] = isa::g_pow(0);
        row
    }

    /// The app's id: what a machine that runs it is registered with.
    pub fn id(&self) -> Word {
        self.id
    }

    pub fn pages(&self) -> usize {
        self.pages
    }

    pub fn program(&self) -> &Program {
        &self.program
    }

    /// The image's bytes, sixteen a cell: what an id is the hash of, ahead of its last two cells.
    pub fn image_bytes(&self) -> Vec<u8> {
        cell_bytes(self.image.iter().copied())
    }

    /// The app's stacked bytecode at `point` (the pc's coordinates, low bit first, then the slot's), from the image
    /// alone: what a lift computes.
    pub fn evaluate(&self, point: &[F128]) -> F128 {
        let log_rows = self.program.prog.len().trailing_zeros() as usize;
        assert_eq!(point.len(), log_rows + BUS_BITS);
        let slots = eq_table(&point[log_rows..]);
        let lo = eq_table(&point[..PAGE_LOG]);
        let hi = eq_table(&point[PAGE_LOG..log_rows]);
        let value = |words: &mut dyn Iterator<Item = F128>| -> F128 {
            words.zip(&slots[OPCODE_SLOT..]).fold(F128::ZERO, |sum, (word, &weight)| sum + weight * word)
        };
        let (mut total, mut weight) = (F128::ZERO, F128::ZERO);
        for page in 0..self.pages {
            let cells = &self.image[page * PAGE_SPAN..];
            let mut sum = F128::ZERO;
            for row in 0..PAGE_ROWS {
                let cells = &cells[row * ROW_CELLS..(row + 1) * ROW_CELLS];
                let mut words = cells.iter().flat_map(|cell| [cell.c0, cell.c1]).map(|limb| F128::new(limb, 0));
                sum += lo[row] * value(&mut words);
            }
            total += hi[page] * sum;
            weight += hi[page];
        }
        let pad = value(&mut Self::pad_row().into_iter().map(|limb| F128::new(limb, 0)));
        total + pad * (F128::ONE + weight)
    }

    /// Prove a leaf: the app's machine, of `domain`, goes from `ends.before` to `ends.after`. `leaf` is the witness
    /// of the app's `app_leaf`.
    ///
    /// A wrong `ends`, or a witness that is not a run of the machine, makes proving fail.
    pub fn prove_leaf<P: Prover>(
        &self,
        domain: &Word,
        ends: Ends,
        leaf: Witness,
        log_inv_rate: usize,
    ) -> Result<(LeafProof, Stats), AggregateError> {
        self.prove_leaf_as::<P>(&self.id, domain, ends, None, leaf, log_inv_rate)
    }

    /// [`Self::prove_leaf`] for an app under the claim wrapper, whose leaf names `claim` or none.
    pub fn prove_claim_leaf<P: Prover>(
        &self,
        domain: &Word,
        ends: Ends,
        claim: Option<Word>,
        leaf: Witness,
        log_inv_rate: usize,
    ) -> Result<(LeafProof, Stats), AggregateError> {
        self.prove_leaf_as::<P>(&self.id, domain, ends, claim, leaf, log_inv_rate)
    }

    /// [`Self::prove_claim_leaf`], with the id the program is told is its own: how a test makes one program's proof
    /// claim to be another's. A program takes its id as a hint and cannot check it.
    #[doc(hidden)]
    pub fn prove_leaf_as<P: Prover>(
        &self,
        id: &Word,
        domain: &Word,
        ends: Ends,
        claim: Option<Word>,
        leaf: Witness,
        log_inv_rate: usize,
    ) -> Result<(LeafProof, Stats), AggregateError> {
        if !(MIN_LOG_INV_RATE..=MAX_LOG_INV_RATE).contains(&log_inv_rate) {
            return Err(AggregateError::InvalidInput("log_inv_rate out of range"));
        }
        if matches!(self.wrapper, Wrapper::Fact | Wrapper::Credential) {
            return Err(AggregateError::InvalidInput("a fact program has no leaves"));
        }
        if claim.is_some() && self.wrapper != Wrapper::Claims {
            return Err(AggregateError::InvalidInput("only an app under the claim wrapper names a claim"));
        }
        let _proving = super::node::PROVING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut witness = self.head(id, domain, 0);
        witness.extend(leaf);
        let leaf = LeafProof {
            program: *id,
            domain: *domain,
            ends,
            claim,
            proof: Vec::new(),
        };
        if super::fake::on() {
            return Ok((leaf, Stats::default()));
        }
        let public_input = hash_to_scalars::<F128>(&leaf.published()).map(|x| to_scalar(&x));
        let (proof, stats) = P::prove(&self.program, &witness, public_input, log_inv_rate).map_err(|error| {
            tracing::debug!(%error, "proving failed");
            AggregateError::ProvingFailed
        })?;
        Ok((LeafProof { proof, ..leaf }, stats))
    }

    /// The witness's head: the program's id and the machine's domain, and under the claim wrapper the mode (0 for a
    /// leaf, 1 for a claim's proof).
    fn head(&self, id: &Word, domain: &Word, mode: u64) -> Witness {
        let mut head: Vec<F128> = [hash_to_scalars::<F128>(id), hash_to_scalars::<F128>(domain)].concat();
        if self.wrapper == Wrapper::Claims {
            head.push(F128::new(mode, 0));
        }
        let mut hints = Hints::default();
        hints.push("app_head", head);
        hints.witness()
    }

    /// The head of the witness of a zero-knowledge proof of the app in its claim mode, on the machine of `domain`:
    /// the app's `app_proof` witness follows it. The proof is the claim's maker's to make
    /// (`lean_vm_core::cpu::prove_zk`), against [`ClaimProof::public_input_scalars`].
    pub fn claim_head(&self, domain: &Word) -> Vec<(String, Vec<Vec<F128>>)> {
        assert!(self.wrapper == Wrapper::Claims, "only an app under the claim wrapper makes a claim");
        let head = [hash_to_scalars::<F128>(&self.id), hash_to_scalars::<F128>(domain)].concat();
        vec![("app_head".to_string(), vec![[head, vec![F128::ONE]].concat()])]
    }

    /// Whether this is a fact program (`app_fact_main.py`).
    pub fn is_fact(&self) -> bool {
        self.wrapper == Wrapper::Fact
    }

    /// The head of a fact program's witness: the program's id. What a zero-knowledge proof of a fact takes ahead of
    /// the program's own `app_fact` streams (`lean_vm_core::cpu::prove_zk`, against
    /// [`FactProof::public_input_scalars`]); [`Self::prove_fact`] makes a plain one.
    pub fn fact_head(&self) -> Vec<(String, Vec<Vec<F128>>)> {
        self.fact_head_as(&self.id)
    }

    /// [`Self::fact_head`] with the id the program is told is its own: how a test makes one program's proof state a
    /// fact of another's.
    #[doc(hidden)]
    pub fn fact_head_as(&self, id: &Word) -> Vec<(String, Vec<Vec<F128>>)> {
        assert!(matches!(self.wrapper, Wrapper::Fact | Wrapper::Credential), "only a fact program states a fact");
        vec![("app_head".to_string(), vec![hash_to_scalars::<F128>(id).to_vec()])]
    }

    /// Prove plainly that this fact program states `fact`, from the witness of its `app_fact`. A witness that does
    /// not make `fact` fails to prove.
    pub fn prove_fact<P: Prover>(
        &self,
        fact: Word,
        own: Witness,
        log_inv_rate: usize,
    ) -> Result<(FactProof, Stats), AggregateError> {
        if !(MIN_LOG_INV_RATE..=MAX_LOG_INV_RATE).contains(&log_inv_rate) {
            return Err(AggregateError::InvalidInput("log_inv_rate out of range"));
        }
        if self.wrapper != Wrapper::Fact {
            return Err(AggregateError::InvalidInput("only a fact program states a fact"));
        }
        let _proving = super::node::PROVING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let made = FactProof { program: self.id, fact, zk: false, proof: Vec::new() };
        if super::fake::on() {
            return Ok((made, Stats::default()));
        }
        let public_input = made.public_input_scalars().map(|x| to_scalar(&x));
        let mut hints = Hints::default();
        hints.push("app_head", hash_to_scalars::<F128>(&self.id).to_vec());
        let mut witness = hints.witness();
        witness.extend(own);
        let (proof, stats) = P::prove(&self.program, &witness, public_input, log_inv_rate).map_err(|error| {
                tracing::debug!(%error, "proving failed");
                AggregateError::ProvingFailed
            })?;
        Ok((FactProof { proof, ..made }, stats))
    }

    /// Why [`Self::prove_leaf`] makes no proof of this witness, in the prover's own words, or `None` if it makes
    /// one. For tests that hold a forged witness to the check that refuses it: a witness the program runs out of,
    /// or does not finish reading, fails too, and is no evidence of a check.
    #[doc(hidden)]
    pub fn leaf_refusal<P: Prover>(&self, domain: &Word, ends: Ends, leaf: Witness) -> Option<String> {
        self.claim_leaf_refusal::<P>(domain, ends, None, leaf)
    }

    /// [`Self::leaf_refusal`] for a leaf that names `claim`.
    #[doc(hidden)]
    pub fn claim_leaf_refusal<P: Prover>(
        &self,
        domain: &Word,
        ends: Ends,
        claim: Option<Word>,
        leaf: Witness,
    ) -> Option<String> {
        let _proving = super::node::PROVING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut witness = self.head(&self.id, domain, 0);
        witness.extend(leaf);
        let named = LeafProof {
            program: self.id,
            domain: *domain,
            ends,
            claim,
            proof: Vec::new(),
        };
        let public_input = hash_to_scalars::<F128>(&named.published()).map(|x| to_scalar(&x));
        P::prove(&self.program, &witness, public_input, MIN_LOG_INV_RATE).err().map(|error| error.to_string())
    }

    /// The hints a lift reads the image from: a block of 17 cells an entry.
    pub(super) fn blocks(&self) -> impl Iterator<Item = Vec<F128>> + '_ {
        self.image.chunks(CHUNK_CELLS).map(<[F128]>::to_vec)
    }

    /// The app's IV, which upstream derives from the whole padded bytecode: a lift is told it.
    pub(super) fn iv(&self) -> [F128; 2] {
        hash_to_scalars(&self.program.bytecode().fiat_shamir_iv())
    }
}

impl LeafProof {
    /// The word of the leaf's span, which a lift of it claims.
    pub fn word(&self) -> Word {
        word_one(&self.program, &statement(&self.domain, &self.ends))
    }

    /// What the proof publishes: the span's word, or with a claim named, the word that names it beside it.
    pub fn published(&self) -> Word {
        match &self.claim {
            None => self.word(),
            Some(claim) => word_claimed(&self.word(), &word_proof(&self.program, claim)),
        }
    }

    /// The 32 bytes the VM proof is verified against.
    pub fn public_input(&self) -> [u8; 32] {
        public_input_bytes(&hash_to_scalars::<F128>(&self.published()))
    }

    /// Whether this is a proof of `app`, the way upstream verifies an execution: with a pass over the bytecode.
    pub fn verify(&self, app: &App) -> bool {
        self.program == app.id() && (super::fake::passes(&self.proof) || self.verify_execution(app))
    }

    /// Whether this is a proof of `app`'s bytecode, whatever id it claims.
    #[doc(hidden)]
    pub fn verify_execution(&self, app: &App) -> bool {
        verifier::verify_execution(app.program.bytecode(), &self.public_input(), &self.proof).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lean_vm_core::cpu::from_scalar;

    fn point(seed: u64, len: usize) -> Vec<F128> {
        let mut state = seed;
        let mut next = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            state
        };
        (0..len).map(|_| F128::new(next(), next())).collect()
    }

    /// The image's evaluation is the verifier's pass over the whole padded bytecode, at random points and at the
    /// corners that single out a row of a page, a row past the pages, and the last row.
    #[test]
    fn the_image_evaluates_as_the_bytecode() {
        let app = App::new(STUB_LEAF).expect("the stand-in compiles");
        let vars = app.program.prog.len().trailing_zeros() as usize + BUS_BITS;
        println!("stand-in app: {} instructions, {} pages", app.program.code_len(), app.pages);
        assert!(app.pages >= 1);
        let truth = |point: &[F128]| {
            let scalars: Vec<_> = point.iter().map(to_scalar).collect();
            from_scalar(app.program.bytecode().evaluate(&scalars).expect("a point of the bytecode's variables"))
        };
        for seed in 0..8 {
            let point = point(seed, vars);
            assert_eq!(app.evaluate(&point), truth(&point), "seed {seed}");
        }
        let corner = |index: usize| -> Vec<F128> {
            (0..vars).map(|j| if index >> j & 1 == 1 { F128::ONE } else { F128::ZERO }).collect()
        };
        let rows = app.program.prog.len();
        for pc in [0, 1, PAGE_ROWS - 1, app.pages * PAGE_ROWS - 1, app.pages * PAGE_ROWS, rows - 1] {
            for slot in [0, OPCODE_SLOT, OPCODE_SLOT + 1, OPCODE_SLOT + ROW_WORDS - 1] {
                let point = corner(slot * rows + pc);
                assert_eq!(app.evaluate(&point), truth(&point), "pc {pc}, slot {slot}");
            }
        }
    }

    /// The guest's constants are this module's.
    #[test]
    fn the_guest_agrees_on_the_constants() {
        let node = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/hub.py"));
        let constant = |source: &str, name: &str| -> u64 {
            let line = source.lines().find(|line| line.starts_with(&format!("{name} = "))).expect(name);
            line[name.len() + 3..].trim().parse().expect(name)
        };
        assert_eq!(constant(node, "HUB_TAG_PROGRAM"), TAG_PROGRAM);
        assert_eq!(constant(node, "HUB_TAG_ONE"), super::super::statement::TAG_ONE);
        assert_eq!(constant(node, "HUB_TAG_LIST"), super::super::statement::TAG_LIST);
        assert_eq!(constant(APP_MAIN, "APP_TAG_ONE"), super::super::statement::TAG_ONE);
        assert_eq!(constant(node, "HUB_TAG_FACT"), super::super::statement::TAG_FACT);
        assert_eq!(constant(APP_FACT_MAIN, "APP_TAG_FACT"), super::super::statement::TAG_FACT);
        assert_eq!(constant(node, "APP_ROW_CELLS") as usize, ROW_CELLS);
        assert_eq!(constant(node, "APP_PAGE_LOG") as usize, PAGE_LOG);
        assert_eq!(constant(node, "APP_CHUNK") as usize, CHUNK_CELLS);
        assert_eq!(constant(node, "APP_PAGE_CHUNKS") as usize, PAGE_CHUNKS);
        assert_eq!(constant(node, "APP_PAGES_MAX") as usize, MAX_PAGES);
        assert_eq!(constant(node, "APP_SLOT") as usize, OPCODE_SLOT);
        assert_eq!(constant(node, "APP_PAD_OPCODE") as usize, OP_SET);
        assert!(PAGE_SPAN >= PAGE_ROWS * ROW_CELLS);
    }
}
