//! The in-guest leanPCS verifier (`guests/lean_pcs.py`) against the Rust one, on real openings.

use std::collections::BTreeMap;

use isa::Program;
use lean_vm_core::cpu::{ExecError, Fault, execute};
use primitives::field::F192;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use verifier::{Digest, E, VerifierError};
use zk_pcs::guest;
use zk_pcs::{Commitment, PcsClaim};

/// The aggregation guest's placeholders are filled at this bytecode log; any one the guest supports serves.
const KBC: usize = 18;

/// A piece of zkDSL split before its first function: its constants, then its functions.
fn split(source: &str) -> (&str, &str) {
    let at = ["\ndef ", "\n@inline"]
        .iter()
        .filter_map(|marker| source.find(marker))
        .min()
        .expect("a function");
    source.split_at(at)
}

/// A compiled test program, its source, and the instructions of the verifier's functions in its bytecode.
struct Guest {
    program: Program,
    source: String,
    verifier_instructions: usize,
}

/// The aggregation guest's helpers, then the verifier, then `main` (its body indented four spaces), with each
/// `(name, text)` of `extra` replacing its identifier.
fn program(main: &str, extra: &[(&str, String)]) -> Guest {
    let (helpers, _) = aggregation::__GUEST_SOURCE.split_once("\ndef main():").unwrap();
    let (helper_constants, helper_functions) = split(helpers);
    let (constants, functions) = split(guest::SOURCE);
    let constants = constants.replace("from snark_lib import *\n", "");
    let source = format!("{helper_constants}\n{constants}\n{helper_functions}\n{functions}\n\ndef main():\n{main}");
    let mut map: BTreeMap<String, String> = aggregation::__placeholder_map(KBC);
    map.extend(guest::placeholders());
    for (name, value) in extra {
        map.insert((*name).to_string(), value.clone());
    }
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).unwrap_or_else(|e| panic!("{e}"));
    let compiled = zkdsl_compiler::compile(&ast);
    let verifier_instructions = (compiled.fn_ranges.iter())
        .filter(|(name, _, _)| name.contains("pcs_"))
        .map(|&(_, _, len)| len as usize)
        .sum();
    Guest {
        program: Program::from(compiled),
        source,
        verifier_instructions,
    }
}

fn word(x: E) -> F192 {
    F192::new(x.c0, x.c1, x.c2)
}

fn words(xs: &[E]) -> Vec<F192> {
    xs.iter().map(|&x| word(x)).collect()
}

fn element(rng: &mut StdRng) -> E {
    E::new(rng.random(), rng.random(), rng.random())
}

/// A claim of `n` coordinates with every field random.
fn random_claim(n: usize, rng: &mut StdRng) -> PcsClaim {
    PcsClaim {
        commitment: Commitment {
            root: Digest(rng.random()),
            ood: [element(rng), element(rng)],
        },
        point: (0..n).map(|_| element(rng)).collect(),
        value: element(rng),
    }
}

/// The claim's words as the test `main`s hint them: the root's halves, the two ood values and the value; then the
/// point.
fn claim_witness(claim: &PcsClaim) -> Vec<(String, Vec<Vec<F192>>)> {
    let (root_0, root_1) = claim.commitment.root.halves();
    let [ood_0, ood_1] = claim.commitment.ood;
    vec![
        (
            "pcs_test_claim".into(),
            vec![words(&[root_0, root_1, ood_0, ood_1, claim.value])],
        ),
        ("pcs_test_point".into(), vec![words(&claim.point)]),
    ]
}

/// The two cells of a digest, as a guest's public input.
fn digest_cells(digest: Digest) -> [F192; 2] {
    let (low, high) = digest.halves();
    [word(low), word(high)]
}

const CLAIM_MAIN: &str = "    g_squares = exponent_tables()
    tabs = g_squares * GEN ** WIN_TAB_AT
    c = StackBuf(5)
    hint_witness(c, \"pcs_test_claim\")
    point = HeapBuf(PCS_TEST_N)
    hint_witness(point[0:PCS_TEST_N], \"pcs_test_point\")
";

/// `claim_iv` and `ood_points` in the guest are the Rust verifier's.
#[test]
fn the_claim_iv_and_the_ood_points_are_the_rust_ones() {
    let main = format!(
        "{CLAIM_MAIN}    iv_0, iv_1 = pcs_claim_iv(c[0], c[1], c[2], c[3], point, c[4], tabs, PCS_TEST_N)
    oods = HeapBuf(2 * PCS_TEST_N)
    pcs_ood_points(c[0], c[1], oods, tabs, PCS_TEST_N)
    want = HeapBuf(2 * PCS_TEST_N)
    hint_witness(want[0:2 * PCS_TEST_N], \"pcs_test_oods\")
    for i in unroll(0, 2 * PCS_TEST_N):
        assert oods[GEN ** i] == want[GEN ** i]
    p = GEN ** 0
    p[1] = iv_0
    p[GEN] = iv_1
"
    );
    let mut rng = StdRng::seed_from_u64(1);
    for n in [16, 21, 24] {
        let program = program(&main, &[("PCS_TEST_N", n.to_string())]).program;
        let claim = random_claim(n, &mut rng);
        let [first, second] = zk_pcs::ood_points(n as u8, &claim.commitment.root);
        let mut witness = claim_witness(&claim);
        witness.push(("pcs_test_oods".into(), vec![words(&[first, second].concat())]));
        let iv = digest_cells(lean_pcs_verifier::claim_iv(&claim));
        let run = execute(&program, &witness, iv).unwrap_or_else(|e| panic!("n = {n}: {e:?}"));
        assert!(run.unconstrained_reads.is_empty());
        println!("n = {n}: {} cycles", run.cycles);
        let mut wrong = iv;
        wrong[1] += F192::ONE;
        assert!(execute(&program, &witness, wrong).is_err());
    }
}

/// A real opening of `2^n` random words at a random point, at the rate exponent `rate`.
fn opening(n: usize, rate: usize, rng: &mut StdRng) -> (PcsClaim, Vec<u8>) {
    let words: Vec<primitives::field::F64> = (0..1 << n).map(|_| primitives::field::F64(rng.random())).collect();
    let committed = zk_pcs::commit_at_rate(words, rate, rng);
    let point: Vec<E> = (0..n).map(|_| element(rng)).collect();
    zk_pcs::open(committed, &point, rng)
}

/// The test `main` that verifies one opening of `PCS_TEST_N` coordinates at `PCS_TEST_RATE` and publishes its claim's
/// IV.
fn verify_main() -> String {
    format!(
        "{CLAIM_MAIN}    iv_0, iv_1 = pcs_verify(c[0], c[1], c[2], c[3], point, c[4], tabs, PCS_TEST_N, PCS_TEST_RATE)
    p = GEN ** 0
    p[1] = iv_0
    p[GEN] = iv_1
"
    )
}

fn verify_program(n: usize, rate: usize) -> Guest {
    program(
        &verify_main(),
        &[("PCS_TEST_N", n.to_string()), ("PCS_TEST_RATE", rate.to_string())],
    )
}

/// The opening's hint streams, as the VM takes them.
fn witness_of_proof(claim: &PcsClaim, rate: usize, proof: &[u8]) -> Vec<(String, Vec<Vec<F192>>)> {
    let hints = guest::hints(claim, rate, proof).expect("a framed proof");
    hints
        .into_iter()
        .map(|(name, entries)| (name, entries.iter().map(|entry| words(entry)).collect()))
        .collect()
}

/// The whole witness of a run: the claim's and the opening's hint streams.
fn witness(claim: &PcsClaim, rate: usize, proof: &[u8]) -> Vec<(String, Vec<Vec<F192>>)> {
    [claim_witness(claim), witness_of_proof(claim, rate, proof)].concat()
}

/// Runs the guest on a witness: its cycles and rows per table, or the VM's error.
fn run(program: &Program, claim: &PcsClaim, witness: &[(String, Vec<Vec<F192>>)]) -> Result<Rows, ExecError> {
    let iv = digest_cells(lean_pcs_verifier::claim_iv(claim));
    let run = execute(program, witness, iv)?;
    assert!(run.unconstrained_reads.is_empty(), "{:?}", run.unconstrained_reads);
    Ok(Rows(run.cycles, run.rows()))
}

/// A run's cycles and its rows per table.
#[derive(Clone, Copy, Debug)]
struct Rows(usize, [usize; 6]);

impl Rows {
    /// Less the rows of `base`.
    fn less(self, base: Rows) -> Rows {
        Rows(self.0 - base.0, std::array::from_fn(|t| self.1[t] - base.1[t]))
    }
}

impl std::fmt::Display for Rows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} cycles (", self.0)?;
        for (t, (name, rows)) in isa::Stats::TABLES.iter().zip(self.1).enumerate() {
            write!(f, "{}{name} {rows}", if t == 0 { "" } else { ", " })?;
        }
        write!(f, ")")
    }
}

/// The rows of the test `main` without the verifier: the window table and the claim's hints.
fn baseline(n: usize) -> Rows {
    let program = program(CLAIM_MAIN, &[("PCS_TEST_N", n.to_string())]).program;
    let mut rng = StdRng::seed_from_u64(0);
    let run = execute(&program, &claim_witness(&random_claim(n, &mut rng)), [F192::ZERO; 2]).unwrap();
    Rows(run.cycles, run.rows())
}

/// A front-cursor region of the proof: the byte offset of a scalar and its index among the scalars read.
struct Scalar {
    name: &'static str,
    byte: usize,
    index: usize,
}

/// The first sumcheck message of level 0 and of level 1, the first grinding nonce, the base case's answer, and the
/// base case's last sumcheck message, where the Rust verifier reads them.
fn scalars(n: usize, rate: usize) -> Vec<Scalar> {
    let levels = lean_pcs_verifier::ladder(n, rate).unwrap();
    // The bytes and the scalars read so far: a scalar is 24 bytes, a digest 32 bytes and two scalars.
    let (mut byte, mut index) = (24, 1);
    let mut out = Vec::new();
    let mut at = |name, byte: usize, index: usize| out.push(Scalar { name, byte, index });
    for (i, level) in levels.iter().enumerate() {
        match i {
            0 => at("a level-0 sumcheck message", byte, index),
            1 => at("a level-1 sumcheck message", byte, index),
            _ => {}
        }
        (byte, index) = (byte + 2 * 24 * level.fold, index + 2 * level.fold);
        if i + 1 < levels.len() {
            (byte, index) = (byte + 32 + 24, index + 2 + 1);
            if i == 0 {
                at("a grinding nonce", byte, index);
            }
            (byte, index) = (byte + 2 * 24, index + 2);
        } else {
            at("the base case's answer", byte + 24, index + 1);
            (byte, index) = (byte + 24 * (level.lane_len() + 2), index + level.lane_len() + 2);
            let last = 2 * (level.main_vars - 1);
            at("the base case's last sumcheck message", byte + 24 * last, index + last);
        }
    }
    out
}

/// The proof's back-cursor regions, read from the end level by level: a level's rows at its distinct positions,
/// then the siblings no path gives, bottom level first. Returns, for levels 0 and 1 and the base case, the offset of
/// the last byte of its first row and of its first sibling.
fn back(claim: &PcsClaim, rate: usize, proof: &[u8]) -> Vec<(String, usize)> {
    let read = zk_pcs::verify_at_rate(claim, rate, proof).unwrap();
    let levels = lean_pcs_verifier::ladder(claim.n(), rate).unwrap();
    let mut end = proof.len();
    let mut out = Vec::new();
    for (index, (level, paths)) in levels.iter().zip(&read.openings).enumerate() {
        let mut known: Vec<u64> = paths.iter().map(|path| path.leaf_index).collect();
        known.sort_unstable();
        known.dedup();
        let row_bytes = 8 * (if index == 0 { 1 } else { lean_pcs_verifier::EXT_DEG } << level.fold);
        let rows = known.len() * row_bytes;
        let mut siblings = 0;
        for _ in 0..level.log_domain() {
            siblings += known
                .iter()
                .filter(|&&i| known.binary_search(&(i ^ 1)).is_err())
                .count();
            known = known.iter().map(|i| i >> 1).collect();
            known.dedup();
        }
        let name = match index {
            0 => "level 0",
            1 if index + 1 < levels.len() => "level 1",
            _ if index + 1 == levels.len() => "the base case",
            _ => "",
        };
        if !name.is_empty() {
            out.push((format!("a leaf word of {name}"), end - 1));
            out.push((format!("a Merkle sibling of {name}"), end - rows - 1));
        }
        end -= rows + 32 * siblings;
    }
    out
}

/// A change to a claim.
type ClaimChange<'a> = &'a dyn Fn(&mut PcsClaim);

/// A mutation of an honest opening: what Rust is given, and the guest's witness.
struct Mutation {
    name: String,
    claim: PcsClaim,
    proof: Vec<u8>,
    witness: Vec<(String, Vec<Vec<F192>>)>,
}

/// Each mutation of an honest opening: a byte of the proof flipped in each of its regions, and each field of the
/// claim changed. A flipped byte of a Merkle row or sibling leaves the query positions as they were, so the guest
/// reads the flipped proof as Rust does ([`guest::hints`]). Any other change moves the challenges after it, and with
/// them the positions, and so the count of rows and siblings the proof's end holds: no reading frames the flipped
/// bytes. There the guest takes the honest proof's hints with the same change: the scalar the byte is in, or the
/// claim's field.
fn mutations(claim: &PcsClaim, rate: usize, proof: &[u8]) -> Vec<Mutation> {
    let honest = witness(claim, rate, proof);
    let flip = |at: usize| {
        let mut bad = proof.to_vec();
        bad[at] ^= 1;
        bad
    };
    let mut out = Vec::new();
    for scalar in scalars(claim.n(), rate) {
        // The byte is the scalar's first: bit 0 of its c0.
        let mut witness = honest.clone();
        let stream = witness.iter_mut().find(|(name, _)| name == guest::STREAM).unwrap();
        stream.1[0][scalar.index] += F192::ONE;
        out.push(Mutation {
            name: scalar.name.into(),
            claim: claim.clone(),
            proof: flip(scalar.byte),
            witness,
        });
    }
    for (name, at) in back(claim, rate, proof) {
        let bad = flip(at);
        let mut witness = claim_witness(claim);
        witness.retain(|(name, _)| name.starts_with("pcs_test"));
        witness = [witness, witness_of_proof(claim, rate, &bad)].concat();
        out.push(Mutation {
            name,
            claim: claim.clone(),
            proof: bad,
            witness,
        });
    }
    let changed: [(&str, ClaimChange); 4] = [
        ("the claimed value", &|c| c.value += E::ONE),
        ("an ood value", &|c| c.commitment.ood[1] += E::new(0, 0, 1)),
        ("the root", &|c| c.commitment.root.0[31] ^= 0x80),
        ("a point coordinate", &|c| c.point[3] += E::new(0, 1, 0)),
    ];
    for (name, change) in changed {
        let mut bad = claim.clone();
        change(&mut bad);
        let mut witness = claim_witness(&bad);
        witness.extend(honest.iter().filter(|(name, _)| !name.starts_with("pcs_test")).cloned());
        out.push(Mutation {
            name: name.into(),
            claim: bad,
            proof: proof.to_vec(),
            witness,
        });
    }
    out
}

/// The check a guest's run failed, which must be the one the Rust verifier failed: a write-once conflict at the line
/// of the guest's form of that check. Returns the line's text.
fn rejected_at<'a>(guest: &'a Guest, error: &ExecError, rust: &VerifierError, name: &str) -> &'a str {
    assert!(matches!(error.fault, Fault::Conflict { .. }), "{name}: {error:?}");
    let line: usize = (error
        .site
        .rsplit_once("(line ")
        .and_then(|(_, rest)| rest.strip_suffix(')')))
    .and_then(|line| line.parse().ok())
    .unwrap_or_else(|| panic!("{name}: no line in {error:?}"));
    let text = guest.source.lines().nth(line - 1).unwrap().trim();
    let check = match rust {
        VerifierError::GrindingNonce => "assert rebuilt * GEN ** nbits == lane",
        VerifierError::WhirTerminal => "assert weight * mle == claim",
        VerifierError::MerkleRootMismatch => "assert c0 == root_0",
        other => panic!("{name}: Rust fails with {other:?}, which no mutation here should reach"),
    };
    assert_eq!(
        text, check,
        "{name}: Rust fails with {rust:?}, the guest at line {line}"
    );
    text
}

/// Honest openings verify in the guest as in Rust; each mutation of one that Rust rejects, the guest rejects too.
#[test]
fn the_guest_verifies_as_rust_does() {
    let mut rng = StdRng::seed_from_u64(2);
    for (n, rate) in [(16, 1), (16, 2), (20, 2), (17, 3)] {
        let (claim, proof) = opening(n, rate, &mut rng);
        assert!(zk_pcs::verify_at_rate(&claim, rate, &proof).is_ok());
        let guest = verify_program(n, rate);
        println!(
            "({n}, {rate}): bytecode 2^{}, the verifier's functions {} instructions",
            guest.program.prog.len().trailing_zeros(),
            guest.verifier_instructions
        );
        let honest = witness(&claim, rate, &proof);
        let rows = run(&guest.program, &claim, &honest).unwrap_or_else(|e| panic!("({n}, {rate}): {e:?}"));
        println!("({n}, {rate}): honest, the verifier's {}", rows.less(baseline(n)));
        let mutated = mutations(&claim, rate, &proof);
        for m in &mutated {
            let rust = zk_pcs::verify_at_rate(&m.claim, rate, &m.proof).expect_err(&m.name);
            let error = run(&guest.program, &m.claim, &m.witness).expect_err(&m.name);
            let check = rejected_at(&guest, &error, &rust, &m.name);
            println!("({n}, {rate}): {}: Rust {rust:?}; the guest at `{check}`", m.name);
        }
        println!(
            "({n}, {rate}): {} mutations rejected by both, at the same check",
            mutated.len()
        );
    }
}

/// Every shape with 16 to 24 variables at the rate exponents 1 to 3 compiles, verifies an honest opening, and rejects
/// a wrong value and a flipped last sumcheck message. Slow: it commits to `2^24` words.
#[test]
#[ignore]
fn every_shape_verifies() {
    let mut rng = StdRng::seed_from_u64(3);
    for rate in 1..=3 {
        for n in 16..=24 {
            let (claim, proof) = opening(n, rate, &mut rng);
            let guest = verify_program(n, rate);
            let honest = witness(&claim, rate, &proof);
            let rows = run(&guest.program, &claim, &honest).unwrap_or_else(|e| panic!("({n}, {rate}): {e:?}"));
            let levels = lean_pcs_verifier::ladder(n, rate).unwrap().len();
            println!(
                "({n}, {rate}): {levels} levels, the verifier's {}",
                rows.less(baseline(n))
            );
            let mutated = mutations(&claim, rate, &proof);
            for m in mutated
                .iter()
                .filter(|m| m.name == "the claimed value" || m.name.contains("last sumcheck"))
            {
                let rust = zk_pcs::verify_at_rate(&m.claim, rate, &m.proof).expect_err(&m.name);
                let error = run(&guest.program, &m.claim, &m.witness).expect_err(&m.name);
                rejected_at(&guest, &error, &rust, &m.name);
            }
        }
    }
}

/// The guest's run on an honest opening proves and verifies as a plain leanVM execution.
#[test]
fn the_guest_run_proves() {
    let (n, rate) = (16, 2);
    let mut rng = StdRng::seed_from_u64(4);
    let (claim, proof) = opening(n, rate, &mut rng);
    let program = verify_program(n, rate).program;
    let witness = witness(&claim, rate, &proof);
    let iv = digest_cells(lean_pcs_verifier::claim_iv(&claim));
    let log_inv_rate = 1;
    let start = std::time::Instant::now();
    let (vm_proof, stats) = lean_vm_core::cpu::prove(&program, &witness, iv, log_inv_rate).expect("the run proves");
    let elapsed = start.elapsed();
    lean_vm_core::cpu::verify(&program, &iv, &vm_proof).expect("the proof verifies");
    println!(
        "({n}, {rate}): proved in {elapsed:.2?} at log_inv_rate {log_inv_rate}: {} bytes, {} cycles, bytecode 2^{}",
        vm_proof.len(),
        stats.cycles,
        program.prog.len().trailing_zeros()
    );
    let mut wrong = iv;
    wrong[0] += F192::ONE;
    assert!(lean_vm_core::cpu::verify(&program, &wrong, &vm_proof).is_err());
}
