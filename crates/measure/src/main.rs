//! Phase 0: what one leanVM verification costs.
//!
//! Proves three guests at every code rate the protocol admits with the vendored stable prover, verifies each proof
//! with the vendored verifier built with its `count` feature, and prints what the verification did, stage by stage.
//! It also writes the fixtures the EVM work reads: every proof with its public input and bytecode, and reference
//! vectors for the two primitives Fusaka lacks, the binary-field product and Keccak-f.
//!
//! `cargo run --release -p measure -- <out_dir>`
//!
//! `cargo run --release -p measure -- capacity <out_dir> <links> <log_inv_rate>` proves one hash chain at one rate
//! and reports what the prover needed: how a proof grows with the run. One process a proof, so that the peak
//! memory it prints is that proof's.

use isa::{Program, Prover};
use stable_lean_vm_core::StableProver;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;
use verifier::count::{self, Counts};
use verifier::{Digest, E, K};
use zkdsl_compiler::{compile, parse};

struct Guest {
    name: String,
    source: String,
    witness: Vec<(String, Vec<Vec<E>>)>,
    public_input: [E; 2],
}

/// Knowledge of a 64-byte Keccak-256 preimage: the smallest guest that does anything, and Phase 1's first light.
fn preimage_guest() -> Guest {
    let preimage = [E::new(1, 2, 0), E::new(3, 4, 0), E::new(5, 6, 0), E::new(7, 8, 0)];
    let bytes: Vec<u8> = preimage.iter().flat_map(|&cell| cell_bytes(cell)).collect();
    let (low, high) = Digest(keccak256::hash(&bytes)).halves();
    let source = "\
def main():
    w = StackBuf(4)
    hint_witness(w, \"preimage\")
    d = StackBuf(2)
    keccak(w[0:2], w[2:4], d)
    p = GEN ** 0
    p[1] = d[0]
    p[GEN] = d[1]
    return
";
    Guest {
        name: "preimage".into(),
        source: source.into(),
        witness: vec![("preimage".into(), vec![preimage.to_vec()])],
        public_input: [low, high],
    }
}

/// Fibonacci in the exponent, after `vendor/leanVM/bench/src/fibonacci.rs`: `blocks` loop turns of `unroll`
/// multiplications each. The unrolled body is what sets the bytecode's length.
fn fibonacci_guest(unroll: usize, blocks: usize) -> Guest {
    let (mut previous, mut current) = (K(1), K(2));
    for _ in 1..=unroll * blocks {
        (previous, current) = (current, previous * current);
    }
    let mut body = String::from("        b = x * x\n        f0 = buff[b]\n        f1 = buff[b * GEN]\n");
    for j in 2..=unroll + 1 {
        writeln!(body, "        f{j} = f{} * f{}", j - 2, j - 1).unwrap();
    }
    writeln!(body, "        buff[b * GEN ** 2] = f{unroll}").unwrap();
    writeln!(body, "        buff[b * GEN ** 3] = f{}", unroll + 1).unwrap();
    let source = format!(
        "def main():\n    buff = HeapBuf({size})\n    buff[1] = 1\n    buff[GEN] = GEN\n    \
         for x in mul_range(1, GEN ** {blocks}):\n{body}    p = 1\n    p[1] = buff[GEN ** {last}]\n    return\n",
        size = 2 * blocks + 2,
        last = 2 * blocks,
    );
    Guest {
        name: format!("fibonacci{unroll}x{blocks}"),
        source,
        witness: vec![],
        public_input: [E::from(previous), E::ZERO],
    }
}

/// A chain of `links` Keccak-256 hashes over heap pairs, after `vendor/leanVM/crates/zkdsl_compiler/tests/programs/
/// hash_heap_chain.py`: value `k + 1` is the hash of value `k` twice over. The shape of a guest that walks Merkle
/// paths: many `KECCAK` rows, little else.
fn hash_chain_guest(links: usize) -> Guest {
    let mut value = [E::new(5, 0, 0), E::new(7, 0, 0)];
    for _ in 0..links {
        let bytes: Vec<u8> = [value, value].iter().flatten().flat_map(|&cell| cell_bytes(cell)).collect();
        let (low, high) = Digest(keccak256::hash(&bytes)).halves();
        value = [low, high];
    }
    let source = format!(
        "def main():\n    buf = HeapBuf({size})\n    buf[1] = 5\n    buf[GEN] = 7\n    \
         for i in mul_range(1, GEN ** {links}):\n        b = i * i\n        \
         keccak(buf[b:b + 2], buf[b:b + 2], buf[b * GEN ** 2:b * GEN ** 2 + 2])\n    \
         p = GEN ** 0\n    p[1] = buf[GEN ** {last}]\n    p[GEN] = buf[GEN ** {next}]\n    return\n",
        size = 2 * links + 2,
        last = 2 * links,
        next = 2 * links + 1,
    );
    Guest {
        name: format!("hashchain{links}"),
        source,
        witness: vec![],
        public_input: value,
    }
}

const FIELDS: &[(&str, fn(&Counts) -> u64)] = &[
    ("ee_mul", |c| c.ee_mul),
    ("ek_mul", |c| c.ek_mul),
    ("kk_mul", |c| c.kk_mul),
    ("e_square", |c| c.e_square),
    ("k_square", |c| c.k_square),
    ("e_inv", |c| c.e_inv),
    ("k_inv", |c| c.k_inv),
    ("scaled_new", |c| c.scaled_new),
    ("scaled_mul", |c| c.scaled_mul),
    ("sponge_perms", |c| c.sponge_perms),
    ("perms", |c| c.perms),
    ("hash_calls", |c| c.hash_calls),
    ("hash_bytes", |c| c.hash_bytes),
    ("hash_perms", |c| c.hash_perms),
    ("leaf_hashes", |c| c.leaf_hashes),
    ("leaf_bytes", |c| c.leaf_bytes),
    ("pair_hashes", |c| c.pair_hashes),
    ("front_bytes", |c| c.front_bytes),
    ("back_bytes", |c| c.back_bytes),
];

fn total(stages: &[(String, Counts)]) -> Vec<u64> {
    FIELDS
        .iter()
        .map(|(_, get)| stages.iter().map(|(_, counts)| get(counts)).sum())
        .collect()
}

fn json_counts(values: &[u64]) -> String {
    let fields: Vec<String> = FIELDS
        .iter()
        .zip(values)
        .map(|((name, _), value)| format!("\"{name}\": {value}"))
        .collect();
    format!("{{{}}}", fields.join(", "))
}

fn print_stages(stages: &[(String, Counts)]) {
    println!(
        "    {:<30} {:>7} {:>7} {:>7} {:>6} {:>6} {:>5} {:>9} {:>6} {:>6} {:>8} {:>6} {:>7} {:>8}",
        "stage", "E*E", "E*K", "K*K", "E^2", "K^2", "inv", "table mul", "sponge", "leaves", "leaf B", "pairs", "front B", "back B"
    );
    let row = |name: &str, values: &[u64]| {
        let v = |field: &str| values[FIELDS.iter().position(|(name, _)| *name == field).unwrap()];
        println!(
            "    {:<30} {:>7} {:>7} {:>7} {:>6} {:>6} {:>5} {:>9} {:>6} {:>6} {:>8} {:>6} {:>7} {:>8}",
            name,
            v("ee_mul"),
            v("ek_mul"),
            v("kk_mul"),
            v("e_square"),
            v("k_square"),
            v("e_inv") + v("k_inv"),
            v("scaled_mul"),
            v("sponge_perms"),
            v("leaf_hashes"),
            v("leaf_bytes"),
            v("pair_hashes"),
            v("front_bytes"),
            v("back_bytes"),
        );
    };
    for stage in stages {
        row(&stage.0, &total(std::slice::from_ref(stage)));
    }
    row("TOTAL", &total(stages));
}

fn measure(guest: &Guest, out: &Path, json: &mut Vec<String>) {
    let program = Program::from(compile(&parse(&guest.source).expect("the guest parses")));
    let stacked = program.stacked_bytecode();
    let public_input = public_input_bytes(&guest.public_input);

    // Preparing the bytecode happens once per program: on chain it is a constant of the deployment.
    count::reset("prepare bytecode");
    let prepared = verifier::Bytecode::new(stacked).expect("the compiler emits a program");
    let preparation = total(&count::take());

    println!("\n== guest `{}` ==", guest.name);
    println!(
        "  instructions {} (padded to {}), stacked bytecode {} words = {} bytes, of them nonzero {}",
        program.code_len(),
        stacked.len() >> 4,
        stacked.len(),
        8 * stacked.len(),
        stacked.iter().filter(|&&word| word != 0).count(),
    );
    println!("  Fiat-Shamir IV 0x{}", hex(&prepared.fiat_shamir_iv()));
    std::fs::write(
        out.join(format!("{}.bytecode", guest.name)),
        stacked.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>(),
    )
    .unwrap();
    std::fs::write(out.join(format!("{}.public_input", guest.name)), public_input).unwrap();
    std::fs::write(out.join(format!("{}.py", guest.name)), &guest.source).unwrap();

    for log_inv_rate in verifier::MIN_LOG_INV_RATE..=verifier::MAX_LOG_INV_RATE {
        let start = Instant::now();
        let (proof, stats) = StableProver::prove(&program, &guest.witness, guest.public_input, log_inv_rate)
            .unwrap_or_else(|error| panic!("`{}` does not prove: {error}", guest.name));
        let proving = start.elapsed();

        count::reset("0 sponge start");
        let start = Instant::now();
        let summary = verifier::verify_execution(&prepared, &public_input, &proof).expect("the proof verifies");
        let verifying = start.elapsed();
        let stages = count::take();

        // A proof must fail when it is wrong, or these counts describe nothing.
        let mut tampered = proof.clone();
        tampered[proof.len() / 2] ^= 1;
        assert!(verifier::verify_execution(&prepared, &public_input, &tampered).is_err());
        let mut other_input = public_input;
        other_input[0] ^= 1;
        assert!(verifier::verify_execution(&prepared, &other_input, &proof).is_err());
        count::take();

        println!(
            "\n  rate 1/{}: proof {} bytes, cycles {}, memory 2^{}, table rows {:?}, proved in {:.2?}, verified in {:.2?}",
            1 << log_inv_rate,
            proof.len(),
            stats.cycles,
            summary.log_memory,
            summary.table_rows,
            proving,
            verifying,
        );
        print_stages(&stages);
        std::fs::write(out.join(format!("{}.rate{log_inv_rate}.proof", guest.name)), &proof).unwrap();

        let stage_json: Vec<String> = stages
            .iter()
            .map(|stage| format!("{{\"stage\": \"{}\", \"counts\": {}}}", stage.0, json_counts(&total(std::slice::from_ref(stage)))))
            .collect();
        json.push(format!(
            "{{\"guest\": \"{}\", \"instructions\": {}, \"stacked_bytecode_words\": {}, \"log_inv_rate\": {}, \
             \"proof_bytes\": {}, \"cycles\": {}, \"log_memory\": {}, \"table_rows\": {:?}, \
             \"prepare_bytecode\": {}, \"total\": {}, \"stages\": [{}]}}",
            guest.name,
            program.code_len(),
            stacked.len(),
            log_inv_rate,
            proof.len(),
            stats.cycles,
            summary.log_memory,
            summary.table_rows,
            json_counts(&preparation),
            json_counts(&total(&stages)),
            stage_json.join(", "),
        ));
    }
}

/// A KECCAK cell's sixteen bytes: its two low limbs, little-endian; a cell's top limb is zero.
fn cell_bytes(cell: E) -> Vec<u8> {
    assert_eq!(cell.c2, 0, "a KECCAK cell's top limb is zero");
    [cell.c0, cell.c1].iter().flat_map(|limb| limb.to_le_bytes()).collect()
}

/// The 32-byte public input of its two halves, each a cell: `c0` and `c1` of the first, then of the second.
fn public_input_bytes(halves: &[E; 2]) -> [u8; 32] {
    halves.iter().flat_map(|&half| cell_bytes(half)).collect::<Vec<u8>>().try_into().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// splitmix64: the vectors are the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ z >> 27).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ z >> 31
    }
}

/// Reference vectors for the EVM primitives, from the verifier's own field and the workspace's Keccak-f.
fn write_vectors(path: &Path) {
    let mut rng = Rng(0x1ea0_9c5);
    let edges: [u64; 12] = [
        0,
        1,
        2,
        3,
        0x1B,
        1 << 63,
        (1 << 63) | 1,
        u64::MAX,
        u64::MAX - 1,
        0x8000_0000_0000_001B,
        0xAAAA_AAAA_AAAA_AAAA,
        0x5555_5555_5555_5555,
    ];
    let mut words: Vec<(u64, u64)> = Vec::new();
    for &a in &edges {
        for &b in &edges {
            words.push((a, b));
        }
    }
    for _ in 0..256 {
        words.push((rng.next(), rng.next()));
    }
    let uint = |value: u128| format!("\"0x{value:x}\"");
    let pack = |value: E| format!("\"0x{:016x}{:016x}{:016x}\"", value.c2, value.c1, value.c0);

    let (mut ka, mut kb, mut kc) = (vec![], vec![], vec![]);
    for &(a, b) in &words {
        ka.push(uint(a as u128));
        kb.push(uint(b as u128));
        kc.push(uint((K(a) * K(b)).0 as u128));
    }
    let (mut ea, mut eb, mut ec, mut es, mut ei) = (vec![], vec![], vec![], vec![], vec![]);
    let mut pairs: Vec<(E, E)> = Vec::new();
    for &c0 in &edges[..6] {
        for &c1 in &edges[4..10] {
            pairs.push((E::new(c0, c1, c0 ^ c1), E::new(c1, c0, c1)));
            pairs.push((E::new(c0, c1, c1), E::new(rng.next(), rng.next(), rng.next())));
        }
    }
    for _ in 0..256 {
        pairs.push((E::new(rng.next(), rng.next(), rng.next()), E::new(rng.next(), rng.next(), rng.next())));
    }
    for &(a, b) in &pairs {
        ea.push(pack(a));
        eb.push(pack(b));
        ec.push(pack(a * b));
        es.push(pack(a.square()));
        ei.push(pack(a.inv()));
    }

    let mut states: Vec<[u64; 25]> = vec![[0; 25], [u64::MAX; 25]];
    for _ in 0..30 {
        states.push(std::array::from_fn(|_| rng.next()));
    }
    let lanes = |state: &[u64; 25]| {
        format!("\"0x{}\"", hex(&state.iter().flat_map(|lane| lane.to_be_bytes()).collect::<Vec<u8>>()))
    };
    let (mut fin, mut fout) = (vec![], vec![]);
    for state in &states {
        let mut output = *state;
        keccak256::keccak_f(&mut output);
        fin.push(lanes(state));
        fout.push(lanes(&output));
    }

    let array = |name: &str, values: &[String]| format!("  \"{name}\": [{}]", values.join(", "));
    let json = [
        array("kmul_a", &ka),
        array("kmul_b", &kb),
        array("kmul_c", &kc),
        array("emul_a", &ea),
        array("emul_b", &eb),
        array("emul_c", &ec),
        array("esquare", &es),
        array("einv", &ei),
        array("keccakf_in", &fin),
        array("keccakf_out", &fout),
    ];
    std::fs::write(path, format!("{{\n{}\n}}\n", json.join(",\n"))).unwrap();
    println!(
        "\nvectors: {} K products, {} E products, squares and inverses, {} Keccak-f states -> {}",
        ka.len(),
        ea.len(),
        fin.len(),
        path.display()
    );
}

/// The most memory this process has held, in kibibytes.
fn peak_memory_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|kib| kib.parse().ok())
        .unwrap_or(0)
}

/// One hash chain at one rate: its proof, bytecode and public input for the EVM trace, and one line of JSON.
fn capacity(out: &Path, links: usize, log_inv_rate: usize) {
    let guest = hash_chain_guest(links);
    let program = Program::from(compile(&parse(&guest.source).expect("the guest parses")));
    let stacked = program.stacked_bytecode();
    let public_input = public_input_bytes(&guest.public_input);
    let prepared = verifier::Bytecode::new(stacked).expect("the compiler emits a program");
    std::fs::write(
        out.join(format!("{}.bytecode", guest.name)),
        stacked.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>(),
    )
    .unwrap();
    std::fs::write(out.join(format!("{}.public_input", guest.name)), public_input).unwrap();

    let before = peak_memory_kib();
    let start = Instant::now();
    let (proof, stats) = StableProver::prove(&program, &guest.witness, guest.public_input, log_inv_rate)
        .unwrap_or_else(|error| panic!("`{}` does not prove: {error}", guest.name));
    let proving = start.elapsed();
    let peak = peak_memory_kib();

    count::reset("0 sponge start");
    let start = Instant::now();
    let summary = verifier::verify_execution(&prepared, &public_input, &proof).expect("the proof verifies");
    let verifying = start.elapsed();
    let counts = total(&count::take());
    std::fs::write(out.join(format!("{}.rate{log_inv_rate}.proof", guest.name)), &proof).unwrap();
    println!(
        "{{\"guest\": \"{}\", \"links\": {links}, \"log_inv_rate\": {log_inv_rate}, \"instructions\": {}, \"cycles\": {}, \
         \"log_memory\": {}, \"table_rows\": {:?}, \"proof_bytes\": {}, \"proving_seconds\": {:.3}, \
         \"verifying_ms\": {:.3}, \"peak_kib_before\": {before}, \"peak_kib\": {peak}, \"counts\": {}}}",
        guest.name,
        program.code_len(),
        stats.cycles,
        summary.log_memory,
        summary.table_rows,
        proof.len(),
        proving.as_secs_f64(),
        verifying.as_secs_f64() * 1e3,
        json_counts(&counts),
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("capacity") {
        let out = PathBuf::from(&args[2]);
        std::fs::create_dir_all(&out).unwrap();
        StableProver::init();
        capacity(&out, args[3].parse().expect("links"), args[4].parse().expect("log_inv_rate"));
        return;
    }
    let out = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "artifacts/phase0".into()));
    std::fs::create_dir_all(&out).unwrap();
    StableProver::init();

    let mut json = Vec::new();
    for guest in [preimage_guest(), fibonacci_guest(3000, 4), hash_chain_guest(4096)] {
        measure(&guest, &out, &mut json);
    }
    std::fs::write(out.join("counts.json"), format!("[\n{}\n]\n", json.join(",\n"))).unwrap();
    write_vectors(&out.join("vectors.json"));
}
