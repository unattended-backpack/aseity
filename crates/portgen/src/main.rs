//! Phase 1: everything the Solidity port reads from the vendored verifier, generated so that none of it is
//! transcribed by hand.
//!
//! - `contracts/src/generated/Tables.sol`: the verifier's static tables (bus forms, column map, WHIR query counts,
//!   RMFE maps, subspace roots, round constants).
//! - `artifacts/phase1/<guest>.rate<r>.json`: for one proof, the sponge's permutations in order with both cursors,
//!   the layout the verifier derives, and mutated proofs each labelled with the error the verifier reports.
//! - `artifacts/phase1/field.json`: reference vectors for the field operations Phase 0 did not cover.
//!
//! `cargo run --release -p portgen`
//!
//! `cargo run --release -p portgen -- field` writes only `artifacts/phase1/field.json`, which needs no proof.
//!
//! `cargo run --release -p portgen -- tables [path]` writes only the tables, from the documented template
//! `src/Tables.sol.in`: change the documentation there, not in the generated file.
//!
//! `cargo run --release -p portgen -- fixture <dir> <guest> <log_inv_rate>` writes the fixture of one more proof,
//! read from `<dir>` and written beside it, and leaves everything else alone.
//!
//! `cargo run --release -p portgen -- committed <dir> <name>` writes the fixture of a root of the proof tree verified
//! against a program commitment, from the `<name>.proof` and `<name>.settle` the `tree` crate writes.

use std::path::Path;
use verifier::count;
use verifier::layout::{self, BusBlock, N_TABLES, build_layout};
use verifier::{Bytecode, E, K};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One side's blocks: a count, then per block its owner and coordinates, per coordinate its terms, per term its
/// variable count, its two column indices and its coefficient (a K element below 2^16, big-endian).
fn encode_side(blocks: &[BusBlock]) -> Vec<u8> {
    let mut out = vec![u8::try_from(blocks.len()).unwrap()];
    for block in blocks {
        out.push(u8::try_from(block.owner).unwrap());
        out.push(u8::try_from(block.coordinates.len()).unwrap());
        for form in &block.coordinates {
            let terms: Vec<_> = form.terms().filter(|(_, coefficient)| *coefficient != E::ZERO).collect();
            out.push(u8::try_from(terms.len()).unwrap());
            for (monomial, coefficient) in terms {
                assert!(monomial.len() <= 2 && coefficient.c1 == 0 && coefficient.c2 == 0);
                out.push(monomial.len() as u8);
                out.push(monomial.first().map_or(0, |&index| u8::try_from(index).unwrap()));
                out.push(monomial.get(1).map_or(0, |&index| u8::try_from(index).unwrap()));
                out.extend(u16::try_from(coefficient.c0).unwrap().to_be_bytes());
            }
        }
    }
    out
}

/// Per global column: where its log size comes from (0 memory, 1 bytecode, 2 q_keccak, 3 + t table t), how it is
/// placed (0 a block of its own, 1 a slot of q_keccak, 2 not committed), and that slot.
fn encode_columns(columns: usize) -> Vec<u8> {
    let base = layout::GLOBAL_COLUMN_BASES[layout::OP_KECCAK];
    let outputs = base + layout::KECCAK_OUT..base + layout::KECCAK_CNT;
    let mut out = Vec::new();
    for column in 0..columns {
        let source = match column {
            layout::MEMORY_0 | layout::MEMORY_1 | layout::MEMORY_2 | layout::MEMORY_FINAL_COUNTERS => 0,
            layout::BYTECODE_FINAL_COUNTERS => 1,
            layout::QKECCAK => 2,
            _ => 3 + (0..N_TABLES).rev().find(|&table| layout::GLOBAL_COLUMN_BASES[table] <= column).unwrap(),
        };
        let (kind, slot) = match layout::qkeccak_slot(column) {
            Some(slot) => (1, slot),
            None if outputs.contains(&column) => (2, 0),
            None => (0, 0),
        };
        out.extend([source as u8, kind, u8::try_from(slot).unwrap()]);
    }
    out
}

fn write_tables(path: &Path, bytecode: &Bytecode) {
    // The forms and the column map do not depend on the announced sizes: any admissible shape yields them.
    let shape = build_layout(bytecode, 4, &[0, 0, 8, 2, 1, 1]).unwrap();
    let sides = [encode_side(&shape.push), encode_side(&shape.pull), encode_side(&shape.count)];
    let columns = encode_columns(shape.placements.len());

    let mut queries = Vec::new();
    for rate in verifier::MIN_LOG_INV_RATE..=verifier::MAX_LOG_INV_RATE {
        for size in verifier::MIN_STACKED_LOG..=verifier::MAX_STACKED_LOG {
            let counts = verifier::whir_queries(size, rate).unwrap();
            assert!(counts.len() <= 6);
            queries.extend((0..6).map(|level| u8::try_from(counts.get(level).copied().unwrap_or(0)).unwrap()));
        }
    }
    let roots = verifier::subspace_roots(verifier::MAX_STACKED_LOG);
    let be64 = |words: &[u64]| hex(&words.iter().flat_map(|word| word.to_be_bytes()).collect::<Vec<u8>>());
    let root_words: Vec<u64> = roots.iter().map(|root| root.0).collect();
    let inverse_words: Vec<u64> = roots.iter().map(|root| root.inv().0).collect();
    let tables = layout::tables();
    let padding: Vec<u64> = tables[layout::OP_KECCAK].padding[layout::KECCAK_OUT..layout::KECCAK_INW]
        .iter()
        .map(|lane| {
            assert_eq!((lane.c1, lane.c2), (0, 0));
            lane.c0
        })
        .collect();
    for table in &tables {
        let outside: Vec<usize> = (0..table.width())
            .filter(|&i| {
                table.padding[i] != E::ZERO
                    && !(table.opcode == layout::OP_KECCAK && (layout::KECCAK_OUT..layout::KECCAK_INW).contains(&i))
            })
            .collect();
        assert!(outside.is_empty(), "a padding row is zero outside KECCAK's output words");
    }
    assert_eq!(
        [
            layout::KECCAK_FLAG_IN_ODD,
            layout::KECCAK_FLAG_OUT_ODD,
            layout::KECCAK_FLAG_VAL,
            layout::KECCAK_FLAG_STATE,
            layout::KECCAK_FLAG_TWO,
            layout::KECCAK_FLAG_PLACE,
        ],
        [0, 1, 2, 3, 4, 5],
        "the port's flag check names the flags by these bits"
    );
    assert_eq!(verifier::KECCAK_BYTECODE_FLAG_SLOT, 14, "the port reads the flag word from slot 14");
    let constraints: Vec<usize> = tables.iter().map(|table| table.n_constraints()).collect();
    assert_eq!(constraints, [0, 0, 0, 0, 2, 0], "only JUMP has constraints, and the port writes them by hand");
    // A window is five bytes: its word, its slot, its first bit, its length and the bit it lands on. The output words'
    // are those past the 25 lanes, which a lane weight covers whole; the input words' are all of them.
    let encode_windows = |words: std::ops::Range<usize>, windows: fn(usize) -> &'static [verifier::keccak::Window]| {
        let mut out = Vec::new();
        for word in words {
            for window in windows(word) {
                let fields = [word, window.slot, window.from, window.len, window.to];
                out.extend(fields.map(|field| u8::try_from(field).unwrap()));
            }
        }
        out
    };
    let output_windows = encode_windows(
        verifier::keccak::STATE_LANES..verifier::keccak::OUTPUT_WORDS,
        verifier::keccak::output_word_windows,
    );
    let input_windows = encode_windows(0..verifier::keccak::INPUT_WORDS, verifier::keccak::input_word_windows);
    let embed: Vec<u8> = verifier::keccak::RMFE_EMBED.iter().flat_map(|word| word.to_be_bytes()).collect();

    // The file is the template, its documentation included, with each generated value put in its place.
    let uints = |values: &[usize]| values.iter().map(usize::to_string).collect::<Vec<_>>().join(", ");
    let values: Vec<(&str, String)> = vec![
        ("N_TABLES", N_TABLES.to_string()),
        ("N_COLUMNS", shape.placements.len().to_string()),
        ("BUS_BITS", layout::BUS_BITS.to_string()),
        ("KECCAK_IN", layout::KECCAK_IN.to_string()),
        ("KECCAK_OUT", layout::KECCAK_OUT.to_string()),
        ("KECCAK_INW", layout::KECCAK_INW.to_string()),
        ("OUTPUT_WORDS", verifier::keccak::OUTPUT_WORDS.to_string()),
        ("INPUT_WORDS", verifier::keccak::INPUT_WORDS.to_string()),
        ("KECCAK_WORD_BITS", verifier::KECCAK_WORD_BITS.to_string()),
        ("KECCAK_INPUT_BASE", verifier::KECCAK_INPUT_BASE.to_string()),
        ("KECCAK_FLAGS", layout::KECCAK_FLAGS.to_string()),
        ("KECCAK_DEPTH", layout::KECCAK_DEPTH.to_string()),
        ("KECCAK_MIN_STEPS_LOG", layout::KECCAK_MIN_STEPS_LOG.to_string()),
        ("QKECCAK_SLOTS", layout::QKECCAK_SLOTS.to_string()),
        ("MIN_STACKED_LOG", verifier::MIN_STACKED_LOG.to_string()),
        ("MAX_STACKED_LOG", verifier::MAX_STACKED_LOG.to_string()),
        ("MAX_TABLE_LOG", verifier::MAX_TABLE_LOG.to_string()),
        ("MIN_LOG_MEMORY", verifier::MIN_LOG_MEMORY.to_string()),
        ("MAX_LOG_MEMORY", verifier::MAX_LOG_MEMORY.to_string()),
        ("MAX_LOG_BYTECODE", verifier::MAX_LOG_BYTECODE.to_string()),
        ("MIN_LOG_INV_RATE", verifier::MIN_LOG_INV_RATE.to_string()),
        ("MAX_LOG_INV_RATE", verifier::MAX_LOG_INV_RATE.to_string()),
        ("INITIAL_FOLDING_FACTOR", verifier::INITIAL_FOLDING_FACTOR.to_string()),
        ("SUBSEQUENT_FOLDING_FACTOR", verifier::SUBSEQUENT_FOLDING_FACTOR.to_string()),
        ("RS_DOMAIN_INITIAL_REDUCTION_FACTOR", verifier::RS_DOMAIN_INITIAL_REDUCTION_FACTOR.to_string()),
        ("RS_DOMAIN_SUBSEQUENT_REDUCTION_FACTOR", verifier::RS_DOMAIN_SUBSEQUENT_REDUCTION_FACTOR.to_string()),
        ("RESIDUAL_MAX_LOG", verifier::RESIDUAL_MAX_LOG.to_string()),
        ("QUERY_GRINDING_BITS", verifier::QUERY_GRINDING_BITS.to_string()),
        ("SECURITY_BITS", verifier::SECURITY_BITS.to_string()),
        ("MAX_STACKED_CLAIMS", verifier::MAX_STACKED_CLAIMS.to_string()),
        ("TAG_TEXT", String::from_utf8_lossy(layout::TAG).into_owned()),
        ("TAG", hex(layout::TAG)),
        ("WIDTHS", uints(&layout::TABLE_WIDTHS)),
        ("BASES", uints(&layout::GLOBAL_COLUMN_BASES)),
        ("FLOORS", uints(&layout::TABLE_LOG_FLOORS)),
        ("PUSH", hex(&sides[0])),
        ("PULL", hex(&sides[1])),
        ("COUNT", hex(&sides[2])),
        ("COLUMNS", hex(&columns)),
        ("WHIR_QUERIES", hex(&queries)),
        ("SUBSPACE_ROOTS", be64(&root_words)),
        ("SUBSPACE_INVERSES", be64(&inverse_words)),
        ("KECCAK_PADDING", be64(&padding)),
        ("OUTPUT_WINDOWS", hex(&output_windows)),
        ("INPUT_WINDOWS", hex(&input_windows)),
        ("RMFE_EMBED", hex(&embed)),
        ("RMFE_PROJECT", be64(&verifier::keccak::RMFE_PROJECT)),
        ("KECCAK_RC", be64(&keccak256::RC)),
        ("KECCAK_RHO", hex(&keccak256::RHO.map(|r| r as u8))),
        ("KECCAK_PI", hex(&keccak256::PI.map(|p| p as u8))),
    ];
    let mut sol = include_str!("Tables.sol.in").to_string();
    for (name, value) in &values {
        let mark = format!("{{{{{name}}}}}");
        assert!(sol.contains(&mark), "the template has no {mark}");
        sol = sol.replace(&mark, value);
    }
    assert!(!sol.contains("{{"), "the template has a value portgen does not write");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, sol).unwrap();
    println!(
        "tables: push {} bytes, pull {}, count {}, columns {} -> {}",
        sides[0].len(),
        sides[1].len(),
        sides[2].len(),
        columns.len(),
        path.display()
    );
}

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

/// An element of E as one word: `c0` in bits 0..64, `c1` in 64..128, `c2` in 128..192.
fn pack(value: E) -> String {
    format!("\"0x{:016x}{:016x}{:016x}\"", value.c2, value.c1, value.c0)
}

fn array(name: &str, values: &[String]) -> String {
    format!("  \"{name}\": [{}]", values.join(", "))
}

fn write_field_vectors(path: &Path) {
    let mut rng = Rng(0x0ff1_ce);
    let edges = [0u64, 1, 2, 0x1B, 1 << 63, u64::MAX, 0x8000_0000_0000_001B];
    let mut words: Vec<u64> = edges.to_vec();
    words.extend((0..64).map(|_| rng.next()));
    let mut elements: Vec<E> = Vec::new();
    for &a in &edges {
        for &b in &edges {
            elements.extend(edges.iter().map(|&c| E::new(a, b, c)));
        }
    }
    elements.extend((0..64).map(|_| E::new(rng.next(), rng.next(), rng.next())));

    let word = |value: u64| format!("\"0x{value:x}\"");
    let k_in: Vec<String> = words.iter().map(|&a| word(a)).collect();
    let k_square: Vec<String> = words.iter().map(|&a| word(K(a).square().0)).collect();
    let k_inv: Vec<String> = words.iter().map(|&a| word(K(a).inv().0)).collect();
    let e_in: Vec<String> = elements.iter().map(|&a| pack(a)).collect();
    let e_square: Vec<String> = elements.iter().map(|&a| pack(a.square())).collect();
    let e_inv: Vec<String> = elements.iter().map(|&a| pack(a.inv())).collect();
    let exponents: Vec<u64> = (0..elements.len() as u64).map(|i| if i % 3 == 0 { i } else { rng.next() >> (i % 40) }).collect();
    let e_pow: Vec<String> = elements.iter().zip(&exponents).map(|(&a, &n)| pack(a.pow(n))).collect();
    let scalars: Vec<u64> = (0..elements.len()).map(|i| if i < edges.len() { edges[i] } else { rng.next() }).collect();
    let e_times_k: Vec<String> = elements.iter().zip(&scalars).map(|(&a, &k)| pack(a * K(k))).collect();
    let gpow: Vec<String> = (0..40u64).map(|i| pack(layout::gpow((1 << i) - 1))).collect();
    // Products: K times K over the words, E times E over pairs of elements, the edges' every pair among them.
    let k_mul_a: Vec<u64> = words.iter().flat_map(|&a| words.iter().take(16).map(move |_| a)).collect();
    let k_mul_b: Vec<u64> = words.iter().flat_map(|_| words.iter().take(16).copied()).collect();
    let k_mul: Vec<String> = k_mul_a.iter().zip(&k_mul_b).map(|(&a, &b)| word((K(a) * K(b)).0)).collect();
    let e_mul_b: Vec<E> = (0..elements.len()).map(|i| elements[(7 * i + 3) % elements.len()]).collect();
    let e_mul: Vec<String> = elements.iter().zip(&e_mul_b).map(|(&a, &b)| pack(a * b)).collect();

    // Byte order: a scalar's 24 proof bytes and the element they carry; a digest and its two halves.
    let scalar_bytes: Vec<String> = elements.iter().take(8).map(|a| format!("\"0x{}\"", hex(&a.to_bytes()))).collect();
    let scalar_values: Vec<String> = elements.iter().take(8).map(|&a| pack(a)).collect();
    let digest: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    let (low, high) = verifier::Digest(digest).halves();

    let json = [
        array("k_in", &k_in),
        array("k_square", &k_square),
        array("k_inv", &k_inv),
        array("k_mul_a", &k_mul_a.iter().map(|&a| word(a)).collect::<Vec<_>>()),
        array("k_mul_b", &k_mul_b.iter().map(|&b| word(b)).collect::<Vec<_>>()),
        array("k_mul", &k_mul),
        array("e_in", &e_in),
        array("e_mul_b", &e_mul_b.iter().map(|&b| pack(b)).collect::<Vec<_>>()),
        array("e_mul", &e_mul),
        array("e_square", &e_square),
        array("e_inv", &e_inv),
        array("pow_n", &exponents.iter().map(|&n| word(n)).collect::<Vec<_>>()),
        array("e_pow", &e_pow),
        array("times_k", &scalars.iter().map(|&k| word(k)).collect::<Vec<_>>()),
        array("e_times_k", &e_times_k),
        array("gpow_2i_minus_1", &gpow),
        array("scalar_bytes", &scalar_bytes),
        array("scalar_values", &scalar_values),
        format!("  \"digest\": \"0x{}\"", hex(&digest)),
        format!("  \"digest_low\": {}", pack(low)),
        format!("  \"digest_high\": {}", pack(high)),
    ];
    std::fs::write(path, format!("{{\n{}\n}}\n", json.join(",\n"))).unwrap();
    println!("field vectors -> {}", path.display());
}

fn error_name(error: verifier::VerifierError) -> String {
    let debug = format!("{error:?}");
    debug.split('(').next().unwrap().to_string()
}

/// The fixture for one proof: its transcript trace, the layout the verifier derives, and mutated copies.
fn write_proof_fixture(artifacts: &Path, out: &Path, guest: &str, rate: usize) {
    let read = |name: &str| std::fs::read(artifacts.join(name)).unwrap_or_else(|_| panic!("run `measure` first: {name} is missing"));
    let stacked: Vec<u64> = read(&format!("{guest}.bytecode")).as_chunks::<8>().0.iter().map(|w| u64::from_le_bytes(*w)).collect();
    let public_input: [u8; 32] = read(&format!("{guest}.public_input")).try_into().unwrap();
    let proof = read(&format!("{guest}.rate{rate}.proof"));
    let bytecode = Bytecode::new(&stacked).unwrap();

    count::reset("0 sponge start");
    let summary = verifier::verify_execution(&bytecode, &public_input, &proof).expect("the proof verifies");
    let trace = count::take_trace();
    count::take();

    let shape = build_layout(&bytecode, summary.log_memory as u64, &summary.table_rows).unwrap();
    let placements: Vec<String> = shape
        .placements
        .iter()
        .map(|placement| placement.map_or("\"0xffffffffffffffff\"".to_string(), |p| format!("\"0x{:x}\"", p.index)))
        .collect();
    let variables: Vec<String> = shape
        .placements
        .iter()
        .map(|placement| placement.map_or("\"0xff\"".to_string(), |p| format!("\"0x{:x}\"", p.variables)))
        .collect();
    // The bus sides' layouts, as `bus.rs` derives them: the framework blocks, then each table block.
    let side = |framework: &[usize], blocks: &[BusBlock]| {
        let sizes: Vec<usize> = framework.iter().copied().chain(blocks.iter().map(|block| block.log_rows)).collect();
        let (offsets, depth) = verifier::stack_offsets(&sizes);
        (offsets.iter().map(|offset| format!("\"0x{offset:x}\"")).collect::<Vec<_>>(), depth)
    };
    let framework = [0, shape.log_memory, shape.log_bytecode];
    let (push, push_depth) = side(&framework, &shape.push);
    let (pull, pull_depth) = side(&framework, &shape.pull);
    let (counts, count_depth) = side(&[], &shape.count);

    // Mutations, each a byte of the proof XORed with a mask and labelled with the error the verifier reports. One
    // flipped bit at offsets spread over the whole proof, denser where the transcript is denser. Then the announced
    // sizes, which the spread barely touches: in each of the eight scalars a low bit, a middle bit, the top bit of
    // its low limb, a bit of each higher limb, and in the low byte every bit, which walks a size across its caps.
    let front = trace.last().unwrap().front as usize;
    let mut mutations: Vec<(usize, u8)> = Vec::new();
    let mut spread: Vec<usize> = (0..front).step_by(front / 48).collect();
    spread.extend((front..proof.len()).step_by((proof.len() - front) / 24));
    spread.extend([front - 1, front, proof.len() - 1]);
    spread.sort_unstable();
    spread.dedup();
    mutations.extend(spread.iter().map(|&offset| (offset, 1u8 << (offset % 8))));
    for scalar in 0..2 + N_TABLES {
        let base = 24 * scalar;
        mutations.extend((1..8).map(|bit| (base, 1u8 << bit)));
        mutations.extend([
            (base, 0xff),
            (base + 3, 0x80),
            (base + 7, 0x80),
            (base + 8, 0x01),
            (base + 15, 0x80),
            (base + 16, 0x01),
            (base + 23, 0x80),
        ]);
    }
    // A memory of 2^30 cells, and a first table of 2^30 rows where it announced none: sizes each cap admits,
    // whose stack is past the PCS window.
    mutations.push((0, summary.log_memory as u8 ^ 30));
    mutations.push((24 + 3, 0x40));
    let (mut at, mut masks, mut errors) = (Vec::new(), Vec::new(), Vec::new());
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for &(offset, mask) in &mutations {
        let mut mutated = proof.clone();
        mutated[offset] ^= mask;
        // A changed byte can leave a proof valid only where the verifier ignores it, and it ignores nothing.
        let error = verifier::verify_execution(&bytecode, &public_input, &mutated).expect_err("a mutated proof is rejected");
        let name = error_name(error);
        *seen.entry(name.clone()).or_default() += 1;
        at.push(format!("\"0x{offset:x}\""));
        masks.push(format!("\"0x{mask:x}\""));
        errors.push(format!("\"{name}\""));
    }
    let truncated = error_name(verifier::verify_execution(&bytecode, &public_input, &proof[..proof.len() - 1]).unwrap_err());
    let extended = error_name(verifier::verify_execution(&bytecode, &public_input, &[&proof[..], &[0]].concat()).unwrap_err());
    let mut wrong_input = public_input;
    wrong_input[7] ^= 0x10;
    let wrong_input_error = error_name(verifier::verify_execution(&bytecode, &wrong_input, &proof).unwrap_err());

    let lanes: Vec<String> = trace
        .iter()
        .map(|p| format!("\"0x{}\"", hex(&p.lanes[..4].iter().flat_map(|lane| lane.to_le_bytes()).collect::<Vec<u8>>())))
        .collect();
    let stages: Vec<String> = trace.iter().map(|p| format!("\"{}\"", p.stage)).collect();
    let fronts: Vec<String> = trace.iter().map(|p| format!("\"0x{:x}\"", p.front)).collect();
    let backs: Vec<String> = trace.iter().map(|p| format!("\"0x{:x}\"", p.back)).collect();
    let number = |name: &str, value: usize| format!("  \"{name}\": {value}");
    let json = [
        format!("  \"guest\": \"{guest}\""),
        number("log_inv_rate", rate),
        number("proof_bytes", proof.len()),
        format!("  \"public_input\": \"0x{}\"", hex(&public_input)),
        format!("  \"wrong_public_input\": \"0x{}\"", hex(&wrong_input)),
        format!("  \"wrong_public_input_error\": \"{wrong_input_error}\""),
        format!("  \"iv\": \"0x{}\"", hex(&bytecode.fiat_shamir_iv())),
        number("log_memory", summary.log_memory),
        number("log_bytecode", shape.log_bytecode),
        number("stack_log", shape.stack_log),
        number("stack_lanes", shape.stack_lanes),
        number("push_depth", push_depth),
        number("pull_depth", pull_depth),
        number("count_depth", count_depth),
        array("table_log_heights", &shape.table_log_heights.iter().map(|h| h.to_string()).collect::<Vec<_>>()),
        array("placement_index", &placements),
        array("placement_variables", &variables),
        array("push_offsets", &push),
        array("pull_offsets", &pull),
        array("count_offsets", &counts),
        array("perm_lanes", &lanes),
        array("perm_stage", &stages),
        array("perm_front", &fronts),
        array("perm_back", &backs),
        array("mutation_offset", &at),
        array("mutation_mask", &masks),
        array("mutation_error", &errors),
        format!("  \"truncated_error\": \"{truncated}\""),
        format!("  \"extended_error\": \"{extended}\""),
    ];
    let path = out.join(format!("{guest}.rate{rate}.json"));
    std::fs::write(&path, format!("{{\n{}\n}}\n", json.join(",\n"))).unwrap();
    println!(
        "{guest} at rate 1/{}: {} permutations, {} mutations {seen:?}, truncated {truncated}, extended {extended}, wrong input {wrong_input_error} -> {}",
        1 << rate,
        trace.len(),
        mutations.len(),
        path.display()
    );
}

/// The fixture for one root of the proof tree, verified against a program commitment
/// (`verifier::verify_execution_committed`): its transcript trace through the program opening and mutated copies.
/// Reads `<name>.proof` and `<name>.settle` (lines `key=value`, written by the `tree` crate) from `dir` and writes
/// `<name>.json` beside them.
fn write_committed_fixture(dir: &Path, name: &str) {
    let settle = std::fs::read_to_string(dir.join(format!("{name}.settle"))).expect("the tree's settle file");
    let field = |key: &str| -> String {
        let line = settle.lines().find(|line| line.split('=').next() == Some(key));
        line.unwrap_or_else(|| panic!("{key} is missing")).split_once('=').unwrap().1.to_string()
    };
    let bytes = |key: &str| -> Vec<u8> {
        let text = field(key);
        (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
    };
    let word = |key: &str| -> [u8; 32] { bytes(key).try_into().unwrap() };
    let log_bytecode: usize = field("log_bytecode").parse().unwrap();
    let program = verifier::ProgramCommitment {
        fiat_shamir_iv: word("iv"),
        log_stacked: log_bytecode + layout::BUS_BITS,
        root: word("root"),
        log_inv_rate: field("program_log_inv_rate").parse().unwrap(),
    };
    let public_input = word("public_input");
    let claim: Vec<E> = bytes("claim")
        .as_chunks::<24>()
        .0
        .iter()
        .map(|b| {
            let limb = |i: usize| u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
            E::new(limb(0), limb(1), limb(2))
        })
        .collect();
    let (value, point) = claim.split_last().unwrap();
    let claims = [(point.to_vec(), *value)];
    let proof = std::fs::read(dir.join(format!("{name}.proof"))).unwrap();
    let verify = |proof: &[u8], public_input: &[u8; 32]| {
        verifier::verify_execution_committed(&program, public_input, proof, &claims)
    };

    count::reset("0 sponge start");
    let summary = verify(&proof, &public_input).expect("the root verifies against the commitment");
    let trace = count::take_trace();
    // What the verification did, stage by stage, for `scripts/settle_breakdown.py` to price.
    let stages = count::take();
    let fields: [(&str, fn(&count::Counts) -> u64); 9] = [
        ("ee_mul", |c| c.ee_mul),
        ("ek_mul", |c| c.ek_mul),
        ("kk_mul", |c| c.kk_mul),
        ("e_square", |c| c.e_square),
        ("k_square", |c| c.k_square),
        ("scaled_mul", |c| c.scaled_mul),
        ("sponge_perms", |c| c.sponge_perms),
        ("hash_calls", |c| c.hash_calls),
        ("hash_bytes", |c| c.hash_bytes),
    ];
    let rows: Vec<String> = stages
        .iter()
        .map(|(stage, counts)| {
            let values: Vec<String> = fields.iter().map(|(key, get)| format!("\"{key}\": {}", get(counts))).collect();
            format!("{{\"stage\": \"{stage}\", {}}}", values.join(", "))
        })
        .collect();
    std::fs::write(
        dir.join(format!("{name}.counts.json")),
        format!("{{\"proof_bytes\": {}, \"stages\": [\n{}\n]}}\n", proof.len(), rows.join(",\n")),
    )
    .unwrap();

    // One flipped bit at offsets spread over the whole proof, then denser over what the program opening added: its
    // scalars end the front, and its Merkle openings, the last sent, start the back.
    let front = trace.last().unwrap().front as usize;
    let opening = trace.iter().find(|p| p.stage.starts_with("8a")).expect("the walk opens the program").front as usize;
    let mut spread: Vec<usize> = (0..front).step_by(front / 48).collect();
    spread.extend((front..proof.len()).step_by((proof.len() - front) / 24));
    spread.extend((opening..front).step_by(((front - opening) / 64).max(1)));
    spread.extend((front..front + (proof.len() - front) / 3).step_by((proof.len() - front) / 96));
    // Dense around where the opening starts, which is where `opening` points give or take a sponge block: the
    // caller's claim, 24 bytes a coordinate and its value, then the commitment's root, a 32-byte digest.
    spread.extend((opening - 96..opening + 24 * (program.log_stacked + 1) + 128).step_by(7));
    spread.extend([front - 1, front, proof.len() - 1]);
    spread.sort_unstable();
    spread.dedup();
    let (mut at, mut masks, mut errors) = (Vec::new(), Vec::new(), Vec::new());
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for &offset in &spread {
        let mask = 1u8 << (offset % 8);
        let mut mutated = proof.clone();
        mutated[offset] ^= mask;
        let name = error_name(verify(&mutated, &public_input).expect_err("a mutated proof is rejected"));
        *seen.entry(name.clone()).or_default() += 1;
        at.push(format!("\"0x{offset:x}\""));
        masks.push(format!("\"0x{mask:x}\""));
        errors.push(format!("\"{name}\""));
    }
    let truncated = error_name(verify(&proof[..proof.len() - 1], &public_input).unwrap_err());
    let extended = error_name(verify(&[&proof[..], &[0]].concat(), &public_input).unwrap_err());
    let mut wrong_input = public_input;
    wrong_input[7] ^= 0x10;
    let wrong_input_error = error_name(verify(&proof, &wrong_input).unwrap_err());

    let lanes: Vec<String> = trace
        .iter()
        .map(|p| format!("\"0x{}\"", hex(&p.lanes[..4].iter().flat_map(|lane| lane.to_le_bytes()).collect::<Vec<u8>>())))
        .collect();
    let stages: Vec<String> = trace.iter().map(|p| format!("\"{}\"", p.stage)).collect();
    let number = |name: &str, value: usize| format!("  \"{name}\": {value}");
    let hex32 = |name: &str, value: &[u8; 32]| format!("  \"{name}\": \"0x{}\"", hex(value));
    let mut json = vec![
        number("log_inv_rate", summary.log_inv_rate),
        number("program_log_inv_rate", program.log_inv_rate),
        number("proof_bytes", proof.len()),
        number("opening_front", opening),
        number("front_bytes", front),
        hex32("public_input", &public_input),
        hex32("wrong_public_input", &wrong_input),
        format!("  \"wrong_public_input_error\": \"{wrong_input_error}\""),
        hex32("iv", &program.fiat_shamir_iv),
        hex32("root", &program.root),
        number("log_memory", summary.log_memory),
        number("log_bytecode", log_bytecode),
        array("claim", &claim.iter().map(|x| pack(*x)).collect::<Vec<_>>()),
        array("perm_lanes", &lanes),
        array("perm_stage", &stages),
        array("mutation_offset", &at),
        array("mutation_mask", &masks),
        array("mutation_error", &errors),
        format!("  \"truncated_error\": \"{truncated}\""),
        format!("  \"extended_error\": \"{extended}\""),
    ];
    // What the settlement reads, passed through: the chain's domain and the span the root proves.
    for key in ["domain", "before", "after", "inbox", "statement"] {
        if settle.lines().any(|line| line.split('=').next() == Some(key)) {
            json.push(hex32(key, &word(key)));
        }
    }
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, format!("{{\n{}\n}}\n", json.join(",\n"))).unwrap();
    println!(
        "{name}: {} permutations ({} from the program opening on), {} mutations {seen:?}, truncated {truncated}, extended {extended}, wrong input {wrong_input_error} -> {}",
        trace.len(),
        trace.len() - trace.iter().position(|p| p.stage.starts_with("8a")).unwrap(),
        spread.len(),
        path.display()
    );
}

/// The stacked bytecode `measure` wrote for the preimage guest.
fn preimage_bytecode() -> Vec<u64> {
    std::fs::read("artifacts/phase0/preimage.bytecode")
        .expect("run `measure` first")
        .as_chunks::<8>()
        .0
        .iter()
        .map(|word| u64::from_le_bytes(*word))
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("committed") {
        write_committed_fixture(Path::new(&args[2]), &args[3]);
        return;
    }
    if args.get(1).map(String::as_str) == Some("field") {
        // Only the field vectors, which need no proof.
        std::fs::create_dir_all("artifacts/phase1").unwrap();
        write_field_vectors(Path::new("artifacts/phase1/field.json"));
        return;
    }
    if args.get(1).map(String::as_str) == Some("tables") {
        // Only the tables, to `args[2]` or their place in the contracts.
        let path = args.get(2).map_or("contracts/src/generated/Tables.sol", String::as_str);
        write_tables(Path::new(path), &Bytecode::new(&preimage_bytecode()).unwrap());
        return;
    }
    if args.get(1).map(String::as_str) == Some("fixture") {
        let dir = Path::new(&args[2]);
        write_proof_fixture(dir, dir, &args[3], args[4].parse().expect("log_inv_rate"));
        return;
    }
    let artifacts = Path::new("artifacts/phase0");
    let out = Path::new("artifacts/phase1");
    std::fs::create_dir_all(out).unwrap();
    write_tables(Path::new("contracts/src/generated/Tables.sol"), &Bytecode::new(&preimage_bytecode()).unwrap());
    write_field_vectors(&out.join("field.json"));
    for (guest, rate) in [("preimage", 4), ("preimage", 1), ("hashchain4096", 4)] {
        write_proof_fixture(artifacts, out, guest, rate);
    }
}
