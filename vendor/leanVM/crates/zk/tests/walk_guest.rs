//! The guest's hidden walk (`guests/zk.py`, "the hidden walk") against the native recorder's, stage by stage: every
//! row's three sides, part and image, and the values a stage hands on.
//!
//! There is no zero-knowledge prover yet (its commitments are the opening's seam), so the walk reads the fixture's
//! plain proof as hidden: a plain proof is a zero-knowledge proof padded by zero, of the same shape, its record the
//! same system. The preamble (the announcement, the plain commitment's root and OOD sample) is the test's stand-in for
//! the commitments' read; the walk from the bus through the ring switch is `guests/zk.py`'s `zk_hidden_walk`, held to
//! the Ring stage's generated text at every size, which is one text per bytecode log.

#[path = "../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs"]
#[allow(dead_code)]
mod fixture;
mod guest;

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};

use fixture::chain;
use guest::{literal as lit, program, words};
use isa::Program;
use lean_vm_core::cpu::execute;
use primitives::field::F192;
use rand::{Rng, SeedableRng, rngs::StdRng};
use verifier::bus::{BusLayout, bus_layout, framework_log_rows};
use verifier::keccak::{INPUT_WORDS, OUTPUT_WORDS};
use verifier::layout::{BUS_BITS, BusBlock, KECCAK_INW, KECCAK_OUT, Layout, N_TABLES, OP_KECCAK, SEP_BYTECODE, SEP_MEM, SEP_STATE};
use verifier::ring_switch::{RING_MAP_WIDTH, frobenius_8};
use verifier::{Digest, E, Transcript};
use zk::ops::{Ops, Plain};
use zk::outer::KEY_SLOT;
use zk::record::{Record, Recorder, Value};

/// The slots the walk's images span, as a log: the keys and auxiliary values of every case's record fit.
const SLOT_LOG: usize = 13;
/// The most auxiliary values a program's tape holds.
const AUX_CAP: usize = 1 << 12;

/// The shared fixture's program at a number of loop steps; 16,384 is the shared fixture itself.
struct Case {
    program: Program,
    public_input_bytes: [u8; 32],
    /// Its plain proof, at rate 1/2.
    proof: Vec<u8>,
}

const FIXTURE_STEPS: usize = 16_384;

/// A case's steps with this bit set name the Keccak-heavy program: the fixture's, its hash repeated `KECCAK_REPEATS`
/// times more in a loop, the copies' digests discarded. Its Keccak table grows past the loop's smaller tables, so the
/// committed columns' groups fall in another order and the hidden walk's Keccak runs at another log; its public input
/// is the fixture's.
const KECCAK_HEAVY: usize = 1 << 40;
const KECCAK_REPEATS: usize = 3_000;
/// A case's steps with this bit set name the fixture's program padded to bytecode log [`PADDED_LOG`], the hub's app
/// size: the same execution under another bytecode log.
const PADDED: usize = 1 << 41;
const PADDED_LOG: usize = 18;

fn fixture_source() -> &'static str {
    let file = include_str!("../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs");
    let (_, rest) = file.split_once("r#\"").unwrap();
    rest.split_once("\"#").unwrap().0
}

fn padded_program(steps: usize) -> Program {
    let replacements = BTreeMap::from([("LOOP_STEPS_PLACEHOLDER".to_string(), steps.to_string())]);
    let ast = zkdsl_compiler::parse_with_replacements(fixture_source(), &replacements).unwrap();
    Program::from(zkdsl_compiler::compile_at_least(&ast, PADDED_LOG as u32))
}

fn keccak_heavy_program(steps: usize) -> Program {
    let source = fixture_source();
    let main = "def main():\n";
    let hash = "    keccak_cells([5, 7, 5, 7, 5, 7, 5, 7, 5, 7], digest)\n";
    assert_eq!(source.matches(main).count(), 1);
    assert_eq!(source.matches(hash).count(), 1);
    let source = source
        .replace(
            main,
            &format!(
                "def burn():\n    spent = StackBuf(2)\n{}    return\n\n\n{main}",
                hash.replace("digest", "spent")
            ),
        )
        .replace(
            hash,
            &format!("{hash}    for _ in mul_range(1, GEN ** {KECCAK_REPEATS}):\n        burn()\n"),
        );
    let replacements = BTreeMap::from([("LOOP_STEPS_PLACEHOLDER".to_string(), steps.to_string())]);
    Program::from(zkdsl_compiler::compile(
        &zkdsl_compiler::parse_with_replacements(&source, &replacements).unwrap(),
    ))
}

fn case(steps: usize) -> &'static Case {
    static CASES: OnceLock<Mutex<HashMap<usize, &'static Case>>> = OnceLock::new();
    let mut cases = CASES.get_or_init(Default::default).lock().unwrap();
    cases.entry(steps).or_insert_with(|| {
        let plain = steps & !(KECCAK_HEAVY | PADDED);
        let (mut program, public_input) = chain(plain);
        if steps & KECCAK_HEAVY != 0 {
            program = keccak_heavy_program(plain);
        }
        if steps & PADDED != 0 {
            program = padded_program(plain);
        }
        let (proof, _) = lean_vm_core::cpu::prove(&program, &[], public_input, 1).unwrap();
        Box::leak(Box::new(Case {
            public_input_bytes: lean_vm_core::cpu::public_input_bytes(&public_input),
            program,
            proof,
        }))
    })
}

/// The source each run compiled, by (stage, steps, whether perturbed).
type RunKey = (usize, usize, bool);

static PROGRAMS: Mutex<Vec<(RunKey, String)>> = Mutex::new(Vec::new());

/// How far a test walks.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Bus,
    Tables,
    Keccak,
    Ring,
}

/// A perturbation of an expected value: its index, or past [`ROWS_END`] a word counted back from the rows' end.
#[derive(Clone, Copy)]
struct Expect(usize);

/// A constant of `guests/zk.py`: the walk's caps.
fn cap(name: &str) -> usize {
    guest::zk_constant(name)
}

/// The markers around `zk_hidden_walk` in `guests/zk.py`.
const WALK_BEGIN: &str =
    "# ---- zk_hidden_walk: written by crates/zk/tests/walk_guest.rs (ZW_BLESS=1), held to it ----\n";
const WALK_END: &str = "# ---- end of zk_hidden_walk ----\n";
/// `zk_hidden_walk`'s signature: what the commitments' read leaves it, the buffers its caller reads after it, and
/// `state` and `claim`, which it fills.
const WALK_SIGNATURE: &str =
    "def zk_hidden_walk(f0, cursor, w0, g_bus_mu, g_log_mem, dims, trows, kbase, g_squares, tabs, auxc, tape, rows, kdef, state, claim):\n";

/// Holds `guests/zk.py`'s `zk_hidden_walk` to the Ring stage's generated walk, `body`: the generator is the walk's
/// spec, the guest file its deployed form. With `ZW_BLESS` set, rewrites the file's copy and stops the run.
fn held_walk(body: &str) {
    let block = format!(
        "{WALK_BEGIN}{}{WALK_SIGNATURE}{body}{WALK_END}",
        "# The hidden section's walk, the bus through the ring switch, after the commitments' read (the seam): it leaves\n\
         # the sponge, the cursor and the counts nn, nr, na, nk, then the ring switch's target's part and reference, in\n\
         # `state`, and the fresh bytecode claim, its point then its value, in `claim`.\n"
    );
    let (before, rest) = guest::ZK_SOURCE.split_once(WALK_BEGIN).unwrap_or((guest::ZK_SOURCE, ""));
    let after = rest.split_once(WALK_END).map_or("", |(_, after)| after);
    if guest::ZK_SOURCE.contains(&block) {
        return;
    }
    if std::env::var("ZW_BLESS").is_ok() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../guests/zk.py");
        let before = if rest.is_empty() {
            format!("{}\n\n\n", before.trim_end())
        } else {
            before.to_string()
        };
        std::fs::write(path, format!("{before}{block}{after}")).unwrap();
        panic!("guests/zk.py's zk_hidden_walk rewritten: rebuild and rerun");
    }
    panic!("guests/zk.py's zk_hidden_walk is not the generated walk: rerun with ZW_BLESS=1 to rewrite it");
}

/// `values` then zeros, to `len`.
fn padded(values: &[E], len: usize) -> Vec<E> {
    let mut out = values.to_vec();
    out.resize(len, E::ZERO);
    out
}

/// The native walk to a stage's end: its layout, record, what the bus hands on, and the values the stage's end is
/// compared at.
struct Native {
    layout: Layout<'static>,
    record: Record,
    bus: zk::walk::Bus<Value>,
    outputs: Vec<Value>,
    stream: Vec<E>,
    /// The layout the guest is compiled for, as announced: the stream's first words.
    announced: Vec<E>,
}

fn native(stage: Stage, f: &'static Case) -> Native {
    let bytecode = f.program.bytecode();
    let pi = &f.public_input_bytes;
    let summary = verifier::verify_execution(bytecode, pi, &f.proof).unwrap();
    let seed = || Transcript::new(&f.proof, Digest(bytecode.fiat_shamir_iv()), Digest(*pi), true);
    let mut plain = Plain { transcript: seed() };
    let (layout, _) = zk::walk::announced(&mut plain, bytecode).unwrap();
    // The stand-in for the commitments' read: the plain commitment's root and OOD sample.
    plain.transcript.next_digest().unwrap();
    plain.transcript.samples(layout.stack_log);
    plain.transcript.next_scalar().unwrap();
    let mut o = Recorder::new(plain.transcript);
    o.set_hidden(true);
    let bus = zk::walk::bus(&mut o, &layout).unwrap();
    let mut outputs = bus.totals.clone();
    if stage >= Stage::Tables {
        let n_constraints = verifier::xi_form_base(&layout.tables);
        let n_powers = verifier::n_xi_powers(&layout.tables);
        let xi = o.sample();
        let xi_powers: Vec<E> = (0..n_powers).map(|k| xi.pow(k as u64)).collect();
        let (constraint_powers, form_powers) = xi_powers.split_at(n_constraints);
        let target = o.dot(form_powers, &bus.totals);
        let evaluations = zk::walk::table_sumcheck(
            &mut o,
            &layout.tables,
            &layout.table_log_heights,
            &bus.forms,
            constraint_powers,
            form_powers,
            &bus.point,
            target,
        )
        .unwrap();
        outputs = evaluations
            .iter()
            .flat_map(|(_, values)| values.iter().copied())
            .collect();
        if stage >= Stage::Keccak {
            let _public_challenge = o.sample();
            let (point, values) = &evaluations[OP_KECCAK];
            let [output, inputs] = zk::walk::keccak_claims(
                &mut o,
                &values[KECCAK_OUT..KECCAK_OUT + OUTPUT_WORDS],
                &values[KECCAK_INW..KECCAK_INW + INPUT_WORDS],
            );
            let (_, slices) =
                zk::walk::keccak(&mut o, layout.keccak, point, (&output.0, output.1), (&inputs.0, inputs.1)).unwrap();
            outputs = slices.clone();
            if stage >= Stage::Ring {
                let (target, _) = zk::walk::ring_switch(&mut o, &slices).unwrap();
                outputs = vec![target];
            }
        }
    }
    let (record, _) = o.finish();
    if stage == Stage::Ring {
        // The ring switch ends the hidden walk: the record is the whole execution's.
        let read = |t: &mut Transcript, layout: &Layout, _: usize| {
            t.next_digest()?;
            t.samples(layout.stack_log);
            t.next_scalar().map(drop)
        };
        let hidden = zk::execution::record_transcript(seed(), bytecode, pi, read).unwrap();
        let (whole, _) = zk::execution::close(hidden.recorder);
        assert_eq!(
            (record.n_keys(), record.n_aux(), record.n_nodes(), record.n_rows()),
            (whole.n_keys(), whole.n_aux(), whole.n_nodes(), whole.n_rows())
        );
    }
    Native {
        layout,
        record,
        bus,
        outputs,
        announced: summary.read.scalars[..2 + N_TABLES].to_vec(),
        stream: summary.read.scalars,
    }
}

/// What `main` writes before the walk: its buffers, the statement's seed, the announcement certified as `verify_sub`
/// certifies it, and the stand-in for the commitments' read, the plain commitment's root and OOD sample, which leaves
/// the first fingerprint weight `w0`.
fn preamble(w: &mut String) {
    for line in [
        "stream = HeapBuf(ZK_STREAM_CAP)",
        "auxc = HeapBuf(ZK_AUX_CAP)",
        "tape = HeapBuf(const(ZK_NODES_CAP * ZK_NODE_CELLS))",
        "rows = HeapBuf(const(ZK_ROWS_CAP * ZK_ROW_CELLS))",
        "img = HeapBuf(const(ZK_NODE0 + ZK_NODES_CAP))",
        "outs = HeapBuf(const(2 * ZW_OUTS))",
        "kdef = HeapBuf(4)",
        "state = HeapBuf(8)",
        "claim = HeapBuf(const(BYTECODE_VARS + 1))",
        "head = HeapBuf(10)",
        "oodz = HeapBuf(MAX_STACK_LOG)",
        "oodv = HeapBuf(1)",
        "kp = HeapBuf(ZK_SLOT_LOG)",
        "expect = HeapBuf(const(ZK_ROWS_CAP * 6 + 2 * ZW_OUTS))",
        "fsiv = HeapBuf(2)",
        "pib = HeapBuf(2)",
        "g_squares = exponent_tables()",
        "tabs = g_squares * GEN ** WIN_TAB_AT",
        "hint_witness(stream[0:ZK_STREAM_CAP], \"stream\")",
        "hint_witness(auxc[0:ZK_AUX_CAP], \"aux\")",
        "hint_witness(kp[0:ZK_SLOT_LOG], \"kp\")",
        "hint_witness(expect[0:ZK_ROWS_CAP * 6 + 2 * ZW_OUTS], \"expect\")",
        "hint_witness(fsiv[0:2], \"fiat_shamir_iv\")",
        "hint_witness(pib[0:2], \"public_input\")",
        // The statement seeds the sponge: here the plain proof's IV, a zero-knowledge proof's `zk_transcript_iv`.
        "iv0 = fsiv[GEN ** 0]",
        "iv1 = fsiv[GEN]",
        "pi0 = pib[GEN ** 0]",
        "pi1 = pib[GEN]",
        "sp = StackBuf(KECCAK_STATE)",
        "keccak([iv0, iv1], [pi0, pi1], sp[0:2], tail=[DS_SEED, 0, 0, 0], len=68)",
        // The announced sizes and the root, whose step draws the OOD point's first coordinate.
        "z0, pw, f0, cursor = opening_message(fs_ptr(sp), stream, head, 10, 0)",
        "g_log_mem = g_power_of_word(head[GEN ** 0])",
        "assert log(g_log_mem) < MAX_LOG_MEM + 1",
        "assert log(g_log_mem / GEN ** MIN_LOG_MEM) < COUNT_BITS",
    ] {
        writeln!(w, "    {line}").unwrap();
    }
    writeln!(w, "    rate_sel = g_power_of_word(head[GEN ** {}]) / GEN", 1 + N_TABLES).unwrap();
    for line in [
        "assert log(rate_sel) < LIG_N_RATES",
        "dims = HeapBuf(const(N_TABLES + 1))",
        "dims[GEN ** 0] = g_log_mem",
        "hint_witness(dims[1:1 + N_TABLES], \"table_logs\")",
        "trows = HeapBuf(N_TABLES)",
        "kbs = StackBuf(N_TABLES + 2)",
        "kbs[0] = 1",
        "for t in unroll(0, N_TABLES + 1):",
        "    kbs[1 + t] = dims[GEN ** t]",
        "for t in unroll(0, N_TABLES):",
        "    trows[GEN ** t] = head[GEN ** (1 + t)]",
        "push_total = GEN ** 0",
        "for b in unroll(SIDE_BLOCK_START[PUSH_SIDE], SIDE_BLOCK_START[PUSH_SIDE + 1]):",
        "    push_total *= g_squares[kbs[BLOCK_KAPPA_SRC[b]] * GEN ** BLOCK_KAPPA_ADJ[b]]",
        "g_bus_mu = log2_ceil_in_the_exponent(push_total, g_squares, 0, SIZE_BITS)",
        // The columns' placement, certified as verify_sub certifies it, and the plain stack's log.
        "kbase = HeapBuf(N_TABLES + 2)",
        "for i in unroll(0, N_TABLES + 2):",
        "    kbase[GEN ** i] = kbs[i]",
        "g_total, col_offsets = certify_placement(kbase, g_squares)",
        "gmv = log2_ceil_in_the_exponent(g_total, g_squares, PCS_MIN_MU, SIZE_BITS)",
        "size_sel = gmv * LIG_MIN_SHIFT_INV",
        "assert log(size_sel) < LIG_N_LOG_SIZES",
        "f0 = match(log(size_sel), range(0, LIG_N_LOG_SIZES), lambda s: squeeze_point_from(f0, z0, oodz, LIG_MIN_LOG_SIZE + s))",
        // The OOD value, whose step draws the first fingerprint weight.
        "w0, pw, f0, cursor = opening_message(f0, cursor, oodv, 1, 0)",
    ] {
        writeln!(w, "    {line}").unwrap();
    }
}

/// The hidden walk from the bus to `stage`'s end, four spaces in: its buffers, the bus, and the later sections. At
/// the Ring stage it is `zk_hidden_walk`'s body, and fills `state` and `claim`; before, it writes the stage's outputs
/// into `outs`.
fn walk_body(n: &Native, stage: Stage) -> String {
    let layout = &n.layout;
    let fw = framework_log_rows(layout.log_memory, layout.log_bytecode);
    let sides = [
        (bus_layout(&fw, &layout.push), &layout.push),
        (bus_layout(&fw, &layout.pull), &layout.pull),
        (bus_layout(&[], &layout.count), &layout.count),
    ];
    let mut m = String::new();
    let w = &mut m;
    for line in [
        format!("slot = HeapBuf({BUS_BITS})").as_str(),
        "leaves = HeapBuf(6)",
        "wts = HeapBuf(17)",
        "mm = HeapBuf(8)",
        "bcr = HeapBuf(2)",
        "xp = HeapBuf(ZK_POWERS)",
        "chs = HeapBuf(SIZE_BITS)",
        "cols = HeapBuf(ZK_COLS)",
        "chi = HeapBuf(SIZE_BITS)",
        "zcp = HeapBuf(const(SIZE_BITS + 1))",
        "zpe = HeapBuf(const(SIZE_BITS + 1))",
        "z_vals = HeapBuf(const(2 * QKECCAK_VARS_CAP))",
        "slices = HeapBuf(64)",
        "mapc = HeapBuf(16)",
        "zpows = HeapBuf(512)",
        // The fingerprint's weights and beta, w0 drawn by the commitments' read.
        "f0 = squeeze_point_from(f0, w0, wts, 17)",
        "beta = wts[GEN ** 16]",
        "nn = GEN ** 0",
        "nr = GEN ** 0",
        "na = GEN ** 0",
        "nk = GEN ** 0",
        "zero = GEN ** ZK_ZERO",
        "f0, cursor, nn, nr, na, nk, cnt_c, cnt_r, bp = zk_gkr(f0, cursor, tape, nn, rows, nr, auxc, na, nk, leaves, tabs, g_bus_mu)",
        // The count root is nonzero: its inverse, an auxiliary value.
        "nr = zk_row(rows, nr, cnt_c, cnt_r, auxc[na], GEN ** ZK_AUX0 * na, 1, zero)",
        "na = na * GEN",
        // The memory's three values and both final counters, hidden; the bytecode's share and its sumcheck, clear.
        "km = GEN ** ZK_KEY_SLOT * nk",
        "nk = nk * GEN ** 5",
        "x, f0, cursor = zk_msg(f0, cursor, mm, 8)",
        "share = mm[GEN ** 5]",
        "slot[GEN ** 0] = x",
        "bc = mm[GEN ** 6] + x * (share + mm[GEN ** 7] + x * mm[GEN ** 7])",
    ] {
        writeln!(w, "    {line}").unwrap();
    }
    for i in 1..BUS_BITS {
        writeln!(w, "    x, f0, cursor = zk_msg(f0, cursor, bcr, 2)").unwrap();
        writeln!(w, "    slot[GEN ** {i}] = x").unwrap();
        writeln!(w, "    bc = bcr[GEN ** 0] + x * (bc + bcr[GEN] + x * bcr[GEN])").unwrap();
        writeln!(w, "    bcr = HeapBuf(2)").unwrap();
    }
    let n_constraints = verifier::xi_form_base(&layout.tables);
    let n_powers = verifier::n_xi_powers(&layout.tables);
    writeln!(w, "    bcvb = HeapBuf(1)").unwrap();
    writeln!(w, "    xi, f0, cursor = zk_msg(f0, cursor, bcvb, 1)").unwrap();
    writeln!(w, "    bcv = bcvb[GEN ** 0]").unwrap();
    writeln!(w, "    sw = 0").unwrap();
    for i in 0..1usize << BUS_BITS {
        let factors: Vec<String> = (0..BUS_BITS)
            .map(|b| {
                if i >> b & 1 == 1 {
                    format!("slot[GEN ** {b}]")
                } else {
                    format!("(1 + slot[GEN ** {b}])")
                }
            })
            .collect();
        writeln!(w, "    sw = sw + wts[GEN ** {i}] * {}", factors.join(" * ")).unwrap();
    }
    writeln!(w, "    assert bc == bcv * sw").unwrap();
    // The frameworks: state, memory and bytecode tuples, fingerprinted. The memory's values are keys 0 to 2 from km,
    // its final count key 3, the bytecode's key 4.
    writeln!(
        w,
        "    midx = match(log(g_log_mem), range(0, SIZE_BITS), lambda k: zk_index_mle(bp, k))"
    )
    .unwrap();
    writeln!(w, "    bidx = zk_index_mle(bp, BYTECODE_LOG)").unwrap();
    let (sep_s, sep_m, sep_b) = (lit(SEP_STATE), lit(SEP_MEM), lit(SEP_BYTECODE));
    let final_pc = "GEN ** const(2 ** BYTECODE_LOG - 1)";
    for line in [
        "m0 = mm[GEN ** 0]",
        "m1 = mm[GEN ** 1]",
        "m2 = mm[GEN ** 2]",
        "mf = mm[GEN ** 3]",
        "bf = mm[GEN ** 4]",
        "w0 = wts[GEN ** 0]",
        "w1 = wts[GEN ** 1]",
        "w2 = wts[GEN ** 2]",
        "w3 = wts[GEN ** 3]",
        "w4 = wts[GEN ** 4]",
        "w5 = wts[GEN ** 5]",
    ] {
        writeln!(w, "    {line}").unwrap();
    }
    writeln!(w, "    fc0 = w0 * {sep_s} + w1 + w2").unwrap();
    writeln!(w, "    fc1 = w0 * {sep_m} + w1 * midx + w2 + w3 * m0 + w4 * m1 + w5 * m2").unwrap();
    writeln!(w, "    fr1a, nn = zk_node(tape, nn, w3, km, w4, km * GEN)").unwrap();
    writeln!(w, "    fr1, nn = zk_node(tape, nn, 1, fr1a, w5, km * GEN ** 2)").unwrap();
    writeln!(w, "    fc2 = w0 * {sep_b} + w1 * bidx + w2 + share").unwrap();
    writeln!(w, "    gc0 = w0 * {sep_s} + w1 * {final_pc} + w2").unwrap();
    writeln!(w, "    gc1 = w0 * {sep_m} + w1 * midx + w2 * mf + w3 * m0 + w4 * m1 + w5 * m2").unwrap();
    writeln!(w, "    gr1a, nn = zk_node(tape, nn, w2, km * GEN ** 3, w3, km)").unwrap();
    writeln!(w, "    gr1b, nn = zk_node(tape, nn, 1, gr1a, w4, km * GEN)").unwrap();
    writeln!(w, "    gr1, nn = zk_node(tape, nn, 1, gr1b, w5, km * GEN ** 2)").unwrap();
    writeln!(w, "    gc2 = w0 * {sep_b} + w1 * bidx + w2 * bf + share").unwrap();
    writeln!(w, "    gr2, nn = zk_node(tape, nn, w2, km * GEN ** 4, 0, zero)").unwrap();
    // The bus's placement as verify_tables certifies it: every selector and padding weight.
    for line in [
        "zeta1 = HeapBuf(SIZE_BITS)",
        "beh = HeapBuf(N_BLOCKS)",
        "pwt = HeapBuf(N_TABLES)",
        "bsums = HeapBuf(const(2 * N_GKR_SIDES))",
        "zk_bus_selectors(bp, zeta1, g_bus_mu, dims, trows, g_squares, beh, pwt, bsums)",
        // Each side's total: its tree's leaf value, its framework's tuples and the padding rows' ones.
        "totals = HeapBuf(6)",
    ] {
        writeln!(w, "    {line}").unwrap();
    }
    let mut side_start = 0;
    for (side, (side_layout, blocks)) in sides.iter().enumerate() {
        let beta = if side == 2 { "0".to_string() } else { "beta".to_string() };
        writeln!(w, "    tc = leaves[GEN ** {side}] + 1").unwrap();
        writeln!(w, "    tr = leaves[GEN ** {}]", 3 + side).unwrap();
        for i in 0..side_layout.framework.len() {
            writeln!(w, "    sel_{side}_{i} = beh[GEN ** {}]", side_start + i).unwrap();
            let fc = if side == 0 { "fc" } else { "gc" };
            writeln!(w, "    tc = tc + sel_{side}_{i} * ({beta} + {fc}{i} + 1)").unwrap();
            let hidden_ref = match (side, i) {
                (0, 1) => Some("fr1"),
                (1, 1) => Some("gr1"),
                (1, 2) => Some("gr2"),
                _ => None,
            };
            if let Some(r) = hidden_ref {
                writeln!(w, "    tr, nn = zk_node(tape, nn, 1, tr, sel_{side}_{i}, {r})").unwrap();
            }
        }
        for (b, block) in blocks.iter().enumerate() {
            let padding = &layout.tables[block.owner].padding;
            writeln!(
                w,
                "    tsel_{side}_{b} = beh[GEN ** {}]",
                side_start + side_layout.framework.len() + b
            )
            .unwrap();
            let mut form = format!("{beta} + 1");
            for (slot, coordinate) in block.coordinates.iter().enumerate() {
                let weight = if side == 2 {
                    "1".to_string()
                } else {
                    format!("wts[GEN ** {slot}]")
                };
                write!(form, " + {weight} * {}", lit(coordinate.evaluate(padding))).unwrap();
            }
            assert_eq!(
                (block.rows, block.log_rows),
                (n.announced[1 + block.owner].c0, layout.table_log_heights[block.owner])
            );
            writeln!(
                w,
                "    tc = tc + tsel_{side}_{b} * (1 + pwt[GEN ** {}] * ({form}))",
                block.owner
            )
            .unwrap();
        }
        side_start += side_layout.framework.len() + side_layout.tables.len();
        writeln!(w, "    totals[GEN ** {side}] = tc").unwrap();
        writeln!(w, "    totals[GEN ** {}] = tr", 3 + side).unwrap();
    }
    if stage == Stage::Bus {
        for side in 0..3 {
            writeln!(w, "    outs[GEN ** {}] = totals[GEN ** {side}]", 2 * side).unwrap();
            writeln!(w, "    outs[GEN ** {}] = totals[GEN ** {}]", 2 * side + 1, 3 + side).unwrap();
        }
    }
    if stage >= Stage::Tables {
        tables_section(w, n, n_constraints, n_powers, &sides);
    }
    if stage >= Stage::Keccak {
        keccak_section(w, n);
    }
    if stage >= Stage::Ring {
        ring_section(w);
        // What the commitments' reduction and the outer proof go on from, and the fresh bytecode claim.
        for (k, v) in ["f0", "cursor", "nn", "nr", "na", "nk", "rt_c", "rt_r"].iter().enumerate() {
            writeln!(w, "    state[GEN ** {k}] = {v}").unwrap();
        }
        writeln!(w, "    for k in unroll(0, BYTECODE_LOG):").unwrap();
        writeln!(w, "        claim[GEN ** k] = bp[GEN ** k]").unwrap();
        writeln!(w, "    for k in unroll(0, {BUS_BITS}):").unwrap();
        writeln!(w, "        claim[GEN ** (BYTECODE_LOG + k)] = slot[GEN ** k]").unwrap();
        writeln!(w, "    claim[GEN ** BYTECODE_VARS] = bcv").unwrap();
        writeln!(w, "    return").unwrap();
    }
    m
}

/// `main` to a stage's end, and its comparison against `expect`: the rows' sides, then the stage's outputs, whose
/// pairs the guest left in `outs`. At the Ring stage the walk is `zk_hidden_walk`, and the fresh bytecode claim it
/// leaves is held to the host's. Returns `main` and the walk's body, `zk_hidden_walk`'s at the Ring stage.
fn walk_main(n: &Native, stage: Stage) -> (String, String) {
    let mut m = String::new();
    let w = &mut m;
    preamble(w);
    let body = walk_body(n, stage);
    if stage == Stage::Ring {
        writeln!(w, "    zk_hidden_walk(f0, cursor, w0, g_bus_mu, g_log_mem, dims, trows, kbase, g_squares, tabs, auxc, tape, rows, kdef, state, claim)").unwrap();
        for (k, v) in ["nn", "nr", "na", "nk"].iter().enumerate() {
            writeln!(w, "    {v} = state[GEN ** {}]", k + 2).unwrap();
        }
        writeln!(w, "    outs[GEN ** 0] = state[GEN ** 6]").unwrap();
        writeln!(w, "    outs[GEN ** 1] = state[GEN ** 7]").unwrap();
        writeln!(w, "    expected = HeapBuf(const(BYTECODE_VARS + 1))").unwrap();
        writeln!(w, "    hint_witness(expected[0:BYTECODE_VARS + 1], \"bytecode_claim\")").unwrap();
        writeln!(w, "    for k in unroll(0, BYTECODE_VARS + 1):").unwrap();
        writeln!(w, "        assert claim[GEN ** k] == expected[GEN ** k]").unwrap();
    } else {
        w.push_str(&body);
    }
    // The images at the slot point, then every row and output against the native's.
    for line in [
        "zk_slot_images(img, kp)",
        "zk_aux_images(img, nk, na)",
    ] {
        writeln!(w, "    {line}").unwrap();
    }
    if stage >= Stage::Keccak {
        writeln!(w, "    zk_keccak_defer(img, kdef)").unwrap();
    }
    for line in [
        "zk_forward(img, tape, nn)",
        "assert nr == GEN ** ZW_N_ROWS",
        "assert na == GEN ** ZW_N_AUX",
        "assert nk == GEN ** ZW_N_KEYS",
        "for xr in mul_range(1, GEN ** ZW_CHECK_ROWS):",
        "    rec = rows * xr ** ZK_ROW_CELLS",
        "    ex = expect * xr ** 6",
        "    for k in unroll(0, 3):",
        "        assert rec[GEN ** (2 * k)] == ex[GEN ** (2 * k)]",
        "        assert img[rec[GEN ** (2 * k + 1)]] == ex[GEN ** (2 * k + 1)]",
        "ex = expect * GEN ** (ZW_N_ROWS * 6)",
        "for k in unroll(0, ZW_OUTS):",
        "    assert outs[GEN ** (2 * k)] == ex[GEN ** (2 * k)]",
        "    assert img[outs[GEN ** (2 * k + 1)]] == ex[GEN ** (2 * k + 1)]",
        "return",
    ] {
        writeln!(w, "    {line}").unwrap();
    }
    (m, body)
}

/// The table sumcheck (`walk::table_sumcheck`): xi's powers, the target from the totals, the rounds, the columns'
/// evaluations and the terminal row, each table's products first.
fn tables_section(
    w: &mut String,
    n: &Native,
    n_constraints: usize,
    n_powers: usize,
    sides: &[(BusLayout, &Vec<BusBlock>); 3],
) {
    let layout = &n.layout;
    let width: usize = layout.tables.iter().map(|t| t.width()).sum();
    let nc = n_constraints;
    writeln!(w, "    xp[GEN ** 0] = 1").unwrap();
    for k in 1..n_powers {
        writeln!(w, "    xp[GEN ** {k}] = xp[GEN ** {}] * xi", k - 1).unwrap();
    }
    writeln!(w, "    tgc = xp[GEN ** {nc}] * totals[GEN ** 0] + xp[GEN ** {}] * totals[GEN ** 1] + xp[GEN ** {}] * totals[GEN ** 2]", nc + 1, nc + 2).unwrap();
    writeln!(
        w,
        "    tgr, nn = zk_node(tape, nn, xp[GEN ** {nc}], totals[GEN ** 3], xp[GEN ** {}], totals[GEN ** 4])",
        nc + 1
    )
    .unwrap();
    writeln!(
        w,
        "    tgr, nn = zk_node(tape, nn, 1, tgr, xp[GEN ** {}], totals[GEN ** 5])",
        nc + 2
    )
    .unwrap();
    // The rounds, n of them, n the largest table log, hinted and pinned as verify_tables pins it.
    writeln!(w, "    g_zc_n = hint_witness(\"zc_tau_max\")").unwrap();
    writeln!(w, "    zc_is_a_tau = 1").unwrap();
    writeln!(w, "    for t in unroll(0, N_TABLES):").unwrap();
    writeln!(w, "        tau_g = kbase[GEN ** (2 + t)]").unwrap();
    writeln!(w, "        assert log(g_zc_n / tau_g) < COUNT_BITS").unwrap();
    writeln!(w, "        zc_is_a_tau *= g_zc_n + tau_g").unwrap();
    writeln!(w, "    assert zc_is_a_tau == 0").unwrap();
    writeln!(w, "    assert log(g_bus_mu / g_zc_n) < COUNT_BITS").unwrap();
    writeln!(w, "    f0, cursor, nn, nk, clc, clr = zk_sumcheck(f0, cursor, tape, nn, nk, tgc, tgr, chs, tabs, 4, g_zc_n)").unwrap();
    // A table of log tau sits out the first n - tau rounds: its weight is their challenges' product, then eq against
    // the bus's point over its own tau coordinates (verify_tables' cprod and peq); chi takes the challenges reversed.
    writeln!(w, "    zcp[GEN ** 0] = 1").unwrap();
    writeln!(w, "    for xk in mul_range(1, g_zc_n):").unwrap();
    writeln!(w, "        zcp[xk * GEN] = zcp[xk] * chs[xk]").unwrap();
    writeln!(w, "    eq_prefix_chain_rev(zpe, chi, chs, zeta1, g_zc_n)").unwrap();
    writeln!(
        w,
        "    pubc, f0, cursor = zk_msg(f0, cursor, cols, {width})"
    )
    .unwrap();
    writeln!(w, "    kc = GEN ** ZK_KEY_SLOT * nk").unwrap();
    writeln!(w, "    nk = nk * GEN ** {width}").unwrap();
    writeln!(w, "    tmc = 0").unwrap();
    writeln!(w, "    tmr = zero").unwrap();
    let mut off = 0;
    let mut cursor = 0;
    for (t, table) in layout.tables.iter().enumerate() {
        writeln!(w, "    tau_g = kbase[GEN ** {}]", 2 + t).unwrap();
        writeln!(w, "    wt = zcp[g_zc_n / tau_g] * zpe[tau_g]").unwrap();
        let quads = zk::walk::constraint_terms(table);
        // Each side's form over this table: its blocks' selectors, weights and coordinates.
        let mut forms: Vec<BTreeMap<Vec<usize>, Vec<String>>> = vec![BTreeMap::new(); 3];
        for (side, (side_layout, blocks)) in sides.iter().enumerate() {
            let _ = side_layout;
            for (b, block) in blocks.iter().enumerate().filter(|(_, b)| b.owner == t) {
                let sel = format!("tsel_{side}_{b} * xp[GEN ** {}]", nc + side);
                let constant_term = forms[side].entry(vec![]).or_default();
                if side < 2 {
                    constant_term.push(format!("{sel} * beta"));
                }
                for (slot, coordinate) in block.coordinates.iter().enumerate() {
                    let weight = if side == 2 {
                        "1".to_string()
                    } else {
                        format!("wts[GEN ** {slot}]")
                    };
                    for (m, c) in coordinate.terms() {
                        let mut key = m.to_vec();
                        key.sort_unstable();
                        forms[side]
                            .entry(key)
                            .or_default()
                            .push(format!("{sel} * {weight} * {}", lit(c)));
                    }
                }
            }
        }
        // The products, in the order the native walk first asks them: the constraints', then each form's.
        let mut products: Vec<(usize, usize)> = Vec::new();
        let note = |m: &[usize], products: &mut Vec<(usize, usize)>| {
            if let [i, j] = *m {
                let key = (i.min(j), i.max(j));
                if !products.contains(&key) {
                    products.push(key);
                }
            }
        };
        for quad in &quads {
            for (m, _) in quad {
                note(m, &mut products);
            }
        }
        for form in &forms {
            for m in form.keys() {
                note(m, &mut products);
            }
        }
        let col = |i: usize| (format!("cols[GEN ** {}]", off + i), format!("kc * GEN ** {}", off + i));
        for (idx, &(i, j)) in products.iter().enumerate() {
            let (ci, ri) = col(i);
            let (cj, rj) = col(j);
            writeln!(w, "    pc_{t}_{idx} = auxc[na]").unwrap();
            writeln!(w, "    pr_{t}_{idx} = GEN ** ZK_AUX0 * na").unwrap();
            writeln!(
                w,
                "    nr = zk_row(rows, nr, {ci}, {ri}, {cj}, {rj}, pc_{t}_{idx}, pr_{t}_{idx})"
            )
            .unwrap();
            writeln!(w, "    na = na * GEN").unwrap();
        }
        // Every monomial's coefficient: xi's powers on the constraints, the forms' on theirs.
        let mut coefficients: BTreeMap<Vec<usize>, Vec<String>> = BTreeMap::new();
        for (k, quad) in quads.iter().enumerate() {
            for (m, c) in quad {
                let mut key = m.clone();
                key.sort_unstable();
                coefficients
                    .entry(key)
                    .or_default()
                    .push(format!("xp[GEN ** {}] * {}", cursor + k, lit(*c)));
            }
        }
        for form in forms {
            for (m, terms) in form {
                coefficients.entry(m).or_default().extend(terms);
            }
        }
        writeln!(w, "    ic = 0").unwrap();
        writeln!(w, "    ir = zero").unwrap();
        for (m, terms) in &coefficients {
            if terms.is_empty() {
                continue;
            }
            writeln!(w, "    kmo = {}", terms.join(" + ")).unwrap();
            let (mc, mr) = match m.as_slice() {
                [] => ("1".to_string(), None),
                [i] => {
                    let (c, r) = col(*i);
                    (c, Some(r))
                }
                [i, j] => {
                    let idx = products.iter().position(|&p| p == (*i, *j)).unwrap();
                    (format!("pc_{t}_{idx}"), Some(format!("pr_{t}_{idx}")))
                }
                _ => unreachable!(),
            };
            writeln!(w, "    ic = ic + kmo * {mc}").unwrap();
            if let Some(r) = mr {
                writeln!(w, "    ir, nn = zk_node(tape, nn, 1, ir, kmo, {r})").unwrap();
            }
        }
        writeln!(w, "    tmc = tmc + wt * ic").unwrap();
        writeln!(w, "    tmr, nn = zk_node(tape, nn, 1, tmr, wt, ir)").unwrap();
        off += table.width();
        cursor += table.n_constraints();
    }
    writeln!(w, "    d, nn = zk_node(tape, nn, 1, tmr, 1, clr)").unwrap();
    writeln!(w, "    nr = zk_row(rows, nr, tmc + clc, d, 1, zero, 0, zero)").unwrap();
    if n.outputs.len() == width {
        writeln!(w, "    for k in unroll(0, {width}):").unwrap();
        writeln!(w, "        outs[GEN ** (2 * k)] = cols[GEN ** k]").unwrap();
        writeln!(w, "        outs[GEN ** (2 * k + 1)] = kc * GEN ** k").unwrap();
    }
}

/// The Keccak reduction (`walk::keccak_claims` and `walk::keccak`), from the Keccak table's point and its output and
/// input words.
fn keccak_section(w: &mut String, n: &Native) {
    let layout = &n.layout;
    let off: usize = layout.tables[..OP_KECCAK].iter().map(|t| t.width()).sum::<usize>() + KECCAK_OUT;
    writeln!(w, "    f0, cursor, nn, nr, na, nk, km0 = zk_keccak(f0, cursor, tape, nn, rows, nr, auxc, na, nk, chi, cols * GEN ** {off}, kc * GEN ** {off}, z_vals, slices, kdef, tabs, kbase[GEN ** (2 + TABLE_KECCAK)])").unwrap();
    if n.outputs.len() == 64 {
        writeln!(w, "    ks = kdef[GEN ** 3]").unwrap();
        writeln!(w, "    for z in unroll(0, 64):").unwrap();
        writeln!(w, "        outs[GEN ** (2 * z)] = slices[GEN ** z]").unwrap();
        writeln!(w, "        outs[GEN ** (2 * z + 1)] = ks * GEN ** z").unwrap();
    }
}

/// The ring switch (`walk::ring_switch`): its challenges, the first drawn by the slices' message, then the target.
fn ring_section(w: &mut String) {
    let mut z = E::GEN;
    let mut zs = [E::ZERO; RING_MAP_WIDTH];
    for p in (0..RING_MAP_WIDTH).rev() {
        z = frobenius_8(z, 1);
        zs[p] = z;
    }
    for (p, &zp) in zs.iter().enumerate() {
        let mut power = E::ONE;
        for i in 0..64 {
            writeln!(w, "    zpows[GEN ** {}] = {}", 64 * p + i, lit(power)).unwrap();
            power *= zp;
        }
    }
    writeln!(w, "    f0, nn, nr, na, rt_c, rt_r = zk_ring_switch(f0, km0, tape, nn, rows, nr, auxc, na, slices, kdef[GEN ** 3], mapc, zpows)").unwrap();
}

/// The guest walks to `stage`'s end; its rows and outputs must be the native walk's.
fn run(stage: Stage, perturb: Option<Expect>) -> bool {
    run_at(stage, perturb, FIXTURE_STEPS)
}

/// A perturbation at `ROWS_END + k` changes the `k`-th word back from the rows' end.
const ROWS_END: usize = 1 << 40;

/// [`run`] on the program at `steps` loop steps.
fn run_at(stage: Stage, perturb: Option<Expect>, steps: usize) -> bool {
    let f = case(steps);
    let mut rng = StdRng::seed_from_u64(0x5A);
    let n = native(stage, f);
    let r = &n.record;
    let sent: Vec<E> = (0..r.n_aux())
        .map(|_| E::new(rng.random(), rng.random(), rng.random()))
        .collect();
    let kp: Vec<E> = (0..SLOT_LOG)
        .map(|_| E::new(rng.random(), rng.random(), rng.random()))
        .collect();
    assert!(KEY_SLOT + r.n_keys() + r.n_aux() <= 1 << SLOT_LOG, "the slots fit the images");
    let images = zk::outer::slot_images(&kp, 1 << SLOT_LOG);
    let (nodes, row_pairs) = r.pairs(&sent, |i| images[KEY_SLOT + i]);
    let mut expect: Vec<E> = row_pairs
        .iter()
        .flat_map(|row| row.iter().flat_map(|&(c, i)| [c, i]))
        .collect();
    for &value in &n.outputs {
        let (c, i) = Record::pair(&nodes, value);
        expect.extend([c, i]);
    }
    if let Some(Expect(at)) = perturb {
        // Past ROWS_END, counted back from the rows' end: the last row's sides, part and image.
        let at = if at >= ROWS_END {
            6 * r.n_rows() - 1 - (at - ROWS_END)
        } else {
            at % expect.len()
        };
        expect[at] += E::ONE;
    }
    let layout = &n.layout;
    let (main, body) = walk_main(&n, stage);
    if let Ok(dir) = std::env::var("ZW_DUMP") {
        std::fs::write(format!("{dir}/walk_main_{steps}.py"), &main).unwrap();
        std::fs::write(format!("{dir}/walk_body_{steps}.py"), &body).unwrap();
    }
    let extra = vec![
        ("ZW_OUTS", n.outputs.len().to_string()),
        ("ZW_N_ROWS", r.n_rows().to_string()),
        ("ZW_N_AUX", r.n_aux().max(1).to_string()),
        ("ZW_N_KEYS", r.n_keys().to_string()),
        ("ZW_CHECK_ROWS", r.n_rows().to_string()),
    ];
    assert!(2 * r.n_nodes() <= cap("ZK_NODES_CAP") && r.n_rows() <= cap("ZK_ROWS_CAP") && r.n_aux() <= AUX_CAP);
    // What the guest is compiled from, kept to compare across sizes: the walk's text, its placeholders aside.
    let text = format!("{}\nlog_bytecode {}", if stage == Stage::Ring { &body } else { &main }, layout.log_bytecode);
    PROGRAMS
        .lock()
        .unwrap()
        .push(((stage as usize, steps, perturb.is_some()), text.clone()));
    if stage == Stage::Ring {
        held_walk(&body);
    }
    let program = program(&main, SLOT_LOG, AUX_CAP, layout.log_bytecode, &extra);
    if std::env::var("ZW_DUMP").is_ok() {
        eprintln!("PROGRAM {steps}: {} instructions", program.code_len());
    }
    let stream = &n.stream[..n.stream.len().min(cap("ZK_STREAM_CAP"))];
    let mut hints: Vec<(String, Vec<Vec<F192>>)> = vec![
        ("stream".into(), vec![words(&padded(stream, cap("ZK_STREAM_CAP")))]),
        ("aux".into(), vec![words(&padded(&sent, AUX_CAP))]),
        ("kp".into(), vec![words(&kp)]),
        (
            "expect".into(),
            vec![words(&padded(&expect, 6 * cap("ZK_ROWS_CAP") + 2 * n.outputs.len()))],
        ),
        ("public_input".into(), {
            let (pi0, pi1) = Digest(f.public_input_bytes).halves();
            vec![words(&[pi0, pi1])]
        }),
        ("fiat_shamir_iv".into(), {
            let (iv0, iv1) = Digest(f.program.bytecode().fiat_shamir_iv()).halves();
            vec![words(&[iv0, iv1])]
        }),
    ];
    let rows = std::array::from_fn(|t| n.announced[1 + t].c0 as usize);
    for (name, entry) in aggregation::execution_placement_hints(layout.log_bytecode, layout.log_memory, rows) {
        hints.push((name.into(), vec![entry]));
    }
    if stage == Stage::Ring {
        // The fresh bytecode claim as the parent would hold it: the point the proof reached, the program's bytecode
        // evaluated there.
        let point = &n.bus.bytecode_point;
        let mut claim = point.clone();
        claim.push(layout.bytecode.evaluate(point).unwrap());
        hints.push(("bytecode_claim".into(), vec![words(&claim)]));
    }
    let execution = execute(&program, &hints, [F192::ZERO; 2]);
    if perturb.is_none() {
        assert!(execution.is_ok(), "{:?}", execution.err());
    }
    execution.is_ok()
}

#[test]
fn the_guest_bus_is_the_native_one() {
    assert!(run(Stage::Bus, None));
}

#[test]
fn the_guest_table_sumcheck_is_the_native_one() {
    assert!(run(Stage::Tables, None));
}

#[test]
fn the_guest_keccak_reduction_is_the_native_one() {
    assert!(run(Stage::Keccak, None));
}

#[test]
fn the_guest_ring_switch_is_the_native_one() {
    assert!(run(Stage::Ring, None));
}

/// One walk for every program of the fixture's bytecode log (the program enters as its IV and its bytecode claim):
/// the fixture's at 16,384 and 17,000 steps, row counts apart at the same logs; at 4,096 steps, other logs for every
/// table, another bus depth and another stack; the Keccak-heavy program, its Keccak table at a larger log and its
/// column groups in another order. Each run's walk is `guests/zk.py`'s `zk_hidden_walk`, held to its generated text,
/// so all four generate one text.
#[test]
fn the_guest_walk_is_one_program_per_bytecode_log() {
    let sizes = [FIXTURE_STEPS, 17_000, FIXTURE_STEPS / 4, KECCAK_HEAVY | (FIXTURE_STEPS / 4)];
    for steps in sizes {
        assert!(run_at(Stage::Ring, None, steps), "{steps} steps");
    }
    let programs = PROGRAMS.lock().unwrap();
    let source = |steps: usize| {
        programs
            .iter()
            .rev()
            .find(|(key, _)| *key == (Stage::Ring as usize, steps, false))
            .unwrap()
            .1
            .clone()
    };
    for steps in &sizes[1..] {
        assert!(source(FIXTURE_STEPS) == source(*steps), "{steps} steps generate another walk");
    }
}

/// The fixture padded to bytecode log 18, the hub's app size: the walk's text names the bytecode's log only as
/// BYTECODE_LOG, so the one copy in guests/zk.py serves every log.
#[test]
fn the_guest_walks_at_the_hubs_bytecode_log() {
    assert!(run_at(Stage::Ring, None, PADDED | (FIXTURE_STEPS / 4)));
}

/// The comparison bites: a changed expected row side or output fails it, the last row's included (in the Keccak
/// stage, the inputs' row, whose image is deferred), and so does a changed bytecode claim.
#[test]
fn a_changed_expectation_fails() {
    for at in [7, 6 * 115 + 1, ROWS_END - 1] {
        assert!(
            !run(Stage::Tables, Some(Expect(at))),
            "expected value {at} changed and still accepted"
        );
    }
    for k in 0..6 {
        assert!(
            !run(Stage::Keccak, Some(Expect(ROWS_END + k))),
            "the last row's word {k} back changed and still accepted"
        );
    }
}

/// The guest's `zk_transcript_iv` is `zk::execution::transcript_iv`.
#[test]
fn the_guest_transcript_iv_is_the_native_one() {
    let main = "    iv = HeapBuf(2)
    hint_witness(iv[0:2], \"iv\")
    a, b = zk_transcript_iv(iv[GEN ** 0], iv[GEN])
    public = GEN ** 0
    public[1] = a
    public[GEN] = b
    return
";
    let program = program(main, SLOT_LOG, AUX_CAP, 18, &[]);
    let iv = [7u8; 32];
    let (iv0, iv1) = Digest(iv).halves();
    let (t0, t1) = zk::execution::transcript_iv(iv).halves();
    let hints = vec![("iv".to_string(), vec![words(&[iv0, iv1])])];
    assert!(execute(&program, &hints, [zk::to_f(t0), zk::to_f(t1)]).is_ok());
    assert!(execute(&program, &hints, [zk::to_f(t0 + E::ONE), zk::to_f(t1)]).is_err());
}

/// `zk_bus_selectors` is `verify_tables`' bus placement, copied, as the aggregation guest's bytecode is pinned: every
/// line of `verify_tables` from the kappa base through each block's `eq_hi` appears in the copy in order, as the copy
/// spells it, but for the lines that belong to the plain walk alone.
#[test]
fn the_bus_selectors_are_verify_tables_own() {
    let zk = guest::ZK_SOURCE;
    let section = |source: &'static str, from: &str, start: &str, end: &str| -> Vec<&'static str> {
        let body = &source[source.find(from).unwrap()..];
        let body = &body[body.find(start).unwrap()..];
        let body = &body[..body.find(end).unwrap() + end.len()];
        body.lines()
            .filter(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
            .collect()
    };
    let start = "    kb = StackBuf(N_TABLES + 2)  # kappa_base, in the frame";
    let plain = section(
        aggregation::GUEST_SOURCE,
        "\ndef verify_tables(",
        start,
        "            block_eq_hi[b] = eq_hi",
    );
    let copy = section(zk, "\ndef zk_bus_selectors(", start, "    return");
    // The plain walk's own lines, which the copy leaves to its caller.
    let own = [
        "    pad_weight = StackBuf(N_TABLES)",
        "    zeta1 = HeapBuf(g_bus_mu)",
        "    block_eq_hi = StackBuf(N_BLOCKS)",
        "    block_index_mle = HeapBuf(N_BLOCKS)",
        "    coord_vals = StackBuf(N_COORDS)",
        "    selector_sums = StackBuf(N_GKR_SIDES)",
        "    public_eqs = StackBuf(N_GKR_SIDES)",
    ];
    let spelled = |line: &str| {
        line.replace("pad_weight[t], lead, rest = match(", "pad_t, lead, rest = match(")
            .replace(
                "block_eq_hi[b - SIDE_BLOCK_START[PULL_SIDE]]",
                "block_eq_hi[GEN ** (b - SIDE_BLOCK_START[PULL_SIDE])]",
            )
            .replace("block_eq_hi[b] = eq_hi", "block_eq_hi[GEN ** b] = eq_hi")
    };
    let mut at = 0;
    for line in plain.iter().filter(|l| !own.iter().any(|o| l.starts_with(o))) {
        let line = spelled(line);
        let found = copy[at..].iter().position(|c| *c == line);
        assert!(
            found.is_some(),
            "zk_bus_selectors lacks, in order, verify_tables' line\n{line}"
        );
        at += found.unwrap() + 1;
    }
}
