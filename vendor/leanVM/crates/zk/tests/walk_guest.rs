//! The guest's hidden walk (`guests/zk.py`, "the hidden walk") against the native recorder's, on the shared fixture's
//! zero-knowledge proof: stage by stage, every row's three sides, part and image, and the values a stage hands on.
//!
//! The full stage's guest is one program for every proof of a program of its bytecode log: every size it reads is
//! certified from the proof's announcement, and the host writes into `main` only the program's structure (which
//! tables, columns and constraint forms), the same at every size.

#[path = "../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs"]
#[allow(dead_code)]
mod fixture;
mod guest;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use fixture::chain;
use isa::Program;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// The shared fixture's program at a number of loop steps; 16,384 is the shared fixture itself.
struct Case {
    program: Program,
    public_input: [F128; 2],
    public_input_bytes: [u8; 32],
}

const FIXTURE_STEPS: usize = 16_384;

/// The fixture's program with its never-taken branch changed: the same run, sizes and public output, another
/// bytecode.
fn other_program(steps: usize) -> Program {
    let file = include_str!("../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs");
    let (_, rest) = file.split_once("r#\"").unwrap();
    let (source, _) = rest.split_once("\"#").unwrap();
    let dead = "    if tag == 0:\n        return value\n";
    assert_eq!(source.matches(dead).count(), 1);
    let source = source.replace(dead, "    if tag == 0:\n        return value * GEN\n");
    let replacements = std::collections::BTreeMap::from([("LOOP_STEPS_PLACEHOLDER".to_string(), steps.to_string())]);
    Program::from(zkdsl_compiler::compile(
        &zkdsl_compiler::parse_with_replacements(&source, &replacements).unwrap(),
    ))
}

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

fn padded_program(steps: usize) -> Program {
    let file = include_str!("../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs");
    let (_, rest) = file.split_once("r#\"").unwrap();
    let (source, _) = rest.split_once("\"#").unwrap();
    let replacements = std::collections::BTreeMap::from([("LOOP_STEPS_PLACEHOLDER".to_string(), steps.to_string())]);
    let ast = zkdsl_compiler::parse_with_replacements(source, &replacements).unwrap();
    Program::from(zkdsl_compiler::compile_at_least(&ast, PADDED_LOG as u32))
}

fn keccak_heavy_program(steps: usize) -> Program {
    let file = include_str!("../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs");
    let (_, rest) = file.split_once("r#\"").unwrap();
    let (source, _) = rest.split_once("\"#").unwrap();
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
    let replacements = std::collections::BTreeMap::from([("LOOP_STEPS_PLACEHOLDER".to_string(), steps.to_string())]);
    Program::from(zkdsl_compiler::compile(
        &zkdsl_compiler::parse_with_replacements(&source, &replacements).unwrap(),
    ))
}

/// The source each run compiled, by (stage, steps, whether perturbed).
/// A run's key: its stage, its steps, whether it was perturbed.
type RunKey = (usize, usize, bool);

static PROGRAMS: Mutex<Vec<(RunKey, String)>> = Mutex::new(Vec::new());

fn perturb_tag(tamper: Option<Tamper>) -> bool {
    tamper.is_some()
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
        Box::leak(Box::new(Case {
            public_input_bytes: lean_vm_core::cpu::public_input_bytes(&public_input),
            program,
            public_input,
        }))
    })
}
use guest::{program_zk_for, words};
use lean_vm_core::cpu::execute;
use lean_vm_core::keccak::SLOT_LOG as QKECCAK_SLOT_LOG;
use primitives::field::F128;
use rand::{Rng, SeedableRng, rngs::StdRng};
use verifier::bus::{BusLayout, N_TREES, bus_layout, framework_log_rows};
use verifier::hash::STATE_LANES;
use verifier::layout::{BUS_BITS, Layout, SEP_BYTECODE, SEP_MEM, SEP_STATE};
use verifier::layout::{
    BYTECODE_FINAL_COUNTERS, BusBlock, GLOBAL_COLUMN_BASES, KECCAK_OUT, MEMORY_0, MEMORY_1, MEMORY_FINAL_COUNTERS,
    N_TABLES, OP_KECCAK, QKECCAK,
};
use verifier::ring_switch::{RING_MAP_WIDTH, frobenius_8};
use verifier::{Digest, E, OOD_GRINDING_BITS, Transcript, grinding_bits};
use zk::keys::KEY_SLOT;
use zk::ops::{Ops, Plain};
use zk::record::{Record, Recorder, Value};

fn lit(e: E) -> String {
    zkdsl_compiler::f128_literal(e)
}

/// How far a test walks.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Bus,
    Tables,
    Keccak,
    Ring,
    Full,
}

/// A perturbation: an expected value (stages up to the ring switch), or the full stage's proof, a stream scalar counted
/// back from its end, a level-0 path's leaf or bottom sibling.
#[derive(Clone, Copy)]
enum Tamper {
    Expect(usize),
    Stream(usize),
    Leaf(usize),
    Sibling(usize),
    /// The announcement's `k`-th word changed, the proof otherwise honest.
    Announce(usize),
    /// A proof of [`other_program`] under this program's IV: honest everywhere but the bytecode claim.
    OtherProgram,
    /// The parent's copy of the fresh bytecode claim, its `k`-th word changed: the point, then the value.
    Claim(usize),
    /// The walk's `k`-th auxiliary hint changed, the proof honest.
    Aux(usize),
    /// The `k`-th hidden scalar padded by a key other than the committed one (`prove_zk_lying`).
    Lie(usize),
    /// The prover's `k`-th grind of nonzero bits sends a failing nonce, all else honest.
    Grind(usize),
    /// The zero-knowledge stack's advice, whether the data fits its plain stack's size, negated.
    StackAdvice,
}

/// A constant of `guests/zk.py`: the walk's caps, the layout's fixed counts.
fn cap(name: &str) -> usize {
    guest::zk_constant(name)
}

/// The full stage's `main`: the program's IV and the public input hinted, as a node's statement carries them, the walk,
/// and the claim it leaves met by the host's evaluation of the bytecode.
const FULL_MAIN: &str = "    fsiv = HeapBuf(2)
    hint_witness(fsiv[0:2], \"fiat_shamir_iv\")
    pib = HeapBuf(2)
    hint_witness(pib[0:2], \"public_input\")
    claim = HeapBuf(const(BYTECODE_VARS + 1))
    zk_verify_execution(fsiv, pib, claim)
    expected = HeapBuf(const(BYTECODE_VARS + 1))
    hint_witness(expected[0:BYTECODE_VARS + 1], \"bytecode_claim\")
    for k in unroll(0, BYTECODE_VARS + 1):
        assert claim[GEN ** k] == expected[GEN ** k]
    return
";

/// The markers around `zk_verify_execution` in `guests/zk.py`.
const WALK_BEGIN: &str =
    "# ---- zk_verify_execution: written by crates/zk/tests/walk_guest.rs (ZW_BLESS=1), held to it ----\n";
const WALK_END: &str = "# ---- end of zk_verify_execution ----\n";

/// Holds `guests/zk.py`'s `zk_verify_execution` to the full stage's generated walk, `body`: the generator is the
/// walk's spec, the guest file its deployed form. With `ZW_BLESS` set, rewrites the file's copy and stops the run.
fn held_walk(body: &str) {
    let block = format!("{WALK_BEGIN}def zk_verify_execution(fsiv, pib, claim):\n{body}{WALK_END}");
    let (before, rest) = guest::ZK_SOURCE
        .split_once(WALK_BEGIN)
        .unwrap_or((guest::ZK_SOURCE, ""));
    let after = rest.split_once(WALK_END).map_or("", |(_, after)| after);
    if guest::ZK_SOURCE.contains(&block) {
        return;
    }
    if std::env::var("ZW_BLESS").is_ok() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../guests/zk.py");
        let before = if rest.is_empty() {
            format!("{}\n\n", before.trim_end())
        } else {
            before.to_string()
        };
        std::fs::write(path, format!("{before}{block}{after}")).unwrap();
        panic!("guests/zk.py's zk_verify_execution rewritten: rebuild and rerun");
    }
    panic!("guests/zk.py's zk_verify_execution is not the generated walk: rerun with ZW_BLESS=1 to rewrite it");
}

/// `values` then zeros, to `len`.
fn padded(values: &[E], len: usize) -> Vec<E> {
    let mut out = values.to_vec();
    out.resize(len, E::ZERO);
    out
}

/// What the full stage reads past the hidden section: the outer proof's and the opening's.
struct Rest {
    /// The opening's point claims, `(offset, point)`, in its order.
    claims: Vec<(u64, Vec<E>)>,
    sent: Vec<E>,
    openings: Vec<Vec<verifier::MerklePath>>,
}

/// The native walk to a stage's end: its layout, record, what the bus hands on, and the values the stage's end is
/// compared at.
struct Native {
    layout: Layout<'static>,
    record: Record,
    bus: zk::walk::Bus<Value>,
    outputs: Vec<Value>,
    stream: Vec<E>,
    stack_log: usize,
    rest: Option<Rest>,
    /// The layout the guest is compiled for, as announced: the stream's first words.
    announced: Vec<E>,
}

fn native(proof: &'static [u8], stage: Stage, f: &'static Case) -> Native {
    let bytecode = f.program.bytecode();
    let iv = zk::execution::transcript_iv(bytecode.fiat_shamir_iv());
    let pi = Digest(f.public_input_bytes);
    let read =
        zk::execution::verify_rest(zk::execution::record(bytecode, &f.public_input_bytes, proof, false).unwrap())
            .unwrap();
    let stream = read.scalars.clone();
    let mut plain = Plain {
        transcript: Transcript::new(proof, iv, pi, false),
    };
    let (layout, _) = zk::walk::announced(&mut plain, bytecode).unwrap();
    let (data_log, _) = zk::execution::data_layout(layout.stack_lanes, layout.stack_log);
    let mut o = Recorder::new(plain.transcript);
    let commitment = zk::opening::read_commitment(&mut o, data_log).unwrap();
    o.set_hidden(true);
    let bus = zk::walk::bus(&mut o, &layout).unwrap();
    let mut outputs = bus.totals.clone();
    if stage >= Stage::Tables {
        let n_constraints: usize = layout.tables.iter().map(|t| t.n_constraints()).sum();
        let n_powers = n_constraints + N_TREES;
        o.grind_check(grinding_bits(n_powers as u128 - 1)).unwrap();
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
            let openings = zk::walk::keccak(
                &mut o,
                layout.keccak,
                point,
                &values[KECCAK_OUT..KECCAK_OUT + STATE_LANES],
            )
            .unwrap();
            outputs = vec![openings.outputs.unwrap().1];
            outputs.extend(openings.inputs.1.iter().copied());
            if stage >= Stage::Ring {
                let (target, _) = zk::walk::ring_switch(&mut o, &openings.inputs.1).unwrap();
                outputs = vec![target];
            }
        }
    }
    let (record, _) = o.finish();
    if stage == Stage::Ring {
        // The ring switch ends the hidden section: the record is the whole execution's.
        let whole = zk::execution::record(bytecode, &f.public_input_bytes, proof, false)
            .unwrap()
            .record;
        assert_eq!(
            (record.n_keys(), record.n_aux(), record.n_nodes(), record.n_rows()),
            (whole.n_keys(), whole.n_aux(), whole.n_nodes(), whole.n_rows())
        );
    }
    let rest = (stage == Stage::Full).then(|| {
        let mut hidden = zk::execution::record(bytecode, &f.public_input_bytes, proof, false).unwrap();
        let (_, sent, _) = zk::outer::read_claims(&mut hidden.transcript, &hidden.record).unwrap();
        Rest {
            claims: hidden.claims.iter().map(|(o, p, _)| (*o, p.clone())).collect(),
            sent: sent.clone(),
            openings: read.openings.clone(),
        }
    });
    Native {
        layout,
        record,
        bus,
        outputs,
        stream,
        stack_log: commitment.stack_log,
        rest,
        announced: read.scalars[..2 + N_TABLES].to_vec(),
    }
}

/// `main` to a stage's end, and its comparison against `expect`: the rows' sides, then the stage's outputs, whose
/// pairs the guest left in `outs`.
fn walk_main(n: &Native, stage: Stage) -> String {
    let layout = &n.layout;
    let fw = framework_log_rows(layout.log_memory, layout.log_bytecode);
    let sides = [
        (bus_layout(&fw, &layout.push), &layout.push),
        (bus_layout(&fw, &layout.pull), &layout.pull),
        (bus_layout(&[], &layout.count), &layout.count),
    ];
    let mut m = String::new();
    let w = &mut m;
    writeln!(w, "    stream = HeapBuf(ZK_STREAM_CAP)").unwrap();
    writeln!(w, "    auxc = HeapBuf(ZK_AUX_CAP)").unwrap();
    writeln!(w, "    tape = HeapBuf(const(ZK_NODES_CAP * ZK_NODE_CELLS))").unwrap();
    writeln!(w, "    rows = HeapBuf(const(ZK_ROWS_CAP * ZK_ROW_CELLS))").unwrap();
    writeln!(w, "    leaves = HeapBuf(6)").unwrap();
    writeln!(w, "    oodz = HeapBuf(MAX_STACK_LOG)").unwrap();
    writeln!(w, "    oodv = HeapBuf(1)").unwrap();
    writeln!(w, "    head = HeapBuf(10)").unwrap();
    writeln!(w, "    wts = HeapBuf(17)").unwrap();
    writeln!(w, "    mm = HeapBuf(7)").unwrap();
    writeln!(w, "    bcr = HeapBuf(2)").unwrap();
    writeln!(w, "    slot = HeapBuf({BUS_BITS})").unwrap();
    writeln!(w, "    img = HeapBuf(const(ZK_NODE0 + ZK_NODES_CAP))").unwrap();
    writeln!(w, "    outs = HeapBuf(const(2 * ZW_OUTS))").unwrap();
    writeln!(w, "    xp = HeapBuf(ZK_POWERS)").unwrap();
    writeln!(w, "    chs = HeapBuf(SIZE_BITS)").unwrap();
    writeln!(w, "    cols = HeapBuf(ZK_COLS)").unwrap();
    writeln!(w, "    chi = HeapBuf(SIZE_BITS)").unwrap();
    writeln!(w, "    zcp = HeapBuf(const(SIZE_BITS + 1))").unwrap();
    writeln!(w, "    zpe = HeapBuf(const(SIZE_BITS + 1))").unwrap();
    writeln!(w, "    z_vals = HeapBuf(const(2 * QKECCAK_VARS_CAP))").unwrap();
    writeln!(w, "    slices = HeapBuf(64)").unwrap();
    writeln!(w, "    kdef = HeapBuf(4)").unwrap();
    writeln!(w, "    mapc = HeapBuf(16)").unwrap();
    writeln!(w, "    zpows = HeapBuf(512)").unwrap();
    writeln!(w, "    g_squares = exponent_tables()").unwrap();
    writeln!(w, "    tabs = g_squares * GEN ** WIN_TAB_AT").unwrap();
    writeln!(w, "    hint_witness(stream[0:ZK_STREAM_CAP], \"stream\")").unwrap();
    writeln!(w, "    hint_witness(auxc[0:ZK_AUX_CAP], \"aux\")").unwrap();
    // The partial stages compare their ends against the host's (`expect`, under the key point `kp`); the full stage
    // checks itself to the end and reads neither.
    if stage != Stage::Full {
        writeln!(w, "    kp = HeapBuf(const(ZK_SLOT_LOG + 1))").unwrap();
        writeln!(w, "    expect = HeapBuf(const(ZK_ROWS_CAP * 6 + 2 * ZW_OUTS))").unwrap();
        writeln!(w, "    hint_witness(kp[0:ZK_SLOT_LOG + 1], \"kp\")").unwrap();
        writeln!(
            w,
            "    hint_witness(expect[0:ZK_ROWS_CAP * 6 + 2 * ZW_OUTS], \"expect\")"
        )
        .unwrap();
    }
    // The zero-knowledge IV, derived from the program's (which rides a node's statement), seeds the sponge.
    if stage != Stage::Full {
        writeln!(w, "    fsiv = HeapBuf(2)").unwrap();
        writeln!(w, "    hint_witness(fsiv[0:2], \"fiat_shamir_iv\")").unwrap();
    }
    writeln!(w, "    iv0, iv1 = zk_transcript_iv(fsiv[GEN ** 0], fsiv[GEN])").unwrap();
    // The statement's public input, as a node's statement carries it.
    if stage != Stage::Full {
        writeln!(w, "    pib = HeapBuf(2)").unwrap();
        writeln!(w, "    hint_witness(pib[0:2], \"public_input\")").unwrap();
    }
    writeln!(w, "    pi0 = pib[GEN ** 0]").unwrap();
    writeln!(w, "    pi1 = pib[GEN]").unwrap();
    writeln!(w, "    sp = StackBuf(KECCAK_STATE)").unwrap();
    writeln!(
        w,
        "    keccak([iv0, iv1], [pi0, pi1], sp, tail=[DS_SEED, 0, 0, 0], len=68)"
    )
    .unwrap();
    // The announced sizes, the root, the OOD sample; the OOD value and the bus's grind; the weights and beta.
    writeln!(w, "    z0, pw, f0, f1, f2, f3, f4, cursor = opening_message(sp[0], sp[1], sp[2], sp[3], sp[4], stream, head, 10, 1)").unwrap();
    // The announcement certified as verify_sub certifies it: the memory's log in its range, the rate's selector, the
    // tables' logs hinted (certified with the padding weights), the bus depth computed from push's blocks.
    writeln!(w, "    g_log_mem = g_power_of_word(head[GEN ** 0])").unwrap();
    writeln!(w, "    assert log(g_log_mem) < MAX_LOG_MEM + 1").unwrap();
    writeln!(w, "    assert log(g_log_mem / GEN ** MIN_LOG_MEM) < COUNT_BITS").unwrap();
    writeln!(w, "    rate_sel = g_power_of_word(head[GEN ** {}]) / GEN", 1 + N_TABLES).unwrap();
    writeln!(w, "    assert log(rate_sel) < LIG_N_RATES").unwrap();
    writeln!(w, "    dims = HeapBuf(const(N_TABLES + 1))").unwrap();
    writeln!(w, "    dims[GEN ** 0] = g_log_mem").unwrap();
    writeln!(w, "    hint_witness(dims[1:1 + N_TABLES], \"table_logs\")").unwrap();
    writeln!(w, "    trows = HeapBuf(N_TABLES)").unwrap();
    writeln!(w, "    kbs = StackBuf(N_TABLES + 2)").unwrap();
    writeln!(w, "    kbs[0] = 1").unwrap();
    writeln!(w, "    for t in unroll(0, N_TABLES + 1):").unwrap();
    writeln!(w, "        kbs[1 + t] = dims[GEN ** t]").unwrap();
    writeln!(w, "    for t in unroll(0, N_TABLES):").unwrap();
    writeln!(w, "        trows[GEN ** t] = head[GEN ** (1 + t)]").unwrap();
    writeln!(w, "    push_total = GEN ** 0").unwrap();
    writeln!(
        w,
        "    for b in unroll(SIDE_BLOCK_START[PUSH_SIDE], SIDE_BLOCK_START[PUSH_SIDE + 1]):"
    )
    .unwrap();
    writeln!(
        w,
        "        push_total *= g_squares[kbs[BLOCK_KAPPA_SRC[b]] * GEN ** BLOCK_KAPPA_ADJ[b]]"
    )
    .unwrap();
    writeln!(
        w,
        "    g_bus_mu = log2_ceil_in_the_exponent(push_total, g_squares, 0, SIZE_BITS)"
    )
    .unwrap();
    // The columns' placement, certified as verify_sub certifies it; the plain stack's log, then the zero-knowledge one.
    writeln!(w, "    kbase = HeapBuf(N_TABLES + 2)").unwrap();
    writeln!(w, "    for i in unroll(0, N_TABLES + 2):").unwrap();
    writeln!(w, "        kbase[GEN ** i] = kbs[i]").unwrap();
    writeln!(w, "    g_total, col_offsets = certify_placement(kbase, g_squares)").unwrap();
    writeln!(
        w,
        "    gmv = log2_ceil_in_the_exponent(g_total, g_squares, PCS_MIN_MU, SIZE_BITS)"
    )
    .unwrap();
    writeln!(w, "    g_sl = zk_stack_log(g_total, gmv, g_squares)").unwrap();
    writeln!(w, "    size_sel = g_sl * INV_GEN ** LIG_MIN_LOG_SIZE").unwrap();
    writeln!(w, "    assert log(size_sel) < LIG_N_LOG_SIZES").unwrap();
    writeln!(w, "    grind_check(pw, tabs, {OOD_GRINDING_BITS})").unwrap();
    writeln!(
        w,
        "    f0, f1, f2, f3, f4 = match(log(size_sel), range(0, LIG_N_LOG_SIZES), lambda s: squeeze_point_from(f0, f1, f2, f3, f4, z0, oodz, LIG_MIN_LOG_SIZE + s))"
    )
    .unwrap();
    writeln!(
        w,
        "    w0, pw, f0, f1, f2, f3, f4, cursor = opening_message(f0, f1, f2, f3, f4, cursor, oodv, 1, 1)"
    )
    .unwrap();
    writeln!(w, "    bus_grind = g_bus_mu * INV_GEN ** BUS_MIN_MU").unwrap();
    writeln!(w, "    assert log(bus_grind) < BUS_GRIND_ARMS").unwrap();
    writeln!(
        w,
        "    done = match(log(bus_grind), range(0, BUS_GRIND_ARMS), lambda d: bus_grind_check(pw, tabs, d))"
    )
    .unwrap();
    writeln!(
        w,
        "    f0, f1, f2, f3, f4 = squeeze_point_from(f0, f1, f2, f3, f4, w0, wts, 17)"
    )
    .unwrap();
    writeln!(w, "    beta = wts[GEN ** 16]").unwrap();
    writeln!(w, "    nn = GEN ** 0").unwrap();
    writeln!(w, "    nr = GEN ** 0").unwrap();
    writeln!(w, "    na = GEN ** 0").unwrap();
    writeln!(w, "    nk = GEN ** 0").unwrap();
    writeln!(w, "    zero = GEN ** ZK_ZERO").unwrap();
    writeln!(w, "    f0, f1, f2, f3, f4, cursor, nn, nr, na, nk, cnt_c, cnt_r, bp = zk_gkr(f0, f1, f2, f3, f4, cursor, tape, nn, rows, nr, auxc, na, nk, leaves, tabs, g_bus_mu)").unwrap();
    // The count root is nonzero: its inverse, an auxiliary value.
    writeln!(
        w,
        "    nr = zk_row(rows, nr, cnt_c, cnt_r, auxc[na], GEN ** ZK_AUX0 * na, 1, zero)"
    )
    .unwrap();
    writeln!(w, "    na = na * GEN").unwrap();
    // The memory's two values and both final counters, hidden; the bytecode's share and its sumcheck, clear.
    writeln!(w, "    km = GEN ** ZK_KEY_SLOT * nk").unwrap();
    writeln!(w, "    nk = nk * GEN ** 4").unwrap();
    writeln!(
        w,
        "    x, f0, f1, f2, f3, f4, cursor = zk_msg(f0, f1, f2, f3, f4, cursor, mm, 7, ZK_GB[2], tabs)"
    )
    .unwrap();
    writeln!(w, "    share = mm[GEN ** 4]").unwrap();
    writeln!(w, "    slot[GEN ** 0] = x").unwrap();
    writeln!(
        w,
        "    bc = mm[GEN ** 5] + x * (share + mm[GEN ** 6] + x * mm[GEN ** 6])"
    )
    .unwrap();
    for i in 1..BUS_BITS {
        writeln!(
            w,
            "    x, f0, f1, f2, f3, f4, cursor = zk_msg(f0, f1, f2, f3, f4, cursor, bcr, 2, ZK_GB[2], tabs)"
        )
        .unwrap();
        writeln!(w, "    slot[GEN ** {i}] = x").unwrap();
        writeln!(w, "    bc = bcr[GEN ** 0] + x * (bc + bcr[GEN] + x * bcr[GEN])").unwrap();
        writeln!(w, "    bcr = HeapBuf(2)").unwrap();
    }
    let n_constraints: usize = layout.tables.iter().map(|t| t.n_constraints()).sum();
    let n_powers = n_constraints + N_TREES;
    writeln!(w, "    bcvb = HeapBuf(1)").unwrap();
    writeln!(
        w,
        "    xi, f0, f1, f2, f3, f4, cursor = zk_msg(f0, f1, f2, f3, f4, cursor, bcvb, 1, {}, tabs)",
        grinding_bits(n_powers as u128 - 1)
    )
    .unwrap();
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
    // The frameworks: state, memory and bytecode tuples, fingerprinted.
    writeln!(
        w,
        "    midx = match(log(g_log_mem), range(0, SIZE_BITS), lambda k: zk_index_mle(bp, k))"
    )
    .unwrap();
    writeln!(w, "    bidx = zk_index_mle(bp, BYTECODE_LOG)").unwrap();
    let (sep_s, sep_m, sep_b) = (lit(SEP_STATE), lit(SEP_MEM), lit(SEP_BYTECODE));
    let final_pc = "GEN ** const(2 ** BYTECODE_LOG - 1)";
    writeln!(w, "    m0 = mm[GEN ** 0]").unwrap();
    writeln!(w, "    m1 = mm[GEN ** 1]").unwrap();
    writeln!(w, "    mf = mm[GEN ** 2]").unwrap();
    writeln!(w, "    bf = mm[GEN ** 3]").unwrap();
    writeln!(w, "    w0 = wts[GEN ** 0]").unwrap();
    writeln!(w, "    w1 = wts[GEN ** 1]").unwrap();
    writeln!(w, "    w2 = wts[GEN ** 2]").unwrap();
    writeln!(w, "    w3 = wts[GEN ** 3]").unwrap();
    writeln!(w, "    w4 = wts[GEN ** 4]").unwrap();
    writeln!(w, "    fc0 = w0 * {sep_s} + w1 + w2").unwrap();
    writeln!(w, "    fc1 = w0 * {sep_m} + w1 * midx + w2 + w3 * m0 + w4 * m1").unwrap();
    writeln!(w, "    fr1, nn = zk_node(tape, nn, w3, km, w4, km * GEN)").unwrap();
    writeln!(w, "    fc2 = w0 * {sep_b} + w1 * bidx + w2 + share").unwrap();
    writeln!(w, "    gc0 = w0 * {sep_s} + w1 * {final_pc} + w2").unwrap();
    writeln!(w, "    gc1 = w0 * {sep_m} + w1 * midx + w2 * mf + w3 * m0 + w4 * m1").unwrap();
    writeln!(w, "    gr1a, nn = zk_node(tape, nn, w2, km * GEN ** 2, w3, km)").unwrap();
    writeln!(w, "    gr1, nn = zk_node(tape, nn, 1, gr1a, w4, km * GEN)").unwrap();
    writeln!(w, "    gc2 = w0 * {sep_b} + w1 * bidx + w2 * bf + share").unwrap();
    writeln!(w, "    gr2, nn = zk_node(tape, nn, w2, km * GEN ** 3, 0, zero)").unwrap();
    // The bus's placement as verify_sub and verify_tables certify it: the memory's log from the announcement, the
    // tables' logs hinted, the bus depth computed from push's blocks, then every selector and padding weight.
    writeln!(w, "    zeta1 = HeapBuf(SIZE_BITS)").unwrap();
    writeln!(w, "    beh = HeapBuf(N_BLOCKS)").unwrap();
    writeln!(w, "    pwt = HeapBuf(N_TABLES)").unwrap();
    writeln!(w, "    bsums = HeapBuf(const(2 * N_GKR_SIDES))").unwrap();
    writeln!(
        w,
        "    zk_bus_selectors(bp, zeta1, g_bus_mu, dims, trows, g_squares, beh, pwt, bsums)"
    )
    .unwrap();
    // Each side's total: its tree's leaf value, its framework's tuples and the padding rows' ones.
    writeln!(w, "    totals = HeapBuf(6)").unwrap();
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
    }
    if stage == Stage::Full {
        full_section(w, n);
        writeln!(w, "    return").unwrap();
        return m;
    }
    // The images at the key point, then every row and output against the native's.
    writeln!(w, "    zk_slot_images(img, kp, GEN ** const(2 ** ZK_SLOT_HI))").unwrap();
    writeln!(w, "    zk_aux_images(img, nk, na)").unwrap();
    if stage >= Stage::Keccak {
        writeln!(w, "    zk_keccak_defer(img, kdef)").unwrap();
    }
    writeln!(w, "    zk_forward(img, tape, nn)").unwrap();
    writeln!(w, "    assert nr == GEN ** ZW_N_ROWS").unwrap();
    writeln!(w, "    assert na == GEN ** ZW_N_AUX").unwrap();
    writeln!(w, "    assert nk == GEN ** ZW_N_KEYS").unwrap();
    writeln!(w, "    for xr in mul_range(1, GEN ** ZW_CHECK_ROWS):").unwrap();
    writeln!(w, "        rec = rows * xr ** ZK_ROW_CELLS").unwrap();
    writeln!(w, "        ex = expect * xr ** 6").unwrap();
    writeln!(w, "        for k in unroll(0, 3):").unwrap();
    writeln!(w, "            assert rec[GEN ** (2 * k)] == ex[GEN ** (2 * k)]").unwrap();
    writeln!(
        w,
        "            assert img[rec[GEN ** (2 * k + 1)]] == ex[GEN ** (2 * k + 1)]"
    )
    .unwrap();
    writeln!(w, "    ex = expect * GEN ** (ZW_N_ROWS * 6)").unwrap();
    writeln!(w, "    for k in unroll(0, ZW_OUTS):").unwrap();
    writeln!(w, "        assert outs[GEN ** (2 * k)] == ex[GEN ** (2 * k)]").unwrap();
    writeln!(
        w,
        "        assert img[outs[GEN ** (2 * k + 1)]] == ex[GEN ** (2 * k + 1)]"
    )
    .unwrap();
    writeln!(w, "    return").unwrap();
    m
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
    writeln!(w, "        tau_g = kbs[2 + t]").unwrap();
    writeln!(w, "        assert log(g_zc_n / tau_g) < COUNT_BITS").unwrap();
    writeln!(w, "        zc_is_a_tau *= g_zc_n + tau_g").unwrap();
    writeln!(w, "    assert zc_is_a_tau == 0").unwrap();
    writeln!(w, "    assert log(g_bus_mu / g_zc_n) < COUNT_BITS").unwrap();
    writeln!(w, "    f0, f1, f2, f3, f4, cursor, nn, nk, clc, clr = zk_sumcheck(f0, f1, f2, f3, f4, cursor, tape, nn, nk, tgc, tgr, chs, tabs, 4, g_zc_n)").unwrap();
    // A table of log tau sits out the first n - tau rounds: its weight is their challenges' product, then eq against
    // the bus's point over its own tau coordinates (verify_tables' cprod and peq); chi takes the challenges reversed.
    writeln!(w, "    zcp[GEN ** 0] = 1").unwrap();
    writeln!(w, "    for xk in mul_range(1, g_zc_n):").unwrap();
    writeln!(w, "        zcp[xk * GEN] = zcp[xk] * chs[xk]").unwrap();
    writeln!(w, "    eq_prefix_chain_rev(zpe, chi, chs, zeta1, g_zc_n)").unwrap();
    writeln!(
        w,
        "    pubc, f0, f1, f2, f3, f4, cursor = zk_msg(f0, f1, f2, f3, f4, cursor, cols, {width}, 0, tabs)"
    )
    .unwrap();
    writeln!(w, "    kc = GEN ** ZK_KEY_SLOT * nk").unwrap();
    writeln!(w, "    nk = nk * GEN ** {width}").unwrap();
    writeln!(w, "    tmc = 0").unwrap();
    writeln!(w, "    tmr = zero").unwrap();
    let mut off = 0;
    let mut cursor = 0;
    for (t, table) in layout.tables.iter().enumerate() {
        writeln!(w, "    tau_g = kbs[{}]", 2 + t).unwrap();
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

/// The Keccak reduction (`walk::keccak`), from the Keccak table's point and output lanes.
fn keccak_section(w: &mut String, n: &Native) {
    let layout = &n.layout;
    let off: usize = layout.tables[..OP_KECCAK].iter().map(|t| t.width()).sum::<usize>() + KECCAK_OUT;
    writeln!(w, "    f0, f1, f2, f3, f4, cursor, nn, nr, na, nk, km0, word_c, word_r = zk_keccak(f0, f1, f2, f3, f4, cursor, tape, nn, rows, nr, auxc, na, nk, chi, cols * GEN ** {off}, kc * GEN ** {off}, z_vals, slices, kdef, tabs, kbs[2 + TABLE_KECCAK])").unwrap();
    if n.outputs.len() == 65 {
        writeln!(w, "    outs[GEN ** 0] = word_c").unwrap();
        writeln!(w, "    outs[GEN ** 1] = word_r").unwrap();
        writeln!(w, "    ks = kdef[GEN ** 3]").unwrap();
        writeln!(w, "    for z in unroll(0, 64):").unwrap();
        writeln!(w, "        outs[GEN ** (2 + 2 * z)] = slices[GEN ** z]").unwrap();
        writeln!(w, "        outs[GEN ** (3 + 2 * z)] = ks * GEN ** z").unwrap();
    }
}

/// The ring switch (`walk::ring_switch`): its challenges after the slices' grind, then the target.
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
    writeln!(w, "    f0, f1, f2, f3, f4, nn, nr, na, rt_c, rt_r = zk_ring_switch(f0, f1, f2, f3, f4, km0, tape, nn, rows, nr, auxc, na, slices, kdef[GEN ** 3], mapc, zpows)").unwrap();
    writeln!(w, "    outs[GEN ** 0] = rt_c").unwrap();
    writeln!(w, "    outs[GEN ** 1] = rt_r").unwrap();
}

/// The outer proof and the single opening (`execution::verify_rest`): the auxiliary values, bound to the hints the
/// walk took; the Spartan and lambda; the opening's grinds, zeta, gamma, the mask's sum and its lambda; then
/// `open_stacked` and the terminal weight over every claim, the key region's from the forward pass at the opening's
/// point.
fn full_section(w: &mut String, n: &Native) {
    let layout = &n.layout;
    let rest = n.rest.as_ref().unwrap();
    // The opening's claims, rebuilt in walk::body's order: (offset, point buffer and start, its length, part, reference).
    let mut claims: Vec<(u64, String, usize, String, Option<String>, usize)> = Vec::new();
    let mut push = |column: usize, point: String, len: usize, c: String, r: Option<String>| {
        if let Some(p) = layout.placements[column] {
            assert_eq!(p.variables, len);
            claims.push((p.index, point, len, c, r, column));
        }
    };
    let bus_values = [
        ("m0", "km"),
        ("m1", "km * GEN"),
        ("mf", "km * GEN ** 2"),
        ("bf", "km * GEN ** 3"),
    ];
    let bus_columns = [MEMORY_0, MEMORY_1, MEMORY_FINAL_COUNTERS, BYTECODE_FINAL_COUNTERS];
    for (k, (&column, (c, r))) in bus_columns.iter().zip(bus_values).enumerate() {
        let len = if k == 3 { layout.log_bytecode } else { layout.log_memory };
        push(column, "bp".into(), len, c.into(), Some(r.into()));
    }
    let mut off = 0;
    for (t, (table, &height)) in layout.tables.iter().zip(&layout.table_log_heights).enumerate() {
        for local in 0..table.width() {
            push(
                GLOBAL_COLUMN_BASES[t] + local,
                "chi".into(),
                height,
                format!("cols[GEN ** {}]", off + local),
                Some(format!("kc * GEN ** {}", off + local)),
            );
        }
        off += table.width();
    }
    let memory_vars = layout.placements[MEMORY_0].unwrap().variables;
    // The public input's limbs, bound by split_limbs: memory column 0 claims the low limbs' line, column 1 the high.
    for (column, (low, high)) in [MEMORY_0, MEMORY_1]
        .into_iter()
        .zip([("plo0", "plo1"), ("phi0", "phi1")])
    {
        push(
            column,
            "pubp".into(),
            memory_vars,
            format!("({low} + pubc * ({low} + {high}))"),
            None,
        );
    }
    let tau = layout.table_log_heights[OP_KECCAK];
    push(
        QKECCAK,
        "z_vals".into(),
        tau + QKECCAK_SLOT_LOG,
        "word_c".into(),
        Some("word_r".into()),
    );
    assert_eq!(
        claims.iter().map(|c| (c.0, c.2)).collect::<Vec<_>>(),
        rest.claims.iter().map(|(o, p)| (*o, p.len())).collect::<Vec<_>>(),
        "the claims rebuilt in the opening's order"
    );
    let ncl = claims.len();
    writeln!(w, "    plo0, phi0 = split_limbs(pi0)").unwrap();
    writeln!(w, "    plo1, phi1 = split_limbs(pi1)").unwrap();
    // The outer proof.
    // The outer proof: the auxiliary values bound to the walk's hints, then the Spartan, at the record's sizes as
    // the walk's counters certify them.
    writeln!(w, "    f0, f1, f2, f3, f4, cursor, rows_value, ogamma, omask, opt, lr_g = zk_outer_dispatch(f0, f1, f2, f3, f4, cursor, auxc, na, nr, tabs, g_squares)").unwrap();
    assert_eq!(grinding_bits(1), 0, "lambda takes no grind");
    writeln!(w, "    no_rate = StackBuf(8)").unwrap();
    writeln!(w, "    ocap = fs_cap(f0, f1, f2, f3, f4)").unwrap();
    writeln!(w, "    sp, olam = squeeze(ocap, no_rate, 0)").unwrap();
    // The single opening's messages.
    writeln!(w, "    zg = HeapBuf(const(MAX_STACK_LOG - ZK_FOLD0 + 1))").unwrap();
    writeln!(w, "    sb = HeapBuf(1)").unwrap();
    writeln!(w, "    nothing = HeapBuf(1)").unwrap();
    writeln!(w, "    first, pw, f0, f1, f2, f3, f4, cursor = opening_message(sp[0], sp[1], sp[2], sp[3], sp[4], cursor, nothing, 0, 1)").unwrap();
    writeln!(w, "    grind_check(pw, tabs, BATCH_GRIND_BITS)").unwrap();
    writeln!(
        w,
        "    f0, f1, f2, f3, f4 = match(log(size_sel), range(0, LIG_N_LOG_SIZES), lambda s: squeeze_point_from(f0, f1, f2, f3, f4, first, zg, LIG_MIN_LOG_SIZE + s - ZK_FOLD0 + 1))"
    )
    .unwrap();
    writeln!(
        w,
        "    lamo, pw, f0, f1, f2, f3, f4, cursor = opening_message(f0, f1, f2, f3, f4, cursor, sb, 1, 1)"
    )
    .unwrap();
    writeln!(w, "    grind_check(pw, tabs, BATCH_GRIND_BITS)").unwrap();
    writeln!(w, "    lp = HeapBuf({})", ncl + 4).unwrap();
    writeln!(w, "    lp[GEN ** 0] = 1").unwrap();
    for k in 1..ncl + 4 {
        writeln!(w, "    lp[GEN ** {k}] = lp[GEN ** {}] * lamo", k - 1).unwrap();
    }
    writeln!(w, "    eqbuf = HeapBuf(const(2 ** (ZK_LR_MIN + ZK_LR_ARMS)))").unwrap();
    writeln!(w, "    eqr = zk_eq_table(opt, eqbuf, lr_g, g_squares)").unwrap();
    writeln!(w, "    scale = lp[GEN ** {}]", ncl + 2).unwrap();
    writeln!(
        w,
        "    value = scale * (rows_value + zk_rows_constant(rows, eqr, ogamma, nr) + olam * omask) + rt_c"
    )
    .unwrap();
    for (i, claim) in claims.iter().enumerate() {
        writeln!(w, "    value = value + lp[GEN ** {}] * {}", i + 1, claim.3).unwrap();
    }
    writeln!(
        w,
        "    target = value + lp[GEN ** {}] * oodv[GEN ** 0] + lp[GEN ** {}] * sb[GEN ** 0]",
        ncl + 1,
        ncl + 3
    )
    .unwrap();
    writeln!(w, "    root0 = head[GEN ** 8]").unwrap();
    writeln!(w, "    root1 = head[GEN ** 9]").unwrap();
    writeln!(w, "    g_words = g_squares[g_sl]").unwrap();
    writeln!(w, "    oclaim, point, point1, glued, yr = match(log(size_sel), range(0, LIG_N_LOG_SIZES), lambda m_idx: open_stacked(m_idx, rate_sel, f0, f1, f2, f3, f4, target, root0, root1, g_words, cursor, tabs, g_squares))").unwrap();
    // The key region's weight: the forward pass at the opening's point.
    writeln!(w, "    zk_slot_images(img, point, GEN ** const(2 ** ZK_SLOT_HI))").unwrap();
    writeln!(w, "    zk_aux_images(img, nk, na)").unwrap();
    writeln!(w, "    zk_keccak_defer(img, kdef)").unwrap();
    writeln!(w, "    zk_forward(img, tape, nn)").unwrap();
    writeln!(w, "    rows_image = zk_rows_image(rows, img, eqr, ogamma, nr)").unwrap();
    writeln!(
        w,
        "    oimg = match(log(lr_g * INV_GEN ** ZK_LR_MIN), range(0, 5), lambda c: zk_outer_image(img, eqr, ogamma, olam, opt, rows_image, nr, ZK_LR_MIN + c))"
    )
    .unwrap();
    writeln!(w, "    kw = scale * oimg + img[rt_r]").unwrap();
    for (i, claim) in claims.iter().enumerate() {
        if let Some(r) = &claim.4 {
            writeln!(w, "    kw = kw + lp[GEN ** {}] * img[{r}]", i + 1).unwrap();
        }
    }
    // The terminal weight from the certified placement: each claim's column selector moved into the data region, its low
    // eq from a prefix chain at its column's certified kappa (col_kappa_sources, so the two agree by construction).
    let sources = lean_vm_core::cpu::col_kappa_sources(layout.log_bytecode);
    let compact = |column: usize| sources[..column].iter().flatten().count();
    let kappa = |column: usize| {
        let (src, adj) = sources[column].expect("a committed column");
        // The bytecode's final counters sit at the bytecode's log above their block (col_kappa_sources).
        if column == BYTECODE_FINAL_COUNTERS {
            assert_eq!((src, adj), (0, layout.log_bytecode));
            return format!("kbs[{src}] * GEN ** BYTECODE_LOG");
        }
        format!("kbs[{src}] * GEN ** {adj}")
    };
    writeln!(w, "    zeta_chain = HeapBuf(const(SIZE_BITS + 1))").unwrap();
    writeln!(w, "    eq_prefix_chain(zeta_chain, 1, bp, point1, g_bus_mu)").unwrap();
    writeln!(w, "    chi_chain = HeapBuf(const(SIZE_BITS + 1))").unwrap();
    writeln!(w, "    eq_prefix_chain(chi_chain, 1, chi, point1, g_zc_n)").unwrap();
    writeln!(w, "    pi_chain = HeapBuf(const(SIZE_BITS + 1))").unwrap();
    writeln!(w, "    pi_chain[GEN ** 0] = 1").unwrap();
    writeln!(w, "    pi_chain[GEN ** 1] = pubc + point1[GEN ** 0]").unwrap();
    writeln!(w, "    for xk in mul_range(GEN, g_log_mem):").unwrap();
    writeln!(w, "        pi_chain[xk * GEN] = pi_chain[xk] * point1[xk]").unwrap();
    writeln!(w, "    qk_g = kbs[2 + TABLE_KECCAK] * GEN ** QKECCAK_SLOT_LOG").unwrap();
    writeln!(w, "    out_chain = HeapBuf(const(SIZE_BITS + QKECCAK_SLOT_LOG + 1))").unwrap();
    writeln!(w, "    eq_prefix_chain(out_chain, 1, z_vals, point1, qk_g)").unwrap();
    writeln!(w, "    ood_chain = HeapBuf(const(MAX_STACK_LOG + 1))").unwrap();
    writeln!(w, "    eq_prefix_chain(ood_chain, 1, oodz, point1, g_sl)").unwrap();
    writeln!(w, "    data_g = g_squares[g_sl * INV_GEN ** ZK_GROWTH_LOG]").unwrap();
    writeln!(w, "    colsel = HeapBuf(N_COMMITTED_COLS)").unwrap();
    writeln!(
        w,
        "    key_sel = zk_column_selectors(col_offsets, data_g, kbase, point, point1, g_squares, colsel)"
    )
    .unwrap();
    writeln!(w, "    c_table = HeapBuf(BASE_FIELD_BITS)").unwrap();
    writeln!(w, "    zk_c_table(mapc, c_table)").unwrap();
    writeln!(
        w,
        "    wt = colsel[GEN ** {}] * ring_switch_weight(z_vals * GEN ** QKECCAK_VARS_CAP, point1, c_table, qk_g)",
        compact(QKECCAK)
    )
    .unwrap();
    // A column riding q_keccak's spare slots: q_keccak's selector, then its slot's bits just above the table's log.
    writeln!(w, "    slot_point = point * kbs[2 + TABLE_KECCAK]").unwrap();
    writeln!(w, "    slot_point1 = point1 * kbs[2 + TABLE_KECCAK]").unwrap();
    for (i, claim) in claims.iter().enumerate() {
        let column = claim.5;
        if sources[column].is_none() {
            let slot = verifier::layout::qkeccak_slot(column).expect("a column q_keccak carries");
            let bits: Vec<String> = (0..QKECCAK_SLOT_LOG)
                .map(|k| {
                    let buffer = if (slot >> k) & 1 == 1 {
                        "slot_point"
                    } else {
                        "slot_point1"
                    };
                    format!("{buffer}[GEN ** {k}]")
                })
                .collect();
            assert_eq!(claim.1, "chi");
            writeln!(
                w,
                "    wt = wt + lp[GEN ** {}] * colsel[GEN ** {}] * {} * chi_chain[kbs[2 + TABLE_KECCAK]]",
                i + 1,
                compact(QKECCAK),
                bits.join(" * ")
            )
            .unwrap();
            continue;
        }
        let low = match claim.1.as_str() {
            "bp" => format!("zeta_chain[{}]", kappa(column)),
            "chi" => format!("chi_chain[{}]", kappa(column)),
            "pubp" => format!("pi_chain[{}]", kappa(column)),
            "z_vals" => format!("out_chain[{}]", kappa(column)),
            other => panic!("a claim's point buffer {other}"),
        };
        writeln!(
            w,
            "    wt = wt + lp[GEN ** {}] * colsel[GEN ** {}] * {low}",
            i + 1,
            compact(column)
        )
        .unwrap();
    }
    writeln!(w, "    wt = wt + lp[GEN ** {}] * ood_chain[g_sl]", ncl + 1).unwrap();
    writeln!(w, "    wt = wt + key_sel * kw").unwrap();
    writeln!(
        w,
        "    mwt = match(log(size_sel), range(0, LIG_N_LOG_SIZES), lambda s: zk_mask_weight(zg, point, point1, LIG_MIN_LOG_SIZE + s - ZK_FOLD0))"
    )
    .unwrap();
    writeln!(w, "    wt = wt + lp[GEN ** {}] * mwt", ncl + 3).unwrap();
    writeln!(w, "    assert (wt + glued) * yr == oclaim").unwrap();
    // The record fits the key commitment's slots (outer::fits_slots; its row bound is the outer dispatch's), and
    // every counter its buffer.
    writeln!(
        w,
        "    assert_small_g_power(GEN ** const(2 ** (ZK_KEY_LOG - 1) - ZK_KEY_SLOT) / (nk * na), g_squares)"
    )
    .unwrap();
    writeln!(w, "    assert_small_g_power(GEN ** ZK_AUX_CAP / na, g_squares)").unwrap();
    writeln!(w, "    assert_small_g_power(GEN ** ZK_ROWS_CAP / nr, g_squares)").unwrap();
    writeln!(w, "    assert_small_g_power(GEN ** ZK_NODES_CAP / nn, g_squares)").unwrap();
    // The fresh bytecode claim, exported as verify_sub's into `claim`, BYTECODE_VARS + 1 cells: the point, then the
    // value. A lift answers it from the program's rows; the test meets it with the bytecode evaluated by the host.
    writeln!(w, "    for k in unroll(0, BYTECODE_LOG):").unwrap();
    writeln!(w, "        claim[GEN ** k] = bp[GEN ** k]").unwrap();
    writeln!(w, "    for k in unroll(0, BYTECODE_VARS - BYTECODE_LOG):").unwrap();
    writeln!(w, "        claim[GEN ** (BYTECODE_LOG + k)] = slot[GEN ** k]").unwrap();
    writeln!(w, "    claim[GEN ** BYTECODE_VARS] = bcv").unwrap();
}

/// The guest walks to `stage`'s end; its rows and outputs must be the native walk's.
fn run(stage: Stage, perturb: Option<Tamper>) -> bool {
    run_at(stage, perturb, FIXTURE_STEPS)
}

/// [`run`] on the program at `steps` loop steps.
fn run_at(stage: Stage, perturb: Option<Tamper>, steps: usize) -> bool {
    let f = case(steps);
    let mut rng = StdRng::seed_from_u64(0x5A);
    if let Some(Tamper::Grind(k)) = perturb {
        fiat_shamir::fault::fail_grind(Some(k));
    }
    let (proof, _) = match perturb {
        Some(Tamper::OtherProgram) => {
            let iv = f.program.bytecode().fiat_shamir_iv();
            lean_vm_core::cpu::prove_zk_under_iv(&other_program(steps), &[], f.public_input, 1, &mut rng, iv)
        }
        Some(Tamper::Lie(k)) => lean_vm_core::cpu::prove_zk_lying(&f.program, &[], f.public_input, 1, &mut rng, k),
        _ => lean_vm_core::cpu::prove_zk(&f.program, &[], f.public_input, 1, &mut rng),
    }
    .unwrap();
    fiat_shamir::fault::fail_grind(None);
    if stage == Stage::Full {
        // The native verifier: the honest proof passes, a grind fault is refused at its grind.
        let checked = zk::execution::record(f.program.bytecode(), &f.public_input_bytes, &proof, true)
            .and_then(zk::execution::verify_rest);
        match perturb {
            None => assert!(checked.is_ok(), "{:?}", checked.err()),
            Some(Tamper::Grind(_)) => assert!(matches!(checked, Err(verifier::VerifierError::GrindingNonce))),
            Some(Tamper::OtherProgram) => assert!(matches!(checked, Err(verifier::VerifierError::BytecodeValue))),
            Some(Tamper::Lie(_)) => assert!(checked.is_err()),
            _ => {}
        }
    }
    let proof: &'static [u8] = proof.leak();
    let mut n = native(proof, stage, f);
    if stage == Stage::Full {
        // The full stage's perturbations tamper with the proof past the hidden section.
        match perturb {
            Some(Tamper::Stream(back)) => {
                let at = n.stream.len() - 1 - back;
                n.stream[at] += E::ONE;
            }
            Some(Tamper::Leaf(path)) => {
                let leaf = &mut n.rest.as_mut().unwrap().openings[0][path].leaf;
                let last = leaf.len() - 1;
                leaf[last] = leaf[last] + verifier::K::ONE;
            }
            Some(Tamper::Announce(k)) => n.stream[k] += E::ONE,
            Some(Tamper::Sibling(path)) => n.rest.as_mut().unwrap().openings[0][path].siblings[0][0] ^= 1,
            _ => {}
        }
    }
    let honest = perturb.is_none();
    let tamper = perturb;
    let perturb = match perturb {
        Some(Tamper::Expect(at)) if stage != Stage::Full => Some(at),
        _ => None,
    };
    assert_eq!(N_TREES, 3);
    let r = &n.record;
    let mut sent: Vec<E> = (0..r.n_aux()).map(|_| E::new(rng.random(), rng.random())).collect();
    if let Some(rest) = &n.rest {
        sent = rest.sent.clone();
        if let Some(Tamper::Aux(k)) = tamper {
            sent[k] += E::ONE;
        }
    }
    let kp: Vec<E> = (0..verifier::ZK_KEY_LOG)
        .map(|_| E::new(rng.random(), rng.random()))
        .collect();
    let n_slots = KEY_SLOT + r.n_keys() + r.n_aux();
    let slot_blocks = n_slots.div_ceil(1 << 7);
    let images = zk::outer::slot_images(&kp, slot_blocks << 7);
    let (nodes, row_pairs) = r.pairs(&sent, |i| images[KEY_SLOT + i]);
    let mut expect: Vec<E> = row_pairs
        .iter()
        .flat_map(|row| row.iter().flat_map(|&(c, i)| [c, i]))
        .collect();
    for &value in &n.outputs {
        let (c, i) = Record::pair(&nodes, value);
        expect.extend([c, i]);
    }
    if let Some(at) = perturb {
        // Past ROWS_END, counted back from the rows' end: the last row's sides, part and image.
        let at = if at >= ROWS_END {
            6 * r.n_rows() - 1 - (at - ROWS_END)
        } else {
            at % expect.len()
        };
        expect[at] += E::ONE;
    }
    let check_rows = std::env::var("ZW_CHECK_ROWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(r.n_rows());
    let layout = &n.layout;
    let n_constraints: usize = layout.tables.iter().map(|t| t.n_constraints()).sum();
    let width: usize = layout.tables.iter().map(|t| t.width()).sum();
    let main = walk_main(&n, stage);
    if std::env::var("ZW_DUMP").is_ok() {
        std::fs::write(
            format!("/tmp/claude-1000/s/114722977757/scratchpad/walk_main_{steps}.py"),
            &main,
        )
        .unwrap();
        std::fs::write("/tmp/claude-1000/s/114722977757/scratchpad/walk_main.py", &main).unwrap();
    }
    // The walk's caps and the layout's fixed counts are guests/zk.py's constants.
    // The partial stages hand on their own values, so their output count is theirs (ZW_OUTS).
    assert!(n_constraints + N_TREES == cap("ZK_POWERS") && width == cap("ZK_COLS"));
    assert!(stage != Stage::Full || n.outputs.len() == cap("ZK_OUTS"));
    let main = if stage == Stage::Full {
        main.replace("ZW_OUTS", "ZK_OUTS")
    } else {
        main
    };
    let mut extra = vec![("ZW_OUTS", n.outputs.len().to_string())];
    // The partial stages compare the walk's counts with the native record's.
    if stage != Stage::Full {
        extra.extend([
            ("ZW_N_ROWS", r.n_rows().to_string()),
            ("ZW_N_AUX", r.n_aux().max(1).to_string()),
            ("ZW_N_KEYS", r.n_keys().to_string()),
            ("ZW_CHECK_ROWS", check_rows.to_string()),
        ]);
    }
    assert!(
        n.stream.len() <= cap("ZK_STREAM_CAP")
            && 2 * r.n_nodes() <= cap("ZK_NODES_CAP")
            && r.n_rows() <= cap("ZK_ROWS_CAP")
    );
    // What the guest is compiled from, kept to compare across sizes.
    let text = format!("{main}\n{extra:?}\nlog_bytecode {}", layout.log_bytecode);
    PROGRAMS
        .lock()
        .unwrap()
        .push(((stage as usize, steps, perturb_tag(tamper)), text.clone()));
    // One compiled guest per source: a run whose source an earlier run compiled executes that run's program.
    let program: &'static Program = {
        static COMPILED: Mutex<Vec<(String, &'static Program)>> = Mutex::new(Vec::new());
        let mut compiled = COMPILED.lock().unwrap();
        match compiled.iter().find(|(source, _)| *source == text) {
            Some((_, program)) => program,
            None => {
                // The full stage's walk is guests/zk.py's zk_verify_execution, held to this text.
                let source = if stage == Stage::Full {
                    held_walk(&main);
                    FULL_MAIN.to_string()
                } else {
                    main.clone()
                };
                let program = &*Box::leak(Box::new(program_zk_for(&source, &extra, layout.log_bytecode)));
                compiled.push((text, program));
                program
            }
        }
    };
    if std::env::var("ZW_DUMP").is_ok() {
        eprintln!("PROGRAM {steps}: {} instructions", program.code_len());
        eprintln!("EXTRA {steps}: {extra:?}");
        let mut sizes: Vec<(u32, &str)> = program
            .fn_ranges
            .iter()
            .map(|(name, _, len)| (*len, name.as_str()))
            .collect();
        sizes.sort_unstable_by(|a, b| b.cmp(a));
        for (size, name) in sizes.iter().take(1000) {
            eprintln!("PROGRAM {steps}:   {size:>6} {name}");
        }
    }
    let mut hints: Vec<(String, Vec<Vec<F128>>)> = vec![
        ("stream".into(), vec![words(&padded(&n.stream, cap("ZK_STREAM_CAP")))]),
        ("aux".into(), vec![words(&padded(&sent, guest::AUX_CAP))]),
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
        if std::env::var("ZW_DUMP").is_ok() && name != "zc_tau_max" {
            let logs: Vec<u64> = entry.iter().map(|w| w.c0).collect();
            eprintln!("ARMS {steps}: {name} {logs:?}");
        }
        hints.push((name.into(), vec![entry]));
    }
    if std::env::var("ZW_DUMP").is_ok() {
        eprintln!(
            "ARMS {steps}: record rows {} (outer row log {})",
            r.n_rows(),
            (r.n_rows() + 2).next_power_of_two().trailing_zeros()
        );
    }
    // The zero-knowledge stack's advice: whether the plain stack's lanes and the key region fit its 2^m words, and if
    // not, which bound its placed words pass (zk_stack_log).
    let core = lean_vm_core::cpu::layout_of(layout.log_bytecode, layout.log_memory, rows);
    let placed: u64 = core
        .placements
        .iter()
        .filter(|p| p.n_vars != usize::MAX)
        .map(|p| 1u64 << p.n_vars)
        .sum();
    let m = layout.stack_log;
    let fits = n.stack_log - verifier::whir::HIDING_GROWTH_LOG == m;
    let past_key = placed > (1u64 << m) - (1u64 << verifier::ZK_KEY_LOG);
    let fits = fits != matches!(tamper, Some(Tamper::StackAdvice));
    let which = !fits && !past_key;
    hints.push((
        "zk_stack".into(),
        vec![words(&[
            if fits { E::ONE } else { E::ZERO },
            if which { E::ONE } else { E::ZERO },
        ])],
    ));
    if n.rest.is_some() {
        // The fresh bytecode claim as the parent would hold it: the point the proof reached, the program's bytecode
        // evaluated there.
        let point = &n.bus.bytecode_point;
        let mut claim = point.clone();
        claim.push(layout.bytecode.evaluate(point).unwrap());
        if let Some(Tamper::Claim(k)) = tamper {
            claim[k] += E::ONE;
        }
        hints.push(("bytecode_claim".into(), vec![words(&claim)]));
    }
    if let Some(rest) = &n.rest {
        // The opening's Merkle paths, level 0 queried q_0 times.
        let (config, _, depth) = aggregation::whir_levels(n.stack_log, 1).unwrap();
        let mut queries = config.queries.to_vec();
        queries[0] = verifier::zk_level0(n.stack_log, 1).unwrap().0;
        for (name, entry) in aggregation::merkle_hints(&queries, &depth, 0, &rest.openings) {
            match hints.iter_mut().find(|(n, _)| n == name) {
                Some((_, entries)) => entries.push(entry),
                None => hints.push((name.to_string(), vec![entry])),
            }
        }
    }
    let execution = execute(program, &hints, [F128::ZERO; 2]);
    if honest {
        assert!(execution.is_ok(), "{:?}", execution.err());
    }
    if let (Some(Tamper::Aux(_)), Err(e)) = (tamper, &execution) {
        // Refused where the outer proof's sent values meet the hints the walk took.
        let (block, last) = (
            guest::prelude_line("# a full block's word"),
            guest::prelude_line("# the last words'"),
        );
        let e = format!("{e:?}");
        assert!(
            e.contains(&format!("(line {block})")) || e.contains(&format!("(line {last})")),
            "{e}"
        );
    }
    if let (Some(Tamper::Claim(_)), Err(e)) = (tamper, &execution) {
        // Refused at the exported bytecode claim.
        let at = FULL_MAIN
            .lines()
            .position(|l| l.contains("assert claim[GEN ** k] == expected[GEN ** k]"))
            .unwrap();
        let line = guest::main_offset() + 1 + at;
        assert!(format!("{e:?}").contains(&format!("main (line {line})")), "{e:?}");
    }
    if let (Some(Tamper::StackAdvice), Err(e)) = (tamper, &execution) {
        // Refused where zk_stack_log checks the advice's inequality.
        assert!(format!("{e:?}").contains("site: \"assert_small_g_power"), "{e:?}");
    }
    if let (Some(Tamper::Grind(_)), Err(e)) = (tamper, &execution) {
        // Refused at a grind check, the proof's only dishonest message.
        let line = guest::prelude_line("assert_in_k(high, lane)");
        assert!(format!("{e:?}").contains(&format!("(line {line})")), "{e:?}");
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

/// The guest verifies the whole zero-knowledge execution proof: the hidden walk, the outer proof and the single
/// opening, whose terminal check takes every claim and the key region's weight from the forward pass.
#[test]
fn the_guest_verifies_a_zero_knowledge_execution_proof() {
    assert!(run(Stage::Full, None));
}

/// A second size: a quarter of the fixture's loop steps, so smaller tables and stack. The guest is generated from the
/// announced layout, and verifies this proof as it does the fixture's.
#[test]
fn the_guest_verifies_a_smaller_execution_proof() {
    assert!(run_at(Stage::Full, None, FIXTURE_STEPS / 4));
}

/// The guest refuses the fixture's proof with any one announced word changed: the memory's log, a table's row count,
/// the rate. Each is absorbed before the first grind, and its certified sizes no longer fit the proof.
#[test]
fn the_guest_refuses_a_changed_announcement() {
    for k in 0..2 + N_TABLES {
        assert!(
            !run(Stage::Full, Some(Tamper::Announce(k))),
            "announced word {k} changed and still accepted"
        );
    }
}

#[test]
fn the_guest_refuses_false_stack_advice() {
    assert!(!run(Stage::Bus, Some(Tamper::StackAdvice)));
}

/// Every grind's place: fault the k-th grind for k = 0, 1, ... until the native verifier accepts (the fault never
/// fired), and place each at the first stream index where its proof differs from the honest one. With `ZW_GUEST`
/// set, the guest must refuse each too.
#[test]
#[ignore]
fn grind_census() {
    let f = case(FIXTURE_STEPS);
    let bytecode = f.program.bytecode();
    let prove = |k: Option<usize>| {
        fiat_shamir::fault::fail_grind(k);
        let mut rng = StdRng::seed_from_u64(0x5A);
        let (proof, _) = lean_vm_core::cpu::prove_zk(&f.program, &[], f.public_input, 1, &mut rng).unwrap();
        fiat_shamir::fault::fail_grind(None);
        proof
    };
    let honest = prove(None);
    let mut hidden = zk::execution::record(bytecode, &f.public_input_bytes, &honest, false).unwrap();
    let hidden_end = hidden.transcript.scalars_read();
    zk::outer::read_claims(&mut hidden.transcript, &hidden.record).unwrap();
    let outer_end = hidden.transcript.scalars_read();
    let stream = |proof: &[u8]| {
        let hidden = zk::execution::record(bytecode, &f.public_input_bytes, proof, false).unwrap();
        zk::execution::verify_rest(hidden).unwrap().scalars
    };
    let base = stream(&honest);
    for k in 0.. {
        let proof = prove(Some(k));
        let checked =
            zk::execution::record(bytecode, &f.public_input_bytes, &proof, true).and_then(zk::execution::verify_rest);
        if checked.is_ok() {
            eprintln!("{k} grinds; hidden section ends at {hidden_end}, outer proof at {outer_end}");
            break;
        }
        assert!(matches!(checked, Err(verifier::VerifierError::GrindingNonce)));
        let at = stream(&proof).iter().zip(&base).position(|(a, b)| a != b).unwrap();
        let section = if at < hidden_end {
            "hidden"
        } else if at < outer_end {
            "outer"
        } else {
            "opening"
        };
        eprintln!("grind {k}: stream {at}, {section}");
        if std::env::var("ZW_GUEST").is_ok() {
            assert!(
                !run(Stage::Full, Some(Tamper::Grind(k))),
                "grind {k} faulted and still accepted"
            );
        }
    }
}

/// The guest exports the fresh bytecode claim: the honest runs match it with the program's bytecode evaluated at
/// the point, and a parent's copy changed in any word (the point's first and last, the value) fails at the export.
#[test]
fn the_guest_exports_the_fresh_bytecode_claim() {
    let n_point = 7 + BUS_BITS;
    for k in [0, n_point - 1, n_point] {
        assert!(
            !run(Stage::Full, Some(Tamper::Claim(k))),
            "claim word {k} changed and still accepted"
        );
    }
}

/// A proof of another program under this one's IV (the never-taken branch changed: the same run, sizes and output).
/// The native verifier refuses it at the bytecode's evaluation; with that check off, its opening refuses it too
/// (`WhirTerminal`), and so does the guest's.
#[test]
fn the_guest_refuses_another_programs_proof() {
    assert!(!run(Stage::Full, Some(Tamper::OtherProgram)));
}

/// A hidden value off by one, the transcript consistent around it: only the outer proof catches it, in the guest as
/// natively. The first hidden scalar, one mid-walk, and the last.
#[test]
fn the_guest_refuses_a_lying_hidden_value() {
    for k in [0, 1000, 2072] {
        assert!(
            !run(Stage::Full, Some(Tamper::Lie(k))),
            "hidden scalar {k} lied and still accepted"
        );
    }
}

/// The walk's auxiliary hints are bound to the values the outer proof sends: the first or the last changed is refused
/// there.
#[test]
fn the_guest_binds_the_auxiliary_hints() {
    for k in [0, 870] {
        assert!(
            !run(Stage::Full, Some(Tamper::Aux(k))),
            "auxiliary hint {k} changed and still accepted"
        );
    }
}

/// One guest for every program of the fixture's bytecode log (the program enters as its IV and its bytecode claim):
/// the fixture's at 16,384 and 17,000 steps, row counts apart at the same logs; at 4,096 steps, other logs for every
/// table, another bus depth and another stack; the Keccak-heavy program, its Keccak table at log 13 and its column
/// groups in another order. All four compile from one source (main, its placeholders, the bytecode log), so the
/// later runs execute the first run's compiled guest, and it verifies each.
#[test]
fn the_guest_is_one_program_per_bytecode_log() {
    assert!(run_at(Stage::Full, None, FIXTURE_STEPS));
    assert!(run_at(Stage::Full, None, 17_000));
    assert!(run_at(Stage::Full, None, FIXTURE_STEPS / 4));
    assert!(run_at(Stage::Full, None, KECCAK_HEAVY | FIXTURE_STEPS / 4));
    let programs = PROGRAMS.lock().unwrap();
    let source = |steps: usize| {
        programs
            .iter()
            .rev()
            .find(|(key, _)| *key == (Stage::Full as usize, steps, false))
            .unwrap()
            .1
            .clone()
    };
    for steps in [17_000, FIXTURE_STEPS / 4, KECCAK_HEAVY | FIXTURE_STEPS / 4] {
        assert!(
            source(FIXTURE_STEPS) == source(steps),
            "{steps} steps compile another guest"
        );
    }
}

/// The Keccak-heavy program verifies: its Keccak table at log 13 (the fixture's at 9), the committed columns' groups in
/// another order (`ZW_DUMP` prints each fixture's logs and orders).
#[test]
fn the_guest_verifies_a_keccak_heavy_execution() {
    assert!(run_at(Stage::Full, None, KECCAK_HEAVY | FIXTURE_STEPS / 4));
}

/// The fixture padded to bytecode log 18, the hub's app size, verifies: the walk's text names the bytecode's log only
/// as BYTECODE_LOG, so the one copy in guests/zk.py (which every full run is held to) serves every log.
#[test]
fn the_guest_verifies_at_the_hubs_bytecode_log() {
    assert!(run_at(Stage::Full, None, PADDED | FIXTURE_STEPS / 4));
}

/// The walk as a lift calls it: `aggregation::zk_guest`'s program and the hints it makes from the proof alone, then
/// the program's IV, the public input and the bytecode claim; at the fixture's bytecode log and at the hub's.
#[test]
fn the_guest_verifies_from_the_crates_hints() {
    for steps in [FIXTURE_STEPS / 4, PADDED | FIXTURE_STEPS / 4] {
        let f = case(steps);
        let mut rng = StdRng::seed_from_u64(0x5B);
        let (proof, _) = lean_vm_core::cpu::prove_zk(&f.program, &[], f.public_input, 1, &mut rng).unwrap();
        let bytecode = f.program.bytecode();
        let mut hints = aggregation::zk_guest::zk_hints(bytecode, &f.public_input_bytes, &proof).unwrap();
        let (iv0, iv1) = Digest(bytecode.fiat_shamir_iv()).halves();
        let (pi0, pi1) = Digest(f.public_input_bytes).halves();
        hints.push(("fiat_shamir_iv".into(), vec![words(&[iv0, iv1])]));
        hints.push(("public_input".into(), vec![words(&[pi0, pi1])]));
        // The claim the walk leaves, as the host reads it from the proof and the program's bytecode answers it.
        let n = native(Box::leak(proof.clone().into_boxed_slice()), Stage::Full, f);
        let point = n.bus.bytecode_point.clone();
        let mut claim = point.clone();
        claim.push(n.layout.bytecode.evaluate(&point).unwrap());
        hints.push(("bytecode_claim".into(), vec![words(&claim)]));
        let kbc = n.layout.log_bytecode;
        let program = aggregation::zk_guest::zk_program(FULL_MAIN, &[], kbc);
        let execution = execute(&program, &hints, [F128::ZERO; 2]);
        assert!(execution.is_ok(), "kbc {kbc}: {:?}", execution.err());
    }
}

/// Dumps `main` at several sizes for comparison (with `ZW_DUMP`).
#[test]
#[ignore]
fn dump_sizes() {
    for steps in [
        FIXTURE_STEPS,
        17_000,
        FIXTURE_STEPS / 4,
        KECCAK_HEAVY | FIXTURE_STEPS / 4,
        PADDED | FIXTURE_STEPS / 4,
    ] {
        assert!(run_at(Stage::Full, None, steps));
    }
}

/// A tampered opening fails: its last scalars (the final polynomial's), a scalar mid-opening, a queried leaf, a path's
/// sibling.
#[test]
fn the_guest_refuses_a_tampered_opening() {
    for tamper in [
        Tamper::Stream(0),
        Tamper::Stream(40),
        Tamper::Leaf(3),
        Tamper::Sibling(5),
    ] {
        assert!(!run(Stage::Full, Some(tamper)));
    }
}

/// A prover honest but for one grind's nonce is refused by the native verifier and by the guest, at the grind check.
/// The nonce passes one bit fewer than the grind asks. Of the fixture's 49 grinds (`grind_census`): the first (the
/// OOD's), one in the bus GKR, the hidden section's last, the outer proof's one, the opening's first, one mid-WHIR
/// and the last.
#[test]
fn the_guest_refuses_a_grind_fault() {
    for k in [0, 2, 14, 15, 16, 30, 48] {
        assert!(
            !run(Stage::Full, Some(Tamper::Grind(k))),
            "grind {k} faulted and still accepted"
        );
    }
}

/// A perturbation at `ROWS_END + k` changes the `k`-th word back from the rows' end.
const ROWS_END: usize = 1 << 40;

/// The comparison bites: a changed expected row side or output fails it, the last row's included (in the Keccak
/// stage, the inputs' row, whose image is deferred).
#[test]
fn a_changed_expectation_fails() {
    for at in [7, 6 * 115 + 1, ROWS_END - 1] {
        assert!(
            !run(Stage::Tables, Some(Tamper::Expect(at))),
            "expected value {at} changed and still accepted"
        );
    }
    for k in 0..6 {
        assert!(
            !run(Stage::Keccak, Some(Tamper::Expect(ROWS_END + k))),
            "the last row's word {k} back changed and still accepted"
        );
    }
}

/// `zk_bus_selectors` is `verify_tables`' bus placement, copied, as the aggregation guest's bytecode is pinned: every
/// line of `verify_tables` from the kappa base through each block's `eq_hi` appears in the copy in order, as the copy
/// spells it, but for the lines that belong to the plain walk alone.
#[test]
fn the_bus_selectors_are_verify_tables_own() {
    let zk = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guests/zk.py"));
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
