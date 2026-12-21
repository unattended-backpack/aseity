//! The loader of the step guest (`bf_load` of `guests/machine.py`) against the reference: for a stream of
//! bytes, the digest the inbox hashes (`flat`) and the root of the tree the machine reads.

use isa::Program;
use machine::*;
use stable_lean_vm_core::cpu;
use std::sync::LazyLock;
use verifier::E;
use zkdsl_compiler::{compile, parse};

/// What a test adds to the guest: one stream loaded, as a program (`kind` 0) or as an input (1), and held to
/// the digest and the root the test gives.
const MAIN: &str = r#"

def load_as(tab, kind: Const):
    if const(kind == 0):
        d0, d1, r0, r1 = bf_load(tab, tab * GEN ** BF_BYTES, GEN ** 9)
    else:
        d0, d1, r0, r1 = bf_load(tab, tab * GEN ** (2 * BF_BYTES), 0)
    return d0, d1, r0, r1


def main():
    want = StackBuf(4)
    hint_witness(want, "want")
    kind = hint_witness("kind")
    tab = bf_tables()
    d0, d1, r0, r1 = match(log(kind), range(0, 2), lambda k: load_as(tab, k))
    assert d0 == want[0]
    assert d1 == want[1]
    assert r0 == want[2]
    assert r1 == want[3]
    return
"#;

const LEAF: &str = include_str!("../guests/machine.py");

fn guest(leaf: &str) -> Program {
    Program::from(compile(&parse(&format!("{leaf}{MAIN}")).expect("the guest parses")))
}

/// The guest with one hint its prover's machine computes taken from a stream instead. Both are hints, and a
/// prover may give either what it likes; this one a test can lie through.
fn told(computed: &str, stream: &str) -> Program {
    assert_eq!(LEAF.matches(computed).count(), 1, "the guest takes this hint in one place");
    guest(&LEAF.replace(computed, stream))
}

static PROGRAM: LazyLock<Program> = LazyLock::new(|| guest(LEAF));
/// The sixteen bytes of each cell decoded, from the stream `bf_wins`.
static TOLD_BYTES: LazyLock<Program> =
    LazyLock::new(|| told("hint_windows_exponent(wins, cell, 0, 8, 16, 0)", "hint_witness(wins, \"bf_wins\")"));
/// The fifteen bits of a stream's length, from the stream `bf_lbits`.
static TOLD_LENGTH: LazyLock<Program> = LazyLock::new(|| {
    told("hint_decompose_bits_exponent(lbits, lenp, BF_DEPTH)", "hint_witness(lbits, \"bf_lbits\")")
});

type Streams = machine::witness::Streams;

/// What the reference makes of a stream: its digest and its tree's root, as a program or as an input.
fn reference(stream: &[u8], input: bool) -> [Word; 2] {
    let tree = if input {
        Tree::new(stream.iter().map(|&byte| power(byte as u64)), ZERO)
    } else {
        Tree::new(stream.iter().map(|&byte| power(opcode(byte) as u64)), power(op::END as u64))
    };
    [flat(stream), tree.root()]
}

/// The hints of one load of `stream`, held to `want`.
fn hints(stream: &[u8], input: bool, want: [Word; 2]) -> Streams {
    let (mut lens, mut chunks, mut blocks) = (vec![], vec![], vec![]);
    machine::witness::stream_hints(stream, &mut lens, &mut chunks, &mut blocks);
    vec![
        ("want".to_string(), vec![machine::witness::cells(&want)]),
        ("kind".to_string(), vec![vec![E::from(gpow(input as u64))]]),
        ("bf_len".to_string(), lens),
        ("bf_chunks".to_string(), chunks),
        ("bf_block".to_string(), blocks),
    ]
}

fn execute_on(program: &Program, streams: &Streams) -> Result<cpu::Execution, cpu::ExecError> {
    let witness: Vec<(String, Vec<Vec<_>>)> = streams
        .iter()
        .cloned()
        .map(|(name, entries)| {
            (name, entries.into_iter().map(|entry| entry.into_iter().map(cpu::from_scalar).collect()).collect())
        })
        .collect();
    cpu::execute(program, &witness, [E::default(); 2].map(cpu::from_scalar))
}

fn execute(streams: &Streams) -> Result<cpu::Execution, cpu::ExecError> {
    execute_on(&PROGRAM, streams)
}

/// The guest stops on `streams`, in `function` or in a loop of it.
fn stops(program: &Program, streams: &Streams, function: &str, what: &str) {
    let error = match execute_on(program, streams) {
        Ok(_) => panic!("{what}: the guest ran"),
        Err(error) => error,
    };
    assert!(
        error
            .site
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|word| word == function || word.ends_with(&format!("_{function}"))),
        "{what}: stopped at {error}, not in {function}"
    );
}

/// The bytes of every cell of a stream's chunks, each as its power of the generator: what `bf_wins` is told.
fn windows(stream: &[u8]) -> Vec<Vec<E>> {
    let mut padded = stream.to_vec();
    padded.resize(stream.len().div_ceil(CHUNK) * CHUNK, 0);
    padded.chunks(16).map(|cell| cell.iter().map(|&byte| E::from(gpow(byte as u64))).collect()).collect()
}

/// The bits of a stream's length, lowest first: what `bf_lbits` is told.
fn length_bits(len: usize) -> Vec<Vec<E>> {
    vec![(0..DEPTH).map(|k| E::new((len >> k & 1) as u64, 0, 0)).collect()]
}

/// The guest loads `stream` to the reference's digest and root, reading no cell that nothing wrote.
fn loads(stream: &[u8], input: bool) -> cpu::Execution {
    let what = format!("{} bytes as {}", stream.len(), if input { "an input" } else { "a program" });
    let run = execute(&hints(stream, input, reference(stream, input))).unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(run.unconstrained_reads.is_empty(), "{what}: the guest read cells nothing wrote");
    run
}

fn stream<'a>(streams: &'a mut Streams, name: &str) -> &'a mut Vec<Vec<E>> {
    &mut streams.iter_mut().find(|(stream, _)| stream == name).unwrap().1
}

/// A small generator: the tests are the same every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// Bytes of every value, a zero among the first and as the last.
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..len).map(|i| if i < 256 { (i as u8).wrapping_mul(7) } else { self.next() as u8 }).collect();
        if let Some(last) = bytes.last_mut() {
            *last = 0;
        }
        bytes
    }
}

const LENGTHS: [usize; 20] =
    [0, 1, 2, 3, 15, 16, 17, 255, 256, 271, 272, 273, 543, 544, 545, 4095, 4096, 4097, 32_766, 32_767];

#[test]
fn every_length_loads_as_the_reference() {
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for len in LENGTHS {
        let bytes = rng.bytes(len);
        for input in [false, true] {
            let run = loads(&bytes, input);
            println!("{len} bytes as {}: {} cycles, {} cells", if input { "an input" } else { "a program" }, run.cycles, run.mem_used);
        }
    }
    // Source text, bytes that are all one command or all zero, and every value a byte takes, through both tables:
    // anyone posts any bytes, and one stream that does not load stops the machine for good.
    let every: Vec<u8> = (0..=255).collect();
    for bytes in [b"++[>+<-]>.".to_vec(), vec![b'+'; 300], vec![0u8; 273], vec![255u8; 272], every, vec![0u8; 1]] {
        loads(&bytes, false);
        loads(&bytes, true);
    }
}

/// A stream of 300 bytes, the last of them not zero: two chunks, the second mostly padding.
fn scene() -> (Vec<u8>, Streams) {
    let mut bytes = Rng(7).bytes(300);
    bytes[299] = b'+';
    let streams = hints(&bytes, false, reference(&bytes, false));
    (bytes, streams)
}

#[test]
fn a_length_the_chunks_do_not_hold_is_refused() {
    let (bytes, honest) = scene();
    assert!(execute(&honest).is_ok());
    let cell = |n: u64| E::from(gpow(n));
    // A length that is no length: past the tree, or no power of the generator.
    for wrong in [cell(1 << 15), cell(u64::MAX - 1), E::default(), E::new(3, 5, 0)] {
        let mut streams = honest.clone();
        stream(&mut streams, "bf_len")[0][0] = wrong;
        stops(&PROGRAM, &streams, "bf_length", "a length out of range");
    }
    // A count of chunks that is none, or one the length does not allow: too few to hold it, or a whole chunk
    // more than it needs, which would leave leaves to read that nothing decoded, or a chunk nobody hashed.
    for wrong in [cell(0), cell(1), cell(3), cell(121), cell(122), E::default()] {
        let mut streams = honest.clone();
        stream(&mut streams, "bf_chunks")[0][0] = wrong;
        for _ in 0..122 {
            stream(&mut streams, "bf_block").push(vec![E::default(); 17]);
        }
        stops(&PROGRAM, &streams, "bf_load", "a wrong count of chunks");
    }
    // A length these two chunks do not hold, or hold with a whole chunk to spare.
    for len in [0, 1, 271, 272, 545, 816] {
        let mut streams = honest.clone();
        stream(&mut streams, "bf_len")[0][0] = cell(len);
        stops(&PROGRAM, &streams, "bf_load", "a length for other chunks");
    }
    // A length the same chunks hold: the guest loads it, to another digest and another root. No test here is
    // the inbox, so `main` is what tells them apart.
    let mut padded = bytes.clone();
    padded.resize(544, 0);
    for len in [273usize, 299, 301, 544] {
        let mut streams = honest.clone();
        stream(&mut streams, "bf_len")[0][0] = cell(len as u64);
        stops(&PROGRAM, &streams, "main", "another length");
        stream(&mut streams, "want")[0] = machine::witness::cells(&reference(&padded[..len], false));
        if len < bytes.len() {
            // Shorter: the chunks hold a byte past the length that is not zero, so the digest is of nothing the
            // inbox hashes, the stream's first bytes included.
            stops(&PROGRAM, &streams, "main", "a shorter length, held to its first bytes");
        } else {
            // Longer: the chunks are those of the stream with zero bytes after it, which is another stream, and
            // the guest loads that one whole.
            let run = execute(&streams).expect("the stream with zero bytes after it loads");
            assert!(run.unconstrained_reads.is_empty());
        }
    }
    // A chunk with another byte in it: another digest.
    for at in [0, 16, 18, 33] {
        let mut streams = honest.clone();
        let block = &mut stream(&mut streams, "bf_block")[at / 17][at % 17];
        *block = E::new(block.c0 ^ 1 << 9, block.c1, block.c2);
        stops(&PROGRAM, &streams, "main", "another byte");
    }
}

#[test]
fn bytes_that_do_not_spell_their_cell_are_refused() {
    let (bytes, mut honest) = scene();
    honest.push(("bf_wins".to_string(), windows(&bytes)));
    let run = execute_on(&TOLD_BYTES, &honest).expect("the bytes told honestly load");
    assert!(run.unconstrained_reads.is_empty());
    let cell = |n: u64| E::from(gpow(n));
    // In each half of a cell, and in a cell of padding: a byte that is none, a byte that is another, two bytes
    // exchanged.
    for (at, j) in [(0, 0), (0, 7), (0, 8), (0, 15), (16, 3), (18, 12), (33, 0)] {
        for wrong in [cell(256), cell(1 << 20), E::default(), E::new(2, 1, 0)] {
            let mut streams = honest.clone();
            stream(&mut streams, "bf_wins")[at][j] = wrong;
            stops(&TOLD_BYTES, &streams, "bf_decode", "a byte out of range");
        }
        let mut streams = honest.clone();
        let told = stream(&mut streams, "bf_wins")[at][j];
        stream(&mut streams, "bf_wins")[at][j] = if told == cell(77) { cell(78) } else { cell(77) };
        stops(&TOLD_BYTES, &streams, "bf_decode", "another byte");
    }
    for (at, j, k) in [(0, 1, 2), (0, 7, 8), (1, 0, 15), (17, 3, 4)] {
        let mut streams = honest.clone();
        let cells = &mut stream(&mut streams, "bf_wins")[at];
        assert_ne!(cells[j], cells[k], "the test exchanges two bytes that differ");
        cells.swap(j, k);
        stops(&TOLD_BYTES, &streams, "bf_decode", "two bytes exchanged");
    }
}

#[test]
fn bits_that_do_not_spell_the_length_are_refused() {
    let (bytes, mut honest) = scene();
    honest.push(("bf_lbits".to_string(), length_bits(bytes.len())));
    let run = execute_on(&TOLD_LENGTH, &honest).expect("the bits told honestly load");
    assert!(run.unconstrained_reads.is_empty());
    for k in 0..DEPTH {
        // A bit that is no bit.
        for wrong in [E::new(2, 0, 0), E::new(0, 1, 0), E::from(gpow(5))] {
            let mut streams = honest.clone();
            stream(&mut streams, "bf_lbits")[0][k] = wrong;
            stops(&TOLD_LENGTH, &streams, "bf_length", "a bit that is none");
        }
        // The other bit: another length's.
        let mut streams = honest.clone();
        let bit = &mut stream(&mut streams, "bf_lbits")[0][k];
        *bit = E::new(bit.c0 ^ 1, 0, 0);
        stops(&TOLD_LENGTH, &streams, "bf_length", "another length's bit");
    }
}
