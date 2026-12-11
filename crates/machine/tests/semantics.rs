//! What the machine does, checked against what Brainfuck means and against an interpreter that shares none of its
//! code.

use machine::*;

pub const HELLO: &[u8] =
    b"++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.";

/// Run one message on a fresh machine to its end. Returns the machine, the micro-steps taken (the one that
/// consumes the message included) and why the message ended.
fn run(program: &[u8], input: &[u8]) -> (Machine, u64, End) {
    let mut machine = Machine::default();
    machine.post(Message::new(program, input).unwrap());
    let (mut taken, mut end) = (0, None);
    while let Some(step) = machine.step() {
        taken += 1;
        end = end.or(step.end);
    }
    assert_eq!(machine.config.mode, Mode::Idle);
    (machine, taken, end.expect("a message ends"))
}

#[test]
fn hello_world() {
    let (machine, taken, end) = run(HELLO, b"");
    assert_eq!(machine.output, b"Hello World!\n");
    assert_eq!(end, End::Halted);
    println!("Hello World: {taken} micro-steps of a budget of {BUDGET}");
    // The budget leaves room for programs many times its size.
    assert!(16 * taken <= BUDGET);
}

#[test]
fn echo_reads_its_input_to_the_end() {
    // `,` past the last byte writes zero, which ends the loop.
    let (machine, _, end) = run(b",[.,]", b"lean\x00never read");
    assert_eq!(machine.output, b"lean");
    assert_eq!(end, End::Halted);
    assert_eq!(machine.config.cursor, 5);
    let (machine, _, _) = run(b",[.,]", b"abc");
    assert_eq!(machine.output, b"abc");
    // The cursor stays at the input's end however often the program reads past it.
    let (machine, _, _) = run(b",,,,,,+.", b"ab");
    assert_eq!(machine.config.cursor, 2);
    assert_eq!(machine.output, [1]);
}

#[test]
fn cells_and_the_pointer_wrap() {
    let (machine, _, _) = run(b"-.+.", b"");
    assert_eq!(machine.output, [255, 0]);
    let (machine, _, _) = run(b"<+", b"");
    assert_eq!(machine.config.dp, LEAVES as u64 - 1);
    assert_eq!(machine.cells[LEAVES - 1], 1);
    let (machine, _, _) = run(b"<>+", b"");
    assert_eq!(machine.config.dp, 0);
    assert_eq!(machine.cells[0], 1);
}

#[test]
fn every_other_byte_is_a_no_op() {
    let (machine, taken, _) = run(b"+ this is a comment\n+\xff\x00.", b"");
    assert_eq!(machine.output, [2]);
    // One micro-step consumes the message, one for each byte, one finds the end.
    assert_eq!(taken, 1 + 24 + 1);
}

#[test]
fn a_message_ends_where_it_must() {
    // The empty program: consumed, then at its end.
    let (machine, taken, end) = run(b"", b"");
    assert_eq!((taken, end), (2, End::Halted));
    assert_eq!(machine.config.steps, BUDGET - 1);

    // `[` on a zero cell with no partner: the walk reaches the end of the program.
    let (_, _, end) = run(b"[++", b"");
    assert_eq!(end, End::Unmatched);
    // On a cell that is not zero it is entered, and the program runs to its end.
    let (machine, _, end) = run(b"+[+.", b"");
    assert_eq!((end, machine.output.as_slice()), (End::Halted, &[2u8][..]));

    // `]` on a cell that is not zero with no partner: the walk back passes the first opcode. Also at index 0.
    let (_, _, end) = run(b"+]", b"");
    assert_eq!(end, End::Unmatched);
    let (_, _, end) = run(b"+>]<]", b"");
    assert_eq!(end, End::Unmatched);
    // A loop that never ends spends the budget, wherever it is then.
    let (machine, taken, end) = run(b"+[]", b"");
    assert_eq!((taken, end), (1 + BUDGET, End::Exhausted));
    assert_eq!(machine.config.steps, 0);
    let (_, taken, end) = run(b"+[>+<[-]+]", b"");
    assert_eq!((taken, end), (1 + BUDGET, End::Exhausted));
    // Spent in the middle of a walk back: the walk's depth is left as it stood, and the next message resets it.
    let mut machine = Machine::default();
    machine.post(Message::new(b"+[          ]", b"").unwrap());
    machine.post(Message::new(b"+.", b"").unwrap());
    machine.run(BUDGET);
    assert_eq!((machine.config.mode, machine.config.steps), (Mode::Backward, 1));
    machine.step();
    assert_eq!((machine.config.mode, machine.config.depth, machine.config.steps), (Mode::Idle, 1, 0));
    machine.step();
    assert_eq!((machine.config.mode, machine.config.depth, machine.config.steps), (Mode::Run, 0, BUDGET));
    assert_eq!((machine.config.dp, machine.config.ip, machine.config.cursor), (0, 0, 0));
    machine.run(u64::MAX);
    assert_eq!(machine.output, [2]);
}

#[test]
fn a_skipped_loop_is_walked_to_its_partner() {
    // The cell is zero: the outer loop is skipped, the brackets inside it counted.
    let (machine, taken, end) = run(b"[+++[-]]+.", b"");
    assert_eq!((machine.output.as_slice(), end), (&[1u8][..], End::Halted));
    assert_eq!(taken, 1 + 10 + 1);
    // A `]` on a zero cell is passed over, at the program's first byte too.
    let (machine, _, end) = run(b"]+.", b"");
    assert_eq!((machine.output.as_slice(), end), (&[1u8][..], End::Halted));
}

#[test]
fn the_longest_program_runs() {
    let mut program = vec![b'+'; MAX_BYTES];
    *program.last_mut().unwrap() = b'.';
    let (machine, taken, end) = run(&program, &vec![7; MAX_BYTES]);
    assert_eq!(end, End::Halted);
    assert_eq!(machine.output, [((MAX_BYTES - 1) % 256) as u8]);
    assert_eq!(taken, 1 + MAX_BYTES as u64 + 1);
    assert_eq!(Message::new(&vec![0; MAX_BYTES + 1], b"").err(), Some(TooLong));
    assert_eq!(Message::new(b"", &vec![0; MAX_BYTES + 1]).err(), Some(TooLong));
}

#[test]
fn messages_share_the_tape_and_start_at_cell_zero() {
    let mut machine = Machine::default();
    let mut inbox = Inbox::default();
    for (program, input) in [(&b">>+++"[..], &b""[..]), (b">>.,.", b"x"), (b"+[]", b""), (b">>.", b"")] {
        let message = Message::new(program, input).unwrap();
        inbox.post(&message);
        machine.post(message);
    }
    machine.run(u64::MAX);
    // The second message finds the first one's cell; the third spends its budget; the fourth still runs.
    assert_eq!(machine.output, [3, b'x', b'x']);
    assert_eq!(machine.config.inbox, inbox.accumulators[4]);
    assert_eq!(machine.config.mode, Mode::Idle);
    assert_eq!(machine.step().map(|_| ()), None);
}

#[test]
fn roots_follow_the_tape() {
    let (machine, _, _) = run(HELLO, b"");
    // The root the machine kept up to date is the root of its cells, and every cell climbs to it.
    let rebuilt = Tree::new(machine.cells.iter().map(|&cell| power(cell as u64)), power(0));
    assert_eq!(machine.config.tape, rebuilt.root());
    for index in [0, 1, 2, 5, 6, LEAVES - 1] {
        assert_eq!(climb(power(machine.cells[index] as u64), index, &machine.cell_path(index)), machine.config.tape);
    }
    assert_eq!(Config::genesis().tape, Tree::new([], power(0)).root());
    assert_eq!(keccak256::hash_pair(&power(1), &ZERO), hash(&power(1), &ZERO));
}

#[test]
fn a_step_reads_what_it_says() {
    // Every leaf a micro-step reports climbs to the root the configuration held before it, and the cell it
    // writes climbs, on the same path, to the root after it.
    let mut machine = Machine::default();
    machine.post(Message::new(b",[>+<-.],[.[-]]", b"\x03").unwrap());
    loop {
        let before = machine.config.clone();
        let Some(step) = machine.step() else { break };
        let after = &machine.config;
        if let Some((program, input)) = &step.message {
            assert_eq!(after.inbox, hash(&before.inbox, &hash(&flat(program), &flat(input))));
            let (program_root, input_root) = step.consumed.unwrap();
            assert_eq!((after.program, after.input), (program_root, input_root));
            continue;
        }
        let fetch = step.fetch.as_ref().unwrap();
        assert_eq!(fetch.index as u64, before.ip);
        assert_eq!(climb(fetch.leaf, fetch.index, &fetch.path), before.program);
        if let Some(cell) = &step.cell {
            assert_eq!(cell.index as u64, before.dp);
            assert_eq!(climb(cell.leaf, cell.index, &cell.path), before.tape);
            match step.written {
                Some(value) => assert_eq!(climb(power(value as u64), cell.index, &cell.path), after.tape),
                None => assert_eq!(after.tape, before.tape),
            }
        } else {
            assert_eq!(after.tape, before.tape);
        }
        if let Some(input) = &step.input {
            assert_eq!(input.index as u64, before.cursor);
            assert_eq!(climb(input.leaf, input.index, &input.path), before.input);
        }
        match step.output {
            Some(byte) => assert_eq!(after.output, hash(&before.output, &power(byte as u64))),
            None => assert_eq!(after.output, before.output),
        }
        assert_eq!(after.steps, before.steps - 1);
    }
}

/// Brainfuck as it is usually written: brackets matched ahead of time, a jump at each.
fn interpret(program: &[u8], input: &[u8], limit: u64) -> Option<(Vec<u8>, Vec<u8>, usize, usize)> {
    let mut partner = vec![0; program.len()];
    let mut open = Vec::new();
    for (at, &byte) in program.iter().enumerate() {
        match byte {
            b'[' => open.push(at),
            b']' => {
                let start = open.pop()?;
                (partner[start], partner[at]) = (at, start);
            }
            _ => {}
        }
    }
    if !open.is_empty() {
        return None;
    }
    let (mut cells, mut output) = (vec![0u8; LEAVES], Vec::new());
    let (mut dp, mut ip, mut read, mut executed) = (0usize, 0usize, 0usize, 0u64);
    while ip < program.len() {
        executed += 1;
        if executed > limit {
            return None;
        }
        match program[ip] {
            b'>' => dp = (dp + 1) % LEAVES,
            b'<' => dp = (dp + LEAVES - 1) % LEAVES,
            b'+' => cells[dp] = cells[dp].wrapping_add(1),
            b'-' => cells[dp] = cells[dp].wrapping_sub(1),
            b'.' => output.push(cells[dp]),
            b',' => match input.get(read) {
                Some(&byte) => {
                    cells[dp] = byte;
                    read += 1;
                }
                None => cells[dp] = 0,
            },
            b'[' if cells[dp] == 0 => ip = partner[ip],
            b']' if cells[dp] != 0 => ip = partner[ip],
            _ => {}
        }
        ip += 1;
    }
    Some((cells, output, dp, read))
}

/// xorshift64*: enough for picking programs.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A program with its brackets matched and nothing else promised: many never end.
fn wild_program(rng: &mut Rng, budget: usize, depth: usize, out: &mut Vec<u8>) {
    let mut left = budget;
    while left > 0 {
        left -= 1;
        match rng.below(20) {
            0..=3 => out.push(b'+'),
            4..=7 => out.push(b'-'),
            8..=10 => out.push(b'>'),
            11..=13 => out.push(b'<'),
            14 => out.push(b'.'),
            15 => out.push(b','),
            16 => out.push(b' '),
            _ if depth < 4 && left >= 2 => {
                let inner = rng.below(left.min(8) as u64) as usize;
                left -= inner.min(left);
                out.push(b'[');
                wild_program(rng, inner, depth + 1, out);
                if rng.below(4) != 0 {
                    out.push(b'-');
                }
                out.push(b']');
            }
            _ => out.push(b'+'),
        }
    }
}

/// A program that ends: each loop counts its own cell down from a small number, and its body works on the cells
/// to the right and comes back.
fn counted_program(rng: &mut Rng, budget: usize, depth: usize, out: &mut Vec<u8>) {
    let mut offset = 0;
    for _ in 0..budget {
        match rng.below(16) {
            0..=2 => out.push(b'+'),
            3..=4 => out.push(b'-'),
            5..=6 => {
                out.push(b'>');
                offset += 1;
            }
            7..=8 if offset > 0 => {
                out.push(b'<');
                offset -= 1;
            }
            9 => out.push(b'.'),
            10 => out.push(b','),
            11 => out.push(b'#'),
            12..=13 if depth < 3 => {
                out.extend_from_slice(b"[-]");
                out.extend(std::iter::repeat_n(b'+', rng.below(5) as usize));
                out.extend_from_slice(b"[>");
                let inner = rng.below(6) as usize;
                counted_program(rng, inner, depth + 1, out);
                out.extend_from_slice(b"<-]");
            }
            _ => out.push(b'+'),
        }
    }
    out.extend(std::iter::repeat_n(b'<', offset));
}

#[test]
fn agrees_with_an_interpreter_that_jumps() {
    let mut rng = Rng(0x9E3779B97F4A7C15);
    let (mut ended, mut exhausted) = (0, 0);
    for round in 0..2000 {
        let mut program = Vec::new();
        let length = 1 + rng.below(40) as usize;
        if round % 10 == 0 {
            wild_program(&mut rng, length, 0, &mut program);
        } else {
            counted_program(&mut rng, length, 0, &mut program);
        }
        let input: Vec<u8> = (0..rng.below(6)).map(|_| rng.below(256) as u8).collect();
        let (machine, _, end) = run(&program, &input);
        match end {
            End::Halted => {
                // The machine's micro-steps bound the interpreter's steps from above.
                let (cells, output, dp, read) =
                    interpret(&program, &input, BUDGET).expect("the interpreter ends where the machine does");
                assert_eq!(machine.cells, cells, "{}", String::from_utf8_lossy(&program));
                assert_eq!(machine.output, output, "{}", String::from_utf8_lossy(&program));
                assert_eq!(machine.config.dp as usize, dp);
                assert_eq!(machine.config.cursor as usize, read);
                ended += 1;
            }
            End::Exhausted => exhausted += 1,
            End::Private => unreachable!(),
            End::Unmatched => panic!("a matched program ended at a bracket: {}", String::from_utf8_lossy(&program)),
        }
    }
    println!("{ended} programs ended and agreed, {exhausted} spent the budget");
    assert!(ended >= 1800);
}
