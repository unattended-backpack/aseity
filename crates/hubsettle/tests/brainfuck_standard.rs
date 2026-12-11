//! Brainfuck on the machine standard, proven: it runs messages queued or staged whole, and pays back whatever wei
//! a message holds, the moment it consumes it.

use aseity::{Entry, address, number};
use hubsettle::{brainfuck, leaf_span};
use lean_vm_core::StableProver;
use machine::{Machine, Message};

const DOMAIN: [u8; 32] = [7; 32];
const HELLO: &[u8] = b"++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.";

#[test]
fn brainfuck_runs_and_refunds_on_the_standard() {
    let alice = address(&[0xa1; 20]);
    let mut machine = Machine::on_standard();
    let genesis = machine.configuration();
    machine.post(Message::queued(HELLO, b"", alice, number(1_000_000_007)).unwrap());
    machine.post(Message::new(b",.", b"x").unwrap());
    machine.post(Message::queued(b"+.", b"", alice, number(0)).unwrap());
    let mut ends = Vec::new();
    loop {
        let leaf = machine::witness::leaf_within(&mut machine, 512, 4_000_000);
        if leaf.steps == 0 {
            break;
        }
        let span = leaf_span(&leaf);
        let (proof, stats) =
            brainfuck().prove_leaf::<StableProver>(&DOMAIN, span, leaf.streams, 1).expect("the leaf proves");
        assert!(proof.verify(brainfuck()));
        println!("{} micro-steps: {} cycles", leaf.steps, stats.cycles);
        ends.push(span);
    }
    assert_eq!(ends[0].before, genesis);
    for pair in ends.windows(2) {
        assert_eq!(pair[0].after, pair[1].before, "the leaves chain");
    }
    assert_eq!(String::from_utf8_lossy(&machine.output), "Hello World!\nxy");
    let ledger = machine.standard.as_ref().unwrap();
    assert_eq!(ledger.held, [0; 32], "Brainfuck keeps no wei");
    assert_eq!(ledger.outbox.leaves, [aseity::exit_leaf(&alice, &number(1_000_000_007))]);
    assert_eq!(machine.config.inbox, [0; 32], "the inbox is the standard's");
    assert_ne!(ledger.inbox, [0; 32]);
    // A witnessed message is none Brainfuck takes.
    let mut message = Message::new(b"+", b"").unwrap();
    message.entry = Entry::Witnessed;
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| machine.post(message))).is_err());
}
