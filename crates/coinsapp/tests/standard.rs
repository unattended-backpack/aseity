//! The coins machine on the standard, proven: wei deposited makes coins, coins move, and wei leaves as exits,
//! each as the reference computes.

use aseity::{Entry, address, number};
use coins::{Ledger, Outcome, Posting, Transfer, Why, Word, mint, mint_id, public_key};
use coinsapp::{app, witness};
use hub::Ends;
use lean_vm_core::StableProver;

const DOMAIN: Word = [3u8; 32];
const ALICE: [u8; 32] = [1u8; 32];
const BOB: [u8; 32] = [2u8; 32];
const ALICE_L1: [u8; 20] = [0xa1; 20];

fn prove(ledger: &mut Ledger, postings: &[Posting]) -> usize {
    let leaf = witness::leaf_of(ledger, &DOMAIN, postings);
    let ends = Ends { before: leaf.before, after: leaf.after, inbox: leaf.inbox };
    let (proof, stats) =
        app().prove_leaf::<StableProver>(&DOMAIN, ends, leaf.streams, 1).expect("the leaf proves what the reference computed");
    assert!(proof.verify(app()));
    stats.cycles
}

fn queued(first: &[u8], value: u128) -> Posting {
    Posting::queued(first, b"", address(&ALICE_L1), number(value))
}

#[test]
fn wei_comes_in_moves_and_leaves() {
    let (a, b) = (public_key(&ALICE), public_key(&BOB));
    let mut ledger = Ledger::default();
    let salt = [1u8; 16];
    let one = mint_id(&a, &salt);
    let ether = 1_000_000_000_000_000_000u128;
    // A deposit of one ether, the same deposit again (refunded: its id is used), a deposit's bytes staged whole
    // (nothing: they hold no wei), and a free mint no longer.
    let postings = [
        queued(&mint(&a, &salt), ether),
        queued(&mint(&a, &salt), 5),
        Posting::whole(&mint(&a, &[2; 16]), b""),
        queued(&mint(&a, &[3; 16]), 0),
    ];
    let mut reference = ledger.clone();
    let said: Vec<_> = postings.iter().map(|p| reference.take(&DOMAIN, p).unwrap()).collect();
    assert_eq!(
        said,
        [
            Outcome::Deposited { id: one },
            Outcome::Refunded { why: Why::Used, exit: 0 },
            Outcome::Nothing(Why::Unpaid),
            Outcome::Nothing(Why::Unpaid),
        ]
    );
    println!("four deposits: {} cycles", prove(&mut ledger, &postings));
    assert_eq!(ledger.owned(&a), vec![(one, number(ether))]);
    assert_eq!(ledger.standard.held, number(ether));
    // A third to Bob, then a witnessed withdrawal of a tenth of the change to Alice's L1 account.
    let send = Transfer::send([one; 2], a, b, number(ether / 3));
    let [paid, change] = send.outputs(&DOMAIN);
    let draw = Transfer::withdraw([change; 2], a, &ALICE_L1, number(ether / 10));
    let [_, left] = draw.outputs(&DOMAIN);
    let postings = [
        Posting::whole(&send.body(), &send.sign(&DOMAIN, &ALICE)),
        Posting::witnessed(&draw.body(), &draw.sign(&DOMAIN, &ALICE)),
    ];
    println!("a transfer and a witnessed withdrawal: {} cycles", prove(&mut ledger, &postings));
    assert_eq!(ledger.owned(&b), vec![(paid, number(ether / 3))]);
    assert_eq!(ledger.owned(&a), vec![(left, number(ether - ether / 3 - ether / 10))]);
    assert_eq!(ledger.standard.outbox.exits(), 2);
    assert_eq!(ledger.standard.outbox.leaves[1], aseity::exit_leaf(&address(&ALICE_L1), &number(ether / 10)));
    assert_eq!(ledger.standard.held, number(ether - ether / 10));
    // A transfer posted with wei: refunded, and the transfer does nothing.
    let again = Transfer::send([paid; 2], b, a, number(1));
    let posting = Posting {
        first: again.body().to_vec(),
        second: again.sign(&DOMAIN, &BOB),
        entry: Entry::Queued { origin: address(&ALICE_L1), value: number(7) },
    };
    prove(&mut ledger, &[posting]);
    assert_eq!(ledger.owned(&b), vec![(paid, number(ether / 3))]);
    assert_eq!(ledger.standard.outbox.exits(), 3);
}

/// The demonstration of a private message through the vault: a coins machine hides nothing, so its commitment is the
/// reveal's digest under the zero blind, and the leaf checks it itself. The commitment's 9 wei wait in the escrow
/// while other messages run, and the reveal, at the tip, claims them as its deposit. A commitment no reveal claims,
/// whatever its 32 bytes, waits until its poster cancels it; a reveal of another message than the commitment's, or of
/// a claimed entry, is consumed by no leaf.
#[test]
fn a_private_message_through_the_vault_is_a_hollow_demonstration() {
    let a = public_key(&ALICE);
    let mut ledger = Ledger::default();
    let body = mint(&a, &[9; 16]);
    let c = coins::hollow_commitment(&body);
    let commitment = Posting::queued(b"", &c, address(&ALICE_L1), number(9));
    let reveal = Posting { first: body.to_vec(), second: aseity::reveal_stream(&c, 0), entry: Entry::Reveal { c, index: 0 } };
    let cancel = Posting::queued(aseity::CANCEL, &aseity::index_word(2), address(&ALICE_L1), number(0));
    // A cancel whose number is no 32-byte word, which no vault posts: its own 2 wei go back, and the escrow stays.
    let garbled = Posting::queued(aseity::CANCEL, &[1, 2, 3, 4, 5], address(&ALICE_L1), number(2));
    let postings =
        [commitment, queued(&mint(&a, &[8; 16]), 3), queued(b"", 4), reveal.clone(), queued(b"", 5), cancel, garbled];
    println!(
        "a commitment, a deposit, a commitment, the first's reveal, a commitment, a cancel and a garbled cancel: {} cycles",
        prove(&mut ledger, &postings)
    );
    assert_eq!(ledger.owned(&a).len(), 2, "the escrowed wei made the reveal's coin");
    assert!(ledger.owned(&a).contains(&(mint_id(&a, &[9; 16]), number(9))));
    assert_eq!(
        ledger.standard.outbox.owed,
        vec![(address(&ALICE_L1), number(5)), (address(&ALICE_L1), number(2))],
        "the cancelled entry is paid back, and the garbled cancel's own wei"
    );
    let open: Vec<_> = ledger.standard.escrow.open().map(|(i, _, _, value)| (i, value)).collect();
    assert_eq!(open, vec![(1, number(4))], "the second commitment waits; the third is cancelled");

    let other = mint(&a, &[10; 16]);
    let mut reference = ledger.clone();
    assert_eq!(reference.reveal(&c, 0, &other), None, "another message claims nothing");
    assert_eq!(reference.reveal(&c, 0, &body), None, "a claimed entry is claimed once");
    assert_eq!(reference.reveal(&c, 1, &body), None, "entry 1 is under another commitment");
}
