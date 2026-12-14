//! The coins machine on the standard, proven: wei deposited makes coins, coins move as entries of posted batches, and
//! wei leaves as exits, each as the reference computes; and the coins ledger passes the standard's conformance
//! harness.
mod common;

use aseity::posted::Verdict;
use aseity::{Entry, address, number};
use coins::{Ledger, Outcome, Posting, Transfer, Why, Word, mint, mint_id};
use coinsapp::spend_program;
use coinsapp::witness::Message;
use common::*;

fn queued(first: &[u8], value: u128) -> Posting {
    Posting::queued(first, b"", address(&ALICE_L1), number(value))
}

#[test]
fn wei_comes_in_moves_and_leaves() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let mut ledger = Ledger::default();
    let salt = [1u8; 16];
    let one = mint_id(&a, &salt);
    let ether = 1_000_000_000_000_000_000u128;
    // A deposit of one ether, the same deposit again (refunded: its id is used), a deposit's bytes staged whole
    // (nothing: they hold no wei), and a free mint no longer.
    let postings: Vec<Message> = [
        queued(&mint(&a, &salt), ether),
        queued(&mint(&a, &salt), 5),
        Posting::whole(&mint(&a, &[2; 16]), b""),
        queued(&mint(&a, &[3; 16]), 0),
    ]
    .into_iter()
    .map(Message::from)
    .collect();
    let (cycles, said) = post(&mut ledger, &postings);
    println!("four deposits: {cycles} cycles");
    assert_eq!(
        said,
        [
            Outcome::Deposited { id: one },
            Outcome::Refunded { why: Why::Used, exit: 0 },
            Outcome::Nothing(Why::Unpaid),
            Outcome::Nothing(Why::Unpaid),
        ]
    );
    assert_eq!(ledger.owned(&a), vec![(one, number(ether))]);
    assert_eq!(ledger.standard.held, number(ether));
    // A third to Bob, then a withdrawal of a tenth of the change to Alice's L1 account, in one batch.
    let send = Transfer::send([one; 2], b, number(ether / 3));
    let [paid, change] = send.outputs(&domain(), &a);
    let draw = Transfer::withdraw([change; 2], &ALICE_L1, number(ether / 10));
    let [_, left] = draw.outputs(&domain(), &a);
    let (cycles, _) = post_batch(&mut ledger, &[entry(&send, &ALICE, 1), entry(&draw, &ALICE, 2)]);
    println!("a batch of a transfer and a withdrawal: {cycles} cycles");
    assert_eq!(ledger.owned(&b), vec![(paid, number(ether / 3))]);
    assert_eq!(ledger.owned(&a), vec![(left, number(ether - ether / 3 - ether / 10))]);
    assert_eq!(ledger.standard.outbox.exits(), 2);
    assert_eq!(ledger.standard.outbox.leaves[1], aseity::exit_leaf(&address(&ALICE_L1), &number(ether / 10)));
    assert_eq!(ledger.standard.held, number(ether - ether / 10));
    // An old transfer's bytes posted with wei: refunded, and nothing moves.
    let posting = Posting { first: vec![1; 176], second: vec![2; 5_696], entry: Entry::Queued { origin: address(&ALICE_L1), value: number(7) } };
    post(&mut ledger, &[Message::from(posting)]);
    assert_eq!(ledger.owned(&b), vec![(paid, number(ether / 3))]);
    assert_eq!(ledger.standard.outbox.exits(), 3);
}

fn context() -> hub::posted::conformance::Context {
    hub::posted::conformance::Context {
        chain: PLACE.chain,
        hub: PLACE.hub,
        machine: PLACE.machine,
        epoch: expiry(),
        bound: expiry() + coins::RULES.life,
    }
}

/// The coins ledger on the standard's harness: everything a consumed batch moves is its inbox (the inbox word, the
/// cursor and the latest end); the rest is the coins, the spent tags, the purse and the outbox. An entry the hub
/// refuses at append is never delivered: its batch's marker alone is taken.
#[derive(Clone)]
struct Harnessed {
    ledger: Ledger,
    batches: u8,
}

impl hub::posted::conformance::Machine for Harnessed {
    fn inbox(&self) -> Word {
        let s = &self.ledger.standard;
        aseity::h(&aseity::h(&s.inbox_word(), &s.cursor.entries), &aseity::posted::number(s.end))
    }

    fn rest(&self) -> Word {
        let l = &self.ledger;
        let tags = aseity::h(&l.standard.tags.root(), &aseity::posted::number(l.standard.tags.slots()));
        aseity::h(&aseity::h(&l.tree.root(), &tags), &aseity::h(&l.standard.held, &l.standard.outbox.root()))
    }

    fn consume(&mut self, entry: &aseity::posted::Entry, accepted: bool) -> hub::posted::conformance::Outcome {
        use hub::posted::conformance::Outcome;
        self.batches += 1;
        let time = (context().epoch << coins::RULES.epoch_log) + 30;
        let verdict = if accepted { Verdict::Accepted } else { Verdict::Rejected };
        let e_m = aseity::posted::entries_step(&[0; 32], &entry.hash());
        self.ledger.take_marker(&[0x80 + self.batches; 32], &e_m, time, verdict, &mut aseity::Hints::default());
        if !accepted {
            return Outcome::Refused("its batch was rejected".into());
        }
        let standard = hub::posted::conformance::Standard::new(context());
        if let Some(why) = standard.refusal(entry, true).filter(|why| why.contains("payload") || why.contains("another")) {
            return Outcome::Refused(format!("the hub refuses it at append: {why}"));
        }
        match self.ledger.take_entry(&domain(), entry, &mut aseity::Hints::default()).outcome {
            coins::Outcome::Sent { .. } | coins::Outcome::Withdrawn { .. } => Outcome::Applied,
            coins::Outcome::Refused(why) => Outcome::Refused(format!("{why:?}")),
            why => Outcome::Refused(format!("the kind refuses it: {why:?}")),
        }
    }
}

#[test]
fn the_coins_ledger_passes_the_standards_harness() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let mut ledger = holding(&[(0, coin(a, 100))], &[]);
    // The latest batch end is the harness's own epoch, as after any batch it consumes.
    ledger.standard.end = expiry();
    let good = pay(0, 0, b, 30).entry(&PLACE, &ALICE, &[1; 32], expiry(), &spend_program().id());
    hub::posted::conformance::check(&Harnessed { ledger, batches: 0 }, &context(), &good).unwrap();
}

/// The demonstration of a private message through the vault: a coins machine hides nothing, so its commitment is the
/// reveal's digest under the zero blind, and the leaf checks it itself. The commitment's 9 wei wait in the escrow
/// while other messages run, and the reveal, at the tip, claims them as its deposit. A commitment no reveal claims,
/// whatever its 32 bytes, waits until its poster cancels it; a reveal of another message than the commitment's, or of
/// a claimed entry, is consumed by no leaf.
#[test]
fn a_private_message_through_the_vault_is_a_hollow_demonstration() {
    let a = key(&ALICE);
    let mut ledger = Ledger::default();
    let body = mint(&a, &[9; 16]);
    let c = coins::hollow_commitment(&body);
    let commitment = Posting::queued(b"", &c, address(&ALICE_L1), number(9));
    let reveal = Posting { first: body.to_vec(), second: aseity::reveal_stream(&c, 0), entry: Entry::Reveal { c, index: 0 } };
    let cancel = Posting::queued(aseity::CANCEL, &aseity::index_word(2), address(&ALICE_L1), number(0));
    // A cancel whose number is no 32-byte word, which no vault posts: its own 2 wei go back, and the escrow stays.
    let garbled = Posting::queued(aseity::CANCEL, &[1, 2, 3, 4, 5], address(&ALICE_L1), number(2));
    let postings: Vec<Message> = [commitment, queued(&mint(&a, &[8; 16]), 3), queued(b"", 4), reveal.clone(), queued(b"", 5), cancel, garbled]
        .into_iter()
        .map(Message::from)
        .collect();
    println!(
        "a commitment, a deposit, a commitment, the first's reveal, a commitment, a cancel and a garbled cancel: {} cycles",
        post(&mut ledger, &postings).0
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
