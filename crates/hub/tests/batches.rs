//! Posted batches on the machine standard (`aseity`, `docs/posted-standard.md`): a stand-in kind takes markers and
//! entries, and its leaf proves exactly the ledger the Rust standard computes. Every refusal the standard can make
//! is reached, each outcome is proven (an applied entry cannot be refused, nor a refused one applied), and a span
//! that ends inside a batch states an inbox no settlement takes.

use aseity::posted::{Entry, Outputs, Verdict, entries_step};
use aseity::{Consumed, Hints, Ledger, Refusal, Rules, Word, cells, gpow, number_cell};
use hub::*;
use isa::Prover;
use lean_vm_core::StableProver;
use std::sync::LazyLock;

const DOMAIN: Word = [0x5a; 32];
const APP: Word = [0x33; 32];
const HUB: [u8; 20] = [0x11; 20];
/// The stand-in's rules (`stub_standard.py`): epochs of 2^10 seconds, a lifetime of four.
const RULES: Rules = Rules { epoch_log: 10, life: 4, anchored: false, repeatable: false };

static KIND: LazyLock<App> = LazyLock::new(|| App::new(STUB_STANDARD).expect("the stand-in kind compiles"));

/// What the stand-in takes: a marker, or an entry with the kind's own word on it.
#[derive(Clone)]
enum Message {
    Marker { batch: Word, e_m: Word, time: u64, verdict: Verdict },
    Entry { entry: Entry, kind: bool },
}

fn w(b: u8) -> Word {
    [b; 32]
}

/// An entry for machine 0 of `expiry`, carrying `tags`.
fn entry(expiry: u64, tags: &[Word], payload: &[u8]) -> Entry {
    let outputs =
        Outputs { msg_hash: keccak256::hash(payload), chain: 1, hub: HUB, machine: 0, expiry, tags: tags.to_vec(), key: None };
    Entry { machine: 0, kind: 1, pid: w(9), outputs: outputs.bytes(), payload: payload.to_vec() }
}

/// The running entries hash over `entries`: a marker's `e_m`.
fn e_m(entries: &[Entry]) -> Word {
    entries.iter().fold([0; 32], |e, x| entries_step(&e, &x.hash()))
}

/// A batch's marker and its entries, the kind taking each but those in `refuse`.
fn batch(id: u8, time: u64, verdict: Verdict, entries: &[Entry], refuse: &[usize]) -> Vec<Message> {
    let mut out = vec![Message::Marker { batch: w(id), e_m: e_m(entries), time, verdict }];
    if verdict == Verdict::Accepted {
        out.extend(entries.iter().enumerate().map(|(k, e)| Message::Entry { entry: e.clone(), kind: !refuse.contains(&k) }));
    }
    out
}

/// The ledger the run ends with, its ends, the leaf's witness, and what each entry came to.
fn run(from: &Ledger, messages: &[Message], forge: &dyn Fn(&mut Hints, usize)) -> (Ledger, Ends, Witness, Vec<Consumed>) {
    let mut ledger = from.clone();
    let mut hints = Hints::default();
    hints.push("as_ledger", from.cells());
    hints.push("stub_before", cells(&APP).to_vec());
    hints.push("stub_messages", vec![gpow(messages.len() as u64)]);
    let mut outcomes = Vec::new();
    for (k, message) in messages.iter().enumerate() {
        match message {
            Message::Marker { batch, e_m, time, verdict } => {
                hints.push("stub_what", vec![number_cell(1)]);
                ledger.take_marker(batch, e_m, *time, *verdict, &RULES, &mut hints);
            }
            Message::Entry { entry, kind } => {
                hints.push("stub_what", vec![number_cell(2)]);
                let consumed = ledger.take_entry(entry, &RULES, *kind, &mut hints);
                hints.push("stub_apply", vec![number_cell(u64::from(consumed.applied))]);
                outcomes.push(consumed);
            }
        }
        forge(&mut hints, k);
    }
    let ends = Ends::of(&APP, from, &APP, &ledger);
    (ledger, ends, hints.0, outcomes)
}

fn honest(_: &mut Hints, _: usize) {}

/// Prove the leaf, or say which check refused it.
fn prove(ends: Ends, witness: Witness) -> (LeafProof, isa::Stats) {
    KIND.prove_leaf::<StableProver>(&DOMAIN, ends, witness.clone(), 1).unwrap_or_else(|_| {
        panic!("the leaf proves: {:?}", KIND.leaf_refusal::<StableProver>(&DOMAIN, ends, witness))
    })
}

/// Replace the last entry of the hint stream `name` with `cells`.
fn replace_last(hints: &mut Hints, name: &str, cells: Vec<verifier::E>) {
    let (_, entries) = hints.0.iter_mut().find(|(have, _)| have == name).expect("the stream was written");
    *entries.last_mut().unwrap() = cells;
}

#[test]
fn a_batch_applies_and_refuses_each_entry_as_the_standard_computes() {
    StableProver::init();
    // Epoch 2 (time 2,500 >> 10); the rejected batch before it ends at epoch 1, so expiry may run to 5.
    let time = 2_500;
    let mut unreadable = entry(3, &[w(0x60)], b"short");
    unreadable.outputs.truncate(unreadable.outputs.len() - 32);
    unreadable.outputs[160..192].copy_from_slice(&aseity::posted::number(1));
    let entries = [
        entry(3, &[w(0x41), w(0x42)], b"good"),            // 0 applies
        entry(3, &[w(0x43), w(0x41)], b"spent"),           // 1 a tag spent by 0
        entry(3, &[w(0x44), w(0x44)], b"repeat"),          // 2 a tag repeated
        entry(3, &[[0; 32]], b"zero"),                     // 3 the zero tag, the list's head
        unreadable,                                        // 4 n says one tag, none follows
        entry(1, &[w(0x45)], b"late"),                     // 5 expired
        entry(6, &[w(0x46)], b"far"),                      // 6 past the latest end plus the lifetime
        entry(3, &[w(0x47)], b"kind says no"),             // 7 the kind refuses
        entry(4, &[w(0x47), w(0x48)], &[0xab; 600]),       // 8 applies: 7's tag was never spent
    ];
    let mut messages = batch(1, time - 1_000, Verdict::Rejected, &entries[..2], &[]);
    messages.extend(batch(2, time, Verdict::Accepted, &entries, &[7]));
    let (ledger, ends, witness, outcomes) = run(&Ledger::default(), &messages, &honest);
    let refusals: Vec<_> = outcomes.iter().map(|c| (c.applied, c.refusal)).collect();
    assert_eq!(
        refusals,
        [
            (true, None),
            (false, Some(Refusal::Spent)),
            (false, Some(Refusal::Spent)),
            (false, Some(Refusal::Spent)),
            (false, Some(Refusal::Unreadable)),
            (false, Some(Refusal::Expired)),
            (false, Some(Refusal::Beyond)),
            (false, None),
            (true, None),
        ]
    );
    assert!(outcomes.last().unwrap().closed && !ledger.cursor.is_open());
    assert_eq!(ledger.tags.slots(), 5, "the head and four tags");
    assert!(!ledger.tags.contains(&w(0x43)) && ledger.tags.contains(&w(0x47)));
    assert_eq!(ledger.end, 2);
    assert_eq!(ends.inbox, ledger.inbox_word(), "a batch boundary settles");
    let (proof, stats) = prove(ends, witness.clone());
    println!("batch stand-in: {} messages, {} cycles", messages.len(), stats.cycles);
    assert!(proof.verify(&KIND));
    // The rejected batch moved the verdict chain and the latest end, and nothing else.
    let (after_rejected, ..) = run(&Ledger::default(), &messages[..1], &honest);
    assert_eq!((after_rejected.end, after_rejected.tags.slots()), (1, 1));
    assert_ne!(after_rejected.inbox_word(), after_rejected.inbox, "the verdict chain is in the inbox word");

    // A span that ends inside the batch states an inbox no settlement takes, and still proves.
    let cut = &messages[..messages.len() - 3];
    let (inside, ends_inside, witness_inside, _) = run(&Ledger::default(), cut, &honest);
    assert!(inside.cursor.is_open());
    assert_eq!(ends_inside.inbox, aseity::unsettled(&inside.inbox_word()));
    prove(ends_inside, witness_inside);

    // Applying an entry the standard refuses: the prover says entry 1, whose tag is spent, applied.
    let k_spent = 3; // the rejected marker, the accepted marker, entry 0, then entry 1
    let forged_apply = |hints: &mut Hints, k: usize| {
        if k == k_spent {
            replace_last(hints, "stub_apply", vec![number_cell(1)]);
        }
    };
    let (_, ends_yes, witness_yes, _) = run(&Ledger::default(), &messages, &forged_apply);
    let why = KIND.leaf_refusal::<StableProver>(&DOMAIN, ends_yes, witness_yes).expect("a refused entry cannot apply");
    assert!(why.contains("in as_entry_take"), "refused by the standard's own check: {why}");

    // Refusing an entry the standard takes: entry 0's first tag called spent, which no leaf of the list shows.
    let forged_spent = |hints: &mut Hints, k: usize| {
        if k == 2 {
            let (_, entries) = hints.0.iter_mut().find(|(have, _)| have == "as_tspent").unwrap();
            entries[0] = vec![number_cell(1)];
        }
    };
    let (_, ends_no, witness_no, _) = run(&Ledger::default(), &messages, &forged_spent);
    let why = KIND.leaf_refusal::<StableProver>(&DOMAIN, ends_no, witness_no).expect("a fresh tag cannot be spent");
    assert!(!why.contains("witness stream"), "refused by a check, not for want of a hint: {why}");
    println!("a fresh tag called spent: {why}");
}

#[test]
fn a_fresh_machine_primes_its_window_with_one_batch() {
    StableProver::init();
    // At a real timestamp the window `now <= expiry <= end + E` is empty until a batch has ended.
    let time = 1_765_000_000;
    let now = time >> RULES.epoch_log;
    let first = [entry(now + 1, &[w(0x51)], b"first")];
    let second = [entry(now + 1, &[w(0x51)], b"second")];
    let mut messages = batch(1, time, Verdict::Accepted, &first, &[]);
    messages.extend(batch(2, time + 10, Verdict::Accepted, &second, &[]));
    let (ledger, ends, witness, outcomes) = run(&Ledger::default(), &messages, &honest);
    assert_eq!(outcomes[0].refusal, Some(Refusal::Beyond), "the first batch refuses: no batch has ended");
    assert_eq!((outcomes[1].applied, ledger.end), (true, (time + 10) >> RULES.epoch_log));
    prove(ends, witness);
}

#[test]
fn no_message_through_the_vault_is_taken_inside_a_batch() {
    StableProver::init();
    let entries = [entry(3, &[w(0x61)], b"a"), entry(3, &[w(0x62)], b"b")];
    let messages = batch(1, 2_500, Verdict::Accepted, &entries[..], &[]);
    let (open, ..) = run(&Ledger::default(), &messages[..2], &honest);
    assert!(open.cursor.is_open());
    // The prover passes a message through the vault off as the next: the leaf refuses before anything else.
    let mut hints = Hints::default();
    hints.push("as_ledger", open.cells());
    hints.push("stub_before", cells(&APP).to_vec());
    hints.push("stub_messages", vec![gpow(1)]);
    hints.push("stub_what", vec![number_cell(0)]);
    hints.push("stub_digests", [cells(&w(1)), cells(&w(2))].concat());
    let mut after = open.clone();
    let mut sink = Hints::default();
    let queued = aseity::Entry::Queued { origin: w(3), value: [0; 32] };
    after.inbox = aseity::h(&open.inbox, &queued.commitment(&w(1), &w(2)));
    sink.push("as_from", [cells(&w(3)), cells(&[0; 32])].concat());
    hints.extend(sink);
    let ends = Ends::of(&APP, &open, &APP, &after);
    assert!(KIND.leaf_refusal::<StableProver>(&DOMAIN, ends, hints.0).is_some());
}

#[test]
fn the_largest_entry_the_hub_takes_proves_in_one_leaf() {
    StableProver::init();
    // `Uploads.appendEntry` takes outputs of 192 bytes and 257 tags, and a payload of `Codec.MAX_BYTES`: a leaf must
    // reach `e_m` through such an entry whatever it holds, so it must prove (here it applies, the costlier way).
    let tags: Vec<Word> = (0..257u32).map(|k| keccak256::hash(&k.to_le_bytes())).collect();
    let largest = entry(3, &tags, &vec![0x5c; aseity::posted::MAX_STREAM]);
    let messages = batch(1, 2_500, Verdict::Accepted, std::slice::from_ref(&largest), &[]);
    let (ledger, ends, witness, outcomes) = run(&Ledger::default(), &messages, &honest);
    assert!(outcomes[0].applied);
    assert_eq!(ledger.tags.slots(), 258);
    let at = std::time::Instant::now();
    let (proof, stats) = prove(ends, witness);
    println!("the largest entry: {} cycles, proved in {:.1} s", stats.cycles, at.elapsed().as_secs_f64());
    assert!(proof.verify(&KIND));
    // The join lifts it: the kind's rows fit the pages a lift reads, and the leaf's proof is one the guest verifies.
    println!("the stand-in kind: {} pages of {MAX_PAGES}", KIND.pages());
    assert!(KIND.pages() <= MAX_PAGES);
    let at = std::time::Instant::now();
    let (node, stats) = prove_lift::<StableProver>(&KIND, &proof, 1).expect("the largest entry's leaf lifts");
    println!("its lift: {} cycles, {} bytes, {:.1} s", stats.cycles, node.proof.len(), at.elapsed().as_secs_f64());
    assert!(node.verify());
}

#[test]
fn two_leaves_chain_across_a_batch_and_the_chain_settles() {
    StableProver::init();
    // Leaf A ends inside the batch, stating the unsettled inbox; leaf B closes it. Their lifts chain, and the chain
    // states the inbox word.
    let entries = [entry(3, &[w(0x81)], b"one"), entry(3, &[w(0x82)], b"two"), entry(3, &[w(0x83)], b"three")];
    let mut messages = batch(1, 1_500, Verdict::Rejected, &entries[..1], &[]);
    messages.extend(batch(2, 2_500, Verdict::Accepted, &entries, &[]));
    let (middle, ends_a, witness_a, _) = run(&Ledger::default(), &messages[..3], &honest);
    assert!(middle.cursor.is_open());
    let (last, ends_b, witness_b, _) = run(&middle, &messages[3..], &honest);
    assert!(!last.cursor.is_open());
    assert_eq!(ends_a.inbox, aseity::unsettled(&middle.inbox_word()));
    assert_eq!(ends_b.inbox, last.inbox_word());
    let (a, _) = prove(ends_a, witness_a);
    let (b, _) = prove(ends_b, witness_b);
    let lift_a = prove_lift::<StableProver>(&KIND, &a, 1).expect("A lifts").0;
    let lift_b = prove_lift::<StableProver>(&KIND, &b, 1).expect("B lifts").0;
    let (chain, _) = prove_chain::<StableProver>(&[lift_a, lift_b], 1).expect("the lifts chain");
    assert!(chain.verify());
    match &chain.claim {
        Claim::One { ends, .. } => assert_eq!(ends.inbox, last.inbox_word(), "the chain ends at a batch boundary"),
        other => panic!("a chain claims one span: {other:?}"),
    }
}

#[test]
fn a_marker_waits_for_the_open_batch_and_a_tampered_entry_never_closes_it() {
    StableProver::init();
    let entries = [entry(3, &[w(0x91)], b"a"), entry(3, &[w(0x92)], b"b")];
    let messages = batch(1, 2_500, Verdict::Accepted, &entries, &[]);
    let (open, ..) = run(&Ledger::default(), &messages[..2], &honest);
    assert!(open.cursor.is_open());

    // A marker taken while the cursor is open: the leaf refuses it.
    let mut hints = Hints::default();
    hints.push("as_ledger", open.cells());
    hints.push("stub_before", cells(&APP).to_vec());
    hints.push("stub_messages", vec![gpow(1)]);
    hints.push("stub_what", vec![number_cell(1)]);
    let mut after = open.clone();
    after.cursor = Default::default();
    after.take_marker(&w(7), &w(7), 2_600, Verdict::Rejected, &RULES, &mut hints);
    let ends = Ends::of(&APP, &open, &APP, &after);
    let why = KIND.leaf_refusal::<StableProver>(&DOMAIN, ends, hints.0).expect("a marker inside a batch is refused");
    assert!(!why.contains("witness stream"), "refused by a check: {why}");

    // The batch's second entry, tampered: its hash leaves `e` short of `e_m`, so the cursor stays open, and every
    // span after it states the unsettled inbox until the true entry comes; no settlement takes it.
    let mut tampered = entries[1].clone();
    tampered.payload = b"c".to_vec();
    let forged = [messages[0].clone(), messages[1].clone(), Message::Entry { entry: tampered, kind: true }];
    let (still, ends, witness, outcomes) = run(&Ledger::default(), &forged, &honest);
    assert!(!outcomes[1].closed && still.cursor.is_open());
    assert_eq!(ends.inbox, aseity::unsettled(&still.inbox_word()));
    prove(ends, witness);
}

/// The standard's ledger held to the totality harness (`hub::posted::conformance`): each delivered entry is a batch
/// of one, its marker then the entry; what the hub refuses at append (another chain, hub or machine, a payload its
/// credential does not sign) is refused here by the same checks, since no such entry is ever delivered. The inbox is
/// everything a consumed entry moves (the inbox word, the cursor and the latest end); the rest, the spent tags.
#[derive(Clone)]
struct OnTheStandard {
    ledger: Ledger,
    context: hub::posted::conformance::Context,
    batches: u8,
}

impl OnTheStandard {
    fn new(context: hub::posted::conformance::Context) -> Self {
        let mut machine = Self { ledger: Ledger::default(), context, batches: 0 };
        // A rejected batch in the same epoch primes the window: its end is now.
        let time = context.epoch << RULES.epoch_log;
        machine.ledger.take_marker(&w(0xee), &w(0xee), time, Verdict::Rejected, &RULES, &mut Hints::default());
        machine
    }

    /// What the hub checks at append (`Uploads.appendEntry`).
    fn appends(&self, entry: &Entry) -> bool {
        let c = &self.context;
        let word = |k: usize| entry.outputs.get(32 * k..32 * k + 32).map(|w| <Word>::try_from(w).unwrap());
        entry.outputs.len() >= 192
            && entry.machine == c.machine
            && word(0) == Some(keccak256::hash(&entry.payload))
            && word(1) == Some(aseity::posted::number(c.chain))
            && word(2) == Some(aseity::posted::address(&c.hub))
            && word(3) == Some(aseity::posted::number(c.machine))
    }
}

impl hub::posted::conformance::Machine for OnTheStandard {
    fn inbox(&self) -> Word {
        let l = &self.ledger;
        aseity::h(&aseity::h(&l.inbox_word(), &l.cursor.entries), &aseity::posted::number(l.end))
    }

    fn rest(&self) -> Word {
        aseity::h(&self.ledger.tags.root(), &aseity::posted::number(self.ledger.tags.slots()))
    }

    fn consume(&mut self, entry: &Entry, accepted: bool) -> hub::posted::conformance::Outcome {
        use hub::posted::conformance::Outcome;
        self.batches += 1;
        let time = self.context.epoch << RULES.epoch_log;
        let verdict = if accepted { Verdict::Accepted } else { Verdict::Rejected };
        let e_m = entries_step(&[0; 32], &entry.hash());
        self.ledger.take_marker(&w(self.batches), &e_m, time, verdict, &RULES, &mut Hints::default());
        if !accepted {
            return Outcome::Refused("its batch was rejected".into());
        }
        let appends = self.appends(entry);
        let consumed = self.ledger.take_entry(entry, &RULES, appends, &mut Hints::default());
        assert!(consumed.closed);
        match (consumed.applied, consumed.refusal) {
            (true, _) => Outcome::Applied,
            (false, Some(why)) => Outcome::Refused(format!("{why:?}")),
            (false, None) => Outcome::Refused("the hub refuses it at append".into()),
        }
    }
}

#[test]
fn the_standards_ledger_consumes_every_class_of_entry() {
    use hub::posted::conformance::{Context, check};
    let epoch = 2;
    let context = Context { chain: 1, hub: HUB, machine: 0, epoch, bound: epoch + RULES.life };
    let good = entry(epoch + 1, &[w(0x71), w(0x72)], b"good");
    check(&OnTheStandard::new(context), &context, &good).expect("the standard's ledger consumes every class");
}
