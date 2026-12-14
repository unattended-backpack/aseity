//! The outcome is the prover's to compute, not to choose: a transfer, a withdrawal or a deposit that passes cannot be
//! proven as one that does nothing, nor the reverse; what a message is cannot be said otherwise; no cell the leaf is
//! told can be another; and a witnessed message is no coins machine's.
mod common;

use aseity::posted::Entry as Posted;
use aseity::{Entry, Hints, address, exit_leaf, flat, gpow, number};
use coins::{Ledger, RULES, SPENT, Transfer, ZERO, mint, mint_id};
use coinsapp::witness::{self, Message};
use common::*;
use hub::Ends;
use verifier::E;

/// `ledger` after `messages`, every entry refused by the kind: the state a prover claims when it says a transfer did
/// nothing.
fn skipped(ledger: &Ledger, messages: &[Message]) -> Ledger {
    let mut out = ledger.clone();
    for message in messages {
        match message {
            Message::Vault(posting) => {
                out.take(posting).unwrap();
            }
            Message::Marker { batch, e_m, time, verdict } => out.take_marker(batch, e_m, *time, *verdict, &mut Hints::default()),
            Message::Entry(entry) => {
                out.standard.take_entry(entry, &RULES, false, &mut Hints::default());
            }
        }
    }
    out
}

/// The leaf of `messages` from `start`, honest, which proves; and the ledger it leaves.
fn honest(start: &Ledger, messages: &[Message]) -> (witness::Leaf, Ledger) {
    let mut ledger = start.clone();
    let leaf = witness::leaf_of(&mut ledger, &domain(), messages);
    assert_eq!(refusal(&domain(), ends(&leaf), &leaf.streams), None);
    assert_eq!(refusal(&domain(), ends(&leaf), &padded(&leaf.streams)), None, "more witness than it reads changes nothing");
    (leaf, ledger)
}

/// The claim of a run from `leaf`'s start that ends at `after`.
fn claim(leaf: &witness::Leaf, after: &Ledger) -> Ends {
    Ends { before: leaf.before, after: after.configuration(), inbox: after.inbox() }
}

/// Every entry of `cs_outcome` set to `ok`.
fn outcome(streams: &witness::Streams, ok: u64) -> witness::Streams {
    let n = entries(streams, "cs_outcome").len();
    replaced(streams, "cs_outcome", vec![vec![E::new(ok, 0)]; n])
}

#[test]
fn the_prover_has_no_say() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let mut start = holding(&[(0, coin(a, 100)), (1, coin(a, 50))], &[]);
    // A purse that backs the coins, for a withdrawal to pay from.
    start.standard.held = number(150);
    let mut kinds = Kinds::new();

    // A transfer that passes, claimed to have done nothing.
    let good = batch(&start, &[entry(&pay(0, 1, b, 120), &ALICE, 1)]);
    let (honest_leaf, applied) = honest(&start, &good);
    assert_ne!(applied.tree.root(), start.tree.root());
    // A transfer is told the leaves and paths of the coins it would make whether or not it passes: two beyond the two
    // it spends by.
    assert_eq!(entries(&honest_leaf.streams, "cs_path").len(), 4);
    let skip = skipped(&start, &good);
    refused("a passing transfer proven as nothing", &mut kinds, &domain(), claim(&honest_leaf, &skip), &padded(&outcome(&honest_leaf.streams, 0)));
    refused("a passing transfer said refused, claimed as passed", &mut kinds, &domain(), ends(&honest_leaf), &padded(&outcome(&honest_leaf.streams, 0)));

    // Another key's coins: Bob's credential on Alice's coins does nothing. Claimed to have passed, told what a passing
    // transfer of Bob's own coins is told.
    let theft = batch(&start, &[entry(&pay(0, 1, b, 120), &BOB, 2)]);
    let (theft_leaf, robbed) = honest(&start, &theft);
    assert_eq!(robbed.tree.root(), start.tree.root());
    let mut bobs = holding(&[(0, coin(b, 100)), (1, coin(b, 50))], &[]);
    bobs.standard = start.standard.clone();
    let (as_bob_leaf, as_bob) = honest(&bobs, &theft);
    let passed = Ends { before: theft_leaf.before, after: as_bob.configuration(), inbox: as_bob.inbox() };
    refused("another key's coins proven as spent", &mut kinds, &domain(), passed, &padded(&outcome(&theft_leaf.streams, 1)));
    let mut lied = outcome(&theft_leaf.streams, 1);
    for name in ["cs_leaf", "cs_coin", "cs_path"] {
        lied = replaced(&lied, name, entries(&as_bob_leaf.streams, name).to_vec());
    }
    refused("another key's coins said to be the credential's", &mut kinds, &domain(), passed, &padded(&lied));

    // An entry of another kind, and one the standard refuses (its tag spent by the one before it), claimed to apply.
    let mut other = entry(&pay(0, 1, b, 120), &ALICE, 3);
    other.kind = 2;
    let kind_run = batch(&start, &[other.clone()]);
    let (kind_leaf, _) = honest(&start, &kind_run);
    let mut forced = skipped(&start, &kind_run[..kind_run.len() - 1]);
    forced.standard.take_entry(&other, &RULES, true, &mut Hints::default());
    refused("an entry of another kind proven as applied", &mut kinds, &domain(), claim(&kind_leaf, &forced), &padded(&outcome(&kind_leaf.streams, 1)));
    let one = entry(&pay(0, 0, b, 10), &ALICE, 4);
    let replay = batch(&start, &[one.clone(), one.clone()]);
    let (replay_leaf, replayed) = honest(&start, &replay);
    assert_eq!(replay_leaf.outcomes[1], coins::Outcome::Refused(aseity::Refusal::Spent));
    let told = replaced(&replay_leaf.streams, "cs_outcome", vec![vec![E::new(1, 0)], vec![E::new(1, 0)]]);
    refused("a replay proven as applied", &mut kinds, &domain(), ends(&replay_leaf), &padded(&told));
    assert_ne!(replayed.tree.root(), start.tree.root());

    // A withdrawal that passes, claimed to have done nothing, or to have paid another account; and one the purse cannot
    // pay, claimed to have paid.
    let drawn = batch(&start, &[entry(&Transfer::withdraw([id(0), id(1)], &ALICE_L1, number(120)), &ALICE, 5)]);
    let (draw_leaf, paid_out) = honest(&start, &drawn);
    assert_eq!(paid_out.standard.outbox.leaves, [exit_leaf(&address(&ALICE_L1), &number(120))]);
    refused("a passing withdrawal proven as nothing", &mut kinds, &domain(), claim(&draw_leaf, &skipped(&start, &drawn)), &padded(&outcome(&draw_leaf.streams, 0)));
    let mut misdirected = paid_out.clone();
    misdirected.standard.outbox.leaves[0] = exit_leaf(&address(&BOB_L1), &number(120));
    refused("a withdrawal proven as paid to another account", &mut kinds, &domain(), claim(&draw_leaf, &misdirected), &padded(&draw_leaf.streams));
    let mut unbacked = start.clone();
    unbacked.standard.held = number(100);
    let (poor_leaf, poor) = honest(&unbacked, &drawn);
    assert_eq!(poor_leaf.outcomes, [coins::Outcome::Nothing(coins::Why::Full)]);
    assert_eq!(poor.tree.root(), start.tree.root());
    let told = replaced(&outcome(&poor_leaf.streams, 1), "as_path", entries(&draw_leaf.streams, "as_path").to_vec());
    let mut drained = paid_out.clone();
    drained.standard.held = ZERO;
    refused("a withdrawal the purse cannot pay proven as paid", &mut kinds, &domain(), claim(&poor_leaf, &drained), &padded(&told));

    // A deposit claimed to have been refunded, told the outbox's path a refund is told; and claimed to have kept the
    // wei and made no coin. A paid stream of no kind claimed to have made a deposit's coin.
    let dep = [deposit(&b, 1, 100)];
    let (dep_leaf, deposited) = honest(&start, &dep);
    let mut long = mint(&b, &salt(1));
    long.push(0);
    let none = [paid(&long, b"", 100)];
    let (none_leaf, nowhere) = honest(&start, &none);
    assert_eq!(nowhere.standard.outbox.exits(), 1);
    let mut would = deposited.clone();
    would.standard.inbox = nowhere.accumulator();
    let told = replaced(&none_leaf.streams, "cs_path", entries(&dep_leaf.streams, "cs_path").to_vec());
    let told = replaced(&told, "cs_leaf", entries(&dep_leaf.streams, "cs_leaf").to_vec());
    refused("a paid stream of no kind proven as a deposit", &mut kinds, &domain(), claim(&none_leaf, &would), &padded(&told));
    let mut refunded = start.clone();
    let Message::Vault(posting) = &dep[0] else { unreachable!() };
    let mut unused = Hints::default();
    refunded.standard.take(&posting.entry, &flat(&posting.first), &flat(&posting.second), &mut unused);
    assert!(refunded.standard.exit(true, &address(&ALICE_L1), &number(100), &mut unused));
    let told = replaced(&dep_leaf.streams, "as_path", entries(&none_leaf.streams, "as_path").to_vec());
    refused("a deposit proven as refunded", &mut kinds, &domain(), claim(&dep_leaf, &refunded), &padded(&told));
    let mut kept = deposited.clone();
    kept.tree = start.tree.clone();
    refused("a deposit proven as wei kept and no coin", &mut kinds, &domain(), claim(&dep_leaf, &kept), &padded(&dep_leaf.streams));

    // A transfer proven for another machine: the leaf is handed the other's domain, and the ids it makes differ.
    refused("another machine's proof", &mut kinds, &[4u8; 32], ends(&honest_leaf), &padded(&honest_leaf.streams));
    println!("forged outcomes, by the function whose check refused each: {kinds:?}");

    // Every cell the leaf is told is bound: of the transfer's run, every stream; of the withdrawal's, the standard's.
    let mut cells = Kinds::new();
    let tried = every_cell(&honest_leaf, &[], &mut cells)
        + every_cell(&draw_leaf, &["as_ledger", "as_ehead", "as_path", "cs_outcome"], &mut cells);
    println!("{tried} cells changed one at a time, each refused by a check; by function: {cells:?}");
}

/// What a message is (`cs_what`) is not the prover's to say: a deposit's, a marker's and an entry's leaves, each told
/// it is either of the other two, are refused. A reveal's own bindings are `tests/standard.rs`'s.
#[test]
fn what_a_message_is_is_bound() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let mut start = holding(&[(0, coin(a, 100))], &[]);
    start.standard.end = 1;
    let t = entry(&pay(0, 0, b, 10), &ALICE, 1);
    let marker = batch(&start, std::slice::from_ref(&t));
    let mut primed = start.clone();
    witness::leaf_of(&mut primed, &domain(), &marker[..1]);
    let runs: [(&str, Ledger, Vec<Message>); 3] =
        [("a deposit", start.clone(), vec![deposit(&a, 1, 5)]), ("a marker", start.clone(), marker[..1].to_vec()), ("an entry", primed, vec![Message::Entry(t)])];
    let leaves: Vec<witness::Leaf> = runs.iter().map(|(_, from, messages)| honest(from, messages).0).collect();
    let mut kinds = Kinds::new();
    let mut tried = 0;
    for ((what, _, _), leaf) in runs.iter().zip(&leaves) {
        for said in [0u64, 2, 3] {
            if entries(&leaf.streams, "cs_what")[0][0] == E::new(said, 0) {
                continue;
            }
            // Told another kind, the leaf reads streams it was never told, given here from the other runs: what stops
            // it must still be a check.
            let mut told = replaced(&leaf.streams, "cs_what", vec![vec![E::new(said, 0)]]);
            for other in &leaves {
                for (stream, held) in &other.streams {
                    if entries(&told, stream).is_empty() {
                        told = replaced(&told, stream, held.clone());
                    }
                }
            }
            refused(&format!("{what} said to be {said}"), &mut kinds, &domain(), ends(leaf), &padded(&told));
            tried += 1;
        }
    }
    assert_eq!(tried, 6);
    println!("what a message is, said otherwise: {kinds:?}");
}

/// A witnessed message through the vault is no coins machine's: the leaf refuses it, as the reference does.
#[test]
fn a_witnessed_message_is_refused_by_the_leaf() {
    let a = key(&ALICE);
    let start = Ledger::default();
    let bytes = mint(&a, &salt(1));
    let (whole_leaf, _) = honest(&start, &[whole(&bytes, b"")]);
    let mut claimed = start.clone();
    claimed.standard.take(&Entry::Witnessed, &flat(&bytes), &ZERO, &mut Hints::default());
    let told = replaced(&whole_leaf.streams, "as_entry", vec![vec![gpow(Entry::Witnessed.number())]]);
    let said = refused("a witnessed message", &mut Kinds::new(), &domain(), claim(&whole_leaf, &claimed), &padded(&told));
    assert!(said.contains("cs_message"), "refused by the leaf's own assertion: {said}");
}

/// A spent id is not the prover's to revive: a deposit whose id was spent cannot be proven as making its coin again,
/// and a transfer of a spent coin cannot be proven as spending it, even told the leaves of a tree where it is live.
#[test]
fn spent_ids_stay_spent() {
    let (a, b) = (key(&ALICE), key(&BOB));
    let mut kinds = Kinds::new();
    let minted = mint_id(&a, &salt(1));
    let live = Ledger::with(&[(minted, coin(a, 100))]);
    let mut start = live.clone();
    start.tree.set(&minted, SPENT);
    start.coins.clear();

    // The deposit again: honestly refunded. Claimed to have made its coin, told the leaves of the tree where the id is
    // free.
    let again = [deposit(&a, 1, 100)];
    let (honest_leaf, idle) = honest(&start, &again);
    assert_eq!(idle.tree.root(), start.tree.root());
    assert_eq!(idle.standard.outbox.exits(), 1);
    let (free_leaf, _) = honest(&Ledger::default(), &again);
    let mut revived = live.clone();
    let Message::Vault(posting) = &again[0] else { unreachable!() };
    revived.standard.take(&posting.entry, &flat(&posting.first), &flat(&posting.second), &mut Hints::default());
    let mut lied = honest_leaf.streams.clone();
    for name in ["cs_leaf", "cs_path"] {
        lied = replaced(&lied, name, entries(&free_leaf.streams, name).to_vec());
    }
    refused("a spent deposit id made again", &mut kinds, &domain(), claim(&honest_leaf, &revived), &padded(&lied));

    // A transfer of the spent coin: honestly nothing. Claimed to have passed, told the leaves where it is live.
    let transfer = [Message::Entry(entry(&Transfer::send([minted; 2], b, number(60)), &ALICE, 1))];
    let mut primed = start.clone();
    let mut live_primed = live.clone();
    for ledger in [&mut primed, &mut live_primed] {
        let marker = batch(ledger, &[Posted::clone(match &transfer[0] { Message::Entry(e) => e, _ => unreachable!() })]);
        witness::leaf_of(ledger, &domain(), &marker[..marker.len() - 1]);
    }
    let (honest_leaf, idle) = honest(&primed, &transfer);
    assert_eq!(idle.tree.root(), primed.tree.root());
    let (live_leaf, as_live) = honest(&live_primed, &transfer);
    assert_ne!(as_live.tree.root(), live.tree.root());
    let mut lied = outcome(&honest_leaf.streams, 1);
    for name in ["cs_leaf", "cs_coin", "cs_path"] {
        lied = replaced(&lied, name, entries(&live_leaf.streams, name).to_vec());
    }
    let mut spent_twice = as_live.clone();
    spent_twice.standard = idle.standard.clone();
    spent_twice.standard.tags = as_live.standard.tags.clone();
    refused("a spent coin spent again", &mut kinds, &domain(), claim(&honest_leaf, &spent_twice), &padded(&lied));
    println!("spent ids revived, by the function whose check refused each: {kinds:?}");
}
