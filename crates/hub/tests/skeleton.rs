//! The hub on a stand-in app that advances a 32-byte value by one hash: an app's leaf proves on its own, lifts,
//! chains and bundles, and each kind of node refuses what it should.

use hub::*;
use isa::Prover;
use lean_vm_core::StableProver;
use std::sync::LazyLock;

const DOMAIN: Word = [0x5a; 32];
const OTHER: Word = [0x5b; 32];

static STUB: LazyLock<App> = LazyLock::new(|| App::new(STUB_LEAF).expect("the stand-in compiles"));

fn cells(word: &Word) -> Vec<verifier::E> {
    <[verifier::E; 2]>::from(verifier::Digest(*word).halves()).to_vec()
}

/// The stand-in's step: the value after is the hash of the value before with itself, and so is the inbox word.
fn stub(before: Word) -> (Ends, Witness) {
    let after = keccak256::hash_pair(&before, &before);
    let ledger = aseity::Ledger::default();
    let ends = Ends::of(&before, &ledger, &after, &ledger);
    (ends, vec![("stub_before".to_string(), vec![cells(&before)]), ("as_ledger".to_string(), vec![aseity::Ledger::default().cells()])])
}

fn leaf(app: &App, domain: &Word, before: Word, rate: usize) -> LeafProof {
    let (ends, witness) = stub(before);
    let (proof, stats) = app.prove_leaf::<StableProver>(domain, ends, witness, rate).expect("a leaf proves");
    println!("app leaf: {} cycles, proof {} bytes", stats.cycles, proof.proof.len());
    proof
}

fn lift(app: &App, leaf: &LeafProof, rate: usize) -> NodeProof {
    let started = std::time::Instant::now();
    let (proof, stats) = prove_lift::<StableProver>(app, leaf, rate).expect("a lift proves");
    println!(
        "lift: {} cycles, proof {} bytes, {:.2} s",
        stats.cycles,
        proof.proof.len(),
        started.elapsed().as_secs_f64()
    );
    proof
}

/// `n` lifted leaves in a row, from `start`.
fn lifts(app: &App, domain: &Word, start: Word, n: usize, rate: usize) -> Vec<NodeProof> {
    let mut out: Vec<NodeProof> = Vec::new();
    let mut at = start;
    for _ in 0..n {
        let proof = leaf(app, domain, at, rate);
        at = keccak256::hash_pair(&at, &at);
        out.push(lift(app, &proof, rate));
    }
    out
}

fn chain(children: &[NodeProof], rate: usize) -> NodeProof {
    let started = std::time::Instant::now();
    let (proof, stats) = prove_chain::<StableProver>(children, rate).expect("a chain proves");
    println!(
        "chain of {}: {} cycles, proof {} bytes, {:.2} s",
        children.len(),
        stats.cycles,
        proof.proof.len(),
        started.elapsed().as_secs_f64()
    );
    proof
}

fn bundle(children: &[NodeProof], rate: usize) -> NodeProof {
    let started = std::time::Instant::now();
    let (proof, stats) = prove_bundle::<StableProver>(children, rate).expect("a bundle proves");
    println!(
        "bundle of {}: {} cycles, proof {} bytes, {:.2} s",
        children.len(),
        stats.cycles,
        proof.proof.len(),
        started.elapsed().as_secs_f64()
    );
    proof
}

fn span(node: &NodeProof) -> (Word, Word, Ends) {
    match &node.claim {
        Claim::One { program, domain, ends } => (*program, *domain, *ends),
        Claim::List(_) | Claim::Fact { .. } | Claim::Message { .. } | Claim::Batch { .. } => panic!("a node of one machine"),
    }
}

#[test]
fn an_app_lifts_chains_and_bundles() {
    StableProver::init();
    let guest = unified_guest();
    println!(
        "hub guest: {} instructions, padded to 2^{}",
        guest.code_len(),
        guest.prog.len().trailing_zeros()
    );
    let app = &*STUB;
    println!("stand-in app: {} instructions, {} pages, id {:02x?}", app.program().code_len(), app.pages(), &app.id()[..4]);

    // An app's leaf, on its own.
    let first = leaf(app, &DOMAIN, [1; 32], 1);
    assert!(first.verify(app), "an app's leaf verifies");

    // Lifted: a node of the hub's bytecode, with the app's id in its claim.
    let lifted = lift(app, &first, 1);
    assert!(lifted.verify(), "a lift verifies");
    assert_eq!(span(&lifted), (app.id(), DOMAIN, first.ends));

    // Four leaves of one machine, chained in pairs, then a chain of chains.
    let run = lifts(app, &DOMAIN, [2; 32], 4, 1);
    let left = chain(&run[..2], 1);
    assert!(left.verify(), "a chain of two verifies");
    assert_eq!(span(&left).2.before, span(&run[0]).2.before);
    assert_eq!(span(&left).2.after, span(&run[1]).2.after);
    let right = chain(&run[2..], 1);
    let top = chain(&[left.clone(), right.clone()], 1);
    assert!(top.verify(), "a chain of chains verifies");
    assert_eq!(span(&top).2.inbox, span(&run[3]).2.inbox);

    // A second machine of the same app, and a bundle of both machines' spans.
    let other = lifts(app, &OTHER, [3; 32], 1, 1);
    let both = bundle(&[top.clone(), other[0].clone()], 1);
    assert!(both.verify(), "a bundle verifies");
    assert_eq!(both.claim, Claim::List(vec![top.claim.word(), other[0].claim.word()]));

    // A chain refuses children that do not chain, and children of two machines.
    assert!(prove_chain::<StableProver>(&[right.clone(), left.clone()], 1).is_err());
    assert!(prove_chain_forged::<StableProver>(&[right.clone(), left.clone()], 1, |_| {}).is_err(), "spans out of order");
    assert!(prove_chain_forged::<StableProver>(&[left.clone(), other[0].clone()], 1, |_| {}).is_err(), "two machines");
    // A chain refuses a bundle as a child, and a bundle's children are whatever nodes they are.
    assert!(prove_chain_forged::<StableProver>(&[left.clone(), both.clone()], 1, |_| {}).is_err(), "a bundle in a chain");
}

/// An app that proves any span it is told.
const EVIL_LEAF: &str = include_str!("../guests/evil_leaf.py");

fn g(n: usize) -> primitives::field::F128 {
    primitives::field::F128::from(primitives::field::g_pow(n))
}

#[test]
fn a_lift_answers_for_the_app_it_names() {
    StableProver::init();
    let app = &*STUB;
    let evil = App::new(EVIL_LEAF).expect("the checkless app compiles");
    assert_ne!(app.id(), evil.id());

    // The attack the id stops. The checkless app proves a span the stand-in never made, and is told the stand-in's
    // id is its own: its proof is a valid execution, and it publishes the stand-in's id.
    let from = aseity::Ledger::default();
    let to = aseity::Ledger { inbox: [9; 32], ..Default::default() };
    let lie = Ends::of(&[7; 32], &from, &[8; 32], &to);
    let told = [[7; 32], [8; 32]].iter().flat_map(cells).collect();
    let witness = vec![
        ("evil_ends".to_string(), vec![told]),
        ("as_ledger".to_string(), vec![from.cells()]),
        ("evil_ledger".to_string(), vec![to.cells()]),
    ];
    let (forged, _) = evil
        .prove_leaf_as::<StableProver>(&app.id(), &DOMAIN, lie, None, witness.clone(), 1)
        .expect("the checkless app proves what it is told");
    assert!(forged.verify_execution(&evil), "the forgery is a valid proof of the checkless app");
    assert_eq!(forged.program, app.id(), "and it claims the stand-in's id");
    // Lifted with the stand-in's rows, under the checkless app's IV: the id is the stand-in's, the proof verifies,
    // and the rows do not evaluate to what the proof's bytecode does.
    assert!(prove_lift_as::<StableProver>(app, &evil, &forged, 1, |_| {}).is_err(), "another program's proof");
    // Lifted with its own rows it would have to publish its own id, which the proof does not.
    assert!(prove_lift_as::<StableProver>(&evil, &evil, &forged, 1, |_| {}).is_err(), "another program's rows");
    // Told the truth about its id, the checkless app lifts as itself: the hub does not judge what an app checks.
    let (honest, _) = evil.prove_leaf::<StableProver>(&DOMAIN, lie, witness, 1).expect("the checkless app proves");
    let (lifted, _) = prove_lift::<StableProver>(&evil, &honest, 1).expect("an app lifts as itself");
    assert!(lifted.verify());
    assert_eq!(span(&lifted).0, evil.id());

    // A lift is given the app's rows and no others.
    let good = leaf(app, &DOMAIN, [1; 32], 1);
    let refuses = |what: &str, forge: &dyn Fn(&mut Hints)| {
        assert!(prove_lift_as::<StableProver>(app, app, &good, 1, forge).is_err(), "{what}");
    };
    refuses("one word of one row", &|hints| hints.entry_mut("app_block", 0)[0].c0 ^= 1);
    refuses("a cell no row reads", &|hints| {
        let last = hints.stream_mut("app_block").len() - 1;
        hints.entry_mut("app_block", last)[16].c0 ^= 1
    });
    refuses("a page too few", &|hints| {
        hints.entry_mut("lift_head", 0)[0] = g(0);
        hints.stream_mut("app_block").clear();
    });
    refuses("a page too many", &|hints| {
        hints.entry_mut("lift_head", 0)[0] = g(2);
        let zeros = vec![primitives::field::F128::ZERO; 17];
        hints.stream_mut("app_block").extend(std::iter::repeat_n(zeros, PAGE_CHUNKS));
    });
    refuses("more pages than a lift reads", &|hints| hints.entry_mut("lift_head", 0)[0] = g(MAX_PAGES + 1));
    refuses("another statement", &|hints| hints.entry_mut("lift_head", 0)[1].c0 ^= 1);
    refuses("another IV for the app", &|hints| hints.entry_mut("lift_head", 0)[3].c0 ^= 1);
    // The honest lift, through the same door.
    assert!(prove_lift_as::<StableProver>(app, app, &good, 1, |_| {}).is_ok());
}

#[test]
fn joins_refuse_what_they_were_not_shown() {
    StableProver::init();
    let app = &*STUB;
    let run = lifts(app, &DOMAIN, [2; 32], 2, 1);
    let other = lifts(app, &OTHER, [3; 32], 1, 1);

    let chain_refuses = |what: &str, forge: &dyn Fn(&mut Hints)| {
        assert!(prove_chain_forged::<StableProver>(&run, 1, forge).is_err(), "{what}");
    };
    chain_refuses("another app's id", &|hints| hints.entry_mut("chain_meta", 0)[0].c0 ^= 1);
    chain_refuses("another machine", &|hints| hints.entry_mut("chain_meta", 0)[2].c0 ^= 1);
    chain_refuses("another start", &|hints| hints.entry_mut("chain_before", 0)[0].c0 ^= 1);
    chain_refuses("another end", &|hints| hints.entry_mut("chain_after", 1)[0].c0 ^= 1);
    chain_refuses("another inbox", &|hints| hints.entry_mut("chain_after", 1)[2].c0 ^= 1);
    chain_refuses("another proving environment", &|hints| hints.entry_mut("hub_head", 0)[2].c0 ^= 1);
    chain_refuses("a child's deferred claim", &|hints| hints.entry_mut("child_defer", 0)[0].c0 ^= 1);
    chain_refuses("no children", &|hints| hints.entry_mut("hub_head", 0)[1] = g(0));
    chain_refuses("a child fewer than its span", &|hints| hints.entry_mut("hub_head", 0)[1] = g(1));
    assert!(prove_chain_forged::<StableProver>(&run, 1, |_| {}).is_ok(), "the honest chain, through the same door");

    let pair = [run[0].clone(), other[0].clone()];
    let bundle_refuses = |what: &str, forge: &dyn Fn(&mut Hints)| {
        assert!(prove_bundle_forged::<StableProver>(&pair, 1, forge).is_err(), "{what}");
    };
    bundle_refuses("a word no child published", &|hints| hints.entry_mut("bundle_words", 0)[2].c0 ^= 1);
    bundle_refuses("a word past the children", &|hints| hints.entry_mut("bundle_words", 0)[4].c0 ^= 1);
    bundle_refuses("a word listed and not verified", &|hints| hints.entry_mut("hub_head", 0)[1] = g(1));
    bundle_refuses("no children", &|hints| hints.entry_mut("hub_head", 0)[1] = g(0));
    bundle_refuses("another proving environment", &|hints| hints.entry_mut("hub_head", 0)[3].c0 ^= 1);
    // Told it is a chain, a bundle's witness is not one.
    bundle_refuses("a bundle told it is a chain", &|hints| hints.entry_mut("hub_head", 0)[0] = g(1));
    let both = bundle(&pair, 1);
    assert!(both.verify());
    // A bundle of one bundle, the shape of a settlement's root: its word is a list of the one word, which is
    // neither the inner list nor its words, and it is held to the inner proof as any child is.
    let outer = bundle(std::slice::from_ref(&both), 1);
    assert!(outer.verify(), "a bundle of a bundle verifies");
    assert_eq!(outer.claim, Claim::List(vec![both.claim.word()]));
    assert_ne!(outer.claim.word(), both.claim.word());
    let nested_refuses = |what: &str, forge: &dyn Fn(&mut Hints)| {
        assert!(prove_bundle_forged::<StableProver>(std::slice::from_ref(&both), 1, forge).is_err(), "{what}");
    };
    nested_refuses("another inner word", &|hints| hints.entry_mut("bundle_words", 0)[0].c0 ^= 1);
    let mut inner_first = Vec::new();
    prove_bundle_forged::<StableProver>(&pair, 1, |hints| inner_first = hints.entry_mut("bundle_words", 0)[..2].to_vec())
        .expect("the honest bundle");
    nested_refuses("the inner bundle's first word in its place", &|hints| {
        hints.entry_mut("bundle_words", 0)[..2].clone_from_slice(&inner_first);
    });
    nested_refuses("a second word beside it", &|hints| hints.entry_mut("bundle_words", 0)[2].c0 ^= 1);
    nested_refuses("the inner bundle's deferred claim", &|hints| hints.entry_mut("child_defer", 0)[0].c0 ^= 1);
    nested_refuses("told it is a chain", &|hints| hints.entry_mut("hub_head", 0)[0] = g(1));
    // The order of a bundle's words is its children's.
    let swapped = bundle(&[other[0].clone(), run[0].clone()], 1);
    assert_ne!(both.claim.word(), swapped.claim.word());
}
