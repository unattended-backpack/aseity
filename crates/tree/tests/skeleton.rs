//! The tree on a stand-in leaf that advances a 32-byte value by one hash: every node kind proves and verifies, and a
//! join refuses children that do not chain, another proving environment, another chain and a wrong deferred claim.

use isa::Prover;
use lean_vm_core::StableProver;
use tree::*;

const DOMAIN: Word = [0x5a; 32];

fn cells(word: &Word) -> Vec<verifier::E> {
    <[verifier::E; 2]>::from(verifier::Digest(*word).halves()).to_vec()
}

/// The stand-in's step: the value after is the hash of the value before with itself, and so is the inbox word.
fn stub(before: Word) -> (Ends, Witness) {
    let after = keccak256::hash_pair(&before, &before);
    let ends = Ends {
        before,
        after,
        inbox: after,
    };
    (ends, vec![("bf_before".to_string(), vec![cells(&before)])])
}

fn leaf(before: Word, rate: usize) -> TreeProof {
    let (ends, witness) = stub(before);
    let (proof, stats) = prove_leaf::<StableProver>(&DOMAIN, ends, witness, rate).expect("a leaf proves");
    println!("leaf: {} cycles, proof {} bytes", stats.cycles, proof.proof.len());
    proof
}

/// `n` leaves in a row, from `start`.
fn leaves(start: Word, n: usize, rate: usize) -> Vec<TreeProof> {
    let mut out: Vec<TreeProof> = Vec::new();
    let mut at = start;
    for _ in 0..n {
        let proof = leaf(at, rate);
        at = proof.ends.after;
        out.push(proof);
    }
    out
}

fn join(children: &[TreeProof], rate: usize) -> TreeProof {
    let started = std::time::Instant::now();
    let (proof, stats) = prove_join::<StableProver>(&DOMAIN, children, rate).expect("a join proves");
    println!(
        "join of {}: {} cycles, proof {} bytes, {:.2} s",
        children.len(),
        stats.cycles,
        proof.proof.len(),
        started.elapsed().as_secs_f64()
    );
    proof
}

#[test]
fn every_node_kind_verifies_and_a_join_refuses_what_does_not_chain() {
    use_leaf(STUB_LEAF);
    StableProver::init();
    let guest = unified_guest();
    println!(
        "tree guest on the stand-in leaf: {} instructions, padded to 2^{}",
        guest.code_len(),
        guest.prog.len().trailing_zeros()
    );

    // A leaf alone, at both ends of the rate range.
    let single = leaf([1; 32], 1);
    assert!(single.verify(&DOMAIN), "a leaf verifies");
    assert!(!single.verify(&[0x5b; 32]), "a leaf is of one chain");
    assert!(leaf([1; 32], 4).verify(&DOMAIN), "a leaf verifies at rate 1/16");

    // Two leaves, then a join of joins: the span is the whole run.
    let run = leaves([2; 32], 4, 1);
    let left = join(&run[..2], 1);
    assert!(left.verify(&DOMAIN), "a join of two verifies");
    assert_eq!((left.ends.before, left.ends.after), (run[0].ends.before, run[1].ends.after));
    let right = join(&run[2..], 1);
    let top = join(&[left.clone(), right.clone()], 4);
    assert!(top.verify(&DOMAIN), "a join of joins verifies");
    assert_eq!(top.ends.before, [2; 32]);
    assert_eq!((top.ends.after, top.ends.inbox), (run[3].ends.after, run[3].ends.inbox));
    // A join of one child, and one of a leaf beside a join.
    assert!(join(std::slice::from_ref(&top), 1).verify(&DOMAIN), "a join of one verifies");
    let mixed = join(&[left.clone(), run[2].clone()], 1);
    assert!(mixed.verify(&DOMAIN), "a leaf beside a join verifies");
    assert_eq!(mixed.ends.after, run[2].ends.after);

    // The proof is bound to its span: another end, or another deferred value, does not verify.
    let mut moved = top.clone();
    moved.ends.after[0] ^= 1;
    assert!(!moved.verify(&DOMAIN), "another end does not verify");
    let mut moved = top.clone();
    moved.ends.inbox[31] ^= 1;
    assert!(!moved.verify(&DOMAIN), "another inbox word does not verify");

    // What the host refuses outright.
    assert_eq!(
        prove_join::<StableProver>(&DOMAIN, &[right.clone(), left.clone()], 1).err(),
        Some(TreeError::InvalidInput("the children's spans do not chain"))
    );

    // What the guest refuses, the host's check skipped. Children out of order: the second's statement is rebuilt from
    // the first's end, so its proof is of another statement.
    let refused = |children: &[TreeProof], forge: Box<dyn FnOnce(&mut Hints)>| {
        prove_join_forged::<StableProver>(&DOMAIN, children, 1, forge).err() == Some(TreeError::ProvingFailed)
    };
    assert!(refused(&[right.clone(), left.clone()], Box::new(|_| {})), "children out of order");
    // A gap: the first and the fourth leaf.
    assert!(refused(&[run[0].clone(), run[3].clone()], Box::new(|_| {})), "a gap between children");
    // The same honest pair, then one lie at a time.
    let pair = [left.clone(), right.clone()];
    assert!(!refused(&pair, Box::new(|_| {})), "the honest pair proves");
    let flip = |stream: &'static str, entry: usize, cell: usize| -> Box<dyn FnOnce(&mut Hints)> {
        Box::new(move |hints: &mut Hints| {
            let value = &mut hints.entry_mut(stream, entry)[cell];
            *value = *value + primitives::field::F192::ONE;
        })
    };
    assert!(refused(&pair, flip("tree_head", 0, 1)), "another proving environment");
    assert!(refused(&pair, flip("tree_head", 0, 3)), "another chain");
    assert!(refused(&pair, flip("tree_before", 0, 0)), "another start");
    assert!(refused(&pair, flip("tree_after", 0, 0)), "another boundary");
    assert!(refused(&pair, flip("tree_after", 1, 2)), "another inbox word");
    assert!(refused(&pair, flip("child_defer", 0, 0)), "another carried point");
    // The top limb of a carried word, which the statement's hash packs apart from its low limbs.
    let top = |stream: &'static str, entry: usize, cell: usize| -> Box<dyn FnOnce(&mut Hints)> {
        Box::new(move |hints: &mut Hints| {
            let value = &mut hints.entry_mut(stream, entry)[cell];
            *value = *value + primitives::field::F192::new(0, 0, 1);
        })
    };
    assert!(refused(&pair, top("child_defer", 0, 1)), "another carried point's top limb");
    let last = pair[1].defer_point().len();
    assert!(refused(&pair, flip("child_defer", 1, last)), "another carried value");
    assert!(refused(&pair, flip("bc_star_hint", 0, 0)), "another batched value");
}

#[test]
#[ignore = "sixteen leaves and their join: run with --ignored"]
fn sixteen_children_join() {
    use_leaf(STUB_LEAF);
    StableProver::init();
    let run = leaves([3; 32], 16, 1);
    let top = join(&run, 4);
    assert!(top.verify(&DOMAIN));
    assert_eq!((top.ends.before, top.ends.after), ([3; 32], run[15].ends.after));
}

/// Write a root for the on-chain verifier's trace: four leaves, two joins, their join at `TREE_ROOT_RATE` (default
/// 1/16), into the directory `TREE_DUMP` as `stubroot.bytecode`, `stubroot.public_input` and `stubroot.rate<r>.proof`.
#[test]
#[ignore = "writes artifacts: set TREE_DUMP and run with --ignored"]
fn dump_a_root() {
    let Ok(dir) = std::env::var("TREE_DUMP") else { return };
    let rate: usize = std::env::var("TREE_ROOT_RATE").ok().and_then(|r| r.parse().ok()).unwrap_or(4);
    let inner: usize = std::env::var("TREE_INNER_RATE").ok().and_then(|r| r.parse().ok()).unwrap_or(1);
    use_leaf(STUB_LEAF);
    StableProver::init();
    let run = leaves([4; 32], 4, inner);
    let top = join(&[join(&run[..2], inner), join(&run[2..], inner)], rate);
    assert!(top.verify(&DOMAIN));
    let dir = std::path::Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let stacked: Vec<u8> = unified_guest().stacked_bytecode().iter().flat_map(|w| w.to_le_bytes()).collect();
    std::fs::write(dir.join("stubroot.bytecode"), stacked).unwrap();
    std::fs::write(dir.join("stubroot.public_input"), top.public_input(&DOMAIN)).unwrap();
    std::fs::write(dir.join(format!("stubroot.rate{rate}.proof")), &top.proof).unwrap();
    println!("root: proof {} bytes at rate 1/{}", top.proof.len(), 1 << rate);

    // The same span as roots a contract settles: the join with its program opening, and one leaf alone.
    let program = commitment(4);
    let (settled, _) = prove_root_join(&DOMAIN, &[join(&run[..2], inner), join(&run[2..], inner)], rate, 4).unwrap();
    settled.verify(&DOMAIN, &program).expect("the root settles");
    std::fs::write(dir.join("stubsettle.proof"), &settled.proof).unwrap();
    std::fs::write(dir.join("stubsettle.settle"), settled.settle_file(&DOMAIN, &program)).unwrap();
    let (ends, witness) = stub([4; 32]);
    let (lone, _) = prove_root_leaf(&DOMAIN, ends, witness, rate, 4).unwrap();
    lone.verify(&DOMAIN, &program).expect("a lone leaf settles");
    std::fs::write(dir.join("stubleaf.proof"), &lone.proof).unwrap();
    std::fs::write(dir.join("stubleaf.settle"), lone.settle_file(&DOMAIN, &program)).unwrap();
    println!("settling roots: join {} bytes, leaf {} bytes", settled.proof.len(), lone.proof.len());
}

/// A root settles against the program commitment alone: the verifier holds the IV, the size, the commitment's root
/// and its rate, and no bytecode. Every lie about the program, the claims or the opening is refused.
#[test]
fn a_root_verifies_against_the_program_commitment() {
    use verifier::VerifierError;
    use_leaf(STUB_LEAF);
    StableProver::init();
    let run = leaves([5; 32], 3, 1);
    let program = commitment(4);
    println!("program commitment at rate 1/16: 2^{} words, root {:02x?}", program.log_stacked, &program.root[..8]);

    // A join as a root, and a leaf as a root: the leaf defers the all-zeros point.
    let started = std::time::Instant::now();
    let (root, stats) = prove_root_join(&DOMAIN, &[join(&run[..2], 1), run[2].clone()], 4, 4).expect("a root proves");
    println!(
        "root join: {} cycles, proof {} bytes with its program opening, {:.2} s",
        stats.cycles,
        root.proof.len(),
        started.elapsed().as_secs_f64()
    );
    let summary = root.verify(&DOMAIN, &program).expect("the root verifies against the commitment");
    assert_eq!(summary.log_inv_rate, 4);
    assert_eq!((root.ends.before, root.ends.after), ([5; 32], run[2].ends.after));
    let (ends, witness) = stub([6; 32]);
    let (lone, _) = prove_root_leaf(&DOMAIN, ends, witness, 1, 4).expect("a leaf proves as a root");
    lone.verify(&DOMAIN, &program).expect("a lone leaf verifies against the commitment");
    assert!(lone.defer_point().iter().all(|x| *x == verifier::E::ZERO));

    // The same node proved for the bytecode-holding verifier is another proof: it stops where the opening starts.
    let (plain, _) = prove_join::<StableProver>(&DOMAIN, &[join(&run[..2], 1), run[2].clone()], 4).unwrap();
    assert!(plain.verify(&DOMAIN));
    assert!(root.proof.len() > plain.proof.len());
    let claim = (plain.defer_point(), plain.defer_value());
    let short = verifier::verify_execution_committed(&program, &plain.public_input(&DOMAIN), &plain.proof, &[claim]);
    assert!(short.is_err(), "a proof without the opening does not settle");

    // Another chain, another program, another commitment, another rate.
    assert!(root.verify(&[0x5b; 32], &program).is_err(), "another chain");
    let mut other = program.clone();
    other.fiat_shamir_iv[0] ^= 1;
    assert!(root.verify(&DOMAIN, &other).is_err(), "another program");
    let mut other = program.clone();
    other.root[31] ^= 1;
    assert_eq!(root.verify(&DOMAIN, &other).err(), Some(VerifierError::ProgramRoot), "another commitment");
    let other = commitment(3);
    assert_eq!(root.verify(&DOMAIN, &other).err(), Some(VerifierError::ProgramRoot), "the commitment at another rate");
    let mut other = program.clone();
    other.log_inv_rate = 3;
    assert!(root.verify(&DOMAIN, &other).is_err(), "the right root read at another rate");

    // The deferred claim is in the statement, so a changed one is another public input. Hand the verifier the right
    // public input and a wrong claim: the opening itself refuses it.
    let public_input = root.public_input(&DOMAIN);
    let settle = |point: Vec<verifier::E>, value: verifier::E| {
        verifier::verify_execution_committed(&program, &public_input, &root.proof, &[(point, value)])
    };
    assert!(settle(root.defer_point(), root.defer_value()).is_ok());
    assert!(settle(root.defer_point(), root.defer_value() + verifier::E::ONE).is_err(), "another deferred value");
    let mut point = root.defer_point();
    point[3] = point[3] + verifier::E::ONE;
    assert!(settle(point, root.defer_value()).is_err(), "another deferred point");
    let mut point = root.defer_point();
    point.pop();
    assert_eq!(settle(point, root.defer_value()).err(), Some(VerifierError::ProgramClaim), "a short point");
    // No deferred claim handed over: the proof's opening batched two, the verifier one.
    let none = verifier::verify_execution_committed(&program, &public_input, &root.proof, &[]);
    assert!(none.is_err(), "the deferred claim left out");

    // Every byte of the opening matters: flip one bit at offsets spread over the bytes the opening added, front and back.
    let added = root.proof.len() - plain.proof.len();
    let mut refused = 0;
    let mut tried = 0;
    for k in 0..64 {
        // The front grows where the plain proof's scalars ended, the back at the very end.
        for offset in [root.proof.len() - 1 - k * (added / 160), k * (root.proof.len() / 64)] {
            let mut bent = root.clone();
            bent.proof[offset] ^= 1 << (k % 8);
            tried += 1;
            refused += usize::from(bent.verify(&DOMAIN, &program).is_err());
        }
    }
    assert_eq!(refused, tried, "a flipped bit verified");
    println!("{tried} flipped bits, all refused");
}
