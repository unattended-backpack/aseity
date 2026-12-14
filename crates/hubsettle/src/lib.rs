//! Roots of the hub (`crates/hub`), for the settlement contract `Hub.sol`: each machine's run cut into leaves of its
//! app, each leaf lifted, a machine's lifts chained to one node, and the machines' nodes bundled as the root.
//!
//! Brainfuck (`crates/machine`) is an app here like any other: its step function, compiled on its own. Shielded coins
//! (`crates/shieldedapp`) is one whose leaves each name a transaction's zero-knowledge proof, made by its maker, and
//! are lifted beside it by the join's claim lift.

pub use hub::{App, Claim, Ends, FactProof, LeafProof, NodeProof, RootProof, Word, node_bytes, node_of};
use isa::Prover;
use lean_vm_core::StableProver;
use machine::witness::Leaf;
use machine::{Config, Machine};
use std::sync::OnceLock;
use std::time::Instant;

/// The step function, as the hub's app: the machine's step function, then its entry on the machine standard
/// (`guests/standard.py`), which defines the name an app's wrapper calls.
const BRAINFUCK: &str = concat!(
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../machine/guests/machine.py")),
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../machine/guests/private.py")),
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../machine/guests/standard.py")),
);

/// Brainfuck, compiled as an app of the hub.
pub fn brainfuck() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| App::with_upstream_claims("", BRAINFUCK, &[]).expect("the step function compiles as an app"))
}

/// A Brainfuck message's credential (`guests/bf_credential.py`): the program a Brainfuck machine fixes for kind
/// [`machine::KIND_MESSAGE`].
const BF_CREDENTIAL: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/bf_credential.py"));

pub fn bf_credential() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| App::credential(BF_CREDENTIAL).expect("the Brainfuck credential compiles"))
}

/// What Brainfuck's credential is told: the place, the secret, the nonce, the expiry and the payload's hash.
pub fn bf_credential_streams(
    place: &aseity::posted::Place,
    secret: &Word,
    x: &Word,
    expiry: u64,
    msg_hash: &Word,
) -> Vec<(String, Vec<Vec<verifier::E>>)> {
    let words = |words: &[Word]| -> Vec<verifier::E> { words.iter().flat_map(aseity::cells).collect() };
    let at = [aseity::posted::number(place.chain), aseity::posted::address(&place.hub), aseity::posted::number(place.machine)];
    vec![
        ("bc_place".to_string(), vec![words(&at)]),
        ("bc_secret".to_string(), vec![words(&[*secret])]),
        ("bc_nonce".to_string(), vec![words(&[*x])]),
        ("bc_expiry".to_string(), vec![words(&[aseity::posted::number(expiry)])]),
        ("bc_msg".to_string(), vec![words(&[*msg_hash])]),
    ]
}

/// A credential's zero-knowledge proof by `program` of the outputs whose hash is `outputs`, from `streams`.
pub fn prove_credential(
    program: &App,
    outputs: &Word,
    streams: Vec<(String, Vec<Vec<verifier::E>>)>,
    rng: &mut impl rand::CryptoRng,
) -> Result<hub::CredentialProof, String> {
    let made = hub::CredentialProof { program: program.id(), outputs: *outputs, proof: Vec::new() };
    let mut witness = program.fact_head();
    let field = |cells: Vec<verifier::E>| cells.into_iter().map(|x| primitives::field::F128::new(x.c0, x.c1)).collect();
    witness.extend(streams.into_iter().map(|(name, entries)| (name, entries.into_iter().map(field).collect())));
    let (proof, _) = lean_vm_core::cpu::prove_zk(program.program(), &witness, made.public_input_scalars(), 1, rng)
        .map_err(|e| format!("the credential does not prove: {e:?}"))?;
    Ok(hub::CredentialProof { proof, ..made })
}

/// The hash lock, a fact program: whoever knows the secret states `hash(hash(secret, secret), payload)`.
const LOCK: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/lock.py"));

/// The hash lock, compiled as a fact program of the hub.
pub fn lock() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| App::fact(LOCK).expect("the lock compiles as a fact program"))
}

/// The lock of `secret`: its hash with itself.
pub fn lock_of(secret: &Word) -> Word {
    keccak256::hash_pair(secret, secret)
}

/// What `FactVault.payload` builds: this chain, the vault, the recipient, the amount and the nonce, ABI-encoded and
/// hashed.
pub fn vault_payload(chain_id: u64, vault: &[u8; 20], to: &[u8; 20], amount: u128, nonce: u64) -> Word {
    let mut bytes = vec![0u8; 160];
    bytes[24..32].copy_from_slice(&chain_id.to_be_bytes());
    bytes[44..64].copy_from_slice(vault);
    bytes[76..96].copy_from_slice(to);
    bytes[112..128].copy_from_slice(&amount.to_be_bytes());
    bytes[152..160].copy_from_slice(&nonce.to_be_bytes());
    keccak256::hash(&bytes)
}

/// A proof that the lock of `secret` directs `payload`, plain or in zero knowledge: the fact `hash(lock, payload)`.
pub fn lock_proof(secret: &Word, payload: &Word, zk: bool, plan: &Plan, report: &mut Report) -> FactProof {
    let fact = keccak256::hash_pair(&lock_of(secret), payload);
    let own: hub::Witness = vec![
        ("lock_secret".to_string(), vec![aseity::cells(secret).to_vec()]),
        ("lock_payload".to_string(), vec![aseity::cells(payload).to_vec()]),
    ];
    fact_proof(lock(), fact, own, zk, plan, report)
}

/// A proof of the fact program `app` that it states `fact`, from the program's own witness, plain or in zero
/// knowledge (which hides the witness from whoever checks the proof).
pub fn fact_proof(app: &App, fact: Word, own: hub::Witness, zk: bool, plan: &Plan, report: &mut Report) -> FactProof {
    let at = Instant::now();
    let proof = if zk {
        let mut witness = app.fact_head();
        for (name, entries) in own {
            let entries = entries
                .into_iter()
                .map(|entry| entry.into_iter().map(lean_vm_core::cpu::from_scalar).collect())
                .collect();
            witness.push((name, entries));
        }
        let made = FactProof { program: app.id(), fact, zk: true, proof: Vec::new() };
        let mut rng = rand::rng();
        let (proof, _) =
            lean_vm_core::cpu::prove_zk(app.program(), &witness, made.public_input_scalars(), plan.inner_rate, &mut rng)
                .expect("the fact program proves in zero knowledge");
        FactProof { proof, ..made }
    } else {
        app.prove_fact::<StableProver>(fact, own, plan.inner_rate).expect("the fact program proves").0
    };
    report.add(if zk { "zk fact proof" } else { "fact proof" }, 0, proof.proof.len(), at);
    assert!(proof.verify(app), "the fact program's proof verifies");
    proof
}

/// How a span is cut and proven.
#[derive(Clone, Copy, Debug)]
pub struct Plan {
    /// The micro-steps a leaf proves, at most.
    pub leaf_steps: u64,
    /// The cycles a leaf runs, at most, by the witness's estimates: what cuts a leaf that consumes long messages.
    pub leaf_weight: u64,
    /// The children a chain takes, at most [`hub::MAX_RECURSIONS`].
    pub fanout: usize,
    /// The log inverse rate of every proof under the root.
    pub inner_rate: usize,
    /// The root's, and its program commitment's: what a contract pays for.
    pub root_rate: usize,
    pub program_rate: usize,
    /// The messages a leaf of the coins app consumes, at most.
    pub coins_leaf: usize,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            leaf_steps: 512,
            leaf_weight: 4_000_000,
            fanout: hub::MAX_RECURSIONS,
            inner_rate: 1,
            root_rate: 4,
            program_rate: 4,
            coins_leaf: 64,
        }
    }
}

/// What proving took: per proof its kind, its cycles, its bytes and its seconds.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub proofs: Vec<(&'static str, usize, usize, f64)>,
}

impl Report {
    pub fn add(&mut self, kind: &'static str, cycles: usize, bytes: usize, at: Instant) {
        self.proofs.push((kind, cycles, bytes, at.elapsed().as_secs_f64()));
    }

    /// A line a kind of proof, for a reader.
    pub fn lines(&self) -> String {
        let mut out = String::new();
        for kind in ["leaf", "lift", "zk segment", "claim lift", "zk leaf", "zk lift", "fact", "chain", "bundle", "root"] {
            let of: Vec<_> = self.proofs.iter().filter(|proof| proof.0 == kind).collect();
            if of.is_empty() {
                continue;
            }
            let cycles: usize = of.iter().map(|proof| proof.1).sum();
            let seconds: f64 = of.iter().map(|proof| proof.3).sum();
            let most = of.iter().max_by_key(|proof| proof.1).unwrap();
            out += &format!(
                "  {} {kind}: {cycles} cycles and {seconds:.2} s in all; the largest {} cycles, {} bytes, {:.2} s\n",
                of.len(),
                most.1,
                most.2,
                most.3
            );
        }
        out
    }
}

/// Compile the hub's guest and warm the prover up. Call before anything is proven.
pub fn init() {
    StableProver::init();
    hub::unified_guest();
}

/// Where machine `index` of the hub at `contract` on chain `chain_id` settles: `Hub.domain`.
pub fn domain(chain_id: u64, contract: &[u8; 20], index: u64) -> Word {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&index.to_be_bytes());
    machine::hash(&machine::domain(chain_id, contract), &word)
}

/// The span of a configuration's hash to another's.
pub fn span(before: &Config, after: &Config) -> Ends {
    Ends { before: before.hash(), after: after.hash(), inbox: after.inbox }
}

/// A Brainfuck leaf's span, as the hub holds it: on the standard, the envelopes around its configurations.
pub fn leaf_span(leaf: &Leaf) -> Ends {
    Ends { before: leaf.before_hash(), after: leaf.after_hash(), inbox: leaf.inbox() }
}

/// Prove one leaf of an app and lift it: a node of the hub for the leaf's span.
pub fn lifted(
    app: &App,
    domain: &Word,
    ends: Ends,
    streams: hub::Witness,
    plan: &Plan,
    report: &mut Report,
) -> Result<NodeProof, String> {
    let at = Instant::now();
    let (leaf, stats) =
        app.prove_leaf::<StableProver>(domain, ends, streams, plan.inner_rate).map_err(|error| format!("{error:?}"))?;
    report.add("leaf", stats.cycles, leaf.proof.len(), at);
    let at = Instant::now();
    let (node, stats) =
        hub::prove_lift::<StableProver>(app, &leaf, plan.inner_rate).map_err(|error| format!("{error:?}"))?;
    report.add("lift", stats.cycles, node.proof.len(), at);
    Ok(node)
}

/// One leaf of Brainfuck, lifted.
pub fn brainfuck_node(domain: &Word, leaf: Leaf, plan: &Plan, report: &mut Report) -> Result<NodeProof, String> {
    let ends = leaf_span(&leaf);
    lifted(brainfuck(), domain, ends, leaf.streams, plan, report)
}

/// The zero-knowledge proof of a segment of a private Brainfuck message (`guests/private.py`, `app_proof`), on the
/// machine of `domain`, making `claim` from the segment's `streams`.
pub fn brainfuck_claim(
    domain: &Word,
    claim: &Word,
    streams: machine::witness::Streams,
    log_inv_rate: usize,
) -> Result<(hub::ClaimProof, usize), String> {
    let made = hub::ClaimProof { program: brainfuck().id(), claim: *claim, proof: Vec::new() };
    let mut witness = brainfuck().claim_head(domain);
    for (name, entries) in streams {
        let entries =
            entries.into_iter().map(|entry| entry.into_iter().map(lean_vm_core::cpu::from_scalar).collect()).collect();
        witness.push((name, entries));
    }
    let mut rng = rand::rng();
    let (proof, stats) =
        lean_vm_core::cpu::prove_zk(brainfuck().program(), &witness, made.public_input_scalars(), log_inv_rate, &mut rng)
            .map_err(|error| format!("{error:?}"))?;
    Ok((hub::ClaimProof { proof, ..made }, stats.cycles))
}

/// A segment of a private Brainfuck message, proven: its zero-knowledge proof, made here as its poster would make it,
/// and its leaf, lifted together by the hub's claim lift into a node for the segment's span.
pub fn brainfuck_segment(
    domain: &Word,
    segment: &machine::private::Segment,
    plan: &Plan,
    report: &mut Report,
) -> Result<NodeProof, String> {
    let app = brainfuck();
    let at = Instant::now();
    let (claim, cycles) = brainfuck_claim(domain, &segment.claim, segment.proof.clone(), plan.inner_rate)?;
    report.add("zk segment", cycles, claim.proof.len(), at);
    let mut ends = Ends::of(&segment.before, &segment.ledgers.0, &segment.after, &segment.ledgers.1);
    if !segment.role.last {
        ends.inbox = aseity::unsettled(&ends.inbox);
    }
    let at = Instant::now();
    let (leaf, stats) = app
        .prove_claim_leaf::<StableProver>(domain, ends, Some(segment.claim), segment.leaf.clone(), plan.inner_rate)
        .map_err(|error| format!("{error:?}"))?;
    report.add("leaf", stats.cycles, leaf.proof.len(), at);
    let at = Instant::now();
    let (node, stats) = hub::prove_claim_lift::<StableProver>(app, &leaf, &claim, plan.inner_rate)
        .map_err(|error| format!("{error:?}"))?;
    report.add("claim lift", stats.cycles, node.proof.len(), at);
    Ok(node)
}

/// Chain nodes of one machine whose spans chain down to one node: chains, a level at a time. One node is itself.
/// `said` hears of each proof before it is made.
pub fn chain_down(
    mut level: Vec<NodeProof>,
    plan: &Plan,
    report: &mut Report,
    said: &mut dyn FnMut(String),
) -> NodeProof {
    assert!(!level.is_empty() && (2..=hub::MAX_RECURSIONS).contains(&plan.fanout));
    while level.len() > 1 {
        let mut above = Vec::new();
        let chains = level.len().div_ceil(plan.fanout);
        for (index, children) in level.chunks(plan.fanout).enumerate() {
            if let [alone] = children {
                above.push(alone.clone());
                continue;
            }
            said(format!("chain {} of {chains} over {} proofs", index + 1, children.len()));
            let at = Instant::now();
            let (proof, stats) = hub::prove_chain::<StableProver>(children, plan.inner_rate).expect("a chain proves");
            report.add("chain", stats.cycles, proof.proof.len(), at);
            above.push(proof);
        }
        level = above;
    }
    level.pop().unwrap()
}

/// Run a Brainfuck `machine` for up to `steps` micro-steps, fewer if it runs out of messages, and prove the span
/// as one node for `domain`. A span of no micro-step is proven too: a leaf of none.
pub fn brainfuck_span(machine: &mut Machine, steps: u64, domain: &Word, plan: &Plan, report: &mut Report) -> NodeProof {
    let mut level = Vec::new();
    let mut left = steps;
    loop {
        let leaf = machine::witness::leaf_within(machine, left.min(plan.leaf_steps), plan.leaf_weight);
        left -= leaf.steps;
        // A leaf of no micro-step: the machine has nothing more to do.
        let done = leaf.steps == 0 || left == 0;
        if leaf.steps > 0 || level.is_empty() {
            level.push(brainfuck_node(domain, leaf, plan, report).expect("a leaf proves and lifts"));
        }
        if done {
            break;
        }
    }
    chain_down(level, plan, report, &mut |_| ())
}

/// The root over `nodes`, one a machine's span, in the order a settlement lists them: [`root_of`] the canonical tree
/// over them ([`canonical_tree`]), which up to [`hub::MAX_RECURSIONS`] machines is one bundle of them all.
///
/// The root is a bundle of the tree's one node. A root of one child is one shape of proof however many machines are
/// settled, so what the chain verifies costs the same for one machine as for a hundred: the machines are levels
/// down, where only the prover pays.
pub fn root(nodes: &[NodeProof], plan: &Plan, report: &mut Report) -> RootProof {
    let leaves: Vec<Tree> = nodes.iter().cloned().map(Tree::Step).collect();
    root_of(&canonical_tree(leaves), plan, report)
}

/// A settlement's tree as its prover holds it: steps and facts at the leaves, lists above them. A list may carry the
/// proof someone already made of it, which is used as it is: how two bundles made apart are settled together.
#[derive(Clone, Debug)]
pub enum Tree {
    /// A node of one machine's span: the settlement lists its step.
    Step(NodeProof),
    /// A fact node: the settlement lists its fact.
    Fact(NodeProof),
    /// A bundle of the subtrees, in order, at most [`hub::MAX_RECURSIONS`]; proven if `None`.
    List(Vec<Tree>, Option<NodeProof>),
}

/// The bytes of a settlement's shape (`Hub.tree`): a step, a fact, and a list of `n` as `n + 1`.
pub const SHAPE_STEP: u8 = 0;
pub const SHAPE_FACT: u8 = 1;
pub const SHAPE_LIST: u8 = 2;

impl Tree {
    /// The shape `Hub.settleTree` takes: the tree after its leaves, a byte a node.
    pub fn shape(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_shape(&mut out);
        out
    }

    fn write_shape(&self, out: &mut Vec<u8>) {
        match self {
            Tree::Step(_) => out.push(SHAPE_STEP),
            Tree::Fact(_) => out.push(SHAPE_FACT),
            Tree::List(children, _) => {
                assert!((1..=hub::MAX_RECURSIONS).contains(&children.len()), "a list of one to sixteen");
                children.iter().for_each(|child| child.write_shape(out));
                out.push(SHAPE_LIST + children.len() as u8 - 1);
            }
        }
    }

    /// The facts at the leaves, in order: what `Hub.settleTree` is given beside the steps.
    pub fn facts(&self) -> Vec<(Word, Word)> {
        match self {
            Tree::Step(_) => Vec::new(),
            Tree::Fact(node) => match &node.claim {
                Claim::Fact { program, fact } => vec![(*program, *fact)],
                // A batch node's fact: the hub reads its word from the batch it names (`Hub.BATCH_FACT`).
                Claim::Batch { batch, .. } => vec![(hub::posted::BATCH_FACT, *batch)],
                _ => panic!("a fact node claims a fact or a batch fact"),
            },
            Tree::List(children, _) => children.iter().flat_map(Tree::facts).collect(),
        }
    }

    /// The tree's word: a leaf's node's, or the list of its children's (`Hub.tree`).
    pub fn word(&self) -> Word {
        match self {
            Tree::Step(node) | Tree::Fact(node) => node.claim.word(),
            Tree::List(children, _) => hub::word_list(&children.iter().map(Tree::word).collect::<Vec<_>>()),
        }
    }

    /// How many steps and facts are at its leaves.
    fn counts(&self) -> (usize, usize) {
        match self {
            Tree::Step(_) => (1, 0),
            Tree::Fact(_) => (0, 1),
            Tree::List(children, _) => children.iter().map(Tree::counts).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1)),
        }
    }

    /// The gas the hub takes to apply it, by [`STEP_GAS`] and [`FACT_GAS`].
    fn weight(&self) -> u64 {
        let (steps, facts) = self.counts();
        steps as u64 * STEP_GAS + facts as u64 * FACT_GAS
    }

    /// The parts a settlement of this tree applies in, each in one transaction of at most `budget` gas by
    /// [`Tree::weight`]: the whole tree if it fits, and otherwise runs of neighbouring subtrees, a subtree too heavy
    /// for one split the same way (`Hub.applyPart`). Parts cover the leaves in order, each once.
    pub fn parts(&self, budget: u64) -> Vec<Part> {
        let mut out = Vec::new();
        split(self, &[], (0, 0), budget, &mut out);
        out
    }

    /// The steps' nodes at the leaves, in order.
    pub fn steps(&self) -> Vec<&NodeProof> {
        match self {
            Tree::Step(node) => vec![node],
            Tree::Fact(_) => Vec::new(),
            Tree::List(children, _) => children.iter().flat_map(Tree::steps).collect(),
        }
    }

    /// The tree's one node: each list without a proof is bundled, from the leaves up.
    pub fn prove(&self, plan: &Plan, report: &mut Report) -> NodeProof {
        match self {
            Tree::Step(node) | Tree::Fact(node) => node.clone(),
            Tree::List(_, Some(node)) => node.clone(),
            Tree::List(children, None) => {
                let nodes: Vec<NodeProof> = children.iter().map(|child| child.prove(plan, report)).collect();
                let at = Instant::now();
                let (bundle, stats) =
                    hub::prove_bundle::<StableProver>(&nodes, plan.inner_rate).expect("the subtrees bundle");
                report.add("bundle", stats.cycles, bundle.proof.len(), at);
                bundle
            }
        }
    }

    /// This tree with each list proven: what one prover hands another to settle beside its own.
    pub fn proven(self, plan: &Plan, report: &mut Report) -> Tree {
        match self {
            Tree::List(children, None) => {
                let children: Vec<Tree> = children.into_iter().map(|child| child.proven(plan, report)).collect();
                let node = Tree::List(children.clone(), None).prove(plan, report);
                Tree::List(children, Some(node))
            }
            other => other,
        }
    }
}

/// The gas one step takes in a settlement, its calldata included: 1,135,066 gas for seventeen steps and a fact on
/// reth, rounded up.
pub const STEP_GAS: u64 = 65_000;

/// The gas one fact takes in a settlement: its calldata, its word, its share of the set's Merkle root, its `Stated`
/// log.
pub const FACT_GAS: u64 = 4_000;

/// The gas one transaction applies of a settlement, at most, by [`Tree::weight`]: half a transaction's 2^24, which
/// leaves room for the estimate's error and the part's levels.
pub const PART_GAS: u64 = 8_000_000;

/// The Merkle root a settlement keeps of a set of facts' words (`Hub.factRoot`): the words, zeros up to the next
/// power of two, each pair hashed a level at a time. One word is its own root.
pub fn fact_root(words: &[Word]) -> Word {
    let mut layer = words.to_vec();
    layer.resize(layer.len().next_power_of_two().max(1), [0; 32]);
    while layer.len() > 1 {
        layer = layer.chunks(2).map(|pair| keccak256::hash_pair(&pair[0], &pair[1])).collect();
    }
    layer[0]
}

/// The path `Hub.isFact` takes for word `index` of a set of facts' words: the siblings from the leaf up, as many as
/// the set's tree is deep (none for a set of one).
pub fn fact_path(words: &[Word], mut index: usize) -> Vec<Word> {
    let mut layer = words.to_vec();
    layer.resize(layer.len().next_power_of_two().max(1), [0; 32]);
    let mut path = Vec::new();
    while layer.len() > 1 {
        path.push(layer[index ^ 1]);
        layer = layer.chunks(2).map(|pair| keccak256::hash_pair(&pair[0], &pair[1])).collect();
        index /= 2;
    }
    path
}

/// A run of neighbouring subtrees of a settlement's tree, applied by one call (`Hub.applyPart`): which steps and facts
/// it holds, as ranges of the tree's, its shape, and the lists from it up to the top, the lowest first, each with the
/// part's places zeroed and the first of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub steps: std::ops::Range<usize>,
    pub facts: std::ops::Range<usize>,
    pub shape: Vec<u8>,
    pub levels: Vec<(Vec<Word>, usize)>,
}

/// [`Tree::parts`] of `tree`, whose leaves start at `at` (steps, facts) and which stands below `above`.
fn split(tree: &Tree, above: &[(Vec<Word>, usize)], at: (usize, usize), budget: u64, out: &mut Vec<Part>) {
    let (steps, facts) = tree.counts();
    let children = match tree {
        Tree::List(children, _) if tree.weight() > budget => children,
        _ => {
            out.push(Part {
                steps: at.0..at.0 + steps,
                facts: at.1..at.1 + facts,
                shape: tree.shape(),
                levels: above.to_vec(),
            });
            return;
        }
    };
    let words: Vec<Word> = children.iter().map(Tree::word).collect();
    let level = |from: usize, to: usize| {
        let mut list = words.clone();
        list[from..to].iter_mut().for_each(|word| *word = [0; 32]);
        std::iter::once((list, from)).chain(above.iter().cloned()).collect::<Vec<_>>()
    };
    let (mut k, mut at) = (0, at);
    while k < children.len() {
        let (from, start) = (k, at);
        if children[k].weight() > budget {
            split(&children[k], &level(k, k + 1), at, budget, out);
            let (s, f) = children[k].counts();
            at = (at.0 + s, at.1 + f);
            k += 1;
            continue;
        }
        let (mut weight, mut shape) = (0, Vec::new());
        while k < children.len() && weight + children[k].weight() <= budget {
            weight += children[k].weight();
            shape.extend(children[k].shape());
            let (s, f) = children[k].counts();
            at = (at.0 + s, at.1 + f);
            k += 1;
        }
        out.push(Part { steps: start.0..at.0, facts: start.1..at.1, shape, levels: level(from, k) });
    }
}

/// The canonical tree over `leaves`: the leaves in lists of [`hub::MAX_RECURSIONS`], the last list
/// shorter, and those lists in lists the same way, until one is left.
pub fn canonical_tree(leaves: Vec<Tree>) -> Tree {
    assert!(!leaves.is_empty(), "a tree has a leaf");
    let fanout = hub::MAX_RECURSIONS;
    let mut span = fanout;
    while span < leaves.len() {
        span *= fanout;
    }
    fn build(mut leaves: Vec<Tree>, span: usize, fanout: usize) -> Tree {
        if span == fanout {
            return Tree::List(leaves, None);
        }
        let below = span / fanout;
        let mut children = Vec::new();
        while !leaves.is_empty() {
            let rest = leaves.split_off(below.min(leaves.len()));
            children.push(build(leaves, below, fanout));
            leaves = rest;
        }
        Tree::List(children, None)
    }
    build(leaves, span, fanout)
}

/// A batch's aggregate over `messages`, message nodes in the batch's order: the canonical tree, its inner lists at the
/// plan's inner rate and its top at the posted rate (`hub::caps::LOG_INV_RATE`), whose shape every judge verifies.
pub fn prove_aggregate(messages: &[NodeProof], plan: &Plan, report: &mut Report) -> NodeProof {
    let leaves: Vec<Tree> = messages.iter().cloned().map(Tree::Fact).collect();
    let Tree::List(children, _) = canonical_tree(leaves) else { unreachable!("a canonical tree is a list") };
    let nodes: Vec<NodeProof> = children.iter().map(|child| child.prove(plan, report)).collect();
    let at = Instant::now();
    let (top, stats) =
        hub::prove_bundle::<StableProver>(&nodes, hub::caps::LOG_INV_RATE).expect("the batch's messages bundle");
    report.add("aggregate", stats.cycles, top.proof.len(), at);
    top
}

/// The root over `tree`: the tree's node, then a bundle of that one node.
pub fn root_of(tree: &Tree, plan: &Plan, report: &mut Report) -> RootProof {
    let top = tree.prove(plan, report);
    let at = Instant::now();
    let (root, stats) = hub::prove_root_bundle(&[top], plan.root_rate, plan.program_rate).expect("the root proves");
    report.add("root", stats.cycles, root.proof.len(), at);
    root
}

/// A fact node over `proof`, a proof of the fact program `app`.
pub fn fact_node(app: &App, proof: &FactProof, plan: &Plan, report: &mut Report) -> Result<NodeProof, String> {
    let at = Instant::now();
    let (node, stats) =
        hub::prove_fact::<StableProver>(app, proof, plan.inner_rate).map_err(|error| format!("{error:?}"))?;
    report.add("fact", stats.cycles, node.proof.len(), at);
    Ok(node)
}

/// Run the coins `ledger` over `messages` (each its two streams) and prove the span as one node for `domain`:
/// leaves of [`Plan::coins_leaf`] messages, lifted and chained. A span of no message is proven too.
pub fn coins_span(
    ledger: &mut coins::Ledger,
    domain: &Word,
    messages: &[(Vec<u8>, Vec<u8>)],
    plan: &Plan,
    report: &mut Report,
) -> NodeProof {
    let postings: Vec<coinsapp::witness::Message> =
        messages.iter().map(|(first, second)| coins::Posting::whole(first, second).into()).collect();
    coins_span_of(ledger, domain, &postings, plan, report)
}

/// [`coins_span`] over messages of any kind: through the vault, markers and entries.
pub fn coins_span_of(
    ledger: &mut coins::Ledger,
    domain: &Word,
    messages: &[coinsapp::witness::Message],
    plan: &Plan,
    report: &mut Report,
) -> NodeProof {
    let leaves: Vec<&[coinsapp::witness::Message]> =
        if messages.is_empty() { vec![messages] } else { messages.chunks(plan.coins_leaf).collect() };
    let mut level = Vec::new();
    for leaf_messages in leaves {
        let leaf = coinsapp::witness::leaf_of(ledger, domain, leaf_messages);
        let ends = Ends { before: leaf.before, after: leaf.after, inbox: leaf.inbox };
        level.push(lifted(coinsapp::app(), domain, ends, leaf.streams, plan, report).expect("a leaf proves and lifts"));
    }
    chain_down(level, plan, report, &mut |_| ())
}

/// Prove the shielded `ledger` over `messages` as one node for `domain`: a leaf a message, each checked as an observer
/// checks it, lifted beside its transaction's proof if it applies one and plainly if it passes a whole message,
/// chained. A transaction's proof is its maker's, made once, before any leaf: `messages` carries it.
pub fn shielded_span(
    ledger: &mut shielded::Ledger,
    domain: &Word,
    messages: &[(shieldedapp::Message, Option<shieldedapp::TxProof>)],
    plan: &Plan,
    report: &mut Report,
) -> NodeProof {
    assert!(!messages.is_empty(), "a shielded leaf consumes a message");
    let mut level = Vec::new();
    for (message, tx) in messages {
        let at = Instant::now();
        let (leaf, stats) = shieldedapp::prove_leaf(ledger, message, domain).expect("the message applies");
        report.add("shielded leaf", stats.cycles, leaf.proof.proof.len(), at);
        leaf.verify(ledger).expect("an observer accepts the leaf");
        let at = Instant::now();
        let (node, stats) = shieldedapp::lift(&leaf, tx.as_ref(), plan.inner_rate).expect("the leaf lifts");
        report.add(if tx.is_some() { "claim lift" } else { "lift" }, stats.cycles, node.proof.len(), at);
        level.push(node);
    }
    chain_down(level, plan, report, &mut |_| ())
}

/// The calldata a `Hub.stage` call takes at most, by this crate's cut: well under a node's 131,072-byte limit on a
/// transaction.
pub const STAGE_BYTES: usize = 96_000;

/// One machine's step in a settlement: its index in the hub, the span the root proves for it, and the run it
/// consumes: where the run ends, and the `Hub.stage` calls that record it (none for a run of queued entries alone,
/// which the hub walks in the queue).
#[derive(Clone, Debug)]
pub struct Step {
    pub machine: u64,
    pub ends: Ends,
    pub reached: replica::run::Point,
    pub stages: Vec<replica::run::Staging>,
}

/// The step a node of one machine proves, over the run of `entries` (each with its commitment) from `from`. A run of
/// queued entries alone is not staged: the hub walks the queue to it.
pub fn step(machine: u64, node: &NodeProof, from: replica::run::Point, entries: &[(replica::run::Entry, Word)]) -> Step {
    step_crossing(machine, node, from, entries, &[0; 32], &[]).0
}

/// [`step`] for a run that crosses posted batches' markers: `vacc` is the verdict chain the hub holds where
/// the run starts, and `crossed` the batches whose markers the run walks past, in order, each with its verdict. The
/// node's inbox is `H(acc | vacc)` once a batch is crossed (`Hub.inboxWord`). Returns the step and the verdict chain
/// after it. A run that crosses a batch is a walk of the queue: it is never staged.
pub fn step_crossing(
    machine: u64,
    node: &NodeProof,
    from: replica::run::Point,
    entries: &[(replica::run::Entry, Word)],
    vacc: &Word,
    crossed: &[(Word, aseity::posted::Verdict)],
) -> (Step, Word) {
    use replica::run::Kind;
    let ends = match &node.claim {
        Claim::One { ends, .. } => *ends,
        Claim::List(_) | Claim::Fact { .. } | Claim::Message { .. } | Claim::Batch { .. } => panic!("a node of one machine"),
    };
    let (stages, reached) = if entries.iter().all(|(entry, _)| entry.kind == Kind::Queued) {
        (Vec::new(), entries.iter().fold(from, |at, (entry, commitment)| at.after(entry.kind, commitment)))
    } else {
        assert!(crossed.is_empty(), "a run that crosses a posted batch is a walk of the queue, never staged");
        let (mut stages, reached) = replica::run::stages(machine, from, entries, STAGE_BYTES);
        // Past a batch, the run is keyed again under the verdict chain its step is settled under (`Hub.stageUnder`):
        // a walk earlier in the same settlement may move the chain after these calls stage it.
        if *vacc != [0; 32] {
            let word = replica::run::Point { accumulator: aseity::inbox_word(&reached.accumulator, vacc), ..reached };
            stages.push(replica::run::Staging {
                data: replica::run::stage_under_calldata(machine, &from, &reached, vacc),
                key: replica::run::run_key(machine, &from, &word),
                reached,
            });
        }
        (stages, reached)
    };
    let vacc_after = crossed.iter().fold(*vacc, |v, (batch, verdict)| aseity::posted::verdict_step(&v, batch, *verdict));
    assert_eq!(aseity::inbox_word(&reached.accumulator, &vacc_after), ends.inbox, "the run chains to the inbox the node consumes");
    (Step { machine, ends, reached, stages }, vacc_after)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What the contract's scripts read beside a root's proof to land it: each machine's step, the facts, the tree's
/// shape and top word, the parts it applies in ([`Tree::parts`] by [`PART_GAS`]), the public input the hub must state
/// for them, and the claim the root defers, each scalar a number.
pub fn landing_json_tree(root: &RootProof, steps: &[Step], tree: &Tree) -> String {
    let base = landing_json(root, steps);
    let facts = tree.facts();
    let quoted = |word: &Word| format!("\"0x{}\"", hex(word));
    let words = |of: &dyn Fn(&(Word, Word)) -> Word| facts.iter().map(|fact| quoted(&of(fact))).collect::<Vec<_>>().join(", ");
    let parts: Vec<String> = tree
        .parts(PART_GAS)
        .iter()
        .map(|part| {
            let levels: Vec<String> = part
                .levels
                .iter()
                .map(|(list, place)| {
                    format!("{{\"words\": [{}], \"place\": {place}}}", list.iter().map(quoted).collect::<Vec<_>>().join(", "))
                })
                .collect();
            format!(
                "{{\"steps\": [{}, {}], \"facts\": [{}, {}], \"shape\": \"0x{}\", \"level_count\": {}, \"levels\": [{}]}}",
                part.steps.start,
                part.steps.end,
                part.facts.start,
                part.facts.end,
                hex(&part.shape),
                levels.len(),
                levels.join(", ")
            )
        })
        .collect();
    let extra = format!(
        "\"fact_programs\": [{}],\n\"facts\": [{}],\n\"shape\": \"0x{}\",\n\"top\": {},\n\"part_count\": {},\n\"parts\": [{}],\n",
        words(&|fact| fact.0),
        words(&|fact| fact.1),
        hex(&tree.shape()),
        quoted(&tree.word()),
        parts.len(),
        parts.join(",\n")
    );
    base.replacen("{\n", &format!("{{\n{extra}"), 1)
}

/// The canonical shape over `steps` steps.
pub fn canonical(steps: usize) -> Vec<u8> {
    canonical_tree((0..steps).map(|_| Tree::List(Vec::new(), None)).collect()).shape_unchecked()
}

impl Tree {
    /// [`Tree::shape`] with an empty list read as a step: the shape of a tree whose leaves are placeholders.
    fn shape_unchecked(&self) -> Vec<u8> {
        let mut out = Vec::new();
        fn walk(tree: &Tree, out: &mut Vec<u8>) {
            match tree {
                Tree::List(children, _) if children.is_empty() => out.push(SHAPE_STEP),
                Tree::List(children, _) => {
                    children.iter().for_each(|child| walk(child, out));
                    out.push(SHAPE_LIST + children.len() as u8 - 1);
                }
                Tree::Step(_) => out.push(SHAPE_STEP),
                Tree::Fact(_) => out.push(SHAPE_FACT),
            }
        }
        walk(self, &mut out);
        out
    }
}

/// What the contract's scripts read beside a root's proof to land it: each machine's step, the public input the
/// hub must state for them, and the claim the root defers, each scalar a number.
pub fn landing_json(root: &RootProof, steps: &[Step]) -> String {
    let claim: Vec<String> = root
        .defer_point()
        .into_iter()
        .chain([root.defer_value()])
        .map(|x| format!("\"0x{:x}\"", x.c0 as u128 | (x.c1 as u128) << 64))
        .collect();
    let list = |of: &dyn Fn(&Step) -> String| steps.iter().map(of).collect::<Vec<_>>().join(", ");
    format!(
        "{{\n\"machines\": [{}],\n\"before\": [{}],\n\"after\": [{}],\n\"inbox\": [{}],\n\"queue\": [{}],\n\"batched\": [{}],\n\"stage_data\": [{}],\n\"stage_keys\": [{}],\n\"public_input\": \"0x{}\",\n\"claim\": [{}]\n}}\n",
        list(&|step| step.machine.to_string()),
        list(&|step| format!("\"0x{}\"", hex(&step.ends.before))),
        list(&|step| format!("\"0x{}\"", hex(&step.ends.after))),
        list(&|step| format!("\"0x{}\"", hex(&step.ends.inbox))),
        list(&|step| step.reached.queue.to_string()),
        list(&|step| step.reached.batched.to_string()),
        steps.iter().flat_map(|step| &step.stages).map(|s| format!("\"0x{}\"", hex(&s.data))).collect::<Vec<_>>().join(", "),
        steps.iter().flat_map(|step| &step.stages).map(|s| format!("\"0x{}\"", hex(&s.key))).collect::<Vec<_>>().join(", "),
        hex(&root.public_input()),
        claim.join(", ")
    )
}

/// What `portgen committed` reads beside a root's proof, as lines `key=value`: the program commitment, the public
/// input and the deferred claim.
pub fn settle_file(root: &RootProof) -> String {
    let program = hub::commitment(root.program_log_inv_rate);
    [
        format!("iv={}", hex(&program.fiat_shamir_iv)),
        format!("log_bytecode={}", program.log_stacked - verifier::layout::BUS_BITS),
        format!("root={}", hex(&program.root)),
        format!("program_log_inv_rate={}", program.log_inv_rate),
        format!("public_input={}", hex(&root.public_input())),
        format!("claim={}", hex(&root.claim_bytes())),
    ]
    .join("\n")
        + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A batch node stands in a settlement as a fact under the batch marker, its word the batch fact.
    #[test]
    fn a_batch_node_is_a_fact_leaf_under_the_batch_marker() {
        let claim = Claim::Batch { batch: [1; 32], upload: [2; 32], header: [3; 32], word: [4; 32] };
        let node = (1..64).find_map(|n| NodeProof::from_parts(claim.clone(), &vec![[0, 0]; n], [0, 0], Vec::new()));
        let tree = Tree::Fact(node.expect("a point of some length"));
        assert_eq!(tree.facts(), vec![(hub::posted::BATCH_FACT, [1; 32])]);
        assert_eq!(tree.word(), hub::posted::batch_fact(&[1; 32], &[2; 32], &[3; 32], &[4; 32]));
        assert_eq!(&hub::posted::BATCH_FACT[..9], b"hub/batch");
    }

    /// The canonical shape is one list of the steps up to sixteen, and nests above it.
    #[test]
    fn the_canonical_shape() {
        assert_eq!(canonical(1), vec![SHAPE_STEP, SHAPE_LIST]);
        assert_eq!(canonical(3), vec![0, 0, 0, SHAPE_LIST + 2]);
        let sixteen: Vec<u8> = [vec![0; 16], vec![SHAPE_LIST + 15]].concat();
        assert_eq!(canonical(16), sixteen);
        let seventeen: Vec<u8> = [vec![0; 16], vec![SHAPE_LIST + 15, 0, SHAPE_LIST, SHAPE_LIST + 1]].concat();
        assert_eq!(canonical(17), seventeen);
        let wide = canonical(257);
        assert_eq!(wide.iter().filter(|&&b| b == SHAPE_STEP).count(), 257);
        assert_eq!(&wide[wide.len() - 4..], &[0, SHAPE_LIST, SHAPE_LIST, SHAPE_LIST + 1]);
    }

    /// A leaf whose word is `seed`'s: a node of no proof, enough for words and shapes.
    fn leaf(seed: u8, fact: bool) -> Tree {
        let (program, other) = ([seed; 32], [seed.wrapping_add(1); 32]);
        let claim = if fact {
            Claim::Fact { program, fact: other }
        } else {
            Claim::One { program, domain: other, ends: Ends { before: other, after: program, inbox: other } }
        };
        let node = (1..64).find_map(|n| NodeProof::from_parts(claim.clone(), &vec![[0, 0]; n], [0, 0], Vec::new()));
        let node = node.expect("a point of some length");
        if fact { Tree::Fact(node) } else { Tree::Step(node) }
    }

    /// What `Hub.applyPart` does with a part: the words its shape leaves, placed up the levels to a top word.
    fn climb(tree: &Tree, part: &Part) -> Word {
        let leaves: Vec<Tree> = {
            fn flat(tree: &Tree, out: &mut Vec<Tree>) {
                match tree {
                    Tree::List(children, _) => children.iter().for_each(|child| flat(child, out)),
                    leaf => out.push(leaf.clone()),
                }
            }
            let mut out = Vec::new();
            flat(tree, &mut out);
            out
        };
        let (mut steps, mut facts) =
            (leaves.iter().filter(|l| matches!(l, Tree::Step(_))), leaves.iter().filter(|l| matches!(l, Tree::Fact(_))));
        let (mut steps, mut facts) = (steps.by_ref().skip(part.steps.start), facts.by_ref().skip(part.facts.start));
        let mut stack: Vec<Word> = Vec::new();
        for &b in &part.shape {
            match b {
                SHAPE_STEP => stack.push(steps.next().unwrap().word()),
                SHAPE_FACT => stack.push(facts.next().unwrap().word()),
                _ => {
                    let n = (b - SHAPE_LIST + 1) as usize;
                    let list = stack.split_off(stack.len() - n);
                    stack.push(hub::word_list(&list));
                }
            }
        }
        if part.levels.is_empty() {
            assert_eq!(stack.len(), 1);
            return stack[0];
        }
        let mut at = [0; 32];
        for (l, (list, place)) in part.levels.iter().enumerate() {
            let mut list = list.clone();
            if l == 0 {
                list[*place..*place + stack.len()].copy_from_slice(&stack);
            } else {
                list[*place] = at;
            }
            at = hub::word_list(&list);
        }
        at
    }

    /// A tree that fits one transaction is one part; a wider one splits into parts under the budget that cover its
    /// leaves in order, each leading up to the tree's word.
    #[test]
    fn a_wide_tree_applies_in_parts() {
        let small = canonical_tree((0..17).map(|k| leaf(k, false)).collect());
        let parts = small.parts(PART_GAS);
        assert_eq!(parts.len(), 1);
        assert!(parts[0].levels.is_empty());
        assert_eq!(parts[0].shape, small.shape());

        let leaves = (0..300u16).map(|k| leaf(k as u8, false)).chain((0..40).map(|k| leaf(k, true))).collect();
        let wide = canonical_tree(leaves);
        let parts = wide.parts(PART_GAS);
        assert!(parts.len() > 1);
        let (mut steps, mut facts) = (0, 0);
        for part in &parts {
            assert_eq!((part.steps.start, part.facts.start), (steps, facts), "parts follow each other");
            (steps, facts) = (part.steps.end, part.facts.end);
            assert!(part.steps.len() as u64 * STEP_GAS + part.facts.len() as u64 * FACT_GAS <= PART_GAS);
            assert_eq!(climb(&wide, part), wide.word(), "a part leads up to the tree's word");
        }
        assert_eq!((steps, facts), (300, 40));

        // A budget below a bundle splits a bundle too.
        let parts = wide.parts(5 * STEP_GAS);
        assert!(parts.iter().all(|part| part.steps.len() <= 5));
        assert!(parts.iter().all(|part| climb(&wide, part) == wide.word()));
    }

    /// A path leads from each word of a set up to the set's root, as `Hub.isFact` climbs it.
    #[test]
    fn a_path_leads_to_the_root_of_a_set() {
        for n in [1usize, 2, 3, 5, 8, 13] {
            let words: Vec<Word> = (0..n as u8).map(|k| [k + 1; 32]).collect();
            let root = fact_root(&words);
            for (index, word) in words.iter().enumerate() {
                let path = fact_path(&words, index);
                assert_eq!(path.len(), n.next_power_of_two().trailing_zeros() as usize);
                let mut at = *word;
                for (level, sibling) in path.iter().enumerate() {
                    at = if (index >> level) & 1 == 0 { keccak256::hash_pair(&at, sibling) } else { keccak256::hash_pair(sibling, &at) };
                }
                assert_eq!(at, root);
            }
        }
        assert_eq!(fact_root(&[[7; 32]]), [7; 32]);
    }
}

/// A posted batch's transactions (`docs/posted-standard.md`, "Upload", "Header"), the operator's and anyone's: the
/// upload of an aggregate's proof in parts, each entry appended, the close, and `postMessages`.
pub mod posting {
    use super::{NodeProof, Word};
    use aseity::posted::Entry;

    /// The bytes one append carries: whole blocks of 4,096 (`Uploads.BLOCK`), inside the 131,072 bytes a
    /// transaction the public pool takes.
    pub const CHUNK: usize = 24 * 4096;

    fn selector(signature: &str) -> Vec<u8> {
        keccak256::hash(signature.as_bytes())[..4].to_vec()
    }

    fn word_of(n: u64) -> Word {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&n.to_be_bytes());
        w
    }

    /// The cells of `aggregate`'s deferred claim: each coordinate of its point, then its value, each two
    /// little-endian 64-bit limbs.
    pub fn header_cells(aggregate: &NodeProof) -> Vec<u8> {
        let cell = |s: &verifier::E| [s.c0.to_le_bytes(), s.c1.to_le_bytes()].concat();
        let mut out: Vec<u8> = aggregate.defer_point().iter().flat_map(cell).collect();
        out.extend(cell(&aggregate.defer_value()));
        out
    }

    /// The ABI encoding of `postMessages(nonce, header, words)`.
    pub fn post_messages_call(nonce: u64, header: &[u8], words: &[Word]) -> Vec<u8> {
        let padded = header.len().div_ceil(32) * 32;
        let mut data = selector("postMessages(uint256,bytes,bytes32[])");
        data.extend(word_of(nonce));
        data.extend(word_of(96));
        data.extend(word_of(96 + 32 + padded as u64));
        data.extend(word_of(header.len() as u64));
        data.extend(header);
        data.resize(data.len() + padded - header.len(), 0);
        data.extend(word_of(words.len() as u64));
        for word in words {
            data.extend(word);
        }
        data
    }

    /// The ABI encoding of `append(nonce, chunk)`.
    pub fn append_call(nonce: u64, chunk: &[u8]) -> Vec<u8> {
        let mut data = selector("append(uint256,bytes)");
        data.extend(word_of(nonce));
        data.extend(word_of(64));
        data.extend(word_of(chunk.len() as u64));
        data.extend(chunk);
        while !(data.len() - 4).is_multiple_of(32) {
            data.push(0);
        }
        data
    }

    /// The ABI encoding of `close(nonce)`.
    pub fn close_call(nonce: u64) -> Vec<u8> {
        let mut data = selector("close(uint256)");
        data.extend(word_of(nonce));
        data
    }

    /// A batch's calls in order: those to the uploads contract (the proof's parts, each entry, the close), then the
    /// one to the hub.
    pub fn calls(aggregate: &NodeProof, entries: &[Entry], words: &[Word], nonce: u64) -> (Vec<Vec<u8>>, Vec<u8>) {
        let mut uploads: Vec<Vec<u8>> = aggregate.proof.chunks(CHUNK).map(|chunk| append_call(nonce, chunk)).collect();
        uploads.extend(entries.iter().map(|entry| replica::logs::append_entry_calldata(nonce, entry)));
        uploads.push(close_call(nonce));
        (uploads, post_messages_call(nonce, &header_cells(aggregate), words))
    }
}
