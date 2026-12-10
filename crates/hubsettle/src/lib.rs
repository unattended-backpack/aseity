//! Roots of the hub (`crates/hub`), for the settlement contract `Hub.sol`: each machine's run cut into leaves of its
//! app, each leaf lifted, a machine's lifts chained to one node, and the machines' nodes bundled as the root.
//!
//! Brainfuck (`crates/machine`) is an app here like any other: its step function, compiled on its own. Shielded coins
//! (`crates/shieldedapp`) is one whose leaves are zero-knowledge proofs, each made by a transaction's maker and lifted
//! by the join's zero-knowledge lift.

pub use hub::{App, Claim, Ends, LeafProof, NodeProof, RootProof, Word};
use isa::Prover;
use lean_vm_core::StableProver;
use machine::witness::Leaf;
use machine::{Config, Machine};
use std::sync::OnceLock;
use std::time::Instant;

/// The step function, as the hub's app: the machine's leaf behind the name an app's wrapper calls.
const BRAINFUCK: &str = concat!(
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../machine/guests/machine.py")),
    "\n\ndef app_leaf(out, dom_0, dom_1):\n    bf_leaf(out)\n    return\n"
);

/// Brainfuck, compiled as an app of the hub.
pub fn brainfuck() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| App::new(BRAINFUCK).expect("the step function compiles as an app"))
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
    fn add(&mut self, kind: &'static str, cycles: usize, bytes: usize, at: Instant) {
        self.proofs.push((kind, cycles, bytes, at.elapsed().as_secs_f64()));
    }

    /// A line a kind of proof, for a reader.
    pub fn lines(&self) -> String {
        let mut out = String::new();
        for kind in ["leaf", "lift", "zk leaf", "zk lift", "chain", "bundle", "root"] {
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
    let ends = span(&leaf.before, &leaf.after);
    lifted(brainfuck(), domain, ends, leaf.streams, plan, report)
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

/// The root over `nodes`, one a machine's span, in the order a settlement lists them.
///
/// The spans are bundled, and the root is a bundle of that one bundle. A root of one child is one shape of proof
/// however many machines are settled, so what the chain verifies costs the same for one machine as for sixteen:
/// the machines are a level down, where only the prover pays.
pub fn root(nodes: &[NodeProof], plan: &Plan, report: &mut Report) -> RootProof {
    let at = Instant::now();
    let (bundle, stats) = hub::prove_bundle::<StableProver>(nodes, plan.inner_rate).expect("the spans bundle");
    report.add("bundle", stats.cycles, bundle.proof.len(), at);
    let at = Instant::now();
    let (root, stats) = hub::prove_root_bundle(&[bundle], plan.root_rate, plan.program_rate).expect("the root proves");
    report.add("root", stats.cycles, root.proof.len(), at);
    root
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
    let postings: Vec<coins::Posting> = messages.iter().map(|(first, second)| coins::Posting::whole(first, second)).collect();
    coins_span_of(ledger, domain, &postings, plan, report)
}

/// [`coins_span`] over postings, whole or witnessed.
pub fn coins_span_of(
    ledger: &mut coins::Ledger,
    domain: &Word,
    messages: &[coins::Posting],
    plan: &Plan,
    report: &mut Report,
) -> NodeProof {
    let leaves: Vec<&[coins::Posting]> =
        if messages.is_empty() { vec![messages] } else { messages.chunks(plan.coins_leaf).collect() };
    let mut level = Vec::new();
    for leaf_messages in leaves {
        let leaf = coinsapp::witness::leaf_of(ledger, domain, leaf_messages);
        let ends = Ends { before: leaf.before, after: leaf.after, inbox: leaf.inbox };
        level.push(lifted(coinsapp::app(), domain, ends, leaf.streams, plan, report).expect("a leaf proves and lifts"));
    }
    chain_down(level, plan, report, &mut |_| ())
}

/// A message of a shielded machine, as whoever proves its leaf holds it: a transaction, whose message is what it
/// publishes and whose maker alone can prove it, or a message the machine skips.
#[derive(Clone, Debug)]
pub enum Shielded {
    Transaction(shielded::Transaction),
    Skip(Vec<u8>, Vec<u8>),
}

impl Shielded {
    /// The message as posted: its two streams.
    pub fn message(&self) -> (Vec<u8>, Vec<u8>) {
        match self {
            Shielded::Transaction(tx) => (tx.published().message(), Vec::new()),
            Shielded::Skip(first, second) => (first.clone(), second.clone()),
        }
    }
}

/// Prove the shielded `ledger` over `messages` as one node for `domain`: a zero-knowledge leaf a message, each
/// checked as an observer checks it and lifted by the join's zero-knowledge lift, chained.
pub fn shielded_span(
    ledger: &mut shielded::Ledger,
    domain: &Word,
    messages: &[Shielded],
    plan: &Plan,
    report: &mut Report,
) -> NodeProof {
    assert!(!messages.is_empty(), "a shielded leaf consumes a message");
    let mut level = Vec::new();
    for message in messages {
        let at = Instant::now();
        let mut rng = rand::rng();
        let leaf = match message {
            Shielded::Transaction(tx) => shieldedapp::prove(ledger, tx, domain, &mut rng),
            Shielded::Skip(first, second) => shieldedapp::prove_skip(ledger, first, second, domain, &mut rng),
        };
        report.add("zk leaf", 0, leaf.proof.len(), at);
        let applied = leaf.verify(ledger).expect("an observer accepts the leaf");
        assert_eq!(applied, matches!(message, Shielded::Transaction(_)));
        let at = Instant::now();
        let (node, stats) = hub::prove_zk_lift::<StableProver>(shieldedapp::app(), &leaf.leaf_proof(), plan.inner_rate)
            .expect("the leaf lifts");
        report.add("zk lift", stats.cycles, node.proof.len(), at);
        level.push(node);
    }
    chain_down(level, plan, report, &mut |_| ())
}

/// The calldata a `Hub.stage` call takes at most, by this crate's cut: well under a node's 131,072-byte limit on a
/// transaction.
pub const STAGE_BYTES: usize = 96_000;

/// One machine's step in a settlement: its index in the hub, the span the root proves for it, and the run it
/// consumes: where the run ends, and the `Hub.stage` calls that record it.
#[derive(Clone, Debug)]
pub struct Step {
    pub machine: u64,
    pub ends: Ends,
    pub reached: replica::run::Point,
    pub stages: Vec<replica::run::Staging>,
}

/// The step a node of one machine proves, over the run of `entries` (each with its commitment) from `from`.
pub fn step(machine: u64, node: &NodeProof, from: replica::run::Point, entries: &[(replica::run::Entry, Word)]) -> Step {
    let ends = match &node.claim {
        Claim::One { ends, .. } => *ends,
        Claim::List(_) => panic!("a node of one machine"),
    };
    let (stages, reached) = replica::run::stages(machine, from, entries, STAGE_BYTES);
    assert_eq!(reached.accumulator, ends.inbox, "the run chains to the inbox the node consumes");
    Step { machine, ends, reached, stages }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
