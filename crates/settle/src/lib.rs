//! The machine under the proof tree.
//!
//! The reference machine (`crates/machine`) runs; its micro-steps are cut into leaves, each proven by the tree's
//! guest with the step function (`crates/machine/guests/machine.py`) as its leaf; the leaves are joined, and the last
//! node is proven as a root, with the opening of the guest's program commitment a contract verifies it against.
//! The root's span is one settlement: from the configuration the contract holds to the one the machine reached.

use isa::Prover;
use lean_vm_core::StableProver;
use machine::witness::Leaf;
use machine::{Config, Machine};
use std::time::Instant;
use tree::{Ends, RootProof, TreeProof, Word};

/// The step function, the tree's leaf.
pub const LEAF: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../machine/guests/machine.py"));

/// How a span is cut and proven.
#[derive(Clone, Copy, Debug)]
pub struct Plan {
    /// The micro-steps a leaf proves, at most.
    pub leaf_steps: u64,
    /// The cycles a leaf runs, at most, by the witness's estimates: what cuts a leaf that consumes long messages.
    pub leaf_weight: u64,
    /// The children a join takes, at most [`tree::MAX_RECURSIONS`].
    pub fanout: usize,
    /// The log inverse rate of every node under the root.
    pub inner_rate: usize,
    /// The root's, and its program commitment's: what a contract pays for.
    pub root_rate: usize,
    pub program_rate: usize,
    /// Close every span under a join of one: the leaves are joined down to one node, a leaf alone being that
    /// node, and the root joins it. The root is then the smallest there is whatever the span, and a contract pays
    /// for the root's size: 562M gas by the planner's measure, where roots of other shapes cost 577M to 615M.
    pub join_root: bool,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            leaf_steps: 512,
            leaf_weight: 4_000_000,
            fanout: tree::MAX_RECURSIONS,
            inner_rate: 1,
            root_rate: 4,
            program_rate: 4,
            join_root: false,
        }
    }
}

/// What proving a span took.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub micro_steps: u64,
    /// Per leaf: its micro-steps, its cycles, its proof's bytes, its seconds.
    pub leaves: Vec<(u64, usize, usize, f64)>,
    /// Per join under the root: its children, its cycles, its proof's bytes, its seconds.
    pub joins: Vec<(usize, usize, usize, f64)>,
    /// The root: its children (zero for a leaf that is the root), its cycles, its proof's bytes, its seconds.
    pub root: (usize, usize, usize, f64),
    pub seconds: f64,
}

/// Compile the tree's guest with the step function as its leaf. Call before anything is proven.
pub fn init() {
    tree::use_leaf(LEAF);
    StableProver::init();
}

fn ends(leaf: &Leaf) -> Ends {
    Ends { before: leaf.before.hash(), after: leaf.after.hash(), inbox: leaf.after.inbox }
}

/// The span of a configuration's hash to another's.
pub fn span(before: &Config, after: &Config) -> Ends {
    Ends { before: before.hash(), after: after.hash(), inbox: after.inbox }
}

/// Run `machine` for up to `steps` micro-steps, fewer if it runs out of messages, and prove the span as one root for
/// `domain`. A span of no micro-step is proven too: a leaf of none.
pub fn prove(machine: &mut Machine, steps: u64, domain: &Word, plan: &Plan) -> (RootProof, Report) {
    assert!((1..=tree::MAX_RECURSIONS).contains(&plan.fanout) && plan.leaf_steps > 0);
    let started = Instant::now();
    let mut report = Report::default();

    // The leaves' witnesses, the machine run to the span's end.
    let mut cut: Vec<Leaf> = Vec::new();
    let mut left = steps;
    loop {
        let leaf = machine::witness::leaf_within(machine, left.min(plan.leaf_steps), plan.leaf_weight);
        left -= leaf.steps;
        report.micro_steps += leaf.steps;
        // A leaf of no micro-step: the machine has nothing more to do.
        let done = leaf.steps == 0 || left == 0;
        if leaf.steps > 0 || cut.is_empty() {
            cut.push(leaf);
        }
        if done {
            break;
        }
    }

    // One leaf is its own root, unless the plan closes it under a join.
    if cut.len() == 1 && !plan.join_root {
        let leaf = cut.pop().unwrap();
        let at = Instant::now();
        let (root, stats) = tree::prove_root_leaf(domain, ends(&leaf), leaf.streams, plan.root_rate, plan.program_rate)
            .expect("the leaf proves");
        report.root = (0, stats.cycles, root.proof.len(), at.elapsed().as_secs_f64());
        report.seconds = started.elapsed().as_secs_f64();
        return (root, report);
    }

    let mut level: Vec<TreeProof> = Vec::new();
    for leaf in cut {
        let at = Instant::now();
        let steps = leaf.steps;
        let (proof, stats) =
            tree::prove_leaf::<StableProver>(domain, ends(&leaf), leaf.streams, plan.inner_rate).expect("a leaf proves");
        report.leaves.push((steps, stats.cycles, proof.proof.len(), at.elapsed().as_secs_f64()));
        level.push(proof);
    }
    let root = close(domain, level, plan, &mut report, &mut |_| ());
    report.seconds = started.elapsed().as_secs_f64();
    (root, report)
}

/// Prove one leaf under the tree, as [`prove`] proves each of its own. Returns the proof and its cycles.
pub fn leaf_proof(domain: &Word, leaf: Leaf, plan: &Plan) -> Result<(TreeProof, usize), String> {
    tree::prove_leaf::<StableProver>(domain, ends(&leaf), leaf.streams, plan.inner_rate)
        .map(|(proof, stats)| (proof, stats.cycles))
        .map_err(|error| format!("{error:?}"))
}

/// What `Land.s.sol` reads beside a root's proof to land it: the span, the public input the machine must state
/// for it, and the claim the root defers, each scalar a number.
pub fn landing_json(root: &RootProof, domain: &Word) -> String {
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let claim: Vec<String> = root
        .defer_point()
        .into_iter()
        .chain([root.defer_value()])
        .map(|x| {
            // One word, `c0 + c1 2^64 + c2 2^128`, as the contracts hold an element of E.
            let low = x.c0 as u128 | (x.c1 as u128) << 64;
            match x.c2 {
                0 => format!("\"0x{low:x}\""),
                c2 => format!("\"0x{c2:x}{low:032x}\""),
            }
        })
        .collect();
    format!(
        "{{\n\"before\": \"0x{}\",\n\"after\": \"0x{}\",\n\"inbox\": \"0x{}\",\n\"public_input\": \"0x{}\",\n\"claim\": [{}]\n}}\n",
        hex(&root.ends.before),
        hex(&root.ends.after),
        hex(&root.ends.inbox),
        hex(&root.public_input(domain)),
        claim.join(", ")
    )
}

/// Close proofs whose spans chain, a level's worth of them, as one root: joins, a level at a time, until one join
/// takes what is left, and that one is the root. `said` hears of each proof before it is made.
pub fn close(
    domain: &Word,
    mut level: Vec<TreeProof>,
    plan: &Plan,
    report: &mut Report,
    said: &mut dyn FnMut(String),
) -> RootProof {
    assert!(!level.is_empty() && (1..=tree::MAX_RECURSIONS).contains(&plan.fanout));
    let width = if plan.join_root { 1 } else { plan.fanout };
    while level.len() > width {
        let mut above = Vec::new();
        let joins = level.len().div_ceil(plan.fanout);
        for (index, children) in level.chunks(plan.fanout).enumerate() {
            said(format!("join {} of {joins} over {} proofs", index + 1, children.len()));
            let at = Instant::now();
            let (proof, stats) =
                tree::prove_join::<StableProver>(domain, children, plan.inner_rate).expect("a join proves");
            report.joins.push((children.len(), stats.cycles, proof.proof.len(), at.elapsed().as_secs_f64()));
            above.push(proof);
        }
        level = above;
    }
    said(format!("root over {}", if level.len() == 1 { "one proof".to_string() } else { format!("{} proofs", level.len()) }));
    let at = Instant::now();
    let (root, stats) =
        tree::prove_root_join(domain, &level, plan.root_rate, plan.program_rate).expect("the root proves");
    report.root = (level.len(), stats.cycles, root.proof.len(), at.elapsed().as_secs_f64());
    root
}

impl Report {
    /// A few lines for a reader.
    pub fn lines(&self) -> String {
        let mut out = format!("{} micro-steps in {:.1} s\n", self.micro_steps, self.seconds);
        if !self.leaves.is_empty() {
            let cycles: usize = self.leaves.iter().map(|leaf| leaf.1).sum();
            let seconds: f64 = self.leaves.iter().map(|leaf| leaf.3).sum();
            let most = self.leaves.iter().max_by_key(|leaf| leaf.1).unwrap();
            out += &format!(
                "  {} leaves: {} cycles in all, {:.2} s in all; the largest {} micro-steps, {} cycles, {} bytes, {:.2} s\n",
                self.leaves.len(),
                cycles,
                seconds,
                most.0,
                most.1,
                most.2,
                most.3
            );
        }
        for join in &self.joins {
            out += &format!("  join of {}: {} cycles, {} bytes, {:.2} s\n", join.0, join.1, join.2, join.3);
        }
        let kind = if self.root.0 == 0 { "a leaf".to_string() } else { format!("a join of {}", self.root.0) };
        out += &format!("  root, {kind}: {} cycles, {} bytes, {:.2} s\n", self.root.1, self.root.2, self.root.3);
        out
    }
}
