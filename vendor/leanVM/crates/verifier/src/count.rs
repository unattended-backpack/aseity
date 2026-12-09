//! Operation counts by stage, for sizing a port of this verifier to another machine. Compiled only with the `count`
//! feature; without it every `count!` and `stage!` expands to nothing and the verifier is upstream's, unchanged.
//!
//! The field counts are leaves: an inversion or a power is made of the products and squarings it performs, each
//! counted where it happens, so `e_inv` and `k_inv` say how many inversions ran and add no work of their own.

use std::cell::RefCell;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// `E * E`: three 64x64 carry-less products and two reductions.
    pub ee_mul: u64,
    /// `E * K`: two carry-less products and two reductions.
    pub ek_mul: u64,
    /// `K * K`: one carry-less product and one reduction.
    pub kk_mul: u64,
    /// `E::square`: two bit spreads and two reductions.
    pub e_square: u64,
    /// `K::square`: one bit spread and one reduction.
    pub k_square: u64,
    /// Inversions in E, their products counted above.
    pub e_inv: u64,
    /// Inversions in K, their products and squarings counted above.
    pub k_inv: u64,
    /// Window tables built for one fixed multiplier: additions and shifts only.
    pub scaled_new: u64,
    /// Products taken through such a table, each standing for one `E * E`.
    pub scaled_mul: u64,
    /// Keccak-f permutations of the Fiat-Shamir sponge.
    pub sponge_perms: u64,
    /// Every Keccak-f permutation, whoever asked.
    pub perms: u64,
    /// Keccak-256 calls, each one a hash the EVM's `KECCAK256` computes.
    pub hash_calls: u64,
    pub hash_bytes: u64,
    /// The Keccak-f permutations inside those calls.
    pub hash_perms: u64,
    /// Merkle leaves hashed, and their bytes.
    pub leaf_hashes: u64,
    pub leaf_bytes: u64,
    /// Merkle pairs hashed, 64 bytes each.
    pub pair_hashes: u64,
    /// Proof bytes read by the front cursor (absorbed scalars) and the back cursor (Merkle openings).
    pub front_bytes: u64,
    pub back_bytes: u64,
}

thread_local! {
    static STAGES: RefCell<Vec<(String, Counts)>> = const { RefCell::new(Vec::new()) };
    static TRACE: RefCell<Vec<Permutation>> = const { RefCell::new(Vec::new()) };
}

/// One permutation of the Fiat-Shamir sponge: its output, the stage it ran in, and how many proof bytes each cursor
/// had read by then. A port that reproduces these in order has reproduced the transcript.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permutation {
    pub stage: String,
    pub lanes: [u64; 25],
    pub front: u64,
    pub back: u64,
}

pub(crate) fn permuted(lanes: &[u64; 25]) {
    let (stage, front, back) = STAGES.with_borrow(|stages| {
        let read = |get: fn(&Counts) -> u64| stages.iter().map(|(_, counts)| get(counts)).sum::<u64>();
        (
            stages.last().map_or(String::new(), |(name, _)| name.clone()),
            read(|counts| counts.front_bytes),
            read(|counts| counts.back_bytes),
        )
    });
    TRACE.with_borrow_mut(|trace| {
        trace.push(Permutation {
            stage,
            lanes: *lanes,
            front,
            back,
        })
    });
}

/// The sponge's permutations since the last [`reset`], in order.
pub fn take_trace() -> Vec<Permutation> {
    TRACE.with_borrow_mut(std::mem::take)
}

/// Forget every count, and open a stage named `name`.
pub fn reset(name: &str) {
    STAGES.with_borrow_mut(|stages| {
        stages.clear();
        stages.push((name.to_string(), Counts::default()));
    });
    TRACE.with_borrow_mut(Vec::clear);
}

/// Close the current stage and open one named `name`.
pub fn stage(name: String) {
    STAGES.with_borrow_mut(|stages| stages.push((name, Counts::default())));
}

/// The stages since the last [`reset`], in order, each with what ran inside it.
pub fn take() -> Vec<(String, Counts)> {
    STAGES.with_borrow_mut(std::mem::take)
}

pub(crate) fn bump(add: impl FnOnce(&mut Counts)) {
    STAGES.with_borrow_mut(|stages| {
        if stages.is_empty() {
            stages.push(("unstaged".to_string(), Counts::default()));
        }
        add(&mut stages.last_mut().expect("a stage is open").1);
    });
}
