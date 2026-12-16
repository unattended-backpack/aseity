//! The proof tree: leanVM's recursive aggregation (`vendor/leanVM/crates/aggregation`), forked to carry the machine's
//! chained statement in place of signature claims.
//!
//! One bytecode serves every node. A leaf runs the machine from one configuration to a later one; a join verifies up
//! to [`MAX_RECURSIONS`] sub-proofs of this same bytecode whose statements chain, and proves the span from the first
//! child's start to the last child's end. A proof of any span is the same size and verifies in the same time.
//!
//! What is upstream's and what is ours:
//!
//! - upstream's, unchanged: the in-guest verifier (`verify_sub` and everything it calls), the batching of deferred
//!   bytecode claims (`aggregate_claims`) and the statement's packing of its words (`pack_pair`, `pack_last`), and
//!   the host files `cells`, `child`, `claim_pool`, `deferred`, `placeholders` (which takes the signature constants
//!   upstream's guest header declares from upstream's own map, those names alone) and the stream container in `hints`;
//! - ours: the node (`guests/tree.py`), the statement, and this crate's `guest`, `node`, `proof` and `statement`.
//!
//! The stacked bytecode is too big to evaluate in a guest, so each node defers one claim on it and a join batches
//! its children's. Upstream discharges the root's with a pass over the bytecode ([`TreeProof::verify`] does the
//! same). A contract cannot afford that pass, so a root that settles on chain opens a commitment to the bytecode
//! instead (`program`).

mod cells;
mod child;
mod claim_pool;
mod deferred;
mod error;
mod guest;
mod hints;
mod node;
mod placeholders;
mod program;
mod proof;
mod statement;

pub use error::AggregateError as TreeError;
pub use guest::{STUB_LEAF, unified_guest, use_leaf};
pub use hints::Hints;
pub use node::{Witness, prove_join, prove_join_forged, prove_leaf};
pub use program::{RootProof, commitment, prove_root_join, prove_root_leaf};
pub use proof::TreeProof;
pub use statement::{Ends, Word, statement, statement_digest_bytes};

/// The maximum number of child proofs one join takes.
pub const MAX_RECURSIONS: usize = 16;

pub use verifier::{MAX_LOG_INV_RATE, MIN_LOG_INV_RATE};
