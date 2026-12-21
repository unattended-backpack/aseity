//! The hub: a proof tree whose join verifies any app, and whose root settles several machines at once.
//!
//! `crates/tree` put one machine's leaf inside the join's bytecode, so the tree served one program. Here the join
//! holds no app. An app is a leanVM program of its own (`app`), padded to the join's bytecode size, and the join's
//! five kinds of node are:
//!
//! - a lift, which verifies one proof of an app and answers the claim that verification leaves on the app's bytecode
//!   from the app's rows, which it is given and hashes to the app's id;
//! - a fact node, which verifies one proof of a fact program (`guests/app_fact_main.py`), plain or zero-knowledge, and
//!   claims the fact it states, about no machine; a posted entry's message node is one, under its credential;
//! - a batch node, which verifies a posted batch's aggregate against the batch's header and claims its batch fact;
//! - a chain, which joins nodes of one app and one machine whose spans chain;
//! - a bundle, which joins nodes of any machines and claims the list of their words.
//!
//! A proof of any of them is the same size and verifies in the same time, whatever is beneath it and however many
//! apps there are: a settlement contract verifies a bundle of the hub's one bytecode.
//!
//! What is upstream's and what is ours:
//!
//! - upstream's, unchanged: the in-guest verifier (`verify_sub` and everything it calls), the batching of deferred
//!   bytecode claims (`aggregate_claims`), and the host files `cells`, `child`, `claim_pool`, `deferred`,
//!   `placeholders` and the stream container in `hints`;
//! - ours: the node (`guests/hub.py`), the app's wrappers (`guests/app_main.py`, `guests/app_claim_main.py`,
//!   `guests/app_fact_main.py`), and
//!   this crate's `app`, `guest`,
//!   `node`, `proof`, `statement` and `program`.

mod app;
mod cells;
mod child;
mod claim_pool;
mod deferred;
mod error;
mod bind_patch;
mod guest;
mod hints;
mod node;
mod placeholders;
mod program;
pub mod binding;
pub mod fake;
pub mod posted;
mod proof;
mod shape;
mod statement;
mod zkproof;

pub use app::{App, CredentialProof, FactProof, LeafProof, MAX_PAGES, PAGE_CHUNKS, PAGE_ROWS, STUB_FACT, STUB_LEAF, STUB_STANDARD};
pub use error::AggregateError as HubError;
pub use guest::{JOIN_LOG, unified_guest, upstream_constants, upstream_function, upstream_replacements};
pub use hints::Hints;
pub use node::{
    Witness, last_refusal, take_refusal, prove_bundle, prove_bundle_forged, prove_chain, prove_chain_forged, prove_fact,
    prove_fact_as, prove_lift, prove_lift_as, prove_message, prove_batch,
    prove_batch_forged, batch_claim,
};
pub use program::{
    RootProof, commitment, judge_claims, open_program, open_program_claiming, program_value, prove_root_bundle,
    verify_program_opening,
};
pub use proof::{Claim, NodeProof, node_bytes, node_of};
pub use shape::{OutOfCaps, SHAPE_BYTES, Shape, caps, check_node, check_shape, front_scalars, shape_of};
pub use statement::{
    Ends, TAG_FACT, TAG_LIST, TAG_ONE, TAG_PROGRAM, Word, statement, statement_digest_bytes,
    word_fact, word_list, word_one,
};

/// The maximum number of child proofs one chain or bundle takes.
pub const MAX_RECURSIONS: usize = 16;

pub use verifier::{MAX_LOG_INV_RATE, MIN_LOG_INV_RATE};
pub use zkproof::{ZK_SHAPES, ZkProveError, ZkShape, prove_app_zk, verify_zk, zk_proof_bytes, zk_proof_parts, zk_shape};

/// The join's assembled source, for reading a refusal's line number.
#[doc(hidden)]
pub fn join_source() -> String {
    guest::source()
}
