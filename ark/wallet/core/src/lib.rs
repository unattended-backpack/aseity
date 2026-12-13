//! Ark's core: what `pqsa-relay` and the Ark extension share. Ethereum's encoding and keys (`eth`), Solidity's ABI
//! (`abi`), what calls do in words (`clear`), the account's address, calls and digests (`account`), the relay chain's keys and pending record (`chain`),
//! what a node is asked and the JSON-RPC that asks it (`node`), every decision the relay chain makes (`relay`), EIP-712 and EIP-191 hashing (`typed`), and the
//! wallet's calls sent through it (`wallet`). It does no I/O of its own: a shell supplies the node's transport and the clock
//! (`node::Host`) and where the pending record is kept (`chain::Store`).

// The traits are used only within one thread, by one shell at a time: no `Send` bound is wanted of their futures.
#![allow(async_fn_in_trait)]

pub mod abi;
pub mod account;
pub mod chain;
pub mod clear;
pub mod eth;
pub mod node;
pub mod relay;
pub mod typed;
pub mod wallet;

pub type Result<T> = std::result::Result<T, String>;
