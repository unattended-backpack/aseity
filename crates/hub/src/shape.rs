//! The shape of a posted aggregate (`docs/posted-batches.md`, "Caps"): what a node-form proof of the hub's own program
//! announces in its first 192 bytes, and whether every judge can verify a proof of that shape.
//!
//! The shape is never declared beside a proof. It is read from the proof's own announcement, the eight scalars stage 1
//! of every verifier reads first (the memory's log size, each table's row count, the code rate), and the layout those
//! sizes give the hub's bytecode. The caps are the intersection of the Solidity verifier's bounds (spike S1, "Proposed
//! shape header") and the guest's own limits (`STREAM_CAP`, `MU_CAP`, the stacked sizes its opening tables cover), so a
//! proof inside them is verifiable by the native verifier, the guest and the contracts alike.

use super::child::{MU_CAP, STREAM_CAP};
use super::guest::unified_guest;
use super::proof::NodeProof;
use verifier::bus::{bus_layout, framework_log_rows};
use verifier::layout::{MAX_LOG_MEMORY, MAX_STACKED_LOG, N_TABLES, build_layout};

/// The bytes a shape is read from: `2 + N_TABLES` scalars of 24 bytes, low limb first.
pub const SHAPE_BYTES: usize = 24 * (2 + N_TABLES);

/// The caps a posted aggregate's shape must meet.
pub mod caps {
    /// The code rate every posted aggregate is proven at: `2^-4`. At rate `2^-1` one WHIR unit's back slice outgrows a
    /// transaction the public pool accepts (spike S1, "Transaction size is the binding limit").
    pub const LOG_INV_RATE: usize = 4;
    /// The stacked commitment's log size. Solidity's bound, below the guest's `MAX_STACKED_LOG` (30).
    pub const STACK_LOG: usize = 28;
    /// Each bus side's GKR depth. Solidity's PUSH bound (BUS_TAIL near 10.3M gas at 26), below the guest's `MU_CAP`.
    pub const BUS_DEPTH: usize = 26;
    /// The memory's log size and each table's log row count.
    pub const LOG_ROWS: usize = 26;
    /// The front's scalars: the guest reads at most `STREAM_CAP`.
    pub const FRONT_SCALARS: usize = super::STREAM_CAP;
    /// The whole proof, in bytes. Bounds the hub's block list.
    pub const PROOF_BYTES: usize = 512 * 1024;
}

// The caps sit inside the guest's own limits; a change to either side that breaks this fails to compile.
const _: () = assert!(caps::STACK_LOG <= MAX_STACKED_LOG);
const _: () = assert!(caps::BUS_DEPTH <= MU_CAP);
const _: () = assert!(caps::LOG_ROWS <= MAX_LOG_MEMORY);
const _: () = assert!(caps::LOG_INV_RATE >= verifier::MIN_LOG_INV_RATE && caps::LOG_INV_RATE <= verifier::MAX_LOG_INV_RATE);

/// What a proof announces, and what it gives the hub's bytecode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    pub log_memory: usize,
    pub table_rows: [u64; N_TABLES],
    pub log_inv_rate: usize,
    /// The stacked commitment's log size.
    pub stack_log: usize,
    /// The GKR depth of the push, pull and count sides of the bus.
    pub bus_depths: [usize; 3],
}

/// Why a proof is outside the caps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutOfCaps {
    /// Fewer than [`SHAPE_BYTES`] bytes, or a scalar with a limb above its low one.
    Unreadable,
    /// The announced sizes give the hub's bytecode no layout.
    NoLayout,
    Rate(usize),
    StackLog(usize),
    BusDepth(usize),
    LogRows(usize),
    Length(usize),
    Front(usize),
}

/// The shape `proof` announces, read as stage 1 reads it, laid out over the hub's bytecode.
pub fn shape_of(proof: &[u8]) -> Result<Shape, OutOfCaps> {
    let head = proof.get(..SHAPE_BYTES).ok_or(OutOfCaps::Unreadable)?;
    let mut values = [0u64; 2 + N_TABLES];
    for (k, value) in values.iter_mut().enumerate() {
        let scalar = &head[24 * k..24 * (k + 1)];
        if scalar[8..] != [0; 16] {
            return Err(OutOfCaps::Unreadable);
        }
        *value = u64::from_le_bytes(scalar[..8].try_into().expect("8 bytes"));
    }
    let table_rows: [u64; N_TABLES] = values[1..1 + N_TABLES].try_into().expect("N_TABLES values");
    let bytecode = unified_guest().bytecode();
    let layout = build_layout(bytecode, values[0], &table_rows).map_err(|_| OutOfCaps::NoLayout)?;
    let frame = framework_log_rows(layout.log_memory, layout.log_bytecode);
    let bus_depths = [
        bus_layout(&frame, &layout.push).depth,
        bus_layout(&frame, &layout.pull).depth,
        bus_layout(&[], &layout.count).depth,
    ];
    Ok(Shape {
        log_memory: layout.log_memory,
        table_rows,
        log_inv_rate: values[1 + N_TABLES] as usize,
        stack_log: layout.stack_log,
        bus_depths,
    })
}

/// Whether a proof of `length` bytes with this shape is inside the caps. What the hub checks at a proof's first block.
pub fn check_shape(shape: &Shape, length: usize) -> Result<(), OutOfCaps> {
    if shape.log_inv_rate != caps::LOG_INV_RATE {
        return Err(OutOfCaps::Rate(shape.log_inv_rate));
    }
    if shape.stack_log > caps::STACK_LOG {
        return Err(OutOfCaps::StackLog(shape.stack_log));
    }
    if let Some(&depth) = shape.bus_depths.iter().find(|&&d| d > caps::BUS_DEPTH) {
        return Err(OutOfCaps::BusDepth(depth));
    }
    let log_rows = shape.table_rows.iter().map(|&rows| rows.next_power_of_two().trailing_zeros() as usize);
    if let Some(log) = std::iter::once(shape.log_memory).chain(log_rows).find(|&l| l > caps::LOG_ROWS) {
        return Err(OutOfCaps::LogRows(log));
    }
    if length > caps::PROOF_BYTES {
        return Err(OutOfCaps::Length(length));
    }
    Ok(())
}

/// The scalars a node's front holds, as its replay reads them: what the guest's stream must take.
pub fn front_scalars(node: &NodeProof) -> Option<usize> {
    let summary = verifier::replay_unchecked(unified_guest().bytecode(), &node.public_input(), &node.proof).ok()?;
    Some(summary.read.scalars.len())
}

/// Every cap, the front's included: whether a judge of each kind can verify `node`.
pub fn check_node(node: &NodeProof) -> Result<Shape, OutOfCaps> {
    if super::fake::passes(&node.proof) {
        let empty = Shape { log_memory: 0, table_rows: [0; N_TABLES], log_inv_rate: caps::LOG_INV_RATE, stack_log: 0, bus_depths: [0; 3] };
        return Ok(empty);
    }
    let shape = shape_of(&node.proof)?;
    check_shape(&shape, node.proof.len())?;
    let front = front_scalars(node).ok_or(OutOfCaps::Unreadable)?;
    if front > caps::FRONT_SCALARS {
        return Err(OutOfCaps::Front(front));
    }
    Ok(shape)
}
