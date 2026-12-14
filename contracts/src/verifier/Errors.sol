// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

/**
  Why a proof was rejected: `VerifierError` of
  `vendor/leanVM/crates/verifier/src/lib.rs`, name for name. This one: a
  multilinear table has the wrong size for its variables.
*/
error MultilinearSize ();

/// A length the protocol requires to be a power of two is not one.
error NotPowerOfTwo ();

/**
  The proof is too short: a read runs past the end of the slice it reads from,
  or, in a session over an upload, past the bytes left between the cursors
  (`T.Tr.left`), as the native verifier's transcript runs out.
*/
error ProofExhausted ();

/**
  In a session over an upload, a read fits in the bytes left between the
  cursors but runs past the window the caller sent: the caller's fault, and
  retried with a wider window. Never a verdict.
*/
error SliceShort ();

/**
  The grinding nonce fails: after it is absorbed, the sponge's output has a
  nonzero bit among the low bits the grind must clear.
*/
error GrindingNonce ();

/**
  A Merkle opening does not climb to the root it is checked against (`Hd.ROOT`).
*/
error MerkleRootMismatch ();

/// The proof is longer than the protocol reads.
error ProofNotConsumed ();

/**
  A layer of the bus's batched GKR whose children do not match its sumcheck.

  @param layer The GKR layer that failed.
*/
error GkrLayer (
  uint256 layer
);

/// The count tree's GKR root is zero: a bus count is zero.
error BusCountZero ();

/// The bytecode's share of the bus does not match its sumcheck's terminal.
error BytecodeShare ();

/**
  The stacked bytecode's evaluation is not the bus's bytecode claim
  (`Hd.BYTECODE_VALUE`).
*/
error BytecodeValue ();

/**
  The tables' columns at the table sumcheck's point do not give its terminal
  claim.
*/
error TableSumcheckTerminal ();

/**
  The announced sizes are not a shape `build_layout` admits: the memory's log
  size, the bytecode's log size or a table's row count is out of range.
*/
error AnnouncedTableSizes ();

/**
  WHIR has no shape for this stacked size and log inverse rate: one of them is
  outside its tabulated range.
*/
error WhirShape ();

/**
  The tabulated query counts (`Tables.WHIR_QUERIES`) do not give exactly one
  count per level of the fold ladder.
*/
error QueryCountLadder ();

/// The induced basis has the wrong dimensions.
error InducedBasisDimensions ();

/**
  At WHIR's final level, a queried row, folded at its point, is not the final
  polynomial's value there.
*/
error WhirFinalQuery ();

/**
  WHIR's terminal check fails: the glued weight times the final polynomial is
  not the claim the closing sumcheck left.
*/
error WhirTerminal ();

/// WHIR verification ended without a terminal level.
error WhirNoTerminalLevel ();

/// In a Keccak layer, the product polynomial does not carry the layer's claim.
error KeccakProduct ();

/// A Keccak layer's evaluations do not match its sumcheck.
error KeccakLayer ();

/**
  The Keccak reduction's one opening of q_keccak, its inputs, its committed
  outputs and its input words batched, ends on the wrong value.
*/
error KeccakOpening ();

/// An announced size has a nonzero high limb: it does not fit in 64 bits.
error AnnouncedHighLimb ();

/**
  The announced log inverse rate is outside `[MIN_LOG_INV_RATE,
  MAX_LOG_INV_RATE]`.
*/
error PcsInverseRate ();

/**
  The committed stack's log size exceeds `MAX_STACKED_LOG`: the commitment is
  outside the PCS window.
*/
error CommittedSize ();

/// The stacked opening batches more claims than `MAX_STACKED_CLAIMS`.
error StackedClaims ();

/**
  The bytecode is not the encoding of a program: its length is not sixteen slots
  of a power of two instructions, or it exceeds `MAX_LOG_BYTECODE`.
*/
error BytecodeShape ();

/**
  What the staging adds: a unit that does not belong to the stage it was sent
  to, and a transcript invariant.

  @param phase The phase the state names, which this stage does not run.
*/
error WrongStage (
  uint256 phase
);

/**
  A scalar is absorbed after a grind and before the challenge the grind covers.
*/
error GrindWithoutChallenge ();

/**
  The commitment a proof's program opening sends is not the one the verification
  was opened for.
*/
error ProgramRoot ();

/**
  The caller's claim on the program is not a point of the stacked bytecode and a
  value.
*/
error ProgramClaim ();

