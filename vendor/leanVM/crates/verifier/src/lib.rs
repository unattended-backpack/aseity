//! A self-contained verifier for leanVM execution proofs: single threaded, std only, plain integer arithmetic.
//!
//! Kept close enough to the Lean transcription (`formal/Spec/Verifier/`, a file per file of this crate, its constants in `formal/Spec/Verifier/Parameters.lean`) to read side by side: the same functions, in the same order, with the same constants.
//!
//! What the transcription has no counterpart for sits in modules of its own: the prepared [`Bytecode`] and what the statement of an aggregate adds, [`da`].
//!
//! One walk of the protocol serves two entry points. [`verify_execution`] checks the proof. [`replay_unchecked`] reads the same [`Summary`] out of it and checks nothing: every check it leaves out is behind `Transcript::checked`.

#![forbid(unsafe_code)]

// Operation counting, compiled in by the `count` feature alone (`count.rs`). Without it both expand to nothing.
#[cfg(feature = "count")]
macro_rules! count {
    ($($field:ident += $n:expr),+ $(,)?) => {
        $crate::count::bump(|counts| { $(counts.$field += $n as u64;)+ })
    };
}
#[cfg(not(feature = "count"))]
macro_rules! count {
    ($($tokens:tt)*) => {};
}
#[cfg(feature = "count")]
macro_rules! stage {
    ($($arg:tt)*) => {
        $crate::count::stage(format!($($arg)*))
    };
}
#[cfg(not(feature = "count"))]
macro_rules! stage {
    ($($arg:tt)*) => {};
}

#[doc(hidden)]
pub mod bus;
mod bytecode;
#[cfg(feature = "factored")]
mod factored;
#[cfg(feature = "count")]
pub mod count;
pub mod da;
mod field;
#[doc(hidden)]
pub mod hash;
pub mod keccak;
pub mod layout;
mod merkle;
#[doc(hidden)]
pub mod multilinear;
#[doc(hidden)]
pub mod ring_switch;
mod transcript;
mod whir;

pub use bytecode::{Bytecode, KECCAK_BYTECODE_FLAG_SLOT, keccak_flags_are_valid};
pub use field::{E, K, clmul};
pub use layout::{
    MAX_LOG_BYTECODE, MAX_LOG_MEMORY, MAX_STACKED_LOG, MAX_TABLE_LOG, MIN_LOG_MEMORY, MIN_STACKED_LOG, TAG,
    min_execution_stacked_log,
};
pub use merkle::MerklePath;
pub use transcript::{RATE_SCALARS, Read, SECURITY_BITS, chain_hash};
pub use whir::{
    INITIAL_FOLDING_FACTOR, MAX_LOG_INV_RATE, MIN_LOG_INV_RATE, QUERY_GRINDING_BITS, RESIDUAL_MAX_LOG,
    RS_DOMAIN_INITIAL_REDUCTION_FACTOR, RS_DOMAIN_SUBSEQUENT_REDUCTION_FACTOR, SUBSEQUENT_FOLDING_FACTOR, whir_queries,
};

// What the provers and the aggregation's guest constants and witness read of the protocol.
pub use bus::{N_TREES as N_BUS_TREES, n_xi_powers, xi_form_base, xi_offsets};
pub use hash::Digest;
pub use multilinear::{Placement, stack_offsets};
pub use whir::{Subspace, WhirConfig, derive_config, subspace_roots};
// What the zero-knowledge layer's second walk of the verifier reads (`crates/zk`).
#[doc(hidden)]
pub use transcript::Transcript;

// What leanPCS reads of the protocol.
pub use field::powers;
pub use hash::keccak_hash;
pub use multilinear::{dot, eq_eval, eq_kernel, multilinear_eval};
pub use transcript::sumcheck;
pub use whir::{ext_row, novel_eval, sample_queries};

use bus::{ColumnClaim, table_sumcheck, verify_bus_balance};
use hash::{ROUNDS, STATE_LANES};
use keccak::{INPUT_WORDS, KeccakShape, LANE_BITS, OUTPUT_WORDS, verify_keccak};
use layout::{
    GLOBAL_COLUMN_BASES, KECCAK_INW, KECCAK_OUT, MEMORY_0, MEMORY_1, MEMORY_2, N_TABLES, OP_KECCAK, QKECCAK,
    build_layout,
};
use ring_switch::ring_switch;
use std::ops::Range;
use whir::verify_whir;

/// Why a proof was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierError {
    MultilinearSize,
    NotPowerOfTwo,
    ProofExhausted,
    GrindingNonce,
    MerkleRootMismatch,
    ProofNotConsumed,
    /// The GKR layer whose children do not match its sumcheck.
    GkrLayer(usize),
    BusCountZero,
    BytecodeShare,
    BytecodeValue,
    /// The commitment a proof's program opening sends is not the one the verifier holds.
    ProgramRoot,
    /// A claim handed to the program opening has the wrong number of coordinates.
    ProgramClaim,
    TableSumcheckTerminal,
    AnnouncedTableSizes,
    WhirShape,
    QueryCountLadder,
    WhirFinalQuery,
    WhirTerminal,
    WhirNoTerminalLevel,
    KeccakProduct,
    KeccakLayer,
    KeccakOpening,
    AnnouncedHighLimb,
    PcsInverseRate,
    CommittedSize,
    StackedClaims,
    BytecodeShape,
}

impl std::fmt::Display for VerifierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::MultilinearSize => "multilinear table has the wrong size",
            Self::NotPowerOfTwo => "expected a power of two",
            Self::ProofExhausted => "proof too short",
            Self::GrindingNonce => "invalid grinding nonce",
            Self::MerkleRootMismatch => "Merkle root mismatch",
            Self::ProofNotConsumed => "proof longer than the protocol reads",
            Self::GkrLayer(layer) => return write!(f, "GKR layer {layer}: children do not match the sumcheck"),
            Self::BusCountZero => "a bus count is zero",
            Self::BytecodeShare => "bytecode sumcheck terminal mismatch",
            Self::BytecodeValue => "bytecode evaluation mismatch",
            Self::ProgramRoot => "the proof opens another program commitment",
            Self::ProgramClaim => "a claim on the program is not a point of the stacked bytecode",
            Self::TableSumcheckTerminal => "table sumcheck terminal mismatch",
            Self::AnnouncedTableSizes => "invalid announced table sizes",
            Self::WhirShape => "invalid WHIR shape",
            Self::QueryCountLadder => "tabulated query count does not match the ladder",
            Self::WhirFinalQuery => "WHIR final query does not match the final polynomial",
            Self::WhirTerminal => "WHIR terminal check failed",
            Self::WhirNoTerminalLevel => "WHIR verification ended without a terminal level",
            Self::KeccakProduct => "Keccak product polynomial does not carry the claim",
            Self::KeccakLayer => "Keccak layer evaluations do not match the sumcheck",
            Self::KeccakOpening => "Keccak opening ends on the wrong value",
            Self::AnnouncedHighLimb => "announced size has a nonzero high limb",
            Self::PcsInverseRate => "invalid PCS inverse rate",
            Self::CommittedSize => "committed size outside the PCS window",
            Self::StackedClaims => "too many stacked claims",
            Self::BytecodeShape => "bytecode is not the encoding of a program",
        };
        f.write_str(message)
    }
}

impl std::error::Error for VerifierError {}

/// `Ok` if `condition` holds, or else `error`.
pub fn require(condition: bool, error: VerifierError) -> Result<(), VerifierError> {
    if condition { Ok(()) } else { Err(error) }
}

/// The stacked opening's batching is accounted for up to this many claims, the ring-switched one included. The count
/// follows from the announced shape, so a replay checks it too, like the committed size.
pub const MAX_STACKED_CLAIMS: usize = 512;

/// The weight a claim puts on the stack, and the value it claims for it.
#[doc(hidden)]
pub type StackClaim<'a> = (Box<dyn Fn(&[E]) -> E + 'a>, E);

/// Discharge every claim on the committed stack in one opening: the same powers of one challenge
/// batch the values into the target, and the weights into the basis WHIR evaluates at its terminal point.
#[doc(hidden)]
pub fn verify_stacked_opening(
    transcript: &mut Transcript,
    root: Digest,
    stack_log: usize,
    lanes: usize,
    log_inv_rate: usize,
    claims: &[StackClaim],
) -> Result<(), VerifierError> {
    let values: Vec<E> = claims.iter().map(|(_, value)| *value).collect();
    require(claims.len() <= MAX_STACKED_CLAIMS, VerifierError::StackedClaims)?;
    let scales = powers(transcript.sample(), claims.len());
    let evaluate_basis = |point: &[E]| {
        let weights: Vec<E> = claims.iter().map(|(weight, _)| weight(point)).collect();
        dot(&scales, &weights)
    };
    let target = dot(&scales, &values);
    verify_whir(
        transcript,
        stack_log,
        lanes,
        log_inv_rate,
        target,
        root,
        &evaluate_basis,
    )
}

/// The OOD sample read right after the root commitment, which makes the PCS binding: a point `z` of the committed
/// variables, then the committed multilinear at `z`. Its claim follows every other stacked claim. Two candidates of
/// the list agree at a random `z` with probability at most `mu / |E|`, so it takes no grind.
fn read_ood(transcript: &mut Transcript, vars: usize) -> Result<StackClaim<'static>, VerifierError> {
    let z = transcript.samples(vars);
    let value = transcript.next_scalar()?;
    Ok((Box::new(move |x| eq_eval(&z, x)), value))
}

/// What a walk of the proof leaves behind, for a prover that proves this verification in turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// The announced sizes: the memory's log size and each table's row count.
    pub log_memory: usize,
    pub table_rows: Vec<u64>,
    pub log_inv_rate: usize,
    /// Where the bus's bytecode sumcheck leaves the stacked bytecode, `(zeta_low, r)`. Its value there is the claim an aggregate defers.
    pub bytecode_point: Vec<E>,
    /// The positions of the scalars the Keccak reduction reads, in [`Read::scalars`].
    pub keccak_scalars: Range<usize>,
    /// What the walk read of the proof.
    pub read: Read,
}

/// Verify that `proof` shows an execution of `bytecode` (the stacked bytecode multilinear) on the 256-bit `public_input`.
pub fn verify_execution(bytecode: &Bytecode, public_input: &[u8; 32], proof: &[u8]) -> Result<Summary, VerifierError> {
    walk(bytecode, public_input, proof, true, None)
}

/// A program known by a commitment to its stacked bytecode in place of the bytecode: what a verifier holds that cannot
/// afford a pass over the program (a contract, for a program of 2^18 instructions).
///
/// `root` is the level-0 Merkle root of the stacked bytecode committed as a full stack of `2^log_stacked` words at
/// rate `2^-log_inv_rate`: `stack_open::commit`'s, the commitment every execution proof makes to its own witness.
/// Whoever holds one must have checked it against the bytecode once, as they must have checked `fiat_shamir_iv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramCommitment {
    pub fiat_shamir_iv: [u8; 32],
    /// `log2` of the stacked bytecode's length: the program's log size in instructions, plus `BUS_BITS`.
    pub log_stacked: usize,
    pub root: [u8; 32],
    pub log_inv_rate: usize,
}

/// A claim on the stacked bytecode: its multilinear at an LSB-first point.
pub type ProgramClaim = (Vec<E>, E);

/// [`verify_execution`] for a program known by its commitment. Where that evaluates the bytecode at the bus's point,
/// this reads one more opening off the end of the proof: of `program.root`, at the bus's point and at every point of
/// `claims`, which are the caller's own claims on the stacked bytecode (an aggregate's deferred one).
///
/// The opening continues the proof's transcript: first each of the caller's claims, its point and then its value,
/// which must be the ones in `claims`; then the stacked opening as every execution proof runs it: the commitment's
/// root (which must be `program.root`), its OOD sample, the batching challenge, WHIR. No claim is
/// ring-switched, so the ring switch's map challenges are drawn and weigh nothing.
pub fn verify_execution_committed(
    program: &ProgramCommitment,
    public_input: &[u8; 32],
    proof: &[u8],
    claims: &[ProgramClaim],
) -> Result<Summary, VerifierError> {
    require(
        (MIN_STACKED_LOG..=MAX_STACKED_LOG).contains(&program.log_stacked)
            && (MIN_LOG_INV_RATE..=MAX_LOG_INV_RATE).contains(&program.log_inv_rate),
        VerifierError::CommittedSize,
    )?;
    let bytecode = Bytecode::unknown(1 << program.log_stacked, Digest(program.fiat_shamir_iv));
    walk(&bytecode, public_input, proof, true, Some((program, claims)))
}

/// NOT a verification: the [`Summary`] of `proof`, read out without checking it. An invalid proof is accepted.
///
/// For a prover that reads its guest's witness out of a proof the guest then verifies in full. It walks the same transcript as [`verify_execution`] and leaves out every check: the sumcheck, GKR, constraint, Keccak and WHIR terminal identities, the bus count's nonzero check, the proof of work, the bytecode evaluation and the Merkle roots. It still fails on a proof it cannot walk: announced sizes out of range, or a proof that ends early or has bytes left over.
pub fn replay_unchecked(bytecode: &Bytecode, public_input: &[u8; 32], proof: &[u8]) -> Result<Summary, VerifierError> {
    walk(bytecode, public_input, proof, false, None)
}

/// Exposed for the Keccak reduction's benchmark and tests: a batch of `2^log_steps` permutations proved alone, a state
/// committed every `depth` rounds, the committed states the stack's first words and zero past their last lane.
///
/// The proof is the commitment root and its OOD sample, a random combination of the output lanes claimed at a
/// challenge point, the reduction, then the ring switch and its opening, as in an execution proof. Its public input is
/// the shape, the words `log_steps`, `depth`, `log_inv_rate` and zero, so a proof of one shape verifies for no other.
pub fn verify_keccak_batch(
    fiat_shamir_iv: &[u8; 32],
    log_steps: usize,
    depth: usize,
    log_inv_rate: usize,
    proof: &[u8],
) -> Result<(), VerifierError> {
    require(
        log_steps >= layout::KECCAK_MIN_STEPS_LOG && depth > 0 && ROUNDS.is_multiple_of(depth),
        VerifierError::CommittedSize,
    )?;
    let shape = KeccakShape { log_steps, depth };
    let Some(stack_log) = log_steps.checked_add(shape.slot_bits()) else {
        return Err(VerifierError::CommittedSize);
    };
    require(
        (MIN_STACKED_LOG..=MAX_STACKED_LOG).contains(&stack_log),
        VerifierError::CommittedSize,
    )?;
    let mut statement = [0u8; 32];
    for (bytes, word) in statement
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip([log_steps, depth, log_inv_rate])
    {
        *bytes = (word as u64).to_le_bytes();
    }
    let mut transcript = Transcript::new(proof, Digest(*fiat_shamir_iv), Digest(statement), true);
    let root = transcript.next_digest()?;
    let ood = read_ood(&mut transcript, stack_log)?;
    let instance = transcript.samples(log_steps);
    let lane_weights = eq_kernel(&transcript.samples(LANE_BITS));
    let output = transcript.next_scalar()?;
    let (point, slices) =
        verify_keccak(&mut transcript, shape, &instance, (&lane_weights[..STATE_LANES], output), (&[], E::ZERO))?;
    let (target, weight) = ring_switch(point, &slices, &mut transcript);
    let claims: Vec<StackClaim> = vec![(Box::new(weight), target), ood];
    // The commitment encodes the lanes the states fill, as an execution proof's does.
    let states = (STATE_LANES * shape.segments()) as u64;
    let lanes = layout::committed_lanes(states << log_steps, stack_log);
    verify_stacked_opening(&mut transcript, root, stack_log, lanes, log_inv_rate, &claims)?;
    transcript.finish().map(drop)
}

/// Variables of the word index the KECCAK table's claims are batched by: the output words at 0, the input words from
/// [`KECCAK_INPUT_BASE`].
pub const KECCAK_WORD_BITS: usize = 7;
pub const KECCAK_INPUT_BASE: usize = 48;
const _: () = assert!(OUTPUT_WORDS <= KECCAK_INPUT_BASE && KECCAK_INPUT_BASE + INPUT_WORDS <= 1 << KECCAK_WORD_BITS);

/// The KECCAK table's claims at its point on the output words, `out`, and the input words, `input`, as one claim on the
/// output words and one on the input words, batched by an `eq` table over [`KECCAK_WORD_BITS`] challenges (degree 7
/// in them): what the Keccak reduction takes. Each is its word weights and its value.
fn keccak_claims(transcript: &mut Transcript, out: &[E], input: &[E]) -> [(Vec<E>, E); 2] {
    let weights = eq_kernel(&transcript.samples(KECCAK_WORD_BITS));
    let (w_out, w_in) = (&weights[..OUTPUT_WORDS], &weights[KECCAK_INPUT_BASE..][..INPUT_WORDS]);
    [
        (w_out.to_vec(), dot(w_out, out)),
        (w_in.to_vec(), dot(w_in, input)),
    ]
}

fn walk(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    proof: &[u8],
    checked: bool,
    committed: Option<(&ProgramCommitment, &[ProgramClaim])>,
) -> Result<Summary, VerifierError> {
    let public_input = Digest(*public_input);
    let mut transcript = Transcript::new(proof, bytecode.fiat_shamir_iv, public_input, checked);

    stage!("1 announce and layout");
    // 1] memory log-size, table row counts, and log-inv-rate in WHIR
    let announced = transcript.next_scalars(2 + N_TABLES)?;
    require(
        announced.iter().all(|value| value.c1 == 0 && value.c2 == 0),
        VerifierError::AnnouncedHighLimb,
    )?;
    let log_memory = announced[0].c0;
    let table_rows: Vec<u64> = announced[1..1 + N_TABLES].iter().map(|value| value.c0).collect();
    let log_inverse_rate = announced[1 + N_TABLES].c0;
    require(
        (MIN_LOG_INV_RATE as u64..=MAX_LOG_INV_RATE as u64).contains(&log_inverse_rate),
        VerifierError::PcsInverseRate,
    )?;
    let layout = build_layout(bytecode, log_memory, &table_rows)?;
    require(
        (MIN_STACKED_LOG..=MAX_STACKED_LOG).contains(&layout.stack_log),
        VerifierError::CommittedSize,
    )?;

    stage!("2 commitment and OOD");
    // 2] parse WHIR commitment: one Merkle root, then its OOD sample, which binds the commitment to one polynomial.
    let root = transcript.next_digest()?;
    let ood = read_ood(&mut transcript, layout.stack_log)?;

    stage!("3 bus GKR");
    // 3] Bus: one batched GKR over the push, pull and count trees, then the leaf decomposition, which leaves each table
    // a degree-2 claim per tree.
    let bus = verify_bus_balance(&layout, &mut transcript)?;

    stage!("4 table sumcheck");
    // 4] One batched (back-loaded) "table sumcheck" over every table, at the bus point, proving the target the
    // trees' leaf claims derive and that constraints vanish. Every table takes a disjoint range of xi powers for its
    // constraints, then one power per bus tree, shared by every table.
    let n_constraints = xi_form_base(&layout.tables);
    let n_powers = n_xi_powers(&layout.tables);
    let xi = transcript.sample();
    let xi_powers = powers(xi, n_powers);
    let (constraint_powers, form_powers) = xi_powers.split_at(n_constraints);
    let target = dot(form_powers, &bus.totals);
    let evaluations = table_sumcheck(
        &layout.tables,
        &layout.table_log_heights,
        &bus.forms,
        constraint_powers,
        form_powers,
        &bus.point,
        target,
        &mut transcript,
    )?;
    let mut claims = bus.claims;
    for (base, (point, values)) in GLOBAL_COLUMN_BASES.into_iter().zip(&evaluations) {
        claims.extend(values.iter().enumerate().map(|(local, &value)| ColumnClaim {
            column: base + local,
            point: point.clone(),
            value,
        }));
    }

    stage!("5 public input");
    // 5] binding the public input: each memory limb's claim is that limb's public line at the challenge, which the
    // verifier evaluates itself, so the prover sends nothing. The public input's words are 128-bit, so the top limb's
    // claim is zero.
    let public_challenge = transcript.sample();
    let (first, second) = public_input.halves();
    let mut public_point = vec![E::ZERO; layout.placements[MEMORY_0].expect("memory is committed").variables];
    public_point[0] = public_challenge;
    let public_pairs = [(first.c0, second.c0), (first.c1, second.c1), (first.c2, second.c2)];
    for (column, (low, high)) in [MEMORY_0, MEMORY_1, MEMORY_2].into_iter().zip(public_pairs) {
        claims.push(ColumnClaim {
            column,
            point: public_point.clone(),
            value: multilinear_eval(&[K(low), K(high)], &[public_challenge])?,
        });
    }

    stage!("6 keccak GKR");
    // 6] KECCAK validity. The table's claims on its output and input words become a claim on the output and one on the
    // input words at the table's point (`keccak_claims`), which the reduction takes: they leave the batch, their columns
    // having no placement.
    let (point, values) = &evaluations[OP_KECCAK];
    let keccak_start = transcript.scalars_read();
    let [output, inputs] = keccak_claims(
        &mut transcript,
        &values[KECCAK_OUT..KECCAK_OUT + OUTPUT_WORDS],
        &values[KECCAK_INW..KECCAK_INW + INPUT_WORDS],
    );
    let (opening, slices) = verify_keccak(
        &mut transcript,
        layout.keccak,
        point,
        (&output.0, output.1),
        (&inputs.0, inputs.1),
    )?;
    let keccak_scalars = keccak_start..transcript.scalars_read();

    stage!("7a ring switch");
    // 7] Ring-switching: the opening's slices. Its claim is supported on q_keccak's region of the stack, so its weight
    // carries the placement's selector, and it leads the batch, taking the first power.
    let qkeccak = layout.placements[QKECCAK].expect("q_keccak is committed");
    let (target, weight) = ring_switch(opening, &slices, &mut transcript);
    let mut stack_claims: Vec<StackClaim> = vec![(
        Box::new(move |x| qkeccak.eq_above(x) * weight(&x[..qkeccak.variables])),
        target,
    )];
    stage!("7b stacked batching");
    stack_claims.extend(claims.iter().filter_map(|claim| claim.on_stack(&layout)));
    stack_claims.push(ood);
    verify_stacked_opening(
        &mut transcript,
        root,
        layout.stack_log,
        layout.stack_lanes,
        log_inverse_rate as usize,
        &stack_claims,
    )?;

    if let Some((program, claims)) = committed {
        stage!("8a program commitment");
        // 8] The bus's bytecode claim, last, against the program's commitment: one more stacked opening, of a stack
        // that is the whole stacked bytecode. The root is read as every commitment's is, and must be the one held.
        let vars = program.log_stacked;
        // The caller's claims travel in the proof, ahead of the commitment, and must be the ones handed in: they
        // stand in the transcript before the challenge that batches them, whatever the public input holds. Without
        // this a prover who chose a claim after that challenge could trade an error in it for one in the bus's.
        for (point, value) in claims {
            require(point.len() == vars, VerifierError::ProgramClaim)?;
            let sent = transcript.next_scalars(vars + 1)?;
            require(sent[..vars] == point[..] && sent[vars] == *value, VerifierError::ProgramClaim)?;
        }
        let root = transcript.next_digest()?;
        require(root == Digest(program.root), VerifierError::ProgramRoot)?;
        let ood = read_ood(&mut transcript, vars)?;
        // The ring switch's map challenges: nothing is ring-switched here, so they weigh no claim, and are drawn so
        // that the opening is the one every prover already runs.
        transcript.samples(ring_switch::MAP_CHALLENGES);
        stage!("8b program opening");
        let own: ProgramClaim = (bus.bytecode_point.clone(), bus.bytecode_value);
        let mut stack_claims: Vec<StackClaim> = Vec::with_capacity(claims.len() + 2);
        for (point, value) in std::iter::once(&own).chain(claims) {
            require(point.len() == vars, VerifierError::ProgramClaim)?;
            stack_claims.push((Box::new(move |x| eq_eval(point, x)), *value));
        }
        stack_claims.push(ood);
        verify_stacked_opening(
            &mut transcript,
            root,
            vars,
            1 << INITIAL_FOLDING_FACTOR,
            program.log_inv_rate,
            &stack_claims,
        )?;
    } else {
        stage!("8 bytecode evaluation");
        // 8] The bus's bytecode claim, last: a pass over the bytecode.
        if transcript.checked() {
            require(
                layout.bytecode.evaluate(&bus.bytecode_point)? == bus.bytecode_value,
                VerifierError::BytecodeValue,
            )?;
        }
    }
    stage!("9 finish");
    let read = transcript.finish()?;
    Ok(Summary {
        log_memory: layout.log_memory,
        table_rows,
        log_inv_rate: log_inverse_rate as usize,
        bytecode_point: bus.bytecode_point,
        keccak_scalars,
        read,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_keccak_batch_rejects_overflowing_log_steps() {
        assert_eq!(
            verify_keccak_batch(&[0; 32], usize::MAX, 12, MIN_LOG_INV_RATE, &[]),
            Err(VerifierError::CommittedSize)
        );
    }
}
