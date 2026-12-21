//! A zero-knowledge proof as one byte string, wherever the hub keeps, sends or reads one: the length of its transcript
//! as four bytes, little-endian, then the transcript, then leanPCS's opening of its one commitment (`zk::execution`),
//! which travels apart from the transcript in the vendored prover.

use lean_vm_core::cpu::ZkProof;

/// A proof's bytes: `u32` little-endian length of the transcript, the transcript, then the opening.
pub fn zk_proof_bytes(proof: &ZkProof) -> Vec<u8> {
    let length = u32::try_from(proof.transcript.len()).expect("a transcript shorter than 4 GiB");
    let mut out = Vec::with_capacity(4 + proof.transcript.len() + proof.opening.len());
    out.extend(length.to_le_bytes());
    out.extend(&proof.transcript);
    out.extend(&proof.opening);
    out
}

/// The transcript and the opening of [`zk_proof_bytes`]' bytes, or `None` if the bytes are shorter than the length
/// they announce.
pub fn zk_proof_parts(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<4>()?;
    rest.split_at_checked(u32::from_le_bytes(*length) as usize)
}

/// Whether `bytes` are a zero-knowledge proof of `bytecode` on `public_input`, verified natively.
pub fn verify_zk(bytecode: &verifier::Bytecode, public_input: &[u8; 32], bytes: &[u8]) -> bool {
    zk_proof_parts(bytes)
        .is_some_and(|(transcript, opening)| zk::execution::verify_execution(bytecode, public_input, transcript, opening).is_ok())
}

/// A zero-knowledge proof's shape: its stack's log and the rate exponent it is opened at (`aggregation::zk_guest`).
pub type ZkShape = aggregation::zk_guest::ZkShape;

/// The shapes of the app proofs the hub's guest verifies in zero knowledge, each costing it about 31,500
/// instructions: exactly the shapes pcs's apps reach. A proof of any other shape is refused, by the guest and by
/// [`prove_app_zk`], which makes none.
///
/// Every app is padded to the hub's bytecode, `2^JOIN_LOG` = `2^19` rows, and proves at rate `2^-1`; each one's
/// execution stacks to `2^20` words (measured with `zk_shape` on every zero-knowledge proof the tests make):
///
/// - the coins transfer credential, `crates/coinsapp/guests/coins_spend.py` (`coinsapp/tests/credential.rs`);
/// - the coins holding fact, `crates/coinsapp/guests/holding.py` (`hubsettle/tests/machine_fact.rs`);
/// - the shielded spend and reveal credentials, `crates/shieldedapp/guests/shielded_spend.py` and
///   `shielded_reveal.py` (`shieldedapp/tests/spend.rs`, `standard.rs`);
/// - the shielded reserve fact, `crates/shieldedapp/guests/reserve.py` (`hubsettle/tests/machine_fact.rs`);
/// - the Brainfuck credential, `crates/hubsettle/guests/bf_credential.py` (`hubsettle/tests/brainfuck_posted.rs`);
/// - the hub's own stand-in fact and credential, `guests/stub_fact.py` and the tests' credentials (`hub/tests`).
pub const ZK_SHAPES: &[ZkShape] = &[(20, 1)];

/// Why [`prove_app_zk`] made no proof.
#[derive(Debug)]
pub enum ZkProveError {
    /// The proof would be of a shape the hub does not take ([`ZK_SHAPES`]).
    Shape(ZkShape),
    Prove(lean_vm_core::cpu::ProveError),
}

impl std::fmt::Display for ZkProveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shape((stack_log, rate)) => write!(
                f,
                "a zero-knowledge proof of a stack of 2^{stack_log} at rate 2^-{rate} is not one the hub takes \
                 (it takes {ZK_SHAPES:?})"
            ),
            Self::Prove(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ZkProveError {}

impl From<lean_vm_core::cpu::ProveError> for ZkProveError {
    fn from(error: lean_vm_core::cpu::ProveError) -> Self {
        Self::Prove(error)
    }
}

/// The shape a zero-knowledge proof of `program` on this witness and public input would have at `log_inv_rate`: its
/// execution's stack log, as the prover lays it out.
pub fn zk_shape(
    program: &isa::Program,
    witness: &[(String, Vec<Vec<primitives::field::F192>>)],
    public_input: [primitives::field::F192; 2],
    log_inv_rate: usize,
) -> Result<ZkShape, lean_vm_core::cpu::ProveError> {
    use lean_vm_core::cpu::{ProveError, execute, layout_of};
    let exec = execute(program, witness, public_input).map_err(ProveError::Execution)?;
    let layout = layout_of(
        program.prog.len().trailing_zeros() as usize,
        exec.mem.len().trailing_zeros() as usize,
        exec.rows(),
    );
    Ok((layout.shape.mu, log_inv_rate))
}

/// A zero-knowledge proof of an app's program (`lean_vm_core::cpu::prove_zk`), framed as [`zk_proof_bytes`] frames
/// it, made only if its shape is one of [`ZK_SHAPES`]: an app proof the hub cannot take is never made.
pub fn prove_app_zk(
    program: &isa::Program,
    witness: &[(String, Vec<Vec<primitives::field::F192>>)],
    public_input: [primitives::field::F192; 2],
    log_inv_rate: usize,
    rng: &mut impl rand::CryptoRng,
) -> Result<(Vec<u8>, isa::Stats), ZkProveError> {
    let shape = zk_shape(program, witness, public_input, log_inv_rate)?;
    if !ZK_SHAPES.contains(&shape) {
        return Err(ZkProveError::Shape(shape));
    }
    let (proof, stats) = lean_vm_core::cpu::prove_zk(program, witness, public_input, log_inv_rate, rng)?;
    Ok((zk_proof_bytes(&proof), stats))
}
