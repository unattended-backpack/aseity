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
