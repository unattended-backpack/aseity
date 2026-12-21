//! A zero-knowledge execution proof of `main`, the part before its openings: the plain proof's protocol with its
//! middle hidden.
//!
//! ```text
//!     clear    the announced sizes and rate (as a plain proof)
//!     clear    the commitments: SEAM, read by the caller's `read_commitments`
//!     hidden   the bus (its bytecode share, a function of public data, in the clear), the table sumcheck, the
//!              Keccak reduction and its slices; the ring switch's map challenges, which need no scalar
//!     (seam)   whatever reduces the data's claims before the opening, read hidden
//!     hidden   the outer proof's auxiliary values; clear, the outer Spartan and its lambda (`outer`)
//!     clear    the openings
//! ```
//!
//! The recorder walks the same verifier code as the plain proof's (`walk`), so every check the plain verifier makes
//! on a hidden value is a row of the outer system. The bytecode's claim travels in the clear, so an aggregate defers it
//! as it does a plain proof's; without a program commitment its evaluation here is the plain verifier's check.

use verifier::layout::{K_BITS, Layout, QKECCAK};
use verifier::{Bytecode, Digest, E, Transcript, VerifierError};

use crate::ops::{Ops, Plain};
use crate::opening::{DataClaims, Opening};
use crate::record::{Record, Recorder, Value};
use crate::walk::{announced, body, ring_switch};

/// The transcript's IV of a zero-knowledge proof of a program whose plain IV is `iv`: a proof of one kind is never
/// read as the other, by construction.
pub fn transcript_iv(iv: [u8; 32]) -> Digest {
    let mut message = TRANSCRIPT_TAG.to_vec();
    message.extend(iv);
    verifier::hash::keccak_hash(&message)
}

/// The zero-knowledge transcript's tag: 32 bytes, so that a guest hashes the tag and the IV as whole cells.
pub const TRANSCRIPT_TAG: [u8; 32] = *b"leanVM ZK execution proof\0\0\0\0\0\0\0";

/// A zero-knowledge execution's hidden section, recorded through the ring switch and still open: the reduction of
/// the data's claims records on into `recorder` (SEAM), then [`close`] closes the section for the outer proof.
pub struct Hidden<'p, 'b, C> {
    /// The recorder, its transcript read up to the end of the hidden walk, still hidden.
    pub recorder: Recorder<'p>,
    pub layout: Layout<'b>,
    pub log_inv_rate: usize,
    /// What `read_commitments` read.
    pub commitments: C,
    /// The data's point claims `(column, point, value)`, the committed columns' only.
    pub claims: Vec<(usize, Vec<E>, Value)>,
    /// The ring-switched claim on `q_keccak`: its point, the map's coefficients, and its target.
    pub ring: (Vec<E>, Vec<E>, Value),
}

/// Walk a zero-knowledge execution proof of `bytecode` on `public_input` through its hidden walk: the transcript
/// under [`transcript_iv`].
pub fn record<'p, 'b, C>(
    bytecode: &'b Bytecode,
    public_input: &[u8; 32],
    proof: &'p [u8],
    checked: bool,
    read_commitments: impl FnOnce(&mut Transcript, &Layout, usize) -> Result<C, VerifierError>,
) -> Result<Hidden<'p, 'b, C>, VerifierError> {
    let transcript = Transcript::new(
        proof,
        transcript_iv(bytecode.fiat_shamir_iv()),
        Digest(*public_input),
        checked,
    );
    record_transcript(transcript, bytecode, public_input, read_commitments)
}

/// [`record`] on a transcript already seeded. A plain proof is a zero-knowledge one padded by zero: under the plain
/// IV, with the plain commitment's root and OOD as `read_commitments`, it records the same system, satisfied by the
/// zero keys.
///
/// SEAM: the openings' commitments are read by `read_commitments`, in the clear, after the announcement and before
/// the hidden section. Whatever reduces the data's claims to the openings' points runs after the ring switch on the
/// returned recorder, still hidden, before [`close`]; it is not walked here.
pub fn record_transcript<'p, 'b, C>(
    transcript: Transcript<'p>,
    bytecode: &'b Bytecode,
    public_input: &[u8; 32],
    read_commitments: impl FnOnce(&mut Transcript, &Layout, usize) -> Result<C, VerifierError>,
) -> Result<Hidden<'p, 'b, C>, VerifierError> {
    let mut plain = Plain { transcript };
    let (layout, log_inv_rate) = announced(&mut plain, bytecode)?;
    let commitments = read_commitments(&mut plain.transcript, &layout, log_inv_rate)?;

    let mut o = Recorder::new(plain.transcript);
    o.set_hidden(true);
    let body = body(&mut o, &layout, public_input)?;
    let mut claims = Vec::with_capacity(body.claims.len());
    for claim in body.claims {
        let Some(placement) = layout.placements[claim.column] else {
            continue;
        };
        if claim.point.len() != placement.variables {
            return Err(VerifierError::CommittedSize);
        }
        claims.push((claim.column, claim.point, claim.value));
    }
    let qkeccak = layout.placements[QKECCAK].expect("q_keccak is committed");
    if body.ring_point.len() != qkeccak.variables || body.slices.len() != K_BITS {
        return Err(VerifierError::CommittedSize);
    }
    let (ring_target, coefficients) = ring_switch(&mut o, &body.slices)?;
    // The bytecode's claim is in the clear: both sides public, its evaluation is the plain verifier's check.
    let bytecode_value = o.constant(layout.bytecode.evaluate(&body.bytecode_point)?);
    o.require_eq(bytecode_value, body.bytecode_value, VerifierError::BytecodeValue)?;
    Ok(Hidden {
        recorder: o,
        layout,
        log_inv_rate,
        commitments,
        claims,
        ring: (body.ring_point, coefficients, ring_target),
    })
}

/// Close a hidden section's recorder: the record, and the transcript to read the outer proof from.
pub fn close(mut recorder: Recorder<'_>) -> (Record, Transcript<'_>) {
    recorder.set_hidden(false);
    recorder.finish()
}

/// The key slots of an execution proof: room for the dummies, the Spartan mask and about 8 000 keys.
pub const N_KEY_SLOTS: usize = 1 << 13;

fn read_commitment(t: &mut Transcript, layout: &Layout, log_inv_rate: usize) -> Result<Opening, VerifierError> {
    Opening::read(t, layout.stack_log, N_KEY_SLOTS, log_inv_rate)
}

/// Walk a zero-knowledge execution proof's transcript through its hidden section, and close it: the record, the
/// transcript to read the outer proof from, the commitment as read, and the data's claims.
pub fn record_closed<'p, 'b>(
    bytecode: &'b Bytecode,
    public_input: &[u8; 32],
    transcript: &'p [u8],
    checked: bool,
) -> Result<Closed<'p, 'b>, VerifierError> {
    record_closed_under(bytecode, bytecode.fiat_shamir_iv(), public_input, transcript, checked)
}

/// [`record_closed`] with the transcript seeded from another program's IV, `iv`: what a test's prover of one program
/// presented as another's replays.
#[doc(hidden)]
pub fn record_closed_under<'p, 'b>(
    bytecode: &'b Bytecode,
    iv: [u8; 32],
    public_input: &[u8; 32],
    transcript: &'p [u8],
    checked: bool,
) -> Result<Closed<'p, 'b>, VerifierError> {
    let seeded = Transcript::new(transcript, transcript_iv(iv), Digest(*public_input), checked);
    let hidden = record_transcript(seeded, bytecode, public_input, read_commitment)?;
    let (record, transcript) = close(hidden.recorder);
    Ok(Closed {
        record,
        transcript,
        layout: hidden.layout,
        opening: hidden.commitments,
        claims: hidden.claims,
        ring: hidden.ring,
    })
}

/// A zero-knowledge execution proof walked through its hidden section.
pub struct Closed<'p, 'b> {
    pub record: Record,
    /// The transcript, read up to the outer proof.
    pub transcript: Transcript<'p>,
    pub layout: Layout<'b>,
    pub opening: Opening,
    pub claims: Vec<(usize, Vec<E>, Value)>,
    pub ring: (Vec<E>, Vec<E>, Value),
}

impl Closed<'_, '_> {
    /// The data's claims, for the opening.
    pub fn data_claims(&self) -> DataClaims<'_> {
        DataClaims {
            layout: &self.layout,
            columns: &self.claims,
            ring: (&self.ring.0, &self.ring.1, self.ring.2),
        }
    }
}

/// Verify a zero-knowledge execution proof of `bytecode` on `public_input`: its transcript, then leanPCS's opening of
/// its one commitment, which travels apart.
pub fn verify_execution(
    bytecode: &Bytecode,
    public_input: &[u8; 32],
    transcript: &[u8],
    opening: &[u8],
) -> Result<(), VerifierError> {
    let Closed {
        record,
        mut transcript,
        layout,
        opening: commitment,
        claims,
        ring,
    } = record_closed(bytecode, public_input, transcript, true)?;
    let data = DataClaims {
        layout: &layout,
        columns: &claims,
        ring: (&ring.0, &ring.1, ring.2),
    };
    commitment.verify(&mut transcript, &record, Some(data), opening)?;
    transcript.finish().map(drop)
}
